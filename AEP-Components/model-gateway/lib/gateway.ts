// AEP 2.9 - Governed Model Gateway
// Wraps every LLM call and stream with the full AEP evaluation chain:
// request schema and session/KillSwitch guard, pre-call policy/Covenant/Admit gate,
// input scanning, prompt optimisation, latency/fallback/parallel dispatch,
// collect-all streaming validation with holdback and redacted abort receipts,
// budgeted recovery, exact token/cost tracking, OTEL telemetry and ledger recording.

import { createHash } from "node:crypto";
import {
  ModelRequestSchema,
  type GatewayAdmitGate,
  type GatewayApprovalGate,
  type GovernedChunk,
  type GovernedModelResponse,
  type ModelConfig,
  type ModelGatewayOptions,
  type ModelProvider,
  type ModelRequest,
  type ModelResponse,
  type ParallelDispatchConfig,
  type ProviderAdapter,
  type ProviderCallOptions,
  type TokenUsage,
} from "./types.js";
import { ProviderRegistry } from "./registry.js";
import { ModelPolicyGate } from "./adapters/policy-gate.js";
import { ModelSessionGuard } from "./adapters/session-guard.js";
import {
  dispatchParallel,
  isRetryableProviderError,
  resolveCandidateConfigs,
} from "./router.js";
import type { Policy } from "../../policy-engine/lib/policy/types.js";
import type { PolicyEvaluator } from "../../policy-engine/lib/policy/evaluator.js";
import type { CovenantSpec } from "../../covenant/lib/types.js";
import type { EvidenceLedger } from "../../evidence-ledger/lib/ledger/ledger.js";
import { normalizeForScanning, type ScannerPipeline } from "../../scanners/lib/pipeline.js";
import type { RecoveryEngine } from "../../recovery/lib/engine.js";
import type { AEPTelemetryExporter } from "../../telemetry/lib/otel-exporter.js";
import type { Violation } from "../../recovery/lib/types.js";
import type { Finding } from "../../scanners/lib/types.js";
import type { Session } from "../../session/lib/session.js";
import type { SessionManager } from "../../session/lib/session-manager.js";
import {
  AEPStreamValidator,
  type AEPRegistry,
  type AEPScene,
} from "../../streaming/lib/validator.js";
import {
  EconomicsGatewayHooks,
  type EconomicsGatewayDeps,
  type EconomicsPrecheckResult,
} from "../../economics/lib/gateway-integration.js";

const MAX_FORBIDDEN_PATTERN_LEN = 512;

/** Adds the governance context of the active policy to a system prompt. */
export interface GovernanceContextInjector {
  injectGovernanceContext(systemPrompt: string): string;
}

function collectHardFindings(
  scan: { findings?: Finding[]; hardFindings?: Finding[] } | null | undefined,
): Finding[] {
  if (scan?.hardFindings !== undefined) return scan.hardFindings;
  return (scan?.findings ?? []).filter((f) => f.severity === "hard");
}

function uniqueCategories(findings: Finding[]): string[] {
  const out: string[] = [];
  for (const f of findings) {
    if (f.category && !out.includes(f.category)) out.push(f.category);
  }
  return out;
}

function uniqueStrings(values: string[]): string[] {
  const out: string[] = [];
  for (const v of values) {
    if (v && !out.includes(v)) out.push(v);
  }
  return out;
}

export interface GatewayDependencies {
  policy: Policy;
  ledger?: EvidenceLedger;
  scanner?: ScannerPipeline;
  recovery?: RecoveryEngine;
  optimizer?: GovernanceContextInjector;
  telemetry?: AEPTelemetryExporter;
  registry?: ProviderRegistry;
  economics?: EconomicsGatewayDeps;
  /** Optional Covenant specification enforced pre-call and during streaming. */
  covenant?: CovenantSpec;
  /** Optional pre-built PolicyEvaluator for pre-call capability and gate checks. */
  policyEvaluator?: PolicyEvaluator;
  /** Optional approval callback invoked when policy.gates triggers a gate decision. */
  approvalGate?: GatewayApprovalGate;
  /** Optional collect-all Admit gate (Base Node validation dock + walls). */
  admitGate?: GatewayAdmitGate;
  /** Optional Session for KillSwitch and termination checks. */
  session?: Session;
  /** Optional SessionManager for session state lookup. */
  sessionManager?: SessionManager;
  /** Optional pre-built AEPStreamValidator; built automatically from policy/covenant/scanner when omitted. */
  streamValidator?: AEPStreamValidator;
  /** Optional AEP scene for protected-element streaming validation. */
  scene?: AEPScene;
  /** Optional AEP element registry for z-band and structural streaming validation. */
  elementRegistry?: AEPRegistry;
  /** When true, require explicit policy.capabilities even when policy.capabilities is empty. */
  requireCapabilities?: boolean;
}

export class GovernedModelGateway {
  private config: ModelConfig;
  private sessionId: string;
  private agentId: string;
  private channelId: string | undefined;
  private contractId: string | undefined;
  private policy: Policy;
  private ledger: EvidenceLedger | null;
  private scanner: ScannerPipeline | null;
  private recovery: RecoveryEngine | null;
  private optimizer: GovernanceContextInjector | null;
  private telemetry: AEPTelemetryExporter | null;
  private registry: ProviderRegistry;
  private adapter: ProviderAdapter;
  private policyGate: ModelPolicyGate;
  private admitGate: GatewayAdmitGate | null;
  private sessionGuard: ModelSessionGuard;
  private covenant: CovenantSpec | undefined;
  private streamValidator: AEPStreamValidator | null;
  private scene: AEPScene | undefined;
  private elementRegistry: AEPRegistry | undefined;

  private scanOutput: boolean;
  private scanInput: boolean;
  private optimisePrompts: boolean;
  private costTracking: boolean;
  private holdbackChars: number;
  private abortOnStreamViolation: boolean;
  private candidateConfigs: ModelConfig[];
  private balanceEndpointType: string | undefined;
  private parallelConfig: ParallelDispatchConfig | undefined;
  private externalSignal: AbortSignal | undefined;
  private economics: EconomicsGatewayHooks | null;

  constructor(options: ModelGatewayOptions, deps: GatewayDependencies) {
    this.config = options.config;
    this.sessionId = options.sessionId;
    this.agentId = options.agentId ?? "model-gateway";
    this.channelId = options.channelId;
    this.contractId = options.contractId;
    this.policy = deps.policy;
    this.ledger = deps.ledger ?? null;
    this.scanner = deps.scanner ?? null;
    this.recovery = deps.recovery ?? null;
    this.optimizer = deps.optimizer ?? null;
    this.telemetry = deps.telemetry ?? null;
    this.registry = deps.registry ?? new ProviderRegistry();
    this.adapter = this.registry.resolve(this.config);
    this.admitGate = deps.admitGate ?? null;
    this.covenant = deps.covenant;
    this.scene = deps.scene;
    this.elementRegistry = deps.elementRegistry;

    this.policyGate = new ModelPolicyGate({
      policy: deps.policy,
      ...(deps.covenant !== undefined ? { covenant: deps.covenant } : {}),
      ...(deps.policyEvaluator !== undefined ? { evaluator: deps.policyEvaluator } : {}),
      ...(deps.session !== undefined ? { session: deps.session } : {}),
      ...(deps.approvalGate !== undefined ? { approvalGate: deps.approvalGate } : {}),
      ...(deps.requireCapabilities !== undefined
        ? { requireCapabilities: deps.requireCapabilities }
        : {}),
    });

    this.sessionGuard = new ModelSessionGuard({
      ...(deps.session !== undefined ? { session: deps.session } : {}),
      ...(deps.sessionManager !== undefined ? { sessionManager: deps.sessionManager } : {}),
      sessionId: options.sessionId,
    });

    // Policy dominates when an active policy.model_gateway mandates scanning.
    const policyGw = deps.policy.model_gateway;
    const policyEnforcesScan = policyGw?.enabled === true;
    this.scanOutput =
      policyEnforcesScan && policyGw?.scan_output === true
        ? true
        : (options.scanOutput ?? policyGw?.scan_output ?? true);
    this.scanInput =
      policyEnforcesScan && policyGw?.scan_input === true
        ? true
        : (options.scanInput ?? policyGw?.scan_input ?? true);
    this.optimisePrompts =
      options.optimisePrompts ?? policyGw?.optimise_prompts ?? true;
    this.costTracking =
      options.costTracking ?? policyGw?.cost_tracking ?? true;

    this.holdbackChars = Math.max(0, Math.floor(options.holdbackChars ?? 0));
    const policyAbort = deps.policy.streaming?.abort_on_violation;
    this.abortOnStreamViolation =
      policyAbort === true ? true : (options.abortOnStreamViolation ?? policyAbort ?? true);

    this.candidateConfigs = options.candidateConfigs ?? [];
    this.balanceEndpointType = options.balanceEndpointType;
    this.parallelConfig = options.parallel;
    this.externalSignal = options.signal;
    this.economics = deps.economics ? new EconomicsGatewayHooks(deps.economics) : null;
    this.streamValidator = deps.streamValidator ?? null;
  }

  /**
   * Execute a governed model call through the full AEP evaluation chain.
   */
  async call(request: ModelRequest): Promise<GovernedModelResponse> {
    const start = Date.now();
    let trustDelta = 0;
    let recoveryAttempted = false;
    let recoverySucceeded = false;
    let promptOptimised = false;
    let economicsPrecheck: EconomicsPrecheckResult | undefined;
    let economicsRecorded = false;
    let paidProviderResponse: ModelResponse | null = null;
    let activeConfig: ModelConfig = this.config;
    const attemptedProviders: ModelProvider[] = [];
    let fallbackUsed = false;
    let admitAllowed: boolean | undefined;

    // Step 0: Session / KillSwitch and AbortSignal guard
    this.sessionGuard.assertActive();
    if (this.externalSignal?.aborted) {
      throw new Error("GovernedModelGateway: request aborted before dispatch");
    }

    // Step 1: Validate request structure strictly with ModelRequestSchema
    const validatedRequest = ModelRequestSchema.parse(request);
    const messages = [...validatedRequest.messages];
    const requestedModel = validatedRequest.model ?? this.config.model;

    // Step 2: Scanner DENY-on-miss check (before reserving budget when misconfigured)
    if (this.scanInput && !this.scanner) {
      throw new Error(
        "GovernedModelGateway: scanInput enabled but scanner dependency is missing (DENY on miss)",
      );
    }
    if (this.scanOutput && !this.scanner) {
      throw new Error(
        "GovernedModelGateway: scanOutput enabled but scanner dependency is missing (DENY on miss)",
      );
    }

    // Step 3: Pre-call PolicyEvaluator, Covenant, model allowlist, gate and Base Node Admit checks
    const preEstimate = this.economics?.estimateRequestCost(validatedRequest, this.config);
    const estimatedCostUsd = preEstimate
      ? (preEstimate.estimated_prompt_micro_usd +
          (preEstimate.estimated_completion_micro_usd ?? 0)) /
        1_000_000
      : undefined;

    const policyVerdict = await this.policyGate.evaluatePreCall({
      sessionId: this.sessionId,
      agentId: this.agentId,
      provider: this.config.provider,
      model: requestedModel,
      request: validatedRequest,
      ...(estimatedCostUsd !== undefined ? { estimatedCostUsd } : {}),
    });
    trustDelta += policyVerdict.trustDelta;

    if (policyVerdict.decision === "deny") {
      this.logToLedger("model:call", {
        sessionId: this.sessionId,
        provider: this.config.provider,
        model: requestedModel,
        decision: "deny",
        reason: "policy_pre_call_deny",
        findings: policyVerdict.closedWalls.map((w) => w.id),
        reasons: policyVerdict.reasons,
      });
      this.emitTelemetry("model:call", {
        provider: this.config.provider,
        model: requestedModel,
        decision: "deny",
        latencyMs: Date.now() - start,
      });
      throw new Error(
        `Model call denied by policy: ${policyVerdict.reasons.join("; ")}`,
      );
    }

    if (this.admitGate) {
      const admitResult = await this.admitGate({
        sessionId: this.sessionId,
        agentId: this.agentId,
        provider: this.config.provider,
        model: requestedModel,
        request: validatedRequest,
        ...(estimatedCostUsd !== undefined ? { estimatedCostUsd } : {}),
      });
      admitAllowed = admitResult.allow;
      if (!admitResult.allow) {
        const wallSummary = admitResult.closed
          .map((w) => `${w.id}: ${w.reason}`)
          .join("; ");
        this.logToLedger("model:call", {
          sessionId: this.sessionId,
          provider: this.config.provider,
          model: requestedModel,
          decision: "deny",
          reason: "admit_gate_deny",
          closedWalls: admitResult.closed,
        });
        this.emitTelemetry("model:call", {
          provider: this.config.provider,
          model: requestedModel,
          decision: "deny",
          latencyMs: Date.now() - start,
        });
        throw new Error(`Model call denied by Admit gate: ${wallSummary}`);
      }
    }

    // Step 4: Economics pre-dispatch (reserve budget & concurrency permit)
    const hasFallbackCandidates =
      this.candidateConfigs.length > 0 ||
      Boolean(this.economics?.getModelMapper()) ||
      Boolean(this.parallelConfig);

    if (this.economics) {
      economicsPrecheck = await this.economics.preDispatch(validatedRequest, this.config, {
        skipHealthCheck: hasFallbackCandidates,
      });
    }

    const releaseEconomicsOnTransportError = (err: unknown, cfg: ModelConfig = activeConfig) => {
      if (!economicsRecorded && this.economics) {
        this.economics.recordFailure(cfg, err, economicsPrecheck);
        economicsRecorded = true;
      }
    };

    const releaseEconomicsOnPreCallDeny = () => {
      if (!economicsRecorded && this.economics) {
        this.economics.releasePreCallDeny(economicsPrecheck);
        economicsRecorded = true;
      }
    };

    try {
      // Step 5: Scan input messages and enforce normalized policy forbidden patterns
      const inputContent = messages.map((m) => m.content).join("\n");
      const inputPolicy = this.evaluatePolicyForbidden(inputContent);
      if (inputPolicy.hard.length > 0) {
        const err = new Error(
          `Input blocked by policy forbidden pattern: ${inputPolicy.hard.join(", ")}`,
        );
        releaseEconomicsOnPreCallDeny();
        this.logToLedger("model:call", {
          sessionId: this.sessionId,
          provider: this.config.provider,
          model: requestedModel,
          decision: "deny",
          reason: "policy_forbidden_input",
          findings: inputPolicy.hard.map((r) => `policy:forbidden:${r}`),
        });
        this.emitTelemetry("model:call", {
          provider: this.config.provider,
          model: requestedModel,
          decision: "deny",
          latencyMs: Date.now() - start,
        });
        throw err;
      }
      if (inputPolicy.soft.length > 0) {
        trustDelta -= inputPolicy.soft.length * 5;
      }

      if (this.scanInput && this.scanner) {
        const inputScan = this.scanner.scan(inputContent);
        if (!inputScan.passed) {
          const hardFindings = collectHardFindings(inputScan);
          if (hardFindings.length > 0) {
            const err = new Error(
              `Input blocked by scanner: ${hardFindings.map((f) => f.category).join(", ")}`,
            );
            releaseEconomicsOnPreCallDeny();
            this.logToLedger("model:call", {
              sessionId: this.sessionId,
              provider: this.config.provider,
              model: requestedModel,
              decision: "deny",
              reason: "input_scan_hard_violation",
              findings: hardFindings.map((f) => `${f.scanner}:${f.category}`),
            });
            this.emitTelemetry("model:call", {
              provider: this.config.provider,
              model: requestedModel,
              decision: "deny",
              latencyMs: Date.now() - start,
            });
            throw err;
          }
          trustDelta -= inputScan.findings.length * 5;
        }
      }

      // Step 6: Optimise prompts
      if (this.optimisePrompts && this.optimizer) {
        const systemIdx = messages.findIndex((m) => m.role === "system");
        const systemMessage = messages[systemIdx];
        if (systemMessage !== undefined) {
          messages[systemIdx] = {
            ...systemMessage,
            content: this.optimizer.injectGovernanceContext(systemMessage.content),
          };
          promptOptimised = true;
        } else {
          messages.unshift({
            role: "system",
            content: this.optimizer.injectGovernanceContext(""),
          });
          promptOptimised = true;
        }
      }

      const enrichedRequest: ModelRequest = {
        ...validatedRequest,
        messages,
      };

      // Step 7: Dispatch to provider (parallel or single / healthy multi-provider fallback)
      let response: ModelResponse;
      try {
        if (this.parallelConfig && this.parallelConfig.candidates.length > 0) {
          const parallelRes = await dispatchParallel({
            parallel: this.parallelConfig,
            request: enrichedRequest,
            registry: this.registry,
            buildCallOptions: (cfg, sig) => this.buildProviderCallOptions(cfg, sig),
            economics: this.economics,
            ...(this.externalSignal !== undefined ? { externalSignal: this.externalSignal } : {}),
          });
          response = parallelRes.response;
          activeConfig = parallelRes.selectedConfig;
          attemptedProviders.push(...parallelRes.attemptedProviders);
          fallbackUsed = activeConfig.provider !== this.config.provider;
        } else {
          const candidates = resolveCandidateConfigs({
            primary: this.config,
            request: enrichedRequest,
            candidateConfigs: this.candidateConfigs,
            ...(this.balanceEndpointType !== undefined
              ? { balanceEndpointType: this.balanceEndpointType }
              : {}),
            economics: this.economics,
          });

          if (candidates.length === 0) {
            throw new Error(
              `No healthy provider available for ${this.config.provider}/${requestedModel} (economics fallback)`,
            );
          }

          let lastErr: unknown;
          let dispatched: ModelResponse | null = null;
          for (let idx = 0; idx < candidates.length; idx++) {
            const candidate = candidates[idx]!;
            this.sessionGuard.assertActive();
            attemptedProviders.push(candidate.provider);
            const adapter =
              candidate.provider === this.config.provider
                ? this.adapter
                : this.registry.resolve(candidate);
            const candidateReq: ModelRequest =
              candidate.model !== enrichedRequest.model && candidate.provider !== this.config.provider
                ? { ...enrichedRequest, model: candidate.model }
                : enrichedRequest;

            try {
              dispatched = await adapter.complete(
                candidateReq,
                candidate,
                this.buildProviderCallOptions(candidate, this.externalSignal),
              );
              activeConfig = candidate;
              fallbackUsed = idx > 0 || candidate.provider !== this.config.provider;
              break;
            } catch (err) {
              lastErr = err;
              const hasMore = idx + 1 < candidates.length;
              if (hasMore && isRetryableProviderError(err)) {
                this.economics?.recordProviderErrorOnly(candidate, err);
                continue;
              }
              throw err;
            }
          }

          if (!dispatched) {
            throw lastErr instanceof Error ? lastErr : new Error("Provider dispatch failed");
          }
          response = dispatched;
        }
      } catch (err) {
        releaseEconomicsOnTransportError(err, activeConfig);
        this.logToLedger("model:call", {
          sessionId: this.sessionId,
          provider: activeConfig.provider,
          model: requestedModel,
          decision: "error",
          error: err instanceof Error ? err.message : String(err),
          attemptedProviders,
        });
        this.emitTelemetry("model:call", {
          provider: activeConfig.provider,
          model: requestedModel,
          decision: "error",
          latencyMs: Date.now() - start,
        });
        throw err;
      }

      // Track the paid response so any post-dispatch exception settles real spend instead of refunding.
      paidProviderResponse = response;

      // Step 8: Enforce normalized policy forbidden patterns and scan output
      let scanFindings: string[] = [];
      const outputPolicy = this.evaluatePolicyForbidden(response.content);
      if (outputPolicy.hard.length > 0) {
        const policyFindings = outputPolicy.hard.map((r) => `policy:forbidden:${r}`);
        trustDelta -= outputPolicy.hard.length * 50;
        const cost = this.computeCost(response, activeConfig);
        // Provider generated real tokens: charge actual spend without falsely marking provider unhealthy.
        if (!economicsRecorded && this.economics) {
          this.economics.recordGovernedBlock(response, activeConfig, economicsPrecheck);
          economicsRecorded = true;
        }
        this.logToLedger("model:call", {
          sessionId: this.sessionId,
          provider: activeConfig.provider,
          model: response.model,
          decision: "deny",
          reason: "policy_forbidden_output",
          findings: policyFindings,
          usage: response.usage,
          cost,
          latencyMs: response.latencyMs,
        });
        this.emitTelemetry(
          "model:call",
          {
            provider: activeConfig.provider,
            model: response.model,
            decision: "deny",
            latencyMs: response.latencyMs,
          },
          response.usage,
          cost,
        );
        throw new Error(
          `Output blocked by policy forbidden pattern: ${outputPolicy.hard.join(", ")}`,
        );
      }

      if (outputPolicy.soft.length > 0) {
        scanFindings.push(...outputPolicy.soft.map((r) => `policy:forbidden:${r}`));
      }

      let softScannerFindings: Finding[] = [];
      if (this.scanOutput && this.scanner) {
        const outputScan = this.scanner.scan(response.content);
        if (!outputScan.passed) {
          scanFindings.push(...outputScan.findings.map((f) => `${f.scanner}:${f.category}`));

          const hardFindings = collectHardFindings(outputScan);
          if (hardFindings.length > 0) {
            trustDelta -= hardFindings.length * 50;
            const cost = this.computeCost(response, activeConfig);
            if (!economicsRecorded && this.economics) {
              this.economics.recordGovernedBlock(response, activeConfig, economicsPrecheck);
              economicsRecorded = true;
            }
            this.logToLedger("model:call", {
              sessionId: this.sessionId,
              provider: activeConfig.provider,
              model: response.model,
              decision: "deny",
              reason: "output_scan_hard_violation",
              findings: scanFindings,
              usage: response.usage,
              cost,
              latencyMs: response.latencyMs,
            });
            this.emitTelemetry(
              "model:call",
              {
                provider: activeConfig.provider,
                model: response.model,
                decision: "deny",
                latencyMs: response.latencyMs,
              },
              response.usage,
              cost,
            );
            throw new Error(
              `Output blocked by scanner: ${hardFindings.map((f) => f.category).join(", ")}`,
            );
          }
          softScannerFindings = outputScan.findings;
        }
      }

      // Step 9: Governed budgeted recovery on soft scanner or soft policy violations
      if (scanFindings.length > 0 && this.recovery) {
        const recoveryCfg = this.recovery.getConfig();
        const policyMaxRetries = this.policy.model_gateway?.max_retries;
        const maxAttempts =
          policyMaxRetries !== undefined
            ? Math.min(recoveryCfg.maxAttempts, policyMaxRetries)
            : recoveryCfg.maxAttempts;

        if (recoveryCfg.enabled && maxAttempts > 0) {
          recoveryAttempted = true;
          let currentViolation: Violation =
            softScannerFindings.length > 0
              ? this.findingsToViolation(softScannerFindings)
              : {
                  rule: outputPolicy.soft.join(", ") || "policy:forbidden",
                  severity: "soft",
                  source: "policy",
                  details: outputPolicy.soft.map((r) => `policy:forbidden: ${r}`).join("; "),
                };

          let previousOutput = response.content;
          const activeAdapter =
            activeConfig.provider === this.config.provider
              ? this.adapter
              : this.registry.resolve(activeConfig);

          const retryReservations: EconomicsPrecheckResult[] = [];
          const releaseAllRetryReservations = () => {
            while (retryReservations.length > 0) {
              this.economics?.releaseAdditionalReservation(retryReservations.pop());
            }
          };

          for (let attempt = 1; attempt <= maxAttempts; attempt++) {
            this.sessionGuard.assertActive();
            const correctionPrompt = this.recovery.buildCorrectionPrompt(currentViolation);
            const recoveryRequest: ModelRequest = {
              ...enrichedRequest,
              messages: [
                ...enrichedRequest.messages,
                { role: "assistant", content: previousOutput },
                { role: "user", content: correctionPrompt },
              ],
            };

            let retryReservation: EconomicsPrecheckResult | undefined;
            if (this.economics) {
              try {
                retryReservation = this.economics.reserveAdditionalCall(
                  recoveryRequest,
                  activeConfig,
                );
                retryReservations.push(retryReservation);
              } catch {
                // Budget exhausted for recovery retry: stop retrying and soft-deny.
                break;
              }
            }

            let recoveredResponse: ModelResponse | null = null;
            try {
              recoveredResponse = await activeAdapter.complete(
                recoveryRequest,
                activeConfig,
                this.buildProviderCallOptions(activeConfig, this.externalSignal),
              );
            } catch {
              const popped = retryReservations.pop();
              this.economics?.releaseAdditionalReservation(popped);
              break;
            }

            const combinedUsage: TokenUsage = {
              inputTokens: response.usage.inputTokens + recoveredResponse.usage.inputTokens,
              outputTokens: response.usage.outputTokens + recoveredResponse.usage.outputTokens,
              totalTokens: response.usage.totalTokens + recoveredResponse.usage.totalTokens,
            };
            const combinedLatency =
              (response.latencyMs ?? 0) + (recoveredResponse.latencyMs ?? 0);
            response = {
              ...response,
              usage: combinedUsage,
              latencyMs: combinedLatency,
            };
            paidProviderResponse = response;
            previousOutput = recoveredResponse.content;

            const recPolicy = this.evaluatePolicyForbidden(recoveredResponse.content);
            if (recPolicy.hard.length > 0) {
              const policyFindings = recPolicy.hard.map((r) => `policy:forbidden:${r}`);
              trustDelta -= recPolicy.hard.length * 50;
              const cost = this.computeCost(response, activeConfig);
              if (!economicsRecorded && this.economics) {
                releaseAllRetryReservations();
                this.economics.recordGovernedBlock(response, activeConfig, economicsPrecheck);
                economicsRecorded = true;
              }
              this.logToLedger("model:call", {
                sessionId: this.sessionId,
                provider: activeConfig.provider,
                model: recoveredResponse.model,
                decision: "deny",
                reason: "recovery_policy_forbidden_output",
                findings: policyFindings,
                usage: combinedUsage,
                cost,
                latencyMs: combinedLatency,
              });
              throw new Error(
                `Recovered output blocked by policy forbidden pattern: ${recPolicy.hard.join(", ")}`,
              );
            }

            let closingPassed = recPolicy.soft.length === 0;
            let nextFindings: Finding[] = [];

            if (this.scanOutput && this.scanner) {
              const closingScan = this.scanner.scan(recoveredResponse.content);
              const closingHard = collectHardFindings(closingScan);
              if (closingHard.length > 0) {
                const hardList = closingHard.map((f) => `${f.scanner}:${f.category}`);
                trustDelta -= closingHard.length * 50;
                const cost = this.computeCost(response, activeConfig);
                if (!economicsRecorded && this.economics) {
                  releaseAllRetryReservations();
                  this.economics.recordGovernedBlock(response, activeConfig, economicsPrecheck);
                  economicsRecorded = true;
                }
                this.logToLedger("model:call", {
                  sessionId: this.sessionId,
                  provider: activeConfig.provider,
                  model: recoveredResponse.model,
                  decision: "deny",
                  reason: "recovery_output_scan_hard_violation",
                  findings: hardList,
                  usage: combinedUsage,
                  cost,
                  latencyMs: combinedLatency,
                });
                throw new Error(
                  `Recovered output blocked by scanner: ${closingHard.map((f) => f.category).join(", ")}`,
                );
              }
              if (!closingScan.passed) {
                closingPassed = false;
                nextFindings = closingScan.findings;
              }
            }

            if (closingPassed) {
              response = {
                ...recoveredResponse,
                usage: combinedUsage,
                latencyMs: combinedLatency,
              };
              recoverySucceeded = true;
              trustDelta += 10;
              scanFindings = [];
              break;
            }

            currentViolation =
              nextFindings.length > 0
                ? this.findingsToViolation(nextFindings)
                : {
                    rule: recPolicy.soft.join(", ") || "policy:forbidden",
                    severity: "soft",
                    source: "policy",
                    details: recPolicy.soft.map((r) => `policy:forbidden: ${r}`).join("; "),
                  };
          }

          releaseAllRetryReservations();
          if (!recoverySucceeded && trustDelta >= 0) {
            const penaltyCount = Math.max(1, softScannerFindings.length || outputPolicy.soft.length);
            trustDelta -= penaltyCount * 10;
          }
        }
      }

      // Step 10: Compute cost and settle economics
      const cost = this.computeCost(response, activeConfig);
      if (this.economics && !economicsRecorded) {
        this.economics.recordSuccess(response, activeConfig, economicsPrecheck);
        economicsRecorded = true;
      }

      // Step 11: Record to ledger
      const softDenied = scanFindings.length > 0 && !recoverySucceeded;
      this.logToLedger("model:call", {
        sessionId: this.sessionId,
        provider: activeConfig.provider,
        model: response.model,
        decision: softDenied ? "deny" : "allow",
        usage: response.usage,
        cost,
        latencyMs: response.latencyMs,
        scanPassed: scanFindings.length === 0,
        scanFindings,
        recoveryAttempted,
        recoverySucceeded,
        promptOptimised,
        finishReason: response.finishReason,
        ...(fallbackUsed ? { fallbackUsed, attemptedProviders } : {}),
        ...(this.parallelConfig ? { parallelMode: this.parallelConfig.mode } : {}),
        economicsPrecheck: economicsPrecheck
          ? {
              budgetWarning: economicsPrecheck.budgetWarning ?? false,
              estimatedMicroUsd: economicsPrecheck.estimate
                ? economicsPrecheck.estimate.estimated_prompt_micro_usd +
                  (economicsPrecheck.estimate.estimated_completion_micro_usd ?? 0)
                : undefined,
            }
          : undefined,
      });

      // Step 12: OTEL telemetry
      this.emitTelemetry(
        "model:call",
        {
          provider: activeConfig.provider,
          model: response.model,
          decision: softDenied ? "deny" : "allow",
          latencyMs: response.latencyMs,
        },
        response.usage,
        cost,
      );

      trustDelta += 5;

      const extraGovernance: Partial<GovernedModelResponse["governance"]> = {
        ...(admitAllowed !== undefined ? { admitAllowed } : {}),
        ...(fallbackUsed ? { fallbackUsed, attemptedProviders } : {}),
        ...(this.parallelConfig ? { parallelMode: this.parallelConfig.mode } : {}),
      };

      // Step 13: Return governed response (soft deny redacts content)
      if (softDenied) {
        return {
          content: "",
          model: response.model,
          provider: activeConfig.provider,
          usage: response.usage,
          cost,
          governance: {
            sessionId: this.sessionId,
            scanPassed: false,
            scanFindings,
            recoveryAttempted,
            recoverySucceeded,
            trustDelta,
            promptOptimised,
            aborted: true,
            softDenied: true,
            ...extraGovernance,
          },
          finishReason: "content_filter",
          latencyMs: response.latencyMs ?? Date.now() - start,
        };
      }

      return {
        content: response.content,
        model: response.model,
        provider: activeConfig.provider,
        usage: response.usage,
        cost,
        governance: {
          sessionId: this.sessionId,
          scanPassed: scanFindings.length === 0,
          scanFindings,
          recoveryAttempted,
          recoverySucceeded,
          trustDelta,
          promptOptimised,
          ...extraGovernance,
        },
        finishReason: response.finishReason,
        latencyMs: response.latencyMs ?? Date.now() - start,
      };
    } catch (err) {
      if (!economicsRecorded && this.economics && paidProviderResponse) {
        this.economics.recordGovernedBlock(paidProviderResponse, activeConfig, economicsPrecheck);
        economicsRecorded = true;
      } else {
        releaseEconomicsOnTransportError(err, activeConfig);
      }
      throw err;
    }
  }

  /**
   * Stream a governed model call. Wires AEPStreamValidator (collect-all across all six
   * stream walls), sliding holdback buffer, upstream AbortController cancellation,
   * redacted SHA-256 abort ledger entries, real stream usage settlement and OTEL telemetry.
   */
  async *stream(request: ModelRequest): AsyncGenerator<GovernedChunk, void, unknown> {
    const start = Date.now();
    let economicsRecorded = false;
    let economicsPrecheck: EconomicsPrecheckResult | undefined;
    let activeConfig: ModelConfig = this.config;
    let streamUsage: TokenUsage | undefined;
    let providerReached = false;

    const releaseEconomicsOnTransportError = (err: unknown) => {
      if (!economicsRecorded && this.economics) {
        this.economics.recordFailure(activeConfig, err, economicsPrecheck);
        economicsRecorded = true;
      }
    };

    const releaseEconomicsOnPreCallDeny = () => {
      if (!economicsRecorded && this.economics) {
        this.economics.releasePreCallDeny(economicsPrecheck);
        economicsRecorded = true;
      }
    };

    // Step 0: Session / KillSwitch and AbortSignal guard
    const sessionCheck = this.sessionGuard.check();
    if (!sessionCheck.active) {
      const reason = sessionCheck.reason ?? "Session inactive";
      this.logToLedger("model:call", {
        sessionId: this.sessionId,
        provider: this.config.provider,
        model: request.model ?? this.config.model,
        decision: "deny",
        reason: "session_inactive",
        streaming: true,
      });
      this.emitTelemetry("model:call", {
        provider: this.config.provider,
        model: request.model ?? this.config.model,
        decision: "deny",
        streaming: true,
        latencyMs: Date.now() - start,
      });
      yield {
        content: "",
        done: true,
        accumulated: "",
        index: 0,
        governance: { aborted: true, reason },
      };
      return;
    }

    // Step 1: Validate request structure strictly with ModelRequestSchema
    const validatedRequest = ModelRequestSchema.parse(request);
    const requestedModel = validatedRequest.model ?? this.config.model;

    // Step 2: Scanner DENY-on-miss check
    if (this.scanInput && !this.scanner) {
      throw new Error(
        "GovernedModelGateway.stream: scanInput enabled but scanner dependency is missing (DENY on miss)",
      );
    }
    if (this.scanOutput && !this.scanner) {
      throw new Error(
        "GovernedModelGateway.stream: scanOutput enabled but scanner dependency is missing (DENY on miss)",
      );
    }

    // Step 3: Pre-call PolicyEvaluator, Covenant, model allowlist, gates and Admit gate
    const preEstimate = this.economics?.estimateRequestCost(validatedRequest, this.config);
    const estimatedCostUsd = preEstimate
      ? (preEstimate.estimated_prompt_micro_usd +
          (preEstimate.estimated_completion_micro_usd ?? 0)) /
        1_000_000
      : undefined;

    const policyVerdict = await this.policyGate.evaluatePreCall({
      sessionId: this.sessionId,
      agentId: this.agentId,
      provider: this.config.provider,
      model: requestedModel,
      request: validatedRequest,
      ...(estimatedCostUsd !== undefined ? { estimatedCostUsd } : {}),
    });

    if (policyVerdict.decision === "deny") {
      const reason = `Stream denied by policy: ${policyVerdict.reasons.join("; ")}`;
      this.logToLedger("model:call", {
        sessionId: this.sessionId,
        provider: this.config.provider,
        model: requestedModel,
        decision: "deny",
        reason: "policy_pre_call_deny",
        findings: policyVerdict.closedWalls.map((w) => w.id),
        streaming: true,
      });
      this.emitTelemetry("model:call", {
        provider: this.config.provider,
        model: requestedModel,
        decision: "deny",
        streaming: true,
        latencyMs: Date.now() - start,
      });
      yield {
        content: "",
        done: true,
        accumulated: "",
        index: 0,
        governance: {
          aborted: true,
          reason,
          findings: policyVerdict.closedWalls.map((w) => w.id),
        },
      };
      return;
    }

    if (this.admitGate) {
      const admitResult = await this.admitGate({
        sessionId: this.sessionId,
        agentId: this.agentId,
        provider: this.config.provider,
        model: requestedModel,
        request: validatedRequest,
        ...(estimatedCostUsd !== undefined ? { estimatedCostUsd } : {}),
      });
      if (!admitResult.allow) {
        const reason = `Stream denied by Admit gate: ${admitResult.closed
          .map((w) => `${w.id}: ${w.reason}`)
          .join("; ")}`;
        this.logToLedger("model:call", {
          sessionId: this.sessionId,
          provider: this.config.provider,
          model: requestedModel,
          decision: "deny",
          reason: "admit_gate_deny",
          closedWalls: admitResult.closed,
          streaming: true,
        });
        this.emitTelemetry("model:call", {
          provider: this.config.provider,
          model: requestedModel,
          decision: "deny",
          streaming: true,
          latencyMs: Date.now() - start,
        });
        yield {
          content: "",
          done: true,
          accumulated: "",
          index: 0,
          governance: {
            aborted: true,
            reason,
            findings: admitResult.closed.map((w) => w.id),
          },
        };
        return;
      }
    }

    // Step 4: Economics pre-dispatch
    if (this.economics) {
      try {
        economicsPrecheck = await this.economics.preDispatch(validatedRequest, this.config);
      } catch (err) {
        economicsRecorded = true;
        const reason = err instanceof Error ? err.message : String(err);
        this.logToLedger("model:call", {
          sessionId: this.sessionId,
          provider: this.config.provider,
          model: requestedModel,
          decision: "deny",
          reason: "economics_pre_dispatch_deny",
          error: reason,
          streaming: true,
        });
        this.emitTelemetry("model:call", {
          provider: this.config.provider,
          model: requestedModel,
          decision: "deny",
          streaming: true,
          latencyMs: Date.now() - start,
        });
        yield {
          content: "",
          done: true,
          accumulated: "",
          index: 0,
          governance: { aborted: true, reason },
        };
        return;
      }
    }

    try {
      const messages = [...validatedRequest.messages];
      const streamInputContent = messages.map((m) => m.content).join("\n");

      const streamInputPolicy = this.evaluatePolicyForbidden(streamInputContent);
      if (streamInputPolicy.hard.length > 0) {
        releaseEconomicsOnPreCallDeny();
        const findings = streamInputPolicy.hard.map((r) => `policy:forbidden:${r}`);
        this.logToLedger("model:call", {
          sessionId: this.sessionId,
          provider: this.config.provider,
          model: requestedModel,
          decision: "deny",
          reason: "policy_forbidden_input",
          findings,
          streaming: true,
        });
        this.emitTelemetry("model:call", {
          provider: this.config.provider,
          model: requestedModel,
          decision: "deny",
          streaming: true,
          latencyMs: Date.now() - start,
        });
        yield {
          content: "",
          done: true,
          accumulated: "",
          index: 0,
          governance: {
            aborted: true,
            reason: `Input blocked by policy: ${streamInputPolicy.hard.join(", ")}`,
            findings,
          },
        };
        return;
      }

      if (this.scanInput && this.scanner) {
        const inputScan = this.scanner.scan(streamInputContent);
        if (!inputScan.passed) {
          const hardFindings = collectHardFindings(inputScan);
          if (hardFindings.length > 0) {
            releaseEconomicsOnPreCallDeny();
            const findings = hardFindings.map((f) => `${f.scanner}:${f.category}`);
            this.logToLedger("model:call", {
              sessionId: this.sessionId,
              provider: this.config.provider,
              model: requestedModel,
              decision: "deny",
              reason: "input_scan_hard_violation",
              findings,
              streaming: true,
            });
            this.emitTelemetry("model:call", {
              provider: this.config.provider,
              model: requestedModel,
              decision: "deny",
              streaming: true,
              latencyMs: Date.now() - start,
            });
            yield {
              content: "",
              done: true,
              accumulated: "",
              index: 0,
              governance: {
                aborted: true,
                reason: `Input blocked: ${uniqueCategories(hardFindings).join(", ")}`,
                findings,
              },
            };
            return;
          }
        }
      }

      if (this.optimisePrompts && this.optimizer) {
        const systemIdx = messages.findIndex((m) => m.role === "system");
        const systemMessage = messages[systemIdx];
        if (systemMessage !== undefined) {
          messages[systemIdx] = {
            ...systemMessage,
            content: this.optimizer.injectGovernanceContext(systemMessage.content),
          };
        } else {
          messages.unshift({
            role: "system",
            content: this.optimizer.injectGovernanceContext(""),
          });
        }
      }

      const enrichedRequest: ModelRequest = { ...validatedRequest, messages };

      // Build or reset the wired AEPStreamValidator (collect-all across all 6 walls).
      const validator =
        this.streamValidator ??
        new AEPStreamValidator({
          policy: this.policy,
          ...(this.covenant !== undefined ? { covenant: this.covenant } : {}),
          ...(this.scene !== undefined ? { scene: this.scene } : {}),
          ...(this.elementRegistry !== undefined ? { registry: this.elementRegistry } : {}),
          ...(this.scanOutput && this.scanner ? { scannerPipeline: this.scanner } : {}),
          abortOnViolation: this.abortOnStreamViolation,
          invalidRegexDeny: true,
        });
      validator.reset();

      const streamAbortCtrl = new AbortController();
      const onExternalAbort = () => {
        if (!streamAbortCtrl.signal.aborted) {
          streamAbortCtrl.abort(new Error("External stream abort"));
        }
      };
      if (this.externalSignal) {
        if (this.externalSignal.aborted) onExternalAbort();
        else this.externalSignal.addEventListener("abort", onExternalAbort, { once: true });
      }

      let accumulated = "";
      let releasedAccumulated = "";
      let holdbackBuffer = "";
      let index = 0;
      let aborted = false;

      const candidates = resolveCandidateConfigs({
        primary: this.config,
        request: enrichedRequest,
        candidateConfigs: this.candidateConfigs,
        ...(this.balanceEndpointType !== undefined
          ? { balanceEndpointType: this.balanceEndpointType }
          : {}),
        economics: this.economics,
      });
      activeConfig = candidates[0] ?? this.config;
      const activeAdapter =
        activeConfig.provider === this.config.provider
          ? this.adapter
          : this.registry.resolve(activeConfig);

      try {
        providerReached = true;
        for await (const chunk of activeAdapter.stream(
          enrichedRequest,
          activeConfig,
          this.buildProviderCallOptions(activeConfig, streamAbortCtrl.signal),
        )) {
          // Enforce live KillSwitch mid-stream
          const midSession = this.sessionGuard.check();
          if (!midSession.active) {
            aborted = true;
            streamAbortCtrl.abort(new Error(midSession.reason ?? "Session terminated"));
            const sha = createHash("sha256").update(accumulated).digest("hex");
            this.logToLedger("stream:abort", {
              sessionId: this.sessionId,
              provider: activeConfig.provider,
              model: requestedModel,
              reason: "session_terminated_mid_stream",
              accumulated: "[REDACTED]",
              accumulatedLength: accumulated.length,
              accumulatedSha256: sha,
              chunksProcessed: index,
            });
            this.emitTelemetry("model:call", {
              provider: activeConfig.provider,
              model: requestedModel,
              decision: "deny",
              reason: "session_terminated_mid_stream",
              streaming: true,
              latencyMs: Date.now() - start,
            });
            yield {
              content: "",
              done: true,
              accumulated: "",
              index: index + 1,
              governance: {
                aborted: true,
                reason: midSession.reason ?? "Session terminated",
                accumulatedSha256: sha,
                accumulatedLength: accumulated.length,
              },
            };
            return;
          }

          if (chunk.usage) {
            streamUsage = chunk.usage;
          }

          accumulated += chunk.content;
          index++;

          // Collect-all validation via wired AEPStreamValidator BEFORE releasing bytes.
          const verdict = validator.onChunk(chunk.content, accumulated);
          if (!verdict.continue) {
            aborted = true;
            holdbackBuffer = "";
            if (!streamAbortCtrl.signal.aborted) {
              streamAbortCtrl.abort(new Error("Stream governance abort"));
            }

            const violations = verdict.violations ?? (verdict.violation ? [verdict.violation] : []);
            const findings: string[] = [];
            const scannerCategories: string[] = [];
            const policyLabels: string[] = [];

            for (const v of violations) {
              if (v.rule.startsWith("scanner:")) {
                const stripped = v.rule.slice("scanner:".length);
                findings.push(stripped);
                const colonIdx = stripped.indexOf(":");
                if (colonIdx >= 0) {
                  scannerCategories.push(stripped.slice(colonIdx + 1));
                }
              } else {
                findings.push(v.rule);
                if (v.rule.startsWith("policy:forbidden:")) {
                  policyLabels.push(v.reason || v.rule.slice("policy:forbidden:".length));
                }
              }
            }

            const uniqueFindings = uniqueStrings(findings);
            const reason =
              scannerCategories.length > 0 && policyLabels.length === 0
                ? `Stream aborted: ${uniqueStrings(scannerCategories).join(", ")}`
                : policyLabels.length > 0 && scannerCategories.length === 0
                  ? `Stream aborted by policy: ${uniqueStrings(policyLabels).join(", ")}`
                  : `Stream aborted: ${uniqueStrings([...scannerCategories, ...policyLabels, ...violations.map((v) => v.rule)]).join(", ")}`;

            const sha = createHash("sha256").update(accumulated).digest("hex");
            this.logToLedger("stream:abort", {
              sessionId: this.sessionId,
              provider: activeConfig.provider,
              model: requestedModel,
              reason: "hard_violation_mid_stream",
              findings: uniqueFindings,
              violations,
              accumulated: "[REDACTED]",
              accumulatedLength: accumulated.length,
              accumulatedSha256: sha,
              chunksProcessed: index,
            });
            this.emitTelemetry("model:call", {
              provider: activeConfig.provider,
              model: requestedModel,
              decision: "deny",
              reason: "hard_violation_mid_stream",
              streaming: true,
              latencyMs: Date.now() - start,
            });

            yield {
              content: "",
              done: true,
              accumulated: "",
              index,
              governance: {
                aborted: true,
                reason,
                findings: uniqueFindings,
                violations: violations.map((v) => ({ rule: v.rule, reason: v.reason })),
                accumulatedSha256: sha,
                accumulatedLength: accumulated.length,
              },
            };
            return;
          }

          // Sliding holdback window: withhold trailing characters until cleared so split
          // secret or PII prefixes never leak downstream before abort. Final flush waits
          // until closing output evaluation passes so refused content never reaches caller.
          if (this.holdbackChars > 0) {
            holdbackBuffer += chunk.content;
            if (chunk.done) {
              break;
            }
            if (holdbackBuffer.length > this.holdbackChars) {
              const safeLen = holdbackBuffer.length - this.holdbackChars;
              const emit = holdbackBuffer.slice(0, safeLen);
              holdbackBuffer = holdbackBuffer.slice(safeLen);
              releasedAccumulated += emit;
              yield {
                content: emit,
                done: false,
                accumulated: releasedAccumulated,
                index,
              };
            }
          } else {
            if (chunk.done && chunk.content.length > 0) {
              // Defer non-empty final done chunk bytes until closing evaluation passes.
              holdbackBuffer += chunk.content;
              break;
            }
            const streamCost =
              chunk.done && streamUsage
                ? this.computeCostFromUsage(streamUsage, requestedModel, activeConfig)
                : undefined;
            yield {
              content: chunk.content,
              done: chunk.done,
              accumulated,
              index,
              ...(chunk.done && streamUsage ? { usage: streamUsage } : {}),
              ...(streamCost ? { cost: streamCost } : {}),
            };
            if (chunk.done) break;
          }
        }
      } catch (err) {
        releaseEconomicsOnTransportError(err);
        const errMsg = err instanceof Error ? err.message : String(err);
        const sha = createHash("sha256").update(accumulated).digest("hex");
        this.logToLedger("model:call", {
          sessionId: this.sessionId,
          provider: activeConfig.provider,
          model: requestedModel,
          decision: "error",
          error: errMsg,
          streaming: true,
          chunksProcessed: index,
          accumulated: "[REDACTED]",
          accumulatedLength: accumulated.length,
          accumulatedSha256: sha,
        });
        this.emitTelemetry("model:call", {
          provider: activeConfig.provider,
          model: requestedModel,
          decision: "error",
          streaming: true,
          latencyMs: Date.now() - start,
        });
        yield {
          content: "",
          done: true,
          accumulated: this.holdbackChars > 0 ? releasedAccumulated : accumulated,
          index,
          governance: {
            aborted: true,
            reason: errMsg,
            accumulatedSha256: sha,
            accumulatedLength: accumulated.length,
          },
        };
        return;
      } finally {
        if (this.externalSignal) {
          this.externalSignal.removeEventListener("abort", onExternalAbort);
        }
      }

      // Closing output evaluation (soft and hard policy.forbidden + scanner pipeline)
      if (!aborted) {
        const closingPolicy = this.evaluatePolicyForbidden(accumulated);
        const closingScan =
          this.scanOutput && this.scanner ? this.scanner.scan(accumulated) : null;
        const hardScanner = closingScan ? collectHardFindings(closingScan) : [];
        const softScanner = closingScan
          ? closingScan.findings.filter((f) => f.severity === "soft")
          : [];

        const hasHard = closingPolicy.hard.length > 0 || hardScanner.length > 0;
        const hasSoft = closingPolicy.soft.length > 0 || softScanner.length > 0;

        if (hasHard || hasSoft) {
          const findingStrings = uniqueStrings([
            ...closingPolicy.hard.map((r) => `policy:forbidden:${r}`),
            ...hardScanner.map((f) => `${f.scanner}:${f.category}`),
            ...(hasHard
              ? []
              : [
                  ...closingPolicy.soft.map((r) => `policy:forbidden:${r}`),
                  ...softScanner.map((f) => `${f.scanner}:${f.category}`),
                ]),
          ]);
          const reasonLabels = uniqueStrings([
            ...(hasHard
              ? [...closingPolicy.hard, ...uniqueCategories(hardScanner)]
              : [...closingPolicy.soft, ...uniqueCategories(softScanner)]),
          ]);
          const sha = createHash("sha256").update(accumulated).digest("hex");
          const streamCost = streamUsage
            ? this.computeCostFromUsage(streamUsage, requestedModel, activeConfig)
            : undefined;

          yield {
            content: "",
            done: true,
            accumulated: "",
            index: index + 1,
            ...(streamUsage ? { usage: streamUsage } : {}),
            ...(streamCost ? { cost: streamCost } : {}),
            governance: {
              aborted: true,
              softDenied: hasSoft && !hasHard,
              reason: `Post-stream scan failed: ${reasonLabels.join(", ")}`,
              findings: findingStrings,
              accumulatedSha256: sha,
              accumulatedLength: accumulated.length,
            },
          };
          this.logToLedger("model:call", {
            sessionId: this.sessionId,
            provider: activeConfig.provider,
            model: requestedModel,
            findings: findingStrings,
            decision: "deny",
            streaming: true,
            chunksProcessed: index,
            contentLength: accumulated.length,
            accumulatedLength: accumulated.length,
            accumulated: "[REDACTED]",
            accumulatedSha256: sha,
            ...(streamUsage ? { usage: streamUsage } : {}),
            ...(streamCost ? { cost: streamCost } : {}),
          });
          this.emitTelemetry(
            "model:call",
            {
              provider: activeConfig.provider,
              model: requestedModel,
              decision: "deny",
              streaming: true,
              latencyMs: Date.now() - start,
            },
            streamUsage,
            streamCost,
          );
          return;
        }

        // Flush any buffered/held-back stream content now that closing output evaluation passed.
        if (holdbackBuffer.length > 0 || this.holdbackChars > 0) {
          const flush = holdbackBuffer;
          holdbackBuffer = "";
          releasedAccumulated += flush;
          const streamCost = streamUsage
            ? this.computeCostFromUsage(streamUsage, requestedModel, activeConfig)
            : undefined;
          yield {
            content: flush,
            done: true,
            accumulated: this.holdbackChars > 0 ? releasedAccumulated : accumulated,
            index,
            ...(streamUsage ? { usage: streamUsage } : {}),
            ...(streamCost ? { cost: streamCost } : {}),
          };
        }
      }

      const streamCost = streamUsage
        ? this.computeCostFromUsage(streamUsage, requestedModel, activeConfig)
        : undefined;

      this.logToLedger("model:call", {
        sessionId: this.sessionId,
        provider: activeConfig.provider,
        model: requestedModel,
        decision: "allow",
        streaming: true,
        chunksProcessed: index,
        contentLength: accumulated.length,
        ...(streamUsage ? { usage: streamUsage } : {}),
        ...(streamCost ? { cost: streamCost } : {}),
      });
      this.emitTelemetry(
        "model:call",
        {
          provider: activeConfig.provider,
          model: requestedModel,
          decision: "allow",
          streaming: true,
          latencyMs: Date.now() - start,
        },
        streamUsage,
        streamCost,
      );
    } finally {
      if (!economicsRecorded && this.economics) {
        if (providerReached) {
          this.economics.recordStreamComplete(
            activeConfig,
            streamUsage,
            requestedModel,
            economicsPrecheck,
            Date.now() - start,
          );
        } else {
          this.economics.releasePreCallDeny(economicsPrecheck);
        }
        economicsRecorded = true;
      }
    }
  }

  getAdapter(): ProviderAdapter {
    return this.adapter;
  }

  getSessionId(): string {
    return this.sessionId;
  }

  // Private Helpers ----------------------------------------------

  private buildProviderCallOptions(
    cfg: ModelConfig,
    signal?: AbortSignal,
  ): ProviderCallOptions {
    const providerPolicy = this.policy.model_gateway?.providers?.[cfg.provider];
    return {
      agentId: this.agentId,
      sessionId: this.sessionId,
      ...(this.channelId !== undefined ? { channelId: this.channelId } : {}),
      ...(this.contractId !== undefined ? { contractId: this.contractId } : {}),
      ...(signal !== undefined ? { signal } : {}),
      ...(providerPolicy?.api_key_env !== undefined
        ? { apiKeyEnv: providerPolicy.api_key_env }
        : {}),
    };
  }

  private computeCost(
    response: ModelResponse,
    cfg: ModelConfig = this.config,
  ): GovernedModelResponse["cost"] {
    return this.computeCostFromUsage(response.usage, response.model, cfg);
  }

  private computeCostFromUsage(
    usage: TokenUsage,
    model: string,
    cfg: ModelConfig = this.config,
  ): GovernedModelResponse["cost"] {
    if (!this.costTracking) {
      return { inputCost: 0, outputCost: 0, totalCost: 0, currency: "USD" };
    }

    const tracking = this.policy.tracking;
    const currency = tracking?.currency ?? "USD";

    const catalog = this.economics?.getPriceCatalog();
    const priceEntry = catalog?.lookup(cfg.provider, model);
    if (priceEntry) {
      const inputCost = (usage.inputTokens / 1_000_000) * priceEntry.price.prompt;
      const outputCost = (usage.outputTokens / 1_000_000) * priceEntry.price.completion;
      return {
        inputCost: Math.round(inputCost * 1_000_000) / 1_000_000,
        outputCost: Math.round(outputCost * 1_000_000) / 1_000_000,
        totalCost: Math.round((inputCost + outputCost) * 1_000_000) / 1_000_000,
        currency,
      };
    }

    const gwConfig = this.policy.model_gateway;
    const providerCosts = gwConfig?.providers?.[cfg.provider];

    const inputRate =
      providerCosts?.cost_per_million_input ?? tracking?.cost_per_million_input ?? 0;
    const outputRate =
      providerCosts?.cost_per_million_output ?? tracking?.cost_per_million_output ?? 0;

    const inputCost = (usage.inputTokens / 1_000_000) * inputRate;
    const outputCost = (usage.outputTokens / 1_000_000) * outputRate;

    return {
      inputCost: Math.round(inputCost * 1_000_000) / 1_000_000,
      outputCost: Math.round(outputCost * 1_000_000) / 1_000_000,
      totalCost: Math.round((inputCost + outputCost) * 1_000_000) / 1_000_000,
      currency,
    };
  }

  private evaluatePolicyForbidden(content: string): { hard: string[]; soft: string[] } {
    const hard: string[] = [];
    const soft: string[] = [];
    const rules = this.policy?.forbidden ?? [];
    if (rules.length === 0) return { hard, soft };

    const normalized = normalizeForScanning(content);
    for (const rule of rules) {
      if (!rule || typeof rule.pattern !== "string" || rule.pattern.length === 0) continue;
      let matched: boolean;
      if (rule.pattern.length > MAX_FORBIDDEN_PATTERN_LEN) {
        matched = true;
      } else {
        try {
          const re = new RegExp(rule.pattern, "i");
          matched = re.test(content) || (normalized !== content && re.test(normalized));
        } catch {
          // Invalid forbidden regex enforces DENY on miss.
          matched = true;
        }
      }
      if (matched) {
        const label = rule.reason?.trim() || rule.pattern;
        if ((rule.severity ?? "hard") === "soft") {
          soft.push(label);
        } else {
          hard.push(label);
        }
      }
    }
    return { hard, soft };
  }

  private findingsToViolation(findings: Finding[]): Violation {
    const hard = collectHardFindings({ findings });
    const use = hard.length > 0 ? hard : findings;
    const cats = uniqueCategories(use);
    return {
      rule: cats.join(", ") || (use[0]?.scanner ?? "scanner"),
      severity: (hard.length > 0 ? "hard" : use[0]?.severity) ?? "soft",
      source: "scanner",
      details: use
        .map((f) => {
          const shown = f.scanner === "pii" || f.scanner === "secrets" ? "[REDACTED]" : f.match;
          return `${f.scanner}: ${shown} (${f.category})`;
        })
        .join("; "),
    };
  }

  private logToLedger(type: string, data: Record<string, unknown>): void {
    if (!this.ledger) return;
    try {
      this.ledger.append(type as "model:call", data);
    } catch {
      // Ledger write failure should not break model calls
    }
  }

  private emitTelemetry(
    type: "model:call" | "stream:abort",
    data: Record<string, unknown>,
    usage?: TokenUsage,
    cost?: GovernedModelResponse["cost"],
  ): void {
    if (!this.telemetry) return;
    try {
      this.telemetry.exportEntry({
        seq: 0,
        ts: new Date().toISOString(),
        hash: "",
        prev: "",
        type,
        data: {
          sessionId: this.sessionId,
          ...data,
        },
        ...(usage
          ? {
              tokens: {
                input: usage.inputTokens,
                output: usage.outputTokens,
                total: usage.totalTokens,
              },
            }
          : {}),
        ...(cost
          ? {
              cost: {
                input_cost: cost.inputCost,
                output_cost: cost.outputCost,
                total_cost: cost.totalCost,
                currency: cost.currency,
              },
            }
          : {}),
      });
    } catch {
      // Telemetry export failure should not break model calls
    }
  }
}
