import {
  randomUUID,
  createHash,
  timingSafeEqual,
  verify as cryptoVerify,
  createPublicKey,
  type KeyObject,
} from "node:crypto";
import type {
  Policy,
  ScannersPolicyConfig,
  AgentAction,
  Verdict,
  Capability,
  Gate,
  ForbiddenPattern,
} from "./types.js";
import { evaluateGapDslBool } from "./gap-bridge.js";
import type { Session } from "../../../session/lib/session.js";
import type { CovenantSpec } from "../../../covenant/lib/types.js";
import { evaluateCovenant, type CovenantContext } from "../../../covenant/lib/evaluator.js";
import type { IntentDriftDetector } from "../../../intent/lib/detector.js";
import {
  createDefaultPipeline,
  normalizeForScanning,
  type ScannerPipeline,
} from "../../../scanners/lib/pipeline.js";
import type { ScannersConfig } from "../../../scanners/lib/types.js";

const MAX_FORBIDDEN_PATTERN_LEN = 128;

/** Reject oversized or catastrophic-backtracking regex patterns (DENY on miss). */
function isSafeForbiddenRegex(pattern: string): boolean {
  if (pattern.length === 0 || pattern.length > MAX_FORBIDDEN_PATTERN_LEN) return false;
  if (/(?:\+\+|\*\*|\{\d{3,}|\(\?[^)]*\)[*+]|\.\*[\\.*+{])/.test(pattern)) return false;
  if (/\([^)]*[+*?][^)]*\)\s*[+*{]/.test(pattern)) return false;
  if (/([+*])\s*[+*?]/.test(pattern)) return false;
  return true;
}

/**
 * Recursively collect unescaped string leaves and keys from action input so
 * forbidden patterns and scanners see real values rather than JSON-escaped text.
 */
function collectUnescapedValues(value: unknown, out: string[], depth = 0): void {
  if (depth > 16 || out.length >= 2048 || value === null || value === undefined) return;
  if (typeof value === "string") {
    out.push(value);
    return;
  }
  if (typeof value === "number" || typeof value === "boolean") {
    out.push(String(value));
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectUnescapedValues(item, out, depth + 1);
    return;
  }
  if (typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out.push(k);
      collectUnescapedValues(v, out, depth + 1);
    }
  }
}

function extractScannableText(tool: string, input: unknown): string {
  const parts: string[] = [tool];
  collectUnescapedValues(input, parts);
  const raw = parts.join("\n");
  const normalized = normalizeForScanning(raw);
  return normalized === raw ? raw : `${raw}\n${normalized}`;
}

/**
 * Policy scanner block as scanner pipeline config. The parsed policy carries
 * `reference_date: undefined` when the key is absent; the pipeline config omits it.
 */
function scannersConfigFromPolicy(cfg: ScannersPolicyConfig): Partial<ScannersConfig> {
  if (cfg === undefined) return {};
  const { reference_date, ...temporal } = cfg.temporal;
  return {
    ...cfg,
    temporal: reference_date === undefined ? temporal : { ...temporal, reference_date },
  };
}

function canonicalizeJson(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalizeJson);
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const entry = (value as Record<string, unknown>)[key];
      if (entry !== undefined) {
        out[key] = canonicalizeJson(entry);
      }
    }
    return out;
  }
  return value;
}

/** Canonical deep-sorted JSON bytes for agent action signatures (identity gate). */
export function agentActionCanonical(action: AgentAction, sessionId: string): Buffer {
  const timestamp =
    action.timestamp instanceof Date ? action.timestamp.toISOString() : String(action.timestamp ?? "");
  return Buffer.from(
    JSON.stringify(
      canonicalizeJson({
        agentId: action.agentId ?? null,
        input: action.input ?? {},
        nonce: action.nonce ?? null,
        sessionId,
        timestamp,
        tool: action.tool,
      }),
    ),
    "utf8",
  );
}

function spkiDigestSha256(key: KeyObject): Buffer {
  const der = key.export({ format: "der", type: "spki" });
  return createHash("sha256").update(der).digest();
}

function verifyKeySignature(action: AgentAction, sessionId: string, key: KeyObject, sigB64: string): boolean {
  try {
    const sig = Buffer.from(sigB64, "base64");
    if (sig.length === 0) return false;
    const payload = agentActionCanonical(action, sessionId);
    try {
      if (cryptoVerify(null, payload, key, sig)) return true;
    } catch {
      /* try sha256 */
    }
    return cryptoVerify("sha256", payload, key, sig);
  } catch {
    return false;
  }
}

export interface EvaluatorOptions {
  covenant?: CovenantSpec;
  intentDetector?: IntentDriftDetector;
  systemRateCounter?: { count: number; windowStart: number };
  systemRateLimit?: number;
  /** Optional pre-built scanner pipeline; otherwise built from policy.scanners when enabled */
  scanner?: ScannerPipeline | null;
}

export function labPolicyEvaluatorEnabled(): boolean {
  const v = String(process.env.AEP_LAB_POLICY_EVALUATOR ?? "").trim().toLowerCase();
  return v === "1" || v === "true" || v === "on";
}

interface CompiledForbidden {
  readonly fp: ForbiddenPattern;
  readonly regex: RegExp | null;
  readonly errorReason?: string;
}

export class PolicyEvaluator {
  private policy: Policy;
  private policyHash: string;
  private covenant: CovenantSpec | undefined;
  private intentDetector: IntentDriftDetector | undefined;
  private systemRateCounter: { count: number; windowStart: number } | undefined;
  private systemRateLimit: number;
  private scanner: ScannerPipeline | null;
  private readonly compiledForbidden: CompiledForbidden[];
  private readonly trustedKeyDigests: Buffer[];
  private readonly seenNonces = new Map<string, number>();

  constructor(policy: Policy, options?: EvaluatorOptions) {
    this.policyHash = createHash("sha256")
      .update(JSON.stringify(policy))
      .digest("hex");
    Object.freeze(policy);
    this.policy = policy;
    this.compiledForbidden = policy.forbidden.map((fp): CompiledForbidden => {
      if (!isSafeForbiddenRegex(fp.pattern)) {
        return {
          fp,
          regex: null,
          errorReason: fp.reason
            ? `${fp.reason} (unsafe forbidden pattern refused, DENY on miss)`
            : "unsafe forbidden pattern refused (DENY on miss)",
        };
      }
      try {
        return { fp, regex: new RegExp(fp.pattern, "u") };
      } catch {
        return {
          fp,
          regex: null,
          errorReason: fp.reason
            ? `${fp.reason} (invalid forbidden regex refused, DENY on miss)`
            : "invalid forbidden regex refused (DENY on miss)",
        };
      }
    });
    this.trustedKeyDigests = [];
    for (const rawKey of policy.identity?.trusted_public_keys ?? []) {
      try {
        this.trustedKeyDigests.push(spkiDigestSha256(createPublicKey(rawKey.trim())));
      } catch {
        /* ignore malformed trusted key entry; DENY on miss if no valid key matches */
      }
    }
    this.covenant = options?.covenant;
    this.intentDetector = options?.intentDetector;
    this.systemRateCounter = options?.systemRateCounter;
    this.systemRateLimit = options?.systemRateLimit ?? policy.system?.max_actions_per_minute ?? 200;
    if (options?.scanner !== undefined) {
      this.scanner = options.scanner;
    } else if (policy.scanners?.enabled !== false) {
      // Wire scanners from policy config (fail closed when enabled)
      this.scanner = createDefaultPipeline(scannersConfigFromPolicy(policy.scanners));
    } else {
      this.scanner = null;
    }
  }

  getPolicyHash(): string {
    return this.policyHash;
  }

  setCovenant(c: CovenantSpec): void { this.covenant = c; }
  setIntentDetector(d: IntentDriftDetector): void { this.intentDetector = d; }
  setSystemRateCounter(c: { count: number; windowStart: number }): void { this.systemRateCounter = c; }

  evaluate(action: AgentAction, session: Session): Verdict {
    const actionId = randomUUID();
    const actionPath = String(action.input?.action_path ?? "");
    if (actionPath && !labPolicyEvaluatorEnabled()) {
      return this.deny(actionId, ["Live action_path crossing is Admit collect-all walls then Apply. PolicyEvaluator is lab-only for action_path."], session);
    }

    // Policy integrity check - detect runtime mutation
    const currentHash = createHash("sha256")
      .update(JSON.stringify(this.policy))
      .digest("hex");
    if (currentHash !== this.policyHash) {
      return this.deny(actionId, ["Policy integrity violation: policy has been mutated since evaluator creation."], session);
    }

    // L-15: require explicit activate; fail closed if still created
    if (session.state === "created") {
      return this.deny(actionId, ["Session not activated; call activate() before evaluate()."], session);
    }

    // HIGH: identity.require_agent_identity enforces pinned keys, canonical binding, freshness and replay protection
    const identityCfg = this.policy.identity;
    if (identityCfg?.require_agent_identity) {
      const trusted = identityCfg.trusted_public_keys ?? [];
      if (trusted.length === 0) {
        return this.deny(
          actionId,
          ["Agent identity required: policy.identity.trusted_public_keys must not be empty."],
          session,
        );
      }
      const pub = String(action.publicKey ?? "").trim();
      const sigB64 = String(action.signature ?? "").trim();
      const nonce = String(action.nonce ?? "").trim();
      if (!pub || !sigB64 || !nonce) {
        return this.deny(
          actionId,
          ["Agent identity required: publicKey, signature and nonce must be present."],
          session,
        );
      }
      if (action.sessionId !== session.id) {
        return this.deny(actionId, ["Agent identity sessionId mismatch."], session);
      }
      const nowMs = Date.now();
      const tsMs = action.timestamp instanceof Date ? action.timestamp.getTime() : Number.NaN;
      const maxAgeMs = identityCfg.max_signature_age_ms ?? 300_000;
      if (!Number.isFinite(tsMs) || nowMs - tsMs > maxAgeMs || tsMs - nowMs > 30_000) {
        return this.deny(
          actionId,
          ["Agent identity signature timestamp is expired or skewed."],
          session,
        );
      }
      let keyObj: KeyObject;
      let digest: Buffer;
      try {
        keyObj = createPublicKey(pub);
        digest = spkiDigestSha256(keyObj);
      } catch {
        return this.deny(actionId, ["Agent publicKey is invalid."], session);
      }
      const keyTrusted = this.trustedKeyDigests.some(
        (td) => td.length === digest.length && timingSafeEqual(td, digest),
      );
      if (!keyTrusted) {
        return this.deny(
          actionId,
          ["Agent publicKey is not in policy.identity.trusted_public_keys."],
          session,
        );
      }
      if (!verifyKeySignature(action, session.id, keyObj, sigB64)) {
        return this.deny(
          actionId,
          ["Agent identity signature verification failed."],
          session,
        );
      }
      for (const [k, exp] of this.seenNonces) {
        if (exp <= nowMs) this.seenNonces.delete(k);
      }
      const replayKey = `${digest.toString("hex")}:${session.id}:${nonce}`;
      if (this.seenNonces.has(replayKey)) {
        return this.deny(actionId, ["Agent identity nonce replay detected."], session);
      }
      const maxNonces = identityCfg.max_seen_nonces ?? 4096;
      while (this.seenNonces.size >= maxNonces) {
        const oldest = this.seenNonces.keys().next().value;
        if (oldest === undefined) break;
        this.seenNonces.delete(oldest);
      }
      this.seenNonces.set(replayKey, tsMs + maxAgeMs);
    }

    // Step 1: Session state check
    if (session.state === "terminated") {
      return this.deny(actionId, ["Session is terminated."], session);
    }
    // H-28: enforce action limit before side-effecting steps (drift etc.)
    {
      const maxActions = this.policy.session?.max_actions;
      if (maxActions !== undefined && session.stats.actionsEvaluated >= maxActions) {
        return this.deny(
          actionId,
          [`Action limit exceeded: ${session.stats.actionsEvaluated} >= ${maxActions}.`],
          session
        );
      }
    }
    if (session.state === "paused") {
      return this.deny(
        actionId,
        ["Session is paused. Awaiting human approval to resume."],
        session
      );
    }

    // Step 2: GAP capability is Admit wall gap.agent_permission.

    // Step 3: System-wide rate limit check
    if (this.systemRateCounter) {
      const now = Date.now();
      if (now - this.systemRateCounter.windowStart > 60_000) {
        this.systemRateCounter.count = 0;
        this.systemRateCounter.windowStart = now;
      }
      if (this.systemRateCounter.count >= this.systemRateLimit) {
        return this.deny(actionId, [`System-wide rate limit exceeded: ${this.systemRateCounter.count}/${this.systemRateLimit} actions per minute.`], session);
      }
      this.systemRateCounter.count++;
    }

    // Step 4: Per-session rate limit check
    const rateLimit = this.policy.session.rate_limit;
    if (rateLimit) {
      const actionsInLastMinute = session.getActionsInLastMinute();
      if (actionsInLastMinute >= rateLimit.max_per_minute) {
        return this.deny(
          actionId,
          [
            `Rate limit exceeded: ${actionsInLastMinute}/${rateLimit.max_per_minute} actions per minute.`,
          ],
          session
        );
      }
    }

    // Step 5: Intent drift check (skip during warmup)
    if (this.intentDetector) {
      const drift = this.intentDetector.recordAction(action.tool, action.input);
      if (!drift.isWarmup && drift.score >= (this.policy.intent?.drift_threshold ?? 0.5)) {
        const onDrift = this.policy.intent?.on_drift ?? "warn";
        const driftReasons = [`Intent drift detected (score: ${drift.score.toFixed(2)}): ${drift.factors.join(", ")}`];

        if (onDrift === "kill") {
          // HIGH: kill terminates the session, not only one action
          try {
            session.terminate(`Intent drift kill: ${drift.score.toFixed(2)}`);
          } catch {
            /* already terminated */
          }
          return this.deny(actionId, driftReasons, session);
        }
        if (onDrift === "deny") {
          return this.deny(actionId, driftReasons, session);
        }
        if (onDrift === "gate") {
          return this.gated(actionId, driftReasons, session);
        }
        // "warn" falls through - action proceeds but drift is logged
      }
    }

    // Step 6: Escalation check
    for (const rule of this.policy.session.escalation) {
      if (
        rule.after_actions !== undefined &&
        session.stats.actionsEvaluated >= rule.after_actions
      ) {
        if (rule.require === "terminate") {
          return this.deny(
            actionId,
            [`Escalation: terminate after ${rule.after_actions} actions.`],
            session
          );
        }
        if (rule.require === "pause" || rule.require === "human_checkin") {
          return this.gated(
            actionId,
            [
              `Escalation: ${rule.require} after ${rule.after_actions} actions.`,
            ],
            session
          );
        }
      }
      if (
        rule.after_minutes !== undefined &&
        session.stats.elapsedMs >= rule.after_minutes * 60_000
      ) {
        if (rule.require === "terminate") {
          return this.deny(
            actionId,
            [
              `Escalation: terminate after ${rule.after_minutes} minutes.`,
            ],
            session
          );
        }
        if (rule.require === "pause" || rule.require === "human_checkin") {
          return this.gated(
            actionId,
            [
              `Escalation: ${rule.require} after ${rule.after_minutes} minutes.`,
            ],
            session
          );
        }
      }
      if (
        rule.after_denials !== undefined &&
        session.stats.actionsDenied >= rule.after_denials
      ) {
        if (rule.require === "terminate") {
          return this.deny(
            actionId,
            [
              `Escalation: terminate after ${rule.after_denials} denials.`,
            ],
            session
          );
        }
        if (rule.require === "pause" || rule.require === "human_checkin") {
          return this.gated(
            actionId,
            [
              `Escalation: ${rule.require} after ${rule.after_denials} denials.`,
            ],
            session
          );
        }
      }
    }

    // Step 7: Covenant evaluation (agent-declared rules)
    if (this.covenant) {
      const ctx: CovenantContext = {
        action: action.tool,
        input: action.input,
      };
      const covenantResult = evaluateCovenant(this.covenant, ctx);
      if (!covenantResult.allowed) {
        return this.deny(actionId, [`Covenant: ${covenantResult.reason}`], session);
      }
    }

    // Step 8: Forbidden pattern check (operator-enforced)
    const forbiddenMatch = this.checkForbidden(action);
    if (forbiddenMatch) {
      const reasons = [
        `Forbidden pattern matched: "${forbiddenMatch.pattern}"`,
      ];
      if (forbiddenMatch.reason) {
        reasons.push(forbiddenMatch.reason);
      }
      // H-27: use deny() helper (consistent stats / trust accounting)
      const verdict = this.deny(actionId, reasons, session);
      return { ...verdict, matchedForbidden: forbiddenMatch };
    }

    // Step 9: Capability match
    const matchedCapability = this.matchCapability(action);
    if (!matchedCapability) {
      return this.deny(
        actionId,
        [
          `No capability allows tool "${action.tool}" with the provided scope.`,
        ],
        session
      );
    }

    // Step 9b: GAP/Cedar/Rego predicate enforcement (DENY on miss)
    if (this.policy.predicates.length > 0) {
      const env: Record<string, unknown> = { ...action.input };
      env.input = action.input;
      env.tool = action.tool;
      env.action = action.tool;
      if (action.agentId !== undefined) {
        env.agentId = action.agentId;
        env.agent_id = action.agentId;
      }
      if (env.context === undefined || typeof env.context !== "object" || env.context === null) {
        env.context = {};
      }
      const rawPrincipal = action.input.principal;
      if (rawPrincipal !== undefined && typeof rawPrincipal === "object" && rawPrincipal !== null && !Array.isArray(rawPrincipal)) {
        for (const [pk, pv] of Object.entries(rawPrincipal as Record<string, unknown>)) {
          env[`principal.${pk}`] = pv;
        }
      } else if (rawPrincipal === undefined && action.agentId !== undefined) {
        env.principal = action.agentId;
      }
      if (action.input.resource !== undefined) {
        env.resource = action.input.resource;
      }
      let permitCount = 0;
      let permitMatched = false;
      for (const pred of this.policy.predicates) {
        if (pred.effect === "permit") {
          permitCount += 1;
          try {
            if (evaluateGapDslBool(pred.expr, env)) {
              permitMatched = true;
            }
          } catch {
            /* permit predicate did not match */
          }
        } else {
          try {
            if (!evaluateGapDslBool(pred.expr, env)) {
              return this.deny(actionId, [`Policy predicate denied: ${pred.expr}`], session);
            }
          } catch {
            return this.deny(
              actionId,
              [`Policy predicate evaluation failed (DENY on miss): ${pred.expr}`],
              session,
            );
          }
        }
      }
      if (permitCount > 0 && !permitMatched) {
        return this.deny(actionId, ["No permit predicate matched action."], session);
      }
    }

 // Agent permission is GAP dimension Conjunction.

    // Step 10: Budget/limit check
    const limits = this.policy.limits;
    if (
      limits.max_runtime_ms !== undefined &&
      session.stats.elapsedMs >= limits.max_runtime_ms
    ) {
      return this.deny(
        actionId,
        [
          `Runtime limit exceeded: ${session.stats.elapsedMs}ms >= ${limits.max_runtime_ms}ms.`,
        ],
        session
      );
    }
    const sessionConfig = this.policy.session;
    if (session.stats.actionsEvaluated >= sessionConfig.max_actions) {
      return this.deny(
        actionId,
        [
          `Action limit exceeded: ${session.stats.actionsEvaluated} >= ${sessionConfig.max_actions}.`,
        ],
        session
      );
    }
    if (
      sessionConfig.max_denials !== undefined &&
      session.stats.actionsDenied >= sessionConfig.max_denials
    ) {
      return this.deny(
        actionId,
        [
          `Denial limit exceeded: ${session.stats.actionsDenied} >= ${sessionConfig.max_denials}.`,
        ],
        session
      );
    }

    // Step 11: Gate check (human or webhook)
    const matchedGate = this.matchGate(action);
    if (matchedGate) {
      session.recordAction("gate");
      return {
        decision: "gate",
        actionId,
        reasons: [
          `Action "${action.tool}" requires ${matchedGate.approval} approval (risk: ${matchedGate.risk_level}).`,
        ],
        matchedCapability,
        matchedGate,
      };
    }

    // Step 12: Content scanners on action tool + input (policy.scanners)
    if (this.policy.scanners?.enabled !== false) {
      if (!this.scanner) {
        return this.deny(
          actionId,
          ["Policy scanners enabled but scanner pipeline is missing (fail-closed)."],
          session,
        );
      }
      const content = extractScannableText(action.tool, action.input);
      const scan = this.scanner.scan(content);
      const hard = scan.findings.filter(
        (f) => f.severity === "hard" || f.category === "scanner:exception",
      );
      if (hard.length > 0 || !scan.passed) {
        return this.deny(
          actionId,
          [
            `Action blocked by scanners: ${hard
              .map((f) => `${f.scanner}:${f.category}`)
              .join(", ") || "findings present"}`,
          ],
          session,
        );
      }
    }

    // All checks passed - allow
    session.recordAction("allow");
    return {
      decision: "allow",
      actionId,
      reasons: ["Action permitted by policy."],
      matchedCapability,
    };
  }

  private deny(actionId: string, reasons: string[], session?: Session): Verdict {
    session?.recordAction("deny");
    return { decision: "deny", actionId, reasons };
  }

  private gated(
    actionId: string,
    reasons: string[],
    session?: Session
  ): Verdict {
    session?.recordAction("gate");
    return { decision: "gate", actionId, reasons };
  }

  private checkForbidden(action: AgentAction): ForbiddenPattern | null {
    if (this.compiledForbidden.length === 0) return null;
    const scannable = extractScannableText(action.tool, action.input);
    for (const entry of this.compiledForbidden) {
      if (entry.regex === null) {
        return {
          ...entry.fp,
          reason: entry.errorReason ?? "unsafe forbidden pattern refused (DENY on miss)",
        };
      }
      if (entry.regex.test(action.tool) || entry.regex.test(scannable)) {
        return entry.fp;
      }
    }
    return null;
  }

  private matchCapability(action: AgentAction): Capability | null {
    for (const cap of this.policy.capabilities) {
      if (!this.toolMatches(cap.tool, action.tool)) {
        continue;
      }
      if (this.scopeMatches(cap, action)) {
        return cap;
      }
    }
    return null;
  }

  private toolMatches(capTool: string, actionTool: string): boolean {
    if (capTool === actionTool) return true;
    if (capTool === "*") return true;
    if (capTool.endsWith(":*")) {
      const prefix = capTool.slice(0, -1);
      return actionTool.startsWith(prefix);
    }
    return false;
  }

  private scopeMatches(cap: Capability, action: AgentAction): boolean {
    const scope = cap.scope ?? {};
    if (Object.keys(scope).length === 0) return true;

    // CRITICAL: when scope constrains a field, omit => fail closed (was skip).
    if (scope.element_prefixes) {
      if (action.input.id === undefined || action.input.id === null || action.input.id === "") {
        return false;
      }
      const id = String(action.input.id);
      const prefix = id.split("-")[0] ?? "";
      if (!scope.element_prefixes.includes(prefix)) {
        return false;
      }
    }

    if (scope.z_bands) {
      if (action.input.z === undefined || action.input.z === null) {
        return false;
      }
      const z = Number(action.input.z);
      if (!Number.isFinite(z)) {
        return false;
      }
      const inBand = scope.z_bands.some((band: string) => {
        const parts = band.split("-");
        const [loText, hiText] = parts;
        if (parts.length === 2 && loText !== undefined && hiText !== undefined) {
          const lo = parseInt(loText, 10);
          const hi = parseInt(hiText, 10);
          return z >= lo && z <= hi;
        }
        return false;
      });
      if (!inBand) {
        return false;
      }
    }

    if (scope.exclude_ids && action.input.id) {
      const id = String(action.input.id);
      if (scope.exclude_ids.includes(id)) {
        return false;
      }
    }

    if (scope.paths) {
      if (action.input.path === undefined || action.input.path === null || action.input.path === "") {
        return false;
      }
      const actionPath = String(action.input.path);
      const pathAllowed = scope.paths.some((p: string) =>
        this.pathMatches(p, actionPath)
      );
      if (!pathAllowed) {
        return false;
      }
    }

    if (scope.binaries) {
      if (
        action.input.command === undefined ||
        action.input.command === null ||
        action.input.command === ""
      ) {
        return false;
      }
      const cmd = String(action.input.command).split(/\s+/)[0] ?? "";
      if (
        !scope.binaries.includes(cmd) &&
        !scope.binaries.includes("*")
      ) {
        return false;
      }
    }

    if (scope.agent_ids) {
      if (
        action.agentId === undefined ||
        action.agentId === "" ||
        (!scope.agent_ids.includes(action.agentId) && !scope.agent_ids.includes("*"))
      ) {
        return false;
      }
    }

    return true;
  }

  /** BM-14 + HIGH: glob support with path boundary (no /foo matching /foobar). */
  private pathMatches(pattern: string, path: string): boolean {
    if (path.includes("..") || pattern.includes("..")) return false;
    if (pattern === "*" || pattern === "**") return true;
    if (pattern.endsWith("/**")) {
      const prefix = pattern.slice(0, -3);
      const bound = prefix.endsWith("/") ? prefix : prefix + "/";
      return path === prefix || path.startsWith(bound);
    }
    if (pattern.endsWith("/*")) {
      const prefix = pattern.slice(0, -2);
      if (path !== prefix && !path.startsWith(prefix.endsWith("/") ? prefix : prefix + "/")) {
        return false;
      }
      const rest = path.slice(prefix.length).replace(/^\//, "");
      return rest.length > 0 && !rest.includes("/");
    }
    // suffix glob: *.json
    if (pattern.startsWith("*.") && !pattern.includes("/", 1)) {
      const suffix = pattern.slice(1); // .json
      return path.endsWith(suffix) && !path.slice(0, -suffix.length).endsWith(suffix);
    }
    // general * glob (no **): convert to anchored regex
    if (pattern.includes("*")) {
      const esc = pattern
        .replace(/[.+^${}()|[\]\\]/g, "\\$&")
        .replace(/\*/g, "[^/]*");
      return new RegExp(`^${esc}$`).test(path);
    }
    // exact or directory-boundary prefix only
    return path === pattern || path.startsWith(pattern.endsWith("/") ? pattern : pattern + "/");
  }

  private requiresGate(flag: unknown): boolean {
    // M-21: boolean true, "true", or array containing true/"true"
    if (flag === true) return true;
    if (flag === "true") return true;
    if (Array.isArray(flag)) {
      return flag.some((v) => v === true || v === "true");
    }
    return false;
  }

  private matchGate(action: AgentAction): Gate | null {
    for (const gate of this.policy.gates) {
      if (this.toolMatches(gate.action, action.tool)) {
        return gate;
      }
    }
    for (const cap of this.policy.capabilities) {
      if (
        this.toolMatches(cap.tool, action.tool) &&
        this.requiresGate(cap.scope?.require_gate)
      ) {
        return {
          action: action.tool,
          approval: "human",
          risk_level: "high",
          timeout_ms: 30000,
        };
      }
    }
    return null;
  }
}
