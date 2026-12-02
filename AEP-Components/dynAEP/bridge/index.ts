// =============================================================================
// DynAEPBridge (dynAEP 2.0 TypeScript runtime parity with Rust DynAepEngine)
// Collect-all Admit meet uniting ActionLattice, BridgeClock/HLC/TIM,
// CausalOrderingEngine, Live UI & Multimodal Perception v2, System-1 GLiNER-2
// walls and wire-level LATTICE_REGISTER interest dispatch.
// =============================================================================

import {
  ActionLattice,
  HookRegistry,
  LatticeFilter,
  governanceAppliesToCategory,
  type AgentInterest,
  type LatticeConfig,
  type LatticeEvent,
  type LatticeGovernanceMode,
} from "./lattice/index.js";
import { registerBuiltinHooks } from "./hook-loader.js";
import {
  BridgeClock,
  SystemTimeSource,
  clockClassMeets,
  type BridgeTimestamp,
  type ClockConfidenceClass,
  type TimeSource,
} from "./clock.js";
import { CausalOrderingEngine, type CausalEventRecord, type CausalMetadata } from "./causal.js";
import {
  clampSoftPerception,
  createPerceptionProfile,
  evaluatePerceptionHardBounds,
  type AdaptivePerceptionProfile,
  type PerceptionPayload,
  type PerceptionProfilePreset,
} from "./perception.js";
import {
  System1ReplayCache,
  extractRuleText,
  judgeSystem1Verdict,
  ruleSchemaHash,
  type System1Evaluator,
  type System1Rule,
} from "./system1/index.js";
import { sha256Hex } from "./causal.js";

export interface DynAEPBridgeConfig {
  nodeId?: string;
  sessionId?: string;
  latticeConfig?: LatticeConfig;
  latticeRegistryPath?: string;
  governance?: LatticeGovernanceMode;
  hookName?: string;
  maxDriftMs?: number;
  maxFutureMs?: number;
  maxStalenessMs?: number;
  minClockClass?: ClockConfidenceClass;
  perceptionPreset?: PerceptionProfilePreset;
  system1Evaluator?: System1Evaluator;
  timeSource?: TimeSource;
}

export interface BridgeEvent extends LatticeEvent {
  dynaep_type?: string;
  agent_ts_ms?: number;
  sender_clock_offset_ms?: number;
  perception?: PerceptionPayload;
  causal?: CausalMetadata;
  watch_paths?: string[];
  notify?: "wake" | "queue" | "log";
  max_rate?: string;
  constraints?: Record<string, unknown>;
}

export interface BridgeWall {
  id: string;
  family: string;
  closed: boolean;
  reason: string;
}

export interface BridgeAdmitOutcome {
  allow: boolean;
  buffered: boolean;
  bridge_timestamp: BridgeTimestamp;
  walls: BridgeWall[];
  closed: BridgeWall[];
  matched_interests: AgentInterest[];
  event_record?: CausalEventRecord;
  governed_perception?: PerceptionPayload;
}

export class DynAEPBridge {
  readonly lattice: ActionLattice;
  readonly hookRegistry: HookRegistry;
  readonly filter: LatticeFilter;
  readonly clock: BridgeClock;
  readonly causal: CausalOrderingEngine;
  readonly timeSource: TimeSource;
  readonly sessionId: string;
  readonly governance: LatticeGovernanceMode;
  readonly maxDriftMs: number;
  readonly maxFutureMs: number;
  readonly maxStalenessMs: number;
  readonly minClockClass: ClockConfidenceClass | undefined;
  perceptionProfile: AdaptivePerceptionProfile;
  private system1Evaluator: System1Evaluator | undefined;
  private readonly system1Cache = new System1ReplayCache();
  private readonly system1RulesByPath = new Map<string, System1Rule[]>();

  constructor(cfg: DynAEPBridgeConfig = {}) {
    this.timeSource = cfg.timeSource ?? new SystemTimeSource();
    const nodeId = cfg.nodeId ?? "dynaep-ts-bridge";
    this.sessionId = cfg.sessionId ?? "";
    this.governance = cfg.governance ?? "filter_all";
    this.maxDriftMs = cfg.maxDriftMs ?? 50;
    this.maxFutureMs = cfg.maxFutureMs ?? 500;
    this.maxStalenessMs = cfg.maxStalenessMs ?? 5000;
    this.minClockClass = cfg.minClockClass;
    this.system1Evaluator = cfg.system1Evaluator;
    this.perceptionProfile = createPerceptionProfile(nodeId, cfg.perceptionPreset ?? "default");

    this.lattice = new ActionLattice();
    if (cfg.latticeConfig) {
      this.lattice.load(cfg.latticeConfig);
    } else if (cfg.latticeRegistryPath) {
      this.lattice.loadFromFile(cfg.latticeRegistryPath);
    }
    this.hookRegistry = new HookRegistry();
    registerBuiltinHooks(this.hookRegistry);
    this.filter = new LatticeFilter(this.lattice, this.hookRegistry, cfg.hookName);
    this.clock = new BridgeClock(nodeId, this.timeSource.nowMs());
    this.causal = new CausalOrderingEngine(nodeId);
  }

  attachSystem1Rules(actionPath: string, rules: System1Rule[]): void {
    this.system1RulesByPath.set(actionPath, rules);
  }

  registerAgentInterest(interest: AgentInterest): void {
    this.filter.registerInterest(interest);
  }

  deregisterAgentInterest(agentId: string): void {
    this.filter.deregisterInterest(agentId);
  }

  /** Collect-all Admit + Apply across all 6 wall families. */
  async processEvent(event: BridgeEvent): Promise<BridgeAdmitOutcome> {
    const agentTs = event.agent_ts_ms ?? event.bridge_timestamp;
    const stamp = this.clock.stamp(this.timeSource, Number.isFinite(agentTs) && agentTs > 0 ? agentTs : null);
    const walls: BridgeWall[] = [];

    // Wire-level LATTICE_REGISTER dispatch.
    if (event.dynaep_type === "LATTICE_REGISTER") {
      const regEvent: BridgeEvent = {
        ...event,
        action_path: event.action_path || "agent:interest:register",
        payload: {
          ...(event.payload ?? {}),
          watch_paths: event.watch_paths ?? event.payload?.watch_paths,
          notify: event.notify ?? event.payload?.notify,
        },
      };
      const outcome = await this.evaluateCollectAll(regEvent, stamp);
      if (outcome.allow && regEvent.agent_id && Array.isArray(regEvent.payload.watch_paths)) {
        const interest: AgentInterest = {
          agent_id: regEvent.agent_id,
          watch_paths: regEvent.payload.watch_paths.map(String),
          notify: (regEvent.payload.notify as "wake" | "queue" | "log") ?? "queue",
        };
        if (event.max_rate !== undefined) {
          interest.max_rate = event.max_rate;
        }
        if (event.constraints !== undefined) {
          interest.constraints = event.constraints;
        }
        this.registerAgentInterest(interest);
      }
      return outcome;
    }

    const node = this.lattice.get(event.action_path);
    if (node && !governanceAppliesToCategory(this.governance, node.category)) {
      walls.push({ id: "dag.governance", family: "dag", closed: false, reason: "category bypassed by governance mode" });
      return {
        allow: true,
        buffered: false,
        bridge_timestamp: stamp,
        walls,
        closed: [],
        matched_interests: [],
      };
    }

    return this.evaluateCollectAll(event, stamp);
  }

  private async evaluateCollectAll(event: BridgeEvent, stamp: BridgeTimestamp): Promise<BridgeAdmitOutcome> {
    const walls: BridgeWall[] = [];

    // 1. Causal readiness check (buffer future before committing).
    const causalDecision = this.causal.evaluate(event, stamp.hlc);
    if (causalDecision.kind === "buffer_future") {
      this.causal.reorderBuffer.push({ event, enqueuedAtMs: stamp.bridge_time_ms });
      const w: BridgeWall = {
        id: "causal.vector_clock",
        family: "causal",
        closed: true,
        reason: causalDecision.reason,
      };
      return {
        allow: false,
        buffered: true,
        bridge_timestamp: stamp,
        walls: [w],
        closed: [w],
        matched_interests: [],
      };
    }
    if (causalDecision.kind === "reject") {
      walls.push({
        id: causalDecision.wall_id,
        family: "causal",
        closed: true,
        reason: causalDecision.reason,
      });
    } else {
      walls.push({ id: "causal.vector_clock", family: "causal", closed: false, reason: "causal ready" });
    }

    // 2. Action Lattice collect-all walls (membership, permission, parents, constraints).
    const latticeRes = this.filter.admitCollectAll(event);
    walls.push(...latticeRes.walls);

    // 3. Temporal authority walls (authority/drift, future, stale, TIM quality).
    const agentTs = event.agent_ts_ms ?? event.bridge_timestamp ?? 0;
    if (agentTs <= 0 || stamp.bridge_time_ms <= 0) {
      walls.push({ id: "time.authority", family: "time", closed: true, reason: "no timestamps" });
    } else {
      const drift =
        event.sender_clock_offset_ms !== undefined
          ? Math.abs(event.sender_clock_offset_ms)
          : Math.abs(agentTs - stamp.bridge_time_ms);
      walls.push({
        id: "time.authority",
        family: "time",
        closed: drift > this.maxDriftMs,
        reason: drift > this.maxDriftMs ? `drift ${drift} exceeds ${this.maxDriftMs}` : "time ok",
      });
      walls.push({
        id: "time.future",
        family: "time",
        closed: agentTs > stamp.bridge_time_ms + this.maxFutureMs,
        reason: agentTs > stamp.bridge_time_ms + this.maxFutureMs ? "future stamp" : "not future",
      });
      const age = stamp.bridge_time_ms - agentTs;
      walls.push({
        id: "time.stale",
        family: "time",
        closed: age > this.maxStalenessMs,
        reason: age > this.maxStalenessMs ? `stale event age ${age} ms` : "fresh",
      });
    }
    const timFreewheel = this.clock.quality.state === "FREEWHEEL";
    const classFail =
      this.minClockClass !== undefined &&
      !clockClassMeets(this.clock.quality.confidenceClass(), this.minClockClass);
    walls.push({
      id: "time.clock_quality",
      family: "time",
      closed: timFreewheel || classFail,
      reason: timFreewheel ? "bridge clock in FREEWHEEL state" : classFail ? "clock confidence too low" : "clock quality ok",
    });

    // 4. Perception hard bounds wall.
    const perc = evaluatePerceptionHardBounds(event.perception);
    walls.push({
      id: "perception.bounds",
      family: "perception",
      closed: !perc.allow,
      reason: perc.allow ? "perception ok" : perc.violations.join(", "),
    });

    // 5. Monotonically restrictive System-1 rules (GLiNER-2 / GLiNER2.5-Decide).
    const rules = this.system1RulesByPath.get(event.action_path) ?? [];
    for (const rule of rules) {
      const wallId = `system1.${rule.rule_id}`;
      const text = extractRuleText(event, rule);
      const schemaHash = ruleSchemaHash(rule);
      const inputSha = sha256Hex(text);
      const key = System1ReplayCache.key(rule.model_sha256 ?? "", schemaHash, inputSha);
      try {
        let verdict = this.system1Cache.get(key);
        if (!verdict) {
          if (!this.system1Evaluator) {
            walls.push({ id: wallId, family: "system1", closed: true, reason: "no System-1 evaluator configured; DENY on miss" });
            continue;
          }
          verdict = await this.system1Evaluator.evaluate({
            protocol: "aep-dynaep-system1-v1",
            rule_id: rule.rule_id,
            model_id: rule.model_id,
            expected_model_sha256: rule.model_sha256 ?? "",
            task: rule.task ?? "classify",
            text,
            labels: rule.labels ?? [],
            schema_hash: schemaHash,
            input_sha256: inputSha,
            max_latency_ms: rule.max_latency_ms ?? 150,
          });
          this.system1Cache.set(key, verdict);
        }
        const judged = judgeSystem1Verdict(rule, verdict);
        walls.push({ id: wallId, family: "system1", closed: !judged.allow, reason: judged.reason });
      } catch (err) {
        walls.push({
          id: wallId,
          family: "system1",
          closed: true,
          reason: err instanceof Error ? err.message : String(err),
        });
      }
    }

    walls.sort((a, b) => a.id.localeCompare(b.id));
    const closed = walls.filter((w) => w.closed);
    const allow = closed.length === 0;
    if (!allow) {
      return {
        allow: false,
        buffered: false,
        bridge_timestamp: stamp,
        walls,
        closed,
        matched_interests: [],
      };
    }

    // Apply atomically only on allow.
    this.filter.markSatisfied(event.action_path, event.agent_id);
    const record = this.causal.commit(this.sessionId, event, stamp.hlc, stamp.bridge_time_ms);
    const matchedInterests = this.filter.matchInterests(event, stamp.bridge_time_ms);
    const governedPerception = event.perception
      ? clampSoftPerception(event.perception, this.perceptionProfile).governed
      : undefined;

    const result: BridgeAdmitOutcome = {
      allow: true,
      buffered: false,
      bridge_timestamp: stamp,
      walls,
      closed: [],
      matched_interests: matchedInterests,
      event_record: record,
    };
    if (governedPerception !== undefined) {
      result.governed_perception = governedPerception;
    }
    return result;
  }
}

export * from "./lattice/index.js";
export * from "./clock.js";
export * from "./causal.js";
export * from "./perception.js";
export * from "./system1/index.js";
export * from "./hook-loader.js";
