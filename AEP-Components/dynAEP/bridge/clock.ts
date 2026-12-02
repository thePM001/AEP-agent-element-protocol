// =============================================================================
// dynAEP 2.0 Temporal Authority v2 (TypeScript parity with crate/src/clock.rs
// and crate/src/workflow.rs)
// - Monotonic BridgeClock + HybridLogicalClock (HLC)
// - IETF TIM ClockQualityTracker (LOCKED / HOLDOVER / FREEWHEEL, Welford variance,
//   confidence classes A..F, anomaly flags)
// - Workflow temporal primitives (TemporalDeadline, TemporalTimeout,
//   TemporalSleepResume, TemporalSchedule)
// =============================================================================

export interface TimeSource {
  nowMs(): number;
  sourceName(): string;
}

export class SystemTimeSource implements TimeSource {
  nowMs(): number {
    return Date.now();
  }
  sourceName(): string {
    return "system";
  }
}

export class FixedTimeSource implements TimeSource {
  private currentMs: number;
  private readonly src: string;
  constructor(initialMs: number, source = "ntp") {
    this.currentMs = initialMs;
    this.src = source;
  }
  nowMs(): number {
    return this.currentMs;
  }
  sourceName(): string {
    return this.src;
  }
  set(ms: number): void {
    this.currentMs = ms;
  }
  advance(deltaMs: number): void {
    this.currentMs += deltaMs;
  }
}

export interface HlcTimestamp {
  physical_ms: number;
  logical: number;
  node_id: string;
}

export class HybridLogicalClock {
  readonly nodeId: string;
  lastPhysicalMs: number;
  logical: number;

  constructor(nodeId: string, initialPhysicalMs: number) {
    this.nodeId = nodeId;
    this.lastPhysicalMs = Math.max(0, Math.trunc(initialPhysicalMs));
    this.logical = 0;
  }

  tick(ptMs: number): HlcTimestamp {
    const pt = Math.trunc(ptMs);
    if (pt > this.lastPhysicalMs) {
      this.lastPhysicalMs = pt;
      this.logical = 0;
    } else {
      this.logical += 1;
    }
    return {
      physical_ms: this.lastPhysicalMs,
      logical: this.logical,
      node_id: this.nodeId,
    };
  }

  receive(ptMs: number, remote: HlcTimestamp, maxFutureMs: number): HlcTimestamp {
    const pt = Math.trunc(ptMs);
    if (remote.physical_ms > pt + maxFutureMs) {
      throw new Error(
        `remote HLC physical_ms ${remote.physical_ms} exceeds local ${pt} + maxFutureMs ${maxFutureMs}`,
      );
    }
    const maxPt = Math.max(pt, this.lastPhysicalMs, remote.physical_ms);
    if (maxPt === this.lastPhysicalMs && maxPt === remote.physical_ms) {
      this.logical = Math.max(this.logical, remote.logical) + 1;
    } else if (maxPt === this.lastPhysicalMs) {
      this.logical += 1;
    } else if (maxPt === remote.physical_ms) {
      this.lastPhysicalMs = maxPt;
      this.logical = remote.logical + 1;
    } else {
      this.lastPhysicalMs = maxPt;
      this.logical = 0;
    }
    return {
      physical_ms: this.lastPhysicalMs,
      logical: this.logical,
      node_id: this.nodeId,
    };
  }
}

export type TimSyncState = "LOCKED" | "HOLDOVER" | "FREEWHEEL";
export type ClockConfidenceClass = "A" | "B" | "C" | "D" | "E" | "F";
export type ClockAnomalyFlag = "LARGE_STEP" | "HIGH_JITTER" | "SOURCE_CHANGE" | "SYNC_LOSS";

const CLASS_RANK: Record<ClockConfidenceClass, number> = { A: 1, B: 2, C: 3, D: 4, E: 5, F: 6 };

export function clockClassMeets(actual: ClockConfidenceClass, required: ClockConfidenceClass): boolean {
  return CLASS_RANK[actual] <= CLASS_RANK[required];
}

export class ClockQualityTracker {
  state: TimSyncState = "LOCKED";
  source: string;
  readonly holdoverThreshold: number;
  readonly freewheelThreshold: number;
  consecutiveMisses = 0;
  sampleCount = 0;
  meanOffsetMs = 0;
  m2OffsetMs = 0;
  lastOffsetMs = 0;
  lastSyncMs = 0;
  anomalies: Set<ClockAnomalyFlag> = new Set();

  constructor(source = "ntp", holdoverThreshold = 3, freewheelThreshold = 5) {
    this.source = source;
    this.holdoverThreshold = Math.max(1, holdoverThreshold);
    this.freewheelThreshold = Math.max(this.holdoverThreshold, freewheelThreshold);
  }

  recordSync(source: string, offsetMs: number, syncedAtMs: number): void {
    this.anomalies.clear();
    if (this.source && this.source !== source) {
      this.anomalies.add("SOURCE_CHANGE");
    }
    this.source = source;
    this.consecutiveMisses = 0;
    this.state = "LOCKED";
    this.lastSyncMs = syncedAtMs;
    this.lastOffsetMs = offsetMs;

    if (Math.abs(offsetMs) > 1000) {
      this.anomalies.add("LARGE_STEP");
    }
    if (this.sampleCount >= 3) {
      const sd = this.stddevMs();
      if (sd > 0 && Math.abs(offsetMs - this.meanOffsetMs) > 3 * sd) {
        this.anomalies.add("HIGH_JITTER");
      }
    }
    this.sampleCount += 1;
    const delta = offsetMs - this.meanOffsetMs;
    this.meanOffsetMs += delta / this.sampleCount;
    const delta2 = offsetMs - this.meanOffsetMs;
    this.m2OffsetMs += delta * delta2;
  }

  recordSyncMiss(): void {
    this.consecutiveMisses += 1;
    if (this.consecutiveMisses >= this.freewheelThreshold) {
      this.state = "FREEWHEEL";
      this.anomalies.add("SYNC_LOSS");
    } else if (this.consecutiveMisses >= this.holdoverThreshold) {
      this.state = "HOLDOVER";
    }
  }

  varianceMs(): number {
    return this.sampleCount < 2 ? 0 : Math.max(0, this.m2OffsetMs / (this.sampleCount - 1));
  }

  stddevMs(): number {
    return Math.sqrt(this.varianceMs());
  }

  uncertaintyMs(): number {
    const base = Math.max(this.stddevMs(), Math.abs(this.lastOffsetMs));
    if (this.state === "LOCKED") return base;
    if (this.state === "HOLDOVER") return base + this.consecutiveMisses * 15;
    return Number.POSITIVE_INFINITY;
  }

  confidenceClass(): ClockConfidenceClass {
    if (this.state === "FREEWHEEL") return "F";
    const u = this.uncertaintyMs();
    if (this.source === "ptp" && u < 0.001) return "A";
    if (this.source === "ptp" && u < 1.0) return "B";
    if (this.source === "ntp" && u < 10.0) return "C";
    if (this.source === "ntp" && u < 100.0) return "D";
    return "E";
  }
}

export interface BridgeTimestamp {
  bridge_time_ms: number;
  agent_time_ms: number | null;
  drift_ms: number;
  source: string;
  synced_at: number;
  hlc: HlcTimestamp;
  tim_state: TimSyncState;
  confidence_class: ClockConfidenceClass;
}

export class BridgeClock {
  readonly hlc: HybridLogicalClock;
  readonly quality: ClockQualityTracker;
  private lastMonotonicMs: number;

  constructor(nodeId: string, initialMs: number) {
    const init = Math.max(1, Math.trunc(initialMs));
    this.hlc = new HybridLogicalClock(nodeId, init);
    this.quality = new ClockQualityTracker();
    this.quality.lastSyncMs = init;
    this.lastMonotonicMs = init;
  }

  stamp(source: TimeSource, agentTimeMs: number | null = null): BridgeTimestamp {
    const raw = Math.max(1, Math.trunc(source.nowMs()));
    if (raw > this.lastMonotonicMs) {
      this.lastMonotonicMs = raw;
    }
    const bridgeTimeMs = this.lastMonotonicMs;
    const hlc = this.hlc.tick(bridgeTimeMs);
    const driftMs = agentTimeMs === null ? 0 : Math.abs(agentTimeMs - bridgeTimeMs);
    return {
      bridge_time_ms: bridgeTimeMs,
      agent_time_ms: agentTimeMs,
      drift_ms: driftMs,
      source: this.quality.source,
      synced_at: this.quality.lastSyncMs,
      hlc,
      tim_state: this.quality.state,
      confidence_class: this.quality.confidenceClass(),
    };
  }
}

export class TemporalDeadline {
  readonly id: string;
  readonly deadlineMs: number;
  constructor(id: string, deadlineMs: number) {
    this.id = id;
    this.deadlineMs = deadlineMs;
  }
  isExpired(clock: TimeSource): boolean {
    return clock.nowMs() >= this.deadlineMs;
  }
  remainingMs(clock: TimeSource): number {
    return Math.max(0, this.deadlineMs - clock.nowMs());
  }
}

export class TemporalTimeout {
  readonly id: string;
  readonly timeoutMs: number;
  readonly startedAtMs: number;
  constructor(id: string, timeoutMs: number, clock: TimeSource) {
    if (timeoutMs <= 0) throw new Error("timeoutMs must be positive");
    this.id = id;
    this.timeoutMs = timeoutMs;
    this.startedAtMs = clock.nowMs();
  }
  hasFired(clock: TimeSource): boolean {
    return clock.nowMs() - this.startedAtMs >= this.timeoutMs;
  }
}

export class TemporalSleepResume {
  readonly id: string;
  readonly durationMs: number;
  readonly startedAtMs: number;
  readonly resumeAtMs: number;
  constructor(id: string, durationMs: number, clock: TimeSource) {
    if (durationMs < 0) throw new Error("durationMs must be non-negative");
    this.id = id;
    this.durationMs = durationMs;
    this.startedAtMs = clock.nowMs();
    this.resumeAtMs = this.startedAtMs + durationMs;
  }
  isReady(clock: TimeSource): boolean {
    return clock.nowMs() >= this.resumeAtMs;
  }
}
