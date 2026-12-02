// =============================================================================
// dynAEP 2.0 Causal Event-Chain Engine (TypeScript parity with crate/src/causal.rs)
// - Sparse Lamport VectorClock (merge, increment, compare, readiness, replay)
// - Canonical SHA-256 event_id & causal parent DAG verification
// - Bounded reorder buffer with HLC deterministic drain & conflict resolution
// =============================================================================

import { createHash } from "node:crypto";
import type { HlcTimestamp } from "./clock.js";
import type { LatticeEvent } from "./lattice/index.js";

export type CausalOrder = "equal" | "before" | "after" | "concurrent";
export type ConflictResolutionMode =
  | "last_write_wins"
  | "optimistic_lock"
  | "deny_concurrent"
  | "merge"
  | "error";
export type BufferDropPolicy = "reject" | "oldest_first" | "lowest_priority" | "spill_durable";

export class VectorClock {
  readonly entries: Record<string, number>;

  constructor(entries: Record<string, number> = {}) {
    const sparse: Record<string, number> = {};
    for (const [k, v] of Object.entries(entries)) {
      if (v > 0) sparse[k] = v;
    }
    this.entries = sparse;
  }

  get(node: string): number {
    return this.entries[node] ?? 0;
  }

  isEmpty(): boolean {
    return Object.keys(this.entries).length === 0;
  }

  increment(node: string): number {
    const next = this.get(node) + 1;
    this.entries[node] = next;
    return next;
  }

  merge(other: VectorClock): VectorClock {
    const out: Record<string, number> = { ...this.entries };
    for (const [k, v] of Object.entries(other.entries)) {
      if (v > (out[k] ?? 0)) out[k] = v;
    }
    return new VectorClock(out);
  }

  compare(other: VectorClock): CausalOrder {
    const keys = new Set([...Object.keys(this.entries), ...Object.keys(other.entries)]);
    let hasLess = false;
    let hasGreater = false;
    for (const k of keys) {
      const a = this.get(k);
      const b = other.get(k);
      if (a < b) hasLess = true;
      else if (a > b) hasGreater = true;
    }
    if (!hasLess && !hasGreater) return "equal";
    if (hasLess && !hasGreater) return "before";
    if (!hasLess && hasGreater) return "after";
    return "concurrent";
  }

  isCausallyReady(eventClock: VectorClock, source: string): boolean {
    if (eventClock.isEmpty() || !Object.hasOwn(eventClock.entries, source)) return false;
    for (const [k, evVal] of Object.entries(eventClock.entries)) {
      const localVal = this.get(k);
      if (k === source) {
        if (evVal !== localVal + 1) return false;
      } else if (evVal > localVal) {
        return false;
      }
    }
    return true;
  }

  isReplay(eventClock: VectorClock, source: string): boolean {
    if (!Object.hasOwn(eventClock.entries, source)) return true;
    return (eventClock.entries[source] ?? 0) <= this.get(source);
  }
}

export function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return Number.isFinite(value) ? String(value) : "null";
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v)).join(",")}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",")}}`;
}

export function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export interface CausalMetadata {
  source_node?: string;
  vector_clock?: Record<string, number>;
  parent_event_ids?: string[];
  target_id?: string;
  expected_parent_event_id?: string;
  priority?: number;
  hlc?: HlcTimestamp;
}

export interface BufferedCausalEvent {
  event: LatticeEvent & { causal?: CausalMetadata };
  enqueuedAtMs: number;
  priority: number;
}

export interface BufferEnqueueResult {
  accepted: boolean;
  action: "buffered" | "dropped_oldest" | "dropped_lowest_priority" | "spilled_durable" | "rejected";
  reason: string;
  evicted?: BufferedCausalEvent;
}

export interface CausalEventRecord {
  event_id: string;
  session_id: string;
  agent_id: string;
  source_node: string;
  action_path: string;
  target_id: string;
  hlc: HlcTimestamp;
  vector_clock: Record<string, number>;
  parent_event_ids: string[];
  payload_sha256: string;
  bridge_ts_ms: number;
  merged_payload?: Record<string, unknown>;
}

export type CausalDecision =
  | { kind: "ready"; mergedPayload?: Record<string, unknown> }
  | { kind: "buffer_future"; reason: string }
  | { kind: "reject"; wall_id: string; reason: string };

export class CausalOrderingEngine {
  readonly nodeId: string;
  localClock = new VectorClock();
  maxReorderBufferSize: number;
  maxReorderWaitMs: number;
  conflictMode: ConflictResolutionMode;
  dropPolicy: BufferDropPolicy;
  reorderBuffer: BufferedCausalEvent[] = [];
  spilledEvents: BufferedCausalEvent[] = [];
  bufferDrops = 0;
  bufferSpills = 0;
  bufferExpirations = 0;
  committedEvents: Map<string, CausalEventRecord> = new Map();
  targetStates: Map<
    string,
    {
      lastEventId: string;
      vectorClock: VectorClock;
      hlc: HlcTimestamp;
      agentId: string;
      lastPayload: Record<string, unknown>;
    }
  > = new Map();

  constructor(
    nodeId = "dynaep-bridge",
    opts: {
      maxReorderBufferSize?: number;
      maxReorderWaitMs?: number;
      conflictMode?: ConflictResolutionMode;
      dropPolicy?: BufferDropPolicy;
    } = {},
  ) {
    this.nodeId = nodeId;
    this.maxReorderBufferSize = opts.maxReorderBufferSize ?? 64;
    this.maxReorderWaitMs = opts.maxReorderWaitMs ?? 200;
    this.conflictMode = opts.conflictMode ?? "last_write_wins";
    this.dropPolicy = opts.dropPolicy ?? "reject";
  }

  /** Enqueue an out-of-order event obeying the configured BufferDropPolicy. */
  enqueueBuffered(
    event: LatticeEvent & { causal?: CausalMetadata },
    enqueuedAtMs: number,
  ): BufferEnqueueResult {
    const priority =
      typeof event.causal?.priority === "number" && Number.isFinite(event.causal.priority)
        ? event.causal.priority
        : 0;
    const item: BufferedCausalEvent = { event, enqueuedAtMs, priority };

    if (this.reorderBuffer.length < this.maxReorderBufferSize) {
      this.reorderBuffer.push(item);
      return { accepted: true, action: "buffered", reason: "buffered out-of-order causal event" };
    }

    switch (this.dropPolicy) {
      case "reject":
        return {
          accepted: false,
          action: "rejected",
          reason: `reorder buffer full (${this.reorderBuffer.length}/${this.maxReorderBufferSize})`,
        };
      case "oldest_first": {
        const evicted = this.reorderBuffer.shift();
        this.bufferDrops += 1;
        this.reorderBuffer.push(item);
        return {
          accepted: true,
          action: "dropped_oldest",
          reason: "evicted oldest buffered event to admit incoming event",
          ...(evicted ? { evicted } : {}),
        };
      }
      case "lowest_priority": {
        let lowestIdx = 0;
        for (let i = 1; i < this.reorderBuffer.length; i++) {
          if (this.reorderBuffer[i]!.priority < this.reorderBuffer[lowestIdx]!.priority) {
            lowestIdx = i;
          }
        }
        const lowest = this.reorderBuffer[lowestIdx]!;
        if (priority >= lowest.priority) {
          this.reorderBuffer.splice(lowestIdx, 1);
          this.bufferDrops += 1;
          this.reorderBuffer.push(item);
          return {
            accepted: true,
            action: "dropped_lowest_priority",
            reason: `evicted lower-priority buffered event (priority ${lowest.priority} <= ${priority})`,
            evicted: lowest,
          };
        }
        this.bufferDrops += 1;
        return {
          accepted: false,
          action: "dropped_lowest_priority",
          reason: `dropped incoming event (priority ${priority} < buffer minimum ${lowest.priority})`,
        };
      }
      case "spill_durable": {
        this.spilledEvents.push(item);
        this.bufferSpills += 1;
        return {
          accepted: true,
          action: "spilled_durable",
          reason: `spilled out-of-order event to durable spill queue (spilled=${this.spilledEvents.length})`,
        };
      }
    }
  }

  /** Expire buffered events that exceeded maxReorderWaitMs. */
  expireBuffered(nowMs: number): BufferedCausalEvent[] {
    const expired: BufferedCausalEvent[] = [];
    const retained: BufferedCausalEvent[] = [];
    for (const entry of this.reorderBuffer) {
      if (nowMs - entry.enqueuedAtMs > this.maxReorderWaitMs) {
        expired.push(entry);
        this.bufferExpirations += 1;
      } else {
        retained.push(entry);
      }
    }
    this.reorderBuffer = retained;
    return expired;
  }

  /** Move spilled events back into the reorder buffer up to capacity and return recovered items. */
  recoverSpilledEvents(): BufferedCausalEvent[] {
    const recovered: BufferedCausalEvent[] = [];
    while (this.spilledEvents.length > 0 && this.reorderBuffer.length < this.maxReorderBufferSize) {
      const next = this.spilledEvents.shift()!;
      this.reorderBuffer.push(next);
      recovered.push(next);
    }
    return recovered;
  }

  /** Drain all causally ready events from the reorder buffer in deterministic order. */
  takeReadyBuffered(hlc: HlcTimestamp): BufferedCausalEvent[] {
    const ready: BufferedCausalEvent[] = [];
    const remaining: BufferedCausalEvent[] = [];
    // Sort deterministically by (enqueuedAtMs, action_path)
    const sorted = [...this.reorderBuffer].sort(
      (a, b) => a.enqueuedAtMs - b.enqueuedAtMs || a.event.action_path.localeCompare(b.event.action_path),
    );
    for (const entry of sorted) {
      const dec = this.evaluate(entry.event, hlc);
      if (dec.kind === "ready") {
        ready.push(entry);
      } else {
        remaining.push(entry);
      }
    }
    this.reorderBuffer = remaining;
    return ready;
  }

  evaluate(event: LatticeEvent & { causal?: CausalMetadata }, hlc: HlcTimestamp): CausalDecision {
    const meta = event.causal;
    if (!meta) return { kind: "ready" };
    const source = meta.source_node || event.agent_id || this.nodeId;
    const evVc = new VectorClock(meta.vector_clock ?? {});

    if (!evVc.isEmpty()) {
      if (!Object.hasOwn(evVc.entries, source)) {
        return { kind: "reject", wall_id: "causal.vector_clock", reason: `vector clock missing entry for '${source}'` };
      }
      if (this.localClock.isReplay(evVc, source)) {
        return {
          kind: "reject",
          wall_id: "causal.replay",
          reason: `causal replay/regression from '${source}': got ${evVc.get(source)}, expected >= ${this.localClock.get(source) + 1}`,
        };
      }
      if (!this.localClock.isCausallyReady(evVc, source)) {
        if (this.reorderBuffer.length >= this.maxReorderBufferSize && this.dropPolicy === "reject") {
          return {
            kind: "reject",
            wall_id: "causal.buffer_capacity",
            reason: `reorder buffer full (${this.reorderBuffer.length}/${this.maxReorderBufferSize})`,
          };
        }
        return { kind: "buffer_future", reason: `out-of-order causal event from '${source}'` };
      }
    }

    const missingParents = (meta.parent_event_ids ?? []).filter((pid) => !this.committedEvents.has(pid));
    if (missingParents.length > 0) {
      return {
        kind: "reject",
        wall_id: "causal.parent_events",
        reason: `missing causal parent_event_ids: ${missingParents.join(", ")}`,
      };
    }

    if (meta.target_id) {
      const prev = this.targetStates.get(meta.target_id);
      if (prev) {
        if (this.conflictMode === "optimistic_lock") {
          if (meta.expected_parent_event_id !== prev.lastEventId) {
            return {
              kind: "reject",
              wall_id: "causal.conflict",
              reason: `optimistic lock conflict on '${meta.target_id}'`,
            };
          }
        } else if (!evVc.isEmpty() && !prev.vectorClock.isEmpty() && prev.vectorClock.compare(evVc) === "concurrent") {
          if (this.conflictMode === "deny_concurrent" || this.conflictMode === "error") {
            return {
              kind: "reject",
              wall_id: "causal.conflict",
              reason: `concurrent write conflict on '${meta.target_id}' denied (${this.conflictMode})`,
            };
          }
          const incomingWins =
            hlc.physical_ms > prev.hlc.physical_ms ||
            (hlc.physical_ms === prev.hlc.physical_ms && hlc.logical > prev.hlc.logical) ||
            (hlc.physical_ms === prev.hlc.physical_ms &&
              hlc.logical === prev.hlc.logical &&
              (event.agent_id ?? "") > prev.agentId);
          if (this.conflictMode === "merge") {
            const mergedPayload: Record<string, unknown> = { ...prev.lastPayload };
            const conflictKeys: string[] = [];
            for (const [k, v] of Object.entries(event.payload ?? {})) {
              if (!Object.hasOwn(prev.lastPayload, k)) {
                mergedPayload[k] = v;
              } else if (canonicalJson(prev.lastPayload[k]) !== canonicalJson(v)) {
                conflictKeys.push(k);
                if (incomingWins) mergedPayload[k] = v;
              }
            }
            if (conflictKeys.length > 0) {
              mergedPayload._merged_conflict_keys = conflictKeys.sort();
            }
            return { kind: "ready", mergedPayload };
          }
          if (!incomingWins) {
            return {
              kind: "reject",
              wall_id: "causal.conflict",
              reason: `LWW conflict on '${meta.target_id}' lost to '${prev.lastEventId}'`,
            };
          }
        }
      }
    }

    return { kind: "ready" };
  }

  commit(
    sessionId: string,
    event: LatticeEvent & { causal?: CausalMetadata },
    hlc: HlcTimestamp,
    bridgeTsMs: number,
    mergedPayload?: Record<string, unknown>,
  ): CausalEventRecord {
    const meta = event.causal;
    const sourceNode = meta?.source_node || event.agent_id || this.nodeId;
    const evVc = new VectorClock(meta?.vector_clock ?? {});
    const merged = evVc.isEmpty()
      ? (() => {
          const next = new VectorClock(this.localClock.entries);
          next.increment(sourceNode);
          return next;
        })()
      : this.localClock.merge(evVc);
    this.localClock = merged;

    const effectivePayload = mergedPayload ?? event.payload ?? {};
    const parentIds = [...(meta?.parent_event_ids ?? [])].sort();
    const payloadSha = sha256Hex(canonicalJson(effectivePayload));
    const eventId = sha256Hex(
      canonicalJson({
        session_id: sessionId,
        agent_id: event.agent_id ?? "",
        source_node: sourceNode,
        action_path: event.action_path,
        hlc,
        vector_clock: merged.entries,
        parent_event_ids: parentIds,
        payload_sha256: payloadSha,
      }),
    );

    const rec: CausalEventRecord = {
      event_id: eventId,
      session_id: sessionId,
      agent_id: event.agent_id ?? "",
      source_node: sourceNode,
      action_path: event.action_path,
      target_id: meta?.target_id ?? "",
      hlc,
      vector_clock: { ...merged.entries },
      parent_event_ids: parentIds,
      payload_sha256: payloadSha,
      bridge_ts_ms: bridgeTsMs,
      ...(mergedPayload ? { merged_payload: mergedPayload } : {}),
    };
    this.committedEvents.set(eventId, rec);
    if (rec.target_id) {
      this.targetStates.set(rec.target_id, {
        lastEventId: eventId,
        vectorClock: merged,
        hlc,
        agentId: rec.agent_id,
        lastPayload: { ...effectivePayload },
      });
    }
    return rec;
  }

  /** Restore vector clock and committed records from durable startup checkpoint. */
  restoreFromCheckpoint(
    vectorClockEntries: Record<string, number>,
    committed: CausalEventRecord[],
  ): void {
    this.localClock = new VectorClock(vectorClockEntries);
    this.committedEvents.clear();
    this.targetStates.clear();
    for (const rec of committed) {
      this.committedEvents.set(rec.event_id, rec);
      if (rec.target_id) {
        this.targetStates.set(rec.target_id, {
          lastEventId: rec.event_id,
          vectorClock: new VectorClock(rec.vector_clock),
          hlc: rec.hlc,
          agentId: rec.agent_id,
          lastPayload: rec.merged_payload ? { ...rec.merged_payload } : {},
        });
      }
    }
  }
}
