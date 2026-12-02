// =============================================================================
// dynAEP Lattice Health Figures & Evidence Ledger Persistence
// Tracks parent wait, buffer fill ratio, expirations, drops/spills,
// forecast anomalies and validation hook latency.
// =============================================================================

import { canonicalJson, sha256Hex } from "./causal.js";
import type { EvidenceLedgerSink } from "./governance.js";

export interface LatticeHealthFigures {
  events_processed: number;
  events_admitted: number;
  events_denied: number;
  events_buffered: number;
  parent_wait_count: number;
  parent_wait_avg_ms: number;
  buffer_depth: number;
  buffer_capacity: number;
  buffer_fill_ratio: number;
  buffer_expirations: number;
  buffer_drops: number;
  buffer_spills: number;
  forecast_anomalies: number;
  hook_invocations: number;
  hook_latency_avg_ms: number;
  hook_latency_max_ms: number;
  updated_at_ms: number;
}

export interface LatticeHealthLedgerEntry {
  kind: "dynaep:lattice_health";
  node_id: string;
  session_id: string;
  figures: LatticeHealthFigures;
  recorded_at_ms: number;
  entry_sha256: string;
}

export class LatticeHealthTracker {
  private eventsProcessed = 0;
  private eventsAdmitted = 0;
  private eventsDenied = 0;
  private eventsBuffered = 0;
  private parentWaitCount = 0;
  private parentWaitTotalMs = 0;
  private bufferDepth = 0;
  private bufferCapacity = 64;
  private bufferExpirations = 0;
  private bufferDrops = 0;
  private bufferSpills = 0;
  private forecastAnomalies = 0;
  private hookInvocations = 0;
  private hookLatencyTotalMs = 0;
  private hookLatencyMaxMs = 0;
  private updatedAtMs = 0;
  private readonly ledgerSink: EvidenceLedgerSink | undefined;
  readonly flushedEntries: LatticeHealthLedgerEntry[] = [];

  constructor(opts: { bufferCapacity?: number; ledgerSink?: EvidenceLedgerSink } = {}) {
    this.bufferCapacity = Math.max(1, opts.bufferCapacity ?? 64);
    this.ledgerSink = opts.ledgerSink;
  }

  recordEvent(
    outcome: "admitted" | "denied" | "buffered",
    nowMs: number,
    opts?: {
      parentWaitMs?: number;
      bufferDepth?: number;
      bufferCapacity?: number;
      hookLatencyMs?: number;
      forecastAnomalous?: boolean;
    },
  ): void {
    this.eventsProcessed += 1;
    if (outcome === "admitted") this.eventsAdmitted += 1;
    else if (outcome === "denied") this.eventsDenied += 1;
    else this.eventsBuffered += 1;

    if (opts?.parentWaitMs !== undefined && opts.parentWaitMs >= 0) {
      this.parentWaitCount += 1;
      this.parentWaitTotalMs += opts.parentWaitMs;
    }
    if (opts?.bufferDepth !== undefined) this.bufferDepth = opts.bufferDepth;
    if (opts?.bufferCapacity !== undefined && opts.bufferCapacity > 0) {
      this.bufferCapacity = opts.bufferCapacity;
    }
    if (opts?.hookLatencyMs !== undefined && opts.hookLatencyMs >= 0) {
      this.hookInvocations += 1;
      this.hookLatencyTotalMs += opts.hookLatencyMs;
      if (opts.hookLatencyMs > this.hookLatencyMaxMs) {
        this.hookLatencyMaxMs = opts.hookLatencyMs;
      }
    }
    if (opts?.forecastAnomalous) {
      this.forecastAnomalies += 1;
    }
    this.updatedAtMs = nowMs;
  }

  syncBufferStats(stats: {
    depth: number;
    capacity: number;
    expirations: number;
    drops: number;
    spills: number;
  }, nowMs: number): void {
    this.bufferDepth = stats.depth;
    this.bufferCapacity = Math.max(1, stats.capacity);
    this.bufferExpirations = stats.expirations;
    this.bufferDrops = stats.drops;
    this.bufferSpills = stats.spills;
    this.updatedAtMs = nowMs;
  }

  snapshot(): LatticeHealthFigures {
    const fill = this.bufferCapacity > 0 ? this.bufferDepth / this.bufferCapacity : 0;
    return {
      events_processed: this.eventsProcessed,
      events_admitted: this.eventsAdmitted,
      events_denied: this.eventsDenied,
      events_buffered: this.eventsBuffered,
      parent_wait_count: this.parentWaitCount,
      parent_wait_avg_ms:
        this.parentWaitCount > 0 ? Number((this.parentWaitTotalMs / this.parentWaitCount).toFixed(3)) : 0,
      buffer_depth: this.bufferDepth,
      buffer_capacity: this.bufferCapacity,
      buffer_fill_ratio: Number(fill.toFixed(4)),
      buffer_expirations: this.bufferExpirations,
      buffer_drops: this.bufferDrops,
      buffer_spills: this.bufferSpills,
      forecast_anomalies: this.forecastAnomalies,
      hook_invocations: this.hookInvocations,
      hook_latency_avg_ms:
        this.hookInvocations > 0 ? Number((this.hookLatencyTotalMs / this.hookInvocations).toFixed(3)) : 0,
      hook_latency_max_ms: Number(this.hookLatencyMaxMs.toFixed(3)),
      updated_at_ms: this.updatedAtMs,
    };
  }

  /** Persist current lattice health figures into the Evidence Ledger sink. */
  flushToLedger(
    nodeId: string,
    sessionId: string,
    nowMs: number = Date.now(),
    overrideSink?: EvidenceLedgerSink,
  ): LatticeHealthLedgerEntry {
    const figures = this.snapshot();
    const body = {
      kind: "dynaep:lattice_health" as const,
      node_id: nodeId,
      session_id: sessionId,
      figures,
      recorded_at_ms: nowMs,
    };
    const entry: LatticeHealthLedgerEntry = {
      ...body,
      entry_sha256: sha256Hex(canonicalJson(body)),
    };
    this.flushedEntries.push(entry);
    if (this.flushedEntries.length > 500) {
      this.flushedEntries.shift();
    }
    (overrideSink ?? this.ledgerSink)?.append(entry as unknown as Record<string, unknown>);
    return entry;
  }
}
