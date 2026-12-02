import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { EvidenceLedger } from "./ledger.js";
import type { LedgerEntryType } from "./types.js";
import { deepCanonicalize, type HelicalEvidenceLedger, type VerificationVertex, type WitnessSignature } from "./helix.js";

export interface OfflineEntry {
  seq: number;
  ts: string;
  type: LedgerEntryType;
  data: Record<string, unknown>;
  localHash: string;
  prevLocalHash: string;
}

export interface OfflineMergeResult {
  mergedCount: number;
  branchTipVertexId: string;
  mergeVertexId: string;
  reconciliationVerif: VerificationVertex;
}

export class OfflineLedger {
  private queue: OfflineEntry[] = [];
  private prevHash: string = "offline:0000";
  private seq: number = 0;
  private readonly clock: () => Date;
  private readonly persistPath: string | undefined;

  /** `clock` is the time source for entry timestamps; optional `persistPath` enables crash-durable disk persistence. */
  constructor(options?: { clock?: () => Date; persistPath?: string }) {
    this.clock = options?.clock ?? (() => new Date());
    this.persistPath = options?.persistPath;
    if (this.persistPath && existsSync(this.persistPath)) {
      const raw = readFileSync(this.persistPath, "utf-8").trim();
      if (raw) {
        for (const line of raw.split("\n")) {
          const t = line.trim();
          if (!t) continue;
          const parsed = JSON.parse(t) as OfflineEntry;
          this.queue.push(parsed);
          this.seq = parsed.seq;
          this.prevHash = parsed.localHash;
        }
      }
    }
  }

  private persist(): void {
    if (!this.persistPath) return;
    const parent = dirname(this.persistPath);
    if (!existsSync(parent)) mkdirSync(parent, { recursive: true });
    if (this.queue.length === 0) {
      if (existsSync(this.persistPath)) unlinkSync(this.persistPath);
      return;
    }
    writeFileSync(
      this.persistPath,
      this.queue.map((e) => JSON.stringify(e)).join("\n") + "\n",
      "utf-8",
    );
  }

  append(type: LedgerEntryType, data: Record<string, unknown>): OfflineEntry {
    this.seq++;
    const ts = this.clock().toISOString();
    const payload = this.prevHash + type + JSON.stringify(deepCanonicalize(data));
    const localHash = "offline:" + createHash("sha256").update(payload).digest("hex");

    const entry: OfflineEntry = {
      seq: this.seq,
      ts,
      type,
      data,
      localHash,
      prevLocalHash: this.prevHash,
    };

    this.queue.push(entry);
    this.prevHash = localHash;
    this.persist();
    return entry;
  }

  getQueue(): OfflineEntry[] {
    return [...this.queue];
  }

  clear(): void {
    this.queue = [];
    this.seq = 0;
    this.prevHash = "offline:0000";
    this.persist();
  }

  verifyLocalChain(): boolean {
    let prevHash = "offline:0000";
    for (const entry of this.queue) {
      if (entry.prevLocalHash !== prevHash) return false;
      const payload = entry.prevLocalHash + entry.type + JSON.stringify(deepCanonicalize(entry.data));
      const expected = "offline:" + createHash("sha256").update(payload).digest("hex");
      if (entry.localHash !== expected) return false;
      prevHash = entry.localHash;
    }
    return true;
  }

  size(): number {
    return this.queue.length;
  }

  sync(ledger: EvidenceLedger): { synced: number; errors: string[] } {
    if (!this.verifyLocalChain()) {
      throw new Error("Offline chain integrity check failed");
    }
    const errors: string[] = [];
    let synced = 0;
    for (const entry of this.queue) {
      try {
        ledger.append(entry.type, entry.data);
        synced++;
      } catch (err) {
        errors.push(
          `seq ${entry.seq}: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }
    if (errors.length === 0) {
      this.clear();
    }
    return { synced, errors };
  }

  /**
   * Merge verified offline entries into a Coupled Double-Helix Dual-DAG preserving original
   * timestamps and canonical local hashes, emitting a 2-parent `offline:merge` join vertex
   * on Strand A and sealing a Strand B reconciliation rung.
   */
  mergeIntoHelix(
    helix: HelicalEvidenceLedger,
    options: {
      deviceId: string;
      witnessId?: string;
      mergeTs?: string;
      signatures?: WitnessSignature[];
    },
  ): OfflineMergeResult {
    if (this.queue.length === 0) {
      throw new Error("Offline branch is empty");
    }
    if (!this.verifyLocalChain()) {
      throw new Error("Offline chain integrity check failed (DENY on miss)");
    }

    const priorMainTips = helix.entryTips();
    let branchParents: string[] = priorMainTips.length > 0 && priorMainTips[0] ? [priorMainTips[0]] : [];
    let branchTipVertexId = "";

    for (const item of this.queue) {
      const v = helix.appendEntry({
        ts: item.ts,
        actor_id: `offline:${options.deviceId}`,
        entry_type: item.type,
        parents: branchParents,
        data: {
          offline_device_id: options.deviceId,
          offline_local_hash: item.localHash,
          offline_prev_local_hash: item.prevLocalHash,
          offline_seq: item.seq,
          offline_ts: item.ts,
          payload: item.data,
        },
      });
      branchTipVertexId = v.vertex_id;
      branchParents = [v.vertex_id];
    }

    const mergeParents = [...priorMainTips];
    if (!mergeParents.includes(branchTipVertexId)) {
      mergeParents.push(branchTipVertexId);
    }
    const mergeTs = options.mergeTs ?? this.clock().toISOString();
    const mergeVertex = helix.appendEntry({
      ts: mergeTs,
      actor_id: `reconciler:${options.deviceId}`,
      entry_type: "offline:merge",
      parents: mergeParents,
      data: {
        branch_tip_vertex_id: branchTipVertexId,
        device_id: options.deviceId,
        merged_count: this.queue.length,
      },
    });

    const reconciliationVerif = helix.sealVerificationRung({
      ts: mergeTs,
      kind: "merkle_checkpoint",
      witness_id: options.witnessId ?? "offline-reconciler",
      metadata: {
        offline_device_id: options.deviceId,
        offline_merge_vertex_id: mergeVertex.vertex_id,
        offline_merged_count: this.queue.length,
      },
      ...(options.signatures ? { signatures: options.signatures } : {}),
    });

    const mergedCount = this.queue.length;
    this.clear();
    return {
      mergedCount,
      branchTipVertexId,
      mergeVertexId: mergeVertex.vertex_id,
      reconciliationVerif,
    };
  }
}
