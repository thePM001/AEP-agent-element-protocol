import { checkUrl, egressPolicyFromEnv } from "../../../egress-address/lib/egress-address.mjs";
import {
  canonicalJsonString,
  verifyWitnessSignature,
  type HelicalEvidenceLedger,
  type VerificationVertex,
  type WitnessSignature,
} from "./helix.js";

export interface TimestampRequest {
  entryHash: string;
  queuedAt: number;
  token?: string;
}

export interface TimestampQueueOptions {
  tsaUrl?: string;
  batchSize?: number;
  flushIntervalMs?: number;
  /** When true, refuses local/offline simulated tokens if TSA URL is unset or fails (DENY on miss). */
  strictTsa?: boolean;
}

export interface SignedTsaReceipt {
  tsa_id: string;
  target_hash: string;
  issued_at: string;
  serial: string;
  token: string;
  signature: WitnessSignature;
}

/** Canonical signing payload matching Rust `tsa_signing_payload` byte-for-byte. */
export function tsaSigningPayload(
  tsaId: string,
  targetHash: string,
  issuedAt: string,
  serial: string,
): string {
  return canonicalJsonString({
    issued_at: issuedAt,
    serial,
    target_hash: targetHash,
    tsa_id: tsaId,
  });
}

/** Strictly verify a signed TSA receipt against pinned authority keys (DENY on miss). */
export function verifySignedTsaReceipt(
  receipt: SignedTsaReceipt,
  expectedTargetHash: string,
  trustedTsaKeys: Record<string, string>,
): { valid: boolean; reason?: string } {
  const tok = receipt.token.trim();
  if (
    !tok ||
    tok.startsWith("local:") ||
    tok.startsWith("offline:") ||
    tok.startsWith("tsa-failed:")
  ) {
    return { valid: false, reason: `simulated or failed TSA token refused: ${tok}` };
  }
  if (receipt.target_hash !== expectedTargetHash) {
    return {
      valid: false,
      reason: `target_hash mismatch: expected ${expectedTargetHash}, got ${receipt.target_hash}`,
    };
  }
  const pinned = trustedTsaKeys[receipt.tsa_id];
  if (!pinned || pinned.toLowerCase() !== receipt.signature.public_key_hex.toLowerCase()) {
    return { valid: false, reason: `untrusted TSA authority ${receipt.tsa_id}` };
  }
  const payload = tsaSigningPayload(
    receipt.tsa_id,
    receipt.target_hash,
    receipt.issued_at,
    receipt.serial,
  );
  if (!verifyWitnessSignature(payload, receipt.signature)) {
    return { valid: false, reason: `invalid TSA cryptographic signature from ${receipt.tsa_id}` };
  }
  return { valid: true };
}

/** Seal a verified TSA receipt onto Strand B of a `HelicalEvidenceLedger` as a `tsa_witness` vertex. */
export function sealTsaWitnessInHelix(
  helix: HelicalEvidenceLedger,
  receipt: SignedTsaReceipt,
  expectedTargetHash: string,
  trustedTsaKeys: Record<string, string>,
  rungSignatures: WitnessSignature[] = [],
): VerificationVertex {
  const check = verifySignedTsaReceipt(receipt, expectedTargetHash, trustedTsaKeys);
  if (!check.valid) {
    throw new Error(`TSA witness verification failed (DENY on miss): ${check.reason ?? "invalid"}`);
  }
  return helix.sealVerificationRung({
    ts: receipt.issued_at,
    kind: "tsa_witness",
    witness_id: receipt.tsa_id,
    metadata: {
      issued_at: receipt.issued_at,
      serial: receipt.serial,
      target_hash: receipt.target_hash,
      token: receipt.token,
      tsa_id: receipt.tsa_id,
    },
    signatures: rungSignatures,
  });
}

/** HTTP client shape used for TSA requests. */
export type TsaFetch = (url: string, init: RequestInit) => Promise<Response>;

/** Injectable dependencies (time source and HTTP client). */
export interface TimestampQueueDeps {
  /** Milliseconds since epoch. Defaults to Date.now. */
  now?: () => number;
  /** HTTP client used for TSA requests. Defaults to the global fetch. */
  fetchImpl?: TsaFetch;
}

export class TimestampQueue {
  private queue: TimestampRequest[] = [];
  private processed: Map<string, string> = new Map();
  private options: Required<TimestampQueueOptions>;
  private flushTimer: ReturnType<typeof setInterval> | null = null;
  private readonly now: () => number;
  private readonly fetchImpl: TsaFetch;

  constructor(options?: TimestampQueueOptions, deps?: TimestampQueueDeps) {
    this.now = deps?.now ?? (() => Date.now());
    this.fetchImpl = deps?.fetchImpl ?? ((url, init) => fetch(url, init));
    this.options = {
      tsaUrl: options?.tsaUrl ?? "",
      batchSize: options?.batchSize ?? 10,
      flushIntervalMs: options?.flushIntervalMs ?? 5000,
      strictTsa: options?.strictTsa ?? false,
    };
  }

  enqueue(entryHash: string): void {
    this.queue.push({ entryHash, queuedAt: this.now() });
  }

  async flush(): Promise<void> {
    const batch = this.queue.splice(0, this.options.batchSize);
    if (batch.length === 0) return;

    for (const req of batch) {
      try {
        const token = await this.requestTimestamp(req.entryHash);
        req.token = token;
        this.processed.set(req.entryHash, token);
      } catch (err) {
        if (this.options.tsaUrl || this.options.strictTsa) {
          const msg = err instanceof Error ? err.message : String(err);
          this.processed.set(req.entryHash, "tsa-failed:" + msg.slice(0, 80));
        } else {
          this.processed.set(req.entryHash, "offline:" + this.now().toString(36));
        }
      }
    }
  }

  getToken(entryHash: string): string | undefined {
    return this.processed.get(entryHash);
  }

  getPending(): number {
    return this.queue.length;
  }

  getProcessed(): number {
    return this.processed.size;
  }

  startAutoFlush(): void {
    if (this.flushTimer) return;
    this.flushTimer = setInterval(() => this.flush(), this.options.flushIntervalMs);
  }

  stopAutoFlush(): void {
    if (this.flushTimer) {
      clearInterval(this.flushTimer);
      this.flushTimer = null;
    }
  }

  private async requestTimestamp(hash: string): Promise<string> {
    if (!this.options.tsaUrl) {
      if (this.options.strictTsa) {
        throw new Error("strictTsa enabled without configured tsaUrl (DENY on miss)");
      }
      const { createHash } = await import("node:crypto");
      const token = createHash("sha256")
        .update(hash + this.now().toString())
        .digest("hex");
      return "local:" + token.substring(0, 32);
    }

    const { createHash } = await import("node:crypto");
    checkUrl(this.options.tsaUrl, egressPolicyFromEnv());
    const body = JSON.stringify({
      hash,
      algorithm: "sha256",
      requested_at: this.now(),
    });

    const res = await this.fetchImpl(this.options.tsaUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/timestamp-reply, application/json",
      },
      body,
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    });

    if (!res.ok) {
      throw new Error(`TSA rejected request: HTTP ${res.status}`);
    }

    const contentType = (res.headers.get("content-type") ?? "").toLowerCase();
    if (contentType.includes("application/json")) {
      const data = (await res.json()) as { token?: string; timestamp_token?: string };
      const token = (data.token ?? data.timestamp_token ?? "").trim();
      if (!token) {
        throw new Error("TSA JSON reply missing token field");
      }
      return token.startsWith("tsa:") ? token : `tsa:${token}`;
    }

    if (
      !contentType.includes("application/timestamp-reply") &&
      !contentType.includes("application/octet-stream")
    ) {
      throw new Error(`TSA returned unsupported content-type: ${contentType || "none"}`);
    }

    const raw = Buffer.from(await res.arrayBuffer());
    if (raw.length === 0) {
      throw new Error("TSA returned empty timestamp reply");
    }
    const digest = createHash("sha256").update(raw).digest("hex").slice(0, 32);
    return `tsa:${digest}`;
  }
}
