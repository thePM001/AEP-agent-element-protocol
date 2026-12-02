/**
 * AEP Economics - Component 12 (Scanners) and Egress Address Guard
 * Validates x402 facilitator URLs (HTTPS + SSRF CIDR deny + Scanners),
 * scans inbound HTTP 402 challenges, normalizes inputs for token estimation
 * and redacts secrets/PII from errors, logs and Evidence Ledger payloads.
 */

import { createHash } from "node:crypto";
import { createDefaultPipeline, normalizeForScanning } from "../../scanners/lib/pipeline.js";
import { checkUrl } from "../../egress-address/lib/egress-address.mjs";

const defaultScanner = createDefaultPipeline();

function maskWithHash(raw: string, label: string): string {
  const digest = createHash("sha256").update(raw, "utf8").digest("hex").slice(0, 12);
  return `[REDACTED:${label}:${digest}]`;
}

export function normalizeTextForCost(text: string): string {
  return normalizeForScanning(text);
}

export function validateFacilitatorUrl(rawUrl: string): { ok: true } | { ok: false; reason: string } {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { ok: false, reason: "facilitator_url is empty (DENY on miss)" };
  }
  if (!trimmed.startsWith("https://")) {
    return { ok: false, reason: "facilitator_url must use https:// scheme" };
  }
  try {
    checkUrl(trimmed, { allowLoopback: false, allowPrivate: false });
  } catch (err) {
    return {
      ok: false,
      reason: `facilitator_url blocked by egress-address: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  const scan = defaultScanner.scan(trimmed);
  const hard = scan.findings.filter((f) => f.severity === "hard");
  if (hard.length > 0) {
    const cats = Array.from(new Set(hard.map((f) => f.category))).join(", ");
    return { ok: false, reason: `facilitator_url blocked by content scanners: ${cats}` };
  }
  return { ok: true };
}

export function scanX402Challenge(payload: string): { ok: true } | { ok: false; reason: string } {
  const scan = defaultScanner.scan(payload);
  const hard = scan.findings.filter((f) => f.severity === "hard");
  if (hard.length > 0) {
    const cats = Array.from(new Set(hard.map((f) => f.category))).join(", ");
    return { ok: false, reason: `HTTP 402 challenge blocked by content scanners: ${cats}` };
  }
  return { ok: true };
}

export function redactBillingText(raw: string): string {
  const scan = defaultScanner.scan(raw);
  const hasSensitive = scan.findings.some((f) => {
    const cat = f.category.toLowerCase();
    const sc = f.scanner.toLowerCase();
    return cat.includes("secret") || cat.includes("pii") || sc.includes("secret") || sc.includes("pii");
  });
  let out = raw;
  if (
    hasSensitive ||
    out.includes("Bearer ") ||
    out.includes("sk-") ||
    out.includes("service_key") ||
    out.includes("hmac_secret") ||
    out.includes("facilitator_token")
  ) {
    out = maskWithHash(out, "economics_secret");
  }
  return out.length > 200 ? out.slice(0, 200) : out;
}

export function redactRecord(input: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(input)) {
    const klc = k.toLowerCase();
    if (
      klc.includes("secret") ||
      klc.includes("token") ||
      klc.includes("api_key") ||
      klc.includes("service_key") ||
      klc.includes("password")
    ) {
      out[k] = typeof v === "string" ? maskWithHash(v, "economics_secret") : "[REDACTED:economics_secret]";
      continue;
    }
    if (typeof v === "string") {
      const scan = defaultScanner.scan(v);
      const sensitive = scan.findings.some((f) => {
        const c = f.category.toLowerCase();
        const sc = f.scanner.toLowerCase();
        return c.includes("secret") || c.includes("pii") || sc.includes("secret") || sc.includes("pii");
      });
      out[k] = sensitive || v.includes("Bearer ") || v.includes("sk-") ? maskWithHash(v, "economics_secret") : v;
    } else if (v && typeof v === "object" && !Array.isArray(v)) {
      out[k] = redactRecord(v as Record<string, unknown>);
    } else {
      out[k] = v;
    }
  }
  return out;
}
