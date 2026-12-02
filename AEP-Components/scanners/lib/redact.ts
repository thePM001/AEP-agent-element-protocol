// AEP 2.9 - Deterministic Redaction Helpers for Secrets and PII.
// Raw secrets and PII values are redacted before leaving any scanner.

import { createHash } from "node:crypto";

function shortHash(raw: string): string {
  return createHash("sha256").update(raw, "utf8").digest("hex").slice(0, 8);
}

export function redactSecretMatch(raw: string): string {
  const tag = shortHash(raw);
  if (raw.length <= 8) return `[REDACTED_SECRET:${tag}][REDACTED]`;
  return `${raw.slice(0, 4)}...${tag}[REDACTED]`;
}

export function redactPiiMatch(raw: string, category: string): string {
  const tag = shortHash(raw);
  if (category === "pii:email") {
    const at = raw.indexOf("@");
    if (at > 0) {
      return `${raw.slice(0, 1)}***${raw.slice(at)}[REDACTED_PII:${tag}]`;
    }
  }
  if (category === "pii:credit_card" || category === "pii:phone" || category === "pii:national_id") {
    if (raw.length > 4) {
      return `***${raw.slice(-4)}[REDACTED_PII:${tag}]`;
    }
  }
  return `[REDACTED_PII:${tag}]`;
}
