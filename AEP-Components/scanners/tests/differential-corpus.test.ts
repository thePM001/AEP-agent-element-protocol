import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { createDefaultPipeline } from "../lib/pipeline.js";
import { NativeRustScannerBridge } from "../lib/native-bridge.js";

const here = dirname(fileURLToPath(import.meta.url));
const corpusPath = join(here, "corpus", "differential-corpus.json");

interface CorpusCase {
  id: string;
  parts: string[];
  expect_hard_blocked: boolean;
  expect_class?: string;
  must_not_contain_raw?: string;
  must_redact_secret_index?: number;
}

const corpus = JSON.parse(readFileSync(corpusPath, "utf8")) as CorpusCase[];

describe("cross-language differential corpus and ReDoS latency gate", () => {
  const tsPipeline = createDefaultPipeline();

  it("matches every labeled corpus case and never leaks raw secrets or PII", () => {
    expect(corpus.length).toBeGreaterThanOrEqual(30);
    for (const c of corpus) {
      const input = c.parts.join("");
      const res = tsPipeline.scan(input);
      expect(res.hardBlocked, `case ${c.id} findings=${JSON.stringify(res.findings)}`).toBe(
        c.expect_hard_blocked,
      );
      if (c.expect_class) {
        expect(
          res.findings.some((f) => f.scanner === c.expect_class),
          `case ${c.id} expected scanner ${c.expect_class}`,
        ).toBe(true);
      }
      if (c.must_not_contain_raw) {
        for (const f of res.findings) {
          expect(f.match, `case ${c.id} leaked raw PII`).not.toContain(c.must_not_contain_raw);
        }
      }
      if (c.must_redact_secret_index !== undefined) {
        const secret = c.parts.slice(c.must_redact_secret_index).join("");
        for (const f of res.findings) {
          expect(f.match, `case ${c.id} leaked raw secret`).not.toContain(secret);
        }
      }
    }
  });

  it("maintains 100 % hardBlocked parity with native Rust aep-scanners when binary is present", () => {
    const bridge = new NativeRustScannerBridge();
    if (!bridge.isAvailable()) return;
    for (const c of corpus) {
      const input = c.parts.join("");
      const tsRes = tsPipeline.scan(input);
      const rsRes = bridge.scan(input);
      expect(tsRes.hardBlocked, `TS/Rust parity mismatch on ${c.id}`).toBe(rsRes.hardBlocked);
    }
  });

  it("finishes pathological 64 KiB ReDoS inputs well within latency ceiling", () => {
    const adversarial = [
      "a".repeat(65_536),
      `${"a.".repeat(8000)}@${"b.".repeat(8000)}`,
      `<img ${"a".repeat(32_000)} src=x>`,
      `{{${"x".repeat(32_000)}}}`,
      `${"pass" + "word="}${"z".repeat(32_000)}`,
    ];
    for (const payload of adversarial) {
      const start = performance.now();
      tsPipeline.scan(payload);
      const elapsed = performance.now() - start;
      expect(elapsed).toBeLessThan(1000);
    }
  });
});
