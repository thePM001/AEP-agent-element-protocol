import { describe, expect, it, vi } from "vitest";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

vi.mock("../lib/cca-writing-validator.mjs", () => ({
  validateCcaChatWritingDraft: () => ({
    ok: true,
    violations: [],
    greeting_mode: false,
    rules_checked: [],
  }),
  assertCcaChatWritingDraft: () => undefined,
}));

const { releaseCcaReplyViaHyperlattice } = await import("../lib/cca-governed-release.mjs");
const { buildBridgeConfigFromDynaep } = await import("../lib/dynaep-bridge-config.mjs");

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, "..", "..", "..");

describe("CCA governed release and dynAEP bridge config wiring", () => {
  it("reports dock_audit_ok=false when dock audit did not run and computes real SHA-256 released_text_digest", async () => {
    const tempRoot = mkdtempSync(join(tmpdir(), "cca-release-"));
    try {
      const gapDir = join(tempRoot, "AEP-Components/hyperlattice/policies/reference");
      mkdirSync(gapDir, { recursive: true });
      writeFileSync(
        join(gapDir, "cca-writing-chat.gap"),
        [
          "address:",
          "  domain: aep.reference.writing",
          "  id: cca-writing-chat",
          "metadata:",
          "  wrap: cca",
          "pattern:",
          "  invariants:",
          "    - expr: english_only",
          "      severity: hard",
          "",
        ].join("\n"),
        "utf8",
      );

      const text = "Governed release body.";
      const expectedDigest = `sha256:${createHash("sha256").update(text, "utf8").digest("hex")}`;

      const out = await releaseCcaReplyViaHyperlattice(text, {
        mode: "chat",
        socketBase: "",
        repoRoot: tempRoot,
        env: { ...process.env, AEP_GAP_ENGINE_URL: "", AEP_LATTICE_STRICT: "0" },
      });

      expect(out.hyperlattice_validation.ok).toBe(true);
      expect(out.hyperlattice_validation.dock_audit_ok).toBe(false);
      expect(out.hyperlattice_validation.governed_by).not.toContain("validation_engine_dock");
      expect(out.hyperlattice_validation.released_text_digest).toBe(expectedDigest);
    } finally {
      rmSync(tempRoot, { recursive: true, force: true });
    }
  });

  it("forwards causal_ordering, conflict_resolution, forecast and lattice_memory from config.dynaep", () => {
    const cfg = buildBridgeConfigFromDynaep(
      {
        enabled: true,
        lattice_registry: "AEP-Components/dynAEP/registries/aep-lattice.yaml",
        causal_ordering: {
          enabled: true,
          max_reorder_buffer_size: 128,
          max_reorder_wait_ms: 500,
          conflict_resolution: "merge",
          drop_policy: "spill_durable",
          persistence: { enabled: true, backend: "file", path: "/tmp/test-causal.jsonl" },
        },
        forecast: {
          enabled: true,
          context_window: 32,
          anomaly_threshold: 2.5,
          anomaly_action: "warn",
        },
        lattice_memory: {
          enabled: true,
          max_attractors: 512,
        },
      },
      REPO_ROOT,
    );

    expect(cfg).not.toBeNull();
    expect(cfg.causal_ordering).toMatchObject({
      enabled: true,
      max_reorder_buffer_size: 128,
      max_reorder_wait_ms: 500,
      conflict_resolution: "merge",
      drop_policy: "spill_durable",
    });
    expect(cfg.conflict_resolution).toEqual({ mode: "merge" });
    expect(cfg.forecast).toMatchObject({
      enabled: true,
      context_window: 32,
      anomaly_threshold: 2.5,
    });
    expect(cfg.lattice_memory).toMatchObject({ enabled: true, max_attractors: 512 });
  });
});
