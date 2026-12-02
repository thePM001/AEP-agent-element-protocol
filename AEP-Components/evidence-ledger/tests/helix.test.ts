import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { generateKeyPairSync, sign } from "node:crypto";
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { EvidenceLedger } from "../lib/ledger/ledger.js";
import { Rfc6962MerkleTree } from "../lib/ledger/merkle.js";
import {
  HelicalEvidenceLedger,
  validateSessionId,
  type WitnessSignature,
} from "../lib/ledger/helix.js";
import { OfflineLedger } from "../lib/ledger/offline.js";
import {
  sealTsaWitnessInHelix,
  tsaSigningPayload,
  verifySignedTsaReceipt,
  TimestampQueue,
} from "../lib/ledger/timestamp.js";
import { RollbackManager } from "../lib/rollback/manager.js";
import { ProofBundleBuilder } from "../../proof-bundle/lib/builder.js";
import { ProofBundleVerifier } from "../../proof-bundle/lib/verifier.js";
import { AgentIdentityManager } from "../../identity/lib/manager.js";
import { AEPTelemetryExporter } from "../../telemetry/lib/otel-exporter.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const VECTORS_PATH = resolve(HERE, "../../conformance/vectors/v1/evidence-ledger-helix.json");

function makeEd25519Witness(witnessId: string): {
  publicHex: string;
  signMsg: (msg: string) => WitnessSignature;
} {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const spkiDer = publicKey.export({ format: "der", type: "spki" });
  const rawPub = spkiDer.subarray(spkiDer.length - 32);
  const publicHex = rawPub.toString("hex");
  return {
    publicHex,
    signMsg: (msg: string) => ({
      algorithm: "Ed25519",
      witness_id: witnessId,
      public_key_hex: publicHex,
      signature_hex: sign(null, Buffer.from(msg, "utf-8"), privateKey).toString("hex"),
    }),
  };
}

describe("AEP 2.9 Component 09 Coupled Double-Helix Dual-DAG", () => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "aep-helix-"));
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it("passes all cross-language golden conformance vectors from evidence-ledger-helix.json", () => {
    const raw = JSON.parse(readFileSync(VECTORS_PATH, "utf-8")) as {
      suite: string;
      cases: Array<{ id: string; input: Record<string, unknown>; expect: Record<string, unknown> }>;
    };
    expect(raw.suite).toBe("evidence-ledger-helix");

    for (const c of raw.cases) {
      const kind = String(c.input.kind ?? "");
      if (kind === "session_id_guard") {
        let valid = true;
        try {
          validateSessionId(String(c.input.session_id ?? ""));
        } catch {
          valid = false;
        }
        expect({ valid }, c.id).toEqual(c.expect);
      } else if (kind === "rfc6962_tail_guard") {
        const leaves = (c.input.leaves as string[]) ?? [];
        const tree = new Rfc6962MerkleTree(leaves);
        const root = tree.getRoot();
        const dupRoot = Rfc6962MerkleTree.computeRoot([...leaves, leaves.at(-1) ?? ""]);
        const allOk = leaves.every((leaf, i) =>
          Rfc6962MerkleTree.verifyProof(leaf, tree.generateProof(i), root),
        );
        expect(
          {
            root_len: root.length,
            tail_dup_differs: root !== dupRoot,
            all_inclusion_proofs_valid: allOk,
          },
          c.id,
        ).toEqual(c.expect);
      } else if (kind === "rfc6962_consistency") {
        const leaves = (c.input.leaves as string[]) ?? [];
        const oldSize = Number(c.input.old_size ?? 0);
        const oldRoot = Rfc6962MerkleTree.computeRoot(leaves.slice(0, oldSize));
        const tree = new Rfc6962MerkleTree(leaves);
        const newRoot = tree.getRoot();
        const proof = tree.generateConsistencyProof(oldSize);
        const valid = Rfc6962MerkleTree.verifyConsistencyProof(
          oldRoot,
          oldSize,
          newRoot,
          leaves.length,
          proof,
        );
        const badOld = (oldRoot.startsWith("0") ? "1" : "0") + oldRoot.slice(1);
        const tamperedRejected = !Rfc6962MerkleTree.verifyConsistencyProof(
          badOld,
          oldSize,
          newRoot,
          leaves.length,
          proof,
        );
        expect({ valid, tampered_old_root_rejected: tamperedRejected }, c.id).toEqual(c.expect);
      } else if (kind === "helix_lifecycle") {
        const sid = String(c.input.session_id ?? "conformance");
        const maxPitch = Number(c.input.max_pitch ?? 4);
        const ledger = new HelicalEvidenceLedger({ sessionId: sid, maxUnverifiedPitch: maxPitch });
        const e1 = ledger.appendEntry({
          ts: "2026-12-02T08:00:00.000Z",
          actor_id: "agent-a",
          entry_type: "session:start",
          data: { policy: "strict" },
        });
        ledger.appendEntry({
          ts: "2026-12-02T08:00:01.000Z",
          actor_id: "agent-a",
          entry_type: "action:evaluate",
          parents: [e1.vertex_id],
          data: { decision: "allow" },
          tokens: { input: 10, output: 5, total: 15 },
        });
        ledger.appendEntry({
          ts: "2026-12-02T08:00:01.500Z",
          actor_id: "agent-b",
          entry_type: "model:call",
          parents: [e1.vertex_id],
          data: { provider: "local" },
        });
        let equivRejected = false;
        try {
          ledger.appendEntry({
            ts: "2026-12-02T08:00:01.600Z",
            actor_id: "agent-a",
            entry_type: "action:evaluate",
            parents: [e1.vertex_id],
            data: { decision: "forged-fork" },
          });
        } catch {
          equivRejected = true;
        }
        ledger.sealVerificationRung({
          ts: "2026-12-02T08:00:02.000Z",
          kind: "merkle_checkpoint",
          witness_id: "witness-1",
          metadata: { turn: 1 },
        });
        ledger.appendEntry({
          ts: "2026-12-02T08:00:03.000Z",
          actor_id: "agent-a",
          entry_type: "workflow:phase_verdict",
          data: { joined: true },
        });
        ledger.sealVerificationRung({
          ts: "2026-12-02T08:00:04.000Z",
          kind: "merkle_checkpoint",
          witness_id: "witness-2",
          metadata: { turn: 2 },
        });
        const rep = ledger.verifyHelix();

        const savedTok = ledger.entries[1]?.tokens;
        if (ledger.entries[1]) {
          ledger.entries[1].tokens = { input: 999, output: 999, total: 1998 };
        }
        const tokRejected = !ledger.verifyHelix().valid;
        if (ledger.entries[1]) {
          if (savedTok !== undefined) ledger.entries[1].tokens = savedTok;
        }

        const savedTs = ledger.entries[0]?.ts ?? "";
        if (ledger.entries[0]) ledger.entries[0].ts = "2099-01-01T00:00:00.000Z";
        const tsRejected = !ledger.verifyHelix().valid;
        if (ledger.entries[0]) ledger.entries[0].ts = savedTs;

        expect(
          {
            valid: rep.valid,
            acyclic_union: rep.acyclic_union,
            entry_count: rep.entry_count,
            verif_count: rep.verif_count,
            unverified_pitch: rep.unverified_pitch,
            latest_helical_turn: rep.latest_helical_turn,
            max_causal_depth: rep.max_causal_depth,
            tampered_tokens_rejected: tokRejected,
            tampered_ts_rejected: tsRejected,
            equivocation_rejected: equivRejected,
          },
          c.id,
        ).toEqual(c.expect);
      } else if (kind === "helix_pitch_overflow") {
        const sid = String(c.input.session_id ?? "pitch");
        const maxPitch = Number(c.input.max_pitch ?? 2);
        const ledger = new HelicalEvidenceLedger({ sessionId: sid, maxUnverifiedPitch: maxPitch });
        ledger.appendEntry({
          ts: "2026-12-02T08:00:00.000Z",
          actor_id: "agent-a",
          entry_type: "action:evaluate",
          data: { i: 0 },
        });
        ledger.appendEntry({
          ts: "2026-12-02T08:00:01.000Z",
          actor_id: "agent-a",
          entry_type: "action:evaluate",
          data: { i: 1 },
        });
        let thirdRefused = false;
        try {
          ledger.appendEntry({
            ts: "2026-12-02T08:00:02.000Z",
            actor_id: "agent-a",
            entry_type: "action:evaluate",
            data: { i: 2 },
          });
        } catch {
          thirdRefused = true;
        }
        expect({ third_entry_refused: thirdRefused }, c.id).toEqual(c.expect);
      }
    }
  });

  it("closes EL-02: EvidenceLedger rejects dot-segments, corrupt lines and metadata tampering", () => {
    expect(() => new EvidenceLedger({ dir, sessionId: "." })).toThrow(/invalid sessionId/);
    expect(() => new EvidenceLedger({ dir, sessionId: ".." })).toThrow(/invalid sessionId/);

    const ledger = new EvidenceLedger({ dir, sessionId: "el02-strict" });
    ledger.append(
      "model:call",
      { model: "m" },
      { tokens: { input: 5, output: 10, total: 15 }, cost: { input_cost: 0.1, output_cost: 0.2, total_cost: 0.3, currency: "USD" } },
    );
    expect(ledger.verify().valid).toBe(true);

    // Tamper tokens (unbound in legacy ledger) -> entrySeal catches it immediately!
    const path = join(dir, "el02-strict.jsonl");
    const parsed = JSON.parse(readFileSync(path, "utf-8").trim()) as Record<string, unknown>;
    parsed.tokens = { input: 1, output: 1, total: 2 };
    writeFileSync(path, JSON.stringify(parsed) + "\n", "utf-8");
    expect(ledger.verify()).toEqual({ valid: false, brokenAt: 1 });

    // Append corrupt JSON line -> verify() and entriesStrict() refuse (DENY on miss).
    const clean = new EvidenceLedger({ dir, sessionId: "el02-corrupt" });
    clean.append("session:start", {});
    appendFileSync(join(dir, "el02-corrupt.jsonl"), "{corrupt\n", "utf-8");
    expect(clean.verify().valid).toBe(false);
    expect(() => clean.entriesStrict()).toThrow(/corrupt JSONL line/);
  });

  it("persists helical ledger, merges offline branch, executes durable rollback and verifies TSA + ProofBundle + OTLP", async () => {
    const helix = new HelicalEvidenceLedger({ sessionId: "full-helix", maxUnverifiedPitch: 6 });
    const e1 = helix.appendEntry({
      ts: "2026-12-02T08:00:00.000Z",
      actor_id: "agent-1",
      entry_type: "session:start",
      data: { ok: true },
    });

    const witness = makeEd25519Witness("witness-ed-1");
    const r1 = helix.sealVerificationRung({
      ts: "2026-12-02T08:00:01.000Z",
      kind: "merkle_checkpoint",
      witness_id: "witness-ed-1",
    });
    helix.attachSignature(r1.verif_id, witness.signMsg(r1.verif_id));
    const prevRoot = r1.merkle_root;
    const prevSize = r1.covered_count;

    // Durable offline merge with disk persistence.
    const offPath = join(dir, "edge.offline.jsonl");
    const off1 = new OfflineLedger({ persistPath: offPath });
    off1.append("action:result", { offline: true });
    const off2 = new OfflineLedger({ persistPath: offPath });
    expect(off2.size()).toBe(1);
    const merged = off2.mergeIntoHelix(helix, {
      deviceId: "edge-1",
      mergeTs: "2026-12-02T08:00:02.000Z",
    });
    expect(merged.mergedCount).toBe(1);
    helix.attachSignature(
      merged.reconciliationVerif.verif_id,
      witness.signMsg(merged.reconciliationVerif.verif_id),
    );

    // Durable rollback coupled to Strand A and Strand B.
    const rbPath = join(dir, "rb.json");
    const rb1 = new RollbackManager({ persistPath: rbPath });
    const plan = RollbackManager.buildAEPCompensation(
      "act-rb",
      "aep:create_element",
      { id: "EL-1" },
      undefined,
      e1.vertex_id,
    );
    rb1.recordCompensation("full-helix", plan);
    const rb2 = new RollbackManager({ persistPath: rbPath });
    const rbRes = rb2.rollbackInHelix("act-rb", helix, {
      actorId: "agent-1",
      ts: "2026-12-02T08:00:03.000Z",
      executor: () => true,
    });
    expect(rbRes.success).toBe(true);
    expect(rbRes.auditVerifId).toBeDefined();
    if (rbRes.auditVerifId) {
      helix.attachSignature(rbRes.auditVerifId, witness.signMsg(rbRes.auditVerifId));
    }

    // Signed TSA witness verification + refusal of simulated tokens.
    const tsa = makeEd25519Witness("tsa-eu-1");
    const targetHash = helix.verifications.at(-1)?.merkle_root ?? "";
    const payload = tsaSigningPayload("tsa-eu-1", targetHash, "2026-12-02T08:00:04.000Z", "SER-1");
    const tsaReceipt = {
      tsa_id: "tsa-eu-1",
      target_hash: targetHash,
      issued_at: "2026-12-02T08:00:04.000Z",
      serial: "SER-1",
      token: "tsa:verified-1",
      signature: tsa.signMsg(payload),
    };
    expect(verifySignedTsaReceipt(tsaReceipt, targetHash, { "tsa-eu-1": tsa.publicHex }).valid).toBe(true);
    expect(
      verifySignedTsaReceipt({ ...tsaReceipt, token: "local:fake" }, targetHash, {
        "tsa-eu-1": tsa.publicHex,
      }).valid,
    ).toBe(false);

    const tsaRung = sealTsaWitnessInHelix(helix, tsaReceipt, targetHash, {
      "tsa-eu-1": tsa.publicHex,
    });
    helix.attachSignature(tsaRung.verif_id, witness.signMsg(tsaRung.verif_id));

    // Strict TimestampQueue refuses unset TSA URL.
    const strictQ = new TimestampQueue({ strictTsa: true });
    strictQ.enqueue("sha256:abc");
    await strictQ.flush();
    expect(strictQ.getToken("sha256:abc")).toMatch(/^tsa-failed:/);

    // Atomic save + strict load + full helical verify.
    helix.saveAtomic(dir);
    const reloaded = HelicalEvidenceLedger.loadStrict(dir, "full-helix", 6);
    const verifyRep = reloaded.verifyHelix({
      require_signatures: true,
      min_quorum: 3,
      trusted_witness_keys: { "witness-ed-1": witness.publicHex },
    });
    expect(verifyRep.valid, verifyRep.errors.join("; ")).toBe(true);
    expect(verifyRep.effective_quorum).toBeGreaterThanOrEqual(3);

    // ProofBundleBuilder + ProofBundleVerifier.verifyWithHelix.
    const keys = AgentIdentityManager.generateKeyPair();
    const id = AgentIdentityManager.create(
      {
        name: "helix-bundler",
        version: "1.0.0",
        operator: "ops",
        description: "helix bundle test",
        capabilities: ["ledger:append"],
        covenants: [],
        endpoints: [],
        expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      },
      keys.privateKey,
    );
    const legacy = new EvidenceLedger({ dir, sessionId: "full-helix-legacy" });
    legacy.append("session:start", {});
    const bundle = new ProofBundleBuilder().build(
      {
        sessionReport: {
          sessionId: "full-helix",
          duration: 100,
          totalActions: 1,
          allowed: 1,
          denied: 0,
          gated: 0,
          terminationReason: "done",
        },
        agent: id,
        covenant: null,
        isolation_class: "sandbox",
        driftScore: 0.05,
        ledger: legacy,
        helix: reloaded,
        previousRoot: prevRoot,
        previousSize: prevSize,
      },
      keys.privateKey,
    );
    const verifier = new ProofBundleVerifier({
      trustAnchors: { pinnedAgentKeys: { "helix-bundler": keys.publicKey } },
    });
    const bv = verifier.verifyWithHelix(bundle, reloaded);
    expect(bv.valid, bv.errors.join("; ")).toBe(true);
    expect(bv.helicalValid).toBe(true);
    expect(bv.consistencyValid).toBe(true);

    // OTLP Telemetry exporter: Strand B rung span + exportAllTypes + SSRF-checked HTTP POST.
    let postedBody = "";
    const otel = new AEPTelemetryExporter({
      endpoint: "https://collector.example.com/v1/traces",
      serviceName: "aep-helix-test",
      exportAllTypes: true,
      transport: "otlp-http",
      fetchImpl: async (_url, init) => {
        postedBody = String(init.body ?? "");
        return new Response("{}", { status: 200 });
      },
    });
    otel.exportVerificationRung(tsaRung);
    const flushed = await otel.flush();
    expect(flushed.httpStatus).toBe(200);
    expect(postedBody).toContain("aep.helix.rung.tsa_witness");

    // SSRF guard refuses loopback OTLP endpoint (DENY on miss).
    const ssrfOtel = new AEPTelemetryExporter({
      endpoint: "http://127.0.0.1:4318/v1/traces",
      serviceName: "aep-ssrf",
      transport: "otlp-http",
      fetchImpl: async () => new Response("{}", { status: 200 }),
    });
    ssrfOtel.exportVerificationRung(tsaRung);
    await expect(ssrfOtel.flush()).rejects.toThrow();
  });

  it("verifies exhaustive RFC 6962 inclusion and append-only consistency proofs for all pairs 0 <= m <= n <= 10", () => {
    const all = Array.from({ length: 10 }, (_, i) => `helix-leaf-${i}`);
    for (let n = 0; n <= all.length; n++) {
      const sub = all.slice(0, n);
      const tree = new Rfc6962MerkleTree(sub);
      const root = tree.getRoot();
      for (let i = 0; i < n; i++) {
        const proof = tree.generateProof(i);
        expect(Rfc6962MerkleTree.verifyProof(sub[i] ?? "", proof, root)).toBe(true);
        expect(Rfc6962MerkleTree.verifyProof("forged-leaf", proof, root)).toBe(false);
      }
      for (let m = 0; m <= n; m++) {
        const oldRoot = Rfc6962MerkleTree.computeRoot(all.slice(0, m));
        const cp = tree.generateConsistencyProof(m);
        expect(Rfc6962MerkleTree.verifyConsistencyProof(oldRoot, m, root, n, cp)).toBe(true);
      }
    }
  });
});
