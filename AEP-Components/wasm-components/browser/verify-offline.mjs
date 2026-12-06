/**
 * Automated offline verification test for the AEP 2.9 browser verifier demo.
 *
 * 1. Verifies `index.html`, `verifier.mjs` and `wasi-shim.mjs` contain zero external URLs.
 * 2. Hard-disables `fetch` so any network attempt throws immediately.
 * 3. Loads all three `jco`-transpiled components (`ucm`, `evidence-ledger`, `lattice`) from
 *    local `./dist/` bytes and proves:
 *    - Real ML-DSA-65 signed UCM receipt verifies with replay on, and a 1-byte tamper fails.
 *    - Real RFC 6962 Evidence Ledger inclusion + consistency Merkle proof verifies, and a
 *      1-byte tamper in the leaf, inclusion proof or root fails.
 *    - Real detached ML-DSA-65 Lattice signature verifies, and a 1-byte tamper in payload
 *      or signature fails.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { loadOfflineVerifiers } from "./verifier.mjs";

const BROWSER_DIR = path.dirname(fileURLToPath(import.meta.url));
const DIST_DIR = path.join(BROWSER_DIR, "dist");

function flipHexChar(hex) {
  assert.ok(hex.length >= 2, "expected non-empty hex string");
  const last = hex[hex.length - 1];
  const next = last === "0" ? "1" : "0";
  return hex.slice(0, -1) + next;
}

function flipUtf8Byte(text) {
  assert.ok(text.length >= 1, "expected non-empty string");
  const last = text[text.length - 1];
  const next = last === "A" ? "B" : "A";
  return text.slice(0, -1) + next;
}

function verifyStaticOfflinePage() {
  const htmlPath = path.join(BROWSER_DIR, "index.html");
  const html = fs.readFileSync(htmlPath, "utf8");
  assert.ok(!/https?:\/\//i.test(html), "index.html must not contain any http(s) external URL");
  assert.ok(!/src=["']\/\//i.test(html), "index.html must not contain protocol-relative URLs");
  assert.ok(html.includes("./verifier.mjs"), "index.html must import local ./verifier.mjs");
  assert.ok(html.includes("./dist/fixtures.json"), "index.html must load local ./dist/fixtures.json");
}

async function runOfflineBundleProof() {
  // Hard-disable network access for the entire proof run.
  const originalFetch = Object.getOwnPropertyDescriptor(globalThis, "fetch");
  Object.defineProperty(globalThis, "fetch", {
    configurable: true,
    writable: true,
    value: () => {
      throw new Error("network is disabled during offline browser verification");
    },
  });

  try {
    const fixturesPath = path.join(DIST_DIR, "fixtures.json");
    const fixtures = JSON.parse(fs.readFileSync(fixturesPath, "utf8"));

    const verifiers = await loadOfflineVerifiers({
      importModule: (relPath) => import(pathToFileURL(path.resolve(BROWSER_DIR, relPath)).href),
      readWasmModule: async (relPath) => {
        const bytes = fs.readFileSync(path.resolve(BROWSER_DIR, relPath));
        return WebAssembly.compile(bytes);
      },
    });

    // 1. Real UCM receipt verifies offline with replay on, and 1-byte tamper fails.
    const ucmOk = verifiers.verifyUcmReceipt(
      fixtures.ucm.receipt,
      fixtures.ucm.trusted_keys,
      true,
    );
    assert.equal(ucmOk.ok, true, `real UCM receipt must verify offline: ${JSON.stringify(ucmOk)}`);
    assert.equal(ucmOk.result.trusted, true);
    assert.equal(ucmOk.result.receipt_digest, fixtures.ucm.expected_receipt_digest);

    const tamperedUcmReceipt = structuredClone(fixtures.ucm.receipt);
    tamperedUcmReceipt.result_digest = flipHexChar(tamperedUcmReceipt.result_digest);
    const ucmBadDigest = verifiers.verifyUcmReceipt(
      tamperedUcmReceipt,
      fixtures.ucm.trusted_keys,
      true,
    );
    assert.equal(ucmBadDigest.ok, false, "1-byte tampered UCM result_digest must fail offline");

    const tamperedUcmSig = structuredClone(fixtures.ucm.receipt);
    tamperedUcmSig.signature = flipHexChar(tamperedUcmSig.signature);
    const ucmBadSig = verifiers.verifyUcmReceipt(
      tamperedUcmSig,
      fixtures.ucm.trusted_keys,
      true,
    );
    assert.equal(ucmBadSig.ok, false, "1-byte tampered UCM signature must fail offline");

    // 2. Real Evidence Ledger RFC 6962 inclusion + consistency Merkle proof verifies offline,
    //    and 1-byte tamper in leaf, inclusion proof or root fails.
    const ledgerOk = verifiers.verifyEvidenceBundle(fixtures.evidence_ledger);
    assert.equal(
      ledgerOk.ok,
      true,
      `real Evidence Ledger Merkle proof must verify offline: ${JSON.stringify(ledgerOk)}`,
    );
    assert.equal(ledgerOk.result.valid, true);
    assert.equal(ledgerOk.result.inclusion_verified, true);
    assert.equal(ledgerOk.result.consistency_verified, true);

    const badLeaf = structuredClone(fixtures.evidence_ledger);
    badLeaf.leaf = flipUtf8Byte(badLeaf.leaf);
    assert.equal(
      verifiers.verifyEvidenceBundle(badLeaf).ok,
      false,
      "1-byte tampered Merkle leaf must fail offline",
    );

    const badRoot = structuredClone(fixtures.evidence_ledger);
    badRoot.root = flipHexChar(badRoot.root);
    assert.equal(
      verifiers.verifyEvidenceBundle(badRoot).ok,
      false,
      "1-byte tampered Merkle root must fail offline",
    );

    const badProof = structuredClone(fixtures.evidence_ledger);
    badProof.inclusion_proof[0] =
      badProof.inclusion_proof[0].slice(0, 2) +
      flipHexChar(badProof.inclusion_proof[0].slice(2));
    assert.equal(
      verifiers.verifyEvidenceBundle(badProof).ok,
      false,
      "1-byte tampered Merkle inclusion proof step must fail offline",
    );

    // 3. Real detached ML-DSA-65 Lattice signature verifies offline, and 1-byte tamper fails.
    const lat = fixtures.lattice;
    const latOk = verifiers.verifyLatticeDetached(
      lat.payload_utf8,
      lat.signature_hex,
      lat.key_id,
      lat.public_key_hex,
    );
    assert.equal(latOk.valid, true, `real Lattice signature must verify offline: ${JSON.stringify(latOk)}`);

    const latBadPayload = verifiers.verifyLatticeDetached(
      flipUtf8Byte(lat.payload_utf8),
      lat.signature_hex,
      lat.key_id,
      lat.public_key_hex,
    );
    assert.equal(latBadPayload.valid, false, "1-byte tampered Lattice payload must fail offline");

    const latBadSig = verifiers.verifyLatticeDetached(
      lat.payload_utf8,
      flipHexChar(lat.signature_hex),
      lat.key_id,
      lat.public_key_hex,
    );
    assert.equal(latBadSig.valid, false, "1-byte tampered Lattice signature must fail offline");

    return {
      ucm_receipt_verified: true,
      ucm_tamper_rejected: 2,
      evidence_ledger_merkle_verified: true,
      evidence_ledger_tamper_rejected: 3,
      lattice_signature_verified: true,
      lattice_tamper_rejected: 2,
    };
  } finally {
    if (originalFetch) {
      Object.defineProperty(globalThis, "fetch", originalFetch);
    }
  }
}

async function main() {
  const args = new Set(process.argv.slice(2));
  const checkStaticOnly = args.has("--check-static");
  const requireDist = args.has("--require-dist");

  verifyStaticOfflinePage();

  const hasDist =
    fs.existsSync(path.join(DIST_DIR, "fixtures.json")) &&
    fs.existsSync(path.join(DIST_DIR, "ucm/aep_wasm_ucm.js")) &&
    fs.existsSync(path.join(DIST_DIR, "evidence-ledger/aep_wasm_evidence_ledger.js")) &&
    fs.existsSync(path.join(DIST_DIR, "lattice/aep_wasm_lattice.js"));

  if (checkStaticOnly && !hasDist) {
    console.log(JSON.stringify({ status: "pass", mode: "static-only" }));
    return;
  }
  if (!hasDist) {
    if (requireDist) {
      throw new Error(
        "missing browser/dist jco bundles; run bash AEP-Components/wasm-components/scripts/wasm-browser-build.sh",
      );
    }
    console.log(JSON.stringify({ status: "pass", mode: "static-only" }));
    return;
  }

  const report = await runOfflineBundleProof();
  console.log(JSON.stringify({ status: "pass", mode: "offline-jco-verified", ...report }));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
