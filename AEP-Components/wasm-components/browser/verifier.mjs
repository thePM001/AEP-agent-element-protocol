/**
 * Browser and Node.js offline verifier wrapper over the three `jco`-transpiled
 * AEP 2.9 WebAssembly components:
 *   - `aep-wasm-ucm` (`aep:ucm@2.9.0`)
 *   - `aep-wasm-evidence-ledger` (`aep:evidence-ledger@2.9.0`)
 *   - `aep-wasm-lattice` (`aep:lattice@2.9.0`)
 */

import { createOfflineWasiImports, hexToBytes } from "./wasi-shim.mjs";

/**
 * Instantiate all three offline verifiers using caller-supplied module/byte loaders.
 *
 * @param {{
 *   importModule: (relPath: string) => Promise<{ instantiate: Function }>,
 *   readWasmModule: (relPath: string) => Promise<WebAssembly.Module>,
 *   publicKeys?: Map<string, Uint8Array>
 * }} loaders
 */
export async function loadOfflineVerifiers(loaders) {
  const publicKeys = loaders.publicKeys ?? new Map();
  const imports = createOfflineWasiImports({ publicKeys });

  const [ucmMod, ledgerMod, latticeMod] = await Promise.all([
    loaders.importModule("./dist/ucm/aep_wasm_ucm.js"),
    loaders.importModule("./dist/evidence-ledger/aep_wasm_evidence_ledger.js"),
    loaders.importModule("./dist/lattice/aep_wasm_lattice.js"),
  ]);

  const [ucmInst, ledgerInst, latticeInst] = await Promise.all([
    ucmMod.instantiate((file) => loaders.readWasmModule(`./dist/ucm/${file}`), imports),
    ledgerMod.instantiate(
      (file) => loaders.readWasmModule(`./dist/evidence-ledger/${file}`),
      imports,
    ),
    latticeMod.instantiate(
      (file) => loaders.readWasmModule(`./dist/lattice/${file}`),
      imports,
    ),
  ]);

  return {
    registerPublicKeyHex(keyId, publicKeyHex) {
      publicKeys.set(keyId, hexToBytes(publicKeyHex));
    },

    verifyUcmReceipt(receipt, trustedKeys, replay = true) {
      const req = JSON.stringify({
        receipt,
        trusted_keys: trustedKeys,
        replay,
      });
      try {
        const raw = ucmInst.engine.verify(req);
        return { ok: true, result: JSON.parse(raw) };
      } catch (err) {
        const payload = err && typeof err === "object" && "payload" in err ? err.payload : String(err);
        return { ok: false, error: typeof payload === "string" ? payload : String(payload) };
      }
    },

    verifyEvidenceBundle(bundle) {
      const req = typeof bundle === "string" ? bundle : JSON.stringify(bundle);
      try {
        const raw = ledgerInst.verifier.verifyBundle(req);
        return { ok: true, result: JSON.parse(raw) };
      } catch (err) {
        const payload = err && typeof err === "object" && "payload" in err ? err.payload : String(err);
        return { ok: false, error: typeof payload === "string" ? payload : String(payload) };
      }
    },

    verifyLatticeDetached(payloadUtf8, signatureHex, keyId, publicKeyHex) {
      if (publicKeyHex) {
        publicKeys.set(keyId, hexToBytes(publicKeyHex));
      }
      const payloadBytes = new TextEncoder().encode(payloadUtf8);
      const sigBytes = hexToBytes(signatureHex);
      return latticeInst.verifier.verifyDetached(payloadBytes, sigBytes, keyId);
    },
  };
}
