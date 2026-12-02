// Only the input checks and binary resolution guards that do not require an
// external Rust binary are tested here.
import { describe, it, expect } from "vitest";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  ML_DSA_65,
  quantumSign,
  quantumVerify,
  quantumVerifySim,
  resolveAepMlDsaBinary,
} from "../lib/ledger/quantum.js";

const hex = (n: number): string => "ab".repeat(n);

describe("quantumSign input validation", () => {
  it("rejects a non-hex private key", () => {
    expect(() => quantumSign("msg", "not-hex!", hex(8))).toThrow(/privateKey must be non-empty hex/);
  });

  it("rejects an empty private key", () => {
    expect(() => quantumSign("msg", "   ", hex(8))).toThrow(/privateKey must be non-empty hex/);
  });

  it("requires a public key when the private key is not in combined form", () => {
    expect(() => quantumSign("msg", hex(8))).toThrow(/publicKey hex is required/);
  });

  it("rejects a non-hex public half in combined public:secret form", () => {
    expect(() => quantumSign("msg", "zz:" + hex(8))).toThrow(/publicKey hex is required/);
  });
});

describe("quantumVerify fail-closed checks", () => {
  const good = { signature: hex(100), algorithm: ML_DSA_65, publicKey: hex(90) };

  it("rejects other algorithms", () => {
    expect(quantumVerify("m", { ...good, algorithm: "Ed25519" })).toBe(false);
    expect(quantumVerify("m", { ...good, algorithm: "" })).toBe(false);
  });

  it("rejects empty or non-hex signature and key", () => {
    expect(quantumVerify("m", { ...good, signature: "" })).toBe(false);
    expect(quantumVerify("m", { ...good, publicKey: "" })).toBe(false);
    expect(quantumVerify("m", { ...good, signature: "xyz" })).toBe(false);
    expect(quantumVerify("m", { ...good, publicKey: "xyz" })).toBe(false);
  });

  it("rejects the legacy HMAC simulation fingerprint shape", () => {
    expect(quantumVerify("m", { signature: hex(64), algorithm: "mldsa65", publicKey: hex(64) })).toBe(false);
  });

  it("keeps the Sim alias pointing at the real verifier", () => {
    expect(quantumVerifySim).toBe(quantumVerify);
  });
});

describe("resolveAepMlDsaBinary trusted-path enforcement", () => {
  it("refuses relative AEP_ML_DSA_BIN paths", () => {
    const prev = process.env.AEP_ML_DSA_BIN;
    try {
      process.env.AEP_ML_DSA_BIN = "./aep-ml-dsa";
      expect(() => resolveAepMlDsaBinary()).toThrow(/must be an absolute path/);
    } finally {
      if (prev === undefined) delete process.env.AEP_ML_DSA_BIN;
      else process.env.AEP_ML_DSA_BIN = prev;
    }
  });

  it("never resolves a decoy binary placed under process.cwd()", () => {
    const prevEnv = process.env.AEP_ML_DSA_BIN;
    const prevCwd = process.cwd();
    const decoyDir = mkdtempSync(join(tmpdir(), "aep-cwd-decoy-"));
    try {
      delete process.env.AEP_ML_DSA_BIN;
      mkdirSync(join(decoyDir, "rust", "target", "debug"), { recursive: true });
      const decoyBin = join(decoyDir, "rust", "target", "debug", "aep-ml-dsa");
      writeFileSync(decoyBin, "#!/bin/sh\necho decoy\n", { mode: 0o755 });
      process.chdir(decoyDir);
      try {
        const resolved = resolveAepMlDsaBinary();
        expect(resolved.startsWith(decoyDir)).toBe(false);
      } catch (err) {
        expect(String(err)).toMatch(/not found/);
      }
    } finally {
      process.chdir(prevCwd);
      if (prevEnv === undefined) delete process.env.AEP_ML_DSA_BIN;
      else process.env.AEP_ML_DSA_BIN = prevEnv;
      rmSync(decoyDir, { recursive: true, force: true });
    }
  });
});
