#!/usr/bin/env node

import {
  appendFileSync,
  closeSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
  existsSync,
  readdirSync,
  realpathSync,
  statSync,
} from "node:fs";
import { join, resolve, sep } from "node:path";
import { createHash, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import {
  DEFAULT_FCA_WINDOW,
  FormalContext,
  canonicalizeJson,
  pathToComponent,
} from "./geometry.mjs";

const LOCK_SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));
const LOCK_MAX_ATTEMPTS = 200;
const LOCK_WAIT_MS = 5;
const STALE_LOCK_MS = 10_000;

function withFileLock(lockPath, fn) {
  let fd = null;
  for (let attempt = 0; attempt < LOCK_MAX_ATTEMPTS; attempt++) {
    try {
      fd = openSync(lockPath, "wx");
      writeFileSync(fd, `${process.pid}\n`, "utf8");
      break;
    } catch (err) {
      if (err?.code !== "EEXIST") throw err;
      try {
        const st = statSync(lockPath);
        if (Date.now() - st.mtimeMs > STALE_LOCK_MS) {
          unlinkSync(lockPath);
          continue;
        }
      } catch {
        /* lock vanished between check and stat; retry */
      }
      Atomics.wait(LOCK_SLEEP_BUF, 0, 0, LOCK_WAIT_MS);
    }
  }
  if (fd === null) {
    throw new Error(`intent ledger lock timed out: ${lockPath}`);
  }
  try {
    return fn();
  } finally {
    try {
      closeSync(fd);
    } catch {
      /* ignore close errors */
    }
    try {
      unlinkSync(lockPath);
    } catch {
      /* ignore unlink errors */
    }
  }
}

function ledgerPath(dataDir) {
  return join(dataDir, "intent-provenance.jsonl");
}

function assertSafeId(id, label = "id") {
  if (
    typeof id !== "string" ||
    !/^[A-Za-z0-9._-]+$/.test(id) ||
    id === "." ||
    id === ".." ||
    id.includes("..")
  ) {
    throw new Error(`invalid ${label}: must match [A-Za-z0-9._-]+ without path traversal`);
  }
  return id;
}

function intentsDir(dataDir, intentId) {
  const safe = assertSafeId(intentId, "intent_id");
  const root = join(dataDir, "intents");
  const target = join(root, safe);
  const resolvedRoot = existsSync(root) ? realpathSync(root) : resolve(root);
  const resolvedTarget = existsSync(target) ? realpathSync(target) : resolve(target);
  if (resolvedTarget !== resolvedRoot && !resolvedTarget.startsWith(resolvedRoot + sep)) {
    throw new Error(`intent snapshot path escapes intents directory: ${intentId}`);
  }
  return target;
}

function atomicWriteJson(targetPath, data) {
  const tmpPath = `${targetPath}.${process.pid}.${Date.now()}.tmp`;
  writeFileSync(tmpPath, JSON.stringify(data, null, 2), "utf8");
  renameSync(tmpPath, targetPath);
}

/**
 * Deterministic canonical-JSON SHA-256 hash of a solidify record (parity with Rust
 * `aep_intent_ledger::chain::hash_record_canonical`).
 */
export function hashRecord(record, prevHash = "") {
  const { record_hash: _drop, ...rest } = record;
  const canonical = canonicalizeJson({ ...rest, prev_hash: prevHash });
  const body = JSON.stringify(canonical);
  return createHash("sha256").update(body).digest("hex");
}

/**
 * Sign a solidify record with an Ed25519 private key (PEM), excluding `record_hash` and `signature`.
 */
export function signRecordEd25519(record, privateKeyPem) {
  const { record_hash: _h, signature: _s, ...rest } = record;
  const payload = JSON.stringify(canonicalizeJson(rest));
  const key = createPrivateKey({ key: privateKeyPem, format: "pem" });
  return sign(null, Buffer.from(payload, "utf8"), key).toString("base64");
}

/**
 * Verify an Ed25519 signature over a solidify record against a pinned public key (PEM).
 */
export function verifyRecordEd25519(record, signatureB64, publicKeyPem) {
  if (!signatureB64 || !publicKeyPem) return false;
  try {
    const { record_hash: _h, signature: _s, ...rest } = record;
    const payload = JSON.stringify(canonicalizeJson(rest));
    const key = createPublicKey({ key: publicKeyPem, format: "pem" });
    return verify(null, Buffer.from(payload, "utf8"), key, Buffer.from(signatureB64, "base64"));
  } catch {
    return false;
  }
}

export function verifyChain(dataDir, opts = {}) {
  const chain = readChain(dataDir);
  const pinned = opts.pinnedPublicKeys ?? null;
  const requireSignatures = opts.requireSignatures === true;
  let prevHash = "";
  for (let i = 0; i < chain.length; i++) {
    const entry = chain[i];
    const expected = hashRecord(entry, entry.prev_hash ?? prevHash);
    if (entry.record_hash !== expected) {
      return { valid: false, broken_at: i, length: chain.length };
    }
    if (entry.prev_hash !== prevHash) {
      return { valid: false, broken_at: i, reason: "prev_hash mismatch", length: chain.length };
    }
    if (pinned) {
      if (requireSignatures && !entry.signature) {
        return {
          valid: false,
          broken_at: i,
          reason: "missing required Ed25519 signature",
          length: chain.length,
        };
      }
      if (entry.signature) {
        const pub = entry.agent_id ? pinned[entry.agent_id] : null;
        if (!pub || !verifyRecordEd25519(entry, entry.signature, pub)) {
          return {
            valid: false,
            broken_at: i,
            reason: "signature verification failed",
            length: chain.length,
          };
        }
      }
    }
    prevHash = entry.record_hash;
  }
  return { valid: true, length: chain.length };
}

export function readChain(dataDir) {
  const path = ledgerPath(dataDir);
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}

export function appendSolidifyRecord(dataDir, record, opts = {}) {
  // Check the intent id before the chain grows, so a refused record leaves no entry.
  const snapshotDir = record.intent_id ? intentsDir(dataDir, record.intent_id) : null;
  const requireProposal = opts.requireProposal !== false;
  if (snapshotDir && requireProposal) {
    const proposalPath = join(snapshotDir, "intent-declaration.json");
    if (!existsSync(proposalPath)) {
      throw new Error(
        `cannot solidify intent without an existing proposal declaration: ${record.intent_id}`,
      );
    }
    try {
      const parsed = JSON.parse(readFileSync(proposalPath, "utf8"));
      if (!parsed || typeof parsed !== "object") {
        throw new Error("invalid proposal declaration");
      }
    } catch (err) {
      throw new Error(
        `corrupt proposal declaration for intent ${record.intent_id}: ${err instanceof Error ? err.message : String(err)}`,
        { cause: err },
      );
    }
  }
  mkdirSync(dataDir, { recursive: true });
  const lockPath = join(dataDir, ".intent-provenance.lock");
  return withFileLock(lockPath, () => {
    const chain = readChain(dataDir);
    const prevHash = chain.length ? chain[chain.length - 1].record_hash : "";
    const entry = {
      solidify_version: "1",
      ...record,
      prev_hash: prevHash,
      recorded_at: new Date().toISOString(),
    };
    if (opts.privateKeyPem) {
      entry.signature = signRecordEd25519(entry, opts.privateKeyPem);
    }
    entry.record_hash = hashRecord(entry, prevHash);
    appendFileSync(ledgerPath(dataDir), `${JSON.stringify(entry)}\n`, "utf8");

    if (snapshotDir) {
      mkdirSync(snapshotDir, { recursive: true });
      atomicWriteJson(join(snapshotDir, "solidify-latest.json"), entry);
    }

    return entry;
  });
}

export function explainIntent(dataDir, intentId) {
  const chain = readChain(dataDir).filter((e) => e.intent_id === intentId);
  const snapshotDir = intentsDir(dataDir, intentId);
  let declaration = null;
  let blastRadius = null;
  try {
    declaration = JSON.parse(
      readFileSync(join(snapshotDir, "intent-declaration.json"), "utf8"),
    );
  } catch {
    /* optional */
  }
  try {
    blastRadius = JSON.parse(
      readFileSync(join(snapshotDir, "blast-radius.json"), "utf8"),
    );
  } catch {
    /* optional */
  }
  let git_refs_propose = null;
  try {
    git_refs_propose = JSON.parse(
      readFileSync(join(snapshotDir, "git-refs-propose.json"), "utf8"),
    );
  } catch {
    /* optional */
  }
  return {
    intent_id: intentId,
    declaration,
    blast_radius: blastRadius,
    git_refs_propose,
    solidify_chain: chain,
  };
}

export function listIntentSnapshots(dataDir, limit = 20) {
  const root = join(dataDir, "intents");
  if (!existsSync(root)) return [];
  const rows = readdirSync(root, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => {
      const intentId = d.name;
      const dir = join(root, intentId);
      let statement = null;
      let components = [];
      try {
        const decl = JSON.parse(
          readFileSync(join(dir, "intent-declaration.json"), "utf8"),
        );
        statement = decl.statement ?? null;
      } catch {
        /* optional */
      }
      try {
        const blast = JSON.parse(readFileSync(join(dir, "blast-radius.json"), "utf8"));
        components = blast?.impact?.components ?? [];
      } catch {
        /* optional */
      }
      const mtime = statSync(dir).mtimeMs;
      return { intent_id: intentId, statement, components, mtime };
    })
    .sort((a, b) => b.mtime - a.mtime)
    .slice(0, limit);
  return rows.map(({ mtime: _mtime, ...rest }) => rest);
}

export function saveIntentSnapshot(dataDir, intentId, declaration, blastRadius, opts = {}) {
  const dir = intentsDir(dataDir, intentId);
  mkdirSync(dir, { recursive: true });
  const lockPath = join(dir, ".snapshot.lock");
  const allowOverwrite = opts.allowOverwrite === true;
  withFileLock(lockPath, () => {
    if (declaration) {
      const declPath = join(dir, "intent-declaration.json");
      if (!allowOverwrite && existsSync(declPath)) {
        throw new Error(`intent proposal already exists and cannot be overwritten: ${intentId}`);
      }
      atomicWriteJson(declPath, declaration);
    }
    if (blastRadius) {
      const blastPath = join(dir, "blast-radius.json");
      if (!allowOverwrite && existsSync(blastPath)) {
        throw new Error(`intent blast-radius snapshot already exists and cannot be overwritten: ${intentId}`);
      }
      atomicWriteJson(blastPath, blastRadius);
    }
  });
}

/**
 * Build a bounded-window FCA FormalContext from the canonical intent provenance chain.
 */
export function buildFcaContextFromChain(dataDir, maxWindow = DEFAULT_FCA_WINDOW) {
  const chain = readChain(dataDir);
  const ctx = new FormalContext(maxWindow);
  for (let i = 0; i < chain.length; i++) {
    const entry = chain[i];
    const id = typeof entry.intent_id === "string" ? entry.intent_id : `REC-${i}`;
    const attrs = new Set();
    if (Array.isArray(entry.touched_components)) {
      for (const c of entry.touched_components) {
        if (typeof c === "string") attrs.add(c);
      }
    }
    const files = entry.git_refs?.since_propose?.files_changed_since_propose;
    if (Array.isArray(files)) {
      for (const f of files) {
        if (typeof f === "string") attrs.add(pathToComponent(f));
      }
    }
    if (attrs.size > 0) ctx.addObject(id, attrs);
  }
  return ctx;
}
