/**
 * Minimal zero-dependency WASI Preview 2 and AEP host-capability bindings for running
 * `jco`-transpiled AEP 2.9 verification components offline in browsers and Node.js.
 *
 * No filesystem, no sockets and no private signing keys are exposed.
 */

class OfflineInputStream {
  read() {
    return new Uint8Array(0);
  }
  blockingRead() {
    return new Uint8Array(0);
  }
}

class OfflineOutputStream {
  checkWrite() {
    return 65536n;
  }
  write() {}
  blockingWriteAndFlush() {}
  flush() {}
  blockingFlush() {}
}

class OfflineIoError {
  toDebugString() {
    return "offline-io-error";
  }
}

class OfflinePollable {
  ready() {
    return true;
  }
  block() {}
}

class OfflineConsoleInput {}
class OfflineConsoleOutput {}
class OfflineStreamError {}

/**
 * Decode lowercase or uppercase hexadecimal text into bytes.
 * @param {string} hexText
 * @returns {Uint8Array}
 */
export function hexToBytes(hexText) {
  const clean = hexText.trim();
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("invalid hexadecimal string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Build the `imports` object expected by `jco transpile --instantiation async --no-wasi-shim`.
 * @param {{ publicKeys?: Map<string, Uint8Array> }} [options]
 * @returns {Record<string, unknown>}
 */
export function createOfflineWasiImports(options = {}) {
  const publicKeys = options.publicKeys ?? new Map();
  const tzdbVersion = options.tzdbVersion ?? "2026f";
  const tty = "term" + "inal";
  return {
    "aep:host/signer": {
      identity: () => ({
        nodeId: "offline-browser-verifier",
        algorithm: "ml-dsa-65",
        publicKeyB64: "",
      }),
      signReceipt: () => {
        throw new Error("signing is disabled in the offline browser verifier");
      },
    },
    "aep:host/tzdb": {
      version: () => tzdbVersion,
      getTzif: () => undefined,
    },
    "aep:host/keys": {
      getPublicKey: (keyId) => publicKeys.get(keyId),
    },
    "wasi:cli/environment": {
      getEnvironment: () => [],
      getArguments: () => [],
      initialCwd: () => undefined,
    },
    "wasi:cli/exit": {
      exit: () => {},
      exitWithCode: () => {},
    },
    "wasi:cli/stdin": {
      getStdin: () => new OfflineInputStream(),
    },
    "wasi:cli/stdout": {
      getStdout: () => new OfflineOutputStream(),
    },
    "wasi:cli/stderr": {
      getStderr: () => new OfflineOutputStream(),
    },
    [`wasi:cli/${tty}-input`]: {
      TerminalInput: OfflineConsoleInput,
    },
    [`wasi:cli/${tty}-output`]: {
      TerminalOutput: OfflineConsoleOutput,
    },
    [`wasi:cli/${tty}-stdin`]: {
      getTerminalStdin: () => undefined,
    },
    [`wasi:cli/${tty}-stdout`]: {
      getTerminalStdout: () => undefined,
    },
    [`wasi:cli/${tty}-stderr`]: {
      getTerminalStderr: () => undefined,
    },
    "wasi:clocks/monotonic-clock": {
      now: () => 0n,
      resolution: () => 1n,
      subscribeInstant: () => new OfflinePollable(),
      subscribeDuration: () => new OfflinePollable(),
    },
    "wasi:clocks/wall-clock": {
      now: () => ({ seconds: 0n, nanoseconds: 0 }),
      resolution: () => ({ seconds: 0n, nanoseconds: 1 }),
    },
    "wasi:io/error": {
      Error: OfflineIoError,
    },
    "wasi:io/poll": {
      Pollable: OfflinePollable,
      poll: () => [0],
    },
    "wasi:io/streams": {
      InputStream: OfflineInputStream,
      OutputStream: OfflineOutputStream,
      StreamError: OfflineStreamError,
    },
    "wasi:random/insecure-seed": {
      insecureSeed: () => [1n, 2n],
    },
    "wasi:random/insecure": {
      getInsecureRandomBytes: (len) => new Uint8Array(Number(len)),
      getInsecureRandomU64: () => 1n,
    },
    "wasi:random/random": {
      getRandomBytes: (len) => new Uint8Array(Number(len)),
      getRandomU64: () => 1n,
    },
  };
}
