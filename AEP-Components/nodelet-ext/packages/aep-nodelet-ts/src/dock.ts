/**
 * Typed host-side leaf kernel dock bridge and declarative GAP / `extension.gaplune`
 * manifest emitter for `@aep/nodelet` (Node/Deno/Bun host runtime, zero QuickJS-in-WASM).
 */

import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { createHash } from "node:crypto";
import { validateThirdPartyNamespace, validateVerb } from "./namespace.js";
import type { ProviderToolSpec } from "./providers.js";

const DEFAULT_DOCK_TIMEOUT_MS = 5_000;
const MAX_DOCK_LINE_BYTES = 1_048_576;

export interface LeafKernelDockRequest {
  readonly jsonrpc: "2.0";
  readonly id: number | string;
  readonly method: string;
  readonly params?: Record<string, unknown>;
}

export interface LeafKernelDockResponse {
  readonly jsonrpc: "2.0";
  readonly id: number | string | null;
  readonly result?: Record<string, unknown>;
  readonly error?: { readonly code: number; readonly message: string; readonly data?: unknown };
}

export interface LeafKernelDockTransport {
  send(request: LeafKernelDockRequest): Promise<LeafKernelDockResponse>;
  close?(): Promise<void>;
}

interface PendingRequest {
  readonly resolve: (resp: LeafKernelDockResponse) => void;
  readonly reject: (err: Error) => void;
  readonly timer: NodeJS.Timeout;
}

/**
 * Host-side typed transport communicating with a persistent compiled `aep-nodelet-ext`
 * or `aep-nodelet` Rust/WASM leaf kernel child process over newline-delimited stdio JSON-RPC.
 * Reuses one spawned child across frames instead of blocking on `spawnSync` per call.
 */
export class StdioLeafKernelDock implements LeafKernelDockTransport {
  private readonly binaryPath: string;
  private readonly args: readonly string[];
  private readonly timeoutMs: number;
  private child: ChildProcessWithoutNullStreams | undefined;
  private stdoutBuf = Buffer.alloc(0);
  private stderrTail = "";
  private readonly pending: PendingRequest[] = [];
  private closed = false;

  public constructor(
    binaryPath: string,
    args: readonly string[] = ["--stdio"],
    timeoutMs = DEFAULT_DOCK_TIMEOUT_MS,
  ) {
    this.binaryPath = binaryPath;
    this.args = args;
    this.timeoutMs = Math.max(10, timeoutMs);
  }

  /** PID of the active persistent leaf kernel child, if currently running. */
  public pid(): number | undefined {
    return this.child?.pid;
  }

  private ensureChild(): ChildProcessWithoutNullStreams {
    if (this.closed) {
      throw new Error("leaf kernel dock has been closed (DENY on miss)");
    }
    if (this.child !== undefined && this.child.exitCode === null && !this.child.killed) {
      return this.child;
    }
    const proc = spawn(this.binaryPath, [...this.args], {
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
    this.child = proc;
    this.stdoutBuf = Buffer.alloc(0);
    this.stderrTail = "";

    proc.stdin.on("error", () => {
      // Handled by write callback and process close/error listeners; avoids uncaught EPIPE.
    });
    proc.stderr.on("data", (chunk: Buffer) => {
      const text = chunk.toString("utf8");
      this.stderrTail = (this.stderrTail + text).slice(-4_096);
    });
    proc.stdout.on("data", (chunk: Buffer) => {
      this.onStdoutChunk(proc, chunk);
    });
    proc.on("error", (err: Error) => {
      if (this.child === proc) {
        this.failAll(new Error(`leaf kernel dock process error: ${err.message}`));
        this.child = undefined;
      }
    });
    proc.on("close", (code: number | null, signal: NodeJS.Signals | null) => {
      if (this.child === proc) {
        this.child = undefined;
        if (this.pending.length > 0) {
          this.failAll(
            new Error(
              `leaf kernel dock exited with status ${String(code)} signal ${String(signal)}: ${this.stderrTail}`,
            ),
          );
        }
      }
    });
    return proc;
  }

  private onStdoutChunk(proc: ChildProcessWithoutNullStreams, chunk: Buffer): void {
    if (this.child !== proc) {
      return;
    }
    this.stdoutBuf = Buffer.concat([this.stdoutBuf, chunk]);
    for (;;) {
      const nl = this.stdoutBuf.indexOf(0x0a);
      if (nl === -1) {
        if (this.stdoutBuf.length > MAX_DOCK_LINE_BYTES) {
          this.abortChild(
            new Error(`leaf kernel dock frame exceeded ${MAX_DOCK_LINE_BYTES} byte limit`),
          );
        }
        return;
      }
      if (nl > MAX_DOCK_LINE_BYTES) {
        this.abortChild(
          new Error(`leaf kernel dock frame exceeded ${MAX_DOCK_LINE_BYTES} byte limit`),
        );
        return;
      }
      const line = this.stdoutBuf.subarray(0, nl).toString("utf8").trim();
      this.stdoutBuf = this.stdoutBuf.subarray(nl + 1);
      if (line.length === 0) {
        continue;
      }
      const waiter = this.pending.shift();
      if (waiter === undefined) {
        continue;
      }
      clearTimeout(waiter.timer);
      try {
        waiter.resolve(JSON.parse(line) as LeafKernelDockResponse);
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        waiter.reject(new Error(`leaf kernel dock returned invalid JSON: ${msg}`));
      }
    }
  }

  private failAll(err: Error): void {
    while (this.pending.length > 0) {
      const waiter = this.pending.shift();
      if (waiter !== undefined) {
        clearTimeout(waiter.timer);
        waiter.reject(err);
      }
    }
  }

  private abortChild(err: Error): void {
    const proc = this.child;
    this.child = undefined;
    this.stdoutBuf = Buffer.alloc(0);
    this.failAll(err);
    if (proc !== undefined && proc.exitCode === null && !proc.killed) {
      proc.kill("SIGKILL");
    }
  }

  public send(request: LeafKernelDockRequest): Promise<LeafKernelDockResponse> {
    const payload = `${JSON.stringify(request)}\n`;
    if (Buffer.byteLength(payload, "utf8") > MAX_DOCK_LINE_BYTES) {
      return Promise.reject(
        new Error(`leaf kernel dock request exceeds ${MAX_DOCK_LINE_BYTES} byte limit`),
      );
    }
    let proc: ChildProcessWithoutNullStreams;
    try {
      proc = this.ensureChild();
    } catch (err: unknown) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
    return new Promise<LeafKernelDockResponse>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.abortChild(
          new Error(`leaf kernel dock request timed out after ${this.timeoutMs} ms`),
        );
      }, this.timeoutMs);
      timer.unref();
      this.pending.push({ resolve, reject, timer });
      proc.stdin.write(payload, "utf8", (err) => {
        if (err !== null && err !== undefined) {
          this.abortChild(new Error(`leaf kernel dock write failed: ${err.message}`));
        }
      });
    });
  }

  public async close(): Promise<void> {
    this.closed = true;
    const proc = this.child;
    this.child = undefined;
    this.stdoutBuf = Buffer.alloc(0);
    this.failAll(new Error("leaf kernel dock closed"));
    if (proc === undefined || proc.exitCode !== null) {
      return;
    }
    await new Promise<void>((resolve) => {
      const killTimer = setTimeout(() => {
        if (proc.exitCode === null && !proc.killed) {
          proc.kill("SIGKILL");
        }
        resolve();
      }, 1_000);
      killTimer.unref();
      proc.once("close", () => {
        clearTimeout(killTimer);
        resolve();
      });
      proc.stdin.end();
    });
  }
}

export interface ConnectorGapManifestInput {
  readonly extensionId: string;
  readonly namespace: string;
  readonly version: string;
  readonly signerId: string;
  readonly tools: readonly ProviderToolSpec[];
  readonly maxMemoryPages?: number;
  readonly maxFuel?: number;
  readonly timeoutMs?: number;
}

/**
 * Emit a deterministic declarative `extension.gaplune` connector manifest from
 * host-side `@aep/nodelet` tool definitions without bundling any JS runtime in WASM.
 */
export function emitDeclarativeGapManifest(input: ConnectorGapManifestInput): string {
  const ns = validateThirdPartyNamespace(input.namespace);
  const verbs = input.tools.map((t) => {
    const parts = t.verb.split(":");
    const shortVerb = parts[2] ?? t.verb;
    return validateVerb(shortVerb);
  });
  const schemaDigest = createHash("sha256")
    .update(JSON.stringify(input.tools.map((t) => ({ verb: t.verb, schema: t.inputSchema }))))
    .digest("hex");

  const maxMemoryPages = Math.min(64, Math.max(1, input.maxMemoryPages ?? 32));
  const maxFuel = Math.min(1_000_000, Math.max(1_000, input.maxFuel ?? 250_000));
  const timeoutMs = Math.min(2_000, Math.max(10, input.timeoutMs ?? 500));

  return [
    `@PAD: aep-nodelet-connector-${input.extensionId}-v1`,
    `@GCDE: gaplune.policy.v1`,
    `schema_id: gaplune.aep.extension.manifest.v1`,
    `extension_id: ${input.extensionId}`,
    `version: ${input.version}`,
    `kind: nodelet_extension`,
    `namespace: ${ns}`,
    `verbs: ${verbs.join(",")}`,
    `entrypoint: ${input.extensionId.replace(/-/g, "_")}.wasm`,
    `wasm_sha256: ${schemaDigest}`,
    `signature_algorithm: ML-DSA-65`,
    `signer_id: ${input.signerId}`,
    `signer_public_key_hex: ""`,
    `signature_hex: ""`,
    `max_memory_pages: ${maxMemoryPages}`,
    `max_fuel: ${maxFuel}`,
    `timeout_ms: ${timeoutMs}`,
    `ucb_domain: ${ns}`,
    "",
  ].join("\n");
}
