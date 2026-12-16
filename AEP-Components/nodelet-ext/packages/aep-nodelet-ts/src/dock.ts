/**
 * Typed host-side leaf kernel dock bridge and declarative GAP / `extension.gaplune`
 * manifest emitter for `@aep/nodelet` (Node/Deno/Bun host runtime, zero QuickJS-in-WASM).
 */

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { validateThirdPartyNamespace, validateVerb } from "./namespace.js";
import type { ProviderToolSpec } from "./providers.js";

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
  send(request: LeafKernelDockRequest): LeafKernelDockResponse;
}

/**
 * Host-side typed transport invoking a compiled `aep-nodelet-ext` or `aep-nodelet`
 * Rust/WASM leaf kernel binary over framed stdio JSON-RPC.
 */
export class StdioLeafKernelDock implements LeafKernelDockTransport {
  private readonly binaryPath: string;
  private readonly args: readonly string[];

  public constructor(binaryPath: string, args: readonly string[] = ["--frame"]) {
    this.binaryPath = binaryPath;
    this.args = args;
  }

  public send(request: LeafKernelDockRequest): LeafKernelDockResponse {
    const res = spawnSync(this.binaryPath, this.args, {
      input: JSON.stringify(request),
      encoding: "utf8",
      timeout: 5_000,
    });
    if (res.status !== 0) {
      throw new Error(
        `leaf kernel dock exited with status ${String(res.status)}: ${res.stderr ?? ""}`,
      );
    }
    const line = (res.stdout ?? "").trim();
    return JSON.parse(line) as LeafKernelDockResponse;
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
