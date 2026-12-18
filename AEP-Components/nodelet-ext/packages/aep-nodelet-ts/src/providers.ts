/**
 * Modular Providers (`LocalProvider`, `ExtensionProvider`, `ConnectorProvider`)
 * and deterministic URI template routing (`config://{key}`) for `@aep/nodelet`.
 */

import {
  formatExternalVerb,
  NodeletNamespaceError,
  validateThirdPartyNamespace,
  validateVerb,
} from "./namespace.js";
import { isForbiddenObjectKey, type ToolDispatchOutcome } from "./middleware.js";

export const EXT_MAX_MEMORY_PAGES = 64;
export const EXT_MAX_FUEL = 1_000_000;
export const EXT_MAX_TIMEOUT_MS = 2_000;
export const EXT_SIGNATURE_ALG = "ML-DSA-65";

export interface ProviderToolSpec {
  verb: string;
  summary: string;
  inputSchema: Record<string, unknown>;
  actionPath: string;
  allowedStates: string[];
  allowedTenants: string[];
  allowedCallers: string[];
  requiresDeclassificationWhenTainted: boolean;
  tags: string[];
}

export interface ProviderResourceSpec {
  uriTemplate: string;
  name: string;
  mimeType: string;
  taintedExternal: boolean;
  tags: string[];
}

export interface ProviderPromptSpec {
  name: string;
  description: string;
  argumentNames: string[];
  tags: string[];
}

export interface ParsedUriTemplate {
  readonly raw: string;
  readonly paramNames: readonly string[];
  match(uri: string): Record<string, string> | undefined;
}

export function parseUriTemplate(raw: string): ParsedUriTemplate {
  if (raw.length === 0) {
    throw new Error("URI template must not be empty");
  }
  const paramNames: string[] = [];
  const segments: Array<{ kind: "lit"; value: string } | { kind: "param"; name: string }> = [];
  let cursor = 0;
  const seen = new Set<string>();

  while (cursor < raw.length) {
    const open = raw.indexOf("{", cursor);
    if (open === -1) {
      segments.push({ kind: "lit", value: raw.slice(cursor) });
      break;
    }
    if (open > cursor) {
      segments.push({ kind: "lit", value: raw.slice(cursor, open) });
    }
    const close = raw.indexOf("}", open + 1);
    if (close === -1) {
      throw new Error(`unclosed placeholder in URI template '${raw}'`);
    }
    const name = raw.slice(open + 1, close);
    if (!/^[A-Za-z0-9_-]+$/.test(name) || isForbiddenObjectKey(name) || seen.has(name)) {
      throw new Error(`invalid or duplicate placeholder '${name}' in URI template '${raw}'`);
    }
    seen.add(name);
    paramNames.push(name);
    segments.push({ kind: "param", name });
    cursor = close + 1;
  }

  return {
    raw,
    paramNames,
    match(uri: string): Record<string, string> | undefined {
      const out = Object.create(null) as Record<string, string>;
      let pos = 0;
      for (let i = 0; i < segments.length; i += 1) {
        const seg = segments[i];
        if (seg === undefined) {
          return undefined;
        }
        if (seg.kind === "lit") {
          if (!uri.startsWith(seg.value, pos)) {
            return undefined;
          }
          pos += seg.value.length;
        } else {
          const next = segments[i + 1];
          let end = uri.length;
          if (next !== undefined && next.kind === "lit") {
            const idx = uri.indexOf(next.value, pos);
            if (idx === -1) {
              return undefined;
            }
            end = idx;
          }
          const val = uri.slice(pos, end);
          if (
            val.length === 0 ||
            val.includes("/") ||
            val.includes("..") ||
            val.includes("?") ||
            val.includes("#")
          ) {
            return undefined;
          }
          out[seg.name] = val;
          pos = end;
        }
      }
      return pos === uri.length ? out : undefined;
    },
  };
}

export interface NodeletProvider {
  readonly providerKind: "local" | "extension" | "connector";
  toolSpecs(): ProviderToolSpec[];
  resourceSpecs(): ProviderResourceSpec[];
  promptSpecs(): ProviderPromptSpec[];
  invokeTool(verb: string, args: Record<string, unknown>): ToolDispatchOutcome;
  readResource(uri: string): { body: string; mimeType: string; taintedExternal: boolean } | undefined;
  renderPrompt(name: string, args: Record<string, string>): string | undefined;
}

export type LocalToolHandler = (args: Record<string, unknown>) => Record<string, unknown> | string;
export type LocalResourceHandler = (params: Record<string, string>) => string;
export type LocalPromptHandler = (args: Record<string, string>) => string;

interface LocalToolEntry {
  readonly spec: ProviderToolSpec;
  readonly handler: LocalToolHandler;
}

interface LocalResourceEntry {
  readonly spec: ProviderResourceSpec;
  readonly template: ParsedUriTemplate;
  readonly handler: LocalResourceHandler;
}

interface LocalPromptEntry {
  readonly spec: ProviderPromptSpec;
  readonly handler: LocalPromptHandler;
}

export class LocalProvider implements NodeletProvider {
  public readonly providerKind = "local" as const;
  private readonly tools = new Map<string, LocalToolEntry>();
  private readonly resources: LocalResourceEntry[] = [];
  private readonly prompts = new Map<string, LocalPromptEntry>();

  public addTool(spec: ProviderToolSpec, handler: LocalToolHandler): void {
    this.tools.set(spec.verb, { spec, handler });
  }

  public addResource(spec: ProviderResourceSpec, handler: LocalResourceHandler): void {
    const template = parseUriTemplate(spec.uriTemplate);
    this.resources.push({ spec, template, handler });
  }

  public addPrompt(spec: ProviderPromptSpec, handler: LocalPromptHandler): void {
    this.prompts.set(spec.name, { spec, handler });
  }

  public toolSpecs(): ProviderToolSpec[] {
    return [...this.tools.values()].map((t) => ({
      ...t.spec,
      allowedStates: [...t.spec.allowedStates],
      allowedTenants: [...t.spec.allowedTenants],
      allowedCallers: [...t.spec.allowedCallers],
      tags: [...t.spec.tags],
    }));
  }

  public resourceSpecs(): ProviderResourceSpec[] {
    return this.resources.map((r) => ({ ...r.spec, tags: [...r.spec.tags] }));
  }

  public promptSpecs(): ProviderPromptSpec[] {
    return [...this.prompts.values()].map((p) => ({
      ...p.spec,
      argumentNames: [...p.spec.argumentNames],
      tags: [...p.spec.tags],
    }));
  }

  public invokeTool(verb: string, args: Record<string, unknown>): ToolDispatchOutcome {
    const entry = this.tools.get(verb);
    if (entry === undefined) {
      throw new Error(`unknown local tool '${verb}'`);
    }
    const raw = entry.handler(args);
    const payload = typeof raw === "string" ? { result: raw } : raw;
    return {
      payload,
      taintedExternal: false,
      wrapOutputAsInert: false,
    };
  }

  public readResource(
    uri: string,
  ): { body: string; mimeType: string; taintedExternal: boolean } | undefined {
    for (const entry of this.resources) {
      const params = entry.template.match(uri);
      if (params !== undefined) {
        return {
          body: entry.handler(params),
          mimeType: entry.spec.mimeType,
          taintedExternal: entry.spec.taintedExternal,
        };
      }
    }
    return undefined;
  }

  public renderPrompt(name: string, args: Record<string, string>): string | undefined {
    const entry = this.prompts.get(name);
    if (entry === undefined) {
      return undefined;
    }
    return entry.handler(args);
  }
}

export interface SignedExtensionManifest {
  readonly extensionId: string;
  readonly namespace: string;
  readonly wasmSha256: string;
  readonly signatureAlgorithm: string;
  readonly signerId: string;
  readonly signatureHex: string;
  readonly maxMemoryPages: number;
  readonly maxFuel: number;
  readonly timeoutMs: number;
  readonly verbs: readonly string[];
}

export function validateSignedExtensionManifest(manifest: SignedExtensionManifest): void {
  validateThirdPartyNamespace(manifest.namespace);
  if (!/^[a-f0-9]{64}$/.test(manifest.wasmSha256)) {
    throw new NodeletNamespaceError(
      "aep.extension.invalid_hash",
      "wasmSha256 must be 64 lowercase hex characters",
    );
  }
  if (manifest.signatureAlgorithm !== EXT_SIGNATURE_ALG) {
    throw new NodeletNamespaceError(
      "aep.extension.unsigned",
      `signatureAlgorithm must be ${EXT_SIGNATURE_ALG}`,
    );
  }
  if (manifest.signerId.trim().length === 0 || manifest.signatureHex.trim().length === 0) {
    throw new NodeletNamespaceError(
      "aep.extension.unsigned",
      `extension '${manifest.extensionId}' is unsigned (DENY on miss)`,
    );
  }
  if (manifest.maxMemoryPages < 1 || manifest.maxMemoryPages > EXT_MAX_MEMORY_PAGES) {
    throw new NodeletNamespaceError(
      "aep.extension.budget_exceeded",
      `maxMemoryPages ${manifest.maxMemoryPages} exceeds ${EXT_MAX_MEMORY_PAGES} (4 MiB bound)`,
    );
  }
  if (manifest.maxFuel < 1 || manifest.maxFuel > EXT_MAX_FUEL) {
    throw new NodeletNamespaceError(
      "aep.extension.budget_exceeded",
      `maxFuel ${manifest.maxFuel} exceeds ${EXT_MAX_FUEL} bound`,
    );
  }
  if (manifest.timeoutMs < 1 || manifest.timeoutMs > EXT_MAX_TIMEOUT_MS) {
    throw new NodeletNamespaceError(
      "aep.extension.budget_exceeded",
      `timeoutMs ${manifest.timeoutMs} exceeds ${EXT_MAX_TIMEOUT_MS} ms bound`,
    );
  }
  if (manifest.verbs.length === 0) {
    throw new NodeletNamespaceError("aep.extension.invalid", "extension declares zero verbs");
  }
  for (const verb of manifest.verbs) {
    validateVerb(verb);
  }
}

export class ExtensionProvider implements NodeletProvider {
  public readonly providerKind = "extension" as const;
  private readonly manifest: SignedExtensionManifest;
  private readonly executor: (
    verb: string,
    args: Record<string, unknown>,
  ) => Record<string, unknown>;

  public constructor(
    manifest: SignedExtensionManifest,
    executor: (verb: string, args: Record<string, unknown>) => Record<string, unknown>,
  ) {
    validateSignedExtensionManifest(manifest);
    this.manifest = manifest;
    this.executor = executor;
  }

  public toolSpecs(): ProviderToolSpec[] {
    return this.manifest.verbs.map((v) => ({
      verb: formatExternalVerb(this.manifest.namespace, v),
      summary: `Signed 3rd-party WASM extension verb ext:${this.manifest.namespace}:${v}`,
      inputSchema: { type: "object", additionalProperties: true },
      actionPath: `ext.${this.manifest.namespace}.${v}`,
      allowedStates: [],
      allowedTenants: [],
      allowedCallers: [],
      requiresDeclassificationWhenTainted: false,
      tags: ["extension", this.manifest.namespace],
    }));
  }

  public resourceSpecs(): ProviderResourceSpec[] {
    return [];
  }

  public promptSpecs(): ProviderPromptSpec[] {
    return [];
  }

  public invokeTool(verb: string, args: Record<string, unknown>): ToolDispatchOutcome {
    const matched = this.manifest.verbs.find(
      (v) => formatExternalVerb(this.manifest.namespace, v) === verb,
    );
    if (matched === undefined) {
      throw new Error(`extension '${this.manifest.extensionId}' does not export '${verb}'`);
    }
    return {
      payload: this.executor(matched, args),
      taintedExternal: false,
      wrapOutputAsInert: false,
    };
  }

  public readResource(): undefined {
    return undefined;
  }

  public renderPrompt(): undefined {
    return undefined;
  }
}

export interface SignedConnectorPin {
  readonly connectorId: string;
  readonly namespace: string;
  readonly schemaSha256: string;
  readonly signatureHex: string;
  readonly verbs: readonly string[];
}

export class ConnectorProvider implements NodeletProvider {
  public readonly providerKind = "connector" as const;
  private readonly pin: SignedConnectorPin;
  private readonly executor: (
    verb: string,
    args: Record<string, unknown>,
  ) => Record<string, unknown>;

  public constructor(
    pin: SignedConnectorPin,
    executor: (verb: string, args: Record<string, unknown>) => Record<string, unknown>,
  ) {
    validateThirdPartyNamespace(pin.namespace);
    if (pin.signatureHex.trim().length === 0 || !/^[a-f0-9]{64}$/.test(pin.schemaSha256)) {
      throw new NodeletNamespaceError(
        "aep.connector.unsigned",
        `connector '${pin.connectorId}' must carry a pinned SHA-256 and signature`,
      );
    }
    for (const v of pin.verbs) {
      validateVerb(v);
    }
    this.pin = pin;
    this.executor = executor;
  }

  public toolSpecs(): ProviderToolSpec[] {
    return this.pin.verbs.map((v) => ({
      verb: formatExternalVerb(this.pin.namespace, v),
      summary: `Signed external connector ${this.pin.connectorId} verb ${v}`,
      inputSchema: { type: "object", additionalProperties: true },
      actionPath: `connector.${this.pin.connectorId}.${v}`,
      allowedStates: [],
      allowedTenants: [],
      allowedCallers: [],
      requiresDeclassificationWhenTainted: false,
      tags: ["connector", this.pin.connectorId],
    }));
  }

  public resourceSpecs(): ProviderResourceSpec[] {
    return [];
  }

  public promptSpecs(): ProviderPromptSpec[] {
    return [];
  }

  public invokeTool(verb: string, args: Record<string, unknown>): ToolDispatchOutcome {
    const matched = this.pin.verbs.find(
      (v) => formatExternalVerb(this.pin.namespace, v) === verb,
    );
    if (matched === undefined) {
      throw new Error(`connector '${this.pin.connectorId}' has no verb '${verb}'`);
    }
    return {
      payload: {
        __aep_inert_data: true,
        data: this.executor(matched, args),
      },
      taintedExternal: true,
      wrapOutputAsInert: true,
    };
  }

  public readResource(): undefined {
    return undefined;
  }

  public renderPrompt(): undefined {
    return undefined;
  }
}
