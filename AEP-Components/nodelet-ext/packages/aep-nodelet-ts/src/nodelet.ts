/**
 * Fluent FastMCP-style host-side `AepNodelet` builder for Node/Deno/Bun.
 *
 * Supports `tool()`, `resource("config://{key}")`, `prompt()`, modular `mount(namespace, sub)`,
 * Providers, composable Transforms, ordered bidirectional Middleware and typed JSON-RPC dispatch.
 */

import { createHash } from "node:crypto";
import { emitDeclarativeGapManifest } from "./dock.js";
import {
  MiddlewarePipeline,
  isForbiddenObjectKey,
  type MiddlewareContext,
  type NodeletMiddleware,
} from "./middleware.js";
import {
  ExternalVerbCatalog,
  NodeletNamespaceError,
  parseExternalVerb,
  validateThirdPartyNamespace,
  validateVerb,
} from "./namespace.js";
import {
  LocalProvider,
  parseUriTemplate,
  type LocalPromptHandler,
  type LocalResourceHandler,
  type LocalToolHandler,
  type NodeletProvider,
  type ParsedUriTemplate,
} from "./providers.js";
import {
  applyArgumentReshape,
  type NodeletTransform,
  type TransformCatalog,
} from "./transforms.js";

export interface ToolBuilderOptions {
  readonly description?: string;
  readonly inputSchema?: Record<string, unknown>;
  readonly states?: readonly string[];
  readonly tenants?: readonly string[];
  readonly callers?: readonly string[];
  readonly taintGate?: boolean;
  readonly tags?: readonly string[];
}

export interface ResourceBuilderOptions {
  readonly name?: string;
  readonly mimeType?: string;
  readonly taintedExternal?: boolean;
  readonly tags?: readonly string[];
}

export interface PromptBuilderOptions {
  readonly description?: string;
  readonly arguments?: readonly string[];
  readonly tags?: readonly string[];
}

export interface NodeletFrameRequest {
  readonly sessionId: string;
  readonly callerDid: string;
  readonly tenantId: string;
  readonly activeStateId: string;
  readonly timestampMs: number;
  readonly frame: {
    readonly jsonrpc: "2.0";
    readonly id: number | string;
    readonly method: string;
    readonly params?: Record<string, unknown>;
  };
}

export interface NodeletFrameResponse {
  readonly statusCode: number;
  readonly elementId?: string;
  readonly receiptRootHex?: string;
  readonly traceStages?: readonly string[];
  readonly body: Record<string, unknown>;
}

interface MountedSource {
  readonly mountNamespace: string;
  readonly provider: NodeletProvider;
}

export class AepNodelet {
  public readonly namespace: string;
  private readonly local = new LocalProvider();
  private readonly extraProviders: MountedSource[] = [];
  private readonly transforms: NodeletTransform[] = [];
  private readonly middleware = new MiddlewarePipeline();

  public constructor(namespace: string) {
    this.namespace = validateThirdPartyNamespace(namespace);
  }

  public tool(
    name: string,
    handler: LocalToolHandler,
    opts: ToolBuilderOptions = {},
  ): this {
    const verb = validateVerb(name);
    this.local.addTool(
      {
        verb,
        summary: opts.description ?? `Governed AEP tool ${verb}`,
        inputSchema: opts.inputSchema ?? { type: "object", additionalProperties: true },
        actionPath: `nodelet.tool.${verb}`,
        allowedStates: [...(opts.states ?? [])],
        allowedTenants: [...(opts.tenants ?? [])],
        allowedCallers: [...(opts.callers ?? [])],
        requiresDeclassificationWhenTainted: opts.taintGate ?? false,
        tags: [...(opts.tags ?? [])],
      },
      handler,
    );
    return this;
  }

  public resource(
    uriTemplate: string,
    handler: LocalResourceHandler,
    opts: ResourceBuilderOptions = {},
  ): this {
    const derivedName =
      opts.name ?? uriTemplate.replace(/[^a-zA-Z0-9_-]+/g, "_").replace(/^_+|_+$/g, "");
    this.local.addResource(
      {
        uriTemplate,
        name: derivedName,
        mimeType: opts.mimeType ?? "text/plain",
        taintedExternal: opts.taintedExternal ?? false,
        tags: [...(opts.tags ?? [])],
      },
      handler,
    );
    return this;
  }

  public prompt(
    name: string,
    handler: LocalPromptHandler,
    opts: PromptBuilderOptions = {},
  ): this {
    this.local.addPrompt(
      {
        name,
        description: opts.description ?? `Governed AEP prompt ${name}`,
        argumentNames: [...(opts.arguments ?? [])],
        tags: [...(opts.tags ?? [])],
      },
      handler,
    );
    return this;
  }

  public addProvider(namespace: string, provider: NodeletProvider): this {
    const validNs = validateThirdPartyNamespace(namespace);
    this.extraProviders.push({ mountNamespace: validNs, provider });
    return this;
  }

  /**
   * Modular sub-nodelet composition under a validated reverse-domain namespace.
   * Refuses reserved prefixes (`aep.core.*`, `agency.newlisbon.*`) deterministically.
   */
  public mount(namespace: string, subNodelet: AepNodelet): this {
    const validNs = validateThirdPartyNamespace(namespace);
    this.extraProviders.push({ mountNamespace: validNs, provider: subNodelet.local });
    for (const nested of subNodelet.extraProviders) {
      this.extraProviders.push(nested);
    }
    return this;
  }

  public transform(tf: NodeletTransform): this {
    this.transforms.push(tf);
    return this;
  }

  public use(layer: NodeletMiddleware): this {
    this.middleware.push(layer);
    return this;
  }

  public build(): CompiledNodelet {
    const sources: MountedSource[] = [
      { mountNamespace: this.namespace, provider: this.local },
      ...this.extraProviders,
    ];
    const verbCatalog = new ExternalVerbCatalog();
    const catalog: TransformCatalog = {
      tools: [],
      resources: [],
      prompts: [],
      verbAliases: new Map(),
      argReshapes: new Map(),
      resourceToolBindings: new Map(),
    };
    const toolRoutes = new Map<string, { sourceIdx: number; providerVerb: string }>();
    const resourceRoutes: Array<{ template: ParsedUriTemplate; sourceIdx: number }> = [];
    const promptRoutes = new Map<string, { sourceIdx: number; innerName: string }>();

    sources.forEach((src, srcIdx) => {
      validateThirdPartyNamespace(src.mountNamespace);
      for (const spec of src.provider.toolSpecs()) {
        const rawVerb = spec.verb;
        let canonical: string;
        if (rawVerb.startsWith("ext:")) {
          const parsed = parseExternalVerb(rawVerb);
          canonical = verbCatalog.mountVerb(parsed.namespace, parsed.verb);
        } else {
          canonical = verbCatalog.mountVerb(src.mountNamespace, rawVerb);
        }
        toolRoutes.set(canonical, { sourceIdx: srcIdx, providerVerb: rawVerb });
        catalog.tools.push({ ...spec, verb: canonical });
      }
      for (const res of src.provider.resourceSpecs()) {
        resourceRoutes.push({ template: parseUriTemplate(res.uriTemplate), sourceIdx: srcIdx });
        catalog.resources.push(res);
      }
      for (const p of src.provider.promptSpecs()) {
        const exposedName = srcIdx === 0 ? p.name : `${src.mountNamespace}:${p.name}`;
        promptRoutes.set(exposedName, { sourceIdx: srcIdx, innerName: p.name });
        catalog.prompts.push({ ...p, name: exposedName });
      }
    });

    for (const tf of this.transforms) {
      tf.apply(catalog);
    }

    const unique = new Set<string>();
    for (const tool of catalog.tools) {
      if (unique.has(tool.verb)) {
        throw new NodeletNamespaceError(
          "aep.compose.verb_collision",
          `duplicate exposed canonical verb '${tool.verb}'`,
        );
      }
      unique.add(tool.verb);
    }

    return new CompiledNodelet(
      this.namespace,
      sources.map((s) => s.provider),
      catalog,
      toolRoutes,
      resourceRoutes,
      promptRoutes,
      this.middleware,
    );
  }
}

export class CompiledNodelet {
  public readonly namespace: string;
  private readonly providers: readonly NodeletProvider[];
  private readonly catalog: TransformCatalog;
  private readonly toolRoutes: ReadonlyMap<string, { sourceIdx: number; providerVerb: string }>;
  private readonly resourceRoutes: ReadonlyArray<{
    template: ParsedUriTemplate;
    sourceIdx: number;
  }>;
  private readonly promptRoutes: ReadonlyMap<string, { sourceIdx: number; innerName: string }>;
  private readonly middleware: MiddlewarePipeline;

  public constructor(
    namespace: string,
    providers: readonly NodeletProvider[],
    catalog: TransformCatalog,
    toolRoutes: ReadonlyMap<string, { sourceIdx: number; providerVerb: string }>,
    resourceRoutes: ReadonlyArray<{ template: ParsedUriTemplate; sourceIdx: number }>,
    promptRoutes: ReadonlyMap<string, { sourceIdx: number; innerName: string }>,
    middleware: MiddlewarePipeline,
  ) {
    this.namespace = namespace;
    this.providers = providers;
    this.catalog = catalog;
    this.toolRoutes = toolRoutes;
    this.resourceRoutes = resourceRoutes;
    this.promptRoutes = promptRoutes;
    this.middleware = middleware;
  }

  public exposedVerbs(): string[] {
    return this.catalog.tools.map((t) => t.verb);
  }

  public emitGapManifest(extensionId: string, signerId: string, version = "0.1.0"): string {
    return emitDeclarativeGapManifest({
      extensionId,
      namespace: this.namespace,
      version,
      signerId,
      tools: this.catalog.tools,
    });
  }

  public handleFrame(req: NodeletFrameRequest): NodeletFrameResponse {
    const { id, method, params = {} } = req.frame;
    if (method === "tools/list") {
      const admissible = this.catalog.tools.filter((t) => {
        const stateOk = t.allowedStates.length === 0 || t.allowedStates.includes(req.activeStateId);
        const tenantOk = t.allowedTenants.length === 0 || t.allowedTenants.includes(req.tenantId);
        const callerOk = t.allowedCallers.length === 0 || t.allowedCallers.includes(req.callerDid);
        return stateOk && tenantOk && callerOk;
      });
      return {
        statusCode: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: {
            tools: admissible.map((t) => ({
              name: t.verb,
              description: t.summary,
              inputSchema: t.inputSchema,
            })),
          },
        },
      };
    }

    if (method === "resources/read") {
      const rawUri = Object.hasOwn(params, "uri") ? params["uri"] : undefined;
      const uri = typeof rawUri === "string" ? rawUri : "";
      for (const route of this.resourceRoutes) {
        if (route.template.match(uri) !== undefined) {
          const provider = this.providers[route.sourceIdx];
          const res = provider?.readResource(uri);
          if (res !== undefined) {
            return {
              statusCode: 200,
              body: {
                jsonrpc: "2.0",
                id,
                result: {
                  contents: [{ uri, mimeType: res.mimeType, text: res.body }],
                },
              },
            };
          }
        }
      }
      return {
        statusCode: 404,
        body: {
          jsonrpc: "2.0",
          id,
          error: { code: -32002, message: `resource '${uri}' not found (DENY on miss)` },
        },
      };
    }

    if (method === "prompts/get") {
      const rawName = Object.hasOwn(params, "name") ? params["name"] : undefined;
      const name = typeof rawName === "string" ? rawName : "";
      const route = this.promptRoutes.get(name);
      if (route === undefined) {
        return {
          statusCode: 404,
          body: {
            jsonrpc: "2.0",
            id,
            error: { code: -32002, message: `prompt '${name}' not found (DENY on miss)` },
          },
        };
      }
      const rawArgsVal = Object.hasOwn(params, "arguments") ? params["arguments"] : undefined;
      const rawArgs =
        typeof rawArgsVal === "object" && rawArgsVal !== null && !Array.isArray(rawArgsVal)
          ? (rawArgsVal as Record<string, unknown>)
          : {};
      const strArgs = Object.create(null) as Record<string, string>;
      for (const [k, v] of Object.entries(rawArgs)) {
        if (!isForbiddenObjectKey(k) && typeof v === "string") {
          strArgs[k] = v;
        }
      }
      const text = this.providers[route.sourceIdx]?.renderPrompt(route.innerName, strArgs) ?? "";
      return {
        statusCode: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: {
            messages: [{ role: "user", content: { type: "text", text } }],
          },
        },
      };
    }

    if (method === "tools/call") {
      const rawVerb = Object.hasOwn(params, "name") ? params["name"] : undefined;
      const verb = typeof rawVerb === "string" ? rawVerb : "";
      const spec = this.catalog.tools.find((t) => t.verb === verb);
      if (
        spec === undefined ||
        (spec.allowedStates.length > 0 && !spec.allowedStates.includes(req.activeStateId))
      ) {
        return {
          statusCode: 403,
          body: {
            jsonrpc: "2.0",
            id,
            error: {
              code: -32004,
              message: `aep.nodelet.verb_not_projected: verb '${verb}' denied in state '${req.activeStateId}'`,
            },
          },
        };
      }

      const rawArgsVal = Object.hasOwn(params, "arguments") ? params["arguments"] : undefined;
      const rawArgs =
        typeof rawArgsVal === "object" && rawArgsVal !== null && !Array.isArray(rawArgsVal)
          ? (rawArgsVal as Record<string, unknown>)
          : {};
      const reshape = this.catalog.argReshapes.get(verb);
      const effectiveArgs = applyArgumentReshape(rawArgs, reshape ?? {});
      const elementId = `elem_${createHash("sha256")
        .update(`${req.sessionId}|${req.callerDid}|${verb}|${req.timestampMs}`)
        .digest("hex")
        .slice(0, 16)}`;

      const ctx: MiddlewareContext = {
        sessionId: req.sessionId,
        callerDid: req.callerDid,
        tenantId: req.tenantId,
        activeStateId: req.activeStateId,
        canonicalVerb: verb,
        elementId,
        timestampMs: req.timestampMs,
        arguments: effectiveArgs,
        traceStages: [],
        metadata: Object.create(null) as Record<string, string>,
      };

      const exec = this.middleware.execute(ctx, (mctx) => {
        const resTpl = this.catalog.resourceToolBindings.get(verb);
        if (resTpl !== undefined) {
          const parsedTpl = parseUriTemplate(resTpl);
          let uri = "";
          let cursor = 0;
          for (const param of parsedTpl.paramNames) {
            const token = `{${param}}`;
            const idx = resTpl.indexOf(token, cursor);
            if (idx === -1) {
              throw new Error(`resource template '${resTpl}' placeholder mismatch`);
            }
            uri += resTpl.slice(cursor, idx);
            const rawVal = Object.hasOwn(mctx.arguments, param) ? mctx.arguments[param] : undefined;
            if (
              typeof rawVal !== "string" ||
              rawVal.length === 0 ||
              rawVal.includes("/") ||
              rawVal.includes("..") ||
              rawVal.includes("{") ||
              rawVal.includes("}") ||
              rawVal.includes("?") ||
              rawVal.includes("#")
            ) {
              throw new Error(`invalid resource parameter '${param}' (DENY on miss)`);
            }
            uri += rawVal;
            cursor = idx + token.length;
          }
          uri += resTpl.slice(cursor);
          for (const route of this.resourceRoutes) {
            if (route.template.raw === resTpl && route.template.match(uri) !== undefined) {
              const read = this.providers[route.sourceIdx]?.readResource(uri);
              if (read !== undefined) {
                return {
                  payload: { uri, mimeType: read.mimeType, text: read.body },
                  taintedExternal: read.taintedExternal,
                  wrapOutputAsInert: read.taintedExternal,
                };
              }
            }
          }
          throw new Error(`resource '${uri}' not found`);
        }

        const lookupVerb = this.catalog.verbAliases.get(verb) ?? verb;
        const route = this.toolRoutes.get(lookupVerb);
        if (route === undefined) {
          throw new Error(`unrouted verb '${verb}'`);
        }
        const provider = this.providers[route.sourceIdx];
        if (provider === undefined) {
          throw new Error(`missing provider for verb '${verb}'`);
        }
        return provider.invokeTool(route.providerVerb, mctx.arguments);
      });

      if (!exec.ok) {
        return {
          statusCode: exec.deny.statusCode,
          traceStages: ctx.traceStages,
          body: {
            jsonrpc: "2.0",
            id,
            error: {
              code: exec.deny.errorCode,
              message: `${exec.deny.tag}: ${exec.deny.reason}`,
            },
          },
        };
      }

      return {
        statusCode: 200,
        elementId,
        receiptRootHex: exec.receiptRootHex,
        traceStages: ctx.traceStages,
        body: {
          jsonrpc: "2.0",
          id,
          result: {
            structuredContent: exec.outcome.payload,
            _aep: {
              element_id: elementId,
              receipt_root_hex: exec.receiptRootHex,
            },
          },
        },
      };
    }

    return {
      statusCode: 404,
      body: {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `method '${method}' not supported (DENY on miss)` },
      },
    };
  }
}

export function createNodelet(namespace: string): AepNodelet {
  return new AepNodelet(namespace);
}
