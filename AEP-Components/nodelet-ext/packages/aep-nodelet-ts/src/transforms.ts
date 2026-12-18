/**
 * Composable FastMCP-style Transforms for `@aep/nodelet`:
 * NamespaceTransform, VisibilityTransform, CapabilityProjectionTransform,
 * ToolTransform and ResourcesAsToolsTransform.
 */

import { isForbiddenObjectKey } from "./middleware.js";
import {
  formatExternalVerb,
  NodeletNamespaceError,
  parseExternalVerb,
  validateThirdPartyNamespace,
  validateVerb,
} from "./namespace.js";
import type {
  ProviderPromptSpec,
  ProviderResourceSpec,
  ProviderToolSpec,
} from "./providers.js";
import { parseUriTemplate } from "./providers.js";

export interface ArgumentReshape {
  readonly renameFields?: Readonly<Record<string, string>>;
  readonly defaultValues?: Readonly<Record<string, unknown>>;
  readonly stripFields?: readonly string[];
}

export function applyArgumentReshape(
  args: Record<string, unknown>,
  reshape: ArgumentReshape,
): Record<string, unknown> {
  const stripSet = new Set(reshape.stripFields ?? []);
  const out = Object.create(null) as Record<string, unknown>;
  const renames = reshape.renameFields;
  for (const [k, v] of Object.entries(args)) {
    if (isForbiddenObjectKey(k) || stripSet.has(k)) {
      continue;
    }
    const renamed =
      renames !== undefined && Object.hasOwn(renames, k) ? renames[k] : undefined;
    const targetKey = renamed ?? k;
    if (isForbiddenObjectKey(targetKey)) {
      continue;
    }
    out[targetKey] = v;
  }
  if (reshape.defaultValues !== undefined) {
    for (const [k, v] of Object.entries(reshape.defaultValues)) {
      if (isForbiddenObjectKey(k)) {
        continue;
      }
      if (!Object.hasOwn(out, k)) {
        out[k] = v;
      }
    }
  }
  return out;
}

export interface TransformCatalog {
  tools: ProviderToolSpec[];
  resources: ProviderResourceSpec[];
  prompts: ProviderPromptSpec[];
  verbAliases: Map<string, string>;
  argReshapes: Map<string, ArgumentReshape>;
  resourceToolBindings: Map<string, string>;
}

export interface NodeletTransform {
  readonly name: string;
  apply(catalog: TransformCatalog): void;
}

export class NamespaceTransform implements NodeletTransform {
  public readonly name = "NamespaceTransform";
  private readonly namespace: string;

  public constructor(namespace: string) {
    this.namespace = validateThirdPartyNamespace(namespace);
  }

  public apply(catalog: TransformCatalog): void {
    const seen = new Set<string>();
    for (const tool of catalog.tools) {
      const original = catalog.verbAliases.get(tool.verb) ?? tool.verb;
      catalog.verbAliases.delete(tool.verb);
      let canonical: string;
      if (tool.verb.startsWith("ext:")) {
        parseExternalVerb(tool.verb);
        canonical = tool.verb;
      } else {
        canonical = formatExternalVerb(this.namespace, tool.verb);
      }
      if (seen.has(canonical)) {
        throw new NodeletNamespaceError(
          "aep.transform.verb_collision",
          `NamespaceTransform collision on '${canonical}'`,
        );
      }
      seen.add(canonical);
      catalog.verbAliases.set(canonical, original);
      tool.verb = canonical;
    }
  }
}

export interface VisibilityOptions {
  readonly allowVerbs?: readonly string[];
  readonly denyVerbs?: readonly string[];
  readonly allowTags?: readonly string[];
  readonly denyTags?: readonly string[];
}

export class VisibilityTransform implements NodeletTransform {
  public readonly name = "VisibilityTransform";
  private readonly allowVerbs: Set<string>;
  private readonly denyVerbs: Set<string>;
  private readonly allowTags: Set<string>;
  private readonly denyTags: Set<string>;

  public constructor(opts: VisibilityOptions) {
    this.allowVerbs = new Set(opts.allowVerbs ?? []);
    this.denyVerbs = new Set(opts.denyVerbs ?? []);
    this.allowTags = new Set(opts.allowTags ?? []);
    this.denyTags = new Set(opts.denyTags ?? []);
  }

  private visible(name: string, tags: readonly string[]): boolean {
    if (this.denyVerbs.has(name)) {
      return false;
    }
    if (this.denyTags.size > 0 && tags.some((t) => this.denyTags.has(t))) {
      return false;
    }
    if (this.allowVerbs.size > 0 && !this.allowVerbs.has(name)) {
      return false;
    }
    if (this.allowTags.size > 0 && !tags.some((t) => this.allowTags.has(t))) {
      return false;
    }
    return true;
  }

  public apply(catalog: TransformCatalog): void {
    catalog.tools = catalog.tools.filter((t) => this.visible(t.verb, t.tags));
    catalog.resources = catalog.resources.filter((r) => this.visible(r.name, r.tags));
    catalog.prompts = catalog.prompts.filter((p) => this.visible(p.name, p.tags));
  }
}

export interface CapabilityProjectionOptions {
  readonly targetVerb?: string;
  readonly targetTag?: string;
  readonly states?: readonly string[];
  readonly tenants?: readonly string[];
  readonly callers?: readonly string[];
  readonly taintGate?: boolean;
}

export class CapabilityProjectionTransform implements NodeletTransform {
  public readonly name = "CapabilityProjectionTransform";
  private readonly opts: CapabilityProjectionOptions;

  public constructor(opts: CapabilityProjectionOptions) {
    this.opts = opts;
  }

  public apply(catalog: TransformCatalog): void {
    for (const tool of catalog.tools) {
      const verbOk = this.opts.targetVerb === undefined || this.opts.targetVerb === tool.verb;
      const tagOk =
        this.opts.targetTag === undefined || tool.tags.includes(this.opts.targetTag);
      if (!verbOk || !tagOk) {
        continue;
      }
      if (this.opts.states !== undefined) {
        tool.allowedStates = [...this.opts.states];
      }
      if (this.opts.tenants !== undefined) {
        tool.allowedTenants = [...this.opts.tenants];
      }
      if (this.opts.callers !== undefined) {
        tool.allowedCallers = [...this.opts.callers];
      }
      if (this.opts.taintGate !== undefined) {
        tool.requiresDeclassificationWhenTainted = this.opts.taintGate;
      }
    }
  }
}

export interface ToolTransformOptions {
  readonly sourceVerb: string;
  readonly renameTo?: string;
  readonly summary?: string;
  readonly reshape?: ArgumentReshape;
}

export class ToolTransform implements NodeletTransform {
  public readonly name = "ToolTransform";
  private readonly opts: ToolTransformOptions;

  public constructor(opts: ToolTransformOptions) {
    this.opts = opts;
  }

  public apply(catalog: TransformCatalog): void {
    const idx = catalog.tools.findIndex((t) => t.verb === this.opts.sourceVerb);
    if (idx === -1) {
      return;
    }
    const target = catalog.tools[idx];
    if (target === undefined) {
      return;
    }
    let nextVerb = target.verb;
    if (this.opts.renameTo !== undefined) {
      if (this.opts.renameTo.startsWith("ext:")) {
        parseExternalVerb(this.opts.renameTo);
      } else {
        validateVerb(this.opts.renameTo);
      }
      const collides = catalog.tools.some((t, i) => i !== idx && t.verb === this.opts.renameTo);
      if (collides) {
        throw new NodeletNamespaceError(
          "aep.transform.verb_collision",
          `ToolTransform rename collides on '${this.opts.renameTo}'`,
        );
      }
      nextVerb = this.opts.renameTo;
    }
    const original = catalog.verbAliases.get(target.verb) ?? target.verb;
    catalog.verbAliases.delete(target.verb);
    target.verb = nextVerb;
    if (this.opts.summary !== undefined) {
      target.summary = this.opts.summary;
    }
    catalog.verbAliases.set(nextVerb, original);
    if (this.opts.reshape !== undefined) {
      catalog.argReshapes.set(nextVerb, this.opts.reshape);
    }
  }
}

export class ResourcesAsToolsTransform implements NodeletTransform {
  public readonly name = "ResourcesAsToolsTransform";
  private readonly namespace: string;
  private readonly verbPrefix: string;

  public constructor(namespace: string, verbPrefix = "read_resource") {
    this.namespace = validateThirdPartyNamespace(namespace);
    this.verbPrefix = validateVerb(verbPrefix);
  }

  public apply(catalog: TransformCatalog): void {
    const existing = new Set(catalog.tools.map((t) => t.verb));
    for (const res of catalog.resources) {
      const safeName = res.name.toLowerCase().replace(/[^a-z0-9_-]/g, "_");
      const canonical = formatExternalVerb(this.namespace, `${this.verbPrefix}_${safeName}`);
      if (existing.has(canonical) || catalog.resourceToolBindings.has(canonical)) {
        throw new NodeletNamespaceError(
          "aep.transform.verb_collision",
          `ResourcesAsToolsTransform collided on '${canonical}'`,
        );
      }
      existing.add(canonical);
      const parsed = parseUriTemplate(res.uriTemplate);
      const props = Object.create(null) as Record<string, { type: string }>;
      for (const param of parsed.paramNames) {
        if (!isForbiddenObjectKey(param)) {
          props[param] = { type: "string" };
        }
      }
      catalog.resourceToolBindings.set(canonical, res.uriTemplate);
      catalog.tools.push({
        verb: canonical,
        summary: `Read governed resource ${res.uriTemplate}`,
        inputSchema: {
          type: "object",
          additionalProperties: false,
          properties: props,
          required: [...parsed.paramNames],
        },
        actionPath: `resource.read.${safeName}`,
        allowedStates: [],
        allowedTenants: [],
        allowedCallers: [],
        requiresDeclassificationWhenTainted: false,
        tags: [...res.tags, "resource_as_tool"],
      });
    }
  }
}
