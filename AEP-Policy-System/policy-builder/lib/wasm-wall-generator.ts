// WASM Extension Wall Generator - AEP v2.9 Policy System
// Generates deterministic, injection-safe `aep:extension-wall@2.9.0` JavaScript
// component sources, `kind: "wasm_extension"` Base Node manifests and conformance
// fixtures directly from domain invariants or AI-authored policy specs so users
// never hand-write Rust, WAT or WebAssembly to add custom Admit walls.

import type {
  AiWasmWallSpec,
  DomainInvariant,
  WasmExtensionWallFixture,
  WasmExtensionWallManifest,
  WasmExtensionWallProposal,
} from "./types.js";

const DEFAULT_EXT_MAX_FUEL = 50_000_000;
const DEFAULT_EXT_MAX_MEMORY_BYTES = 16 * 1024 * 1024;
const DEFAULT_EXT_MAX_TABLE_ELEMENTS = 10_000;
const DEFAULT_EXT_MAX_STACK_BYTES = 262_144;

/** Normalize a wall or invariant name into a clean lowercase identifier slug. */
export function wasmWallSlug(raw: string): string {
  const cleaned = String(raw)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 40);
  return cleaned.length > 0 ? cleaned : "custom_rule";
}

/** Collapse line breaks so untrusted descriptions stay on one comment line. */
function oneLine(text: string): string {
  return String(text).replace(/[\r\n\u2028\u2029]+/g, " ").replace(/\*\//g, "* /").trim();
}

/** Extract quoted string literals from a compact invariant expression. */
function quotedStrings(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(/"(?:[^"\\]|\\.)*"/g)) {
    try {
      const parsed: unknown = JSON.parse(m[0]);
      if (typeof parsed === "string") out.push(parsed);
    } catch {
      return [];
    }
  }
  return out;
}

/** Extract a JSON array of scalar values from a membership expression. */
function membershipValues(inv: DomainInvariant): (string | number | boolean)[] | null {
  if (Array.isArray(inv.values) && inv.values.length > 0) return inv.values;
  const expr = inv.expression ?? "";
  const match = expr.match(/\[[^\]]*\]/);
  if (!match) return null;
  try {
    const parsed: unknown = JSON.parse(match[0]);
    if (!Array.isArray(parsed) || parsed.length === 0) return null;
    if (parsed.every((v) => typeof v === "string" || typeof v === "number" || typeof v === "boolean")) {
      return parsed;
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Render an isolated ES module implementing `aep:extension-wall/wall@2.9.0`.
 * Every untrusted string, field name or scalar is embedded strictly through
 * `JSON.stringify` inside a frozen config object so no input can inject JS code.
 */
function renderWallModule(
  wallId: string,
  description: string,
  config: Record<string, unknown>,
  checkBodyLines: string[]
): string {
  const safeDesc = oneLine(description);
  const serializedConfig = JSON.stringify(config);
  const body = checkBodyLines.map((line) => `    ${line}`).join("\n");
  return `/**
 * AI-generated AEP 2.9 custom Admit wall (aep:extension-wall@2.9.0).
 * Rule: ${safeDesc}
 * Compiled by PolicyBuilder via jco componentize; zero host, filesystem or socket imports.
 */
const WALL_ID = ${JSON.stringify(wallId)};
const CONFIG = Object.freeze(${serializedConfig});

function readField(envelope, field) {
  if (envelope && typeof envelope === "object") {
    if (envelope.action && typeof envelope.action === "object") {
      if (envelope.action.payload && typeof envelope.action.payload === "object" && Object.prototype.hasOwnProperty.call(envelope.action.payload, field)) {
        return envelope.action.payload[field];
      }
      if (Object.prototype.hasOwnProperty.call(envelope.action, field)) {
        return envelope.action[field];
      }
    }
    if (envelope.payload && typeof envelope.payload === "object" && Object.prototype.hasOwnProperty.call(envelope.payload, field)) {
      return envelope.payload[field];
    }
    if (Object.prototype.hasOwnProperty.call(envelope, field)) {
      return envelope[field];
    }
  }
  return undefined;
}

function hasForbiddenTerm(root, term) {
  if (typeof term !== "string" || term.length === 0) return false;
  const stack = [{ value: root, depth: 0 }];
  while (stack.length > 0) {
    const item = stack.pop();
    if (!item || item.depth > 32) continue;
    const val = item.value;
    if (typeof val === "string") {
      if (val.includes(term)) return true;
    } else if (Array.isArray(val)) {
      for (let i = 0; i < val.length; i += 1) {
        stack.push({ value: val[i], depth: item.depth + 1 });
      }
    } else if (val && typeof val === "object") {
      for (const k of Object.keys(val)) {
        if (k.includes(term)) return true;
        stack.push({ value: val[k], depth: item.depth + 1 });
      }
    }
  }
  return false;
}

function parseOrderedValue(val, kind) {
  if (typeof val === "number") return val;
  if (kind === "temporal" && typeof val === "string") {
    const trimmed = val.trim();
    if (trimmed.length === 0) return Number.NaN;
    if (/^[+-]?\\d+(\\.\\d+)?$/.test(trimmed)) return Number(trimmed);
    return Date.parse(trimmed);
  }
  if (typeof val === "string" && val.trim().length > 0) return Number(val);
  return Number.NaN;
}

export const wall = {
  evaluate(envelopeJson) {
    const id = WALL_ID;
    if (typeof envelopeJson !== "string" || envelopeJson.trim().length === 0) {
      return { id, closed: true, reason: "envelope must be a non-empty JSON string" };
    }
    let envelope;
    try {
      envelope = JSON.parse(envelopeJson);
    } catch (_) {
      return { id, closed: true, reason: "malformed envelope JSON" };
    }
    if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
      return { id, closed: true, reason: "envelope root must be a JSON object" };
    }
${body}
    return { id, closed: false, reason: "" };
  },
};
`;
}

function buildManifest(
  slug: string,
  wallId: string,
  description: string,
  maxFuel?: number,
  maxMemoryBytes?: number
): WasmExtensionWallManifest {
  const clampedFuel = Math.max(
    1_000_000,
    Math.min(DEFAULT_EXT_MAX_FUEL, Math.floor(maxFuel ?? DEFAULT_EXT_MAX_FUEL))
  );
  const clampedMemory = Math.max(
    4 * 1024 * 1024,
    Math.min(DEFAULT_EXT_MAX_MEMORY_BYTES, Math.floor(maxMemoryBytes ?? DEFAULT_EXT_MAX_MEMORY_BYTES))
  );
  const artifact = `ext-policy-${slug.replace(/_/g, "-")}.wasm`;
  return {
    manifest_version: "1",
    id: `ext-policy-${slug.replace(/_/g, "-")}`,
    kind: "wasm_extension",
    version: "1.0.0",
    description: oneLine(description),
    authored_by: "policy-builder-ai",
    implementation: {
      language: "javascript",
      source_file: "wall.js",
      wasm_artifact: artifact,
      sha256: "",
      signature_file: `${artifact}.sig`,
    },
    extension_contract: {
      wit_package: "aep:extension-wall@2.9.0",
      wall_id: wallId,
      max_fuel: clampedFuel,
      max_memory_bytes: clampedMemory,
      max_table_elements: DEFAULT_EXT_MAX_TABLE_ELEMENTS,
      max_wasm_stack_bytes: DEFAULT_EXT_MAX_STACK_BYTES,
    },
  };
}

/**
 * Generates Base Node `wasm_extension` Admit walls from domain invariants or
 * structured AI policy specs.
 */
export class WasmWallGenerator {
  /**
   * Generate a custom `wasm_extension` Admit wall from a single `DomainInvariant`.
   */
  generateFromInvariant(inv: DomainInvariant, schemaId: string): WasmExtensionWallProposal {
    const slug = wasmWallSlug(`${schemaId}_${inv.id}`);
    const wallId = `ext.policy.${slug}`;
    const manifest = buildManifest(slug, wallId, inv.description);

    const malformedFixture: WasmExtensionWallFixture = {
      name: "malformed_json_denies",
      envelopeJson: "{not-json",
      expectClosed: true,
    };

    switch (inv.invariantType) {
      case "equality": {
        const [f1, f2] = inv.fields;
        if (!f1 || !f2) {
          return this.denyOnUnreadable(slug, wallId, inv, manifest, "equality invariant requires two fields");
        }
        const jsSource = renderWallModule(
          wallId,
          inv.description,
          { first: f1, second: f2 },
          [
            `const a = readField(envelope, CONFIG.first);`,
            `const b = readField(envelope, CONFIG.second);`,
            `if (a === undefined || b === undefined) {`,
            `  return { id, closed: true, reason: "missing required equality invariant field: " + CONFIG.first + " / " + CONFIG.second };`,
            `}`,
            `if (a !== b) {`,
            `  return { id, closed: true, reason: "equality invariant violated: " + CONFIG.first + " != " + CONFIG.second };`,
            `}`,
          ]
        );
        const fixtures: WasmExtensionWallFixture[] = [
          {
            name: "equal_fields_allow",
            envelopeJson: JSON.stringify({ action: { payload: { [f1]: "same", [f2]: "same" } } }),
            expectClosed: false,
          },
          {
            name: "unequal_fields_deny",
            envelopeJson: JSON.stringify({ action: { payload: { [f1]: "alpha", [f2]: "beta" } } }),
            expectClosed: true,
          },
          malformedFixture,
        ];
        return {
          wallId,
          slug,
          invariantId: inv.id,
          description: inv.description,
          jsSource,
          manifest,
          fixtures,
          confidence: 0.9,
          derivedFrom: "invariant",
        };
      }

      case "inequality":
      case "temporal": {
        const [f1, f2] = inv.fields;
        if (!f1 || !f2) {
          return this.denyOnUnreadable(slug, wallId, inv, manifest, `${inv.invariantType} invariant requires two fields`);
        }
        const jsSource = renderWallModule(
          wallId,
          inv.description,
          { lower: f1, upper: f2, kind: inv.invariantType },
          [
            `const a = readField(envelope, CONFIG.lower);`,
            `const b = readField(envelope, CONFIG.upper);`,
            `if (a === undefined || b === undefined) {`,
            `  return { id, closed: true, reason: "missing required " + CONFIG.kind + " invariant field: " + CONFIG.lower + " / " + CONFIG.upper };`,
            `}`,
            `const na = parseOrderedValue(a, CONFIG.kind);`,
            `const nb = parseOrderedValue(b, CONFIG.kind);`,
            `if (!Number.isFinite(na) || !Number.isFinite(nb) || na > nb) {`,
            `  return { id, closed: true, reason: CONFIG.kind + " invariant violated: " + CONFIG.lower + " > " + CONFIG.upper };`,
            `}`,
          ]
        );
        const fixtures: WasmExtensionWallFixture[] = [
          {
            name: "ordered_fields_allow",
            envelopeJson: JSON.stringify({ action: { payload: { [f1]: 10, [f2]: 20 } } }),
            expectClosed: false,
          },
          {
            name: "inverted_fields_deny",
            envelopeJson: JSON.stringify({ action: { payload: { [f1]: 30, [f2]: 10 } } }),
            expectClosed: true,
          },
          malformedFixture,
        ];
        return {
          wallId,
          slug,
          invariantId: inv.id,
          description: inv.description,
          jsSource,
          manifest,
          fixtures,
          confidence: 0.9,
          derivedFrom: "invariant",
        };
      }

      case "membership": {
        const field = inv.fields[0];
        const allowed = membershipValues(inv);
        if (!field || !allowed) {
          return this.denyOnUnreadable(slug, wallId, inv, manifest, "membership invariant has unreadable allowed values");
        }
        const jsSource = renderWallModule(
          wallId,
          inv.description,
          { field, allowed },
          [
            `const val = readField(envelope, CONFIG.field);`,
            `if (val === undefined) {`,
            `  return { id, closed: true, reason: "missing required membership field: " + CONFIG.field };`,
            `}`,
            `if (!CONFIG.allowed.includes(val)) {`,
            `  return { id, closed: true, reason: "membership invariant violated for field " + CONFIG.field };`,
            `}`,
          ]
        );
        const fixtures: WasmExtensionWallFixture[] = [
          {
            name: "allowed_member_allows",
            envelopeJson: JSON.stringify({ action: { payload: { [field]: allowed[0] } } }),
            expectClosed: false,
          },
          {
            name: "disallowed_member_denies",
            envelopeJson: JSON.stringify({ action: { payload: { [field]: "__disallowed_probe__" } } }),
            expectClosed: true,
          },
          malformedFixture,
        ];
        return {
          wallId,
          slug,
          invariantId: inv.id,
          description: inv.description,
          jsSource,
          manifest,
          fixtures,
          confidence: 0.9,
          derivedFrom: "invariant",
        };
      }

      case "exclusion": {
        const [f1, f2] = inv.fields;
        const pair =
          inv.excludedPair && inv.excludedPair.length === 2
            ? inv.excludedPair
            : quotedStrings(inv.expression ?? "");
        if (!f1 || !f2 || pair.length < 2) {
          return this.denyOnUnreadable(slug, wallId, inv, manifest, "exclusion invariant requires two fields and two values");
        }
        const [v1, v2] = pair;
        const jsSource = renderWallModule(
          wallId,
          inv.description,
          { firstField: f1, firstValue: v1, secondField: f2, secondValue: v2 },
          [
            `const a = readField(envelope, CONFIG.firstField);`,
            `const b = readField(envelope, CONFIG.secondField);`,
            `if (a === CONFIG.firstValue && b === CONFIG.secondValue) {`,
            `  return { id, closed: true, reason: "exclusion invariant violated: forbidden pair on " + CONFIG.firstField + " and " + CONFIG.secondField };`,
            `}`,
          ]
        );
        const fixtures: WasmExtensionWallFixture[] = [
          {
            name: "non_excluded_pair_allows",
            envelopeJson: JSON.stringify({ action: { payload: { [f1]: v1, [f2]: "__safe_other__" } } }),
            expectClosed: false,
          },
          {
            name: "excluded_pair_denies",
            envelopeJson: JSON.stringify({ action: { payload: { [f1]: v1, [f2]: v2 } } }),
            expectClosed: true,
          },
          malformedFixture,
        ];
        return {
          wallId,
          slug,
          invariantId: inv.id,
          description: inv.description,
          jsSource,
          manifest,
          fixtures,
          confidence: 0.9,
          derivedFrom: "invariant",
        };
      }

      case "conditional": {
        const [f1, f2] = inv.fields;
        const allowed = membershipValues(inv);
        const condVal = inv.condition ?? quotedStrings(inv.expression ?? "")[0];
        if (!f1 || !f2 || !condVal || !allowed) {
          return this.denyOnUnreadable(slug, wallId, inv, manifest, "conditional invariant requires condition and allowed values");
        }
        const jsSource = renderWallModule(
          wallId,
          inv.description,
          { condField: f1, condValue: condVal, targetField: f2, allowed },
          [
            `const trigger = readField(envelope, CONFIG.condField);`,
            `if (trigger === CONFIG.condValue) {`,
            `  const target = readField(envelope, CONFIG.targetField);`,
            `  if (target === undefined || !CONFIG.allowed.includes(target)) {`,
            `    return { id, closed: true, reason: "conditional invariant violated on " + CONFIG.targetField };`,
            `  }`,
            `}`,
          ]
        );
        const fixtures: WasmExtensionWallFixture[] = [
          {
            name: "condition_satisfied_allows",
            envelopeJson: JSON.stringify({ action: { payload: { [f1]: condVal, [f2]: allowed[0] } } }),
            expectClosed: false,
          },
          {
            name: "condition_violated_denies",
            envelopeJson: JSON.stringify({ action: { payload: { [f1]: condVal, [f2]: "__invalid__" } } }),
            expectClosed: true,
          },
          malformedFixture,
        ];
        return {
          wallId,
          slug,
          invariantId: inv.id,
          description: inv.description,
          jsSource,
          manifest,
          fixtures,
          confidence: 0.85,
          derivedFrom: "invariant",
        };
      }

      default:
        return this.denyOnUnreadable(slug, wallId, inv, manifest, "unsupported invariant type");
    }
  }

  /**
   * Generate a custom `wasm_extension` Admit wall directly from an AI-authored
   * structured policy specification (`AiWasmWallSpec`).
   */
  generateFromAiSpec(spec: AiWasmWallSpec): WasmExtensionWallProposal {
    const slug = wasmWallSlug(spec.id || spec.name);
    const wallId = `ext.policy.${slug}`;
    const manifest = buildManifest(slug, wallId, spec.description, spec.maxFuel, spec.maxMemoryBytes);

    const forbiddenTerms = (spec.forbiddenTerms ?? []).filter((t) => typeof t === "string" && t.length > 0);
    const forbiddenActions = (spec.forbiddenActions ?? []).filter((a) => typeof a === "string" && a.length > 0);
    const requiredFields = (spec.requiredFields ?? []).filter((f) => typeof f === "string" && f.length > 0);
    const numericBounds = (spec.numericBounds ?? []).filter(
      (b) =>
        typeof b.field === "string" &&
        b.field.length > 0 &&
        (b.min === undefined || Number.isFinite(b.min)) &&
        (b.max === undefined || Number.isFinite(b.max))
    );
    const allowedValues = spec.allowedValues ?? {};
    const excludedPairs = spec.excludedPairs ?? [];

    const hasAnyRule =
      forbiddenTerms.length > 0 ||
      forbiddenActions.length > 0 ||
      requiredFields.length > 0 ||
      numericBounds.length > 0 ||
      Object.keys(allowedValues).length > 0 ||
      excludedPairs.length > 0;

    if (!hasAnyRule) {
      const jsSource = renderWallModule(
        wallId,
        spec.description,
        { reason: "empty AI wall specification; DENY on miss" },
        [`return { id, closed: true, reason: CONFIG.reason };`]
      );
      return {
        wallId,
        slug,
        invariantId: spec.id,
        description: spec.description,
        jsSource,
        manifest,
        fixtures: [
          { name: "empty_spec_denies", envelopeJson: "{}", expectClosed: true },
        ],
        confidence: 0,
        derivedFrom: "ai_spec",
      };
    }

    const config = {
      forbiddenTerms,
      forbiddenActions,
      requiredFields,
      numericBounds,
      allowedValues,
      excludedPairs,
    };

    const checkLines = [
      `for (const term of CONFIG.forbiddenTerms) {`,
      `  if (hasForbiddenTerm(envelope, term)) {`,
      `    return { id, closed: true, reason: "envelope contains forbidden term: " + term };`,
      `  }`,
      `}`,
      `const actionKind = readField(envelope, "kind") ?? readField(envelope, "action_path") ?? readField(envelope, "type");`,
      `if (typeof actionKind === "string" && CONFIG.forbiddenActions.includes(actionKind)) {`,
      `  return { id, closed: true, reason: "forbidden action: " + actionKind };`,
      `}`,
      `for (const reqField of CONFIG.requiredFields) {`,
      `  const v = readField(envelope, reqField);`,
      `  if (v === undefined || v === null || v === "") {`,
      `    return { id, closed: true, reason: "missing required field: " + reqField };`,
      `  }`,
      `}`,
      `for (const bound of CONFIG.numericBounds) {`,
      `  const v = readField(envelope, bound.field);`,
      `  if (v === undefined) {`,
      `    return { id, closed: true, reason: "missing required bounded field: " + bound.field };`,
      `  }`,
      `  if (typeof v !== "number" || !Number.isFinite(v)) {`,
      `    return { id, closed: true, reason: "field must be a finite number: " + bound.field };`,
      `  }`,
      `  if (bound.min !== undefined && v < bound.min) {`,
      `    return { id, closed: true, reason: "field below minimum: " + bound.field };`,
      `  }`,
      `  if (bound.max !== undefined && v > bound.max) {`,
      `    return { id, closed: true, reason: "field exceeds maximum: " + bound.field };`,
      `  }`,
      `}`,
      `for (const [field, allowed] of Object.entries(CONFIG.allowedValues)) {`,
      `  const v = readField(envelope, field);`,
      `  if (v === undefined) {`,
      `    return { id, closed: true, reason: "missing required field with allowed values: " + field };`,
      `  }`,
      `  if (!allowed.includes(v)) {`,
      `    return { id, closed: true, reason: "disallowed value for field: " + field };`,
      `  }`,
      `}`,
      `for (const pair of CONFIG.excludedPairs) {`,
      `  if (readField(envelope, pair.firstField) === pair.firstValue && readField(envelope, pair.secondField) === pair.secondValue) {`,
      `    return { id, closed: true, reason: "excluded field combination: " + pair.firstField + " + " + pair.secondField };`,
      `  }`,
      `}`,
    ];

    const jsSource = renderWallModule(wallId, spec.description, config, checkLines);

    // Build deterministic allow + deny conformance fixtures automatically.
    const safePayload: Record<string, unknown> = {};
    for (const f of requiredFields) safePayload[f] = "present";
    for (const [f, vals] of Object.entries(allowedValues)) {
      if (vals.length > 0) safePayload[f] = vals[0];
    }
    for (const b of numericBounds) {
      if (b.min !== undefined && b.max !== undefined) {
        safePayload[b.field] = (b.min + b.max) / 2;
      } else if (b.min !== undefined) {
        safePayload[b.field] = b.min;
      } else if (b.max !== undefined) {
        safePayload[b.field] = b.max;
      }
    }

    const fixtures: WasmExtensionWallFixture[] = [
      {
        name: "compliant_envelope_allows",
        envelopeJson: JSON.stringify({ action: { kind: "read_status", payload: safePayload } }),
        expectClosed: false,
      },
      {
        name: "malformed_json_denies",
        envelopeJson: "{broken",
        expectClosed: true,
      },
    ];

    const firstBound = numericBounds[0];
    const firstReq = requiredFields[0];
    if (forbiddenTerms.length > 0) {
      fixtures.push({
        name: "forbidden_term_denies",
        envelopeJson: JSON.stringify({ action: { kind: "read_status", payload: { ...safePayload, note: forbiddenTerms[0] } } }),
        expectClosed: true,
      });
    } else if (forbiddenActions.length > 0) {
      fixtures.push({
        name: "forbidden_action_denies",
        envelopeJson: JSON.stringify({ action: { kind: forbiddenActions[0], payload: safePayload } }),
        expectClosed: true,
      });
    } else if (firstBound !== undefined && firstBound.max !== undefined) {
      fixtures.push({
        name: "numeric_ceiling_exceeded_denies",
        envelopeJson: JSON.stringify({
          action: { kind: "read_status", payload: { ...safePayload, [firstBound.field]: firstBound.max + 1 } },
        }),
        expectClosed: true,
      });
    } else if (firstReq !== undefined) {
      const missingPayload = { ...safePayload };
      delete missingPayload[firstReq];
      fixtures.push({
        name: "missing_required_field_denies",
        envelopeJson: JSON.stringify({ action: { kind: "read_status", payload: missingPayload } }),
        expectClosed: true,
      });
    }

    return {
      wallId,
      slug,
      invariantId: spec.id,
      description: spec.description,
      jsSource,
      manifest,
      fixtures,
      confidence: 0.95,
      derivedFrom: "ai_spec",
    };
  }

  private denyOnUnreadable(
    slug: string,
    wallId: string,
    inv: DomainInvariant,
    manifest: WasmExtensionWallManifest,
    reason: string
  ): WasmExtensionWallProposal {
    const jsSource = renderWallModule(
      wallId,
      inv.description,
      { reason: `Invariant ${inv.id}: ${reason}; DENY on miss` },
      [`return { id, closed: true, reason: CONFIG.reason };`]
    );
    return {
      wallId,
      slug,
      invariantId: inv.id,
      description: inv.description,
      jsSource,
      manifest,
      fixtures: [
        { name: "unreadable_invariant_denies", envelopeJson: "{}", expectClosed: true },
      ],
      confidence: 0,
      derivedFrom: "invariant",
    };
  }
}
