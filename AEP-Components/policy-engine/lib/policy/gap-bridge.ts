import { readFileSync } from "node:fs";
import { extname } from "node:path";
import YAML from "yaml";
import { PolicySchema, type Policy } from "./types.js";
import { transpileCedarToGap } from "./transpilers/cedar-to-gap.js";
import { transpileRegoToGap } from "./transpilers/rego-to-gap.js";

export const GAP_V13_TOP_LEVEL_KEYS = new Set([
  "address",
  "pattern",
  "action",
  "weight",
  "composition",
  "metadata",
  "types",
  "execution",
  "weight_estimation",
  "enabled",
  "extensions",
]);

export const GAP_V13_REQUIRED_KEYS = [
  "address",
  "pattern",
  "action",
  "weight",
  "composition",
  "metadata",
] as const;

export const GAP_V13_COMPOSITION_TYPES = new Set([
  "atomic",
  "sequence",
  "conditional",
  "loop",
  "parallel",
  "abstraction",
]);

export const GAP_V13_ACTION_TYPES = new Set([
  "template",
  "structured",
  "code",
  "reference",
  "pipeline",
]);

export const GAP_V13_METADATA_KEYS = new Set([
  "provenance",
  "created_at",
  "version",
  "aep_version",
  "stability",
  "grade",
  "aspect",
  "supersedes",
  "agent_permission",
  "wrap",
  "action_path_prefix",
  "scanners",
  "covenants",
  "budget",
  "proof",
  "fleet",
  "knowledge",
  "perception",
  "tools",
  "writes",
  "emits",
  "latent_governance",
]);

export const GAPDSL_MAX_SOURCE_LEN = 8192;
export const GAPDSL_MAX_TOKENS = 1024;
export const GAPDSL_MAX_DEPTH = 64;

export interface GapInstructionV13 {
  address: { domain: string; id: string };
  pattern: string | Record<string, unknown>;
  action: Record<string, unknown>;
  weight: number;
  composition: Record<string, unknown>;
  metadata: Record<string, unknown>;
  types?: Record<string, unknown>;
  execution?: Record<string, unknown>;
  weight_estimation?: Record<string, unknown>;
  enabled?: boolean;
  extensions?: Record<string, Record<string, unknown>>;
}

type TokenKind =
  | "bool"
  | "int"
  | "float"
  | "str"
  | "null"
  | "ident"
  | "lparen"
  | "rparen"
  | "lbracket"
  | "rbracket"
  | "comma"
  | "dot"
  | "op"
  | "eof";

interface Token {
  kind: TokenKind;
  text: string;
  pos: number;
}

type GapDslVal = boolean | number | string | null | GapDslVal[];

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function tokenizeGapDsl(source: string): Token[] {
  if (source.length === 0 || source.trim().length === 0) {
    throw new Error("gapdsl expression is empty");
  }
  if (source.length > GAPDSL_MAX_SOURCE_LEN) {
    throw new Error(`gapdsl expression exceeds ${String(GAPDSL_MAX_SOURCE_LEN)} bytes`);
  }
  const tokens: Token[] = [];
  let i = 0;
  const n = source.length;
  while (i < n) {
    const ch = source.charAt(i);
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") {
      i += 1;
      continue;
    }
    if (tokens.length >= GAPDSL_MAX_TOKENS) {
      throw new Error(`gapdsl expression exceeds ${String(GAPDSL_MAX_TOKENS)} tokens`);
    }
    const two = source.slice(i, i + 2);
    if (
      two === "&&" ||
      two === "||" ||
      two === "==" ||
      two === "!=" ||
      two === "<=" ||
      two === ">="
    ) {
      tokens.push({ kind: "op", text: two, pos: i });
      i += 2;
      continue;
    }
    if (ch === "(") {
      tokens.push({ kind: "lparen", text: ch, pos: i });
      i += 1;
      continue;
    }
    if (ch === ")") {
      tokens.push({ kind: "rparen", text: ch, pos: i });
      i += 1;
      continue;
    }
    if (ch === "[") {
      tokens.push({ kind: "lbracket", text: ch, pos: i });
      i += 1;
      continue;
    }
    if (ch === "]") {
      tokens.push({ kind: "rbracket", text: ch, pos: i });
      i += 1;
      continue;
    }
    if (ch === ",") {
      tokens.push({ kind: "comma", text: ch, pos: i });
      i += 1;
      continue;
    }
    if (ch === ".") {
      tokens.push({ kind: "dot", text: ch, pos: i });
      i += 1;
      continue;
    }
    if (
      ch === "!" ||
      ch === "<" ||
      ch === ">" ||
      ch === "+" ||
      ch === "-" ||
      ch === "*" ||
      ch === "/" ||
      ch === "%"
    ) {
      tokens.push({ kind: "op", text: ch, pos: i });
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      const start = i;
      i += 1;
      let val = "";
      let closed = false;
      while (i < n) {
        const c = source.charAt(i);
        if (c === "\\") {
          if (i + 1 >= n) throw new Error("unterminated string escape");
          const next = source.charAt(i + 1);
          if (next === "n") val += "\n";
          else if (next === "t") val += "\t";
          else if (next === "r") val += "\r";
          else val += next;
          i += 2;
          continue;
        }
        if (c === quote) {
          i += 1;
          closed = true;
          break;
        }
        val += c;
        i += 1;
      }
      if (!closed) throw new Error("unterminated string literal");
      tokens.push({ kind: "str", text: val, pos: start });
      continue;
    }
    if (ch >= "0" && ch <= "9") {
      const start = i;
      let hasDot = false;
      while (i < n) {
        const c = source.charAt(i);
        if (c >= "0" && c <= "9") {
          i += 1;
        } else if (c === "." && !hasDot && i + 1 < n && source.charAt(i + 1) >= "0" && source.charAt(i + 1) <= "9") {
          hasDot = true;
          i += 1;
        } else {
          break;
        }
      }
      tokens.push({ kind: hasDot ? "float" : "int", text: source.slice(start, i), pos: start });
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      while (i < n && /[A-Za-z0-9_-]/.test(source.charAt(i))) {
        i += 1;
      }
      const word = source.slice(start, i);
      if (word === "true" || word === "false") {
        tokens.push({ kind: "bool", text: word, pos: start });
      } else if (word === "null") {
        tokens.push({ kind: "null", text: word, pos: start });
      } else if (word === "in" || word === "not") {
        tokens.push({ kind: "op", text: word, pos: start });
      } else {
        tokens.push({ kind: "ident", text: word, pos: start });
      }
      continue;
    }
    throw new Error(`unexpected character '${ch}' at position ${String(i)}`);
  }
  tokens.push({ kind: "eof", text: "", pos: n });
  return tokens;
}

class GapDslParser {
  private pos = 0;
  private depth = 0;

  constructor(
    private readonly tokens: Token[],
    private env: Record<string, unknown> | null,
  ) {}

  private peek(): Token {
    return this.tokens[this.pos] ?? { kind: "eof", text: "", pos: 0 };
  }

  private next(): Token {
    const t = this.peek();
    if (this.pos < this.tokens.length - 1) {
      this.pos += 1;
    }
    return t;
  }

  private enter(): void {
    this.depth += 1;
    if (this.depth > GAPDSL_MAX_DEPTH) {
      throw new Error(`gapdsl nesting exceeds ${String(GAPDSL_MAX_DEPTH)}`);
    }
  }

  private leave(): void {
    this.depth -= 1;
  }

  parseAll(): GapDslVal {
    const v = this.parseOr();
    if (this.peek().kind !== "eof") {
      throw new Error(`unexpected token '${this.peek().text}' at position ${String(this.peek().pos)}`);
    }
    return v;
  }

  private parseOr(): GapDslVal {
    let left = this.parseAnd();
    while (this.peek().kind === "op" && this.peek().text === "||") {
      this.next();
      if (this.env !== null && left === true) {
        const saved = this.env;
        this.env = null;
        try {
          this.parseAnd();
        } finally {
          this.env = saved;
        }
        continue;
      }
      const right = this.parseAnd();
      if (this.env !== null) {
        if (typeof left !== "boolean" || typeof right !== "boolean") {
          throw new Error("|| requires boolean operands");
        }
        left = left || right;
      }
    }
    return left;
  }

  private parseAnd(): GapDslVal {
    let left = this.parseEquality();
    while (this.peek().kind === "op" && this.peek().text === "&&") {
      this.next();
      if (this.env !== null && left === false) {
        const saved = this.env;
        this.env = null;
        try {
          this.parseEquality();
        } finally {
          this.env = saved;
        }
        continue;
      }
      const right = this.parseEquality();
      if (this.env !== null) {
        if (typeof left !== "boolean" || typeof right !== "boolean") {
          throw new Error("&& requires boolean operands");
        }
        left = left && right;
      }
    }
    return left;
  }

  private parseEquality(): GapDslVal {
    let left = this.parseComparison();
    while (
      this.peek().kind === "op" &&
      (this.peek().text === "==" || this.peek().text === "!=")
    ) {
      const op = this.next().text;
      const right = this.parseComparison();
      if (this.env !== null) {
        const eq = JSON.stringify(left) === JSON.stringify(right);
        left = op === "==" ? eq : !eq;
      }
    }
    return left;
  }

  private parseComparison(): GapDslVal {
    let left = this.parseAdditive();
    while (this.peek().kind === "op") {
      const op = this.peek().text;
      if (op === "<" || op === "<=" || op === ">" || op === ">=") {
        this.next();
        const right = this.parseAdditive();
        if (this.env !== null) {
          if (typeof left !== "number" || typeof right !== "number") {
            throw new Error(`${op} requires numeric operands`);
          }
          if (op === "<") left = left < right;
          else if (op === "<=") left = left <= right;
          else if (op === ">") left = left > right;
          else left = left >= right;
        }
      } else if (op === "in") {
        this.next();
        const right = this.parseAdditive();
        if (this.env !== null) {
          if (!Array.isArray(right)) {
            throw new Error("in requires a list on the right-hand side");
          }
          left = right.some((item) => JSON.stringify(item) === JSON.stringify(left));
        }
      } else if (op === "not") {
        this.next();
        if (this.peek().kind !== "op" || this.peek().text !== "in") {
          throw new Error("expected 'in' after 'not'");
        }
        this.next();
        const right = this.parseAdditive();
        if (this.env !== null) {
          if (!Array.isArray(right)) {
            throw new Error("not in requires a list on the right-hand side");
          }
          left = !right.some((item) => JSON.stringify(item) === JSON.stringify(left));
        }
      } else {
        break;
      }
    }
    return left;
  }

  private parseAdditive(): GapDslVal {
    let left = this.parseMultiplicative();
    while (this.peek().kind === "op" && (this.peek().text === "+" || this.peek().text === "-")) {
      const op = this.next().text;
      const right = this.parseMultiplicative();
      if (this.env !== null) {
        if (typeof left !== "number" || typeof right !== "number") {
          throw new Error(`${op} requires numeric operands`);
        }
        left = op === "+" ? left + right : left - right;
      }
    }
    return left;
  }

  private parseMultiplicative(): GapDslVal {
    let left = this.parseUnary();
    while (
      this.peek().kind === "op" &&
      (this.peek().text === "*" || this.peek().text === "/" || this.peek().text === "%")
    ) {
      const op = this.next().text;
      const right = this.parseUnary();
      if (this.env !== null) {
        if (typeof left !== "number" || typeof right !== "number") {
          throw new Error(`${op} requires numeric operands`);
        }
        if ((op === "/" || op === "%") && right === 0) {
          throw new Error("division by zero");
        }
        if (op === "*") left = left * right;
        else if (op === "/") left = left / right;
        else left = left % right;
      }
    }
    return left;
  }

  private parseUnary(): GapDslVal {
    if (this.peek().kind === "op" && (this.peek().text === "!" || this.peek().text === "-")) {
      const op = this.next().text;
      this.enter();
      const inner = this.parseUnary();
      this.leave();
      if (this.env !== null) {
        if (op === "!") {
          if (typeof inner !== "boolean") throw new Error("! requires a boolean operand");
          return !inner;
        }
        if (typeof inner !== "number") throw new Error("- requires a numeric operand");
        return -inner;
      }
      return null;
    }
    return this.parsePrimary();
  }

  private parsePrimary(): GapDslVal {
    const t = this.peek();
    if (t.kind === "bool") {
      this.next();
      return t.text === "true";
    }
    if (t.kind === "int") {
      this.next();
      return Number.parseInt(t.text, 10);
    }
    if (t.kind === "float") {
      this.next();
      return Number.parseFloat(t.text);
    }
    if (t.kind === "str") {
      this.next();
      return t.text;
    }
    if (t.kind === "null") {
      this.next();
      return null;
    }
    if (t.kind === "ident") {
      const parts = [this.next().text];
      while (this.peek().kind === "dot") {
        this.next();
        if (this.peek().kind !== "ident") {
          throw new Error("expected identifier after '.'");
        }
        parts.push(this.next().text);
      }
      if (this.env === null) {
        return null;
      }
      const key = parts.join(".");
      if (Object.prototype.hasOwnProperty.call(this.env, key)) {
        return this.env[key] as GapDslVal;
      }
      let cur: unknown = this.env;
      for (const part of parts) {
        if (isRecord(cur) && Object.prototype.hasOwnProperty.call(cur, part)) {
          cur = cur[part];
        } else {
          throw new Error(`unbound identifier '${key}'`);
        }
      }
      return cur as GapDslVal;
    }
    if (t.kind === "lparen") {
      this.next();
      this.enter();
      const val = this.parseOr();
      this.leave();
      if (this.peek().kind !== "rparen") {
        throw new Error("expected ')'");
      }
      this.next();
      return val;
    }
    if (t.kind === "lbracket") {
      this.next();
      this.enter();
      const items: GapDslVal[] = [];
      if (this.peek().kind !== "rbracket") {
        items.push(this.parseOr());
        while (this.peek().kind === "comma") {
          this.next();
          items.push(this.parseOr());
        }
      }
      this.leave();
      if (this.peek().kind !== "rbracket") {
        throw new Error("expected ']'");
      }
      this.next();
      return items;
    }
    throw new Error(`unexpected token '${t.text}' at position ${String(t.pos)}`);
  }
}

/** Validate `gapdsl` expression syntax without evaluating bindings. */
export function parseGapDsl(source: string): void {
  const tokens = tokenizeGapDsl(source);
  const parser = new GapDslParser(tokens, null);
  parser.parseAll();
}

/** Deterministically evaluate a `gapdsl` boolean expression against an environment map. */
export function evaluateGapDslBool(source: string, env: Record<string, unknown>): boolean {
  const tokens = tokenizeGapDsl(source);
  const parser = new GapDslParser(tokens, env);
  const val = parser.parseAll();
  if (typeof val !== "boolean") {
    throw new Error(`gapdsl expression returned ${typeof val}, expected boolean`);
  }
  return val;
}

function stepAddress(step: unknown): string | null {
  if (typeof step === "string") return step;
  if (isRecord(step) && typeof step.domain === "string" && typeof step.id === "string") {
    return `${step.domain}/${step.id}`;
  }
  return null;
}

/** Validate a GAP v1.3 instruction object against closed schema rules, `gapdsl` syntax and composition invariants. */
export function validateGapInstructionV13(doc: unknown): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  if (!isRecord(doc)) {
    return { valid: false, errors: ["GAP v1.3 instruction must be a JSON/YAML object"] };
  }
  for (const key of Object.keys(doc)) {
    if (!GAP_V13_TOP_LEVEL_KEYS.has(key)) {
      errors.push(`unknown top-level property '${key}'`);
    }
  }
  for (const req of GAP_V13_REQUIRED_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(doc, req)) {
      errors.push(`missing required top-level field '${req}'`);
    }
  }
  let selfAddr = "";
  if (isRecord(doc.address)) {
    if (typeof doc.address.domain !== "string" || doc.address.domain.trim().length === 0) {
      errors.push("address.domain must be a non-empty string");
    }
    if (typeof doc.address.id !== "string" || doc.address.id.trim().length === 0) {
      errors.push("address.id must be a non-empty string");
    }
    if (typeof doc.address.domain === "string" && typeof doc.address.id === "string") {
      selfAddr = `${doc.address.domain}/${doc.address.id}`;
    }
  } else if (doc.address !== undefined) {
    errors.push("address must be an object with domain and id");
  }

  if (typeof doc.weight !== "number" || Number.isNaN(doc.weight) || doc.weight < 0 || doc.weight > 1) {
    errors.push("weight must be a number between 0 and 1");
  }

  if (isRecord(doc.action)) {
    if (typeof doc.action.type !== "string" || !GAP_V13_ACTION_TYPES.has(doc.action.type)) {
      errors.push(`invalid action.type '${String(doc.action.type)}'`);
    }
  } else if (doc.action !== undefined) {
    errors.push("action must be an object");
  }

  if (isRecord(doc.composition)) {
    const compType = doc.composition.type;
    if (typeof compType !== "string" || !GAP_V13_COMPOSITION_TYPES.has(compType)) {
      errors.push(`invalid composition.type '${String(compType)}'`);
    } else {
      if (Array.isArray(doc.composition.steps)) {
        for (const [idx, step] of doc.composition.steps.entries()) {
          if (!isRecord(step) || typeof step.domain !== "string" || typeof step.id !== "string") {
            errors.push(`composition.steps[${String(idx)}] must be an address object {domain, id}`);
          } else if (stepAddress(step) === selfAddr && compType !== "loop") {
            errors.push(`composition.steps[${String(idx)}] contains forbidden direct self-reference '${selfAddr}'`);
          }
        }
      }
      if (Array.isArray(doc.composition.branches)) {
        for (const [idx, branch] of doc.composition.branches.entries()) {
          if (stepAddress(branch) === selfAddr) {
            errors.push(`composition.branches[${String(idx)}] contains forbidden direct self-reference '${selfAddr}'`);
          }
        }
      }
    }
  } else if (doc.composition !== undefined) {
    errors.push("composition must be an object");
  }

  if (isRecord(doc.metadata)) {
    for (const reqMeta of ["provenance", "version", "stability"]) {
      if (typeof doc.metadata[reqMeta] !== "string" || doc.metadata[reqMeta].trim().length === 0) {
        errors.push(`metadata.${reqMeta} is required`);
      }
    }
    for (const key of Object.keys(doc.metadata)) {
      if (!GAP_V13_METADATA_KEYS.has(key)) {
        errors.push(`undeclared metadata property '${key}'`);
      }
    }
  } else if (doc.metadata !== undefined) {
    errors.push("metadata must be an object");
  }

  if (doc.extensions !== undefined) {
    if (!isRecord(doc.extensions)) {
      errors.push("extensions must be an object mapping host names to objects");
    } else {
      for (const [host, val] of Object.entries(doc.extensions)) {
        if (!/^[a-z0-9_]+$/.test(host)) {
          errors.push(`extensions host key '${host}' must match ^[a-z0-9_]+$`);
        }
        if (!isRecord(val)) {
          errors.push(`extensions.${host} must be an object`);
        }
      }
    }
  }

  if (isRecord(doc.pattern)) {
    if (isRecord(doc.pattern.guard)) {
      const lang = typeof doc.pattern.guard.lang === "string" ? doc.pattern.guard.lang : "gapdsl";
      if (typeof doc.pattern.guard.expr !== "string" || doc.pattern.guard.expr.trim().length === 0) {
        errors.push("pattern.guard.expr must be a non-empty string");
      } else if (lang === "gapdsl") {
        try {
          parseGapDsl(doc.pattern.guard.expr);
        } catch (err) {
          errors.push(`pattern.guard gapdsl: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
    }
    if (Array.isArray(doc.pattern.invariants)) {
      for (const [idx, inv] of doc.pattern.invariants.entries()) {
        if (!isRecord(inv)) continue;
        const lang = typeof inv.lang === "string" ? inv.lang : "gapdsl";
        if (lang === "gapdsl" && typeof inv.expr === "string") {
          try {
            parseGapDsl(inv.expr);
          } catch (err) {
            errors.push(
              `pattern.invariants[${String(idx)}] gapdsl: ${err instanceof Error ? err.message : String(err)}`,
            );
          }
        }
      }
    }
  }

  return { valid: errors.length === 0, errors };
}

/** Load and validate the GAP v1.3 instruction document from a `.gap` file (JSON or multi-doc YAML). */
export function loadGapInstruction(filePath: string): GapInstructionV13 {
  const raw = readFileSync(filePath, "utf-8");
  const docs = YAML.parseAllDocuments(raw).map((d) => d.toJSON() as unknown);
  const inst = docs.find(
    (d) =>
      isRecord(d) &&
      isRecord(d.address) &&
      typeof d.address.domain === "string" &&
      typeof d.address.id === "string",
  );
  if (inst === undefined) {
    throw new Error(`No GAP instruction document found in ${filePath}`);
  }
  const check = validateGapInstructionV13(inst);
  if (!check.valid) {
    throw new Error(`Invalid GAP v1.3 instruction in ${filePath}:\n  ${check.errors.join("\n  ")}`);
  }
  return inst as unknown as GapInstructionV13;
}

/** Bridge a validated GAP v1.3 instruction (including Cedar or Rego transpiled outputs) into a live `Policy` for `PolicyEvaluator`. */
export function gapInstructionToPolicy(
  doc: GapInstructionV13,
  options?: { maxActions?: number },
): Policy {
  const check = validateGapInstructionV13(doc);
  if (!check.valid) {
    throw new Error(`Invalid GAP v1.3 instruction:\n  ${check.errors.join("\n  ")}`);
  }
  const name = `${doc.address.domain}/${doc.address.id}`;
  const version =
    typeof doc.metadata.aep_version === "string"
      ? doc.metadata.aep_version
      : typeof doc.metadata.version === "string"
        ? doc.metadata.version
        : "2.9.0";

  const capabilities: Array<{ tool: string; scope: Record<string, string[]> }> = [];
  if (Array.isArray(doc.metadata.agent_permission)) {
    for (const entry of doc.metadata.agent_permission) {
      if (typeof entry === "string") {
        const tool = entry.trim();
        if (tool.length > 0) {
          capabilities.push({ tool, scope: {} });
        }
      } else if (isRecord(entry) && typeof entry.action === "string") {
        const tool = entry.action.trim();
        if (tool.length === 0) continue;
        const agentId = typeof entry.agent_id === "string" ? entry.agent_id.trim() : "";
        capabilities.push({
          tool,
          scope: agentId.length > 0 && agentId !== "*" ? { agent_ids: [agentId] } : {},
        });
      }
    }
  }
  const hasExplicitPermissions = capabilities.length > 0;
  const seenTools = new Set(capabilities.map((c) => c.tool));

  const forbidden: Array<{ pattern: string; reason: string; severity: "hard" | "soft" }> = [];
  const predicates: Array<{
    expr: string;
    effect: "permit" | "forbid" | "invariant";
    severity: "hard" | "soft";
    description?: string;
  }> = [];
  if (isRecord(doc.pattern) && Array.isArray(doc.pattern.invariants)) {
    for (const inv of doc.pattern.invariants) {
      if (!isRecord(inv) || typeof inv.expr !== "string") continue;
      const lang = typeof inv.lang === "string" ? inv.lang : "gapdsl";
      if (lang !== "gapdsl") continue;
      const sev = inv.severity === "soft" ? "soft" : "hard";
      const effect: "permit" | "forbid" | "invariant" =
        inv.effect === "permit" ? "permit" : inv.effect === "forbid" ? "forbid" : "invariant";
      predicates.push(
        typeof inv.description === "string"
          ? { expr: inv.expr, effect, severity: sev, description: inv.description }
          : { expr: inv.expr, effect, severity: sev },
      );
      if (effect === "permit" && !hasExplicitPermissions && typeof inv.action === "string") {
        for (const rawAct of inv.action.split(",")) {
          const act = rawAct.trim();
          if (act.length > 0 && !seenTools.has(act)) {
            seenTools.add(act);
            capabilities.push({ tool: act, scope: {} });
          }
        }
      }
    }
  }

  return PolicySchema.parse({
    version,
    name,
    capabilities,
    limits: {},
    forbidden,
    predicates,
    session: {
      max_actions: options?.maxActions ?? 1000,
    },
  });
}

function normalizeTranspiledGap(rawJson: string, sourceKind: "cedar" | "rego"): GapInstructionV13 {
  const parsed = JSON.parse(rawJson) as Record<string, unknown>;
  const rawMeta = isRecord(parsed.metadata) ? parsed.metadata : {};
  const version = typeof rawMeta.version === "string" ? rawMeta.version : "1.0.0";
  const normalized: Record<string, unknown> = {
    ...parsed,
    metadata: {
      provenance: `transpiler.${sourceKind}`,
      version,
      stability: "experimental",
      aep_version: "2.9.0",
    },
    extensions: {
      aep: {
        transpiled_from: sourceKind,
      },
    },
  };
  const check = validateGapInstructionV13(normalized);
  if (!check.valid) {
    throw new Error(`Transpiled ${sourceKind} instruction failed GAP v1.3 validation: ${check.errors.join("; ")}`);
  }
  return normalized as unknown as GapInstructionV13;
}

/**
 * Load a live `Policy` for `PolicyEvaluator` from `.gap` (v1.3), `.cedar` (transpiled to GAP v1.3),
 * `.rego` (transpiled to GAP v1.3) or `.yaml`/`.yml`/`.json`.
 */
export function loadPolicyFromSource(filePath: string): Policy {
  const ext = extname(filePath).toLowerCase();
  if (ext === ".gap") {
    return gapInstructionToPolicy(loadGapInstruction(filePath));
  }
  if (ext === ".cedar") {
    const raw = readFileSync(filePath, "utf-8");
    return gapInstructionToPolicy(normalizeTranspiledGap(transpileCedarToGap(raw), "cedar"));
  }
  if (ext === ".rego") {
    const raw = readFileSync(filePath, "utf-8");
    return gapInstructionToPolicy(normalizeTranspiledGap(transpileRegoToGap(raw), "rego"));
  }
  const raw = readFileSync(filePath, "utf-8");
  const parsed: unknown = YAML.parse(raw);
  const result = PolicySchema.safeParse(parsed);
  if (!result.success) {
    const issues = result.error.issues
      .map((i) => `  ${i.path.join(".")}: ${i.message}`)
      .join("\n");
    throw new Error(`Invalid policy:\n${issues}`);
  }
  return result.data;
}
