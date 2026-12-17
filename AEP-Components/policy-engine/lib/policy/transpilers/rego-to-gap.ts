export function transpileRegoToGap(regoSource: string): string {
  if (typeof regoSource !== "string" || regoSource.trim().length === 0) {
    throw new Error("Rego source is empty; refusing pass-through");
  }
  const text = regoSource.trim();
  const pkg = matchPackage(text);
  if (pkg.length === 0 && /deny|allow/.test(text) === false) {
    throw new Error("Rego source has no package or deny/allow rule");
  }
  const rules = extractRules(text);
  if (rules.length === 0) {
    throw new Error("Rego source has no deny or allow rule");
  }
  const constraints: string[] = [];
  const invariants: Array<Record<string, string>> = [];
  const steps: string[] = [];
  constraints.push("rego:package:" + (pkg.length > 0 ? pkg : "data"));
  for (const [i, r] of rules.entries()) {
    steps.push(r.kind === "deny" ? "deny" : "allow");
    constraints.push("rego:" + r.kind + ":" + String(i + 1));
    if (r.msg.length > 0) {
      constraints.push("rego:msg:" + r.msg.slice(0, 120));
    }
    invariants.push({
      expr: compileRegoRule(r),
      lang: "gapdsl",
      severity: r.kind === "deny" ? "hard" : "soft",
      effect: r.kind === "allow" ? "permit" : "forbid",
      description: r.body.slice(0, 240),
    });
  }
  const gap = {
    address: { domain: pkg.length > 0 ? pkg : "rego.imported", id: "policy" },
    pattern: {
      guard: "true",
      constraints,
      invariants,
    },
    action: { type: "pipeline", steps },
    weight: 1.0,
    composition: { type: "atomic" },
    metadata: { source: "rego", version: "1.0.0" },
  };
  return JSON.stringify(gap, null, 2);
}

type RegoRule = { kind: "deny" | "allow"; body: string; msg: string };

function stripStringLiterals(expr: string): string | null {
  let out = "";
  let i = 0;
  while (i < expr.length) {
    const ch = expr.charAt(i);
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i += 1;
      let closed = false;
      while (i < expr.length) {
        const c = expr.charAt(i);
        if (c === "\\") {
          i += 2;
          continue;
        }
        if (c === quote) {
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) return null;
      out += '""';
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function isSafeGapDslClause(raw: string): boolean {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 4096) return false;
  const stripped = stripStringLiterals(trimmed);
  if (stripped === null) return false;
  if (/[\r\n\0{};\\]|::|:=/.test(stripped)) return false;
  if (/(?<![=!<>])=(?!=)/.test(stripped)) return false;
  if (/===|!==/.test(stripped)) return false;
  if (/[^A-Za-z0-9_.\s"'=!<>+\-*/%&|()[\],]/.test(stripped)) return false;
  if (/\b[A-Za-z_][A-Za-z0-9_]*\s*\(/.test(stripped)) return false;
  if (/\b(?:some|every|with|as|import|package|default|contains|if|else)\b/.test(stripped)) {
    return false;
  }
  let parens = 0;
  let brackets = 0;
  for (let i = 0; i < stripped.length; i++) {
    const c = stripped.charAt(i);
    if (c === "(") parens += 1;
    else if (c === ")") parens -= 1;
    else if (c === "[") brackets += 1;
    else if (c === "]") brackets -= 1;
    if (parens < 0 || brackets < 0) return false;
  }
  return parens === 0 && brackets === 0;
}

function compileRegoRule(rule: RegoRule): string {
  const rawLines = rule.body
    .split(/[\n;]/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("#"));

  const conds: string[] = [];
  for (const line of rawLines) {
    if (/^msg\s*:?=/.test(line)) {
      continue;
    }
    let normalized = line;
    if (/^not\s+/.test(normalized) && !/^not\s+in\b/.test(normalized)) {
      const inner = normalized.replace(/^not\s+/, "").trim();
      normalized = `!(${inner})`;
    }
    if (!isSafeGapDslClause(normalized)) {
      // DENY on miss for unsupported Rego syntax (both deny and allow).
      return "false";
    }
    conds.push(normalized);
  }

  if (conds.length === 0) {
    return "false";
  }
  const firstCond = conds[0];
  const combined =
    conds.length === 1 && firstCond !== undefined
      ? firstCond
      : conds.map((c) => `(${c})`).join(" && ");
  return rule.kind === "deny" ? `!(${combined})` : combined;
}

function matchPackage(text: string): string {
  const m = text.match(/^\s*package\s+([A-Za-z0-9_.]+)/m);
  if (m === null) {
    return "";
  }
  return m[1] ?? "";
}

function extractRules(text: string): RegoRule[] {
  const out: RegoRule[] = [];
  const re = /\b(deny|allow)(?:\s*\[[^\]]+\])?(?:\s+contains\s+[A-Za-z0-9_]+)?(?:\s+if)?\s*\{/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const kind = m[1] === "deny" ? "deny" : "allow";
    const start = m.index + m[0].length;
    let depth = 1;
    let end = start;
    for (let i = start; i < text.length; i++) {
      const ch = text.charAt(i);
      if (ch === "{") {
        depth += 1;
      } else if (ch === "}") {
        depth -= 1;
        if (depth === 0) {
          end = i;
          break;
        }
      }
    }
    const body = text.slice(start, end).trim();
    const msgMatch =
      body.match(/msg\s*:?=\s*sprintf\("([^"]+)"/) || body.match(/msg\s*:?=\s*"([^"]+)"/);
    const msg = msgMatch?.[1] ?? "";
    out.push({ kind, body, msg });
  }
  return out;
}
