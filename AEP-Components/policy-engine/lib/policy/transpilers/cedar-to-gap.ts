export function transpileCedarToGap(cedarSource: string): string {
  if (typeof cedarSource !== "string" || cedarSource.trim().length === 0) {
    throw new Error("Cedar source is empty; refusing pass-through");
  }
  const text = cedarSource.trim();
  const statements = splitCedar(text);
  if (statements.length === 0) {
    throw new Error("Cedar source has no permit or forbid statement");
  }
  const constraints: string[] = [];
  const invariants: Array<Record<string, string>> = [];
  const steps: string[] = [];
  for (const st of statements) {
    const effect = st.effect;
    steps.push(effect === "forbid" ? "deny" : "allow");
    if (st.action.length > 0) {
      constraints.push("cedar:action:" + st.action);
    }
    if (st.principal.length > 0) {
      constraints.push("cedar:principal:" + st.principal);
    }
    if (st.resource.length > 0) {
      constraints.push("cedar:resource:" + st.resource);
    }
    if (st.when.length > 0) {
      constraints.push("cedar:when:" + st.when);
    }
    if (st.unless.length > 0) {
      constraints.push("cedar:unless:" + st.unless);
    }
    const compiled = compileCedarStatement(st);
    const inv: Record<string, string> = {
      expr: compiled.expr,
      lang: "gapdsl",
      effect,
      severity: effect === "forbid" ? "hard" : "soft",
      description: st.raw.slice(0, 240),
    };
    if (effect === "permit" && compiled.actions.length > 0 && compiled.supported) {
      inv.action = compiled.actions.join(",");
    }
    invariants.push(inv);
  }
  const gap = {
    address: { domain: "cedar.imported", id: "policy" },
    pattern: {
      guard: "true",
      constraints,
      invariants,
    },
    action: { type: "pipeline", steps },
    weight: 1.0,
    composition: { type: "atomic" },
    metadata: { source: "cedar", version: "1.0.0" },
  };
  return JSON.stringify(gap, null, 2);
}

type CedarStatement = {
  effect: "permit" | "forbid";
  principal: string;
  action: string;
  actionOp: "==" | "in" | "";
  resource: string;
  resourceOp: "==" | "in" | "";
  when: string;
  unless: string;
  raw: string;
};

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
  if (/\b(?:has|like|is|if|then|else|some|every|with|as)\b/.test(stripped)) return false;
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

function quoteGapDsl(val: string): string {
  return JSON.stringify(val);
}

function parseCedarEntity(raw: string): string | null {
  const t = raw.trim();
  const typed = /^(?:[A-Za-z_][A-Za-z0-9_]*::)+"([^"\\\r\n\0]*)"$/.exec(t);
  if (typed?.[1] !== undefined) return typed[1];
  const plain = /^"([^"\\\r\n\0]*)"$/.exec(t);
  if (plain?.[1] !== undefined) return plain[1];
  return null;
}

function parseCedarEntityList(raw: string): string[] | null {
  const t = raw.trim();
  if (t.startsWith("[") && t.endsWith("]")) {
    const inner = t.slice(1, -1).trim();
    if (inner.length === 0) return [];
    const items = splitArgs(inner);
    const out: string[] = [];
    for (const item of items) {
      const parsed = parseCedarEntity(item);
      if (parsed === null) return null;
      out.push(parsed);
    }
    return out;
  }
  const single = parseCedarEntity(t);
  return single === null ? null : [single];
}

function compileCedarStatement(st: CedarStatement): {
  expr: string;
  actions: string[];
  supported: boolean;
} {
  const conds: string[] = [];
  let actions: string[] = [];

  if (st.principal.length > 0 && st.principal !== "*") {
    const list = parseCedarEntityList(st.principal);
    if (list === null || list.length === 0) {
      return { expr: "false", actions: [], supported: false };
    }
    if (list.length === 1 && list[0] !== undefined) {
      conds.push(`principal == ${quoteGapDsl(list[0])}`);
    } else {
      conds.push(`principal in [${list.map(quoteGapDsl).join(", ")}]`);
    }
  }

  if (st.action.length > 0 && st.action !== "*") {
    const list = parseCedarEntityList(st.action);
    if (list === null || list.length === 0) {
      return { expr: "false", actions: [], supported: false };
    }
    actions = list;
    if (st.actionOp === "in" || list.length > 1) {
      conds.push(`action in [${list.map(quoteGapDsl).join(", ")}]`);
    } else if (list[0] !== undefined) {
      conds.push(`action == ${quoteGapDsl(list[0])}`);
    }
  }

  if (st.resource.length > 0 && st.resource !== "*") {
    const list = parseCedarEntityList(st.resource);
    if (list === null || list.length === 0) {
      return { expr: "false", actions: [], supported: false };
    }
    if (st.resourceOp === "in" || list.length > 1) {
      conds.push(`resource in [${list.map(quoteGapDsl).join(", ")}]`);
    } else if (list[0] !== undefined) {
      conds.push(`resource == ${quoteGapDsl(list[0])}`);
    }
  }

  if (st.when.length > 0) {
    if (!isSafeGapDslClause(st.when)) {
      return { expr: "false", actions: [], supported: false };
    }
    conds.push(`(${st.when.trim()})`);
  }

  if (st.unless.length > 0) {
    if (!isSafeGapDslClause(st.unless)) {
      return { expr: "false", actions: [], supported: false };
    }
    conds.push(`!(${st.unless.trim()})`);
  }

  const combined = conds.length > 0 ? conds.join(" && ") : "true";
  if (st.effect === "forbid") {
    return {
      expr: combined === "true" ? "false" : `!(${combined})`,
      actions: [],
      supported: true,
    };
  }
  return { expr: combined, actions, supported: true };
}

function splitCedar(text: string): CedarStatement[] {
  const out: CedarStatement[] = [];
  const re = /(permit|forbid)\s*\(/gi;
  let m: RegExpExecArray | null;
  const starts: Array<{ effect: "permit" | "forbid"; index: number }> = [];
  while ((m = re.exec(text)) !== null) {
    starts.push({
      effect: m[1]?.toLowerCase() === "forbid" ? "forbid" : "permit",
      index: m.index,
    });
  }
  for (const [i, start] of starts.entries()) {
    const end = starts[i + 1]?.index ?? text.length;
    const raw = text.slice(start.index, end).trim().replace(/;+\s*$/, "");
    out.push(parseOne(start.effect, raw));
  }
  return out;
}

function parseOne(effect: "permit" | "forbid", raw: string): CedarStatement {
  const body = extractParen(raw);
  const fields = splitArgs(body);
  let principal = "";
  let action = "";
  let actionOp: "==" | "in" | "" = "";
  let resource = "";
  let resourceOp: "==" | "in" | "" = "";
  for (const f of fields) {
    const t = f.trim();
    if (/^principal\b/i.test(t)) {
      principal = t.replace(/^principal\s*(==|in)?\s*/i, "").trim();
    } else if (/^action\b/i.test(t)) {
      const m = /^action\s*(==|in)?\s*(.*)$/i.exec(t);
      const op = m?.[1]?.toLowerCase();
      actionOp = op === "in" ? "in" : op === "==" ? "==" : "";
      action = (m?.[2] ?? "").trim();
    } else if (/^resource\b/i.test(t)) {
      const m = /^resource\s*(==|in)?\s*(.*)$/i.exec(t);
      const op = m?.[1]?.toLowerCase();
      resourceOp = op === "in" ? "in" : op === "==" ? "==" : "";
      resource = (m?.[2] ?? "").trim();
    }
  }
  const when = extractClause(raw, "when");
  const unless = extractClause(raw, "unless");
  return { effect, principal, action, actionOp, resource, resourceOp, when, unless, raw };
}

function extractParen(raw: string): string {
  const open = raw.indexOf("(");
  if (open < 0) {
    return "";
  }
  let depth = 0;
  for (let i = open; i < raw.length; i++) {
    const ch = raw.charAt(i);
    if (ch === "(") {
      depth += 1;
    } else if (ch === ")") {
      depth -= 1;
      if (depth === 0) {
        return raw.slice(open + 1, i);
      }
    }
  }
  return raw.slice(open + 1);
}

function splitArgs(body: string): string[] {
  const out: string[] = [];
  let cur = "";
  let depth = 0;
  for (let i = 0; i < body.length; i++) {
    const ch = body.charAt(i);
    if (ch === "(" || ch === "[" || ch === "{") {
      depth += 1;
      cur += ch;
    } else if (ch === ")" || ch === "]" || ch === "}") {
      depth -= 1;
      cur += ch;
    } else if (ch === "," && depth === 0) {
      out.push(cur);
      cur = "";
    } else {
      cur += ch;
    }
  }
  if (cur.trim().length > 0) {
    out.push(cur);
  }
  return out;
}

function extractClause(raw: string, word: string): string {
  const re = new RegExp("\\b" + word + "\\s*\\{", "i");
  const m = re.exec(raw);
  if (m === null) {
    return "";
  }
  const start = m.index + m[0].length;
  let depth = 1;
  for (let i = start; i < raw.length; i++) {
    const ch = raw.charAt(i);
    if (ch === "{") {
      depth += 1;
    } else if (ch === "}") {
      depth -= 1;
      if (depth === 0) {
        return raw.slice(start, i).trim();
      }
    }
  }
  return raw.slice(start).trim();
}
