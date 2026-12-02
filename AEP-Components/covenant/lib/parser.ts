import type { CovenantSpec, CovenantRule, Condition, ConditionOperator } from "./types.js";

const VALID_OPERATORS: readonly ConditionOperator[] = ["==", "!=", ">", "<", ">=", "<=", "in", "matches"];

function toOperator(op: string): ConditionOperator {
  const found = VALID_OPERATORS.find((v) => v === op);
  if (!found) {
    throw new Error(`Invalid condition operator: "${op}"`);
  }
  return found;
}

/** Capture group `i` of a successful match. Every group read here is non-optional in its regex. */
function group(match: RegExpMatchArray, i: number): string {
  const value = match[i];
  if (value === undefined) {
    throw new Error(`Covenant parser: missing capture group ${i} in "${match[0]}"`);
  }
  return value;
}

function parseSingleCondition(part: string): Condition {
  const trimmed = part.trim();
  const inMatch = trimmed.match(/^(\w+)\s+in\s+\[([^\]]+)\]$/);
  if (inMatch) {
    const values = group(inMatch, 2).split(",").map((v) => v.trim().replace(/^"|"$/g, ""));
    return { field: group(inMatch, 1), operator: "in", value: values };
  }
  const matchesMatch = trimmed.match(/^(\w+)\s+matches\s+"([^"]+)"$/);
  if (matchesMatch) {
    return { field: group(matchesMatch, 1), operator: "matches", value: group(matchesMatch, 2) };
  }
  const compMatch = trimmed.match(/^(\w+)\s*(==|!=|>|<|>=|<=)\s*"([^"]+)"$/);
  if (compMatch) {
    return {
      field: group(compMatch, 1),
      operator: toOperator(group(compMatch, 2)),
      value: group(compMatch, 3),
    };
  }
  throw new Error(`Invalid condition: "${trimmed}"`);
}

function splitAndConditions(raw: string): string[] {
  const out: string[] = [];
  let cur = "";
  let inQuotes = false;
  let bracketDepth = 0;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === '"' && raw[i - 1] !== "\\") {
      inQuotes = !inQuotes;
      cur += ch;
      continue;
    }
    if (!inQuotes) {
      if (ch === "[") bracketDepth += 1;
      else if (ch === "]" && bracketDepth > 0) bracketDepth -= 1;
      if (bracketDepth === 0 && ch === "&" && raw[i + 1] === "&") {
        out.push(cur.trim());
        cur = "";
        i += 1;
        continue;
      }
    }
    cur += ch;
  }
  out.push(cur.trim());
  return out;
}

export function parseCovenant(source: string): CovenantSpec {
  const lines = source.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("//"));
  let name = "";
  const rules: CovenantRule[] = [];
  let inBlock = false;

  for (const line of lines) {
    const covenantMatch = line.match(/^covenant\s+(\w+)\s*\{$/);
    if (covenantMatch) {
      const declared = group(covenantMatch, 1);
      if (name) {
        throw new Error(`Multiple covenants in one source not allowed (already parsing "${name}", found "${declared}")`);
      }
      name = declared;
      inBlock = true;
      continue;
    }

    if (inBlock && line === "}") {
      inBlock = false;
      continue;
    }

    if (!inBlock) continue;

    const ruleMatch = line.match(/^(permit|forbid|require)\s+(.+?)\s*(?:\[(hard|soft)\])?\s*;$/);
    if (!ruleMatch) {
      throw new Error(`Invalid covenant rule: "${line}"`);
    }

    const type = group(ruleMatch, 1) as "permit" | "forbid" | "require";
    const rest = group(ruleMatch, 2);
    const severity = ruleMatch[3] as "hard" | "soft" | undefined;

    if (type === "require") {
      const reqMatch = rest.match(/^(\w+)\s*(==|!=|>|<|>=|<=)\s*"([^"]+)"$/);
      if (!reqMatch) {
        throw new Error(`Invalid require condition: "${rest}"`);
      }
      const field = group(reqMatch, 1);
      rules.push({
        type: "require",
        action: field,
        conditions: [{ field, operator: toOperator(group(reqMatch, 2)), value: group(reqMatch, 3) }],
        ...(severity ? { severity } : {}),
      });
      continue;
    }

    const actionCondMatch = rest.match(/^([\w:]+)\s*(?:\((.+)\))?$/);
    if (!actionCondMatch) {
      throw new Error(`Invalid action expression: "${rest}"`);
    }

    const action = group(actionCondMatch, 1);
    const condStr = actionCondMatch[2];
    const conditions: Condition[] = [];

    if (condStr) {
      for (const clause of splitAndConditions(condStr.trim())) {
        if (!clause) {
          throw new Error(`Invalid condition: "${condStr.trim()}"`);
        }
        conditions.push(parseSingleCondition(clause));
      }
    }

    rules.push({ type, action, conditions, ...(severity ? { severity } : {}) });
  }

  if (!name) {
    throw new Error("No covenant name found. Expected: covenant Name { ... }");
  }

  return { name, rules };
}
