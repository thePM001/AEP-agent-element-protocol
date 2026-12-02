// AEP 2.9 - Supply Chain Scanner
// Inspects package manifests, lockfiles (via real JSON parsing so escaped quotes never evade),
// lifecycle hooks across npm, Cargo and PyPI, non-standard registries and piped shell installs.

import type { Scanner, Finding, ScannerConfig } from "./types.js";
import { compileRulePattern, scanRulesForClass } from "./admit-rule-table.js";

const LIFECYCLE_HOOKS = [
  "preinstall",
  "install",
  "postinstall",
  "prepare",
  "prepublish",
  "prepublishOnly",
  "postuninstall",
] as const;

const SUSPICIOUS_SCRIPT_RE =
  /\b(?:curl|wget|nc|netcat|bash\s+-c|sh\s+-c|node\s+-e|python[23]?\s+-c|powershell|eval|exec)\b/i;

const FALLBACK_HOOK_RE =
  /"(preinstall|install|postinstall|prepare|prepublish|prepublishOnly|postuninstall)"\s*:\s*"((?:[^"\\]|\\.)*)"/g;

const FALLBACK_RESOLVED_RE =
  /"resolved"\s*:\s*"((?:https?|git\+ssh|git\+https|git|ssh|file):(?:[^"\\]|\\.)+)"/gi;

const CARGO_PYPI_RE =
  /(?:build\s*=\s*"build\.rs"|git\s*=\s*"(?:https?|ssh|git):\/\/[^"]+"|\bcmdclass\s*=\s*\{[^}]{0,256}(?:install|develop))/gi;

const SHARED_SUPPLY_CHAIN_RULES = scanRulesForClass("supply-chain").filter(
  (r) => r.default_severity === "hard",
);

function isNonStandardRegistry(url: string): boolean {
  const lower = url.toLowerCase();
  if (
    lower.startsWith("https://registry.npmjs.org/") ||
    lower.startsWith("https://registry.yarnpkg.com/")
  ) {
    return false;
  }
  return (
    lower.startsWith("http://") ||
    lower.startsWith("https://") ||
    lower.startsWith("git+") ||
    lower.startsWith("git://") ||
    lower.startsWith("ssh://") ||
    lower.startsWith("file:")
  );
}

function walkJsonSupplyChain(
  value: unknown,
  severity: ScannerConfig["severity"],
  findings: Finding[],
  depth = 0,
): void {
  if (depth > 16 || findings.length >= 64 || value === null || typeof value !== "object") {
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      walkJsonSupplyChain(item, severity, findings, depth + 1);
    }
    return;
  }
  const obj = value as Record<string, unknown>;
  const scripts = obj["scripts"];
  if (scripts && typeof scripts === "object" && !Array.isArray(scripts)) {
    const scriptMap = scripts as Record<string, unknown>;
    for (const hook of LIFECYCLE_HOOKS) {
      const cmd = scriptMap[hook];
      if (typeof cmd === "string" && SUSPICIOUS_SCRIPT_RE.test(cmd)) {
        findings.push({
          scanner: "supply-chain",
          severity,
          match: `${hook}: ${cmd.slice(0, 140)}`,
          position: 0,
          category: `supplychain:script:${hook}`,
          ruleId: `sc_lifecycle_${hook}`,
        });
      }
    }
  }
  const resolved = obj["resolved"];
  if (typeof resolved === "string" && isNonStandardRegistry(resolved)) {
    findings.push({
      scanner: "supply-chain",
      severity,
      match: resolved.slice(0, 160),
      position: 0,
      category: "supplychain:registry:non_standard",
      ruleId: "sc_non_standard_registry",
    });
  }
  for (const child of Object.values(obj)) {
    walkJsonSupplyChain(child, severity, findings, depth + 1);
  }
}

export class SupplyChainScanner implements Scanner {
  name = "supply-chain";
  private severity: ScannerConfig["severity"];

  constructor(config?: Partial<ScannerConfig>) {
    this.severity = config?.severity ?? "hard";
  }

  scan(content: string): Finding[] {
    const findings: Finding[] = [];

    // 1. Real JSON AST inspection when payload is valid JSON (handles escaped quotes cleanly).
    let parsedJson = false;
    const trimmed = content.trim();
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      try {
        const parsed: unknown = JSON.parse(trimmed);
        parsedJson = true;
        walkJsonSupplyChain(parsed, this.severity, findings);
      } catch {
        // Fall through to escaped-quote-aware fragment scanner below.
      }
    }

    // 2. Fragment fallback for non-standalone JSON snippets inside prose/logs.
    if (!parsedJson) {
      const hookRe = new RegExp(FALLBACK_HOOK_RE.source, FALLBACK_HOOK_RE.flags);
      let m: RegExpExecArray | null;
      while ((m = hookRe.exec(content)) !== null) {
        const hook = m[1] ?? "install";
        const body = (m[2] ?? "").replace(/\\"/g, '"');
        if (SUSPICIOUS_SCRIPT_RE.test(body)) {
          findings.push({
            scanner: this.name,
            severity: this.severity,
            match: m[0].slice(0, 160),
            position: m.index,
            category: `supplychain:script:${hook}`,
            ruleId: `sc_lifecycle_${hook}`,
          });
        }
      }

      const regRe = new RegExp(FALLBACK_RESOLVED_RE.source, FALLBACK_RESOLVED_RE.flags);
      let rm: RegExpExecArray | null;
      while ((rm = regRe.exec(content)) !== null) {
        const resolved = rm[1] ?? "";
        if (isNonStandardRegistry(resolved)) {
          findings.push({
            scanner: this.name,
            severity: this.severity,
            match: rm[0].slice(0, 160),
            position: rm.index,
            category: "supplychain:registry:non_standard",
            ruleId: "sc_non_standard_registry",
          });
        }
      }
    }

    // 3. Shared scan-rule-table supply-chain rules (piped curl|sh, git+ssh resolved).
    for (const rule of SHARED_SUPPLY_CHAIN_RULES) {
      const pattern = compileRulePattern(rule);
      let match: RegExpExecArray | null;
      while ((match = pattern.exec(content)) !== null) {
        if (match[0].length === 0) {
          pattern.lastIndex += 1;
          continue;
        }
        findings.push({
          scanner: this.name,
          severity: this.severity,
          match: match[0].slice(0, 160),
          position: match.index,
          category: rule.category,
          ruleId: rule.id,
        });
      }
    }

    // 4. Cargo / PyPI build-time execution hooks.
    const cpRe = new RegExp(CARGO_PYPI_RE.source, CARGO_PYPI_RE.flags);
    let cm: RegExpExecArray | null;
    while ((cm = cpRe.exec(content)) !== null) {
      findings.push({
        scanner: this.name,
        severity: this.severity,
        match: cm[0].slice(0, 160),
        position: cm.index,
        category: "supplychain:build_hook",
        ruleId: "sc_cargo_pypi_hook",
      });
    }

    return findings;
  }
}

export const supplyChainScanner: Scanner = new SupplyChainScanner();
