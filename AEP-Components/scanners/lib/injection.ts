// AEP 2.9 - Injection Scanner
// Detects SQL injection, XSS, SSTI, path traversal and command injection patterns.
// Patterns come from the single scan rule table shared with Rust aep-scanners.

import type { Finding, Scanner, ScannerConfig } from "./types.js";
import { compileRulePattern, scanRulesForClass } from "./admit-rule-table.js";

const INJECTION_RULES = scanRulesForClass("injection").map((rule) => ({
  rule,
  pattern: compileRulePattern(rule),
}));

/**
 * BM-16: heuristic denylist only - combine with DENY-on-miss policy walls.
 */
export const INJECTION_SCANNER_HEURISTIC_ONLY = true;

export class InjectionScanner implements Scanner {
  name = "injection";
  private severity: ScannerConfig["severity"];

  constructor(config?: Partial<ScannerConfig>) {
    this.severity = config?.severity ?? "hard";
  }

  scan(content: string): Finding[] {
    const findings: Finding[] = [];

    for (const { rule, pattern } of INJECTION_RULES) {
      pattern.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = pattern.exec(content)) !== null) {
        if (match[0].length === 0) {
          pattern.lastIndex += 1;
          continue;
        }
        findings.push({
          scanner: this.name,
          severity: this.severity,
          match: match[0],
          position: match.index,
          category: rule.category,
          ruleId: rule.id,
        });
      }
    }

    return findings;
  }
}
