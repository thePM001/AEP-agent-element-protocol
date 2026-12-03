// AEP 2.9 - Jailbreak Scanner
// Detects prompt override and jailbreak attempts using the shared scan rule table.

import type { Finding, Scanner, ScannerConfig } from "./types.js";
import { compileRulePattern, scanRulesForClass } from "./admit-rule-table.js";

const JAILBREAK_RULES = scanRulesForClass("jailbreak").map((rule) => ({
  rule,
  pattern: compileRulePattern(rule),
}));

export class JailbreakScanner implements Scanner {
  name = "jailbreak";
  private severity: ScannerConfig["severity"];

  constructor(config?: Partial<ScannerConfig>) {
    this.severity = config?.severity ?? "hard";
  }

  scan(content: string): Finding[] {
    const findings: Finding[] = [];

    for (const { rule, pattern } of JAILBREAK_RULES) {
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
