// AEP 2.9 - Secrets Scanner
// Detects API keys, private keys, tokens and credential patterns in agent output.
// Patterns come from the single scan rule table shared with Rust aep-scanners.

import type { Finding, Scanner, ScannerConfig } from "./types.js";
import { compileRulePattern, scanRulesForClass } from "./admit-rule-table.js";
import { redactSecretMatch } from "./redact.js";

const SECRET_RULES = scanRulesForClass("secrets").map((rule) => ({
  rule,
  pattern: compileRulePattern(rule),
}));

export class SecretsScanner implements Scanner {
  name = "secrets";
  private severity: ScannerConfig["severity"];

  constructor(config?: Partial<ScannerConfig>) {
    this.severity = config?.severity ?? "hard";
  }

  scan(content: string): Finding[] {
    const findings: Finding[] = [];

    for (const { rule, pattern } of SECRET_RULES) {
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
          match: redactSecretMatch(match[0]),
          position: match.index,
          category: rule.category,
          ruleId: rule.id,
        });
      }
    }

    return findings;
  }
}
