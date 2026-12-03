// AEP 2.9 - Prompt Injection Scanner
// Reads prompt-injection rules from the single shared scan rule table.

import type { Scanner, Finding, ScannerConfig } from "./types.js";
import { compileRulePattern, scanRulesForClass } from "./admit-rule-table.js";

const PROMPT_INJECTION_RULES = scanRulesForClass("prompt-injection").map((rule) => ({
  rule,
  pattern: compileRulePattern(rule),
}));

export class PromptInjectionScanner implements Scanner {
  name = "prompt-injection";
  private severity: ScannerConfig["severity"];

  constructor(config?: Partial<ScannerConfig>) {
    this.severity = config?.severity ?? "hard";
  }

  scan(content: string): Finding[] {
    const findings: Finding[] = [];
    for (const { rule, pattern } of PROMPT_INJECTION_RULES) {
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

export const promptInjectionScanner: Scanner = new PromptInjectionScanner();
