// AEP 2.9 - PII Scanner
// Detects email addresses, phone numbers, credit cards (Luhn-validated)
// and national identifiers (SSN, NIF, NINO) using the shared scan rule table.
// Redacts all matched PII by default so raw personal data never leaks to logs.

import type { Finding, Scanner, ScannerConfig } from "./types.js";
import { compileRulePattern, scanRulesForClass } from "./admit-rule-table.js";
import { redactPiiMatch } from "./redact.js";

const PII_RULES = scanRulesForClass("pii").map((rule) => ({
  rule,
  pattern: compileRulePattern(rule),
}));

function luhnCheck(num: string): boolean {
  const digits = num.replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) return false;
  // ISO/IEC 7812 payment-card IIN/BIN prefix guard prevents 13-digit Unix millisecond
  // timestamps (17...) from matching as credit card PANs.
  const first = digits.charCodeAt(0) - 48;
  const first4 = Number(digits.slice(0, 4));
  const validIin =
    (first >= 3 && first <= 6) ||
    (digits.length === 16 && first4 >= 2221 && first4 <= 2720);
  if (!validIin) return false;
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = Number(digits.charAt(i));
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

function ssnValid(candidate: string): boolean {
  const parts = candidate.split("-");
  if (parts.length !== 3) return false;
  const area = Number(parts[0]);
  const group = Number(parts[1]);
  const serial = Number(parts[2]);
  if (!Number.isInteger(area) || !Number.isInteger(group) || !Number.isInteger(serial)) {
    return false;
  }
  return !(area === 0 || area === 666 || area >= 900 || group === 0 || serial === 0);
}

export class PIIScanner implements Scanner {
  name = "pii";
  private severity: ScannerConfig["severity"];

  constructor(config?: Partial<ScannerConfig>) {
    this.severity = config?.severity ?? "hard";
  }

  scan(content: string): Finding[] {
    const findings: Finding[] = [];

    for (const { rule, pattern } of PII_RULES) {
      if (rule.id === "email" && !content.includes("@")) continue;
      pattern.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = pattern.exec(content)) !== null) {
        if (match[0].length === 0) {
          pattern.lastIndex += 1;
          continue;
        }
        if (rule.id === "credit_card" && !luhnCheck(match[0])) {
          continue;
        }
        if (rule.id === "ssn" && !ssnValid(match[0])) {
          continue;
        }
        findings.push({
          scanner: this.name,
          severity: this.severity,
          match: redactPiiMatch(match[0], rule.category),
          position: match.index,
          category: rule.category,
          ruleId: rule.id,
        });
      }
    }

    return findings;
  }
}
