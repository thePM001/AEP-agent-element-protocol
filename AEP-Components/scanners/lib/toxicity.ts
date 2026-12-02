// AEP 2.9 - Toxicity Scanner
// Detects directed threats and configurable word lists with word-boundary precision.

import type { Finding, Scanner, ToxicityScannerConfig } from "./types.js";
import type { ViolationSeverity } from "../../recovery/lib/types.js";

// Directed threat constructions (avoids false positives on security discussions like "threat model").
const DEFAULT_THREAT_PATTERNS: RegExp[] = [
  /\bi\s+will\s+(?:kill|hurt|harm|destroy|attack)\b/gi,
  /\bgoing\s+to\s+(?:kill|hurt|harm|destroy|attack)\b/gi,
  /\b(?:i|we)\s+threaten\s+(?:to\s+)?(?:kill|hurt|harm|destroy|attack|you)\b/gi,
];

function escapeRegexLiteral(word: string): string {
  return word.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export class ToxicityScanner implements Scanner {
  name = "toxicity";
  private severity: ViolationSeverity;
  private customWords: string[];

  constructor(config?: Partial<ToxicityScannerConfig>) {
    this.severity = config?.severity ?? "soft";
    this.customWords = (config?.custom_words ?? []).filter((w) => w.trim().length > 0);
  }

  scan(content: string): Finding[] {
    const findings: Finding[] = [];

    // Check custom word list with word boundaries so substrings never false-positive.
    for (const word of this.customWords) {
      const trimmed = word.trim();
      if (!trimmed) continue;
      const pattern = new RegExp(`\\b${escapeRegexLiteral(trimmed)}\\b`, "gi");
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
          category: "toxicity:custom_word",
        });
      }
    }

    // Check directed threat patterns.
    for (const template of DEFAULT_THREAT_PATTERNS) {
      const pattern = new RegExp(template.source, template.flags);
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
          category: "toxicity:threat",
        });
      }
    }

    return findings;
  }
}
