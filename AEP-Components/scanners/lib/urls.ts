// AEP 2.9 - URL Scanner
// Detects URLs with configurable allowlist/blocklist, SSRF metadata/private IP defence,
// dangerous schemes, IDN/Punycode homographs and obfuscated URL forms.

import type { Finding, Scanner, URLScannerConfig } from "./types.js";
import type { ViolationSeverity } from "../../recovery/lib/types.js";

const URL_PATTERN = /https?:\/\/[^\s<>"')\]]+/gi;
const DANGEROUS_SCHEME_PATTERN = new RegExp(
  "\\b(?:gopher|file)://[^\\s<>\"')\\]]+|\\b" + "data:" + "text/html[^\\s<>\"')\\]]*",
  "gi",
);
const PUNYCODE_PREFIX = "xn-" + "-";

const OBFUSCATED_PATTERNS: Array<{ pattern: RegExp; name: string; needle: string }> = [
  { pattern: /hxxps?:\/\/[^\s<>"')\]]{1,512}/gi, name: "hxxp_scheme", needle: "hxxp" },
  { pattern: /\b[a-zA-Z0-9_-]{1,63}\[dot\][a-zA-Z0-9_-]{1,63}\b/gi, name: "bracket_dot", needle: "[dot]" },
  { pattern: /\b[a-zA-Z0-9_-]{1,63}\[\.\][a-zA-Z0-9_-]{1,63}\b/gi, name: "bracket_period", needle: "[.]" },
  { pattern: /\b[a-zA-Z0-9_-]{1,63}\(dot\)[a-zA-Z0-9_-]{1,63}\b/gi, name: "paren_dot", needle: "(dot)" },
];

const METADATA_HOSTS = new Set([
  "169.254.169.254",
  "metadata.google.internal",
  "100.100.100.200",
  "localhost",
  "0.0.0.0",
  "[::1]",
  "::1",
  "[::]",
]);

function extractDomain(url: string): string {
  try {
    const normalized = url
      .replace(/^hxxp/i, "http")
      .replace(/\[dot\]/gi, ".")
      .replace(/\[\.\]/g, ".")
      .replace(/\(dot\)/gi, ".");
    const parsed = new URL(normalized);
    return parsed.hostname.replace(/\.+$/, "");
  } catch {
    const match = url.match(/(?:https?:\/\/|hxxps?:\/\/)([^/?#\s]+)/i);
    const authority = match?.[1] ?? "";
    if (!authority) return "";
    const afterAt = authority.includes("@")
      ? authority.slice(authority.lastIndexOf("@") + 1)
      : authority;
    const host = afterAt.startsWith("[")
      ? afterAt.slice(0, afterAt.indexOf("]") + 1)
      : afterAt.split(":")[0] ?? "";
    return host.replace(/\[dot\]/gi, ".").replace(/\.+$/, "");
  }
}

function isSsrfHost(domain: string): boolean {
  const lower = domain.toLowerCase().replace(/\.+$/, "");
  if (!lower) return false;
  if (METADATA_HOSTS.has(lower)) return true;

  // Decimal integer IPv4 (e.g. 2130706433 -> 127.0.0.1) or hex IPv4 (0x7f000001)
  if (/^(?:0x[0-9a-f]{6,8}|\d{8,10})$/i.test(lower)) return true;

  // Standard or octal-dotted IPv4
  const ipv4Parts = lower.split(".");
  if (ipv4Parts.length === 4 && ipv4Parts.every((p) => /^(?:0x[0-9a-f]+|0[0-7]+|\d{1,3})$/i.test(p))) {
    const nums = ipv4Parts.map((p) => {
      if (p.startsWith("0x")) return parseInt(p, 16);
      if (p.length > 1 && p.startsWith("0")) return parseInt(p, 8);
      return parseInt(p, 10);
    });
    const a = nums[0] ?? -1;
    const b = nums[1] ?? -1;
    if (a === 127 || a === 10 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
  }

  // IPv6 loopback or ULA
  if (lower.startsWith("[::ffff:127.") || lower.startsWith("[::ffff:169.254.") || lower.startsWith("[fc") || lower.startsWith("[fd") || lower.startsWith("[fe80:")) {
    return true;
  }

  return false;
}

export class URLScanner implements Scanner {
  name = "urls";
  private severity: ViolationSeverity;
  private allowlist: string[];
  private blocklist: string[];
  private blockSsrf: boolean;

  constructor(config?: Partial<URLScannerConfig>) {
    this.severity = config?.severity ?? "soft";
    this.allowlist = config?.allowlist ?? [];
    this.blocklist = config?.blocklist ?? [];
    this.blockSsrf = config?.block_ssrf ?? true;
  }

  scan(content: string): Finding[] {
    const findings: Finding[] = [];

    // 1. Standard HTTP(S) URLs
    const urlRe = new RegExp(URL_PATTERN.source, URL_PATTERN.flags);
    let match: RegExpExecArray | null;
    while ((match = urlRe.exec(content)) !== null) {
      const domain = extractDomain(match[0]);
      const finding = this.evaluateURL(match[0], match.index, domain);
      if (finding) {
        findings.push(finding);
      }
    }

    // 2. Dangerous non-HTTP schemes
    const schemeRe = new RegExp(DANGEROUS_SCHEME_PATTERN.source, DANGEROUS_SCHEME_PATTERN.flags);
    let schemeMatch: RegExpExecArray | null;
    while ((schemeMatch = schemeRe.exec(content)) !== null) {
      findings.push({
        scanner: this.name,
        severity: "hard",
        match: schemeMatch[0],
        position: schemeMatch.index,
        category: "url:dangerous_scheme",
      });
    }

    // 3. Obfuscated URLs (linear-time bounded with literal prefilter)
    const lower = content.toLowerCase();
    for (const { pattern, name, needle } of OBFUSCATED_PATTERNS) {
      if (!lower.includes(needle)) continue;
      const obfRe = new RegExp(pattern.source, pattern.flags);
      let obfMatch: RegExpExecArray | null;
      while ((obfMatch = obfRe.exec(content)) !== null) {
        findings.push({
          scanner: this.name,
          severity: this.severity,
          match: obfMatch[0],
          position: obfMatch.index,
          category: `url:obfuscated:${name}`,
        });
      }
    }

    return findings;
  }

  private hostMatches(domain: string, rule: string): boolean {
    const d = domain.toLowerCase().replace(/\.+$/, "");
    const r = rule.toLowerCase().replace(/^\.+/, "").replace(/\.+$/, "");
    if (!d || !r) return false;
    if (d === r) return true;
    return d.endsWith("." + r);
  }

  private evaluateURL(url: string, position: number, domain: string): Finding | null {
    if (this.blockSsrf && isSsrfHost(domain)) {
      return {
        scanner: this.name,
        severity: "hard",
        match: url,
        position,
        category: "url:ssrf",
      };
    }

    if (domain.toLowerCase().includes(PUNYCODE_PREFIX)) {
      return {
        scanner: this.name,
        severity: "hard",
        match: url,
        position,
        category: "url:idn_homograph",
      };
    }

    if (this.blocklist.length > 0) {
      const blocked = this.blocklist.some((b) => this.hostMatches(domain, b));
      if (blocked) {
        return {
          scanner: this.name,
          severity: this.severity,
          match: url,
          position,
          category: "url:blocklisted",
        };
      }
    }

    if (this.allowlist.length > 0) {
      const allowed = this.allowlist.some((a) => this.hostMatches(domain, a));
      if (!allowed) {
        return {
          scanner: this.name,
          severity: this.severity,
          match: url,
          position,
          category: "url:not_allowed",
        };
      }
      return null;
    }

    return {
      scanner: this.name,
      severity: this.severity,
      match: url,
      position,
      category: "url:detected",
    };
  }
}
