// AEP 2.9 - Optional Native Rust `aep-scanners` CLI Bridge.
// Allows TypeScript callers to invoke the compiled linear-time Rust `aep-scanners` engine
// with DENY-on-miss behavior when the binary is absent or fails.

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import type { Finding, ScanResult } from "./types.js";

export interface NativeScannerOptions {
  binaryPath?: string;
  profile?: "envelope" | "ucb" | "all";
  maxBytes?: number;
  needles?: string[];
  timeoutMs?: number;
}

interface RustFinding {
  rule_id: string;
  scanner: string;
  category: string;
  severity: "hard" | "soft";
  match: string;
  position: number;
}

interface RustScanResult {
  passed: boolean;
  hard_blocked: boolean;
  findings: RustFinding[];
  scan_duration_us: number;
  normalized_passes: number;
}

export function resolveNativeScannersBinary(explicitPath?: string): string | null {
  if (explicitPath !== undefined) {
    return existsSync(explicitPath) ? explicitPath : null;
  }
  const cargoTargetDir = process.env["CARGO_TARGET_DIR"];
  const cwd = process.cwd();
  const candidates = [
    process.env["AEP_SCANNERS_BIN"],
    cargoTargetDir ? join(cargoTargetDir, "release", "aep-scanners") : undefined,
    cargoTargetDir ? join(cargoTargetDir, "debug", "aep-scanners") : undefined,
    join(cwd, "target", "release", "aep-scanners"),
    join(cwd, "target", "debug", "aep-scanners"),
    join(cwd, "rust", "target", "release", "aep-scanners"),
    join(cwd, "rust", "target", "debug", "aep-scanners"),
  ];
  for (const c of candidates) {
    if (c && existsSync(c)) return c;
  }
  return null;
}

export class NativeRustScannerBridge {
  private binaryPath: string | null;
  private profile: "envelope" | "ucb" | "all";
  private maxBytes: number | undefined;
  private needles: string[];
  private timeoutMs: number;

  constructor(options: NativeScannerOptions = {}) {
    this.binaryPath = resolveNativeScannersBinary(options.binaryPath);
    this.profile = options.profile ?? "envelope";
    this.maxBytes = options.maxBytes;
    this.needles = options.needles ?? [];
    this.timeoutMs = options.timeoutMs ?? 5000;
  }

  isAvailable(): boolean {
    return this.binaryPath !== null && existsSync(this.binaryPath);
  }

  scan(content: string): ScanResult {
    if (!this.binaryPath || !existsSync(this.binaryPath)) {
      const finding: Finding = {
        scanner: "native-bridge",
        severity: "hard",
        category: "scanner:exception",
        match: "aep-scanners native binary unavailable (DENY on miss)",
        position: 0,
      };
      return {
        passed: false,
        hardBlocked: true,
        findings: [finding],
        hardFindings: [finding],
        softFindings: [],
      };
    }

    const args = ["scan", "--profile", this.profile];
    if (this.maxBytes !== undefined) {
      args.push("--max-bytes", String(this.maxBytes));
    }
    for (const needle of this.needles) {
      args.push("--needle", needle);
    }

    const proc = spawnSync(this.binaryPath, args, {
      input: content,
      encoding: "utf8",
      timeout: this.timeoutMs,
      maxBuffer: 4 * 1024 * 1024,
    });

    if (proc.error || (proc.status !== 0 && proc.status !== 1)) {
      const reason = proc.error ? proc.error.message : `exit ${String(proc.status)}: ${proc.stderr}`;
      const finding: Finding = {
        scanner: "native-bridge",
        severity: "hard",
        category: "scanner:exception",
        match: `aep-scanners native execution error: ${reason.slice(0, 160)}`,
        position: 0,
      };
      return {
        passed: false,
        hardBlocked: true,
        findings: [finding],
        hardFindings: [finding],
        softFindings: [],
      };
    }

    try {
      const parsed = JSON.parse(proc.stdout) as RustScanResult;
      const findings: Finding[] = parsed.findings.map((f) => ({
        scanner: f.scanner,
        severity: f.severity,
        category: f.category,
        match: f.match,
        position: f.position,
        ruleId: f.rule_id,
      }));
      const hardFindings = findings.filter((f) => f.severity === "hard");
      const softFindings = findings.filter((f) => f.severity !== "hard");
      return {
        passed: parsed.passed,
        hardBlocked: parsed.hard_blocked,
        findings,
        hardFindings,
        softFindings,
        scanDurationMs: Number((parsed.scan_duration_us / 1000).toFixed(3)),
        normalizedPasses: parsed.normalized_passes,
      };
    } catch (err) {
      const finding: Finding = {
        scanner: "native-bridge",
        severity: "hard",
        category: "scanner:exception",
        match: `aep-scanners invalid JSON output: ${err instanceof Error ? err.message : String(err)}`,
        position: 0,
      };
      return {
        passed: false,
        hardBlocked: true,
        findings: [finding],
        hardFindings: [finding],
        softFindings: [],
      };
    }
  }
}
