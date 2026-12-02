// AEP 2.9 - Scanner Pipeline
// Orchestrates all content scanners in sequence with canonical multi-pass normalization,
// bounded input limits (DENY on miss) and hard/soft finding separation.

import type { Scanner, ScanResult, Finding, ScannersConfig, ScanLimitsConfig } from "./types.js";
import { PIIScanner } from "./pii.js";
import { InjectionScanner } from "./injection.js";
import { SecretsScanner } from "./secrets.js";
import { JailbreakScanner } from "./jailbreak.js";
import { ToxicityScanner } from "./toxicity.js";
import { URLScanner } from "./urls.js";
import { DataProfileScanner } from "./profiler.js";
import { PredictionScanner } from "./prediction.js";
import { BrandScanner } from "./brand.js";
import { RegulatoryScanner } from "./regulatory.js";
import { TemporalScanner } from "./temporal.js";
import { PromptInjectionScanner } from "./prompt-injection.js";
import { SupplyChainScanner } from "./supply-chain.js";
import { MalwareScanner } from "./malware.js";
import { normalizeForScanning, normalizeInputForScanning } from "./normalizer.js";

export { normalizeForScanning, normalizeInputForScanning };

export const DEFAULT_MAX_INPUT_BYTES = 256 * 1024;
export const DEFAULT_MAX_FINDINGS = 128;

export class ScannerPipeline {
  private scanners: Scanner[];
  private maxInputBytes: number;
  private maxFindings: number;
  private maxScanMs: number | undefined;

  constructor(scanners: Scanner[], limits?: ScanLimitsConfig) {
    this.scanners = scanners;
    this.maxInputBytes = limits?.max_input_bytes ?? DEFAULT_MAX_INPUT_BYTES;
    this.maxFindings = limits?.max_findings ?? DEFAULT_MAX_FINDINGS;
    this.maxScanMs = limits?.max_scan_ms;
  }

  getScanners(): Scanner[] {
    return [...this.scanners];
  }

  /**
   * Run all scanners against raw content, canonical normalized content and decoded Base64 segments.
   * Preserves `passed: findings.length === 0` while exposing `hardBlocked`, `hardFindings` and `softFindings`.
   * Scanner exceptions and oversized payloads emit hard findings (DENY on miss).
   */
  scan(content: string): ScanResult {
    const startMs = performance.now();
    const findings: Finding[] = [];
    const seen = new Set<string>();

    const inputBytes = Buffer.byteLength(content, "utf8");
    if (inputBytes > this.maxInputBytes) {
      findings.push({
        scanner: "pipeline",
        category: "scanner:input_limit_exceeded",
        severity: "hard",
        match: `input ${inputBytes} bytes exceeds limit ${this.maxInputBytes} bytes`,
        position: 0,
      });
      return this.buildResult(findings, startMs, 0);
    }

    const norm = normalizeInputForScanning(content);
    const variants: string[] = [content];
    if (norm.canonical !== content) {
      variants.push(norm.canonical);
    }
    for (const seg of norm.decodedSegments) {
      variants.push(seg);
    }

    for (const scanner of this.scanners) {
      for (const variant of variants) {
        if (findings.length >= this.maxFindings) break;
        if (this.maxScanMs !== undefined && performance.now() - startMs > this.maxScanMs) {
          findings.push({
            scanner: "pipeline",
            category: "scanner:time_limit_exceeded",
            severity: "hard",
            match: `scan exceeded max_scan_ms limit (${this.maxScanMs} ms)`,
            position: 0,
          });
          return this.buildResult(findings, startMs, norm.passes);
        }
        try {
          const part = scanner.scan(variant);
          if (!Array.isArray(part)) {
            findings.push({
              scanner: scanner.name ?? "pipeline",
              category: "scanner:exception",
              severity: "hard",
              match: "scanner returned non-array findings (DENY on miss)",
              position: 0,
            });
          } else {
            for (const f of part) {
              if (findings.length >= this.maxFindings) break;
              const key = `${f.scanner}|${f.category}|${f.position}|${f.match}`;
              if (!seen.has(key)) {
                seen.add(key);
                findings.push(f);
              }
            }
          }
        } catch (err) {
          findings.push({
            scanner: scanner.name ?? "pipeline",
            category: "scanner:exception",
            severity: "hard",
            match: err instanceof Error ? err.message : String(err),
            position: 0,
          });
        }
        if (this.maxScanMs !== undefined && performance.now() - startMs > this.maxScanMs) {
          findings.push({
            scanner: "pipeline",
            category: "scanner:time_limit_exceeded",
            severity: "hard",
            match: `scan exceeded max_scan_ms limit (${this.maxScanMs} ms)`,
            position: 0,
          });
          return this.buildResult(findings, startMs, norm.passes);
        }
      }
    }

    return this.buildResult(findings, startMs, norm.passes);
  }

  private buildResult(findings: Finding[], startMs: number, normalizedPasses: number): ScanResult {
    const hardFindings = findings.filter(
      (f) => f.severity === "hard" || f.category === "scanner:exception",
    );
    const softFindings = findings.filter(
      (f) => f.severity !== "hard" && f.category !== "scanner:exception",
    );
    const hardBlocked = hardFindings.length > 0;
    const scanDurationMs = Number((performance.now() - startMs).toFixed(3));
    return {
      passed: findings.length === 0,
      findings,
      hardBlocked,
      hardFindings,
      softFindings,
      scanDurationMs,
      normalizedPasses,
    };
  }
}

/**
 * Creates a scanner pipeline with default configuration.
 * Scanners that are disabled in config are excluded from the pipeline.
 */
export function createDefaultPipeline(config?: Partial<ScannersConfig>): ScannerPipeline {
  const scanners: Scanner[] = [];

  if (config?.pii?.enabled !== false) {
    scanners.push(new PIIScanner({ severity: config?.pii?.severity ?? "hard" }));
  }

  if (config?.injection?.enabled !== false) {
    scanners.push(new InjectionScanner({ severity: config?.injection?.severity ?? "hard" }));
  }

  if (config?.prompt_injection?.enabled !== false) {
    scanners.push(
      new PromptInjectionScanner({ severity: config?.prompt_injection?.severity ?? "hard" }),
    );
  }

  if (config?.supply_chain?.enabled !== false) {
    scanners.push(
      new SupplyChainScanner({ severity: config?.supply_chain?.severity ?? "hard" }),
    );
  }

  if (config?.malware?.enabled !== false) {
    scanners.push(new MalwareScanner({ severity: config?.malware?.severity ?? "hard" }));
  }

  if (config?.secrets?.enabled !== false) {
    scanners.push(new SecretsScanner({ severity: config?.secrets?.severity ?? "hard" }));
  }

  if (config?.jailbreak?.enabled !== false) {
    scanners.push(new JailbreakScanner({ severity: config?.jailbreak?.severity ?? "hard" }));
  }

  if (config?.toxicity?.enabled !== false) {
    scanners.push(
      new ToxicityScanner({
        severity: config?.toxicity?.severity ?? "soft",
        ...(config?.toxicity?.custom_words !== undefined
          ? { custom_words: config.toxicity.custom_words }
          : {}),
      }),
    );
  }

  if (config?.urls?.enabled !== false) {
    scanners.push(
      new URLScanner({
        severity: config?.urls?.severity ?? "soft",
        allowlist: config?.urls?.allowlist ?? [],
        blocklist: config?.urls?.blocklist ?? [],
        ...(config?.urls?.block_ssrf !== undefined ? { block_ssrf: config.urls.block_ssrf } : {}),
      }),
    );
  }

  if (config?.profiler?.enabled === true) {
    scanners.push(
      new DataProfileScanner({
        severity: config.profiler.severity ?? "soft",
        null_rate_threshold: config.profiler.null_rate_threshold,
        duplicate_rate_threshold: config.profiler.duplicate_rate_threshold,
        outlier_stddev: config.profiler.outlier_stddev,
        imbalance_ratio: config.profiler.imbalance_ratio,
      }),
    );
  }

  if (config?.prediction?.enabled === true) {
    scanners.push(
      new PredictionScanner({
        severity: config.prediction.severity ?? "soft",
        max_percentage: config.prediction.max_percentage,
        max_horizon_days: config.prediction.max_horizon_days,
        require_confidence: config.prediction.require_confidence,
        block_certainty_language: config.prediction.block_certainty_language,
        ...(config.prediction.reference_date !== undefined
          ? { reference_date: config.prediction.reference_date }
          : {}),
      }),
    );
  }

  if (config?.brand?.enabled === true) {
    scanners.push(
      new BrandScanner({
        severity: config.brand.severity ?? "soft",
        required_phrases: config.brand.required_phrases,
        forbidden_phrases: config.brand.forbidden_phrases,
        tone_keywords: config.brand.tone_keywords,
        competitors: config.brand.competitors,
        trademarks: config.brand.trademarks,
      }),
    );
  }

  if (config?.regulatory?.enabled === true) {
    scanners.push(
      new RegulatoryScanner({
        severity: config.regulatory.severity ?? "hard",
        check_ad_disclosure: config.regulatory.check_ad_disclosure,
        check_financial_disclaimer: config.regulatory.check_financial_disclaimer,
        check_medical_disclaimer: config.regulatory.check_medical_disclaimer,
        check_affiliate_disclosure: config.regulatory.check_affiliate_disclosure,
        check_age_restriction: config.regulatory.check_age_restriction,
        custom_disclosures: config.regulatory.custom_disclosures,
      }),
    );
  }

  if (config?.temporal?.enabled === true) {
    scanners.push(
      new TemporalScanner({
        severity: config.temporal.severity ?? "soft",
        max_future_days: config.temporal.max_future_days,
        check_stale_references: config.temporal.check_stale_references,
        check_undated_statistics: config.temporal.check_undated_statistics,
        check_expired_content: config.temporal.check_expired_content,
        ...(config.temporal.reference_date !== undefined
          ? { reference_date: config.temporal.reference_date }
          : {}),
      }),
    );
  }

  return new ScannerPipeline(scanners, config?.limits);
}
