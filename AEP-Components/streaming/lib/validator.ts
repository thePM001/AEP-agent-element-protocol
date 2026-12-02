import type { CovenantSpec } from "../../covenant/lib/types.js";
import type { Policy } from "../../policy-engine/lib/policy/types.js";
import type { StreamVerdict, StreamValidator, StreamViolation } from "./types.js";
import { normalizeForScanning, type ScannerPipeline } from "../../scanners/lib/pipeline.js";
import { SlidingWindowScannerPipeline } from "../../scanners/lib/stream.js";

const MAX_FORBIDDEN_PATTERN_LEN = 512;

export interface AEPScene {
  elements: Array<{ id: string; protected?: boolean }>;
}

export interface AEPRegistry {
  zBands: Record<string, [number, number]>;
  parentRules: Record<string, { requireParent: boolean }>;
}

export interface StreamValidatorOptions {
  covenant?: CovenantSpec;
  policy?: Policy;
  scene?: AEPScene;
  registry?: AEPRegistry;
  scannerPipeline?: ScannerPipeline;
  /** When true, missing scannerPipeline emits a hard violation (DENY on miss). */
  requireScanner?: boolean;
  /** Overlap tail length for O(N) incremental sliding-window scans (default 4096 chars). */
  scannerOverlapChars?: number;
  /** Whether a hard violation aborts the stream (policy.streaming.abort_on_violation dominates when true). */
  abortOnViolation?: boolean;
  /** When true, invalid regex syntax in policy.forbidden enforces DENY on miss. */
  invalidRegexDeny?: boolean;
}

export class AEPStreamValidator implements StreamValidator {
  private covenant: CovenantSpec | undefined;
  private policy: Policy | undefined;
  private scene: AEPScene | undefined;
  private registry: AEPRegistry | undefined;
  private scannerPipeline: ScannerPipeline | undefined;
  private slidingScanner: SlidingWindowScannerPipeline | undefined;
  private requireScanner: boolean;
  private abortOnViolation: boolean;
  private invalidRegexDeny: boolean;
  private abortController: AbortController;

  constructor(options: StreamValidatorOptions) {
    this.covenant = options.covenant;
    this.policy = options.policy;
    this.scene = options.scene;
    this.registry = options.registry;
    this.scannerPipeline = options.scannerPipeline;
    this.slidingScanner = options.scannerPipeline
      ? new SlidingWindowScannerPipeline(options.scannerPipeline, options.scannerOverlapChars)
      : undefined;
    this.requireScanner = options.requireScanner ?? false;
    const policyAbort = options.policy?.streaming?.abort_on_violation;
    // Policy dominates when it mandates abort_on_violation: true.
    this.abortOnViolation =
      policyAbort === true ? true : (options.abortOnViolation ?? policyAbort ?? true);
    this.invalidRegexDeny = options.invalidRegexDeny ?? false;
    this.abortController = new AbortController();
  }

  /**
   * Collect-all evaluation across all six stream walls:
   * 1. Covenant forbid patterns
   * 2. Protected element IDs
   * 3. Z-band violations
   * 4. Structural violations (orphan references)
   * 5. Policy forbidden patterns (normalized, severity-aware, DENY on miss for bad regex)
   * 6. Content scanner pipeline (all hard findings collected together; soft recorded)
   */
  onChunk(chunk: string, accumulated: string): StreamVerdict {
    const hardViolations: StreamViolation[] = [];
    const softViolations: StreamViolation[] = [];

    hardViolations.push(...this.checkCovenantForbids(accumulated));
    hardViolations.push(...this.checkProtectedElements(accumulated));
    hardViolations.push(...this.checkZBandViolations(accumulated));
    hardViolations.push(...this.checkStructuralViolations(accumulated));

    const forbidden = this.checkForbiddenPatterns(accumulated);
    hardViolations.push(...forbidden.hard);
    softViolations.push(...forbidden.soft);

    const scanned = this.checkScannerPipeline(chunk, accumulated);
    hardViolations.push(...scanned.hard);
    softViolations.push(...scanned.soft);

    if (hardViolations.length > 0 && this.abortOnViolation) {
      if (!this.abortController.signal.aborted) {
        this.abortController.abort();
      }
      const primary = hardViolations[0];
      return {
        continue: false,
        ...(primary !== undefined
          ? { violation: { rule: primary.rule, reason: primary.reason } }
          : {}),
        violations: hardViolations,
        ...(softViolations.length > 0 ? { softViolations } : {}),
        abortSignal: this.abortController.signal,
      };
    }

    if (hardViolations.length > 0 || softViolations.length > 0) {
      return {
        continue: true,
        ...(hardViolations.length > 0 ? { violations: hardViolations } : {}),
        ...(softViolations.length > 0 ? { softViolations } : {}),
      };
    }

    return { continue: true };
  }

  getAbortSignal(): AbortSignal {
    return this.abortController.signal;
  }

  reset(): void {
    // Always allocate a fresh controller so a prior aborted signal is never reused.
    this.abortController = new AbortController();
    this.slidingScanner?.reset();
  }

  private checkCovenantForbids(accumulated: string): StreamViolation[] {
    if (!this.covenant) return [];
    const normalized = normalizeForScanning(accumulated);
    const out: StreamViolation[] = [];

    for (const rule of this.covenant.rules) {
      if (rule.type !== "forbid") continue;
      if (accumulated.includes(rule.action) || normalized.includes(rule.action)) {
        out.push({
          rule: `covenant:forbid:${rule.action}`,
          reason: `Covenant "${this.covenant.name}" forbids "${rule.action}"`,
          severity: rule.severity ?? "hard",
        });
      }
    }
    return out;
  }

  private checkProtectedElements(accumulated: string): StreamViolation[] {
    if (!this.scene) return [];
    const out: StreamViolation[] = [];

    for (const el of this.scene.elements) {
      if (!el.protected) continue;
      if (accumulated.includes(el.id)) {
        out.push({
          rule: `aep:protected-element:${el.id}`,
          reason: `Output references protected AEP element "${el.id}"`,
          severity: "hard",
        });
      }
    }
    return out;
  }

  private checkZBandViolations(accumulated: string): StreamViolation[] {
    if (!this.registry) return [];
    const out: StreamViolation[] = [];

    const zPattern = /["']?z["']?\s*[:=]\s*(\d+)/g;
    const idPattern = /["']?id["']?\s*[:=]\s*["']([A-Z]{2}-\d{5})["']/g;

    const ids: Array<{ id: string; index: number }> = [];
    let idMatch: RegExpExecArray | null;
    idPattern.lastIndex = 0;
    while ((idMatch = idPattern.exec(accumulated)) !== null) {
      const id = idMatch[1];
      if (id !== undefined) ids.push({ id, index: idMatch.index });
    }

    const zs: Array<{ z: number; index: number }> = [];
    let zMatch: RegExpExecArray | null;
    zPattern.lastIndex = 0;
    while ((zMatch = zPattern.exec(accumulated)) !== null) {
      const zText = zMatch[1];
      if (zText !== undefined) zs.push({ z: parseInt(zText, 10), index: zMatch.index });
    }

    for (const idm of ids) {
      let best: { z: number; index: number } | null = null;
      let bestDist = Infinity;
      for (const zm of zs) {
        const dist = Math.abs(zm.index - idm.index);
        if (dist < bestDist && dist <= 200) {
          best = zm;
          bestDist = dist;
        }
      }
      if (!best) continue;
      const prefix = idm.id.split("-")[0] ?? "";
      const band = this.registry.zBands[prefix];
      if (band && (best.z < band[0] || best.z > band[1])) {
        out.push({
          rule: `aep:z-band:${prefix}`,
          reason: `Z-index ${best.z} outside allowed band [${band[0]}-${band[1]}] for prefix "${prefix}"`,
          severity: "hard",
        });
      }
    }
    return out;
  }

  private checkStructuralViolations(accumulated: string): StreamViolation[] {
    if (!this.registry) return [];
    const out: StreamViolation[] = [];

    const parentNullPattern =
      /["']?id["']?\s*[:=]\s*["']([A-Z]{2}-\d{5})["'][\s\S]{0,240}?["']?parent["']?\s*[:=]\s*null/g;
    let pMatch: RegExpExecArray | null;
    while ((pMatch = parentNullPattern.exec(accumulated)) !== null) {
      const id = pMatch[1];
      if (id === undefined) continue;
      const prefix = id.split("-")[0] ?? "";
      const rules = this.registry.parentRules[prefix];
      if (rules?.requireParent) {
        out.push({
          rule: `aep:structural:orphan:${id}`,
          reason: `Element "${id}" (prefix "${prefix}") requires a parent but has null`,
          severity: "hard",
        });
      }
    }
    return out;
  }

  private checkForbiddenPatterns(accumulated: string): {
    hard: StreamViolation[];
    soft: StreamViolation[];
  } {
    const hard: StreamViolation[] = [];
    const soft: StreamViolation[] = [];
    if (!this.policy?.forbidden) return { hard, soft };

    const normalized = normalizeForScanning(accumulated);

    for (const fp of this.policy.forbidden) {
      if (!fp || typeof fp.pattern !== "string" || fp.pattern.length === 0) continue;
      let matched: boolean;
      if (fp.pattern.length > MAX_FORBIDDEN_PATTERN_LEN) {
        // Oversized regex enforces DENY on miss.
        matched = true;
      } else {
        try {
          const regex = new RegExp(fp.pattern, "i");
          matched = regex.test(accumulated) || (normalized !== accumulated && regex.test(normalized));
        } catch {
          matched = this.invalidRegexDeny
            ? true
            : accumulated.includes(fp.pattern) || normalized.includes(fp.pattern);
        }
      }
      if (matched) {
        const entry: StreamViolation = {
          rule: `policy:forbidden:${fp.pattern}`,
          reason: fp.reason ?? `Matched forbidden pattern "${fp.pattern}"`,
          severity: fp.severity ?? "hard",
        };
        if ((fp.severity ?? "hard") === "soft") {
          soft.push(entry);
        } else {
          hard.push(entry);
        }
      }
    }
    return { hard, soft };
  }

  private checkScannerPipeline(
    chunk: string,
    accumulated: string,
  ): {
    hard: StreamViolation[];
    soft: StreamViolation[];
  } {
    const hard: StreamViolation[] = [];
    const soft: StreamViolation[] = [];
    if (!this.scannerPipeline || !this.slidingScanner) {
      if (this.requireScanner) {
        hard.push({
          rule: "scanner:missing",
          reason: "Stream validator requires scannerPipeline (DENY on miss)",
          severity: "hard",
        });
      }
      return { hard, soft };
    }

    const result = this.slidingScanner.scanChunkWindow(chunk, accumulated);
    if (result.passed) return { hard, soft };

    const seen = new Set<string>();
    for (const finding of result.findings) {
      const rule = `scanner:${finding.scanner}:${finding.category}`;
      if (seen.has(rule)) continue;
      seen.add(rule);
      const item: StreamViolation = {
        rule,
        reason: `Content scanner "${finding.scanner}" blocked category "${finding.category}"`,
        severity: finding.severity,
      };
      if (finding.severity === "hard") {
        hard.push(item);
      } else {
        soft.push(item);
      }
    }
    return { hard, soft };
  }
}
