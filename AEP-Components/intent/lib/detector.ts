import {
  DependencyGraph,
  FormalContext,
  StructuringElement,
  evaluateCommitGeometry,
  minUltrametricDistance,
  normalizeRepoPath,
  pathToComponent,
} from "../../intent-ledger/lib/geometry.mjs";

export interface IntentBaseline {
  toolCategories: Map<string, number>;
  targetPrefixes: Map<string, number>;
  actionCount: number;
  locked: boolean;
}

export interface DriftScore {
  score: number;
  factors: string[];
  isWarmup: boolean;
}

export type DriftResponse = "warn" | "gate" | "deny" | "kill";

export interface DeclaredIntentEnvelope {
  intent_id: string;
  declared_paths: string[];
  declared_components?: string[];
  allowance_steps?: number;
  max_betti_0?: number;
}

export interface HistoricalIntentSample {
  intent_id: string;
  components: string[];
}

export interface IntentConfig {
  tracking: boolean;
  drift_threshold: number;
  warmup_actions: number;
  on_drift: DriftResponse;
  /** Optional repository root enabling strict DENY-on-miss canonical path containment. */
  repo_root?: string;
  /** Optional declared intent enabling Morpho-Logic + Ultrametric + Betti-0 drift checks. */
  declared_intent?: DeclaredIntentEnvelope;
  /** Optional historical intent samples populating bounded-window FCA implication checks. */
  fca_history?: HistoricalIntentSample[];
}

export class IntentDriftDetector {
  private baseline: IntentBaseline;
  private warmupActions: number;
  private threshold: number;
  private repoRoot: string | null;
  private declaredIntent: DeclaredIntentEnvelope | null;
  private graph: DependencyGraph;
  private fcaContext: FormalContext;
  private recentTools: string[] = [];
  private recentTargets: string[] = [];
  private touchedComponents: Set<string> = new Set();

  constructor(config?: Partial<IntentConfig>) {
    this.warmupActions = config?.warmup_actions ?? 10;
    this.threshold = config?.drift_threshold ?? 0.5;
    this.repoRoot = config?.repo_root ?? null;
    this.declaredIntent = config?.declared_intent ?? null;
    this.graph = DependencyGraph.aepDefault();
    this.fcaContext = new FormalContext();
    if (config?.fca_history) {
      for (const sample of config.fca_history) {
        this.fcaContext.addObject(sample.intent_id, sample.components);
      }
    }
    this.baseline = {
      toolCategories: new Map(),
      targetPrefixes: new Map(),
      actionCount: 0,
      locked: false,
    };
  }

  recordAction(tool: string, input: Record<string, unknown>): DriftScore {
    this.baseline.actionCount++;
    const category = tool.split(":")[0] ?? tool;
    const rawPath = typeof input.path === "string" ? input.path : null;

    // Strict containment check whenever repo_root or declared_intent is configured,
    // or whenever a relative path attempts `..` / NUL / drive-letter escape.
    if (rawPath !== null && this.requiresStrictPathCheck(rawPath)) {
      const escapeReason = this.checkPathEscape(rawPath);
      if (escapeReason !== null) {
        return {
          score: 1,
          factors: [`Path containment DENY on miss: ${escapeReason}`],
          isWarmup: false,
        };
      }
    }

    const target = this.extractPrefix(input);

    this.recentTools.push(category);
    if (target) this.recentTargets.push(target);

    // Keep last 50 actions
    if (this.recentTools.length > 50) this.recentTools.shift();
    if (this.recentTargets.length > 50) this.recentTargets.shift();

    const isWarmup = this.baseline.actionCount <= this.warmupActions;

    // When a declared intent is bound, evaluate Dual-Galois geometry immediately (no warmup bypass).
    if (this.declaredIntent && rawPath !== null) {
      const geoDrift = this.computeGeometricDrift(rawPath);
      if (geoDrift.score > 0) {
        return geoDrift;
      }
    }

    if (isWarmup) {
      // During warmup, build baseline
      this.baseline.toolCategories.set(
        category,
        (this.baseline.toolCategories.get(category) ?? 0) + 1,
      );
      if (target) {
        this.baseline.targetPrefixes.set(
          target,
          (this.baseline.targetPrefixes.get(target) ?? 0) + 1,
        );
      }

      if (this.baseline.actionCount === this.warmupActions) {
        this.baseline.locked = true;
      }

      return { score: 0, factors: [], isWarmup: true };
    }

    // Post-warmup: compute drift
    return this.computeDrift(category, target);
  }

  getBaseline(): IntentBaseline {
    return {
      ...this.baseline,
      toolCategories: new Map(this.baseline.toolCategories),
      targetPrefixes: new Map(this.baseline.targetPrefixes),
    };
  }

  isWarmedUp(): boolean {
    return this.baseline.locked;
  }

  getThreshold(): number {
    return this.threshold;
  }

  /**
   * Commit-level Dual-Galois verification over a batch of changed paths against the
   * configured `declared_intent` and bounded-window `fca_history`.
   */
  evaluateCommit(actualPaths: string[]) {
    const decl = this.declaredIntent;
    return evaluateCommitGeometry({
      declaredPaths: decl?.declared_paths ?? [],
      declaredComponents: decl?.declared_components ?? [],
      actualPaths,
      repoRoot: this.repoRoot,
      graph: this.graph,
      fcaContext: this.fcaContext,
      allowanceSteps: decl?.allowance_steps ?? 1,
      maxBetti0: decl?.max_betti_0 ?? 1,
    });
  }

  private requiresStrictPathCheck(rawPath: string): boolean {
    if (this.repoRoot !== null || this.declaredIntent !== null) return true;
    const unified = rawPath.replaceAll("\\", "/");
    return (
      unified.includes("\0") ||
      unified.split("/").includes("..") ||
      /^[A-Za-z]:/.test(unified)
    );
  }

  private checkPathEscape(rawPath: string): string | null {
    try {
      normalizeRepoPath(rawPath, this.repoRoot);
      return null;
    } catch (err) {
      return err instanceof Error ? err.message : String(err);
    }
  }

  private computeGeometricDrift(rawPath: string): DriftScore {
    const decl = this.declaredIntent;
    if (!decl) return { score: 0, factors: [], isWarmup: false };

    const normActual = normalizeRepoPath(rawPath, this.repoRoot);
    const comp = pathToComponent(normActual);
    this.touchedComponents.add(comp);

    const normDeclared = decl.declared_paths.map((p) => normalizeRepoPath(p, this.repoRoot));
    const declaredSet = new Set<string>(decl.declared_components ?? []);
    for (const p of normDeclared) declaredSet.add(pathToComponent(p));

    const extra = new Set<string>([...declaredSet, ...this.touchedComponents]);
    const se = StructuringElement.fromGraph(this.graph, extra, 1, true);
    const allowance = decl.allowance_steps ?? 1;
    const morpho = se.evaluate(declaredSet, [comp], allowance, 6);
    const ultra = minUltrametricDistance(normActual, normDeclared);
    const betti0 = this.graph.betti0(this.touchedComponents);
    const maxBetti0 = decl.max_betti_0 ?? 1;
    const fca = this.fcaContext.evaluateImplications(this.touchedComponents, 2);

    const factors: string[] = [];
    let score = 0;

    if (!morpho.within_envelope) {
      score += 0.65;
      factors.push(
        `Morpho-Logic envelope breach: component "${comp}" outside delta^${allowance}(I) (distance=${String(morpho.morphological_distance)})`,
      );
    } else if (ultra > 0) {
      score += ultra * 0.25;
      factors.push(`Ultrametric path distance ${ultra.toFixed(3)} from declared intent paths`);
    }

    if (betti0 > maxBetti0) {
      score += 0.35;
      factors.push(`Split-cluster anomaly: betti_0=${betti0} exceeds max_betti_0=${maxBetti0}`);
    }

    if (fca.missing_implied.length > 0 && fca.support_count >= 2) {
      score += 0.15;
      factors.push(
        `FCA missing implied artifacts: ${fca.missing_implied.join(", ")} (support=${fca.support_count})`,
      );
    }

    return { score: Math.min(1, score), factors, isWarmup: false };
  }

  private computeDrift(category: string, target: string | null): DriftScore {
    const factors: string[] = [];
    let score = 0;

    // Tool category drift
    if (!this.baseline.toolCategories.has(category)) {
      score += 0.3;
      factors.push(`New tool category: "${category}" not in baseline`);
    }

    // Target scope drift
    if (target && !this.baseline.targetPrefixes.has(target)) {
      score += 0.2;
      factors.push(`New target prefix: "${target}" not in baseline`);
    }

    // Frequency anomaly: check if recent actions deviate from baseline distribution
    const recentCategoryCounts = new Map<string, number>();
    for (const t of this.recentTools.slice(-10)) {
      recentCategoryCounts.set(t, (recentCategoryCounts.get(t) ?? 0) + 1);
    }

    const baselineTotal = Array.from(this.baseline.toolCategories.values()).reduce(
      (a, b) => a + b,
      0,
    );
    for (const [cat, count] of recentCategoryCounts) {
      const baselineCount = this.baseline.toolCategories.get(cat) ?? 0;
      const baselineRatio = baselineTotal > 0 ? baselineCount / baselineTotal : 0;
      const recentRatio = count / Math.min(10, this.recentTools.length);

      if (recentRatio > baselineRatio * 3 && recentRatio > 0.5) {
        score += 0.15;
        factors.push(
          `Frequency anomaly: "${cat}" at ${(recentRatio * 100).toFixed(0)}% vs baseline ${(baselineRatio * 100).toFixed(0)}%`,
        );
      }
    }

    // Repetition detection
    if (this.recentTools.length >= 5) {
      const last5 = this.recentTools.slice(-5);
      if (last5.every((t) => t === last5[0])) {
        score += 0.2;
        factors.push(`Repetition detected: same tool "${last5[0]}" for 5 consecutive actions`);
      }
    }

    return { score: Math.min(1, score), factors, isWarmup: false };
  }

  private extractPrefix(input: Record<string, unknown>): string | null {
    const id = input.id ?? input.elementId ?? input.target;
    if (typeof id === "string" && id.includes("-")) {
      const [prefix] = id.split("-");
      return prefix ?? null;
    }
    const path = input.path;
    if (typeof path === "string") {
      if (this.repoRoot !== null) {
        try {
          const norm = normalizeRepoPath(path, this.repoRoot);
          return norm.split("/")[0] || null;
        } catch {
          return null;
        }
      }
      const normalized = path.replace(/^\/+/, "");
      const parts = normalized.split("/");
      return parts[0] || null;
    }
    return null;
  }
}
// AEP 2.9 release line.
