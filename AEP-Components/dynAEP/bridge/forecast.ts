// =============================================================================
// dynAEP Streaming Forecast & Lattice Memory Stage (Advisory Only)
// - Off by default (enabled: false)
// - Rolling statistical baseline per action_path + bounded attractor memory
// - Emits strictly advisory anomalies; NEVER alters Admit verdicts
// =============================================================================

export interface ForecastConfig {
  enabled?: boolean;
  contextWindow?: number;
  anomalyThreshold?: number;
  anomalyAction?: "warn" | "log";
  maxTrackedActions?: number;
  maxAttractors?: number;
}

export interface ForecastAdvisory {
  enabled: boolean;
  action_path: string;
  anomalous: boolean;
  z_score: number;
  sample_count: number;
  baseline_mean: number;
  baseline_std: number;
  observed_value: number;
  predicted_next: number;
  action: "none" | "warn" | "log";
  reason: string;
}

export interface LatticeAttractor {
  action_path: string;
  mean: number;
  std: number;
  samples: number;
  updated_at_ms: number;
}

function extractNumericSignal(payload: Record<string, unknown>, deltaMs: number): number {
  for (const key of ["value", "amount", "delta", "confidence", "duration_ms", "latency_ms"]) {
    const v = payload[key];
    if (typeof v === "number" && Number.isFinite(v)) return v;
  }
  return deltaMs;
}

export class StreamingForecastStage {
  readonly enabled: boolean;
  readonly contextWindow: number;
  readonly anomalyThreshold: number;
  readonly anomalyAction: "warn" | "log";
  readonly maxTrackedActions: number;
  readonly maxAttractors: number;

  private readonly windows = new Map<string, number[]>();
  private readonly lastTimestamps = new Map<string, number>();
  private readonly attractors = new Map<string, LatticeAttractor>();

  constructor(cfg: ForecastConfig = {}) {
    this.enabled = cfg.enabled ?? false;
    this.contextWindow = Math.max(4, cfg.contextWindow ?? 64);
    this.anomalyThreshold = Math.max(0.5, cfg.anomalyThreshold ?? 3.0);
    this.anomalyAction = cfg.anomalyAction ?? "warn";
    this.maxTrackedActions = Math.max(16, cfg.maxTrackedActions ?? 500);
    this.maxAttractors = Math.max(16, cfg.maxAttractors ?? 2000);
  }

  /** Observe an event stream point and return a strictly advisory forecast report. */
  observe(actionPath: string, bridgeTsMs: number, payload: Record<string, unknown> = {}): ForecastAdvisory {
    if (!this.enabled) {
      return {
        enabled: false,
        action_path: actionPath,
        anomalous: false,
        z_score: 0,
        sample_count: 0,
        baseline_mean: 0,
        baseline_std: 0,
        observed_value: 0,
        predicted_next: 0,
        action: "none",
        reason: "forecast stage disabled",
      };
    }

    const prevTs = this.lastTimestamps.get(actionPath);
    const deltaMs = prevTs !== undefined ? Math.max(0, bridgeTsMs - prevTs) : 0;
    this.lastTimestamps.set(actionPath, bridgeTsMs);

    const observed = extractNumericSignal(payload, deltaMs);
    let series = this.windows.get(actionPath);
    if (!series) {
      if (this.windows.size >= this.maxTrackedActions) {
        const oldestKey = this.windows.keys().next().value;
        if (oldestKey !== undefined) {
          this.windows.delete(oldestKey);
          this.lastTimestamps.delete(oldestKey);
        }
      }
      series = [];
      this.windows.set(actionPath, series);
    }

    // Evaluate against prior baseline before updating the window.
    let mean = observed;
    let std = 0;
    let zScore = 0;
    let anomalous = false;

    if (series.length >= 3) {
      mean = series.reduce((acc, x) => acc + x, 0) / series.length;
      const variance = series.reduce((acc, x) => acc + (x - mean) ** 2, 0) / series.length;
      std = Math.sqrt(variance);
      if (std > 1e-9) {
        zScore = Math.abs(observed - mean) / std;
        anomalous = zScore > this.anomalyThreshold;
      } else if (Math.abs(observed - mean) > 1e-9) {
        zScore = Number.POSITIVE_INFINITY;
        anomalous = true;
      }
    }

    series.push(observed);
    if (series.length > this.contextWindow) {
      series.shift();
    }

    const updatedMean = series.reduce((acc, x) => acc + x, 0) / series.length;
    const updatedVar = series.reduce((acc, x) => acc + (x - updatedMean) ** 2, 0) / series.length;
    const updatedStd = Math.sqrt(updatedVar);

    if (this.attractors.size >= this.maxAttractors && !this.attractors.has(actionPath)) {
      const oldestAttr = this.attractors.keys().next().value;
      if (oldestAttr !== undefined) this.attractors.delete(oldestAttr);
    }
    this.attractors.set(actionPath, {
      action_path: actionPath,
      mean: updatedMean,
      std: updatedStd,
      samples: series.length,
      updated_at_ms: bridgeTsMs,
    });

    return {
      enabled: true,
      action_path: actionPath,
      anomalous,
      z_score: Number.isFinite(zScore) ? Number(zScore.toFixed(4)) : 9999,
      sample_count: series.length,
      baseline_mean: Number(mean.toFixed(4)),
      baseline_std: Number(std.toFixed(4)),
      observed_value: observed,
      predicted_next: Number(updatedMean.toFixed(4)),
      action: anomalous ? this.anomalyAction : "none",
      reason: anomalous
        ? `advisory anomaly on '${actionPath}': observed ${observed} deviates from baseline mean ${mean.toFixed(2)} (z=${Number.isFinite(zScore) ? zScore.toFixed(2) : "inf"} > ${this.anomalyThreshold})`
        : "within forecast baseline",
    };
  }

  /** Query the current learned baseline and attractor for an action path. */
  queryForecast(actionPath: string): LatticeAttractor | null {
    return this.attractors.get(actionPath) ?? null;
  }

  /** List all retained lattice memory attractors. */
  listAttractors(): LatticeAttractor[] {
    return Array.from(this.attractors.values());
  }
}
