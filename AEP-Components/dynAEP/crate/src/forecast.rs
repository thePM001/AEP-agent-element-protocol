//! Advisory streaming forecast stage and bounded lattice memory attractors.
//!
//! Off by default (`enabled = false`). Strictly advisory: observations and
//! anomaly warnings never mutate Admit verdicts.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ForecastConfig {
    pub enabled: bool,
    pub context_window: usize,
    pub anomaly_threshold: f64,
    pub anomaly_action: String,
    pub max_tracked_actions: usize,
}

impl Default for ForecastConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            context_window: 64,
            anomaly_threshold: 3.0,
            anomaly_action: String::from("warn"),
            max_tracked_actions: 500,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ForecastAdvisory {
    pub enabled: bool,
    pub action_path: String,
    pub anomalous: bool,
    pub z_score: f64,
    pub sample_count: usize,
    pub baseline_mean: f64,
    pub baseline_std: f64,
    pub observed_value: f64,
    pub predicted_next: f64,
    pub action: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LatticeAttractor {
    pub action_path: String,
    pub mean: f64,
    pub std: f64,
    pub samples: usize,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Default)]
pub struct StreamingForecastStage {
    pub config: ForecastConfig,
    windows: BTreeMap<String, VecDeque<f64>>,
    last_ts: BTreeMap<String, i64>,
    attractors: BTreeMap<String, LatticeAttractor>,
}

fn extract_signal(payload: &serde_json::Value, delta_ms: f64) -> f64 {
    for key in [
        "value",
        "amount",
        "delta",
        "confidence",
        "duration_ms",
        "latency_ms",
    ] {
        if let Some(v) = payload.get(key).and_then(|x| x.as_f64()) {
            if v.is_finite() {
                return v;
            }
        }
    }
    delta_ms
}

impl StreamingForecastStage {
    pub fn new(config: ForecastConfig) -> Self {
        Self {
            config,
            windows: BTreeMap::new(),
            last_ts: BTreeMap::new(),
            attractors: BTreeMap::new(),
        }
    }

    /// Observe one event and emit a strictly advisory forecast report.
    pub fn observe(
        &mut self,
        action_path: &str,
        bridge_ts_ms: i64,
        payload: &serde_json::Value,
    ) -> ForecastAdvisory {
        if !self.config.enabled {
            return ForecastAdvisory {
                enabled: false,
                action_path: action_path.to_string(),
                anomalous: false,
                z_score: 0.0,
                sample_count: 0,
                baseline_mean: 0.0,
                baseline_std: 0.0,
                observed_value: 0.0,
                predicted_next: 0.0,
                action: String::from("none"),
                reason: String::from("forecast stage disabled"),
            };
        }

        let delta_ms = self
            .last_ts
            .get(action_path)
            .map(|&prev| bridge_ts_ms.saturating_sub(prev).max(0) as f64)
            .unwrap_or(0.0);
        self.last_ts.insert(action_path.to_string(), bridge_ts_ms);

        let observed = extract_signal(payload, delta_ms);
        if !self.windows.contains_key(action_path)
            && self.windows.len() >= self.config.max_tracked_actions.max(1)
        {
            if let Some(first_key) = self.windows.keys().next().cloned() {
                self.windows.remove(&first_key);
                self.last_ts.remove(&first_key);
            }
        }
        let series = self.windows.entry(action_path.to_string()).or_default();

        let mut mean = observed;
        let mut std = 0.0;
        let mut z_score = 0.0;
        let mut anomalous = false;

        if series.len() >= 3 {
            let n = series.len() as f64;
            mean = series.iter().sum::<f64>() / n;
            let var = series.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
            std = var.sqrt();
            if std > 1e-9 {
                z_score = (observed - mean).abs() / std;
                anomalous = z_score > self.config.anomaly_threshold;
            } else if (observed - mean).abs() > 1e-9 {
                z_score = 9999.0;
                anomalous = true;
            }
        }

        series.push_back(observed);
        let cap = self.config.context_window.max(4);
        while series.len() > cap {
            series.pop_front();
        }
        let updated_n = series.len() as f64;
        let updated_mean = series.iter().sum::<f64>() / updated_n;
        let updated_var = series
            .iter()
            .map(|x| (x - updated_mean).powi(2))
            .sum::<f64>()
            / updated_n;
        let updated_std = updated_var.sqrt();

        self.attractors.insert(
            action_path.to_string(),
            LatticeAttractor {
                action_path: action_path.to_string(),
                mean: updated_mean,
                std: updated_std,
                samples: series.len(),
                updated_at_ms: bridge_ts_ms,
            },
        );

        ForecastAdvisory {
            enabled: true,
            action_path: action_path.to_string(),
            anomalous,
            z_score,
            sample_count: series.len(),
            baseline_mean: mean,
            baseline_std: std,
            observed_value: observed,
            predicted_next: updated_mean,
            action: if anomalous {
                self.config.anomaly_action.clone()
            } else {
                String::from("none")
            },
            reason: if anomalous {
                format!(
                    "advisory anomaly on '{action_path}': observed {observed:.2} deviates from baseline {mean:.2} (z={z_score:.2})"
                )
            } else {
                String::from("within forecast baseline")
            },
        }
    }

    pub fn query(&self, action_path: &str) -> Option<&LatticeAttractor> {
        self.attractors.get(action_path)
    }
}
