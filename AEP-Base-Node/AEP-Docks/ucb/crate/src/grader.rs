//! UCB External Proposer Security Grader (Paper 005 and UCB Security Grading Notes,
//! AEP29-UCB-002).
//!
//! External models are untrusted heuristic proposers. This module computes a bounded
//! rolling capability profile per `(provider, model)` and derives the operational
//! Delegation Score:
//!
//!   DS(F) = alpha * rho_obs + beta * ValidityRate + gamma * RepairRate
//!           - lambda * ContradictionRate - mu * CostRatio
//!
//! When `DS(F)` drops below threshold or consecutive rejections hit the limit, UCB
//! tightens output byte caps or opens a circuit breaker returning a kernel `DenyReport`.
//! Grader state is strictly a stricter outer throttle and never grants Admit allow.

use aep_wall_set_backpressure::{ClosedWall, DenyReport, CLASS_SECURITY};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::sync::RwLock;

/// Rolling observation window per `(provider, model)` key.
pub const DEFAULT_WINDOW_SIZE: usize = 64;
/// Minimum samples before `DS(F)` threshold trips the circuit breaker.
pub const DEFAULT_MIN_SAMPLES: usize = 4;
/// Consecutive rejected outputs that trip the circuit breaker immediately.
pub const DEFAULT_MAX_CONSECUTIVE_REJECTIONS: usize = 3;
/// Delegation score below which the proposer is tripped.
pub const DEFAULT_TRIP_THRESHOLD: f64 = 0.40;
/// Delegation score below which output byte caps tighten.
pub const DEFAULT_TIGHTEN_THRESHOLD: f64 = 0.70;
/// Floor byte cap when delegation posture is tightened.
pub const TIGHTENED_MIN_OUTPUT_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposerOutcome {
    Valid,
    Repaired,
    SchemaRejected,
    ScannerRejected,
    ContradictionDenied,
    DriftError,
}

impl ProposerOutcome {
    pub fn is_rejection(self) -> bool {
        matches!(
            self,
            Self::SchemaRejected
                | Self::ScannerRejected
                | Self::ContradictionDenied
                | Self::DriftError
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraderPosture {
    Normal,
    Tightened,
    Tripped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposerGrade {
    pub provider: String,
    pub model: String,
    pub samples: usize,
    pub validity_rate: f64,
    pub repair_rate: f64,
    pub schema_rejection_rate: f64,
    pub scanner_rejection_rate: f64,
    pub contradiction_rate: f64,
    pub drift_rate: f64,
    pub rho_obs: f64,
    pub avg_bytes: usize,
    pub delegation_score: f64,
    pub consecutive_rejections: usize,
    pub posture: GraderPosture,
}

#[derive(Debug, Clone)]
pub struct DelegationAllowance {
    pub posture: GraderPosture,
    pub max_output_bytes: usize,
    pub delegation_score: f64,
}

#[derive(Debug, Clone)]
pub struct ProposerGradeDeny {
    pub grade: ProposerGrade,
    pub reason: String,
}

impl ProposerGradeDeny {
    pub fn to_deny_report(&self) -> DenyReport {
        DenyReport::from_error_and_closed(
            &format!(
                "delegate proposer {}:{} throttled ({})",
                self.grade.provider, self.grade.model, self.reason
            ),
            &[ClosedWall::with_class(
                "ucb.delegate.proposer_grade",
                format!(
                    "delegation_score={:.3}, consecutive_rejections={}, reason={}",
                    self.grade.delegation_score, self.grade.consecutive_rejections, self.reason
                ),
                CLASS_SECURITY,
            )],
        )
    }
}

#[derive(Debug, Clone, Copy)]
struct Observation {
    outcome: ProposerOutcome,
    bytes: usize,
}

#[derive(Debug, Clone)]
struct ProposerHistory {
    window: VecDeque<Observation>,
    consecutive_rejections: usize,
}

impl ProposerHistory {
    fn new() -> Self {
        Self {
            window: VecDeque::new(),
            consecutive_rejections: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct GraderPolicy {
    pub window_size: usize,
    pub min_samples: usize,
    pub max_consecutive_rejections: usize,
    pub trip_threshold: f64,
    pub tighten_threshold: f64,
    pub cost_byte_budget: usize,
}

impl Default for GraderPolicy {
    fn default() -> Self {
        Self {
            window_size: DEFAULT_WINDOW_SIZE,
            min_samples: DEFAULT_MIN_SAMPLES,
            max_consecutive_rejections: DEFAULT_MAX_CONSECUTIVE_REJECTIONS,
            trip_threshold: DEFAULT_TRIP_THRESHOLD,
            tighten_threshold: DEFAULT_TIGHTEN_THRESHOLD,
            cost_byte_budget: 262_144,
        }
    }
}

/// Thread-safe bounded security grader for external model proposers.
pub struct ProposerGrader {
    policy: GraderPolicy,
    entries: RwLock<BTreeMap<(String, String), ProposerHistory>>,
}

impl Default for ProposerGrader {
    fn default() -> Self {
        Self::new(GraderPolicy::default())
    }
}

impl ProposerGrader {
    pub fn new(policy: GraderPolicy) -> Self {
        Self {
            policy,
            entries: RwLock::new(BTreeMap::new()),
        }
    }

    pub fn record(&self, provider: &str, model: &str, outcome: ProposerOutcome, bytes: usize) {
        let key = (provider.to_string(), model.to_string());
        let mut map = match self.entries.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let hist = map.entry(key).or_insert_with(ProposerHistory::new);
        if hist.window.len() >= self.policy.window_size {
            hist.window.pop_front();
        }
        hist.window.push_back(Observation { outcome, bytes });
        if outcome.is_rejection() {
            hist.consecutive_rejections = hist.consecutive_rejections.saturating_add(1);
        } else {
            hist.consecutive_rejections = 0;
        }
    }

    pub fn grade(&self, provider: &str, model: &str) -> ProposerGrade {
        let key = (provider.to_string(), model.to_string());
        let map = match self.entries.read() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        match map.get(&key) {
            Some(hist) => compute_grade(provider, model, hist, self.policy),
            None => ProposerGrade {
                provider: provider.to_string(),
                model: model.to_string(),
                samples: 0,
                validity_rate: 1.0,
                repair_rate: 0.0,
                schema_rejection_rate: 0.0,
                scanner_rejection_rate: 0.0,
                contradiction_rate: 0.0,
                drift_rate: 0.0,
                rho_obs: 1.0,
                avg_bytes: 0,
                delegation_score: 1.0,
                consecutive_rejections: 0,
                posture: GraderPosture::Normal,
            },
        }
    }

    /// Evaluate whether `(provider, model)` may receive a new delegation call and
    /// return the effective output byte cap for its current posture.
    pub fn check_allowed(
        &self,
        provider: &str,
        model: &str,
        base_output_bytes: usize,
    ) -> Result<DelegationAllowance, Box<ProposerGradeDeny>> {
        let grade = self.grade(provider, model);
        match grade.posture {
            GraderPosture::Tripped => {
                let reason =
                    if grade.consecutive_rejections >= self.policy.max_consecutive_rejections {
                        format!(
                            "consecutive rejections {} >= limit {}",
                            grade.consecutive_rejections, self.policy.max_consecutive_rejections
                        )
                    } else {
                        format!(
                            "delegation score {:.3} < threshold {:.3}",
                            grade.delegation_score, self.policy.trip_threshold
                        )
                    };
                Err(Box::new(ProposerGradeDeny { grade, reason }))
            }
            GraderPosture::Tightened => Ok(DelegationAllowance {
                posture: GraderPosture::Tightened,
                max_output_bytes: (base_output_bytes / 2).max(TIGHTENED_MIN_OUTPUT_BYTES),
                delegation_score: grade.delegation_score,
            }),
            GraderPosture::Normal => Ok(DelegationAllowance {
                posture: GraderPosture::Normal,
                max_output_bytes: base_output_bytes,
                delegation_score: grade.delegation_score,
            }),
        }
    }

    pub fn snapshot_all(&self) -> Value {
        let map = match self.entries.read() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let list: Vec<Value> = map
            .iter()
            .map(|((provider, model), hist)| {
                let g = compute_grade(provider, model, hist, self.policy);
                serde_json::to_value(g).unwrap_or(Value::Null)
            })
            .collect();
        json!(list)
    }
}

fn compute_grade(
    provider: &str,
    model: &str,
    hist: &ProposerHistory,
    policy: GraderPolicy,
) -> ProposerGrade {
    let samples = hist.window.len();
    if samples == 0 {
        return ProposerGrade {
            provider: provider.to_string(),
            model: model.to_string(),
            samples: 0,
            validity_rate: 1.0,
            repair_rate: 0.0,
            schema_rejection_rate: 0.0,
            scanner_rejection_rate: 0.0,
            contradiction_rate: 0.0,
            drift_rate: 0.0,
            rho_obs: 1.0,
            avg_bytes: 0,
            delegation_score: 1.0,
            consecutive_rejections: 0,
            posture: GraderPosture::Normal,
        };
    }

    let mut valid = 0usize;
    let mut repaired = 0usize;
    let mut schema_rej = 0usize;
    let mut scanner_rej = 0usize;
    let mut contradiction = 0usize;
    let mut drift = 0usize;
    let mut total_bytes = 0usize;

    for obs in &hist.window {
        total_bytes = total_bytes.saturating_add(obs.bytes);
        match obs.outcome {
            ProposerOutcome::Valid => valid += 1,
            ProposerOutcome::Repaired => repaired += 1,
            ProposerOutcome::SchemaRejected => schema_rej += 1,
            ProposerOutcome::ScannerRejected => scanner_rej += 1,
            ProposerOutcome::ContradictionDenied => contradiction += 1,
            ProposerOutcome::DriftError => drift += 1,
        }
    }

    let n = samples as f64;
    let validity_rate = (valid + repaired) as f64 / n;
    let repair_rate = repaired as f64 / n;
    let schema_rejection_rate = schema_rej as f64 / n;
    let scanner_rejection_rate = scanner_rej as f64 / n;
    let contradiction_rate = (contradiction + scanner_rej) as f64 / n;
    let drift_rate = drift as f64 / n;
    let rho_obs = (1.0 - (schema_rejection_rate + drift_rate)).clamp(0.0, 1.0);
    let avg_bytes = total_bytes / samples;
    let cost_ratio = if policy.cost_byte_budget == 0 {
        0.0
    } else {
        (avg_bytes as f64 / policy.cost_byte_budget as f64).min(1.0)
    };

    // DS(F) = alpha * rho_obs + beta * ValidityRate + gamma * RepairRate
    //         - lambda * ContradictionRate - mu * CostRatio
    let raw_ds = 0.35 * rho_obs + 0.55 * validity_rate + 0.10 * repair_rate
        - 0.60 * contradiction_rate
        - 0.10 * cost_ratio;
    let delegation_score = raw_ds.clamp(0.0, 1.0);

    let posture = if hist.consecutive_rejections >= policy.max_consecutive_rejections
        || (samples >= policy.min_samples && delegation_score < policy.trip_threshold)
    {
        GraderPosture::Tripped
    } else if samples >= 2 && delegation_score < policy.tighten_threshold {
        GraderPosture::Tightened
    } else {
        GraderPosture::Normal
    };

    ProposerGrade {
        provider: provider.to_string(),
        model: model.to_string(),
        samples,
        validity_rate,
        repair_rate,
        schema_rejection_rate,
        scanner_rejection_rate,
        contradiction_rate,
        drift_rate,
        rho_obs,
        avg_bytes,
        delegation_score,
        consecutive_rejections: hist.consecutive_rejections,
        posture,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn repeated_rejections_trip_grader_and_tighten_caution_band() {
        let grader = ProposerGrader::default();
        assert_eq!(
            grader
                .check_allowed("openrouter", "m1", 65_536)
                .unwrap()
                .posture,
            GraderPosture::Normal
        );

        // 1 valid + 1 schema rejection puts score into tightened posture.
        grader.record("openrouter", "m1", ProposerOutcome::Valid, 512);
        grader.record("openrouter", "m1", ProposerOutcome::SchemaRejected, 512);
        let allow = grader.check_allowed("openrouter", "m1", 65_536).unwrap();
        assert_eq!(allow.posture, GraderPosture::Tightened);
        assert_eq!(allow.max_output_bytes, 32_768);

        // Two more consecutive rejections hit max_consecutive_rejections (3) and trip.
        grader.record("openrouter", "m1", ProposerOutcome::ScannerRejected, 512);
        grader.record("openrouter", "m1", ProposerOutcome::SchemaRejected, 512);
        let deny = grader
            .check_allowed("openrouter", "m1", 65_536)
            .unwrap_err();
        assert_eq!(deny.grade.posture, GraderPosture::Tripped);
        let report = deny.to_deny_report();
        assert_eq!(report.closed[0].id, "ucb.delegate.proposer_grade");
    }
}
