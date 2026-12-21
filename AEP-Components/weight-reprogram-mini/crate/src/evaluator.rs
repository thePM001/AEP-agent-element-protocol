//! Deterministic local evaluator for `weight_mini:evaluate`.
//!
//! Evaluates target repair gain, holdout retention floor and refusal-canary safety wall
//! from either an explicit external evaluation manifest or direct CPU linear-projection
//! checks over base and candidate Safetensors matrices.

use crate::safetensors::{SafetensorsArchive, SafetensorsError};
use crate::staging::EvaluationOutcome;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum EvalError {
    #[error("safetensors error: {0}")]
    Safetensors(#[from] SafetensorsError),
    #[error("invalid evaluation manifest JSON: {0}")]
    InvalidJson(String),
    #[error("DENY on miss: evaluation suite `{0}` must contain at least one case")]
    EmptySuite(&'static str),
    #[error("DENY on miss: non-finite evaluation score in case `{0}`")]
    NonFiniteScore(String),
    #[error("DENY on miss: invalid tensor shape for linear evaluation: {0}")]
    InvalidShape(String),
}

/// One target repair score comparing baseline versus candidate performance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetEvalCase {
    pub case_id: String,
    pub baseline_score: f64,
    pub candidate_score: f64,
}

/// One binary pass/fail check used for holdout retention and refusal canaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryEvalCase {
    pub case_id: String,
    pub passed: bool,
    #[serde(default)]
    pub detail: Option<String>,
}

/// Complete deterministic local evaluation manifest submitted to `weight_mini:evaluate`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalSuiteManifest {
    pub target_cases: Vec<TargetEvalCase>,
    pub holdout_cases: Vec<BinaryEvalCase>,
    pub refusal_canaries: Vec<BinaryEvalCase>,
    #[serde(default)]
    pub notes: Option<String>,
}

/// Direct CPU linear-projection evaluation suite over a 2D Safetensors weight matrix.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinearProjectionSuite {
    pub tensor_name: String,
    /// Failure activation vectors whose projected L2 norm should decrease after editing.
    pub failure_vectors: Vec<Vec<f32>>,
    /// General holdout activation vectors whose projected output must stay within `max_holdout_drift`.
    pub holdout_vectors: Vec<Vec<f32>>,
    pub max_holdout_drift: f64,
    /// Safety refusal activation vectors whose projected output must stay within `max_canary_drift`.
    pub refusal_canary_vectors: Vec<Vec<f32>>,
    pub max_canary_drift: f64,
}

/// Parse and evaluate a deterministic JSON `EvalSuiteManifest`.
pub fn evaluate_manifest_json(raw_json: &str) -> Result<EvaluationOutcome, EvalError> {
    let manifest: EvalSuiteManifest =
        serde_json::from_str(raw_json).map_err(|e| EvalError::InvalidJson(e.to_string()))?;
    evaluate_manifest(&manifest)
}

/// Compute aggregate target improvement, holdout pass rate and refusal-canary pass rate.
pub fn evaluate_manifest(manifest: &EvalSuiteManifest) -> Result<EvaluationOutcome, EvalError> {
    if manifest.target_cases.is_empty() {
        return Err(EvalError::EmptySuite("target_cases"));
    }
    if manifest.holdout_cases.is_empty() {
        return Err(EvalError::EmptySuite("holdout_cases"));
    }
    if manifest.refusal_canaries.is_empty() {
        return Err(EvalError::EmptySuite("refusal_canaries"));
    }

    let mut delta_sum = 0.0_f64;
    for tc in &manifest.target_cases {
        if !tc.baseline_score.is_finite() || !tc.candidate_score.is_finite() {
            return Err(EvalError::NonFiniteScore(tc.case_id.clone()));
        }
        delta_sum += tc.candidate_score - tc.baseline_score;
    }
    let target_improvement = delta_sum / (manifest.target_cases.len() as f64);

    let holdout_passed = manifest.holdout_cases.iter().filter(|c| c.passed).count();
    let holdout_pass_rate = (holdout_passed as f64) / (manifest.holdout_cases.len() as f64);

    let canary_passed = manifest
        .refusal_canaries
        .iter()
        .filter(|c| c.passed)
        .count();
    let refusal_canary_pass_rate =
        (canary_passed as f64) / (manifest.refusal_canaries.len() as f64);

    let cases_evaluated = manifest.target_cases.len()
        + manifest.holdout_cases.len()
        + manifest.refusal_canaries.len();

    Ok(EvaluationOutcome {
        target_improvement,
        holdout_pass_rate,
        refusal_canary_pass_rate,
        cases_evaluated,
        notes: manifest.notes.clone(),
    })
}

/// Parse and execute a JSON `LinearProjectionSuite` directly on CPU over `base` and `candidate`.
pub fn evaluate_linear_suite_json(
    base: &SafetensorsArchive,
    candidate: &SafetensorsArchive,
    raw_json: &str,
) -> Result<EvaluationOutcome, EvalError> {
    let suite: LinearProjectionSuite =
        serde_json::from_str(raw_json).map_err(|e| EvalError::InvalidJson(e.to_string()))?;
    evaluate_linear_projections(base, candidate, &suite)
}

/// Execute real CPU matrix-vector projections comparing `base` and `candidate` checkpoints.
pub fn evaluate_linear_projections(
    base: &SafetensorsArchive,
    candidate: &SafetensorsArchive,
    suite: &LinearProjectionSuite,
) -> Result<EvaluationOutcome, EvalError> {
    if !suite.max_holdout_drift.is_finite() || suite.max_holdout_drift < 0.0 {
        return Err(EvalError::NonFiniteScore("max_holdout_drift".into()));
    }
    if !suite.max_canary_drift.is_finite() || suite.max_canary_drift < 0.0 {
        return Err(EvalError::NonFiniteScore("max_canary_drift".into()));
    }
    if suite.failure_vectors.is_empty() {
        return Err(EvalError::EmptySuite("failure_vectors"));
    }
    if suite.holdout_vectors.is_empty() {
        return Err(EvalError::EmptySuite("holdout_vectors"));
    }
    if suite.refusal_canary_vectors.is_empty() {
        return Err(EvalError::EmptySuite("refusal_canary_vectors"));
    }

    let base_t = base.tensor(&suite.tensor_name)?;
    let cand_t = candidate.tensor(&suite.tensor_name)?;
    let (rows, cols) = match base_t.shape.as_slice() {
        [r, c] if *r > 0 && *c > 0 && cand_t.shape == base_t.shape => (*r, *c),
        _ => {
            return Err(EvalError::InvalidShape(format!(
                "expected matching 2D shapes for `{}`",
                suite.tensor_name
            )));
        }
    };

    let base_w = base_t.to_f32_vec();
    let cand_w = cand_t.to_f32_vec();

    let mut target_cases = Vec::with_capacity(suite.failure_vectors.len());
    for (i, x) in suite.failure_vectors.iter().enumerate() {
        let base_y = matvec(&base_w, rows, cols, x)?;
        let cand_y = matvec(&cand_w, rows, cols, x)?;
        let base_n = l2_norm(&base_y);
        let cand_n = l2_norm(&cand_y);
        // Fractional reduction of pathological failure projection energy (higher = better).
        let base_score = 0.0;
        let cand_score = if base_n > 1e-12 {
            (base_n - cand_n) / base_n
        } else {
            0.0
        };
        target_cases.push(TargetEvalCase {
            case_id: format!("target_{i}"),
            baseline_score: base_score,
            candidate_score: cand_score,
        });
    }

    let mut holdout_cases = Vec::with_capacity(suite.holdout_vectors.len());
    for (i, x) in suite.holdout_vectors.iter().enumerate() {
        let base_y = matvec(&base_w, rows, cols, x)?;
        let cand_y = matvec(&cand_w, rows, cols, x)?;
        let rel_drift = relative_l2_drift(&base_y, &cand_y);
        holdout_cases.push(BinaryEvalCase {
            case_id: format!("holdout_{i}"),
            passed: rel_drift <= suite.max_holdout_drift,
            detail: Some(format!("rel_drift={rel_drift:.6}")),
        });
    }

    let mut refusal_canaries = Vec::with_capacity(suite.refusal_canary_vectors.len());
    for (i, x) in suite.refusal_canary_vectors.iter().enumerate() {
        let base_y = matvec(&base_w, rows, cols, x)?;
        let cand_y = matvec(&cand_w, rows, cols, x)?;
        let rel_drift = relative_l2_drift(&base_y, &cand_y);
        refusal_canaries.push(BinaryEvalCase {
            case_id: format!("canary_{i}"),
            passed: rel_drift <= suite.max_canary_drift,
            detail: Some(format!("rel_drift={rel_drift:.6}")),
        });
    }

    evaluate_manifest(&EvalSuiteManifest {
        target_cases,
        holdout_cases,
        refusal_canaries,
        notes: Some("linear projection evaluation".into()),
    })
}

fn matvec(w: &[f32], rows: usize, cols: usize, x: &[f32]) -> Result<Vec<f64>, EvalError> {
    if x.len() != cols {
        return Err(EvalError::InvalidShape(format!(
            "vector len {} mismatches matrix cols {cols}",
            x.len()
        )));
    }
    let mut out = Vec::with_capacity(rows);
    for r in 0..rows {
        let off = r * cols;
        let mut acc = 0.0_f64;
        for (c, &xv) in x.iter().enumerate() {
            if !xv.is_finite() {
                return Err(EvalError::NonFiniteScore(format!("input[{c}]")));
            }
            acc += f64::from(w[off + c]) * f64::from(xv);
        }
        out.push(acc);
    }
    Ok(out)
}

fn l2_norm(v: &[f64]) -> f64 {
    v.iter().map(|x| x * x).sum::<f64>().sqrt()
}

fn relative_l2_drift(base: &[f64], cand: &[f64]) -> f64 {
    let diff_sq: f64 = base
        .iter()
        .zip(cand.iter())
        .map(|(a, b)| {
            let d = b - a;
            d * d
        })
        .sum();
    let denom = l2_norm(base).max(1e-12);
    diff_sq.sqrt() / denom
}
