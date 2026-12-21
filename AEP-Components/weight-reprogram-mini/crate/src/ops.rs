//! Three classical pure-Rust CPU weight-edit operators and policy-driven norm guards.
//!
//! Supported operators:
//! 1. `SubtractDirection` - rank-1 projection ablation `W' = W - alpha * (W d) d^T`
//!    or explicit rank-1 outer product `W' = W - alpha * (u v^T)`.
//! 2. `ScaleSlice` - bounded row-slice gain `W'[row, :] = beta * W[row, :]`.
//! 3. `SparsePatch` - bounded coordinate diff `(flat_index, delta_f32)`.
//!
//! Every numeric ceiling is read dynamically from `WeightMiniPolicy::bounds`.

use crate::journal::{JournalError, RollbackJournal};
use crate::policy::WeightMiniPolicy;
use crate::precision::{decode_scalar, is_finite_normal_or_zero};
use crate::safetensors::{SafetensorsArchive, SafetensorsError, TensorRecord};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

/// Tolerance for unit-vector length verification on `SubtractDirection`.
const UNIT_NORM_TOL: f64 = 1e-3;

#[derive(Debug, Error)]
pub enum OpsError {
    #[error("safetensors error: {0}")]
    Safetensors(#[from] SafetensorsError),
    #[error("journal error: {0}")]
    Journal(#[from] JournalError),
    #[error("DENY on miss: tensor `{0}` is frozen or outside GAP policy allowlist")]
    TensorNotAllowed(String),
    #[error("DENY on miss: operator parameter `{param}` out of GAP policy bounds: {reason}")]
    ParamOutOfBounds { param: String, reason: String },
    #[error("DENY on miss: non-finite value produced or supplied for tensor `{0}`")]
    NonFiniteValue(String),
    #[error("DENY on miss: invalid tensor shape for operator on `{tensor}`: {reason}")]
    InvalidShape { tensor: String, reason: String },
    #[error("DENY on miss: duplicate sparse patch index {0}")]
    DuplicateSparseIndex(usize),
    #[error("DENY on miss: weight_mini:norm_bounds violated ({metric}: observed {observed}, limit {limit})")]
    NormBoundExceeded {
        metric: String,
        observed: String,
        limit: String,
    },
}

/// Classical pure-CPU weight modification operation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WeightEditOp {
    /// Rank-1 directional projection removal `W' = W - alpha * (W d) d^T` on a 2D weight matrix.
    SubtractDirection {
        tensor_name: String,
        direction: Vec<f32>,
        alpha: f64,
    },
    /// Explicit rank-1 outer product subtraction `W' = W - alpha * (u v^T)` on a 2D weight matrix.
    SubtractOuterProduct {
        tensor_name: String,
        u: Vec<f32>,
        v: Vec<f32>,
        alpha: f64,
    },
    /// Bounded scalar scaling across rows `[row_start, row_end)` of a 2D weight matrix (or element slice of 1D).
    ScaleSlice {
        tensor_name: String,
        row_start: usize,
        row_end: usize,
        beta: f64,
    },
    /// Explicit bounded sparse elementwise additive diff `(flat_index, delta_f32)`.
    SparsePatch {
        tensor_name: String,
        deltas: Vec<(usize, f32)>,
    },
}

impl WeightEditOp {
    /// Target tensor name affected by this operation.
    pub fn tensor_name(&self) -> &str {
        match self {
            Self::SubtractDirection { tensor_name, .. }
            | Self::SubtractOuterProduct { tensor_name, .. }
            | Self::ScaleSlice { tensor_name, .. }
            | Self::SparsePatch { tensor_name, .. } => tensor_name,
        }
    }

    /// Operator label recorded in receipts and logs.
    pub fn op_name(&self) -> &'static str {
        match self {
            Self::SubtractDirection { .. } => "subtract_direction",
            Self::SubtractOuterProduct { .. } => "subtract_outer_product",
            Self::ScaleSlice { .. } => "scale_slice",
            Self::SparsePatch { .. } => "sparse_patch",
        }
    }

    /// Effective rank of the edit checked against `policy.bounds.max_edit_rank`.
    pub fn effective_rank(&self) -> usize {
        match self {
            Self::SubtractDirection { .. } | Self::SubtractOuterProduct { .. } => 1,
            Self::ScaleSlice {
                row_start, row_end, ..
            } => row_end.saturating_sub(*row_start).min(1),
            Self::SparsePatch { deltas, .. } => {
                if deltas.is_empty() {
                    0
                } else {
                    1
                }
            }
        }
    }
}

/// Quantitative metrics verified by `weight_mini:norm_bounds` after applying an edit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NormGuardReport {
    pub tensor_name: String,
    pub op_name: String,
    pub modified_elements: usize,
    pub total_model_parameters: usize,
    pub modified_ratio: f64,
    pub base_frobenius_norm: f64,
    pub delta_frobenius_norm: f64,
    pub relative_frobenius: f64,
    pub max_abs_element_delta: f64,
    pub effective_rank: usize,
}

/// Apply `op` to a clone of `base` and enforce all policy-configured `weight_mini:norm_bounds`.
///
/// Base archive is never mutated. On any violation, returns `Err` with zero candidate emitted.
pub fn apply_edit_with_bounds(
    policy: &WeightMiniPolicy,
    base: &SafetensorsArchive,
    op: &WeightEditOp,
) -> Result<(SafetensorsArchive, NormGuardReport), OpsError> {
    let tensor_name = op.tensor_name();
    if !policy.is_tensor_allowed(tensor_name) {
        return Err(OpsError::TensorNotAllowed(tensor_name.to_owned()));
    }

    let rank = op.effective_rank();
    if rank > policy.bounds.max_edit_rank {
        return Err(OpsError::NormBoundExceeded {
            metric: "max_edit_rank".into(),
            observed: rank.to_string(),
            limit: policy.bounds.max_edit_rank.to_string(),
        });
    }

    let mut candidate = base.clone();
    let base_tensor = base.tensor(tensor_name)?;
    let base_vals = decode_checked(base_tensor)?;
    let cand_tensor = candidate.tensor_mut(tensor_name)?;

    match op {
        WeightEditOp::SubtractDirection {
            direction, alpha, ..
        } => {
            check_alpha(policy, *alpha)?;
            let (rows, cols) = require_2d(base_tensor)?;
            if direction.len() != cols {
                return Err(OpsError::InvalidShape {
                    tensor: tensor_name.to_owned(),
                    reason: format!("direction len {} mismatches cols {cols}", direction.len()),
                });
            }
            let dir_norm = check_unit_vector(direction, tensor_name)?;
            if (dir_norm - 1.0).abs() > UNIT_NORM_TOL {
                return Err(OpsError::ParamOutOfBounds {
                    param: "direction".into(),
                    reason: format!("direction must be unit-normalized (norm={dir_norm:.6})"),
                });
            }

            // Compute W' = W - alpha * (W d) d^T in f64 precision before native dtype quantization.
            for r in 0..rows {
                let row_offset = r * cols;
                let mut dot = 0.0_f64;
                for (c, &d_val) in direction.iter().enumerate().take(cols) {
                    let d_c = f64::from(d_val);
                    if d_c != 0.0 {
                        dot += f64::from(base_vals[row_offset + c]) * d_c;
                    }
                }
                if dot == 0.0 {
                    continue;
                }
                for (c, &d_val) in direction.iter().enumerate().take(cols) {
                    let d_c = f64::from(d_val);
                    if d_c == 0.0 {
                        continue;
                    }
                    let idx = row_offset + c;
                    let updated = (f64::from(base_vals[idx]) - alpha * dot * d_c) as f32;
                    if !is_finite_normal_or_zero(updated) {
                        return Err(OpsError::NonFiniteValue(tensor_name.to_owned()));
                    }
                    cand_tensor.set_f32(idx, updated)?;
                }
            }
        }
        WeightEditOp::SubtractOuterProduct { u, v, alpha, .. } => {
            check_alpha(policy, *alpha)?;
            let (rows, cols) = require_2d(base_tensor)?;
            if u.len() != rows || v.len() != cols {
                return Err(OpsError::InvalidShape {
                    tensor: tensor_name.to_owned(),
                    reason: format!(
                        "outer product ({}, {}) mismatches tensor shape ({rows}, {cols})",
                        u.len(),
                        v.len()
                    ),
                });
            }
            for &x in u.iter().chain(v.iter()) {
                if !is_finite_normal_or_zero(x) {
                    return Err(OpsError::NonFiniteValue(tensor_name.to_owned()));
                }
            }
            for (r, &u_val) in u.iter().enumerate().take(rows) {
                let row_offset = r * cols;
                let u_f = f64::from(u_val);
                for (c, &v_val) in v.iter().enumerate().take(cols) {
                    let idx = row_offset + c;
                    let updated =
                        (f64::from(base_vals[idx]) - alpha * u_f * f64::from(v_val)) as f32;
                    if !is_finite_normal_or_zero(updated) {
                        return Err(OpsError::NonFiniteValue(tensor_name.to_owned()));
                    }
                    cand_tensor.set_f32(idx, updated)?;
                }
            }
        }
        WeightEditOp::ScaleSlice {
            row_start,
            row_end,
            beta,
            ..
        } => {
            check_beta(policy, *beta)?;
            if row_start >= row_end {
                return Err(OpsError::ParamOutOfBounds {
                    param: "row_slice".into(),
                    reason: format!("empty or inverted range [{row_start}, {row_end})"),
                });
            }
            let (start_idx, end_idx) = match base_tensor.shape.as_slice() {
                [rows, cols] => {
                    if *row_end > *rows {
                        return Err(OpsError::ParamOutOfBounds {
                            param: "row_end".into(),
                            reason: format!("row_end {row_end} exceeds rows {rows}"),
                        });
                    }
                    (row_start * cols, row_end * cols)
                }
                [len] => {
                    if *row_end > *len {
                        return Err(OpsError::ParamOutOfBounds {
                            param: "row_end".into(),
                            reason: format!("end {row_end} exceeds length {len}"),
                        });
                    }
                    (*row_start, *row_end)
                }
                _ => {
                    return Err(OpsError::InvalidShape {
                        tensor: tensor_name.to_owned(),
                        reason: format!("unsupported tensor rank {:?}", base_tensor.shape),
                    });
                }
            };
            for (idx, &orig) in base_vals.iter().enumerate().take(end_idx).skip(start_idx) {
                let updated = (f64::from(orig) * beta) as f32;
                if !is_finite_normal_or_zero(updated) {
                    return Err(OpsError::NonFiniteValue(tensor_name.to_owned()));
                }
                cand_tensor.set_f32(idx, updated)?;
            }
        }
        WeightEditOp::SparsePatch { deltas, .. } => {
            if deltas.len() > policy.bounds.max_modified_elements {
                return Err(OpsError::NormBoundExceeded {
                    metric: "max_modified_elements".into(),
                    observed: deltas.len().to_string(),
                    limit: policy.bounds.max_modified_elements.to_string(),
                });
            }
            let mut seen = BTreeSet::new();
            for &(idx, delta) in deltas {
                if !seen.insert(idx) {
                    return Err(OpsError::DuplicateSparseIndex(idx));
                }
                if !is_finite_normal_or_zero(delta) {
                    return Err(OpsError::NonFiniteValue(tensor_name.to_owned()));
                }
                let orig =
                    *base_vals
                        .get(idx)
                        .ok_or_else(|| SafetensorsError::IndexOutOfBounds {
                            name: tensor_name.to_owned(),
                            index: idx,
                            len: base_vals.len(),
                        })?;
                let updated = (f64::from(orig) + f64::from(delta)) as f32;
                if !is_finite_normal_or_zero(updated) {
                    return Err(OpsError::NonFiniteValue(tensor_name.to_owned()));
                }
                cand_tensor.set_f32(idx, updated)?;
            }
        }
    }

    let cand_vals = decode_checked(cand_tensor)?;
    let report = verify_norm_bounds(
        policy,
        tensor_name,
        op.op_name(),
        rank,
        base.total_parameters(),
        &base_vals,
        &cand_vals,
    )?;

    Ok((candidate, report))
}

/// Apply `op`, enforce `weight_mini:norm_bounds` and build the verified `RollbackJournal` in one step.
pub fn apply_edit_with_bounds_and_journal(
    policy: &WeightMiniPolicy,
    base: &SafetensorsArchive,
    op: &WeightEditOp,
) -> Result<(SafetensorsArchive, NormGuardReport, RollbackJournal), OpsError> {
    let (candidate, report) = apply_edit_with_bounds(policy, base, op)?;
    let journal = RollbackJournal::diff(
        base,
        &candidate,
        policy.journal.dense_snapshot_ratio_threshold,
    )?;
    Ok((candidate, report, journal))
}

/// Evaluate `weight_mini:norm_bounds` against user-configured `WeightMiniPolicy::bounds`.
pub fn verify_norm_bounds(
    policy: &WeightMiniPolicy,
    tensor_name: &str,
    op_name: &str,
    effective_rank: usize,
    total_model_parameters: usize,
    base_vals: &[f32],
    cand_vals: &[f32],
) -> Result<NormGuardReport, OpsError> {
    if base_vals.len() != cand_vals.len() {
        return Err(OpsError::InvalidShape {
            tensor: tensor_name.to_owned(),
            reason: "base and candidate lengths mismatch".into(),
        });
    }

    let mut modified_elements = 0usize;
    let mut base_sq = 0.0_f64;
    let mut delta_sq = 0.0_f64;
    let mut max_abs_delta = 0.0_f64;

    for (&b, &c) in base_vals.iter().zip(cand_vals.iter()) {
        if !is_finite_normal_or_zero(c) {
            return Err(OpsError::NonFiniteValue(tensor_name.to_owned()));
        }
        let bf = f64::from(b);
        let cf = f64::from(c);
        base_sq += bf * bf;
        let diff = cf - bf;
        if diff != 0.0 {
            modified_elements += 1;
            delta_sq += diff * diff;
            let abs_d = diff.abs();
            if abs_d > max_abs_delta {
                max_abs_delta = abs_d;
            }
        }
    }

    let base_frobenius = base_sq.sqrt();
    let delta_frobenius = delta_sq.sqrt();
    let denom = if base_frobenius > 1e-12 {
        base_frobenius
    } else {
        1e-12
    };
    let relative_frobenius = delta_frobenius / denom;
    let modified_ratio = if total_model_parameters == 0 {
        0.0
    } else {
        (modified_elements as f64) / (total_model_parameters as f64)
    };

    if modified_elements > policy.bounds.max_modified_elements {
        return Err(OpsError::NormBoundExceeded {
            metric: "max_modified_elements".into(),
            observed: modified_elements.to_string(),
            limit: policy.bounds.max_modified_elements.to_string(),
        });
    }
    if modified_ratio > policy.bounds.max_modified_ratio {
        return Err(OpsError::NormBoundExceeded {
            metric: "max_modified_ratio".into(),
            observed: format!("{modified_ratio:.6}"),
            limit: format!("{:.6}", policy.bounds.max_modified_ratio),
        });
    }
    if max_abs_delta > policy.bounds.max_abs_element_delta {
        return Err(OpsError::NormBoundExceeded {
            metric: "max_abs_element_delta".into(),
            observed: format!("{max_abs_delta:.6}"),
            limit: format!("{:.6}", policy.bounds.max_abs_element_delta),
        });
    }
    if relative_frobenius > policy.bounds.max_relative_frobenius {
        return Err(OpsError::NormBoundExceeded {
            metric: "max_relative_frobenius".into(),
            observed: format!("{relative_frobenius:.6}"),
            limit: format!("{:.6}", policy.bounds.max_relative_frobenius),
        });
    }

    Ok(NormGuardReport {
        tensor_name: tensor_name.to_owned(),
        op_name: op_name.to_owned(),
        modified_elements,
        total_model_parameters,
        modified_ratio,
        base_frobenius_norm: base_frobenius,
        delta_frobenius_norm: delta_frobenius,
        relative_frobenius,
        max_abs_element_delta: max_abs_delta,
        effective_rank,
    })
}

fn check_alpha(policy: &WeightMiniPolicy, alpha: f64) -> Result<(), OpsError> {
    if !alpha.is_finite()
        || alpha < policy.bounds.subtract_direction_alpha_min
        || alpha > policy.bounds.subtract_direction_alpha_max
    {
        return Err(OpsError::ParamOutOfBounds {
            param: "alpha".into(),
            reason: format!(
                "{alpha} outside [{}, {}]",
                policy.bounds.subtract_direction_alpha_min,
                policy.bounds.subtract_direction_alpha_max
            ),
        });
    }
    Ok(())
}

fn check_beta(policy: &WeightMiniPolicy, beta: f64) -> Result<(), OpsError> {
    if !beta.is_finite()
        || beta < policy.bounds.scale_slice_beta_min
        || beta > policy.bounds.scale_slice_beta_max
    {
        return Err(OpsError::ParamOutOfBounds {
            param: "beta".into(),
            reason: format!(
                "{beta} outside [{}, {}]",
                policy.bounds.scale_slice_beta_min, policy.bounds.scale_slice_beta_max
            ),
        });
    }
    Ok(())
}

fn require_2d(tensor: &TensorRecord) -> Result<(usize, usize), OpsError> {
    match tensor.shape.as_slice() {
        [rows, cols] if *rows > 0 && *cols > 0 => Ok((*rows, *cols)),
        _ => Err(OpsError::InvalidShape {
            tensor: tensor.name.clone(),
            reason: format!(
                "expected non-empty 2D tensor, found shape {:?}",
                tensor.shape
            ),
        }),
    }
}

fn check_unit_vector(vec: &[f32], tensor_name: &str) -> Result<f64, OpsError> {
    let mut sq = 0.0_f64;
    for &x in vec {
        if !is_finite_normal_or_zero(x) {
            return Err(OpsError::NonFiniteValue(tensor_name.to_owned()));
        }
        let xf = f64::from(x);
        sq += xf * xf;
    }
    Ok(sq.sqrt())
}

fn decode_checked(tensor: &TensorRecord) -> Result<Vec<f32>, OpsError> {
    let w = tensor.dtype.byte_width();
    let count = tensor.data.len() / w;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let start = i * w;
        let v = decode_scalar(tensor.dtype, &tensor.data[start..start + w])
            .ok_or_else(|| OpsError::NonFiniteValue(tensor.name.clone()))?;
        if !v.is_finite() {
            return Err(OpsError::NonFiniteValue(tensor.name.clone()));
        }
        out.push(v);
    }
    Ok(out)
}
