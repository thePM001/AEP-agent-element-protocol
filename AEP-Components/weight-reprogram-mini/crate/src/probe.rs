//! Untrusted activation-probe validator and mean-difference direction extractor.
//!
//! External local inference runners produce JSON activation summaries (mean activations
//! on failure prompts versus healthy baseline prompts). This module validates finiteness,
//! layer scope and base checkpoint SHA-256 parity on the host before normalizing the
//! unit direction vector and sealing a host-hashed `SealedProbeReceipt`.

use crate::policy::WeightMiniPolicy;
use crate::precision::is_finite_normal_or_zero;
use crate::safetensors::{sha256_hex, SafetensorsArchive, SafetensorsError};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum allowed characters in untrusted `probe_notes`.
pub const MAX_PROBE_NOTES_LEN: usize = 512;

/// Minimum L2 norm required for a non-degenerate activation direction.
pub const MIN_DIRECTION_NORM: f64 = 1e-8;

#[derive(Debug, Error)]
pub enum ProbeError {
    #[error("safetensors error: {0}")]
    Safetensors(#[from] SafetensorsError),
    #[error("invalid untrusted probe JSON: {0}")]
    InvalidJson(String),
    #[error("DENY on miss: tensor `{0}` is frozen or outside GAP policy allowlist")]
    TensorNotAllowed(String),
    #[error("base checkpoint digest mismatch: expected {expected}, probe claimed {claimed}")]
    BaseDigestMismatch { expected: String, claimed: String },
    #[error("invalid activation vector dimensions: {0}")]
    InvalidDimensions(String),
    #[error("non-finite or subnormal activation value at index {index}")]
    NonFiniteActivation { index: usize },
    #[error(
        "degenerate zero-signal activation difference (norm {norm:.3e} < {MIN_DIRECTION_NORM:.3e})"
    )]
    ZeroSignalDirection { norm: f64 },
    #[error("probe sample counts must be >= 1 (failure={failure}, baseline={baseline})")]
    ZeroSamples { failure: u64, baseline: u64 },
    #[error("probe notes exceed {MAX_PROBE_NOTES_LEN} bytes")]
    NotesTooLong,
}

/// Untrusted activation summary submitted from a local inference runner or CAW probe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UntrustedProbeSummary {
    pub base_sha256: String,
    pub tensor_name: String,
    pub failure_mean: Vec<f32>,
    pub baseline_mean: Vec<f32>,
    pub sample_count_failure: u64,
    pub sample_count_baseline: u64,
    #[serde(default)]
    pub probe_notes: Option<String>,
}

/// Host-validated and host-hashed probe receipt required before any edit proposal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SealedProbeReceipt {
    pub probe_id: String,
    pub base_sha256: String,
    pub tensor_name: String,
    pub unit_direction: Vec<f32>,
    pub direction_norm_raw: f64,
    pub direction_sha256: String,
    pub sample_count_failure: u64,
    pub sample_count_baseline: u64,
}

impl SealedProbeReceipt {
    /// Verify that a candidate direction vector matches this sealed probe's `direction_sha256`.
    pub fn matches_direction(&self, direction: &[f32]) -> bool {
        if direction.len() != self.unit_direction.len() {
            return false;
        }
        let mut bytes = Vec::with_capacity(direction.len() * 4);
        for &v in direction {
            if !v.is_finite() {
                return false;
            }
            bytes.extend_from_slice(&v.to_le_bytes());
        }
        sha256_hex(&bytes) == self.direction_sha256
    }
}

/// Parse, validate and seal an untrusted JSON probe summary against `policy` and `archive`.
pub fn validate_and_seal_probe_json(
    policy: &WeightMiniPolicy,
    archive: &SafetensorsArchive,
    raw_json: &str,
) -> Result<SealedProbeReceipt, ProbeError> {
    let summary: UntrustedProbeSummary =
        serde_json::from_str(raw_json).map_err(|e| ProbeError::InvalidJson(e.to_string()))?;
    validate_and_seal_probe(policy, archive, &summary)
}

/// Validate an untrusted probe summary and compute its normalized mean-difference direction.
pub fn validate_and_seal_probe(
    policy: &WeightMiniPolicy,
    archive: &SafetensorsArchive,
    summary: &UntrustedProbeSummary,
) -> Result<SealedProbeReceipt, ProbeError> {
    if !policy.is_tensor_allowed(&summary.tensor_name) {
        return Err(ProbeError::TensorNotAllowed(summary.tensor_name.clone()));
    }
    if summary.sample_count_failure == 0 || summary.sample_count_baseline == 0 {
        return Err(ProbeError::ZeroSamples {
            failure: summary.sample_count_failure,
            baseline: summary.sample_count_baseline,
        });
    }
    if let Some(notes) = &summary.probe_notes {
        if notes.len() > MAX_PROBE_NOTES_LEN {
            return Err(ProbeError::NotesTooLong);
        }
    }

    let expected_base = archive.sha256_hex()?;
    if summary.base_sha256 != expected_base {
        return Err(ProbeError::BaseDigestMismatch {
            expected: expected_base,
            claimed: summary.base_sha256.clone(),
        });
    }

    let tensor = archive.tensor(&summary.tensor_name)?;
    let expected_dim = match tensor.shape.as_slice() {
        [_, cols] => *cols,
        [len] => *len,
        _ => {
            return Err(ProbeError::InvalidDimensions(format!(
                "tensor `{}` must be 1D or 2D, found shape {:?}",
                tensor.name, tensor.shape
            )));
        }
    };

    if summary.failure_mean.is_empty()
        || summary.failure_mean.len() != summary.baseline_mean.len()
        || summary.failure_mean.len() != expected_dim
    {
        return Err(ProbeError::InvalidDimensions(format!(
            "failure len {}, baseline len {}, expected tensor dim {}",
            summary.failure_mean.len(),
            summary.baseline_mean.len(),
            expected_dim
        )));
    }

    let mut diff = Vec::with_capacity(expected_dim);
    let mut sq_sum = 0.0_f64;
    for (idx, (&f_val, &b_val)) in summary
        .failure_mean
        .iter()
        .zip(summary.baseline_mean.iter())
        .enumerate()
    {
        if !is_finite_normal_or_zero(f_val) || !is_finite_normal_or_zero(b_val) {
            return Err(ProbeError::NonFiniteActivation { index: idx });
        }
        let d = f64::from(f_val) - f64::from(b_val);
        if !d.is_finite() {
            return Err(ProbeError::NonFiniteActivation { index: idx });
        }
        sq_sum += d * d;
        diff.push(d);
    }

    let raw_norm = sq_sum.sqrt();
    if !raw_norm.is_finite() || raw_norm < MIN_DIRECTION_NORM {
        return Err(ProbeError::ZeroSignalDirection { norm: raw_norm });
    }

    let mut unit_direction = Vec::with_capacity(expected_dim);
    let mut dir_bytes = Vec::with_capacity(expected_dim * 4);
    for d in diff {
        let u = (d / raw_norm) as f32;
        if !u.is_finite() {
            return Err(ProbeError::ZeroSignalDirection { norm: raw_norm });
        }
        unit_direction.push(u);
        dir_bytes.extend_from_slice(&u.to_le_bytes());
    }

    let direction_sha256 = sha256_hex(&dir_bytes);
    let mut id_preimage = Vec::with_capacity(expected_base.len() + summary.tensor_name.len() + 80);
    id_preimage.extend_from_slice(expected_base.as_bytes());
    id_preimage.push(b'|');
    id_preimage.extend_from_slice(summary.tensor_name.as_bytes());
    id_preimage.push(b'|');
    id_preimage.extend_from_slice(direction_sha256.as_bytes());
    let probe_id = sha256_hex(&id_preimage);

    Ok(SealedProbeReceipt {
        probe_id,
        base_sha256: expected_base,
        tensor_name: summary.tensor_name.clone(),
        unit_direction,
        direction_norm_raw: raw_norm,
        direction_sha256,
        sample_count_failure: summary.sample_count_failure,
        sample_count_baseline: summary.sample_count_baseline,
    })
}
