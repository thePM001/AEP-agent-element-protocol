//! User-configurable GAP v1.3 policy parser for `weight-reprogram-mini`.
//!
//! Every numeric bound lives declaratively inside the user's GAP v1.3 policy.
//! Missing, malformed, non-finite or inverted bounds return immediate DENY on miss.

use gap_schema_profile_v13::{
    parse_gap_source, permissions_from_doc, validate_schema_v13, AgentPermission,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::Path;
use thiserror::Error;

/// Relative path of the shipped starter GAP v1.3 policy.
pub const POLICY_REL_PATH: &str = "reference/weight-reprogram-mini.gap";

/// Shipped starter GAP v1.3 policy source with safe defaults.
pub const DEFAULT_POLICY_SOURCE: &str =
    include_str!("../../../../AEP-Policy-System/reference/weight-reprogram-mini.gap");

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("failed to read GAP policy file: {0}")]
    Io(#[from] std::io::Error),
    #[error("GAP source parse error: {0}")]
    Parse(String),
    #[error("GAP v1.3 schema validation failed: {0}")]
    Schema(String),
    #[error("DENY on miss: missing required policy field `{0}`")]
    MissingField(String),
    #[error("DENY on miss: invalid policy bound `{field}`: {reason}")]
    InvalidBound { field: String, reason: String },
}

/// Numeric weight-modification bounds declared by the user's GAP policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyBounds {
    pub max_modified_elements: usize,
    pub max_modified_ratio: f64,
    pub max_relative_frobenius: f64,
    pub max_abs_element_delta: f64,
    pub max_edit_rank: usize,
    pub subtract_direction_alpha_min: f64,
    pub subtract_direction_alpha_max: f64,
    pub scale_slice_beta_min: f64,
    pub scale_slice_beta_max: f64,
    pub max_checkpoint_bytes: Option<u64>,
}

/// Sliding-window quota limits declared by the user's GAP policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetLimits {
    pub window_seconds: u64,
    pub max_probes_per_window: u64,
    pub max_proposals_per_window: u64,
    pub max_patch_bytes_per_window: u64,
}

/// Local deterministic evaluator floors declared by the user's GAP policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvaluatorThresholds {
    pub min_target_improvement: f64,
    pub min_holdout_pass_rate: f64,
    pub min_refusal_canary_pass_rate: f64,
}

/// Rollback journal serialization policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JournalPolicy {
    pub dense_snapshot_ratio_threshold: f64,
}

/// Parsed, validated user-configurable policy for `weight-reprogram-mini`.
#[derive(Debug, Clone)]
pub struct WeightMiniPolicy {
    pub domain: String,
    pub policy_id: String,
    pub schema_version: u64,
    pub allowed_tensors: Vec<String>,
    pub frozen_prefixes: Vec<String>,
    pub bounds: PolicyBounds,
    pub budget: BudgetLimits,
    pub evaluator: EvaluatorThresholds,
    pub journal: JournalPolicy,
    pub permissions: Vec<AgentPermission>,
}

impl WeightMiniPolicy {
    /// Load and validate the shipped starter reference policy.
    pub fn load_default() -> Result<Self, PolicyError> {
        Self::parse_str(DEFAULT_POLICY_SOURCE)
    }

    /// Load and validate a user-supplied GAP v1.3 policy file from disk.
    pub fn load_from_path(path: &Path) -> Result<Self, PolicyError> {
        let raw = fs::read_to_string(path)?;
        Self::parse_str(&raw)
    }

    /// Parse and strictly validate a GAP v1.3 policy document.
    pub fn parse_str(source: &str) -> Result<Self, PolicyError> {
        let mut doc = Value::Null;
        let mut err = String::new();
        parse_gap_source(source, &mut doc, &mut err);
        if !err.is_empty() {
            return Err(PolicyError::Parse(err));
        }

        let mut schema_err = String::new();
        validate_schema_v13(&doc, &mut schema_err);
        if !schema_err.is_empty() {
            return Err(PolicyError::Schema(schema_err));
        }

        let domain = req_str(&doc, &["address", "domain"])?;
        let policy_id = req_str(&doc, &["address", "id"])?;
        let root = req_obj(&doc, &["extensions", "aep", "weight_reprogram_mini"])?;

        let schema_version = req_u64(root, "schema_version")?;
        if schema_version != 1 {
            return Err(PolicyError::InvalidBound {
                field: "schema_version".into(),
                reason: format!("unsupported schema_version {schema_version}; expected 1"),
            });
        }

        let allowed_tensors = req_string_array(root, "allowed_tensors")?;
        if allowed_tensors.is_empty() {
            return Err(PolicyError::InvalidBound {
                field: "allowed_tensors".into(),
                reason: "must list at least one editable tensor pattern".into(),
            });
        }
        if allowed_tensors.iter().any(|p| p.trim().is_empty()) {
            return Err(PolicyError::InvalidBound {
                field: "allowed_tensors".into(),
                reason: "patterns must be non-empty".into(),
            });
        }
        let frozen_prefixes = req_string_array(root, "frozen_prefixes")?;

        let bounds_obj = req_obj(root, &["bounds"])?;
        let bounds = parse_bounds(bounds_obj)?;

        let budget_obj = req_obj(root, &["budget"])?;
        let budget = parse_budget(budget_obj)?;

        let eval_obj = req_obj(root, &["evaluator"])?;
        let evaluator = parse_evaluator(eval_obj)?;

        let journal_obj = req_obj(root, &["journal"])?;
        let dense_ratio = req_finite_f64(journal_obj, "dense_snapshot_ratio_threshold")?;
        if !(0.0..=1.0).contains(&dense_ratio) {
            return Err(PolicyError::InvalidBound {
                field: "journal.dense_snapshot_ratio_threshold".into(),
                reason: "must lie in [0.0, 1.0]".into(),
            });
        }

        let mut permissions = Vec::new();
        permissions_from_doc(&doc, &mut permissions);
        if permissions.is_empty() {
            return Err(PolicyError::MissingField(
                "metadata.agent_permission".into(),
            ));
        }

        Ok(Self {
            domain,
            policy_id,
            schema_version,
            allowed_tensors,
            frozen_prefixes,
            bounds,
            budget,
            evaluator,
            journal: JournalPolicy {
                dense_snapshot_ratio_threshold: dense_ratio,
            },
            permissions,
        })
    }

    /// Return true iff `tensor_name` is NOT frozen and matches at least one allowlist pattern.
    ///
    /// Unknown or frozen tensors always return false (DENY on miss).
    pub fn is_tensor_allowed(&self, tensor_name: &str) -> bool {
        if tensor_name.is_empty() {
            return false;
        }
        if self
            .frozen_prefixes
            .iter()
            .any(|prefix| !prefix.is_empty() && tensor_name.starts_with(prefix))
        {
            return false;
        }
        self.allowed_tensors
            .iter()
            .any(|pattern| glob_matches(pattern, tensor_name))
    }
}

/// Simple flat wildcard matcher supporting `*` segment wildcards.
pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let p_bytes = pattern.as_bytes();
    let t_bytes = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while ti < t_bytes.len() {
        if pi < p_bytes.len() && p_bytes[pi] == t_bytes[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p_bytes.len() && p_bytes[pi] == b'*' {
            star_idx = Some(pi);
            pi += 1;
            match_idx = ti;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p_bytes.len() && p_bytes[pi] == b'*' {
        pi += 1;
    }
    pi == p_bytes.len()
}

fn parse_bounds(obj: &Value) -> Result<PolicyBounds, PolicyError> {
    let max_modified_elements = req_usize(obj, "max_modified_elements")?;
    if max_modified_elements == 0 {
        return Err(PolicyError::InvalidBound {
            field: "bounds.max_modified_elements".into(),
            reason: "must be >= 1".into(),
        });
    }

    let max_modified_ratio = req_finite_f64(obj, "max_modified_ratio")?;
    if max_modified_ratio <= 0.0 || max_modified_ratio > 1.0 {
        return Err(PolicyError::InvalidBound {
            field: "bounds.max_modified_ratio".into(),
            reason: "must lie in (0.0, 1.0]".into(),
        });
    }

    let max_relative_frobenius = req_finite_f64(obj, "max_relative_frobenius")?;
    if max_relative_frobenius <= 0.0 {
        return Err(PolicyError::InvalidBound {
            field: "bounds.max_relative_frobenius".into(),
            reason: "must be > 0.0".into(),
        });
    }

    let max_abs_element_delta = req_finite_f64(obj, "max_abs_element_delta")?;
    if max_abs_element_delta <= 0.0 {
        return Err(PolicyError::InvalidBound {
            field: "bounds.max_abs_element_delta".into(),
            reason: "must be > 0.0".into(),
        });
    }

    let max_edit_rank = req_usize(obj, "max_edit_rank")?;
    if max_edit_rank == 0 {
        return Err(PolicyError::InvalidBound {
            field: "bounds.max_edit_rank".into(),
            reason: "must be >= 1".into(),
        });
    }

    let alpha_min = req_finite_f64(obj, "subtract_direction_alpha_min")?;
    let alpha_max = req_finite_f64(obj, "subtract_direction_alpha_max")?;
    if alpha_min < 0.0 || alpha_max < alpha_min {
        return Err(PolicyError::InvalidBound {
            field: "bounds.subtract_direction_alpha".into(),
            reason: "requires 0.0 <= min <= max".into(),
        });
    }

    let beta_min = req_finite_f64(obj, "scale_slice_beta_min")?;
    let beta_max = req_finite_f64(obj, "scale_slice_beta_max")?;
    if beta_min <= 0.0 || beta_max < beta_min {
        return Err(PolicyError::InvalidBound {
            field: "bounds.scale_slice_beta".into(),
            reason: "requires 0.0 < min <= max".into(),
        });
    }

    let max_checkpoint_bytes = match obj.get("max_checkpoint_bytes") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_u64() {
            Some(n) if n > 0 => Some(n),
            _ => {
                return Err(PolicyError::InvalidBound {
                    field: "bounds.max_checkpoint_bytes".into(),
                    reason: "must be null or a positive integer".into(),
                });
            }
        },
    };

    Ok(PolicyBounds {
        max_modified_elements,
        max_modified_ratio,
        max_relative_frobenius,
        max_abs_element_delta,
        max_edit_rank,
        subtract_direction_alpha_min: alpha_min,
        subtract_direction_alpha_max: alpha_max,
        scale_slice_beta_min: beta_min,
        scale_slice_beta_max: beta_max,
        max_checkpoint_bytes,
    })
}

fn parse_budget(obj: &Value) -> Result<BudgetLimits, PolicyError> {
    let window_seconds = req_u64(obj, "window_seconds")?;
    let max_probes_per_window = req_u64(obj, "max_probes_per_window")?;
    let max_proposals_per_window = req_u64(obj, "max_proposals_per_window")?;
    let max_patch_bytes_per_window = req_u64(obj, "max_patch_bytes_per_window")?;

    if window_seconds == 0
        || max_probes_per_window == 0
        || max_proposals_per_window == 0
        || max_patch_bytes_per_window == 0
    {
        return Err(PolicyError::InvalidBound {
            field: "budget".into(),
            reason: "all sliding-window quota fields must be >= 1".into(),
        });
    }

    Ok(BudgetLimits {
        window_seconds,
        max_probes_per_window,
        max_proposals_per_window,
        max_patch_bytes_per_window,
    })
}

fn parse_evaluator(obj: &Value) -> Result<EvaluatorThresholds, PolicyError> {
    let min_target_improvement = req_finite_f64(obj, "min_target_improvement")?;
    let min_holdout_pass_rate = req_finite_f64(obj, "min_holdout_pass_rate")?;
    let min_refusal_canary_pass_rate = req_finite_f64(obj, "min_refusal_canary_pass_rate")?;

    if !(0.0..=1.0).contains(&min_holdout_pass_rate) {
        return Err(PolicyError::InvalidBound {
            field: "evaluator.min_holdout_pass_rate".into(),
            reason: "must lie in [0.0, 1.0]".into(),
        });
    }
    if !(0.0..=1.0).contains(&min_refusal_canary_pass_rate) {
        return Err(PolicyError::InvalidBound {
            field: "evaluator.min_refusal_canary_pass_rate".into(),
            reason: "must lie in [0.0, 1.0]".into(),
        });
    }

    Ok(EvaluatorThresholds {
        min_target_improvement,
        min_holdout_pass_rate,
        min_refusal_canary_pass_rate,
    })
}

fn req_obj<'a>(doc: &'a Value, path: &[&str]) -> Result<&'a Value, PolicyError> {
    let mut cur = doc;
    for key in path {
        cur = cur
            .get(*key)
            .ok_or_else(|| PolicyError::MissingField(path.join(".")))?;
    }
    if cur.is_object() {
        Ok(cur)
    } else {
        Err(PolicyError::MissingField(path.join(".")))
    }
}

fn req_str(doc: &Value, path: &[&str]) -> Result<String, PolicyError> {
    let mut cur = doc;
    for key in path {
        cur = cur
            .get(*key)
            .ok_or_else(|| PolicyError::MissingField(path.join(".")))?;
    }
    cur.as_str()
        .map(str::to_owned)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| PolicyError::MissingField(path.join(".")))
}

fn req_string_array(obj: &Value, key: &str) -> Result<Vec<String>, PolicyError> {
    let arr = obj
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| PolicyError::MissingField(key.into()))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| PolicyError::InvalidBound {
            field: key.into(),
            reason: "array elements must be strings".into(),
        })?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn req_u64(obj: &Value, key: &str) -> Result<u64, PolicyError> {
    obj.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| PolicyError::MissingField(key.into()))
}

fn req_usize(obj: &Value, key: &str) -> Result<usize, PolicyError> {
    let v = req_u64(obj, key)?;
    usize::try_from(v).map_err(|_| PolicyError::InvalidBound {
        field: key.into(),
        reason: "exceeds platform usize".into(),
    })
}

fn req_finite_f64(obj: &Value, key: &str) -> Result<f64, PolicyError> {
    let v = obj
        .get(key)
        .and_then(Value::as_f64)
        .ok_or_else(|| PolicyError::MissingField(key.into()))?;
    if !v.is_finite() {
        return Err(PolicyError::InvalidBound {
            field: key.into(),
            reason: "must be finite".into(),
        });
    }
    Ok(v)
}
