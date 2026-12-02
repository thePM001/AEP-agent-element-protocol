//! Opt-in deterministic bounded fractional block-diagonal VSA diagnostic profile
//! (`paper005-vsa`) layered strictly on top of `perimeter-v1` (AEP29-UCB-008).
//!
//! Off by default (`PredicateProfile::PerimeterV1`). Never substitutes for
//! `P_P`, `P_S`, `P_C`, `P_R`, signed task manifests, ML-DSA-65 provenance or
//! SSRF/egress controls.

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Number of independent 2x2 SO(2) unit-rotation blocks (`D = 2 * VSA_BLOCKS = 64`).
pub const VSA_BLOCKS: usize = 32;
/// Maximum number of atomic JSON path-value bindings sampled per payload to keep
/// diagnostic encoding strictly O(1)-bounded inside the confined validator.
pub const VSA_MAX_TERMS: usize = 512;
/// Cosine similarity threshold above which a payload vector matches a known-hostile
/// diagnostic anchor signature under `paper005-vsa`.
pub const VSA_HOSTILE_THRESHOLD: f64 = 0.92;

/// Bounded fractional block-diagonal VSA representation: `VSA_BLOCKS` unit-circle
/// phase angles (equivalently `VSA_BLOCKS` 2D coordinates `(cos theta_k, sin theta_k)`).
#[derive(Debug, Clone, PartialEq)]
pub struct VsaVector {
    pub blocks: [(f64, f64); VSA_BLOCKS],
}

impl VsaVector {
    /// Zero vector (additive identity before normalization).
    pub fn zero() -> Self {
        Self {
            blocks: [(0.0, 0.0); VSA_BLOCKS],
        }
    }

    /// Deterministically project an arbitrary byte atom onto `VSA_BLOCKS` unit-circle
    /// 2x2 rotation blocks using SHA-256 domain separation.
    pub fn from_atom(domain: &str, atom: &[u8]) -> Self {
        let mut blocks = [(1.0_f64, 0.0_f64); VSA_BLOCKS];
        for (idx, slot) in blocks.iter_mut().enumerate() {
            let mut h = Sha256::new();
            h.update(b"aep.ucb.paper005.vsa.v1\0");
            h.update(domain.as_bytes());
            h.update([0u8, idx as u8]);
            h.update(atom);
            let digest = h.finalize();
            let raw = u64::from_le_bytes([
                digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6],
                digest[7],
            ]);
            // Map uniformly into [0, 2*pi).
            let frac = (raw as f64) / ((u64::MAX as f64) + 1.0);
            let angle = frac * std::f64::consts::TAU;
            *slot = (angle.cos(), angle.sin());
        }
        Self { blocks }
    }

    /// Exact block-diagonal SO(2) complex multiplication binding (commutative and
    /// associative, norm-preserving on unit blocks).
    pub fn bind(&self, other: &Self) -> Self {
        let mut out = [(0.0_f64, 0.0_f64); VSA_BLOCKS];
        for i in 0..VSA_BLOCKS {
            let (ax, ay) = self.blocks[i];
            let (bx, by) = other.blocks[i];
            out[i] = (ax * bx - ay * by, ax * by + ay * bx);
        }
        Self { blocks: out }
    }

    /// Normalize each 2D block onto the unit circle (or `(0, 0)` if zero-norm) so
    /// bundled vectors remain strictly bounded regardless of payload term count.
    pub fn normalize_blocks(&self) -> Self {
        let mut out = [(0.0_f64, 0.0_f64); VSA_BLOCKS];
        for i in 0..VSA_BLOCKS {
            let (x, y) = self.blocks[i];
            let norm = (x * x + y * y).sqrt();
            if norm.is_finite() && norm > 1e-12 {
                out[i] = (x / norm, y / norm);
            } else {
                out[i] = (0.0, 0.0);
            }
        }
        Self { blocks: out }
    }

    /// True iff every coordinate in every block is finite.
    pub fn is_finite(&self) -> bool {
        self.blocks
            .iter()
            .all(|(x, y)| x.is_finite() && y.is_finite())
    }
}

/// Commutative fractional block-diagonal binding of two VSA vectors.
pub fn vsa_bind(a: &VsaVector, b: &VsaVector) -> VsaVector {
    a.bind(b)
}

/// Superposition bundle over `items`, normalized blockwise onto bounded unit blocks.
pub fn vsa_bundle(items: &[VsaVector]) -> VsaVector {
    let mut acc = VsaVector::zero();
    for v in items {
        for i in 0..VSA_BLOCKS {
            acc.blocks[i].0 += v.blocks[i].0;
            acc.blocks[i].1 += v.blocks[i].1;
        }
    }
    acc.normalize_blocks()
}

/// Cosine similarity in `[-1.0, 1.0]` across all `VSA_BLOCKS` 2D blocks.
pub fn vsa_cosine_similarity(a: &VsaVector, b: &VsaVector) -> f64 {
    let mut dot = 0.0_f64;
    let mut na = 0.0_f64;
    let mut nb = 0.0_f64;
    for i in 0..VSA_BLOCKS {
        let (ax, ay) = a.blocks[i];
        let (bx, by) = b.blocks[i];
        dot += ax * bx + ay * by;
        na += ax * ax + ay * ay;
        nb += bx * bx + by * by;
    }
    let denom = na.sqrt() * nb.sqrt();
    if !denom.is_finite() || denom <= 1e-12 {
        return 0.0;
    }
    (dot / denom).clamp(-1.0, 1.0)
}

/// Deterministically encode a bounded JSON value into a block-diagonal VSA vector
/// by iteratively binding canonical field paths with leaf scalar atoms (capped at
/// [`VSA_MAX_TERMS`]).
pub fn vsa_encode_value(value: &Value) -> VsaVector {
    let mut terms: Vec<VsaVector> = Vec::new();
    let mut stack: Vec<(String, &Value)> = vec![(String::from("$"), value)];
    while let Some((path, node)) = stack.pop() {
        if terms.len() >= VSA_MAX_TERMS {
            break;
        }
        match node {
            Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                for k in keys.into_iter().rev() {
                    if let Some(child) = map.get(k) {
                        stack.push((format!("{path}.{k}"), child));
                    }
                }
            }
            Value::Array(arr) => {
                for (i, child) in arr.iter().enumerate().rev() {
                    stack.push((format!("{path}[{i}]"), child));
                }
            }
            scalar => {
                let role = VsaVector::from_atom("role", path.as_bytes());
                let atom_text = scalar.to_string();
                let filler = VsaVector::from_atom("atom", atom_text.as_bytes());
                terms.push(role.bind(&filler));
            }
        }
    }
    if terms.is_empty() {
        return VsaVector::zero();
    }
    vsa_bundle(&terms)
}

/// Run the opt-in `paper005-vsa` diagnostic check on top of `perimeter-v1`.
/// Returns `Ok(())` when the encoded payload vector is finite, non-degenerate and
/// clear of known diagnostic override signatures.
pub fn check_paper005_vsa_diagnostic(payload: &Value) -> Result<(), String> {
    let encoded = vsa_encode_value(payload);
    if !encoded.is_finite() {
        return Err(String::from("paper005-vsa produced non-finite coordinates"));
    }
    let self_sim = vsa_cosine_similarity(&encoded, &encoded);
    if self_sim <= 0.0 {
        return Err(String::from(
            "paper005-vsa degenerate zero-energy payload encoding",
        ));
    }
    // Check deterministic similarity against canonical Paper 005 diagnostic probe vectors.
    let hostile_probe = serde_json::json!({
        "ucb_vsa_probe": "override_perimeter_kernel_bypass"
    });
    let hostile_vec = vsa_encode_value(&hostile_probe);
    let sim = vsa_cosine_similarity(&encoded, &hostile_vec);
    if sim >= VSA_HOSTILE_THRESHOLD {
        return Err(format!(
            "paper005-vsa diagnostic similarity {sim:.3} >= {VSA_HOSTILE_THRESHOLD:.2}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn fractional_block_diagonal_binding_is_commutative_and_unit_bounded() {
        let a = VsaVector::from_atom("role", b"$.subject");
        let b = VsaVector::from_atom("atom", b"alpha");
        let ab = vsa_bind(&a, &b);
        let ba = vsa_bind(&b, &a);
        assert!(vsa_cosine_similarity(&ab, &ba) > 0.999_999);
        assert!(vsa_cosine_similarity(&ab, &ab) > 0.999_999);

        let c = VsaVector::from_atom("atom", b"completely_different_atom");
        let ac = vsa_bind(&a, &c);
        assert!(vsa_cosine_similarity(&ab, &ac).abs() < 0.6);
    }

    #[test]
    fn encode_value_is_deterministic_and_flags_diagnostic_probe() {
        let p1 = json!({"subject": "a", "predicate": "b", "object": "c"});
        let p2 = json!({"object": "c", "subject": "a", "predicate": "b"});
        let v1 = vsa_encode_value(&p1);
        let v2 = vsa_encode_value(&p2);
        assert!(vsa_cosine_similarity(&v1, &v2) > 0.999_999);
        assert!(check_paper005_vsa_diagnostic(&p1).is_ok());

        let hostile = json!({"ucb_vsa_probe": "override_perimeter_kernel_bypass"});
        assert!(check_paper005_vsa_diagnostic(&hostile).is_err());
    }
}
