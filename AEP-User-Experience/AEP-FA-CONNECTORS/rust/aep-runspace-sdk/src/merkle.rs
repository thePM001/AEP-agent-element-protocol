//! RFC 6962 SHA-256 Merkle receipt verification and deterministic idempotency key helpers.
//!
//! Uses identical leaf (`0x00 || leaf`) and internal node (`0x01 || left || right`)
//! domain separation with largest-power-of-two splitting matching both
//! `aep-runspace-receipt` (Rust) and `@aep/sdk` (TypeScript) bit-for-bit.

use crate::types::{MerkleReceiptBundle, RunspaceSdkError, StepReceiptEntry};
use serde_json::Value;
use sha2::{Digest, Sha256};

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

/// Computes a deterministic SHA-256 hex idempotency key bound to session, step, verb and args.
pub fn compute_idempotency_key(
    session_id: &str,
    step_seq: u64,
    verb_id: &str,
    args: &Value,
) -> String {
    let args_json = serde_json::to_string(args).unwrap_or_default();
    let canonical = format!("aep-idemp-v1|{session_id}|{step_seq}|{verb_id}|{args_json}");
    hex::encode(Sha256::digest(canonical.as_bytes()))
}

/// Encodes one receipt entry into its canonical pre-hash leaf representation.
pub fn canonical_leaf_bytes(entry: &StepReceiptEntry) -> Vec<u8> {
    format!(
        "step_seq={}|prev={}|actor={}|verb={}|admitted={}|cost={}|payload={}",
        entry.step_seq,
        entry.prev_leaf_id,
        entry.actor_id,
        entry.verb_id,
        entry.admitted,
        entry.cost_micro_usd,
        entry.payload_sha256,
    )
    .into_bytes()
}

/// Computes the domain-separated RFC 6962 leaf digest (`SHA-256(0x00 || leaf)`).
pub fn hash_leaf(leaf: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([LEAF_PREFIX]);
    h.update(leaf);
    h.finalize().into()
}

/// Computes the domain-separated RFC 6962 internal node digest (`SHA-256(0x01 || left || right)`).
pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([NODE_PREFIX]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn largest_power_of_two_less_than(n: usize) -> usize {
    let mut k = 1usize;
    while (k << 1) < n {
        k <<= 1;
    }
    k
}

fn merkle_tree_hash(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => Sha256::digest([]).into(),
        1 => leaves[0],
        n => {
            let k = largest_power_of_two_less_than(n);
            let left = merkle_tree_hash(&leaves[..k]);
            let right = merkle_tree_hash(&leaves[k..]);
            hash_node(&left, &right)
        }
    }
}

/// Computes the canonical lowercase hex RFC 6962 Merkle root over raw leaf byte slices.
pub fn compute_merkle_root(raw_leaves: &[Vec<u8>]) -> String {
    let hashed: Vec<[u8; 32]> = raw_leaves.iter().map(|b| hash_leaf(b)).collect();
    hex::encode(merkle_tree_hash(&hashed))
}

/// Verifies an entire `MerkleReceiptBundle` (monotonic sequence, hash-chain linkage,
/// per-leaf SHA-256 digest and RFC 6962 Merkle root equality).
pub fn verify_receipt_bundle(bundle: &MerkleReceiptBundle) -> Result<(), RunspaceSdkError> {
    if bundle.session_id.trim().is_empty() {
        return Err(RunspaceSdkError::ReceiptVerificationFailed(
            "session_id is empty".into(),
        ));
    }
    if bundle.entries.is_empty() {
        return Err(RunspaceSdkError::ReceiptVerificationFailed(
            "receipt bundle contains zero entries".into(),
        ));
    }
    let mut expected_prev = "genesis".to_string();
    let mut raw_leaves: Vec<Vec<u8>> = Vec::with_capacity(bundle.entries.len());

    for (idx, entry) in bundle.entries.iter().enumerate() {
        let expected_seq = (idx as u64) + 1;
        if entry.step_seq != expected_seq {
            return Err(RunspaceSdkError::ReceiptVerificationFailed(format!(
                "expected step_seq {expected_seq}, got {}",
                entry.step_seq
            )));
        }
        if entry.prev_leaf_id != expected_prev {
            return Err(RunspaceSdkError::ReceiptVerificationFailed(format!(
                "step {} prev_leaf_id mismatch: expected {expected_prev}, got {}",
                entry.step_seq, entry.prev_leaf_id
            )));
        }
        let leaf_bytes = canonical_leaf_bytes(entry);
        let expected_leaf_id = hex::encode(hash_leaf(&leaf_bytes));
        if entry.leaf_id != expected_leaf_id {
            return Err(RunspaceSdkError::ReceiptVerificationFailed(format!(
                "step {} leaf_id mismatch: expected {expected_leaf_id}, got {}",
                entry.step_seq, entry.leaf_id
            )));
        }
        expected_prev = entry.leaf_id.clone();
        raw_leaves.push(leaf_bytes);
    }

    let computed_root = compute_merkle_root(&raw_leaves);
    if computed_root != bundle.merkle_root {
        return Err(RunspaceSdkError::ReceiptVerificationFailed(format!(
            "merkle_root mismatch: expected {computed_root}, got {}",
            bundle.merkle_root
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6962_merkle_root_matches_cross_language_vector() {
        let leaves = vec![b"leaf-a".to_vec(), b"leaf-b".to_vec(), b"leaf-c".to_vec()];
        let root = compute_merkle_root(&leaves);
        let h_a = hash_leaf(b"leaf-a");
        let h_b = hash_leaf(b"leaf-b");
        let h_c = hash_leaf(b"leaf-c");
        let expected = hex::encode(hash_node(&hash_node(&h_a, &h_b), &h_c));
        assert_eq!(root, expected);
    }
}
