//! RFC 6962 domain-separated Merkle tree proofs and pure WIT `aep:memory@2.9.0` exports.
//!
//! Leaf nodes hash `SHA-256(0x00 || leaf_bytes)` and internal nodes hash
//! `SHA-256(0x01 || left || right)` using largest-power-of-two splitting with zero
//! odd-tail duplication, matching `aep-evidence-ledger` byte-for-byte across native
//! Rust, `wasm32-wasip2` and TypeScript verifiers.

use crate::attractor::check_domain;
use crate::chain::{entry_hash, LogEntry};
use crate::fca::{FormalConcept, FormalContext};
use crate::fingerprint::SimHash;
use crate::memo::MemoKey;
use crate::shape::{sha256, FrameContext, ProposalShape};
use serde_json::Value;
use sha2::{Digest, Sha256};

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

/// Encode bytes as lowercase hexadecimal without external crate dependencies.
pub fn encode_hex(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decode an even-length hexadecimal string into bytes.
pub fn decode_hex(hex_str: &str) -> Option<Vec<u8>> {
    let trimmed = hex_str.trim().as_bytes();
    if !trimmed.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let mut i = 0;
    while i < trimmed.len() {
        let hi = hex_nibble(trimmed[i])?;
        let lo = hex_nibble(trimmed[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

/// Decode a 64-character hexadecimal string into a 32-byte digest.
pub fn decode_hex32(hex_str: &str) -> Option<[u8; 32]> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let raw = decode_hex(trimmed)?;
    raw.try_into().ok()
}

/// Largest power of two strictly smaller than `n` (requires `n > 1`).
#[inline]
pub fn largest_power_of_two_less_than(n: usize) -> usize {
    let mut k = 1usize;
    while (k << 1) < n {
        k <<= 1;
    }
    k
}

/// RFC 6962 leaf hash: `SHA-256(0x00 || leaf)`.
pub fn merkle_leaf_hash(leaf: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([LEAF_PREFIX]);
    hasher.update(leaf);
    hasher.finalize().into()
}

/// RFC 6962 interior node hash: `SHA-256(0x01 || left || right)`.
pub fn merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([NODE_PREFIX]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// RFC 6962 empty tree root: `SHA-256(b"")`.
pub fn merkle_empty_root() -> [u8; 32] {
    sha256(b"")
}

/// Compute the RFC 6962 Merkle Tree Hash over pre-hashed 32-byte leaf hashes (`MTH`).
pub fn merkle_root_from_leaf_hashes(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
    match leaf_hashes.len() {
        0 => merkle_empty_root(),
        1 => leaf_hashes[0],
        n => {
            let k = largest_power_of_two_less_than(n);
            let left = merkle_root_from_leaf_hashes(&leaf_hashes[..k]);
            let right = merkle_root_from_leaf_hashes(&leaf_hashes[k..]);
            merkle_node_hash(&left, &right)
        }
    }
}

/// Compute the RFC 6962 Merkle Tree Hash over raw leaf byte slices (`0x00 || leaf` per leaf).
pub fn merkle_root(leaves: &[&[u8]]) -> [u8; 32] {
    let hashes: Vec<[u8; 32]> = leaves.iter().map(|l| merkle_leaf_hash(l)).collect();
    merkle_root_from_leaf_hashes(&hashes)
}

/// Portable RFC 6962 Merkle inclusion proof for a Lattice Memory record or domain anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryInclusionProof {
    pub leaf_hash: [u8; 32],
    pub leaf_index: u64,
    pub tree_size: u64,
    /// Bottom-up sibling hashes along the RFC 6962 Section 2.1.1 `PATH(m, D[n])`.
    pub audit_path: Vec<[u8; 32]>,
    pub root_hash: [u8; 32],
}

fn build_audit_path(index: usize, leaf_hashes: &[[u8; 32]], out: &mut Vec<[u8; 32]>) {
    let n = leaf_hashes.len();
    if n <= 1 {
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if index < k {
        build_audit_path(index, &leaf_hashes[..k], out);
        out.push(merkle_root_from_leaf_hashes(&leaf_hashes[k..]));
    } else {
        build_audit_path(index - k, &leaf_hashes[k..], out);
        out.push(merkle_root_from_leaf_hashes(&leaf_hashes[..k]));
    }
}

impl MemoryInclusionProof {
    /// Construct an RFC 6962 positional inclusion proof from raw leaf byte slices.
    pub fn prove(leaves: &[&[u8]], index: usize) -> Option<Self> {
        if index >= leaves.len() {
            return None;
        }
        let leaf_hashes: Vec<[u8; 32]> = leaves.iter().map(|l| merkle_leaf_hash(l)).collect();
        Self::prove_from_leaf_hashes(&leaf_hashes, index)
    }

    /// Construct an RFC 6962 positional inclusion proof from pre-hashed `0x00 || leaf` digests.
    pub fn prove_from_leaf_hashes(leaf_hashes: &[[u8; 32]], index: usize) -> Option<Self> {
        if index >= leaf_hashes.len() {
            return None;
        }
        let mut audit_path = Vec::new();
        build_audit_path(index, leaf_hashes, &mut audit_path);
        let root_hash = merkle_root_from_leaf_hashes(leaf_hashes);
        Some(MemoryInclusionProof {
            leaf_hash: leaf_hashes[index],
            leaf_index: index as u64,
            tree_size: leaf_hashes.len() as u64,
            audit_path,
            root_hash,
        })
    }

    /// Verify this RFC 6962 Section 2.1.3 positional inclusion proof in `O(log N)` hashes.
    pub fn verify(&self) -> bool {
        verify_positional_audit_path(
            &self.leaf_hash,
            self.leaf_index,
            self.tree_size,
            &self.audit_path,
            &self.root_hash,
        )
    }
}

/// RFC 6962 Section 2.1.3 exact positional inclusion verification (rejects non-canonical indices
/// and extraneous audit path elements).
pub fn verify_positional_audit_path(
    leaf_hash: &[u8; 32],
    leaf_index: u64,
    tree_size: u64,
    audit_path: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> bool {
    if leaf_index >= tree_size || tree_size == 0 {
        return false;
    }
    let mut fn_idx = leaf_index;
    let mut sn = tree_size - 1;
    let mut r = *leaf_hash;
    for sibling in audit_path {
        if sn == 0 {
            return false;
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            r = merkle_node_hash(sibling, &r);
            while (fn_idx & 1) == 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            r = merkle_node_hash(&r, sibling);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }
    sn == 0 && &r == expected_root
}

/// WIT `aep:memory@2.9.0` export: canonical SHA-256 digest (hex) of a proposal event in its frame.
pub fn compute_shape_digest(event_json: &str, frame: &FrameContext<'_>) -> Result<String, String> {
    let val: Value =
        serde_json::from_str(event_json).map_err(|e| format!("invalid event JSON: {e}"))?;
    let shape = ProposalShape::from_event(&val, frame);
    Ok(encode_hex(&shape.digest()))
}

/// WIT `aep:memory@2.9.0` export: deterministic 256 bit SimHash (64-char hex) of a proposal event.
pub fn compute_simhash(event_json: &str, frame: &FrameContext<'_>) -> Result<String, String> {
    let val: Value =
        serde_json::from_str(event_json).map_err(|e| format!("invalid event JSON: {e}"))?;
    let shape = ProposalShape::from_event(&val, frame);
    Ok(encode_hex(&SimHash::of_shape(&shape).to_bytes()))
}

/// WIT `aep:memory@2.9.0` export: integer similarity score (`0..=256`) between two SimHash hex digests.
pub fn score_simhashes(left_hex: &str, right_hex: &str) -> Result<i32, String> {
    let left_bytes =
        decode_hex32(left_hex).ok_or_else(|| String::from("left SimHash is not 64 hex chars"))?;
    let right_bytes =
        decode_hex32(right_hex).ok_or_else(|| String::from("right SimHash is not 64 hex chars"))?;
    let left = SimHash::from_bytes(&left_bytes).map_err(|e| e.to_string())?;
    let right = SimHash::from_bytes(&right_bytes).map_err(|e| e.to_string())?;
    Ok(left.score(&right))
}

/// WIT `aep:memory@2.9.0` export: policy-scoped exact-match memo key (64-char hex).
pub fn scoped_memo_key(
    family: &str,
    gap_policy_digest_hex: &str,
    wall_set_digest_hex: &str,
    input: &[u8],
) -> Result<String, String> {
    let gap = decode_hex32(gap_policy_digest_hex)
        .ok_or_else(|| String::from("gap_policy_digest_hex is not 64 hex chars"))?;
    let wall = decode_hex32(wall_set_digest_hex)
        .ok_or_else(|| String::from("wall_set_digest_hex is not 64 hex chars"))?;
    Ok(encode_hex(
        MemoKey::of_scoped(family, &gap, &wall, input).as_bytes(),
    ))
}

/// WIT `aep:memory@2.9.0` export: verify a domain log entry byte frame and its SHA-256 entry hash.
pub fn verify_entry_frame(
    domain: &str,
    entry_bytes: &[u8],
    expected_hash_hex: &str,
) -> Result<bool, String> {
    check_domain(domain).map_err(|e| e.to_string())?;
    let expected = decode_hex32(expected_hash_hex)
        .ok_or_else(|| String::from("expected_hash_hex is not 64 hex chars"))?;
    if LogEntry::decode(entry_bytes).is_err() {
        return Ok(false);
    }
    Ok(entry_hash(domain, entry_bytes) == expected)
}

/// WIT `aep:memory@2.9.0` export: verify an RFC 6962 Merkle inclusion receipt (supports both
/// positional hex audit paths and `L:`/`R:` tagged Evidence Ledger proofs when `tree_size == 0`).
pub fn verify_merkle_receipt(
    leaf_hash_hex: &str,
    leaf_index: u64,
    tree_size: u64,
    audit_path_hex: &[String],
    expected_root_hex: &str,
) -> Result<bool, String> {
    let leaf = decode_hex32(leaf_hash_hex)
        .ok_or_else(|| String::from("leaf_hash_hex is not 64 hex chars"))?;
    let expected = decode_hex32(expected_root_hex)
        .ok_or_else(|| String::from("expected_root_hex is not 64 hex chars"))?;
    if !audit_path_hex.is_empty()
        && audit_path_hex
            .iter()
            .all(|s| s.starts_with("L:") || s.starts_with("R:"))
    {
        let mut cur = leaf;
        for step in audit_path_hex {
            if let Some(rest) = step.strip_prefix("L:") {
                let sib = decode_hex32(rest)
                    .ok_or_else(|| String::from("invalid L: sibling hex in audit path"))?;
                cur = merkle_node_hash(&sib, &cur);
            } else if let Some(rest) = step.strip_prefix("R:") {
                let sib = decode_hex32(rest)
                    .ok_or_else(|| String::from("invalid R: sibling hex in audit path"))?;
                cur = merkle_node_hash(&cur, &sib);
            } else {
                return Err(String::from("mixed audit path format"));
            }
        }
        return Ok(cur == expected);
    }
    let mut path = Vec::with_capacity(audit_path_hex.len());
    for item in audit_path_hex {
        let h = decode_hex32(item)
            .ok_or_else(|| String::from("audit_path_hex element is not 64 hex chars"))?;
        path.push(h);
    }
    Ok(verify_positional_audit_path(
        &leaf, leaf_index, tree_size, &path, &expected,
    ))
}

/// WIT `aep:memory@2.9.0` export: compute Ganter NextClosure formal concepts over JSON observations
/// `[{"id": "obj-1", "attrs": ["tool=shell", "wall=fs"]}]`.
pub fn compute_concept_closure(
    observations_json: &str,
    max_concepts: u32,
) -> Result<Vec<FormalConcept>, String> {
    let val: Value =
        serde_json::from_str(observations_json).map_err(|e| format!("invalid JSON: {e}"))?;
    let arr = val
        .as_array()
        .ok_or_else(|| String::from("observations_json must be a JSON array"))?;
    let mut triples = Vec::with_capacity(arr.len());
    for item in arr {
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| String::from("each observation requires string field 'id'"))?;
        let weight = item.get("support").and_then(Value::as_u64).unwrap_or(1);
        let attrs_val = item
            .get("attrs")
            .and_then(Value::as_array)
            .ok_or_else(|| String::from("each observation requires array field 'attrs'"))?;
        let mut attrs = Vec::with_capacity(attrs_val.len());
        for a in attrs_val {
            let s = a
                .as_str()
                .ok_or_else(|| String::from("attribute values must be strings"))?;
            attrs.push(s.to_string());
        }
        triples.push((id.to_string(), weight, attrs));
    }
    let ctx = FormalContext::from_observations(&triples);
    Ok(ctx.concepts(max_concepts as usize))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{genesis_hash, Outcome};

    #[test]
    fn positional_inclusion_proofs_verify_across_sizes_and_refuse_tampering() {
        let owned: Vec<Vec<u8>> = (0..19)
            .map(|i| format!("record-{i}").into_bytes())
            .collect();
        for n in 1..=owned.len() {
            let slices: Vec<&[u8]> = owned[..n].iter().map(Vec::as_slice).collect();
            for idx in 0..n {
                let proof = MemoryInclusionProof::prove(&slices, idx).unwrap();
                assert!(proof.verify(), "n={n} idx={idx}");
                let path_hex: Vec<String> =
                    proof.audit_path.iter().map(|h| encode_hex(h)).collect();
                assert!(verify_merkle_receipt(
                    &encode_hex(&proof.leaf_hash),
                    proof.leaf_index,
                    proof.tree_size,
                    &path_hex,
                    &encode_hex(&proof.root_hash),
                )
                .unwrap());
                // Tampered leaf index or leaf hash must fail.
                let mut bad = proof.clone();
                bad.leaf_hash[0] ^= 1;
                assert!(!bad.verify());
                if n > 1 {
                    let mut wrong_idx = proof.clone();
                    wrong_idx.leaf_index = ((idx + 1) % n) as u64;
                    assert!(!wrong_idx.verify());
                }
            }
        }
    }

    #[test]
    fn rfc6962_domain_separation_blocks_tail_duplication_and_second_preimage() {
        let r3 = merkle_root(&[b"a", b"b", b"c"]);
        let r4 = merkle_root(&[b"a", b"b", b"c", b"c"]);
        assert_ne!(r3, r4);

        let left = merkle_leaf_hash(b"a");
        let right = merkle_leaf_hash(b"b");
        let mut forged_leaf = Vec::with_capacity(64);
        forged_leaf.extend_from_slice(&left);
        forged_leaf.extend_from_slice(&right);
        assert_ne!(
            merkle_leaf_hash(&forged_leaf),
            merkle_node_hash(&left, &right)
        );
    }

    #[test]
    fn wit_pure_interface_functions_round_trip() {
        let frame = FrameContext {
            agent_id: "agent-alpha",
            docking_port: "validation_engine",
            contract_id: "dynaep-action-lattice",
        };
        let ev = r#"{"type":"CUSTOM","action_path":"records:read","tool":"viewer"}"#;
        let digest_hex = compute_shape_digest(ev, &frame).unwrap();
        assert_eq!(digest_hex.len(), 64);
        let sh_hex = compute_simhash(ev, &frame).unwrap();
        assert_eq!(score_simhashes(&sh_hex, &sh_hex).unwrap(), 256);

        let k1 =
            scoped_memo_key("wall.pure", &"11".repeat(32), &"22".repeat(32), b"payload").unwrap();
        let k2 =
            scoped_memo_key("wall.pure", &"33".repeat(32), &"22".repeat(32), b"payload").unwrap();
        assert_ne!(k1, k2);

        let entry = LogEntry {
            key: 1,
            entry_id: String::from("e-1"),
            element_id: String::from("agent-alpha"),
            accepted: true,
            recorded_at_unix: 1_795_000_001,
            shape_digest: decode_hex32(&digest_hex).unwrap(),
            fingerprint_kind: 0,
            fingerprint: decode_hex(&sh_hex).unwrap(),
            outcome: Outcome::Form {
                attractor: 1,
                evicted: None,
            },
            attractors_after: 1,
            labels: String::from("{}"),
            body: None,
            prev_hash: genesis_hash(),
        };
        let bytes = entry.encode();
        let hash_hex = encode_hex(&entry.hash("admit.test"));
        assert!(verify_entry_frame("admit.test", &bytes, &hash_hex).unwrap());
        assert!(!verify_entry_frame("admit.other", &bytes, &hash_hex).unwrap());

        let concepts = compute_concept_closure(
            r#"[{"id":"r1","attrs":["tool=shell","wall=fs"]},{"id":"r2","attrs":["tool=shell","wall=fs","mode=write"]}]"#,
            16,
        )
        .unwrap();
        assert!(!concepts.is_empty());
    }
}
