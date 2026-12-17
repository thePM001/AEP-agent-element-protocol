//! RFC 6962 domain-separated Merkle tree with inclusion and append-only consistency proofs.
//!
//! Leaf nodes hash `SHA-256(0x00 || leaf_bytes)` and internal nodes hash
//! `SHA-256(0x01 || left_bytes || right_bytes)` using largest-power-of-two splitting
//! with zero odd-tail duplication, eliminating second-preimage and tail-duplication forgery.

use sha2::{Digest, Sha256};

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

/// Largest power of two strictly smaller than `n` (requires `n > 1`).
#[inline]
pub fn largest_power_of_two_less_than(n: usize) -> usize {
    debug_assert!(n > 1);
    let mut k = 1usize;
    while (k << 1) < n {
        k <<= 1;
    }
    k
}

/// Raw 32-byte SHA-256 of `0x00 || leaf`.
pub fn hash_leaf_bytes(leaf: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([LEAF_PREFIX]);
    hasher.update(leaf);
    hasher.finalize().into()
}

/// Raw 32-byte SHA-256 of `0x01 || left || right`.
pub fn hash_node_bytes(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([NODE_PREFIX]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Raw 32-byte SHA-256 of empty bytes (`MTH({})`).
pub fn empty_root_bytes() -> [u8; 32] {
    let hasher = Sha256::new();
    hasher.finalize().into()
}

fn mth_bytes(leaves: &[&[u8]]) -> [u8; 32] {
    match leaves.len() {
        0 => empty_root_bytes(),
        1 => hash_leaf_bytes(leaves[0]),
        n => {
            let k = largest_power_of_two_less_than(n);
            let left = mth_bytes(&leaves[..k]);
            let right = mth_bytes(&leaves[k..]);
            hash_node_bytes(&left, &right)
        }
    }
}

/// Compute the RFC 6962 Merkle Tree Hash (64 lowercase hex chars) over UTF-8 leaf strings.
pub fn compute_root<S: AsRef<str>>(entries: &[S]) -> String {
    let slices: Vec<&[u8]> = entries.iter().map(|s| s.as_ref().as_bytes()).collect();
    hex::encode(mth_bytes(&slices))
}

/// Incremental RFC 6962 Merkle frontier storing at most O(log N) peak hashes
/// (`(subtree_size_power_of_two, root_bytes)`) for amortized O(1) append and
/// O(log N) root computation identical to [`compute_root`].
#[derive(Debug, Clone, Default)]
pub struct MerkleFrontier {
    peaks: Vec<(usize, [u8; 32])>,
    len: usize,
}

impl MerkleFrontier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_entries<S: AsRef<str>>(entries: &[S]) -> Self {
        let mut f = Self::new();
        for e in entries {
            f.push_leaf(e.as_ref().as_bytes());
        }
        f
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn push_leaf(&mut self, leaf: &[u8]) {
        let mut cur = hash_leaf_bytes(leaf);
        let mut size = 1usize;
        while let Some(&(top_size, top_hash)) = self.peaks.last() {
            if top_size != size {
                break;
            }
            self.peaks.pop();
            cur = hash_node_bytes(&top_hash, &cur);
            size <<= 1;
        }
        self.peaks.push((size, cur));
        self.len += 1;
    }

    pub fn root_hex(&self) -> String {
        let mut iter = self.peaks.iter().rev();
        let Some(&(_, mut acc)) = iter.next() else {
            return hex::encode(empty_root_bytes());
        };
        for &(_, left) in iter {
            acc = hash_node_bytes(&left, &acc);
        }
        hex::encode(acc)
    }
}

fn inclusion_path(index: usize, leaves: &[&[u8]], out: &mut Vec<String>) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if index < k {
        inclusion_path(index, &leaves[..k], out);
        let sibling = mth_bytes(&leaves[k..]);
        out.push(format!("R:{}", hex::encode(sibling)));
    } else {
        inclusion_path(index - k, &leaves[k..], out);
        let sibling = mth_bytes(&leaves[..k]);
        out.push(format!("L:{}", hex::encode(sibling)));
    }
}

/// Generate an RFC 6962 inclusion proof (`L:<hex>` / `R:<hex>` bottom-up steps) for `index`.
pub fn generate_inclusion_proof<S: AsRef<str>>(entries: &[S], index: usize) -> Option<Vec<String>> {
    if index >= entries.len() {
        return None;
    }
    let slices: Vec<&[u8]> = entries.iter().map(|s| s.as_ref().as_bytes()).collect();
    let mut proof = Vec::new();
    inclusion_path(index, &slices, &mut proof);
    Some(proof)
}

/// Verify an RFC 6962 inclusion proof against `root` (64 lowercase hex chars).
pub fn verify_inclusion_proof(leaf: &str, proof: &[String], root: &str) -> bool {
    let expected_root = match decode_hash32(root) {
        Some(r) => r,
        None => return false,
    };
    let mut current = hash_leaf_bytes(leaf.as_bytes());
    for step in proof {
        if let Some(hex_sib) = step.strip_prefix("L:") {
            let Some(sib) = decode_hash32(hex_sib) else {
                return false;
            };
            current = hash_node_bytes(&sib, &current);
        } else if let Some(hex_sib) = step.strip_prefix("R:") {
            let Some(sib) = decode_hash32(hex_sib) else {
                return false;
            };
            current = hash_node_bytes(&current, &sib);
        } else {
            return false;
        }
    }
    current == expected_root
}

/// RFC 6962 Section 2.1.2 `SUBPROOF(m, D[n], b)`.
fn consistency_subproof(m: usize, leaves: &[&[u8]], complete: bool, out: &mut Vec<String>) {
    let n = leaves.len();
    if m == n {
        if !complete {
            out.push(hex::encode(mth_bytes(leaves)));
        }
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if m <= k {
        consistency_subproof(m, &leaves[..k], complete, out);
        out.push(hex::encode(mth_bytes(&leaves[k..])));
    } else {
        consistency_subproof(m - k, &leaves[k..], false, out);
        out.push(hex::encode(mth_bytes(&leaves[..k])));
    }
}

/// Generate an RFC 6962 append-only consistency proof showing `entries[..old_size]`
/// is a strict prefix of `entries[..new_size]`.
pub fn generate_consistency_proof<S: AsRef<str>>(
    entries: &[S],
    old_size: usize,
) -> Option<Vec<String>> {
    let new_size = entries.len();
    if old_size > new_size {
        return None;
    }
    if old_size == 0 || old_size == new_size {
        return Some(Vec::new());
    }
    let slices: Vec<&[u8]> = entries.iter().map(|s| s.as_ref().as_bytes()).collect();
    let mut proof = Vec::new();
    consistency_subproof(old_size, &slices, true, &mut proof);
    Some(proof)
}

/// Verify an RFC 6962 Section 2.1.4.2 append-only consistency proof.
pub fn verify_consistency_proof(
    old_root: &str,
    old_size: usize,
    new_root: &str,
    new_size: usize,
    proof: &[String],
) -> bool {
    if old_size > new_size {
        return false;
    }
    let Some(old_root_bytes) = decode_hash32(old_root) else {
        return false;
    };
    let Some(new_root_bytes) = decode_hash32(new_root) else {
        return false;
    };
    if old_size == 0 {
        return proof.is_empty() && old_root_bytes == empty_root_bytes();
    }
    if old_size == new_size {
        return proof.is_empty() && old_root_bytes == new_root_bytes;
    }
    if proof.is_empty() {
        return false;
    }

    let mut decoded: Vec<[u8; 32]> = Vec::with_capacity(proof.len());
    for item in proof {
        match decode_hash32(item) {
            Some(bytes) => decoded.push(bytes),
            None => return false,
        }
    }

    // RFC 6962-bis / Certificate Transparency verification algorithm:
    // If old_size is a power of two, prepend old_root to the proof chain.
    let mut chain: Vec<[u8; 32]> = Vec::with_capacity(decoded.len() + 1);
    if old_size.is_power_of_two() {
        chain.push(old_root_bytes);
    }
    chain.extend(decoded);

    let mut fn_idx = old_size - 1;
    let mut sn_idx = new_size - 1;
    while (fn_idx & 1) == 1 {
        fn_idx >>= 1;
        sn_idx >>= 1;
    }

    let mut fr = chain[0];
    let mut sr = chain[0];
    for c in chain.iter().skip(1) {
        if sn_idx == 0 {
            return false;
        }
        if (fn_idx & 1) == 1 || fn_idx == sn_idx {
            fr = hash_node_bytes(c, &fr);
            sr = hash_node_bytes(c, &sr);
            while fn_idx != 0 && (fn_idx & 1) == 0 {
                fn_idx >>= 1;
                sn_idx >>= 1;
            }
        } else {
            sr = hash_node_bytes(&sr, c);
        }
        fn_idx >>= 1;
        sn_idx >>= 1;
    }

    sn_idx == 0 && fr == old_root_bytes && sr == new_root_bytes
}

fn decode_hash32(hex_str: &str) -> Option<[u8; 32]> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let bytes = hex::decode(trimmed).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6962_inclusion_and_consistency_all_pairs_up_to_16() {
        let leaves: Vec<String> = (0..16).map(|i| format!("vertex-{i}")).collect();
        for n in 0..=leaves.len() {
            let sub = &leaves[..n];
            let root = compute_root(sub);
            for i in 0..n {
                let proof = generate_inclusion_proof(sub, i);
                assert!(proof.is_some());
                if let Some(p) = proof {
                    assert!(verify_inclusion_proof(&sub[i], &p, &root));
                    assert!(!verify_inclusion_proof("tampered", &p, &root));
                }
            }
            for m in 0..=n {
                let old_root = compute_root(&leaves[..m]);
                let cproof = generate_consistency_proof(sub, m);
                assert!(cproof.is_some());
                if let Some(cp) = cproof {
                    assert!(
                        verify_consistency_proof(&old_root, m, &root, n, &cp),
                        "consistency failed for m={m}, n={n}"
                    );
                }
            }
        }
    }

    #[test]
    fn rfc6962_rejects_tail_duplication_and_second_preimage() {
        let r3 = compute_root(&["a", "b", "c"]);
        let r4_dup = compute_root(&["a", "b", "c", "c"]);
        assert_ne!(r3, r4_dup);

        // Forge an internal node bytes as a leaf: domain separation 0x00 vs 0x01 prevents collision.
        let left = hash_leaf_bytes(b"a");
        let right = hash_leaf_bytes(b"b");
        let mut concat = Vec::with_capacity(64);
        concat.extend_from_slice(&left);
        concat.extend_from_slice(&right);
        let leaf_of_concat = hash_leaf_bytes(&concat);
        let internal_ab = hash_node_bytes(&left, &right);
        assert_ne!(leaf_of_concat, internal_ab);
    }

    #[test]
    fn aep_perf_001_merkle_frontier_matches_compute_root() {
        let mut frontier = MerkleFrontier::new();
        let mut leaves: Vec<String> = Vec::new();
        assert_eq!(frontier.root_hex(), compute_root(&leaves));
        assert!(frontier.is_empty());
        for i in 0..35 {
            let item = format!("leaf-vertex-{i}");
            frontier.push_leaf(item.as_bytes());
            leaves.push(item);
            assert_eq!(frontier.len(), leaves.len());
            assert_eq!(
                frontier.root_hex(),
                compute_root(&leaves),
                "mismatch at n={}",
                i + 1
            );
        }
        assert_eq!(
            MerkleFrontier::from_entries(&leaves).root_hex(),
            compute_root(&leaves)
        );
    }
}
