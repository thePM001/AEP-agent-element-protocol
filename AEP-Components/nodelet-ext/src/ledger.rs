//! Bounded, checkpointed hash-chained RFC 6962 Merkle Evidence Ledger backed strictly by
//! `HostCrypto` (`aep:nodelet-ext/evidence-ledger`).
//!
//! Uses a continuous compact RFC 6962 Merkle frontier (at most 64 subtree peaks across `u64::MAX`
//! leaves) for `O(log N)` appends and exact rightmost-leaf inclusion proofs, while bounding raw
//! retained leaf hashes to `max_window_leaves` (evicted only after sealing an [`EpochCheckpoint`])
//! and bounding retained checkpoints to `max_checkpoints` (linked by `prev_checkpoint_hash_hex`).

use crate::host::HostCrypto;
use crate::json::JsonValue;
use crate::sha256::decode_hex;
use std::collections::{BTreeMap, VecDeque};

/// Genesis chain and checkpoint hash (64 ASCII zeroes).
pub const GENESIS_CHAIN_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Default maximum number of raw leaf hashes retained per unsealed epoch window.
pub const DEFAULT_MAX_WINDOW_LEAVES: usize = 4096;

/// Default maximum number of sealed [`EpochCheckpoint`] records retained in memory.
pub const DEFAULT_MAX_CHECKPOINTS: usize = 64;

/// Maximum height count of an RFC 6962 frontier for a 64-bit leaf counter.
pub const MAX_FRONTIER_PEAKS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofStep {
    pub sibling_hex: String,
    pub sibling_is_right: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerReceipt {
    pub leaf_index: u64,
    pub tree_size: u64,
    pub element_id: String,
    pub pulse_slot: u64,
    pub leaf_hex: String,
    pub prev_chain_hash_hex: String,
    pub chain_hash_hex: String,
    pub merkle_root_hex: String,
    pub inclusion_path: Vec<ProofStep>,
}

impl LedgerReceipt {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert(
            "leaf_index".to_string(),
            JsonValue::Int(self.leaf_index as i64),
        );
        obj.insert(
            "tree_size".to_string(),
            JsonValue::Int(self.tree_size as i64),
        );
        obj.insert(
            "element_id".to_string(),
            JsonValue::Str(self.element_id.clone()),
        );
        obj.insert(
            "pulse_slot".to_string(),
            JsonValue::Int(self.pulse_slot as i64),
        );
        obj.insert(
            "leaf_hex".to_string(),
            JsonValue::Str(self.leaf_hex.clone()),
        );
        obj.insert(
            "prev_chain_hash_hex".to_string(),
            JsonValue::Str(self.prev_chain_hash_hex.clone()),
        );
        obj.insert(
            "chain_hash_hex".to_string(),
            JsonValue::Str(self.chain_hash_hex.clone()),
        );
        obj.insert(
            "merkle_root_hex".to_string(),
            JsonValue::Str(self.merkle_root_hex.clone()),
        );
        let path_items = self
            .inclusion_path
            .iter()
            .map(|step| {
                let mut s = BTreeMap::new();
                s.insert(
                    "sibling_hex".to_string(),
                    JsonValue::Str(step.sibling_hex.clone()),
                );
                s.insert(
                    "sibling_is_right".to_string(),
                    JsonValue::Bool(step.sibling_is_right),
                );
                JsonValue::Object(s)
            })
            .collect();
        obj.insert("inclusion_path".to_string(), JsonValue::Array(path_items));
        JsonValue::Object(obj)
    }
}

/// Sealed epoch checkpoint binding a closed leaf interval, its cumulative RFC 6962 Merkle root,
/// its trailing hash-chain link and the preceding checkpoint digest before raw leaves are evicted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochCheckpoint {
    pub epoch: u64,
    pub start_leaf_index: u64,
    pub end_leaf_index: u64,
    pub leaf_count: u64,
    pub prev_checkpoint_hash_hex: String,
    pub merkle_root_hex: String,
    pub last_chain_hash_hex: String,
    pub checkpoint_hash_hex: String,
}

impl EpochCheckpoint {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("epoch".to_string(), JsonValue::Int(self.epoch as i64));
        obj.insert(
            "start_leaf_index".to_string(),
            JsonValue::Int(self.start_leaf_index as i64),
        );
        obj.insert(
            "end_leaf_index".to_string(),
            JsonValue::Int(self.end_leaf_index as i64),
        );
        obj.insert(
            "leaf_count".to_string(),
            JsonValue::Int(self.leaf_count as i64),
        );
        obj.insert(
            "prev_checkpoint_hash_hex".to_string(),
            JsonValue::Str(self.prev_checkpoint_hash_hex.clone()),
        );
        obj.insert(
            "merkle_root_hex".to_string(),
            JsonValue::Str(self.merkle_root_hex.clone()),
        );
        obj.insert(
            "last_chain_hash_hex".to_string(),
            JsonValue::Str(self.last_chain_hash_hex.clone()),
        );
        obj.insert(
            "checkpoint_hash_hex".to_string(),
            JsonValue::Str(self.checkpoint_hash_hex.clone()),
        );
        JsonValue::Object(obj)
    }
}

/// RFC 6962 leaf hash: `SHA-256(0x00 || payload)`.
#[must_use]
pub fn rfc6962_leaf_hash_hex(payload: &[u8], crypto: &dyn HostCrypto) -> String {
    let mut buf = Vec::with_capacity(1 + payload.len());
    buf.push(0x00);
    buf.extend_from_slice(payload);
    crypto.sha256_hex(&buf)
}

/// RFC 6962 internal node hash: `SHA-256(0x01 || left_bytes || right_bytes)`.
pub fn rfc6962_node_hash_hex(
    left_hex: &str,
    right_hex: &str,
    crypto: &dyn HostCrypto,
) -> Result<String, &'static str> {
    let left = decode_hex(left_hex)?;
    let right = decode_hex(right_hex)?;
    if left.len() != 32 || right.len() != 32 {
        return Err("RFC 6962 node children must be 32-byte digests");
    }
    let mut buf = Vec::with_capacity(65);
    buf.push(0x01);
    buf.extend_from_slice(&left);
    buf.extend_from_slice(&right);
    Ok(crypto.sha256_hex(&buf))
}

/// Compute hash-chain link binding `prev_chain_hash`, `leaf_hex`, `element_id` and `pulse_slot`.
#[must_use]
pub fn compute_chain_hash_hex(
    prev_chain_hash_hex: &str,
    leaf_hex: &str,
    element_id: &str,
    pulse_slot: u64,
    crypto: &dyn HostCrypto,
) -> String {
    let input = format!(
        "aep-nodelet-ext.chain.v1|{prev_chain_hash_hex}|{leaf_hex}|{element_id}|{pulse_slot}"
    );
    crypto.sha256_hex(input.as_bytes())
}

/// Compute canonical SHA-256 digest binding all fields of an [`EpochCheckpoint`].
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn compute_checkpoint_hash_hex(
    epoch: u64,
    start_leaf_index: u64,
    end_leaf_index: u64,
    leaf_count: u64,
    prev_checkpoint_hash_hex: &str,
    merkle_root_hex: &str,
    last_chain_hash_hex: &str,
    crypto: &dyn HostCrypto,
) -> String {
    let input = format!(
        "aep-nodelet-ext.checkpoint.v1|{epoch}|{start_leaf_index}|{end_leaf_index}|{leaf_count}|{prev_checkpoint_hash_hex}|{merkle_root_hex}|{last_chain_hash_hex}"
    );
    crypto.sha256_hex(input.as_bytes())
}

/// Verify an [`EpochCheckpoint`] digest and interval arithmetic in constant time.
#[must_use]
pub fn verify_checkpoint(checkpoint: &EpochCheckpoint, crypto: &dyn HostCrypto) -> bool {
    if checkpoint.leaf_count == 0
        || checkpoint.end_leaf_index <= checkpoint.start_leaf_index
        || checkpoint.end_leaf_index - checkpoint.start_leaf_index != checkpoint.leaf_count
    {
        return false;
    }
    let expected = compute_checkpoint_hash_hex(
        checkpoint.epoch,
        checkpoint.start_leaf_index,
        checkpoint.end_leaf_index,
        checkpoint.leaf_count,
        &checkpoint.prev_checkpoint_hash_hex,
        &checkpoint.merkle_root_hex,
        &checkpoint.last_chain_hash_hex,
        crypto,
    );
    crypto.constant_time_eq(
        expected.as_bytes(),
        checkpoint.checkpoint_hash_hex.as_bytes(),
    )
}

/// Verify a contiguous sequence of [`EpochCheckpoint`] records from `anchor_prev_hash` (or
/// [`GENESIS_CHAIN_HASH`] when checking from epoch 0).
#[must_use]
pub fn verify_checkpoint_chain(
    checkpoints: &[EpochCheckpoint],
    anchor_prev_hash: Option<&str>,
    crypto: &dyn HostCrypto,
) -> bool {
    let mut expected_prev = anchor_prev_hash.map(str::to_string);
    let mut prev_end: Option<u64> = None;
    let mut prev_epoch: Option<u64> = None;
    for cp in checkpoints {
        if !verify_checkpoint(cp, crypto) {
            return false;
        }
        if let Some(ref anchor) = expected_prev {
            if !crypto.constant_time_eq(anchor.as_bytes(), cp.prev_checkpoint_hash_hex.as_bytes()) {
                return false;
            }
        }
        if let Some(end) = prev_end {
            if cp.start_leaf_index != end {
                return false;
            }
        }
        if let Some(ep) = prev_epoch {
            if cp.epoch != ep.saturating_add(1) {
                return false;
            }
        }
        expected_prev = Some(cp.checkpoint_hash_hex.clone());
        prev_end = Some(cp.end_leaf_index);
        prev_epoch = Some(cp.epoch);
    }
    true
}

/// Verify a `LedgerReceipt` deterministically across both its hash chain and RFC 6962 Merkle path.
#[must_use]
pub fn assemble_and_verify_receipt(receipt: &LedgerReceipt, crypto: &dyn HostCrypto) -> bool {
    if receipt.tree_size == 0 || receipt.leaf_index >= receipt.tree_size {
        return false;
    }
    let expected_chain = compute_chain_hash_hex(
        &receipt.prev_chain_hash_hex,
        &receipt.leaf_hex,
        &receipt.element_id,
        receipt.pulse_slot,
        crypto,
    );
    if !crypto.constant_time_eq(expected_chain.as_bytes(), receipt.chain_hash_hex.as_bytes()) {
        return false;
    }

    let mut acc = receipt.leaf_hex.clone();
    for step in &receipt.inclusion_path {
        let next = if step.sibling_is_right {
            rfc6962_node_hash_hex(&acc, &step.sibling_hex, crypto)
        } else {
            rfc6962_node_hash_hex(&step.sibling_hex, &acc, crypto)
        };
        let Ok(hashed) = next else {
            return false;
        };
        acc = hashed;
    }
    crypto.constant_time_eq(acc.as_bytes(), receipt.merkle_root_hex.as_bytes())
}

/// Bounded in-memory RFC 6962 Evidence Ledger backed by `HostCrypto`.
///
/// Memory footprint is bounded by `max_window_leaves` (active unsealed leaf hashes),
/// `max_checkpoints` (sealed epoch checkpoints) and at most 64 RFC 6962 frontier subtree peaks.
#[derive(Clone, Debug)]
pub struct EvidenceLedger {
    frontier: Vec<(usize, String)>,
    window_leaves: VecDeque<String>,
    checkpoints: VecDeque<EpochCheckpoint>,
    total_leaves: u64,
    next_epoch: u64,
    epoch_start_index: u64,
    last_chain_hash: String,
    last_checkpoint_hash: String,
    evicted_leaves: u64,
    evicted_checkpoints: u64,
    max_window_leaves: usize,
    max_checkpoints: usize,
}

impl Default for EvidenceLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl EvidenceLedger {
    #[must_use]
    pub fn new() -> Self {
        Self::with_bounds(DEFAULT_MAX_WINDOW_LEAVES, DEFAULT_MAX_CHECKPOINTS)
    }

    /// Construct a ledger with explicit epoch leaf window and checkpoint retention bounds.
    /// Both bounds are clamped to at least 1 so appends remain bounded and verifiable.
    #[must_use]
    pub fn with_bounds(max_window_leaves: usize, max_checkpoints: usize) -> Self {
        let max_window_leaves = max_window_leaves.max(1);
        let max_checkpoints = max_checkpoints.max(1);
        Self {
            frontier: Vec::with_capacity(MAX_FRONTIER_PEAKS.min(16)),
            window_leaves: VecDeque::new(),
            checkpoints: VecDeque::new(),
            total_leaves: 0,
            next_epoch: 0,
            epoch_start_index: 0,
            last_chain_hash: GENESIS_CHAIN_HASH.to_string(),
            last_checkpoint_hash: GENESIS_CHAIN_HASH.to_string(),
            evicted_leaves: 0,
            evicted_checkpoints: 0,
            max_window_leaves,
            max_checkpoints,
        }
    }

    /// Total cumulative number of leaves appended since genesis.
    #[must_use]
    pub fn total_leaves(&self) -> u64 {
        self.total_leaves
    }

    /// Total cumulative leaves appended (clamped to `usize::MAX` on narrow targets).
    #[must_use]
    pub fn len(&self) -> usize {
        usize::try_from(self.total_leaves).unwrap_or(usize::MAX)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.total_leaves == 0
    }

    /// Number of raw leaf hashes currently held in the unsealed epoch window.
    #[must_use]
    pub fn retained_leaves(&self) -> usize {
        self.window_leaves.len()
    }

    /// Number of raw leaf hashes evicted after their epoch checkpoint was sealed.
    #[must_use]
    pub fn evicted_leaves(&self) -> u64 {
        self.evicted_leaves
    }

    /// Number of active compact RFC 6962 frontier subtree peaks (always `<= 64`).
    #[must_use]
    pub fn frontier_len(&self) -> usize {
        self.frontier.len()
    }

    /// Configured epoch leaf window ceiling.
    #[must_use]
    pub fn max_window_leaves(&self) -> usize {
        self.max_window_leaves
    }

    /// Configured retained checkpoint ceiling.
    #[must_use]
    pub fn max_checkpoints(&self) -> usize {
        self.max_checkpoints
    }

    /// Retained sealed epoch checkpoints in ascending epoch order.
    #[must_use]
    pub fn checkpoints(&self) -> &VecDeque<EpochCheckpoint> {
        &self.checkpoints
    }

    /// Number of sealed checkpoints dropped after chaining into newer checkpoints.
    #[must_use]
    pub fn evicted_checkpoints(&self) -> u64 {
        self.evicted_checkpoints
    }

    /// Latest hash-chain digest (or [`GENESIS_CHAIN_HASH`] when empty).
    #[must_use]
    pub fn last_chain_hash_hex(&self) -> &str {
        &self.last_chain_hash
    }

    /// Latest sealed checkpoint digest (or [`GENESIS_CHAIN_HASH`] prior to first rollover).
    #[must_use]
    pub fn last_checkpoint_hash_hex(&self) -> &str {
        &self.last_checkpoint_hash
    }

    /// Compute the current cumulative RFC 6962 Merkle root from the `O(log N)` frontier.
    #[must_use]
    pub fn merkle_root_hex(&self, crypto: &dyn HostCrypto) -> String {
        fold_frontier_root(&self.frontier, crypto)
    }

    /// Seal and return an [`EpochCheckpoint`] covering all currently unsealed window leaves,
    /// then evict those raw leaves while preserving the continuous Merkle frontier and chain hash.
    /// Returns `None` if no unsealed leaves are present.
    pub fn seal_checkpoint(&mut self, crypto: &dyn HostCrypto) -> Option<EpochCheckpoint> {
        if self.window_leaves.is_empty() {
            return None;
        }
        let merkle_root_hex = fold_frontier_root(&self.frontier, crypto);
        Some(self.seal_checkpoint_with_root(merkle_root_hex, crypto))
    }

    fn seal_checkpoint_with_root(
        &mut self,
        merkle_root_hex: String,
        crypto: &dyn HostCrypto,
    ) -> EpochCheckpoint {
        let leaf_count = self.window_leaves.len() as u64;
        let epoch = self.next_epoch;
        let start_leaf_index = self.epoch_start_index;
        let end_leaf_index = start_leaf_index.saturating_add(leaf_count);
        let prev_checkpoint_hash_hex = self.last_checkpoint_hash.clone();
        let last_chain_hash_hex = self.last_chain_hash.clone();
        let checkpoint_hash_hex = compute_checkpoint_hash_hex(
            epoch,
            start_leaf_index,
            end_leaf_index,
            leaf_count,
            &prev_checkpoint_hash_hex,
            &merkle_root_hex,
            &last_chain_hash_hex,
            crypto,
        );
        let cp = EpochCheckpoint {
            epoch,
            start_leaf_index,
            end_leaf_index,
            leaf_count,
            prev_checkpoint_hash_hex,
            merkle_root_hex,
            last_chain_hash_hex,
            checkpoint_hash_hex: checkpoint_hash_hex.clone(),
        };
        self.last_checkpoint_hash = checkpoint_hash_hex;
        self.next_epoch = self.next_epoch.saturating_add(1);
        self.epoch_start_index = end_leaf_index;
        self.checkpoints.push_back(cp.clone());
        while self.checkpoints.len() > self.max_checkpoints {
            self.checkpoints.pop_front();
            self.evicted_checkpoints = self.evicted_checkpoints.saturating_add(1);
        }
        self.window_leaves.clear();
        self.evicted_leaves = self.evicted_leaves.saturating_add(leaf_count);
        cp
    }

    /// Append one canonical event payload and return its verifiable RFC 6962 `LedgerReceipt`.
    pub fn append(
        &mut self,
        element_id: &str,
        pulse_slot: u64,
        canonical_event_payload: &[u8],
        crypto: &dyn HostCrypto,
    ) -> LedgerReceipt {
        let leaf_hex = rfc6962_leaf_hash_hex(canonical_event_payload, crypto);
        let leaf_index = self.total_leaves;
        let tree_size = leaf_index.saturating_add(1);

        // For the rightmost leaf in an RFC 6962 tree of size n + 1, the inclusion path consists of
        // the maximal power-of-two left subtree peaks in ascending height order (frontier reversed).
        let mut inclusion_path = Vec::with_capacity(self.frontier.len());
        let mut merkle_root_hex = leaf_hex.clone();
        for (_, peak_hash) in self.frontier.iter().rev() {
            inclusion_path.push(ProofStep {
                sibling_hex: peak_hash.clone(),
                sibling_is_right: false,
            });
            merkle_root_hex = rfc6962_node_hash_hex(peak_hash, &merkle_root_hex, crypto)
                .unwrap_or_else(|_| GENESIS_CHAIN_HASH.to_string());
        }

        // Advance the compact RFC 6962 frontier by carrying equal-height merges upward.
        let mut carry_h = 0usize;
        let mut carry_hash = leaf_hex.clone();
        while let Some((top_h, _)) = self.frontier.last() {
            if *top_h != carry_h {
                break;
            }
            if let Some((_, left_hash)) = self.frontier.pop() {
                carry_hash = rfc6962_node_hash_hex(&left_hash, &carry_hash, crypto)
                    .unwrap_or_else(|_| GENESIS_CHAIN_HASH.to_string());
                carry_h += 1;
            }
        }
        self.frontier.push((carry_h, carry_hash));
        self.total_leaves = tree_size;

        let prev_chain_hash_hex = self.last_chain_hash.clone();
        let chain_hash_hex = compute_chain_hash_hex(
            &prev_chain_hash_hex,
            &leaf_hex,
            element_id,
            pulse_slot,
            crypto,
        );
        self.last_chain_hash = chain_hash_hex.clone();

        self.window_leaves.push_back(leaf_hex.clone());
        if self.window_leaves.len() >= self.max_window_leaves {
            let _ = self.seal_checkpoint_with_root(merkle_root_hex.clone(), crypto);
        }

        LedgerReceipt {
            leaf_index,
            tree_size,
            element_id: element_id.to_string(),
            pulse_slot,
            leaf_hex,
            prev_chain_hash_hex,
            chain_hash_hex,
            merkle_root_hex,
            inclusion_path,
        }
    }
}

fn fold_frontier_root(frontier: &[(usize, String)], crypto: &dyn HostCrypto) -> String {
    let mut iter = frontier.iter().rev();
    let Some((_, first)) = iter.next() else {
        return GENESIS_CHAIN_HASH.to_string();
    };
    let mut acc = first.clone();
    for (_, left) in iter {
        acc = rfc6962_node_hash_hex(left, &acc, crypto)
            .unwrap_or_else(|_| GENESIS_CHAIN_HASH.to_string());
    }
    acc
}
