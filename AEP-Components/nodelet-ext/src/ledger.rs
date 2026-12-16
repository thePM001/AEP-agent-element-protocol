//! Hash-chained RFC 6962 Merkle Evidence Ledger backed strictly by `HostCrypto`
//! (`aep:nodelet-ext/evidence-ledger`).

use crate::host::HostCrypto;
use crate::json::JsonValue;
use crate::sha256::decode_hex;
use std::collections::BTreeMap;

/// Genesis chain hash (64 ASCII zeroes).
pub const GENESIS_CHAIN_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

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

/// Append-only in-memory RFC 6962 Evidence Ledger backed by `HostCrypto`.
#[derive(Clone, Debug, Default)]
pub struct EvidenceLedger {
    leaves: Vec<String>,
    last_chain_hash: String,
}

impl EvidenceLedger {
    #[must_use]
    pub fn new() -> Self {
        Self {
            leaves: Vec::new(),
            last_chain_hash: GENESIS_CHAIN_HASH.to_string(),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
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
        let leaf_index = self.leaves.len() as u64;
        self.leaves.push(leaf_hex.clone());
        let tree_size = self.leaves.len() as u64;

        let prev_chain_hash_hex = self.last_chain_hash.clone();
        let chain_hash_hex = compute_chain_hash_hex(
            &prev_chain_hash_hex,
            &leaf_hex,
            element_id,
            pulse_slot,
            crypto,
        );
        self.last_chain_hash = chain_hash_hex.clone();

        let (merkle_root_hex, inclusion_path) =
            build_merkle_root_and_proof(&self.leaves, leaf_index as usize, crypto);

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

fn largest_power_of_two_less_than(n: usize) -> usize {
    let mut p = 1usize;
    while (p << 1) < n {
        p <<= 1;
    }
    p
}

fn merkle_root_slice(leaves: &[String], crypto: &dyn HostCrypto) -> String {
    match leaves.len() {
        0 => GENESIS_CHAIN_HASH.to_string(),
        1 => leaves[0].clone(),
        n => {
            let split = largest_power_of_two_less_than(n);
            let left = merkle_root_slice(&leaves[..split], crypto);
            let right = merkle_root_slice(&leaves[split..], crypto);
            rfc6962_node_hash_hex(&left, &right, crypto)
                .unwrap_or_else(|_| GENESIS_CHAIN_HASH.to_string())
        }
    }
}

fn merkle_proof_slice(
    leaves: &[String],
    index: usize,
    crypto: &dyn HostCrypto,
    out: &mut Vec<ProofStep>,
) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let split = largest_power_of_two_less_than(n);
    if index < split {
        merkle_proof_slice(&leaves[..split], index, crypto, out);
        let right_root = merkle_root_slice(&leaves[split..], crypto);
        out.push(ProofStep {
            sibling_hex: right_root,
            sibling_is_right: true,
        });
    } else {
        merkle_proof_slice(&leaves[split..], index - split, crypto, out);
        let left_root = merkle_root_slice(&leaves[..split], crypto);
        out.push(ProofStep {
            sibling_hex: left_root,
            sibling_is_right: false,
        });
    }
}

fn build_merkle_root_and_proof(
    leaves: &[String],
    index: usize,
    crypto: &dyn HostCrypto,
) -> (String, Vec<ProofStep>) {
    let root = merkle_root_slice(leaves, crypto);
    let mut steps = Vec::new();
    merkle_proof_slice(leaves, index, crypto, &mut steps);
    (root, steps)
}
