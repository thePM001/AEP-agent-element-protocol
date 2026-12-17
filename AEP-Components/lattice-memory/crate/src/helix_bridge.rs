//! Pure-Rust Coupled Double-Helix anchor bridge for Lattice Memory domains.
//!
//! Anchors verified Lattice Memory domain chains (`admit.*`, `intent`, `graph`, `dynaep.*`)
//! into Strand A (`G_E`) as `memory:anchor` vertices with 5-axis [`HelixCoords`] and seals
//! Strand B (`G_V`) `MerkleCheckpoint` verification rungs carrying RFC 6962 domain-separated
//! Merkle roots, positional inclusion proofs, Kahn union-graph acyclicity checks and dual
//! detached post-quantum ML-DSA-65 witness signatures (`aep-lattice-crypto`, zero C/SQLite).

use crate::error::MemoryError;
use crate::model::{DomainVerify, MemoryBackend, RecordQuery, DEFAULT_PAGE_BYTES};
use aep_lattice_crypto::{
    generate_sign_keypair, mldsa65_sign_detached, mldsa65_verify_detached, SignKeypair,
};
use aep_lattice_memory_core::merkle::{
    decode_hex, decode_hex32, merkle_leaf_hash, merkle_root_from_leaf_hashes,
    verify_positional_audit_path, MemoryInclusionProof,
};
use aep_lattice_memory_core::{canonical_json, format_unix_iso, sha256};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

fn ct_eq_hex(a_hex: &str, b_hex: &str) -> bool {
    let (Some(a), Some(b)) = (decode_hex(a_hex.trim()), decode_hex(b_hex.trim())) else {
        return false;
    };
    if a.is_empty() || a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// 5-axis product-poset coordinates on the Coupled Double-Helix Dual-DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelixCoords {
    pub helical_turn: u64,
    pub causal_depth: u64,
    pub strand_index: u8,
    pub branch_lane: u32,
    pub epoch: u64,
}

/// Pure-Rust post-quantum ML-DSA-65 witness keypair for Strand B verification rungs.
#[derive(Debug, Clone)]
pub struct MemoryWitnessKey {
    pub witness_id: String,
    pub public_hex: String,
    keypair: SignKeypair,
}

impl MemoryWitnessKey {
    pub fn generate(witness_id: &str) -> Self {
        let keypair = generate_sign_keypair();
        let public_hex = hex::encode(&keypair.public);
        MemoryWitnessKey {
            witness_id: witness_id.to_string(),
            public_hex,
            keypair,
        }
    }

    pub fn sign(&self, message: &[u8]) -> Result<WitnessSignature, MemoryError> {
        let sig = mldsa65_sign_detached(message, &self.keypair)
            .map_err(|e| MemoryError::Corrupt(format!("ML-DSA-65 witness sign failed: {e}")))?;
        Ok(WitnessSignature {
            witness_id: self.witness_id.clone(),
            algorithm: String::from("ML-DSA-65"),
            public_key_hex: self.public_hex.clone(),
            signature_hex: hex::encode(sig),
        })
    }
}

/// Detached ML-DSA-65 witness signature attached to a Strand B verification rung.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessSignature {
    pub witness_id: String,
    pub algorithm: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

/// Strand A (`G_E`) `memory:anchor` vertex inside [`MemoryHelixLedger`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelixAnchorEntry {
    pub vertex_id: String,
    pub ts: String,
    pub actor_id: String,
    pub entry_type: String,
    pub parents: Vec<String>,
    pub anchor_verif_id: Option<String>,
    pub coords: HelixCoords,
    pub state_ref: String,
    pub policy_scope_hash: Option<String>,
    pub data: serde_json::Value,
}

/// Strand B (`G_V`) `MerkleCheckpoint` verification rung inside [`MemoryHelixLedger`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelixVerificationRung {
    pub verif_id: String,
    pub ts: String,
    pub helical_turn: u64,
    pub covered_count: usize,
    pub entry_frontier: Vec<String>,
    pub verif_parents: Vec<String>,
    pub merkle_root: String,
    pub metadata: serde_json::Value,
    pub signatures: Vec<WitnessSignature>,
}

/// Verification summary produced by [`MemoryHelixLedger::verify_helix`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelixVerifyReport {
    pub valid: bool,
    pub acyclic_union: bool,
    pub effective_quorum: usize,
    pub errors: Vec<String>,
}

/// In-memory pure-Rust Coupled Double-Helix Dual-DAG container (`G_E` braided with `G_V`).
#[derive(Debug, Clone)]
pub struct MemoryHelixLedger {
    pub session_id: String,
    pub max_unverified_pitch: Option<u64>,
    pub entries: Vec<HelixAnchorEntry>,
    pub rungs: Vec<HelixVerificationRung>,
}

impl MemoryHelixLedger {
    pub fn new(session_id: &str, max_unverified_pitch: Option<u64>) -> Result<Self, MemoryError> {
        if session_id.trim().is_empty() {
            return Err(MemoryError::Corrupt(String::from(
                "session_id must be non-empty",
            )));
        }
        Ok(MemoryHelixLedger {
            session_id: session_id.to_string(),
            max_unverified_pitch,
            entries: Vec::new(),
            rungs: Vec::new(),
        })
    }

    pub fn verify_helix(
        &self,
        min_quorum: usize,
        trusted_witness_keys: &BTreeMap<String, String>,
    ) -> HelixVerifyReport {
        let mut errors = Vec::new();

        // Build union DAG over Strand A entries and Strand B rungs and check acyclicity via Kahn's algorithm.
        let mut nodes: BTreeSet<String> = BTreeSet::new();
        let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut indeg: BTreeMap<String, usize> = BTreeMap::new();

        for e in &self.entries {
            if !nodes.insert(e.vertex_id.clone()) {
                errors.push(format!("duplicate entry vertex {}", e.vertex_id));
            }
            indeg.entry(e.vertex_id.clone()).or_insert(0);
        }
        for r in &self.rungs {
            if !nodes.insert(r.verif_id.clone()) {
                errors.push(format!("duplicate verif vertex {}", r.verif_id));
            }
            indeg.entry(r.verif_id.clone()).or_insert(0);
        }

        let mut add_edge = |from: &str, to: &str, errs: &mut Vec<String>| {
            if !nodes.contains(from) {
                errs.push(format!("missing parent vertex {from}"));
                return;
            }
            adj.entry(from.to_string())
                .or_default()
                .push(to.to_string());
            *indeg.entry(to.to_string()).or_insert(0) += 1;
        };

        for e in &self.entries {
            for p in &e.parents {
                add_edge(p, &e.vertex_id, &mut errors);
            }
            if let Some(av) = &e.anchor_verif_id {
                add_edge(av, &e.vertex_id, &mut errors);
            }
        }
        for r in &self.rungs {
            for f in &r.entry_frontier {
                add_edge(f, &r.verif_id, &mut errors);
            }
            for vp in &r.verif_parents {
                add_edge(vp, &r.verif_id, &mut errors);
            }
        }

        let mut queue: VecDeque<String> = indeg
            .iter()
            .filter(|(_, &d)| d == 0)
            .map(|(k, _)| k.clone())
            .collect();
        let mut visited = 0usize;
        while let Some(u) = queue.pop_front() {
            visited += 1;
            if let Some(children) = adj.get(&u) {
                for v in children {
                    if let Some(d) = indeg.get_mut(v) {
                        *d -= 1;
                        if *d == 0 {
                            queue.push_back(v.clone());
                        }
                    }
                }
            }
        }
        let acyclic_union = visited == nodes.len();
        if !acyclic_union {
            errors.push(String::from("cycle detected in Double-Helix union graph"));
        }

        let mut min_effective_quorum = if self.rungs.is_empty() { 0 } else { usize::MAX };
        for r in &self.rungs {
            let leaf_hashes: Vec<[u8; 32]> = self
                .entries
                .iter()
                .take(r.covered_count)
                .map(|e| merkle_leaf_hash(e.vertex_id.as_bytes()))
                .collect();
            let expected_root = hex::encode(merkle_root_from_leaf_hashes(&leaf_hashes));
            if expected_root != r.merkle_root {
                errors.push(format!("merkle_root mismatch on rung {}", r.verif_id));
            }

            let mut verified_signers = BTreeSet::new();
            for sig in &r.signatures {
                let Some(trusted_pub_hex) = trusted_witness_keys.get(&sig.witness_id) else {
                    continue;
                };
                if !ct_eq_hex(trusted_pub_hex, &sig.public_key_hex) {
                    errors.push(format!("witness key mismatch for {}", sig.witness_id));
                    continue;
                }
                let (Some(pub_bytes), Some(sig_bytes)) =
                    (decode_hex(trusted_pub_hex), decode_hex(&sig.signature_hex))
                else {
                    errors.push(format!("malformed hex signature on {}", sig.witness_id));
                    continue;
                };
                if mldsa65_verify_detached(r.verif_id.as_bytes(), &sig_bytes, &pub_bytes).is_ok() {
                    verified_signers.insert(sig.witness_id.clone());
                } else {
                    errors.push(format!(
                        "ML-DSA-65 signature verification failed for {}",
                        sig.witness_id
                    ));
                }
            }
            if verified_signers.len() < min_quorum {
                errors.push(format!(
                    "quorum {} below required {} on rung {}",
                    verified_signers.len(),
                    min_quorum,
                    r.verif_id
                ));
            }
            min_effective_quorum = min_effective_quorum.min(verified_signers.len());
        }
        if min_effective_quorum == usize::MAX {
            min_effective_quorum = 0;
        }

        HelixVerifyReport {
            valid: errors.is_empty() && acyclic_union,
            acyclic_union,
            effective_quorum: min_effective_quorum,
            errors,
        }
    }
}

/// Portable offline-verifiable receipt proving that a Lattice Memory domain anchor was
/// committed to Strand A and sealed by a dual-witness ML-DSA-65 Strand B verification rung.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryHelixReceipt {
    pub session_id: String,
    pub domain: String,
    pub records: u64,
    pub attractors: u64,
    pub head_hash_hex: String,
    pub domain_records_merkle_root: String,
    pub entry_vertex_id: String,
    pub entry_leaf_index: u64,
    pub entry_tree_size: u64,
    pub verif_vertex_id: String,
    pub helical_turn: u64,
    pub causal_depth: u64,
    pub coords: HelixCoords,
    pub inclusion_proof: Vec<String>,
    pub verif_merkle_root: String,
    pub primary_witness_id: String,
    pub primary_public_key_hex: String,
    pub secondary_witness_id: String,
    pub secondary_public_key_hex: String,
}

fn collect_domain_record_hashes(
    backend: &dyn MemoryBackend,
    domain: &str,
) -> Result<Vec<[u8; 32]>, MemoryError> {
    let mut hashes = Vec::new();
    let mut cursor = None;
    loop {
        let query = RecordQuery {
            domain: Some(domain),
            element_id: None,
            accepted: None,
            after: cursor.as_ref(),
            limit: 1_000,
            max_bytes: DEFAULT_PAGE_BYTES,
        };
        let page = backend.records(&query)?;
        for rec in &page.records {
            hashes.push(merkle_leaf_hash(&rec.hash));
        }
        match page.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    Ok(hashes)
}

/// Anchor every verified domain of `backend` into `ledger`, sealing one dual-signed
/// post-quantum ML-DSA-65 Strand B verification rung across the resulting Strand A frontier.
pub fn anchor_store_to_helix(
    backend: &mut dyn MemoryBackend,
    ledger: &mut MemoryHelixLedger,
    actor_id: &str,
    primary_key: &MemoryWitnessKey,
    secondary_key: &MemoryWitnessKey,
    recorded_at_unix: i64,
    policy_scope_hash: Option<&str>,
) -> Result<Vec<MemoryHelixReceipt>, MemoryError> {
    let report = backend.verify()?;
    let ts_iso = format_unix_iso(recorded_at_unix);
    let scope = policy_scope_hash.map(str::to_string);

    let domains: Vec<DomainVerify> = if report.domains.is_empty() {
        vec![DomainVerify {
            domain: String::from("admit"),
            records: 0,
            attractors: 0,
            head_hash: aep_lattice_memory_core::genesis_hash(),
        }]
    } else {
        report.domains
    };

    let next_turn = ledger.rungs.len() as u64 + 1;
    let last_rung_id = ledger.rungs.last().map(|r| r.verif_id.clone());
    let mut staged: Vec<(DomainVerify, String, String, HelixCoords)> =
        Vec::with_capacity(domains.len());

    for (lane, dom) in domains.into_iter().enumerate() {
        let record_leaf_hashes = if dom.records > 0 {
            collect_domain_record_hashes(backend, &dom.domain)?
        } else {
            Vec::new()
        };
        let domain_merkle_root = hex::encode(merkle_root_from_leaf_hashes(&record_leaf_hashes));
        let head_hex = hex::encode(dom.head_hash);
        let parents: Vec<String> = ledger
            .entries
            .last()
            .map(|e| vec![e.vertex_id.clone()])
            .unwrap_or_default();
        let causal_depth = ledger.entries.len() as u64 + 1;
        let coords = HelixCoords {
            helical_turn: next_turn,
            causal_depth,
            strand_index: 0,
            branch_lane: lane as u32,
            epoch: next_turn,
        };
        let data = json!({
            "domain": dom.domain,
            "records": dom.records,
            "attractors": dom.attractors,
            "head_hash": head_hex,
            "domain_records_merkle_root": domain_merkle_root,
        });
        let state_ref = format!("sha256:{head_hex}");
        let header_canon = canonical_json(&json!({
            "session_id": ledger.session_id,
            "ts": ts_iso,
            "actor_id": actor_id,
            "entry_type": "memory:anchor",
            "parents": parents,
            "anchor_verif_id": last_rung_id,
            "state_ref": state_ref,
            "policy_scope_hash": scope,
            "data": data,
        }));
        let vertex_id = format!("ge:{}", hex::encode(sha256(header_canon.as_bytes())));
        ledger.entries.push(HelixAnchorEntry {
            vertex_id: vertex_id.clone(),
            ts: ts_iso.clone(),
            actor_id: actor_id.to_string(),
            entry_type: String::from("memory:anchor"),
            parents,
            anchor_verif_id: last_rung_id.clone(),
            coords: coords.clone(),
            state_ref,
            policy_scope_hash: scope.clone(),
            data,
        });
        staged.push((dom, domain_merkle_root, vertex_id, coords));
    }

    let covered_count = ledger.entries.len();
    let entry_leaf_hashes: Vec<[u8; 32]> = ledger
        .entries
        .iter()
        .take(covered_count)
        .map(|e| merkle_leaf_hash(e.vertex_id.as_bytes()))
        .collect();
    let verif_merkle_root = hex::encode(merkle_root_from_leaf_hashes(&entry_leaf_hashes));
    let entry_frontier = ledger
        .entries
        .last()
        .map(|e| vec![e.vertex_id.clone()])
        .unwrap_or_default();
    let verif_parents = last_rung_id.into_iter().collect::<Vec<_>>();
    let metadata = json!({
        "component": "aep-lattice-memory",
        "anchored_domains": staged.len(),
    });
    let verif_canon = canonical_json(&json!({
        "session_id": ledger.session_id,
        "ts": ts_iso,
        "helical_turn": next_turn,
        "covered_count": covered_count,
        "entry_frontier": entry_frontier,
        "verif_parents": verif_parents,
        "merkle_root": verif_merkle_root,
        "metadata": metadata,
    }));
    let verif_id = format!("gv:{}", hex::encode(sha256(verif_canon.as_bytes())));

    let sig_primary = primary_key.sign(verif_id.as_bytes())?;
    let sig_secondary = secondary_key.sign(verif_id.as_bytes())?;

    ledger.rungs.push(HelixVerificationRung {
        verif_id: verif_id.clone(),
        ts: ts_iso,
        helical_turn: next_turn,
        covered_count,
        entry_frontier,
        verif_parents,
        merkle_root: verif_merkle_root.clone(),
        metadata,
        signatures: vec![sig_primary, sig_secondary],
    });

    let mut receipts = Vec::with_capacity(staged.len());
    for (dom, domain_merkle_root, entry_vertex_id, coords) in staged {
        let idx = ledger
            .entries
            .iter()
            .take(covered_count)
            .position(|e| e.vertex_id == entry_vertex_id)
            .ok_or_else(|| {
                MemoryError::Corrupt(format!(
                    "anchored entry {entry_vertex_id} missing from Strand B covered leaves"
                ))
            })?;
        let proof = MemoryInclusionProof::prove_from_leaf_hashes(&entry_leaf_hashes, idx)
            .ok_or_else(|| {
                MemoryError::Corrupt(String::from("failed to build RFC 6962 inclusion proof"))
            })?;
        receipts.push(MemoryHelixReceipt {
            session_id: ledger.session_id.clone(),
            domain: dom.domain,
            records: dom.records,
            attractors: dom.attractors,
            head_hash_hex: hex::encode(dom.head_hash),
            domain_records_merkle_root: domain_merkle_root,
            entry_vertex_id,
            entry_leaf_index: proof.leaf_index,
            entry_tree_size: proof.tree_size,
            verif_vertex_id: verif_id.clone(),
            helical_turn: next_turn,
            causal_depth: coords.causal_depth,
            coords,
            inclusion_proof: proof.audit_path.iter().map(hex::encode).collect(),
            verif_merkle_root: verif_merkle_root.clone(),
            primary_witness_id: primary_key.witness_id.clone(),
            primary_public_key_hex: primary_key.public_hex.clone(),
            secondary_witness_id: secondary_key.witness_id.clone(),
            secondary_public_key_hex: secondary_key.public_hex.clone(),
        });
    }
    Ok(receipts)
}

/// Verify a [`MemoryHelixReceipt`] against its [`MemoryHelixLedger`] and caller-pinned
/// `trusted_witness_keys`, enforcing RFC 6962 positional Merkle inclusion, rung root binding,
/// Kahn union-graph acyclicity and dual ML-DSA-65 quorum (`DENY on miss`).
pub fn verify_memory_helix_receipt(
    receipt: &MemoryHelixReceipt,
    ledger: &MemoryHelixLedger,
    trusted_witness_keys: &BTreeMap<String, String>,
) -> Result<HelixVerifyReport, MemoryError> {
    if trusted_witness_keys.len() < 2 {
        return Err(MemoryError::Corrupt(String::from(
            "receipt verification requires at least 2 trusted witness keys",
        )));
    }
    if receipt.primary_witness_id.trim().is_empty()
        || receipt.secondary_witness_id.trim().is_empty()
        || receipt.primary_witness_id == receipt.secondary_witness_id
    {
        return Err(MemoryError::Corrupt(String::from(
            "receipt must name two distinct non-empty witness IDs",
        )));
    }
    let Some(pinned_primary) = trusted_witness_keys.get(&receipt.primary_witness_id) else {
        return Err(MemoryError::Corrupt(format!(
            "untrusted primary witness {}",
            receipt.primary_witness_id
        )));
    };
    let Some(pinned_secondary) = trusted_witness_keys.get(&receipt.secondary_witness_id) else {
        return Err(MemoryError::Corrupt(format!(
            "untrusted secondary witness {}",
            receipt.secondary_witness_id
        )));
    };
    if !ct_eq_hex(pinned_primary, &receipt.primary_public_key_hex) {
        return Err(MemoryError::Corrupt(format!(
            "primary witness key mismatch for {}",
            receipt.primary_witness_id
        )));
    }
    if !ct_eq_hex(pinned_secondary, &receipt.secondary_public_key_hex) {
        return Err(MemoryError::Corrupt(format!(
            "secondary witness key mismatch for {}",
            receipt.secondary_witness_id
        )));
    }
    let Some(rung) = ledger
        .rungs
        .iter()
        .find(|r| r.verif_id == receipt.verif_vertex_id)
    else {
        return Err(MemoryError::Corrupt(format!(
            "receipt verif_vertex_id {} not found in ledger",
            receipt.verif_vertex_id
        )));
    };
    if rung.merkle_root != receipt.verif_merkle_root
        || (rung.covered_count as u64) != receipt.entry_tree_size
    {
        return Err(MemoryError::Corrupt(String::from(
            "receipt merkle root or tree size does not match ledger rung",
        )));
    }

    let leaf_hash = merkle_leaf_hash(receipt.entry_vertex_id.as_bytes());
    let expected_root = decode_hex32(&receipt.verif_merkle_root)
        .ok_or_else(|| MemoryError::Corrupt(String::from("invalid verif_merkle_root hex")))?;
    let mut audit_path = Vec::with_capacity(receipt.inclusion_proof.len());
    for step_hex in &receipt.inclusion_proof {
        let step = decode_hex32(step_hex)
            .ok_or_else(|| MemoryError::Corrupt(String::from("invalid inclusion_proof hex")))?;
        audit_path.push(step);
    }
    if !verify_positional_audit_path(
        &leaf_hash,
        receipt.entry_leaf_index,
        receipt.entry_tree_size,
        &audit_path,
        &expected_root,
    ) {
        return Err(MemoryError::Corrupt(format!(
            "RFC 6962 Merkle inclusion proof failed for {}",
            receipt.entry_vertex_id
        )));
    }

    let report = ledger.verify_helix(2, trusted_witness_keys);
    if !report.valid {
        return Err(MemoryError::Corrupt(format!(
            "Double-Helix ledger verification failed: {}",
            report.errors.join("; ")
        )));
    }
    Ok(report)
}

/// Seal and verify an offline-verifiable Double-Helix checkpoint over all domains of `backend`
/// using two freshly minted post-quantum ML-DSA-65 witness keys.
pub fn anchor_store_ephemeral(
    backend: &mut dyn MemoryBackend,
    session_id: &str,
    actor_id: &str,
    recorded_at_unix: i64,
    policy_scope_hash: Option<&str>,
) -> Result<Vec<MemoryHelixReceipt>, MemoryError> {
    let mut ledger = MemoryHelixLedger::new(session_id, Some(64))?;
    let primary_key = MemoryWitnessKey::generate("witness-pq-primary");
    let secondary_key = MemoryWitnessKey::generate("witness-pq-secondary");
    let receipts = anchor_store_to_helix(
        backend,
        &mut ledger,
        actor_id,
        &primary_key,
        &secondary_key,
        recorded_at_unix,
        policy_scope_hash,
    )?;
    let mut trusted = BTreeMap::new();
    trusted.insert(
        primary_key.witness_id.clone(),
        primary_key.public_hex.clone(),
    );
    trusted.insert(
        secondary_key.witness_id.clone(),
        secondary_key.public_hex.clone(),
    );
    for receipt in &receipts {
        verify_memory_helix_receipt(receipt, &ledger, &trusted)?;
    }
    Ok(receipts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::InMemoryBackend;
    use crate::model::NewRecord;
    use aep_lattice_memory_core::{CoreConfig, Fingerprint, SimHash};

    #[test]
    fn memory_domains_anchor_into_double_helix_and_refuse_tampered_receipts() {
        let mut backend = InMemoryBackend::new(CoreConfig::default()).unwrap();
        backend
            .record(&NewRecord {
                entry_id: String::from("rec-1"),
                domain: String::from("admit.dock"),
                element_id: String::from("agent-1"),
                accepted: true,
                recorded_at_unix: 1_795_000_100,
                shape_digest: [0x11; 32],
                fingerprint: Fingerprint::SimHash(SimHash([1, 2, 3, 4])),
                labels: BTreeMap::new(),
                body: None,
            })
            .unwrap();
        backend
            .record(&NewRecord {
                entry_id: String::from("knot-1"),
                domain: String::from("intent"),
                element_id: String::from("operator-1"),
                accepted: true,
                recorded_at_unix: 1_795_000_105,
                shape_digest: [0x22; 32],
                fingerprint: Fingerprint::SimHash(SimHash([5, 6, 7, 8])),
                labels: BTreeMap::new(),
                body: Some(String::from(r#"{"goal":"ship lattice memory"}"#)),
            })
            .unwrap();

        let mut ledger = MemoryHelixLedger::new("session-lm-helix", Some(32)).unwrap();
        let primary_key = MemoryWitnessKey::generate("witness-pq-1");
        let secondary_key = MemoryWitnessKey::generate("witness-pq-2");

        let receipts = anchor_store_to_helix(
            &mut backend,
            &mut ledger,
            "kernel-lattice-memory",
            &primary_key,
            &secondary_key,
            1_795_000_200,
            Some("sha256:abababababababababababababababababababababababababababababababab"),
        )
        .unwrap();
        let mut trusted = BTreeMap::new();
        trusted.insert(
            primary_key.witness_id.clone(),
            primary_key.public_hex.clone(),
        );
        trusted.insert(
            secondary_key.witness_id.clone(),
            secondary_key.public_hex.clone(),
        );
        assert_eq!(receipts.len(), 2);
        for receipt in &receipts {
            let report = verify_memory_helix_receipt(receipt, &ledger, &trusted).unwrap();
            assert!(report.valid);
            assert!(report.acyclic_union);
            assert!(report.effective_quorum >= 2);
        }

        // Empty or single-key trust set must fail.
        assert!(verify_memory_helix_receipt(&receipts[0], &ledger, &BTreeMap::new()).is_err());
        let mut one = BTreeMap::new();
        one.insert(
            primary_key.witness_id.clone(),
            primary_key.public_hex.clone(),
        );
        assert!(verify_memory_helix_receipt(&receipts[0], &ledger, &one).is_err());

        // Mismatched pinned key (even if receipt embeds attacker key) must fail.
        let rogue = MemoryWitnessKey::generate("witness-pq-1");
        let mut swapped = receipts[0].clone();
        swapped.primary_public_key_hex = rogue.public_hex;
        assert!(verify_memory_helix_receipt(&swapped, &ledger, &trusted).is_err());

        let mut forged = receipts[0].clone();
        forged.verif_merkle_root = String::from("00").repeat(32);
        assert!(verify_memory_helix_receipt(&forged, &ledger, &trusted).is_err());
    }
}
