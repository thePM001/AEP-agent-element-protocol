//! Coupled Double-Helix Dual-DAG Evidence Ledger (100 % public clean-room discrete math).
//!
//! Strand A (`EntryDAG`, G_E) records immutable causal evidence vertices with multi-parent edges.
//! Strand B (`VerificationDAG`, G_V) records independent attestation vertices with RFC 6962
//! Merkle roots, append-only consistency proofs and ML-DSA-65 / Ed25519 witness signatures.
//! Forward rungs (G_E -> G_V) seal Strand A frontiers; backward rungs (G_V -> G_E) embed the
//! settled `anchor_verif_id` inside subsequent Strand A vertex headers, locking both strands
//! into an acyclic coupled partial order indexed by a 5-axis finite product-poset lattice.

use crate::canonical::{canonical_json_string, sha256_prefixed};
use crate::crypto::{verify_witness_signature, verify_witness_signature_pinned, WitnessSignature};
use crate::merkle::{generate_consistency_proof, verify_consistency_proof, MerkleFrontier};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use thiserror::Error;

#[path = "compact_witness.rs"]
pub mod compact_witness;

pub use compact_witness::{
    to_compact_header_witness, to_compact_header_witness_signed, verify_compact_header_witness,
    CompactHeaderWitness, COMPACT_WITNESS_VERSION_V1, MAX_COMPACT_HEADER_WITNESS_JSON_BYTES,
};

pub const ENTRY_SCHEMA_V1: &str = "aep.evidence.helix.entry.v1";
pub const VERIF_SCHEMA_V1: &str = "aep.evidence.helix.verif.v1";
pub const DEFAULT_POLICY_SCOPE_HASH: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum HelixError {
    #[error("invalid session id (DENY on miss): {0}")]
    InvalidSessionId(String),
    #[error("empty actor id (DENY on miss)")]
    EmptyActorId,
    #[error("unknown parent entry vertex: {0}")]
    UnknownEntryParent(String),
    #[error("unknown anchor verification vertex: {0}")]
    UnknownVerifAnchor(String),
    #[error("unknown verification parent vertex: {0}")]
    UnknownVerifParent(String),
    #[error("unknown compensated entry vertex: {0}")]
    UnknownCompensatedVertex(String),
    #[error("helical unverified pitch exceeded (unverified={unverified}, limit={limit})")]
    PitchBoundExceeded { unverified: usize, limit: usize },
    #[error("equivocation detected for actor {actor_id} at depth {actor_seq}")]
    EquivocationDetected { actor_id: String, actor_seq: u64 },
    #[error("canonical serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("cannot seal verification rung with empty entry frontier")]
    EmptyFrontier,
    #[error("compact header witness error (DENY on miss): {0}")]
    CompactWitness(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub input: u64,
    pub output: u64,
    pub total: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CostRecord {
    pub input_cost: f64,
    pub output_cost: f64,
    pub total_cost: f64,
    pub currency: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_micro_usd: Option<u128>,
}

/// Five deterministic product-poset coordinates (zero floats, zero hyperbolic math).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelixCoords {
    /// Longest causal path length in Strand A (`G_E`).
    pub causal_depth: u64,
    /// Coupled spiral epoch / rung index `k`.
    pub helical_turn: u64,
    /// Minimum recorded quorum floor at emission (effective quorum is computed over Strand B).
    pub verif_quorum: u32,
    /// Sparse Mattern/Fidge vector clock across actors, docks, branches and offline devices.
    pub actor_vector: BTreeMap<String, u64>,
    /// Canonical SHA-256 digest of active policy, covenant and isolation scope.
    pub policy_scope_hash: String,
}

/// Strand A (`G_E`) immutable evidence vertex.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntryVertex {
    pub schema: String,
    pub vertex_id: String,
    pub session_id: String,
    pub seq: u64,
    pub ts: String,
    pub actor_id: String,
    pub entry_type: String,
    pub parents: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchor_verif_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compensates_vertex_id: Option<String>,
    pub data: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tokens: Option<TokenUsage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cost: Option<CostRecord>,
    pub coords: HelixCoords,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationKind {
    MerkleCheckpoint,
    PqAttestation,
    BaseNodeAnchor,
    TsaWitness,
    RollbackAudit,
}

/// Strand B (`G_V`) independent verification and witness vertex.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerificationVertex {
    pub schema: String,
    pub verif_id: String,
    pub session_id: String,
    pub rung_seq: u64,
    pub helical_turn: u64,
    pub ts: String,
    pub kind: VerificationKind,
    pub verif_parents: Vec<String>,
    pub entry_frontier: Vec<String>,
    pub covered_count: usize,
    pub merkle_root: String,
    pub consistency_proof: Vec<String>,
    pub witness_id: String,
    pub metadata: Value,
    pub signatures: Vec<WitnessSignature>,
}

/// Input payload for appending a new Strand A entry vertex.
#[derive(Debug, Clone)]
pub struct EntryAppendInput {
    pub ts: String,
    pub actor_id: String,
    pub entry_type: String,
    /// Explicit causal parents; `None` defaults to current Strand A tips (single-parent linear or multi-tip join).
    pub parents: Option<Vec<String>>,
    /// Explicit Strand B backward anchor; `None` defaults to latest settled Strand B vertex.
    pub anchor_verif_id: Option<String>,
    pub compensates_vertex_id: Option<String>,
    pub data: Value,
    pub state_ref: Option<String>,
    pub tokens: Option<TokenUsage>,
    pub cost: Option<CostRecord>,
    pub policy_scope_hash: Option<String>,
}

/// Input payload for sealing a new Strand B verification rung.
#[derive(Debug, Clone)]
pub struct VerificationRungInput {
    pub ts: String,
    pub kind: VerificationKind,
    pub witness_id: String,
    /// Explicit Strand A frontier; `None` defaults to current Strand A tips.
    pub entry_frontier: Option<Vec<String>>,
    /// Explicit Strand B parents; `None` defaults to current Strand B tips.
    pub verif_parents: Option<Vec<String>>,
    pub metadata: Value,
    pub signatures: Vec<WitnessSignature>,
}

/// Policy options for helical verification (`DENY on miss`).
#[derive(Debug, Clone, Default)]
pub struct HelixVerifyOptions {
    /// Maximum Strand A vertices permitted past the latest settled Strand B rung.
    pub max_unverified_pitch: Option<usize>,
    /// Minimum distinct verified witness quorum required for the latest covered frontier.
    pub min_quorum: u32,
    /// Trusted witness keys (`witness_id -> lowercase hex public key`). When non-empty,
    /// every Strand B signature must match a pinned key.
    pub trusted_witness_keys: BTreeMap<String, String>,
    /// Require at least one valid cryptographic signature on every Strand B vertex.
    pub require_signatures: bool,
}

/// Verification report over a Coupled Double-Helix Dual-DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelixVerifyReport {
    pub valid: bool,
    pub entry_count: usize,
    pub verif_count: usize,
    pub unverified_pitch: usize,
    pub latest_helical_turn: u64,
    pub max_causal_depth: u64,
    pub effective_quorum: u32,
    pub acyclic_union: bool,
    pub equivocations: Vec<String>,
    pub errors: Vec<String>,
}

/// Validate a safe session identifier (rejects empty, `.`, `..`, path separators and NUL).
pub fn validate_session_id(session_id: &str) -> Result<(), HelixError> {
    if session_id.is_empty() || session_id == "." || session_id == ".." {
        return Err(HelixError::InvalidSessionId(session_id.to_string()));
    }
    if !session_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(HelixError::InvalidSessionId(session_id.to_string()));
    }
    Ok(())
}

/// Compute the deterministic canonical `vertex_id` over every Strand A field except `vertex_id`.
pub fn compute_entry_vertex_id(entry: &EntryVertex) -> Result<String, HelixError> {
    let mut obj = json!({
        "actor_id": entry.actor_id,
        "coords": entry.coords,
        "data": entry.data,
        "entry_type": entry.entry_type,
        "parents": entry.parents,
        "schema": entry.schema,
        "seq": entry.seq,
        "session_id": entry.session_id,
        "ts": entry.ts,
    });
    if let Some(map) = obj.as_object_mut() {
        if let Some(ref anchor) = entry.anchor_verif_id {
            map.insert("anchor_verif_id".to_string(), json!(anchor));
        }
        if let Some(ref comp) = entry.compensates_vertex_id {
            map.insert("compensates_vertex_id".to_string(), json!(comp));
        }
        if let Some(ref sref) = entry.state_ref {
            map.insert("state_ref".to_string(), json!(sref));
        }
        if let Some(ref tok) = entry.tokens {
            map.insert("tokens".to_string(), serde_json::to_value(tok)?);
        }
        if let Some(ref cost) = entry.cost {
            map.insert("cost".to_string(), serde_json::to_value(cost)?);
        }
    }
    let canon = canonical_json_string(&obj)?;
    Ok(sha256_prefixed(canon.as_bytes()))
}

/// Compute the deterministic canonical `verif_id` over every Strand B field except `verif_id` and `signatures`.
pub fn compute_verif_vertex_id(verif: &VerificationVertex) -> Result<String, HelixError> {
    let obj = json!({
        "consistency_proof": verif.consistency_proof,
        "covered_count": verif.covered_count,
        "entry_frontier": verif.entry_frontier,
        "helical_turn": verif.helical_turn,
        "kind": verif.kind,
        "merkle_root": verif.merkle_root,
        "metadata": verif.metadata,
        "rung_seq": verif.rung_seq,
        "schema": verif.schema,
        "session_id": verif.session_id,
        "ts": verif.ts,
        "verif_parents": verif.verif_parents,
        "witness_id": verif.witness_id,
    });
    let canon = canonical_json_string(&obj)?;
    Ok(sha256_prefixed(canon.as_bytes()))
}

/// In-memory Coupled Double-Helix Dual-DAG engine (backed by `store.rs` on disk).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelicalLedger {
    pub session_id: String,
    pub max_unverified_pitch: Option<usize>,
    pub entries: Vec<EntryVertex>,
    pub verifications: Vec<VerificationVertex>,
    #[serde(skip)]
    frontier: MerkleFrontier,
}

impl HelicalLedger {
    pub fn new(
        session_id: impl Into<String>,
        max_unverified_pitch: Option<usize>,
    ) -> Result<Self, HelixError> {
        let sid = session_id.into();
        validate_session_id(&sid)?;
        Ok(Self {
            session_id: sid,
            max_unverified_pitch,
            entries: Vec::new(),
            verifications: Vec::new(),
            frontier: MerkleFrontier::new(),
        })
    }

    /// Current Strand A tips (vertices with zero outgoing intra-strand children).
    pub fn entry_tips(&self) -> Vec<String> {
        let mut referenced: BTreeSet<&str> = BTreeSet::new();
        for e in &self.entries {
            for p in &e.parents {
                referenced.insert(p.as_str());
            }
        }
        let mut tips: Vec<String> = self
            .entries
            .iter()
            .filter(|e| !referenced.contains(e.vertex_id.as_str()))
            .map(|e| e.vertex_id.clone())
            .collect();
        tips.sort();
        tips
    }

    /// Current Strand B tips (verification vertices with zero outgoing intra-strand children).
    pub fn verif_tips(&self) -> Vec<String> {
        let mut referenced: BTreeSet<&str> = BTreeSet::new();
        for v in &self.verifications {
            for p in &v.verif_parents {
                referenced.insert(p.as_str());
            }
        }
        let mut tips: Vec<String> = self
            .verifications
            .iter()
            .filter(|v| !referenced.contains(v.verif_id.as_str()))
            .map(|v| v.verif_id.clone())
            .collect();
        tips.sort();
        tips
    }

    /// Number of Strand A entries written after the highest covered count on Strand B.
    pub fn unverified_pitch(&self) -> usize {
        let max_covered = self
            .verifications
            .iter()
            .map(|v| v.covered_count)
            .max()
            .unwrap_or(0);
        self.entries.len().saturating_sub(max_covered)
    }

    /// Append a new Strand A entry vertex, automatically wiring coordinates and backward rung anchor.
    pub fn append_entry(&mut self, input: EntryAppendInput) -> Result<EntryVertex, HelixError> {
        if input.actor_id.trim().is_empty() {
            return Err(HelixError::EmptyActorId);
        }
        if let Some(limit) = self.max_unverified_pitch {
            let unverified = self.unverified_pitch();
            if unverified >= limit {
                return Err(HelixError::PitchBoundExceeded { unverified, limit });
            }
        }

        let entry_map: HashMap<&str, &EntryVertex> = self
            .entries
            .iter()
            .map(|e| (e.vertex_id.as_str(), e))
            .collect();
        let verif_map: HashMap<&str, &VerificationVertex> = self
            .verifications
            .iter()
            .map(|v| (v.verif_id.as_str(), v))
            .collect();

        let mut parents = match input.parents {
            Some(p) => p,
            None => self.entry_tips(),
        };
        parents.sort();
        parents.dedup();
        for p in &parents {
            if !entry_map.contains_key(p.as_str()) {
                return Err(HelixError::UnknownEntryParent(p.clone()));
            }
        }

        if let Some(ref comp) = input.compensates_vertex_id {
            if !entry_map.contains_key(comp.as_str()) {
                return Err(HelixError::UnknownCompensatedVertex(comp.clone()));
            }
        }

        let anchor_verif_id = match input.anchor_verif_id {
            Some(v) => {
                if !verif_map.contains_key(v.as_str()) {
                    return Err(HelixError::UnknownVerifAnchor(v));
                }
                Some(v)
            }
            None => self.verifications.last().map(|v| v.verif_id.clone()),
        };

        let mut causal_depth: u64 = 1;
        let mut actor_vector: BTreeMap<String, u64> = BTreeMap::new();
        for p in &parents {
            if let Some(parent) = entry_map.get(p.as_str()) {
                causal_depth = causal_depth.max(parent.coords.causal_depth.saturating_add(1));
                for (actor, clock) in &parent.coords.actor_vector {
                    let slot = actor_vector.entry(actor.clone()).or_insert(0);
                    if *clock > *slot {
                        *slot = *clock;
                    }
                }
            }
        }
        let next_actor_seq = actor_vector
            .get(&input.actor_id)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        actor_vector.insert(input.actor_id.clone(), next_actor_seq);

        // Reject same-actor equivocation at identical parent set and actor sequence.
        for existing in &self.entries {
            if existing.actor_id == input.actor_id
                && existing.parents == parents
                && existing.coords.actor_vector.get(&input.actor_id).copied()
                    == Some(next_actor_seq)
            {
                return Err(HelixError::EquivocationDetected {
                    actor_id: input.actor_id,
                    actor_seq: next_actor_seq,
                });
            }
        }

        let helical_turn = anchor_verif_id
            .as_deref()
            .and_then(|id| verif_map.get(id))
            .map(|v| v.helical_turn.saturating_add(1))
            .unwrap_or(0);

        let coords = HelixCoords {
            causal_depth,
            helical_turn,
            verif_quorum: 0,
            actor_vector,
            policy_scope_hash: input
                .policy_scope_hash
                .unwrap_or_else(|| DEFAULT_POLICY_SCOPE_HASH.to_string()),
        };

        let mut vertex = EntryVertex {
            schema: ENTRY_SCHEMA_V1.to_string(),
            vertex_id: String::new(),
            session_id: self.session_id.clone(),
            seq: (self.entries.len() as u64).saturating_add(1),
            ts: input.ts,
            actor_id: input.actor_id,
            entry_type: input.entry_type,
            parents,
            anchor_verif_id,
            compensates_vertex_id: input.compensates_vertex_id,
            data: input.data,
            state_ref: input.state_ref,
            tokens: input.tokens,
            cost: input.cost,
            coords,
        };
        vertex.vertex_id = compute_entry_vertex_id(&vertex)?;
        if self.frontier.len() == self.entries.len() {
            self.frontier.push_leaf(vertex.vertex_id.as_bytes());
        }
        self.entries.push(vertex.clone());
        Ok(vertex)
    }

    /// Seal a new Strand B verification rung over the current Strand A frontier, computing the
    /// RFC 6962 Merkle root and append-only consistency proof from the parent rung.
    pub fn seal_verification_rung(
        &mut self,
        input: VerificationRungInput,
    ) -> Result<VerificationVertex, HelixError> {
        if self.entries.is_empty() {
            return Err(HelixError::EmptyFrontier);
        }

        let entry_ids: BTreeSet<&str> = self.entries.iter().map(|e| e.vertex_id.as_str()).collect();
        let verif_map: HashMap<&str, &VerificationVertex> = self
            .verifications
            .iter()
            .map(|v| (v.verif_id.as_str(), v))
            .collect();

        let mut entry_frontier = match input.entry_frontier {
            Some(f) => f,
            None => self.entry_tips(),
        };
        entry_frontier.sort();
        entry_frontier.dedup();
        if entry_frontier.is_empty() {
            return Err(HelixError::EmptyFrontier);
        }
        for id in &entry_frontier {
            if !entry_ids.contains(id.as_str()) {
                return Err(HelixError::UnknownEntryParent(id.clone()));
            }
        }

        let mut verif_parents = match input.verif_parents {
            Some(p) => p,
            None => self.verif_tips(),
        };
        verif_parents.sort();
        verif_parents.dedup();
        let mut parent_covered: usize = 0;
        let mut max_parent_turn: u64 = 0;
        for vp in &verif_parents {
            let Some(parent) = verif_map.get(vp.as_str()) else {
                return Err(HelixError::UnknownVerifParent(vp.clone()));
            };
            if parent.covered_count > parent_covered {
                parent_covered = parent.covered_count;
            }
            if parent.helical_turn > max_parent_turn {
                max_parent_turn = parent.helical_turn;
            }
        }

        let all_leaf_ids: Vec<&str> = self.entries.iter().map(|e| e.vertex_id.as_str()).collect();
        let covered_count = all_leaf_ids.len();
        if self.frontier.len() > covered_count {
            self.frontier = MerkleFrontier::new();
        }
        for leaf in &all_leaf_ids[self.frontier.len()..] {
            self.frontier.push_leaf(leaf.as_bytes());
        }
        let merkle_root = self.frontier.root_hex();
        let consistency_proof =
            generate_consistency_proof(&all_leaf_ids, parent_covered).unwrap_or_default();

        let rung_seq = (self.verifications.len() as u64).saturating_add(1);
        let helical_turn = max_parent_turn.saturating_add(1).max(rung_seq);

        let mut vertex = VerificationVertex {
            schema: VERIF_SCHEMA_V1.to_string(),
            verif_id: String::new(),
            session_id: self.session_id.clone(),
            rung_seq,
            helical_turn,
            ts: input.ts,
            kind: input.kind,
            verif_parents,
            entry_frontier,
            covered_count,
            merkle_root,
            consistency_proof,
            witness_id: input.witness_id,
            metadata: input.metadata,
            signatures: input.signatures,
        };
        vertex.verif_id = compute_verif_vertex_id(&vertex)?;
        self.verifications.push(vertex.clone());
        Ok(vertex)
    }

    /// Attach a detached witness signature to an existing Strand B vertex by `verif_id`.
    pub fn attach_signature(
        &mut self,
        verif_id: &str,
        sig: WitnessSignature,
    ) -> Result<(), HelixError> {
        let Some(v) = self
            .verifications
            .iter_mut()
            .find(|v| v.verif_id == verif_id)
        else {
            return Err(HelixError::UnknownVerifAnchor(verif_id.to_string()));
        };
        v.signatures.push(sig);
        Ok(())
    }

    /// Full Coupled Double-Helix Dual-DAG verification (`DENY on miss`).
    pub fn verify_helix(&self, opts: &HelixVerifyOptions) -> HelixVerifyReport {
        let mut errors = Vec::new();
        let mut equivocations = Vec::new();

        if let Err(e) = validate_session_id(&self.session_id) {
            errors.push(e.to_string());
        }

        let mut entry_map: HashMap<&str, &EntryVertex> = HashMap::new();
        let mut verif_map: HashMap<&str, &VerificationVertex> = HashMap::new();

        // 1. Validate Strand A vertex digests, session binding and seq continuity.
        let mut max_causal_depth: u64 = 0;
        let mut seen_actor_slots: HashMap<(&str, Vec<&str>, u64), &str> = HashMap::new();

        for (idx, e) in self.entries.iter().enumerate() {
            let expected_seq = (idx as u64).saturating_add(1);
            if e.seq != expected_seq {
                errors.push(format!(
                    "entry seq discontinuity at index {idx}: expected {expected_seq}, got {}",
                    e.seq
                ));
            }
            if e.session_id != self.session_id {
                errors.push(format!(
                    "entry seq {} session_id mismatch: {}",
                    e.seq, e.session_id
                ));
            }
            if e.schema != ENTRY_SCHEMA_V1 {
                errors.push(format!(
                    "entry seq {} unexpected schema {}",
                    e.seq, e.schema
                ));
            }
            match compute_entry_vertex_id(e) {
                Ok(expected_id) => {
                    if e.vertex_id != expected_id {
                        errors.push(format!(
                            "entry seq {} vertex_id tamper detected: expected {expected_id}, got {}",
                            e.seq, e.vertex_id
                        ));
                    }
                }
                Err(err) => errors.push(format!("entry seq {} hash error: {err}", e.seq)),
            }
            if entry_map.insert(e.vertex_id.as_str(), e).is_some() {
                errors.push(format!("duplicate entry vertex_id: {}", e.vertex_id));
            }
            if e.coords.causal_depth > max_causal_depth {
                max_causal_depth = e.coords.causal_depth;
            }

            // Detect same-actor equivocation (conflicting vertices with identical parents and actor seq).
            let actor_seq = e.coords.actor_vector.get(&e.actor_id).copied().unwrap_or(0);
            let mut parent_refs: Vec<&str> = e.parents.iter().map(String::as_str).collect();
            parent_refs.sort();
            let slot_key = (e.actor_id.as_str(), parent_refs, actor_seq);
            if let Some(prev_vid) = seen_actor_slots.insert(slot_key, e.vertex_id.as_str()) {
                if prev_vid != e.vertex_id.as_str() {
                    let msg = format!(
                        "equivocation: actor {} seq {} forked {} vs {}",
                        e.actor_id, actor_seq, prev_vid, e.vertex_id
                    );
                    equivocations.push(msg.clone());
                    errors.push(msg);
                }
            }
        }

        // 2. Validate Strand B vertex digests and rung sequence continuity.
        let mut latest_helical_turn: u64 = 0;
        for (idx, v) in self.verifications.iter().enumerate() {
            let expected_rung = (idx as u64).saturating_add(1);
            if v.rung_seq != expected_rung {
                errors.push(format!(
                    "verif rung_seq discontinuity at index {idx}: expected {expected_rung}, got {}",
                    v.rung_seq
                ));
            }
            if v.session_id != self.session_id {
                errors.push(format!(
                    "verif rung {} session_id mismatch: {}",
                    v.rung_seq, v.session_id
                ));
            }
            if v.schema != VERIF_SCHEMA_V1 {
                errors.push(format!(
                    "verif rung {} unexpected schema {}",
                    v.rung_seq, v.schema
                ));
            }
            match compute_verif_vertex_id(v) {
                Ok(expected_id) => {
                    if v.verif_id != expected_id {
                        errors.push(format!(
                            "verif rung {} verif_id tamper detected: expected {expected_id}, got {}",
                            v.rung_seq, v.verif_id
                        ));
                    }
                }
                Err(err) => errors.push(format!("verif rung {} hash error: {err}", v.rung_seq)),
            }
            if verif_map.insert(v.verif_id.as_str(), v).is_some() {
                errors.push(format!("duplicate verif_id: {}", v.verif_id));
            }
            if v.helical_turn > latest_helical_turn {
                latest_helical_turn = v.helical_turn;
            }
        }

        // 3. Validate intra-strand edges, cross-strand rungs and product-poset monotonicity.
        for e in &self.entries {
            for p_id in &e.parents {
                match entry_map.get(p_id.as_str()) {
                    Some(parent) => {
                        if e.coords.causal_depth <= parent.coords.causal_depth {
                            errors.push(format!(
                                "causal_depth monotonicity violated at {}: {} <= {}",
                                e.vertex_id, e.coords.causal_depth, parent.coords.causal_depth
                            ));
                        }
                        for (actor, p_clk) in &parent.coords.actor_vector {
                            let c_clk = e.coords.actor_vector.get(actor).copied().unwrap_or(0);
                            if c_clk < *p_clk {
                                errors.push(format!(
                                    "actor_vector monotonicity violated at {} for actor {}",
                                    e.vertex_id, actor
                                ));
                            }
                        }
                    }
                    None => errors.push(format!(
                        "entry {} references missing parent {}",
                        e.vertex_id, p_id
                    )),
                }
            }
            if let Some(ref comp) = e.compensates_vertex_id {
                if !entry_map.contains_key(comp.as_str()) {
                    errors.push(format!(
                        "entry {} compensates missing vertex {}",
                        e.vertex_id, comp
                    ));
                }
            }
            if let Some(ref anchor) = e.anchor_verif_id {
                match verif_map.get(anchor.as_str()) {
                    Some(v) => {
                        if e.coords.helical_turn < v.helical_turn {
                            errors.push(format!(
                                "helical_turn monotonicity violated at {}: {} < anchor {}",
                                e.vertex_id, e.coords.helical_turn, v.helical_turn
                            ));
                        }
                    }
                    None => errors.push(format!(
                        "entry {} references missing anchor_verif_id {}",
                        e.vertex_id, anchor
                    )),
                }
            }
        }

        // 4. Validate Strand B RFC 6962 roots, append-only consistency proofs and signatures.
        let all_leaf_ids: Vec<&str> = self.entries.iter().map(|e| e.vertex_id.as_str()).collect();
        let mut distinct_verified_witnesses: BTreeSet<String> = BTreeSet::new();
        let mut has_merkle_checkpoint = false;
        let mut has_base_node_anchor = false;
        let mut has_tsa_witness = false;

        if opts.require_signatures && opts.trusted_witness_keys.is_empty() {
            errors.push("require_signatures set with empty trusted_witness_keys".into());
        }
        let mut v_frontier = MerkleFrontier::new();
        for v in &self.verifications {
            if v.entry_frontier.is_empty() {
                errors.push(format!(
                    "verif rung {} has empty entry_frontier",
                    v.rung_seq
                ));
            }
            for f_id in &v.entry_frontier {
                if !entry_map.contains_key(f_id.as_str()) {
                    errors.push(format!(
                        "verif rung {} references missing frontier entry {}",
                        v.rung_seq, f_id
                    ));
                }
            }
            if v.covered_count == 0 || v.covered_count > all_leaf_ids.len() {
                errors.push(format!(
                    "verif rung {} invalid covered_count {} (entries={})",
                    v.rung_seq,
                    v.covered_count,
                    all_leaf_ids.len()
                ));
            } else {
                if v.covered_count < v_frontier.len() {
                    v_frontier = MerkleFrontier::new();
                }
                for leaf in &all_leaf_ids[v_frontier.len()..v.covered_count] {
                    v_frontier.push_leaf(leaf.as_bytes());
                }
                let expected_root = v_frontier.root_hex();
                if v.merkle_root != expected_root {
                    errors.push(format!(
                        "verif rung {} RFC 6962 merkle_root mismatch: expected {expected_root}, got {}",
                        v.rung_seq, v.merkle_root
                    ));
                } else {
                    has_merkle_checkpoint = true;
                }
            }

            // Consistency against highest-covered Strand B parent (and monotonicity against all parents).
            let mut max_parent: Option<&VerificationVertex> = None;
            for vp_id in &v.verif_parents {
                match verif_map.get(vp_id.as_str()) {
                    Some(parent) => {
                        if v.covered_count < parent.covered_count {
                            errors.push(format!(
                                "verif rung {} shrinks covered_count {} < parent {}",
                                v.rung_seq, v.covered_count, parent.covered_count
                            ));
                        }
                        if max_parent
                            .map(|mp| parent.covered_count > mp.covered_count)
                            .unwrap_or(true)
                        {
                            max_parent = Some(parent);
                        }
                    }
                    None => errors.push(format!(
                        "verif rung {} references missing verif_parent {}",
                        v.rung_seq, vp_id
                    )),
                }
            }
            if let Some(parent) = max_parent {
                if !verify_consistency_proof(
                    &parent.merkle_root,
                    parent.covered_count,
                    &v.merkle_root,
                    v.covered_count,
                    &v.consistency_proof,
                ) {
                    errors.push(format!(
                        "verif rung {} RFC 6962 consistency proof failed from parent rung {} ({} -> {})",
                        v.rung_seq, parent.rung_seq, parent.covered_count, v.covered_count
                    ));
                }
            }

            if opts.require_signatures && v.signatures.is_empty() {
                errors.push(format!(
                    "verif rung {} missing required cryptographic witness signature",
                    v.rung_seq
                ));
            }

            let mut rung_sig_ok = true;
            for sig in &v.signatures {
                let sig_ok = if opts.require_signatures || !opts.trusted_witness_keys.is_empty() {
                    match opts.trusted_witness_keys.get(&sig.witness_id) {
                        Some(pinned) => {
                            verify_witness_signature_pinned(v.verif_id.as_bytes(), sig, pinned)
                        }
                        None => false,
                    }
                } else {
                    verify_witness_signature(v.verif_id.as_bytes(), sig)
                };
                if !sig_ok {
                    rung_sig_ok = false;
                    errors.push(format!(
                        "verif rung {} invalid or untrusted {} signature by {}",
                        v.rung_seq, sig.algorithm, sig.witness_id
                    ));
                } else {
                    distinct_verified_witnesses
                        .insert(format!("{}:{}", sig.algorithm, sig.public_key_hex));
                }
            }

            if rung_sig_ok {
                match v.kind {
                    VerificationKind::BaseNodeAnchor => has_base_node_anchor = true,
                    VerificationKind::TsaWitness => has_tsa_witness = true,
                    _ => {}
                }
            }
        }

        // 5. Kahn topological acyclicity check over union graph G_E U G_V U R_fwd U R_back.
        let acyclic_union = self.check_union_acyclicity(&entry_map, &verif_map);
        if !acyclic_union {
            errors.push("coupled double-helix union graph contains a cycle".to_string());
        }

        // 6. Pitch bound & quorum enforcement.
        let unverified_pitch = self.unverified_pitch();
        if let Some(limit) = opts.max_unverified_pitch.or(self.max_unverified_pitch) {
            if unverified_pitch > limit {
                errors.push(format!(
                    "unverified helical pitch {unverified_pitch} exceeds limit {limit}"
                ));
            }
        }

        let mut effective_quorum: u32 = 0;
        if has_merkle_checkpoint {
            effective_quorum = effective_quorum.saturating_add(1);
        }
        effective_quorum =
            effective_quorum.saturating_add(distinct_verified_witnesses.len() as u32);
        if has_base_node_anchor {
            effective_quorum = effective_quorum.saturating_add(1);
        }
        if has_tsa_witness {
            effective_quorum = effective_quorum.saturating_add(1);
        }
        if effective_quorum < opts.min_quorum {
            errors.push(format!(
                "effective verification quorum {effective_quorum} below required {}",
                opts.min_quorum
            ));
        }

        HelixVerifyReport {
            valid: errors.is_empty(),
            entry_count: self.entries.len(),
            verif_count: self.verifications.len(),
            unverified_pitch,
            latest_helical_turn,
            max_causal_depth,
            effective_quorum,
            acyclic_union,
            equivocations,
            errors,
        }
    }

    fn check_union_acyclicity(
        &self,
        entry_map: &HashMap<&str, &EntryVertex>,
        verif_map: &HashMap<&str, &VerificationVertex>,
    ) -> bool {
        // Assign dense node IDs: 0..E for entries, E..E+V for verifications.
        let e_len = self.entries.len();
        let total = e_len + self.verifications.len();
        let mut e_idx: HashMap<&str, usize> = HashMap::with_capacity(e_len);
        for (i, e) in self.entries.iter().enumerate() {
            e_idx.insert(e.vertex_id.as_str(), i);
        }
        let mut v_idx: HashMap<&str, usize> = HashMap::with_capacity(self.verifications.len());
        for (i, v) in self.verifications.iter().enumerate() {
            v_idx.insert(v.verif_id.as_str(), e_len + i);
        }

        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); total];
        let mut indegree: Vec<usize> = vec![0; total];

        // Directed edge: parent -> child (temporal/causal flow).
        for (i, e) in self.entries.iter().enumerate() {
            for p in &e.parents {
                if let Some(&pi) = e_idx.get(p.as_str()) {
                    if entry_map.contains_key(p.as_str()) {
                        adj[pi].push(i);
                        indegree[i] += 1;
                    }
                }
            }
            if let Some(ref anchor) = e.anchor_verif_id {
                if let Some(&vi) = v_idx.get(anchor.as_str()) {
                    if verif_map.contains_key(anchor.as_str()) {
                        // Backward rung: verification rung precedes anchored entry.
                        adj[vi].push(i);
                        indegree[i] += 1;
                    }
                }
            }
        }
        for (i, v) in self.verifications.iter().enumerate() {
            let vi = e_len + i;
            for vp in &v.verif_parents {
                if let Some(&vpi) = v_idx.get(vp.as_str()) {
                    adj[vpi].push(vi);
                    indegree[vi] += 1;
                }
            }
            for f in &v.entry_frontier {
                if let Some(&fi) = e_idx.get(f.as_str()) {
                    // Forward rung: frontier entry precedes verification rung.
                    adj[fi].push(vi);
                    indegree[vi] += 1;
                }
            }
        }

        let mut q: VecDeque<usize> = VecDeque::new();
        for (node, &deg) in indegree.iter().enumerate() {
            if deg == 0 {
                q.push_back(node);
            }
        }
        let mut visited = 0usize;
        while let Some(u) = q.pop_front() {
            visited += 1;
            for &nxt in &adj[u] {
                indegree[nxt] -= 1;
                if indegree[nxt] == 0 {
                    q.push_back(nxt);
                }
            }
        }
        visited == total
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Ed25519WitnessKey, MlDsaWitnessKey};

    #[test]
    fn coupled_double_helix_braids_entries_and_verifications_with_pq_witness() {
        let mut ledger = HelicalLedger::new("sess-helix-1", Some(4)).ok();
        assert!(ledger.is_some());
        let Some(ref mut l) = ledger else { return };

        let e1 = l
            .append_entry(EntryAppendInput {
                ts: "2026-12-02T08:00:00.000Z".into(),
                actor_id: "agent-a".into(),
                entry_type: "session:start".into(),
                parents: None,
                anchor_verif_id: None,
                compensates_vertex_id: None,
                data: json!({"policy": "strict"}),
                state_ref: None,
                tokens: None,
                cost: None,
                policy_scope_hash: None,
            })
            .ok();
        assert!(e1.is_some());

        // Parallel branch from agent-b sharing e1 as causal parent.
        let p1 = e1.as_ref().map(|x| vec![x.vertex_id.clone()]);
        let e2a = l
            .append_entry(EntryAppendInput {
                ts: "2026-12-02T08:00:01.000Z".into(),
                actor_id: "agent-a".into(),
                entry_type: "action:evaluate".into(),
                parents: p1.clone(),
                anchor_verif_id: None,
                compensates_vertex_id: None,
                data: json!({"tool": "read", "decision": "allow"}),
                state_ref: None,
                tokens: Some(TokenUsage {
                    input: 10,
                    output: 5,
                    total: 15,
                }),
                cost: None,
                policy_scope_hash: None,
            })
            .ok();
        let e2b = l
            .append_entry(EntryAppendInput {
                ts: "2026-12-02T08:00:01.500Z".into(),
                actor_id: "agent-b".into(),
                entry_type: "model:call".into(),
                parents: p1,
                anchor_verif_id: None,
                compensates_vertex_id: None,
                data: json!({"provider": "local", "decision": "allow"}),
                state_ref: None,
                tokens: None,
                cost: None,
                policy_scope_hash: None,
            })
            .ok();
        assert!(e2a.is_some() && e2b.is_some());

        // Seal Rung 1 on Strand B with ML-DSA-65 witness signature.
        let pq_key = MlDsaWitnessKey::generate("witness-pq");
        let rung1 = l
            .seal_verification_rung(VerificationRungInput {
                ts: "2026-12-02T08:00:02.000Z".into(),
                kind: VerificationKind::PqAttestation,
                witness_id: "witness-pq".into(),
                entry_frontier: None,
                verif_parents: None,
                metadata: json!({"checkpoint": 1}),
                signatures: Vec::new(),
            })
            .ok();
        assert!(rung1.is_some());
        if let Some(ref r1) = rung1 {
            if let Ok(sig) = pq_key.sign(r1.verif_id.as_bytes()) {
                let _ = l.attach_signature(&r1.verif_id, sig);
            }
        }

        // Next Strand A entry automatically merges both tips and embeds backward anchor_verif_id = rung1!
        let e3 = l
            .append_entry(EntryAppendInput {
                ts: "2026-12-02T08:00:03.000Z".into(),
                actor_id: "agent-a".into(),
                entry_type: "workflow:phase_verdict".into(),
                parents: None,
                anchor_verif_id: None,
                compensates_vertex_id: None,
                data: json!({"joined": true}),
                state_ref: None,
                tokens: None,
                cost: None,
                policy_scope_hash: None,
            })
            .ok();
        assert!(e3.is_some());
        if let Some(ref v3) = e3 {
            assert_eq!(v3.parents.len(), 2);
            assert_eq!(v3.coords.helical_turn, 2);
            assert_eq!(
                v3.anchor_verif_id.as_deref(),
                rung1.as_ref().map(|r| r.verif_id.as_str())
            );
        }

        // Seal Rung 2 with Ed25519 witness signature + consistency proof over Rung 1 -> Rung 2.
        let ed_key = Ed25519WitnessKey::generate("witness-ed").ok();
        let rung2 = l
            .seal_verification_rung(VerificationRungInput {
                ts: "2026-12-02T08:00:04.000Z".into(),
                kind: VerificationKind::MerkleCheckpoint,
                witness_id: "witness-ed".into(),
                entry_frontier: None,
                verif_parents: None,
                metadata: json!({"checkpoint": 2}),
                signatures: Vec::new(),
            })
            .ok();
        assert!(rung2.is_some());
        let mut anchors = BTreeMap::new();
        anchors.insert("witness-pq".into(), pq_key.public_hex.clone());
        if let (Some(ref r2), Some(ref ek)) = (rung2, ed_key) {
            anchors.insert("witness-ed".into(), ek.public_hex.clone());
            if let Ok(sig) = ek.sign(r2.verif_id.as_bytes()) {
                let _ = l.attach_signature(&r2.verif_id, sig);
            }
        }

        let unanchored = l.verify_helix(&HelixVerifyOptions {
            max_unverified_pitch: Some(4),
            min_quorum: 3,
            trusted_witness_keys: BTreeMap::new(),
            require_signatures: true,
        });
        assert!(!unanchored.valid, "empty trust anchors must deny");

        let report = l.verify_helix(&HelixVerifyOptions {
            max_unverified_pitch: Some(4),
            min_quorum: 3,
            trusted_witness_keys: anchors,
            require_signatures: true,
        });
        assert!(report.valid, "errors: {:?}", report.errors);
        assert!(report.acyclic_union);
        assert_eq!(report.unverified_pitch, 0);
        assert_eq!(report.effective_quorum, 3);

        // Tampering metadata (tokens) on entry 2 must fail verification (closes EL-02!).
        let mut tampered = l.clone();
        tampered.entries[1].tokens = Some(TokenUsage {
            input: 9999,
            output: 9999,
            total: 19998,
        });
        let bad = tampered.verify_helix(&HelixVerifyOptions::default());
        assert!(!bad.valid);
    }
}
