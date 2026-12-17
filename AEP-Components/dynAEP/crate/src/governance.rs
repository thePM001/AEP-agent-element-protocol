//! Governed lattice change proposals and transitive ancestor closure helpers.
//!
//! Sealed lattice change proposals run through a collect-all Admit pass:
//! - Additive / tightening mutations apply live only after Admit passes.
//! - Destructive / loosening mutations stage for restart and never weaken the live lattice.
//! - Before and after lattice digests are emitted as Evidence Ledger audit records.

use crate::causal::{canonical_json, sha256_hex};
use crate::constraints::LatticeConstraint;
use crate::{detect_cycle, validate_refs, wall, AdmitWall, LatticeNode};
pub use aep_lattice_crypto::{generate_sign_keypair, SignKeypair};
use aep_lattice_crypto::{mldsa65_sign_detached, mldsa65_verify_detached};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

/// Domain separator for ML-DSA-65 signed lattice change proposals.
pub const GOVERNANCE_SIGN_DOMAIN: &[u8] = b"aep-dynaep-governance-proposal-v1\n";

/// Compute the strict transitive ancestor closure (lower set minus self) for a node.
pub fn compute_ancestors(nodes: &HashMap<String, LatticeNode>, action_path: &str) -> Vec<String> {
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    if let Some(node) = nodes.get(action_path) {
        for p in &node.parents {
            if visited.insert(p.clone()) {
                queue.push_back(p.clone());
            }
        }
    }
    while let Some(cur) = queue.pop_front() {
        if let Some(node) = nodes.get(&cur) {
            for p in &node.parents {
                if p != action_path && visited.insert(p.clone()) {
                    queue.push_back(p.clone());
                }
            }
        }
    }
    visited.into_iter().collect()
}

/// Deterministic SHA-256 digest of a lattice node map.
pub fn compute_lattice_digest(nodes: &HashMap<String, LatticeNode>) -> String {
    let ordered: BTreeMap<&String, &LatticeNode> = nodes.iter().collect();
    let val = serde_json::to_value(ordered).unwrap_or(serde_json::Value::Null);
    sha256_hex(canonical_json(&val).as_bytes())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LatticeMutation {
    AddAction {
        id: String,
        node: LatticeNode,
    },
    AddConstraint {
        action_path: String,
        constraint: LatticeConstraint,
    },
    AddParent {
        action_path: String,
        parent: String,
    },
    RemoveAction {
        id: String,
    },
    RemoveConstraint {
        action_path: String,
        index: usize,
    },
    RemoveParent {
        action_path: String,
        parent: String,
    },
    UpdatePermissions {
        action_path: String,
        agent_permission: Vec<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LatticeChangeProposal {
    pub proposal_id: String,
    pub proposer: String,
    pub authority: String,
    pub mutations: Vec<LatticeMutation>,
    pub reason: String,
    pub submitted_at_ms: i64,
    pub seal_sha256: String,
    /// Lowercase hex ML-DSA-65 public key of the authorizing operator.
    #[serde(default)]
    pub signer_public_key_hex: String,
    /// Hex-encoded detached ML-DSA-65 signature over [`Self::signing_transcript`].
    #[serde(default)]
    pub signature_hex: String,
}

impl LatticeChangeProposal {
    pub fn compute_seal(&self) -> String {
        let body = serde_json::json!({
            "proposal_id": self.proposal_id,
            "proposer": self.proposer,
            "authority": self.authority,
            "mutations": self.mutations,
            "reason": self.reason,
            "submitted_at_ms": self.submitted_at_ms,
        });
        sha256_hex(canonical_json(&body).as_bytes())
    }

    pub fn seal(mut self) -> Self {
        self.seal_sha256 = self.compute_seal();
        self
    }

    /// Canonical domain-separated transcript authenticated by `signature_hex`.
    pub fn signing_transcript(&self) -> Vec<u8> {
        let body = serde_json::json!({
            "proposal_id": self.proposal_id,
            "proposer": self.proposer,
            "authority": self.authority,
            "mutations": self.mutations,
            "reason": self.reason,
            "submitted_at_ms": self.submitted_at_ms,
            "seal_sha256": self.seal_sha256,
            "signer_public_key_hex": self.signer_public_key_hex.trim().to_ascii_lowercase(),
        });
        let mut out = GOVERNANCE_SIGN_DOMAIN.to_vec();
        out.extend_from_slice(canonical_json(&body).as_bytes());
        out
    }

    /// Compute the canonical seal and sign this proposal with an ML-DSA-65 operator key.
    pub fn sign(mut self, signer: &SignKeypair) -> Result<Self, String> {
        self.seal_sha256 = self.compute_seal();
        self.signer_public_key_hex = hex::encode(&signer.public);
        let transcript = self.signing_transcript();
        let sig = mldsa65_sign_detached(&transcript, signer).map_err(|e| e.to_string())?;
        self.signature_hex = hex::encode(sig);
        Ok(self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LatticeChangeAuditRecord {
    pub kind: String,
    pub proposal_id: String,
    pub proposer: String,
    pub authority: String,
    pub allow: bool,
    pub applied_live: bool,
    pub staged_for_restart: bool,
    pub before_digest: String,
    pub after_digest: String,
    pub closed_walls: Vec<String>,
    pub recorded_at_ms: i64,
    pub entry_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LatticeChangeDecision {
    pub allow: bool,
    pub applied_live: bool,
    pub staged_for_restart: bool,
    pub before_digest: String,
    pub after_digest: String,
    pub walls: Vec<AdmitWall>,
    pub closed: Vec<AdmitWall>,
    pub audit_record: LatticeChangeAuditRecord,
}

#[derive(Debug, Clone)]
pub struct LatticeChangeGovernor {
    pub authorized_authorities: BTreeSet<String>,
    /// Pinned lowercase hex ML-DSA-65 operator public keys per authority (`DENY on miss` when empty).
    pub trusted_authority_keys: BTreeMap<String, BTreeSet<String>>,
    pub staged_restart_nodes: Option<HashMap<String, LatticeNode>>,
    pub audit_log: Vec<LatticeChangeAuditRecord>,
}

impl Default for LatticeChangeGovernor {
    fn default() -> Self {
        Self {
            authorized_authorities: ["operator", "lattice-governor", "system"]
                .into_iter()
                .map(String::from)
                .collect(),
            trusted_authority_keys: BTreeMap::new(),
            staged_restart_nodes: None,
            audit_log: Vec::new(),
        }
    }
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    let mut diff = ab.len() ^ bb.len();
    for i in 0..ab.len().max(bb.len()) {
        diff |= (*ab.get(i).unwrap_or(&0) ^ *bb.get(i).unwrap_or(&0)) as usize;
    }
    std::hint::black_box(diff) == 0
}

fn is_destructive(mut_op: &LatticeMutation, current: &HashMap<String, LatticeNode>) -> bool {
    match mut_op {
        LatticeMutation::RemoveAction { .. }
        | LatticeMutation::RemoveConstraint { .. }
        | LatticeMutation::RemoveParent { .. } => true,
        LatticeMutation::UpdatePermissions {
            action_path,
            agent_permission,
        } => {
            let Some(node) = current.get(action_path) else {
                return true;
            };
            let prev: BTreeSet<&str> = node.agent_permission.iter().map(|s| s.as_str()).collect();
            agent_permission.iter().any(|p| !prev.contains(p.as_str()))
        }
        _ => false,
    }
}

fn apply_mutations(
    base: &HashMap<String, LatticeNode>,
    mutations: &[LatticeMutation],
) -> Result<HashMap<String, LatticeNode>, String> {
    let mut next = base.clone();
    for m in mutations {
        match m {
            LatticeMutation::AddAction { id, node } => {
                if next.contains_key(id) {
                    return Err(format!("action '{id}' already exists"));
                }
                let mut cloned = node.clone();
                cloned.action_path = id.clone();
                let parents = cloned.parents.clone();
                next.insert(id.clone(), cloned);
                for p in parents {
                    if let Some(pnode) = next.get_mut(&p) {
                        if !pnode.children.contains(id) {
                            pnode.children.push(id.clone());
                        }
                    }
                }
            }
            LatticeMutation::AddConstraint {
                action_path,
                constraint,
            } => {
                let node = next
                    .get_mut(action_path)
                    .ok_or_else(|| format!("unknown action '{action_path}'"))?;
                node.constraints.push(constraint.clone());
            }
            LatticeMutation::AddParent {
                action_path,
                parent,
            } => {
                if !next.contains_key(parent) {
                    return Err(format!("unknown parent '{parent}'"));
                }
                let node = next
                    .get_mut(action_path)
                    .ok_or_else(|| format!("unknown action '{action_path}'"))?;
                if !node.parents.contains(parent) {
                    node.parents.push(parent.clone());
                }
                if let Some(pnode) = next.get_mut(parent) {
                    if !pnode.children.contains(action_path) {
                        pnode.children.push(action_path.clone());
                    }
                }
            }
            LatticeMutation::RemoveAction { id } => {
                if next.remove(id).is_none() {
                    return Err(format!("unknown action '{id}'"));
                }
                for node in next.values_mut() {
                    node.parents.retain(|p| p != id);
                    node.children.retain(|c| c != id);
                }
            }
            LatticeMutation::RemoveConstraint { action_path, index } => {
                let node = next
                    .get_mut(action_path)
                    .ok_or_else(|| format!("unknown action '{action_path}'"))?;
                if *index >= node.constraints.len() {
                    return Err(format!(
                        "constraint index {index} out of bounds for '{action_path}'"
                    ));
                }
                node.constraints.remove(*index);
            }
            LatticeMutation::RemoveParent {
                action_path,
                parent,
            } => {
                let node = next
                    .get_mut(action_path)
                    .ok_or_else(|| format!("unknown action '{action_path}'"))?;
                node.parents.retain(|p| p != parent);
                if let Some(pnode) = next.get_mut(parent) {
                    pnode.children.retain(|c| c != action_path);
                }
            }
            LatticeMutation::UpdatePermissions {
                action_path,
                agent_permission,
            } => {
                let node = next
                    .get_mut(action_path)
                    .ok_or_else(|| format!("unknown action '{action_path}'"))?;
                node.agent_permission = agent_permission.clone();
            }
        }
    }
    validate_refs(&next).map_err(|e| e.to_string())?;
    detect_cycle(&next).map_err(|e| e.to_string())?;
    Ok(next)
}

impl LatticeChangeGovernor {
    /// Pin a trusted ML-DSA-65 verifying key for `authority`.
    pub fn register_authority_key(&mut self, authority: impl Into<String>, public_key: &[u8]) {
        self.trusted_authority_keys
            .entry(authority.into())
            .or_default()
            .insert(hex::encode(public_key));
    }

    fn verify_proposal_signature(&self, proposal: &LatticeChangeProposal) -> Result<(), String> {
        let Some(allowed_keys) = self.trusted_authority_keys.get(&proposal.authority) else {
            return Err(format!(
                "no trusted operator ML-DSA-65 keys registered for authority '{}' (DENY on miss)",
                proposal.authority
            ));
        };
        if allowed_keys.is_empty() {
            return Err(format!(
                "no trusted operator ML-DSA-65 keys registered for authority '{}' (DENY on miss)",
                proposal.authority
            ));
        }
        let signer_hex = proposal.signer_public_key_hex.trim().to_ascii_lowercase();
        if signer_hex.is_empty() || !allowed_keys.iter().any(|k| ct_eq_str(k, &signer_hex)) {
            return Err(String::from(
                "proposal signer_public_key_hex is missing or not pinned for authority",
            ));
        }
        let sig_hex = proposal.signature_hex.trim();
        if sig_hex.is_empty() {
            return Err(String::from("proposal signature_hex is missing"));
        }
        let pk_bytes =
            hex::decode(&signer_hex).map_err(|_| String::from("invalid signer_public_key_hex"))?;
        let sig_bytes = hex::decode(sig_hex).map_err(|_| String::from("invalid signature_hex"))?;
        let transcript = proposal.signing_transcript();
        mldsa65_verify_detached(&transcript, &sig_bytes, &pk_bytes)
            .map_err(|_| String::from("ML-DSA-65 proposal signature verification failed"))
    }

    /// Evaluate a sealed and signed proposal via collect-all Admit and apply additive changes live
    /// or stage destructive changes for restart.
    pub fn propose(
        &mut self,
        nodes: &mut HashMap<String, LatticeNode>,
        proposal: &LatticeChangeProposal,
        now_ms: i64,
    ) -> LatticeChangeDecision {
        let before_digest = compute_lattice_digest(nodes);
        let expected_seal = proposal.compute_seal();
        let seal_ok =
            !proposal.seal_sha256.is_empty() && ct_eq_str(&proposal.seal_sha256, &expected_seal);
        let auth_ok = self.authorized_authorities.contains(&proposal.authority);
        let sig_res = self.verify_proposal_signature(proposal);
        let non_empty = !proposal.mutations.is_empty();

        let candidate = if non_empty {
            apply_mutations(nodes, &proposal.mutations)
        } else {
            Err(String::from("proposal contains no mutations"))
        };

        let mut walls = vec![
            wall(
                "governance.seal",
                "governance",
                seal_ok,
                if seal_ok {
                    "proposal seal verified"
                } else {
                    "proposal seal_sha256 mismatch or missing"
                },
            ),
            wall(
                "governance.authority",
                "governance",
                auth_ok,
                if auth_ok {
                    "authority authorized"
                } else {
                    "authority not authorized for lattice changes"
                },
            ),
            match &sig_res {
                Ok(()) => wall(
                    "governance.signature",
                    "governance",
                    true,
                    "ML-DSA-65 operator signature verified",
                ),
                Err(reason) => wall("governance.signature", "governance", false, reason),
            },
            wall(
                "governance.mutations",
                "governance",
                non_empty,
                if non_empty {
                    "mutations present"
                } else {
                    "proposal contains no mutations"
                },
            ),
            match &candidate {
                Ok(_) => wall(
                    "governance.dag_valid",
                    "governance",
                    true,
                    "candidate lattice acyclic and valid",
                ),
                Err(reason) => wall("governance.dag_valid", "governance", false, reason),
            },
        ];
        walls.sort_by(|a, b| a.id.cmp(&b.id));
        let closed: Vec<AdmitWall> = walls.iter().filter(|w| w.closed).cloned().collect();
        let allow = closed.is_empty() && candidate.is_ok();

        let mut applied_live = false;
        let mut staged_for_restart = false;
        let mut after_digest = before_digest.clone();

        if allow {
            if let Ok(next_nodes) = candidate {
                let destructive = proposal.mutations.iter().any(|m| is_destructive(m, nodes));
                after_digest = compute_lattice_digest(&next_nodes);
                if destructive {
                    self.staged_restart_nodes = Some(next_nodes);
                    staged_for_restart = true;
                } else {
                    *nodes = next_nodes;
                    applied_live = true;
                }
            }
        }

        let closed_ids: Vec<String> = closed.iter().map(|w| w.id.clone()).collect();
        let entry_body = serde_json::json!({
            "kind": "dynaep:lattice_change",
            "proposal_id": proposal.proposal_id,
            "proposer": proposal.proposer,
            "authority": proposal.authority,
            "allow": allow,
            "applied_live": applied_live,
            "staged_for_restart": staged_for_restart,
            "before_digest": before_digest,
            "after_digest": after_digest,
            "closed_walls": closed_ids,
            "recorded_at_ms": now_ms,
        });
        let entry_sha256 = sha256_hex(canonical_json(&entry_body).as_bytes());
        let audit_record = LatticeChangeAuditRecord {
            kind: String::from("dynaep:lattice_change"),
            proposal_id: proposal.proposal_id.clone(),
            proposer: proposal.proposer.clone(),
            authority: proposal.authority.clone(),
            allow,
            applied_live,
            staged_for_restart,
            before_digest: before_digest.clone(),
            after_digest: after_digest.clone(),
            closed_walls: closed_ids,
            recorded_at_ms: now_ms,
            entry_sha256,
        };
        const MAX_AUDIT_LOG: usize = 10_000;
        if self.audit_log.len() >= MAX_AUDIT_LOG {
            let drop_n = self.audit_log.len() + 1 - MAX_AUDIT_LOG;
            self.audit_log.drain(..drop_n);
        }
        self.audit_log.push(audit_record.clone());

        LatticeChangeDecision {
            allow,
            applied_live,
            staged_for_restart,
            before_digest,
            after_digest,
            walls,
            closed,
            audit_record,
        }
    }
}
