//! Governed lattice change proposals and transitive ancestor closure helpers.
//!
//! Sealed lattice change proposals run through a collect-all Admit pass:
//! - Additive / tightening mutations apply live only after Admit passes.
//! - Destructive / loosening mutations stage for restart and never weaken the live lattice.
//! - Before and after lattice digests are emitted as Evidence Ledger audit records.

use crate::causal::{canonical_json, sha256_hex};
use crate::constraints::LatticeConstraint;
use crate::{detect_cycle, validate_refs, wall, AdmitWall, LatticeNode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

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
            staged_restart_nodes: None,
            audit_log: Vec::new(),
        }
    }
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
    /// Evaluate a sealed proposal via collect-all Admit and apply additive changes live
    /// or stage destructive changes for restart.
    pub fn propose(
        &mut self,
        nodes: &mut HashMap<String, LatticeNode>,
        proposal: &LatticeChangeProposal,
        now_ms: i64,
    ) -> LatticeChangeDecision {
        let before_digest = compute_lattice_digest(nodes);
        let seal_ok =
            !proposal.seal_sha256.is_empty() && proposal.seal_sha256 == proposal.compute_seal();
        let auth_ok = self.authorized_authorities.contains(&proposal.authority);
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
