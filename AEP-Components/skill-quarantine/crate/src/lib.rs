//! AEP 2.9 cryptographic GAP skill and WASM Policy Wall quarantine gate.
//!
//! Enforces `AEP-Components/gap/policies/reference/ux-skill-quarantine.gap`:
//! every agent-authored GAP skill, routine template or `wasm_extension` Policy
//! Wall enters quarantine in status `proposed` bound to its exact SHA-256 digest.
//! Execution hits `DENY on miss` until an operator signs `Keep` pinning the
//! SHA-256 digest, and any byte mutation forces immediate re-quarantine and DENY.

use aep_evidence_ledger::{
    canonical_json_string, sha256_prefixed, verify_witness_signature_pinned, Ed25519WitnessKey,
    EntryAppendInput, HelicalLedger, WitnessSignature,
};
use aep_gap::GapChecker;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use thiserror::Error;

/// Backing GAP v1.3 instruction address for cryptographic skill quarantine.
pub const QUARANTINE_POLICY_ADDRESS: &str = "dev.aep.ux/skill-quarantine.v1";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum QuarantineError {
    #[error("DENY: empty field '{0}'")]
    EmptyField(&'static str),
    #[error("DENY: proposal '{0}' already exists")]
    DuplicateProposal(String),
    #[error("DENY: proposal '{0}' not found")]
    NotFound(String),
    #[error("DENY: invalid GAP v1.3 artifact: {0}")]
    InvalidGapArtifact(String),
    #[error("DENY: empty artifact payload")]
    EmptyArtifact,
    #[error("DENY: SHA-256 digest mismatch (expected {expected}, actual {actual})")]
    DigestMismatch { expected: String, actual: String },
    #[error("DENY: invalid operator Keep intent signature: {0}")]
    InvalidOperatorSignature(String),
    #[error("DENY: untrusted operator DID '{0}' (no pinned public key)")]
    UntrustedOperator(String),
    #[error("DENY: proposal '{0}' is already rejected and purged")]
    AlreadyRejected(String),
    #[error("DENY: evidence ledger error: {0}")]
    EvidenceLedger(String),
}

/// Kind of agent-authored artifact held inside quarantine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    GapSkill,
    RoutineTemplate,
    WasmPolicyWall,
}

/// Quarantine lifecycle status of a proposed artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineStatus {
    Proposed,
    Kept,
    Rejected,
}

/// Signed operator Intent approval promoting a quarantined artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepApproval {
    pub operator_did: String,
    pub intent_id: String,
    pub pinned_sha256: String,
    pub signature: WitnessSignature,
    pub approved_at: String,
}

/// Quarantine record stored per agent-authored artifact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub proposal_id: String,
    pub author_agent_id: String,
    pub artifact_kind: ArtifactKind,
    pub sha256_digest: String,
    pub status: QuarantineStatus,
    pub created_at: String,
    pub keep_approval: Option<KeepApproval>,
    pub reject_reason: Option<String>,
    pub evidence_vertex_id: String,
    #[serde(skip_serializing)]
    pub artifact_bytes: Vec<u8>,
}

/// Admit Gate verdict returned when checking whether an artifact may execute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineAdmitVerdict {
    pub allow: bool,
    pub proposal_id: String,
    pub status: Option<QuarantineStatus>,
    pub reason: String,
    pub observed_sha256: String,
    pub evidence_vertex_id: Option<String>,
}

/// Canonical signing payload for an operator `Keep` Intent Ledger approval.
pub fn keep_signing_message(
    proposal_id: &str,
    artifact_kind: ArtifactKind,
    sha256_digest: &str,
    operator_did: &str,
    intent_id: &str,
) -> Vec<u8> {
    let payload = json!({
        "policy": QUARANTINE_POLICY_ADDRESS,
        "decision": "keep",
        "proposal_id": proposal_id,
        "artifact_kind": artifact_kind,
        "sha256_digest": sha256_digest,
        "operator_did": operator_did,
        "intent_id": intent_id,
    });
    let canon = canonical_json_string(&payload).unwrap_or_else(|_| payload.to_string());
    canon.into_bytes()
}

/// Sign an operator `Keep` Intent approval for a quarantined artifact.
pub fn sign_keep_approval(
    key: &Ed25519WitnessKey,
    proposal_id: &str,
    artifact_kind: ArtifactKind,
    sha256_digest: &str,
    operator_did: &str,
    intent_id: &str,
) -> Result<WitnessSignature, QuarantineError> {
    let msg = keep_signing_message(
        proposal_id,
        artifact_kind,
        sha256_digest,
        operator_did,
        intent_id,
    );
    key.sign(&msg)
        .map_err(|e| QuarantineError::InvalidOperatorSignature(e.to_string()))
}

/// Cryptographic quarantine store and Admit Gate hook for agent-authored skills.
pub struct QuarantineGate {
    records: BTreeMap<String, QuarantineRecord>,
    trusted_operators: BTreeMap<String, String>,
    ledger: HelicalLedger,
}

impl QuarantineGate {
    pub fn new(session_id: impl Into<String>) -> Result<Self, QuarantineError> {
        let ledger = HelicalLedger::new(session_id, None)
            .map_err(|e| QuarantineError::EvidenceLedger(e.to_string()))?;
        Ok(Self {
            records: BTreeMap::new(),
            trusted_operators: BTreeMap::new(),
            ledger,
        })
    }

    pub fn with_trusted_operator(
        mut self,
        operator_did: impl Into<String>,
        public_key_hex: impl Into<String>,
    ) -> Self {
        self.register_trusted_operator(operator_did, public_key_hex);
        self
    }

    pub fn register_trusted_operator(
        &mut self,
        operator_did: impl Into<String>,
        public_key_hex: impl Into<String>,
    ) {
        let did = operator_did.into().trim().to_string();
        let pk = public_key_hex.into().trim().to_string();
        if !did.is_empty() && !pk.is_empty() {
            self.trusted_operators.insert(did, pk);
        }
    }

    pub fn revoke_trusted_operator(&mut self, operator_did: &str) -> bool {
        self.trusted_operators.remove(operator_did.trim()).is_some()
    }

    pub fn trusted_operators(&self) -> &BTreeMap<String, String> {
        &self.trusted_operators
    }

    pub fn ledger(&self) -> &HelicalLedger {
        &self.ledger
    }

    pub fn list(&self) -> Vec<QuarantineRecord> {
        self.records.values().cloned().collect()
    }

    pub fn get(&self, proposal_id: &str) -> Option<&QuarantineRecord> {
        self.records.get(proposal_id)
    }

    /// Submit an agent-authored GAP skill, routine template or WASM Policy Wall
    /// into quarantine with initial status `Proposed` locked by its SHA-256 digest.
    pub fn propose(
        &mut self,
        proposal_id: impl Into<String>,
        author_agent_id: impl Into<String>,
        artifact_kind: ArtifactKind,
        artifact_bytes: Vec<u8>,
        ts: impl Into<String>,
    ) -> Result<QuarantineRecord, QuarantineError> {
        let proposal_id = proposal_id.into();
        let author_agent_id = author_agent_id.into();
        let ts = ts.into();

        if proposal_id.trim().is_empty() {
            return Err(QuarantineError::EmptyField("proposal_id"));
        }
        if author_agent_id.trim().is_empty() {
            return Err(QuarantineError::EmptyField("author_agent_id"));
        }
        if artifact_bytes.is_empty() {
            return Err(QuarantineError::EmptyArtifact);
        }
        if self.records.contains_key(&proposal_id) {
            return Err(QuarantineError::DuplicateProposal(proposal_id));
        }

        if matches!(
            artifact_kind,
            ArtifactKind::GapSkill | ArtifactKind::RoutineTemplate
        ) {
            let text = std::str::from_utf8(&artifact_bytes)
                .map_err(|e| QuarantineError::InvalidGapArtifact(format!("utf-8: {e}")))?;
            let checker = GapChecker::new().map_err(QuarantineError::InvalidGapArtifact)?;
            let report = checker.check_source(text);
            if !report.ok() {
                let msgs: Vec<String> = report.problems.into_iter().map(|p| p.message).collect();
                return Err(QuarantineError::InvalidGapArtifact(msgs.join("; ")));
            }
        }

        let digest = sha256_prefixed(&artifact_bytes);
        let vertex_id = self.append_ledger(
            &author_agent_id,
            "quarantine.propose",
            json!({
                "proposal_id": proposal_id,
                "artifact_kind": artifact_kind,
                "sha256_digest": digest,
                "status": "proposed",
            }),
            &ts,
        )?;

        let rec = QuarantineRecord {
            proposal_id: proposal_id.clone(),
            author_agent_id,
            artifact_kind,
            sha256_digest: digest,
            status: QuarantineStatus::Proposed,
            created_at: ts,
            keep_approval: None,
            reject_reason: None,
            evidence_vertex_id: vertex_id,
            artifact_bytes,
        };
        self.records.insert(proposal_id, rec.clone());
        Ok(rec)
    }

    /// Promote a quarantined proposal to `Kept` after verifying operator Intent
    /// signature and exact SHA-256 digest match.
    pub fn keep(
        &mut self,
        proposal_id: &str,
        operator_did: &str,
        intent_id: &str,
        expected_sha256: &str,
        signature: WitnessSignature,
        ts: impl Into<String>,
    ) -> Result<QuarantineRecord, QuarantineError> {
        if operator_did.trim().is_empty() {
            return Err(QuarantineError::EmptyField("operator_did"));
        }
        if intent_id.trim().is_empty() {
            return Err(QuarantineError::EmptyField("intent_id"));
        }
        let ts = ts.into();
        let existing = self
            .records
            .get(proposal_id)
            .cloned()
            .ok_or_else(|| QuarantineError::NotFound(proposal_id.to_string()))?;
        if existing.status == QuarantineStatus::Rejected {
            return Err(QuarantineError::AlreadyRejected(proposal_id.to_string()));
        }
        let actual_digest = sha256_prefixed(&existing.artifact_bytes);
        if actual_digest != existing.sha256_digest || expected_sha256 != actual_digest {
            return Err(QuarantineError::DigestMismatch {
                expected: expected_sha256.to_string(),
                actual: actual_digest,
            });
        }
        let Some(pinned_pk) = self.trusted_operators.get(operator_did.trim()) else {
            return Err(QuarantineError::UntrustedOperator(operator_did.to_string()));
        };
        if signature.witness_id.trim() != operator_did.trim() {
            return Err(QuarantineError::InvalidOperatorSignature(String::from(
                "signature witness_id does not match operator_did",
            )));
        }
        let msg = keep_signing_message(
            proposal_id,
            existing.artifact_kind,
            &actual_digest,
            operator_did,
            intent_id,
        );
        if !verify_witness_signature_pinned(&msg, &signature, pinned_pk) {
            return Err(QuarantineError::InvalidOperatorSignature(String::from(
                "pinned operator signature verification failed",
            )));
        }

        let vertex_id = self.append_ledger(
            operator_did,
            "quarantine.keep",
            json!({
                "proposal_id": proposal_id,
                "artifact_kind": existing.artifact_kind,
                "pinned_sha256": actual_digest,
                "intent_id": intent_id,
                "decision": "keep",
            }),
            &ts,
        )?;

        let approval = KeepApproval {
            operator_did: operator_did.to_string(),
            intent_id: intent_id.to_string(),
            pinned_sha256: actual_digest,
            signature,
            approved_at: ts,
        };
        let rec = self
            .records
            .get_mut(proposal_id)
            .ok_or_else(|| QuarantineError::NotFound(proposal_id.to_string()))?;
        rec.status = QuarantineStatus::Kept;
        rec.keep_approval = Some(approval);
        rec.evidence_vertex_id = vertex_id;
        Ok(rec.clone())
    }

    /// Reject a quarantined proposal, purging its bytes and recording an
    /// immutable denial receipt on the Evidence Ledger.
    pub fn reject(
        &mut self,
        proposal_id: &str,
        operator_did: &str,
        reason: &str,
        ts: impl Into<String>,
    ) -> Result<QuarantineRecord, QuarantineError> {
        if operator_did.trim().is_empty() {
            return Err(QuarantineError::EmptyField("operator_did"));
        }
        let ts = ts.into();
        let existing = self
            .records
            .get(proposal_id)
            .cloned()
            .ok_or_else(|| QuarantineError::NotFound(proposal_id.to_string()))?;
        let vertex_id = self.append_ledger(
            operator_did,
            "quarantine.reject",
            json!({
                "proposal_id": proposal_id,
                "artifact_kind": existing.artifact_kind,
                "sha256_digest": existing.sha256_digest,
                "decision": "reject",
                "reason": reason,
            }),
            &ts,
        )?;

        let rec = self
            .records
            .get_mut(proposal_id)
            .ok_or_else(|| QuarantineError::NotFound(proposal_id.to_string()))?;
        rec.status = QuarantineStatus::Rejected;
        rec.keep_approval = None;
        rec.reject_reason = Some(reason.to_string());
        rec.artifact_bytes.clear();
        rec.evidence_vertex_id = vertex_id;
        Ok(rec.clone())
    }

    /// Admit Gate execution check (`DENY on miss`): allows execution ONLY when
    /// the proposal is `Kept`, its operator Intent signature verifies and the
    /// live `runtime_bytes` SHA-256 matches the pinned digest byte-for-byte.
    /// Any digest mismatch forces immediate re-quarantine and DENY.
    pub fn admit_execution(
        &mut self,
        proposal_id: &str,
        runtime_bytes: &[u8],
        ts: impl Into<String>,
    ) -> Result<QuarantineAdmitVerdict, QuarantineError> {
        let ts = ts.into();
        let observed = sha256_prefixed(runtime_bytes);
        let Some(existing) = self.records.get(proposal_id).cloned() else {
            let vid = self.append_ledger(
                "admit-gate",
                "quarantine.admit.deny",
                json!({
                    "proposal_id": proposal_id,
                    "reason": "deny.unknown_proposal",
                    "observed_sha256": observed,
                }),
                &ts,
            )?;
            return Ok(QuarantineAdmitVerdict {
                allow: false,
                proposal_id: proposal_id.to_string(),
                status: None,
                reason: String::from("deny.unknown_proposal"),
                observed_sha256: observed,
                evidence_vertex_id: Some(vid),
            });
        };

        match existing.status {
            QuarantineStatus::Proposed => {
                let vid = self.append_ledger(
                    "admit-gate",
                    "quarantine.admit.deny",
                    json!({
                        "proposal_id": proposal_id,
                        "reason": "deny.quarantined_awaiting_keep",
                        "observed_sha256": observed,
                    }),
                    &ts,
                )?;
                Ok(QuarantineAdmitVerdict {
                    allow: false,
                    proposal_id: proposal_id.to_string(),
                    status: Some(QuarantineStatus::Proposed),
                    reason: String::from("deny.quarantined_awaiting_keep"),
                    observed_sha256: observed,
                    evidence_vertex_id: Some(vid),
                })
            }
            QuarantineStatus::Rejected => {
                let vid = self.append_ledger(
                    "admit-gate",
                    "quarantine.admit.deny",
                    json!({
                        "proposal_id": proposal_id,
                        "reason": "deny.rejected_and_purged",
                        "observed_sha256": observed,
                    }),
                    &ts,
                )?;
                Ok(QuarantineAdmitVerdict {
                    allow: false,
                    proposal_id: proposal_id.to_string(),
                    status: Some(QuarantineStatus::Rejected),
                    reason: String::from("deny.rejected_and_purged"),
                    observed_sha256: observed,
                    evidence_vertex_id: Some(vid),
                })
            }
            QuarantineStatus::Kept => {
                let Some(ref approval) = existing.keep_approval else {
                    return self.re_quarantine_and_deny(
                        proposal_id,
                        &observed,
                        "deny.missing_keep_approval_re_quarantined",
                        &ts,
                    );
                };
                if observed != approval.pinned_sha256 || observed != existing.sha256_digest {
                    return self.re_quarantine_and_deny(
                        proposal_id,
                        &observed,
                        "deny.digest_mismatch_re_quarantined",
                        &ts,
                    );
                }
                let Some(pinned_pk) = self
                    .trusted_operators
                    .get(approval.operator_did.trim())
                    .cloned()
                else {
                    return self.re_quarantine_and_deny(
                        proposal_id,
                        &observed,
                        "deny.untrusted_operator_re_quarantined",
                        &ts,
                    );
                };
                if approval.signature.witness_id.trim() != approval.operator_did.trim() {
                    return self.re_quarantine_and_deny(
                        proposal_id,
                        &observed,
                        "deny.witness_id_mismatch_re_quarantined",
                        &ts,
                    );
                }
                let msg = keep_signing_message(
                    proposal_id,
                    existing.artifact_kind,
                    &approval.pinned_sha256,
                    &approval.operator_did,
                    &approval.intent_id,
                );
                if !verify_witness_signature_pinned(&msg, &approval.signature, &pinned_pk) {
                    return self.re_quarantine_and_deny(
                        proposal_id,
                        &observed,
                        "deny.invalid_keep_signature_re_quarantined",
                        &ts,
                    );
                }
                Ok(QuarantineAdmitVerdict {
                    allow: true,
                    proposal_id: proposal_id.to_string(),
                    status: Some(QuarantineStatus::Kept),
                    reason: String::from("allow.pinned_sha256_verified"),
                    observed_sha256: observed,
                    evidence_vertex_id: Some(existing.evidence_vertex_id),
                })
            }
        }
    }

    fn re_quarantine_and_deny(
        &mut self,
        proposal_id: &str,
        observed_sha256: &str,
        reason: &str,
        ts: &str,
    ) -> Result<QuarantineAdmitVerdict, QuarantineError> {
        if let Some(rec) = self.records.get_mut(proposal_id) {
            rec.status = QuarantineStatus::Proposed;
            rec.keep_approval = None;
        }
        let vid = self.append_ledger(
            "admit-gate",
            "quarantine.re_quarantine.deny",
            json!({
                "proposal_id": proposal_id,
                "reason": reason,
                "observed_sha256": observed_sha256,
                "new_status": "proposed",
            }),
            ts,
        )?;
        Ok(QuarantineAdmitVerdict {
            allow: false,
            proposal_id: proposal_id.to_string(),
            status: Some(QuarantineStatus::Proposed),
            reason: reason.to_string(),
            observed_sha256: observed_sha256.to_string(),
            evidence_vertex_id: Some(vid),
        })
    }

    fn append_ledger(
        &mut self,
        actor_id: &str,
        entry_type: &str,
        data: serde_json::Value,
        ts: &str,
    ) -> Result<String, QuarantineError> {
        let vertex = self
            .ledger
            .append_entry(EntryAppendInput {
                ts: ts.to_string(),
                actor_id: actor_id.to_string(),
                entry_type: entry_type.to_string(),
                parents: None,
                anchor_verif_id: None,
                compensates_vertex_id: None,
                data,
                state_ref: Some(String::from(QUARANTINE_POLICY_ADDRESS)),
                tokens: None,
                cost: None,
                policy_scope_hash: None,
            })
            .map_err(|e| QuarantineError::EvidenceLedger(e.to_string()))?;
        Ok(vertex.vertex_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aep_evidence_ledger::HelixVerifyOptions;

    fn sample_gap_skill() -> Vec<u8> {
        r#"address:
  domain: dev.aep.skills
  id: triage-helper.v1
pattern: "Summarize open issues into structured tickets."
action:
  type: structured
  schema: TriageSummary
  content: "Emit a read-only summary draft."
weight: 1.0
composition:
  type: atomic
metadata:
  provenance: "agent.proposal"
  version: "1.0.0"
  stability: experimental
  agent_permission:
    - agent_id: coding-agent
      action: skill_propose
types:
  TriageSummary:
    format: json
    fields:
      summary: string
"#
        .as_bytes()
        .to_vec()
    }

    #[test]
    fn quarantined_skill_hits_deny_until_keep_and_re_quarantines_on_tamper() {
        let op_key = match Ed25519WitnessKey::generate("did:aep:operator-1") {
            Ok(k) => k,
            Err(e) => panic!("op key: {e}"),
        };
        let mut gate = match QuarantineGate::new("sess-quar-1") {
            Ok(g) => g.with_trusted_operator("did:aep:operator-1", &op_key.public_hex),
            Err(e) => panic!("gate init: {e}"),
        };
        let bytes = sample_gap_skill();

        // Unknown proposal => DENY on miss.
        let miss = match gate.admit_execution("unknown-skill", &bytes, "2026-12-06T12:00:00Z") {
            Ok(v) => v,
            Err(e) => panic!("miss check: {e}"),
        };
        assert!(!miss.allow);
        assert_eq!(miss.reason, "deny.unknown_proposal");

        // Propose skill => enters quarantine as Proposed.
        let rec = match gate.propose(
            "skill-triage-1",
            "coding-agent",
            ArtifactKind::GapSkill,
            bytes.clone(),
            "2026-12-06T12:00:01Z",
        ) {
            Ok(r) => r,
            Err(e) => panic!("propose: {e}"),
        };
        assert_eq!(rec.status, QuarantineStatus::Proposed);

        // Before operator Keep => DENY.
        let pre_keep = match gate.admit_execution("skill-triage-1", &bytes, "2026-12-06T12:00:02Z")
        {
            Ok(v) => v,
            Err(e) => panic!("pre_keep: {e}"),
        };
        assert!(!pre_keep.allow);
        assert_eq!(pre_keep.reason, "deny.quarantined_awaiting_keep");

        // Operator signs Keep pinning exact SHA-256.
        let sig = match sign_keep_approval(
            &op_key,
            "skill-triage-1",
            ArtifactKind::GapSkill,
            &rec.sha256_digest,
            "did:aep:operator-1",
            "intent-keep-1",
        ) {
            Ok(s) => s,
            Err(e) => panic!("sign keep: {e}"),
        };
        let kept = match gate.keep(
            "skill-triage-1",
            "did:aep:operator-1",
            "intent-keep-1",
            &rec.sha256_digest,
            sig,
            "2026-12-06T12:00:03Z",
        ) {
            Ok(r) => r,
            Err(e) => panic!("keep: {e}"),
        };
        assert_eq!(kept.status, QuarantineStatus::Kept);

        // Exact matching bytes => ALLOW.
        let ok = match gate.admit_execution("skill-triage-1", &bytes, "2026-12-06T12:00:04Z") {
            Ok(v) => v,
            Err(e) => panic!("admit ok: {e}"),
        };
        assert!(ok.allow);

        // Modify a single byte => immediate DENY + re-quarantine back to Proposed!
        let mut tampered = bytes.clone();
        tampered.push(b' ');
        let bad = match gate.admit_execution("skill-triage-1", &tampered, "2026-12-06T12:00:05Z") {
            Ok(v) => v,
            Err(e) => panic!("admit tamper: {e}"),
        };
        assert!(!bad.allow);
        assert_eq!(bad.reason, "deny.digest_mismatch_re_quarantined");
        assert_eq!(
            gate.get("skill-triage-1").map(|r| r.status),
            Some(QuarantineStatus::Proposed)
        );

        // Even original bytes now hit DENY until re-approved.
        let after_tamper =
            match gate.admit_execution("skill-triage-1", &bytes, "2026-12-06T12:00:06Z") {
                Ok(v) => v,
                Err(e) => panic!("after tamper: {e}"),
            };
        assert!(!after_tamper.allow);

        let verify = gate.ledger().verify_helix(&HelixVerifyOptions::default());
        assert!(verify.valid, "evidence ledger must verify cleanly");
    }

    #[test]
    fn reject_purges_bytes_and_blocks_future_keep_or_execution() {
        let mut gate = match QuarantineGate::new("sess-quar-2") {
            Ok(g) => g,
            Err(e) => panic!("gate init: {e}"),
        };
        let wasm_bytes = b"\0asm\x01\x00\x00\x00".to_vec();
        let rec = match gate.propose(
            "wall-wasm-1",
            "coding-agent",
            ArtifactKind::WasmPolicyWall,
            wasm_bytes.clone(),
            "2026-12-06T12:01:00Z",
        ) {
            Ok(r) => r,
            Err(e) => panic!("propose wasm: {e}"),
        };
        let rejected = match gate.reject(
            &rec.proposal_id,
            "did:aep:operator-1",
            "unreviewed wall",
            "2026-12-06T12:01:05Z",
        ) {
            Ok(r) => r,
            Err(e) => panic!("reject: {e}"),
        };
        assert_eq!(rejected.status, QuarantineStatus::Rejected);
        assert!(rejected.artifact_bytes.is_empty());

        let verdict = match gate.admit_execution("wall-wasm-1", &wasm_bytes, "2026-12-06T12:01:06Z")
        {
            Ok(v) => v,
            Err(e) => panic!("admit rejected: {e}"),
        };
        assert!(!verdict.allow);
        assert_eq!(verdict.reason, "deny.rejected_and_purged");
    }

    #[test]
    fn aep_sec_040_self_signed_keep_and_revoked_operator_denied() {
        let fault = std::env::var("AEP_SEC040_FAULT").as_deref() == Ok("1");
        let trusted = match Ed25519WitnessKey::generate("did:aep:operator-trusted") {
            Ok(k) => k,
            Err(e) => panic!("trusted key: {e}"),
        };
        let rogue = match Ed25519WitnessKey::generate("did:aep:operator-trusted") {
            Ok(k) => k,
            Err(e) => panic!("rogue key: {e}"),
        };
        let mut gate = match QuarantineGate::new("sess-sec040") {
            Ok(g) => g,
            Err(e) => panic!("gate: {e}"),
        };
        let bytes = b"\0asm\x01\x00\x00\x00".to_vec();
        let rec = match gate.propose(
            "wall-040",
            "agent-x",
            ArtifactKind::WasmPolicyWall,
            bytes.clone(),
            "2026-12-17T00:00:00Z",
        ) {
            Ok(r) => r,
            Err(e) => panic!("propose: {e}"),
        };
        let rogue_sig = match sign_keep_approval(
            &rogue,
            "wall-040",
            ArtifactKind::WasmPolicyWall,
            &rec.sha256_digest,
            "did:aep:operator-trusted",
            "intent-rogue",
        ) {
            Ok(s) => s,
            Err(e) => panic!("sign rogue: {e}"),
        };
        // Empty trust store denies self-signed keep.
        let empty_denied = gate
            .keep(
                "wall-040",
                "did:aep:operator-trusted",
                "intent-rogue",
                &rec.sha256_digest,
                rogue_sig.clone(),
                "2026-12-17T00:00:01Z",
            )
            .is_err();
        assert_eq!(empty_denied, !fault);

        // Pinning trusted key still denies rogue key claiming the same DID.
        gate.register_trusted_operator("did:aep:operator-trusted", &trusted.public_hex);
        let rogue_denied = gate
            .keep(
                "wall-040",
                "did:aep:operator-trusted",
                "intent-rogue",
                &rec.sha256_digest,
                rogue_sig,
                "2026-12-17T00:00:02Z",
            )
            .is_err();
        assert!(rogue_denied);

        // Trusted signature succeeds, then revoking operator forces re-quarantine on admit.
        let ok_sig = match sign_keep_approval(
            &trusted,
            "wall-040",
            ArtifactKind::WasmPolicyWall,
            &rec.sha256_digest,
            "did:aep:operator-trusted",
            "intent-ok",
        ) {
            Ok(s) => s,
            Err(e) => panic!("sign ok: {e}"),
        };
        assert!(gate
            .keep(
                "wall-040",
                "did:aep:operator-trusted",
                "intent-ok",
                &rec.sha256_digest,
                ok_sig,
                "2026-12-17T00:00:03Z",
            )
            .is_ok());
        assert!(gate.revoke_trusted_operator("did:aep:operator-trusted"));
        let post_revoke = match gate.admit_execution("wall-040", &bytes, "2026-12-17T00:00:04Z") {
            Ok(v) => v,
            Err(e) => panic!("admit post revoke: {e}"),
        };
        assert!(!post_revoke.allow);
        assert_eq!(post_revoke.reason, "deny.untrusted_operator_re_quarantined");
    }
}
