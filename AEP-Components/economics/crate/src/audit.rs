//! First-class Component 09 (Evidence Ledger) Coupled Double-Helix integration for Economics.
//!
//! Records every economic event (reservation, release, settlement, budget warning/deny,
//! velocity trip, governed-block trip and x402 payment/settlement/refund) as a canonical,
//! secret-redacted Strand A (`EntryDAG`) vertex with exact `CostRecord` and `TokenUsage`,
//! seals Strand B (`VerificationDAG`) RFC 6962 + ML-DSA-65/Ed25519 verification rungs and
//! enforces strict audit DENY on miss when configured.

use crate::scanner_guard::redact_json_value;
use crate::types::{CostEstimate, EconomicsError, MicroUsd};
use aep_evidence_ledger::{
    anchor_ledger_to_base_node, BaseNodeAnchorOptions, BaseNodeAnchorSummary, CostRecord,
    Ed25519WitnessKey, EntryAppendInput, EntryVertex, HelicalLedger, HelicalLedgerStore,
    HelixRecord, HelixVerifyOptions, HelixVerifyReport, MlDsaWitnessKey, TokenUsage,
    VerificationKind, VerificationRungInput, VerificationVertex, WitnessSignature,
};
use serde_json::{json, Value};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EconomicsAuditEventKind {
    Reserve,
    Release,
    Settle,
    BudgetWarn,
    BudgetDeny,
    VelocityTrip,
    GovernedBlockTrip,
    PeriodReset,
    X402Verify,
    X402Settle,
    X402Refund,
    X402Close,
    Rollback,
}

impl EconomicsAuditEventKind {
    pub const fn entry_type(self) -> &'static str {
        match self {
            Self::Reserve => "model:call",
            Self::Release => "action:rollback",
            Self::Settle => "model:call",
            Self::BudgetWarn => "action:evaluate",
            Self::BudgetDeny => "aep:reject",
            Self::VelocityTrip => "aep:reject",
            Self::GovernedBlockTrip => "scanner:finding",
            Self::PeriodReset => "action:result",
            Self::X402Verify | Self::X402Settle | Self::X402Refund | Self::X402Close => {
                "commerce:payment"
            }
            Self::Rollback => "action:rollback",
        }
    }

    pub const fn action_label(self) -> &'static str {
        match self {
            Self::Reserve => "economics:reserve",
            Self::Release => "economics:release",
            Self::Settle => "economics:settle",
            Self::BudgetWarn => "economics:budget_warn",
            Self::BudgetDeny => "economics:budget_deny",
            Self::VelocityTrip => "economics:velocity_trip",
            Self::GovernedBlockTrip => "economics:governed_block_trip",
            Self::PeriodReset => "economics:period_reset",
            Self::X402Verify => "economics:x402:verify",
            Self::X402Settle => "economics:x402:settle",
            Self::X402Refund => "economics:x402:refund",
            Self::X402Close => "economics:x402:close",
            Self::Rollback => "economics:rollback",
        }
    }
}

/// Economics audit record passed into `EconomicsAuditSink`.
#[derive(Debug, Clone)]
pub struct EconomicsAuditRecord {
    pub ts: String,
    pub actor_id: String,
    pub kind: EconomicsAuditEventKind,
    pub estimate: Option<CostEstimate>,
    pub amount_micro_usd: Option<MicroUsd>,
    pub metadata: Value,
    pub compensates_vertex_id: Option<String>,
    pub policy_scope_hash: Option<String>,
}

/// Sink abstraction allowing Economics to emit into a Double-Helix Evidence Ledger
/// or fail closed (`DENY on miss`) when `strict_audit` is active and persistence fails.
pub trait EconomicsAuditSink {
    fn emit(&mut self, record: &EconomicsAuditRecord) -> Result<EntryVertex, EconomicsError>;
}

/// Evidence Ledger Double-Helix auditor for Component 14 Economics.
pub struct HelicalEconomicsAuditor {
    ledger: HelicalLedger,
    store: Option<HelicalLedgerStore>,
    strict_audit: bool,
    ed25519_witness: Option<Ed25519WitnessKey>,
    mldsa_witness: Option<MlDsaWitnessKey>,
}

impl HelicalEconomicsAuditor {
    pub fn in_memory(
        session_id: impl Into<String>,
        strict_audit: bool,
    ) -> Result<Self, EconomicsError> {
        let ledger = HelicalLedger::new(session_id, None)
            .map_err(|e| EconomicsError::AuditDenied(format!("init HelicalLedger failed: {e}")))?;
        Ok(Self {
            ledger,
            store: None,
            strict_audit,
            ed25519_witness: None,
            mldsa_witness: None,
        })
    }

    pub fn open_persistent(
        base_dir: &Path,
        session_id: &str,
        strict_audit: bool,
    ) -> Result<Self, EconomicsError> {
        let store = HelicalLedgerStore::open(base_dir, session_id).map_err(|e| {
            EconomicsError::AuditDenied(format!("open HelicalLedgerStore failed: {e}"))
        })?;
        let ledger = store
            .load(None)
            .map_err(|e| EconomicsError::AuditDenied(format!("load HelicalLedger failed: {e}")))?;
        Ok(Self {
            ledger,
            store: Some(store),
            strict_audit,
            ed25519_witness: None,
            mldsa_witness: None,
        })
    }

    pub fn with_ed25519_witness(mut self, key: Ed25519WitnessKey) -> Self {
        self.ed25519_witness = Some(key);
        self
    }

    pub fn with_mldsa_witness(mut self, key: MlDsaWitnessKey) -> Self {
        self.mldsa_witness = Some(key);
        self
    }

    pub fn is_strict(&self) -> bool {
        self.strict_audit
    }

    pub fn ledger(&self) -> &HelicalLedger {
        &self.ledger
    }

    /// Seal a Strand B verification rung covering all recorded economic Strand A entries,
    /// signing with configured ML-DSA-65 and/or Ed25519 witness keys.
    pub fn seal_settlement_rung(
        &mut self,
        ts: impl Into<String>,
        witness_id: impl Into<String>,
        metadata: Value,
    ) -> Result<VerificationVertex, EconomicsError> {
        let mut clean_meta = metadata;
        redact_json_value(&mut clean_meta);
        let ts_str = ts.into();
        let witness_str = witness_id.into();

        let kind = if self.mldsa_witness.is_some() {
            VerificationKind::PqAttestation
        } else {
            VerificationKind::MerkleCheckpoint
        };
        let mut rung = self
            .ledger
            .seal_verification_rung(VerificationRungInput {
                ts: ts_str,
                kind,
                witness_id: witness_str,
                entry_frontier: None,
                verif_parents: None,
                metadata: json!({
                    "details": clean_meta
                }),
                signatures: Vec::new(),
            })
            .map_err(|e| {
                EconomicsError::AuditDenied(format!("seal_verification_rung failed: {e}"))
            })?;

        let mut attached: Vec<WitnessSignature> = Vec::new();
        if let Some(k) = &self.mldsa_witness {
            let sig = k
                .sign(rung.verif_id.as_bytes())
                .map_err(|e| EconomicsError::AuditDenied(format!("ML-DSA-65 sign failed: {e}")))?;
            self.ledger
                .attach_signature(&rung.verif_id, sig.clone())
                .map_err(|e| {
                    EconomicsError::AuditDenied(format!("attach ML-DSA-65 sig failed: {e}"))
                })?;
            attached.push(sig);
        }
        if let Some(k) = &self.ed25519_witness {
            let sig = k
                .sign(rung.verif_id.as_bytes())
                .map_err(|e| EconomicsError::AuditDenied(format!("Ed25519 sign failed: {e}")))?;
            self.ledger
                .attach_signature(&rung.verif_id, sig.clone())
                .map_err(|e| {
                    EconomicsError::AuditDenied(format!("attach Ed25519 sig failed: {e}"))
                })?;
            attached.push(sig);
        }
        rung.signatures = attached;

        if let Some(store) = &self.store {
            store
                .append_record(&HelixRecord::Verification(rung.clone()))
                .map_err(|e| EconomicsError::AuditDenied(format!("persist rung failed: {e}")))?;
        }
        Ok(rung)
    }

    /// Verify full Double-Helix consistency and RFC 6962 Merkle proofs across the economic audit trail.
    pub fn verify_audit_trail(&self, opts: &HelixVerifyOptions) -> HelixVerifyReport {
        self.ledger.verify_helix(opts)
    }

    /// Cross-anchor this economic Evidence Ledger against the Base Node SQLite runtime ledger (read-only).
    pub fn cross_anchor_base_node(
        &mut self,
        opts: BaseNodeAnchorOptions<'_>,
    ) -> Result<BaseNodeAnchorSummary, EconomicsError> {
        let (rung, summary) = anchor_ledger_to_base_node(&mut self.ledger, opts).map_err(|e| {
            EconomicsError::AuditDenied(format!("Base Node cross-anchor failed: {e}"))
        })?;
        if let Some(store) = &self.store {
            store
                .append_record(&HelixRecord::Verification(rung))
                .map_err(|e| {
                    EconomicsError::AuditDenied(format!(
                        "persist Base Node anchor rung failed: {e}"
                    ))
                })?;
        }
        Ok(summary)
    }
}

impl EconomicsAuditSink for HelicalEconomicsAuditor {
    fn emit(&mut self, record: &EconomicsAuditRecord) -> Result<EntryVertex, EconomicsError> {
        let mut payload = json!({
            "economics_action": record.kind.action_label(),
            "details": record.metadata,
        });
        if let Some(amt) = record.amount_micro_usd {
            payload["amount_micro_usd"] = json!(amt.raw().to_string());
        }
        redact_json_value(&mut payload);

        let (tokens, cost) = if let Some(est) = &record.estimate {
            let input_total = est
                .estimated_input_tokens
                .saturating_add(est.cache_read_tokens)
                .saturating_add(est.cache_write_tokens);
            let t = TokenUsage {
                input: input_total,
                output: est.estimated_output_tokens,
                total: input_total.saturating_add(est.estimated_output_tokens),
            };
            let input_micro = est
                .prompt_micro_usd
                .saturating_add(est.cache_read_micro_usd)
                .saturating_add(est.cache_write_micro_usd);
            let c = CostRecord {
                input_cost: input_micro.to_usd_f64(),
                output_cost: est.completion_micro_usd.to_usd_f64(),
                total_cost: est.total_micro_usd.to_usd_f64(),
                currency: String::from("USD"),
                cost_micro_usd: Some(est.total_micro_usd.raw()),
            };
            (Some(t), Some(c))
        } else if let Some(amt) = record.amount_micro_usd {
            (
                None,
                Some(CostRecord {
                    input_cost: 0.0,
                    output_cost: 0.0,
                    total_cost: amt.to_usd_f64(),
                    currency: String::from("USD"),
                    cost_micro_usd: Some(amt.raw()),
                }),
            )
        } else {
            (None, None)
        };

        let vertex = self
            .ledger
            .append_entry(EntryAppendInput {
                ts: record.ts.clone(),
                actor_id: record.actor_id.clone(),
                entry_type: record.kind.entry_type().to_string(),
                parents: None,
                anchor_verif_id: None,
                compensates_vertex_id: record.compensates_vertex_id.clone(),
                data: payload,
                state_ref: None,
                tokens,
                cost,
                policy_scope_hash: record.policy_scope_hash.clone(),
            })
            .map_err(|e| {
                EconomicsError::AuditDenied(format!("append Strand A entry failed: {e}"))
            })?;

        if let Some(store) = &self.store {
            if let Err(e) = store.append_record(&HelixRecord::Entry(vertex.clone())) {
                if self.strict_audit {
                    return Err(EconomicsError::AuditDenied(format!(
                        "persist Strand A entry failed (strictAudit DENY on miss): {e}"
                    )));
                }
            }
        }
        Ok(vertex)
    }
}
