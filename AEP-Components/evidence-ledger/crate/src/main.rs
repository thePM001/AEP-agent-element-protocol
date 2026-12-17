//! Standalone CLI for AEP 2.9 Component 09 (Evidence Ledger - Coupled Double-Helix Dual-DAG).
//!
//! Subcommands:
//!   append, seal-rung, verify-chain, verify-helix, merkle-proof, consistency-proof,
//!   anchor-base-node, offline-merge, export-bundle, verify-bundle, inspect

use aep_evidence_ledger::{
    anchor_ledger_to_base_node, generate_consistency_proof, generate_inclusion_proof,
    rfc6962_compute_root, verify_consistency_proof, verify_inclusion_proof,
    verify_witness_signature_pinned, BaseNodeAnchorOptions, Ed25519WitnessKey, EntryAppendInput,
    HelicalLedgerStore, HelixVerifyOptions, MlDsaWitnessKey, PersistentOfflineBranch,
    VerificationKind, VerificationRungInput, WitnessSignature,
};
use clap::{Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "aep-evidence-ledger",
    about = "AEP 2.9 Coupled Double-Helix Dual-DAG Evidence Ledger CLI (RFC 6962 + ML-DSA-65/Ed25519)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RungKindArg {
    MerkleCheckpoint,
    PqAttestation,
    BaseNodeAnchor,
    TsaWitness,
    RollbackAudit,
}

impl From<RungKindArg> for VerificationKind {
    fn from(value: RungKindArg) -> Self {
        match value {
            RungKindArg::MerkleCheckpoint => Self::MerkleCheckpoint,
            RungKindArg::PqAttestation => Self::PqAttestation,
            RungKindArg::BaseNodeAnchor => Self::BaseNodeAnchor,
            RungKindArg::TsaWitness => Self::TsaWitness,
            RungKindArg::RollbackAudit => Self::RollbackAudit,
        }
    }
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Append a Strand A entry vertex to a session helix.
    Append {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        session_id: String,
        #[arg(long)]
        actor_id: String,
        #[arg(long)]
        entry_type: String,
        #[arg(long, default_value = "{}")]
        data_json: String,
        #[arg(long, default_value = "2026-12-02T08:00:00.000Z")]
        ts: String,
        #[arg(long)]
        parent: Vec<String>,
        #[arg(long)]
        max_pitch: Option<usize>,
    },
    /// Seal a Strand B verification rung with RFC 6962 Merkle root, consistency proof and optional signature.
    SealRung {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        session_id: String,
        #[arg(long, default_value = "witness-cli")]
        witness_id: String,
        #[arg(long, value_enum, default_value = "merkle-checkpoint")]
        kind: RungKindArg,
        #[arg(long, default_value = "2026-12-02T08:00:01.000Z")]
        ts: String,
        #[arg(long)]
        sign_mldsa: bool,
        #[arg(long)]
        sign_ed25519: bool,
    },
    /// Verify a session ledger chain and helical integrity (alias for verify-helix).
    VerifyChain {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        session_id: String,
        #[arg(long)]
        max_pitch: Option<usize>,
        #[arg(long, default_value_t = 0)]
        min_quorum: u32,
        #[arg(long)]
        require_signatures: bool,
        #[arg(long)]
        anchors_json: Option<PathBuf>,
    },
    /// Verify the full Coupled Double-Helix Dual-DAG (Strand A, Strand B, RFC 6962 roots, consistency, acyclicity, equivocation and signatures).
    VerifyHelix {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        session_id: String,
        #[arg(long)]
        max_pitch: Option<usize>,
        #[arg(long, default_value_t = 0)]
        min_quorum: u32,
        #[arg(long)]
        require_signatures: bool,
        #[arg(long)]
        anchors_json: Option<PathBuf>,
    },
    /// Generate and verify an RFC 6962 Merkle inclusion proof for entry index `index`.
    MerkleProof {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        session_id: String,
        #[arg(long)]
        index: usize,
    },
    /// Generate and verify an RFC 6962 append-only consistency proof from `old_size` to current size.
    ConsistencyProof {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        session_id: String,
        #[arg(long)]
        old_size: usize,
    },
    /// Anchor the current Strand A frontier to Base Node's read-only SQLite `action_lattice_events` table.
    AnchorBaseNode {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        session_id: String,
        #[arg(long)]
        db_path: PathBuf,
        #[arg(long)]
        agent_id: Option<String>,
        #[arg(long, default_value_t = 0)]
        since_id: i64,
        #[arg(long, default_value_t = 500)]
        limit: usize,
        #[arg(long, default_value = "base-node-bridge")]
        witness_id: String,
        #[arg(long, default_value = "2026-12-02T08:00:05.000Z")]
        ts: String,
    },
    /// Merge a persistent offline branch into the session helix and seal a reconciliation rung.
    OfflineMerge {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        session_id: String,
        #[arg(long)]
        branch_id: String,
        #[arg(long)]
        device_id: String,
        #[arg(long, default_value = "offline-reconciler")]
        witness_id: String,
        #[arg(long, default_value = "2026-12-02T08:00:10.000Z")]
        ts: String,
    },
    /// Export a signed helical proof bundle JSON file.
    ExportBundle {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        session_id: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "bundle-signer")]
        witness_id: String,
        #[arg(long)]
        sign_mldsa: bool,
    },
    /// Verify an exported helical proof bundle against its session ledger.
    VerifyBundle {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        anchors_json: Option<PathBuf>,
    },
    /// Inspect current tips, coordinates, unverified pitch and rung summary.
    Inspect {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        session_id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HelicalBundleExport {
    schema: String,
    version: String,
    session_id: String,
    entry_count: usize,
    verif_count: usize,
    merkle_root: String,
    latest_verif_id: Option<String>,
    latest_helical_turn: u64,
    effective_quorum: u32,
    signature: WitnessSignature,
}

fn load_anchors(path: Option<PathBuf>) -> Result<BTreeMap<String, String>, String> {
    let Some(p) = path else {
        return Ok(BTreeMap::new());
    };
    let raw = fs::read_to_string(&p).map_err(|e| format!("read anchors {}: {e}", p.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("parse anchors {}: {e}", p.display()))
}

fn run_verify(
    dir: PathBuf,
    session_id: String,
    max_pitch: Option<usize>,
    min_quorum: u32,
    require_signatures: bool,
    anchors_json: Option<PathBuf>,
) -> Result<(String, bool), String> {
    let anchors = load_anchors(anchors_json)?;
    let store = HelicalLedgerStore::open(&dir, &session_id).map_err(|e| e.to_string())?;
    let ledger = store.load(max_pitch).map_err(|e| e.to_string())?;
    let report = ledger.verify_helix(&HelixVerifyOptions {
        max_unverified_pitch: max_pitch,
        min_quorum,
        trusted_witness_keys: anchors,
        require_signatures,
    });
    let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    Ok((out, report.valid))
}

fn exec(cmd: Cmd) -> Result<(String, bool), String> {
    match cmd {
        Cmd::Append {
            dir,
            session_id,
            actor_id,
            entry_type,
            data_json,
            ts,
            parent,
            max_pitch,
        } => {
            let data: Value =
                serde_json::from_str(&data_json).map_err(|e| format!("invalid data-json: {e}"))?;
            let store = HelicalLedgerStore::open(&dir, &session_id).map_err(|e| e.to_string())?;
            let mut ledger = store.load(max_pitch).map_err(|e| e.to_string())?;
            let parents = if parent.is_empty() {
                None
            } else {
                Some(parent)
            };
            let vertex = ledger
                .append_entry(EntryAppendInput {
                    ts,
                    actor_id,
                    entry_type,
                    parents,
                    anchor_verif_id: None,
                    compensates_vertex_id: None,
                    data,
                    state_ref: None,
                    tokens: None,
                    cost: None,
                    policy_scope_hash: None,
                })
                .map_err(|e| e.to_string())?;
            store.save_atomic(&ledger).map_err(|e| e.to_string())?;
            let out = serde_json::to_string_pretty(&vertex).map_err(|e| e.to_string())?;
            Ok((out, true))
        }
        Cmd::SealRung {
            dir,
            session_id,
            witness_id,
            kind,
            ts,
            sign_mldsa,
            sign_ed25519,
        } => {
            let store = HelicalLedgerStore::open(&dir, &session_id).map_err(|e| e.to_string())?;
            let mut ledger = store.load(None).map_err(|e| e.to_string())?;
            let mut verif = ledger
                .seal_verification_rung(VerificationRungInput {
                    ts,
                    kind: kind.into(),
                    witness_id: witness_id.clone(),
                    entry_frontier: None,
                    verif_parents: None,
                    metadata: json!({"sealed_by": "aep-evidence-ledger"}),
                    signatures: Vec::new(),
                })
                .map_err(|e| e.to_string())?;

            let mut attached = Vec::new();
            if sign_mldsa {
                let kp = MlDsaWitnessKey::generate(&witness_id);
                let sig = kp
                    .sign(verif.verif_id.as_bytes())
                    .map_err(|e| e.to_string())?;
                ledger
                    .attach_signature(&verif.verif_id, sig.clone())
                    .map_err(|e| e.to_string())?;
                attached.push(sig);
            }
            if sign_ed25519 {
                let kp = Ed25519WitnessKey::generate(&witness_id).map_err(|e| e.to_string())?;
                let sig = kp
                    .sign(verif.verif_id.as_bytes())
                    .map_err(|e| e.to_string())?;
                ledger
                    .attach_signature(&verif.verif_id, sig.clone())
                    .map_err(|e| e.to_string())?;
                attached.push(sig);
            }
            verif.signatures = attached;
            store.save_atomic(&ledger).map_err(|e| e.to_string())?;
            let out = serde_json::to_string_pretty(&verif).map_err(|e| e.to_string())?;
            Ok((out, true))
        }
        Cmd::VerifyChain {
            dir,
            session_id,
            max_pitch,
            min_quorum,
            require_signatures,
            anchors_json,
        }
        | Cmd::VerifyHelix {
            dir,
            session_id,
            max_pitch,
            min_quorum,
            require_signatures,
            anchors_json,
        } => run_verify(
            dir,
            session_id,
            max_pitch,
            min_quorum,
            require_signatures,
            anchors_json,
        ),
        Cmd::MerkleProof {
            dir,
            session_id,
            index,
        } => {
            let store = HelicalLedgerStore::open(&dir, &session_id).map_err(|e| e.to_string())?;
            let ledger = store.load(None).map_err(|e| e.to_string())?;
            let leaves: Vec<&str> = ledger
                .entries
                .iter()
                .map(|e| e.vertex_id.as_str())
                .collect();
            let root = rfc6962_compute_root(&leaves);
            let Some(proof) = generate_inclusion_proof(&leaves, index) else {
                return Err(format!(
                    "index {index} out of range (entries={})",
                    leaves.len()
                ));
            };
            let leaf = leaves[index];
            let verified = verify_inclusion_proof(leaf, &proof, &root);
            let out = serde_json::to_string_pretty(&json!({
                "index": index,
                "leaf": leaf,
                "merkle_root": root,
                "proof": proof,
                "verified": verified,
            }))
            .map_err(|e| e.to_string())?;
            Ok((out, verified))
        }
        Cmd::ConsistencyProof {
            dir,
            session_id,
            old_size,
        } => {
            let store = HelicalLedgerStore::open(&dir, &session_id).map_err(|e| e.to_string())?;
            let ledger = store.load(None).map_err(|e| e.to_string())?;
            let leaves: Vec<&str> = ledger
                .entries
                .iter()
                .map(|e| e.vertex_id.as_str())
                .collect();
            let new_size = leaves.len();
            if old_size > new_size {
                return Err(format!(
                    "old_size {old_size} exceeds entry count {new_size}"
                ));
            }
            let old_root = rfc6962_compute_root(&leaves[..old_size]);
            let new_root = rfc6962_compute_root(&leaves);
            let proof = generate_consistency_proof(&leaves, old_size)
                .ok_or_else(|| "failed to build consistency proof".to_string())?;
            let verified =
                verify_consistency_proof(&old_root, old_size, &new_root, new_size, &proof);
            let out = serde_json::to_string_pretty(&json!({
                "new_root": new_root,
                "new_size": new_size,
                "old_root": old_root,
                "old_size": old_size,
                "proof": proof,
                "verified": verified,
            }))
            .map_err(|e| e.to_string())?;
            Ok((out, verified))
        }
        Cmd::AnchorBaseNode {
            dir,
            session_id,
            db_path,
            agent_id,
            since_id,
            limit,
            witness_id,
            ts,
        } => {
            let store = HelicalLedgerStore::open(&dir, &session_id).map_err(|e| e.to_string())?;
            let mut ledger = store.load(None).map_err(|e| e.to_string())?;
            let (verif, summary) = anchor_ledger_to_base_node(
                &mut ledger,
                BaseNodeAnchorOptions {
                    db_path: &db_path,
                    ts,
                    witness_id,
                    agent_filter: agent_id.as_deref(),
                    since_id,
                    limit,
                    signatures: Vec::new(),
                },
            )
            .map_err(|e| e.to_string())?;
            store.save_atomic(&ledger).map_err(|e| e.to_string())?;
            let out = serde_json::to_string_pretty(&json!({
                "anchor_summary": summary,
                "verification_vertex": verif,
            }))
            .map_err(|e| e.to_string())?;
            Ok((out, true))
        }
        Cmd::OfflineMerge {
            dir,
            session_id,
            branch_id,
            device_id,
            witness_id,
            ts,
        } => {
            let store = HelicalLedgerStore::open(&dir, &session_id).map_err(|e| e.to_string())?;
            let mut ledger = store.load(None).map_err(|e| e.to_string())?;
            let branch = PersistentOfflineBranch::open(&dir, &branch_id, &device_id)
                .map_err(|e| e.to_string())?;
            let (report, verif) = branch
                .merge_into_helix(&mut ledger, ts, witness_id, Vec::new())
                .map_err(|e| e.to_string())?;
            store.save_atomic(&ledger).map_err(|e| e.to_string())?;
            let out = serde_json::to_string_pretty(&json!({
                "merge_report": report,
                "verification_vertex": verif,
            }))
            .map_err(|e| e.to_string())?;
            Ok((out, true))
        }
        Cmd::ExportBundle {
            dir,
            session_id,
            out,
            witness_id,
            sign_mldsa,
        } => {
            let store = HelicalLedgerStore::open(&dir, &session_id).map_err(|e| e.to_string())?;
            let ledger = store.load(None).map_err(|e| e.to_string())?;
            let report = ledger.verify_helix(&HelixVerifyOptions::default());
            if !report.valid {
                return Err(format!(
                    "cannot export bundle from invalid helix: {}",
                    report.errors.join("; ")
                ));
            }
            let leaves: Vec<&str> = ledger
                .entries
                .iter()
                .map(|e| e.vertex_id.as_str())
                .collect();
            let merkle_root = rfc6962_compute_root(&leaves);
            let latest_verif_id = ledger.verifications.last().map(|v| v.verif_id.clone());
            let signing_payload = format!(
                "{}:{}:{}:{}",
                session_id,
                ledger.entries.len(),
                merkle_root,
                latest_verif_id.as_deref().unwrap_or("none")
            );
            let signature = if sign_mldsa {
                MlDsaWitnessKey::generate(&witness_id)
                    .sign(signing_payload.as_bytes())
                    .map_err(|e| e.to_string())?
            } else {
                Ed25519WitnessKey::generate(&witness_id)
                    .map_err(|e| e.to_string())?
                    .sign(signing_payload.as_bytes())
                    .map_err(|e| e.to_string())?
            };
            let bundle = HelicalBundleExport {
                schema: "aep.evidence.helix.bundle.v1".into(),
                version: "2.9.0".into(),
                session_id,
                entry_count: ledger.entries.len(),
                verif_count: ledger.verifications.len(),
                merkle_root,
                latest_verif_id,
                latest_helical_turn: report.latest_helical_turn,
                effective_quorum: report.effective_quorum,
                signature,
            };
            let body = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
            fs::write(&out, format!("{body}\n")).map_err(|e| e.to_string())?;
            Ok((body, true))
        }
        Cmd::VerifyBundle {
            bundle,
            dir,
            anchors_json,
        } => {
            let anchors = load_anchors(anchors_json)?;
            let raw = fs::read_to_string(&bundle).map_err(|e| e.to_string())?;
            let b: HelicalBundleExport = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            let store = HelicalLedgerStore::open(&dir, &b.session_id).map_err(|e| e.to_string())?;
            let ledger = store.load(None).map_err(|e| e.to_string())?;
            let report = ledger.verify_helix(&HelixVerifyOptions::default());

            let leaves: Vec<&str> = ledger
                .entries
                .iter()
                .map(|e| e.vertex_id.as_str())
                .collect();
            let computed_root = rfc6962_compute_root(&leaves);
            let latest_verif_id = ledger.verifications.last().map(|v| v.verif_id.clone());
            let signing_payload = format!(
                "{}:{}:{}:{}",
                b.session_id,
                b.entry_count,
                b.merkle_root,
                b.latest_verif_id.as_deref().unwrap_or("none")
            );
            let mut errors = report.errors;
            if b.entry_count != ledger.entries.len() {
                errors.push(format!(
                    "entry_count mismatch: bundle={}, ledger={}",
                    b.entry_count,
                    ledger.entries.len()
                ));
            }
            if b.merkle_root != computed_root {
                errors.push("merkle_root mismatch".into());
            }
            if b.latest_verif_id != latest_verif_id {
                errors.push("latest_verif_id mismatch".into());
            }
            if anchors.is_empty() {
                errors.push("verify-bundle requires non-empty trusted anchors".into());
            } else {
                match anchors.get(&b.signature.witness_id) {
                    Some(pinned) => {
                        if !verify_witness_signature_pinned(
                            signing_payload.as_bytes(),
                            &b.signature,
                            pinned,
                        ) {
                            errors.push(
                                "bundle cryptographic signature invalid or key mismatch".into(),
                            );
                        }
                    }
                    None => errors.push(format!(
                        "untrusted bundle signer {}",
                        b.signature.witness_id
                    )),
                }
            }
            let valid = errors.is_empty();
            let out = serde_json::to_string_pretty(&json!({
                "errors": errors,
                "merkle_root": computed_root,
                "session_id": b.session_id,
                "valid": valid,
            }))
            .map_err(|e| e.to_string())?;
            Ok((out, valid))
        }
        Cmd::Inspect { dir, session_id } => {
            let store = HelicalLedgerStore::open(&dir, &session_id).map_err(|e| e.to_string())?;
            let ledger = store.load(None).map_err(|e| e.to_string())?;
            let report = ledger.verify_helix(&HelixVerifyOptions::default());
            let out = serde_json::to_string_pretty(&json!({
                "entry_tips": ledger.entry_tips(),
                "report": report,
                "session_id": ledger.session_id,
                "verif_tips": ledger.verif_tips(),
            }))
            .map_err(|e| e.to_string())?;
            Ok((out, report.valid))
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match exec(cli.cmd) {
        Ok((json_out, true)) => {
            println!("{json_out}");
            ExitCode::SUCCESS
        }
        Ok((json_out, false)) => {
            println!("{json_out}");
            ExitCode::from(1)
        }
        Err(err) => {
            eprintln!("aep-evidence-ledger error: {err}");
            ExitCode::from(2)
        }
    }
}
