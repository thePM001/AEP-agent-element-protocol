//! Standalone CLI for AEP 2.9 Component 16 (`aep-intent-ledger`).
//!
//! Subcommands:
//! - `propose`      Declare intent, capture baseline Git HEAD and compute Morpho-Logic envelope.
//! - `verify-diff`  Verify changed paths (or live Git diff) with Dual-Galois geometry (DENY on breach).
//! - `solidify`     Capture Git refs, verify geometry and append a signed canonical SolidifyRecord.
//! - `verify-chain` Verify canonical hash chain and optional pinned agent Ed25519 signatures.
//! - `explain`      Emit full geometric, FCA, Git and chain provenance view for one intent.
//! - `list`         List recorded intent snapshots.
//! - `fca-report`   Extract bounded-window formal concept lattice and missing-artifact implications.
//! - `knot`         Build or inspect a Lattice Memory `intent` domain knot payload.

use aep_intent_ledger::chain::{
    assert_safe_id, now_unix, BlastRadiusImpact, BlastRadiusReport, GitRefs, IntentDeclaration,
    IntentLedgerStore,
};
use aep_intent_ledger::fca::{DEFAULT_FCA_MAX_CONCEPTS, DEFAULT_FCA_WINDOW};
use aep_intent_ledger::git::capture_git_refs;
use aep_intent_ledger::morpho::StructuringElement;
use aep_intent_ledger::path_metric::{normalize_repo_path, path_to_component};
use aep_intent_ledger::topology::DependencyGraph;
use aep_intent_ledger::{evaluate_commit_geometry, GeometryPolicy};
use clap::{Parser, Subcommand};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "aep-intent-ledger",
    version,
    about = "AEP 2.9 Intent Ledger CLI (Dual-Galois Morpho-Logic + FCA + Ultrametric)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Declare a coding intent and compute its initial Morpho-Logic blast-radius envelope.
    Propose {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        intent_id: String,
        #[arg(long)]
        statement: String,
        #[arg(long, value_delimiter = ',')]
        paths: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        components: Vec<String>,
        #[arg(long)]
        agent_id: Option<String>,
        #[arg(long)]
        repo_root: Option<PathBuf>,
        #[arg(long, default_value_t = 1)]
        allowance_steps: u32,
        #[arg(long, default_value_t = false)]
        no_git: bool,
    },
    /// Verify changed files (explicit or live Git diff) against a declared intent.
    VerifyDiff {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        intent_id: String,
        #[arg(long, value_delimiter = ',')]
        changed_paths: Vec<String>,
        #[arg(long)]
        repo_root: Option<PathBuf>,
        #[arg(long, default_value_t = 1)]
        allowance_steps: u32,
        #[arg(long, default_value_t = 1)]
        max_betti_0: usize,
    },
    /// Solidify a declared intent, verify geometry and append a canonical SolidifyRecord.
    Solidify {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        intent_id: String,
        #[arg(long)]
        agent_id: Option<String>,
        #[arg(long, value_delimiter = ',')]
        changed_paths: Vec<String>,
        #[arg(long)]
        repo_root: Option<PathBuf>,
        #[arg(long)]
        git_commit: Option<String>,
        #[arg(long, default_value_t = false)]
        no_git: bool,
        #[arg(long)]
        session_id: Option<String>,
        #[arg(long)]
        ledger_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 1)]
        allowance_steps: u32,
        #[arg(long, default_value_t = 1)]
        max_betti_0: usize,
        #[arg(long, default_value_t = false)]
        allow_breach: bool,
        #[arg(long)]
        justification: Option<String>,
        /// Hex-encoded Ed25519 PKCS#8 private key file for signing the solidify record.
        #[arg(long)]
        sign_key_hex_file: Option<PathBuf>,
    },
    /// Verify the full canonical hash chain (and optional pinned agent signatures).
    VerifyChain {
        #[arg(long)]
        data_dir: PathBuf,
        /// Optional JSON file mapping agent_id -> hex 32-byte Ed25519 public key.
        #[arg(long)]
        anchors_json: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        require_signatures: bool,
    },
    /// Explain an intent with declaration, chain, Git refs, Morpho-Logic and FCA report.
    Explain {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        intent_id: String,
        #[arg(long, default_value_t = 1)]
        allowance_steps: u32,
    },
    /// List stored intent snapshots.
    List {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Extract bounded-window Formal Concept Analysis lattice and implication rules.
    FcaReport {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long, default_value_t = DEFAULT_FCA_WINDOW)]
        window: usize,
        #[arg(long, default_value_t = DEFAULT_FCA_MAX_CONCEPTS)]
        max_concepts: usize,
        #[arg(long, default_value_t = 2)]
        min_support: usize,
    },
    /// Emit or persist a Lattice Memory `intent` domain knot payload for an intent phase.
    Knot {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        intent_id: String,
        #[arg(long, default_value = "solidify")]
        phase: String,
        /// Optional Lattice Memory store folder to record and search `intent` knots directly.
        #[arg(long)]
        memory_store: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli.cmd) {
        Ok((val, ok)) => {
            if let Ok(s) = serde_json::to_string_pretty(&val) {
                println!("{s}");
            }
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        Err(err) => {
            eprintln!("aep-intent-ledger error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cmd: Command) -> Result<(Value, bool), String> {
    match cmd {
        Command::Propose {
            data_dir,
            intent_id,
            statement,
            paths,
            components,
            agent_id,
            repo_root,
            allowance_steps,
            no_git,
        } => {
            assert_safe_id(&intent_id, "intent_id").map_err(|e| e.to_string())?;
            let store = IntentLedgerStore::new(&data_dir);
            let mut norm_paths = Vec::new();
            let mut comp_set: BTreeSet<String> = components.into_iter().collect();
            for p in &paths {
                let norm =
                    normalize_repo_path(p, repo_root.as_deref()).map_err(|e| e.to_string())?;
                comp_set.insert(path_to_component(&norm));
                norm_paths.push(norm);
            }
            let graph = DependencyGraph::aep_default();
            let se = StructuringElement::from_graph(&graph, &comp_set, 1, true);
            let envelope = se.dilate_steps(&comp_set, allowance_steps);
            let decl = IntentDeclaration {
                intent_id: intent_id.clone(),
                statement,
                agent_id,
                declared_paths: norm_paths.clone(),
                declared_components: comp_set.iter().cloned().collect(),
                created_at_unix: now_unix(),
                signature: None,
            };
            let blast = BlastRadiusReport {
                within_envelope: true,
                impact: BlastRadiusImpact {
                    components: comp_set.iter().cloned().collect(),
                    files: norm_paths,
                },
                dilated_envelope: envelope.into_iter().collect(),
                breached: Vec::new(),
                morphological_distance: Some(0),
            };
            let git_refs = if no_git {
                None
            } else {
                repo_root
                    .as_deref()
                    .and_then(|r| capture_git_refs(r, None).ok())
            };
            store
                .save_snapshot(&intent_id, Some(&decl), Some(&blast), git_refs.as_ref())
                .map_err(|e| e.to_string())?;
            Ok((
                json!({
                    "ok": true,
                    "intent_id": intent_id,
                    "declaration": decl,
                    "blast_radius": blast,
                    "git_refs_propose": git_refs,
                }),
                true,
            ))
        }
        Command::VerifyDiff {
            data_dir,
            intent_id,
            changed_paths,
            repo_root,
            allowance_steps,
            max_betti_0,
        } => {
            let store = IntentLedgerStore::new(&data_dir);
            let decl = store
                .load_declaration(&intent_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("intent snapshot not found: {intent_id}"))?;
            let actual =
                resolve_changed_paths(&store, &intent_id, &changed_paths, repo_root.as_deref())?;
            let graph = DependencyGraph::aep_default();
            let fca = store
                .build_fca_context(DEFAULT_FCA_WINDOW)
                .map_err(|e| e.to_string())?;
            let policy = GeometryPolicy {
                allowance_steps,
                max_betti_0,
                ..GeometryPolicy::default()
            };
            let verdict = evaluate_commit_geometry(
                &decl.declared_paths,
                &decl.declared_components,
                &actual,
                repo_root.as_deref(),
                &graph,
                &fca,
                &policy,
            )
            .map_err(|e| e.to_string())?;
            let allowed = verdict.allowed;
            Ok((
                serde_json::to_value(&verdict).map_err(|e| e.to_string())?,
                allowed,
            ))
        }
        Command::Solidify {
            data_dir,
            intent_id,
            agent_id,
            changed_paths,
            repo_root,
            git_commit,
            no_git,
            session_id,
            ledger_dir,
            allowance_steps,
            max_betti_0,
            allow_breach,
            justification,
            sign_key_hex_file,
        } => {
            assert_safe_id(&intent_id, "intent_id").map_err(|e| e.to_string())?;
            let store = IntentLedgerStore::new(&data_dir);
            let decl = store
                .load_declaration(&intent_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("intent snapshot not found: {intent_id}"))?;
            let propose_git = store
                .load_git_refs_propose(&intent_id)
                .map_err(|e| e.to_string())?;
            let git_refs: Option<GitRefs> = if no_git {
                None
            } else if let Some(commit) = git_commit {
                Some(GitRefs {
                    commit,
                    branch: None,
                    dirty: false,
                    repo_root: repo_root.as_ref().map(|p| p.display().to_string()),
                    since_propose: None,
                })
            } else if let Some(root) = repo_root.as_deref() {
                let base = propose_git.as_ref().map(|g| g.commit.as_str());
                capture_git_refs(root, base).ok()
            } else {
                None
            };

            let actual = if !changed_paths.is_empty() {
                changed_paths
            } else if let Some(files) = git_refs
                .as_ref()
                .and_then(|g| g.since_propose.as_ref())
                .map(|s| s.files_changed_since_propose.clone())
                .filter(|v| !v.is_empty())
            {
                files
            } else {
                decl.declared_paths.clone()
            };

            let graph = DependencyGraph::aep_default();
            let fca = store
                .build_fca_context(DEFAULT_FCA_WINDOW)
                .map_err(|e| e.to_string())?;
            let policy = GeometryPolicy {
                allowance_steps,
                max_betti_0,
                ..GeometryPolicy::default()
            };
            let verdict = evaluate_commit_geometry(
                &decl.declared_paths,
                &decl.declared_components,
                &actual,
                repo_root.as_deref(),
                &graph,
                &fca,
                &policy,
            )
            .map_err(|e| e.to_string())?;

            if !verdict.allowed && !allow_breach {
                return Ok((
                    json!({
                        "ok": false,
                        "intent_id": intent_id,
                        "error": "geometry verification denied solidify (pass --allow-breach with justification to override)",
                        "geometry_verdict": verdict,
                    }),
                    false,
                ));
            }

            let mut rec = Map::new();
            rec.insert("intent_id".into(), Value::String(intent_id.clone()));
            if let Some(a) = agent_id.or(decl.agent_id.clone()) {
                rec.insert("agent_id".into(), Value::String(a));
            }
            rec.insert("envelope_breach".into(), Value::Bool(!verdict.allowed));
            if let Some(j) = justification {
                rec.insert("justification".into(), Value::String(j));
            }
            rec.insert(
                "touched_components".into(),
                serde_json::to_value(&verdict.morpho.actual).map_err(|e| e.to_string())?,
            );
            rec.insert(
                "geometry_verdict".into(),
                serde_json::to_value(&verdict).map_err(|e| e.to_string())?,
            );
            if let Some(gr) = git_refs {
                rec.insert(
                    "git_refs".into(),
                    serde_json::to_value(&gr).map_err(|e| e.to_string())?,
                );
            }
            if let Some(sid) = session_id {
                let ev_ref = store
                    .build_evidence_ref(ledger_dir.as_deref(), &sid)
                    .map_err(|e| e.to_string())?;
                rec.insert(
                    "evidence_ledger_ref".into(),
                    serde_json::to_value(&ev_ref).map_err(|e| e.to_string())?,
                );
            }

            let pkcs8_bytes = match sign_key_hex_file {
                Some(path) => {
                    let raw = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
                    Some(hex::decode(raw.trim()).map_err(|e| e.to_string())?)
                }
                None => None,
            };

            let entry = store
                .append_solidify(rec, pkcs8_bytes.as_deref())
                .map_err(|e| e.to_string())?;
            Ok((json!({ "ok": true, "record": entry }), true))
        }
        Command::VerifyChain {
            data_dir,
            anchors_json,
            require_signatures,
        } => {
            let store = IntentLedgerStore::new(&data_dir);
            let anchors = match anchors_json {
                Some(path) => {
                    let raw = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
                    let map: BTreeMap<String, String> =
                        serde_json::from_str(&raw).map_err(|e| e.to_string())?;
                    let mut out = BTreeMap::new();
                    for (k, v) in map {
                        out.insert(k, hex::decode(v.trim()).map_err(|e| e.to_string())?);
                    }
                    Some(out)
                }
                None => None,
            };
            let res = store
                .verify_chain(anchors.as_ref(), require_signatures)
                .map_err(|e| e.to_string())?;
            let ok = res.valid;
            Ok((serde_json::to_value(&res).map_err(|e| e.to_string())?, ok))
        }
        Command::Explain {
            data_dir,
            intent_id,
            allowance_steps,
        } => {
            let store = IntentLedgerStore::new(&data_dir);
            let decl = store
                .load_declaration(&intent_id)
                .map_err(|e| e.to_string())?;
            let git_propose = store
                .load_git_refs_propose(&intent_id)
                .map_err(|e| e.to_string())?;
            let chain_verify = store.verify_chain(None, false).map_err(|e| e.to_string())?;
            let chain: Vec<Value> = store
                .read_chain()
                .map_err(|e| e.to_string())?
                .into_iter()
                .filter(|v| v.get("intent_id").and_then(|x| x.as_str()) == Some(&intent_id))
                .collect();
            let fca_ctx = store
                .build_fca_context(DEFAULT_FCA_WINDOW)
                .map_err(|e| e.to_string())?;
            let observed: BTreeSet<String> = decl
                .as_ref()
                .map(|d| d.declared_components.iter().cloned().collect())
                .unwrap_or_default();
            let fca_report = fca_ctx.evaluate_implications(&observed, 2, DEFAULT_FCA_MAX_CONCEPTS);
            let graph = DependencyGraph::aep_default();
            let se = StructuringElement::from_graph(&graph, &observed, 1, true);
            let envelope: Vec<String> = se
                .dilate_steps(&observed, allowance_steps)
                .into_iter()
                .collect();

            Ok((
                json!({
                    "intent_id": intent_id,
                    "geometry": "dual-galois-morpho-fca-ultrametric-v1",
                    "declaration": decl,
                    "git_refs_propose": git_propose,
                    "dilated_envelope": envelope,
                    "fca": fca_report,
                    "provenance": chain_verify,
                    "solidify_chain": chain,
                }),
                chain_verify.valid,
            ))
        }
        Command::List { data_dir, limit } => {
            let store = IntentLedgerStore::new(&data_dir);
            let items = store.list_snapshots(limit).map_err(|e| e.to_string())?;
            Ok((json!({ "intents": items }), true))
        }
        Command::FcaReport {
            data_dir,
            window,
            max_concepts,
            min_support,
        } => {
            let store = IntentLedgerStore::new(&data_dir);
            let ctx = store.build_fca_context(window).map_err(|e| e.to_string())?;
            let concepts = ctx.extract_concepts(max_concepts);
            let implications = ctx.single_attribute_implications(min_support);
            Ok((
                json!({
                    "context_objects": ctx.objects().len(),
                    "context_attributes": ctx.attributes(),
                    "concept_count": concepts.len(),
                    "concepts": concepts,
                    "implications": implications,
                }),
                true,
            ))
        }
        Command::Knot {
            data_dir,
            intent_id,
            phase,
            memory_store,
        } => {
            assert_safe_id(&intent_id, "intent_id").map_err(|e| e.to_string())?;
            let store = IntentLedgerStore::new(&data_dir);
            let decl = store
                .load_declaration(&intent_id)
                .map_err(|e| e.to_string())?;
            let mut components: Vec<String> = decl
                .as_ref()
                .map(|d| d.declared_components.clone())
                .unwrap_or_default();
            components.sort();
            let shape_val = json!({
                "kind": "intent_knot",
                "intent_id": intent_id,
                "statement": decl.as_ref().map(|d| d.statement.as_str()),
                "components": components,
            });
            let memory_receipt = if let Some(mem_dir) = memory_store {
                use aep_lattice_memory::{
                    CoreConfig, Fingerprint, LogBackend, MemoryBackend, NewRecord, OpenOptionsLog,
                    ProposalShape, SimHash,
                };
                if let Some(parent) = mem_dir.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                let mut backend =
                    LogBackend::open(&mem_dir, OpenOptionsLog::new(CoreConfig::default()))
                        .map_err(|e| e.to_string())?;
                let shape = ProposalShape::from_value(&shape_val);
                let fp = Fingerprint::SimHash(SimHash::of_shape(&shape));
                let mut labels = BTreeMap::new();
                labels.insert(String::from("kind"), String::from("intent_knot"));
                labels.insert(String::from("phase"), phase.clone());
                labels.insert(String::from("intent_id"), intent_id.clone());
                let rec = NewRecord {
                    entry_id: format!("ik-{phase}-{intent_id}-{}", now_unix()),
                    domain: String::from("intent"),
                    element_id: intent_id.clone(),
                    accepted: true,
                    recorded_at_unix: now_unix() as i64,
                    shape_digest: shape.digest(),
                    fingerprint: fp.clone(),
                    labels,
                    body: None,
                };
                let receipt = backend.record(&rec).map_err(|e| e.to_string())?;
                let hits = backend
                    .search("intent", &fp, 5, 210)
                    .map_err(|e| e.to_string())?;
                let fca = backend
                    .concept_summary("intent", 64, 2)
                    .map_err(|e| e.to_string())?;
                Some(json!({
                    "recorded": true,
                    "key": receipt.key,
                    "attractor_key": receipt.attractor_key,
                    "hash": hex::encode(receipt.hash),
                    "similar_attractors": hits.len(),
                    "fca_concepts": fca.concepts.len(),
                    "fca_implications": fca.implications.len(),
                }))
            } else {
                None
            };
            Ok((
                json!({
                    "kind": "intent_knot",
                    "domain": "intent",
                    "phase": phase,
                    "intent_id": intent_id,
                    "backends": ["lattice-memory"],
                    "shape": shape_val,
                    "memory": memory_receipt,
                }),
                true,
            ))
        }
    }
}

fn resolve_changed_paths(
    store: &IntentLedgerStore,
    intent_id: &str,
    explicit: &[String],
    repo_root: Option<&Path>,
) -> Result<Vec<String>, String> {
    if !explicit.is_empty() {
        return Ok(explicit.to_vec());
    }
    if let Some(root) = repo_root {
        let base = store
            .load_git_refs_propose(intent_id)
            .map_err(|e| e.to_string())?
            .map(|g| g.commit);
        let refs = capture_git_refs(root, base.as_deref()).map_err(|e| e.to_string())?;
        if let Some(since) = refs.since_propose {
            return Ok(since.files_changed_since_propose);
        }
    }
    Ok(Vec::new())
}
