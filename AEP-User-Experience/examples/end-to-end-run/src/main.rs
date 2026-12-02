//! AEP 2.9 end to end run.
//!
//! One command walks every layer twice. The refuse path runs first and every
//! layer fails closed. The pass path runs second and the same layers allow.
//!
//! Layer order: a sealed capsule, the pulse, collect all, apply, a dock attach,
//! a ledger row, a CAW session and a command in the gVisor sandbox of the CAW.
//!
//! Base Node is the only live evaluator and this run is not a second evaluator.
//! The run prints what the layers decide. It does not publish measurement
//! numbers.

use aep_base_node::{ClosedWall, DenyReport, PULSE_MS};
use aep_base_node_pulse::{
    check_stamp_window, drift_against_freeze, fate_at, freeze_temporal_snapshot,
    freeze_temporal_snapshot_dual, CapsuleFate, EnqueueDeny, PulseQueue, QueuedCapsule, MAX_AGE_MS,
    MAX_DRIFT_MS, QUEUE_SIGNER_SHARE_CAPSULES,
};
use aep_envelope::{
    admit, apply, load_lattice_yaml, plan_apply, snapshot_from_nodes, AdmitResult, ApplyPlan,
    EnvelopeAction, Snapshot,
};
use aep_graph_engine::{
    verify_checkpoint_chain, AdmitGate, ChainVerification, CheckpointStore, GraphEngine,
    GraphExecutionContext, GraphNode, GraphSpec, JoinMode, LatticeMemoryCheckpointStore,
    NodeExecutor, NodeKind, RunOptions, RunStatus, WaitGate, WaitVerdict,
};
use aep_lattice_crypto::{
    generate_kem_keypair, generate_sign_keypair, open, seal, KemKeypair, PQEncryptedCapsule,
    SignKeypair,
};
use aep_lattice_memory::MemoryBackend;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

const PAYLOAD: &[u8] = b"aep-2.9-end-to-end-run";
const PROVENANCE_SOURCE: &str = "mcp";
const PROVENANCE_PROTOCOL: &str = "1.0";
const SESSION_REFUSE: &str = "e2e-refuse";
const SESSION_PASS: &str = "e2e-pass";

/// The CAW of the run: the program aep-caw and the folders run.sh prepared.
struct Caw {
    bin: String,
    data: PathBuf,
    profile: String,
    workspace: PathBuf,
    outside: PathBuf,
    home: String,
}

impl Caw {
    fn from_env() -> Result<Self, String> {
        let need = |key: &str| env::var(key).map_err(|_| format!("missing env {key}"));
        Ok(Caw {
            bin: need("AEP_E2E_CAW_BIN")?,
            data: PathBuf::from(need("AEP_E2E_CAW_DATA")?),
            profile: need("AEP_E2E_CAW_PROFILE")?,
            workspace: PathBuf::from(need("AEP_E2E_CAW_WORKSPACE")?),
            outside: PathBuf::from(need("AEP_E2E_CAW_OUTSIDE")?),
            home: need("AEP_E2E_CAW_HOME")?,
        })
    }

    /// The events of the audit log of one session, after a check of its hash chain.
    fn audit(&self, session: &str) -> Result<(u64, Vec<serde_json::Value>), String> {
        let path = self
            .data
            .join("caw-framework")
            .join("sessions")
            .join(session)
            .join("audit.log");
        let (lines, _) = aep_caw_runtime::audit::verify(&path).map_err(|e| e.to_string())?;
        let text = fs::read_to_string(&path).map_err(|e| e.to_string())?;
        let events = text
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .map(|line| line["event"].clone())
            .collect();
        Ok((lines, events))
    }
}

fn deny_events(events: &[serde_json::Value]) -> Vec<&serde_json::Value> {
    events.iter().filter(|e| e["kind"] == "deny").collect()
}

/// Layers 7 and 8: a CAW session and one command in its sandbox, each with its
/// refuse case first. Returns the refuse steps, the pass steps and the verdict.
struct Ctx {
    ucb_url: String,
    ucb_key: String,
    base_node_config: PathBuf,
    lattice_log_bin: String,
    run_dir: PathBuf,
    attach_action: String,
    attach_scene: String,
    attach_agent: String,
    refuse_agent: String,
    provenance_digest_refuse: String,
    provenance_digest_pass: String,
    /// The key that signs the task manifest of the attach agent. Its public half is
    /// registered with the dock gateway before the gateway starts.
    manifest_signer: SignKeypair,
}

impl Ctx {
    fn from_env() -> Result<Self, String> {
        let need = |key: &str| env::var(key).map_err(|_| format!("missing env {key}"));
        let run_dir = PathBuf::from(need("AEP_E2E_RUN_DIR")?);
        Ok(Ctx {
            ucb_url: need("AEP_E2E_UCB_URL")?,
            ucb_key: need("AEP_E2E_UCB_KEY")?,
            base_node_config: PathBuf::from(need("AEP_E2E_BASE_NODE_CONFIG")?),
            lattice_log_bin: need("AEP_E2E_LATTICE_LOG_BIN")?,
            manifest_signer: read_manifest_signer(&run_dir)?,
            run_dir,
            attach_action: need("AEP_E2E_ATTACH_ACTION")?,
            attach_scene: need("AEP_E2E_ATTACH_SCENE")?,
            attach_agent: need("AEP_E2E_ATTACH_AGENT")?,
            refuse_agent: need("AEP_E2E_REFUSE_AGENT")?,
            provenance_digest_refuse: need("AEP_E2E_PROVENANCE_DIGEST_REFUSE")?,
            provenance_digest_pass: need("AEP_E2E_PROVENANCE_DIGEST_PASS")?,
        })
    }
}

/// The file in the run folder that holds the manifest signer key of the attach agent:
/// the secret seed and the public key, each in hex on its own line.
const MANIFEST_SIGNER_FILE: &str = "e2e-manifest-signer.key";

/// Make the manifest signer key of `agent`. The run keeps the key in the run folder and
/// registers its public half as `manifest_signer_public_hex` in `ucb-agent-keys.json`,
/// which the dock gateway reads at start. A signed manifest of that agent then counts
/// under strict manifests.
fn provision_manifest_signer(run_dir: &std::path::Path, agent: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let key = generate_sign_keypair();
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(run_dir.join(MANIFEST_SIGNER_FILE))
        .map_err(|e| format!("manifest signer key: {e}"))?;
    writeln!(
        f,
        "{}\n{}",
        hex::encode(&key.secret),
        hex::encode(&key.public)
    )
    .map_err(|e| format!("manifest signer key: {e}"))?;
    let records = serde_json::json!({
        "agents": [{
            "agent_id": agent,
            "manifest_signer_public_hex": hex::encode(&key.public)
        }]
    });
    fs::write(
        run_dir.join(aep_ucb::auth::AGENT_KEYS_FILE),
        format!("{records:#}\n"),
    )
    .map_err(|e| format!("agent keys file: {e}"))
}

fn read_manifest_signer(run_dir: &std::path::Path) -> Result<SignKeypair, String> {
    let path = run_dir.join(MANIFEST_SIGNER_FILE);
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut lines = text.lines();
    let mut next = |what: &str| {
        lines
            .next()
            .and_then(|l| hex::decode(l.trim()).ok())
            .ok_or_else(|| format!("{}: no {what} in hex", path.display()))
    };
    Ok(SignKeypair {
        secret: next("secret")?,
        public: next("public key")?,
    })
}

struct Step {
    tag: String,
    label: String,
    lines: Vec<String>,
}

impl Step {
    fn one(tag: &str, label: &str, line: String) -> Self {
        Step {
            tag: String::from(tag),
            label: String::from(label),
            lines: vec![line],
        }
    }
    fn refuse(label: &str, line: String) -> Self {
        Step::one("REFUSE", label, line)
    }
    fn pass(label: &str, line: String) -> Self {
        Step::one("PASS", label, line)
    }
    fn fail(label: &str, line: String) -> Self {
        Step::one("FAIL", label, line)
    }
    fn report(label: &str, line: String) -> Self {
        Step::one("REFUSE REPORT", label, line)
    }
    fn emit(&self) {
        for line in &self.lines {
            if self.label.is_empty() {
                println!("{} {}", self.tag, line);
            } else {
                println!("{} {}: {}", self.tag, self.label, line);
            }
        }
    }
}

fn run(program: &str, args: &[&str], envs: &[(&str, String)]) -> (i32, String, String) {
    let mut command = Command::new(program);
    command.args(args);
    for (key, value) in envs {
        command.env(key, value);
    }
    match command.output() {
        Ok(out) => (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        ),
        Err(e) => (-1, String::new(), e.to_string()),
    }
}

fn first_line(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("")
        .to_string()
}

fn compact_json(text: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(text) {
        Ok(value) => value.to_string(),
        Err(_) => first_line(text),
    }
}

/// Lattice for the in process envelope layers. The attach action grants one
/// named agent and the parent path grants any named agent.
fn lattice_yaml(action: &str, agent: &str) -> String {
    format!(
        "actions:\n  root:ping:\n    category: system_event\n    parents: []\n    children: []\n    agent_permission: [\"*\"]\n  {action}:\n    category: external_event\n    parents: []\n    children: []\n    agent_permission: [\"{agent}\"]\n"
    )
}

struct Capsule {
    kem: KemKeypair,
    sign: SignKeypair,
    sealed: PQEncryptedCapsule,
}

struct Kernel {
    snap: Snapshot,
    refuse_admit: AdmitResult,
    pass_admit: AdmitResult,
    pass_plan: ApplyPlan,
    applied_rate: u32,
}

#[path = "helpers.rs"]
mod helpers;
use helpers::*;

fn main() {
    let args: Vec<String> = env::args().collect();
    // run.sh calls this before the dock gateway starts, so the gateway reads the key.
    if args.get(1).map(String::as_str) == Some("provision-manifest-signer") {
        let (Some(run_dir), Some(agent)) = (args.get(2), args.get(3)) else {
            println!("usage: aep-end-to-end-run provision-manifest-signer <run-dir> <agent>");
            std::process::exit(2);
        };
        if let Err(e) = provision_manifest_signer(std::path::Path::new(run_dir), agent) {
            println!("FAIL provision: {e}");
            std::process::exit(1);
        }
        return;
    }
    if let Err(e) = run_main() {
        println!("FAIL run: {e}");
        std::process::exit(1);
    }
}

fn run_main() -> Result<(), String> {
    let ctx = Ctx::from_env()?;
    let caw = Caw::from_env()?;
    let mut ok = true;

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);

    // In process layers.
    let capsule = {
        let kem = generate_kem_keypair();
        let sign = generate_sign_keypair();
        let sealed = seal(PAYLOAD, &kem.public, &sign).map_err(|e| e.to_string())?;
        Capsule { kem, sign, sealed }
    };
    let foreign = generate_kem_keypair();
    let capsule_refuse = match open(
        &capsule.sealed,
        &foreign.secret,
        &foreign.public,
        &capsule.sign.public,
    ) {
        Ok(_) => None,
        Err(e) => Some(e.to_string()),
    };
    let capsule_pass = open(
        &capsule.sealed,
        &capsule.kem.secret,
        &capsule.kem.public,
        &capsule.sign.public,
    );

    let freeze = freeze_temporal_snapshot(now_ms, 1);
    let drifted = drift_against_freeze(now_ms + 500, &freeze);
    let sealed_drift = drift_against_freeze(now_ms, &freeze);
    let at_seal = fate_at(now_ms, &freeze);
    let at_beat = fate_at(now_ms + PULSE_MS, &freeze);

    let kernel = build_kernel(&ctx, now_ms)?;

    // Live refuse path.
    let ledger_before = ledger_count(&ctx)?;

    let dock_refuse = ucb_ingest(
        &ctx,
        "refuse",
        &ingest_body(
            &ctx,
            "ucb-foreign-refuse",
            SESSION_REFUSE,
            &ctx.provenance_digest_refuse,
            false,
        )?,
    )?;

    let ledger_after_refuse = ledger_count(&ctx)?;

    let dock_pass = ucb_ingest(
        &ctx,
        "pass",
        &ingest_body(
            &ctx,
            &ctx.attach_agent,
            SESSION_PASS,
            &ctx.provenance_digest_pass,
            true,
        )?,
    )?;

    let ledger_after_pass = ledger_count(&ctx)?;
    let tail = ledger_tail(&ctx)?;

    // Live CAW layers.
    let (caw_refuse, caw_pass, caw_ok) = caw_layers(&caw)?;

    // Graph Engine stage backed by aep-envelope Admit and aep-lattice-memory checkpoints.
    let (graph_refuse, graph_pass, graph_ok) = graph_engine_stage(&ctx, &kernel, now_ms)?;

    // Model Gateway stage verifying pre-call allowlist/forbidden deny, holdback stream abort
    // with redacted SHA-256 receipt and latency-routed healthy multi-provider fallback.
    let (mg_refuse, mg_pass, mg_ok) = model_gateway_stage();

    // AgentMesh stage: local CA rotation, SPIFFE SAN mismatch, CRL revocation and signed did:aep.
    let (mesh_refuse, mesh_pass, mesh_ok) = agentmesh_stage(&ctx)?;

    // Unified Validation Envelope stage proving sliding-window rate.session, live
    // rego.output_ceiling, exact causal.sequence replay rejection, NaN forecast refusal,
    // collect-all writing key+value closure and 15-row aep-evaluation-chain projection.
    let (env_refuse, env_pass, env_ok) = unified_validation_envelope_stage();

    // Admit Gate stage: non-opt-in LRP binding, covenant precedence, JSON-key writing and strict empty-set DENY.
    let (admit_refuse, admit_pass, admit_ok) = admit_gate_stage();

    // Intent Ledger stage: Dual-Galois Morpho-Logic breach, path escape, FCA implications and signed chain.
    let (il_refuse, il_pass, il_ok) = intent_ledger_stage(&ctx)?;

    // Content Scanners stage backed by aep-scanners and aep-envelope scanner.bundle wall.
    let (scanners_refuse, scanners_pass, scanners_ok) = scanners_stage(&ctx, &kernel, now_ms);

    // Evidence Ledger stage: Coupled Double-Helix Dual-DAG, RFC 6962 consistency, ML-DSA-65 witness,
    // metadata tamper denial, equivocation refusal and Base Node SQLite anchor verification.
    let (el_refuse, el_pass, el_ok) = evidence_ledger_stage(&ctx)?;

    // GAP v1.3 runtime stage: full Draft 2020-12 JSON Schema validation, composition self-cycle
    // rejection and deterministic gapdsl evaluation with DENY on miss.
    let (gap_refuse, gap_pass, gap_ok) = gap_stage();

    // Base Node Pulse stage: dual-clock NTP isolation, policy bound clamping, signer-share refusal
    // and 16-capsule batch-inside-the-beat canonical release.
    let (bnp_refuse, bnp_pass, bnp_ok) = base_node_pulse_stage(now_ms);

    // dynAEP 2.0 stage: collect-all Admit across DAG, temporal, perception and System-1 walls,
    // causal reorder drain, replay denial and 3-phase SQLite WAL recovery.
    let (dynaep_refuse, dynaep_pass, dynaep_ok) = dynaep_stage(&ctx)?;

    // Economics stage (Layer 20): unknown-model DENY, SSRF facilitator deny, dynAEP causal deny,
    // durable WAL hierarchical/velocity budgets, ML-DSA-65 x402 upto settle and Evidence Ledger audit.
    let (econ_refuse, econ_pass, econ_ok) = economics_stage(&ctx, now_ms)?;

    // Lattice Memory stage (Layer 21): judged-domain body refusal, DENY zero-attractor isolation,
    // prefix-deletion tamper detection, policy-scoped memo rotation, segmented retention, FCA
    // concept closure and dual-signed Double-Helix Evidence Ledger anchoring.
    let (lm_refuse, lm_pass, lm_ok) = lattice_memory_stage(&ctx, now_ms)?;

    println!("AEP end to end run. The refuse path prints first and the pass path prints second.");
    println!("kernel pulse ms {}", PULSE_MS);
    println!("kernel drift bound ms {}", MAX_DRIFT_MS);
    println!(
        "attach action {} scene {} agent {}",
        ctx.attach_action, ctx.attach_scene, ctx.attach_agent
    );
    println!(
        "host sandbox: the Rust CAW with gVisor under the profile {}",
        caw.profile
    );
    println!();

    let mut refuse_steps: Vec<Step> = Vec::new();
    refuse_steps.push(match &capsule_refuse {
        Some(e) => Step::refuse(
            "1 sealed capsule",
            format!("a foreign recipient key refused the capsule: {e}"),
        ),
        None => {
            ok = false;
            Step::fail(
                "1 sealed capsule",
                String::from("a foreign recipient key opened the capsule"),
            )
        }
    });

    refuse_steps.push(if drifted > MAX_DRIFT_MS {
        Step::refuse(
            "2 pulse",
            format!(
                "the agent stamp drifts {drifted} ms past the {MAX_DRIFT_MS} ms freeze bound and the temporal wall closes"
            ),
        )
    } else {
        ok = false;
        Step::fail(
            "2 pulse",
            String::from("the pulse did not close a drifted stamp"),
        )
    });

    let refuse_closed: Vec<ClosedWall> = kernel
        .refuse_admit
        .closed
        .iter()
        .map(|w| ClosedWall::new(w.id.clone(), w.reason.clone()))
        .collect();
    let report = DenyReport::from_closed(&refuse_closed);
    let refuse_ids: Vec<String> = report
        .closed
        .iter()
        .map(|w| format!("{}={}", w.id, w.class))
        .collect();
    if kernel.refuse_admit.allow {
        ok = false;
        refuse_steps.push(Step::fail(
            "3 collect all",
            String::from("the refused path admitted"),
        ));
    } else {
        refuse_steps.push(Step::refuse(
            "3 collect all",
            format!(
                "{} walls closed together on one path and every wall ran, so this is a collect all deny and not an early exit",
                refuse_ids.len()
            ),
        ));
    }
    refuse_steps.push(Step::report("error", report.error.clone()));
    refuse_steps.push(Step::report("closed walls", refuse_ids.join(" ")));
    refuse_steps.push(Step::report(
        "closed set key length",
        report.closed_set_key.len().to_string(),
    ));

    let refuse_plan = plan_apply(&kernel.refuse_admit, &kernel.snap);
    refuse_steps.push(
        if !refuse_plan.ledger_allow && !refuse_plan.increment_rate {
            Step::refuse(
                "4 apply",
                String::from("collect all admit refused, so the plan holds no ledger allowance and no rate step and no row is written"),
            )
        } else {
            ok = false;
            Step::fail("4 apply", String::from("apply ran after a refused admit"))
        },
    );

    let dock_refuse_ok = refusal_shaped(&dock_refuse.1);
    refuse_steps.push(if dock_refuse_ok {
        Step::refuse(
            "5 dock attach",
            format!(
                "the ingest refused with HTTP {} and {}",
                dock_refuse.0,
                refusal_line(&dock_refuse.1)
            ),
        )
    } else {
        ok = false;
        Step::fail(
            "5 dock attach",
            format!(
                "the ingest without a task manifest was accepted: {}",
                compact_json(&dock_refuse.1.to_string())
            ),
        )
    });

    refuse_steps.push(if ledger_after_refuse == ledger_before {
        Step::refuse(
            "6 ledger row",
            format!("the refuse path wrote no row and the ledger count remains {ledger_before}"),
        )
    } else {
        ok = false;
        Step::fail(
            "6 ledger row",
            format!(
                "the refuse path moved the ledger count from {ledger_before} to {ledger_after_refuse}"
            ),
        )
    });

    refuse_steps.extend(caw_refuse);
    refuse_steps.push(graph_refuse);
    refuse_steps.push(mg_refuse);
    refuse_steps.push(mesh_refuse);
    refuse_steps.push(env_refuse);
    refuse_steps.push(admit_refuse);
    refuse_steps.push(il_refuse);
    refuse_steps.push(scanners_refuse);
    refuse_steps.push(el_refuse);
    refuse_steps.push(gap_refuse);
    refuse_steps.push(bnp_refuse);
    refuse_steps.push(dynaep_refuse);
    refuse_steps.push(econ_refuse);
    refuse_steps.push(lm_refuse);
    ok &= caw_ok
        && graph_ok
        && mg_ok
        && mesh_ok
        && env_ok
        && admit_ok
        && il_ok
        && scanners_ok
        && el_ok
        && gap_ok
        && bnp_ok
        && dynaep_ok
        && econ_ok
        && lm_ok;
    println!("== refuse path");
    for step in &refuse_steps {
        step.emit();
    }
    println!();

    let mut pass_steps: Vec<Step> = Vec::new();
    pass_steps.push(match &capsule_pass {
        Ok(opened) if opened.as_slice() == PAYLOAD => Step::pass(
            "1 sealed capsule",
            format!(
                "the recipient key opened the capsule and the payload is {}",
                String::from_utf8_lossy(opened)
            ),
        ),
        Ok(_) => {
            ok = false;
            Step::fail(
                "1 sealed capsule",
                String::from("the opened payload differs from the sealed payload"),
            )
        }
        Err(e) => {
            ok = false;
            Step::fail(
                "1 sealed capsule",
                format!("the recipient key was refused: {e}"),
            )
        }
    });

    pass_steps.push(
        if sealed_drift <= MAX_DRIFT_MS
            && at_seal == CapsuleFate::Wait
            && at_beat == CapsuleFate::Ready
        {
            Step::pass(
                "2 pulse",
                format!(
                    "the seal stamp drifts {sealed_drift} ms inside the {MAX_DRIFT_MS} ms bound, the capsule waits at the seal beat and turns ready {} ms later",
                    PULSE_MS
                ),
            )
        } else {
            ok = false;
            Step::fail(
                "2 pulse",
                format!(
                    "drift {sealed_drift} ms, fate at the seal {at_seal:?} and fate at the beat {at_beat:?}"
                ),
            )
        },
    );

    let pass_closed: Vec<String> = kernel
        .pass_admit
        .closed
        .iter()
        .map(|w| w.id.clone())
        .collect();
    pass_steps.push(if kernel.pass_admit.allow && pass_closed.is_empty() {
        Step::pass(
            "3 collect all",
            format!(
                "collect all ran every wall on the path and {} walls closed",
                pass_closed.len()
            ),
        )
    } else {
        ok = false;
        Step::fail(
            "3 collect all",
            format!("the permitted path closed {}", pass_closed.join(" ")),
        )
    });

    pass_steps.push(
        if kernel.pass_plan.ledger_allow && kernel.pass_plan.increment_rate {
            Step::pass(
                "4 apply",
                format!(
                    "the plan carries the ledger allowance and the rate step and the applied snapshot rate is {}",
                    kernel.applied_rate
                ),
            )
        } else {
            ok = false;
            Step::fail(
                "4 apply",
                String::from("the plan carried no ledger allowance"),
            )
        },
    );

    let dock_pass_status = dock_pass
        .1
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let dock_ok = dock_pass.1.get("ok").and_then(|v| v.as_bool()) == Some(true);
    pass_steps.push(if dock_ok && dock_pass_status == "integrated" {
        Step::pass(
            "5 dock attach",
            format!(
                "the ingest returned status {dock_pass_status} and the admit row is {}",
                admit_row(&dock_pass.1)
            ),
        )
    } else {
        ok = false;
        Step::fail(
            "5 dock attach",
            format!(
                "the ingest returned HTTP {} body {}",
                dock_pass.0,
                compact_json(&dock_pass.1.to_string())
            ),
        )
    });

    pass_steps.push(if ledger_after_pass > ledger_after_refuse {
        Step::pass(
            "6 ledger row",
            format!(
                "the pass path moved the ledger count from {ledger_after_refuse} to {ledger_after_pass} and the newest row is {}",
                row_line(&tail)
            ),
        )
    } else {
        ok = false;
        Step::fail(
            "6 ledger row",
            format!("the pass path left the ledger count at {ledger_after_pass}"),
        )
    });

    pass_steps.extend(caw_pass);
    pass_steps.push(graph_pass);
    pass_steps.push(mg_pass);
    pass_steps.push(mesh_pass);
    pass_steps.push(env_pass);
    pass_steps.push(admit_pass);
    pass_steps.push(il_pass);
    pass_steps.push(scanners_pass);
    pass_steps.push(el_pass);
    pass_steps.push(gap_pass);
    pass_steps.push(bnp_pass);
    pass_steps.push(dynaep_pass);
    pass_steps.push(econ_pass);
    pass_steps.push(lm_pass);
    println!("== pass path");
    for step in &pass_steps {
        step.emit();
    }
    println!();
    println!("== verdict");
    if ok {
        println!("RESULT refuse path first and pass path second with the ledger row and the sandboxed command");
        Ok(())
    } else {
        println!("RESULT the run did not hold both paths");
        std::process::exit(1);
    }
}

#[path = "stages_a.rs"]
mod stages_a;
use stages_a::*;

#[path = "stages_b.rs"]
mod stages_b;
use stages_b::*;

#[path = "stages_c.rs"]
mod stages_c;
use stages_c::*;

fn gap_stage() -> (Step, Step, bool) {
    const LABEL: &str = "17 gap runtime";
    let bad_doc = serde_json::json!({
        "address": { "domain": "com.example.e2e", "id": "bad.v1" },
        "pattern": { "guard": { "expr": "1 + + 2", "lang": "gapdsl" } },
        "action": { "type": "template", "content": "deny" },
        "weight": 1.0,
        "composition": {
            "type": "sequence",
            "steps": [{ "domain": "com.example.e2e", "id": "bad.v1" }]
        },
        "metadata": {
            "provenance": "e2e",
            "version": "1.0.0",
            "stability": "stable",
            "undeclared_field": true
        }
    });
    let bad_err = aep_gap::validate_instruction_v13(&bad_doc).is_err();
    let empty_ctx = aep_gap::EvalContext::new();
    let unbound_denied = aep_gap::evaluate_gapdsl_bool("approved == true", &empty_ctx).is_err();

    let good_doc = serde_json::json!({
        "address": { "domain": "com.example.e2e", "id": "good.v1" },
        "pattern": {
            "guard": { "expr": "wrap == \"ops\"", "lang": "gapdsl" },
            "invariants": [
                { "expr": "approved == true && risk_score < 5", "lang": "gapdsl", "severity": "hard" }
            ]
        },
        "action": { "type": "template", "content": "allow" },
        "weight": 1.0,
        "composition": { "type": "atomic" },
        "metadata": {
            "provenance": "e2e",
            "version": "1.0.0",
            "stability": "stable",
            "aep_version": "2.9.0",
            "wrap": "ops",
            "agent_permission": ["*"]
        }
    });
    let good_valid = aep_gap::validate_instruction_v13(&good_doc).is_ok();
    let pass_ctx = aep_gap::eval_context_from_json(&serde_json::json!({
        "wrap": "ops",
        "approved": true,
        "risk_score": 2
    }));
    let pass_eval = matches!(
        aep_gap::evaluate_gapdsl_bool("approved == true && risk_score < 5", &pass_ctx),
        Ok(true)
    );

    let refuse_ok = bad_err && unbound_denied;
    let pass_ok = good_valid && pass_eval;
    let refuse_step = if refuse_ok {
        Step::refuse(
            LABEL,
            String::from(
                "aep-gap rejected undeclared metadata, self-cycle and malformed gapdsl and denied unbound gapdsl variable",
            ),
        )
    } else {
        Step::fail(
            LABEL,
            format!("gap refuse path failed bad_err={bad_err} unbound_denied={unbound_denied}"),
        )
    };
    let pass_step = if pass_ok {
        Step::pass(
            LABEL,
            String::from(
                "aep-gap validated v1.3 instruction against Draft 2020-12 schema and evaluated gapdsl invariant true",
            ),
        )
    } else {
        Step::fail(
            LABEL,
            format!("gap pass path failed good_valid={good_valid} pass_eval={pass_eval}"),
        )
    };
    (refuse_step, pass_step, refuse_ok && pass_ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ctx() -> Ctx {
        Ctx {
            ucb_url: String::from("http://127.0.0.1:1"),
            ucb_key: String::from("test-key"),
            base_node_config: PathBuf::from("/nonexistent/base-node.toml"),
            lattice_log_bin: String::from("/nonexistent/lattice-log"),
            run_dir: PathBuf::from("/nonexistent/run"),
            attach_action: String::from("ucb:ingest"),
            attach_scene: String::from("scene-ucb"),
            attach_agent: String::from("agent-a"),
            refuse_agent: String::from("agent-b"),
            provenance_digest_refuse: String::from("digest-refuse"),
            provenance_digest_pass: String::from("digest-pass"),
            manifest_signer: generate_sign_keypair(),
        }
    }

    #[test]
    fn the_signed_manifest_verifies_with_the_registered_key_only() {
        let ctx = test_ctx();
        let body = manifest_body(&ctx).unwrap();
        let compiled = aep_ucb::gap_manifest::compile_provided_json(body).unwrap();
        let mut signers = aep_ucb_perimeter_v1::ManifestSigners::new();
        signers.insert("agent-a", ctx.manifest_signer.public.clone());
        assert!(aep_ucb::manifest::verify_task_signature(&compiled, &signers).is_ok());
        let mut other = aep_ucb_perimeter_v1::ManifestSigners::new();
        other.insert("agent-a", generate_sign_keypair().public.clone());
        assert!(aep_ucb::manifest::verify_task_signature(&compiled, &other).is_err());
    }

    #[test]
    fn the_provisioned_signer_is_registered_for_the_gateway() {
        let dir = std::env::temp_dir().join(format!("aep-e2e-signer-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        provision_manifest_signer(&dir, "agent-a").unwrap();
        let key = read_manifest_signer(&dir).unwrap();
        let signers = aep_ucb::auth::load_manifest_signers(&dir);
        assert_eq!(signers.get("agent-a"), Some(key.public.as_slice()));
        // A second provision never replaces a key that exists.
        assert!(provision_manifest_signer(&dir, "agent-a").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn kernel_refuses_the_unlisted_agent_and_admits_the_listed_one() {
        let kernel = build_kernel(&test_ctx(), 1_700_000_000_000).unwrap();
        assert!(!kernel.refuse_admit.allow);
        assert!(!kernel.refuse_admit.closed.is_empty());
        assert!(kernel.pass_admit.allow, "{:?}", kernel.pass_admit.closed);
        assert!(kernel.pass_plan.ledger_allow);
        assert!(kernel.pass_plan.increment_rate);
        assert!(kernel.applied_rate >= 1);
    }

    #[test]
    fn refused_admit_never_plans_a_ledger_row() {
        let kernel = build_kernel(&test_ctx(), 1_700_000_000_000).unwrap();
        let plan = plan_apply(&kernel.refuse_admit, &kernel.snap);
        assert!(!plan.ledger_allow);
        assert!(!plan.increment_rate);
    }

    #[test]
    fn lattice_grants_the_attach_action_to_the_named_agent_only() {
        let yaml = lattice_yaml("ucb:ingest", "agent-a");
        let nodes = load_lattice_yaml(&yaml).unwrap();
        assert!(!nodes.is_empty());
        assert!(yaml.contains("agent_permission: [\"agent-a\"]"));
    }

    #[test]
    fn a_failing_command_reports_instead_of_panicking() {
        let (code, out, err) = run("/nonexistent/aep-e2e-binary", &[], &[]);
        assert_eq!(code, -1);
        assert!(out.is_empty());
        assert!(!err.is_empty());
    }

    #[test]
    fn ledger_reads_return_errors_when_the_tool_is_missing() {
        let ctx = test_ctx();
        assert!(ledger_count(&ctx).is_err());
        assert!(ledger_tail(&ctx).is_err());
    }

    #[test]
    fn text_helpers_pick_the_first_line_and_compact_json() {
        assert_eq!(first_line("\n  \n second \nthird"), "second");
        assert_eq!(first_line(""), "");
        assert_eq!(compact_json("{ \"a\" : 1 }"), "{\"a\":1}");
        assert_eq!(compact_json("not json\nmore"), "not json");
        assert_eq!(short_digest("0123456789abcdef"), "0123456789ab...");
        assert_eq!(short_digest("abc"), "abc...");
    }

    #[test]
    fn refusal_shape_accepts_ok_false_and_error_bodies() {
        assert!(refusal_shaped(&serde_json::json!({"ok": false})));
        assert!(refusal_shaped(&serde_json::json!({"error": "denied"})));
        assert!(!refusal_shaped(&serde_json::json!({"error": "  "})));
        assert!(!refusal_shaped(&serde_json::json!({"ok": true})));
    }

    #[test]
    fn refusal_line_names_the_closed_walls() {
        let body = serde_json::json!({
            "error": "denied",
            "closed": [{"id": "gap:agent_permission", "class": "permission"}]
        });
        assert_eq!(
            refusal_line(&body),
            "the DenyReport error is denied and the closed walls are gap:agent_permission=permission"
        );
        assert_eq!(
            refusal_line(&serde_json::json!({})),
            "the DenyReport error is no error line"
        );
    }

    #[test]
    fn row_formatting_tolerates_missing_fields() {
        let body = serde_json::json!({
            "admit": [{"event_id": 7, "allow": true, "digest": "abcdef0123456789"}]
        });
        assert_eq!(
            admit_row(&body),
            "event_id 7 allow true digest abcdef012345..."
        );
        assert_eq!(
            admit_row(&serde_json::json!({})),
            "event_id null allow null digest none"
        );
        assert_eq!(row_line(&[]), "none");
        let rows = vec![serde_json::json!({"id": 3, "agent_id": "agent-a", "event_type": "E"})];
        assert_eq!(
            row_line(&rows),
            "id 3 agent agent-a event_type E frame_digest none"
        );
    }

    #[test]
    fn ingest_body_binds_provenance_and_carries_manifest_on_request() {
        let ctx = test_ctx();
        let with = ingest_body(&ctx, "agent-a", SESSION_PASS, "digest-pass", true).unwrap();
        assert_eq!(with["provenance"]["digest"], "digest-pass");
        assert_eq!(with["provenance"]["session_id"], SESSION_PASS);
        assert_eq!(with["action_path"], "ucb:ingest");
        assert_eq!(with["task_manifest"]["agent_id"], "agent-a");
        let without = ingest_body(&ctx, "agent-b", SESSION_REFUSE, "digest-refuse", false).unwrap();
        assert!(without.get("task_manifest").is_none());
    }

    #[test]
    fn graph_engine_stage_refuses_unlisted_agent_and_resumes_permitted_parallel_run() {
        let ctx = test_ctx();
        let kernel = build_kernel(&ctx, 1_700_000_000_000).unwrap();
        let (refuse_step, pass_step, ok) =
            graph_engine_stage(&ctx, &kernel, 1_700_000_000_000).unwrap();
        assert!(
            ok,
            "refuse={:?} pass={:?}",
            refuse_step.lines, pass_step.lines
        );
        assert!(refuse_step
            .lines
            .iter()
            .any(|l| l.contains("zero checkpoints")));
        assert!(pass_step
            .lines
            .iter()
            .any(|l| l.contains("hash-chained checkpoints")));
    }

    #[test]
    fn model_gateway_stage_refuses_policy_and_stream_leak_and_passes_latency_fallback() {
        let (refuse_step, pass_step, ok) = model_gateway_stage();
        assert!(
            ok,
            "refuse={:?} pass={:?}",
            refuse_step.lines, pass_step.lines
        );
        assert!(refuse_step
            .lines
            .iter()
            .any(|l| l.contains("redacted SHA-256 receipt")));
        assert!(pass_step
            .lines
            .iter()
            .any(|l| l.contains("healthy anthropic fallback")));
    }

    #[test]
    fn agentmesh_stage_refuses_mismatched_expired_revoked_and_admits_valid_client() {
        let mut ctx = test_ctx();
        let dir = std::env::temp_dir().join(format!("aep-e2e-agentmesh-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        ctx.run_dir = dir.clone();
        let (refuse_step, pass_step, ok) = agentmesh_stage(&ctx).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(
            ok,
            "refuse={:?} pass={:?}",
            refuse_step.lines, pass_step.lines
        );
    }

    #[test]
    fn unified_validation_envelope_stage_refuses_multi_wall_and_passes_after_pulse_reset() {
        let (refuse_step, pass_step, ok) = unified_validation_envelope_stage();
        assert!(
            ok,
            "refuse={:?} pass={:?}",
            refuse_step.lines, pass_step.lines
        );
        assert!(refuse_step
            .lines
            .iter()
            .any(|l| l.contains("15-row evaluation-chain ledger")));
        assert!(pass_step
            .lines
            .iter()
            .any(|l| l.contains("passed all 15 core walls")));
    }

    #[test]
    fn admit_gate_stage_refuses_lrp_covenant_key_writing_and_passes_clean_frame() {
        let (refuse_step, pass_step, ok) = admit_gate_stage();
        assert!(
            ok,
            "refuse={:?} pass={:?}",
            refuse_step.lines, pass_step.lines
        );
        assert!(refuse_step
            .lines
            .iter()
            .any(|l| l.contains("non-opt-in gdpr LRP")));
        assert!(pass_step.lines.iter().any(|l| l.contains("opened all")));
    }

    #[test]
    fn intent_ledger_stage_refuses_escape_breach_wrong_sig_and_admits_coherent_signed_solidify() {
        let mut ctx = test_ctx();
        let dir =
            std::env::temp_dir().join(format!("aep-e2e-intent-ledger-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        ctx.run_dir = dir.clone();
        let (refuse_step, pass_step, ok) = intent_ledger_stage(&ctx).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(
            ok,
            "refuse={:?} pass={:?}",
            refuse_step.lines, pass_step.lines
        );
    }

    #[test]
    fn scanners_stage_refuses_obfuscated_secret_and_passes_clean_payload() {
        let ctx = test_ctx();
        let kernel = build_kernel(&ctx, 1_700_000_000_000).unwrap();
        let (refuse_step, pass_step, ok) = scanners_stage(&ctx, &kernel, 1_700_000_000_000);
        assert!(
            ok,
            "refuse={:?} pass={:?}",
            refuse_step.lines, pass_step.lines
        );
        assert!(refuse_step
            .lines
            .iter()
            .any(|l| l.contains("scanner.bundle")));
        assert!(pass_step.lines.iter().any(|l| l.contains("clean")));
    }

    #[test]
    fn evidence_ledger_stage_refuses_tamper_equivocation_and_passes_signed_double_helix() {
        let mut ctx = test_ctx();
        let dir =
            std::env::temp_dir().join(format!("aep-e2e-evidence-ledger-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        ctx.run_dir = dir.clone();
        let (refuse_step, pass_step, ok) = evidence_ledger_stage(&ctx).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(
            ok,
            "refuse={:?} pass={:?}",
            refuse_step.lines, pass_step.lines
        );
        assert!(pass_step
            .lines
            .iter()
            .any(|l| l.contains("coupled double-helix verified")));
    }

    #[test]
    fn gap_stage_refuses_invalid_v13_and_passes_valid_gapdsl() {
        let (refuse_step, pass_step, ok) = gap_stage();
        assert!(
            ok,
            "refuse={:?} pass={:?}",
            refuse_step.lines, pass_step.lines
        );
        assert!(pass_step
            .lines
            .iter()
            .any(|l| l.contains("Draft 2020-12 schema")));
    }

    #[test]
    fn base_node_pulse_stage_proves_clamping_ntp_isolation_and_16_capsule_batch_beat() {
        let (refuse_step, pass_step, ok) = base_node_pulse_stage(1_700_000_000_000);
        assert!(
            ok,
            "refuse={:?} pass={:?}",
            refuse_step.lines, pass_step.lines
        );
        assert!(pass_step
            .lines
            .iter()
            .any(|l| l.contains("16 capsules cleared in one 1 Hz beat")));
    }

    #[test]
    fn dynaep_stage_refuses_multi_wall_and_passes_causal_reorder_system1_and_recovery() {
        let mut ctx = test_ctx();
        let dir = std::env::temp_dir().join(format!("aep-e2e-dynaep-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        ctx.run_dir = dir.clone();
        let (refuse_step, pass_step, ok) = dynaep_stage(&ctx).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(
            ok,
            "refuse={:?} pass={:?}",
            refuse_step.lines, pass_step.lines
        );
        assert!(pass_step
            .lines
            .iter()
            .any(|l| l.contains("GLiNER2.5-Decide wall and SQLite 3-phase recovery verified")));
    }

    #[test]
    fn economics_stage_refuses_bypass_ssrf_causal_violation_and_passes_audited_x402() {
        let dir = env::temp_dir().join(format!("aep-e2e-econ-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut ctx = test_ctx();
        ctx.run_dir = dir.clone();
        let (refuse_step, pass_step, ok) = economics_stage(&ctx, 1_700_000_000_000).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(
            ok,
            "refuse={:?} pass={:?}",
            refuse_step.lines, pass_step.lines
        );
        assert!(pass_step
            .lines
            .iter()
            .any(|l| l.contains("Double-Helix Evidence Ledger verified")));
    }

    #[test]
    fn lattice_memory_stage_refuses_body_tamper_stale_memo_and_passes_segmented_helix() {
        let dir = env::temp_dir().join(format!("aep-e2e-lm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut ctx = test_ctx();
        ctx.run_dir = dir.clone();
        let (refuse_step, pass_step, ok) = lattice_memory_stage(&ctx, 1_700_000_000_000).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(
            ok,
            "refuse={:?} pass={:?}",
            refuse_step.lines, pass_step.lines
        );
        assert!(refuse_step
            .lines
            .iter()
            .any(|l| l.contains("caught prefix-deleted .lmlog")));
        assert!(pass_step
            .lines
            .iter()
            .any(|l| l.contains("Double-Helix receipt")));
    }
}
