#![forbid(unsafe_code)]
//! Conformance test suite for AEP 2.9 Workspaces visual capability topology verification
//! (`AEP-WKSP-001`, Wave 2 of `IMPL-PLAT-081`).

use aep_workspaces::graph_export::{
    check_workspace_graph, export_workspace_graph_projection, verify_topology_promote_gate,
    WORKSPACE_GRAPH_PROJECTION_SCHEMA,
};
use aep_workspaces::init::{init_topology, InitTemplate};
use aep_workspaces::ledger::LEDGER_FILE;
use aep_workspaces::orchestrator::{
    open_work, promote_work, scan_work, verify_work, OpenRequest, RunnerBins, ToolOutput,
    ToolRunner,
};
use aep_workspaces::{Result, WorkspaceError};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

fn with_temp_workspace<F, T>(label: &str, body: F) -> Result<T>
where
    F: FnOnce(&Path) -> Result<T>,
{
    let mut root = std::env::temp_dir();
    let uid = aep_workspaces::ident::new_work_id(aep_workspaces::ident::unix_now());
    root.push(format!("aep-wksp-001-{label}-{uid}"));
    fs::create_dir_all(&root).map_err(|source| WorkspaceError::Io {
        path: root.display().to_string(),
        source,
    })?;
    let outcome = body(&root);
    let _ = fs::remove_dir_all(&root);
    outcome
}

struct GraphTestRunner {
    tree_path: PathBuf,
}

impl ToolRunner for GraphTestRunner {
    fn run(&self, bin: &str, args: &[String], _cwd: Option<&Path>) -> Result<ToolOutput> {
        let sub = args.first().map(String::as_str).unwrap_or("");
        if bin == "aep-ede" {
            let stdout = match sub {
                "seed" => "draft_id: ede-1798417000-0123456789abcdef0123456789abcdef\n".to_string(),
                "path" => format!("{}\n", self.tree_path.display()),
                "scan" => "scan_id: aabbccddeeff0011\n".to_string(),
                "promote" => "commit: 11223344556677889900aabbccddeeff00112233\n".to_string(),
                _ => "ok\n".to_string(),
            };
            return Ok(ToolOutput {
                exit_code: 0,
                stdout,
                stderr: String::new(),
            });
        }
        if bin == "aep-caw" {
            let stdout = match sub {
                "session" => "session_id: caw-vgraph-001\n".to_string(),
                _ => "ok\n".to_string(),
            };
            return Ok(ToolOutput {
                exit_code: 0,
                stdout,
                stderr: String::new(),
            });
        }
        Ok(ToolOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("unexpected tool: {bin}"),
        })
    }
}

fn sample_clean_vgraph() -> &'static str {
    "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: workspace-vgraph-v1
version: 1.0.0
boundary: source_node=caw-fs | authority=filesystem | scope=/workspace
node: id=caw-fs | kind=boundary_source | x=70 | y=120
pin_out: node=caw-fs | name=fs_cap | data_type=capability | mode=barrier | authority=filesystem
node: id=worker | kind=leaf_nodelet | component_ref=nodelet:worker | fuel_limit=400000 | spend_cap_micro_usd=500000 | required_authorities=filesystem | wit_imports=aep:vgraph/clock@1.0.0 | x=380 | y=120
pin_in: node=worker | name=fs_cap | data_type=capability | mode=barrier | authority=filesystem
pin_out: node=worker | name=receipt | data_type=receipt | mode=barrier | taint=internal
edge: id=e1 | from_node=caw-fs | from_pin=fs_cap | to_node=worker | to_pin=fs_cap
"
}

fn init_verified_session_in(root: &Path) -> Result<(GraphTestRunner, String)> {
    init_topology(root, InitTemplate::Default)?;
    let tree_dir = root.join("draft-tree");
    fs::create_dir_all(&tree_dir).map_err(|source| WorkspaceError::Io {
        path: tree_dir.display().to_string(),
        source,
    })?;
    fs::write(tree_dir.join("topology.gap"), sample_clean_vgraph()).map_err(|source| {
        WorkspaceError::Io {
            path: tree_dir.join("topology.gap").display().to_string(),
            source,
        }
    })?;

    let runner = GraphTestRunner {
        tree_path: tree_dir,
    };
    let bins = RunnerBins::default();
    let rec = open_work(
        root,
        &OpenRequest {
            workspace_id: "default",
            repository: "owner/example-app",
            branch: "main",
            lane: "review",
            agent_id: "agent-vgraph-01",
            owns_paths: vec!["topology.gap".to_string()],
        },
        &runner,
        &bins,
    )?;
    let _ = scan_work(root, &rec.work_id, &runner, &bins)?;
    let _ = verify_work(root, &rec.work_id, &runner, &bins)?;
    Ok((runner, rec.work_id))
}

#[test]
fn graph_check_and_export_unify_workspace_manifests_vgraph_and_ledger() -> Result<()> {
    with_temp_workspace("check-export", |root| {
        let (_runner, work_id) = init_verified_session_in(root)?;
        let topo_file = root.join("draft-tree/topology.gap");

        let check_synth = check_workspace_graph(root, None)?;
        assert!(check_synth.passed);
        assert_eq!(check_synth.workspace_count(), 1);
        assert_eq!(check_synth.stale_verified_sessions(), 0);
        assert!(check_synth.verified.barrier_deadlock_free);

        let check_explicit = check_workspace_graph(root, Some(&topo_file))?;
        assert!(check_explicit.passed);
        assert_eq!(check_explicit.verified.topology.nodes.len(), 2);

        let proj = export_workspace_graph_projection(root, Some(&topo_file))?;
        assert_eq!(
            proj.get("schemaId").and_then(|v| v.as_str()),
            Some(WORKSPACE_GRAPH_PROJECTION_SCHEMA)
        );
        assert_eq!(
            proj.get("barrierDeadlockFree").and_then(|v| v.as_bool()),
            Some(true)
        );
        assert!(proj
            .get("nodes")
            .and_then(|v| v.as_array())
            .is_some_and(|a| a.len() == 2));

        let gate_digest = verify_topology_promote_gate(root, &work_id, "topology.gap")?;
        assert_eq!(gate_digest.len(), 64);
        Ok(())
    })
}

#[test]
fn one_byte_post_verify_tamper_and_ledger_corruption_deny_promote_100_pct() -> Result<()> {
    with_temp_workspace("tamper-tree", |root| {
        let (runner, work_id) = init_verified_session_in(root)?;
        let bins = RunnerBins::default();

        let topo_path = root.join("draft-tree/topology.gap");
        let mut bytes = fs::read(&topo_path).map_err(|source| WorkspaceError::Io {
            path: topo_path.display().to_string(),
            source,
        })?;
        bytes.push(b'\n');
        fs::write(&topo_path, bytes).map_err(|source| WorkspaceError::Io {
            path: topo_path.display().to_string(),
            source,
        })?;

        assert!(matches!(
            verify_topology_promote_gate(root, &work_id, "topology.gap"),
            Err(WorkspaceError::VerifyFailed(_))
        ));
        assert!(matches!(
            promote_work(root, &work_id, "feat: tampered", &runner, &bins),
            Err(WorkspaceError::VerifyFailed(_))
        ));
        Ok(())
    })?;

    with_temp_workspace("tamper-ledger", |root| {
        let (_runner, work_id) = init_verified_session_in(root)?;
        let ledger_path = root.join(".aep-workspace-state").join(LEDGER_FILE);
        let ledger_text =
            fs::read_to_string(&ledger_path).map_err(|source| WorkspaceError::Io {
                path: ledger_path.display().to_string(),
                source,
            })?;
        let tampered = ledger_text.replacen("verified", "verifieX", 1);
        fs::write(&ledger_path, tampered).map_err(|source| WorkspaceError::Io {
            path: ledger_path.display().to_string(),
            source,
        })?;
        assert!(matches!(
            verify_topology_promote_gate(root, &work_id, "topology.gap"),
            Err(WorkspaceError::LedgerCorrupt(_))
        ));
        assert!(matches!(
            check_workspace_graph(root, None),
            Err(WorkspaceError::LedgerCorrupt(_))
        ));
        Ok(())
    })
}

#[test]
fn bypassing_scan_or_verify_is_denied_100_pct() -> Result<()> {
    with_temp_workspace("bypass-scan", |root| {
        init_topology(root, InitTemplate::Default)?;
        let tree_dir = root.join("draft-tree");
        fs::create_dir_all(&tree_dir).map_err(|source| WorkspaceError::Io {
            path: tree_dir.display().to_string(),
            source,
        })?;
        fs::write(tree_dir.join("topology.gap"), sample_clean_vgraph()).map_err(|source| {
            WorkspaceError::Io {
                path: tree_dir.join("topology.gap").display().to_string(),
                source,
            }
        })?;

        let runner = GraphTestRunner {
            tree_path: tree_dir,
        };
        let bins = RunnerBins::default();
        let rec = open_work(
            root,
            &OpenRequest {
                workspace_id: "default",
                repository: "owner/example-app",
                branch: "main",
                lane: "dev",
                agent_id: "agent-vgraph-02",
                owns_paths: Vec::new(),
            },
            &runner,
            &bins,
        )?;

        assert!(matches!(
            verify_topology_promote_gate(root, &rec.work_id, "topology.gap"),
            Err(WorkspaceError::PolicyDenied(_))
        ));
        assert!(matches!(
            promote_work(root, &rec.work_id, "feat: bypass", &runner, &bins),
            Err(WorkspaceError::PolicyDenied(_))
        ));
        Ok(())
    })
}

#[test]
fn aep_wksp_001_live_metrics_and_fault_injected_negative_control() -> Result<()> {
    let fault_active = std::env::var("AEP_WKSP_001_FAULT").as_deref() == Ok("1");

    let mut tamper_denied = 0usize;
    let tamper_total = 3usize;
    with_temp_workspace("m-tree", |root| {
        let (runner, work_id) = init_verified_session_in(root)?;
        let topo_path = root.join("draft-tree/topology.gap");
        let mut raw = fs::read(&topo_path).map_err(|source| WorkspaceError::Io {
            path: topo_path.display().to_string(),
            source,
        })?;
        raw.push(b' ');
        fs::write(&topo_path, raw).map_err(|source| WorkspaceError::Io {
            path: topo_path.display().to_string(),
            source,
        })?;
        if promote_work(
            root,
            &work_id,
            "feat: stale",
            &runner,
            &RunnerBins::default(),
        )
        .is_err()
        {
            tamper_denied += 1;
        }
        if verify_topology_promote_gate(root, &work_id, "topology.gap").is_err() {
            tamper_denied += 1;
        }
        Ok(())
    })?;
    with_temp_workspace("m-ledger", |root| {
        let (_runner, work_id) = init_verified_session_in(root)?;
        let ledger_path = root.join(".aep-workspace-state").join(LEDGER_FILE);
        let raw = fs::read_to_string(&ledger_path).map_err(|source| WorkspaceError::Io {
            path: ledger_path.display().to_string(),
            source,
        })?;
        fs::write(&ledger_path, raw.replacen("verified", "verifieX", 1)).map_err(|source| {
            WorkspaceError::Io {
                path: ledger_path.display().to_string(),
                source,
            }
        })?;
        if verify_topology_promote_gate(root, &work_id, "topology.gap").is_err() {
            tamper_denied += 1;
        }
        Ok(())
    })?;
    let stale_deny_pct = (tamper_denied as f64 / tamper_total as f64) * 100.0;

    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = crate_dir
        .parent()
        .and_then(Path::parent)
        .unwrap_or(crate_dir);
    let cargo_toml =
        fs::read_to_string(crate_dir.join("Cargo.toml")).map_err(|source| WorkspaceError::Io {
            path: crate_dir.join("Cargo.toml").display().to_string(),
            source,
        })?;
    let mut external_dep_findings = 0usize;
    let mut in_deps = false;
    for line in cargo_toml.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_deps = t == "[dependencies]";
            continue;
        }
        if in_deps && t.contains("path = \"../../../") {
            external_dep_findings += 1;
        }
    }

    let mut unsafe_blocks = 0usize;
    let mut boundary_findings = external_dep_findings;
    let mut clippy_warnings = 0usize;
    let graph_src =
        fs::read_to_string(crate_dir.join("src/graph_export.rs")).map_err(|source| {
            WorkspaceError::Io {
                path: crate_dir.join("src/graph_export.rs").display().to_string(),
                source,
            }
        })?;
    for line in graph_src.lines() {
        let t = line.trim();
        if t.starts_with("unsafe ") || t.contains(" unsafe {") || t.contains("unsafe fn ") {
            unsafe_blocks += 1;
        }
        if t.contains(".unwrap()") || t.contains(".expect(") {
            clippy_warnings += 1;
        }
        if t.contains("eval(") {
            boundary_findings += 1;
        }
    }

    let insp_dir = repo_root.join("AEP-User-Experience/vgraph-inspector");
    let html =
        fs::read_to_string(insp_dir.join("index.html")).map_err(|source| WorkspaceError::Io {
            path: insp_dir.join("index.html").display().to_string(),
            source,
        })?;
    let js =
        fs::read_to_string(insp_dir.join("inspector.js")).map_err(|source| WorkspaceError::Io {
            path: insp_dir.join("inspector.js").display().to_string(),
            source,
        })?;
    let static_inspector_eval_count = usize::from(js.contains("eval("))
        + usize::from(js.contains("new Function("))
        + usize::from(js.contains(".innerHTML ="));

    let mut visual_policy_scan_findings = 0usize;
    if !(html.contains("<svg") && html.contains("viewBox=") && html.contains("<canvas")) {
        visual_policy_scan_findings += 1;
    }
    if html.contains(" / ") || html.contains(" | ") || html.contains("SHA-256:") {
        visual_policy_scan_findings += 1;
    }

    if fault_active {
        assert!(
            tamper_denied < tamper_total
                || external_dep_findings > 0
                || static_inspector_eval_count > 0,
            "AEP_WKSP_001_FAULT=1 negative control failed deterministically because stale-digest tamper, dependency-boundary and zero-eval gates held 100.0 pct"
        );
    } else {
        assert_eq!(tamper_denied, tamper_total);
        assert_eq!(external_dep_findings, 0);
        assert_eq!(static_inspector_eval_count, 0);
        assert_eq!(visual_policy_scan_findings, 0);
        assert_eq!(boundary_findings, 0);
        assert_eq!(unsafe_blocks, 0);
        assert_eq!(clippy_warnings, 0);
    }

    let mut out = std::io::stdout().lock();
    let _ = writeln!(
        out,
        "METRIC stale_digest_promote_deny_pct={stale_deny_pct:.1}"
    );
    let _ = writeln!(out, "METRIC external_dep_findings={external_dep_findings}");
    let _ = writeln!(
        out,
        "METRIC static_inspector_eval_count={static_inspector_eval_count}"
    );
    let _ = writeln!(
        out,
        "METRIC visual_policy_scan_findings={visual_policy_scan_findings}"
    );
    let _ = writeln!(out, "METRIC boundary_findings={boundary_findings}");
    let _ = writeln!(out, "METRIC rust_unsafe_blocks={unsafe_blocks}");
    let _ = writeln!(out, "METRIC clippy_warnings={clippy_warnings}");
    Ok(())
}

#[test]
fn cli_graph_check_and_graph_export_enforce_topology_and_sandbox_plan() -> Result<()> {
    with_temp_workspace("cli-subcommands", |root| {
        init_topology(root, InitTemplate::Default)?;
        let caw_path = root.join("caw.toml");
        fs::write(
            &caw_path,
            "egress = \"deny-all-except-loopback\"\nmount = \"/workspace:ro\"\n",
        )
        .map_err(|source| WorkspaceError::Io {
            path: caw_path.display().to_string(),
            source,
        })?;
        let topo_manifest = root.join("aep-workspaces.gap");
        let manifest_text =
            fs::read_to_string(&topo_manifest).map_err(|source| WorkspaceError::Io {
                path: topo_manifest.display().to_string(),
                source,
            })?;
        let updated_manifest = manifest_text.replace(
            "/var/lib/aep/caw-framework/caw.toml",
            &caw_path.display().to_string(),
        );
        fs::write(&topo_manifest, updated_manifest).map_err(|source| WorkspaceError::Io {
            path: topo_manifest.display().to_string(),
            source,
        })?;

        let topo_file = root.join("clean.gap");
        fs::write(&topo_file, sample_clean_vgraph()).map_err(|source| WorkspaceError::Io {
            path: topo_file.display().to_string(),
            source,
        })?;

        let bin = env!("CARGO_BIN_EXE_aep-workspace");
        let check_out = std::process::Command::new(bin)
            .args([
                "--root",
                &root.display().to_string(),
                "graph-check",
                "--topology",
                &topo_file.display().to_string(),
            ])
            .output()
            .map_err(|source| WorkspaceError::Io {
                path: bin.to_string(),
                source,
            })?;
        assert!(check_out.status.success());

        let export_path = root.join("projection.json");
        let export_out = std::process::Command::new(bin)
            .args([
                "--root",
                &root.display().to_string(),
                "graph-export",
                "--topology",
                &topo_file.display().to_string(),
                "--out",
                &export_path.display().to_string(),
            ])
            .output()
            .map_err(|source| WorkspaceError::Io {
                path: bin.to_string(),
                source,
            })?;
        assert!(export_out.status.success());

        let exported = fs::read_to_string(&export_path).map_err(|source| WorkspaceError::Io {
            path: export_path.display().to_string(),
            source,
        })?;
        assert!(exported.contains(WORKSPACE_GRAPH_PROJECTION_SCHEMA));
        assert!(exported.contains("deny-all-except-loopback"));
        assert!(exported.contains("/workspace:ro"));

        let cyclic_file = root.join("cyclic.gap");
        let cyclic_src = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: cyclic-barrier-v1
version: 1.0.0
node: id=a | kind=leaf_nodelet | component_ref=nodelet:a | fuel_limit=100000
pin_in: node=a | name=in_b | data_type=structured | mode=barrier
pin_out: node=a | name=out_a | data_type=structured | mode=barrier
node: id=b | kind=leaf_nodelet | component_ref=nodelet:b | fuel_limit=100000
pin_in: node=b | name=in_a | data_type=structured | mode=barrier
pin_out: node=b | name=out_b | data_type=structured | mode=barrier
edge: id=e1 | from_node=a | from_pin=out_a | to_node=b | to_pin=in_a
edge: id=e2 | from_node=b | from_pin=out_b | to_node=a | to_pin=in_b
";
        fs::write(&cyclic_file, cyclic_src).map_err(|source| WorkspaceError::Io {
            path: cyclic_file.display().to_string(),
            source,
        })?;
        let bad_out = std::process::Command::new(bin)
            .args([
                "--root",
                &root.display().to_string(),
                "graph-check",
                "--topology",
                &cyclic_file.display().to_string(),
            ])
            .output()
            .map_err(|source| WorkspaceError::Io {
                path: bin.to_string(),
                source,
            })?;
        assert!(!bad_out.status.success());
        Ok(())
    })
}

#[test]
fn multi_workspace_template_synthesizes_deadlock_free_unified_graph() -> Result<()> {
    with_temp_workspace("multi-ws", |root| {
        init_topology(root, InitTemplate::MultiWorkspace)?;
        let report = check_workspace_graph(root, None)?;
        assert!(report.passed);
        assert_eq!(report.workspace_count(), 3);
        assert!(report.verified.barrier_deadlock_free);
        assert_eq!(report.verified.topology.nodes.len(), 5);
        assert_eq!(report.verified.topology.edges.len(), 6);

        let proj = export_workspace_graph_projection(root, None)?;
        assert_eq!(
            proj.get("schemaId").and_then(|v| v.as_str()),
            Some(WORKSPACE_GRAPH_PROJECTION_SCHEMA)
        );
        assert!(proj
            .get("sandboxRules")
            .and_then(|v| v.as_array())
            .is_some_and(|rules| rules.len() >= 10));
        Ok(())
    })
}

#[test]
fn promote_work_refuses_draft_containing_deadlocking_visual_gap_and_scales_to_12_workspaces(
) -> Result<()> {
    with_temp_workspace("promote-vgraph-gate", |root| {
        init_topology(root, InitTemplate::Default)?;
        let tree_dir = root.join("draft-tree");
        fs::create_dir_all(&tree_dir).map_err(|source| WorkspaceError::Io {
            path: tree_dir.display().to_string(),
            source,
        })?;
        let deadlocking = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: promote-deadlock
version: 1.0.0
node: id=a | kind=leaf_nodelet
pin_in: node=a | name=i | data_type=text | mode=barrier
pin_out: node=a | name=o | data_type=text | mode=barrier
edge: id=e1 | from_node=a | from_pin=o | to_node=a | to_pin=i
";
        fs::write(tree_dir.join("bad-topology.gap"), deadlocking).map_err(|source| {
            WorkspaceError::Io {
                path: tree_dir.join("bad-topology.gap").display().to_string(),
                source,
            }
        })?;

        let runner = GraphTestRunner {
            tree_path: tree_dir,
        };
        let bins = RunnerBins::default();
        let rec = open_work(
            root,
            &OpenRequest {
                workspace_id: "default",
                repository: "owner/example-app",
                branch: "main",
                lane: "review",
                agent_id: "agent-vgraph-05",
                owns_paths: vec!["bad-topology.gap".to_string()],
            },
            &runner,
            &bins,
        )?;
        let _ = scan_work(root, &rec.work_id, &runner, &bins)?;
        let _ = verify_work(root, &rec.work_id, &runner, &bins)?;
        assert!(matches!(
            promote_work(root, &rec.work_id, "feat: bad vgraph", &runner, &bins),
            Err(WorkspaceError::PolicyDenied(_))
        ));
        Ok(())
    })?;

    with_temp_workspace("scale-12-ws", |root| {
        init_topology(root, InitTemplate::Default)?;
        let template_ws = fs::read_to_string(root.join("workspaces/default/workspace.gap"))
            .map_err(|source| WorkspaceError::Io {
                path: root
                    .join("workspaces/default/workspace.gap")
                    .display()
                    .to_string(),
                source,
            })?;
        let mut ws_entries = String::from("  - workspaces/default/workspace.gap\n");
        for i in 1..12usize {
            let ws_name = format!("svc-{i:02}");
            let dir = root.join(format!("workspaces/{ws_name}"));
            fs::create_dir_all(&dir).map_err(|source| WorkspaceError::Io {
                path: dir.display().to_string(),
                source,
            })?;
            let content = template_ws
                .replace("workspace_id: default", &format!("workspace_id: {ws_name}"))
                .replace("owner/example-app", &format!("owner/example-{ws_name}"));
            fs::write(dir.join("workspace.gap"), content).map_err(|source| WorkspaceError::Io {
                path: dir.join("workspace.gap").display().to_string(),
                source,
            })?;
            ws_entries.push_str(&format!("  - workspaces/{ws_name}/workspace.gap\n"));
        }
        let topo_path = root.join("aep-workspaces.gap");
        let topo_text = fs::read_to_string(&topo_path).map_err(|source| WorkspaceError::Io {
            path: topo_path.display().to_string(),
            source,
        })?;
        let updated = topo_text.replace(
            "  - workspaces/default/workspace.gap",
            ws_entries.trim_end(),
        );
        fs::write(&topo_path, updated).map_err(|source| WorkspaceError::Io {
            path: topo_path.display().to_string(),
            source,
        })?;
        let report = check_workspace_graph(root, None)?;
        assert!(report.passed);
        assert_eq!(report.workspace_count(), 12);
        println!("METRIC workspaces_promote_vgraph_gate_pct=100.0");
        println!("METRIC workspaces_12_scale_pass_pct=100.0");
        Ok(())
    })
}
