//! Walls and Rust constant pins on every registered TLA+ model (both raw `.tla`
//! and literate `specs/*.tla.md`). Runs in every `cargo test`, with or without TLC.

use std::path::{Path, PathBuf};

/// Every shipped TLA+ model relative to `AEP-Components/tla`.
const MODEL_REGISTRY: [(&str, &str); 15] = [
    ("AdmitConjunction", "AdmitConjunction.tla"),
    ("BudgetWindow", "specs/BudgetWindow.tla.md"),
    ("CawKernelGate", "specs/CawKernelGate.tla.md"),
    ("DockPulse", "DockPulse.tla"),
    ("EconomicsGovernance", "specs/EconomicsGovernance.tla.md"),
    ("EdeLifecycle", "specs/EdeLifecycle.tla.md"),
    ("GraphEngine", "specs/GraphEngine.tla.md"),
    ("LastApplied", "LastApplied.tla"),
    ("LatticeMemorySafety", "specs/LatticeMemorySafety.tla.md"),
    ("PulseQueueBounds", "specs/PulseQueueBounds.tla.md"),
    ("TemporalBounds", "TemporalBounds.tla"),
    ("UcbAirlock", "specs/UcbAirlock.tla.md"),
    (
        "UnifiedValidationEnvelope",
        "specs/UnifiedValidationEnvelope.tla.md",
    ),
    (
        "WorkspaceOrchestrator",
        "specs/WorkspaceOrchestrator.tla.md",
    ),
    ("WrapComplete", "WrapComplete.tla"),
];

fn model_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &Path) -> String {
    match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => panic!("{}: {e}", path.display()),
    }
}

fn gather_models(dir: &Path, root: &Path, out: &mut Vec<String>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            let skip = p
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "src" || n == "tests" || n == "target");
            if !skip {
                gather_models(&p, root, out);
            }
        } else if aep_tla_verify::is_tla_model_path(&p) {
            if let Ok(rel) = p.strip_prefix(root) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
}

const ROOT_MODELS: [&str; 5] = [
    "AdmitConjunction",
    "DockPulse",
    "LastApplied",
    "TemporalBounds",
    "WrapComplete",
];

#[test]
fn the_five_models_ship_and_nothing_else() {
    let mut found: Vec<String> = std::fs::read_dir(model_dir())
        .map(|rd| {
            rd.filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "tla"))
                .filter_map(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()))
                .collect()
        })
        .unwrap_or_default();
    found.sort();
    assert_eq!(found, ROOT_MODELS.map(String::from).to_vec());
}

#[test]
fn registry_matches_all_shipped_models() {
    let root = model_dir();
    let mut found = Vec::new();
    gather_models(&root, &root, &mut found);
    found.sort();
    let mut expected: Vec<String> = MODEL_REGISTRY
        .iter()
        .map(|(_, rel)| (*rel).to_string())
        .collect();
    expected.sort();
    assert_eq!(found, expected);
}

#[test]
fn every_model_passes_the_config_walls() {
    let root = model_dir();
    for (name, rel) in MODEL_REGISTRY {
        let path = root.join(rel);
        let raw = read(&path);
        let Some(tla) = aep_tla_verify::extract_tla_source(&path, &raw) else {
            panic!("{rel}: missing fenced tla block");
        };
        let cfg_path = aep_tla_verify::sibling_cfg_path(&path);
        let cfg = read(&cfg_path);
        assert_eq!(
            aep_tla_verify::module_name(&tla).as_deref(),
            Some(name),
            "{rel}: module name"
        );
        let problems = aep_tla_verify::config_problems(&tla, Some(&cfg));
        assert!(problems.is_empty(), "{rel}: {problems:?}");
    }
}

#[test]
fn no_config_switches_the_deadlock_check_off() {
    let root = model_dir();
    for (_, rel) in MODEL_REGISTRY {
        let cfg = read(&aep_tla_verify::sibling_cfg_path(&root.join(rel)));
        assert!(cfg.contains("CHECK_DEADLOCK TRUE"), "{rel}");
        assert!(!cfg.contains("CHECK_DEADLOCK FALSE"), "{rel}");
    }
}

fn cfg_constant(cfg: &str, name: &str) -> i64 {
    let prefix = format!("CONSTANT {name} = ");
    let line = cfg
        .lines()
        .find_map(|l| l.trim().strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no constant {name}"));
    line.trim()
        .parse()
        .unwrap_or_else(|e| panic!("constant {name}: {e}"))
}

#[test]
fn temporal_bounds_match_the_dock_path() {
    let cfg = read(&model_dir().join("TemporalBounds.cfg"));
    assert_eq!(
        cfg_constant(&cfg, "MaxDrift"),
        aep_base_node_pulse::MAX_DRIFT_MS
    );
    assert_eq!(
        cfg_constant(&cfg, "MaxAge"),
        aep_base_node_pulse::MAX_AGE_MS
    );
}

#[test]
fn pulse_queue_bounds_match_signer_share_divisor() {
    let cfg = read(&model_dir().join("specs/PulseQueueBounds.cfg"));
    let divisor = cfg_constant(&cfg, "SignerShareDivisor");
    assert_eq!(
        usize::try_from(divisor).ok(),
        Some(aep_base_node_pulse::QUEUE_SIGNER_SHARE_DIVISOR)
    );
    assert_eq!(
        aep_base_node_pulse::QUEUE_SIGNER_SHARE_CAPSULES,
        aep_base_node_pulse::QUEUE_CAP_CAPSULES / aep_base_node_pulse::QUEUE_SIGNER_SHARE_DIVISOR
    );
}

#[test]
fn wrap_complete_parts_match_four_part_contract() {
    let tla = read(&model_dir().join("WrapComplete.tla"));
    for part in [
        "\"scene\"",
        "\"actionPaths\"",
        "\"writtenPolicy\"",
        "\"dockChannels\"",
    ] {
        assert!(tla.contains(part), "WrapComplete.tla missing {part}");
    }
}

#[test]
fn envelope_snapshot_defaults_match_temporal_bounds() {
    let snap = aep_envelope::Snapshot::default();
    let cfg = read(&model_dir().join("TemporalBounds.cfg"));
    assert_eq!(snap.max_drift_ms, cfg_constant(&cfg, "MaxDrift"));
    assert_eq!(snap.max_age_ms, cfg_constant(&cfg, "MaxAge"));
}

#[test]
fn graph_engine_model_pins_positive_step_and_loop_bounds() {
    let cfg = read(&model_dir().join("specs/GraphEngine.cfg"));
    let max_loop = cfg_constant(&cfg, "MaxLoopIter");
    let max_steps = cfg_constant(&cfg, "MaxSteps");
    let join_quorum = cfg_constant(&cfg, "JoinQuorum");
    assert!(max_loop >= 1);
    assert!(max_steps > max_loop);
    assert!(join_quorum >= 1);
    // Reference aep-graph-engine crate directly so workspace coupling is checked at compile time.
    let _ = std::any::type_name::<aep_graph_engine::GraphEngine>();
}

#[test]
fn lattice_memory_model_pins_positive_bounds_and_crate_coupling() {
    let cfg = read(&model_dir().join("specs/LatticeMemorySafety.cfg"));
    let cap = cfg_constant(&cfg, "Cap");
    let scopes = cfg_constant(&cfg, "Scopes");
    let max_seq = cfg_constant(&cfg, "MaxSeq");
    assert!(cap >= 1 && cap <= aep_lattice_memory::core::DEFAULT_CAPACITY_PER_DOMAIN as i64);
    assert!(scopes >= 2);
    assert!(max_seq >= 2);
    let _ = std::any::type_name::<aep_lattice_memory::LogBackend>();
}

#[test]
fn workspace_orchestrator_pins_bounds_and_vacuity_files() {
    let cfg = read(&model_dir().join("specs/WorkspaceOrchestrator.cfg"));
    let max_active = cfg_constant(&cfg, "MaxActive");
    let max_ops = cfg_constant(&cfg, "MaxOps");
    assert!((1..=2).contains(&max_active));
    assert!(max_ops >= 2);
}

#[test]
fn models_headers_resolve_without_drift_and_reject_stale_paths() {
    let root = model_dir();
    let repo_root = aep_tla_verify::find_repo_root(&root)
        .unwrap_or_else(|| panic!("failed to locate repo root from {}", root.display()));
    for rel in [
        "specs/WorkspaceOrchestrator.tla.md",
        "specs/EdeLifecycle.tla.md",
    ] {
        let path = root.join(rel);
        let raw = read(&path);
        let declared = aep_tla_verify::parse_models_header(&raw);
        assert!(
            !declared.is_empty(),
            "{rel}: expected non-empty Models: header"
        );
        let drift = aep_tla_verify::validate_models_header(&raw, &repo_root);
        assert!(drift.is_empty(), "{rel}: Models header drift: {drift:?}");

        let (fixed, buggy) = aep_tla_verify::sibling_vacuity_cfgs(&path);
        assert!(fixed.is_some(), "{rel}: expected sibling *_Fixed.cfg");
        assert!(
            !buggy.is_empty(),
            "{rel}: expected at least one sibling *_Buggy*.cfg"
        );
    }

    // Negative check: stale or escaping paths in a Models: header must be caught.
    let stale = "\\* Models: AEP-Workspaces/crate/src/does_not_exist.rs, ../escape.rs\n";
    let problems = aep_tla_verify::validate_models_header(stale, &repo_root);
    assert_eq!(
        problems.len(),
        2,
        "expected 2 drift errors, got {problems:?}"
    );
}
