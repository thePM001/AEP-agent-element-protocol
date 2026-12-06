use aep_workspaces::check::check_topology;
use aep_workspaces::init::{init_topology, InitTemplate};
use aep_workspaces::manifest::{load_topology, parse_yaml_documents_strict};
use aep_workspaces::orchestrator::SystemRunner;
use aep_workspaces::{Result, WorkspaceError};
use std::fs;
use std::path::{Path, PathBuf};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self> {
        let mut p = std::env::temp_dir();
        let rand_id = aep_workspaces::ident::new_work_id(aep_workspaces::ident::unix_now());
        p.push(format!("aep-wks-dupkey-{label}-{rand_id}"));
        fs::create_dir_all(&p).map_err(|source| WorkspaceError::Io {
            path: p.display().to_string(),
            source,
        })?;
        Ok(Self(p))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn read_text(path: &Path) -> Result<String> {
    fs::read_to_string(path).map_err(|source| WorkspaceError::Io {
        path: path.display().to_string(),
        source,
    })
}

fn write_text(path: &Path, content: &str) -> Result<()> {
    fs::write(path, content).map_err(|source| WorkspaceError::Io {
        path: path.display().to_string(),
        source,
    })
}

fn assert_dup_key_err<T: std::fmt::Debug>(res: Result<T>, expected_path: &str) -> Result<()> {
    match res {
        Err(WorkspaceError::Manifest { detail, .. }) => {
            assert!(
                detail.contains("duplicate YAML key") && detail.contains(expected_path),
                "expected duplicate YAML key at '{expected_path}', got: {detail}"
            );
            Ok(())
        }
        other => Err(WorkspaceError::PolicyDenied(format!(
            "expected Manifest duplicate key error for '{expected_path}', got {other:?}"
        ))),
    }
}

#[test]
fn rejects_duplicate_top_level_key_in_topology_manifest() -> Result<()> {
    let d = TempDir::new("topo-top")?;
    init_topology(d.path(), InitTemplate::Default)?;
    let topo = d.path().join("aep-workspaces.gap");
    let mut raw = read_text(&topo)?;
    raw.push_str("ledger_dir: /tmp/shadowed\n");
    write_text(&topo, &raw)?;

    assert_dup_key_err(load_topology(d.path()), "ledger_dir")?;
    assert_dup_key_err(
        check_topology(d.path(), false, &SystemRunner, "aep-caw"),
        "ledger_dir",
    )?;
    Ok(())
}

#[test]
fn rejects_duplicate_lane_keys_and_nested_lane_fields() -> Result<()> {
    // Acceptance case: duplicate lane key (`lanes.dev`) in workspace.gap.
    let d_lane = TempDir::new("dup-lane")?;
    init_topology(d_lane.path(), InitTemplate::Default)?;
    let ws = d_lane.path().join("workspaces/default/workspace.gap");
    let raw = read_text(&ws)?;
    let mutated = raw.replace(
        "  review:\n",
        "  dev:\n    caw_profile: coding-agent\n    allowed_ede_verbs:\n      - ede.seed\n    require_clean_scan: false\n    require_green_verify: false\n    verify_commands: []\n    toolset_vars: {}\n    time_limit_secs: 600\n  review:\n",
    );
    write_text(&ws, &mutated)?;
    assert_dup_key_err(load_topology(d_lane.path()), "lanes.dev")?;
    assert_dup_key_err(
        check_topology(d_lane.path(), false, &SystemRunner, "aep-caw"),
        "lanes.dev",
    )?;

    // Duplicate nested field inside a lane (`lanes.dev.require_clean_scan`).
    let d_field = TempDir::new("dup-lane-field")?;
    init_topology(d_field.path(), InitTemplate::Default)?;
    let ws2 = d_field.path().join("workspaces/default/workspace.gap");
    let raw2 = read_text(&ws2)?;
    let mutated2 = raw2.replacen(
        "    require_clean_scan: true\n",
        "    require_clean_scan: true\n    require_clean_scan: false\n",
        1,
    );
    write_text(&ws2, &mutated2)?;
    assert_dup_key_err(
        load_topology(d_field.path()),
        "lanes.dev.require_clean_scan",
    )?;

    // Duplicate key inside `toolset_vars`.
    let d_vars = TempDir::new("dup-toolset-vars")?;
    init_topology(d_vars.path(), InitTemplate::Default)?;
    let ws3 = d_vars.path().join("workspaces/default/workspace.gap");
    let raw3 = read_text(&ws3)?;
    let mutated3 = raw3.replacen(
        "    toolset_vars: {}\n",
        "    toolset_vars:\n      RUST_LOG: info\n      RUST_LOG: debug\n",
        1,
    );
    write_text(&ws3, &mutated3)?;
    assert_dup_key_err(
        load_topology(d_vars.path()),
        "lanes.dev.toolset_vars.RUST_LOG",
    )?;
    Ok(())
}

#[test]
fn rejects_duplicate_keys_in_quotas_machine_requirements_and_wrap_coverage() -> Result<()> {
    // Duplicate key in quotas.
    let d_quota = TempDir::new("dup-quota")?;
    init_topology(d_quota.path(), InitTemplate::Default)?;
    let ws = d_quota.path().join("workspaces/default/workspace.gap");
    let raw = read_text(&ws)?;
    let mutated = raw.replace(
        "  max_active_drafts: 4\n",
        "  max_active_drafts: 4\n  max_active_drafts: 99\n",
    );
    write_text(&ws, &mutated)?;
    assert_dup_key_err(load_topology(d_quota.path()), "quotas.max_active_drafts")?;

    // Duplicate key in machine_requirements.
    let d_mreq = TempDir::new("dup-mreq")?;
    init_topology(d_mreq.path(), InitTemplate::Default)?;
    let ws2 = d_mreq.path().join("workspaces/default/workspace.gap");
    let mut raw2 = read_text(&ws2)?;
    raw2.push_str("machine_requirements:\n  min_ram_gb: 16\n  min_ram_gb: 1\n");
    write_text(&ws2, &raw2)?;
    assert_dup_key_err(
        load_topology(d_mreq.path()),
        "machine_requirements.min_ram_gb",
    )?;

    // Duplicate key in wrap-coverage.yaml sequence item map.
    let d_wc = TempDir::new("dup-wc")?;
    init_topology(d_wc.path(), InitTemplate::Default)?;
    let wc = d_wc.path().join("workspaces/default/wrap-coverage.yaml");
    let raw_wc = read_text(&wc)?;
    let mutated_wc = raw_wc.replacen(
        "    enforced: true\n",
        "    enforced: true\n    enforced: false\n",
        1,
    );
    write_text(&wc, &mutated_wc)?;
    let rep = check_topology(d_wc.path(), false, &SystemRunner, "aep-caw")?;
    assert!(!rep.passed);
    assert!(
        rep.findings
            .iter()
            .any(|f| f.contains("duplicate YAML key") && f.contains("surfaces[0].enforced")),
        "expected duplicate key finding for surfaces[0].enforced, got {:?}",
        rep.findings
    );

    // Multi-document GAP file with duplicate key in instruction header is also rejected.
    let multi = "\
address:\n  domain: dev.test\n  id: x.v1\naction:\n  type: guard\n  type: bypass\n---\nkind: aep.workspace.definition\n";
    assert_dup_key_err(
        parse_yaml_documents_strict(Path::new("multi.gap"), multi),
        "action.type",
    )?;
    Ok(())
}
