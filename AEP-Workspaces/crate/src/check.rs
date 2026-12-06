//! Static and live workspace topology validation (DENY on miss).

use crate::ledger::read_and_verify_ledger;
use crate::manifest::{
    load_topology, parse_caw_allowed_profiles, parse_yaml_documents_strict, LoadedTopology,
};
use crate::orchestrator::ToolRunner;
use crate::Result;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// One structured check result.
#[derive(Clone, Debug, Serialize)]
pub struct CheckItem {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

/// Complete report from `aep-workspace check`.
#[derive(Clone, Debug, Serialize)]
pub struct CheckReport {
    pub passed: bool,
    pub workspaces: usize,
    pub checks: Vec<CheckItem>,
    pub findings: Vec<String>,
}

/// Validate a workspace topology directory statically and optionally against live host files and `aep-caw doctor`.
pub fn check_topology(
    root: &Path,
    live: bool,
    runner: &dyn ToolRunner,
    caw_bin: &str,
) -> Result<CheckReport> {
    let loaded = load_topology(root)?;
    let mut checks = Vec::new();
    let mut findings = Vec::new();

    check_repo_ownership(&loaded, &mut checks, &mut findings);
    check_workspace_files(&loaded, &mut checks, &mut findings);
    check_caw_profiles(&loaded, live, &mut checks, &mut findings);
    check_ledger(&loaded, &mut checks, &mut findings);
    if live {
        check_live_host(&loaded, runner, caw_bin, &mut checks, &mut findings);
    }

    Ok(CheckReport {
        passed: findings.is_empty(),
        workspaces: loaded.workspaces.len(),
        checks,
        findings,
    })
}

fn check_repo_ownership(
    loaded: &LoadedTopology,
    checks: &mut Vec<CheckItem>,
    findings: &mut Vec<String>,
) {
    let mut owners: BTreeMap<String, String> = BTreeMap::new();
    let mut dupes = Vec::new();
    for (ws_id, (_, ws)) in &loaded.workspaces {
        for repo in &ws.repositories {
            let key = repo.to_ascii_lowercase();
            if let Some(prev) = owners.insert(key, ws_id.clone()) {
                let msg = format!(
                    "repository {repo} is claimed by both workspace {prev} and workspace {ws_id}"
                );
                dupes.push(msg.clone());
                findings.push(msg);
            }
        }
    }
    checks.push(CheckItem {
        name: "repository-ownership".to_string(),
        passed: dupes.is_empty(),
        detail: if dupes.is_empty() {
            format!("{} unique repository binding(s)", owners.len())
        } else {
            dupes.join("; ")
        },
    });
}

fn check_workspace_files(
    loaded: &LoadedTopology,
    checks: &mut Vec<CheckItem>,
    findings: &mut Vec<String>,
) {
    let mut missing = Vec::new();
    for (ws_id, (_, ws)) in &loaded.workspaces {
        let wc = loaded.root.join(&ws.wrap_coverage);
        if !wc.is_file() {
            let msg = format!(
                "workspace {ws_id} wrap_coverage file missing: {}",
                ws.wrap_coverage
            );
            missing.push(msg.clone());
            findings.push(msg);
        } else {
            match fs::read_to_string(&wc) {
                Ok(raw) => {
                    if let Err(e) = parse_yaml_documents_strict(&wc, &raw) {
                        let msg = format!(
                            "workspace {ws_id} wrap_coverage is invalid YAML ({}): {e}",
                            ws.wrap_coverage
                        );
                        missing.push(msg.clone());
                        findings.push(msg);
                    }
                }
                Err(e) => {
                    let msg = format!(
                        "workspace {ws_id} cannot read wrap_coverage {}: {e}",
                        ws.wrap_coverage
                    );
                    missing.push(msg.clone());
                    findings.push(msg);
                }
            }
        }
        for pol in &ws.policies {
            let pol_path = loaded.root.join(pol);
            if !pol_path.is_file() {
                let msg = format!("workspace {ws_id} policy file missing: {pol}");
                missing.push(msg.clone());
                findings.push(msg);
            }
        }
    }
    checks.push(CheckItem {
        name: "workspace-files".to_string(),
        passed: missing.is_empty(),
        detail: if missing.is_empty() {
            "all wrap_coverage and policy files present and readable".to_string()
        } else {
            missing.join("; ")
        },
    });
}

fn check_caw_profiles(
    loaded: &LoadedTopology,
    live: bool,
    checks: &mut Vec<CheckItem>,
    findings: &mut Vec<String>,
) {
    let caw_path = Path::new(&loaded.topology.caw_config);
    if !caw_path.is_file() {
        if live {
            let msg = format!("caw_config missing on host: {}", loaded.topology.caw_config);
            findings.push(msg.clone());
            checks.push(CheckItem {
                name: "caw-profiles".to_string(),
                passed: false,
                detail: msg,
            });
        } else {
            checks.push(CheckItem {
                name: "caw-profiles".to_string(),
                passed: true,
                detail: "caw_config not present in static mode (pass --live to verify host)"
                    .to_string(),
            });
        }
        return;
    }

    let allowed: BTreeSet<String> = match parse_caw_allowed_profiles(caw_path) {
        Ok(list) => list.into_iter().collect(),
        Err(e) => {
            let msg = format!("caw_config invalid: {e}");
            findings.push(msg.clone());
            checks.push(CheckItem {
                name: "caw-profiles".to_string(),
                passed: false,
                detail: msg,
            });
            return;
        }
    };

    let mut bad = Vec::new();
    let profiles_dir = Path::new(&loaded.topology.base_node_data)
        .join("caw-framework")
        .join("profiles");
    for (ws_id, (_, ws)) in &loaded.workspaces {
        for (lane_name, lane) in &ws.lanes {
            if !allowed.contains(&lane.caw_profile) {
                let msg = format!(
                    "workspace {ws_id} lane {lane_name} caw_profile '{}' is absent from caw.toml allowed_profiles",
                    lane.caw_profile
                );
                bad.push(msg.clone());
                findings.push(msg);
            }
            if live {
                let compiled = profiles_dir.join(format!("{}.json", lane.caw_profile));
                if !compiled.is_file() {
                    let msg = format!(
                        "workspace {ws_id} lane {lane_name} compiled CAW profile missing: {}",
                        compiled.display()
                    );
                    bad.push(msg.clone());
                    findings.push(msg);
                }
            }
        }
    }

    checks.push(CheckItem {
        name: "caw-profiles".to_string(),
        passed: bad.is_empty(),
        detail: if bad.is_empty() {
            "all lane caw_profile entries match caw.toml".to_string()
        } else {
            bad.join("; ")
        },
    });
}

fn check_ledger(loaded: &LoadedTopology, checks: &mut Vec<CheckItem>, findings: &mut Vec<String>) {
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    match read_and_verify_ledger(ledger_dir) {
        Ok(entries) => checks.push(CheckItem {
            name: "workspace-ledger".to_string(),
            passed: true,
            detail: format!("{} chained entry(s) verified", entries.len()),
        }),
        Err(e) => {
            let msg = format!("workspace ledger check failed: {e}");
            findings.push(msg.clone());
            checks.push(CheckItem {
                name: "workspace-ledger".to_string(),
                passed: false,
                detail: msg,
            });
        }
    }
}

fn check_live_host(
    loaded: &LoadedTopology,
    runner: &dyn ToolRunner,
    caw_bin: &str,
    checks: &mut Vec<CheckItem>,
    findings: &mut Vec<String>,
) {
    let ede_conf = Path::new(&loaded.topology.ede_operator_conf);
    let ede_ok = ede_conf.is_file();
    if !ede_ok {
        findings.push(format!(
            "ede_operator_conf missing: {}",
            loaded.topology.ede_operator_conf
        ));
    }
    checks.push(CheckItem {
        name: "ede-operator-conf".to_string(),
        passed: ede_ok,
        detail: loaded.topology.ede_operator_conf.clone(),
    });

    let dock = Path::new(&loaded.topology.dock_socket);
    let dock_ok = dock.exists();
    if !dock_ok {
        findings.push(format!(
            "dock_socket missing: {}",
            loaded.topology.dock_socket
        ));
    }
    checks.push(CheckItem {
        name: "base-node-dock".to_string(),
        passed: dock_ok,
        detail: loaded.topology.dock_socket.clone(),
    });

    let args = vec![
        "doctor".to_string(),
        "--data".to_string(),
        loaded.topology.base_node_data.clone(),
    ];
    match runner.run(caw_bin, &args, None) {
        Ok(out) if out.exit_code == 0 => checks.push(CheckItem {
            name: "caw-doctor".to_string(),
            passed: true,
            detail: "aep-caw doctor passed".to_string(),
        }),
        Ok(out) => {
            let msg = format!(
                "aep-caw doctor failed (exit {}): {}",
                out.exit_code,
                out.combined_summary()
            );
            findings.push(msg.clone());
            checks.push(CheckItem {
                name: "caw-doctor".to_string(),
                passed: false,
                detail: msg,
            });
        }
        Err(e) => {
            let msg = format!("aep-caw doctor error: {e}");
            findings.push(msg.clone());
            checks.push(CheckItem {
                name: "caw-doctor".to_string(),
                passed: false,
                detail: msg,
            });
        }
    }
}
