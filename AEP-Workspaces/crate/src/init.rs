//! Scaffold a clean default or multi-workspace AEP Workspaces topology.

use crate::manifest::TOPOLOGY_FILE;
use crate::{Result, WorkspaceError};
use std::fs;
use std::path::Path;

/// Available starter templates for `aep-workspace init`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitTemplate {
    Default,
    MultiWorkspace,
}

fn write_file(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| WorkspaceError::Io {
            path: parent.display().to_string(),
            source,
        })?;
    }
    fs::write(path, content).map_err(|source| WorkspaceError::Io {
        path: path.display().to_string(),
        source,
    })
}

/// Scaffold a fresh AEP Workspaces directory at `dest` (refuses to overwrite an existing topology).
pub fn init_topology(dest: &Path, template: InitTemplate) -> Result<Vec<String>> {
    let topo_path = dest.join(TOPOLOGY_FILE);
    if topo_path.exists() {
        return Err(WorkspaceError::PolicyDenied(format!(
            "topology already exists at {}",
            topo_path.display()
        )));
    }

    let mut created = Vec::new();
    match template {
        InitTemplate::Default => {
            let topo = format!(
                concat!(
                    "kind: aep.workspace.topology\n",
                    "schema_id: aep.workspace.topology.v1\n",
                    "base_node_data: /var/lib/aep\n",
                    "dock_socket: /var/lib/aep/sockets/validation\n",
                    "ede_operator_conf: /etc/aep-ede/operator.conf\n",
                    "caw_config: /var/lib/aep/caw-framework/caw.toml\n",
                    "ledger_dir: {}\n",
                    "workspaces:\n",
                    "  - workspaces/default/workspace.gap\n"
                ),
                dest.join(".aep-workspace-state").display()
            );
            write_file(&topo_path, &topo)?;
            created.push(TOPOLOGY_FILE.to_string());

            let ws = workspace_gap(
                "default",
                "Primary application workspace paired with EDE drafts and CAW sandboxes.",
                "owner/example-app",
                "cargo test --offline",
            );
            write_file(&dest.join("workspaces/default/workspace.gap"), &ws)?;
            created.push("workspaces/default/workspace.gap".to_string());

            write_file(
                &dest.join("workspaces/default/policies/workspace.gap"),
                &workspace_policy_gap("default"),
            )?;
            created.push("workspaces/default/policies/workspace.gap".to_string());

            write_file(
                &dest.join("workspaces/default/wrap-coverage.yaml"),
                &wrap_coverage_yaml("default"),
            )?;
            created.push("workspaces/default/wrap-coverage.yaml".to_string());
        }
        InitTemplate::MultiWorkspace => {
            let topo = format!(
                concat!(
                    "kind: aep.workspace.topology\n",
                    "schema_id: aep.workspace.topology.v1\n",
                    "base_node_data: /var/lib/aep\n",
                    "dock_socket: /var/lib/aep/sockets/validation\n",
                    "ede_operator_conf: /etc/aep-ede/operator.conf\n",
                    "caw_config: /var/lib/aep/caw-framework/caw.toml\n",
                    "ledger_dir: {}\n",
                    "workspaces:\n",
                    "  - workspaces/app/workspace.gap\n",
                    "  - workspaces/shared-libs/workspace.gap\n",
                    "  - workspaces/ops-release/workspace.gap\n"
                ),
                dest.join(".aep-workspace-state").display()
            );
            write_file(&topo_path, &topo)?;
            created.push(TOPOLOGY_FILE.to_string());

            for (id, role, repo, verify_cmd) in [
                (
                    "app",
                    "Product application repositories isolated in dedicated EDE drafts and CAW sandboxes.",
                    "owner/product-app",
                    "cargo test --offline",
                ),
                (
                    "shared-libs",
                    "Shared libraries and protocol crates with strict verification before promote.",
                    "owner/shared-libs",
                    "cargo test --offline",
                ),
                (
                    "ops-release",
                    "Release manifests and deployment policies under restricted CAW profiles.",
                    "owner/ops-release",
                    "sh -c true",
                ),
            ] {
                let ws_rel = format!("workspaces/{id}/workspace.gap");
                let pol_rel = format!("workspaces/{id}/policies/workspace.gap");
                let wc_rel = format!("workspaces/{id}/wrap-coverage.yaml");
                write_file(&dest.join(&ws_rel), &workspace_gap(id, role, repo, verify_cmd))?;
                write_file(&dest.join(&pol_rel), &workspace_policy_gap(id))?;
                write_file(&dest.join(&wc_rel), &wrap_coverage_yaml(id))?;
                created.push(ws_rel);
                created.push(pol_rel);
                created.push(wc_rel);
            }
        }
    }
    Ok(created)
}

fn workspace_gap(id: &str, role: &str, repo: &str, verify_cmd: &str) -> String {
    format!(
        concat!(
            "kind: aep.workspace.definition\n",
            "schema_id: aep.workspace.v1\n",
            "workspace_id: {id}\n",
            "role: {role}\n",
            "repositories:\n",
            "  - {repo}\n",
            "lanes:\n",
            "  dev:\n",
            "    caw_profile: ede-draft\n",
            "    allowed_ede_verbs:\n",
            "      - ede.seed\n",
            "      - ede.refresh\n",
            "      - ede.scan\n",
            "      - ede.expire\n",
            "    require_clean_scan: true\n",
            "    require_green_verify: true\n",
            "    verify_commands:\n",
            "      - \"{verify_cmd}\"\n",
            "    toolset_vars: {{}}\n",
            "    time_limit_secs: 600\n",
            "  review:\n",
            "    caw_profile: coding-agent\n",
            "    allowed_ede_verbs:\n",
            "      - ede.seed\n",
            "      - ede.refresh\n",
            "      - ede.scan\n",
            "      - ede.promote\n",
            "      - ede.expire\n",
            "    require_clean_scan: true\n",
            "    require_green_verify: true\n",
            "    verify_commands:\n",
            "      - \"{verify_cmd}\"\n",
            "    toolset_vars: {{}}\n",
            "    time_limit_secs: 600\n",
            "  release:\n",
            "    caw_profile: restricted\n",
            "    allowed_ede_verbs:\n",
            "      - ede.scan\n",
            "      - ede.promote\n",
            "      - ede.stage\n",
            "      - ede.expire\n",
            "    require_clean_scan: true\n",
            "    require_green_verify: true\n",
            "    verify_commands: []\n",
            "    toolset_vars: {{}}\n",
            "    time_limit_secs: 300\n",
            "policies:\n",
            "  - workspaces/{id}/policies/workspace.gap\n",
            "wrap_coverage: workspaces/{id}/wrap-coverage.yaml\n",
            "quotas:\n",
            "  max_active_drafts: 4\n",
            "  draft_quota_bytes: 8589934592\n",
            "does_not:\n",
            "  - mount .git or agent signing keys inside a CAW sandbox\n",
            "  - read control parameters from caller environment variables\n"
        ),
        id = id,
        role = role,
        repo = repo,
        verify_cmd = verify_cmd
    )
}

fn workspace_policy_gap(id: &str) -> String {
    format!(
        concat!(
            "address:\n",
            "  domain: dev.aep.workspace\n",
            "  id: {id}-policy.v1\n",
            "pattern: |\n",
            "  Workspace {id} extends base AEP admission policies without weakening any\n",
            "  upstream writing, security or sandbox boundary.\n",
            "action:\n",
            "  type: guard\n",
            "  decision: deny_on_miss\n",
            "weight: 1.0\n",
            "composition:\n",
            "  type: atomic\n",
            "metadata:\n",
            "  version: \"1.0.0\"\n",
            "  stability: stable\n",
            "  wrap: caw\n"
        ),
        id = id
    )
}

fn wrap_coverage_yaml(id: &str) -> String {
    format!(
        concat!(
            "schema_version: \"1.0\"\n",
            "deployment: workspace-{id}\n",
            "surfaces:\n",
            "  - id: {id}-ede-drafts\n",
            "    kind: repository_mutation\n",
            "    wrapper: aep-ede\n",
            "    enforced: true\n",
            "  - id: {id}-caw-exec\n",
            "    kind: command_execution\n",
            "    wrapper: aep-caw\n",
            "    enforced: true\n",
            "  - id: {id}-kernel-dock\n",
            "    kind: admission\n",
            "    wrapper: aep-base-node\n",
            "    enforced: true\n"
        ),
        id = id
    )
}
