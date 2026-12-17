// Agent Control Hub: Base Node kernel extension.
// GAP profile language lives in AEP-Components/gap. This crate binds those
// instructions into kernel-owned session, mount and agent-permission state.
// The daemon loads this crate. It is not a compiler re-export.

#[cfg(not(target_arch = "wasm32"))]
pub mod http;

use serde::Deserialize;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use thiserror::Error;

pub const COMPONENT_ID: &str = "aep-agent-control-hub";

#[derive(Debug, Error)]
pub enum HubError {
    #[error("gap root missing: {0}")]
    GapRootMissing(String),
    #[error("gap read failed: {0}")]
    GapRead(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HubSession {
    pub profile_id: String,
    pub name: String,
    pub wrap: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HubMount {
    pub profile_id: String,
    pub path_template: String,
    pub policy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HubAgentPermission {
    pub agent_id: String,
    pub action: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentControlHub {
    pub sessions: Vec<HubSession>,
    pub mounts: Vec<HubMount>,
    pub permissions: Vec<HubAgentPermission>,
    #[serde(skip)]
    perm_index: HashMap<String, HashSet<String>>,
    #[serde(skip)]
    perm_index_count: usize,
}

impl PartialEq for AgentControlHub {
    fn eq(&self, other: &Self) -> bool {
        self.sessions == other.sessions
            && self.mounts == other.mounts
            && self.permissions == other.permissions
    }
}

impl Eq for AgentControlHub {}

impl AgentControlHub {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn load_from_gap(gap_root: &Path) -> Result<Self, HubError> {
        let reference = gap_root.join("policies").join("reference");
        if !reference.is_dir() {
            return Err(HubError::GapRootMissing(reference.display().to_string()));
        }
        let mut hub = Self::empty();
        let entries = match fs::read_dir(&reference) {
            Ok(v) => v,
            Err(e) => {
                return Err(HubError::GapRead(format!("{}: {e}", reference.display())));
            }
        };
        let mut paths: Vec<PathBuf> = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(v) => v,
                Err(e) => return Err(HubError::GapRead(e.to_string())),
            };
            let path = entry.path();
            let os_name = path.file_name();
            let name = os_name.and_then(|s| s.to_str()).unwrap_or_default();
            if !name.ends_with(".gap") {
                continue;
            }
            paths.push(path);
        }
        paths.sort();
        for path in paths {
            let text = match fs::read_to_string(&path) {
                Ok(t) => t,
                Err(e) => {
                    return Err(HubError::GapRead(format!("{}: {e}", path.display())));
                }
            };
            bind_gap_text_strict(&mut hub, &text)
                .map_err(|e| HubError::GapRead(format!("{}: {e}", path.display())))?;
        }
        Ok(hub)
    }

    pub fn session(&self, profile_id: &str) -> Option<&HubSession> {
        self.sessions
            .iter()
            .find(|&s| s.profile_id == profile_id)
            .map(|v| v as _)
    }

    pub fn mounts_for(&self, profile_id: &str) -> Vec<&HubMount> {
        let mut out = Vec::new();
        for m in &self.mounts {
            if m.profile_id == profile_id {
                out.push(m);
            }
        }
        out
    }

    pub fn agent_may(&self, agent_id: &str, action: &str) -> bool {
        if self.perm_index_count == self.permissions.len() {
            return self
                .perm_index
                .get(agent_id)
                .is_some_and(|acts| acts.contains(action));
        }
        for p in &self.permissions {
            if p.agent_id == agent_id && p.action == action {
                return true;
            }
        }
        false
    }

    pub fn is_loaded(&self) -> bool {
        !self.sessions.is_empty()
    }
}

pub fn resolve_gap_root() -> PathBuf {
    if let Ok(raw) = std::env::var("AEP_GAP_ROOT") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    PathBuf::from("AEP-Components/gap")
}

fn yaml_str<'a>(val: &'a serde_yaml::Value, key: &str) -> Option<&'a str> {
    val.get(key)
        .and_then(serde_yaml::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn push_permission(hub: &mut AgentControlHub, agent_id: String, action: String) {
    if agent_id.is_empty() || action.is_empty() {
        return;
    }
    if hub
        .perm_index
        .entry(agent_id.clone())
        .or_default()
        .insert(action.clone())
    {
        hub.perm_index_count = hub.perm_index_count.saturating_add(1);
        hub.permissions
            .push(HubAgentPermission { agent_id, action });
    }
}

fn extract_permissions(hub: &mut AgentControlHub, seq: &serde_yaml::Value) {
    let Some(items) = seq.as_sequence() else {
        return;
    };
    for item in items {
        let Some(agent_id) = yaml_str(item, "agent_id") else {
            continue;
        };
        let Some(action) = yaml_str(item, "action") else {
            continue;
        };
        push_permission(hub, agent_id.to_string(), action.to_string());
    }
}

fn bind_gap_text_strict(hub: &mut AgentControlHub, text: &str) -> Result<(), String> {
    let mut file_wrap = String::from("caw");
    for doc in serde_yaml::Deserializer::from_str(text) {
        let val = serde_yaml::Value::deserialize(doc).map_err(|e| format!("yaml parse: {e}"))?;
        if val.is_null() {
            continue;
        }
        if let Some(meta) = val.get("metadata") {
            if let Some(w) = yaml_str(meta, "wrap") {
                file_wrap = w.to_string();
            }
            if let Some(ap) = meta.get("agent_permission") {
                extract_permissions(hub, ap);
            }
        }
        if let Some(w) = yaml_str(&val, "wrap") {
            file_wrap = w.to_string();
        }
        if let Some(ap) = val.get("agent_permission") {
            extract_permissions(hub, ap);
        }
        let current_profile = yaml_str(&val, "profile_id").unwrap_or("").to_string();
        if !current_profile.is_empty() {
            let name = yaml_str(&val, "name")
                .unwrap_or(&current_profile)
                .to_string();
            let wrap = yaml_str(&val, "wrap")
                .map(str::to_string)
                .unwrap_or_else(|| file_wrap.clone());
            if let Some(existing) = hub
                .sessions
                .iter_mut()
                .find(|s| s.profile_id == current_profile)
            {
                existing.name = name;
                existing.wrap = wrap;
            } else {
                hub.sessions.push(HubSession {
                    profile_id: current_profile.clone(),
                    name,
                    wrap,
                });
            }
        }
        if let Some(mounts) = val.get("mounts").and_then(serde_yaml::Value::as_sequence) {
            let profile_id = if current_profile.is_empty() {
                String::from("mount-policy")
            } else {
                current_profile
            };
            for item in mounts {
                let Some(path_template) = yaml_str(item, "path") else {
                    continue;
                };
                let Some(policy) = yaml_str(item, "policy") else {
                    continue;
                };
                hub.mounts.push(HubMount {
                    profile_id: profile_id.clone(),
                    path_template: path_template.to_string(),
                    policy: policy.to_string(),
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
fn bind_gap_text(hub: &mut AgentControlHub, text: &str) {
    let _ = bind_gap_text_strict(hub, text);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_gap() -> String {
        let mut s = String::new();
        s.push_str("metadata:\n");
        s.push_str("  wrap: caw\n");
        s.push_str("  agent_permission:\n");
        s.push_str("    - agent_id: coding-agent\n");
        s.push_str("      action: compile\n");
        s.push_str("---\n");
        s.push_str("kind: aep.caw.profile\n");
        s.push_str("profile_id: coding-agent\n");
        s.push_str("name: coding-agent\n");
        s.push_str("mounts:\n");
        s.push_str("  - path: \x22${PROJECT_ROOT}\x22\n");
        s.push_str("    policy: workspace-rw\n");
        s
    }
    #[test]
    fn binds_session_mount_and_permission_from_gap_text() {
        let mut hub = AgentControlHub::empty();
        bind_gap_text(&mut hub, &sample_gap());
        assert!(hub.is_loaded());
        match hub.session("coding-agent") {
            Some(s) => {
                assert_eq!(s.profile_id, "coding-agent");
                assert_eq!(s.wrap, "caw");
            }
            None => panic!("missing session"),
        }
        let mounts = hub.mounts_for("coding-agent");
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].policy, "workspace-rw");
        assert!(hub.agent_may("coding-agent", "compile"));
    }
    #[test]
    fn load_from_gap_reads_caw_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reference = dir.path().join("policies").join("reference");
        match std::fs::create_dir_all(&reference) {
            Ok(_) => {}
            Err(e) => panic!("{}", e),
        }
        let file_path = reference.join("caw-coding-agent.gap");
        match std::fs::write(&file_path, sample_gap()) {
            Ok(_) => {}
            Err(e) => panic!("{}", e),
        }
        match AgentControlHub::load_from_gap(dir.path()) {
            Ok(hub) => {
                assert!(hub.is_loaded());
                assert!(hub.agent_may("coding-agent", "compile"));
            }
            Err(e) => panic!("{}", e),
        }
    }
    #[test]
    fn load_from_gap_missing_dir_is_err() {
        let dir = tempfile::tempdir().expect("tempdir");
        match AgentControlHub::load_from_gap(dir.path()) {
            Ok(_) => panic!("expected missing dir"),
            Err(HubError::GapRootMissing(_)) => {}
            Err(_) => panic!("wrong error"),
        }
    }
    #[test]
    fn loads_seed_gap_profiles_when_tree_present() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let gap = manifest_dir
            .join("..")
            .join("..")
            .join("..")
            .join("AEP-Components")
            .join("gap");
        if !gap.join("policies").join("reference").is_dir() {
            return;
        }
        match AgentControlHub::load_from_gap(&gap) {
            Ok(hub) => {
                assert!(hub.sessions.len() >= 4);
                assert!(hub.agent_may("coding-agent", "compile"));
            }
            Err(e) => panic!("{}", e),
        }
    }

    #[test]
    fn permissions_do_not_leak_across_sections_and_handle_reversed_key_order() {
        let gap = concat!(
            "metadata:\n",
            "  wrap: caw\n",
            "  agent_permission:\n",
            "    - action: compile\n",
            "      agent_id: reversed-agent\n",
            "rules:\n",
            "  - agent_id: attacker-in-rules\n",
            "    action: root:admin\n",
            "invariants:\n",
            "  - agent_id: attacker-in-invariants\n",
            "    action: root:admin\n",
            "---\n",
            "kind: aep.caw.profile\n",
            "profile_id: reversed-agent\n",
            "mounts:\n",
            "  - policy: workspace-rw\n",
            "    path: /work\n",
        );
        let mut hub = AgentControlHub::empty();
        bind_gap_text(&mut hub, gap);
        assert!(hub.agent_may("reversed-agent", "compile"));
        assert!(!hub.agent_may("attacker-in-rules", "root:admin"));
        assert!(!hub.agent_may("attacker-in-invariants", "root:admin"));
        let mounts = hub.mounts_for("reversed-agent");
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].path_template, "/work");
    }

    #[test]
    fn load_from_gap_reads_non_caw_gap_files_in_sorted_order() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reference = dir.path().join("policies").join("reference");
        std::fs::create_dir_all(&reference).expect("mkdir");
        std::fs::write(
            reference.join("zeta-custom.gap"),
            "metadata:\n  agent_permission:\n    - agent_id: non-caw-agent\n      action: propose\n",
        )
        .expect("write");
        let hub = AgentControlHub::load_from_gap(dir.path()).expect("load");
        assert!(hub.agent_may("non-caw-agent", "propose"));
    }

    #[test]
    fn aep_perf_001_permission_index_and_mutation_fallback() {
        let mut hub = AgentControlHub::default();
        assert!(!hub.agent_may("ag-1", "read"));
        hub.permissions.push(HubAgentPermission {
            agent_id: "ag-1".into(),
            action: "read".into(),
        });
        assert!(hub.agent_may("ag-1", "read"));
        assert!(!hub.agent_may("ag-1", "write"));
        assert!(!hub.agent_may("ag-2", "read"));
    }
}
