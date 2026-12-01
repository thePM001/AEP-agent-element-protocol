use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskManifestV1 {
    pub manifest_version: String,
    pub id: String,
    pub agent_id: String,
    #[serde(default)]
    pub session_id: Option<String>,
    pub intent: serde_json::Value,
    #[serde(default)]
    pub agentmesh: Option<serde_json::Value>,
    #[serde(default)]
    pub egress: Option<serde_json::Value>,
    #[serde(default)]
    pub mcp: Option<serde_json::Value>,
    #[serde(default)]
    pub provisional: bool,
    #[serde(default)]
    pub synthesized_by: String,
    #[serde(default)]
    pub promotion_required: Vec<String>,
    #[serde(default)]
    pub created_at_unix: u64,
    #[serde(default)]
    pub manifest_digest: String,
    #[serde(default)]
    pub signature: Option<String>,
    /// JSON pointers into the action payload whose values must carry a UCM receipt.
    /// Empty means the manifest declares no computed field; it is then left out of the
    /// serialized form, so the digest of every existing manifest remains the same.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub computed_fields: Vec<String>,
}

pub struct ManifestStore {
    dir: PathBuf,
}

impl ManifestStore {
    pub fn new(dir: PathBuf) -> std::io::Result<Self> {
        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    fn legacy_path_for(&self, agent_id: &str) -> PathBuf {
        let safe: String = agent_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.dir.join(format!("{safe}.json"))
    }

    pub fn path_for(&self, agent_id: &str) -> PathBuf {
        let safe: String = agent_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let digest = hex::encode(Sha256::digest(agent_id.as_bytes()));
        self.dir.join(format!("{safe}-{}.json", &digest[..16]))
    }

    pub fn save(&self, manifest: &TaskManifestV1) -> std::io::Result<()> {
        let path = self.path_for(&manifest.agent_id);
        let mut persist = manifest.clone();
        persist.manifest_digest = crate::manifest::compute_manifest_digest(&persist);
        let text = serde_json::to_string_pretty(&persist)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let tmp = self.dir.join(format!(
            ".manifest-tmp-{}-{}.json",
            std::process::id(),
            hex::encode(Sha256::digest(manifest.agent_id.as_bytes()))
        ));
        fs::write(&tmp, format!("{text}\n"))?;
        fs::rename(&tmp, &path)?;
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let _ = fs::write(self.dir.join(".reload-stamp"), format!("{now_ns}\n"));
        Ok(())
    }

    pub fn load(&self, agent_id: &str) -> Option<TaskManifestV1> {
        let path = self.path_for(agent_id);
        if let Ok(text) = fs::read_to_string(&path) {
            if let Ok(m) = serde_json::from_str::<TaskManifestV1>(&text) {
                if m.agent_id == agent_id {
                    return Some(m);
                }
            }
        }
        let legacy = self.legacy_path_for(agent_id);
        let text = fs::read_to_string(&legacy).ok()?;
        let m: TaskManifestV1 = serde_json::from_str(&text).ok()?;
        if m.agent_id == agent_id {
            Some(m)
        } else {
            None
        }
    }

    pub fn remove(&self, agent_id: &str) -> std::io::Result<()> {
        let path = self.path_for(agent_id);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let _ = fs::write(self.dir.join(".reload-stamp"), format!("{now_ns}\n"));
        Ok(())
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(agent_id: &str, id: &str) -> TaskManifestV1 {
        TaskManifestV1 {
            manifest_version: "1".into(),
            id: id.into(),
            agent_id: agent_id.into(),
            session_id: Some("sess-1".into()),
            intent: serde_json::json!({}),
            agentmesh: None,
            egress: None,
            mcp: None,
            provisional: false,
            synthesized_by: "provided".into(),
            promotion_required: vec![],
            created_at_unix: 0,
            manifest_digest: String::new(),
            signature: None,
            computed_fields: vec![],
        }
    }

    #[test]
    fn distinct_agent_ids_with_same_sanitized_stem_do_not_collide() {
        let dir = tempfile::tempdir().unwrap();
        let store = ManifestStore::new(dir.path().to_path_buf()).unwrap();
        store.save(&mk("agent/a", "m-slash")).unwrap();
        store.save(&mk("agent_a", "m-under")).unwrap();
        assert_ne!(store.path_for("agent/a"), store.path_for("agent_a"));
        assert_eq!(store.load("agent/a").unwrap().id, "m-slash");
        assert_eq!(store.load("agent_a").unwrap().id, "m-under");
        assert!(dir.path().join(".reload-stamp").is_file());
    }
}
