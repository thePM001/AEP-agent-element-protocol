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

    /// Stage a candidate manifest in an isolated `.staging/lease-<id>.json` file that
    /// [`ManifestStore::load`] never reads (Paper 005 Invariant S4, AEP29-UCB-005).
    /// Call [`StagedManifestLease::commit`] ONLY after Base Node Admit returns ALLOW;
    /// dropping the lease automatically removes the staged file.
    pub fn stage(&self, manifest: &TaskManifestV1) -> std::io::Result<StagedManifestLease> {
        let staging_dir = self.dir.join(".staging");
        fs::create_dir_all(&staging_dir)?;
        let mut persist = manifest.clone();
        persist.manifest_digest = crate::manifest::compute_manifest_digest(&persist);
        let text = serde_json::to_string_pretty(&persist)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let lease_id = random_lease_id();
        let staged_path = staging_dir.join(format!("lease-{lease_id}.json"));
        let tmp_path = staging_dir.join(format!(".lease-{lease_id}.tmp"));
        write_private_file(&tmp_path, format!("{text}\n").as_bytes())?;
        fs::rename(&tmp_path, &staged_path)?;
        Ok(StagedManifestLease {
            store_dir: self.dir.clone(),
            lease_id,
            staged_path,
            manifest: persist,
            committed: false,
        })
    }
}

/// Ephemeral isolated manifest staging lease (Paper 005 Invariant S4).
/// Automatically cleans up the staged file on drop unless [`commit`](Self::commit) runs.
pub struct StagedManifestLease {
    store_dir: PathBuf,
    lease_id: String,
    staged_path: PathBuf,
    manifest: TaskManifestV1,
    committed: bool,
}

impl StagedManifestLease {
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }

    pub fn staged_path(&self) -> &Path {
        &self.staged_path
    }

    /// Promote the staged manifest into the committed `ManifestStore` after Base Node
    /// Admit returns ALLOW and delete the ephemeral staging file.
    pub fn commit(mut self) -> std::io::Result<()> {
        let store = ManifestStore::new(self.store_dir.clone())?;
        store.save(&self.manifest)?;
        self.committed = true;
        let _ = fs::remove_file(&self.staged_path);
        Ok(())
    }
}

impl Drop for StagedManifestLease {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.staged_path);
        }
    }
}

fn random_lease_id() -> String {
    use rand::RngCore;
    let mut buf = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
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

    #[test]
    fn staged_manifest_lease_is_invisible_until_commit_and_cleans_up_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let store = ManifestStore::new(dir.path().to_path_buf()).unwrap();
        let lease = store.stage(&mk("agent-staged", "m-1")).unwrap();
        let staged_path = lease.staged_path().to_path_buf();
        assert!(staged_path.is_file());
        // Invisible to concurrent egress/delegate readers before Admit ALLOW.
        assert!(store.load("agent-staged").is_none());
        // Dropping without commit removes staging file and never pollutes store.
        drop(lease);
        assert!(!staged_path.exists());
        assert!(store.load("agent-staged").is_none());

        // Committing after Admit ALLOW promotes atomically and cleans up staging file.
        let lease2 = store.stage(&mk("agent-staged", "m-2")).unwrap();
        let staged_path2 = lease2.staged_path().to_path_buf();
        assert!(store.load("agent-staged").is_none());
        lease2.commit().unwrap();
        assert!(!staged_path2.exists());
        assert_eq!(store.load("agent-staged").unwrap().id, "m-2");
    }
}
