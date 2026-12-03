//! POTOMITAN peer registry (Yggdrasil-inspired node list).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use thiserror::Error;

pub const MESH_PEERS_FILE: &str = "mesh-peers.json";

#[derive(Debug, Error)]
pub enum PeerError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("peer {node_id} endpoint {endpoint} refused: {reason}")]
    Endpoint {
        node_id: String,
        endpoint: String,
        reason: String,
    },
}

/// Refuse a peer whose endpoint the packet plane cannot reach. A `tls://` address is
/// refused because the mesh has no TLS transport.
fn check_endpoint(peer: &MeshPeer) -> Result<(), PeerError> {
    crate::transport::datagram_target(&peer.endpoint)
        .map(|_| ())
        .map_err(|e| PeerError::Endpoint {
            node_id: peer.node_id.clone(),
            endpoint: peer.endpoint.clone(),
            reason: e.to_string(),
        })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MeshPeer {
    pub node_id: String,
    pub endpoint: String,
    #[serde(default)]
    pub public_key_hex: Option<String>,
    #[serde(default = "default_active")]
    pub active: bool,
}

fn default_active() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MeshPeerFile {
    pub version: String,
    pub peers: Vec<MeshPeer>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

impl Default for MeshPeerFile {
    fn default() -> Self {
        Self {
            version: "2.9.0".into(),
            peers: Vec::new(),
            updated_at: None,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct PeerRegistry {
    peers: BTreeMap<String, MeshPeer>,
}

impl PeerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registry of `peers`. One refused endpoint refuses the whole list.
    pub fn from_peers(peers: Vec<MeshPeer>) -> Result<Self, PeerError> {
        let mut reg = Self::new();
        for peer in peers {
            reg.upsert(peer)?;
        }
        Ok(reg)
    }

    pub fn load(path: &Path) -> Result<Self, PeerError> {
        if !path.exists() {
            return Ok(Self::new());
        }
        let raw = fs::read_to_string(path)?;
        let file: MeshPeerFile = serde_json::from_str(&raw)?;
        Self::from_peers(file.peers)
    }

    pub fn save(&self, path: &Path) -> Result<MeshPeerFile, PeerError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = MeshPeerFile {
            version: "2.9.0".into(),
            peers: self.peers.values().cloned().collect(),
            updated_at: Some(chrono_lite_now()),
        };
        fs::write(path, format!("{}\n", serde_json::to_string_pretty(&file)?))?;
        restrict_mesh_peers_permissions(path);
        Ok(file)
    }

    /// Add or replace a peer. A peer whose endpoint the plane cannot reach is refused.
    pub fn upsert(&mut self, peer: MeshPeer) -> Result<(), PeerError> {
        check_endpoint(&peer)?;
        self.peers.insert(peer.node_id.clone(), peer);
        Ok(())
    }

    pub fn remove(&mut self, node_id: &str) -> bool {
        self.peers.remove(node_id).is_some()
    }

    pub fn active_count(&self) -> u32 {
        self.peers.values().filter(|p| p.active).count() as u32
    }

    pub fn list(&self) -> Vec<MeshPeer> {
        self.peers.values().cloned().collect()
    }
}

fn restrict_mesh_peers_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            let _ = fs::set_permissions(path, perms);
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn chrono_lite_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_restricts_mesh_peers_file_permissions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(MESH_PEERS_FILE);
        let mut reg = PeerRegistry::new();
        reg.upsert(MeshPeer {
            node_id: "node-a".into(),
            endpoint: "udp://10.0.0.1:12345".into(),
            public_key_hex: None,
            active: true,
        })
        .expect("upsert");
        reg.save(&path).expect("save");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn registry_counts_active_peers() {
        let mut reg = PeerRegistry::new();
        reg.upsert(MeshPeer {
            node_id: "node-a".into(),
            endpoint: "udp://10.0.0.1:12345".into(),
            public_key_hex: None,
            active: true,
        })
        .expect("upsert");
        reg.upsert(MeshPeer {
            node_id: "node-b".into(),
            endpoint: "udp://10.0.0.2:12345".into(),
            public_key_hex: None,
            active: false,
        })
        .expect("upsert");
        assert_eq!(reg.active_count(), 1);
    }

    #[test]
    fn duplicate_upsert_replaces_endpoint() {
        let mut reg = PeerRegistry::new();
        reg.upsert(MeshPeer {
            node_id: "node-a".into(),
            endpoint: "mem://old".into(),
            public_key_hex: None,
            active: true,
        })
        .expect("upsert");
        reg.upsert(MeshPeer {
            node_id: "node-a".into(),
            endpoint: "mem://new".into(),
            public_key_hex: None,
            active: true,
        })
        .expect("upsert");
        let list = reg.list();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].endpoint, "mem://new");
    }

    #[test]
    fn load_missing_file_is_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("no-such-peers.json");
        let reg = PeerRegistry::load(&path).expect("load");
        assert_eq!(reg.active_count(), 0);
    }

    #[test]
    fn load_invalid_json_is_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(MESH_PEERS_FILE);
        fs::write(&path, "not-json").expect("write");
        assert!(PeerRegistry::load(&path).is_err());
    }

    #[test]
    fn tls_peer_address_is_refused() {
        let mut reg = PeerRegistry::new();
        let err = reg
            .upsert(MeshPeer {
                node_id: "node-tls".into(),
                endpoint: "tls://10.0.0.9:12345".into(),
                public_key_hex: None,
                active: true,
            })
            .expect_err("tls must be refused");
        assert!(err.to_string().contains("no TLS transport"), "{err}");
        assert_eq!(reg.active_count(), 0);
    }

    #[test]
    fn peer_file_with_tls_peer_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(MESH_PEERS_FILE);
        fs::write(
            &path,
            r#"{"version":"2.9.0","peers":[{"node_id":"a","endpoint":"udp://10.0.0.1:1"},{"node_id":"b","endpoint":"tls://10.0.0.2:1"}]}"#,
        )
        .expect("write");
        let err = PeerRegistry::load(&path).expect_err("tls peer in file");
        assert!(err.to_string().contains("peer b"), "{err}");
    }
}
