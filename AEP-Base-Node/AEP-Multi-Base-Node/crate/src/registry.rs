use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static REG_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

use crate::error::{RegistryError, Result};
use crate::sync::merkle_root_hex;
use crate::types::{NodeRecord, NodeRole, NodesRegistryV2};

pub fn parse_registry_json(raw: &str) -> Result<NodesRegistryV2> {
    let registry: NodesRegistryV2 = serde_json::from_str(raw)?;
    validate_registry(&registry)?;
    Ok(registry)
}

pub fn load_registry(path: &Path) -> Result<NodesRegistryV2> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(RegistryError::Invalid(String::from(
            "registry path is not a regular file",
        )));
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw)?;
    parse_registry_json(&raw)
}

pub fn save_registry(path: &Path, registry: &NodesRegistryV2) -> Result<()> {
    validate_registry(registry)?;
    let pretty = serde_json::to_string_pretty(registry)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(RegistryError::Invalid(String::from(
                "refusing to overwrite symlink registry path",
            )));
        }
    }
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("nodes");
    let lock_path = path.with_file_name(format!(".{name}.lock"));
    let mut lock_opts = OpenOptions::new();
    lock_opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        lock_opts
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .mode(0o600);
    }
    let lock_fd: File = lock_opts.open(&lock_path)?;
    lock_fd.lock()?;
    let seq = REG_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!(".{name}.tmp.{}.{seq}", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(pretty.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    drop(lock_fd);
    Ok(())
}

pub fn list_nodes(registry: &NodesRegistryV2) -> Vec<&NodeRecord> {
    registry.nodes.iter().collect()
}

pub fn get_node<'a>(registry: &'a NodesRegistryV2, node_id: &str) -> Result<&'a NodeRecord> {
    registry
        .nodes
        .iter()
        .find(|n| n.node_id == node_id)
        .ok_or_else(|| RegistryError::NotFound(node_id.to_string()))
}

pub fn register_node(registry: &mut NodesRegistryV2, record: NodeRecord) -> Result<()> {
    validate_node(&record)?;
    if registry.nodes.iter().any(|n| n.node_id == record.node_id) {
        return Err(RegistryError::AlreadyExists(record.node_id));
    }
    if record.role == NodeRole::Primary {
        let primaries = registry
            .nodes
            .iter()
            .filter(|n| n.role == NodeRole::Primary)
            .count();
        if primaries > 0 {
            return Err(RegistryError::Invalid(
                "only one primary node allowed per registry".into(),
            ));
        }
    }
    registry.nodes.push(record);
    Ok(())
}

pub fn update_gap_checkpoint(
    registry: &mut NodesRegistryV2,
    node_id: &str,
    bundle_entries: &[String],
) -> Result<String> {
    let root = merkle_root_hex(bundle_entries);
    let node = registry
        .nodes
        .iter_mut()
        .find(|n| n.node_id == node_id)
        .ok_or_else(|| RegistryError::NotFound(node_id.to_string()))?;
    node.gap_bundle_checkpoint = root.clone();
    Ok(root)
}

pub fn validate_registry(registry: &NodesRegistryV2) -> Result<()> {
    if registry.schema_version != "2" {
        return Err(RegistryError::Invalid(format!(
            "unsupported schema_version: {}",
            registry.schema_version
        )));
    }
    let mut seen = std::collections::HashSet::new();
    let mut primary_count = 0usize;
    for node in &registry.nodes {
        validate_node(node)?;
        if !seen.insert(node.node_id.clone()) {
            return Err(RegistryError::Invalid(format!(
                "duplicate node_id: {}",
                node.node_id
            )));
        }
        if node.role == NodeRole::Primary {
            primary_count += 1;
        }
    }
    if primary_count > 1 {
        return Err(RegistryError::Invalid("multiple primary nodes".into()));
    }
    Ok(())
}

pub fn validate_node(node: &NodeRecord) -> Result<()> {
    if node.node_id.trim().is_empty() {
        return Err(RegistryError::Invalid("node_id required".into()));
    }
    if node.base_node_url.trim().is_empty() {
        return Err(RegistryError::Invalid(format!(
            "base_node_url required for {}",
            node.node_id
        )));
    }
    if node.lattice_channel.trim().is_empty() {
        return Err(RegistryError::Invalid(format!(
            "lattice_channel required for {}",
            node.node_id
        )));
    }
    if node.isolation_class.trim().is_empty() {
        return Err(RegistryError::Invalid(format!(
            "isolation_class required for {}",
            node.node_id
        )));
    }
    Ok(())
}

pub fn node_record_from_map(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Result<NodeRecord> {
    let node_id = map
        .get("node_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| RegistryError::Invalid("node_id required".into()))?
        .to_string();
    let role_str = map
        .get("role")
        .and_then(|v| v.as_str())
        .ok_or_else(|| RegistryError::Invalid("role required".into()))?;
    let role = NodeRole::parse(role_str)
        .ok_or_else(|| RegistryError::Invalid(format!("invalid role: {role_str}")))?;
    Ok(NodeRecord {
        node_id,
        role,
        base_node_url: map
            .get("base_node_url")
            .and_then(|v| v.as_str())
            .unwrap_or("http://127.0.0.1:7800")
            .to_string(),
        lattice_channel: map
            .get("lattice_channel")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| {
                let id = map
                    .get("node_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                format!("aep.node.{id}")
            }),
        isolation_class: map
            .get("isolation_class")
            .and_then(|v| v.as_str())
            .unwrap_or("internal")
            .to_string(),
        gap_bundle_checkpoint: map
            .get("gap_bundle_checkpoint")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        health_sla_ms: match map.get("health_sla_ms") {
            None => 5000,
            Some(v) => {
                let raw = v.as_u64().ok_or_else(|| {
                    RegistryError::Invalid(String::from(
                        "health_sla_ms must be an unsigned integer",
                    ))
                })?;
                u32::try_from(raw).map_err(|_| {
                    RegistryError::Invalid(format!("health_sla_ms out of u32 range: {raw}"))
                })?
            }
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn register_and_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nodes.json");
        let mut registry = NodesRegistryV2::empty();
        register_node(
            &mut registry,
            NodeRecord {
                node_id: "primary".into(),
                role: NodeRole::Primary,
                base_node_url: "http://127.0.0.1:7800".into(),
                lattice_channel: "aep.node.primary".into(),
                isolation_class: "operator".into(),
                gap_bundle_checkpoint: String::new(),
                health_sla_ms: 5000,
            },
        )
        .unwrap();
        save_registry(&path, &registry).unwrap();
        let loaded = load_registry(&path).unwrap();
        assert_eq!(loaded.nodes.len(), 1);
        assert_eq!(loaded.nodes[0].node_id, "primary");
    }

    #[test]
    fn rejects_duplicate_primary() {
        let mut registry = NodesRegistryV2::empty();
        let primary = NodeRecord {
            node_id: "primary".into(),
            role: NodeRole::Primary,
            base_node_url: "http://127.0.0.1:7800".into(),
            lattice_channel: "aep.node.primary".into(),
            isolation_class: "operator".into(),
            gap_bundle_checkpoint: String::new(),
            health_sla_ms: 5000,
        };
        register_node(&mut registry, primary.clone()).unwrap();
        let err = register_node(
            &mut registry,
            NodeRecord {
                node_id: "primary-2".into(),
                ..primary
            },
        )
        .unwrap_err();
        assert!(matches!(err, RegistryError::Invalid(_)));
    }

    #[test]
    fn validate_registry_rejects_multiple_primaries() {
        // TASK-A28-H08: data-plane split-brain detection
        let mut registry = NodesRegistryV2::empty();
        let mk = |id: &str| NodeRecord {
            node_id: id.into(),
            role: NodeRole::Primary,
            base_node_url: format!("http://127.0.0.1:7800/{id}"),
            lattice_channel: format!("aep.node.{id}"),
            isolation_class: "operator".into(),
            gap_bundle_checkpoint: String::new(),
            health_sla_ms: 5000,
        };
        registry.nodes.push(mk("p1"));
        registry.nodes.push(mk("p2"));
        let err = validate_registry(&registry).unwrap_err();
        assert!(
            matches!(err, RegistryError::Invalid(ref m) if m.contains("multiple primary")),
            "{err:?}"
        );
    }

    #[test]
    fn validate_registry_rejects_duplicate_node_id() {
        let mut registry = NodesRegistryV2::empty();
        let node = NodeRecord {
            node_id: "dup".into(),
            role: NodeRole::Replica,
            base_node_url: "http://127.0.0.1:7801".into(),
            lattice_channel: "aep.node.dup".into(),
            isolation_class: "operator".into(),
            gap_bundle_checkpoint: String::new(),
            health_sla_ms: 5000,
        };
        registry.nodes.push(node.clone());
        registry.nodes.push(node);
        let err = validate_registry(&registry).unwrap_err();
        assert!(
            matches!(err, RegistryError::Invalid(ref m) if m.contains("duplicate node_id")),
            "{err:?}"
        );
    }

    #[test]
    fn aep_sec_060_sla_overflow_and_merkle_domain_separation_and_symlink() {
        let mut map = serde_json::Map::new();
        map.insert("node_id".into(), serde_json::json!("n1"));
        map.insert("role".into(), serde_json::json!("secondary"));
        map.insert(
            "health_sla_ms".into(),
            serde_json::json!(u64::from(u32::MAX) + 1),
        );
        assert!(node_record_from_map(&map).is_err());

        // Second-preimage domain separation: leaf prefix 0x00 vs internal prefix 0x01.
        use sha2::{Digest, Sha256};
        let mut ha = Sha256::new();
        ha.update([0x00]);
        ha.update(b"a");
        let la: [u8; 32] = ha.finalize().into();
        let mut hb = Sha256::new();
        hb.update([0x00]);
        hb.update(b"b");
        let lb: [u8; 32] = hb.finalize().into();
        let mut raw_internal = Sha256::new();
        raw_internal.update(la);
        raw_internal.update(lb);
        let unprefixed = hex::encode(raw_internal.finalize());
        let root_ab = merkle_root_hex(&["a".into(), "b".into()]);
        assert_ne!(root_ab, unprefixed);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let dir = tempdir().unwrap();
            let victim = dir.path().join("victim.json");
            let reg = NodesRegistryV2::empty();
            save_registry(&victim, &reg).unwrap();
            let link = dir.path().join("link.json");
            symlink(&victim, &link).unwrap();
            assert!(load_registry(&link).is_err());
            assert!(save_registry(&link, &reg).is_err());
        }
    }
}
