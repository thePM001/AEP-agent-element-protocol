//! Per-agent UCB keys. Operator key is UCB_API_KEY.

use aep_ucb_perimeter_v1::{
    AgentKey, AuthError, AuthIdentity, AuthRegistry, ManifestSigners, Scope,
};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct AuthMaterial {
    pub key_hash: String,
    pub source: &'static str,
    pub key_preview: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    modified: Option<SystemTime>,
    len: u64,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    Some(FileStamp {
        modified: meta.modified().ok(),
        len: meta.len(),
    })
}

struct ReloadableAuth {
    data_dir: PathBuf,
    operator_hash: String,
    keys_stamp: Option<FileStamp>,
    registry: AuthRegistry,
}

impl ReloadableAuth {
    fn maybe_reload(&mut self) {
        let current = file_stamp(&self.data_dir.join(AGENT_KEYS_FILE));
        if current != self.keys_stamp {
            self.reload_now(current);
        }
    }

    fn reload_now(&mut self, stamp: Option<FileStamp>) {
        let mut registry = AuthRegistry::from_operator_hash(&self.operator_hash);
        for key in load_agent_keys(&self.data_dir) {
            registry.insert(key);
        }
        self.registry = registry;
        self.keys_stamp = stamp;
    }
}

#[derive(Clone)]
pub struct AuthGuard {
    inner: Arc<RwLock<ReloadableAuth>>,
}

impl AuthGuard {
    pub fn from_env_and_data_dir(data_dir: &Path, env_key: Option<&str>) -> Self {
        bootstrap_auth(data_dir, env_key).0
    }

    /// Force an immediate atomic reload of `ucb-agent-keys.json` (e.g. on SIGHUP).
    pub fn reload(&self) {
        let mut guard = match self.inner.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let stamp = file_stamp(&guard.data_dir.join(AGENT_KEYS_FILE));
        guard.reload_now(stamp);
    }

    pub fn verify(&self, token: &str) -> bool {
        self.authorize(token, Scope::Ingest).is_ok()
            || self.authorize(token, Scope::Rollback).is_ok()
            || self.authorize(token, Scope::Delegate).is_ok()
            || self.authorize(token, Scope::Egress).is_ok()
    }

    pub fn authorize(&self, token: &str, scope: Scope) -> Result<AuthIdentity, AuthError> {
        let needs_reload = {
            let guard = match self.inner.read() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let current = file_stamp(&guard.data_dir.join(AGENT_KEYS_FILE));
            if current == guard.keys_stamp {
                return guard.registry.authorize(token, scope, false);
            }
            true
        };
        if needs_reload {
            let mut guard = match self.inner.write() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.maybe_reload();
            return guard.registry.authorize(token, scope, false);
        }
        Err(AuthError::Refused)
    }
}

pub fn extract_bearer_or_header(
    authorization: Option<&str>,
    x_ucb_api_key: Option<&str>,
) -> Option<String> {
    if let Some(h) = x_ucb_api_key {
        let t = h.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    let header = authorization.unwrap_or("").trim();
    if let Some(rest) = header.strip_prefix("Bearer ") {
        let t = rest.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    None
}

fn parse_scope(raw: &str) -> Option<Scope> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ingest" => Some(Scope::Ingest),
        "delegate" => Some(Scope::Delegate),
        "egress" => Some(Scope::Egress),
        "rollback" => Some(Scope::Rollback),
        "read_diff" | "readdiff" => Some(Scope::ReadDiff),
        "read_manifest" | "readmanifest" => Some(Scope::ReadManifest),
        _ => None,
    }
}

/// The agent records of `ucb-agent-keys.json` in the data folder.
fn read_agent_records(data_dir: &Path) -> Vec<serde_json::Value> {
    let path = data_dir.join(AGENT_KEYS_FILE);
    let Ok(text) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Vec::new();
    };
    parsed
        .get("agents")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
}

/// The file of the per-agent keys and manifest signer keys.
pub const AGENT_KEYS_FILE: &str = "ucb-agent-keys.json";

/// The manifest signer keys of the agents. Each agent record may name
/// `manifest_signer_public_hex`, the hex ML-DSA-65 public key whose signature makes a
/// task manifest of that agent count. A record with a key that is not hex is skipped.
pub fn load_manifest_signers(data_dir: &Path) -> ManifestSigners {
    let mut signers = ManifestSigners::new();
    for item in read_agent_records(data_dir) {
        let agent_id = item.get("agent_id").and_then(|v| v.as_str()).unwrap_or("");
        let key_hex = item
            .get("manifest_signer_public_hex")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if agent_id.is_empty() || key_hex.is_empty() {
            continue;
        }
        if let Ok(key) = hex::decode(key_hex) {
            signers.insert(agent_id, key);
        }
    }
    signers
}

/// A request named an agent other than the agent of its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentMismatch;

/// The agent a request acts for. The operator key acts for the agent the request
/// names. An agent key acts only for its own agent: a request that names another
/// agent is refused and a request that names none acts for the agent of the key.
pub fn bind_agent(
    identity: &AuthIdentity,
    requested: Option<&str>,
) -> Result<Option<String>, AgentMismatch> {
    let requested = requested.map(str::trim).filter(|s| !s.is_empty());
    match identity {
        AuthIdentity::Operator => Ok(requested.map(str::to_string)),
        AuthIdentity::Agent { agent_id, .. } => match requested {
            None => Ok(Some(agent_id.clone())),
            Some(r) if r == agent_id => Ok(Some(agent_id.clone())),
            Some(_) => Err(AgentMismatch),
        },
    }
}

fn load_agent_keys(data_dir: &Path) -> Vec<AgentKey> {
    let mut out = Vec::new();
    for item in read_agent_records(data_dir) {
        let agent_id = item
            .get("agent_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let key_id = item
            .get("key_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let key_hash = item
            .get("key_hash")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if agent_id.is_empty() || key_id.is_empty() || key_hash.is_empty() {
            continue;
        }
        let scopes = item
            .get("scopes")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().and_then(parse_scope))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let expires_at_unix = item.get("expires_at_unix").and_then(|v| v.as_u64());
        let revoked = item
            .get("revoked")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        out.push(AgentKey {
            agent_id,
            key_id,
            key_hash,
            scopes,
            expires_at_unix,
            revoked,
        });
    }
    out
}

#[cfg(unix)]
fn auth_euid() -> u32 {
    #[allow(unsafe_code)]
    // SAFETY: libc::geteuid returns the process effective UID without side effects.
    unsafe {
        libc::geteuid()
    }
}

fn read_operator_key_file(path: &Path) -> std::io::Result<String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "operator key file is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if (meta.permissions().mode() & 0o077) != 0 || meta.uid() != auth_euid() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "operator key file must be mode 0600 owned by current user",
            ));
        }
    }
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    Ok(text)
}

fn write_operator_key_atomic(path: &Path, body: &str) -> std::io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing to overwrite symlink operator key file",
            ));
        }
    }
    let tmp = path.with_file_name(format!(
        ".ucb-api-key.{}.{}.tmp",
        std::process::id(),
        hex::encode(rand_bytes(8))
    ));
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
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
        f.write_all(body.as_bytes())?;
        f.sync_all()
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

fn lock_operator_key(data_dir: &Path) -> std::io::Result<File> {
    let lock_path = data_dir.join(".ucb-api-key.json.lock");
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .mode(0o600);
    }
    let f = opts.open(&lock_path)?;
    f.lock()?;
    Ok(f)
}

fn load_or_create_operator(data_dir: &Path, env_key: Option<&str>) -> (String, AuthMaterial) {
    if let Some(key) = env_key.map(str::trim).filter(|k| !k.is_empty()) {
        let hash = hash_key(key);
        return (
            key.to_string(),
            AuthMaterial {
                key_hash: hash,
                source: "env",
                key_preview: None,
            },
        );
    }
    let path = data_dir.join("ucb-api-key.json");
    let try_parse = |text: &str| -> Option<AuthMaterial> {
        let parsed = serde_json::from_str::<serde_json::Value>(text).ok()?;
        let hash = parsed.get("key_hash").and_then(|v| v.as_str())?;
        Some(AuthMaterial {
            key_hash: hash.to_string(),
            source: "file",
            key_preview: parsed
                .get("key_preview")
                .and_then(|v| v.as_str())
                .map(str::to_string),
        })
    };
    match read_operator_key_file(&path) {
        Ok(text) => {
            if let Some(mat) = try_parse(&text) {
                return (String::new(), mat);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            tracing::error!(path = %path.display(), error = %e, "refusing insecure or symlink ucb-api-key.json");
            let unmatchable = hex::encode(rand_bytes(32));
            return (
                String::new(),
                AuthMaterial {
                    key_hash: unmatchable,
                    source: "refused",
                    key_preview: None,
                },
            );
        }
    }
    let _ = fs::create_dir_all(data_dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700));
    }
    let _guard = lock_operator_key(data_dir).ok();
    if let Ok(text) = read_operator_key_file(&path) {
        if let Some(mat) = try_parse(&text) {
            return (String::new(), mat);
        }
    }
    let raw_rand = Zeroizing::new(rand_bytes(24));
    let key = Zeroizing::new(format!("ucb_{}", hex::encode(&*raw_rand)));
    let preview = format!(
        "{}…{}",
        &key[..8.min(key.len())],
        &key[key.len().saturating_sub(4)..]
    );
    let material = serde_json::json!({
        "version": "2.9.0",
        "created_at": chrono_now_rfc3339(),
        "key_hash": hash_key(&key),
        "key_preview": preview,
    });
    let body = format!(
        "{}\n",
        serde_json::to_string_pretty(&material).unwrap_or_default()
    );
    if let Err(e) = write_operator_key_atomic(&path, &body) {
        tracing::error!(path = %path.display(), error = %e, "failed to persist ucb-api-key.json");
    }
    (
        key.to_string(),
        AuthMaterial {
            key_hash: hash_key_from_preview(&material),
            source: "generated",
            key_preview: Some(preview),
        },
    )
}

fn hash_key_from_preview(material: &serde_json::Value) -> String {
    material
        .get("key_hash")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

pub fn bootstrap_auth(data_dir: &Path, env_key: Option<&str>) -> (AuthGuard, AuthMaterial) {
    let (operator_secret, material) = load_or_create_operator(data_dir, env_key);
    let operator_hash = if operator_secret.is_empty() {
        material.key_hash.clone()
    } else {
        AuthRegistry::hash_key(&operator_secret)
    };
    let mut registry = AuthRegistry::from_operator_hash(&operator_hash);
    for key in load_agent_keys(data_dir) {
        registry.insert(key);
    }
    let keys_stamp = file_stamp(&data_dir.join(AGENT_KEYS_FILE));
    let guard = AuthGuard {
        inner: Arc::new(RwLock::new(ReloadableAuth {
            data_dir: data_dir.to_path_buf(),
            operator_hash,
            keys_stamp,
            registry,
        })),
    };
    (guard, material)
}

fn hash_key(key: &str) -> String {
    let mut h = Sha256::new();
    h.update(key.as_bytes());
    hex::encode(h.finalize())
}

fn rand_bytes(n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

fn chrono_now_rfc3339() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    const SECS_PER_DAY: u64 = 86400;
    let days = secs / SECS_PER_DAY;
    let day_secs = secs % SECS_PER_DAY;
    let hour = day_secs / 3600;
    let min = (day_secs % 3600) / 60;
    let sec = day_secs % 60;
    let (y, m, d) = civil_from_days(days as i64);
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn env_key_takes_precedence() {
        let dir = tempdir().unwrap();
        let (guard, mat) = bootstrap_auth(dir.path(), Some("test_key_123"));
        assert_eq!(mat.source, "env");
        assert!(guard.verify("test_key_123"));
        assert!(!guard.verify("wrong"));
    }

    #[test]
    fn agent_key_cannot_rollback() {
        let dir = tempdir().unwrap();
        let agent_secret = "agent-secret";
        let rec = serde_json::json!({
            "agents": [{
                "agent_id": "lg-1",
                "key_id": "k1",
                "key_hash": AuthRegistry::hash_key(agent_secret),
                "scopes": ["ingest"]
            }]
        });
        std::fs::write(dir.path().join("ucb-agent-keys.json"), rec.to_string()).unwrap();
        let (guard, _) = bootstrap_auth(dir.path(), Some("operator-secret"));
        assert!(guard.authorize(agent_secret, Scope::Ingest).is_ok());
        assert!(guard.authorize(agent_secret, Scope::Rollback).is_err());
        assert!(guard.authorize("operator-secret", Scope::Rollback).is_ok());
    }

    /// UCB 01: an agent key acts for its own agent only. The operator acts for any.
    #[test]
    fn agent_key_binds_to_its_agent() {
        let agent = AuthIdentity::Agent {
            agent_id: String::from("agent-a"),
            key_id: String::from("k1"),
        };
        assert_eq!(
            bind_agent(&agent, Some("agent-a")),
            Ok(Some(String::from("agent-a")))
        );
        assert_eq!(bind_agent(&agent, None), Ok(Some(String::from("agent-a"))));
        assert_eq!(
            bind_agent(&agent, Some(" ")),
            Ok(Some(String::from("agent-a")))
        );
        assert_eq!(bind_agent(&agent, Some("agent-b")), Err(AgentMismatch));
        assert_eq!(
            bind_agent(&AuthIdentity::Operator, Some("agent-b")),
            Ok(Some(String::from("agent-b")))
        );
        assert_eq!(bind_agent(&AuthIdentity::Operator, None), Ok(None));
    }

    #[test]
    fn manifest_signers_load_from_the_agent_keys_file() {
        let dir = tempdir().unwrap();
        let rec = serde_json::json!({
            "agents": [
                {"agent_id": "a", "key_id": "k", "key_hash": "h", "manifest_signer_public_hex": "0a0b"},
                {"agent_id": "b", "key_id": "k", "key_hash": "h", "manifest_signer_public_hex": "zz"},
                {"agent_id": "c", "key_id": "k", "key_hash": "h"}
            ]
        });
        std::fs::write(dir.path().join(AGENT_KEYS_FILE), rec.to_string()).unwrap();
        let signers = load_manifest_signers(dir.path());
        assert_eq!(signers.get("a"), Some(&[0x0a, 0x0b][..]));
        assert_eq!(signers.get("b"), None);
        assert_eq!(signers.get("c"), None);
        assert_eq!(signers.len(), 1);
    }

    #[test]
    fn generated_key_has_no_plaintext_recovery() {
        let dir = tempdir().unwrap();
        let (_guard, mat) = bootstrap_auth(dir.path(), None);
        assert_eq!(mat.source, "generated");
        assert!(!dir.path().join("ucb-api-key.recovery.txt").is_file());
    }

    /// hot reload picks up key revocation and expiry without restarting aep-ucb.
    #[test]
    fn auth_guard_hot_reloads_revoked_and_expired_keys() {
        let dir = tempdir().unwrap();
        let secret = "agent-hot-secret";
        let initial = serde_json::json!({
            "agents": [{
                "agent_id": "agent-hot",
                "key_id": "k1",
                "key_hash": AuthRegistry::hash_key(secret),
                "scopes": ["ingest"]
            }]
        });
        let path = dir.path().join(AGENT_KEYS_FILE);
        std::fs::write(&path, initial.to_string()).unwrap();
        let (guard, _) = bootstrap_auth(dir.path(), Some("op"));
        assert!(guard.authorize(secret, Scope::Ingest).is_ok());

        // Revoke the key on disk and verify AuthGuard immediately refuses it.
        let revoked = serde_json::json!({
            "agents": [{
                "agent_id": "agent-hot",
                "key_id": "k1",
                "key_hash": AuthRegistry::hash_key(secret),
                "scopes": ["ingest"],
                "revoked": true
            }]
        });
        std::fs::write(&path, revoked.to_string()).unwrap();
        guard.reload();
        assert_eq!(
            guard.authorize(secret, Scope::Ingest),
            Err(AuthError::Revoked)
        );

        // Expired key is also refused.
        let expired = serde_json::json!({
            "agents": [{
                "agent_id": "agent-hot",
                "key_id": "k1",
                "key_hash": AuthRegistry::hash_key(secret),
                "scopes": ["ingest"],
                "expires_at_unix": 1
            }]
        });
        std::fs::write(&path, expired.to_string()).unwrap();
        guard.reload();
        assert_eq!(
            guard.authorize(secret, Scope::Ingest),
            Err(AuthError::Expired)
        );
    }

    #[cfg(unix)]
    #[test]
    fn aep_sec_060_symlink_operator_key_refused() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim-key.json");
        std::fs::write(&victim, r#"{"key_hash":"deadbeef"}"#).unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&victim, dir.path().join("ucb-api-key.json")).unwrap();
        let (_, material) = load_or_create_operator(dir.path(), None);
        assert_eq!(material.source, "refused");
        assert_ne!(material.key_hash, "deadbeef");
    }
}
