//! Key store: load, file permissions and the refusal of a silent regen.
//! Secrets are AES-256-GCM sealed at rest (v2 envelope). Legacy plaintext v1
//! is still readable and re-sealed on next write when a seal key is available.
//! Every secret file is mode 0600 inside a 0700 directory. Minting lives in
//! dock_keys_provision.rs.

#![allow(unsafe_code)]

use aep_lattice_crypto::{generate_kem_keypair, KemKeypair, SignKeypair};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::{Zeroize, Zeroizing};

static SECRET_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

use crate::BaseNodeError;

const DOCK_KEM_FILE: &str = "dock-kem.json";
const AGENT_SIGN_KEYS_FILE: &str = "agent-sign-keys.json";
const DOCK_SEAL_KEY_FILE: &str = "dock-seal.key";

#[derive(Debug, Serialize, Deserialize)]
struct KemKeyFile {
    public_hex: String,
    secret_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct SignKeyFile {
    public_hex: String,
    secret_hex: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct AgentSignKeysFile {
    keys: HashMap<String, SignKeyFile>,
}

/// v2 sealed envelope: AES-256-GCM over UTF-8 JSON of the inner key file.
#[derive(Debug, Serialize, Deserialize)]
struct SealedEnvelope {
    v: u32,
    alg: String,
    nonce_hex: String,
    ciphertext_hex: String,
}

pub fn dock_kem_path(data_dir: &Path) -> PathBuf {
    data_dir.join(DOCK_KEM_FILE)
}

pub fn agent_sign_keys_path(data_dir: &Path) -> PathBuf {
    data_dir.join(AGENT_SIGN_KEYS_FILE)
}

fn dock_seal_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(DOCK_SEAL_KEY_FILE)
}

fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing symlink secret directory {}", dir.display()),
            ));
        }
    }
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let d = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(dir)?;
        let mut perms = d.metadata()?.permissions();
        if (perms.mode() & 0o777) != 0o700 {
            perms.set_mode(0o700);
            d.set_permissions(perms)?;
        }
    }
    Ok(())
}

/// Acquire an exclusive advisory lock on a sibling `.lock` file without unlinking it.
pub(crate) fn acquire_key_lock(path: &Path) -> io::Result<File> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "secret path has no parent"))?;
    ensure_private_dir(parent)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
    let lock_path = parent.join(format!(".{name}.lock"));
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .mode(0o600);
    }
    let file = opts.open(&lock_path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("secret lock {} is not a regular file", lock_path.display()),
        ));
    }
    file.lock()?;
    Ok(file)
}

/// Open an existing secret file with `O_NOFOLLOW` and verify via `fstat` that it is a regular
/// file owned by the current effective UID with no group or world permission bits set.
pub(crate) fn read_private_bytes(path: &Path) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing symlink secret file {}", path.display()),
            );
        }
        e
    })?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing non-regular secret file {}", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if (meta.permissions().mode() & 0o077) != 0 || meta.uid() != current_euid() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "secret file {} must be mode 0600 owned by current user",
                    path.display()
                ),
            ));
        }
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.read_to_end(&mut buf)?;
    Ok(buf)
}

pub(crate) fn read_private_string(path: &Path) -> io::Result<Zeroizing<String>> {
    let mut raw = read_private_bytes(path)?;
    let owned = std::mem::take(&mut *raw);
    String::from_utf8(owned)
        .map(Zeroizing::new)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Validate an agent identifier before interpolating into a filesystem path.
pub fn validate_agent_id_path_component(agent_id: &str) -> std::io::Result<()> {
    let trimmed = agent_id.trim();
    if trimmed.is_empty()
        || trimmed != agent_id
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid agent_id path component",
        ));
    }
    Ok(())
}

/// Atomically create a secret file with mode 0600 from birth (no TOCTOU window), hold an
/// exclusive advisory lock and replace `path` via rename without following symlinks.
pub fn write_secret_file_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let _guard = acquire_key_lock(path)?;
    write_secret_file_atomic_unlocked(path, bytes)
}

pub(crate) fn write_secret_file_atomic_unlocked(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "secret path has no parent"))?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to overwrite symlink secret file {}",
                    path.display()
                ),
            ));
        }
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
    let mut rnd = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut rnd);
    let seq = SECRET_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".{name}.tmp.{}.{seq}.{}",
        std::process::id(),
        hex::encode(rnd)
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
    }
    let write_res = (|| -> io::Result<()> {
        let mut f = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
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
    if let Ok(dir_fd) = File::open(parent) {
        let _ = dir_fd.sync_all();
    }
    Ok(())
}

#[cfg(test)]
fn restrict_secret_file_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

#[cfg(unix)]
fn current_euid() -> u32 {
    // SAFETY: libc::geteuid is always available on Unix and has no failure mode.
    unsafe { libc::geteuid() }
}

fn write_secret_json(path: &Path, json: &str) -> io::Result<()> {
    let payload = Zeroizing::new(format!("{json}\n"));
    write_secret_file_atomic(path, payload.as_bytes())
}

/// Resolve AES-256 seal key: AEP_DOCK_SEAL_KEY (64 hex chars) or local dock-seal.key.
fn resolve_seal_key(data_dir: &Path) -> Result<Zeroizing<[u8; 32]>, BaseNodeError> {
    if let Ok(hex_key) = std::env::var("AEP_DOCK_SEAL_KEY") {
        let hex_key = Zeroizing::new(hex_key);
        let trimmed = hex_key.trim();
        if !trimmed.is_empty() {
            let bytes = Zeroizing::new(
                hex::decode(trimmed).map_err(|e| BaseNodeError::SealKeyDecode(e.to_string()))?,
            );
            if bytes.len() != 32 {
                return Err(BaseNodeError::SealKeyLength(bytes.len()));
            }
            let mut out = Zeroizing::new([0u8; 32]);
            out.copy_from_slice(&bytes);
            return Ok(out);
        }
    }
    let path = dock_seal_key_path(data_dir);
    match read_private_bytes(&path) {
        Ok(raw) => {
            if raw.len() != 32 {
                return Err(BaseNodeError::SealKeyFileLength {
                    got: raw.len(),
                    path: path.display().to_string(),
                });
            }
            let mut out = Zeroizing::new([0u8; 32]);
            out.copy_from_slice(&raw);
            return Ok(out);
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return Err(BaseNodeError::SealKeyPermissions {
                path: path.display().to_string(),
            });
        }
        Err(e) => return Err(BaseNodeError::from(e)),
    }
    // Generate local seal key once (0600) under exclusive lock.
    let mut key = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut *key);
    write_secret_file_atomic(&path, &*key)?;
    Ok(key)
}

fn seal_plaintext(data_dir: &Path, plaintext: &[u8]) -> Result<String, BaseNodeError> {
    let key = resolve_seal_key(data_dir)?;
    let cipher =
        Aes256Gcm::new_from_slice(&*key).map_err(|e| BaseNodeError::Crypto(e.to_string()))?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| BaseNodeError::SealEncrypt(e.to_string()))?;
    let env = SealedEnvelope {
        v: 2,
        alg: "aes-256-gcm".into(),
        nonce_hex: hex::encode(nonce_bytes),
        ciphertext_hex: hex::encode(ct),
    };
    Ok(serde_json::to_string_pretty(&env)?)
}

fn open_sealed_or_plaintext(
    data_dir: &Path,
    raw: &str,
) -> Result<Zeroizing<String>, BaseNodeError> {
    let trimmed = raw.trim();
    // v2 sealed envelope
    if let Ok(env) = serde_json::from_str::<SealedEnvelope>(trimmed) {
        if env.v != 2 || env.alg != "aes-256-gcm" {
            return Err(BaseNodeError::SealedEnvelopeUnsupported {
                v: env.v,
                alg: env.alg.clone(),
            });
        }
        let key = resolve_seal_key(data_dir)?;
        let cipher =
            Aes256Gcm::new_from_slice(&*key).map_err(|e| BaseNodeError::Crypto(e.to_string()))?;
        let nonce_bytes = hex::decode(&env.nonce_hex)?;
        if nonce_bytes.len() != 12 {
            return Err(BaseNodeError::SealedEnvelopeNonce);
        }
        let ct = hex::decode(&env.ciphertext_hex)?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let mut pt = Zeroizing::new(
            cipher
                .decrypt(nonce, ct.as_ref())
                .map_err(|_| BaseNodeError::SealedEnvelopeDecrypt)?,
        );
        let owned = std::mem::take(&mut *pt);
        return Ok(Zeroizing::new(String::from_utf8(owned)?));
    }
    // Legacy v1 plaintext JSON (still accepted; re-sealed on write)
    Ok(Zeroizing::new(trimmed.to_string()))
}

fn write_sealed_secret(
    data_dir: &Path,
    path: &Path,
    plaintext_json: &str,
) -> Result<(), BaseNodeError> {
    let sealed = seal_plaintext(data_dir, plaintext_json.as_bytes())?;
    write_secret_json(path, &sealed)?;
    Ok(())
}

/// Load dock KEM or create once if absent.
///
/// TASK-A28-H05: never silently regenerate a new identity over a corrupt or
/// world-readable existing key file (that would replace docking identity
/// without detection). Force rotation only with `AEP_DOCK_KEM_FORCE_REGEN=1`.
pub fn try_load_or_create_dock_kem(data_dir: &Path) -> Result<KemKeypair, BaseNodeError> {
    let path = dock_kem_path(data_dir);
    match read_private_string(&path) {
        Ok(raw) => {
            if let Ok(plain) = open_sealed_or_plaintext(data_dir, &raw) {
                if let Ok(mut file) = serde_json::from_str::<KemKeyFile>(&plain) {
                    let dec = (hex::decode(&file.public_hex), hex::decode(&file.secret_hex));
                    let legacy_json = if serde_json::from_str::<SealedEnvelope>(raw.trim()).is_err()
                    {
                        serde_json::to_string_pretty(&file).ok().map(Zeroizing::new)
                    } else {
                        None
                    };
                    file.secret_hex.zeroize();
                    if let (Ok(public), Ok(secret)) = dec {
                        if !public.is_empty() && !secret.is_empty() {
                            if let Some(j) = legacy_json {
                                let _ = write_sealed_secret(data_dir, &path, &j);
                            }
                            return Ok(KemKeypair { public, secret });
                        }
                    }
                }
            }
            let force = std::env::var("AEP_DOCK_KEM_FORCE_REGEN")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if !force {
                return Err(BaseNodeError::DockKemCorrupt {
                    path: path.display().to_string(),
                });
            }
            tracing::warn!(path = %path.display(), "AEP_DOCK_KEM_FORCE_REGEN set; rotating dock KEM");
        }
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            tracing::error!(
                path = %path.display(),
                "dock-kem.json world/group-readable, wrong owner or symlink; refusing load"
            );
            return Err(BaseNodeError::DockKemPermissions {
                path: path.display().to_string(),
            });
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(BaseNodeError::from(e));
        }
    }
    let kem = generate_kem_keypair();
    let mut file = KemKeyFile {
        public_hex: hex::encode(&kem.public),
        secret_hex: hex::encode(&kem.secret),
    };
    let json = Zeroizing::new(serde_json::to_string_pretty(&file)?);
    file.secret_hex.zeroize();
    write_sealed_secret(data_dir, &path, &json)?;
    Ok(kem)
}

pub fn load_or_create_dock_kem(data_dir: &Path) -> KemKeypair {
    try_load_or_create_dock_kem(data_dir).unwrap_or_else(|e| {
        panic!("dock KEM load failed (TASK-A28-H05 fail-closed): {e}");
    })
}

#[derive(Debug, Default)]
pub struct AgentSignKeyStore {
    data_dir: PathBuf,
    path: PathBuf,
    pub(crate) keys: HashMap<String, SignKeypair>,
    pub(crate) dirty: bool,
    /// HIGH: world-readable key file was discarded; refuse silent overwrite.
    pub(crate) permissions_poisoned: bool,
}

impl AgentSignKeyStore {
    /// TM-21: fail closed on decrypt/parse errors. Never silently empty a non-empty key file
    /// and later flush a re-minted map over real agent ML-DSA secrets.
    pub fn load(data_dir: &Path) -> Self {
        let path = agent_sign_keys_path(data_dir);
        let mut permissions_poisoned = false;
        let force = std::env::var("AEP_AGENT_SIGN_KEYS_FORCE_REGEN")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let keys = match read_private_string(&path) {
            Ok(raw) => match open_sealed_or_plaintext(data_dir, &raw) {
                Ok(plain) => match serde_json::from_str::<AgentSignKeysFile>(&plain) {
                    Ok(mut file) => {
                        let entry_count = file.keys.len();
                        let parsed: HashMap<String, SignKeypair> = file
                            .keys
                            .iter_mut()
                            .filter_map(|(agent_id, entry)| {
                                let public = hex::decode(&entry.public_hex).ok();
                                let secret = hex::decode(&entry.secret_hex).ok();
                                entry.secret_hex.zeroize();
                                Some((
                                    agent_id.clone(),
                                    SignKeypair {
                                        public: public?,
                                        secret: secret?,
                                    },
                                ))
                            })
                            .collect();
                        if entry_count > 0 && parsed.is_empty() {
                            tracing::error!(
                                path = %path.display(),
                                entry_count,
                                "agent-sign-keys entries failed hex decode; refusing empty recovery"
                            );
                            if !force {
                                permissions_poisoned = true;
                            }
                            HashMap::new()
                        } else {
                            parsed
                        }
                    }
                    Err(e) => {
                        tracing::error!(
                            path = %path.display(),
                            error = %e,
                            "agent-sign-keys JSON parse failed; refusing silent empty recovery"
                        );
                        if !force {
                            permissions_poisoned = true;
                        } else {
                            tracing::warn!(
                                path = %path.display(),
                                "AEP_AGENT_SIGN_KEYS_FORCE_REGEN set; allowing empty store after parse failure"
                            );
                        }
                        HashMap::new()
                    }
                },
                Err(e) => {
                    tracing::error!(
                        path = %path.display(),
                        error = %e,
                        "agent-sign-keys decrypt/open failed; refusing silent empty recovery"
                    );
                    if !force {
                        permissions_poisoned = true;
                    } else {
                        tracing::warn!(
                            path = %path.display(),
                            "AEP_AGENT_SIGN_KEYS_FORCE_REGEN set; allowing empty store after decrypt failure"
                        );
                    }
                    HashMap::new()
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => HashMap::new(),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                tracing::error!(
                    path = %path.display(),
                    error = %e,
                    "agent-sign-keys.json permissions, owner or symlink refused; create/flush blocked until fixed"
                );
                permissions_poisoned = true;
                HashMap::new()
            }
            Err(e) => {
                tracing::error!(
                    path = %path.display(),
                    error = %e,
                    "agent-sign-keys unreadable; refusing silent empty recovery"
                );
                if !force {
                    permissions_poisoned = true;
                }
                HashMap::new()
            }
        };
        Self {
            data_dir: data_dir.to_path_buf(),
            path,
            keys,
            dirty: false,
            permissions_poisoned,
        }
    }

    pub(crate) fn force_regen() -> bool {
        std::env::var("AEP_AGENT_SIGN_KEYS_FORCE_REGEN")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    }

    pub(crate) fn validate_agent_id(agent_id: &str) -> Result<(), BaseNodeError> {
        let t = agent_id.trim();
        if t.is_empty() {
            return Err(BaseNodeError::AgentIdEmpty);
        }
        if t.len() > 128 {
            return Err(BaseNodeError::AgentIdTooLong);
        }
        if t.chars()
            .any(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' || c == ':'))
        {
            return Err(BaseNodeError::AgentIdChars);
        }
        Ok(())
    }

    /// Lookup a provisioned agent sign key. Does not mint.
    /// first-mint is not the identity issuer.
    pub fn get(&self, agent_id: &str) -> Result<SignKeypair, BaseNodeError> {
        Self::validate_agent_id(agent_id)?;
        if let Some(existing) = self.keys.get(agent_id) {
            return Ok(existing.clone());
        }
        if self.permissions_poisoned {
            tracing::error!(
                agent_id,
                "refusing get: agent-sign-keys load poisoned (permissions or corrupt seal)"
            );
            return Err(BaseNodeError::SignKeysPoisoned);
        }
        Err(BaseNodeError::SignKeyMissing {
            agent_id: agent_id.to_string(),
        })
    }

    /// Lookup only. First-mint is not the identity issuer.
    pub fn get_or_create(&mut self, agent_id: &str) -> Result<SignKeypair, BaseNodeError> {
        self.get(agent_id)
    }

    pub fn public_for(&self, agent_id: &str) -> Option<Vec<u8>> {
        self.keys.get(agent_id).map(|k| k.public.clone())
    }

    pub fn flush(&mut self) -> std::io::Result<()> {
        if !self.dirty {
            return Ok(());
        }
        if self.permissions_poisoned {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "agent-sign-keys.json load poisoned; fix mode/seal or FORCE_REGEN before flush",
            ));
        }
        // Never overwrite a non-empty on-disk store with an empty in-memory map.
        if self.keys.is_empty() && fs::symlink_metadata(&self.path).is_ok() {
            let force = std::env::var("AEP_AGENT_SIGN_KEYS_FORCE_REGEN")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if !force {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "refusing to flush empty agent-sign-keys over existing file (set AEP_AGENT_SIGN_KEYS_FORCE_REGEN=1 to wipe)",
                ));
            }
        }
        let file = AgentSignKeysFile {
            keys: self
                .keys
                .iter()
                .map(|(agent_id, key)| {
                    (
                        agent_id.clone(),
                        SignKeyFile {
                            public_hex: hex::encode(&key.public),
                            secret_hex: hex::encode(&key.secret),
                        },
                    )
                })
                .collect(),
        };
        let plain = Zeroizing::new(serde_json::to_string_pretty(&file)?);
        let mut file = file;
        for entry in file.keys.values_mut() {
            entry.secret_hex.zeroize();
        }
        write_sealed_secret(&self.data_dir, &self.path, &plain).map_err(io::Error::other)?;
        self.dirty = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dock_keys::KEYS_ENV_LOCK as ENV_LOCK;

    #[test]
    fn dock_kem_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let kem1 = load_or_create_dock_kem(dir.path());
        let kem2 = load_or_create_dock_kem(dir.path());
        assert_eq!(kem1.public, kem2.public);
        assert_eq!(kem1.secret, kem2.secret);
    }

    #[test]
    fn dock_kem_file_is_sealed_not_plaintext_secret() {
        let dir = tempfile::tempdir().expect("tempdir");
        let kem = load_or_create_dock_kem(dir.path());
        let raw = fs::read_to_string(dock_kem_path(dir.path())).expect("read");
        assert!(raw.contains("\"v\": 2") || raw.contains("\"v\":2"));
        assert!(raw.contains("aes-256-gcm"));
        assert!(!raw.contains(&hex::encode(&kem.secret)));
        assert!(dock_seal_key_path(dir.path()).exists());
    }

    #[cfg(unix)]
    #[test]
    fn secret_files_restrict_permissions() {
        let dir = tempfile::tempdir().expect("tempdir");
        load_or_create_dock_kem(dir.path());
        let path = dock_kem_path(dir.path());
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let seal_mode = fs::metadata(dock_seal_key_path(dir.path()))
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(seal_mode, 0o600);
    }

    #[test]
    fn corrupt_dock_kem_refuses_silent_regeneration() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("AEP_DOCK_KEM_FORCE_REGEN");
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dock_kem_path(dir.path());
        fs::create_dir_all(dir.path()).unwrap();
        fs::write(&path, b"{not-valid-json").unwrap();
        restrict_secret_file_permissions(&path);
        let err = try_load_or_create_dock_kem(dir.path()).unwrap_err();
        assert!(
            err.to_string().contains("refusing silent regeneration"),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn tm21_corrupt_agent_sign_keys_refuse_empty_recovery() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("AEP_AGENT_SIGN_KEYS_FORCE_REGEN");
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path()).unwrap();
        let path = agent_sign_keys_path(dir.path());
        fs::write(&path, b"{not-valid-json").unwrap();
        restrict_secret_file_permissions(&path);
        let mut store = AgentSignKeyStore::load(dir.path());
        assert!(
            store.get_or_create("AG-NEW").is_err(),
            "corrupt store must not mint keys"
        );
        let mut poisoned = store;
        poisoned.dirty = true;
        assert!(
            poisoned.flush().is_err(),
            "corrupt store must not flush empty over existing file"
        );
    }

    #[test]
    fn force_regen_rotates_corrupt_dock_kem() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dock_kem_path(dir.path());
        fs::create_dir_all(dir.path()).unwrap();
        fs::write(&path, b"{broken").unwrap();
        restrict_secret_file_permissions(&path);
        std::env::set_var("AEP_DOCK_KEM_FORCE_REGEN", "1");
        let kem = try_load_or_create_dock_kem(dir.path()).expect("force regen");
        assert!(!kem.public.is_empty());
        std::env::remove_var("AEP_DOCK_KEM_FORCE_REGEN");
        let again = try_load_or_create_dock_kem(dir.path()).expect("reload");
        assert_eq!(kem.public, again.public);
    }

    #[test]
    fn first_mint_get_or_create_is_not_the_issuer() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("AEP_AGENT_SIGN_KEYS_FORCE_REGEN");
        let dir = tempfile::tempdir().expect("tempdir");
        let mut store = AgentSignKeyStore::load(dir.path());
        let err = store
            .get_or_create("AG-NEW")
            .expect_err("first-mint must not issue");
        assert!(
            err.to_string().contains("no provisioned sign key"),
            "unexpected err: {err}"
        );
        assert!(store.public_for("AG-NEW").is_none());
    }

    #[test]
    fn empty_agent_id_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut store = AgentSignKeyStore::load(dir.path());
        assert!(store.provision("").is_err());
        assert!(store.provision("   ").is_err());
        assert!(store.get("").is_err());
    }

    #[test]
    fn migrates_legacy_plaintext_to_sealed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dock_kem_path(dir.path());
        let kem = generate_kem_keypair();
        let legacy = KemKeyFile {
            public_hex: hex::encode(&kem.public),
            secret_hex: hex::encode(&kem.secret),
        };
        write_secret_json(&path, &serde_json::to_string_pretty(&legacy).unwrap()).unwrap();
        let loaded = try_load_or_create_dock_kem(dir.path()).expect("load legacy");
        assert_eq!(loaded.public, kem.public);
        let raw = fs::read_to_string(&path).unwrap();
        assert!(raw.contains("aes-256-gcm"));
        assert!(!raw.contains(&legacy.secret_hex));
    }

    #[cfg(unix)]
    #[test]
    fn world_readable_dock_kem_refuses_load() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("AEP_DOCK_KEM_FORCE_REGEN");
        let dir = tempfile::tempdir().expect("tempdir");
        let _kem = load_or_create_dock_kem(dir.path());
        let path = dock_kem_path(dir.path());
        use std::os::unix::fs::PermissionsExt;
        let mut p = fs::metadata(&path).expect("meta").permissions();
        p.set_mode(0o644);
        fs::set_permissions(&path, p).expect("chmod 0644");
        let err = try_load_or_create_dock_kem(dir.path()).unwrap_err();
        assert!(
            err.to_string().contains("world/group-readable")
                || err.to_string().contains("refusing load"),
            "unexpected err: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn aep_sec_060_symlink_secret_file_rejected() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let fault = std::env::var("AEP_SEC060_FAULT").ok().as_deref() == Some("1");
        let dir = tempfile::tempdir().expect("tempdir");
        let victim_dir = tempfile::tempdir().expect("victim");
        let victim = victim_dir.path().join("victim.key");
        fs::write(&victim, [9u8; 32]).expect("victim write");
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).expect("chmod");

        let kem_link = dock_kem_path(dir.path());
        symlink(&victim, &kem_link).expect("symlink kem");
        let kem_refused = matches!(
            try_load_or_create_dock_kem(dir.path()),
            Err(BaseNodeError::DockKemPermissions { .. })
        );
        let write_refused = write_secret_file_atomic(&kem_link, b"nope").is_err();

        let seal_dir = tempfile::tempdir().expect("seal");
        symlink(&victim, dock_seal_key_path(seal_dir.path())).expect("symlink seal");
        let seal_refused = matches!(
            resolve_seal_key(seal_dir.path()),
            Err(BaseNodeError::SealKeyPermissions { .. })
        );

        let mem_dir = tempfile::tempdir().expect("mem");
        symlink(
            &victim,
            mem_dir.path().join(crate::lattice_memory::KEY_FILE),
        )
        .expect("symlink mem");
        let mem_refused = crate::lattice_memory::MemoryKey::load_or_create(mem_dir.path()).is_err();

        let all_refused = kem_refused && write_refused && seal_refused && mem_refused;
        assert!(if fault { !all_refused } else { all_refused });
    }
}
