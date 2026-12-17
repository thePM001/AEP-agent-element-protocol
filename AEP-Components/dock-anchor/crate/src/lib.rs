//! Local `0o600` atomic HMAC-SHA256 rollback, same-revision fork, missing-head and
//! monotonic wall-clock anchor store for AEP 2.9 Fa cartridge catalogs, cartridge epochs
//! and Stigmergy transparency tree heads.
//!
//! Security contract: DENY on miss. Any missing anchor when prior state is required,
//! any tampered HMAC, any group/world-readable file permission, any lower revision,
//! any same-revision conflicting head digest or any wall-clock regression is refused.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroize;

static ANCHOR_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

type HmacSha256 = Hmac<Sha256>;

const ANCHOR_HMAC_DOMAIN: &[u8] = b"aep-dock-anchor-hmac-v1\0";
const ANCHOR_FORMAT_V1: &str = "aep-dock-anchor-v1";

/// Domain category anchored by [`AnchorStore`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AnchorScopeKind {
    FaCatalog,
    CartridgeEpoch,
    StigmergyHead,
}

impl AnchorScopeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FaCatalog => "fa_catalog",
            Self::CartridgeEpoch => "cartridge_epoch",
            Self::StigmergyHead => "stigmergy_head",
        }
    }
}

/// 32-byte local HMAC-SHA256 anchor key zeroized on drop and redacted in Debug output.
#[derive(Clone)]
pub struct AnchorKey([u8; 32]);

impl AnchorKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, AnchorError> {
        let arr: [u8; 32] = slice
            .try_into()
            .map_err(|_| AnchorError::InvalidKey("anchor key must be 32 bytes".into()))?;
        Ok(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for AnchorKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("AnchorKey").field(&"<redacted>").finish()
    }
}

impl Drop for AnchorKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Candidate catalog, epoch or Stigmergy head submitted for anchor verification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnchorHead {
    pub revision: u64,
    pub tree_size: u64,
    pub head_digest: String,
    pub observed_at_unix: i64,
}

/// Persisted HMAC-authenticated anchor file record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnchorRecord {
    pub format: String,
    pub scope_kind: AnchorScopeKind,
    pub scope_id: String,
    pub revision: u64,
    pub tree_size: u64,
    pub head_digest: String,
    pub clock_floor_unix: i64,
    pub sequence: u64,
    pub hmac_hex: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AnchorError {
    #[error("invalid anchor key: {0}")]
    InvalidKey(String),
    #[error("invalid anchor scope id: {0}")]
    InvalidScopeId(String),
    #[error("missing or empty head digest")]
    MissingHead,
    #[error("missing anchor record for {0} (DENY on miss)")]
    MissingAnchor(String),
    #[error("insecure anchor file permissions on {0} (must be 0o600)")]
    InsecurePermissions(String),
    #[error("anchor HMAC integrity verification failed (tampered or wrong key)")]
    IntegrityTampered,
    #[error("anchor scope mismatch: expected {expected}, found {found}")]
    ScopeMismatch { expected: String, found: String },
    #[error("rollback detected: incoming revision {incoming} < anchored revision {anchored}")]
    RollbackDetected { incoming: u64, anchored: u64 },
    #[error("tree size rollback detected: incoming {incoming} < anchored {anchored}")]
    TreeSizeRollback { incoming: u64, anchored: u64 },
    #[error("same-revision fork detected at revision {revision}: expected head {anchored_head}, got {incoming_head}")]
    SameRevisionForkDetected {
        revision: u64,
        anchored_head: String,
        incoming_head: String,
    },
    #[error("monotonic wall-clock regression: observed {observed} < floor {floor}")]
    ClockRegression { observed: i64, floor: i64 },
    #[error("anchor I/O error: {0}")]
    Io(String),
    #[error("anchor decode error: {0}")]
    Decode(String),
}

/// Local atomic `0o600` HMAC-SHA256 anchor store.
#[derive(Debug, Clone)]
pub struct AnchorStore {
    root: PathBuf,
    key: AnchorKey,
}

impl AnchorStore {
    pub fn new(root: impl Into<PathBuf>, key: AnchorKey) -> Result<Self, AnchorError> {
        let root = root.into();
        fs::create_dir_all(&root).map_err(|e| AnchorError::Io(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
                .map_err(|e| AnchorError::Io(e.to_string()))?;
        }
        Ok(Self { root, key })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Exact path of the anchor file for `(scope_kind, scope_id)`.
    pub fn anchor_path(
        &self,
        scope_kind: AnchorScopeKind,
        scope_id: &str,
    ) -> Result<PathBuf, AnchorError> {
        validate_scope_id(scope_id)?;
        let digest = hex::encode(Sha256::digest(
            format!("{}:{scope_id}", scope_kind.as_str()).as_bytes(),
        ));
        Ok(self
            .root
            .join(format!("{}-{digest}.anchor.json", scope_kind.as_str())))
    }

    /// Read and authenticate an existing anchor record (DENY on miss).
    pub fn load(
        &self,
        scope_kind: AnchorScopeKind,
        scope_id: &str,
    ) -> Result<AnchorRecord, AnchorError> {
        let path = self.anchor_path(scope_kind, scope_id)?;
        let raw = read_private_anchor_bytes(&path, scope_kind, scope_id)?;
        let record: AnchorRecord =
            serde_json::from_slice(&raw).map_err(|e| AnchorError::Decode(e.to_string()))?;
        if record.format != ANCHOR_FORMAT_V1 {
            return Err(AnchorError::Decode(format!(
                "unsupported anchor format {}",
                record.format
            )));
        }
        verify_record_hmac(&self.key, &record)?;
        if record.scope_kind != scope_kind || record.scope_id != scope_id {
            return Err(AnchorError::ScopeMismatch {
                expected: format!("{}:{scope_id}", scope_kind.as_str()),
                found: format!("{}:{}", record.scope_kind.as_str(), record.scope_id),
            });
        }
        Ok(record)
    }

    /// Verify `incoming` against an already-anchored head without mutating disk.
    /// Always refuses a missing anchor (DENY on miss).
    pub fn verify_existing(
        &self,
        scope_kind: AnchorScopeKind,
        scope_id: &str,
        incoming: &AnchorHead,
    ) -> Result<AnchorRecord, AnchorError> {
        validate_head(incoming)?;
        let current = self.load(scope_kind, scope_id)?;
        check_monotonicity(&current, incoming)?;
        Ok(current)
    }

    /// Verify `incoming` against the local anchor and atomically persist the advanced
    /// anchor at `0o600`.
    ///
    /// Set `allow_initial_bootstrap = false` whenever a prior anchor MUST already exist
    /// so deleting an anchor file cannot reset rollback protection (DENY on miss).
    pub fn verify_and_advance(
        &self,
        scope_kind: AnchorScopeKind,
        scope_id: &str,
        incoming: &AnchorHead,
        allow_initial_bootstrap: bool,
    ) -> Result<AnchorRecord, AnchorError> {
        validate_head(incoming)?;
        let path = self.anchor_path(scope_kind, scope_id)?;
        let _guard = lock_anchor_path(&path)?;
        let next = match self.load(scope_kind, scope_id) {
            Ok(current) => {
                check_monotonicity(&current, incoming)?;
                let next_clock = current.clock_floor_unix.max(incoming.observed_at_unix);
                let changed =
                    incoming.revision > current.revision || next_clock > current.clock_floor_unix;
                if !changed {
                    return Ok(current);
                }
                build_signed_record(
                    &self.key,
                    scope_kind,
                    scope_id,
                    incoming.revision,
                    incoming.tree_size,
                    &incoming.head_digest,
                    next_clock,
                    current.sequence.saturating_add(1),
                )?
            }
            Err(AnchorError::MissingAnchor(_)) => {
                if !allow_initial_bootstrap {
                    return Err(AnchorError::MissingAnchor(format!(
                        "{}:{scope_id}",
                        scope_kind.as_str()
                    )));
                }
                build_signed_record(
                    &self.key,
                    scope_kind,
                    scope_id,
                    incoming.revision,
                    incoming.tree_size,
                    &incoming.head_digest,
                    incoming.observed_at_unix,
                    1,
                )?
            }
            Err(e) => return Err(e),
        };
        write_atomic_0600(&path, &next)?;
        Ok(next)
    }
}

fn validate_scope_id(scope_id: &str) -> Result<(), AnchorError> {
    let trimmed = scope_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(AnchorError::InvalidScopeId(scope_id.to_string()));
    }
    Ok(())
}

fn validate_head(head: &AnchorHead) -> Result<(), AnchorError> {
    if head.head_digest.trim().is_empty() {
        return Err(AnchorError::MissingHead);
    }
    if head.observed_at_unix <= 0 {
        return Err(AnchorError::ClockRegression {
            observed: head.observed_at_unix,
            floor: 1,
        });
    }
    Ok(())
}

fn check_monotonicity(current: &AnchorRecord, incoming: &AnchorHead) -> Result<(), AnchorError> {
    if incoming.observed_at_unix < current.clock_floor_unix {
        return Err(AnchorError::ClockRegression {
            observed: incoming.observed_at_unix,
            floor: current.clock_floor_unix,
        });
    }
    if incoming.revision < current.revision {
        return Err(AnchorError::RollbackDetected {
            incoming: incoming.revision,
            anchored: current.revision,
        });
    }
    if incoming.tree_size < current.tree_size {
        return Err(AnchorError::TreeSizeRollback {
            incoming: incoming.tree_size,
            anchored: current.tree_size,
        });
    }
    if incoming.revision == current.revision
        && (incoming.head_digest != current.head_digest || incoming.tree_size != current.tree_size)
    {
        return Err(AnchorError::SameRevisionForkDetected {
            revision: incoming.revision,
            anchored_head: current.head_digest.clone(),
            incoming_head: incoming.head_digest.clone(),
        });
    }
    Ok(())
}

fn compute_record_hmac(key: &AnchorKey, record: &AnchorRecord) -> Result<[u8; 32], AnchorError> {
    let mut mac = HmacSha256::new_from_slice(key.as_bytes())
        .map_err(|e| AnchorError::InvalidKey(e.to_string()))?;
    mac.update(ANCHOR_HMAC_DOMAIN);
    let fields: [&[u8]; 7] = [
        record.format.as_bytes(),
        record.scope_kind.as_str().as_bytes(),
        record.scope_id.as_bytes(),
        &record.revision.to_be_bytes(),
        &record.tree_size.to_be_bytes(),
        record.head_digest.as_bytes(),
        &record.clock_floor_unix.to_be_bytes(),
    ];
    for f in fields {
        mac.update(&(f.len() as u32).to_be_bytes());
        mac.update(f);
    }
    mac.update(&record.sequence.to_be_bytes());
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&tag);
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn build_signed_record(
    key: &AnchorKey,
    scope_kind: AnchorScopeKind,
    scope_id: &str,
    revision: u64,
    tree_size: u64,
    head_digest: &str,
    clock_floor_unix: i64,
    sequence: u64,
) -> Result<AnchorRecord, AnchorError> {
    let mut record = AnchorRecord {
        format: String::from(ANCHOR_FORMAT_V1),
        scope_kind,
        scope_id: scope_id.to_string(),
        revision,
        tree_size,
        head_digest: head_digest.to_string(),
        clock_floor_unix,
        sequence,
        hmac_hex: String::new(),
    };
    let tag = compute_record_hmac(key, &record)?;
    record.hmac_hex = hex::encode(tag);
    Ok(record)
}

fn verify_record_hmac(key: &AnchorKey, record: &AnchorRecord) -> Result<(), AnchorError> {
    let expected = compute_record_hmac(key, record)?;
    let provided =
        hex::decode(record.hmac_hex.trim()).map_err(|_| AnchorError::IntegrityTampered)?;
    if provided.len() != expected.len() || !bool::from(provided.ct_eq(&expected)) {
        return Err(AnchorError::IntegrityTampered);
    }
    Ok(())
}

#[cfg(unix)]
fn anchor_euid() -> u32 {
    #[allow(unsafe_code)]
    // SAFETY: libc::geteuid is always safe and returns the caller effective UID.
    unsafe {
        libc::geteuid()
    }
}

fn read_private_anchor_bytes(
    path: &Path,
    scope_kind: AnchorScopeKind,
    scope_id: &str,
) -> Result<Vec<u8>, AnchorError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(AnchorError::MissingAnchor(format!(
                "{}:{scope_id}",
                scope_kind.as_str()
            )));
        }
        Err(e) => {
            #[cfg(unix)]
            if e.raw_os_error() == Some(libc::ELOOP) {
                return Err(AnchorError::InsecurePermissions(path.display().to_string()));
            }
            return Err(AnchorError::Io(e.to_string()));
        }
    };
    let meta = file
        .metadata()
        .map_err(|e| AnchorError::Io(e.to_string()))?;
    if !meta.is_file() {
        return Err(AnchorError::InsecurePermissions(path.display().to_string()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if (meta.permissions().mode() & 0o077) != 0 || meta.uid() != anchor_euid() {
            return Err(AnchorError::InsecurePermissions(path.display().to_string()));
        }
    }
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)
        .map_err(|e| AnchorError::Io(e.to_string()))?;
    Ok(buf)
}

fn lock_anchor_path(path: &Path) -> Result<File, AnchorError> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("anchor");
    let lock_path = path.with_file_name(format!(".{name}.lock"));
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .mode(0o600);
    }
    let file = opts
        .open(&lock_path)
        .map_err(|e| AnchorError::Io(e.to_string()))?;
    file.lock().map_err(|e| AnchorError::Io(e.to_string()))?;
    Ok(file)
}

fn write_atomic_0600(path: &Path, record: &AnchorRecord) -> Result<(), AnchorError> {
    let parent = path
        .parent()
        .ok_or_else(|| AnchorError::Io("anchor path missing parent".into()))?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(AnchorError::InsecurePermissions(path.display().to_string()));
        }
    }
    let bytes =
        serde_json::to_vec_pretty(record).map_err(|e| AnchorError::Decode(e.to_string()))?;
    let seq = ANCHOR_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}.{}.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("anchor"),
        record.sequence,
        std::process::id(),
        seq
    );
    let tmp_path = parent.join(tmp_name);
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(&bytes)?;
        file.sync_all()
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(AnchorError::Io(e.to_string()));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(AnchorError::Io(e.to_string()));
    }
    #[cfg(unix)]
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn test_store() -> (tempfile::TempDir, AnchorStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = AnchorStore::new(dir.path(), AnchorKey::from_bytes([0x42u8; 32])).unwrap();
        (dir, store)
    }

    #[test]
    fn anchor_rejects_rollback_same_revision_fork_clock_regression_and_missing_head() {
        let (_dir, store) = test_store();
        let now = 1_796_290_000i64;

        // Missing anchor refuses when bootstrap is false (DENY on miss)
        assert!(matches!(
            store.verify_and_advance(
                AnchorScopeKind::FaCatalog,
                "fa-prod",
                &AnchorHead {
                    revision: 1,
                    tree_size: 10,
                    head_digest: String::from("aaa111"),
                    observed_at_unix: now,
                },
                false,
            ),
            Err(AnchorError::MissingAnchor(_))
        ));

        // Missing/empty head digest is refused
        assert_eq!(
            store.verify_and_advance(
                AnchorScopeKind::FaCatalog,
                "fa-prod",
                &AnchorHead {
                    revision: 1,
                    tree_size: 10,
                    head_digest: String::new(),
                    observed_at_unix: now,
                },
                true,
            ),
            Err(AnchorError::MissingHead)
        );

        // Bootstrap revision 5
        let rec5 = store
            .verify_and_advance(
                AnchorScopeKind::FaCatalog,
                "fa-prod",
                &AnchorHead {
                    revision: 5,
                    tree_size: 100,
                    head_digest: String::from("head-rev-5"),
                    observed_at_unix: now,
                },
                true,
            )
            .unwrap();
        assert_eq!(rec5.revision, 5);
        assert_eq!(rec5.sequence, 1);

        // Idempotent same-revision same-head succeeds
        let same = store
            .verify_and_advance(
                AnchorScopeKind::FaCatalog,
                "fa-prod",
                &AnchorHead {
                    revision: 5,
                    tree_size: 100,
                    head_digest: String::from("head-rev-5"),
                    observed_at_unix: now + 5,
                },
                false,
            )
            .unwrap();
        assert_eq!(same.clock_floor_unix, now + 5);

        // Lower-revision rollback MUST be refused
        assert!(matches!(
            store.verify_and_advance(
                AnchorScopeKind::FaCatalog,
                "fa-prod",
                &AnchorHead {
                    revision: 4,
                    tree_size: 100,
                    head_digest: String::from("head-rev-4"),
                    observed_at_unix: now + 10,
                },
                false,
            ),
            Err(AnchorError::RollbackDetected {
                incoming: 4,
                anchored: 5
            })
        ));

        // Same-revision fork (same revision 5, different digest) MUST be refused
        assert!(matches!(
            store.verify_and_advance(
                AnchorScopeKind::FaCatalog,
                "fa-prod",
                &AnchorHead {
                    revision: 5,
                    tree_size: 100,
                    head_digest: String::from("forked-head-5"),
                    observed_at_unix: now + 10,
                },
                false,
            ),
            Err(AnchorError::SameRevisionForkDetected { revision: 5, .. })
        ));

        // Monotonic wall-clock regression MUST be refused
        assert!(matches!(
            store.verify_and_advance(
                AnchorScopeKind::FaCatalog,
                "fa-prod",
                &AnchorHead {
                    revision: 6,
                    tree_size: 110,
                    head_digest: String::from("head-rev-6"),
                    observed_at_unix: now, // < floor (now + 5)
                },
                false,
            ),
            Err(AnchorError::ClockRegression { .. })
        ));

        // Stigmergy tree size rollback even at higher revision MUST be refused
        assert!(matches!(
            store.verify_and_advance(
                AnchorScopeKind::FaCatalog,
                "fa-prod",
                &AnchorHead {
                    revision: 6,
                    tree_size: 99,
                    head_digest: String::from("head-rev-6"),
                    observed_at_unix: now + 20,
                },
                false,
            ),
            Err(AnchorError::TreeSizeRollback {
                incoming: 99,
                anchored: 100
            })
        ));

        // Clean monotonic advance succeeds
        let rec6 = store
            .verify_and_advance(
                AnchorScopeKind::FaCatalog,
                "fa-prod",
                &AnchorHead {
                    revision: 6,
                    tree_size: 120,
                    head_digest: String::from("head-rev-6"),
                    observed_at_unix: now + 20,
                },
                false,
            )
            .unwrap();
        assert_eq!(rec6.revision, 6);
        assert_eq!(rec6.tree_size, 120);
    }

    #[test]
    fn anchor_rejects_hmac_tamper_cross_scope_swap_and_world_readable_mode() {
        let (_dir, store) = test_store();
        let now = 1_796_290_000i64;
        store
            .verify_and_advance(
                AnchorScopeKind::StigmergyHead,
                "stig-public",
                &AnchorHead {
                    revision: 1,
                    tree_size: 50,
                    head_digest: String::from("root-1"),
                    observed_at_unix: now,
                },
                true,
            )
            .unwrap();
        let path_a = store
            .anchor_path(AnchorScopeKind::StigmergyHead, "stig-public")
            .unwrap();
        let path_b = store
            .anchor_path(AnchorScopeKind::StigmergyHead, "stig-other")
            .unwrap();

        // Cross-scope file swap detected by HMAC-bound scope_id
        fs::copy(&path_a, &path_b).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path_b, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(matches!(
            store.load(AnchorScopeKind::StigmergyHead, "stig-other"),
            Err(AnchorError::ScopeMismatch { .. })
        ));

        // Tampering with anchor JSON fails HMAC check
        let tampered = fs::read_to_string(&path_a)
            .unwrap()
            .replace("root-1", "root-9");
        fs::write(&path_a, tampered).unwrap();
        assert_eq!(
            store.load(AnchorScopeKind::StigmergyHead, "stig-public"),
            Err(AnchorError::IntegrityTampered)
        );

        // World/group-readable permissions refused on Unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path_a, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                store.load(AnchorScopeKind::StigmergyHead, "stig-public"),
                Err(AnchorError::InsecurePermissions(_))
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn aep_sec_060_symlink_anchor_refused() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let (dir, store) = test_store();
        let victim = dir.path().join("victim.anchor");
        fs::write(&victim, b"{}").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).unwrap();
        let path = store
            .anchor_path(AnchorScopeKind::StigmergyHead, "stig-link")
            .unwrap();
        symlink(&victim, &path).unwrap();
        assert!(store
            .load(AnchorScopeKind::StigmergyHead, "stig-link")
            .is_err());
    }
}
