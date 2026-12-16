//! Pure-Rust signed gVisor pause-resume hibernation and one-to-many branch snapshots.
//!
//! Wraps rootless `runsc checkpoint --image-path` and `runsc restore --image-path`
//! behind SHA-256 tree integrity digests and pluggable post-quantum [`CheckpointSigner`]
//! state bundle signatures (`gaplune.aep.caw.checkpoint.v1`, bound to FIPS 204 ML-DSA-65
//! by `aep-caw-dock::MlDsa65CheckpointSigner`). Every resume or branch verifies the full
//! workspace tree, optional gVisor checkpoint image and signature BEFORE restoring a
//! single byte (`DENY on miss`), enabling 0.0 MiB hibernated sandbox RAM while frozen
//! at ESCALATE checkpoints and isolated one-to-many parallel branching.

#![forbid(unsafe_code)]

use std::fs;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::audit::AuditLog;
use crate::sandbox::{runsc_checkpoint_image, runsc_restore_image, RunError};

/// Schema identifier for signed CAW checkpoint and snapshot bundles.
pub const CHECKPOINT_SCHEMA_VERSION: &str = "gaplune.aep.caw.checkpoint.v1";
/// Default post-quantum signature algorithm label covering production checkpoint manifests.
pub const CHECKPOINT_SIGNATURE_ALGORITHM: &str = "ML-DSA-65";
/// Domain separator prefix for checkpoint manifest signing transcripts.
pub const CHECKPOINT_SIGN_DOMAIN: &str = "aep-caw-checkpoint-sign-v1";
/// Deterministic digest prefix for directory tree hashing.
pub const EMPTY_TREE_SENTINEL_PREFIX: &str = "aep-caw-tree-v1\0";

/// Encodes `bytes` as lowercase hexadecimal without external crate dependencies.
pub fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Classification of a signed CAW checkpoint bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointKind {
    /// Hibernated session checkpoint with 0.0 MiB live sandbox RAM.
    HibernatePause,
    /// Immutable point-in-time snapshot suitable for one-to-many parallel branching.
    ImmutableSnapshot,
    /// Isolated branch workspace lineage seed derived from an immutable snapshot.
    BranchSeed,
}

impl CheckpointKind {
    /// Canonical lowercase label included in the signed transcript.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HibernatePause => "hibernate_pause",
            Self::ImmutableSnapshot => "immutable_snapshot",
            Self::BranchSeed => "branch_seed",
        }
    }
}

/// Errors returned by checkpoint, hibernate, resume, snapshot and branch operations.
#[derive(Debug, thiserror::Error)]
pub enum CheckpointError {
    /// Filesystem I/O failure.
    #[error("checkpoint io error ({what}) at {path}: {source}")]
    Io {
        /// Operation attempted.
        what: &'static str,
        /// Path involved.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
    /// Invalid checkpoint, session or branch identifier.
    #[error("invalid checkpoint identifier ({what}): {value:?}")]
    InvalidId {
        /// Identifier role.
        what: &'static str,
        /// Offending value.
        value: String,
    },
    /// Symlink or boundary violation inside a workspace or checkpoint bundle.
    #[error("checkpoint boundary violation: {0}")]
    BoundaryViolation(String),
    /// Manifest, tree digest or signature verification failed (`DENY on miss`).
    #[error("checkpoint integrity violation (DENY on miss): {0}")]
    IntegrityViolation(String),
    /// Live `runsc checkpoint` or `runsc restore` invocation failed.
    #[error(transparent)]
    Run(#[from] RunError),
    /// Session audit log append failed.
    #[error(transparent)]
    Audit(#[from] crate::audit::AuditError),
    /// Manifest JSON serialization or parsing error.
    #[error("checkpoint manifest json error: {0}")]
    Json(#[from] serde_json::Error),
}

fn io_err(what: &'static str, path: &Path) -> impl FnOnce(std::io::Error) -> CheckpointError {
    let path = path.to_path_buf();
    move |source| CheckpointError::Io { what, path, source }
}

/// Pluggable signature backend for CAW checkpoint manifests (implemented over FIPS 204
/// ML-DSA-65 by `aep-caw-dock::MlDsa65CheckpointSigner`, matching the `KernelGate` split).
pub trait CheckpointSigner {
    /// Algorithm label recorded in `manifest.signer_algorithm` (for example `ML-DSA-65`).
    fn algorithm(&self) -> &str;
    /// Lowercase hex verifying key recorded in `manifest.signer_public_key_hex`.
    fn public_key_hex(&self) -> &str;
    /// Signs `transcript` and returns lowercase hex signature bytes.
    fn sign(&self, transcript: &[u8]) -> Result<String, CheckpointError>;
    /// Verifies `signature_hex` against `public_key_hex` and `transcript` (`DENY on miss`).
    fn verify(
        &self,
        public_key_hex: &str,
        transcript: &[u8],
        signature_hex: &str,
    ) -> Result<(), CheckpointError>;
}

/// Layer-1 keyed SHA-256 test signer allowing standalone `aep-caw-runtime` tests without
/// pulling higher-layer crypto crates into Layer 1. Production CLI and COSHELL binaries use
/// `aep_caw_dock::MlDsa65CheckpointSigner` (FIPS 204 ML-DSA-65).
#[derive(Debug, Clone)]
pub struct KeyedSha256CheckpointSigner {
    key_bytes: [u8; 32],
    public_key_hex: String,
}

impl KeyedSha256CheckpointSigner {
    /// Creates a deterministic Layer-1 test signer from a 32-byte key.
    pub fn from_bytes(key_bytes: [u8; 32]) -> Self {
        let mut h = Sha256::new();
        h.update(b"aep-caw-keyed-pub-v1\0");
        h.update(key_bytes);
        let public_key_hex = encode_lower_hex(&h.finalize());
        Self {
            key_bytes,
            public_key_hex,
        }
    }

    fn compute_tag(&self, transcript: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(b"aep-caw-keyed-sig-v1\0");
        h.update(self.key_bytes);
        h.update(transcript);
        encode_lower_hex(&h.finalize())
    }
}

impl CheckpointSigner for KeyedSha256CheckpointSigner {
    fn algorithm(&self) -> &str {
        "SHA256-KEYED-TEST"
    }

    fn public_key_hex(&self) -> &str {
        &self.public_key_hex
    }

    fn sign(&self, transcript: &[u8]) -> Result<String, CheckpointError> {
        Ok(self.compute_tag(transcript))
    }

    fn verify(
        &self,
        public_key_hex: &str,
        transcript: &[u8],
        signature_hex: &str,
    ) -> Result<(), CheckpointError> {
        if public_key_hex != self.public_key_hex {
            return Err(CheckpointError::IntegrityViolation(
                "checkpoint signer public key mismatch".to_string(),
            ));
        }
        let expected = self.compute_tag(transcript);
        if expected.len() != signature_hex.len() {
            return Err(CheckpointError::IntegrityViolation(
                "checkpoint signature length mismatch".to_string(),
            ));
        }
        let mut diff = 0u8;
        for (a, b) in expected.bytes().zip(signature_hex.bytes()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(CheckpointError::IntegrityViolation(
                "checkpoint signature verification failed".to_string(),
            ));
        }
        Ok(())
    }
}

/// Optional live gVisor container coordinates passed when checkpointing an active sandbox.
#[derive(Debug, Clone)]
pub struct LiveContainerRef<'a> {
    /// Path to pinned `runsc` binary.
    pub runsc: &'a Path,
    /// `runsc --root` state directory.
    pub state_root: &'a Path,
    /// Live gVisor container identifier.
    pub container_id: &'a str,
}

/// Optional live gVisor container target passed when restoring an active sandbox image.
#[derive(Debug, Clone)]
pub struct LiveRestoreTarget<'a> {
    /// Path to pinned `runsc` binary.
    pub runsc: &'a Path,
    /// `runsc --root` state directory.
    pub state_root: &'a Path,
    /// OCI bundle directory prepared for restore.
    pub bundle_dir: &'a Path,
    /// Container identifier for restored sandbox.
    pub container_id: &'a str,
}

/// Signed manifest persisted inside `<bundle_dir>/manifest.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointManifest {
    /// Schema identifier (`gaplune.aep.caw.checkpoint.v1`).
    pub schema_version: String,
    /// Unique checkpoint or snapshot identifier.
    pub checkpoint_id: String,
    /// Owning CAW session or COSHELL cell identifier.
    pub session_id: String,
    /// Optional parent immutable snapshot identifier for branch seeds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_checkpoint_id: Option<String>,
    /// Lifecycle classification of this bundle.
    pub kind: CheckpointKind,
    /// Digest of the active GAP sandbox plan bound to this state.
    pub plan_digest: String,
    /// Deterministic SHA-256 over the full `workspace/` subtree.
    pub workspace_tree_sha256: String,
    /// Deterministic SHA-256 over the `gvisor-image/` subtree (empty sentinel when absent).
    pub gvisor_image_sha256: String,
    /// True when `gvisor-image/` holds a live `runsc checkpoint` memory/FD capture.
    pub has_gvisor_image: bool,
    /// Live resident sandbox RAM after hibernation (strictly `0.0` MiB when paused).
    pub live_sandbox_ram_mib: f64,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_unix_ms: u64,
    /// Signature algorithm (`ML-DSA-65` in production).
    pub signer_algorithm: String,
    /// Lowercase hex verifying key bytes.
    pub signer_public_key_hex: String,
    /// Lowercase hex detached signature over `canonical_transcript()`.
    pub signature_hex: String,
}

impl CheckpointManifest {
    /// Builds the canonical domain-separated transcript bytes covered by the signature.
    pub fn canonical_transcript(&self) -> Vec<u8> {
        let ram_tenths = (self.live_sandbox_ram_mib * 10.0).round() as i64;
        let parent = self.parent_checkpoint_id.as_deref().unwrap_or("");
        let lines = [
            CHECKPOINT_SIGN_DOMAIN.to_string(),
            format!("schema_version={}", self.schema_version),
            format!("checkpoint_id={}", self.checkpoint_id),
            format!("session_id={}", self.session_id),
            format!("parent_checkpoint_id={parent}"),
            format!("kind={}", self.kind.as_str()),
            format!("plan_digest={}", self.plan_digest),
            format!("workspace_tree_sha256={}", self.workspace_tree_sha256),
            format!("gvisor_image_sha256={}", self.gvisor_image_sha256),
            format!("has_gvisor_image={}", self.has_gvisor_image),
            format!("live_sandbox_ram_mib_tenths={ram_tenths}"),
            format!("created_unix_ms={}", self.created_unix_ms),
            format!("signer_algorithm={}", self.signer_algorithm),
            format!("signer_public_key_hex={}", self.signer_public_key_hex),
        ];
        let mut text = lines.join("\n");
        text.push('\n');
        text.into_bytes()
    }
}

/// Receipt emitted after pausing a session into a signed hibernated bundle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PauseReceipt {
    /// Signed bundle manifest.
    pub manifest: CheckpointManifest,
    /// Bundle directory persisted on disk.
    pub bundle_dir: PathBuf,
    /// Count of workspace files captured cleanly.
    pub workspace_files: usize,
    /// Resident live sandbox RAM after pause (strictly `0.0` MiB).
    pub live_sandbox_ram_mib: f64,
}

/// Receipt emitted after verifying and resuming a session from a signed bundle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResumeReceipt {
    /// Verified manifest restored.
    pub manifest: CheckpointManifest,
    /// Target workspace directory restored.
    pub restored_workspace: PathBuf,
    /// Verified post-restore workspace tree SHA-256 matching `manifest.workspace_tree_sha256`.
    pub restored_tree_sha256: String,
    /// Count of files restored into `restored_workspace`.
    pub restored_files: usize,
    /// True when `runsc restore` rehydrated a live gVisor container image.
    pub gvisor_restored: bool,
}

/// Receipt emitted after creating an isolated branch from an immutable signed snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BranchReceipt {
    /// Unique branch identifier.
    pub branch_id: String,
    /// Immutable parent snapshot identifier.
    pub parent_snapshot_id: String,
    /// Isolated branch workspace directory materialized for independent mutation.
    pub branch_workspace: PathBuf,
    /// Signed branch seed manifest persisted alongside the branch.
    pub branch_manifest: CheckpointManifest,
    /// Verified parent snapshot workspace SHA-256 confirmed untouched after branching.
    pub parent_snapshot_tree_sha256: String,
    /// Count of files materialized into `branch_workspace`.
    pub materialized_files: usize,
}

/// Validates a plain lowercase checkpoint, session or branch identifier (`DENY on miss`).
pub fn validate_checkpoint_id(what: &'static str, value: &str) -> Result<(), CheckpointError> {
    let ok = !value.is_empty()
        && value.len() <= 64
        && !value.starts_with('.')
        && !value.contains("..")
        && value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_' || b == b'.'
        });
    if ok {
        Ok(())
    } else {
        Err(CheckpointError::InvalidId {
            what,
            value: value.to_string(),
        })
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn ensure_private_dir(path: &Path) -> Result<(), CheckpointError> {
    if path.exists() {
        let meta = fs::symlink_metadata(path).map_err(io_err("stat", path))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(CheckpointError::BoundaryViolation(format!(
                "expected real directory at {}",
                path.display()
            )));
        }
        return Ok(());
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(io_err("create directory", path))
}

fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), CheckpointError> {
    use std::io::Write;
    let parent = path.parent().ok_or_else(|| {
        CheckpointError::BoundaryViolation(format!("path has no parent: {}", path.display()))
    })?;
    ensure_private_dir(parent)?;
    let tmp = parent.join(format!(
        ".{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("manifest")
    ));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(io_err("open tmp", &tmp))?;
    file.write_all(bytes).map_err(io_err("write tmp", &tmp))?;
    file.sync_all().map_err(io_err("sync tmp", &tmp))?;
    fs::rename(&tmp, path).map_err(io_err("rename atomic", path))
}

fn collect_relative_files(
    root: &Path,
    current: &Path,
    out: &mut Vec<PathBuf>,
) -> Result<(), CheckpointError> {
    let meta = fs::symlink_metadata(current).map_err(io_err("stat", current))?;
    if meta.file_type().is_symlink() {
        return Err(CheckpointError::BoundaryViolation(format!(
            "symlink forbidden inside checkpoint boundary: {}",
            current.display()
        )));
    }
    if !meta.is_dir() {
        return Err(CheckpointError::BoundaryViolation(format!(
            "expected directory at {}",
            current.display()
        )));
    }
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(current).map_err(io_err("read_dir", current))? {
        let entry = entry.map_err(io_err("read_dir entry", current))?;
        entries.push(entry.path());
    }
    entries.sort();
    for path in entries {
        let entry_meta = fs::symlink_metadata(&path).map_err(io_err("stat", &path))?;
        if entry_meta.file_type().is_symlink() {
            return Err(CheckpointError::BoundaryViolation(format!(
                "symlink forbidden inside checkpoint boundary: {}",
                path.display()
            )));
        }
        if entry_meta.is_dir() {
            collect_relative_files(root, &path, out)?;
        } else if entry_meta.is_file() {
            let rel = path.strip_prefix(root).map_err(|_| {
                CheckpointError::BoundaryViolation(format!(
                    "path escaped root boundary: {}",
                    path.display()
                ))
            })?;
            out.push(rel.to_path_buf());
        } else {
            return Err(CheckpointError::BoundaryViolation(format!(
                "special non-regular file forbidden inside checkpoint boundary: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Computes a deterministic SHA-256 digest covering every relative path and file byte in `dir`.
/// Refuses symlinks and special device files (`DENY on miss`).
pub fn hash_directory_tree(dir: &Path) -> Result<(String, usize), CheckpointError> {
    if !dir.exists() {
        let mut h = Sha256::new();
        h.update(EMPTY_TREE_SENTINEL_PREFIX.as_bytes());
        return Ok((encode_lower_hex(&h.finalize()), 0));
    }
    let mut files = Vec::new();
    collect_relative_files(dir, dir, &mut files)?;
    files.sort();

    let mut hasher = Sha256::new();
    hasher.update(EMPTY_TREE_SENTINEL_PREFIX.as_bytes());
    for rel in &files {
        let rel_str = rel.to_string_lossy();
        let full = dir.join(rel);
        let bytes = fs::read(&full).map_err(io_err("read", &full))?;
        hasher.update(
            u64::try_from(rel_str.len())
                .unwrap_or(u64::MAX)
                .to_be_bytes(),
        );
        hasher.update(rel_str.as_bytes());
        hasher.update(u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_be_bytes());
        hasher.update(&bytes);
    }
    Ok((encode_lower_hex(&hasher.finalize()), files.len()))
}

fn copy_tree_strict(src: &Path, dst: &Path) -> Result<usize, CheckpointError> {
    let mut files = Vec::new();
    collect_relative_files(src, src, &mut files)?;
    files.sort();

    ensure_private_dir(dst)?;
    for rel in &files {
        let src_file = src.join(rel);
        let dst_file = dst.join(rel);
        if let Some(parent) = dst_file.parent() {
            ensure_private_dir(parent)?;
        }
        let bytes = fs::read(&src_file).map_err(io_err("read", &src_file))?;
        fs::write(&dst_file, &bytes).map_err(io_err("write", &dst_file))?;
    }
    Ok(files.len())
}

fn clear_directory_contents(dir: &Path) -> Result<(), CheckpointError> {
    if !dir.exists() {
        return ensure_private_dir(dir);
    }
    let meta = fs::symlink_metadata(dir).map_err(io_err("stat", dir))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CheckpointError::BoundaryViolation(format!(
            "target restore workspace is not a real directory: {}",
            dir.display()
        )));
    }
    for entry in fs::read_dir(dir).map_err(io_err("read_dir", dir))? {
        let entry = entry.map_err(io_err("read_dir entry", dir))?;
        let p = entry.path();
        let em = fs::symlink_metadata(&p).map_err(io_err("stat", &p))?;
        if em.is_dir() && !em.file_type().is_symlink() {
            fs::remove_dir_all(&p).map_err(io_err("remove_dir_all", &p))?;
        } else {
            fs::remove_file(&p).map_err(io_err("remove_file", &p))?;
        }
    }
    Ok(())
}

/// Verifies a signed checkpoint or snapshot bundle in full BEFORE any restore or branch:
/// 1. Refuses symlinks on bundle, manifest, workspace and gVisor image directories.
/// 2. Validates schema version, identifiers and signature algorithm tag.
/// 3. Checks optional pinned verifying key (`expected_pubkey_hex`).
/// 4. Verifies the signature over the canonical manifest transcript via `verifier`.
/// 5. Recomputes deterministic SHA-256 digests over `workspace/` and `gvisor-image/`.
pub fn verify_checkpoint_bundle(
    bundle_dir: &Path,
    expected_pubkey_hex: Option<&str>,
    verifier: &dyn CheckpointSigner,
) -> Result<CheckpointManifest, CheckpointError> {
    let dir_meta = fs::symlink_metadata(bundle_dir).map_err(io_err("stat", bundle_dir))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(CheckpointError::BoundaryViolation(format!(
            "checkpoint bundle is not a real directory: {}",
            bundle_dir.display()
        )));
    }
    let manifest_path = bundle_dir.join("manifest.json");
    let m_meta = fs::symlink_metadata(&manifest_path).map_err(io_err("stat", &manifest_path))?;
    if m_meta.file_type().is_symlink() || !m_meta.is_file() {
        return Err(CheckpointError::BoundaryViolation(format!(
            "manifest.json is missing or symlink at {}",
            manifest_path.display()
        )));
    }
    let raw = fs::read_to_string(&manifest_path).map_err(io_err("read", &manifest_path))?;
    let manifest: CheckpointManifest = serde_json::from_str(&raw)?;

    if manifest.schema_version != CHECKPOINT_SCHEMA_VERSION {
        return Err(CheckpointError::IntegrityViolation(format!(
            "unsupported checkpoint schema_version '{}'",
            manifest.schema_version
        )));
    }
    validate_checkpoint_id("checkpoint_id", &manifest.checkpoint_id)?;
    validate_checkpoint_id("session_id", &manifest.session_id)?;
    if manifest.signer_algorithm != verifier.algorithm() {
        return Err(CheckpointError::IntegrityViolation(format!(
            "signer_algorithm '{}' does not match verifier '{}'",
            manifest.signer_algorithm,
            verifier.algorithm()
        )));
    }
    if let Some(expected_pk) = expected_pubkey_hex {
        if manifest.signer_public_key_hex != expected_pk {
            return Err(CheckpointError::IntegrityViolation(
                "checkpoint signer public key does not match pinned key".to_string(),
            ));
        }
    }

    let transcript = manifest.canonical_transcript();
    verifier.verify(
        &manifest.signer_public_key_hex,
        &transcript,
        &manifest.signature_hex,
    )?;

    let ws_dir = bundle_dir.join("workspace");
    if !ws_dir.exists() {
        return Err(CheckpointError::IntegrityViolation(
            "checkpoint workspace directory missing".to_string(),
        ));
    }
    let (actual_ws_sha, _) = hash_directory_tree(&ws_dir)?;
    if actual_ws_sha != manifest.workspace_tree_sha256 {
        return Err(CheckpointError::IntegrityViolation(format!(
            "workspace tree SHA-256 mismatch: expected {}, actual {actual_ws_sha}",
            manifest.workspace_tree_sha256
        )));
    }

    let img_dir = bundle_dir.join("gvisor-image");
    if manifest.has_gvisor_image && !img_dir.exists() {
        return Err(CheckpointError::IntegrityViolation(
            "gvisor-image directory missing while has_gvisor_image=true".to_string(),
        ));
    }
    let (actual_img_sha, _) = hash_directory_tree(&img_dir)?;
    if actual_img_sha != manifest.gvisor_image_sha256 {
        return Err(CheckpointError::IntegrityViolation(format!(
            "gvisor-image tree SHA-256 mismatch: expected {}, actual {actual_img_sha}",
            manifest.gvisor_image_sha256
        )));
    }

    Ok(manifest)
}

#[allow(clippy::too_many_arguments)]
fn build_signed_bundle(
    session_id: &str,
    checkpoint_id: &str,
    parent_checkpoint_id: Option<&str>,
    kind: CheckpointKind,
    plan_digest: &str,
    workspace_dir: &Path,
    bundle_dir: &Path,
    live: Option<&LiveContainerRef<'_>>,
    signer: &dyn CheckpointSigner,
    audit_log_path: Option<&Path>,
) -> Result<(CheckpointManifest, usize), CheckpointError> {
    validate_checkpoint_id("session_id", session_id)?;
    validate_checkpoint_id("checkpoint_id", checkpoint_id)?;
    if let Some(parent) = parent_checkpoint_id {
        validate_checkpoint_id("parent_checkpoint_id", parent)?;
    }
    if bundle_dir.exists() {
        return Err(CheckpointError::BoundaryViolation(format!(
            "checkpoint bundle already exists at {}",
            bundle_dir.display()
        )));
    }

    ensure_private_dir(bundle_dir)?;
    let bundle_ws = bundle_dir.join("workspace");
    let workspace_files = copy_tree_strict(workspace_dir, &bundle_ws)?;
    let (workspace_tree_sha256, _) = hash_directory_tree(&bundle_ws)?;

    let img_dir = bundle_dir.join("gvisor-image");
    let has_gvisor_image = if let Some(live_ref) = live {
        ensure_private_dir(&img_dir)?;
        runsc_checkpoint_image(
            live_ref.runsc,
            live_ref.state_root,
            live_ref.container_id,
            &img_dir,
        )?;
        true
    } else {
        false
    };
    let (gvisor_image_sha256, _) = hash_directory_tree(&img_dir)?;

    let mut manifest = CheckpointManifest {
        schema_version: CHECKPOINT_SCHEMA_VERSION.to_string(),
        checkpoint_id: checkpoint_id.to_string(),
        session_id: session_id.to_string(),
        parent_checkpoint_id: parent_checkpoint_id.map(ToString::to_string),
        kind,
        plan_digest: plan_digest.to_string(),
        workspace_tree_sha256,
        gvisor_image_sha256,
        has_gvisor_image,
        live_sandbox_ram_mib: 0.0,
        created_unix_ms: now_unix_ms(),
        signer_algorithm: signer.algorithm().to_string(),
        signer_public_key_hex: signer.public_key_hex().to_string(),
        signature_hex: String::new(),
    };
    let transcript = manifest.canonical_transcript();
    manifest.signature_hex = signer.sign(&transcript)?;

    let bytes = serde_json::to_vec_pretty(&manifest)?;
    write_private_file_atomic(&bundle_dir.join("manifest.json"), &bytes)?;

    if let Some(log_path) = audit_log_path {
        let mut log = AuditLog::open(log_path)?;
        let _ = log.append(
            manifest.created_unix_ms,
            &json!({
                "kind": format!("checkpoint_{}", kind.as_str()),
                "session_id": session_id,
                "checkpoint_id": checkpoint_id,
                "workspace_tree_sha256": manifest.workspace_tree_sha256,
                "gvisor_image_sha256": manifest.gvisor_image_sha256,
                "live_sandbox_ram_mib": manifest.live_sandbox_ram_mib,
            }),
        )?;
    }

    Ok((manifest, workspace_files))
}

/// Pauses and hibernates a CAW session into a signed checkpoint bundle (`0.0` MiB live sandbox RAM).
#[allow(clippy::too_many_arguments)]
pub fn pause_session(
    session_id: &str,
    checkpoint_id: &str,
    plan_digest: &str,
    workspace_dir: &Path,
    bundle_dir: &Path,
    live: Option<&LiveContainerRef<'_>>,
    signer: &dyn CheckpointSigner,
    audit_log_path: Option<&Path>,
) -> Result<PauseReceipt, CheckpointError> {
    let (manifest, workspace_files) = build_signed_bundle(
        session_id,
        checkpoint_id,
        None,
        CheckpointKind::HibernatePause,
        plan_digest,
        workspace_dir,
        bundle_dir,
        live,
        signer,
        audit_log_path,
    )?;
    Ok(PauseReceipt {
        live_sandbox_ram_mib: manifest.live_sandbox_ram_mib,
        manifest,
        bundle_dir: bundle_dir.to_path_buf(),
        workspace_files,
    })
}

/// Creates a signed immutable point-in-time snapshot bundle for one-to-many branching.
#[allow(clippy::too_many_arguments)]
pub fn snapshot_session(
    session_id: &str,
    snapshot_id: &str,
    plan_digest: &str,
    workspace_dir: &Path,
    snapshot_bundle_dir: &Path,
    live: Option<&LiveContainerRef<'_>>,
    signer: &dyn CheckpointSigner,
    audit_log_path: Option<&Path>,
) -> Result<CheckpointManifest, CheckpointError> {
    let (manifest, _) = build_signed_bundle(
        session_id,
        snapshot_id,
        None,
        CheckpointKind::ImmutableSnapshot,
        plan_digest,
        workspace_dir,
        snapshot_bundle_dir,
        live,
        signer,
        audit_log_path,
    )?;
    Ok(manifest)
}

/// Verifies a signed checkpoint bundle BEFORE restoring `target_workspace` and optional gVisor image.
pub fn resume_session(
    bundle_dir: &Path,
    target_workspace: &Path,
    expected_pubkey_hex: Option<&str>,
    verifier: &dyn CheckpointSigner,
    live_restore: Option<&LiveRestoreTarget<'_>>,
    audit_log_path: Option<&Path>,
) -> Result<ResumeReceipt, CheckpointError> {
    let manifest = verify_checkpoint_bundle(bundle_dir, expected_pubkey_hex, verifier)?;

    clear_directory_contents(target_workspace)?;
    let restored_files = copy_tree_strict(&bundle_dir.join("workspace"), target_workspace)?;
    let (restored_tree_sha256, _) = hash_directory_tree(target_workspace)?;
    if restored_tree_sha256 != manifest.workspace_tree_sha256 {
        return Err(CheckpointError::IntegrityViolation(format!(
            "post-restore workspace SHA-256 mismatch: expected {}, actual {restored_tree_sha256}",
            manifest.workspace_tree_sha256
        )));
    }

    let gvisor_restored = if let Some(target) = live_restore {
        if !manifest.has_gvisor_image {
            return Err(CheckpointError::IntegrityViolation(
                "live gVisor restore requested but bundle has_gvisor_image=false".to_string(),
            ));
        }
        runsc_restore_image(
            target.runsc,
            target.state_root,
            target.bundle_dir,
            target.container_id,
            &bundle_dir.join("gvisor-image"),
        )?;
        true
    } else {
        false
    };

    if let Some(log_path) = audit_log_path {
        let mut log = AuditLog::open(log_path)?;
        let _ = log.append(
            now_unix_ms(),
            &json!({
                "kind": "checkpoint_resume",
                "session_id": manifest.session_id,
                "checkpoint_id": manifest.checkpoint_id,
                "restored_tree_sha256": restored_tree_sha256,
                "gvisor_restored": gvisor_restored,
            }),
        )?;
    }

    Ok(ResumeReceipt {
        manifest,
        restored_workspace: target_workspace.to_path_buf(),
        restored_tree_sha256,
        restored_files,
        gvisor_restored,
    })
}

/// Spawns one isolated branch workspace from an immutable signed snapshot without mutating the parent.
#[allow(clippy::too_many_arguments)]
pub fn branch_from_snapshot(
    snapshot_bundle_dir: &Path,
    branch_id: &str,
    branch_workspace: &Path,
    branch_bundle_dir: &Path,
    expected_parent_pubkey_hex: Option<&str>,
    signer: &dyn CheckpointSigner,
    audit_log_path: Option<&Path>,
) -> Result<BranchReceipt, CheckpointError> {
    validate_checkpoint_id("branch_id", branch_id)?;
    let parent_manifest =
        verify_checkpoint_bundle(snapshot_bundle_dir, expected_parent_pubkey_hex, signer)?;
    if parent_manifest.kind != CheckpointKind::ImmutableSnapshot {
        return Err(CheckpointError::IntegrityViolation(format!(
            "branch parent '{}' must be immutable_snapshot, got {}",
            parent_manifest.checkpoint_id,
            parent_manifest.kind.as_str()
        )));
    }
    if branch_workspace.exists() {
        let mut entries =
            fs::read_dir(branch_workspace).map_err(io_err("read_dir", branch_workspace))?;
        if entries.next().is_some() {
            return Err(CheckpointError::BoundaryViolation(format!(
                "branch workspace must be new or empty: {}",
                branch_workspace.display()
            )));
        }
    }

    let materialized_files =
        copy_tree_strict(&snapshot_bundle_dir.join("workspace"), branch_workspace)?;
    let (branch_ws_sha, _) = hash_directory_tree(branch_workspace)?;
    if branch_ws_sha != parent_manifest.workspace_tree_sha256 {
        return Err(CheckpointError::IntegrityViolation(
            "materialized branch workspace digest diverged from immutable parent snapshot"
                .to_string(),
        ));
    }

    let (branch_manifest, _) = build_signed_bundle(
        &parent_manifest.session_id,
        branch_id,
        Some(&parent_manifest.checkpoint_id),
        CheckpointKind::BranchSeed,
        &parent_manifest.plan_digest,
        branch_workspace,
        branch_bundle_dir,
        None,
        signer,
        audit_log_path,
    )?;

    let rechecked_parent =
        verify_checkpoint_bundle(snapshot_bundle_dir, expected_parent_pubkey_hex, signer)?;

    Ok(BranchReceipt {
        branch_id: branch_id.to_string(),
        parent_snapshot_id: rechecked_parent.checkpoint_id,
        branch_workspace: branch_workspace.to_path_buf(),
        branch_manifest,
        parent_snapshot_tree_sha256: rechecked_parent.workspace_tree_sha256,
        materialized_files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("aep-caw-cp-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        let _ = fs::create_dir_all(&p);
        p
    }

    #[test]
    fn pause_resume_and_single_byte_tamper_refusal() {
        let root = temp_dir("pause-resume");
        let ws = root.join("workspace");
        let bundle = root.join("cp-01");
        let restored = root.join("restored-ws");
        let audit = root.join("audit.jsonl");
        let _ = fs::create_dir_all(ws.join("src"));
        let _ = fs::write(ws.join("src/main.rs"), b"fn main() { println!(\"ok\"); }\n");
        let _ = fs::write(ws.join("README.txt"), b"hibernated state\n");

        let signer = KeyedSha256CheckpointSigner::from_bytes([0x42u8; 32]);
        let pause = pause_session(
            "sess-01",
            "cp-01",
            "sha256:plan-digest-01",
            &ws,
            &bundle,
            None,
            &signer,
            Some(&audit),
        );
        assert!(pause.is_ok());
        let Ok(pause) = pause else { return };
        assert_eq!(pause.live_sandbox_ram_mib, 0.0);
        assert_eq!(pause.workspace_files, 2);

        let resume = resume_session(
            &bundle,
            &restored,
            Some(signer.public_key_hex()),
            &signer,
            None,
            Some(&audit),
        );
        assert!(resume.is_ok());
        let Ok(resume) = resume else { return };
        assert_eq!(resume.restored_files, 2);
        assert_eq!(
            resume.restored_tree_sha256,
            pause.manifest.workspace_tree_sha256
        );
        assert!(crate::audit::verify(&audit).is_ok());

        let mut tampered = fs::read(bundle.join("workspace/README.txt")).unwrap_or_default();
        if let Some(first) = tampered.first_mut() {
            *first ^= 0x01;
        }
        let _ = fs::write(bundle.join("workspace/README.txt"), &tampered);
        let tampered_ws = root.join("tampered-ws");
        assert!(resume_session(
            &bundle,
            &tampered_ws,
            Some(signer.public_key_hex()),
            &signer,
            None,
            None
        )
        .is_err());
        assert!(!tampered_ws.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn immutable_snapshot_spawns_isolated_one_to_many_parallel_branches() {
        let root = temp_dir("branching");
        let ws = root.join("workspace");
        let snap = root.join("snap-root");
        let _ = fs::create_dir_all(&ws);
        let _ = fs::write(ws.join("state.txt"), b"v1-clean\n");

        let signer = KeyedSha256CheckpointSigner::from_bytes([0x19u8; 32]);
        let snap_res = snapshot_session(
            "sess-branch",
            "snap-01",
            "sha256:plan-b",
            &ws,
            &snap,
            None,
            &signer,
            None,
        );
        assert!(snap_res.is_ok());
        let Ok(snap_manifest) = snap_res else { return };

        let b1_ws = root.join("branch-a-ws");
        let b2_ws = root.join("branch-b-ws");
        let b1 = branch_from_snapshot(
            &snap,
            "branch-a",
            &b1_ws,
            &root.join("branch-a-meta"),
            Some(signer.public_key_hex()),
            &signer,
            None,
        );
        let b2 = branch_from_snapshot(
            &snap,
            "branch-b",
            &b2_ws,
            &root.join("branch-b-meta"),
            Some(signer.public_key_hex()),
            &signer,
            None,
        );
        assert!(b1.is_ok() && b2.is_ok());

        let _ = fs::write(b1_ws.join("state.txt"), b"branch-a-mutation\n");
        let b2_bytes = fs::read(b2_ws.join("state.txt")).unwrap_or_default();
        assert_eq!(b2_bytes, b"v1-clean\n");
        let rechecked = verify_checkpoint_bundle(&snap, Some(signer.public_key_hex()), &signer);
        assert!(rechecked.is_ok());
        if let Ok(m) = rechecked {
            assert_eq!(m.workspace_tree_sha256, snap_manifest.workspace_tree_sha256);
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn tamper_sweep_refuses_mutated_manifest_signature_gvisor_image_and_symlink() {
        let root = temp_dir("tamper-sweep");
        let ws = root.join("workspace");
        let bundle = root.join("cp-signed");
        let _ = fs::create_dir_all(&ws);
        let _ = fs::write(ws.join("alpha.txt"), b"trusted-payload\n");

        let signer = KeyedSha256CheckpointSigner::from_bytes([0x33u8; 32]);
        let other_signer = KeyedSha256CheckpointSigner::from_bytes([0x77u8; 32]);
        let paused = pause_session(
            "sess-sweep",
            "cp-sweep",
            "sha256:plan-sweep",
            &ws,
            &bundle,
            None,
            &signer,
            None,
        );
        assert!(paused.is_ok());

        assert!(branch_from_snapshot(
            &bundle,
            "br-bad",
            &root.join("br-bad-ws"),
            &root.join("br-bad-meta"),
            Some(signer.public_key_hex()),
            &signer,
            None,
        )
        .is_err());

        assert!(verify_checkpoint_bundle(
            &bundle,
            Some(other_signer.public_key_hex()),
            &other_signer
        )
        .is_err());

        let manifest_path = bundle.join("manifest.json");
        let orig_manifest = fs::read_to_string(&manifest_path).unwrap_or_default();
        if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&orig_manifest) {
            if let Some(sig) = val.get("signature_hex").and_then(|v| v.as_str()) {
                let mut mutated = sig.to_string();
                let replacement = if mutated.starts_with('0') { '1' } else { '0' };
                mutated.replace_range(0..1, &replacement.to_string());
                val["signature_hex"] = serde_json::Value::String(mutated);
                let _ = fs::write(
                    &manifest_path,
                    serde_json::to_vec_pretty(&val).unwrap_or_default(),
                );
                assert!(
                    verify_checkpoint_bundle(&bundle, Some(signer.public_key_hex()), &signer)
                        .is_err()
                );
            }
        }
        let _ = fs::write(&manifest_path, &orig_manifest);
        assert!(verify_checkpoint_bundle(&bundle, Some(signer.public_key_hex()), &signer).is_ok());

        let mutated_plan = orig_manifest.replace("sha256:plan-sweep", "sha256:plan-sweeq");
        let _ = fs::write(&manifest_path, &mutated_plan);
        assert!(verify_checkpoint_bundle(&bundle, Some(signer.public_key_hex()), &signer).is_err());
        let _ = fs::write(&manifest_path, &orig_manifest);

        let img_dir = bundle.join("gvisor-image");
        let _ = fs::create_dir_all(&img_dir);
        let _ = fs::write(img_dir.join("pages.img"), b"forged-memory-page");
        assert!(verify_checkpoint_bundle(&bundle, Some(signer.public_key_hex()), &signer).is_err());
        let _ = fs::remove_dir_all(&img_dir);
        assert!(verify_checkpoint_bundle(&bundle, Some(signer.public_key_hex()), &signer).is_ok());

        let _ = std::os::unix::fs::symlink("/etc/hosts", bundle.join("workspace/escape-link"));
        assert!(verify_checkpoint_bundle(&bundle, Some(signer.public_key_hex()), &signer).is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
