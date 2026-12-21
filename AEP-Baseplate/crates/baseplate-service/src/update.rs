//! ML-DSA-65 signed self-update verification and atomic binary replacement.
//!
//! An update archive (`.nlab-update`) is a tar archive containing exactly three plain files:
//! `update.toml`, `payload.bin` and `signature.bin`.
//! The signed message binds `UPDATE_SIGNATURE_DOMAIN`, the SHA-256 of `update.toml` and the
//! SHA-256 of `payload.bin`. Any missing signature, unknown publisher key, tampered manifest or
//! payload, target mismatch or version downgrade is refused with DENY on miss before touching disk.

use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

use baseplate_bundle::{PublisherKey, TrustedKey};
use ml_dsa::signature::{SignatureEncoding, Signer, Verifier};
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Seed, Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const UPDATE_SIGNATURE_DOMAIN: &[u8] = b"aep-baseplate-update-v1\n";
pub const UPDATE_SCHEMA: &str = "nlab-update.v1";

const MANIFEST_ENTRY: &str = "update.toml";
const PAYLOAD_ENTRY: &str = "payload.bin";
const SIGNATURE_ENTRY: &str = "signature.bin";
const MAX_MANIFEST: u64 = 64 * 1024;
const MAX_PAYLOAD: u64 = 256 * 1024 * 1024;
const MAX_SIGNATURE: u64 = 16 * 1024;

/// Why a self-update package is refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum UpdateError {
    #[error("the file is not a valid NLA Baseplate update archive: {0}")]
    Format(String),
    #[error("the update carries no signature")]
    Unsigned,
    #[error("the update publisher key {0} is not trusted on this computer")]
    UnknownPublisher(String),
    #[error("the update signature does not match the payload")]
    BadSignature,
    #[error("the update manifest is not valid: {0}")]
    InvalidManifest(String),
    #[error("the update payload digest or size does not match the signed manifest")]
    DigestMismatch,
    #[error("the update targets {actual}, expected {expected}")]
    TargetMismatch { expected: String, actual: String },
    #[error("update version {candidate} is not newer than current version {current}")]
    DowngradeNotAllowed { current: String, candidate: String },
    #[error("{0}")]
    Io(String),
}

impl From<std::io::Error> for UpdateError {
    fn from(err: std::io::Error) -> Self {
        UpdateError::Io(err.to_string())
    }
}

/// Signed metadata describing one Baseplate self-update release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateManifest {
    pub schema: String,
    pub version: String,
    pub target: String,
    pub publisher: String,
    pub key_id: String,
    pub payload_sha256: String,
    pub payload_size: u64,
}

impl UpdateManifest {
    pub fn for_payload(
        version: impl Into<String>,
        target: impl Into<String>,
        publisher: impl Into<String>,
        key_id: impl Into<String>,
        payload: &[u8],
    ) -> Self {
        Self {
            schema: UPDATE_SCHEMA.into(),
            version: version.into(),
            target: target.into(),
            publisher: publisher.into(),
            key_id: key_id.into(),
            payload_sha256: hex::encode(Sha256::digest(payload)),
            payload_size: payload.len() as u64,
        }
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, UpdateError> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| UpdateError::InvalidManifest("manifest is not UTF-8".into()))?;
        let manifest: Self =
            toml::from_str(text).map_err(|e| UpdateError::InvalidManifest(e.to_string()))?;
        manifest.check()?;
        Ok(manifest)
    }

    pub fn check(&self) -> Result<(), UpdateError> {
        if self.schema != UPDATE_SCHEMA {
            return Err(UpdateError::InvalidManifest(format!(
                "unknown schema {}, expected {UPDATE_SCHEMA}",
                self.schema
            )));
        }
        parse_semver(&self.version)?;
        if self.target.trim().is_empty() || self.target.len() > 64 {
            return Err(UpdateError::InvalidManifest(
                "target must have 1 to 64 characters".into(),
            ));
        }
        if self.publisher.trim().is_empty() || self.publisher.len() > 128 {
            return Err(UpdateError::InvalidManifest(
                "publisher must have 1 to 128 characters".into(),
            ));
        }
        if self.key_id.len() != 16 || !self.key_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(UpdateError::InvalidManifest(
                "key_id must be 16 hex characters".into(),
            ));
        }
        if self.payload_sha256.len() != 64
            || !self.payload_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(UpdateError::InvalidManifest(
                "payload_sha256 must be 64 hex characters".into(),
            ));
        }
        if self.payload_size == 0 {
            return Err(UpdateError::InvalidManifest(
                "payload_size must be positive".into(),
            ));
        }
        Ok(())
    }

    pub fn to_toml(&self) -> String {
        toml::to_string(self).expect("update manifest always serializes")
    }
}

/// A parsed self-update archive (not trusted until [`SignedUpdate::verify`] succeeds).
#[derive(Debug, Clone)]
pub struct SignedUpdate {
    pub manifest_bytes: Vec<u8>,
    pub manifest: UpdateManifest,
    pub payload: Vec<u8>,
    pub signature: Option<Vec<u8>>,
}

/// Receipt produced after an update passes verification and atomic installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateReceipt {
    pub version: String,
    pub target: String,
    pub key_id: String,
    pub payload_sha256: String,
    pub installed_path: PathBuf,
    pub backup_path: Option<PathBuf>,
}

/// Canonical message signed by ML-DSA-65 for self-updates.
pub fn update_message(manifest: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(UPDATE_SIGNATURE_DOMAIN.len() + 64);
    message.extend_from_slice(UPDATE_SIGNATURE_DOMAIN);
    message.extend_from_slice(&Sha256::digest(manifest));
    message.extend_from_slice(&Sha256::digest(payload));
    message
}

/// Build and ML-DSA-65 sign a self-update archive.
pub fn pack_update(
    manifest: &UpdateManifest,
    payload: &[u8],
    key: &PublisherKey,
) -> Result<Vec<u8>, UpdateError> {
    manifest.check()?;
    if manifest.key_id != key.public().key_id() {
        return Err(UpdateError::InvalidManifest(format!(
            "manifest key_id {} does not match signing key {}",
            manifest.key_id,
            key.public().key_id()
        )));
    }
    let actual_sha = hex::encode(Sha256::digest(payload));
    if actual_sha != manifest.payload_sha256 || payload.len() as u64 != manifest.payload_size {
        return Err(UpdateError::DigestMismatch);
    }
    let manifest_bytes = manifest.to_toml().into_bytes();
    let msg = update_message(&manifest_bytes, payload);
    let seed = Seed::try_from(key.seed())
        .map_err(|_| UpdateError::InvalidManifest("invalid 32-byte ML-DSA seed".into()))?;
    let signing_key = SigningKey::<MlDsa65>::from_seed(&seed);
    let sig: Signature<MlDsa65> = signing_key.sign(&msg);
    pack_raw(&manifest_bytes, payload, Some(&sig.to_bytes()))
}

/// Pack an unsigned or custom-signature archive (useful for negative refusal tests).
pub fn pack_raw(
    manifest_bytes: &[u8],
    payload: &[u8],
    signature: Option<&[u8]>,
) -> Result<Vec<u8>, UpdateError> {
    let mut out = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut out);
        append_file(&mut builder, MANIFEST_ENTRY, manifest_bytes)?;
        append_file(&mut builder, PAYLOAD_ENTRY, payload)?;
        if let Some(sig) = signature {
            append_file(&mut builder, SIGNATURE_ENTRY, sig)?;
        }
        builder
            .finish()
            .map_err(|e| UpdateError::Format(e.to_string()))?;
    }
    Ok(out)
}

impl SignedUpdate {
    /// Parse an update tar archive without trusting it yet.
    pub fn read(bytes: &[u8]) -> Result<Self, UpdateError> {
        let mut archive = tar::Archive::new(Cursor::new(bytes));
        let mut manifest_bytes = None;
        let mut payload = None;
        let mut signature = None;
        let entries = archive
            .entries()
            .map_err(|e| UpdateError::Format(e.to_string()))?;
        for entry in entries {
            let entry = entry.map_err(|e| UpdateError::Format(e.to_string()))?;
            if !entry.header().entry_type().is_file() {
                return Err(UpdateError::Format(
                    "archive holds an entry that is not a plain file".into(),
                ));
            }
            let path = entry
                .path()
                .map_err(|e| UpdateError::Format(e.to_string()))?;
            let name = path.to_string_lossy().to_string();
            let (slot, limit) = match name.as_str() {
                MANIFEST_ENTRY => (&mut manifest_bytes, MAX_MANIFEST),
                PAYLOAD_ENTRY => (&mut payload, MAX_PAYLOAD),
                SIGNATURE_ENTRY => (&mut signature, MAX_SIGNATURE),
                other => {
                    return Err(UpdateError::Format(format!(
                        "archive holds unknown entry {other}"
                    )))
                }
            };
            if slot.is_some() {
                return Err(UpdateError::Format(format!(
                    "archive holds duplicate entry {name}"
                )));
            }
            let size = entry.size();
            if size > limit {
                return Err(UpdateError::Format(format!(
                    "entry {name} exceeds size limit"
                )));
            }
            let mut data = Vec::with_capacity(size as usize);
            entry
                .take(limit + 1)
                .read_to_end(&mut data)
                .map_err(|e| UpdateError::Format(e.to_string()))?;
            if data.len() as u64 > limit {
                return Err(UpdateError::Format(format!(
                    "entry {name} exceeds size limit"
                )));
            }
            *slot = Some(data);
        }
        let manifest_bytes =
            manifest_bytes.ok_or_else(|| UpdateError::Format("missing update.toml".into()))?;
        let payload = payload.ok_or_else(|| UpdateError::Format("missing payload.bin".into()))?;
        let manifest = UpdateManifest::parse(&manifest_bytes)?;
        Ok(Self {
            manifest_bytes,
            manifest,
            payload,
            signature,
        })
    }

    /// Verify ML-DSA-65 signature, publisher trust, payload digest, target and version monotonicity.
    pub fn verify(
        &self,
        trusted: &[TrustedKey],
        current_version: &str,
        current_target: &str,
    ) -> Result<(), UpdateError> {
        let sig_bytes = self.signature.as_deref().ok_or(UpdateError::Unsigned)?;
        let key = trusted
            .iter()
            .find(|k| k.key_id() == self.manifest.key_id)
            .ok_or_else(|| UpdateError::UnknownPublisher(self.manifest.key_id.clone()))?;
        let msg = update_message(&self.manifest_bytes, &self.payload);
        if !verify_mldsa(key, &msg, sig_bytes) {
            return Err(UpdateError::BadSignature);
        }
        let actual_sha = hex::encode(Sha256::digest(&self.payload));
        if actual_sha != self.manifest.payload_sha256
            || self.payload.len() as u64 != self.manifest.payload_size
        {
            return Err(UpdateError::DigestMismatch);
        }
        if self.manifest.target != current_target {
            return Err(UpdateError::TargetMismatch {
                expected: current_target.to_string(),
                actual: self.manifest.target.clone(),
            });
        }
        let cur = parse_semver(current_version)?;
        let cand = parse_semver(&self.manifest.version)?;
        if cand <= cur {
            return Err(UpdateError::DowngradeNotAllowed {
                current: current_version.to_string(),
                candidate: self.manifest.version.clone(),
            });
        }
        Ok(())
    }
}

/// Verify and atomically apply a signed self-update to `binary_path`.
/// Refuses invalid updates without touching `binary_path`.
pub fn apply_verified_update(
    archive_bytes: &[u8],
    trusted: &[TrustedKey],
    current_version: &str,
    current_target: &str,
    binary_path: &Path,
) -> Result<UpdateReceipt, UpdateError> {
    let update = SignedUpdate::read(archive_bytes)?;
    update.verify(trusted, current_version, current_target)?;

    if let Some(parent) = binary_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let staged = binary_path.with_extension("new");
    {
        use std::io::Write;
        let mut out = fs::File::create(&staged)?;
        out.write_all(&update.payload)?;
        out.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&staged)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&staged, perms)?;
    }

    // On Windows a running `.exe` cannot be overwritten in place, but it can be renamed aside
    // to a sibling `.bak` path before renaming the staged update into place.
    let backup = if binary_path.exists() {
        let bak = binary_path.with_extension("bak");
        if bak.exists() {
            let _ = fs::remove_file(&bak);
        }
        if fs::rename(binary_path, &bak).is_err() {
            fs::copy(binary_path, &bak)?;
            let _ = fs::remove_file(binary_path);
        }
        Some(bak)
    } else {
        None
    };

    if let Err(err) = fs::rename(&staged, binary_path) {
        let _ = fs::remove_file(&staged);
        if let Some(bak) = &backup {
            if fs::rename(bak, binary_path).is_err() {
                let _ = fs::copy(bak, binary_path);
            }
        }
        return Err(UpdateError::Io(format!(
            "failed to replace {}: {err}",
            binary_path.display()
        )));
    }

    Ok(UpdateReceipt {
        version: update.manifest.version,
        target: update.manifest.target,
        key_id: update.manifest.key_id,
        payload_sha256: update.manifest.payload_sha256,
        installed_path: binary_path.to_path_buf(),
        backup_path: backup,
    })
}

/// Canonical Rust target triple for the running host.
pub fn current_target_triple() -> &'static str {
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "x86_64-pc-windows-msvc"
    }
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        "aarch64-pc-windows-msvc"
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "aarch64-unknown-linux-gnu"
    }
    #[cfg(not(any(
        all(target_os = "windows", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
    )))]
    {
        "unknown"
    }
}

fn verify_mldsa(key: &TrustedKey, message: &[u8], signature: &[u8]) -> bool {
    let encoded = match EncodedVerifyingKey::<MlDsa65>::try_from(key.to_bytes().as_slice()) {
        Ok(enc) => enc,
        Err(_) => return false,
    };
    let vk = VerifyingKey::<MlDsa65>::decode(&encoded);
    match Signature::<MlDsa65>::try_from(signature) {
        Ok(sig) => vk.verify(message, &sig).is_ok(),
        Err(_) => false,
    }
}

fn append_file(
    builder: &mut tar::Builder<&mut Vec<u8>>,
    name: &str,
    data: &[u8],
) -> Result<(), UpdateError> {
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, name, data)
        .map_err(|e| UpdateError::Format(e.to_string()))
}

pub(crate) fn parse_semver(version: &str) -> Result<(u64, u64, u64), UpdateError> {
    let core = version.split('-').next().unwrap_or(version);
    let mut parts = core.split('.');
    let major = parts
        .next()
        .and_then(|p| p.parse::<u64>().ok())
        .ok_or_else(|| UpdateError::InvalidManifest(format!("invalid version {version:?}")))?;
    let minor = parts
        .next()
        .and_then(|p| p.parse::<u64>().ok())
        .ok_or_else(|| UpdateError::InvalidManifest(format!("invalid version {version:?}")))?;
    let patch = parts
        .next()
        .and_then(|p| p.parse::<u64>().ok())
        .ok_or_else(|| UpdateError::InvalidManifest(format!("invalid version {version:?}")))?;
    if parts.next().is_some() {
        return Err(UpdateError::InvalidManifest(format!(
            "invalid version {version:?}"
        )));
    }
    Ok((major, minor, patch))
}
