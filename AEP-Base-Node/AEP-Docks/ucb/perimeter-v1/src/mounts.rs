//! AEP 2.9 non-destructive dotfile-free local folder mounts and opaque `cap:secret:`
//! capability handles (`AEP-Components/gap/policies/reference/ux-local-mount-secrets.gap`).
//!
//! Enforces:
//! - Read-only (`ro`) and read-write (`rw`) host directory attachment without writing
//!   any hidden dotfiles (`.aep*`, etc.) into the user's host folder.
//! - Linux and Windows path containment rejecting `..` parent traversal, absolute/UNC/drive
//!   paths, NUL bytes, symlink escapes outside the canonical mount root and hidden dotfile
//!   writes.
//! - Opaque `cap:secret:<handle_id>` sealing where raw secret bytes never appear in agent
//!   prompts or logs and resolve only at an authorized Base Node host egress boundary.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroize;

/// Backing GAP v1.3 instruction address for mounts and opaque secret handles.
pub const MOUNT_POLICY_ADDRESS: &str = "dev.aep.ux/local-mount-secrets.v1";
/// Mandatory opaque prefix for sealed secret capability handles.
pub const SECRET_HANDLE_PREFIX: &str = "cap:secret:";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MountSecretError {
    #[error("DENY: empty field '{0}'")]
    EmptyField(&'static str),
    #[error("DENY: mount '{0}' already exists")]
    DuplicateMount(String),
    #[error("DENY: mount '{0}' not found")]
    MountNotFound(String),
    #[error("DENY: host mount root '{0}' is missing or not a directory")]
    InvalidHostRoot(String),
    #[error("DENY: path traversal or absolute path refused: '{0}'")]
    PathTraversalDenied(String),
    #[error("DENY: symlink escape outside canonical mount root: '{0}'")]
    SymlinkEscapeDenied(String),
    #[error("DENY: hidden dotfile write denied under non-destructive mount policy: '{0}'")]
    DotfileWriteDenied(String),
    #[error("DENY: write access refused on read-only mount '{0}'")]
    ReadOnlyMount(String),
    #[error("DENY: secret handle '{0}' must start with 'cap:secret:' and name a valid handle id")]
    InvalidSecretHandle(String),
    #[error("DENY: secret handle '{0}' not found")]
    SecretNotFound(String),
    #[error("DENY: unauthorized secret handle resolution for caller '{0}'")]
    UnauthorizedSecretResolution(String),
    #[error("DENY: IO error: {0}")]
    Io(String),
}

/// Access mode for a non-destructive local folder mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountMode {
    Ro,
    Rw,
}

/// Active local folder mount attached to an AEP Workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderMount {
    pub mount_id: String,
    pub workspace_id: String,
    pub canonical_root: PathBuf,
    pub mode: MountMode,
    pub inject_hidden_dotfiles: bool,
    pub secret_handles: Vec<String>,
}

/// Registry enforcing dotfile-free RO / RW local folder mounts and containment.
#[derive(Debug, Default)]
pub struct MountRegistry {
    mounts: BTreeMap<String, FolderMount>,
}

impl MountRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn list(&self) -> Vec<FolderMount> {
        self.mounts.values().cloned().collect()
    }

    pub fn get(&self, mount_id: &str) -> Option<&FolderMount> {
        self.mounts.get(mount_id)
    }

    /// Attach an existing Linux or Windows host directory without writing any
    /// hidden dotfiles into the directory.
    pub fn attach(
        &mut self,
        mount_id: impl Into<String>,
        workspace_id: impl Into<String>,
        host_path: &Path,
        mode: MountMode,
        secret_handles: Vec<String>,
    ) -> Result<FolderMount, MountSecretError> {
        let mount_id = mount_id.into();
        let workspace_id = workspace_id.into();
        if mount_id.trim().is_empty() {
            return Err(MountSecretError::EmptyField("mount_id"));
        }
        if workspace_id.trim().is_empty() {
            return Err(MountSecretError::EmptyField("workspace_id"));
        }
        if self.mounts.contains_key(&mount_id) {
            return Err(MountSecretError::DuplicateMount(mount_id));
        }
        if !host_path.is_dir() {
            return Err(MountSecretError::InvalidHostRoot(
                host_path.display().to_string(),
            ));
        }
        for handle in &secret_handles {
            validate_secret_handle_syntax(handle)?;
        }
        let canonical_root = fs::canonicalize(host_path)
            .map_err(|e| MountSecretError::Io(format!("canonicalize root: {e}")))?;

        let mount = FolderMount {
            mount_id: mount_id.clone(),
            workspace_id,
            canonical_root,
            mode,
            inject_hidden_dotfiles: false,
            secret_handles,
        };
        self.mounts.insert(mount_id, mount.clone());
        Ok(mount)
    }

    /// Detach (revoke) a mounted folder capability.
    pub fn detach(&mut self, mount_id: &str) -> Result<FolderMount, MountSecretError> {
        self.mounts
            .remove(mount_id)
            .ok_or_else(|| MountSecretError::MountNotFound(mount_id.to_string()))
    }

    /// Resolve a caller-supplied relative path inside a mounted folder with strict
    /// Linux + Windows traversal blocking, RO enforcement, hidden-dotfile write
    /// refusal and symlink escape denial (`DENY on miss`).
    pub fn resolve_path(
        &self,
        mount_id: &str,
        relative_path: &str,
        write_intent: bool,
    ) -> Result<PathBuf, MountSecretError> {
        let mount = self
            .mounts
            .get(mount_id)
            .ok_or_else(|| MountSecretError::MountNotFound(mount_id.to_string()))?;

        if write_intent && mount.mode == MountMode::Ro {
            return Err(MountSecretError::ReadOnlyMount(mount_id.to_string()));
        }

        let clean_rel = validate_relative_path_segments(relative_path, write_intent)?;
        let mut cursor = mount.canonical_root.clone();

        for seg in &clean_rel {
            cursor.push(seg);
            match fs::symlink_metadata(&cursor) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        let resolved = fs::canonicalize(&cursor).map_err(|_| {
                            MountSecretError::SymlinkEscapeDenied(cursor.display().to_string())
                        })?;
                        if !resolved.starts_with(&mount.canonical_root) {
                            return Err(MountSecretError::SymlinkEscapeDenied(
                                cursor.display().to_string(),
                            ));
                        }
                        cursor = resolved;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    // For a non-existent leaf on write, parent containment already verified.
                    // Continue pushing remaining segments (checked against dotfile/traversal above).
                }
                Err(e) => {
                    return Err(MountSecretError::Io(format!(
                        "symlink_metadata {}: {e}",
                        cursor.display()
                    )));
                }
            }
        }

        if cursor.exists() {
            let final_canon = fs::canonicalize(&cursor)
                .map_err(|_| MountSecretError::SymlinkEscapeDenied(cursor.display().to_string()))?;
            if !final_canon.starts_with(&mount.canonical_root) {
                return Err(MountSecretError::SymlinkEscapeDenied(
                    cursor.display().to_string(),
                ));
            }
            return Ok(final_canon);
        }

        if !cursor.starts_with(&mount.canonical_root) {
            return Err(MountSecretError::PathTraversalDenied(
                relative_path.to_string(),
            ));
        }
        Ok(cursor)
    }
}

/// Validate a relative path across both Linux (`/`) and Windows (`\`, drive letters, UNC)
/// path semantics, blocking traversal, absolute paths, NUL bytes and hidden dotfile writes.
pub fn validate_relative_path_segments(
    raw: &str,
    write_intent: bool,
) -> Result<Vec<String>, MountSecretError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(MountSecretError::PathTraversalDenied(raw.to_string()));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(MountSecretError::PathTraversalDenied(raw.to_string()));
    }
    // Reject Windows drive letters (e.g. "C:\..." or "C:foo") and alternate data streams (":").
    if raw.contains(':') {
        return Err(MountSecretError::PathTraversalDenied(raw.to_string()));
    }
    let normalized = raw.replace('\\', "/");
    let mut segments = Vec::new();
    for part in normalized.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(MountSecretError::PathTraversalDenied(raw.to_string()));
        }
        if write_intent && part.starts_with('.') {
            return Err(MountSecretError::DotfileWriteDenied(raw.to_string()));
        }
        segments.push(part.to_string());
    }
    if segments.is_empty() {
        return Err(MountSecretError::PathTraversalDenied(raw.to_string()));
    }
    // Double-check with std::path::Path components.
    for seg in &segments {
        let p = Path::new(seg);
        let mut comps = p.components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(_)), None) => {}
            _ => return Err(MountSecretError::PathTraversalDenied(raw.to_string())),
        }
    }
    Ok(segments)
}

/// Validate that a capability secret handle uses the canonical `cap:secret:<id>` syntax.
pub fn validate_secret_handle_syntax(handle: &str) -> Result<&str, MountSecretError> {
    let Some(rest) = handle.strip_prefix(SECRET_HANDLE_PREFIX) else {
        return Err(MountSecretError::InvalidSecretHandle(handle.to_string()));
    };
    if rest.is_empty()
        || !rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(MountSecretError::InvalidSecretHandle(handle.to_string()));
    }
    Ok(rest)
}

#[derive(Clone)]
struct SealedSecret {
    handle: String,
    allowed_callers: Vec<String>,
    raw_value: String,
    value_sha256: String,
}

impl fmt::Debug for SealedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedSecret")
            .field("handle", &self.handle)
            .field("allowed_callers", &self.allowed_callers)
            .field("value_sha256", &self.value_sha256)
            .field("raw_value", &"[REDACTED]")
            .finish()
    }
}

impl Drop for SealedSecret {
    fn drop(&mut self) {
        self.raw_value.zeroize();
    }
}

/// Public metadata for a sealed opaque secret handle (never exposes raw secret bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretHandleMetadata {
    pub handle: String,
    pub allowed_callers: Vec<String>,
    pub value_sha256: String,
}

/// Host-boundary broker sealing API keys and credentials behind opaque `cap:secret:`
/// handles so raw secret bytes never enter agent prompts or logs.
#[derive(Debug, Default)]
pub struct SecretHandleBroker {
    secrets: BTreeMap<String, SealedSecret>,
}

impl SecretHandleBroker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Seal a raw secret value under an opaque `cap:secret:<name>` handle.
    pub fn seal(
        &mut self,
        handle_name: &str,
        raw_value: impl Into<String>,
        allowed_callers: Vec<String>,
    ) -> Result<SecretHandleMetadata, MountSecretError> {
        let handle = if handle_name.starts_with(SECRET_HANDLE_PREFIX) {
            handle_name.to_string()
        } else {
            format!("{SECRET_HANDLE_PREFIX}{handle_name}")
        };
        validate_secret_handle_syntax(&handle)?;
        let raw_value = raw_value.into();
        if raw_value.is_empty() {
            return Err(MountSecretError::EmptyField("raw_value"));
        }
        if allowed_callers.is_empty() {
            return Err(MountSecretError::EmptyField("allowed_callers"));
        }
        let mut h = Sha256::new();
        h.update(raw_value.as_bytes());
        let digest = format!("sha256:{}", hex::encode(h.finalize()));
        let meta = SecretHandleMetadata {
            handle: handle.clone(),
            allowed_callers: allowed_callers.clone(),
            value_sha256: digest.clone(),
        };
        self.secrets.insert(
            handle.clone(),
            SealedSecret {
                handle,
                allowed_callers,
                raw_value,
                value_sha256: digest,
            },
        );
        Ok(meta)
    }

    pub fn list_handles(&self) -> Vec<SecretHandleMetadata> {
        self.secrets
            .values()
            .map(|s| SecretHandleMetadata {
                handle: s.handle.clone(),
                allowed_callers: s.allowed_callers.clone(),
                value_sha256: s.value_sha256.clone(),
            })
            .collect()
    }

    pub fn revoke(&mut self, handle: &str) -> Result<(), MountSecretError> {
        if self.secrets.remove(handle).is_none() {
            return Err(MountSecretError::SecretNotFound(handle.to_string()));
        }
        Ok(())
    }

    /// Resolve a `cap:secret:` handle strictly inside governed host egress for an
    /// authorized caller (`DENY on miss` for any agent prompt or unauthorized caller).
    pub fn resolve_for_governed_egress(
        &self,
        handle: &str,
        caller_id: &str,
    ) -> Result<String, MountSecretError> {
        validate_secret_handle_syntax(handle)?;
        let Some(entry) = self.secrets.get(handle) else {
            return Err(MountSecretError::SecretNotFound(handle.to_string()));
        };
        if !entry.allowed_callers.iter().any(|c| c == caller_id) {
            return Err(MountSecretError::UnauthorizedSecretResolution(
                caller_id.to_string(),
            ));
        }
        Ok(entry.raw_value.clone())
    }

    /// Redact any raw sealed secret value from agent prompts or logs, replacing raw
    /// bytes with its opaque `cap:secret:` handle reference.
    pub fn redact_prompt_or_log(&self, text: &str) -> String {
        let mut out = text.to_string();
        for entry in self.secrets.values() {
            if out.contains(&entry.raw_value) {
                let replacement = format!("[REDACTED:{}]", entry.handle);
                out = out.replace(&entry.raw_value, &replacement);
            }
        }
        out
    }

    /// True if `text` contains any sealed raw secret value (used as a hard leak guard).
    pub fn contains_raw_secret(&self, text: &str) -> bool {
        self.secrets
            .values()
            .any(|entry| text.contains(&entry.raw_value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn non_destructive_mount_stays_dotfile_free_and_blocks_escapes_and_ro_writes() {
        let root_dir = match tempdir() {
            Ok(d) => d,
            Err(e) => panic!("tempdir root: {e}"),
        };
        let outside_dir = match tempdir() {
            Ok(d) => d,
            Err(e) => panic!("tempdir outside: {e}"),
        };
        if let Err(e) = fs::write(root_dir.path().join("notes.txt"), b"hello") {
            panic!("write notes: {e}");
        }
        if let Err(e) = fs::write(outside_dir.path().join("secret.txt"), b"outside-secret") {
            panic!("write outside: {e}");
        }

        let mut reg = MountRegistry::new();
        let ro = match reg.attach(
            "mnt-ro",
            "ws-1",
            root_dir.path(),
            MountMode::Ro,
            vec![String::from("cap:secret:openai-key")],
        ) {
            Ok(m) => m,
            Err(e) => panic!("attach ro: {e}"),
        };
        assert!(!ro.inject_hidden_dotfiles);

        // Host directory must hold zero hidden dotfiles after attach.
        let dotfiles: Vec<String> = match fs::read_dir(root_dir.path()) {
            Ok(rd) => rd
                .filter_map(|e| e.ok())
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| n.starts_with('.'))
                .collect(),
            Err(e) => panic!("read_dir: {e}"),
        };
        assert!(
            dotfiles.is_empty(),
            "mount must not inject dotfiles: {dotfiles:?}"
        );

        // Valid read resolves cleanly.
        assert!(reg.resolve_path("mnt-ro", "notes.txt", false).is_ok());
        // Write on RO mount hits DENY.
        assert_eq!(
            reg.resolve_path("mnt-ro", "notes.txt", true).err(),
            Some(MountSecretError::ReadOnlyMount(String::from("mnt-ro")))
        );

        // Attach RW mount and verify traversal, Windows paths and dotfile writes hit DENY.
        let _ = match reg.attach("mnt-rw", "ws-1", root_dir.path(), MountMode::Rw, vec![]) {
            Ok(m) => m,
            Err(e) => panic!("attach rw: {e}"),
        };
        assert!(matches!(
            reg.resolve_path("mnt-rw", "../outside/secret.txt", false),
            Err(MountSecretError::PathTraversalDenied(_))
        ));
        assert!(matches!(
            reg.resolve_path("mnt-rw", r"..\outside\secret.txt", false),
            Err(MountSecretError::PathTraversalDenied(_))
        ));
        assert!(matches!(
            reg.resolve_path("mnt-rw", r"C:\Windows\System32\cmd.exe", false),
            Err(MountSecretError::PathTraversalDenied(_))
        ));
        assert!(matches!(
            reg.resolve_path("mnt-rw", r"\\server\share\file.txt", false),
            Err(MountSecretError::PathTraversalDenied(_))
        ));
        assert!(matches!(
            reg.resolve_path("mnt-rw", ".aep-state.json", true),
            Err(MountSecretError::DotfileWriteDenied(_))
        ));

        #[cfg(unix)]
        {
            let link_path = root_dir.path().join("escape_link");
            if let Err(e) =
                std::os::unix::fs::symlink(outside_dir.path().join("secret.txt"), &link_path)
            {
                panic!("symlink: {e}");
            }
            assert!(matches!(
                reg.resolve_path("mnt-rw", "escape_link", false),
                Err(MountSecretError::SymlinkEscapeDenied(_))
            ));
        }
    }

    #[test]
    fn opaque_secret_handles_resolve_only_at_authorized_egress_and_redact_prompts() {
        let mut broker = SecretHandleBroker::new();
        let raw_token = "vault-fixture-credential-value-9942";
        let meta = match broker.seal(
            "openai-prod",
            raw_token,
            vec![String::from("gateway-egress")],
        ) {
            Ok(m) => m,
            Err(e) => panic!("seal: {e}"),
        };
        assert_eq!(meta.handle, "cap:secret:openai-prod");
        assert!(!format!("{meta:?}").contains(raw_token));

        // Agent prompt caller is unauthorized => DENY.
        assert!(matches!(
            broker.resolve_for_governed_egress("cap:secret:openai-prod", "coding-agent"),
            Err(MountSecretError::UnauthorizedSecretResolution(_))
        ));

        // Governed host egress resolves exact secret.
        assert_eq!(
            broker
                .resolve_for_governed_egress("cap:secret:openai-prod", "gateway-egress")
                .ok(),
            Some(raw_token.to_string())
        );

        // Prompt / log redaction strips raw secret bytes completely.
        let leaked_prompt = format!("Authorization: Bearer {raw_token} via cap:secret:openai-prod");
        assert!(broker.contains_raw_secret(&leaked_prompt));
        let scrubbed = broker.redact_prompt_or_log(&leaked_prompt);
        assert!(!broker.contains_raw_secret(&scrubbed));
        assert!(scrubbed.contains("[REDACTED:cap:secret:openai-prod]"));
    }
}
