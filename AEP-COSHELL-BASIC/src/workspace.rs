//! AEP Workspaces and EDE workspace boundary pairing for COSHELL Basic.
//!
//! Ensures every cell workspace excludes `.git` metadata, credential directories
//! (`.ssh`, `.gnupg`), private key files (`*.pem`, `*.key`) and symlinks so an
//! agent inside a CAW never reaches repository credentials or escapes its root.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::caw::open_regular_readonly_nofollow;
use crate::{CoshellError, Result};

const STREAM_HASH_BUF_BYTES: usize = 64 * 1024;

/// Forbidden directory or file names inside a COSHELL cell workspace (matched case-insensitively).
pub const FORBIDDEN_ENTRIES: &[&str] = &[
    ".git",
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".env",
    ".npmrc",
    ".netrc",
    ".docker",
    "id_rsa",
    "id_ed25519",
];

/// Forbidden private key or secret file suffixes inside a cell workspace.
pub const FORBIDDEN_SUFFIXES: &[&str] = &[".pem", ".key", ".p12", ".pfx", ".jks"];

/// Verified snapshot binding a COSHELL cell to its isolated workspace tree.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceBinding {
    /// Canonical workspace directory path.
    pub workspace_root: PathBuf,
    /// Optional paired EDE draft identifier or AEP Workspace lane name.
    pub workspace_lane: Option<String>,
    /// Number of regular files inspected in the workspace tree.
    pub file_count: usize,
    /// Deterministic SHA-256 hex over sorted `(relative_path, content_sha256)` pairs.
    pub tree_digest_sha256: String,
}

/// Validates that `workspace` exists, is a clean directory containing no forbidden
/// credential paths or symlinks and computes its deterministic tree digest.
pub fn validate_and_bind_workspace(
    workspace: &Path,
    workspace_lane: Option<String>,
) -> Result<WorkspaceBinding> {
    if !workspace.exists() {
        return Err(CoshellError::WorkspaceViolation(format!(
            "workspace directory does not exist: {}",
            workspace.display()
        )));
    }
    let meta = fs::symlink_metadata(workspace).map_err(|source| CoshellError::Io {
        path: workspace.display().to_string(),
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CoshellError::WorkspaceViolation(format!(
            "workspace root must be a real directory: {}",
            workspace.display()
        )));
    }

    let canonical = fs::canonicalize(workspace).map_err(|source| CoshellError::Io {
        path: workspace.display().to_string(),
        source,
    })?;

    let mut digests: BTreeMap<String, String> = BTreeMap::new();
    walk_tree(&canonical, &canonical, &mut digests)?;

    let mut root_hasher = Sha256::new();
    root_hasher.update(b"aep-coshell-workspace-v1\0");
    for (rel, sha) in &digests {
        root_hasher.update(rel.as_bytes());
        root_hasher.update(b"=");
        root_hasher.update(sha.as_bytes());
        root_hasher.update(b"\n");
    }

    Ok(WorkspaceBinding {
        workspace_root: canonical,
        workspace_lane,
        file_count: digests.len(),
        tree_digest_sha256: hex::encode(root_hasher.finalize()),
    })
}

fn walk_tree(root: &Path, current: &Path, out: &mut BTreeMap<String, String>) -> Result<()> {
    let entries = fs::read_dir(current).map_err(|source| CoshellError::Io {
        path: current.display().to_string(),
        source,
    })?;

    for entry in entries {
        let entry = entry.map_err(|source| CoshellError::Io {
            path: current.display().to_string(),
            source,
        })?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();

        let lower = name.to_ascii_lowercase();
        // Check forbidden names before recursing.
        if FORBIDDEN_ENTRIES.contains(&lower.as_str()) || lower.starts_with(".env.") {
            return Err(CoshellError::WorkspaceViolation(format!(
                "forbidden entry inside cell workspace: {}",
                path.display()
            )));
        }
        for suffix in FORBIDDEN_SUFFIXES {
            if lower.ends_with(suffix) {
                return Err(CoshellError::WorkspaceViolation(format!(
                    "forbidden key material inside cell workspace: {}",
                    path.display()
                )));
            }
        }

        let meta = fs::symlink_metadata(&path).map_err(|source| CoshellError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(CoshellError::WorkspaceViolation(format!(
                "symlinks are forbidden inside cell workspace: {}",
                path.display()
            )));
        }

        if meta.is_dir() {
            walk_tree(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| CoshellError::WorkspaceViolation(e.to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            let mut file = open_regular_readonly_nofollow(&path)?;
            let mut hasher = Sha256::new();
            let mut buf = [0u8; STREAM_HASH_BUF_BYTES];
            loop {
                let n = file.read(&mut buf).map_err(|source| CoshellError::Io {
                    path: path.display().to_string(),
                    source,
                })?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            let file_sha = hex::encode(hasher.finalize());
            out.insert(rel, file_sha);
        }
    }
    Ok(())
}

/// Validates an AEP Workspace identifier using `aep_workspaces::ident::is_valid_slug`.
pub fn validate_cell_id(cell_id: &str) -> Result<()> {
    if aep_workspaces::ident::is_valid_slug(cell_id) {
        Ok(())
    } else {
        Err(CoshellError::InvalidInput(format!(
            "invalid cell or agent identifier (lowercase ASCII letters, digits and single hyphens only): {cell_id}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_git_and_private_keys_and_binds_clean_workspace() -> Result<()> {
        let dir = tempfile::tempdir().map_err(|source| CoshellError::Io {
            path: "tempdir".into(),
            source,
        })?;
        fs::write(dir.path().join("hello.txt"), b"hello aep").map_err(|source| {
            CoshellError::Io {
                path: "hello.txt".into(),
                source,
            }
        })?;

        let binding = validate_and_bind_workspace(dir.path(), Some("dev".into()))?;
        assert_eq!(binding.file_count, 1);
        assert_eq!(binding.tree_digest_sha256.len(), 64);

        // Adding .git must be refused.
        let git_dir = dir.path().join(".git");
        fs::create_dir_all(&git_dir).map_err(|source| CoshellError::Io {
            path: git_dir.display().to_string(),
            source,
        })?;
        assert!(validate_and_bind_workspace(dir.path(), None).is_err());
        fs::remove_dir_all(&git_dir).map_err(|source| CoshellError::Io {
            path: git_dir.display().to_string(),
            source,
        })?;

        // Adding a .pem secret key must be refused.
        let key_file = dir.path().join("secret.pem");
        fs::write(&key_file, b"PRIVATE").map_err(|source| CoshellError::Io {
            path: key_file.display().to_string(),
            source,
        })?;
        assert!(validate_and_bind_workspace(dir.path(), None).is_err());
        Ok(())
    }

    #[test]
    fn rejects_expanded_forbidden_dotfiles_and_streams_large_file() -> Result<()> {
        for name in [
            ".env",
            ".ENV",
            ".env.local",
            ".npmrc",
            ".netrc",
            ".docker",
            "id_rsa",
            "id_ed25519",
        ] {
            let dir = tempfile::tempdir().map_err(|source| CoshellError::Io {
                path: "tempdir".into(),
                source,
            })?;
            let bad = dir.path().join(name);
            fs::write(&bad, b"secret").map_err(|source| CoshellError::Io {
                path: bad.display().to_string(),
                source,
            })?;
            assert!(
                matches!(
                    validate_and_bind_workspace(dir.path(), None),
                    Err(CoshellError::WorkspaceViolation(_))
                ),
                "expected refusal for {name}"
            );
        }

        let dir = tempfile::tempdir().map_err(|source| CoshellError::Io {
            path: "tempdir".into(),
            source,
        })?;
        let payload = vec![0x5au8; 256 * 1024 + 13];
        fs::write(dir.path().join("blob.bin"), &payload).map_err(|source| CoshellError::Io {
            path: "blob.bin".into(),
            source,
        })?;
        let b = validate_and_bind_workspace(dir.path(), None)?;
        let expected_file_sha = hex::encode(Sha256::digest(&payload));
        let mut h = Sha256::new();
        h.update(b"aep-coshell-workspace-v1\0blob.bin=");
        h.update(expected_file_sha.as_bytes());
        h.update(b"\n");
        assert_eq!(b.tree_digest_sha256, hex::encode(h.finalize()));
        Ok(())
    }
}
