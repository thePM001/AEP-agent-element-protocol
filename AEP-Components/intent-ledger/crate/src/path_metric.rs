//! Canonical repository path containment and exact ultrametric tree distance.
//!
//! File paths in a repository form a rooted prefix tree. Defining
//! `d_ultra(a, b) = 0` when `a == b` and `d_ultra(a, b) = 2^(-lca_depth(a, b))`
//! otherwise yields an exact ultrametric satisfying the strong triangle inequality:
//!
//!   `d_ultra(x, z) <= max(d_ultra(x, y), d_ultra(y, z))`
//!
//! Containment enforces DENY on miss for null bytes, parent traversal (`..`),
//! drive-prefixed paths, absolute paths outside `repo_root` and symlink escapes.

use crate::error::IntentLedgerError;
use std::path::{Component, Path, PathBuf};

/// Normalize a path relative to an optional `repo_root`, denying escapes.
pub fn normalize_repo_path(
    raw: &str,
    repo_root: Option<&Path>,
) -> Result<String, IntentLedgerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IntentLedgerError::PathContainmentDenied {
            path: raw.to_string(),
            reason: "empty path".into(),
        });
    }
    if trimmed.contains('\0') {
        return Err(IntentLedgerError::PathContainmentDenied {
            path: raw.to_string(),
            reason: "NUL byte prohibited".into(),
        });
    }

    let unified = trimmed.replace('\\', "/");
    // Reject Windows drive prefixes (e.g. C:/foo or C:foo).
    let bytes = unified.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(IntentLedgerError::PathContainmentDenied {
            path: raw.to_string(),
            reason: "drive-letter path prohibited".into(),
        });
    }

    let rel_str = if unified.starts_with('/') {
        let Some(root) = repo_root else {
            return Err(IntentLedgerError::PathContainmentDenied {
                path: raw.to_string(),
                reason: "absolute path denied without repo_root containment".into(),
            });
        };
        let canonical_root = canonicalize_root(root)?;
        let candidate = Path::new(&unified);
        // Reject raw parent-traversal components before resolution.
        for comp in candidate.components() {
            if matches!(comp, Component::ParentDir) {
                return Err(IntentLedgerError::PathContainmentDenied {
                    path: raw.to_string(),
                    reason: "parent traversal segment prohibited".into(),
                });
            }
        }
        let resolved = if candidate.exists() {
            std::fs::canonicalize(candidate).map_err(|e| {
                IntentLedgerError::PathContainmentDenied {
                    path: raw.to_string(),
                    reason: format!("cannot canonicalize candidate: {e}"),
                }
            })?
        } else {
            lexical_clean_abs(candidate)?
        };
        let stripped = resolved.strip_prefix(&canonical_root).map_err(|_| {
            IntentLedgerError::PathContainmentDenied {
                path: raw.to_string(),
                reason: "absolute path escapes repo_root".into(),
            }
        })?;
        stripped.to_string_lossy().replace('\\', "/")
    } else {
        unified
    };

    let mut segments: Vec<&str> = Vec::new();
    for seg in rel_str.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(IntentLedgerError::PathContainmentDenied {
                path: raw.to_string(),
                reason: "parent traversal segment '..' prohibited".into(),
            });
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return Err(IntentLedgerError::PathContainmentDenied {
            path: raw.to_string(),
            reason: "path resolves to repository root without file target".into(),
        });
    }
    let normalized = segments.join("/");

    // Symlink escape guard when repo_root exists on disk.
    if let Some(root) = repo_root {
        if root.exists() {
            let canonical_root = canonicalize_root(root)?;
            let joined = canonical_root.join(&normalized);
            if let Some(existing_ancestor) = deepest_existing_ancestor(&joined) {
                let canon_anc = std::fs::canonicalize(&existing_ancestor).map_err(|e| {
                    IntentLedgerError::PathContainmentDenied {
                        path: raw.to_string(),
                        reason: format!("cannot resolve path ancestor: {e}"),
                    }
                })?;
                if !canon_anc.starts_with(&canonical_root) {
                    return Err(IntentLedgerError::PathContainmentDenied {
                        path: raw.to_string(),
                        reason: "symlink target escapes repo_root".into(),
                    });
                }
            }
        }
    }

    Ok(normalized)
}

fn canonicalize_root(root: &Path) -> Result<PathBuf, IntentLedgerError> {
    if root.exists() {
        std::fs::canonicalize(root).map_err(|e| IntentLedgerError::PathContainmentDenied {
            path: root.display().to_string(),
            reason: format!("cannot canonicalize repo_root: {e}"),
        })
    } else {
        lexical_clean_abs(root)
    }
}

fn lexical_clean_abs(p: &Path) -> Result<PathBuf, IntentLedgerError> {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::Normal(s) => out.push(s),
            Component::ParentDir => {
                return Err(IntentLedgerError::PathContainmentDenied {
                    path: p.display().to_string(),
                    reason: "parent traversal prohibited".into(),
                });
            }
            Component::Prefix(_) => {
                return Err(IntentLedgerError::PathContainmentDenied {
                    path: p.display().to_string(),
                    reason: "platform prefix prohibited".into(),
                });
            }
        }
    }
    Ok(out)
}

fn deepest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p.exists() || p.symlink_metadata().is_ok() {
            return Some(p.to_path_buf());
        }
        cur = p.parent();
    }
    None
}

/// Number of shared leading path segments between two canonical relative paths.
pub fn lca_depth(a: &str, b: &str) -> usize {
    let a_parts: Vec<&str> = a.split('/').filter(|s| !s.is_empty()).collect();
    let b_parts: Vec<&str> = b.split('/').filter(|s| !s.is_empty()).collect();
    let mut shared = 0usize;
    for (x, y) in a_parts.iter().zip(b_parts.iter()) {
        if x == y {
            shared += 1;
        } else {
            break;
        }
    }
    shared
}

/// Exact ultrametric distance on the path prefix tree:
/// `0.0` when `a == b`, else `2^(-lca_depth(a, b))`.
pub fn ultrametric_distance(a: &str, b: &str) -> f64 {
    if a == b {
        return 0.0;
    }
    let depth = lca_depth(a, b).min(52);
    2.0_f64.powi(-(depth as i32))
}

/// Minimum ultrametric distance from a single candidate path to a set of declared paths/prefixes.
/// Returns `0.0` when `candidate` equals or lies strictly under a declared directory prefix.
pub fn min_ultrametric_distance(candidate: &str, declared: &[String]) -> f64 {
    if declared.is_empty() {
        return 1.0;
    }
    let mut best = 1.0_f64;
    for decl in declared {
        let trimmed = decl.trim_end_matches('/');
        if candidate == trimmed || candidate.starts_with(&format!("{trimmed}/")) {
            return 0.0;
        }
        let d = ultrametric_distance(candidate, trimmed);
        if d < best {
            best = d;
        }
    }
    best
}

/// Deterministic component identifier derived from a canonical AEP repository path.
pub fn path_to_component(canonical_path: &str) -> String {
    let parts: Vec<&str> = canonical_path
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    match parts.as_slice() {
        ["AEP-Components", comp, ..] => (*comp).to_string(),
        ["AEP-Base-Node", "AEP-Docks", dock, ..] => format!("dock:{dock}"),
        ["AEP-Base-Node", "AEP-Registry", ..] => String::from("registry"),
        ["AEP-Base-Node", ..] => String::from("base-node"),
        ["AEP-CAWs-RustGvisor", ..] => String::from("caw"),
        ["AEP-Policy-System", ..] => String::from("policy-system"),
        ["AEP-User-Experience", ..] => String::from("user-experience"),
        ["AEP-Workspaces", ..] => String::from("workspaces"),
        [top, ..] if parts.len() > 1 => (*top).to_string(),
        _ => String::from("root"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_clean_paths_and_denies_escapes() {
        assert_eq!(
            normalize_repo_path("./AEP-Components//intent-ledger/lib/ledger.mjs", None)
                .ok()
                .as_deref(),
            Some("AEP-Components/intent-ledger/lib/ledger.mjs")
        );
        assert!(normalize_repo_path("/etc/passwd", None).is_err());
        assert!(normalize_repo_path("../secrets.env", None).is_err());
        assert!(normalize_repo_path("a/../../b", None).is_err());
        assert!(normalize_repo_path("C:\\Windows\\System32", None).is_err());
        assert!(normalize_repo_path("foo\0bar", None).is_err());
    }

    #[test]
    fn containment_accepts_inside_repo_root_and_rejects_outside() {
        let dir = tempfile::tempdir().ok();
        let Some(dir) = dir else {
            panic!("tempdir");
        };
        let inside = dir.path().join("AEP-Components/intent-ledger/lib/a.mjs");
        let inside_str = inside.to_string_lossy().to_string();
        assert_eq!(
            normalize_repo_path(&inside_str, Some(dir.path()))
                .ok()
                .as_deref(),
            Some("AEP-Components/intent-ledger/lib/a.mjs")
        );
        assert!(normalize_repo_path("/etc/passwd", Some(dir.path())).is_err());
    }

    #[test]
    fn ultrametric_distance_is_exact_and_maps_components() {
        assert_eq!(ultrametric_distance("a/b/c.rs", "a/b/c.rs"), 0.0);
        assert_eq!(ultrametric_distance("a/b/c.rs", "a/b/d.rs"), 0.25);
        assert_eq!(ultrametric_distance("a/b/c.rs", "a/x/y.rs"), 0.5);
        assert_eq!(ultrametric_distance("a/b.rs", "z/b.rs"), 1.0);
        assert_eq!(
            min_ultrametric_distance(
                "AEP-Components/intent-ledger/crate/src/lib.rs",
                &[String::from("AEP-Components/intent-ledger")]
            ),
            0.0
        );
        assert_eq!(
            path_to_component("AEP-Components/intent-ledger/crate/src/lib.rs"),
            "intent-ledger"
        );
        assert_eq!(
            path_to_component("AEP-Base-Node/AEP-Docks/ucb/crate/src/lib.rs"),
            "dock:ucb"
        );
    }
}
