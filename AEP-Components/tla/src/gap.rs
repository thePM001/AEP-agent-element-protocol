//! Optional GAP policy sibling `metadata.tla_plus` resolution (`AEP28-TLA-050`).
//!
//! A GAP policy file may declare an optional relative sibling TLA+ model under
//! `metadata:`:
//!
//! ```yaml
//! metadata:
//!   tla_plus: AdmitConjunction.tla
//! ```
//!
//! Under `AEP_TLA_PROFILE=off` the field is ignored. Under `warn` a missing
//! sibling logs a warning and exits 0; under `strict` a missing sibling or a
//! path escaping the policy directory denies the run.

use std::path::{Component, Path, PathBuf};

/// Extract `metadata.tla_plus` from a GAP YAML/text policy if declared.
pub fn extract_gap_tla_plus(gap_text: &str) -> Option<String> {
    let mut in_metadata = false;
    let mut meta_indent: Option<usize> = None;

    for raw_line in gap_text.lines() {
        let line = match raw_line.find('#') {
            Some(idx) => &raw_line[..idx],
            None => raw_line,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        if !in_metadata {
            if trimmed == "metadata:" {
                in_metadata = true;
                meta_indent = Some(indent);
            }
            continue;
        }
        if let Some(base) = meta_indent {
            if indent <= base {
                in_metadata = false;
                if trimmed == "metadata:" {
                    in_metadata = true;
                    meta_indent = Some(indent);
                }
                continue;
            }
        }
        if let Some(rest) = trimmed.strip_prefix("tla_plus:") {
            let val = rest.trim().trim_matches('"').trim_matches('\'').trim();
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

/// Resolve a relative `metadata.tla_plus` path strictly inside `gap_path`'s
/// directory. Rejects absolute paths, parent traversal (`..`) and unsupported
/// extensions.
pub fn resolve_sibling_model(gap_path: &Path, rel: &str) -> Result<PathBuf, &'static str> {
    if rel.is_empty() || rel.contains('\0') {
        return Err("gap-tla-invalid-path");
    }
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        return Err("gap-tla-traversal");
    }
    for comp in rel_path.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err("gap-tla-traversal");
            }
        }
    }
    let lower = rel.to_ascii_lowercase();
    if !(lower.ends_with(".tla") || lower.ends_with(".tla.md")) {
        return Err("gap-tla-extension");
    }
    let dir = gap_path.parent().unwrap_or_else(|| Path::new("."));
    Ok(dir.join(rel_path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_metadata_tla_plus_only_in_metadata_block() {
        let doc =
            "metadata:\n  name: demo\n  tla_plus: \"AdmitConjunction.tla\"\nrules:\n  - id: r1\n";
        assert_eq!(
            extract_gap_tla_plus(doc).as_deref(),
            Some("AdmitConjunction.tla")
        );
        let outside = "rules:\n  tla_plus: Other.tla\n";
        assert_eq!(extract_gap_tla_plus(outside), None);
    }

    #[test]
    fn rejects_traversal_and_absolute_paths() {
        let gap = Path::new("/tmp/policies/demo.gap");
        assert_eq!(
            resolve_sibling_model(gap, "../escape.tla"),
            Err("gap-tla-traversal")
        );
        assert_eq!(
            resolve_sibling_model(gap, "/etc/passwd.tla"),
            Err("gap-tla-traversal")
        );
        assert_eq!(
            resolve_sibling_model(gap, "notes.txt"),
            Err("gap-tla-extension")
        );
        assert_eq!(
            resolve_sibling_model(gap, "specs/Model.tla.md"),
            Ok(PathBuf::from("/tmp/policies/specs/Model.tla.md"))
        );
    }
}
