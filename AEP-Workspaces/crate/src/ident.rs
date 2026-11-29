//! Strict identifier and path grammar checks aligned with `aep-ede`.

use rand::RngCore;
use std::time::{SystemTime, UNIX_EPOCH};

/// Current UTC UNIX timestamp in seconds.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Generate a fresh work session identifier: `wks-<unix>-<32 lower hex>`.
pub fn new_work_id(now_secs: u64) -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("wks-{}-{}", now_secs, hex::encode(bytes))
}

/// Lowercase ASCII identifier (1 to 64 chars, letters, digits, single interior hyphens).
pub fn is_valid_slug(s: &str) -> bool {
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    if s.starts_with('-') || s.ends_with('-') || s.contains("--") {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Validate a workspace identifier.
pub fn is_valid_workspace_id(s: &str) -> bool {
    is_valid_slug(s)
}

/// Validate a lane identifier.
pub fn is_valid_lane(s: &str) -> bool {
    is_valid_slug(s)
}

/// Validate an agent identifier.
pub fn is_valid_agent_id(s: &str) -> bool {
    is_valid_slug(s)
}

/// Validate a work identifier (`wks-<unix>-<32 lower hex>`).
pub fn is_valid_work_id(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("wks-") else {
        return false;
    };
    let Some((secs, hex_part)) = rest.split_once('-') else {
        return false;
    };
    if secs.is_empty() || secs.len() > 20 || (secs.len() > 1 && secs.starts_with('0')) {
        return false;
    }
    if !secs.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    hex_part.len() == 32
        && hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate a `owner/name` repository identifier (no `..`, no `.git` suffix).
pub fn is_valid_repo(s: &str) -> bool {
    let Some((owner, name)) = s.split_once('/') else {
        return false;
    };
    if name.contains('/') || s.contains("..") || name.ends_with(".git") {
        return false;
    }
    let valid_part = |p: &str| {
        !p.is_empty()
            && p.len() <= 100
            && p.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    };
    valid_part(owner) && valid_part(name)
}

/// Validate a git branch name (no leading hyphen, no `..`, no `@{`, no control or space chars).
pub fn is_valid_branch(s: &str) -> bool {
    if s.is_empty()
        || s.len() > 128
        || s.starts_with('-')
        || s.starts_with('/')
        || s.ends_with('/')
        || s.ends_with('.')
        || s.contains("..")
        || s.contains("@{")
        || s.contains("//")
    {
        return false;
    }
    s.bytes().all(|b| {
        !b.is_ascii_control()
            && b != b' '
            && b != b'\\'
            && b != b'~'
            && b != b'^'
            && b != b':'
            && b != b'?'
            && b != b'*'
            && b != b'['
    })
}

/// Validate a relative path inside a workspace root (no traversal, no absolute prefix, no backslash).
pub fn is_safe_rel_path(s: &str) -> bool {
    if s.is_empty()
        || s.starts_with('/')
        || s.contains('\\')
        || s.bytes().any(|b| b.is_ascii_control())
    {
        return false;
    }
    s.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Validate an environment/toolset variable name (`[A-Z_][A-Z0-9_]{0,63}`).
pub fn is_valid_var_name(s: &str) -> bool {
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_uppercase() || first == b'_')
        && bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Known EDE verbs that a lane may grant.
pub const ALLOWED_EDE_VERBS: &[&str] = &[
    "ede.seed",
    "ede.refresh",
    "ede.scan",
    "ede.promote",
    "ede.expire",
    "ede.stage",
];

/// True when `verb` is a valid EDE verb.
pub fn is_valid_ede_verb(verb: &str) -> bool {
    ALLOWED_EDE_VERBS.contains(&verb)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_slugs_and_work_ids() {
        assert!(is_valid_workspace_id("app"));
        assert!(is_valid_workspace_id("shared-libs-1"));
        assert!(!is_valid_workspace_id(""));
        assert!(!is_valid_workspace_id("-bad"));
        assert!(!is_valid_workspace_id("bad-"));
        assert!(!is_valid_workspace_id("bad--slug"));
        assert!(!is_valid_workspace_id("Upper"));

        let id = new_work_id(1_795_956_000);
        assert!(is_valid_work_id(&id));
        assert!(!is_valid_work_id(
            "wks-0123-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ));
        assert!(!is_valid_work_id(
            "ede-1795956000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ));
    }

    #[test]
    fn validates_repos_branches_and_paths() {
        assert!(is_valid_repo("acme/web-app"));
        assert!(!is_valid_repo("acme/web-app.git"));
        assert!(!is_valid_repo("acme/../web"));
        assert!(!is_valid_repo("bare"));

        assert!(is_valid_branch("main"));
        assert!(is_valid_branch("release/2.9"));
        assert!(!is_valid_branch("-bad"));
        assert!(!is_valid_branch("a..b"));
        assert!(!is_valid_branch("a@{0}"));

        assert!(is_safe_rel_path("workspaces/default/workspace.gap"));
        assert!(!is_safe_rel_path("/etc/passwd"));
        assert!(!is_safe_rel_path("../escape/workspace.gap"));
        assert!(!is_safe_rel_path("a\\b"));
    }
}
