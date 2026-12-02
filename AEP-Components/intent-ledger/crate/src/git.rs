//! Read-only Git state and changed-file capture for `propose` and `solidify`.
//!
//! Invokes `git` directly with static argument lists and `-C <repo_root>` (zero shell
//! interpolation), normalizing every captured path through `normalize_repo_path`.

use crate::chain::{GitRefs, GitSincePropose};
use crate::error::IntentLedgerError;
use crate::path_metric::normalize_repo_path;
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

fn run_git(repo_root: &Path, args: &[&str]) -> Result<String, IntentLedgerError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(args)
        .output()
        .map_err(|e| IntentLedgerError::Git(format!("spawn git: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(IntentLedgerError::Git(format!(
            "git {} failed: {stderr}",
            args.join(" ")
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Capture live Git HEAD, branch, dirty flag and (when `propose_commit` is given)
/// commits and normalized changed files since `propose_commit` plus working-tree edits.
pub fn capture_git_refs(
    repo_root: &Path,
    propose_commit: Option<&str>,
) -> Result<GitRefs, IntentLedgerError> {
    let commit = run_git(repo_root, &["rev-parse", "HEAD"])?;
    let branch = run_git(repo_root, &["rev-parse", "--abbrev-ref", "HEAD"])
        .ok()
        .filter(|b| !b.is_empty());
    let porcelain = run_git(repo_root, &["status", "--porcelain"]).unwrap_or_default();
    let dirty = !porcelain.is_empty();

    let mut dirty_files: BTreeSet<String> = BTreeSet::new();
    for line in porcelain.lines() {
        if line.len() >= 4 {
            let raw_path = line[3..].trim();
            let candidate = raw_path
                .rsplit_once(" -> ")
                .map(|(_, dst)| dst)
                .unwrap_or(raw_path);
            if let Ok(norm) = normalize_repo_path(candidate, Some(repo_root)) {
                dirty_files.insert(norm);
            }
        }
    }

    let since_propose = if let Some(base) = propose_commit {
        let range = format!("{base}..{commit}");
        let commits_since: Vec<String> = if base == commit {
            Vec::new()
        } else {
            run_git(repo_root, &["rev-list", "--reverse", &range])
                .unwrap_or_default()
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| l.trim().to_string())
                .collect()
        };

        let mut changed = dirty_files;
        if base != commit {
            if let Ok(diff_out) = run_git(repo_root, &["diff", "--name-only", base, &commit]) {
                for line in diff_out.lines() {
                    if let Ok(norm) = normalize_repo_path(line, Some(repo_root)) {
                        changed.insert(norm);
                    }
                }
            }
        }
        Some(GitSincePropose {
            propose_commit: base.to_string(),
            same_commit: base == commit,
            commits_since_propose: commits_since,
            files_changed_since_propose: changed.into_iter().collect(),
        })
    } else {
        None
    };

    Ok(GitRefs {
        commit,
        branch,
        dirty,
        repo_root: Some(repo_root.display().to_string()),
        since_propose,
    })
}
