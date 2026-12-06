//! Local drain-safe workspace pause and resume control with monotonic epoch ordering,
//! causal pause dominance and DENY on miss for corrupt or tampered control records.

use crate::ident::{is_valid_agent_id, unix_now};
use crate::ledger::{
    append_ledger_locked, list_records, lock_workspace, push_field, read_and_verify_ledger_locked,
    write_atomic_fsync, WorkRecord, WorkspaceLock,
};
use crate::manifest::load_topology;
use crate::{Result, WorkspaceError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

/// Drain-safe workspace pause/resume control filename inside `ledger_dir`.
pub const CONTROL_FILE: &str = "workspace-control.json";
/// Current schema version for [`WorkspaceControlRecord`].
pub const CONTROL_SCHEMA_VERSION: u32 = 1;

/// Operational mode stored inside the local workspace pause/resume control record.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ControlMode {
    Active,
    Paused,
}

impl ControlMode {
    /// Canonical lowercase string label for hashing and display.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Paused => "paused",
        }
    }

    /// Causal dominance rank at equal epochs: `Paused` strictly dominates `Active`.
    fn dominance_rank(&self) -> u8 {
        match self {
            Self::Active => 0,
            Self::Paused => 1,
        }
    }
}

/// Atomic, fsync-persisted workspace pause/resume control record inside `ledger_dir`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceControlRecord {
    pub schema_version: u32,
    pub mode: ControlMode,
    pub epoch: u64,
    pub reason: String,
    pub actor: String,
    pub updated_utc: u64,
    pub checksum: String,
}

/// Evaluated state of `ledger_dir/workspace-control.json` (DENY on miss for corrupt state).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlState {
    /// No control file exists yet; workspace is active at epoch 0.
    DefaultActive,
    /// Valid, checksum-verified control record loaded from disk.
    Valid(WorkspaceControlRecord),
    /// Control file is unreadable, malformed, tampered or non-regular: evaluates to paused (DENY on miss).
    Corrupt { detail: String },
}

impl ControlState {
    /// True when the workspace is frozen (either explicitly paused or corrupt DENY on miss).
    pub fn is_paused(&self) -> bool {
        matches!(
            self,
            Self::Valid(WorkspaceControlRecord {
                mode: ControlMode::Paused,
                ..
            }) | Self::Corrupt { .. }
        )
    }

    /// True when the on-disk control file failed integrity or readability checks.
    pub fn is_corrupt(&self) -> bool {
        matches!(self, Self::Corrupt { .. })
    }

    /// Current known monotonic epoch (`Some(0)` for default active, `None` when corrupt).
    pub fn epoch(&self) -> Option<u64> {
        match self {
            Self::DefaultActive => Some(0),
            Self::Valid(rec) => Some(rec.epoch),
            Self::Corrupt { .. } => None,
        }
    }

    /// Enforce that write/promotion operations (`open`, `promote`) are permitted under this control state.
    pub fn ensure_writable(&self, operation: &str) -> Result<()> {
        match self {
            Self::DefaultActive => Ok(()),
            Self::Valid(rec) if rec.mode == ControlMode::Active => Ok(()),
            Self::Valid(rec) => Err(WorkspaceError::PolicyDenied(format!(
                "workspace is paused (epoch={}, reason={}, actor={}): refusing {operation}",
                rec.epoch, rec.reason, rec.actor
            ))),
            Self::Corrupt { detail } => Err(WorkspaceError::PolicyDenied(format!(
                "workspace control record is corrupt (DENY on miss): {detail}; refusing {operation}"
            ))),
        }
    }
}

/// Parameters for `aep-workspace pause` and `aep-workspace resume`.
#[derive(Clone, Debug)]
pub struct ControlRequest<'a> {
    pub reason: &'a str,
    pub actor: &'a str,
    /// Optional explicit target epoch for causal optimistic merge (concurrent pause beats resume).
    pub epoch: Option<u64>,
}

/// Read-only operational snapshot returned by [`workspace_status`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceStatus {
    pub control: ControlState,
    pub workspaces: usize,
    pub active_sessions: usize,
    pub total_sessions: usize,
    pub records: Vec<WorkRecord>,
}

/// Compute the deterministic SHA-256 checksum over canonical fields of [`WorkspaceControlRecord`].
pub fn compute_control_checksum(rec: &WorkspaceControlRecord) -> String {
    let mut h = Sha256::new();
    push_field(&mut h, "aep-workspace-control-v1");
    push_field(&mut h, &rec.schema_version.to_string());
    push_field(&mut h, rec.mode.as_str());
    push_field(&mut h, &rec.epoch.to_string());
    push_field(&mut h, &rec.reason);
    push_field(&mut h, &rec.actor);
    push_field(&mut h, &rec.updated_utc.to_string());
    hex::encode(h.finalize())
}

/// Validate and trim a human-readable pause or resume reason (non-empty, single-line, <= 512 bytes).
pub fn validate_control_reason(reason: &str) -> Result<String> {
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return Err(WorkspaceError::PolicyDenied(
            "workspace control reason must not be empty".to_string(),
        ));
    }
    if trimmed.len() > 512 {
        return Err(WorkspaceError::PolicyDenied(
            "workspace control reason exceeds 512 bytes".to_string(),
        ));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(WorkspaceError::PolicyDenied(
            "workspace control reason must not contain control characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Construct and seal a new [`WorkspaceControlRecord`] with a verified SHA-256 checksum.
pub fn new_control_record(
    mode: ControlMode,
    epoch: u64,
    reason: &str,
    actor: &str,
    updated_utc: u64,
) -> Result<WorkspaceControlRecord> {
    if epoch == 0 {
        return Err(WorkspaceError::PolicyDenied(
            "workspace control epoch must be >= 1".to_string(),
        ));
    }
    if !is_valid_agent_id(actor) {
        return Err(WorkspaceError::InvalidIdent {
            kind: "actor",
            value: actor.to_string(),
        });
    }
    let clean_reason = validate_control_reason(reason)?;
    let mut rec = WorkspaceControlRecord {
        schema_version: CONTROL_SCHEMA_VERSION,
        mode,
        epoch,
        reason: clean_reason,
        actor: actor.to_string(),
        updated_utc,
        checksum: String::new(),
    };
    rec.checksum = compute_control_checksum(&rec);
    Ok(rec)
}

/// Validate schema version, invariants and SHA-256 checksum of a [`WorkspaceControlRecord`].
pub fn validate_control_record(rec: &WorkspaceControlRecord) -> Result<()> {
    if rec.schema_version != CONTROL_SCHEMA_VERSION {
        return Err(WorkspaceError::PolicyDenied(format!(
            "unsupported control schema_version {} (expected {CONTROL_SCHEMA_VERSION})",
            rec.schema_version
        )));
    }
    if rec.epoch == 0 {
        return Err(WorkspaceError::PolicyDenied(
            "persisted control record must have epoch >= 1".to_string(),
        ));
    }
    if !is_valid_agent_id(&rec.actor) {
        return Err(WorkspaceError::PolicyDenied(format!(
            "invalid control actor '{}'",
            rec.actor
        )));
    }
    validate_control_reason(&rec.reason)?;
    let expected = compute_control_checksum(rec);
    if rec.checksum != expected {
        return Err(WorkspaceError::PolicyDenied(
            "control record checksum mismatch (corrupt or tampered file)".to_string(),
        ));
    }
    Ok(())
}

fn compare_control_records(a: &WorkspaceControlRecord, b: &WorkspaceControlRecord) -> Ordering {
    a.epoch
        .cmp(&b.epoch)
        .then_with(|| a.mode.dominance_rank().cmp(&b.mode.dominance_rank()))
        .then_with(|| a.updated_utc.cmp(&b.updated_utc))
        .then_with(|| a.reason.cmp(&b.reason))
        .then_with(|| a.actor.cmp(&b.actor))
        .then_with(|| a.checksum.cmp(&b.checksum))
}

/// Causally merge two valid [`WorkspaceControlRecord`] values using monotonic epoch ordering
/// where concurrent `Paused` strictly dominates `Active` at equal epochs.
///
/// Forms a commutative, associative and idempotent join-semilattice.
pub fn merge_control_records(
    a: &WorkspaceControlRecord,
    b: &WorkspaceControlRecord,
) -> WorkspaceControlRecord {
    if compare_control_records(a, b) == Ordering::Less {
        b.clone()
    } else {
        a.clone()
    }
}

/// Read and verify `ledger_dir/workspace-control.json` without mutating state.
///
/// Missing file returns [`ControlState::DefaultActive`]; any unreadable, non-regular, malformed
/// or checksum-mismatched file returns [`ControlState::Corrupt`] (DENY on miss).
pub fn read_control_state(ledger_dir: &Path) -> ControlState {
    let path = ledger_dir.join(CONTROL_FILE);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return ControlState::DefaultActive,
        Err(err) => {
            return ControlState::Corrupt {
                detail: format!("cannot stat {}: {err}", path.display()),
            };
        }
    };
    if !meta.file_type().is_file() {
        return ControlState::Corrupt {
            detail: format!("{} is not a regular file", path.display()),
        };
    }
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(err) => {
            return ControlState::Corrupt {
                detail: format!("cannot read {}: {err}", path.display()),
            };
        }
    };
    let rec: WorkspaceControlRecord = match serde_json::from_str(&raw) {
        Ok(r) => r,
        Err(err) => {
            return ControlState::Corrupt {
                detail: format!("invalid json in {}: {err}", path.display()),
            };
        }
    };
    if let Err(err) = validate_control_record(&rec) {
        return ControlState::Corrupt {
            detail: err.to_string(),
        };
    }
    ControlState::Valid(rec)
}

/// Read and verify `ledger_dir/workspace-control.json` while holding [`WorkspaceLock`].
pub fn read_control_state_locked(lock: &WorkspaceLock) -> ControlState {
    read_control_state(lock.ledger_dir())
}

/// Persist a validated [`WorkspaceControlRecord`] atomically via temp file, file `sync_all`,
/// rename and parent-directory `sync_all` while holding [`WorkspaceLock`]. Zero nested locks.
pub fn save_control_record_locked(
    lock: &WorkspaceLock,
    rec: &WorkspaceControlRecord,
) -> Result<()> {
    validate_control_record(rec)?;
    let path = lock.ledger_dir().join(CONTROL_FILE);
    let body = serde_json::to_string_pretty(rec)?;
    write_atomic_fsync(&path, body.as_bytes())
}

/// Best-effort scan of verified ledger entries for the highest previously recorded control epoch.
pub fn max_recorded_control_epoch_locked(lock: &WorkspaceLock) -> u64 {
    let Ok(entries) = read_and_verify_ledger_locked(lock) else {
        return 0;
    };
    let mut max_epoch = 0u64;
    for entry in entries {
        if entry.event == "paused" || entry.event == "resumed" {
            for token in entry.detail.split_whitespace() {
                if let Some(val) = token.strip_prefix("epoch=") {
                    if let Ok(parsed) = val.parse::<u64>() {
                        max_epoch = max_epoch.max(parsed);
                    }
                }
            }
        }
    }
    max_epoch
}

/// Freeze the local workspace topology so `open` and `promote` are refused while active drafts
/// drain cleanly via `exec`, `diff`, `scan`, `verify`, `close`, `status` and `ledger-check`.
///
/// Uses monotonic epoch ordering under [`lock_workspace`] where concurrent pause beats resume.
pub fn pause_workspace(root: &Path, req: &ControlRequest<'_>) -> Result<WorkspaceControlRecord> {
    let loaded = load_topology(root)?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    let lock = lock_workspace(ledger_dir)?;
    let current = read_control_state_locked(&lock);
    let now = unix_now();

    let (merged, changed) = match current {
        ControlState::DefaultActive => {
            let next_epoch = req.epoch.unwrap_or(1);
            let rec =
                new_control_record(ControlMode::Paused, next_epoch, req.reason, req.actor, now)?;
            (rec, true)
        }
        ControlState::Valid(cur) => {
            let next_epoch = req.epoch.unwrap_or_else(|| cur.epoch.saturating_add(1));
            if next_epoch == 0 {
                return Err(WorkspaceError::PolicyDenied(
                    "workspace control epoch must be >= 1".to_string(),
                ));
            }
            if next_epoch < cur.epoch {
                return Err(WorkspaceError::PolicyDenied(format!(
                    "stale pause at epoch {next_epoch} denied: current control state is {} at epoch {}",
                    cur.mode.as_str(),
                    cur.epoch
                )));
            }
            let candidate =
                new_control_record(ControlMode::Paused, next_epoch, req.reason, req.actor, now)?;
            let merged = merge_control_records(&cur, &candidate);
            let changed = merged != cur;
            (merged, changed)
        }
        ControlState::Corrupt { .. } => {
            let floor_epoch = max_recorded_control_epoch_locked(&lock);
            let next_epoch = match req.epoch {
                Some(0) => {
                    return Err(WorkspaceError::PolicyDenied(
                        "workspace control epoch must be >= 1".to_string(),
                    ));
                }
                Some(e) if e <= floor_epoch => {
                    return Err(WorkspaceError::PolicyDenied(format!(
                        "pause recovery epoch {e} must exceed highest ledger epoch {floor_epoch}"
                    )));
                }
                Some(e) => e,
                None => floor_epoch.saturating_add(1),
            };
            let rec =
                new_control_record(ControlMode::Paused, next_epoch, req.reason, req.actor, now)?;
            (rec, true)
        }
    };

    if changed {
        save_control_record_locked(&lock, &merged)?;
        append_ledger_locked(
            &lock,
            "paused",
            "control",
            "*",
            "control",
            &merged.actor,
            "",
            "",
            &format!("epoch={} reason={}", merged.epoch, merged.reason),
        )?;
    }
    Ok(merged)
}

/// Unfreeze a paused local workspace topology so `open` and `promote` are allowed again.
///
/// Refuses corrupt control files (DENY on miss) and refuses any resume whose epoch is dominated by
/// a concurrent or newer pause record.
pub fn resume_workspace(root: &Path, req: &ControlRequest<'_>) -> Result<WorkspaceControlRecord> {
    let loaded = load_topology(root)?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    let lock = lock_workspace(ledger_dir)?;
    let current = read_control_state_locked(&lock);
    let now = unix_now();

    let rec = match current {
        ControlState::Corrupt { detail } => {
            return Err(WorkspaceError::PolicyDenied(format!(
                "workspace control record is corrupt (DENY on miss): {detail}; refusing resume"
            )));
        }
        ControlState::DefaultActive => {
            let next_epoch = req.epoch.unwrap_or(1);
            new_control_record(ControlMode::Active, next_epoch, req.reason, req.actor, now)?
        }
        ControlState::Valid(cur) => {
            let next_epoch = req.epoch.unwrap_or_else(|| cur.epoch.saturating_add(1));
            let candidate =
                new_control_record(ControlMode::Active, next_epoch, req.reason, req.actor, now)?;
            let merged = merge_control_records(&cur, &candidate);
            if merged.mode == ControlMode::Paused {
                return Err(WorkspaceError::PolicyDenied(format!(
                    "resume at epoch {next_epoch} denied: concurrent pause at epoch {} dominates resume (reason={})",
                    cur.epoch, cur.reason
                )));
            }
            if next_epoch < cur.epoch {
                return Err(WorkspaceError::PolicyDenied(format!(
                    "stale resume at epoch {next_epoch} denied: current control epoch is {}",
                    cur.epoch
                )));
            }
            candidate
        }
    };

    save_control_record_locked(&lock, &rec)?;
    append_ledger_locked(
        &lock,
        "resumed",
        "control",
        "*",
        "control",
        &rec.actor,
        "",
        "",
        &format!("epoch={} reason={}", rec.epoch, rec.reason),
    )?;
    Ok(rec)
}

/// Inspect workspace pause control state and active draft sessions without mutating state.
///
/// Always succeeds while paused or when the control record is corrupt so operators can inspect
/// freeze state and drain active drafts cleanly.
pub fn workspace_status(root: &Path) -> Result<WorkspaceStatus> {
    let loaded = load_topology(root)?;
    let ledger_dir = Path::new(&loaded.topology.ledger_dir);
    let control = read_control_state(ledger_dir);
    let records = list_records(ledger_dir)?;
    let active_sessions = records.iter().filter(|r| r.state.is_active()).count();
    let total_sessions = records.len();
    Ok(WorkspaceStatus {
        control,
        workspaces: loaded.workspaces.len(),
        active_sessions,
        total_sessions,
        records,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_record_merge_enforces_epoch_monotonicity_and_pause_dominance() -> Result<()> {
        let p1 = new_control_record(
            ControlMode::Paused,
            1,
            "maintenance",
            "operator",
            1_796_500_000,
        )?;
        let r1 = new_control_record(
            ControlMode::Active,
            1,
            "resume attempt",
            "operator",
            1_796_500_010,
        )?;
        let r2 = new_control_record(
            ControlMode::Active,
            2,
            "maintenance done",
            "operator",
            1_796_500_020,
        )?;
        let p2 = new_control_record(
            ControlMode::Paused,
            2,
            "incident containment",
            "ops-lead",
            1_796_500_005,
        )?;

        // Equal epoch: pause strictly dominates resume in both argument orders, even with an earlier timestamp.
        assert_eq!(merge_control_records(&p1, &r1), p1);
        assert_eq!(merge_control_records(&r1, &p1), p1);
        assert_eq!(merge_control_records(&r2, &p2), p2);
        assert_eq!(merge_control_records(&p2, &r2), p2);

        // Higher epoch strictly dominates lower epoch regardless of mode.
        assert_eq!(merge_control_records(&p1, &r2), r2);
        assert_eq!(merge_control_records(&r2, &p1), r2);

        // Idempotence and associativity.
        assert_eq!(merge_control_records(&p1, &p1), p1);
        assert_eq!(
            merge_control_records(&merge_control_records(&p1, &r2), &p2),
            merge_control_records(&p1, &merge_control_records(&r2, &p2))
        );

        // Validation catches tampering, epoch 0, invalid actor and control chars in reason.
        let mut tampered = p1.clone();
        tampered.mode = ControlMode::Active;
        assert!(matches!(
            validate_control_record(&tampered),
            Err(WorkspaceError::PolicyDenied(_))
        ));
        assert!(matches!(
            new_control_record(ControlMode::Paused, 0, "bad", "operator", 1_796_500_000),
            Err(WorkspaceError::PolicyDenied(_))
        ));
        assert!(matches!(
            new_control_record(ControlMode::Paused, 1, "   ", "operator", 1_796_500_000),
            Err(WorkspaceError::PolicyDenied(_))
        ));
        assert!(matches!(
            new_control_record(
                ControlMode::Paused,
                1,
                "line1\nline2",
                "operator",
                1_796_500_000
            ),
            Err(WorkspaceError::PolicyDenied(_))
        ));
        assert!(matches!(
            new_control_record(ControlMode::Paused, 1, "ok", "BAD_ACTOR", 1_796_500_000),
            Err(WorkspaceError::InvalidIdent { kind: "actor", .. })
        ));
        Ok(())
    }
}
