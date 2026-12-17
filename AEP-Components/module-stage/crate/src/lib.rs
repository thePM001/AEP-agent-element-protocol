//! Isolated `.staging/` inert candidate staging, deterministic Data Dock port 8413
//! shadow replay and non-resurrecting recovery snapshots (Kavrix ADR 0002).
//!
//! Invariants:
//! 1. Imported module/cartridge manifests land strictly under `.staging/` and remain
//!    inert (invisible to `active_modules()`) until shadow replay passes, an explicit
//!    ML-DSA-65 owner approval verifies and `aep-dock-anchor` confirms no rollback/fork.
//! 2. Restrict-only candidates cannot widen grants (`RestrictOnlyViolation`).
//! 3. Backup recovery (`restore_from_snapshot`) re-authenticates the sealed snapshot,
//!    restores durable active module manifests and unconditionally discards every
//!    archived temporary lease or grant so recovery never resurrects authority.

use aep_dock_anchor::{AnchorError, AnchorHead, AnchorScopeKind, AnchorStore};
use aep_lattice_crypto::{mldsa65_sign_detached, mldsa65_verify_detached, SignKeypair};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use subtle::ConstantTimeEq;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

/// Default loopback HTTP port of the AEP 2.9 Data Dock history surface.
pub const DATA_DOCK_DEFAULT_PORT: u16 = 8413;
const OWNER_APPROVAL_DOMAIN: &[u8] = b"aep-module-stage-owner-approval-v1\0";
const SNAPSHOT_HMAC_DOMAIN: &[u8] = b"aep-module-stage-recovery-snapshot-v1\0";
const SNAPSHOT_FORMAT_V1: &str = "aep-module-recovery-v1";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum StageError {
    #[error("invalid identifier: {0}")]
    InvalidId(String),
    #[error("candidate not found in .staging/: {0}")]
    CandidateNotFound(String),
    #[error("shadow replay required before promotion for candidate {0}")]
    ShadowReplayMissing(String),
    #[error("shadow replay failed for candidate {candidate_id}: {reason}")]
    ShadowReplayFailed {
        candidate_id: String,
        reason: String,
    },
    #[error("restrict-only candidate {0} attempted to widen permissions")]
    RestrictOnlyViolation(String),
    #[error("owner approval invalid: {0}")]
    InvalidOwnerApproval(String),
    #[error("anchor check refused promotion: {0}")]
    AnchorRefused(#[from] AnchorError),
    #[error("recovery snapshot tampered or invalid key")]
    SnapshotTampered,
    #[error("I/O error: {0}")]
    Io(String),
    #[error("decode error: {0}")]
    Decode(String),
}

/// Inert module or cartridge manifest placed into `.staging/`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CandidateManifest {
    pub candidate_id: String,
    pub module_id: String,
    pub version: String,
    pub epoch_id: u64,
    pub catalog_revision: u64,
    pub tree_size: u64,
    pub manifest_digest: String,
    /// When true, the candidate may only restrict action paths and never widen grants.
    pub restrict_only: bool,
    #[serde(default)]
    pub denied_action_paths: Vec<String>,
    #[serde(default)]
    pub granted_action_paths: Vec<String>,
    #[serde(default)]
    pub max_allowed_false_denials: usize,
}

impl CandidateManifest {
    /// Deterministic SHA-256 digest over canonical candidate JSON.
    pub fn canonical_digest(&self) -> Result<String, StageError> {
        let bytes = serde_json::to_vec(self).map_err(|e| StageError::Decode(e.to_string()))?;
        Ok(hex::encode(Sha256::digest(&bytes)))
    }
}

/// Already-admitted event record fetched from Data Dock port 8413 (`GET /v1/events`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DataDockHistoryEvent {
    pub event_id: u64,
    pub agent_id: String,
    pub action_path: String,
    pub event_type: String,
    /// `"allow"` or `"deny"` recorded by the Base Node Evidence Ledger.
    pub decision: String,
    pub timestamp_ms: i64,
    #[serde(default)]
    pub payload: serde_json::Value,
}

/// Result of deterministic shadow replay against Data Dock port 8413 history.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShadowReplayReport {
    pub candidate_id: String,
    pub candidate_digest: String,
    pub data_dock_port: u16,
    pub replayed_events: usize,
    pub false_denials: usize,
    pub matched_blocks: usize,
    pub history_digest: String,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

/// Explicit ML-DSA-65 owner approval required to promote an inert `.staging/` candidate.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OwnerApproval {
    pub candidate_id: String,
    pub candidate_digest: String,
    pub approver_id: String,
    pub approved_at_unix: i64,
    pub signature_hex: String,
}

/// Temporary lease or capability grant held in runtime state (NEVER resurrected on recovery).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TemporaryGrant {
    pub grant_id: String,
    pub agent_id: String,
    pub action_path: String,
    pub uses_remaining: u32,
    pub expires_at_unix: i64,
}

/// Persisted `.staging/` envelope keeping the candidate inert alongside optional replay proof.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StagedEntry {
    pub candidate: CandidateManifest,
    pub candidate_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadow_report: Option<ShadowReplayReport>,
}

/// Sealed backup snapshot carrying durable active modules plus archived temporary grants.
/// Restoring this snapshot ALWAYS purges all archived temporary grants (Kavrix ADR 0002).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoverySnapshot {
    pub format: String,
    pub created_at_unix: i64,
    pub active_modules: Vec<CandidateManifest>,
    /// Preserved in the backup payload for audit inspection, unconditionally discarded on restore.
    pub archived_temporary_grants: Vec<TemporaryGrant>,
    pub hmac_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryOutcome {
    pub restored_modules: usize,
    pub purged_temporary_grants: usize,
    pub discarded_staged_candidates: usize,
}

/// Parse a Data Dock port 8413 `/v1/events` JSON body (`{"events":[...]}` or `[...]`).
pub fn parse_data_dock_events_json(raw: &[u8]) -> Result<Vec<DataDockHistoryEvent>, StageError> {
    let val: serde_json::Value =
        serde_json::from_slice(raw).map_err(|e| StageError::Decode(e.to_string()))?;
    if let Some(arr) = val.get("events") {
        serde_json::from_value(arr.clone()).map_err(|e| StageError::Decode(e.to_string()))
    } else {
        serde_json::from_value(val).map_err(|e| StageError::Decode(e.to_string()))
    }
}

/// Deterministically shadow-replay a staged candidate against Data Dock port 8413 history.
pub fn shadow_replay_candidate(
    candidate: &CandidateManifest,
    history: &[DataDockHistoryEvent],
) -> Result<ShadowReplayReport, StageError> {
    let candidate_digest = candidate.canonical_digest()?;
    let hist_bytes = serde_json::to_vec(history).map_err(|e| StageError::Decode(e.to_string()))?;
    let history_digest = hex::encode(Sha256::digest(&hist_bytes));

    if candidate.restrict_only && !candidate.granted_action_paths.is_empty() {
        return Ok(ShadowReplayReport {
            candidate_id: candidate.candidate_id.clone(),
            candidate_digest,
            data_dock_port: DATA_DOCK_DEFAULT_PORT,
            replayed_events: history.len(),
            false_denials: 0,
            matched_blocks: 0,
            history_digest,
            passed: false,
            failure_reason: Some(format!(
                "restrict_only candidate {} attempted to add {} grants",
                candidate.candidate_id,
                candidate.granted_action_paths.len()
            )),
        });
    }

    let mut false_denials = 0usize;
    let mut matched_blocks = 0usize;
    for ev in history {
        let blocked = candidate
            .denied_action_paths
            .iter()
            .any(|p| ev.action_path == *p || ev.action_path.starts_with(&format!("{p}:")));
        if blocked {
            if ev.decision.eq_ignore_ascii_case("allow") {
                false_denials += 1;
            } else {
                matched_blocks += 1;
            }
        }
    }

    let passed = false_denials <= candidate.max_allowed_false_denials;
    let failure_reason = if passed {
        None
    } else {
        Some(format!(
            "shadow replay produced {false_denials} false denials (max {})",
            candidate.max_allowed_false_denials
        ))
    };

    Ok(ShadowReplayReport {
        candidate_id: candidate.candidate_id.clone(),
        candidate_digest,
        data_dock_port: DATA_DOCK_DEFAULT_PORT,
        replayed_events: history.len(),
        false_denials,
        matched_blocks,
        history_digest,
        passed,
        failure_reason,
    })
}

/// Sign an explicit owner promotion approval with ML-DSA-65.
pub fn sign_owner_approval(
    candidate: &CandidateManifest,
    approver_id: &str,
    approved_at_unix: i64,
    owner_signer: &SignKeypair,
) -> Result<OwnerApproval, StageError> {
    let candidate_digest = candidate.canonical_digest()?;
    let msg = owner_approval_bytes(
        &candidate.candidate_id,
        &candidate_digest,
        approver_id,
        approved_at_unix,
    );
    let sig = mldsa65_sign_detached(&msg, owner_signer)
        .map_err(|e| StageError::InvalidOwnerApproval(e.to_string()))?;
    Ok(OwnerApproval {
        candidate_id: candidate.candidate_id.clone(),
        candidate_digest,
        approver_id: approver_id.to_string(),
        approved_at_unix,
        signature_hex: hex::encode(sig),
    })
}

fn verify_owner_approval(
    approval: &OwnerApproval,
    expected_candidate_id: &str,
    expected_digest: &str,
    owner_public_key: &[u8],
) -> Result<(), StageError> {
    if approval.candidate_id != expected_candidate_id
        || approval.candidate_digest != expected_digest
    {
        return Err(StageError::InvalidOwnerApproval(
            "approval candidate_id or digest mismatch".into(),
        ));
    }
    let msg = owner_approval_bytes(
        &approval.candidate_id,
        &approval.candidate_digest,
        &approval.approver_id,
        approval.approved_at_unix,
    );
    let sig = hex::decode(approval.signature_hex.trim())
        .map_err(|_| StageError::InvalidOwnerApproval("invalid signature hex".into()))?;
    mldsa65_verify_detached(&msg, &sig, owner_public_key)
        .map_err(|_| StageError::InvalidOwnerApproval("ML-DSA-65 signature invalid".into()))?;
    Ok(())
}

fn owner_approval_bytes(
    candidate_id: &str,
    candidate_digest: &str,
    approver_id: &str,
    approved_at_unix: i64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        OWNER_APPROVAL_DOMAIN.len()
            + candidate_id.len()
            + candidate_digest.len()
            + approver_id.len()
            + 32,
    );
    out.extend_from_slice(OWNER_APPROVAL_DOMAIN);
    for f in [
        candidate_id.as_bytes(),
        candidate_digest.as_bytes(),
        approver_id.as_bytes(),
        &approved_at_unix.to_be_bytes(),
    ] {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// Manages `.staging/` inert candidates, promoted active modules and transient grants.
pub struct StageStore {
    root: PathBuf,
    staging_dir: PathBuf,
    active_dir: PathBuf,
    grants_path: PathBuf,
}

impl StageStore {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, StageError> {
        let root = root.into();
        let staging_dir = root.join(".staging");
        let active_dir = root.join("active");
        let grants_path = root.join("temporary-grants.json");
        ensure_private_dir(&staging_dir)?;
        ensure_private_dir(&active_dir)?;
        Ok(Self {
            root,
            staging_dir,
            active_dir,
            grants_path,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn staging_dir(&self) -> &Path {
        &self.staging_dir
    }

    /// Stage an imported candidate inertly under `.staging/`. Does NOT activate it.
    pub fn stage_candidate(
        &self,
        candidate: &CandidateManifest,
    ) -> Result<StagedEntry, StageError> {
        validate_id(&candidate.candidate_id)?;
        validate_id(&candidate.module_id)?;
        let digest = candidate.canonical_digest()?;
        let entry = StagedEntry {
            candidate: candidate.clone(),
            candidate_digest: digest,
            shadow_report: None,
        };
        let path = self.staged_path(&candidate.candidate_id);
        write_private_json(&path, &entry)?;
        Ok(entry)
    }

    /// List currently staged (inert) candidates in `.staging/`.
    pub fn staged_candidates(&self) -> Result<Vec<StagedEntry>, StageError> {
        read_json_dir(&self.staging_dir)
    }

    /// List currently promoted (live) active modules. Never returns `.staging/` candidates.
    pub fn active_modules(&self) -> Result<Vec<CandidateManifest>, StageError> {
        read_json_dir(&self.active_dir)
    }

    /// Run deterministic Data Dock port 8413 shadow replay for a staged candidate and bind
    /// the replay report to its `.staging/` entry.
    pub fn run_shadow_replay(
        &self,
        candidate_id: &str,
        history: &[DataDockHistoryEvent],
    ) -> Result<ShadowReplayReport, StageError> {
        validate_id(candidate_id)?;
        let path = self.staged_path(candidate_id);
        let raw = read_stage_file(&path)?
            .ok_or_else(|| StageError::CandidateNotFound(candidate_id.to_string()))?;
        let mut entry: StagedEntry =
            serde_json::from_slice(&raw).map_err(|e| StageError::Decode(e.to_string()))?;
        let report = shadow_replay_candidate(&entry.candidate, history)?;
        entry.shadow_report = Some(report.clone());
        write_private_json(&path, &entry)?;
        Ok(report)
    }

    /// Promote an inert `.staging/` candidate to `active/` only after shadow replay passes,
    /// ML-DSA-65 owner approval verifies and `aep-dock-anchor` confirms monotonicity.
    pub fn promote_candidate(
        &self,
        candidate_id: &str,
        approval: &OwnerApproval,
        owner_public_key: &[u8],
        anchor_store: &AnchorStore,
        allow_initial_anchor: bool,
        now_unix: i64,
    ) -> Result<CandidateManifest, StageError> {
        validate_id(candidate_id)?;
        let staged_path = self.staged_path(candidate_id);
        let raw = read_stage_file(&staged_path)?
            .ok_or_else(|| StageError::CandidateNotFound(candidate_id.to_string()))?;
        let entry: StagedEntry =
            serde_json::from_slice(&raw).map_err(|e| StageError::Decode(e.to_string()))?;
        let current_digest = entry.candidate.canonical_digest()?;
        if entry.candidate_digest != current_digest {
            return Err(StageError::ShadowReplayFailed {
                candidate_id: candidate_id.to_string(),
                reason: String::from("staged candidate digest mismatch"),
            });
        }
        if entry.candidate.restrict_only && !entry.candidate.granted_action_paths.is_empty() {
            return Err(StageError::RestrictOnlyViolation(candidate_id.to_string()));
        }
        let report = entry
            .shadow_report
            .as_ref()
            .ok_or_else(|| StageError::ShadowReplayMissing(candidate_id.to_string()))?;
        if report.candidate_digest != current_digest {
            return Err(StageError::ShadowReplayFailed {
                candidate_id: candidate_id.to_string(),
                reason: String::from("candidate modified after shadow replay"),
            });
        }
        if !report.passed {
            return Err(StageError::ShadowReplayFailed {
                candidate_id: candidate_id.to_string(),
                reason: report
                    .failure_reason
                    .clone()
                    .unwrap_or_else(|| String::from("shadow replay failed")),
            });
        }

        verify_owner_approval(approval, candidate_id, &current_digest, owner_public_key)?;

        anchor_store.verify_and_advance(
            AnchorScopeKind::CartridgeEpoch,
            &entry.candidate.module_id,
            &AnchorHead {
                revision: entry.candidate.catalog_revision,
                tree_size: entry.candidate.tree_size,
                head_digest: entry.candidate.manifest_digest.clone(),
                observed_at_unix: now_unix,
            },
            allow_initial_anchor,
        )?;

        let active_path = self
            .active_dir
            .join(format!("{}.json", entry.candidate.module_id));
        write_private_json(&active_path, &entry.candidate)?;
        fs::remove_file(&staged_path).map_err(|e| StageError::Io(e.to_string()))?;
        Ok(entry.candidate)
    }

    /// Record a temporary runtime lease or capability grant.
    pub fn record_temporary_grant(&self, grant: TemporaryGrant) -> Result<(), StageError> {
        validate_id(&grant.grant_id)?;
        let mut map: BTreeMap<String, TemporaryGrant> = self
            .active_temporary_grants()?
            .into_iter()
            .map(|g| (g.grant_id.clone(), g))
            .collect();
        map.insert(grant.grant_id.clone(), grant);
        let list: Vec<TemporaryGrant> = map.into_values().collect();
        write_private_json(&self.grants_path, &list)
    }

    /// List currently live temporary grants/leases.
    pub fn active_temporary_grants(&self) -> Result<Vec<TemporaryGrant>, StageError> {
        let Some(raw) = read_stage_file(&self.grants_path)? else {
            return Ok(Vec::new());
        };
        serde_json::from_slice(&raw).map_err(|e| StageError::Decode(e.to_string()))
    }

    /// Seal an HMAC-SHA256 authenticated backup snapshot containing durable active modules
    /// plus a copy of temporary grants active at snapshot time.
    pub fn create_recovery_snapshot(
        &self,
        snapshot_key: &[u8; 32],
        now_unix: i64,
    ) -> Result<RecoverySnapshot, StageError> {
        let active_modules = self.active_modules()?;
        let archived_temporary_grants = self.active_temporary_grants()?;
        let mut snap = RecoverySnapshot {
            format: String::from(SNAPSHOT_FORMAT_V1),
            created_at_unix: now_unix,
            active_modules,
            archived_temporary_grants,
            hmac_hex: String::new(),
        };
        let tag = compute_snapshot_hmac(snapshot_key, &snap)?;
        snap.hmac_hex = hex::encode(tag);
        Ok(snap)
    }

    /// Restore durable active modules from a verified [`RecoverySnapshot`] while
    /// unconditionally purging all archived and in-flight temporary grants and `.staging/`
    /// entries so recovery NEVER resurrects revoked or expired authority (Kavrix ADR 0002).
    pub fn restore_from_snapshot(
        &self,
        snapshot: &RecoverySnapshot,
        snapshot_key: &[u8; 32],
    ) -> Result<RecoveryOutcome, StageError> {
        if snapshot.format != SNAPSHOT_FORMAT_V1 {
            return Err(StageError::SnapshotTampered);
        }
        let expected = compute_snapshot_hmac(snapshot_key, snapshot)?;
        let provided =
            hex::decode(snapshot.hmac_hex.trim()).map_err(|_| StageError::SnapshotTampered)?;
        if provided.len() != expected.len() || !bool::from(provided.ct_eq(&expected)) {
            return Err(StageError::SnapshotTampered);
        }

        // Discard any unpromoted .staging/ candidates
        let discarded_staged_candidates = clear_json_dir(&self.staging_dir)?;
        // Replace active/ cleanly with durable modules from verified snapshot
        let _ = clear_json_dir(&self.active_dir)?;
        for module in &snapshot.active_modules {
            validate_id(&module.module_id)?;
            let path = self.active_dir.join(format!("{}.json", module.module_id));
            write_private_json(&path, module)?;
        }

        // Unconditionally purge all temporary leases/grants (both live and archived in backup!)
        let prior_live = self.active_temporary_grants()?.len();
        if self.grants_path.exists() {
            fs::remove_file(&self.grants_path).map_err(|e| StageError::Io(e.to_string()))?;
        }
        let purged_temporary_grants = snapshot.archived_temporary_grants.len().max(prior_live);

        Ok(RecoveryOutcome {
            restored_modules: snapshot.active_modules.len(),
            purged_temporary_grants,
            discarded_staged_candidates,
        })
    }

    fn staged_path(&self, candidate_id: &str) -> PathBuf {
        self.staging_dir.join(format!("{candidate_id}.json"))
    }
}

fn validate_id(id: &str) -> Result<(), StageError> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 96
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        || trimmed.contains("..")
    {
        return Err(StageError::InvalidId(id.to_string()));
    }
    Ok(())
}

fn compute_snapshot_hmac(
    key: &[u8; 32],
    snapshot: &RecoverySnapshot,
) -> Result<[u8; 32], StageError> {
    let mut clone = snapshot.clone();
    clone.hmac_hex.clear();
    let body = serde_json::to_vec(&clone).map_err(|e| StageError::Decode(e.to_string()))?;
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| StageError::SnapshotTampered)?;
    mac.update(SNAPSHOT_HMAC_DOMAIN);
    mac.update(&body);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

static STAGE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
fn stage_euid() -> u32 {
    #[allow(unsafe_code)]
    // SAFETY: libc::geteuid returns the process effective UID without side effects.
    unsafe {
        libc::geteuid()
    }
}

fn read_stage_file(path: &Path) -> Result<Option<Vec<u8>>, StageError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(StageError::Io(e.to_string())),
    };
    let meta = file.metadata().map_err(|e| StageError::Io(e.to_string()))?;
    if !meta.is_file() {
        return Err(StageError::Io(format!(
            "refusing non-regular stage file {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if (meta.permissions().mode() & 0o077) != 0 || meta.uid() != stage_euid() {
            return Err(StageError::Io(format!(
                "refusing stage file {} with insecure permissions or owner",
                path.display()
            )));
        }
    }
    let mut out = Vec::new();
    file.read_to_end(&mut out)
        .map_err(|e| StageError::Io(e.to_string()))?;
    Ok(Some(out))
}

fn write_private_json<T: Serialize>(path: &Path, value: &T) -> Result<(), StageError> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| StageError::Decode(e.to_string()))?;
    let parent = path
        .parent()
        .ok_or_else(|| StageError::Io("path missing parent".into()))?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(StageError::Io(format!(
                "refusing to overwrite symlink stage file {}",
                path.display()
            )));
        }
    }
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("stage");
    let lock_path = parent.join(format!(".{name}.lock"));
    let mut lock_opts = OpenOptions::new();
    lock_opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        lock_opts
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .mode(0o600);
    }
    let lock_fd = lock_opts
        .open(&lock_path)
        .map_err(|e| StageError::Io(e.to_string()))?;
    lock_fd.lock().map_err(|e| StageError::Io(e.to_string()))?;
    let seq = STAGE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.tmp.{}.{seq}", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(&bytes)?;
        file.sync_all()
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(StageError::Io(e.to_string()));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(StageError::Io(e.to_string()));
    }
    #[cfg(unix)]
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    drop(lock_fd);
    Ok(())
}

fn ensure_private_dir(dir: &Path) -> Result<(), StageError> {
    fs::create_dir_all(dir).map_err(|e| StageError::Io(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| StageError::Io(e.to_string()))?;
    }
    Ok(())
}

fn read_json_dir<T: for<'de> Deserialize<'de>>(dir: &Path) -> Result<Vec<T>, StageError> {
    let mut out = Vec::new();
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| StageError::Io(e.to_string()))?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| {
            p.is_file()
                && p.extension().and_then(|s| s.to_str()) == Some("json")
                && !p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.starts_with('.'))
        })
        .collect();
    entries.sort();
    for path in entries {
        let Some(raw) = read_stage_file(&path)? else {
            continue;
        };
        let parsed: T =
            serde_json::from_slice(&raw).map_err(|e| StageError::Decode(e.to_string()))?;
        out.push(parsed);
    }
    Ok(out)
}

fn clear_json_dir(dir: &Path) -> Result<usize, StageError> {
    let mut count = 0usize;
    for entry in fs::read_dir(dir).map_err(|e| StageError::Io(e.to_string()))? {
        let path = entry.map_err(|e| StageError::Io(e.to_string()))?.path();
        if path.is_file() && path.extension().and_then(|s| s.to_str()) == Some("json") {
            fs::remove_file(&path).map_err(|e| StageError::Io(e.to_string()))?;
            count += 1;
        }
    }
    Ok(count)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use aep_dock_anchor::AnchorKey;
    use aep_lattice_crypto::generate_sign_keypair;

    fn sample_history() -> Vec<DataDockHistoryEvent> {
        let raw = serde_json::json!({
            "events": [
                {
                    "event_id": 1,
                    "agent_id": "agent-a",
                    "action_path": "repo:build:check",
                    "event_type": "BUILD",
                    "decision": "allow",
                    "timestamp_ms": 1_796_290_000_000i64,
                    "payload": {}
                },
                {
                    "event_id": 2,
                    "agent_id": "agent-b",
                    "action_path": "egress:exfil",
                    "event_type": "EGRESS",
                    "decision": "deny",
                    "timestamp_ms": 1_796_290_001_000i64,
                    "payload": {}
                }
            ]
        })
        .to_string();
        parse_data_dock_events_json(raw.as_bytes()).unwrap()
    }

    #[test]
    fn staged_candidate_remains_inert_until_shadow_replay_and_owner_approval() {
        let dir = tempfile::tempdir().unwrap();
        let stage = StageStore::new(dir.path().join("stage")).unwrap();
        let anchor = AnchorStore::new(
            dir.path().join("anchors"),
            AnchorKey::from_bytes([0x11u8; 32]),
        )
        .unwrap();
        let owner = generate_sign_keypair();
        let intruder = generate_sign_keypair();
        let now = 1_796_290_000i64;

        let cand = CandidateManifest {
            candidate_id: String::from("cand-ci-v1"),
            module_id: String::from("aep-ci"),
            version: String::from("2.9.0"),
            epoch_id: 1,
            catalog_revision: 1,
            tree_size: 10,
            manifest_digest: String::from("digest-ci-1"),
            restrict_only: true,
            denied_action_paths: vec![String::from("egress:exfil")],
            granted_action_paths: vec![],
            max_allowed_false_denials: 0,
        };
        stage.stage_candidate(&cand).unwrap();

        // Candidate is strictly inert inside .staging/ and invisible to active_modules()
        assert!(stage.active_modules().unwrap().is_empty());
        assert_eq!(stage.staged_candidates().unwrap().len(), 1);

        // Promotion without shadow replay is refused
        let approval = sign_owner_approval(&cand, "operator", now, &owner).unwrap();
        assert!(matches!(
            stage.promote_candidate("cand-ci-v1", &approval, &owner.public, &anchor, true, now),
            Err(StageError::ShadowReplayMissing(_))
        ));

        // Shadow replay against Data Dock 8413 history passes with zero false denials
        let report = stage
            .run_shadow_replay("cand-ci-v1", &sample_history())
            .unwrap();
        assert!(report.passed);
        assert_eq!(report.data_dock_port, DATA_DOCK_DEFAULT_PORT);
        assert_eq!(report.false_denials, 0);
        assert_eq!(report.matched_blocks, 1);

        // Wrong owner key is refused
        let forged = sign_owner_approval(&cand, "intruder", now, &intruder).unwrap();
        assert!(matches!(
            stage.promote_candidate("cand-ci-v1", &forged, &owner.public, &anchor, true, now),
            Err(StageError::InvalidOwnerApproval(_))
        ));
        assert!(stage.active_modules().unwrap().is_empty());

        // Valid owner approval promotes atomically and advances anchor
        let promoted = stage
            .promote_candidate("cand-ci-v1", &approval, &owner.public, &anchor, true, now)
            .unwrap();
        assert_eq!(promoted.module_id, "aep-ci");
        assert_eq!(stage.active_modules().unwrap().len(), 1);
        assert!(stage.staged_candidates().unwrap().is_empty());
    }

    #[test]
    fn shadow_replay_refuses_false_denials_and_restrict_only_widening() {
        let dir = tempfile::tempdir().unwrap();
        let stage = StageStore::new(dir.path().join("stage")).unwrap();
        let anchor = AnchorStore::new(
            dir.path().join("anchors"),
            AnchorKey::from_bytes([0x22u8; 32]),
        )
        .unwrap();
        let owner = generate_sign_keypair();
        let now = 1_796_290_000i64;

        // Candidate blocking a known-good allowed action triggers false denial refusal
        let noisy = CandidateManifest {
            candidate_id: String::from("cand-noisy"),
            module_id: String::from("aep-ci"),
            version: String::from("2.9.0"),
            epoch_id: 1,
            catalog_revision: 1,
            tree_size: 10,
            manifest_digest: String::from("digest-noisy"),
            restrict_only: true,
            denied_action_paths: vec![String::from("repo:build:check")],
            granted_action_paths: vec![],
            max_allowed_false_denials: 0,
        };
        stage.stage_candidate(&noisy).unwrap();
        let rep = stage
            .run_shadow_replay("cand-noisy", &sample_history())
            .unwrap();
        assert!(!rep.passed);
        assert_eq!(rep.false_denials, 1);
        let approval = sign_owner_approval(&noisy, "operator", now, &owner).unwrap();
        assert!(matches!(
            stage.promote_candidate("cand-noisy", &approval, &owner.public, &anchor, true, now),
            Err(StageError::ShadowReplayFailed { .. })
        ));

        // Restrict-only candidate attempting to add grants is refused
        let widening = CandidateManifest {
            candidate_id: String::from("cand-widen"),
            module_id: String::from("aep-ci"),
            version: String::from("2.9.0"),
            epoch_id: 1,
            catalog_revision: 1,
            tree_size: 10,
            manifest_digest: String::from("digest-widen"),
            restrict_only: true,
            denied_action_paths: vec![],
            granted_action_paths: vec![String::from("root:sudo")],
            max_allowed_false_denials: 0,
        };
        stage.stage_candidate(&widening).unwrap();
        let widen_rep = stage
            .run_shadow_replay("cand-widen", &sample_history())
            .unwrap();
        assert!(!widen_rep.passed);
        let widen_approval = sign_owner_approval(&widening, "operator", now, &owner).unwrap();
        assert!(matches!(
            stage.promote_candidate(
                "cand-widen",
                &widen_approval,
                &owner.public,
                &anchor,
                true,
                now
            ),
            Err(StageError::RestrictOnlyViolation(_))
        ));
    }

    #[test]
    fn recovery_snapshot_purges_all_temporary_grants_and_never_resurrects_authority() {
        let dir = tempfile::tempdir().unwrap();
        let stage = StageStore::new(dir.path().join("stage")).unwrap();
        let anchor = AnchorStore::new(
            dir.path().join("anchors"),
            AnchorKey::from_bytes([0x33u8; 32]),
        )
        .unwrap();
        let owner = generate_sign_keypair();
        let snap_key = [0x44u8; 32];
        let now = 1_796_290_000i64;

        // Promote durable module
        let cand = CandidateManifest {
            candidate_id: String::from("cand-durable"),
            module_id: String::from("aep-ontology-maker"),
            version: String::from("2.9.0"),
            epoch_id: 1,
            catalog_revision: 1,
            tree_size: 10,
            manifest_digest: String::from("digest-ont-1"),
            restrict_only: true,
            denied_action_paths: vec![],
            granted_action_paths: vec![],
            max_allowed_false_denials: 0,
        };
        stage.stage_candidate(&cand).unwrap();
        stage
            .run_shadow_replay("cand-durable", &sample_history())
            .unwrap();
        let approval = sign_owner_approval(&cand, "operator", now, &owner).unwrap();
        stage
            .promote_candidate("cand-durable", &approval, &owner.public, &anchor, true, now)
            .unwrap();

        // Issue temporary grants prior to backup snapshot
        stage
            .record_temporary_grant(TemporaryGrant {
                grant_id: String::from("grant-temp-1"),
                agent_id: String::from("agent-a"),
                action_path: String::from("deploy:prod"),
                uses_remaining: 1,
                expires_at_unix: now + 600,
            })
            .unwrap();
        assert_eq!(stage.active_temporary_grants().unwrap().len(), 1);

        // Seal recovery snapshot while grant was active
        let mut snapshot = stage.create_recovery_snapshot(&snap_key, now + 5).unwrap();
        assert_eq!(snapshot.archived_temporary_grants.len(), 1);

        // Tampered snapshot is rejected
        snapshot.created_at_unix += 1;
        assert_eq!(
            stage.restore_from_snapshot(&snapshot, &snap_key),
            Err(StageError::SnapshotTampered)
        );
        snapshot.created_at_unix -= 1;

        // Restoring the authentic snapshot restores durable modules and PURGES all temporary grants
        let outcome = stage.restore_from_snapshot(&snapshot, &snap_key).unwrap();
        assert_eq!(outcome.restored_modules, 1);
        assert_eq!(outcome.purged_temporary_grants, 1);
        assert!(
            stage.active_temporary_grants().unwrap().is_empty(),
            "recovery must never resurrect archived temporary grants"
        );
        assert_eq!(stage.active_modules().unwrap().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn aep_sec_060_stage_refuses_symlink_and_group_readable() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let stage = StageStore::new(dir.path()).unwrap();
        let victim = dir.path().join("victim.json");
        fs::write(&victim, b"[]").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).unwrap();

        let grants_link = dir.path().join("temporary-grants.json");
        symlink(&victim, &grants_link).unwrap();
        assert!(stage.active_temporary_grants().is_err());

        fs::remove_file(&grants_link).unwrap();
        fs::write(&grants_link, b"[]").unwrap();
        fs::set_permissions(&grants_link, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(stage.active_temporary_grants().is_err());

        fs::set_permissions(&grants_link, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(stage.active_temporary_grants().unwrap().is_empty());
    }
}
