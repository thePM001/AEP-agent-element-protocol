#![forbid(unsafe_code)]

//! Pure zero-unsafe sealed write-ahead dispatch and CAW launch typestate kernel
//! for AEP 2.9 formal verification.
//!
//! Designed as a clean-room Layer 0 primitive with zero external normal dependencies,
//! zero SQLite, zero async runtime, zero dynamic closure callbacks and zero panics
//! so Charon plus Aeneas extract the typestate transitions and trace state machine
//! directly into `AEP-Components/lean/Aep29/DispatchGate/`.
//!
//! Sealed linear progression enforced at compile time and verified by trace induction:
//! `ProposedFrame -> AdmittedFrame (allow == true) -> CommittedLatticeEvidence -> DockDispatchCap | CawLaunchCap`.

use core::fmt;

/// Target execution surface authorized by a sealed dispatch capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum DispatchTarget {
    /// Base Node dock apply and bound outbound request dispatch.
    Dock = 0,
    /// Rootless gVisor CAW sandbox launch.
    Caw = 1,
}

impl DispatchTarget {
    /// Canonical lowercase label for this execution target.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dock => "dock",
            Self::Caw => "caw",
        }
    }
}

/// Deterministic denial reason returned when a typestate precondition fails (`DENY on miss`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchGateError {
    /// Payload digest is empty or whitespace-only.
    EmptyPayloadDigest,
    /// Action or command identifier is empty or whitespace-only.
    EmptyActionId,
    /// Admit Gate returned `allow == false`, blocking evidence commit and capability minting.
    AdmitDenied,
    /// Commit receipt carries a zero `event_id`.
    InvalidCommitEventId,
    /// Commit receipt carries a zero `log_seq`.
    ZeroLogSequence,
    /// Commit receipt `(event_id, payload_digest)` does not match the admitted or committed frame.
    CommitReceiptMismatch,
    /// Attempted to mint a capability for the wrong execution surface (`Dock` vs `Caw`).
    TargetMismatch,
    /// Trace step referenced a frame or evidence entry that does not exist in the prior state.
    MissingPriorState,
}

impl fmt::Display for DispatchGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::EmptyPayloadDigest => "dispatch gate refused empty payload digest",
            Self::EmptyActionId => "dispatch gate refused empty action identifier",
            Self::AdmitDenied => "dispatch gate refused frame with allow == false",
            Self::InvalidCommitEventId => "dispatch gate refused zero commit event_id",
            Self::ZeroLogSequence => "dispatch gate refused zero lattice log sequence",
            Self::CommitReceiptMismatch => {
                "dispatch gate refused mismatched (event_id, payload_digest) commit receipt"
            }
            Self::TargetMismatch => "dispatch gate refused capability mint for wrong target",
            Self::MissingPriorState => {
                "dispatch gate refused transition without required prior state"
            }
        };
        f.write_str(msg)
    }
}

impl std::error::Error for DispatchGateError {}

/// Evidence receipt returned by the outer storage shell after durable lattice-log
/// or CAW audit-log commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitReceipt {
    pub event_id: u64,
    pub payload_digest: String,
    pub log_seq: u64,
}

impl CommitReceipt {
    /// Construct a commit receipt binding `event_id`, `payload_digest` and `log_seq`.
    #[must_use]
    pub fn new(event_id: u64, payload_digest: impl Into<String>, log_seq: u64) -> Self {
        Self {
            event_id,
            payload_digest: payload_digest.into(),
            log_seq,
        }
    }
}

/// Stage 1 sealed typestate: a proposed frame awaiting Admit Gate evaluation.
///
/// All fields are private so external crates must construct values via [`propose_frame`].
#[derive(Debug, PartialEq, Eq)]
pub struct ProposedFrame {
    payload_digest: String,
    action_id: String,
    target: DispatchTarget,
    _sealed: (),
}

impl ProposedFrame {
    /// Construct a validated [`ProposedFrame`] (delegating to [`propose_frame`]).
    pub fn new(
        payload_digest: impl Into<String>,
        action_id: impl Into<String>,
        target: DispatchTarget,
    ) -> Result<Self, DispatchGateError> {
        propose_frame(payload_digest.into(), action_id.into(), target)
    }

    /// Canonical digest of the proposed payload or sandbox plan.
    #[must_use]
    pub fn payload_digest(&self) -> &str {
        &self.payload_digest
    }

    /// Action path or CAW command identifier bound to this frame.
    #[must_use]
    pub fn action_id(&self) -> &str {
        &self.action_id
    }

    /// Target execution surface for this frame.
    #[must_use]
    pub const fn target(&self) -> DispatchTarget {
        self.target
    }
}

/// Stage 2 sealed typestate: a frame that passed collect-all Admit with `allow == true`.
///
/// Linear (non-`Clone`, non-`Copy`) with private fields so downstream crates cannot
/// forge or duplicate an admitted frame.
#[derive(Debug, PartialEq, Eq)]
pub struct AdmittedFrame {
    payload_digest: String,
    action_id: String,
    target: DispatchTarget,
    allow: bool,
    _sealed: (),
}

impl AdmittedFrame {
    /// Canonical digest of the admitted payload or sandbox plan.
    #[must_use]
    pub fn payload_digest(&self) -> &str {
        &self.payload_digest
    }

    /// Action path or CAW command identifier bound to this admitted frame.
    #[must_use]
    pub fn action_id(&self) -> &str {
        &self.action_id
    }

    /// Target execution surface authorized by Admit.
    #[must_use]
    pub const fn target(&self) -> DispatchTarget {
        self.target
    }

    /// Always `true` for any live [`AdmittedFrame`] constructed through [`admit_frame`].
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        self.allow
    }
}

/// Stage 3 sealed typestate: proof that an [`AdmittedFrame`] was durably written to
/// the lattice log or hash-chained audit log before any execution side effect.
///
/// Linear (non-`Clone`, non-`Copy`) with private fields so capability minting strictly
/// consumes a verified commit evidence value.
#[derive(Debug, PartialEq, Eq)]
pub struct CommittedLatticeEvidence {
    event_id: u64,
    payload_digest: String,
    action_id: String,
    target: DispatchTarget,
    log_seq: u64,
    _sealed: (),
}

impl CommittedLatticeEvidence {
    /// Committed lattice-log or audit-log event identifier (strictly `> 0`).
    #[must_use]
    pub const fn event_id(&self) -> u64 {
        self.event_id
    }

    /// Committed payload or sandbox plan digest matching the admitted frame.
    #[must_use]
    pub fn payload_digest(&self) -> &str {
        &self.payload_digest
    }

    /// Action path or CAW command identifier bound to this commit.
    #[must_use]
    pub fn action_id(&self) -> &str {
        &self.action_id
    }

    /// Target execution surface recorded with this commit.
    #[must_use]
    pub const fn target(&self) -> DispatchTarget {
        self.target
    }

    /// Monotonic lattice-log commit sequence index (strictly `> 0`).
    #[must_use]
    pub const fn log_seq(&self) -> u64 {
        self.log_seq
    }
}

/// Stage 4a sealed linear capability authorizing Base Node dock apply and outbound dispatch.
///
/// Constructible exclusively via [`mint_dock_dispatch_cap`] from a verified
/// [`CommittedLatticeEvidence`] targeting [`DispatchTarget::Dock`].
#[derive(Debug, PartialEq, Eq)]
pub struct DockDispatchCap {
    event_id: u64,
    payload_digest: String,
    action_id: String,
    log_seq: u64,
    _sealed: (),
}

impl DockDispatchCap {
    /// Committed ledger row identifier backing this dispatch capability (strictly `> 0`).
    #[must_use]
    pub const fn event_id(&self) -> u64 {
        self.event_id
    }

    /// Committed frame digest backing this dispatch capability.
    #[must_use]
    pub fn payload_digest(&self) -> &str {
        &self.payload_digest
    }

    /// Admitted action path backing this dispatch capability.
    #[must_use]
    pub fn action_id(&self) -> &str {
        &self.action_id
    }

    /// Monotonic lattice-log sequence index at commit time (strictly `> 0`).
    #[must_use]
    pub const fn log_seq(&self) -> u64 {
        self.log_seq
    }

    /// Verify this capability binds exact `(event_id, payload_digest)` at the dispatch sink.
    pub fn verify_binding(
        &self,
        expected_event_id: u64,
        expected_payload_digest: &str,
    ) -> Result<(), DispatchGateError> {
        if self.event_id == 0 || expected_event_id == 0 {
            return Err(DispatchGateError::InvalidCommitEventId);
        }
        if self.log_seq == 0 {
            return Err(DispatchGateError::ZeroLogSequence);
        }
        if self.event_id != expected_event_id || self.payload_digest != expected_payload_digest {
            return Err(DispatchGateError::CommitReceiptMismatch);
        }
        Ok(())
    }
}

/// Stage 4b sealed linear capability authorizing one rootless gVisor CAW sandbox launch.
///
/// Constructible exclusively via [`mint_caw_launch_cap`] from a verified
/// [`CommittedLatticeEvidence`] targeting [`DispatchTarget::Caw`].
#[derive(Debug, PartialEq, Eq)]
pub struct CawLaunchCap {
    event_id: u64,
    payload_digest: String,
    action_id: String,
    log_seq: u64,
    _sealed: (),
}

impl CawLaunchCap {
    /// Committed start-event sequence identifier backing this CAW launch (strictly `> 0`).
    #[must_use]
    pub const fn event_id(&self) -> u64 {
        self.event_id
    }

    /// Committed sandbox plan digest backing this CAW launch.
    #[must_use]
    pub fn payload_digest(&self) -> &str {
        &self.payload_digest
    }

    /// Session and command identifier backing this CAW launch.
    #[must_use]
    pub fn action_id(&self) -> &str {
        &self.action_id
    }

    /// Monotonic audit-log sequence index at commit time (strictly `> 0`).
    #[must_use]
    pub const fn log_seq(&self) -> u64 {
        self.log_seq
    }

    /// Verify this capability binds the exact sandbox plan digest at `sandbox::run`.
    pub fn verify_plan_digest(&self, expected_plan_digest: &str) -> Result<(), DispatchGateError> {
        if self.event_id == 0 {
            return Err(DispatchGateError::InvalidCommitEventId);
        }
        if self.log_seq == 0 {
            return Err(DispatchGateError::ZeroLogSequence);
        }
        if expected_plan_digest.trim().is_empty() || self.payload_digest != expected_plan_digest {
            return Err(DispatchGateError::CommitReceiptMismatch);
        }
        Ok(())
    }
}

/// Transition 1: validate and seal a [`ProposedFrame`] (`DENY on miss` on empty inputs).
pub fn propose_frame(
    payload_digest: String,
    action_id: String,
    target: DispatchTarget,
) -> Result<ProposedFrame, DispatchGateError> {
    if payload_digest.trim().is_empty() {
        return Err(DispatchGateError::EmptyPayloadDigest);
    }
    if action_id.trim().is_empty() {
        return Err(DispatchGateError::EmptyActionId);
    }
    Ok(ProposedFrame {
        payload_digest,
        action_id,
        target,
        _sealed: (),
    })
}

/// Transition 2: advance [`ProposedFrame`] to [`AdmittedFrame`] strictly when `allow == true`.
pub fn admit_frame(
    proposed: ProposedFrame,
    allow: bool,
) -> Result<AdmittedFrame, DispatchGateError> {
    if !allow {
        return Err(DispatchGateError::AdmitDenied);
    }
    if proposed.payload_digest.trim().is_empty() {
        return Err(DispatchGateError::EmptyPayloadDigest);
    }
    if proposed.action_id.trim().is_empty() {
        return Err(DispatchGateError::EmptyActionId);
    }
    Ok(AdmittedFrame {
        payload_digest: proposed.payload_digest,
        action_id: proposed.action_id,
        target: proposed.target,
        allow: true,
        _sealed: (),
    })
}

/// Transition 3: advance [`AdmittedFrame`] to [`CommittedLatticeEvidence`] strictly after
/// validating `allow == true`, nonzero `(event_id, log_seq)` and exact `payload_digest` match.
pub fn commit_lattice_evidence(
    admitted: AdmittedFrame,
    receipt: &CommitReceipt,
) -> Result<CommittedLatticeEvidence, DispatchGateError> {
    if !admitted.allow {
        return Err(DispatchGateError::AdmitDenied);
    }
    if receipt.event_id == 0 {
        return Err(DispatchGateError::InvalidCommitEventId);
    }
    if receipt.log_seq == 0 {
        return Err(DispatchGateError::ZeroLogSequence);
    }
    if receipt.payload_digest.trim().is_empty() || receipt.payload_digest != admitted.payload_digest
    {
        return Err(DispatchGateError::CommitReceiptMismatch);
    }
    Ok(CommittedLatticeEvidence {
        event_id: receipt.event_id,
        payload_digest: admitted.payload_digest,
        action_id: admitted.action_id,
        target: admitted.target,
        log_seq: receipt.log_seq,
        _sealed: (),
    })
}

/// Transition 4a: mint linear [`DockDispatchCap`] strictly from [`CommittedLatticeEvidence`]
/// targeting [`DispatchTarget::Dock`] and matching `(expected_event_id, expected_payload_digest)`.
pub fn mint_dock_dispatch_cap(
    evidence: CommittedLatticeEvidence,
    expected_event_id: u64,
    expected_payload_digest: &str,
) -> Result<DockDispatchCap, DispatchGateError> {
    if evidence.target != DispatchTarget::Dock {
        return Err(DispatchGateError::TargetMismatch);
    }
    if evidence.event_id == 0 || expected_event_id == 0 {
        return Err(DispatchGateError::InvalidCommitEventId);
    }
    if evidence.log_seq == 0 {
        return Err(DispatchGateError::ZeroLogSequence);
    }
    if evidence.event_id != expected_event_id || evidence.payload_digest != expected_payload_digest
    {
        return Err(DispatchGateError::CommitReceiptMismatch);
    }
    Ok(DockDispatchCap {
        event_id: evidence.event_id,
        payload_digest: evidence.payload_digest,
        action_id: evidence.action_id,
        log_seq: evidence.log_seq,
        _sealed: (),
    })
}

/// Transition 4b: mint linear [`CawLaunchCap`] strictly from [`CommittedLatticeEvidence`]
/// targeting [`DispatchTarget::Caw`] and matching `(expected_event_id, expected_payload_digest)`.
pub fn mint_caw_launch_cap(
    evidence: CommittedLatticeEvidence,
    expected_event_id: u64,
    expected_payload_digest: &str,
) -> Result<CawLaunchCap, DispatchGateError> {
    if evidence.target != DispatchTarget::Caw {
        return Err(DispatchGateError::TargetMismatch);
    }
    if evidence.event_id == 0 || expected_event_id == 0 {
        return Err(DispatchGateError::InvalidCommitEventId);
    }
    if evidence.log_seq == 0 {
        return Err(DispatchGateError::ZeroLogSequence);
    }
    if evidence.event_id != expected_event_id || evidence.payload_digest != expected_payload_digest
    {
        return Err(DispatchGateError::CommitReceiptMismatch);
    }
    Ok(CawLaunchCap {
        event_id: evidence.event_id,
        payload_digest: evidence.payload_digest,
        action_id: evidence.action_id,
        log_seq: evidence.log_seq,
        _sealed: (),
    })
}

/// Committed lattice-log entry stored in the pure trace state machine model
/// mirroring `Aep29.DispatchGate.Extracted`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedLogEntry {
    pub step_index: u64,
    pub event_id: u64,
    pub payload_digest: String,
    pub action_id: String,
    pub target: DispatchTarget,
    pub log_seq: u64,
}

/// Capability emission record tracked in the pure trace state machine model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmittedCapRecord {
    pub step_index: u64,
    pub event_id: u64,
    pub payload_digest: String,
    pub target: DispatchTarget,
    pub log_seq: u64,
}

/// Pure single-step trace action executed by [`step_gate`] matching Lean 4 `GateAction`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateAction {
    Propose {
        payload_digest: String,
        action_id: String,
        target: DispatchTarget,
    },
    EvaluateAdmit {
        allow: bool,
    },
    CommitEvidence {
        event_id: u64,
        committed_payload_digest: String,
    },
    MintDockCap {
        expected_event_id: u64,
        expected_payload_digest: String,
    },
    MintCawCap {
        expected_event_id: u64,
        expected_payload_digest: String,
    },
}

/// Pure trace state machine mirroring `Aep29.DispatchGate.Extracted.GateState`.
#[derive(Debug, Default)]
pub struct GateState {
    step_count: u64,
    next_log_seq: u64,
    pending_proposed: Option<ProposedFrame>,
    pending_admitted: Option<AdmittedFrame>,
    pending_evidence: Option<CommittedLatticeEvidence>,
    committed_log: Vec<CommittedLogEntry>,
    emitted_caps: Vec<EmittedCapRecord>,
}

impl GateState {
    /// Construct an empty initial trace state (`step_count == 0`, empty log and cap history).
    #[must_use]
    pub fn initial() -> Self {
        Self::default()
    }

    /// Total number of accepted transitions executed so far.
    #[must_use]
    pub const fn step_count(&self) -> u64 {
        self.step_count
    }

    /// Append-only history of committed lattice-log entries.
    #[must_use]
    pub fn committed_log(&self) -> &[CommittedLogEntry] {
        &self.committed_log
    }

    /// Append-only history of emitted `DockDispatchCap` and `CawLaunchCap` capabilities.
    #[must_use]
    pub fn emitted_caps(&self) -> &[EmittedCapRecord] {
        &self.emitted_caps
    }

    /// Verify the write-ahead invariant holds across every emitted capability in this state:
    /// every emitted capability has a strictly earlier committed log entry (`commit.step_index < cap.step_index`)
    /// matching exact `(event_id, payload_digest, target, log_seq)` with `event_id > 0` and `log_seq > 0`.
    #[must_use]
    pub fn holds_write_ahead_invariant(&self) -> bool {
        self.emitted_caps.iter().all(|cap| {
            cap.event_id > 0
                && cap.log_seq > 0
                && self.committed_log.iter().any(|entry| {
                    entry.step_index < cap.step_index
                        && entry.event_id == cap.event_id
                        && entry.payload_digest == cap.payload_digest
                        && entry.target == cap.target
                        && entry.log_seq == cap.log_seq
                })
        })
    }
}

/// Execute one pure state transition on [`GateState`], consuming prior sealed typestate values
/// and recording committed evidence strictly before capability minting.
pub fn step_gate(state: &mut GateState, action: GateAction) -> Result<(), DispatchGateError> {
    match action {
        GateAction::Propose {
            payload_digest,
            action_id,
            target,
        } => {
            let proposed = propose_frame(payload_digest, action_id, target)?;
            state.pending_proposed = Some(proposed);
            state.pending_admitted = None;
            state.pending_evidence = None;
            state.step_count = state.step_count.saturating_add(1);
            Ok(())
        }
        GateAction::EvaluateAdmit { allow } => {
            let proposed = state
                .pending_proposed
                .take()
                .ok_or(DispatchGateError::MissingPriorState)?;
            let admitted = admit_frame(proposed, allow)?;
            state.pending_admitted = Some(admitted);
            state.pending_evidence = None;
            state.step_count = state.step_count.saturating_add(1);
            Ok(())
        }
        GateAction::CommitEvidence {
            event_id,
            committed_payload_digest,
        } => {
            let admitted = state
                .pending_admitted
                .take()
                .ok_or(DispatchGateError::MissingPriorState)?;
            let next_seq = state.next_log_seq.saturating_add(1);
            let receipt = CommitReceipt::new(event_id, committed_payload_digest, next_seq);
            let evidence = commit_lattice_evidence(admitted, &receipt)?;
            let commit_step = state.step_count.saturating_add(1);
            state.committed_log.push(CommittedLogEntry {
                step_index: commit_step,
                event_id: evidence.event_id(),
                payload_digest: evidence.payload_digest().to_string(),
                action_id: evidence.action_id().to_string(),
                target: evidence.target(),
                log_seq: evidence.log_seq(),
            });
            state.next_log_seq = next_seq;
            state.pending_evidence = Some(evidence);
            state.step_count = commit_step;
            Ok(())
        }
        GateAction::MintDockCap {
            expected_event_id,
            expected_payload_digest,
        } => {
            let evidence = state
                .pending_evidence
                .take()
                .ok_or(DispatchGateError::MissingPriorState)?;
            let cap =
                mint_dock_dispatch_cap(evidence, expected_event_id, &expected_payload_digest)?;
            let emit_step = state.step_count.saturating_add(1);
            state.emitted_caps.push(EmittedCapRecord {
                step_index: emit_step,
                event_id: cap.event_id(),
                payload_digest: cap.payload_digest().to_string(),
                target: DispatchTarget::Dock,
                log_seq: cap.log_seq(),
            });
            state.step_count = emit_step;
            Ok(())
        }
        GateAction::MintCawCap {
            expected_event_id,
            expected_payload_digest,
        } => {
            let evidence = state
                .pending_evidence
                .take()
                .ok_or(DispatchGateError::MissingPriorState)?;
            let cap = mint_caw_launch_cap(evidence, expected_event_id, &expected_payload_digest)?;
            let emit_step = state.step_count.saturating_add(1);
            state.emitted_caps.push(EmittedCapRecord {
                step_index: emit_step,
                event_id: cap.event_id(),
                payload_digest: cap.payload_digest().to_string(),
                target: DispatchTarget::Caw,
                log_seq: cap.log_seq(),
            });
            state.step_count = emit_step;
            Ok(())
        }
    }
}

/// Replay a sequence of [`GateAction`] steps from [`GateState::initial`], stopping at
/// the first denied transition.
pub fn run_trace(actions: Vec<GateAction>) -> Result<GateState, DispatchGateError> {
    let mut state = GateState::initial();
    for action in actions {
        step_gate(&mut state, action)?;
    }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dock_linear_progression_mints_verified_capability() -> Result<(), DispatchGateError> {
        let proposed = propose_frame(
            String::from("sha256:dock-frame-001"),
            String::from("action:write"),
            DispatchTarget::Dock,
        )?;
        let admitted = admit_frame(proposed, true)?;
        assert!(admitted.is_allowed());
        assert_eq!(admitted.target(), DispatchTarget::Dock);

        let receipt = CommitReceipt::new(42, "sha256:dock-frame-001", 1);
        let evidence = commit_lattice_evidence(admitted, &receipt)?;
        assert_eq!(evidence.event_id(), 42);
        assert_eq!(evidence.log_seq(), 1);

        let cap = mint_dock_dispatch_cap(evidence, 42, "sha256:dock-frame-001")?;
        assert_eq!(cap.event_id(), 42);
        assert_eq!(cap.payload_digest(), "sha256:dock-frame-001");
        assert_eq!(cap.action_id(), "action:write");
        cap.verify_binding(42, "sha256:dock-frame-001")?;
        Ok(())
    }

    #[test]
    fn caw_linear_progression_mints_verified_launch_capability() -> Result<(), DispatchGateError> {
        let proposed = ProposedFrame::new("sha256:plan-009", "sess:c2", DispatchTarget::Caw)?;
        let admitted = admit_frame(proposed, true)?;
        let receipt = CommitReceipt::new(2, "sha256:plan-009", 2);
        let evidence = commit_lattice_evidence(admitted, &receipt)?;
        let cap = mint_caw_launch_cap(evidence, 2, "sha256:plan-009")?;
        assert_eq!(cap.event_id(), 2);
        assert_eq!(cap.payload_digest(), "sha256:plan-009");
        cap.verify_plan_digest("sha256:plan-009")?;
        Ok(())
    }

    #[test]
    fn deny_and_mismatches_refuse_deterministically() -> Result<(), DispatchGateError> {
        assert_eq!(
            propose_frame(String::new(), String::from("a"), DispatchTarget::Dock),
            Err(DispatchGateError::EmptyPayloadDigest)
        );
        assert_eq!(
            propose_frame(
                String::from("sha256:x"),
                String::new(),
                DispatchTarget::Dock
            ),
            Err(DispatchGateError::EmptyActionId)
        );

        let p = propose_frame(
            String::from("sha256:denied"),
            String::from("root:ping"),
            DispatchTarget::Dock,
        )?;
        assert_eq!(admit_frame(p, false), Err(DispatchGateError::AdmitDenied));

        let p2 = propose_frame(
            String::from("sha256:ok"),
            String::from("root:ping"),
            DispatchTarget::Dock,
        )?;
        let a2 = admit_frame(p2, true)?;
        assert_eq!(
            commit_lattice_evidence(a2, &CommitReceipt::new(0, "sha256:ok", 1)),
            Err(DispatchGateError::InvalidCommitEventId)
        );

        let p3 = propose_frame(
            String::from("sha256:ok"),
            String::from("root:ping"),
            DispatchTarget::Dock,
        )?;
        let a3 = admit_frame(p3, true)?;
        assert_eq!(
            commit_lattice_evidence(a3, &CommitReceipt::new(5, "sha256:tampered", 1)),
            Err(DispatchGateError::CommitReceiptMismatch)
        );

        let p4 = propose_frame(
            String::from("sha256:dock"),
            String::from("root:ping"),
            DispatchTarget::Dock,
        )?;
        let a4 = admit_frame(p4, true)?;
        let ev4 = commit_lattice_evidence(a4, &CommitReceipt::new(9, "sha256:dock", 1))?;
        assert_eq!(
            mint_caw_launch_cap(ev4, 9, "sha256:dock"),
            Err(DispatchGateError::TargetMismatch)
        );
        Ok(())
    }

    #[test]
    fn trace_state_machine_preserves_write_ahead_invariant() -> Result<(), DispatchGateError> {
        let trace = vec![
            GateAction::Propose {
                payload_digest: String::from("sha256:frame-a"),
                action_id: String::from("action:write"),
                target: DispatchTarget::Dock,
            },
            GateAction::EvaluateAdmit { allow: true },
            GateAction::CommitEvidence {
                event_id: 11,
                committed_payload_digest: String::from("sha256:frame-a"),
            },
            GateAction::MintDockCap {
                expected_event_id: 11,
                expected_payload_digest: String::from("sha256:frame-a"),
            },
            GateAction::Propose {
                payload_digest: String::from("sha256:plan-b"),
                action_id: String::from("sess:c2"),
                target: DispatchTarget::Caw,
            },
            GateAction::EvaluateAdmit { allow: true },
            GateAction::CommitEvidence {
                event_id: 2,
                committed_payload_digest: String::from("sha256:plan-b"),
            },
            GateAction::MintCawCap {
                expected_event_id: 2,
                expected_payload_digest: String::from("sha256:plan-b"),
            },
        ];
        let state = run_trace(trace)?;
        assert_eq!(state.step_count(), 8);
        assert_eq!(state.committed_log().len(), 2);
        assert_eq!(state.emitted_caps().len(), 2);
        assert!(state.holds_write_ahead_invariant());

        let mut shortcut = GateState::initial();
        step_gate(
            &mut shortcut,
            GateAction::Propose {
                payload_digest: String::from("sha256:skip"),
                action_id: String::from("action:write"),
                target: DispatchTarget::Dock,
            },
        )?;
        step_gate(&mut shortcut, GateAction::EvaluateAdmit { allow: true })?;
        assert_eq!(
            step_gate(
                &mut shortcut,
                GateAction::MintDockCap {
                    expected_event_id: 1,
                    expected_payload_digest: String::from("sha256:skip"),
                },
            ),
            Err(DispatchGateError::MissingPriorState)
        );
        assert!(shortcut.emitted_caps().is_empty());
        assert!(shortcut.holds_write_ahead_invariant());
        Ok(())
    }
}
