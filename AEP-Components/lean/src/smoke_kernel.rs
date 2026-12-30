//! Pure zero-unsafe Rust smoke admit kernel paired with
//! `AEP-Components/lean/AepKernels/Smoke/Extracted.lean` and `Proofs.lean`.
//!
//! Designed for direct Charon LLBC + Aeneas pure Lean 4 extraction with zero
//! heap allocation, zero panics and canonical deterministic reason ordering.

/// Single wall verdict fed into the pure smoke admit kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WallVerdict {
    /// Wall opened and admitted the proposal.
    OpenWall,
    /// Wall closed with a deterministic numeric reason code.
    Closed(u8),
}

/// Deterministic canonical outcome produced by the smoke admit kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmitOutcome {
    /// Both walls opened.
    Allow,
    /// At least one wall closed with one unique reason code.
    DenySingle(u8),
    /// Both walls closed with distinct reason codes sorted ascending.
    DenyPair(u8, u8),
}

/// Canonical ordered pair helper matching `canonicalPair` in Lean 4.
#[must_use]
pub const fn canonical_pair(lhs: u8, rhs: u8) -> AdmitOutcome {
    if lhs == rhs {
        AdmitOutcome::DenySingle(lhs)
    } else if lhs <= rhs {
        AdmitOutcome::DenyPair(lhs, rhs)
    } else {
        AdmitOutcome::DenyPair(rhs, lhs)
    }
}

/// Pure total 2-wall meet gate matching `smokeAdmitTwoWalls` in Lean 4.
#[must_use]
pub const fn smoke_admit_two_walls(first: WallVerdict, second: WallVerdict) -> AdmitOutcome {
    match (first, second) {
        (WallVerdict::OpenWall, WallVerdict::OpenWall) => AdmitOutcome::Allow,
        (WallVerdict::Closed(code), WallVerdict::OpenWall)
        | (WallVerdict::OpenWall, WallVerdict::Closed(code)) => AdmitOutcome::DenySingle(code),
        (WallVerdict::Closed(lhs), WallVerdict::Closed(rhs)) => canonical_pair(lhs, rhs),
    }
}

/// Boolean predicate true iff the outcome permits execution.
#[must_use]
pub const fn is_allow(outcome: AdmitOutcome) -> bool {
    matches!(outcome, AdmitOutcome::Allow)
}
