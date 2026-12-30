#![forbid(unsafe_code)]

//! Pure zero-unsafe 15-wall Admit Gate kernel for AEP 2.9 formal verification.
//!
//! Designed as a clean-room Layer 0 primitive with zero external dependencies,
//! zero panics, zero floating-point arithmetic, zero hash maps, zero JSON
//! traversal and zero process-wide static initializers so Charon plus Aeneas extract
//! the 15-wall meet combinator directly into `AEP-Components/lean/Aep29/AdmitKernel/`.

use core::cmp::Ordering;

/// Number of canonical core walls in the Unified Validation Envelope.
pub const CORE_WALL_COUNT: usize = 15;

/// Canonical 15 core wall identifiers in sorted lexicographical order.
pub const CORE_WALL_IDS: [&str; CORE_WALL_COUNT] = [
    "causal.sequence",
    "channel.dock",
    "covenant.tools",
    "dag.membership",
    "dag.parents",
    "forecast.anomaly",
    "gap.agent_permission",
    "gap.writing",
    "rate.session",
    "rego.forbidden_seq",
    "rego.output_ceiling",
    "rego.restricted",
    "scanner.bundle",
    "scene.membership",
    "time.authority",
];

/// Closed wall identifier emitted when a strict Admit Gate pass receives zero walls.
pub const WALL_ADMIT_EMPTY_SET: &str = "admit.empty_wall_set";

/// Canonical denial reason emitted when a strict Admit Gate pass receives zero walls.
pub const REASON_ADMIT_EMPTY_SET: &str = "no walls evaluated; DENY on miss";

/// Default family assigned to extra walls carrying an empty family string.
pub const DEFAULT_EXTRA_FAMILY: &str = "dock";

/// Canonical denial reason for an omitted or missing core wall.
pub const REASON_MISSING: &str = "missing";

/// Canonical denial reason for a closed wall without a custom reason string.
pub const REASON_CLOSED: &str = "closed";

/// Canonical denial reason for an unverified wall without a custom reason string.
pub const REASON_UNVERIFIED: &str = "unverified";

/// Closed identifier enum covering all 15 canonical core walls (indices 0 through 14).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum WallId {
    CausalSequence = 0,
    ChannelDock = 1,
    CovenantTools = 2,
    DagMembership = 3,
    DagParents = 4,
    ForecastAnomaly = 5,
    GapAgentPermission = 6,
    GapWriting = 7,
    RateSession = 8,
    RegoForbiddenSeq = 9,
    RegoOutputCeiling = 10,
    RegoRestricted = 11,
    ScannerBundle = 12,
    SceneMembership = 13,
    TimeAuthority = 14,
}

impl WallId {
    /// All 15 canonical core walls in sorted index order (0..15).
    pub const ALL: [WallId; CORE_WALL_COUNT] = [
        WallId::CausalSequence,
        WallId::ChannelDock,
        WallId::CovenantTools,
        WallId::DagMembership,
        WallId::DagParents,
        WallId::ForecastAnomaly,
        WallId::GapAgentPermission,
        WallId::GapWriting,
        WallId::RateSession,
        WallId::RegoForbiddenSeq,
        WallId::RegoOutputCeiling,
        WallId::RegoRestricted,
        WallId::ScannerBundle,
        WallId::SceneMembership,
        WallId::TimeAuthority,
    ];

    /// Zero-based canonical index in `0..15`.
    #[must_use]
    pub const fn as_index(self) -> u8 {
        self as u8
    }

    /// Construct a `WallId` from an index in `0..15`.
    #[must_use]
    pub const fn from_index(index: u8) -> Option<Self> {
        match index {
            0 => Some(Self::CausalSequence),
            1 => Some(Self::ChannelDock),
            2 => Some(Self::CovenantTools),
            3 => Some(Self::DagMembership),
            4 => Some(Self::DagParents),
            5 => Some(Self::ForecastAnomaly),
            6 => Some(Self::GapAgentPermission),
            7 => Some(Self::GapWriting),
            8 => Some(Self::RateSession),
            9 => Some(Self::RegoForbiddenSeq),
            10 => Some(Self::RegoOutputCeiling),
            11 => Some(Self::RegoRestricted),
            12 => Some(Self::ScannerBundle),
            13 => Some(Self::SceneMembership),
            14 => Some(Self::TimeAuthority),
            _ => None,
        }
    }

    /// Canonical wire string identifier for this core wall.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CausalSequence => "causal.sequence",
            Self::ChannelDock => "channel.dock",
            Self::CovenantTools => "covenant.tools",
            Self::DagMembership => "dag.membership",
            Self::DagParents => "dag.parents",
            Self::ForecastAnomaly => "forecast.anomaly",
            Self::GapAgentPermission => "gap.agent_permission",
            Self::GapWriting => "gap.writing",
            Self::RateSession => "rate.session",
            Self::RegoForbiddenSeq => "rego.forbidden_seq",
            Self::RegoOutputCeiling => "rego.output_ceiling",
            Self::RegoRestricted => "rego.restricted",
            Self::ScannerBundle => "scanner.bundle",
            Self::SceneMembership => "scene.membership",
            Self::TimeAuthority => "time.authority",
        }
    }

    /// Resolve a canonical core wall identifier string into `WallId`.
    #[must_use]
    pub fn from_str_id(id: &str) -> Option<Self> {
        match id {
            "causal.sequence" => Some(Self::CausalSequence),
            "channel.dock" => Some(Self::ChannelDock),
            "covenant.tools" => Some(Self::CovenantTools),
            "dag.membership" => Some(Self::DagMembership),
            "dag.parents" => Some(Self::DagParents),
            "forecast.anomaly" => Some(Self::ForecastAnomaly),
            "gap.agent_permission" => Some(Self::GapAgentPermission),
            "gap.writing" => Some(Self::GapWriting),
            "rate.session" => Some(Self::RateSession),
            "rego.forbidden_seq" => Some(Self::RegoForbiddenSeq),
            "rego.output_ceiling" => Some(Self::RegoOutputCeiling),
            "rego.restricted" => Some(Self::RegoRestricted),
            "scanner.bundle" => Some(Self::ScannerBundle),
            "scene.membership" => Some(Self::SceneMembership),
            "time.authority" => Some(Self::TimeAuthority),
            _ => None,
        }
    }

    /// Canonical wall family label for this core wall.
    #[must_use]
    pub const fn family(self) -> &'static str {
        match self {
            Self::CausalSequence => "causal",
            Self::ChannelDock => "channel",
            Self::CovenantTools => "covenant",
            Self::DagMembership | Self::DagParents => "dag",
            Self::ForecastAnomaly => "forecast",
            Self::GapAgentPermission | Self::GapWriting => "gap",
            Self::RateSession => "rate",
            Self::RegoForbiddenSeq | Self::RegoOutputCeiling | Self::RegoRestricted => "rego",
            Self::ScannerBundle => "scanner",
            Self::SceneMembership => "scene",
            Self::TimeAuthority => "time",
        }
    }
}

/// Tagged single-wall outcome in the pure Admit kernel.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum WallOutcome {
    /// Wall evaluated cleanly and opened.
    Open,
    /// Wall evaluated and closed with a denial reason.
    Closed(String),
    /// Wall was absent or omitted from evaluation (DENY on miss).
    Missing,
    /// Wall evidence could not be verified (DENY on miss).
    Unverified(String),
}

impl WallOutcome {
    /// True strictly when the wall outcome is `Open`.
    #[must_use]
    pub const fn is_open(&self) -> bool {
        matches!(self, Self::Open)
    }

    /// True whenever the wall outcome is `Closed`, `Missing` or `Unverified`.
    #[must_use]
    pub const fn is_denying(&self) -> bool {
        !self.is_open()
    }

    /// Extract the non-empty denial reason string for a denying outcome, if any.
    #[must_use]
    pub fn denial_reason_entry(&self) -> Option<String> {
        match self {
            Self::Open => None,
            Self::Closed(reason) => {
                if reason.is_empty() {
                    None
                } else {
                    Some(reason.clone())
                }
            }
            Self::Missing => Some(String::from(REASON_MISSING)),
            Self::Unverified(reason) => {
                if reason.is_empty() {
                    Some(String::from(REASON_UNVERIFIED))
                } else {
                    Some(reason.clone())
                }
            }
        }
    }
}

/// One core wall reading passed into `eval_admit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WallReading {
    pub wall: WallId,
    pub outcome: WallOutcome,
}

impl WallReading {
    /// Construct a reading for `wall` with `outcome`.
    #[must_use]
    pub const fn new(wall: WallId, outcome: WallOutcome) -> Self {
        Self { wall, outcome }
    }

    /// Construct an `Open` reading for `wall`.
    #[must_use]
    pub const fn open(wall: WallId) -> Self {
        Self {
            wall,
            outcome: WallOutcome::Open,
        }
    }

    /// Construct a `Closed` reading for `wall` with `reason`.
    #[must_use]
    pub fn closed(wall: WallId, reason: impl Into<String>) -> Self {
        Self {
            wall,
            outcome: WallOutcome::Closed(reason.into()),
        }
    }

    /// Construct a `Missing` reading for `wall`.
    #[must_use]
    pub const fn missing(wall: WallId) -> Self {
        Self {
            wall,
            outcome: WallOutcome::Missing,
        }
    }

    /// Construct an `Unverified` reading for `wall` with `reason`.
    #[must_use]
    pub fn unverified(wall: WallId, reason: impl Into<String>) -> Self {
        Self {
            wall,
            outcome: WallOutcome::Unverified(reason.into()),
        }
    }
}

/// Binary decision produced by `eval_admit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmitVerdict {
    Allow,
    Deny,
}

impl AdmitVerdict {
    /// True strictly for `AdmitVerdict::Allow`.
    #[must_use]
    pub const fn is_allow(self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// One denied canonical core wall carrying canonically sorted deduplicated reasons.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosedCoreWall {
    pub wall: WallId,
    pub reasons: Vec<String>,
}

/// Complete deterministic output of `eval_admit` across all 15 canonical core walls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreAdmitDecision {
    pub verdict: AdmitVerdict,
    pub closed: Vec<ClosedCoreWall>,
    pub open: Vec<WallId>,
}

/// Exact UTF-8 byte-by-byte lexicographical comparator matching Lean 4 `cmpBytes`.
#[must_use]
pub fn cmp_utf8_bytes(lhs: &str, rhs: &str) -> Ordering {
    let a = lhs.as_bytes();
    let b = rhs.as_bytes();
    let mut i = 0usize;
    while i < a.len() && i < b.len() {
        let ab = a[i];
        let bb = b[i];
        if ab < bb {
            return Ordering::Less;
        }
        if bb < ab {
            return Ordering::Greater;
        }
        i += 1;
    }
    a.len().cmp(&b.len())
}

/// Insert `item` into `list` in strict ascending UTF-8 byte order without duplicates.
///
/// Mirrors `insertSortedDedup` in `Aep29.AdmitKernel.Extracted`.
pub fn insert_sorted_dedup(list: &mut Vec<String>, item: String) {
    let mut idx = 0usize;
    while idx < list.len() {
        match cmp_utf8_bytes(&item, &list[idx]) {
            Ordering::Less => {
                list.insert(idx, item);
                return;
            }
            Ordering::Equal => return,
            Ordering::Greater => {
                idx += 1;
            }
        }
    }
    list.push(item);
}

/// Merge two reason slices into one canonically sorted deduplicated vector
/// (ignoring empty strings) using exact UTF-8 byte equality rather than substring checks.
#[must_use]
pub fn merge_canonical_reasons(lhs: &[String], rhs: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in lhs.iter().chain(rhs.iter()) {
        if !item.is_empty() {
            insert_sorted_dedup(&mut out, item.clone());
        }
    }
    out
}

/// Join canonically sorted reason strings with `"; "`.
#[must_use]
pub fn join_canonical_reasons(reasons: &[String]) -> String {
    let mut out = String::new();
    for (idx, reason) in reasons.iter().enumerate() {
        if idx > 0 {
            out.push_str("; ");
        }
        out.push_str(reason);
    }
    out
}

/// Evaluate one canonical core wall slot across arbitrary-order `inputs`.
///
/// Returns `None` strictly when at least one `Open` reading exists for `wall`
/// and zero denying (`Closed`, `Missing`, `Unverified`) readings exist for `wall`.
/// Returns `Some(reasons)` with canonically sorted deduplicated denial reasons otherwise.
#[must_use]
pub fn eval_wall_slot(wall: WallId, inputs: &[WallReading]) -> Option<Vec<String>> {
    let mut saw_any = false;
    let mut saw_deny = false;
    let mut reasons: Vec<String> = Vec::new();

    for reading in inputs {
        if reading.wall != wall {
            continue;
        }
        saw_any = true;
        if reading.outcome.is_denying() {
            saw_deny = true;
            if let Some(reason) = reading.outcome.denial_reason_entry() {
                insert_sorted_dedup(&mut reasons, reason);
            }
        }
    }

    if !saw_any {
        return Some(vec![String::from(REASON_MISSING)]);
    }
    if saw_deny {
        if reasons.is_empty() {
            reasons.push(String::from(REASON_CLOSED));
        }
        return Some(reasons);
    }
    None
}

/// Pure total 15-wall collect-all meet combinator extracted to Lean 4.
///
/// Invariants proved in `AEP-Components/lean/Aep29/AdmitKernel/Proofs.lean`:
/// 1. Panic-free totality for every input slice.
/// 2. Arbitrary permutation commutativity over both verdicts and canonical reasons.
/// 3. Strict DENY on miss completeness whenever any of the 15 walls is omitted,
///    missing, unverified or closed (including the empty input slice).
#[must_use]
pub fn eval_admit(inputs: &[WallReading]) -> CoreAdmitDecision {
    let mut closed = Vec::new();
    let mut open = Vec::new();

    for wall in WallId::ALL {
        match eval_wall_slot(wall, inputs) {
            Some(reasons) => closed.push(ClosedCoreWall { wall, reasons }),
            None => open.push(wall),
        }
    }

    let verdict = if closed.is_empty() {
        AdmitVerdict::Allow
    } else {
        AdmitVerdict::Deny
    };

    CoreAdmitDecision {
        verdict,
        closed,
        open,
    }
}

/// String-keyed wall entry exchanged across `aep-kernel-types`, `aep-admit` and `aep-envelope`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WallEntry {
    pub id: String,
    pub family: String,
    pub closed: bool,
    pub reason: String,
}

impl WallEntry {
    /// Construct a wall entry with explicit `id`, `family`, `closed` and `reason`.
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        family: impl Into<String>,
        closed: bool,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            family: family.into(),
            closed,
            reason: reason.into(),
        }
    }
}

/// Canonical collect-all outcome over string-keyed `WallEntry` values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectAllOutcome {
    pub allow: bool,
    pub closed: Vec<WallEntry>,
    pub open: Vec<WallEntry>,
}

fn sort_and_dedup_entries(entries: &mut Vec<WallEntry>) {
    entries.sort_by(|a, b| {
        cmp_utf8_bytes(&a.id, &b.id)
            .then_with(|| cmp_utf8_bytes(&a.reason, &b.reason))
            .then_with(|| cmp_utf8_bytes(&a.family, &b.family))
    });
    entries.dedup_by(|a, b| a.id == b.id && a.reason == b.reason);
}

/// Pure collect-all partition and canonical sort for `aep-kernel-types::AdmitResult::from_walls`.
#[must_use]
pub fn collect_all_entries(entries: &[WallEntry]) -> CollectAllOutcome {
    let mut closed = Vec::new();
    let mut open = Vec::new();
    for entry in entries {
        if entry.closed {
            closed.push(entry.clone());
        } else {
            open.push(entry.clone());
        }
    }
    sort_and_dedup_entries(&mut closed);
    sort_and_dedup_entries(&mut open);
    let allow = closed.is_empty();
    CollectAllOutcome {
        allow,
        closed,
        open,
    }
}

/// Strict collect-all meet denying an empty wall slice (`DENY on miss`).
#[must_use]
pub fn collect_all_entries_strict(entries: &[WallEntry]) -> CollectAllOutcome {
    if entries.is_empty() {
        return CollectAllOutcome {
            allow: false,
            closed: vec![WallEntry::new(
                WALL_ADMIT_EMPTY_SET,
                "",
                true,
                REASON_ADMIT_EMPTY_SET,
            )],
            open: Vec::new(),
        };
    }
    collect_all_entries(entries)
}

#[derive(Clone, Debug)]
struct ExtraWallAccumulator {
    id: String,
    family: String,
    closed: bool,
    closed_reasons: Vec<String>,
    open_reasons: Vec<String>,
}

fn merge_extra_entry(acc: &mut Vec<ExtraWallAccumulator>, entry: &WallEntry) {
    let family = if entry.family.is_empty() {
        String::from(DEFAULT_EXTRA_FAMILY)
    } else {
        entry.family.clone()
    };

    let mut pos = 0usize;
    while pos < acc.len() {
        match cmp_utf8_bytes(&entry.id, &acc[pos].id) {
            Ordering::Less => break,
            Ordering::Equal => {
                let slot = &mut acc[pos];
                if cmp_utf8_bytes(&family, &slot.family) == Ordering::Less {
                    slot.family = family;
                }
                if entry.closed {
                    slot.closed = true;
                    if !entry.reason.is_empty() {
                        insert_sorted_dedup(&mut slot.closed_reasons, entry.reason.clone());
                    }
                } else if !entry.reason.is_empty() {
                    insert_sorted_dedup(&mut slot.open_reasons, entry.reason.clone());
                }
                return;
            }
            Ordering::Greater => {
                pos += 1;
            }
        }
    }

    let mut closed_reasons = Vec::new();
    let mut open_reasons = Vec::new();
    if entry.closed {
        if !entry.reason.is_empty() {
            closed_reasons.push(entry.reason.clone());
        }
    } else if !entry.reason.is_empty() {
        open_reasons.push(entry.reason.clone());
    }

    acc.insert(
        pos,
        ExtraWallAccumulator {
            id: entry.id.clone(),
            family,
            closed: entry.closed,
            closed_reasons,
            open_reasons,
        },
    );
}

/// Evaluate the 15 canonical core walls plus arbitrary extra walls through `eval_admit`.
///
/// Core wall IDs (including colliding extra walls that name a core wall) are routed
/// through `eval_admit` so every missing, unverified or closed core wall denies with
/// canonically sorted deduplicated reasons. Non-core extra walls merge by exact ID
/// with DENY-on-miss conjunction and canonical sorted reason merging, eliminating
/// arrival-order concatenation.
#[must_use]
pub fn evaluate_envelope_meet(
    core_walls: &[WallEntry],
    extra_walls: &[WallEntry],
) -> CollectAllOutcome {
    let mut core_readings: Vec<WallReading> = Vec::with_capacity(core_walls.len());
    let mut core_open_reasons: [Vec<String>; CORE_WALL_COUNT] =
        core::array::from_fn(|_| Vec::new());
    let mut non_core: Vec<ExtraWallAccumulator> = Vec::new();

    for entry in core_walls {
        if let Some(wid) = WallId::from_str_id(&entry.id) {
            if entry.closed {
                core_readings.push(WallReading::closed(wid, entry.reason.clone()));
            } else {
                core_readings.push(WallReading::open(wid));
                if !entry.reason.is_empty() {
                    insert_sorted_dedup(
                        &mut core_open_reasons[usize::from(wid.as_index())],
                        entry.reason.clone(),
                    );
                }
            }
        } else {
            merge_extra_entry(&mut non_core, entry);
        }
    }

    for entry in extra_walls {
        if let Some(wid) = WallId::from_str_id(&entry.id) {
            if entry.closed {
                core_readings.push(WallReading::closed(wid, entry.reason.clone()));
            } else {
                core_readings.push(WallReading::open(wid));
                if !entry.reason.is_empty() {
                    insert_sorted_dedup(
                        &mut core_open_reasons[usize::from(wid.as_index())],
                        entry.reason.clone(),
                    );
                }
            }
        } else {
            merge_extra_entry(&mut non_core, entry);
        }
    }

    let core_decision = eval_admit(&core_readings);
    let mut combined: Vec<WallEntry> = Vec::with_capacity(CORE_WALL_COUNT + non_core.len());

    for cw in &core_decision.closed {
        combined.push(WallEntry::new(
            cw.wall.as_str(),
            cw.wall.family(),
            true,
            join_canonical_reasons(&cw.reasons),
        ));
    }

    for wid in &core_decision.open {
        let open_reason = join_canonical_reasons(&core_open_reasons[usize::from(wid.as_index())]);
        combined.push(WallEntry::new(
            wid.as_str(),
            wid.family(),
            false,
            open_reason,
        ));
    }

    for acc in non_core {
        let reason = if acc.closed {
            join_canonical_reasons(&acc.closed_reasons)
        } else {
            join_canonical_reasons(&acc.open_reasons)
        };
        combined.push(WallEntry::new(acc.id, acc.family, acc.closed, reason));
    }

    collect_all_entries(&combined)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_15_open() -> Vec<WallReading> {
        WallId::ALL.iter().copied().map(WallReading::open).collect()
    }

    #[test]
    fn wall_id_roundtrip_covers_all_15_indices_and_strings() {
        assert_eq!(WallId::ALL.len(), CORE_WALL_COUNT);
        assert_eq!(CORE_WALL_IDS.len(), CORE_WALL_COUNT);
        for (idx, wid) in WallId::ALL.iter().copied().enumerate() {
            let u8_idx = u8::try_from(idx).unwrap_or(u8::MAX);
            assert_eq!(wid.as_index(), u8_idx);
            assert_eq!(WallId::from_index(u8_idx), Some(wid));
            assert_eq!(wid.as_str(), CORE_WALL_IDS[idx]);
            assert_eq!(WallId::from_str_id(wid.as_str()), Some(wid));
        }
        assert_eq!(WallId::from_index(15), None);
        assert_eq!(WallId::from_str_id("unknown.wall"), None);
    }

    #[test]
    fn eval_admit_allows_strictly_when_all_15_walls_open() {
        let decision = eval_admit(&all_15_open());
        assert_eq!(decision.verdict, AdmitVerdict::Allow);
        assert!(decision.closed.is_empty());
        assert_eq!(decision.open.len(), CORE_WALL_COUNT);
    }

    #[test]
    fn eval_admit_denies_on_empty_or_any_missing_unverified_or_closed_wall() {
        let empty = eval_admit(&[]);
        assert_eq!(empty.verdict, AdmitVerdict::Deny);
        assert_eq!(empty.closed.len(), CORE_WALL_COUNT);
        assert!(empty.open.is_empty());

        for omit_idx in 0..CORE_WALL_COUNT {
            let mut readings = all_15_open();
            readings.remove(omit_idx);
            let res = eval_admit(&readings);
            assert_eq!(res.verdict, AdmitVerdict::Deny);
            assert_eq!(res.closed.len(), 1);
            assert_eq!(res.closed[0].wall, WallId::ALL[omit_idx]);
            assert_eq!(res.closed[0].reasons, vec![String::from(REASON_MISSING)]);
        }

        for target in WallId::ALL {
            let mut with_unverified = all_15_open();
            with_unverified.push(WallReading::unverified(target, "attestation missing"));
            let res = eval_admit(&with_unverified);
            assert_eq!(res.verdict, AdmitVerdict::Deny);
            assert_eq!(res.closed.len(), 1);
            assert_eq!(res.closed[0].wall, target);

            let mut with_missing = all_15_open();
            with_missing.push(WallReading::missing(target));
            let res_missing = eval_admit(&with_missing);
            assert_eq!(res_missing.verdict, AdmitVerdict::Deny);
            assert_eq!(res_missing.closed.len(), 1);
            assert_eq!(res_missing.closed[0].wall, target);
        }
    }

    #[test]
    fn colliding_closed_reasons_sort_canonically_regardless_of_arrival_order() {
        let mut fwd = all_15_open();
        fwd.push(WallReading::closed(WallId::DagMembership, "zeta failure"));
        fwd.push(WallReading::closed(WallId::DagMembership, "alpha failure"));
        fwd.push(WallReading::closed(WallId::DagMembership, "alpha failure"));

        let mut rev = fwd.clone();
        rev.reverse();

        let d_fwd = eval_admit(&fwd);
        let d_rev = eval_admit(&rev);
        assert_eq!(d_fwd, d_rev);
        assert_eq!(d_fwd.verdict, AdmitVerdict::Deny);
        assert_eq!(d_fwd.closed.len(), 1);
        assert_eq!(
            d_fwd.closed[0].reasons,
            vec![String::from("alpha failure"), String::from("zeta failure")]
        );
    }

    #[test]
    fn prefix_substring_and_mixed_outcome_collisions_remain_commutative() {
        let m1 = merge_canonical_reasons(
            &[String::from("foo bar"), String::new()],
            &[String::from("foo")],
        );
        let m2 = merge_canonical_reasons(
            &[String::from("foo")],
            &[String::new(), String::from("foo bar")],
        );
        assert_eq!(m1, m2);
        assert_eq!(m1, vec![String::from("foo"), String::from("foo bar")]);

        let mut mixed_a = all_15_open();
        mixed_a.push(WallReading::closed(WallId::TimeAuthority, "drift exceeded"));
        mixed_a.push(WallReading::unverified(
            WallId::TimeAuthority,
            "clock unverified",
        ));
        mixed_a.push(WallReading::missing(WallId::TimeAuthority));
        let mut mixed_b = mixed_a.clone();
        mixed_b.reverse();
        assert_eq!(eval_admit(&mixed_a), eval_admit(&mixed_b));
        let res = eval_admit(&mixed_a);
        assert_eq!(res.verdict, AdmitVerdict::Deny);
        assert_eq!(
            res.closed[0].reasons,
            vec![
                String::from("clock unverified"),
                String::from("drift exceeded"),
                String::from("missing"),
            ]
        );
    }
}
