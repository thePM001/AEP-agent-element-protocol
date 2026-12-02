//! Component 10: Base Node Pulse.
//!
//! Compiled discrete-time 1000 ms validation interval of the AEP Base Node kernel.
//! Separates wall-clock arrival checks (`bridge_ts_ms`) from monotonic hold timing
//! (`arrival_mono_ms`) so NTP adjustments never shorten or extend the compiled hold
//! and never diverge wall-clock drift checks from real UTC time.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

// Sole owner of the pulse constant is aep-kernel-types; re-exported here for callers.
pub use aep_kernel_types::PULSE_MS;

/// Maximum future clock skew allowed on an agent timestamp at enqueue (ms).
pub const MAX_DRIFT_MS: i64 = 50;
/// Maximum hold age before a queued capsule ages out (ms).
pub const MAX_AGE_MS: i64 = 5000;
/// Wire frame `sent_at_unix` maximum past age before opening (seconds).
pub const MAX_FRAME_AGE_SECS: u64 = 300;
/// Wire frame `sent_at_unix` maximum future skew before opening (seconds).
pub const MAX_FRAME_FUTURE_SKEW_SECS: u64 = 60;
/// Maximum total capsules buffered inside the pulse queue.
pub const QUEUE_CAP_CAPSULES: usize = 256;
/// Maximum total plaintext bytes buffered inside the pulse queue.
pub const QUEUE_CAP_BYTES: usize = 262_144;
/// Divisor capping any single signer's share of the pulse queue.
pub const QUEUE_SIGNER_SHARE_DIVISOR: usize = 2;
/// Maximum capsules one signer may hold in the pulse queue.
pub const QUEUE_SIGNER_SHARE_CAPSULES: usize = QUEUE_CAP_CAPSULES / QUEUE_SIGNER_SHARE_DIVISOR;
/// Maximum plaintext bytes one signer may hold in the pulse queue.
pub const QUEUE_SIGNER_SHARE_BYTES: usize = QUEUE_CAP_BYTES / QUEUE_SIGNER_SHARE_DIVISOR;

/// Clamp policy-requested `(drift, age)` bounds so policy may tighten only and
/// never relax past the compiled kernel ceilings (`MAX_DRIFT_MS`, `MAX_AGE_MS`)
/// nor set `max_age_ms` below `PULSE_MS`.
pub fn clamp_temporal_bounds(requested_drift_ms: i64, requested_age_ms: i64) -> (i64, i64) {
    let drift = if requested_drift_ms > 0 {
        requested_drift_ms.min(MAX_DRIFT_MS)
    } else {
        MAX_DRIFT_MS
    };
    let age = if requested_age_ms > 0 {
        requested_age_ms.clamp(PULSE_MS, MAX_AGE_MS)
    } else {
        MAX_AGE_MS
    };
    (drift, age)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrozenSnapshot {
    /// Kernel wall-clock reading (ms since Unix epoch) captured at frame arrival.
    pub bridge_ts_ms: i64,
    /// Kernel monotonic clock reading (ms) captured at frame arrival.
    /// Hold duration and aging are evaluated strictly against this monotonic clock.
    pub arrival_mono_ms: i64,
    pub max_drift_ms: i64,
    pub max_age_ms: i64,
    pub epoch_id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedCapsule {
    pub digest: String,
    pub agent_id: String,
    pub sequence_number: i64,
    pub byte_len: usize,
    pub freeze: FrozenSnapshot,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnqueueDeny {
    InvalidCapsule,
    OverflowCapsules,
    OverflowBytes,
    DuplicateDigest,
    SignerShareCapsules,
    SignerShareBytes,
}

impl EnqueueDeny {
    pub fn as_str(&self) -> &'static str {
        match self {
            EnqueueDeny::InvalidCapsule => "pulse queue invalid capsule",
            EnqueueDeny::OverflowCapsules => "pulse queue overflow capsules",
            EnqueueDeny::OverflowBytes => "pulse queue overflow bytes",
            EnqueueDeny::DuplicateDigest => "frame replay rejected",
            EnqueueDeny::SignerShareCapsules => "pulse queue signer share capsules",
            EnqueueDeny::SignerShareBytes => "pulse queue signer share bytes",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapsuleFate {
    Ready,
    Wait,
    Aged,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeatRelease {
    pub ready: Vec<QueuedCapsule>,
    pub aged: Vec<QueuedCapsule>,
    pub epoch_id: u64,
}

#[derive(Debug, Default)]
pub struct PulseQueue {
    items: Vec<QueuedCapsule>,
    bytes: usize,
    epoch: u64,
    queued_digests: HashSet<String>,
    signer_loads: HashMap<String, (usize, usize)>,
}

/// Freeze a temporal snapshot using a single unified clock value for both wall
/// and monotonic readings (preserved for deterministic single-clock callers).
pub fn freeze_temporal_snapshot(bridge_ts_ms: i64, epoch_id: u64) -> FrozenSnapshot {
    FrozenSnapshot {
        bridge_ts_ms,
        arrival_mono_ms: bridge_ts_ms,
        max_drift_ms: MAX_DRIFT_MS,
        max_age_ms: MAX_AGE_MS,
        epoch_id,
    }
}

/// Freeze a dual-clock temporal snapshot with policy bounds strictly clamped to
/// the compiled kernel ceilings.
pub fn freeze_temporal_snapshot_dual(
    bridge_ts_ms: i64,
    arrival_mono_ms: i64,
    epoch_id: u64,
    requested_drift_ms: i64,
    requested_age_ms: i64,
) -> FrozenSnapshot {
    let (max_drift_ms, max_age_ms) = clamp_temporal_bounds(requested_drift_ms, requested_age_ms);
    FrozenSnapshot {
        bridge_ts_ms,
        arrival_mono_ms,
        max_drift_ms,
        max_age_ms,
        epoch_id,
    }
}

/// Absolute signed-overflow-safe difference between an agent stamp and frozen wall time.
pub fn drift_against_freeze(agent_ts_ms: i64, freeze: &FrozenSnapshot) -> i64 {
    let diff = agent_ts_ms.abs_diff(freeze.bridge_ts_ms);
    if diff > i64::MAX as u64 {
        i64::MAX
    } else {
        diff as i64
    }
}

/// Past age of an agent timestamp relative to frozen wall time.
pub fn age_against_freeze(agent_ts_ms: i64, freeze: &FrozenSnapshot) -> i64 {
    freeze.bridge_ts_ms.saturating_sub(agent_ts_ms)
}

/// Monotonic hold elapsed since arrival freeze (ms).
pub fn hold_age_ms(now_mono_ms: i64, freeze: &FrozenSnapshot) -> i64 {
    now_mono_ms.saturating_sub(freeze.arrival_mono_ms)
}

/// Asymmetric enqueue window check against the kernel wall clock.
/// Returns `Some((wall_id, detail))` when the stamp sits outside the clamped window.
pub fn check_stamp_window(
    stamp_ms: i64,
    kernel_wall_ms: i64,
    requested_drift_ms: i64,
    requested_age_ms: i64,
) -> Option<(&'static str, String)> {
    let (max_drift_ms, max_age_ms) = clamp_temporal_bounds(requested_drift_ms, requested_age_ms);
    let ahead = stamp_ms.saturating_sub(kernel_wall_ms);
    if ahead > max_drift_ms {
        return Some((
            "temporal:future_skew",
            format!(
                "agent stamp is {ahead} ms ahead of the kernel clock: future skew over the {max_drift_ms} ms drift bound"
            ),
        ));
    }
    let behind = kernel_wall_ms.saturating_sub(stamp_ms);
    if behind > max_age_ms {
        return Some((
            "temporal:stale_event",
            format!(
                "agent stamp is {behind} ms behind the kernel clock: stale over the {max_age_ms} ms age bound"
            ),
        ));
    }
    None
}

/// Determine whether a queued capsule is still waiting, ready for Admit or aged out.
/// Uses `freeze.max_age_ms` clamped to `[PULSE_MS, MAX_AGE_MS]`.
pub fn fate_at(now_mono_ms: i64, freeze: &FrozenSnapshot) -> CapsuleFate {
    let held = hold_age_ms(now_mono_ms, freeze);
    let (_, effective_max_age) = clamp_temporal_bounds(freeze.max_drift_ms, freeze.max_age_ms);
    if held > effective_max_age {
        return CapsuleFate::Aged;
    }
    if held >= PULSE_MS {
        return CapsuleFate::Ready;
    }
    CapsuleFate::Wait
}

impl PulseQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn epoch_id(&self) -> u64 {
        self.epoch
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// True when at least one queued capsule is ready or aged at `now_mono_ms`.
    pub fn has_due_at(&self, now_mono_ms: i64) -> bool {
        self.items
            .iter()
            .any(|cap| fate_at(now_mono_ms, &cap.freeze) != CapsuleFate::Wait)
    }

    /// Remaining monotonic milliseconds until the earliest queued capsule turns ready.
    /// Returns `None` when the queue is empty and `Some(0)` when a capsule is due now.
    pub fn next_due_in_ms(&self, now_mono_ms: i64) -> Option<u64> {
        let mut min_wait: Option<u64> = None;
        for cap in &self.items {
            let held = hold_age_ms(now_mono_ms, &cap.freeze);
            let rem = if held >= PULSE_MS {
                0u64
            } else {
                PULSE_MS.saturating_sub(held).max(0) as u64
            };
            min_wait = Some(match min_wait {
                Some(cur) => cur.min(rem),
                None => rem,
            });
        }
        min_wait
    }

    pub fn enqueue(&mut self, cap: QueuedCapsule) -> Result<(), EnqueueDeny> {
        if cap.digest.is_empty() || cap.agent_id.is_empty() {
            return Err(EnqueueDeny::InvalidCapsule);
        }
        if self.queued_digests.contains(&cap.digest) {
            return Err(EnqueueDeny::DuplicateDigest);
        }
        if self.items.len() >= QUEUE_CAP_CAPSULES {
            return Err(EnqueueDeny::OverflowCapsules);
        }
        let next = self.bytes.saturating_add(cap.byte_len);
        if next > QUEUE_CAP_BYTES {
            return Err(EnqueueDeny::OverflowBytes);
        }
        // Check signer share after queue caps so a full queue answers with queue overflow
        // while a signer at its share receives its own share refusal.
        let (signer_capsules, signer_bytes) = self.signer_load(&cap.agent_id);
        if signer_capsules >= QUEUE_SIGNER_SHARE_CAPSULES {
            return Err(EnqueueDeny::SignerShareCapsules);
        }
        if signer_bytes.saturating_add(cap.byte_len) > QUEUE_SIGNER_SHARE_BYTES {
            return Err(EnqueueDeny::SignerShareBytes);
        }
        self.queued_digests.insert(cap.digest.clone());
        self.bytes = next;
        let entry = self
            .signer_loads
            .entry(cap.agent_id.clone())
            .or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry.1.saturating_add(cap.byte_len);
        self.items.push(cap);
        Ok(())
    }

    /// Capsules and bytes one signer currently holds in the queue (O(1)).
    pub fn signer_load(&self, agent_id: &str) -> (usize, usize) {
        self.signer_loads.get(agent_id).copied().unwrap_or((0, 0))
    }

    /// Run a beat only if at least one queued capsule is due at `now_mono_ms`.
    /// Returns `None` without advancing `epoch_id` when nothing is due.
    pub fn beat_if_due(&mut self, now_mono_ms: i64) -> Option<BeatRelease> {
        if !self.has_due_at(now_mono_ms) {
            return None;
        }
        Some(self.beat(now_mono_ms))
    }

    /// Execute one discrete-time beat at monotonic time `now_mono_ms`.
    /// Releases mature capsules in canonical `(agent_id, sequence_number, arrival_mono_ms, digest)`
    /// order while preserving strict positive per-agent sequence holdback in O(N log N).
    pub fn beat(&mut self, now_mono_ms: i64) -> BeatRelease {
        self.epoch = self.epoch.saturating_add(1);
        let epoch_id = self.epoch;
        let mut waiting: Vec<QueuedCapsule> = Vec::new();
        let mut aged: Vec<QueuedCapsule> = Vec::new();
        let mut candidates: Vec<QueuedCapsule> = Vec::new();

        for cap in self.items.drain(..) {
            match fate_at(now_mono_ms, &cap.freeze) {
                CapsuleFate::Aged => aged.push(cap),
                CapsuleFate::Ready => candidates.push(cap),
                CapsuleFate::Wait => waiting.push(cap),
            }
        }

        // Precompute the smallest positive waiting sequence per agent in O(N).
        // Unsequenced or non-positive frames (`<= 0`) never head-of-line block
        // legitimate sequenced frames (`>= 1`) of the same agent.
        let mut min_wait_seq: HashMap<String, i64> = HashMap::new();
        for cap in &waiting {
            if cap.sequence_number > 0 {
                min_wait_seq
                    .entry(cap.agent_id.clone())
                    .and_modify(|m| {
                        if cap.sequence_number < *m {
                            *m = cap.sequence_number;
                        }
                    })
                    .or_insert(cap.sequence_number);
            }
        }

        let mut ready: Vec<QueuedCapsule> = Vec::new();
        for cap in candidates {
            let blocked_by_lower = cap.sequence_number > 0
                && min_wait_seq
                    .get(&cap.agent_id)
                    .is_some_and(|&min_s| min_s < cap.sequence_number);
            if blocked_by_lower {
                waiting.push(cap);
            } else {
                ready.push(cap);
            }
        }

        ready.sort_by(|a, b| {
            a.agent_id
                .cmp(&b.agent_id)
                .then_with(|| a.sequence_number.cmp(&b.sequence_number))
                .then_with(|| a.freeze.arrival_mono_ms.cmp(&b.freeze.arrival_mono_ms))
                .then_with(|| a.digest.cmp(&b.digest))
        });

        aged.sort_by(|a, b| {
            a.agent_id
                .cmp(&b.agent_id)
                .then_with(|| a.sequence_number.cmp(&b.sequence_number))
                .then_with(|| a.freeze.arrival_mono_ms.cmp(&b.freeze.arrival_mono_ms))
                .then_with(|| a.digest.cmp(&b.digest))
        });

        self.bytes = 0;
        self.queued_digests.clear();
        self.signer_loads.clear();
        for cap in &waiting {
            self.bytes = self.bytes.saturating_add(cap.byte_len);
            self.queued_digests.insert(cap.digest.clone());
            let entry = self
                .signer_loads
                .entry(cap.agent_id.clone())
                .or_insert((0, 0));
            entry.0 = entry.0.saturating_add(1);
            entry.1 = entry.1.saturating_add(cap.byte_len);
        }
        self.items = waiting;

        BeatRelease {
            ready,
            aged,
            epoch_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn cap(digest: &str, agent: &str, seq: i64, freeze_ms: i64, bytes: usize) -> QueuedCapsule {
        QueuedCapsule {
            digest: String::from(digest),
            agent_id: String::from(agent),
            sequence_number: seq,
            byte_len: bytes,
            freeze: freeze_temporal_snapshot(freeze_ms, 0),
        }
    }

    #[test]
    fn ticket_and_bounds() {
        assert_eq!(PULSE_MS, 1000);
        assert_eq!(MAX_DRIFT_MS, 50);
        assert_eq!(MAX_AGE_MS, 5000);
        assert_eq!(MAX_FRAME_AGE_SECS, 300);
        assert_eq!(MAX_FRAME_FUTURE_SKEW_SECS, 60);
        assert_eq!(QUEUE_CAP_CAPSULES, 256);
        assert_eq!(QUEUE_CAP_BYTES, 262_144);
        assert_eq!(QUEUE_SIGNER_SHARE_CAPSULES, 128);
        assert_eq!(QUEUE_SIGNER_SHARE_BYTES, 131_072);
        assert_ne!(MAX_DRIFT_MS, PULSE_MS);
        assert_ne!(MAX_DRIFT_MS, 1000);

        let freeze = freeze_temporal_snapshot(1_000_000, 1);
        assert_eq!(freeze.max_drift_ms, 50);
        assert_eq!(freeze.arrival_mono_ms, 1_000_000);
        assert!(drift_against_freeze(1_000_040, &freeze) <= 50);
        assert!(drift_against_freeze(1_000_051, &freeze) > 50);
        assert_eq!(fate_at(1_001_000, &freeze), CapsuleFate::Ready);
        assert_eq!(fate_at(1_005_000, &freeze), CapsuleFate::Ready);
        assert_eq!(fate_at(1_005_001, &freeze), CapsuleFate::Aged);
        assert_eq!(hold_age_ms(1_001_000, &freeze), 1000);
    }

    #[test]
    fn dual_clock_freeze_isolates_hold_from_wall_clock_and_clamps_bounds() {
        // Wall clock is Unix epoch ms; monotonic clock starts at 500 ms.
        // Policy attempts to relax drift to 1000 ms and age to 300_000 ms; both clamp.
        let freeze = freeze_temporal_snapshot_dual(1_700_000_000_000, 500, 7, 1000, 300_000);
        assert_eq!(freeze.bridge_ts_ms, 1_700_000_000_000);
        assert_eq!(freeze.arrival_mono_ms, 500);
        assert_eq!(freeze.max_drift_ms, MAX_DRIFT_MS);
        assert_eq!(freeze.max_age_ms, MAX_AGE_MS);
        assert_eq!(freeze.epoch_id, 7);

        // Hold depends strictly on monotonic time, independent of Unix wall clock.
        assert_eq!(fate_at(1499, &freeze), CapsuleFate::Wait);
        assert_eq!(fate_at(1500, &freeze), CapsuleFate::Ready);
        assert_eq!(fate_at(5500, &freeze), CapsuleFate::Ready);
        assert_eq!(fate_at(5501, &freeze), CapsuleFate::Aged);

        // Policy tightening below ceilings is honored; age never drops below PULSE_MS.
        let tight = freeze_temporal_snapshot_dual(1_000_000, 100, 2, 20, 2000);
        assert_eq!(tight.max_drift_ms, 20);
        assert_eq!(tight.max_age_ms, 2000);
        assert_eq!(fate_at(2100, &tight), CapsuleFate::Ready);
        assert_eq!(fate_at(2101, &tight), CapsuleFate::Aged);

        let floor = clamp_temporal_bounds(10, 100);
        assert_eq!(floor, (10, PULSE_MS));

        // check_stamp_window clamps excessive requested bounds to compiled ceilings.
        assert!(check_stamp_window(1_000_051, 1_000_000, 1000, 300_000).is_some());
        assert!(check_stamp_window(994_999, 1_000_000, 1000, 300_000).is_some());
        assert!(check_stamp_window(1_000_050, 1_000_000, 1000, 300_000).is_none());
        assert!(check_stamp_window(995_000, 1_000_000, 1000, 300_000).is_none());
    }

    #[test]
    fn overflow_and_duplicate() {
        let mut q = PulseQueue::new();
        assert_eq!(
            q.enqueue(cap("", "ag-a", 1, 1000, 1)),
            Err(EnqueueDeny::InvalidCapsule)
        );
        assert_eq!(
            q.enqueue(cap("d0", "", 1, 1000, 1)),
            Err(EnqueueDeny::InvalidCapsule)
        );

        for i in 0..QUEUE_CAP_CAPSULES {
            let signer = format!("ag-{}", i / QUEUE_SIGNER_SHARE_CAPSULES);
            q.enqueue(cap(&format!("d{i}"), &signer, i as i64 + 1, 1000, 1))
                .expect("enq");
        }
        assert_eq!(
            q.enqueue(cap("overflow", "ag-new", 999, 1000, 1)),
            Err(EnqueueDeny::OverflowCapsules)
        );

        let mut q = PulseQueue::new();
        q.enqueue(cap("big-a", "ag-a", 1, 1000, QUEUE_SIGNER_SHARE_BYTES))
            .expect("enq");
        q.enqueue(cap("big-b", "ag-b", 1, 1000, QUEUE_SIGNER_SHARE_BYTES))
            .expect("enq");
        assert_eq!(
            q.enqueue(cap("one-more", "ag-c", 2, 1000, 1)),
            Err(EnqueueDeny::OverflowBytes)
        );

        let mut q = PulseQueue::new();
        q.enqueue(cap("same", "ag", 1, 1000, 8)).expect("enq");
        assert_eq!(
            q.enqueue(cap("same", "ag", 2, 1000, 8)),
            Err(EnqueueDeny::DuplicateDigest)
        );
    }

    #[test]
    fn one_signer_holds_only_its_share() {
        let mut q = PulseQueue::new();
        for i in 0..QUEUE_SIGNER_SHARE_CAPSULES {
            q.enqueue(cap(&format!("a{i}"), "ag-a", i as i64 + 1, 1000, 1))
                .expect("enq");
        }
        assert_eq!(
            q.enqueue(cap("a-over", "ag-a", 999, 1000, 1)),
            Err(EnqueueDeny::SignerShareCapsules)
        );
        q.enqueue(cap("b0", "ag-b", 1, 1000, 1)).expect("enq");

        let mut q = PulseQueue::new();
        q.enqueue(cap("a-big", "ag-a", 1, 1000, QUEUE_SIGNER_SHARE_BYTES))
            .expect("enq");
        assert_eq!(
            q.enqueue(cap("a-more", "ag-a", 2, 1000, 1)),
            Err(EnqueueDeny::SignerShareBytes)
        );
        q.enqueue(cap("b-big", "ag-b", 1, 1000, QUEUE_SIGNER_SHARE_BYTES))
            .expect("enq");
        assert_eq!(q.signer_load("ag-a"), (1, QUEUE_SIGNER_SHARE_BYTES));

        let mut q = PulseQueue::new();
        assert_eq!(
            q.enqueue(cap(
                "too-big",
                "ag-a",
                1,
                1000,
                QUEUE_SIGNER_SHARE_BYTES + 1,
            )),
            Err(EnqueueDeny::SignerShareBytes)
        );
    }

    #[test]
    fn sequence_order_and_hold() {
        let mut q = PulseQueue::new();
        q.enqueue(cap("b", "ag-a", 2, 1000, 4)).expect("enq");
        q.enqueue(cap("a", "ag-a", 1, 1000, 4)).expect("enq");
        let rel = q.beat(2000);
        let a: Vec<_> = rel
            .ready
            .iter()
            .filter(|c| c.agent_id == "ag-a")
            .map(|c| c.sequence_number)
            .collect();
        assert_eq!(a, vec![1, 2]);

        // Positive lower sequence in wait holds back higher sequence.
        let mut q = PulseQueue::new();
        q.enqueue(cap("late", "ag", 1, 1500, 4)).expect("enq");
        q.enqueue(cap("early", "ag", 2, 1000, 4)).expect("enq");
        assert!(q.beat(2000).ready.is_empty());
        let rel2 = q.beat(2500);
        assert_eq!(rel2.ready.len(), 2);
        assert_eq!(rel2.ready[0].sequence_number, 1);
        assert_eq!(rel2.ready[1].sequence_number, 2);

        // Unsequenced (`seq <= 0`) waiting frame never head-of-line blocks `seq >= 1`.
        let mut q = PulseQueue::new();
        q.enqueue(cap("unseq", "ag", 0, 1500, 4)).expect("enq");
        q.enqueue(cap("negseq", "ag", -5, 1500, 4)).expect("enq");
        q.enqueue(cap("valid", "ag", 1, 1000, 4)).expect("enq");
        let rel = q.beat(2000);
        assert_eq!(rel.ready.len(), 1);
        assert_eq!(rel.ready[0].digest, "valid");
        assert_eq!(q.len(), 2);

        // Equal-sequence capsules sort deterministically by `(arrival_mono_ms, digest)`.
        let mut q = PulseQueue::new();
        q.enqueue(cap("dig-z", "ag", 5, 1000, 4)).expect("enq");
        q.enqueue(cap("dig-a", "ag", 5, 1000, 4)).expect("enq");
        q.enqueue(cap("dig-early", "ag", 5, 900, 4)).expect("enq");
        let rel = q.beat(2000);
        let digests: Vec<&str> = rel.ready.iter().map(|c| c.digest.as_str()).collect();
        assert_eq!(digests, vec!["dig-early", "dig-a", "dig-z"]);
    }

    #[test]
    fn beat_if_due_avoids_empty_epoch_spin_and_reports_next_due() {
        let mut q = PulseQueue::new();
        assert_eq!(q.next_due_in_ms(1000), None);
        assert!(q.beat_if_due(1000).is_none());
        assert_eq!(q.epoch_id(), 0);

        q.enqueue(cap("w", "ag", 1, 1000, 4)).expect("enq");
        assert_eq!(q.next_due_in_ms(1400), Some(600));
        assert!(q.beat_if_due(1999).is_none());
        assert_eq!(q.epoch_id(), 0);

        assert_eq!(q.next_due_in_ms(2000), Some(0));
        let rel = q.beat_if_due(2000).expect("due at 2000");
        assert_eq!(rel.ready.len(), 1);
        assert_eq!(rel.epoch_id, 1);
        assert_eq!(q.epoch_id(), 1);
    }

    #[test]
    fn drift_against_freeze_handles_i64_extremes_without_overflow() {
        let freeze_pos = freeze_temporal_snapshot(1_000_000, 1);
        assert_eq!(drift_against_freeze(i64::MIN, &freeze_pos), i64::MAX);
        let freeze_neg = freeze_temporal_snapshot(-1_000_000, 1);
        assert_eq!(drift_against_freeze(i64::MAX, &freeze_neg), i64::MAX);
        assert_eq!(drift_against_freeze(1_000_050, &freeze_pos), 50);
    }

    #[derive(Clone, Debug)]
    enum QueueOp {
        Enqueue {
            signer_idx: u8,
            seq: i64,
            bytes: usize,
            delta_ms: i64,
        },
        Beat {
            advance_ms: i64,
        },
    }

    fn queue_op_strategy() -> impl Strategy<Value = QueueOp> {
        prop_oneof![
            (0u8..4, -2i64..10, 1usize..4096, 0i64..400).prop_map(
                |(signer_idx, seq, bytes, delta_ms)| QueueOp::Enqueue {
                    signer_idx,
                    seq,
                    bytes,
                    delta_ms,
                }
            ),
            (0i64..2500).prop_map(|advance_ms| QueueOp::Beat { advance_ms }),
        ]
    }

    proptest! {
        #[test]
        fn proptest_pulse_queue_bounds_and_canonical_order(ops in prop::collection::vec(queue_op_strategy(), 1..80)) {
            let mut q = PulseQueue::new();
            let mut now_ms: i64 = 10_000;
            let mut counter: u64 = 0;

            for op in ops {
                match op {
                    QueueOp::Enqueue { signer_idx, seq, bytes, delta_ms } => {
                        now_ms = now_ms.saturating_add(delta_ms);
                        counter += 1;
                        let signer = format!("ag-{signer_idx}");
                        let digest = format!("d-{counter}");
                        let _ = q.enqueue(cap(&digest, &signer, seq, now_ms, bytes));
                    }
                    QueueOp::Beat { advance_ms } => {
                        now_ms = now_ms.saturating_add(advance_ms);
                        let rel = q.beat(now_ms);
                        // Verify canonical sort order of released batch.
                        for pair in rel.ready.windows(2) {
                            let k0 = (&pair[0].agent_id, pair[0].sequence_number, pair[0].freeze.arrival_mono_ms, &pair[0].digest);
                            let k1 = (&pair[1].agent_id, pair[1].sequence_number, pair[1].freeze.arrival_mono_ms, &pair[1].digest);
                            prop_assert!(k0 <= k1);
                        }
                        // Every released capsule satisfied at least PULSE_MS monotonic hold.
                        for c in &rel.ready {
                            prop_assert!(hold_age_ms(now_ms, &c.freeze) >= PULSE_MS);
                            prop_assert!(hold_age_ms(now_ms, &c.freeze) <= MAX_AGE_MS);
                        }
                        for c in &rel.aged {
                            prop_assert!(hold_age_ms(now_ms, &c.freeze) > MAX_AGE_MS);
                        }
                    }
                }
                // Queue invariants hold after every single operation.
                prop_assert!(q.len() <= QUEUE_CAP_CAPSULES);
                prop_assert!(q.bytes() <= QUEUE_CAP_BYTES);
                for s in 0..4 {
                    let (sc, sb) = q.signer_load(&format!("ag-{s}"));
                    prop_assert!(sc <= QUEUE_SIGNER_SHARE_CAPSULES);
                    prop_assert!(sb <= QUEUE_SIGNER_SHARE_BYTES);
                }
            }
            // Advancing past MAX_AGE_MS + PULSE_MS drains every remaining capsule.
            now_ms = now_ms.saturating_add(MAX_AGE_MS + PULSE_MS + 1);
            let _ = q.beat(now_ms);
            prop_assert!(q.is_empty());
            prop_assert_eq!(q.bytes(), 0);
        }
    }
}
