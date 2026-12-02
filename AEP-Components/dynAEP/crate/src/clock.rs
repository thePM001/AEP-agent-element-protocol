//! Temporal Authority v2 (`dynAEP-TA`):
//! - Monotonic `BridgeClock` with injectable `TimeSource`
//! - Hybrid Logical Clocks (HLC, Kulkarni et al. 2014)
//! - IETF TIM clock quality state machine (`Locked` / `Holdover` / `Freewheel`)
//!   with Welford online variance, confidence classes A..F and anomaly flags
//! - Independent collect-all time walls (`time.authority`, `time.future`,
//!   `time.stale`, `time.clock_quality`) so age and future skew are never masked
//!   behind drift.

use crate::{wall, AdmitWall, LatticeEvent, Snapshot};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

/// Pluggable physical clock source (millisecond Unix epoch).
pub trait TimeSource: Send + Sync {
    fn now_ms(&self) -> i64;
    fn source_name(&self) -> &'static str;
}

/// Real OS wall-clock source.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemTimeSource;

impl TimeSource for SystemTimeSource {
    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
            .unwrap_or(1)
    }

    fn source_name(&self) -> &'static str {
        "system"
    }
}

/// Deterministic fixed/steppable clock for tests, replay and frozen snapshots.
#[derive(Debug, Clone)]
pub struct FixedTimeSource {
    now_ms: i64,
    source: &'static str,
}

impl FixedTimeSource {
    pub fn new(now_ms: i64) -> Self {
        Self {
            now_ms,
            source: "ntp",
        }
    }

    pub fn with_source(now_ms: i64, source: &'static str) -> Self {
        Self { now_ms, source }
    }

    pub fn set(&mut self, now_ms: i64) {
        self.now_ms = now_ms;
    }

    pub fn advance(&mut self, delta_ms: i64) {
        self.now_ms = self.now_ms.saturating_add(delta_ms);
    }
}

impl TimeSource for FixedTimeSource {
    fn now_ms(&self) -> i64 {
        self.now_ms
    }

    fn source_name(&self) -> &'static str {
        self.source
    }
}

/// Hybrid Logical Clock timestamp `(physical_ms, logical, node_id)`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct HlcTimestamp {
    pub physical_ms: i64,
    pub logical: u32,
    #[serde(default)]
    pub node_id: String,
}

/// Monotonic Hybrid Logical Clock generator.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HybridLogicalClock {
    pub node_id: String,
    pub last_physical_ms: i64,
    pub logical: u32,
}

impl HybridLogicalClock {
    pub fn new(node_id: impl Into<String>, initial_physical_ms: i64) -> Self {
        Self {
            node_id: node_id.into(),
            last_physical_ms: initial_physical_ms.max(0),
            logical: 0,
        }
    }

    /// Mint the next local HLC timestamp given current physical time `pt_ms`.
    pub fn tick(&mut self, pt_ms: i64) -> HlcTimestamp {
        if pt_ms > self.last_physical_ms {
            self.last_physical_ms = pt_ms;
            self.logical = 0;
        } else {
            self.logical = self.logical.saturating_add(1);
        }
        HlcTimestamp {
            physical_ms: self.last_physical_ms,
            logical: self.logical,
            node_id: self.node_id.clone(),
        }
    }

    /// Merge a remote HLC timestamp with current physical time `pt_ms`.
    /// Returns an error if `remote.physical_ms` exceeds `pt_ms + max_future_ms`.
    pub fn receive(
        &mut self,
        pt_ms: i64,
        remote: &HlcTimestamp,
        max_future_ms: i64,
    ) -> Result<HlcTimestamp, String> {
        if remote.physical_ms > pt_ms.saturating_add(max_future_ms) {
            return Err(format!(
                "remote HLC physical_ms {} exceeds local {} + max_future_ms {}",
                remote.physical_ms, pt_ms, max_future_ms
            ));
        }
        let max_pt = pt_ms.max(self.last_physical_ms).max(remote.physical_ms);
        if max_pt == self.last_physical_ms && max_pt == remote.physical_ms {
            self.logical = self.logical.max(remote.logical).saturating_add(1);
        } else if max_pt == self.last_physical_ms {
            self.logical = self.logical.saturating_add(1);
        } else if max_pt == remote.physical_ms {
            self.last_physical_ms = max_pt;
            self.logical = remote.logical.saturating_add(1);
        } else {
            self.last_physical_ms = max_pt;
            self.logical = 0;
        }
        Ok(HlcTimestamp {
            physical_ms: self.last_physical_ms,
            logical: self.logical,
            node_id: self.node_id.clone(),
        })
    }
}

/// IETF TIM synchronization state machine.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum TimSyncState {
    #[default]
    Locked,
    Holdover,
    Freewheel,
}

/// IETF TIM clock confidence classes (`A` best through `F` unreliable).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClockConfidenceClass {
    /// PTP sub-microsecond uncertainty.
    A = 1,
    /// PTP sub-millisecond uncertainty.
    B = 2,
    /// NTP sub-10 ms uncertainty.
    C = 3,
    /// NTP sub-100 ms uncertainty.
    #[default]
    D = 4,
    /// System clock or high-uncertainty sync.
    E = 5,
    /// FREEWHEEL: timestamps unreliable.
    F = 6,
}

impl ClockConfidenceClass {
    /// True when `self` is at least as reliable as `required` (`A` best, `F` worst).
    pub fn meets(self, required: Self) -> bool {
        (self as u8) <= (required as u8)
    }
}

/// Clock anomaly flags surfaced by `ClockQualityTracker`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ClockAnomalyFlag {
    /// Single sync correction exceeded 1000 ms (NTP LARGE_STEP, distinct from kernel pulse).
    LargeStep,
    /// Single sync correction exceeded 3 standard deviations from streaming mean.
    HighJitter,
    /// Time reference source changed (e.g. PTP -> NTP or NTP -> system).
    SourceChange,
    /// Clock entered FREEWHEEL state.
    SyncLoss,
}

/// IETF TIM clock quality tracker using Welford online streaming variance.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ClockQualityTracker {
    pub state: TimSyncState,
    pub source: String,
    pub holdover_threshold: u32,
    pub freewheel_threshold: u32,
    pub consecutive_misses: u32,
    pub sample_count: u64,
    pub mean_offset_ms: f64,
    pub m2_offset_ms: f64,
    pub last_offset_ms: f64,
    pub last_sync_ms: i64,
    pub anomalies: BTreeSet<ClockAnomalyFlag>,
}

impl Default for ClockQualityTracker {
    fn default() -> Self {
        Self {
            state: TimSyncState::Locked,
            source: String::from("ntp"),
            holdover_threshold: 3,
            freewheel_threshold: 5,
            consecutive_misses: 0,
            sample_count: 0,
            mean_offset_ms: 0.0,
            m2_offset_ms: 0.0,
            last_offset_ms: 0.0,
            last_sync_ms: 0,
            anomalies: BTreeSet::new(),
        }
    }
}

impl ClockQualityTracker {
    pub fn new(
        source: impl Into<String>,
        holdover_threshold: u32,
        freewheel_threshold: u32,
    ) -> Self {
        Self {
            source: source.into(),
            holdover_threshold: holdover_threshold.max(1),
            freewheel_threshold: freewheel_threshold.max(holdover_threshold.max(1)),
            ..Self::default()
        }
    }

    /// Record a successful sync sample with measured `offset_ms` at `synced_at_ms`.
    pub fn record_sync(&mut self, source: &str, offset_ms: f64, synced_at_ms: i64) {
        self.anomalies.clear();
        if !self.source.is_empty() && self.source != source {
            self.anomalies.insert(ClockAnomalyFlag::SourceChange);
        }
        self.source = source.to_string();
        self.consecutive_misses = 0;
        self.state = TimSyncState::Locked;
        self.last_sync_ms = synced_at_ms;
        self.last_offset_ms = offset_ms;

        if offset_ms.abs() > 1_000.0 {
            self.anomalies.insert(ClockAnomalyFlag::LargeStep);
        }

        // Check jitter against prior Welford stddev before updating mean/m2.
        if self.sample_count >= 3 {
            let sd = self.stddev_ms();
            if sd > 0.0 && (offset_ms - self.mean_offset_ms).abs() > 3.0 * sd {
                self.anomalies.insert(ClockAnomalyFlag::HighJitter);
            }
        }

        // Welford online update.
        self.sample_count = self.sample_count.saturating_add(1);
        let delta = offset_ms - self.mean_offset_ms;
        self.mean_offset_ms += delta / (self.sample_count as f64);
        let delta2 = offset_ms - self.mean_offset_ms;
        self.m2_offset_ms += delta * delta2;
    }

    /// Record a missed sync poll and advance `Locked -> Holdover -> Freewheel`.
    pub fn record_sync_miss(&mut self) {
        self.consecutive_misses = self.consecutive_misses.saturating_add(1);
        if self.consecutive_misses >= self.freewheel_threshold {
            self.state = TimSyncState::Freewheel;
            self.anomalies.insert(ClockAnomalyFlag::SyncLoss);
        } else if self.consecutive_misses >= self.holdover_threshold {
            self.state = TimSyncState::Holdover;
        }
    }

    pub fn variance_ms(&self) -> f64 {
        if self.sample_count < 2 {
            0.0
        } else {
            (self.m2_offset_ms / ((self.sample_count - 1) as f64)).max(0.0)
        }
    }

    pub fn stddev_ms(&self) -> f64 {
        self.variance_ms().sqrt()
    }

    /// Compute estimated uncertainty in milliseconds (1 sigma + holdover penalty).
    pub fn uncertainty_ms(&self) -> f64 {
        let base = self.stddev_ms().max(self.last_offset_ms.abs());
        match self.state {
            TimSyncState::Locked => base,
            TimSyncState::Holdover => base + (self.consecutive_misses as f64) * 15.0,
            TimSyncState::Freewheel => f64::INFINITY,
        }
    }

    /// Classify current clock quality into TIM classes `A..=F`.
    pub fn confidence_class(&self) -> ClockConfidenceClass {
        if self.state == TimSyncState::Freewheel {
            return ClockConfidenceClass::F;
        }
        let u = self.uncertainty_ms();
        match self.source.as_str() {
            "ptp" if u < 0.001 => ClockConfidenceClass::A,
            "ptp" if u < 1.0 => ClockConfidenceClass::B,
            "ntp" if u < 10.0 => ClockConfidenceClass::C,
            "ntp" if u < 100.0 => ClockConfidenceClass::D,
            _ => ClockConfidenceClass::E,
        }
    }
}

/// Authoritative stamp attached by `BridgeClock` to every ingested event.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BridgeTimestamp {
    pub bridge_time_ms: i64,
    pub agent_time_ms: Option<i64>,
    pub drift_ms: i64,
    pub source: String,
    pub synced_at: i64,
    pub hlc: HlcTimestamp,
    pub tim_state: TimSyncState,
    pub confidence_class: ClockConfidenceClass,
}

/// Authoritative bridge clock combining `TimeSource`, HLC and TIM quality.
#[derive(Debug, Clone)]
pub struct BridgeClock {
    pub hlc: HybridLogicalClock,
    pub quality: ClockQualityTracker,
    last_monotonic_ms: i64,
}

impl BridgeClock {
    pub fn new(node_id: impl Into<String>, initial_ms: i64) -> Self {
        let init = initial_ms.max(1);
        let quality = ClockQualityTracker {
            last_sync_ms: init,
            ..Default::default()
        };
        Self {
            hlc: HybridLogicalClock::new(node_id, init),
            quality,
            last_monotonic_ms: init,
        }
    }

    /// Read monotonic bridge time from `source` and mint an HLC stamp.
    pub fn stamp(
        &mut self,
        source: &dyn TimeSource,
        agent_time_ms: Option<i64>,
    ) -> BridgeTimestamp {
        let raw = source.now_ms().max(1);
        if raw > self.last_monotonic_ms {
            self.last_monotonic_ms = raw;
        }
        let bridge_time_ms = self.last_monotonic_ms;
        let hlc = self.hlc.tick(bridge_time_ms);
        let drift_ms = agent_time_ms
            .map(|at| at.saturating_sub(bridge_time_ms).saturating_abs())
            .unwrap_or(0);
        BridgeTimestamp {
            bridge_time_ms,
            agent_time_ms,
            drift_ms,
            source: self.quality.source.clone(),
            synced_at: self.quality.last_sync_ms,
            hlc,
            tim_state: self.quality.state,
            confidence_class: self.quality.confidence_class(),
        }
    }
}

/// Evaluate all independent temporal authority walls in one collect-all pass:
/// - `time.authority`: missing/non-positive stamps, negative bounds and clock drift
/// - `time.future`: agent timestamp ahead of `bridge_ts_ms + max_future_ms`
/// - `time.stale`: event age behind `bridge_ts_ms - max_age_ms`
/// - `time.clock_quality`: TIM `Freewheel` or confidence below `min_clock_class`
pub fn temporal_walls(
    event: &LatticeEvent,
    snap: &Snapshot,
    quality: Option<&ClockQualityTracker>,
    required_class: Option<ClockConfidenceClass>,
) -> Vec<AdmitWall> {
    let mut out = Vec::with_capacity(4);

    // 1. Primary time.authority wall (preserves exact legacy wall ID & missing stamp literal).
    let negative_bounds = snap.max_drift_ms < 0 || snap.max_age_ms < 0 || snap.max_future_ms < 0;
    if negative_bounds {
        out.push(wall(
            "time.authority",
            "time",
            false,
            "negative temporal bound refused; DENY on miss",
        ));
    } else if event.agent_ts_ms <= 0 || snap.bridge_ts_ms <= 0 {
        out.push(wall("time.authority", "time", false, "no timestamps"));
    } else {
        // When sender_clock_offset_ms is explicitly provided, drift measures clock offset
        // separately from transit age; otherwise fallback preserves symmetric drift check.
        let drift = if let Some(offset) = event.sender_clock_offset_ms {
            offset.saturating_abs()
        } else {
            let drift_u = event.agent_ts_ms.abs_diff(snap.bridge_ts_ms);
            if drift_u > i64::MAX as u64 {
                i64::MAX
            } else {
                drift_u as i64
            }
        };
        if drift > snap.max_drift_ms {
            out.push(wall(
                "time.authority",
                "time",
                false,
                &format!("drift {} exceeds {}", drift, snap.max_drift_ms),
            ));
        } else {
            out.push(wall("time.authority", "time", true, "time ok"));
        }
    }

    // 2. Independent future-skew wall (never masked by drift).
    if event.agent_ts_ms > 0
        && snap.bridge_ts_ms > 0
        && snap.max_future_ms >= 0
        && event.agent_ts_ms > snap.bridge_ts_ms.saturating_add(snap.max_future_ms)
    {
        out.push(wall(
            "time.future",
            "time",
            false,
            &format!(
                "future stamp {} exceeds bridge {} + {}",
                event.agent_ts_ms, snap.bridge_ts_ms, snap.max_future_ms
            ),
        ));
    } else {
        out.push(wall("time.future", "time", true, "not future"));
    }

    // 3. Independent staleness wall (never masked by drift).
    if event.agent_ts_ms > 0 && snap.bridge_ts_ms > 0 && snap.max_age_ms >= 0 {
        let age = snap.bridge_ts_ms.saturating_sub(event.agent_ts_ms);
        if age > snap.max_age_ms {
            out.push(wall(
                "time.stale",
                "time",
                false,
                &format!("stale event age {} ms exceeds {} ms", age, snap.max_age_ms),
            ));
        } else {
            out.push(wall("time.stale", "time", true, "fresh"));
        }
    } else {
        out.push(wall(
            "time.stale",
            "time",
            true,
            "authority wall covers miss",
        ));
    }

    // 4. IETF TIM clock quality wall.
    if let Some(q) = quality {
        let cls = q.confidence_class();
        if q.state == TimSyncState::Freewheel {
            out.push(wall(
                "time.clock_quality",
                "time",
                false,
                "bridge clock in FREEWHEEL state; DENY on miss",
            ));
        } else if let Some(req) = required_class {
            if !cls.meets(req) {
                out.push(wall(
                    "time.clock_quality",
                    "time",
                    false,
                    &format!("clock confidence {:?} below required {:?}", cls, req),
                ));
            } else {
                out.push(wall("time.clock_quality", "time", true, "clock quality ok"));
            }
        } else {
            out.push(wall("time.clock_quality", "time", true, "clock quality ok"));
        }
    } else {
        out.push(wall("time.clock_quality", "time", true, "clock quality ok"));
    }

    out
}
