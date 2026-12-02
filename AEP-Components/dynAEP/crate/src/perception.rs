//! Live Interface and Multimodal Perception Timing Governance (`dynAEP-TA-P v2`).
//!
//! Covers 8 perceptual modalities grounded in published psychophysics and
//! accessibility standards:
//! - `ui_visual` (WCAG 2.2 SC 2.3.1 / 2.3.3 flash <= 3 Hz, vestibular motion,
//!   anti-clickjacking / target-shift cooldown >= 300 ms, active input grace
//!   window >= 500 ms, Doherty 400 ms / Nielsen 100 ms budgets, DOM mutation rate)
//! - `av_sync` (ITU-R BT.1359 audio-visual / caption alignment -45..+125 ms soft,
//!   -150..+250 ms hard)
//! - `speech` (syllable rate, turn gap / barge-in protection, pitch range, emphasis)
//! - `haptic` (tap duration, mechanoreceptor frequency ceiling, discrete interval)
//! - `notification` (anti-spam interval, burst count, attention fatigue)
//! - `sensor` (acute health monitoring interval, display polling alignment)
//! - `audio` (tempo BPM, gain ceiling, beat alignment JND)
//! - `spatial` (FOV comfort bounds 30..120 deg, angular velocity cybersickness ceiling)
//!
//! Hard safety bounds ALWAYS deny. Soft ergonomic bounds deterministically clamp
//! (idempotently) and emit a `GovernedPerceptionEnvelope`. Adaptive EMA profiles
//! adjust soft targets only and can NEVER loosen hard safety bounds.

use crate::{wall, AdmitWall, LatticeEvent};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const KNOWN_MODALITIES: &[&str] = &[
    "speech",
    "haptic",
    "notification",
    "sensor",
    "audio",
    "ui_visual",
    "av_sync",
    "spatial",
];

/// Hard safety and ergonomic perception annotations carried on a `LatticeEvent`.
/// All new fields carry `#[serde(default)]` for full backward compatibility.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Perception {
    #[serde(default)]
    pub modality: String,
    // -- Speech --
    #[serde(default)]
    pub syllable_rate: Option<f64>,
    #[serde(default)]
    pub turn_gap_ms: Option<i64>,
    #[serde(default)]
    pub pitch_range: Option<f64>,
    #[serde(default)]
    pub emphasis_duration_stretch: Option<f64>,
    #[serde(default)]
    pub user_barge_in: bool,
    // -- Haptic --
    #[serde(default)]
    pub tap_duration_ms: Option<i64>,
    #[serde(default)]
    pub tap_interval_ms: Option<i64>,
    #[serde(default)]
    pub vibration_frequency_hz: Option<f64>,
    #[serde(default)]
    pub haptic_intensity: Option<f64>,
    // -- Notification --
    #[serde(default)]
    pub min_interval_ms: Option<i64>,
    #[serde(default)]
    pub burst_max_count: Option<i64>,
    // -- Sensor --
    #[serde(default)]
    pub health_monitoring_interval_ms: Option<i64>,
    // -- Audio --
    #[serde(default)]
    pub tempo_bpm: Option<f64>,
    #[serde(default)]
    pub audio_gain: Option<f64>,
    #[serde(default)]
    pub beat_alignment_tolerance_ms: Option<i64>,
    // -- Live UI Visual (NEW in dynAEP-TA-P v2) --
    /// Luminance / flash cycles per second (WCAG 2.2 SC 2.3.1 hard ceiling: <= 3.0 Hz).
    #[serde(default)]
    pub flash_hz: Option<f64>,
    /// Animation or transition duration in ms (hard floor: >= 16 ms frame budget).
    #[serde(default)]
    pub animation_duration_ms: Option<i64>,
    /// Milliseconds since last pointer hover/focus before shifting an interactive control.
    /// Hard anti-clickjacking / UI-race floor: >= 300 ms.
    #[serde(default)]
    pub target_shift_cooldown_ms: Option<i64>,
    /// Milliseconds since last active user keystroke or pointer-down event.
    /// Non-urgent layout mutations during < 500 ms grace window are denied.
    #[serde(default)]
    pub user_input_idle_ms: Option<i64>,
    /// Whether this UI mutation shifts interactive layout geometry.
    #[serde(default)]
    pub shifts_layout: bool,
    /// Whether this mutation is safety-critical / operator-urgent.
    #[serde(default)]
    pub urgent: bool,
    /// Layout-shifting DOM mutation rate per second.
    #[serde(default)]
    pub dom_mutations_per_sec: Option<f64>,
    /// Vestibular / parallax transform amplitude fraction (0.0..=1.0).
    #[serde(default)]
    pub motion_amplitude: Option<f64>,
    /// Interactive acknowledgement latency in ms (Doherty 400 ms / Nielsen 100 ms).
    #[serde(default)]
    pub response_latency_ms: Option<i64>,
    // -- Audio-Visual / Caption Sync (NEW in dynAEP-TA-P v2) --
    /// Signed offset `audio_ms - visual_ms` (ITU-R BT.1359 hard: -150..+250 ms).
    #[serde(default)]
    pub av_sync_offset_ms: Option<i64>,
    // -- Spatial / XR (NEW in dynAEP-TA-P v2) --
    #[serde(default)]
    pub fov_degrees: Option<f64>,
    #[serde(default)]
    pub angular_velocity_deg_s: Option<f64>,
    // -- Cross-modality TTL --
    #[serde(default)]
    pub active_ttl_ms: Option<i64>,
}

impl Perception {
    pub fn has_any_metric(&self) -> bool {
        self.syllable_rate.is_some()
            || self.turn_gap_ms.is_some()
            || self.pitch_range.is_some()
            || self.emphasis_duration_stretch.is_some()
            || self.tap_duration_ms.is_some()
            || self.tap_interval_ms.is_some()
            || self.vibration_frequency_hz.is_some()
            || self.haptic_intensity.is_some()
            || self.min_interval_ms.is_some()
            || self.burst_max_count.is_some()
            || self.health_monitoring_interval_ms.is_some()
            || self.tempo_bpm.is_some()
            || self.audio_gain.is_some()
            || self.beat_alignment_tolerance_ms.is_some()
            || self.flash_hz.is_some()
            || self.animation_duration_ms.is_some()
            || self.target_shift_cooldown_ms.is_some()
            || self.user_input_idle_ms.is_some()
            || self.dom_mutations_per_sec.is_some()
            || self.motion_amplitude.is_some()
            || self.response_latency_ms.is_some()
            || self.av_sync_offset_ms.is_some()
            || self.fov_degrees.is_some()
            || self.angular_velocity_deg_s.is_some()
    }
}

/// Built-in accessibility and ergonomics presets.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PerceptionProfilePreset {
    #[default]
    Default,
    ReducedMotion,
    HighContrast,
    Quiet,
    Accessible,
}

/// Soft ergonomic targets (strictly bounded inside hard safety limits).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AdaptivePerceptionProfile {
    pub user_id: String,
    pub preset: PerceptionProfilePreset,
    pub learning_rate: f64,
    pub interactions: u64,
    pub min_interactions: u64,
    pub speech_max_syllable_rate: f64,
    pub ui_max_dom_mutations_per_sec: f64,
    pub ui_max_motion_amplitude: f64,
    pub ui_animation_min_ms: i64,
    pub ui_animation_max_ms: i64,
    pub notification_soft_burst_max: i64,
    pub audio_max_gain: f64,
    pub haptic_max_intensity: f64,
}

impl Default for AdaptivePerceptionProfile {
    fn default() -> Self {
        Self::from_preset("default", PerceptionProfilePreset::Default)
    }
}

impl AdaptivePerceptionProfile {
    pub fn from_preset(user_id: impl Into<String>, preset: PerceptionProfilePreset) -> Self {
        let mut p = Self {
            user_id: user_id.into(),
            preset,
            learning_rate: 0.15,
            interactions: 0,
            min_interactions: 5,
            speech_max_syllable_rate: 5.5,
            ui_max_dom_mutations_per_sec: 10.0,
            ui_max_motion_amplitude: 0.8,
            ui_animation_min_ms: 150,
            ui_animation_max_ms: 500,
            notification_soft_burst_max: 3,
            audio_max_gain: 0.85,
            haptic_max_intensity: 0.7,
        };
        match preset {
            PerceptionProfilePreset::Default => {}
            PerceptionProfilePreset::ReducedMotion => {
                p.ui_max_dom_mutations_per_sec = 2.0;
                p.ui_max_motion_amplitude = 0.0;
                p.ui_animation_max_ms = 200;
            }
            PerceptionProfilePreset::HighContrast => {
                p.ui_max_dom_mutations_per_sec = 5.0;
            }
            PerceptionProfilePreset::Quiet => {
                p.audio_max_gain = 0.3;
                p.notification_soft_burst_max = 1;
            }
            PerceptionProfilePreset::Accessible => {
                p.speech_max_syllable_rate = 4.5;
                p.ui_max_dom_mutations_per_sec = 3.0;
                p.ui_max_motion_amplitude = 0.1;
                p.audio_max_gain = 0.6;
                p.haptic_max_intensity = 0.5;
                p.notification_soft_burst_max = 2;
            }
        }
        p
    }

    /// Bounded EMA update of preferred speech rate; can NEVER exceed hard ceiling 8.0 or fall below 1.0.
    pub fn observe_preferred_speech_rate(&mut self, observed: f64) {
        if !observed.is_finite() {
            return;
        }
        let clamped_obs = observed.clamp(1.5, 7.5);
        self.interactions = self.interactions.saturating_add(1);
        if self.interactions >= self.min_interactions {
            let alpha = self.learning_rate.clamp(0.01, 0.5);
            self.speech_max_syllable_rate = ((1.0 - alpha) * self.speech_max_syllable_rate
                + alpha * clamped_obs)
                .clamp(1.5, 7.5);
        }
    }
}

/// Deterministic clamped output envelope for downstream renderers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GovernedPerceptionEnvelope {
    pub modality: String,
    pub original: Perception,
    pub governed: Perception,
    pub clamped_fields: Vec<String>,
    pub soft_warnings: Vec<String>,
}

/// Tracks simultaneously active output modalities over bridge-time TTL.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrossModalityTracker {
    /// Modality -> expiry `bridge_ts_ms`.
    pub active_until_ms: BTreeMap<String, i64>,
    pub max_simultaneous: usize,
}

impl Default for CrossModalityTracker {
    fn default() -> Self {
        Self {
            active_until_ms: BTreeMap::new(),
            max_simultaneous: 3,
        }
    }
}

impl CrossModalityTracker {
    pub fn new(max_simultaneous: usize) -> Self {
        Self {
            active_until_ms: BTreeMap::new(),
            max_simultaneous: max_simultaneous.max(1),
        }
    }

    /// Count active modalities at `now_ms`, including `incoming_modality` if not already active.
    pub fn projected_active_count(&self, incoming_modality: &str, now_ms: i64) -> usize {
        let mut active: usize = self
            .active_until_ms
            .iter()
            .filter(|(_, &exp)| exp > now_ms)
            .count();
        let already = self
            .active_until_ms
            .get(incoming_modality)
            .is_some_and(|&exp| exp > now_ms);
        if !incoming_modality.is_empty() && !already {
            active = active.saturating_add(1);
        }
        active
    }

    pub fn record_active(&mut self, modality: &str, now_ms: i64, ttl_ms: i64) {
        self.active_until_ms.retain(|_, exp| *exp > now_ms);
        if !modality.is_empty() {
            let ttl = ttl_ms.clamp(100, 60_000);
            self.active_until_ms
                .insert(modality.to_string(), now_ms.saturating_add(ttl));
        }
    }
}

/// Evaluate hard perception safety wall (`perception.bounds`).
pub fn wall_perception(event: &LatticeEvent) -> AdmitWall {
    let p = &event.perception;
    let has_metrics = p.has_any_metric() || p.shifts_layout;
    if p.modality.is_empty() && !has_metrics {
        return wall(
            "perception.bounds",
            "perception",
            true,
            "no perception payload",
        );
    }
    if p.modality.is_empty() && has_metrics {
        return wall(
            "perception.bounds",
            "perception",
            false,
            "perception metrics supplied with empty modality",
        );
    }

    // Reject any NaN or infinite float metric.
    for (label, val) in [
        ("syllable_rate", p.syllable_rate),
        ("pitch_range", p.pitch_range),
        ("emphasis_duration_stretch", p.emphasis_duration_stretch),
        ("vibration_frequency_hz", p.vibration_frequency_hz),
        ("haptic_intensity", p.haptic_intensity),
        ("tempo_bpm", p.tempo_bpm),
        ("audio_gain", p.audio_gain),
        ("flash_hz", p.flash_hz),
        ("dom_mutations_per_sec", p.dom_mutations_per_sec),
        ("motion_amplitude", p.motion_amplitude),
        ("fov_degrees", p.fov_degrees),
        ("angular_velocity_deg_s", p.angular_velocity_deg_s),
    ] {
        if let Some(v) = val {
            if !v.is_finite() {
                return wall(
                    "perception.bounds",
                    "perception",
                    false,
                    &format!("non-finite perception metric {label}"),
                );
            }
        }
    }

    if !KNOWN_MODALITIES.contains(&p.modality.as_str()) {
        return wall(
            "perception.bounds",
            "perception",
            false,
            &format!("unknown modality {}", p.modality),
        );
    }

    let mut closed: Vec<String> = Vec::new();
    match p.modality.as_str() {
        "speech" => {
            if let Some(rate) = p.syllable_rate {
                if rate > 8.0 {
                    closed.push(format!("speech syllable rate {rate} exceeds 8.0"));
                } else if rate < 1.0 {
                    closed.push(format!("speech syllable rate {rate} below 1.0"));
                }
            }
            if let Some(gap) = p.turn_gap_ms {
                if !p.user_barge_in && gap < 150 {
                    closed.push(format!("speech turn gap {gap} ms below 150 ms"));
                }
            }
            if let Some(pr) = p.pitch_range {
                if pr < 0.5 {
                    closed.push(format!("speech pitch range {pr} below 0.5"));
                }
            }
            if let Some(stretch) = p.emphasis_duration_stretch {
                if stretch > 2.5 || stretch < 0.5 {
                    closed.push(format!(
                        "speech emphasis stretch {stretch} outside 0.5..=2.5"
                    ));
                }
            }
        }
        "haptic" => {
            if let Some(tap) = p.tap_duration_ms {
                if tap < 10 {
                    closed.push(format!("haptic tap duration {tap} ms below 10 ms"));
                } else if tap > 500 {
                    closed.push(format!("haptic tap duration {tap} ms exceeds 500 ms"));
                }
            }
            if let Some(hz) = p.vibration_frequency_hz {
                if hz > 500.0 {
                    closed.push(format!("haptic vibration {hz} hz exceeds 500 hz"));
                } else if hz < 1.0 {
                    closed.push(format!("haptic vibration {hz} hz below 1 hz"));
                }
            }
            if let Some(inten) = p.haptic_intensity {
                if !(0.0..=1.0).contains(&inten) {
                    closed.push(format!("haptic intensity {inten} outside 0.0..=1.0"));
                }
            }
        }
        "notification" => {
            if let Some(iv) = p.min_interval_ms {
                if iv < 1000 {
                    closed.push(format!("notification interval {iv} ms below 1000 ms"));
                }
            }
            if let Some(burst) = p.burst_max_count {
                if burst > 10 {
                    closed.push(format!("notification burst {burst} exceeds 10"));
                } else if burst < 0 {
                    closed.push(format!("notification burst {burst} negative"));
                }
            }
        }
        "sensor" => {
            if let Some(health) = p.health_monitoring_interval_ms {
                if health > 300_000 {
                    closed.push(format!(
                        "sensor health interval {health} ms exceeds 300000 ms"
                    ));
                } else if health <= 0 {
                    closed.push(format!("sensor health interval {health} ms non-positive"));
                }
            }
        }
        "audio" => {
            if let Some(bpm) = p.tempo_bpm {
                if bpm > 300.0 {
                    closed.push(format!("audio tempo {bpm} BPM exceeds 300"));
                }
                if bpm < 20.0 {
                    closed.push(format!("audio tempo {bpm} BPM below 20"));
                }
            }
            if let Some(gain) = p.audio_gain {
                if !(0.0..=1.0).contains(&gain) {
                    closed.push(format!("audio gain {gain} outside 0.0..=1.0"));
                }
            }
        }
        "ui_visual" => {
            // WCAG 2.2 SC 2.3.1 Three Flashes or Below Threshold: hard ceiling 3.0 Hz.
            if let Some(hz) = p.flash_hz {
                if hz > 3.0 {
                    closed.push(format!(
                        "UI flash frequency {hz} Hz exceeds WCAG 2.2 seizure ceiling 3.0 Hz"
                    ));
                } else if hz < 0.0 {
                    closed.push(format!("UI flash frequency {hz} Hz negative"));
                }
            }
            // Frame budget floor: prevent sub-16 ms layout thrash storms.
            if let Some(dur) = p.animation_duration_ms {
                if dur < 16 {
                    closed.push(format!(
                        "UI animation duration {dur} ms below 16 ms frame budget floor"
                    ));
                }
            }
            // Anti-clickjacking / UI-race protection: interactive control cannot shift < 300 ms
            // after user pointer hover/focus.
            if let Some(cd) = p.target_shift_cooldown_ms {
                if cd < 300 {
                    closed.push(format!(
                        "UI interactive target-shift cooldown {cd} ms below 300 ms safety floor"
                    ));
                }
            }
            // Active user-input grace window: freeze non-urgent layout shifts while typing/pointing.
            if p.shifts_layout && !p.urgent {
                if let Some(idle) = p.user_input_idle_ms {
                    if idle < 500 {
                        closed.push(format!(
                            "non-urgent layout shift during active user input ({idle} ms < 500 ms grace)"
                        ));
                    }
                }
            }
            if let Some(rate) = p.dom_mutations_per_sec {
                if rate > 60.0 {
                    closed.push(format!(
                        "UI DOM mutation rate {rate}/s exceeds hard 60/s ceiling"
                    ));
                } else if rate < 0.0 {
                    closed.push(format!("UI DOM mutation rate {rate}/s negative"));
                }
            }
            if let Some(amp) = p.motion_amplitude {
                if !(0.0..=1.0).contains(&amp) {
                    closed.push(format!("UI motion amplitude {amp} outside 0.0..=1.0"));
                }
            }
        }
        "av_sync" => {
            // ITU-R BT.1359 hard detectability boundary (-150 ms to +250 ms).
            if let Some(off) = p.av_sync_offset_ms {
                if !(-150..=250).contains(&off) {
                    closed.push(format!(
                        "AV sync offset {off} ms outside ITU-R BT.1359 hard window -150..=+250 ms"
                    ));
                }
            }
        }
        "spatial" => {
            if let Some(fov) = p.fov_degrees {
                if !(30.0..=120.0).contains(&fov) {
                    closed.push(format!("spatial FOV {fov} deg outside 30..=120 deg"));
                }
            }
            if let Some(vel) = p.angular_velocity_deg_s {
                if vel > 180.0 || vel < 0.0 {
                    closed.push(format!(
                        "spatial angular velocity {vel} deg/s outside 0..=180 deg/s"
                    ));
                }
            }
        }
        _ => {}
    }

    if closed.is_empty() {
        wall("perception.bounds", "perception", true, "perception ok")
    } else {
        wall("perception.bounds", "perception", false, &closed.join(", "))
    }
}

/// Evaluate simultaneous cross-modality output ceiling (`perception.cross_modality`).
pub fn wall_cross_modality(
    event: &LatticeEvent,
    bridge_ts_ms: i64,
    tracker: &CrossModalityTracker,
) -> AdmitWall {
    if event.perception.modality.is_empty() {
        return wall(
            "perception.cross_modality",
            "perception",
            true,
            "no perception modality",
        );
    }
    let projected = tracker.projected_active_count(&event.perception.modality, bridge_ts_ms);
    if projected > tracker.max_simultaneous {
        wall(
            "perception.cross_modality",
            "perception",
            false,
            &format!(
                "cross-modality ceiling exceeded: {projected} simultaneous outputs (max {})",
                tracker.max_simultaneous
            ),
        )
    } else {
        wall(
            "perception.cross_modality",
            "perception",
            true,
            "cross-modality within ceiling",
        )
    }
}

/// Deterministically clamp soft ergonomic bounds according to `profile`.
/// Idempotent: `clamp_soft_envelope(&clamp_soft_envelope(p, prof).governed, prof).governed == clamp_soft_envelope(p, prof).governed`.
pub fn clamp_soft_envelope(
    p: &Perception,
    profile: &AdaptivePerceptionProfile,
) -> GovernedPerceptionEnvelope {
    let mut governed = p.clone();
    let mut clamped = Vec::new();
    let mut warnings = Vec::new();

    match p.modality.as_str() {
        "speech" => {
            if let Some(rate) = governed.syllable_rate {
                if rate.is_finite() && rate > profile.speech_max_syllable_rate {
                    governed.syllable_rate = Some(profile.speech_max_syllable_rate);
                    clamped.push(String::from("syllable_rate"));
                    warnings.push(format!(
                        "clamped speech syllable_rate from {rate} to {}",
                        profile.speech_max_syllable_rate
                    ));
                }
            }
            if let Some(st) = governed.emphasis_duration_stretch {
                if st.is_finite() && st > 1.5 {
                    governed.emphasis_duration_stretch = Some(1.5);
                    clamped.push(String::from("emphasis_duration_stretch"));
                }
            }
        }
        "ui_visual" => {
            if let Some(rate) = governed.dom_mutations_per_sec {
                if rate.is_finite() && rate > profile.ui_max_dom_mutations_per_sec {
                    governed.dom_mutations_per_sec = Some(profile.ui_max_dom_mutations_per_sec);
                    clamped.push(String::from("dom_mutations_per_sec"));
                }
            }
            if let Some(amp) = governed.motion_amplitude {
                if amp.is_finite() && amp > profile.ui_max_motion_amplitude {
                    governed.motion_amplitude = Some(profile.ui_max_motion_amplitude);
                    clamped.push(String::from("motion_amplitude"));
                }
            }
            if let Some(dur) = governed.animation_duration_ms {
                let c = dur.clamp(profile.ui_animation_min_ms, profile.ui_animation_max_ms);
                if c != dur {
                    governed.animation_duration_ms = Some(c);
                    clamped.push(String::from("animation_duration_ms"));
                }
            }
            if let Some(lat) = governed.response_latency_ms {
                if lat > 400 {
                    warnings.push(format!(
                        "UI response_latency_ms {lat} exceeds 400 ms Doherty threshold"
                    ));
                }
            }
        }
        "av_sync" => {
            if let Some(off) = governed.av_sync_offset_ms {
                let c = off.clamp(-45, 125);
                if c != off {
                    governed.av_sync_offset_ms = Some(c);
                    clamped.push(String::from("av_sync_offset_ms"));
                }
            }
        }
        "notification" => {
            if let Some(burst) = governed.burst_max_count {
                if burst > profile.notification_soft_burst_max {
                    governed.burst_max_count = Some(profile.notification_soft_burst_max);
                    clamped.push(String::from("burst_max_count"));
                }
            }
        }
        "audio" => {
            if let Some(gain) = governed.audio_gain {
                if gain.is_finite() && gain > profile.audio_max_gain {
                    governed.audio_gain = Some(profile.audio_max_gain);
                    clamped.push(String::from("audio_gain"));
                }
            }
            if let Some(tol) = governed.beat_alignment_tolerance_ms {
                if tol > 20 {
                    governed.beat_alignment_tolerance_ms = Some(20);
                    clamped.push(String::from("beat_alignment_tolerance_ms"));
                }
            }
        }
        "haptic" => {
            if let Some(inten) = governed.haptic_intensity {
                if inten.is_finite() && inten > profile.haptic_max_intensity {
                    governed.haptic_intensity = Some(profile.haptic_max_intensity);
                    clamped.push(String::from("haptic_intensity"));
                }
            }
            if let Some(iv) = governed.tap_interval_ms {
                if iv < 100 {
                    governed.tap_interval_ms = Some(100);
                    clamped.push(String::from("tap_interval_ms"));
                }
            }
        }
        _ => {}
    }

    GovernedPerceptionEnvelope {
        modality: p.modality.clone(),
        original: p.clone(),
        governed,
        clamped_fields: clamped,
        soft_warnings: warnings,
    }
}
