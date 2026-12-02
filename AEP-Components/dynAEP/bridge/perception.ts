// =============================================================================
// dynAEP-TA-P v2 Live Interface & Multimodal Perception Timing Governance
// (TypeScript parity with crate/src/perception.rs)
// =============================================================================

export const KNOWN_MODALITIES = [
  "speech",
  "haptic",
  "notification",
  "sensor",
  "audio",
  "ui_visual",
  "av_sync",
  "spatial",
] as const;

export type PerceptionModality = (typeof KNOWN_MODALITIES)[number];

export interface PerceptionPayload {
  modality?: string;
  syllable_rate?: number;
  turn_gap_ms?: number;
  pitch_range?: number;
  emphasis_duration_stretch?: number;
  user_barge_in?: boolean;
  tap_duration_ms?: number;
  tap_interval_ms?: number;
  vibration_frequency_hz?: number;
  haptic_intensity?: number;
  min_interval_ms?: number;
  burst_max_count?: number;
  health_monitoring_interval_ms?: number;
  tempo_bpm?: number;
  audio_gain?: number;
  beat_alignment_tolerance_ms?: number;
  flash_hz?: number;
  animation_duration_ms?: number;
  target_shift_cooldown_ms?: number;
  user_input_idle_ms?: number;
  shifts_layout?: boolean;
  urgent?: boolean;
  dom_mutations_per_sec?: number;
  motion_amplitude?: number;
  response_latency_ms?: number;
  av_sync_offset_ms?: number;
  fov_degrees?: number;
  angular_velocity_deg_s?: number;
  active_ttl_ms?: number;
}

export type PerceptionProfilePreset =
  | "default"
  | "reduced_motion"
  | "high_contrast"
  | "quiet"
  | "accessible";

export interface AdaptivePerceptionProfile {
  user_id: string;
  preset: PerceptionProfilePreset;
  speech_max_syllable_rate: number;
  ui_max_dom_mutations_per_sec: number;
  ui_max_motion_amplitude: number;
  ui_animation_min_ms: number;
  ui_animation_max_ms: number;
  notification_soft_burst_max: number;
  audio_max_gain: number;
  haptic_max_intensity: number;
}

export function createPerceptionProfile(
  userId = "default",
  preset: PerceptionProfilePreset = "default",
): AdaptivePerceptionProfile {
  const base: AdaptivePerceptionProfile = {
    user_id: userId,
    preset,
    speech_max_syllable_rate: 5.5,
    ui_max_dom_mutations_per_sec: 10.0,
    ui_max_motion_amplitude: 0.8,
    ui_animation_min_ms: 150,
    ui_animation_max_ms: 500,
    notification_soft_burst_max: 3,
    audio_max_gain: 0.85,
    haptic_max_intensity: 0.7,
  };
  if (preset === "reduced_motion") {
    base.ui_max_dom_mutations_per_sec = 2.0;
    base.ui_max_motion_amplitude = 0.0;
    base.ui_animation_max_ms = 200;
  } else if (preset === "high_contrast") {
    base.ui_max_dom_mutations_per_sec = 5.0;
  } else if (preset === "quiet") {
    base.audio_max_gain = 0.3;
    base.notification_soft_burst_max = 1;
  } else if (preset === "accessible") {
    base.speech_max_syllable_rate = 4.5;
    base.ui_max_dom_mutations_per_sec = 3.0;
    base.ui_max_motion_amplitude = 0.1;
    base.audio_max_gain = 0.6;
    base.haptic_max_intensity = 0.5;
    base.notification_soft_burst_max = 2;
  }
  return base;
}

export interface PerceptionWallResult {
  allow: boolean;
  violations: string[];
}

export function evaluatePerceptionHardBounds(p?: PerceptionPayload): PerceptionWallResult {
  if (!p) return { allow: true, violations: [] };
  const modality = p.modality ?? "";
  const numericEntries: Array<[string, number | undefined]> = [
    ["syllable_rate", p.syllable_rate],
    ["turn_gap_ms", p.turn_gap_ms],
    ["pitch_range", p.pitch_range],
    ["emphasis_duration_stretch", p.emphasis_duration_stretch],
    ["tap_duration_ms", p.tap_duration_ms],
    ["tap_interval_ms", p.tap_interval_ms],
    ["vibration_frequency_hz", p.vibration_frequency_hz],
    ["haptic_intensity", p.haptic_intensity],
    ["min_interval_ms", p.min_interval_ms],
    ["burst_max_count", p.burst_max_count],
    ["health_monitoring_interval_ms", p.health_monitoring_interval_ms],
    ["tempo_bpm", p.tempo_bpm],
    ["audio_gain", p.audio_gain],
    ["flash_hz", p.flash_hz],
    ["animation_duration_ms", p.animation_duration_ms],
    ["target_shift_cooldown_ms", p.target_shift_cooldown_ms],
    ["user_input_idle_ms", p.user_input_idle_ms],
    ["dom_mutations_per_sec", p.dom_mutations_per_sec],
    ["motion_amplitude", p.motion_amplitude],
    ["av_sync_offset_ms", p.av_sync_offset_ms],
    ["fov_degrees", p.fov_degrees],
    ["angular_velocity_deg_s", p.angular_velocity_deg_s],
  ];
  const hasMetrics = numericEntries.some(([, v]) => v !== undefined) || Boolean(p.shifts_layout);
  if (!modality && !hasMetrics) return { allow: true, violations: [] };
  if (!modality && hasMetrics) {
    return { allow: false, violations: ["perception metrics supplied with empty modality"] };
  }
  for (const [k, v] of numericEntries) {
    if (v !== undefined && !Number.isFinite(v)) {
      return { allow: false, violations: [`non-finite perception metric ${k}`] };
    }
  }
  if (!(KNOWN_MODALITIES as readonly string[]).includes(modality)) {
    return { allow: false, violations: [`unknown modality ${modality}`] };
  }

  const violations: string[] = [];
  if (modality === "speech") {
    if (p.syllable_rate !== undefined && (p.syllable_rate > 8.0 || p.syllable_rate < 1.0)) {
      violations.push(`speech syllable rate ${p.syllable_rate} outside 1.0..=8.0`);
    }
    if (!p.user_barge_in && p.turn_gap_ms !== undefined && p.turn_gap_ms < 150) {
      violations.push(`speech turn gap ${p.turn_gap_ms} ms below 150 ms`);
    }
    if (p.pitch_range !== undefined && p.pitch_range < 0.5) {
      violations.push(`speech pitch range ${p.pitch_range} below 0.5`);
    }
  } else if (modality === "haptic") {
    if (p.tap_duration_ms !== undefined && (p.tap_duration_ms < 10 || p.tap_duration_ms > 500)) {
      violations.push(`haptic tap duration ${p.tap_duration_ms} ms outside 10..=500 ms`);
    }
    if (
      p.vibration_frequency_hz !== undefined &&
      (p.vibration_frequency_hz > 500 || p.vibration_frequency_hz < 1)
    ) {
      violations.push(`haptic vibration ${p.vibration_frequency_hz} hz outside 1..=500 hz`);
    }
  } else if (modality === "notification") {
    if (p.min_interval_ms !== undefined && p.min_interval_ms < 1000) {
      violations.push(`notification interval ${p.min_interval_ms} ms below 1000 ms`);
    }
    if (p.burst_max_count !== undefined && (p.burst_max_count > 10 || p.burst_max_count < 0)) {
      violations.push(`notification burst ${p.burst_max_count} outside 0..=10`);
    }
  } else if (modality === "sensor") {
    if (
      p.health_monitoring_interval_ms !== undefined &&
      (p.health_monitoring_interval_ms > 300_000 || p.health_monitoring_interval_ms <= 0)
    ) {
      violations.push(`sensor health interval ${p.health_monitoring_interval_ms} ms out of bounds`);
    }
  } else if (modality === "audio") {
    if (p.tempo_bpm !== undefined && (p.tempo_bpm > 300 || p.tempo_bpm < 20)) {
      violations.push(`audio tempo ${p.tempo_bpm} BPM outside 20..=300`);
    }
    if (p.audio_gain !== undefined && (p.audio_gain < 0 || p.audio_gain > 1)) {
      violations.push(`audio gain ${p.audio_gain} outside 0..=1`);
    }
  } else if (modality === "ui_visual") {
    if (p.flash_hz !== undefined && (p.flash_hz > 3.0 || p.flash_hz < 0)) {
      violations.push(`UI flash frequency ${p.flash_hz} Hz exceeds WCAG 2.2 ceiling 3.0 Hz`);
    }
    if (p.animation_duration_ms !== undefined && p.animation_duration_ms < 16) {
      violations.push(`UI animation duration ${p.animation_duration_ms} ms below 16 ms floor`);
    }
    if (p.target_shift_cooldown_ms !== undefined && p.target_shift_cooldown_ms < 300) {
      violations.push(`UI target-shift cooldown ${p.target_shift_cooldown_ms} ms below 300 ms`);
    }
    if (p.shifts_layout && !p.urgent && p.user_input_idle_ms !== undefined && p.user_input_idle_ms < 500) {
      violations.push(`non-urgent layout shift during active user input (${p.user_input_idle_ms} ms < 500 ms)`);
    }
    if (p.dom_mutations_per_sec !== undefined && (p.dom_mutations_per_sec > 60 || p.dom_mutations_per_sec < 0)) {
      violations.push(`UI DOM mutation rate ${p.dom_mutations_per_sec}/s outside 0..=60`);
    }
    if (p.motion_amplitude !== undefined && (p.motion_amplitude < 0 || p.motion_amplitude > 1)) {
      violations.push(`UI motion amplitude ${p.motion_amplitude} outside 0..=1`);
    }
  } else if (modality === "av_sync") {
    if (p.av_sync_offset_ms !== undefined && (p.av_sync_offset_ms < -150 || p.av_sync_offset_ms > 250)) {
      violations.push(`AV sync offset ${p.av_sync_offset_ms} ms outside -150..=+250 ms`);
    }
  } else if (modality === "spatial") {
    if (p.fov_degrees !== undefined && (p.fov_degrees < 30 || p.fov_degrees > 120)) {
      violations.push(`spatial FOV ${p.fov_degrees} deg outside 30..=120`);
    }
    if (
      p.angular_velocity_deg_s !== undefined &&
      (p.angular_velocity_deg_s < 0 || p.angular_velocity_deg_s > 180)
    ) {
      violations.push(`spatial angular velocity ${p.angular_velocity_deg_s} deg/s outside 0..=180`);
    }
  }

  return { allow: violations.length === 0, violations };
}

export function clampSoftPerception(
  p: PerceptionPayload,
  profile: AdaptivePerceptionProfile,
): { governed: PerceptionPayload; clamped_fields: string[] } {
  const governed: PerceptionPayload = { ...p };
  const clamped: string[] = [];
  if (p.modality === "speech" && governed.syllable_rate !== undefined && governed.syllable_rate > profile.speech_max_syllable_rate) {
    governed.syllable_rate = profile.speech_max_syllable_rate;
    clamped.push("syllable_rate");
  }
  if (p.modality === "ui_visual") {
    if (governed.dom_mutations_per_sec !== undefined && governed.dom_mutations_per_sec > profile.ui_max_dom_mutations_per_sec) {
      governed.dom_mutations_per_sec = profile.ui_max_dom_mutations_per_sec;
      clamped.push("dom_mutations_per_sec");
    }
    if (governed.motion_amplitude !== undefined && governed.motion_amplitude > profile.ui_max_motion_amplitude) {
      governed.motion_amplitude = profile.ui_max_motion_amplitude;
      clamped.push("motion_amplitude");
    }
    if (governed.animation_duration_ms !== undefined) {
      const c = Math.min(profile.ui_animation_max_ms, Math.max(profile.ui_animation_min_ms, governed.animation_duration_ms));
      if (c !== governed.animation_duration_ms) {
        governed.animation_duration_ms = c;
        clamped.push("animation_duration_ms");
      }
    }
  }
  if (p.modality === "av_sync" && governed.av_sync_offset_ms !== undefined) {
    const c = Math.min(125, Math.max(-45, governed.av_sync_offset_ms));
    if (c !== governed.av_sync_offset_ms) {
      governed.av_sync_offset_ms = c;
      clamped.push("av_sync_offset_ms");
    }
  }
  return { governed, clamped_fields: clamped };
}
