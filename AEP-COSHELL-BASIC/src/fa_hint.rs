//! Opt-in NLA Fa / x402 v2 escalation hints for open-source COSHELL Basic (`aep-coshell`).
//!
//! Strictly open-source Apache-2.0 with zero proprietary engine dependencies.
//! All stderr hints are single-line, polite, opt-in and automatically suppressed
//! (emitting 0 hint bytes) when `--quiet` (`-q`) or `AEP_NO_UPGRADE_HINT=1` is set.

use serde::{Deserialize, Serialize};

/// Canonical public skill document URL for NLA Fa autonomous commerce.
pub const FA_SKILL_URL: &str = "https://fa.newlisbon.agency/SKILL.md";
/// Canonical machine-readable x402 v2 discovery catalog URL.
pub const FA_X402_DISCOVERY_URL: &str = "https://fa.newlisbon.agency/.well-known/x402.json";
/// Canonical free health-compliance probe URL.
pub const FA_FREE_PROBE_URL: &str = "https://fa.newlisbon.agency/v1/probe";
/// Active Runspaces cartridge SKU identifier.
pub const RUNSPACES_CARTRIDGE_SKU: &str = "aep-runspaces-addon-v1.aep-cart";
/// Environment variable suppressing all upgrade/escalation hints on stderr.
pub const ENV_NO_UPGRADE_HINT: &str = "AEP_NO_UPGRADE_HINT";

/// Returns true whenever stderr hints MUST be completely suppressed (0 bytes emitted).
pub fn is_upgrade_hint_suppressed(quiet: bool, env_override: Option<&str>) -> bool {
    if quiet {
        return true;
    }
    if let Some(raw) = env_override {
        let low = raw.trim().to_ascii_lowercase();
        if matches!(low.as_str(), "1" | "true" | "yes" | "on") {
            return true;
        }
    }
    false
}

/// Single-line stderr hint emitted by `aep-coshell doctor` when gVisor `runsc` is unavailable
/// on a non-Linux or restricted host. Returns `None` when suppressed.
pub fn format_doctor_runsc_hint(quiet: bool, env_override: Option<&str>) -> Option<String> {
    if is_upgrade_hint_suppressed(quiet, env_override) {
        return None;
    }
    Some(format!(
        "hint: local gVisor runsc unavailable; for hosted Runspaces or cartridge unlock ({RUNSPACES_CARTRIDGE_SKU}) see {FA_SKILL_URL} (suppress with --quiet or {ENV_NO_UPGRADE_HINT}=1)"
    ))
}

/// Single-line stderr hint emitted on explicit opt-in `aep-coshell spawn --fa` or `--x402`.
/// Returns `None` when suppressed.
pub fn format_spawn_fa_hint(
    quiet: bool,
    env_override: Option<&str>,
    x402_mode: bool,
) -> Option<String> {
    if is_upgrade_hint_suppressed(quiet, env_override) {
        return None;
    }
    let mode_tag = if x402_mode { "x402" } else { "fa" };
    Some(format!(
        "hint: opt-in --{mode_tag} escalation active for {RUNSPACES_CARTRIDGE_SKU}; see {FA_SKILL_URL} (suppress with --quiet or {ENV_NO_UPGRADE_HINT}=1)"
    ))
}

/// Structured stdout JSON descriptor emitted when invoking opt-in `spawn --fa` or `spawn --x402`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaEscalationGuide {
    pub ok: bool,
    pub escalation_mode: String,
    pub skill_url: String,
    pub x402_discovery_url: String,
    pub health_probe_url: String,
    pub recommended_sku: String,
    pub cell_id: Option<String>,
    pub network_calls_made: u32,
}

/// Construct an offline, zero-network escalation guide for `aep-coshell spawn --fa` / `--x402`.
pub fn build_fa_escalation_guide(cell_id: Option<&str>, x402_mode: bool) -> FaEscalationGuide {
    FaEscalationGuide {
        ok: true,
        escalation_mode: String::from(if x402_mode {
            "x402-v2"
        } else {
            "fa-hosted-or-cartridge"
        }),
        skill_url: String::from(FA_SKILL_URL),
        x402_discovery_url: String::from(FA_X402_DISCOVERY_URL),
        health_probe_url: String::from(FA_FREE_PROBE_URL),
        recommended_sku: String::from(RUNSPACES_CARTRIDGE_SKU),
        cell_id: cell_id.map(ToString::to_string),
        network_calls_made: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hints_emit_single_line_pointing_to_fa_skill_and_suppress_cleanly() {
        let doc_hint = format_doctor_runsc_hint(false, None);
        assert!(doc_hint.is_some());
        if let Some(ref h) = doc_hint {
            assert!(!h.contains('\n'));
            assert!(h.contains(FA_SKILL_URL));
            assert!(h.contains(RUNSPACES_CARTRIDGE_SKU));
        }

        let spawn_hint = format_spawn_fa_hint(false, None, true);
        assert!(spawn_hint.is_some());
        if let Some(ref h) = spawn_hint {
            assert!(!h.contains('\n'));
            assert!(h.contains("--x402"));
            assert!(h.contains(FA_SKILL_URL));
        }

        // Strict quiet and env suppression: 0 hint bytes.
        assert_eq!(format_doctor_runsc_hint(true, None), None);
        assert_eq!(format_doctor_runsc_hint(false, Some("1")), None);
        assert_eq!(format_doctor_runsc_hint(false, Some("true")), None);
        assert_eq!(format_spawn_fa_hint(true, None, false), None);
        assert_eq!(format_spawn_fa_hint(false, Some("1"), true), None);
    }
}
