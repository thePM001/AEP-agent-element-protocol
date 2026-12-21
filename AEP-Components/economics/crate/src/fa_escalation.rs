//! Opt-in NLA Fa escalation hints for AEP 2.9 `aep-economics` entitlement denials.
//!
//! Strictly open-source Apache-2.0 with zero proprietary engine dependencies.
//! Surfaces `https://fa.newlisbon.agency/SKILL.md` and the exact SKU identifier on
//! `aep.runspace.entitlement_required` and `aep.pam.entitlement_required` denials
//! while honoring `--quiet` and `AEP_NO_UPGRADE_HINT=1` (0 hint bytes on stderr).

use crate::types::EconomicsError;
use serde::{Deserialize, Serialize};

/// Canonical public skill guide URL for NLA Fa autonomous commerce.
pub const FA_SKILL_URL: &str = "https://fa.newlisbon.agency/SKILL.md";
/// Canonical machine-readable x402 v2 discovery endpoint URL.
pub const FA_X402_DISCOVERY_URL: &str = "https://fa.newlisbon.agency/.well-known/x402.json";
/// Canonical entitlement denial code for AEP 2.9 Runspaces add-on.
pub const ERROR_RUNSPACE_ENTITLEMENT_REQUIRED: &str = "aep.runspace.entitlement_required";
/// Canonical entitlement denial code for AEP 2.9 PAM add-on.
pub const ERROR_PAM_ENTITLEMENT_REQUIRED: &str = "aep.pam.entitlement_required";
/// Exact SKU identifier for AEP 2.9 Runspaces cartridge.
pub const SKU_RUNSPACES_CARTRIDGE: &str = "aep-runspaces-addon-v1.aep-cart";
/// Exact SKU identifier for AEP 2.9 PAM cartridge.
pub const SKU_PAM_CARTRIDGE: &str = "aep-pam-addon-v1.aep-cart";
/// Environment variable suppressing upgrade/escalation stderr hints.
pub const ENV_NO_UPGRADE_HINT: &str = "AEP_NO_UPGRADE_HINT";

/// Structured entitlement denial carrying exact SKU ID, Fa skill pointer and optional
/// human cap-fallback URL so an agent can self-purchase or escalate cleanly to its operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementDenial {
    pub code: String,
    pub sku_id: String,
    pub detail: String,
    pub fa_skill_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_fallback_url: Option<String>,
}

impl EntitlementDenial {
    pub fn runspace(detail: impl Into<String>, human_fallback_url: Option<String>) -> Self {
        Self {
            code: String::from(ERROR_RUNSPACE_ENTITLEMENT_REQUIRED),
            sku_id: String::from(SKU_RUNSPACES_CARTRIDGE),
            detail: detail.into(),
            fa_skill_url: String::from(FA_SKILL_URL),
            human_fallback_url,
        }
    }

    pub fn pam(detail: impl Into<String>, human_fallback_url: Option<String>) -> Self {
        Self {
            code: String::from(ERROR_PAM_ENTITLEMENT_REQUIRED),
            sku_id: String::from(SKU_PAM_CARTRIDGE),
            detail: detail.into(),
            fa_skill_url: String::from(FA_SKILL_URL),
            human_fallback_url,
        }
    }

    pub fn into_error(self) -> EconomicsError {
        EconomicsError::EntitlementRequired {
            code: self.code,
            sku_id: self.sku_id,
            detail: self.detail,
            fa_skill_url: self.fa_skill_url,
            human_fallback_url: self.human_fallback_url,
        }
    }
}

/// Returns true whenever stderr escalation hints MUST be suppressed (0 hint bytes emitted).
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

/// Format a single-line stderr hint for an [`EntitlementDenial`], strictly returning `None`
/// when `quiet` is true or `AEP_NO_UPGRADE_HINT=1`.
pub fn format_entitlement_stderr_hint(
    denial: &EntitlementDenial,
    quiet: bool,
    env_override: Option<&str>,
) -> Option<String> {
    if is_upgrade_hint_suppressed(quiet, env_override) {
        return None;
    }
    let fallback = denial
        .human_fallback_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!(" human_fallback_url={u}"))
        .unwrap_or_default();
    Some(format!(
        "hint: {} requires SKU {}; see {}{fallback} (suppress with --quiet or {ENV_NO_UPGRADE_HINT}=1)",
        denial.code, denial.sku_id, denial.fa_skill_url
    ))
}

/// Format a single-line stderr hint when opt-in `--fa` or `--x402` CLI flag is set.
pub fn format_cli_fa_escalation_hint(
    quiet: bool,
    env_override: Option<&str>,
    x402_flag: bool,
) -> Option<String> {
    if is_upgrade_hint_suppressed(quiet, env_override) {
        return None;
    }
    let flag = if x402_flag { "--x402" } else { "--fa" };
    Some(format!(
        "hint: opt-in {flag} escalation enabled; active catalog at {FA_X402_DISCOVERY_URL} and guide at {FA_SKILL_URL} (suppress with --quiet or {ENV_NO_UPGRADE_HINT}=1)"
    ))
}

/// Inspect an error message for known AEP 2.9 entitlement codes and emit a single-line
/// suppressible stderr hint pointing to `https://fa.newlisbon.agency/SKILL.md` and the exact SKU ID.
pub fn hint_for_error_text(
    err_text: &str,
    quiet: bool,
    env_override: Option<&str>,
    human_fallback_url: Option<&str>,
) -> Option<String> {
    if err_text.contains(ERROR_RUNSPACE_ENTITLEMENT_REQUIRED) {
        let denial =
            EntitlementDenial::runspace(err_text, human_fallback_url.map(ToString::to_string));
        return format_entitlement_stderr_hint(&denial, quiet, env_override);
    }
    if err_text.contains(ERROR_PAM_ENTITLEMENT_REQUIRED) {
        let denial = EntitlementDenial::pam(err_text, human_fallback_url.map(ToString::to_string));
        return format_entitlement_stderr_hint(&denial, quiet, env_override);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entitlement_denial_hints_cover_runspace_and_pam_and_honor_suppression() {
        let rs = EntitlementDenial::runspace(
            "no active runspace lease",
            Some(String::from("https://fa.newlisbon.agency/pay/q_rs01")),
        );
        let rs_line = format_entitlement_stderr_hint(&rs, false, None);
        assert!(rs_line.is_some());
        if let Some(ref line) = rs_line {
            assert!(!line.contains('\n'));
            assert!(line.contains(ERROR_RUNSPACE_ENTITLEMENT_REQUIRED));
            assert!(line.contains(SKU_RUNSPACES_CARTRIDGE));
            assert!(line.contains(FA_SKILL_URL));
            assert!(line.contains("https://fa.newlisbon.agency/pay/q_rs01"));
        }

        let pam = EntitlementDenial::pam("no active pam lease", None);
        let pam_line = format_entitlement_stderr_hint(&pam, false, None);
        assert!(pam_line.is_some());
        if let Some(ref line) = pam_line {
            assert!(!line.contains('\n'));
            assert!(line.contains(ERROR_PAM_ENTITLEMENT_REQUIRED));
            assert!(line.contains(SKU_PAM_CARTRIDGE));
            assert!(line.contains(FA_SKILL_URL));
        }

        // Strict suppression under --quiet and AEP_NO_UPGRADE_HINT=1 (0 hint bytes).
        assert_eq!(format_entitlement_stderr_hint(&rs, true, None), None);
        assert_eq!(format_entitlement_stderr_hint(&rs, false, Some("1")), None);
        assert_eq!(format_entitlement_stderr_hint(&pam, true, None), None);
        assert_eq!(format_entitlement_stderr_hint(&pam, false, Some("1")), None);
        assert_eq!(format_cli_fa_escalation_hint(true, None, true), None);
        assert_eq!(format_cli_fa_escalation_hint(false, Some("1"), false), None);

        let err = rs.into_error();
        let rendered = err.to_string();
        assert!(rendered.contains(ERROR_RUNSPACE_ENTITLEMENT_REQUIRED));
        assert!(rendered.contains(SKU_RUNSPACES_CARTRIDGE));
        assert!(rendered.contains(FA_SKILL_URL));
    }
}
