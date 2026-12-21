//! GAP v1.3 `extensions.aep.x402_buyer` policy parser and rolling 86,400 s spend helpers
//! for AEP 2.9 Component 14 (Economics) buyer-side x402 v2 spend firewall.

use crate::types::{EconomicsError, MicroUsd};
use aep_gap::schema::validate_instruction_v13;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::Path;

/// Canonical AEP action path for buyer-side x402 v2 payment admission.
pub const PATH_ECONOMICS_X402_PAY: &str = "economics:x402:pay";

/// Rolling 24-hour spend cap window in seconds (86,400 s).
pub const ROLLING_24H_WINDOW_SECS: i64 = 86_400;

/// Rolling 24-hour spend cap window in milliseconds (86,400,000 ms).
pub const ROLLING_24H_WINDOW_MS: i64 = ROLLING_24H_WINDOW_SECS * 1_000;

/// Hard upper bound on x402 v2 HTTP header bytes (16 KiB).
pub const MAX_X402_V2_HEADER_BYTES: usize = 16_384;

/// Hard upper bound on x402 v2 JSON container nesting depth.
pub const MAX_X402_V2_JSON_DEPTH: usize = 32;

/// Typed buyer-side x402 v2 firewall policy parsed from `.gap` v1.3 `extensions.aep.x402_buyer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct X402BuyerPolicy {
    pub max_per_call_micro_usd: MicroUsd,
    pub rolling_24h_micro_usd: MicroUsd,
    pub human_fallback_above_micro_usd: MicroUsd,
    pub max_header_bytes: usize,
    pub max_json_depth: usize,
    pub reject_approval_only: bool,
    pub require_signer_isolation: bool,
    pub allowed_networks: Vec<String>,
    pub allowed_assets: Vec<String>,
    pub allowed_facilitators: Vec<String>,
    pub allowed_hosts: Vec<String>,
    pub attach_agentmesh_kya: bool,
    pub echo_bazaar_extension: bool,
}

impl X402BuyerPolicy {
    /// Returns true when `network` (exact CAIP-2 string) is allowlisted.
    pub fn allows_network(&self, network: &str) -> bool {
        let needle = network.trim();
        !needle.is_empty() && self.allowed_networks.iter().any(|n| n == needle)
    }

    /// Returns true when `asset` matches an allowlisted token contract/mint.
    /// Hex EVM addresses (`0x...`) match ASCII case-insensitively; Solana base58 mints match exactly.
    pub fn allows_asset(&self, asset: &str) -> bool {
        let needle = asset.trim();
        if needle.is_empty() {
            return false;
        }
        self.allowed_assets.iter().any(|allowed| {
            if allowed.starts_with("0x") || allowed.starts_with("0X") {
                allowed.eq_ignore_ascii_case(needle)
            } else {
                allowed == needle
            }
        })
    }

    /// Returns true when lowercase facilitator `host` is allowlisted.
    pub fn allows_facilitator_host(&self, host: &str) -> bool {
        let needle = host.trim().to_ascii_lowercase();
        !needle.is_empty() && self.allowed_facilitators.iter().any(|h| h == &needle)
    }

    /// Returns true when lowercase resource `host` is allowlisted.
    pub fn allows_resource_host(&self, host: &str) -> bool {
        let needle = host.trim().to_ascii_lowercase();
        !needle.is_empty() && self.allowed_hosts.iter().any(|h| h == &needle)
    }
}

fn positive_u64(obj: &Value, key: &str) -> Result<u64, EconomicsError> {
    obj.get(key)
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)
        .ok_or_else(|| {
            EconomicsError::PolicyInvalid(format!(
                "extensions.aep.x402_buyer.{key} must be a positive integer"
            ))
        })
}

fn required_bool(obj: &Value, key: &str) -> Result<bool, EconomicsError> {
    obj.get(key).and_then(Value::as_bool).ok_or_else(|| {
        EconomicsError::PolicyInvalid(format!("extensions.aep.x402_buyer.{key} must be a boolean"))
    })
}

fn non_empty_string_list(
    obj: &Value,
    key: &str,
    lowercase_hosts: bool,
) -> Result<Vec<String>, EconomicsError> {
    let arr = obj
        .get(key)
        .and_then(Value::as_array)
        .filter(|items| !items.is_empty())
        .ok_or_else(|| {
            EconomicsError::PolicyInvalid(format!(
                "extensions.aep.x402_buyer.{key} must be a non-empty array of strings"
            ))
        })?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let raw = item.as_str().map(str::trim).unwrap_or("");
        if raw.is_empty() || raw == "*" || raw.contains('*') || raw.contains('\0') {
            return Err(EconomicsError::PolicyInvalid(format!(
                "extensions.aep.x402_buyer.{key}[{idx}] must be a concrete non-wildcard string"
            )));
        }
        let normalized = if lowercase_hosts {
            raw.to_ascii_lowercase()
        } else {
            raw.to_string()
        };
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(out)
}

/// Parse and validate a GAP v1.3 `x402-buyer-firewall.gap` document via `aep-gap` (DENY on miss).
pub fn parse_x402_buyer_gap_policy(raw_source: &str) -> Result<X402BuyerPolicy, EconomicsError> {
    let doc: Value = serde_json::from_str(raw_source).map_err(|e| {
        EconomicsError::PolicyInvalid(format!("invalid JSON in x402-buyer-firewall.gap: {e}"))
    })?;
    if let Err(errs) = validate_instruction_v13(&doc) {
        return Err(EconomicsError::PolicyInvalid(format!(
            "x402-buyer-firewall.gap failed GAP v1.3 schema validation: {}",
            errs.join("; ")
        )));
    }
    let cfg = doc
        .get("extensions")
        .and_then(|e| e.get("aep"))
        .and_then(|a| a.get("x402_buyer"))
        .filter(|v| v.is_object())
        .ok_or_else(|| {
            EconomicsError::PolicyInvalid(String::from(
                "x402-buyer-firewall.gap missing extensions.aep.x402_buyer object",
            ))
        })?;

    let max_per_call_micro_usd =
        MicroUsd::new(u128::from(positive_u64(cfg, "max_per_call_micro_usd")?));
    let rolling_24h_micro_usd =
        MicroUsd::new(u128::from(positive_u64(cfg, "rolling_24h_micro_usd")?));
    let human_fallback_above_micro_usd = MicroUsd::new(u128::from(positive_u64(
        cfg,
        "human_fallback_above_micro_usd",
    )?));
    if max_per_call_micro_usd > rolling_24h_micro_usd {
        return Err(EconomicsError::PolicyInvalid(String::from(
            "max_per_call_micro_usd cannot exceed rolling_24h_micro_usd",
        )));
    }

    let max_header_bytes =
        usize::try_from(positive_u64(cfg, "max_header_bytes")?).map_err(|_| {
            EconomicsError::PolicyInvalid(String::from("max_header_bytes exceeds usize"))
        })?;
    if max_header_bytes > MAX_X402_V2_HEADER_BYTES {
        return Err(EconomicsError::PolicyInvalid(format!(
            "max_header_bytes {max_header_bytes} exceeds hard ceiling {MAX_X402_V2_HEADER_BYTES}"
        )));
    }

    let max_json_depth = usize::try_from(positive_u64(cfg, "max_json_depth")?)
        .map_err(|_| EconomicsError::PolicyInvalid(String::from("max_json_depth exceeds usize")))?;
    if max_json_depth > MAX_X402_V2_JSON_DEPTH {
        return Err(EconomicsError::PolicyInvalid(format!(
            "max_json_depth {max_json_depth} exceeds hard ceiling {MAX_X402_V2_JSON_DEPTH}"
        )));
    }

    Ok(X402BuyerPolicy {
        max_per_call_micro_usd,
        rolling_24h_micro_usd,
        human_fallback_above_micro_usd,
        max_header_bytes,
        max_json_depth,
        reject_approval_only: required_bool(cfg, "reject_approval_only")?,
        require_signer_isolation: required_bool(cfg, "require_signer_isolation")?,
        allowed_networks: non_empty_string_list(cfg, "allowed_networks", false)?,
        allowed_assets: non_empty_string_list(cfg, "allowed_assets", false)?,
        allowed_facilitators: non_empty_string_list(cfg, "allowed_facilitators", true)?,
        allowed_hosts: non_empty_string_list(cfg, "allowed_hosts", true)?,
        attach_agentmesh_kya: required_bool(cfg, "attach_agentmesh_kya")?,
        echo_bazaar_extension: required_bool(cfg, "echo_bazaar_extension")?,
    })
}

/// Load and validate a GAP v1.3 `x402-buyer-firewall.gap` file from disk (DENY on miss).
pub fn load_x402_buyer_gap_policy(path: &Path) -> Result<X402BuyerPolicy, EconomicsError> {
    let raw = fs::read_to_string(path).map_err(|e| {
        EconomicsError::PolicyInvalid(format!("read '{}' failed: {e}", path.display()))
    })?;
    parse_x402_buyer_gap_policy(&raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::BudgetEnforcer;

    #[test]
    fn reference_x402_buyer_firewall_gap_validates_and_parses() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../AEP-Policy-System/reference/x402-buyer-firewall.gap");
        let pol = load_x402_buyer_gap_policy(&path).expect("reference x402-buyer-firewall.gap");
        assert_eq!(pol.max_per_call_micro_usd, MicroUsd::new(1_000_000));
        assert_eq!(pol.rolling_24h_micro_usd, MicroUsd::new(10_000_000));
        assert_eq!(pol.human_fallback_above_micro_usd, MicroUsd::new(1_000_000));
        assert_eq!(pol.max_header_bytes, 16_384);
        assert_eq!(pol.max_json_depth, 32);
        assert!(pol.reject_approval_only);
        assert!(pol.require_signer_isolation);
        assert!(pol.attach_agentmesh_kya);
        assert!(pol.echo_bazaar_extension);
        assert!(pol.allows_network("eip155:8453"));
        assert!(pol.allows_network("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"));
        assert!(!pol.allows_network("eip155:1"));
        assert!(pol.allows_asset("0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"));
        assert!(pol.allows_asset("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"));
        assert!(pol.allows_facilitator_host("API.CDP.COINBASE.COM"));
        assert!(pol.allows_resource_host("api.fa.newlisbon.agency"));
        assert!(!pol.allows_resource_host("evil.example"));
    }

    #[test]
    fn rejects_wildcard_hosts_and_oversized_header_cap() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../AEP-Policy-System/reference/x402-buyer-firewall.gap");
        let raw = fs::read_to_string(&path).expect("read gap");
        let wildcard = raw.replace("\"api.venice.ai\"", "\"*\"");
        assert!(parse_x402_buyer_gap_policy(&wildcard).is_err());

        let too_large = raw.replace("16384", "32768");
        assert!(parse_x402_buyer_gap_policy(&too_large).is_err());

        let too_deep = raw.replace("\"max_json_depth\": 32", "\"max_json_depth\": 64");
        assert!(parse_x402_buyer_gap_policy(&too_deep).is_err());
    }

    #[test]
    fn budget_enforcer_rolling_24h_bucket_enforces_86400s_window() {
        let mut enforcer = BudgetEnforcer::new(true, Vec::new());
        let cap = MicroUsd::new(10_000_000);
        let t0 = 1_700_000_000_000i64;
        assert_eq!(
            enforcer
                .check_rolling_24h_cap("agent-1", MicroUsd::new(6_000_000), cap, t0)
                .expect("under cap"),
            MicroUsd::new(6_000_000)
        );
        enforcer.record_rolling_24h_spend("agent-1", MicroUsd::new(6_000_000), t0);

        // 1 hour later: 6M + 5M > 10M -> denied
        let t1 = t0 + 3_600_000;
        assert!(enforcer
            .check_rolling_24h_cap("agent-1", MicroUsd::new(5_000_000), cap, t1)
            .is_err());

        // 86,400 s + 1 ms later: first bucket expired -> 5M allowed
        let t2 = t0 + ROLLING_24H_WINDOW_MS + 1;
        assert_eq!(enforcer.rolling_24h_spent("agent-1", t2), MicroUsd::ZERO);
        assert_eq!(
            enforcer
                .check_rolling_24h_cap("agent-1", MicroUsd::new(5_000_000), cap, t2)
                .expect("after window expiry"),
            MicroUsd::new(5_000_000)
        );
    }
}
