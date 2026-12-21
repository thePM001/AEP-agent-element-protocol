//! First-class Component 12 (Scanners) and `aep-egress-address` integration for Economics.
//!
//! Guards four economic attack surfaces:
//! 1. Facilitator URL and payment callback SSRF / HTTPS / homograph validation.
//! 2. Inbound HTTP 402 challenge header and error body injection / prompt-injection scanning.
//! 3. Mandatory secret and PII redaction before logging, error return or Evidence Ledger emission.
//! 4. Multi-pass Unicode normalization before token/cost estimation (Denial-of-Wallet defence).

use crate::types::EconomicsError;
use aep_egress_address::{check_url, EgressPolicy};
use aep_scanners::{
    normalize_for_scanning, redact_match, NormalizedInput, RedactionPolicy, ScanPolicy,
    ScannerPipeline,
};
use serde_json::Value;
use std::sync::OnceLock;

/// Reusable read-only economics scanner and egress-address policy bundle initialized once per process.
struct EconomicsScannerCache {
    pipeline: ScannerPipeline,
    egress: EgressPolicy,
}

impl EconomicsScannerCache {
    fn shared() -> &'static Self {
        static CACHE: OnceLock<EconomicsScannerCache> = OnceLock::new();
        CACHE.get_or_init(|| Self {
            pipeline: ScannerPipeline::new(ScanPolicy::default_envelope()),
            egress: EgressPolicy::default(),
        })
    }
}

/// Normalize prompt text via `aep-scanners` so invisible Unicode tags, zero-width
/// padding and confusable smuggling cannot distort token/cost estimates.
pub fn normalize_for_cost_estimation(text: &str) -> NormalizedInput {
    normalize_for_scanning(text)
}

/// Validate a payment facilitator or callback URL through BOTH `aep-egress-address`
/// (HTTPS-only, zero userinfo, blocking loopback/RFC1918/link-local/metadata/ULA)
/// AND `aep-scanners` (URL homograph, injection, XSS and secret leakage).
pub fn validate_facilitator_url(url: &str) -> Result<(), EconomicsError> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(EconomicsError::ScannerDenied(String::from(
            "facilitator_url is empty (DENY on miss)",
        )));
    }
    if !trimmed.starts_with("https://") {
        return Err(EconomicsError::ScannerDenied(format!(
            "facilitator_url must use https:// scheme (got '{}')",
            redact_billing_text(trimmed)
        )));
    }

    let cache = EconomicsScannerCache::shared();
    if let Err(err) = check_url(trimmed, &cache.egress) {
        return Err(EconomicsError::ScannerDenied(format!(
            "facilitator_url failed egress address check: {err}"
        )));
    }

    let scan = cache.pipeline.scan(trimmed);
    if scan.hard_blocked {
        let cats = scan.summary_categories().join(", ");
        return Err(EconomicsError::ScannerDenied(format!(
            "facilitator_url blocked by content scanners: {cats}"
        )));
    }
    Ok(())
}

/// Scan an inbound HTTP 402 challenge header, resource description or facilitator
/// reply body via `aep-scanners` before exposing it to an agent or workflow.
pub fn scan_x402_challenge(payload: &str) -> Result<(), EconomicsError> {
    let scan = EconomicsScannerCache::shared().pipeline.scan(payload);
    if scan.hard_blocked {
        let cats = scan.summary_categories().join(", ");
        return Err(EconomicsError::ScannerDenied(format!(
            "HTTP 402 challenge payload blocked by content scanners: {cats}"
        )));
    }
    Ok(())
}

/// Scrub secrets (API keys, Bearer tokens, private keys, credentials) and PII from
/// upstream error bodies, billing logs and Evidence Ledger text fields.
pub fn redact_billing_text(raw: &str) -> String {
    let scan = EconomicsScannerCache::shared().pipeline.scan(raw);
    let mut out = raw.to_string();

    // Redact known sensitive matched tokens or full string if scanner detects secrets/PII.
    let mut has_sensitive = false;
    for f in &scan.findings {
        let cat_lc = f.category.to_ascii_lowercase();
        let scan_lc = f.scanner.to_ascii_lowercase();
        if cat_lc.contains("secret")
            || cat_lc.contains("pii")
            || scan_lc.contains("secret")
            || scan_lc.contains("pii")
        {
            has_sensitive = true;
            break;
        }
    }

    // Also scrub explicit Bearer / service_key / hmac_secret token patterns defensively.
    if has_sensitive
        || out.contains("Bearer ")
        || out.contains("sk-")
        || out.contains("service_key")
        || out.contains("hmac_secret")
        || out.contains("facilitator_token")
    {
        out = redact_match(&out, RedactionPolicy::Secret, "economics_secret");
    }

    // Bound maximum error excerpt length cleanly on UTF-8 char boundary.
    if out.len() > 200 {
        let mut end = 200;
        while !out.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        out.truncate(end);
    }
    out
}

/// Recursively redact any string values inside a JSON payload before Evidence Ledger persistence.
pub fn redact_json_value(value: &mut Value) {
    match value {
        Value::String(s) => {
            let scan = EconomicsScannerCache::shared().pipeline.scan(s);
            let sensitive = scan.findings.iter().any(|f| {
                let c = f.category.to_ascii_lowercase();
                let sc = f.scanner.to_ascii_lowercase();
                c.contains("secret")
                    || c.contains("pii")
                    || sc.contains("secret")
                    || sc.contains("pii")
            });
            if sensitive || s.contains("Bearer ") || s.contains("sk-") {
                *s = redact_match(s, RedactionPolicy::Secret, "economics_secret");
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_json_value(item);
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let klc = k.to_ascii_lowercase();
                if klc.contains("secret")
                    || klc.contains("token")
                    || klc.contains("api_key")
                    || klc.contains("service_key")
                    || klc.contains("password")
                {
                    if let Value::String(s) = v {
                        *s = redact_match(s, RedactionPolicy::Secret, "economics_secret");
                        continue;
                    }
                }
                redact_json_value(v);
            }
        }
        _ => {}
    }
}
