//! Deterministic finding redaction so raw secrets and PII never leave the scanner.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RedactionPolicy {
    None,
    Secret,
    Pii,
}

fn short_digest(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..4])
}

fn safe_prefix(raw: &str, max_chars: usize) -> String {
    raw.chars().take(max_chars).collect()
}

fn safe_suffix(raw: &str, max_chars: usize) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= max_chars {
        return String::new();
    }
    chars[chars.len() - max_chars..].iter().collect()
}

/// Redact a matched substring according to its redaction policy.
pub fn redact_match(raw: &str, policy: RedactionPolicy, category: &str) -> String {
    match policy {
        RedactionPolicy::None => {
            if raw.chars().count() <= 160 {
                raw.to_string()
            } else {
                format!("{}...", safe_prefix(raw, 157))
            }
        }
        RedactionPolicy::Secret => {
            let tag = short_digest(raw);
            if raw.chars().count() <= 8 {
                format!("[REDACTED_SECRET:{tag}]")
            } else {
                format!("{}...[REDACTED:{tag}]", safe_prefix(raw, 4))
            }
        }
        RedactionPolicy::Pii => {
            let tag = short_digest(raw);
            if category == "pii:email" {
                if let Some((local, domain)) = raw.split_once('@') {
                    let first = safe_prefix(local, 1);
                    return format!("{first}***@{domain}[REDACTED_PII:{tag}]");
                }
            }
            if category == "pii:credit_card"
                || category == "pii:phone"
                || category == "pii:national_id"
            {
                let tail = safe_suffix(raw, 4);
                if !tail.is_empty() {
                    return format!("***{tail}[REDACTED_PII:{tag}]");
                }
            }
            format!("[REDACTED_PII:{tag}]")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_and_pii_without_exposing_raw_value() {
        let fake_key = ["sk", "-", "a1b2c3d4e5f6g7h8i9j0k1l2m3"].concat();
        let out = redact_match(&fake_key, RedactionPolicy::Secret, "secrets:api_key");
        assert!(!out.contains(&fake_key));
        assert!(out.starts_with("sk-a...[REDACTED:"));

        let email = "alice.smith@example.com";
        let eout = redact_match(email, RedactionPolicy::Pii, "pii:email");
        assert!(!eout.contains("alice.smith"));
        assert!(eout.starts_with("a***@example.com[REDACTED_PII:"));

        let ssn = "123-45-6789";
        let sout = redact_match(ssn, RedactionPolicy::Pii, "pii:national_id");
        assert!(!sout.contains("123-45"));
        assert!(sout.starts_with("***6789[REDACTED_PII:"));
    }
}
