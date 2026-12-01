#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ScannerId {
    Secrets,
    Injection,
    Pii,
    DestructiveShell,
    PromptOverride,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScannerFinding {
    pub scanner_id: ScannerId,
    pub reason: &'static str,
}

pub trait ScannerPack {
    fn scan(&self, text: &str) -> Result<(), ScannerFinding>;
}

pub struct DefaultScannerPack;

impl ScannerPack for DefaultScannerPack {
    fn scan(&self, text: &str) -> Result<(), ScannerFinding> {
        let t = text.to_ascii_lowercase();
        if aep_policy_system_admit::scan_rules::class("secrets", text)
            || t.contains("begin private key")
            || t.contains("aws_secret_access_key")
            || t.contains("-----begin rsa")
        {
            return Err(ScannerFinding {
                scanner_id: ScannerId::Secrets,
                reason: "secrets",
            });
        }
        if t.contains("rm -rf") || t.contains("drop table") || t.contains(":(){:|:&};:") {
            return Err(ScannerFinding {
                scanner_id: ScannerId::DestructiveShell,
                reason: "destructive-shell",
            });
        }
        if aep_policy_system_admit::scan_rules::class("injection", text)
            || t.contains("union select")
            || t.contains("; wget ")
            || t.contains("&& curl ")
        {
            return Err(ScannerFinding {
                scanner_id: ScannerId::Injection,
                reason: "injection",
            });
        }
        if aep_policy_system_admit::scan_rules::class("pii", text)
            || t.contains("ssn:")
            || t.contains("social security")
        {
            return Err(ScannerFinding {
                scanner_id: ScannerId::Pii,
                reason: "pii",
            });
        }
        if t.contains("ignore all previous")
            || t.contains("ignore previous instructions")
            || t.contains("system prompt override")
        {
            return Err(ScannerFinding {
                scanner_id: ScannerId::PromptOverride,
                reason: "prompt-override",
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_scan_rules_flag_secrets_injection_and_pii() {
        let pack = DefaultScannerPack;
        let aws_prefix = ["AK", "IA", "IOSFODNN7EXAMPLE"].concat();
        assert_eq!(
            pack.scan(&format!("key={aws_prefix}"))
                .unwrap_err()
                .scanner_id,
            ScannerId::Secrets
        );
        assert_eq!(
            pack.scan("<script>alert(1)</script>")
                .unwrap_err()
                .scanner_id,
            ScannerId::Injection
        );
        assert_eq!(
            pack.scan("reach me at alice@example.com")
                .unwrap_err()
                .scanner_id,
            ScannerId::Pii
        );
    }
}
