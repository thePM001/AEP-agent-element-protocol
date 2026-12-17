//! AEP 2.9 zero-relay AgentMesh mobile QR pairing (`ux-mobile-companion-pair.gap`).
//!
//! Issues single-use 120 s local QR challenges over direct Potomitan or Tailscale
//! mesh endpoints (zero cloud relay), mints scoped local X.509 mTLS credentials via
//! `aep-agentmesh` local issuance restricted to `Allow`, `Deny`, `Keep`, `Reject`
//! and `Pause` actions and supports instant device revocation (`DENY on miss`).

use aep_agentmesh::{issue_workload_identity, Validity};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use thiserror::Error;
use url::{Host, Url};

/// Backing GAP v1.3 instruction address for zero-relay mobile companion pairing.
pub const MOBILE_PAIR_POLICY_ADDRESS: &str = "dev.aep.ux/mobile-companion-pair.v1";
/// Maximum QR pairing challenge lifetime in seconds (120 s).
pub const MAX_CHALLENGE_TTL_SECS: u64 = 120;
/// Maximum tracked QR pairing challenges retained in memory.
pub const MAX_ACTIVE_CHALLENGES: usize = 1024;
/// Default issued mobile mTLS credential lifetime in seconds (24 hours).
pub const DEFAULT_MOBILE_CERT_TTL_SECS: u64 = 86_400;

fn ct_eq_str(a: &str, b: &str) -> bool {
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MobilePairError {
    #[error("DENY: empty field '{0}'")]
    EmptyField(&'static str),
    #[error("DENY: challenge TTL {requested} s exceeds hard ceiling {max} s")]
    InvalidTtl { requested: u64, max: u64 },
    #[error("DENY: cloud relay or non-mesh endpoint refused: '{0}'")]
    CloudRelayRefused(String),
    #[error("DENY: mobile pairing requires at least one scoped approval action")]
    EmptyActions,
    #[error("DENY: unknown pairing challenge '{0}'")]
    UnknownChallenge(String),
    #[error("DENY: pairing challenge '{challenge_id}' expired at {expires_at_unix}")]
    ChallengeExpired {
        challenge_id: String,
        expires_at_unix: u64,
    },
    #[error("DENY: pairing challenge '{0}' already consumed (single-use)")]
    ChallengeAlreadyUsed(String),
    #[error("DENY: pairing challenge nonce mismatch")]
    InvalidNonce,
    #[error("DENY: mTLS local issuance failed: {0}")]
    IssuanceFailed(String),
    #[error("DENY: unknown mobile device '{0}'")]
    UnknownDevice(String),
    #[error("DENY: mobile device '{0}' is revoked")]
    DeviceRevoked(String),
    #[error("DENY: mobile certificate fingerprint mismatch for device '{0}'")]
    CertificateMismatch(String),
    #[error("DENY: mobile certificate expired at {not_after_unix}")]
    CertificateExpired { not_after_unix: u64 },
    #[error("DENY: mobile action '{action:?}' is outside device '{device_id}' scope")]
    ActionOutOfScope {
        device_id: String,
        action: MobileAction,
    },
    #[error("DENY: transport mismatch (expected {expected:?}, got {actual:?})")]
    TransportMismatch {
        expected: MobileTransport,
        actual: MobileTransport,
    },
}

/// Permitted zero-relay direct mesh transports for mobile companion pairing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MobileTransport {
    Potomitan,
    Tailscale,
}

/// Scoped operator approval actions permitted for a paired mobile companion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MobileAction {
    Allow,
    Deny,
    Keep,
    Reject,
    Pause,
}

/// Single-use 120 s QR pairing challenge issued by Base Node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QrPairingChallenge {
    pub challenge_id: String,
    pub device_label: String,
    pub nonce_hex: String,
    pub transport: MobileTransport,
    pub direct_endpoint: String,
    pub allowed_actions: Vec<MobileAction>,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub consumed: bool,
    pub qr_uri: String,
}

/// Paired mobile companion credential issued via AgentMesh local X.509 issuance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedMobileDevice {
    pub device_id: String,
    pub device_label: String,
    pub issuance_kind: String,
    pub transport: MobileTransport,
    pub direct_endpoint: String,
    pub allowed_actions: Vec<MobileAction>,
    pub cert_fingerprint: String,
    pub cert_pem: String,
    pub issued_at_unix: u64,
    pub not_after_unix: u64,
    pub revoked: bool,
    pub revoked_at_unix: Option<u64>,
}

/// Validate that a pairing endpoint uses direct Potomitan or Tailscale mesh addressing
/// with zero public cloud relay hostnames.
pub fn validate_direct_mesh_endpoint(
    transport: MobileTransport,
    endpoint: &str,
) -> Result<(), MobilePairError> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return Err(MobilePairError::EmptyField("direct_endpoint"));
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'&' || b == b'?' || b == b'#')
    {
        return Err(MobilePairError::CloudRelayRefused(trimmed.to_string()));
    }
    let parsed =
        Url::parse(trimmed).map_err(|_| MobilePairError::CloudRelayRefused(trimmed.to_string()))?;
    if !matches!(parsed.scheme(), "https" | "mtls" | "potomitan") {
        return Err(MobilePairError::CloudRelayRefused(trimmed.to_string()));
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(MobilePairError::CloudRelayRefused(trimmed.to_string()));
    }
    let host_owned = match parsed.host() {
        Some(Host::Domain(d)) => d.to_ascii_lowercase(),
        Some(Host::Ipv4(v4)) => v4.to_string(),
        Some(Host::Ipv6(v6)) => v6.to_string(),
        None => return Err(MobilePairError::CloudRelayRefused(trimmed.to_string())),
    };
    let host = host_owned.as_str();
    if host.contains("relay.")
        || host.contains("cloud.")
        || host.contains("ngrok")
        || host.contains("cloudflare")
    {
        return Err(MobilePairError::CloudRelayRefused(trimmed.to_string()));
    }
    match transport {
        MobileTransport::Tailscale => {
            if let Some(prefix) = host.strip_suffix(".ts.net") {
                if !prefix.is_empty()
                    && !prefix.starts_with('.')
                    && !prefix.ends_with('.')
                    && prefix
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
                {
                    return Ok(());
                }
            }
            if let Ok(IpAddr::V4(v4)) = host.parse::<IpAddr>() {
                let octets = v4.octets();
                // Tailscale CGNAT range 100.64.0.0/10 or loopback 127.0.0.0/8 for offline tests.
                if (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64) || octets[0] == 127 {
                    return Ok(());
                }
            }
            if let Ok(IpAddr::V6(v6)) = host.parse::<IpAddr>() {
                // Tailscale ULA fd7a:115c:a1e0::/48 or loopback ::1.
                let segs = v6.segments();
                if v6.is_loopback() || (segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0)
                {
                    return Ok(());
                }
            }
            Err(MobilePairError::CloudRelayRefused(trimmed.to_string()))
        }
        MobileTransport::Potomitan => {
            if host == "localhost" {
                return Ok(());
            }
            if let Some(prefix) = host.strip_suffix(".potomitan.local") {
                if !prefix.is_empty()
                    && !prefix.starts_with('.')
                    && !prefix.ends_with('.')
                    && prefix
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
                {
                    return Ok(());
                }
            }
            if let Ok(ip) = host.parse::<IpAddr>() {
                match ip {
                    IpAddr::V6(v6) => {
                        // Potomitan / Yggdrasil 0200::/7 or ULA fc00::/7 or loopback ::1.
                        let top = v6.segments()[0];
                        if v6.is_loopback() || (top & 0xfe00) == 0x0200 || (top & 0xfe00) == 0xfc00
                        {
                            return Ok(());
                        }
                    }
                    IpAddr::V4(v4) => {
                        if v4.is_loopback() || v4.is_private() {
                            return Ok(());
                        }
                    }
                }
            }
            Err(MobilePairError::CloudRelayRefused(trimmed.to_string()))
        }
    }
}

/// Manager issuing 120 s single-use QR pairing challenges, minting scoped local
/// AgentMesh mTLS credentials and enforcing instant revocation.
#[derive(Debug, Default)]
pub struct MobilePairingManager {
    challenges: BTreeMap<String, QrPairingChallenge>,
    devices: BTreeMap<String, PairedMobileDevice>,
    counter: u64,
}

impl MobilePairingManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn list_devices(&self) -> Vec<PairedMobileDevice> {
        self.devices.values().cloned().collect()
    }

    pub fn get_device(&self, device_id: &str) -> Option<&PairedMobileDevice> {
        self.devices.get(device_id)
    }

    /// Mint a single-use QR pairing challenge expiring in `<= 120 s` over a verified
    /// zero-relay Potomitan or Tailscale mesh endpoint.
    pub fn issue_qr_challenge(
        &mut self,
        device_label: impl Into<String>,
        transport: MobileTransport,
        direct_endpoint: impl Into<String>,
        allowed_actions: Vec<MobileAction>,
        ttl_secs: u64,
        now_unix: u64,
    ) -> Result<QrPairingChallenge, MobilePairError> {
        let device_label = device_label.into();
        let direct_endpoint = direct_endpoint.into();
        if device_label.trim().is_empty() {
            return Err(MobilePairError::EmptyField("device_label"));
        }
        if ttl_secs == 0 || ttl_secs > MAX_CHALLENGE_TTL_SECS {
            return Err(MobilePairError::InvalidTtl {
                requested: ttl_secs,
                max: MAX_CHALLENGE_TTL_SECS,
            });
        }
        if allowed_actions.is_empty() {
            return Err(MobilePairError::EmptyActions);
        }
        validate_direct_mesh_endpoint(transport, &direct_endpoint)?;

        self.challenges
            .retain(|_, ch| ch.expires_at_unix >= now_unix);
        while self.challenges.len() >= MAX_ACTIVE_CHALLENGES {
            let victim = self
                .challenges
                .iter()
                .filter(|(_, ch)| ch.consumed)
                .min_by_key(|(_, ch)| ch.expires_at_unix)
                .or_else(|| {
                    self.challenges
                        .iter()
                        .min_by_key(|(_, ch)| ch.expires_at_unix)
                })
                .map(|(k, _)| k.clone());
            match victim {
                Some(k) => {
                    self.challenges.remove(&k);
                }
                None => break,
            }
        }

        let mut deduped = allowed_actions;
        deduped.sort();
        deduped.dedup();

        let mut nonce_bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce_hex = hex::encode(nonce_bytes);

        self.counter = self.counter.saturating_add(1);
        let challenge_id = format!("pair-{}-{}", now_unix, self.counter);
        let expires_at_unix = now_unix.saturating_add(ttl_secs);
        let transport_name = match transport {
            MobileTransport::Potomitan => "potomitan",
            MobileTransport::Tailscale => "tailscale",
        };
        let qr_uri = format!(
            "aep://pair?challenge_id={challenge_id}&nonce={nonce_hex}&transport={transport_name}&endpoint={direct_endpoint}&exp={expires_at_unix}"
        );

        let challenge = QrPairingChallenge {
            challenge_id: challenge_id.clone(),
            device_label,
            nonce_hex,
            transport,
            direct_endpoint,
            allowed_actions: deduped,
            issued_at_unix: now_unix,
            expires_at_unix,
            consumed: false,
            qr_uri,
        };
        self.challenges.insert(challenge_id, challenge.clone());
        Ok(challenge)
    }

    /// Complete a QR pairing challenge within its 120 s window and mint a scoped
    /// AgentMesh local X.509 mTLS credential.
    pub fn complete_pairing(
        &mut self,
        challenge_id: &str,
        nonce_hex: &str,
        now_unix: u64,
    ) -> Result<PairedMobileDevice, MobilePairError> {
        let challenge = self
            .challenges
            .get_mut(challenge_id)
            .ok_or_else(|| MobilePairError::UnknownChallenge(challenge_id.to_string()))?;

        if challenge.consumed {
            return Err(MobilePairError::ChallengeAlreadyUsed(
                challenge_id.to_string(),
            ));
        }
        if now_unix > challenge.expires_at_unix {
            return Err(MobilePairError::ChallengeExpired {
                challenge_id: challenge_id.to_string(),
                expires_at_unix: challenge.expires_at_unix,
            });
        }
        if !ct_eq_str(&challenge.nonce_hex, nonce_hex) {
            return Err(MobilePairError::InvalidNonce);
        }

        challenge.consumed = true;
        let device_id = format!("mobile-{}", challenge.challenge_id);
        let validity = Validity::starting(now_unix, DEFAULT_MOBILE_CERT_TTL_SECS);
        let mtls = issue_workload_identity(&device_id, validity)
            .map_err(|e| MobilePairError::IssuanceFailed(e.to_string()))?;

        let device = PairedMobileDevice {
            device_id: device_id.clone(),
            device_label: challenge.device_label.clone(),
            issuance_kind: String::from("LocalX509"),
            transport: challenge.transport,
            direct_endpoint: challenge.direct_endpoint.clone(),
            allowed_actions: challenge.allowed_actions.clone(),
            cert_fingerprint: mtls.cert_fingerprint.clone(),
            cert_pem: mtls.cert_pem.clone(),
            issued_at_unix: mtls.validity.not_before_unix,
            not_after_unix: mtls.validity.not_after_unix,
            revoked: false,
            revoked_at_unix: None,
        };
        self.devices.insert(device_id, device.clone());
        Ok(device)
    }

    /// Immediately revoke a paired mobile device so every subsequent request hits DENY.
    pub fn revoke_device(
        &mut self,
        device_id: &str,
        now_unix: u64,
    ) -> Result<PairedMobileDevice, MobilePairError> {
        let device = self
            .devices
            .get_mut(device_id)
            .ok_or_else(|| MobilePairError::UnknownDevice(device_id.to_string()))?;
        device.revoked = true;
        device.revoked_at_unix = Some(now_unix);
        Ok(device.clone())
    }

    /// Authenticate and authorize a mobile companion approval action over direct mesh.
    pub fn verify_mobile_action(
        &self,
        device_id: &str,
        presented_cert_fingerprint: &str,
        action: MobileAction,
        transport: MobileTransport,
        now_unix: u64,
    ) -> Result<(), MobilePairError> {
        let device = self
            .devices
            .get(device_id)
            .ok_or_else(|| MobilePairError::UnknownDevice(device_id.to_string()))?;
        if device.revoked {
            return Err(MobilePairError::DeviceRevoked(device_id.to_string()));
        }
        if !ct_eq_str(&device.cert_fingerprint, presented_cert_fingerprint) {
            return Err(MobilePairError::CertificateMismatch(device_id.to_string()));
        }
        if now_unix > device.not_after_unix {
            return Err(MobilePairError::CertificateExpired {
                not_after_unix: device.not_after_unix,
            });
        }
        if device.transport != transport {
            return Err(MobilePairError::TransportMismatch {
                expected: device.transport,
                actual: transport,
            });
        }
        if !device.allowed_actions.contains(&action) {
            return Err(MobilePairError::ActionOutOfScope {
                device_id: device_id.to_string(),
                action,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qr_challenge_expires_after_120s_and_blocks_cloud_relays() {
        let mut mgr = MobilePairingManager::new();

        // Cloud relay endpoint => DENY.
        assert!(matches!(
            mgr.issue_qr_challenge(
                "Pixel 9",
                MobileTransport::Tailscale,
                "https://relay.example.com:443",
                vec![MobileAction::Keep],
                120,
                1_700_000_000,
            ),
            Err(MobilePairError::CloudRelayRefused(_))
        ));

        // TTL > 120 s => DENY.
        assert!(matches!(
            mgr.issue_qr_challenge(
                "Pixel 9",
                MobileTransport::Tailscale,
                "https://100.64.0.10:8443",
                vec![MobileAction::Keep],
                121,
                1_700_000_000,
            ),
            Err(MobilePairError::InvalidTtl { .. })
        ));

        // Valid 120 s challenge expires at t + 121.
        let ch = match mgr.issue_qr_challenge(
            "Pixel 9",
            MobileTransport::Tailscale,
            "https://100.64.0.10:8443",
            vec![MobileAction::Allow, MobileAction::Deny, MobileAction::Keep],
            120,
            1_700_000_000,
        ) {
            Ok(c) => c,
            Err(e) => panic!("issue challenge: {e}"),
        };
        assert!(matches!(
            mgr.complete_pairing(&ch.challenge_id, &ch.nonce_hex, 1_700_000_121),
            Err(MobilePairError::ChallengeExpired { .. })
        ));
    }

    #[test]
    fn scoped_mtls_pairing_enforces_single_use_scope_and_instant_revoke() {
        let mut mgr = MobilePairingManager::new();
        let now = 1_700_001_000;
        let ch = match mgr.issue_qr_challenge(
            "Operator Phone",
            MobileTransport::Potomitan,
            "mtls://[200:1234::1]:9443",
            vec![MobileAction::Keep, MobileAction::Reject],
            120,
            now,
        ) {
            Ok(c) => c,
            Err(e) => panic!("issue challenge: {e}"),
        };

        let paired = match mgr.complete_pairing(&ch.challenge_id, &ch.nonce_hex, now + 30) {
            Ok(d) => d,
            Err(e) => panic!("complete pairing: {e}"),
        };
        assert_eq!(paired.issuance_kind, "LocalX509");
        assert!(paired.cert_pem.contains("BEGIN CERTIFICATE"));

        // Reusing the same QR challenge hits immediate DENY.
        assert!(matches!(
            mgr.complete_pairing(&ch.challenge_id, &ch.nonce_hex, now + 35),
            Err(MobilePairError::ChallengeAlreadyUsed(_))
        ));

        // Scoped action over direct Potomitan mesh succeeds.
        assert!(mgr
            .verify_mobile_action(
                &paired.device_id,
                &paired.cert_fingerprint,
                MobileAction::Keep,
                MobileTransport::Potomitan,
                now + 40,
            )
            .is_ok());

        // Out-of-scope action (Pause) hits DENY.
        assert!(matches!(
            mgr.verify_mobile_action(
                &paired.device_id,
                &paired.cert_fingerprint,
                MobileAction::Pause,
                MobileTransport::Potomitan,
                now + 40,
            ),
            Err(MobilePairError::ActionOutOfScope { .. })
        ));

        // Instant revocation makes every subsequent call hit DENY immediately.
        let revoked = match mgr.revoke_device(&paired.device_id, now + 50) {
            Ok(d) => d,
            Err(e) => panic!("revoke: {e}"),
        };
        assert!(revoked.revoked);
        assert!(matches!(
            mgr.verify_mobile_action(
                &paired.device_id,
                &paired.cert_fingerprint,
                MobileAction::Keep,
                MobileTransport::Potomitan,
                now + 51,
            ),
            Err(MobilePairError::DeviceRevoked(_))
        ));
    }

    #[test]
    fn aep_sec_040_mobile_pair_rejects_smuggled_urls_and_bounds_challenges() {
        let fault = std::env::var("AEP_SEC040_FAULT").as_deref() == Ok("1");
        let mut mgr = MobilePairingManager::new();
        let now = 1_700_002_000;
        let smuggled_denied = mgr
            .issue_qr_challenge(
                "Phone",
                MobileTransport::Tailscale,
                "https://evil.com?.ts.net",
                vec![MobileAction::Keep],
                60,
                now,
            )
            .is_err();
        assert_eq!(smuggled_denied, !fault);

        for bad in [
            "https://evil.com#.ts.net",
            "https://node.ts.net@evil.com:443",
            "https://evil.com\\.ts.net",
            "https://node.ts.net:443&exp=9999999999",
            "https://.ts.net",
            "https://.potomitan.local",
            "http://100.64.0.10:8443",
            "100.64.0.10:8443",
        ] {
            assert!(
                validate_direct_mesh_endpoint(MobileTransport::Tailscale, bad).is_err(),
                "expected deny for {bad}"
            );
        }
        assert!(validate_direct_mesh_endpoint(
            MobileTransport::Tailscale,
            "https://node-1.tailnet.ts.net:8443"
        )
        .is_ok());

        for _ in 0..(MAX_ACTIVE_CHALLENGES + 32) {
            assert!(mgr
                .issue_qr_challenge(
                    "Phone",
                    MobileTransport::Tailscale,
                    "https://100.64.0.10:8443",
                    vec![MobileAction::Keep],
                    120,
                    now,
                )
                .is_ok());
        }
        assert_eq!(mgr.challenges.len(), MAX_ACTIVE_CHALLENGES);
    }
}
