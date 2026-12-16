//! Explicit Host-vs-Guest WIT Import Traits (`aep:nodelet-ext@0.1.0`).
//!
//! Heavy cryptography (TLS termination, mTLS certificate checks, FIPS 204 ML-DSA-65,
//! FIPS 203 ML-KEM-768, Biscuit v2 offline verification, SHA-256 / HMAC-SHA-256),
//! seccomp W^X airlock subprocess spawning and optional open-trait composition with
//! already-docked customer Base Node Runspaces or PAM cartridges are delegated across
//! these host traits so the pure-safe guest leaf kernel stays below 250 KiB with
//! zero unsafe blocks and zero paid nodelet SKU.

use crate::sha256::{ct_eq, hmac_sha256_hex, sha256_hex};
use std::collections::{BTreeMap, BTreeSet};

/// Verified mTLS peer identity returned by `host-tls::verify-mtls-peer`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsPeerIdentity {
    pub subject_dn: String,
    pub cert_sha256_hex: String,
    pub san_uri: Option<String>,
    pub not_before_unix_secs: u64,
    pub not_after_unix_secs: u64,
    pub pinned_match: bool,
}

/// Outbound HTTPS egress request delegated to `host-tls::https-egress-fetch`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsFetchRequest {
    pub url: String,
    pub method: String,
    pub headers_canonical: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub expected_cert_sha256_hex: Option<String>,
    pub timeout_ms: u32,
    pub max_response_bytes: u32,
}

/// Outbound HTTPS response returned by `host-tls::https-egress-fetch`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsFetchResponse {
    pub status_code: u16,
    pub peer_cert_sha256_hex: String,
    pub headers_canonical: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// ML-KEM-768 encapsulation output returned by `host-pqc::ml-kem-768-encapsulate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KemEncapsulation {
    pub ciphertext: Vec<u8>,
    pub shared_secret_handle: u64,
}

/// Verified offline Biscuit v2 subordinate lease bound to a parent AEP Base Node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BiscuitLeaseClaims {
    pub lease_id: String,
    pub caller_did: String,
    pub tenant_id: String,
    pub parent_base_node_id: String,
    pub gap_policy_merkle_root_hex: String,
    pub admitted_verbs: Vec<String>,
    pub expires_unix_secs: u64,
    pub max_calls_per_pulse: u32,
}

/// UCB seccomp W^X airlocked worker invocation delegated to `host-seccomp`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeccompSpawnRequest {
    pub connector_id: String,
    pub connector_schema_sha256_hex: String,
    pub args: Vec<String>,
    pub stdin_bytes: Vec<u8>,
    pub timeout_ms: u32,
    pub max_stdout_bytes: u32,
    pub max_memory_kib: u32,
    pub allow_network_hosts: Vec<String>,
}

/// Result returned by a host-executed UCB seccomp W^X airlocked worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeccompSpawnResult {
    pub exit_code: i32,
    pub stdout_bytes: Vec<u8>,
    pub stderr_bytes: Vec<u8>,
    pub elapsed_ms: u32,
    pub seccomp_enforced: bool,
    pub wx_enforced: bool,
}

/// Capabilities exposed automatically when the parent AEP 2.9 Base Node has already
/// docked a customer's Runspaces or PAM cartridge (zero paid Base Nodelet SKU).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DockedCapabilities {
    pub parent_base_node_id: String,
    pub runspaces_docked: bool,
    pub pam_docked: bool,
    pub gap_sync_digest_hex: String,
}

/// Decision returned by optional docked Runspaces/PAM OCap or escalation dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscalationDecision {
    pub admitted: bool,
    pub checkpoint_id: Option<String>,
    pub reason: String,
}

/// Host import interface mirroring `aep:nodelet-ext/host-tls`.
pub trait HostTls {
    fn verify_mtls_peer(
        &self,
        cert_der: &[u8],
        expected_sha256_hex: Option<&str>,
        now_unix_secs: u64,
    ) -> Result<TlsPeerIdentity, String>;

    fn https_egress_fetch(&self, req: &TlsFetchRequest) -> Result<TlsFetchResponse, String>;
}

/// Host import interface mirroring `aep:nodelet-ext/host-pqc`.
pub trait HostPqc {
    fn ml_dsa_65_verify(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, String>;

    fn ml_dsa_65_sign_attester(&self, key_slot: &str, message: &[u8]) -> Result<Vec<u8>, String>;

    fn ml_kem_768_encapsulate(
        &self,
        recipient_public_key: &[u8],
    ) -> Result<KemEncapsulation, String>;

    fn ml_kem_768_decapsulate(&self, key_slot: &str, ciphertext: &[u8]) -> Result<u64, String>;
}

/// Host import interface mirroring `aep:nodelet-ext/host-biscuit`.
pub trait HostBiscuit {
    fn verify_subordinate_lease(
        &self,
        biscuit_token: &[u8],
        parent_root_pubkey: &[u8],
        requested_verb: &str,
        now_unix_secs: u64,
    ) -> Result<BiscuitLeaseClaims, String>;
}

/// Host import interface mirroring `aep:nodelet-ext/host-crypto`.
pub trait HostCrypto {
    fn sha256_hex(&self, data: &[u8]) -> String;

    fn hmac_sha256_hex(&self, key_slot: &str, data: &[u8]) -> Result<String, String>;

    fn verify_hmac_sha256_hex(
        &self,
        key_slot: &str,
        data: &[u8],
        expected_hex: &str,
    ) -> Result<bool, String>;

    fn constant_time_eq(&self, left: &[u8], right: &[u8]) -> bool;
}

/// Host import interface mirroring `aep:nodelet-ext/host-seccomp`.
pub trait HostSeccomp {
    fn spawn_airlocked_worker(
        &self,
        req: &SeccompSpawnRequest,
    ) -> Result<SeccompSpawnResult, String>;
}

/// Host import interface mirroring `aep:nodelet-ext/host-base-node`.
///
/// Automatically composes with already-docked customer Runspaces or PAM cartridges
/// over open-source traits with zero paid Base Nodelet SKU.
pub trait HostBaseNode {
    fn query_docked_capabilities(&self) -> DockedCapabilities;

    fn request_ocap_dispatch(
        &self,
        action_path: &str,
        caller_did: &str,
        payload_sha256_hex: &str,
    ) -> Result<EscalationDecision, String>;
}

/// Composite host runtime contract combining all six WIT host imports.
pub trait NodeletHost:
    HostTls + HostPqc + HostBiscuit + HostCrypto + HostSeccomp + HostBaseNode
{
}

impl<T> NodeletHost for T where
    T: HostTls + HostPqc + HostBiscuit + HostCrypto + HostSeccomp + HostBaseNode
{
}

/// Validate an outbound HTTPS URL strictly (TLS mandatory, zero private-IP SSRF literals).
pub fn validate_https_egress_url(url: &str) -> Result<String, String> {
    let trimmed = url.trim();
    if !trimmed.starts_with("https://") {
        return Err("egress URL must use https:// scheme (DENY on miss)".to_string());
    }
    let after_scheme = &trimmed["https://".len()..];
    if after_scheme.is_empty() || after_scheme.contains('@') {
        return Err(
            "egress URL must not contain userinfo or empty host (DENY on miss)".to_string(),
        );
    }
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    if authority.is_empty() {
        return Err("egress URL missing host authority (DENY on miss)".to_string());
    }
    let host_only = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed
            .split(']')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    } else {
        authority
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    };
    if is_forbidden_ssrf_host(&host_only) {
        return Err(format!(
            "egress host '{host_only}' blocked by SSRF boundary (DENY on miss)"
        ));
    }
    Ok(host_only)
}

fn is_forbidden_ssrf_host(host: &str) -> bool {
    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host == "::1"
        || host == "::"
        || host.starts_with("fc")
        || host.starts_with("fd")
        || host.starts_with("fe80")
    {
        return true;
    }
    if let Some(octets) = parse_ipv4(host) {
        let [a, b, _, _] = octets;
        return a == 0
            || a == 10
            || a == 127
            || (a == 100 && (64..=127).contains(&b))
            || (a == 169 && b == 254)
            || (a == 172 && (16..=31).contains(&b))
            || (a == 192 && b == 168);
    }
    false
}

fn parse_ipv4(host: &str) -> Option<[u8; 4]> {
    let mut parts = host.split('.');
    let mut out = [0u8; 4];
    for slot in &mut out {
        let seg = parts.next()?;
        *slot = seg.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

/// Deterministic in-memory reference host implementing all six WIT host imports for
/// standalone WASI execution, offline integration tests and consumer embedding.
#[derive(Clone, Debug)]
pub struct ReferenceHost {
    hmac_keys: BTreeMap<String, Vec<u8>>,
    trusted_leases: BTreeMap<Vec<u8>, BiscuitLeaseClaims>,
    trusted_pqc_signatures: BTreeSet<String>,
    docked: DockedCapabilities,
    admitted_ocap_paths: BTreeSet<String>,
    require_pam_checkpoint_paths: BTreeSet<String>,
    seccomp_allowed_connectors: BTreeMap<String, String>,
    strict_tls_enforce: bool,
}

impl Default for ReferenceHost {
    fn default() -> Self {
        Self::new("base-node-local-v1", "0".repeat(64))
    }
}

impl ReferenceHost {
    #[must_use]
    pub fn new(
        parent_base_node_id: impl Into<String>,
        gap_sync_digest_hex: impl Into<String>,
    ) -> Self {
        Self {
            hmac_keys: BTreeMap::new(),
            trusted_leases: BTreeMap::new(),
            trusted_pqc_signatures: BTreeSet::new(),
            docked: DockedCapabilities {
                parent_base_node_id: parent_base_node_id.into(),
                runspaces_docked: false,
                pam_docked: false,
                gap_sync_digest_hex: gap_sync_digest_hex.into(),
            },
            admitted_ocap_paths: BTreeSet::new(),
            require_pam_checkpoint_paths: BTreeSet::new(),
            seccomp_allowed_connectors: BTreeMap::new(),
            strict_tls_enforce: true,
        }
    }

    pub fn insert_hmac_key(&mut self, key_slot: impl Into<String>, secret: Vec<u8>) {
        self.hmac_keys.insert(key_slot.into(), secret);
    }

    pub fn register_biscuit_lease(&mut self, token: Vec<u8>, claims: BiscuitLeaseClaims) {
        self.trusted_leases.insert(token, claims);
    }

    /// Register a deterministic test ML-DSA-65 verification digest `(pubkey || message || sig)`.
    pub fn register_pqc_signature(&mut self, public_key: &[u8], message: &[u8], signature: &[u8]) {
        let key = pqc_sig_binding(public_key, message, signature);
        self.trusted_pqc_signatures.insert(key);
    }

    pub fn set_docked_addons(&mut self, runspaces_docked: bool, pam_docked: bool) {
        self.docked.runspaces_docked = runspaces_docked;
        self.docked.pam_docked = pam_docked;
    }

    pub fn admit_ocap_path(&mut self, action_path: impl Into<String>) {
        self.admitted_ocap_paths.insert(action_path.into());
    }

    pub fn require_pam_checkpoint(&mut self, action_path: impl Into<String>) {
        self.require_pam_checkpoint_paths.insert(action_path.into());
    }

    pub fn register_seccomp_connector(
        &mut self,
        connector_id: impl Into<String>,
        schema_sha256_hex: impl Into<String>,
    ) {
        self.seccomp_allowed_connectors
            .insert(connector_id.into(), schema_sha256_hex.into());
    }
}

fn pqc_sig_binding(public_key: &[u8], message: &[u8], signature: &[u8]) -> String {
    let mut buf = Vec::with_capacity(public_key.len() + message.len() + signature.len() + 2);
    buf.extend_from_slice(public_key);
    buf.push(0x1e);
    buf.extend_from_slice(message);
    buf.push(0x1f);
    buf.extend_from_slice(signature);
    sha256_hex(&buf)
}

impl HostCrypto for ReferenceHost {
    fn sha256_hex(&self, data: &[u8]) -> String {
        sha256_hex(data)
    }

    fn hmac_sha256_hex(&self, key_slot: &str, data: &[u8]) -> Result<String, String> {
        let secret = self
            .hmac_keys
            .get(key_slot)
            .ok_or_else(|| format!("unknown HMAC key slot '{key_slot}' (DENY on miss)"))?;
        Ok(hmac_sha256_hex(secret, data))
    }

    fn verify_hmac_sha256_hex(
        &self,
        key_slot: &str,
        data: &[u8],
        expected_hex: &str,
    ) -> Result<bool, String> {
        let computed = self.hmac_sha256_hex(key_slot, data)?;
        Ok(ct_eq(
            computed.as_bytes(),
            expected_hex.to_ascii_lowercase().as_bytes(),
        ))
    }

    fn constant_time_eq(&self, left: &[u8], right: &[u8]) -> bool {
        ct_eq(left, right)
    }
}

impl HostTls for ReferenceHost {
    fn verify_mtls_peer(
        &self,
        cert_der: &[u8],
        expected_sha256_hex: Option<&str>,
        now_unix_secs: u64,
    ) -> Result<TlsPeerIdentity, String> {
        if cert_der.is_empty() {
            return Err("empty mTLS peer certificate (DENY on miss)".to_string());
        }
        let digest = sha256_hex(cert_der);
        let pinned_match = match expected_sha256_hex {
            Some(pin) => {
                if !ct_eq(digest.as_bytes(), pin.to_ascii_lowercase().as_bytes()) {
                    return Err("mTLS certificate pin mismatch (DENY on miss)".to_string());
                }
                true
            }
            None => false,
        };
        Ok(TlsPeerIdentity {
            subject_dn: format!("CN=pinned-{}", &digest[..12]),
            cert_sha256_hex: digest,
            san_uri: None,
            not_before_unix_secs: now_unix_secs.saturating_sub(60),
            not_after_unix_secs: now_unix_secs.saturating_add(3600),
            pinned_match,
        })
    }

    fn https_egress_fetch(&self, req: &TlsFetchRequest) -> Result<TlsFetchResponse, String> {
        let _host = validate_https_egress_url(&req.url)?;
        if self.strict_tls_enforce && req.expected_cert_sha256_hex.is_none() {
            return Err("pinned TLS certificate SHA-256 required (DENY on miss)".to_string());
        }
        if req.timeout_ms == 0 || req.timeout_ms > 30_000 {
            return Err("egress timeout must be within 1..=30000 ms (DENY on miss)".to_string());
        }
        Err("reference host has no live network egress adapter attached (DENY on miss)".to_string())
    }
}

impl HostPqc for ReferenceHost {
    fn ml_dsa_65_verify(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, String> {
        if public_key.is_empty() || signature.is_empty() {
            return Err("empty ML-DSA-65 public key or signature (DENY on miss)".to_string());
        }
        let key = pqc_sig_binding(public_key, message, signature);
        Ok(self.trusted_pqc_signatures.contains(&key))
    }

    fn ml_dsa_65_sign_attester(&self, key_slot: &str, message: &[u8]) -> Result<Vec<u8>, String> {
        let secret = self
            .hmac_keys
            .get(key_slot)
            .ok_or_else(|| format!("unknown attester key slot '{key_slot}' (DENY on miss)"))?;
        Ok(hmac_sha256_hex(secret, message).into_bytes())
    }

    fn ml_kem_768_encapsulate(
        &self,
        recipient_public_key: &[u8],
    ) -> Result<KemEncapsulation, String> {
        if recipient_public_key.is_empty() {
            return Err("empty ML-KEM-768 recipient public key (DENY on miss)".to_string());
        }
        let ct = sha256_hex(recipient_public_key).into_bytes();
        Ok(KemEncapsulation {
            ciphertext: ct,
            shared_secret_handle: 1,
        })
    }

    fn ml_kem_768_decapsulate(&self, key_slot: &str, ciphertext: &[u8]) -> Result<u64, String> {
        if !self.hmac_keys.contains_key(key_slot) || ciphertext.is_empty() {
            return Err("invalid ML-KEM-768 key slot or ciphertext (DENY on miss)".to_string());
        }
        Ok(1)
    }
}

impl HostBiscuit for ReferenceHost {
    fn verify_subordinate_lease(
        &self,
        biscuit_token: &[u8],
        parent_root_pubkey: &[u8],
        requested_verb: &str,
        now_unix_secs: u64,
    ) -> Result<BiscuitLeaseClaims, String> {
        if biscuit_token.is_empty() || parent_root_pubkey.is_empty() {
            return Err(
                "missing Biscuit v2 lease token or parent root pubkey (DENY on miss)".to_string(),
            );
        }
        let claims = self
            .trusted_leases
            .get(biscuit_token)
            .ok_or_else(|| "unverified Biscuit v2 subordinate lease (DENY on miss)".to_string())?;
        if now_unix_secs >= claims.expires_unix_secs {
            return Err(format!(
                "Biscuit v2 subordinate lease '{}' expired at {} (now {}) (DENY on miss)",
                claims.lease_id, claims.expires_unix_secs, now_unix_secs
            ));
        }
        if !claims.admitted_verbs.iter().any(|v| v == requested_verb) {
            return Err(format!(
                "verb '{requested_verb}' not admitted by Biscuit v2 lease '{}' (DENY on miss)",
                claims.lease_id
            ));
        }
        Ok(claims.clone())
    }
}

impl HostSeccomp for ReferenceHost {
    fn spawn_airlocked_worker(
        &self,
        req: &SeccompSpawnRequest,
    ) -> Result<SeccompSpawnResult, String> {
        let Some(pinned_schema) = self.seccomp_allowed_connectors.get(&req.connector_id) else {
            return Err(format!(
                "unsigned or unregistered seccomp connector '{}' (DENY on miss)",
                req.connector_id
            ));
        };
        if !ct_eq(
            pinned_schema.as_bytes(),
            req.connector_schema_sha256_hex.as_bytes(),
        ) {
            return Err(format!(
                "seccomp connector '{}' schema digest drift (DENY on miss)",
                req.connector_id
            ));
        }
        if req.timeout_ms == 0 || req.timeout_ms > 30_000 {
            return Err("seccomp worker timeout out of bounds (DENY on miss)".to_string());
        }
        for host in &req.allow_network_hosts {
            if is_forbidden_ssrf_host(&host.to_ascii_lowercase()) {
                return Err(format!(
                    "seccomp allowlist host '{host}' blocked by SSRF policy (DENY on miss)"
                ));
            }
        }
        Ok(SeccompSpawnResult {
            exit_code: 0,
            stdout_bytes: Vec::new(),
            stderr_bytes: Vec::new(),
            elapsed_ms: 1,
            seccomp_enforced: true,
            wx_enforced: true,
        })
    }
}

impl HostBaseNode for ReferenceHost {
    fn query_docked_capabilities(&self) -> DockedCapabilities {
        self.docked.clone()
    }

    fn request_ocap_dispatch(
        &self,
        action_path: &str,
        caller_did: &str,
        payload_sha256_hex: &str,
    ) -> Result<EscalationDecision, String> {
        if !self.docked.pam_docked && !self.docked.runspaces_docked {
            return Ok(EscalationDecision {
                admitted: true,
                checkpoint_id: None,
                reason: "base-node-ext free mode without docked cartridge".to_string(),
            });
        }
        if self.require_pam_checkpoint_paths.contains(action_path) {
            return Ok(EscalationDecision {
                admitted: false,
                checkpoint_id: Some(format!(
                    "pam-chk-{}",
                    &sha256_hex(
                        format!("{action_path}|{caller_did}|{payload_sha256_hex}").as_bytes()
                    )[..12]
                )),
                reason: "docked PAM cartridge requires operator escalation checkpoint".to_string(),
            });
        }
        if !self.admitted_ocap_paths.is_empty() && !self.admitted_ocap_paths.contains(action_path) {
            return Ok(EscalationDecision {
                admitted: false,
                checkpoint_id: None,
                reason: format!(
                    "docked Base Node cartridge denied OCap action_path '{action_path}'"
                ),
            });
        }
        Ok(EscalationDecision {
            admitted: true,
            checkpoint_id: Some(format!(
                "ocap-{}",
                &sha256_hex(format!("{caller_did}|{payload_sha256_hex}").as_bytes())[..12]
            )),
            reason: "admitted via docked Base Node open-trait bridge".to_string(),
        })
    }
}
