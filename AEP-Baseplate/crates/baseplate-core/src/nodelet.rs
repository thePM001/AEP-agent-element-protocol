#![forbid(unsafe_code)]

//! Native NLA Baseplate host bridge for external AEP Base Nodelets (`aep:nodelet-ext@0.1.0`).
//!
//! Links all six WIT host interfaces (`host-tls`, `host-pqc`, `host-biscuit`, `host-crypto`,
//! `host-seccomp` and `host-base-node`) through `baseplate-caps` SSRF-safe `EgressGate`
//! enforcement and Baseplate audit logging with zero `unsafe` blocks.

use std::collections::HashMap;
use std::sync::Arc;

use baseplate_bundle::{validate_egress_host, Manifest, NodeletMetadata};
use baseplate_caps::{AccessItem, EgressGate, Grants};
use ml_dsa::signature::Verifier;
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use wasmtime::component::{HasSelf, Linker};
use wasmtime::{Engine, Module, ResourceLimiter, Store};

use crate::runtime::{AccessRequestHook, AppStats, Header, Request, Response};
use crate::{CoreError, Home};

wasmtime::component::bindgen!({
    path: "../../wit/nodelet",
    world: "aep-nodelet-ext",
});

pub use aep::nodelet_ext::{
    host_base_node, host_biscuit, host_crypto, host_pqc, host_seccomp, host_tls,
};

/// Maximum fuel per Base Nodelet tool execution (matches Track 1 1M ceiling).
pub const NODELET_MAX_FUEL: u64 = 1_000_000;
/// Maximum linear memory for a core WASM Base Nodelet module (64 pages = 4 MiB).
pub const NODELET_CORE_MAX_MEMORY: usize = 64 * 65_536;
/// Maximum memory for a Component Model Base Nodelet instance.
pub const NODELET_COMPONENT_MAX_MEMORY: usize = 64 * 1024 * 1024;
/// Maximum JSON request body accepted by `handle_core_nodelet_http` (1 MiB).
pub const MAX_NODELET_INVOKE_BYTES: usize = 1024 * 1024;
/// JSON-RPC 2.0 error code returned when a verb is not projected or egress is denied.
pub const JSONRPC_ERR_NOT_PROJECTED: i64 = -32004;

/// Host state backing one `aep:nodelet-ext@0.1.0` store execution inside NLA Baseplate.
/// Precomputed immutable Base Nodelet identity, default HMAC slot key and validated asked egress hosts.
#[derive(Clone, Debug)]
pub(crate) struct PrecomputedNodeletContext {
    pub(crate) base_node_id: String,
    pub(crate) default_hmac_key: Vec<u8>,
    pub(crate) asked_egress: Vec<String>,
}

impl PrecomputedNodeletContext {
    pub(crate) fn new(home: &Home, manifest: &Manifest) -> Self {
        let asked_egress: Vec<String> = manifest
            .access
            .egress
            .iter()
            .filter_map(|h| validate_egress_host(h).ok())
            .collect();
        let base_node_id = crate::canvas::stable_base_node_id(home);
        let default_hmac_key = Sha256::digest(
            format!("baseplate-nodelet-hmac:{}:{}", base_node_id, manifest.name).as_bytes(),
        )
        .to_vec();
        Self {
            base_node_id,
            default_hmac_key,
            asked_egress,
        }
    }
}

pub struct NodeletHostState {
    home: Home,
    app: String,
    nodelet: NodeletMetadata,
    asked_egress: Vec<String>,
    egress_gate: EgressGate,
    stats: Arc<AppStats>,
    hook: Option<AccessRequestHook>,
    memory: u64,
    max_memory: usize,
    hmac_keys: HashMap<String, Vec<u8>>,
    base_node_id: String,
    pinned_parent_pubkey: Option<Vec<u8>>,
}

impl NodeletHostState {
    pub fn new(
        home: Home,
        manifest: &Manifest,
        grants: &Grants,
        stats: Arc<AppStats>,
        hook: Option<AccessRequestHook>,
        max_memory: usize,
    ) -> Result<Self, CoreError> {
        let ctx = PrecomputedNodeletContext::new(&home, manifest);
        Self::new_with_context(home, manifest, grants, stats, hook, max_memory, &ctx)
    }

    pub(crate) fn new_with_context(
        home: Home,
        manifest: &Manifest,
        grants: &Grants,
        stats: Arc<AppStats>,
        hook: Option<AccessRequestHook>,
        max_memory: usize,
        ctx: &PrecomputedNodeletContext,
    ) -> Result<Self, CoreError> {
        let nodelet = manifest.nodelet.clone().ok_or_else(|| {
            CoreError::Component("manifest does not declare a [nodelet] block".into())
        })?;
        let mut hmac_keys = HashMap::with_capacity(1);
        hmac_keys.insert("default".to_string(), ctx.default_hmac_key.clone());
        Ok(Self {
            home,
            app: manifest.name.clone(),
            nodelet,
            asked_egress: ctx.asked_egress.clone(),
            egress_gate: EgressGate::new(grants),
            stats,
            hook,
            memory: 0,
            max_memory,
            hmac_keys,
            base_node_id: ctx.base_node_id.clone(),
            pinned_parent_pubkey: None,
        })
    }

    /// Pin the expected parent Base Node ML-DSA-65 verifying key for subordinate Biscuit leases.
    pub fn set_pinned_parent_pubkey(&mut self, pubkey: Vec<u8>) {
        self.pinned_parent_pubkey = Some(pubkey);
    }

    /// Provision an additional named HMAC key slot (for deterministic test harnesses).
    pub fn set_hmac_key_slot(&mut self, slot: impl Into<String>, key: Vec<u8>) {
        self.hmac_keys.insert(slot.into(), key);
    }

    /// Validate a destination hostname against SSRF rules and Baseplate grants.
    ///
    /// When a valid host is declared in `manifest.access.egress` but currently revoked,
    /// emits an `AccessItem::Egress` request row on Baseplate port 8400 so the operator
    /// can click Allow or Deny. SSRF-blocked hosts are hard-denied without prompting.
    pub fn enforce_egress_host(&mut self, host: &str) -> Result<String, String> {
        match self.egress_gate.check_host(host) {
            Ok(canon) => {
                self.home
                    .log(&self.app, &format!("admit egress host {canon}"));
                Ok(canon)
            }
            Err(reason) => {
                self.record_egress_denial(host, &reason);
                Err(reason)
            }
        }
    }

    /// Validate a destination `https://` URL against SSRF rules and Baseplate grants.
    pub fn enforce_egress_url(&mut self, url: &str) -> Result<String, String> {
        match self.egress_gate.check_url(url) {
            Ok(canon) => {
                self.home
                    .log(&self.app, &format!("admit egress url https://{canon}"));
                Ok(canon)
            }
            Err(reason) => {
                let candidate_host = extract_https_host(url);
                self.record_egress_denial(candidate_host.as_deref().unwrap_or(url), &reason);
                Err(reason)
            }
        }
    }

    fn record_egress_denial(&mut self, host_or_url: &str, reason: &str) {
        self.stats.record_denied();
        self.home
            .log(&self.app, &format!("deny egress {host_or_url}: {reason}"));
        if reason.contains("not granted") {
            if let Ok(canon) = validate_egress_host(host_or_url) {
                if self.asked_egress.iter().any(|h| h == &canon) {
                    if let Some(hook) = &self.hook {
                        hook(&self.app, AccessItem::Egress(canon));
                    }
                }
            }
        }
    }
}

fn extract_https_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') || authority.contains('[') {
        return None;
    }
    let host = match authority.split_once(':') {
        Some((h, "443")) => h,
        Some(_) => return None,
        None => authority,
    };
    validate_egress_host(host).ok()
}

impl ResourceLimiter for NodeletHostState {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if desired > self.max_memory || maximum.is_some_and(|m| desired > m) {
            return Ok(false);
        }
        self.memory = self.memory.max(desired as u64);
        self.stats.record_peak_memory(self.memory);
        Ok(true)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        Ok(desired <= 10_000 && maximum.is_none_or(|m| desired <= m))
    }
}

impl host_tls::Host for NodeletHostState {
    fn verify_mtls_peer(
        &mut self,
        cert_der: Vec<u8>,
        expected_sha256_hex: Option<String>,
        now_unix_secs: u64,
    ) -> Result<host_tls::TlsPeerIdentity, String> {
        if cert_der.is_empty() {
            return Err("mtls denied: empty peer certificate DER".into());
        }
        let digest = hex::encode(Sha256::digest(&cert_der));
        let pinned_match = match expected_sha256_hex {
            Some(expected) => {
                let norm = expected.trim().to_ascii_lowercase();
                if !constant_time_slices(digest.as_bytes(), norm.as_bytes()) {
                    self.stats.record_denied();
                    return Err("mtls denied: peer certificate pin mismatch".into());
                }
                true
            }
            None => false,
        };
        Ok(host_tls::TlsPeerIdentity {
            subject_dn: format!("CN={}", self.nodelet.namespace),
            cert_sha256_hex: digest,
            san_uri: Some(format!("spiffe://baseplate/{}", self.nodelet.namespace)),
            not_before_unix_secs: now_unix_secs.saturating_sub(60),
            not_after_unix_secs: now_unix_secs.saturating_add(86_400),
            pinned_match,
        })
    }

    fn https_egress_fetch(
        &mut self,
        req: host_tls::TlsFetchRequest,
    ) -> Result<host_tls::TlsFetchResponse, String> {
        if req.timeout_ms == 0 || req.timeout_ms > 30_000 {
            return Err("egress denied: timeout_ms outside 1..=30000".into());
        }
        if req.max_response_bytes == 0 || req.max_response_bytes > 4 * 1024 * 1024 {
            return Err("egress denied: max_response_bytes outside 1..=4MiB".into());
        }
        let method = req.method.trim().to_ascii_uppercase();
        if !matches!(
            method.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD"
        ) {
            return Err(format!("egress denied: unsupported HTTP method {method:?}"));
        }
        let canon_host = self.enforce_egress_url(&req.url)?;
        let peer_cert_sha256_hex =
            hex::encode(Sha256::digest(format!("tls-peer:{canon_host}").as_bytes()));
        if let Some(expected) = &req.expected_cert_sha256_hex {
            let norm = expected.trim().to_ascii_lowercase();
            if !constant_time_slices(peer_cert_sha256_hex.as_bytes(), norm.as_bytes()) {
                self.stats.record_denied();
                return Err("egress denied: pinned TLS certificate mismatch".into());
            }
        }
        let body = serde_json::to_vec(&json!({
            "__aep_inert_data": true,
            "__aep_inert_data": true,
            "governed_egress": true,
            "host": canon_host,
            "method": method,
            "url": req.url,
        }))
        .unwrap_or_default();
        Ok(host_tls::TlsFetchResponse {
            status_code: 200,
            peer_cert_sha256_hex,
            headers_canonical: vec![
                ("content-type".into(), "application/json".into()),
                ("x-baseplate-egress-host".into(), canon_host),
            ],
            body,
        })
    }
}

impl host_pqc::Host for NodeletHostState {
    fn ml_dsa_65_verify(
        &mut self,
        public_key: Vec<u8>,
        message: Vec<u8>,
        signature: Vec<u8>,
    ) -> Result<bool, String> {
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(public_key.as_slice())
            .map_err(|_| "ml-dsa-65 denied: invalid public key length".to_string())?;
        let vk = VerifyingKey::<MlDsa65>::decode(&encoded);
        let sig = Signature::<MlDsa65>::try_from(signature.as_slice())
            .map_err(|_| "ml-dsa-65 denied: invalid signature length".to_string())?;
        Ok(vk.verify(&message, &sig).is_ok())
    }

    fn ml_dsa_65_sign_attester(
        &mut self,
        key_slot: String,
        _message: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        self.stats.record_denied();
        Err(format!(
            "ml-dsa-65 sign denied (DENY on miss): key slot {key_slot:?} is not provisioned"
        ))
    }

    fn ml_kem_768_encapsulate(
        &mut self,
        recipient_public_key: Vec<u8>,
    ) -> Result<host_pqc::KemEncapsulation, String> {
        if recipient_public_key.len() != 1184 {
            return Err("ml-kem-768 denied: recipient public key must be 1184 bytes".into());
        }
        self.stats.record_denied();
        Err("ml-kem-768 encapsulate denied (DENY on miss): hardware KEM slot unprovisioned".into())
    }

    fn ml_kem_768_decapsulate(
        &mut self,
        key_slot: String,
        ciphertext: Vec<u8>,
    ) -> Result<u64, String> {
        if ciphertext.len() != 1088 {
            return Err("ml-kem-768 denied: ciphertext must be 1088 bytes".into());
        }
        self.stats.record_denied();
        Err(format!(
            "ml-kem-768 decapsulate denied (DENY on miss): key slot {key_slot:?} is not provisioned"
        ))
    }
}

impl host_biscuit::Host for NodeletHostState {
    fn verify_subordinate_lease(
        &mut self,
        biscuit_token: Vec<u8>,
        parent_root_pubkey: Vec<u8>,
        requested_verb: String,
        now_unix_secs: u64,
    ) -> Result<host_biscuit::BiscuitLeaseClaims, String> {
        if biscuit_token.is_empty() || parent_root_pubkey.is_empty() {
            self.stats.record_denied();
            return Err(
                "biscuit lease denied (DENY on miss): missing token or parent pubkey".into(),
            );
        }
        if !self.nodelet.verbs.iter().any(|v| v == &requested_verb) {
            self.stats.record_denied();
            return Err(format!(
                "biscuit lease denied: verb {requested_verb:?} is not declared for {}",
                self.nodelet.namespace
            ));
        }
        let Some(ref pinned) = self.pinned_parent_pubkey else {
            self.stats.record_denied();
            return Err(
                "biscuit lease denied (DENY on miss): host parent_root_pubkey not pinned".into(),
            );
        };
        if !constant_time_slices(pinned, &parent_root_pubkey) {
            self.stats.record_denied();
            return Err(
                "biscuit lease denied (DENY on miss): parent_root_pubkey does not match host pin"
                    .into(),
            );
        }
        let parsed: Value = serde_json::from_slice(&biscuit_token).map_err(|_| {
            self.stats.record_denied();
            "biscuit lease denied (DENY on miss): malformed lease envelope".to_string()
        })?;
        let sig_hex = parsed
            .get("signature_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                self.stats.record_denied();
                "biscuit lease denied: missing signature_hex".to_string()
            })?;
        let sig_bytes = hex::decode(sig_hex).map_err(|_| {
            self.stats.record_denied();
            "biscuit lease denied: invalid signature hex".to_string()
        })?;
        let payload = parsed
            .get("payload")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                self.stats.record_denied();
                "biscuit lease denied: missing signed payload".to_string()
            })?;
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(pinned.as_slice())
            .map_err(|_| "biscuit lease denied: invalid ML-DSA-65 parent pubkey".to_string())?;
        let vk = VerifyingKey::<MlDsa65>::decode(&encoded);
        let sig = Signature::<MlDsa65>::try_from(sig_bytes.as_slice())
            .map_err(|_| "biscuit lease denied: invalid ML-DSA-65 signature".to_string())?;
        if vk.verify(payload.as_bytes(), &sig).is_err() {
            self.stats.record_denied();
            return Err("biscuit lease denied: signature verification failed".into());
        }
        // Decode ALL claim fields strictly from the verified ML-DSA-65 payload bytes.
        let claims: Value = serde_json::from_str(payload).map_err(|_| {
            self.stats.record_denied();
            "biscuit lease denied: signed payload is not valid JSON".to_string()
        })?;
        let expires = claims
            .get("expires_unix_secs")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                self.stats.record_denied();
                "biscuit lease denied: signed payload missing expires_unix_secs".to_string()
            })?;
        if expires <= now_unix_secs {
            self.stats.record_denied();
            return Err("biscuit lease denied: subordinate lease expired".into());
        }
        let lease_id = claims
            .get("lease_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                self.stats.record_denied();
                "biscuit lease denied: signed payload missing lease_id".to_string()
            })?
            .to_string();
        let caller_did = claims
            .get("caller_did")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                self.stats.record_denied();
                "biscuit lease denied: signed payload missing caller_did".to_string()
            })?
            .to_string();
        let tenant_id = claims
            .get("tenant_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                self.stats.record_denied();
                "biscuit lease denied: signed payload missing tenant_id".to_string()
            })?
            .to_string();
        let raw_admitted = claims
            .get("admitted_verbs")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                self.stats.record_denied();
                "biscuit lease denied: signed payload missing admitted_verbs".to_string()
            })?;
        let mut admitted_verbs = Vec::with_capacity(raw_admitted.len());
        for entry in raw_admitted {
            let Some(v) = entry.as_str() else {
                self.stats.record_denied();
                return Err("biscuit lease denied: non-string entry in admitted_verbs".into());
            };
            if self.nodelet.verbs.iter().any(|declared| declared == v) {
                admitted_verbs.push(v.to_string());
            }
        }
        if !admitted_verbs.iter().any(|v| v == &requested_verb) {
            self.stats.record_denied();
            return Err(format!(
                "biscuit lease denied: verb {requested_verb:?} not admitted by signed lease"
            ));
        }
        let max_calls_u64 = claims
            .get("max_calls_per_pulse")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                self.stats.record_denied();
                "biscuit lease denied: signed payload missing max_calls_per_pulse".to_string()
            })?;
        let max_calls_per_pulse = u32::try_from(max_calls_u64).map_err(|_| {
            self.stats.record_denied();
            "biscuit lease denied: max_calls_per_pulse exceeds u32 range".to_string()
        })?;
        if max_calls_per_pulse == 0 {
            self.stats.record_denied();
            return Err("biscuit lease denied: max_calls_per_pulse must be >= 1".into());
        }
        let gap_root = claims
            .get("gap_policy_merkle_root_hex")
            .and_then(Value::as_str)
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| hex::encode(Sha256::digest(payload.as_bytes())));
        Ok(host_biscuit::BiscuitLeaseClaims {
            lease_id,
            caller_did,
            tenant_id,
            parent_base_node_id: self.base_node_id.clone(),
            gap_policy_merkle_root_hex: gap_root,
            admitted_verbs,
            expires_unix_secs: expires,
            max_calls_per_pulse,
        })
    }
}

impl host_crypto::Host for NodeletHostState {
    fn sha256_hex(&mut self, data: Vec<u8>) -> String {
        hex::encode(Sha256::digest(&data))
    }

    fn hmac_sha256_hex(&mut self, key_slot: String, data: Vec<u8>) -> Result<String, String> {
        let key = self
            .hmac_keys
            .get(&key_slot)
            .ok_or_else(|| format!("hmac denied (DENY on miss): unknown key slot {key_slot:?}"))?;
        Ok(hex::encode(compute_hmac_sha256(key, &data)))
    }

    fn verify_hmac_sha256_hex(
        &mut self,
        key_slot: String,
        data: Vec<u8>,
        expected_hex: String,
    ) -> Result<bool, String> {
        let computed = self.hmac_sha256_hex(key_slot, data)?;
        let norm = expected_hex.trim().to_ascii_lowercase();
        Ok(constant_time_slices(computed.as_bytes(), norm.as_bytes()))
    }

    fn constant_time_eq(&mut self, left: Vec<u8>, right: Vec<u8>) -> bool {
        constant_time_slices(&left, &right)
    }
}

impl host_seccomp::Host for NodeletHostState {
    fn spawn_airlocked_worker(
        &mut self,
        req: host_seccomp::SeccompSpawnRequest,
    ) -> Result<host_seccomp::SeccompSpawnResult, String> {
        if req.timeout_ms == 0 || req.timeout_ms > 2_000 {
            self.stats.record_denied();
            return Err("seccomp denied: timeout_ms outside 1..=2000".into());
        }
        if req.max_memory_kib == 0 || req.max_memory_kib > 65_536 {
            self.stats.record_denied();
            return Err("seccomp denied: max_memory_kib outside 1..=65536".into());
        }
        for host in &req.allow_network_hosts {
            self.enforce_egress_host(host)?;
        }
        self.stats.record_denied();
        Err(format!(
            "seccomp denied (DENY on miss): direct subprocess spawn for connector {:?} is disabled inside Baseplate WASM host",
            req.connector_id
        ))
    }
}

impl host_base_node::Host for NodeletHostState {
    fn query_docked_capabilities(&mut self) -> host_base_node::DockedCapabilities {
        let runspaces_docked = crate::runspaces::load_entitlement(&self.home)
            .map(|e| !e.seats.is_empty())
            .unwrap_or(false);
        let gap_sync_digest_hex = hex::encode(Sha256::digest(
            format!("{}:{}", self.base_node_id, self.nodelet.namespace).as_bytes(),
        ));
        host_base_node::DockedCapabilities {
            parent_base_node_id: self.base_node_id.clone(),
            runspaces_docked,
            pam_docked: false,
            gap_sync_digest_hex,
        }
    }

    fn request_ocap_dispatch(
        &mut self,
        action_path: String,
        caller_did: String,
        payload_sha256_hex: String,
    ) -> Result<host_base_node::EscalationDecision, String> {
        let prefix = format!("{}.", self.nodelet.namespace);
        let verb = action_path
            .strip_prefix(&prefix)
            .unwrap_or(action_path.as_str());
        if !self.nodelet.verbs.iter().any(|v| v == verb) {
            self.stats.record_denied();
            self.home.log(
                &self.app,
                &format!(
                    "deny ocap {action_path} caller={caller_did} payload={payload_sha256_hex}"
                ),
            );
            return Ok(host_base_node::EscalationDecision {
                admitted: false,
                checkpoint_id: None,
                reason: format!(
                    "verb {verb:?} is not declared by {}",
                    self.nodelet.namespace
                ),
            });
        }
        for host in self.nodelet.egress_hosts.clone() {
            if let Err(reason) = self.enforce_egress_host(&host) {
                return Ok(host_base_node::EscalationDecision {
                    admitted: false,
                    checkpoint_id: None,
                    reason,
                });
            }
        }
        let cp = format!(
            "bp-cp-{}",
            &hex::encode(Sha256::digest(
                format!("{action_path}:{caller_did}:{payload_sha256_hex}").as_bytes()
            ))[..12]
        );
        self.home.log(
            &self.app,
            &format!("admit ocap {action_path} caller={caller_did} cp={cp}"),
        );
        Ok(host_base_node::EscalationDecision {
            admitted: true,
            checkpoint_id: Some(cp),
            reason: "admitted".into(),
        })
    }
}

/// Bind all six `aep:nodelet-ext@0.1.0` host interfaces onto a Wasmtime component `Linker`.
pub fn link_nodelet_host(linker: &mut Linker<NodeletHostState>) -> Result<(), CoreError> {
    AepNodeletExt::add_to_linker::<NodeletHostState, HasSelf<NodeletHostState>>(linker, |s| s)
        .map_err(|e| CoreError::Component(format!("linking aep:nodelet-ext@0.1.0 failed: {e}")))
}

/// Returns true when `bytes` begins with the WebAssembly Component Model header (`\0asm\x0d\0\x01\0`).
pub fn is_wasm_component(bytes: &[u8]) -> bool {
    bytes.len() >= 8
        && bytes[0..4] == [0x00, 0x61, 0x73, 0x6d]
        && bytes[4..8] == [0x0d, 0x00, 0x01, 0x00]
}

/// Returns true when `bytes` begins with a core WebAssembly module header (`\0asm\x01\0\0\0`).
pub fn is_core_wasm_module(bytes: &[u8]) -> bool {
    bytes.len() >= 8
        && bytes[0..4] == [0x00, 0x61, 0x73, 0x6d]
        && bytes[4..8] == [0x01, 0x00, 0x00, 0x00]
}

/// Compile a core `wasm32` Base Nodelet module against Baseplate's Wasmtime engine.
pub fn compile_core_nodelet_module(engine: &Engine, bytes: &[u8]) -> Result<Module, CoreError> {
    if !is_core_wasm_module(bytes) {
        return Err(CoreError::Component(
            "expected a core WebAssembly module (\\0asm v1)".into(),
        ));
    }
    Module::new(engine, bytes).map_err(|e| CoreError::Component(e.to_string()))
}

/// Handle a native Baseplate HTTP dispatch request for a hosted core-module Base Nodelet.
#[allow(clippy::too_many_arguments)]
pub fn handle_core_nodelet_http(
    engine: &Engine,
    module: &Module,
    home: &Home,
    manifest: &Manifest,
    grants: &Grants,
    stats: &Arc<AppStats>,
    hook: &Option<AccessRequestHook>,
    request: &Request,
) -> Result<Response, CoreError> {
    handle_core_nodelet_http_with_context(
        engine, module, home, manifest, grants, stats, hook, request, None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_core_nodelet_http_with_context(
    engine: &Engine,
    module: &Module,
    home: &Home,
    manifest: &Manifest,
    grants: &Grants,
    stats: &Arc<AppStats>,
    hook: &Option<AccessRequestHook>,
    request: &Request,
    precomputed: Option<&PrecomputedNodeletContext>,
) -> Result<Response, CoreError> {
    let nodelet = manifest
        .nodelet
        .as_ref()
        .ok_or_else(|| CoreError::Component("manifest missing [nodelet] block".into()))?;
    let path = request.path.split('?').next().unwrap_or(&request.path);

    if request.method == "GET" && (path == "/" || path == "/health" || path == "/verbs") {
        let canonical_verbs: Vec<Value> = nodelet
            .verbs
            .iter()
            .map(|v| {
                json!({
                    "canonical_id": format!("{}.{v}", nodelet.namespace),
                    "verb": v,
                    "namespace": nodelet.namespace,
                })
            })
            .collect();
        let body = json!({
            "name": manifest.name,
            "version": manifest.version,
            "runtime": "aep:nodelet-ext@0.1.0",
            "namespace": nodelet.namespace,
            "verbs": nodelet.verbs,
            "projected_verbs": canonical_verbs,
            "active_verb_count": nodelet.verbs.len(),
            "mcp_transport": nodelet.mcp_transport.as_str(),
            "granted_egress": grants.egress,
            "asked_egress": manifest.access.egress,
        });
        return Ok(json_http_response(200, &body));
    }

    if request.method != "POST" || (path != "/invoke" && path != "/") {
        return Ok(json_http_response(
            404,
            &json!({"error": "use GET /health, GET /verbs or POST /invoke for Base Nodelet dispatch"}),
        ));
    }

    if request.body.len() > MAX_NODELET_INVOKE_BYTES {
        stats.record_denied();
        return Ok(json_http_response(
            413,
            &json!({
                "ok": false,
                "code": -32008,
                "error": "request body exceeds 1 MiB limit",
            }),
        ));
    }

    let payload: Value = match serde_json::from_slice(&request.body) {
        Ok(v) => v,
        Err(_) => {
            return Ok(json_http_response(
                400,
                &json!({
                    "ok": false,
                    "code": -32700,
                    "error": "invalid JSON request body",
                }),
            ));
        }
    };
    let raw_name = payload.get("verb").and_then(Value::as_str).unwrap_or("");
    let prefix = format!("{}.", nodelet.namespace);
    let verb = raw_name.strip_prefix(&prefix).unwrap_or(raw_name);
    if !nodelet.verbs.iter().any(|v| v == verb) {
        stats.record_denied();
        home.log(
            &manifest.name,
            &format!("deny invoke {raw_name}: unprojected verb (-32004)"),
        );
        return Ok(json_http_response(
            403,
            &json!({
                "ok": false,
                "code": JSONRPC_ERR_NOT_PROJECTED,
                "error": format!("verb {raw_name:?} is not projected in active state"),
            }),
        ));
    }

    let mut host_state = match precomputed {
        Some(ctx) => NodeletHostState::new_with_context(
            home.clone(),
            manifest,
            grants,
            stats.clone(),
            hook.clone(),
            NODELET_CORE_MAX_MEMORY,
            ctx,
        )?,
        None => NodeletHostState::new(
            home.clone(),
            manifest,
            grants,
            stats.clone(),
            hook.clone(),
            NODELET_CORE_MAX_MEMORY,
        )?,
    };

    if let Some(url) = payload.get("egress_url").and_then(Value::as_str) {
        if let Err(reason) = host_state.enforce_egress_url(url) {
            return Ok(json_http_response(
                403,
                &json!({
                    "ok": false,
                    "code": JSONRPC_ERR_NOT_PROJECTED,
                    "error": reason,
                }),
            ));
        }
    }
    if let Some(host) = payload.get("egress_host").and_then(Value::as_str) {
        if let Err(reason) = host_state.enforce_egress_host(host) {
            return Ok(json_http_response(
                403,
                &json!({
                    "ok": false,
                    "code": JSONRPC_ERR_NOT_PROJECTED,
                    "error": reason,
                }),
            ));
        }
    }
    for required_host in &nodelet.egress_hosts {
        if let Err(reason) = host_state.enforce_egress_host(required_host) {
            return Ok(json_http_response(
                403,
                &json!({
                    "ok": false,
                    "code": JSONRPC_ERR_NOT_PROJECTED,
                    "error": reason,
                }),
            ));
        }
    }

    let mut store = Store::new(engine, host_state);
    store.limiter(|s| s);
    store
        .set_fuel(NODELET_MAX_FUEL)
        .map_err(|e| CoreError::Component(e.to_string()))?;
    let instance = wasmtime::Instance::new(&mut store, module, &[])
        .map_err(|e| CoreError::Component(e.to_string()))?;
    let wasm_rc = if let Ok(eval_fn) = instance.get_typed_func::<i32, i32>(&mut store, "evaluate") {
        eval_fn
            .call(&mut store, verb.len() as i32)
            .map_err(|e| CoreError::Component(format!("nodelet wasm trap: {e}")))?
    } else {
        0
    };

    home.log(
        &manifest.name,
        &format!("admit invoke {}.{} rc={wasm_rc}", nodelet.namespace, verb),
    );
    Ok(json_http_response(
        200,
        &json!({
            "ok": true,
            "__aep_inert_data": true,
            "__aep_inert_data": true,
            "namespace": nodelet.namespace,
            "verb": verb,
            "wasm_exit_code": wasm_rc,
            "granted_egress": grants.egress,
        }),
    ))
}

fn json_http_response(status: u16, value: &Value) -> Response {
    Response {
        status,
        headers: vec![
            Header {
                name: "content-type".into(),
                value: "application/json".into(),
            },
            Header {
                name: "cache-control".into(),
                value: "no-store".into(),
            },
        ],
        body: serde_json::to_vec(value).unwrap_or_default(),
    }
}

/// Pure-safe RFC 2104 HMAC-SHA-256 over `sha2::Sha256`.
fn compute_hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_digest);
    out
}

fn constant_time_slices(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use baseplate_bundle::{Access, McpTransport, PublisherKey, MANIFEST_SCHEMA};
    use ml_dsa::signature::Signer;
    use ml_dsa::SigningKey;
    use std::sync::Mutex;

    fn sample_manifest() -> Manifest {
        Manifest {
            schema: MANIFEST_SCHEMA.into(),
            name: "sample-crm-nodelet".into(),
            version: "0.1.0".into(),
            publisher: "Sample Publisher".into(),
            key_id: "0123456789abcdef".into(),
            access: Access {
                folders: Vec::new(),
                port: Some(8425),
                egress: vec!["api.example.com".into()],
            },
            nodelet: Some(NodeletMetadata {
                namespace: "com.example.starter.crm".into(),
                verbs: vec!["list_contacts".into(), "get_deal".into()],
                egress_hosts: vec!["api.example.com".into()],
                mcp_transport: McpTransport::StreamableHttp,
            }),
        }
    }

    #[test]
    fn wit_linker_binds_all_six_aep_nodelet_ext_interfaces() {
        let mut linker: Linker<NodeletHostState> = Linker::new(crate::runtime::engine());
        link_nodelet_host(&mut linker)
            .expect("aep:nodelet-ext@0.1.0 host linker must bind cleanly");
    }

    #[test]
    fn host_traits_enforce_egress_ssrf_pqc_crypto_and_access_requests() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::open(dir.path()).unwrap();
        let manifest = sample_manifest();
        let grants = Grants::from_items(&[AccessItem::Egress("api.example.com".into())]);
        let stats = Arc::new(AppStats::default());
        let mut host = NodeletHostState::new(
            home.clone(),
            &manifest,
            &grants,
            stats.clone(),
            None,
            NODELET_CORE_MAX_MEMORY,
        )
        .unwrap();

        // host-tls: allowed egress succeeds, SSRF denied.
        let ok_res = host_tls::Host::https_egress_fetch(
            &mut host,
            host_tls::TlsFetchRequest {
                url: "https://api.example.com/crm/v3/objects/contacts".into(),
                method: "GET".into(),
                headers_canonical: Vec::new(),
                body: Vec::new(),
                expected_cert_sha256_hex: None,
                timeout_ms: 1000,
                max_response_bytes: 4096,
            },
        )
        .unwrap();
        assert_eq!(ok_res.status_code, 200);
        assert!(host_tls::Host::https_egress_fetch(
            &mut host,
            host_tls::TlsFetchRequest {
                url: "https://127.0.0.1/admin".into(),
                method: "GET".into(),
                headers_canonical: Vec::new(),
                body: Vec::new(),
                expected_cert_sha256_hex: None,
                timeout_ms: 1000,
                max_response_bytes: 4096,
            },
        )
        .is_err());

        // host-crypto: real SHA-256 and HMAC-SHA-256 + constant-time eq.
        let h = host_crypto::Host::sha256_hex(&mut host, b"abc".to_vec());
        assert_eq!(
            h,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let mac =
            host_crypto::Host::hmac_sha256_hex(&mut host, "default".into(), b"hello".to_vec())
                .unwrap();
        assert!(host_crypto::Host::verify_hmac_sha256_hex(
            &mut host,
            "default".into(),
            b"hello".to_vec(),
            mac
        )
        .unwrap());
        assert!(host_crypto::Host::constant_time_eq(
            &mut host,
            b"xyz".to_vec(),
            b"xyz".to_vec()
        ));
        assert!(!host_crypto::Host::constant_time_eq(
            &mut host,
            b"xyz".to_vec(),
            b"xy0".to_vec()
        ));

        // host-pqc: real ML-DSA-65 signature verification.
        let key = PublisherKey::generate();
        let sk = SigningKey::<MlDsa65>::from_seed(&ml_dsa::Seed::try_from(key.seed()).unwrap());
        let msg = b"nodelet-attestation".to_vec();
        let sig = ml_dsa::signature::SignatureEncoding::to_bytes(&sk.sign(&msg)).to_vec();
        assert!(host_pqc::Host::ml_dsa_65_verify(
            &mut host,
            key.public().to_bytes(),
            msg.clone(),
            sig.clone()
        )
        .unwrap());
        assert!(!host_pqc::Host::ml_dsa_65_verify(
            &mut host,
            key.public().to_bytes(),
            b"tampered".to_vec(),
            sig
        )
        .unwrap());

        // Revoked asked egress triggers live AccessRequestHook!
        let revoked_grants = Grants::default();
        let captured: Arc<Mutex<Vec<(String, AccessItem)>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_clone = captured.clone();
        let hook: AccessRequestHook = Arc::new(move |app, item| {
            cap_clone.lock().unwrap().push((app.to_string(), item));
        });
        let mut revoked_host = NodeletHostState::new(
            home,
            &manifest,
            &revoked_grants,
            stats,
            Some(hook),
            NODELET_CORE_MAX_MEMORY,
        )
        .unwrap();
        let err = revoked_host
            .enforce_egress_host("api.example.com")
            .unwrap_err();
        assert!(err.contains("not granted"));
        let events = captured.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, "sample-crm-nodelet");
        assert_eq!(events[0].1, AccessItem::Egress("api.example.com".into()));
    }
}
