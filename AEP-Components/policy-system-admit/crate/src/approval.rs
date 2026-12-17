use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Default validity window (5 minutes) for ML-DSA-65 signed operator approvals.
pub const DEFAULT_OPERATOR_APPROVAL_TTL_MS: i64 = 300_000;
/// Maximum allowed forward clock skew (30 seconds) on operator approval timestamps.
pub const MAX_APPROVAL_FUTURE_SKEW_MS: i64 = 30_000;
/// Default maximum tracked `(signer_public_hex, nonce)` entries in the replay cache.
pub const MAX_APPROVAL_REPLAY_ENTRIES: usize = 4_096;

/// Bounded per-signer nonce replay cache keyed by `(lowercase_signer_hex, nonce) -> expires_at_ms`.
#[derive(Clone, Debug)]
pub struct ApprovalReplayCache {
    entries: BTreeMap<(String, String), i64>,
    max_entries: usize,
}

impl Default for ApprovalReplayCache {
    fn default() -> Self {
        Self::new(MAX_APPROVAL_REPLAY_ENTRIES)
    }
}

impl ApprovalReplayCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            max_entries: max_entries.max(1),
        }
    }

    pub fn prune_expired(&mut self, now_ms: i64) {
        self.entries.retain(|_, expires_at| *expires_at > now_ms);
    }

    pub fn record(
        &mut self,
        signer_public_hex: String,
        nonce: String,
        now_ms: i64,
        expires_at_ms: i64,
    ) -> bool {
        self.prune_expired(now_ms);
        let key = (signer_public_hex, nonce);
        if self.entries.contains_key(&key) {
            return false;
        }
        while self.entries.len() >= self.max_entries {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    self.entries.remove(&k);
                }
                None => break,
            }
        }
        self.entries.insert(key, expires_at_ms);
        true
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

pub(super) fn default_replay_cache() -> &'static Mutex<ApprovalReplayCache> {
    static CACHE: OnceLock<Mutex<ApprovalReplayCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(ApprovalReplayCache::default()))
}

pub(super) fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

pub(super) fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    let clean = s.trim();
    if clean.is_empty() || !clean.len().is_multiple_of(2) {
        return Err(String::from("invalid hex length"));
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i]).ok_or_else(|| String::from("invalid hex digit"))?;
        let lo = hex_nibble(bytes[i + 1]).ok_or_else(|| String::from("invalid hex digit"))?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn has_delimiter(s: &str) -> bool {
    s.contains('|') || s.contains('\0')
}

fn operator_approval_signing_bytes(
    action_path: &str,
    agent_id: &str,
    scope: &str,
    issued_at_ms: i64,
    nonce: &str,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(OPERATOR_APPROVAL_DOMAIN.len() + 128);
    msg.extend_from_slice(OPERATOR_APPROVAL_DOMAIN);
    msg.extend_from_slice(b"action_path=");
    msg.extend_from_slice(action_path.as_bytes());
    msg.extend_from_slice(b"|agent_id=");
    msg.extend_from_slice(agent_id.as_bytes());
    msg.extend_from_slice(b"|scope=");
    msg.extend_from_slice(scope.as_bytes());
    msg.extend_from_slice(b"|issued_at_ms=");
    msg.extend_from_slice(issued_at_ms.to_string().as_bytes());
    msg.extend_from_slice(b"|nonce=");
    msg.extend_from_slice(nonce.as_bytes());
    msg
}

/// Sign an operator approval record with ML-DSA-65 bound to action_path, agent_id, scope and nonce.
pub fn sign_operator_approval(
    kp: &aep_lattice_crypto::SignKeypair,
    action_path: &str,
    agent_id: &str,
    scope: &str,
    issued_at_ms: i64,
    nonce: &str,
) -> Result<Value, String> {
    if action_path.trim().is_empty()
        || agent_id.trim().is_empty()
        || scope.trim().is_empty()
        || nonce.trim().is_empty()
        || issued_at_ms <= 0
    {
        return Err(String::from(
            "operator approval requires non-empty action_path, agent_id, scope, nonce and positive issued_at_ms",
        ));
    }
    if has_delimiter(action_path)
        || has_delimiter(agent_id)
        || has_delimiter(scope)
        || has_delimiter(nonce)
    {
        return Err(String::from(
            "operator approval fields must not contain '|' or NUL delimiters",
        ));
    }
    let msg = operator_approval_signing_bytes(action_path, agent_id, scope, issued_at_ms, nonce);
    let sig = aep_lattice_crypto::mldsa65_sign_detached(&msg, kp)
        .map_err(|e| format!("operator approval sign failed: {e}"))?;
    Ok(serde_json::json!({
        "action_path": action_path,
        "agent_id": agent_id,
        "scope": scope,
        "issued_at_ms": issued_at_ms,
        "nonce": nonce,
        "signer_public_hex": encode_hex_lower(&kp.public),
        "signature_hex": encode_hex_lower(&sig),
    }))
}

fn verify_operator_approval_inner(
    record: &Value,
    expected_action_path: &str,
    expected_agent_id: &str,
    expected_scope: &str,
    trusted_keys_hex: &[String],
    now_ms: i64,
    ttl_ms: i64,
) -> Result<(String, String, i64), String> {
    if trusted_keys_hex.is_empty() {
        return Err(String::from("no trusted operator approval keys configured"));
    }
    let exp_action = expected_action_path.trim();
    let exp_agent = expected_agent_id.trim();
    if exp_action.is_empty() || exp_agent.is_empty() {
        return Err(String::from(
            "operator approval requires non-empty expected action_path and agent_id",
        ));
    }
    if now_ms <= 0 || ttl_ms <= 0 {
        return Err(String::from(
            "operator approval clock and ttl_ms must be positive",
        ));
    }
    let obj = record
        .as_object()
        .ok_or_else(|| String::from("operator approval record must be a JSON object"))?;
    let action_path = obj
        .get("action_path")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let agent_id = obj
        .get("agent_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let scope = obj
        .get("scope")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let nonce = obj
        .get("nonce")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let issued_at_ms = obj.get("issued_at_ms").and_then(Value::as_i64).unwrap_or(0);
    let signer_hex = obj
        .get("signer_public_hex")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let sig_hex = obj
        .get("signature_hex")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();

    if has_delimiter(action_path)
        || has_delimiter(agent_id)
        || has_delimiter(scope)
        || has_delimiter(nonce)
    {
        return Err(String::from(
            "operator approval fields must not contain '|' or NUL delimiters",
        ));
    }
    if action_path.is_empty() || action_path != exp_action {
        return Err(String::from("operator approval action_path mismatch"));
    }
    if agent_id.is_empty() || agent_id != exp_agent {
        return Err(String::from("operator approval agent_id mismatch"));
    }
    if scope != expected_scope && scope != "*" {
        return Err(String::from("operator approval scope mismatch"));
    }
    if nonce.is_empty() || issued_at_ms <= 0 {
        return Err(String::from(
            "operator approval missing nonce or positive issued_at_ms",
        ));
    }
    if issued_at_ms > now_ms.saturating_add(MAX_APPROVAL_FUTURE_SKEW_MS) {
        return Err(String::from(
            "operator approval issued_at_ms exceeds allowed future skew",
        ));
    }
    let expires_at_ms = issued_at_ms.saturating_add(ttl_ms);
    if now_ms > expires_at_ms {
        return Err(String::from("operator approval has expired"));
    }
    let pk_bytes = decode_hex_bytes(signer_hex)
        .map_err(|_| String::from("operator approval signer_public_hex invalid"))?;
    let trusted = trusted_keys_hex.iter().any(|k| {
        decode_hex_bytes(k)
            .map(|tk| constant_time_eq(&pk_bytes, &tk))
            .unwrap_or(false)
    });
    if !trusted {
        return Err(String::from(
            "operator approval signer is not in trusted operator keys",
        ));
    }
    let sig_bytes = decode_hex_bytes(sig_hex)
        .map_err(|_| String::from("operator approval signature_hex invalid"))?;
    let msg = operator_approval_signing_bytes(action_path, agent_id, scope, issued_at_ms, nonce);
    aep_lattice_crypto::mldsa65_verify_detached(&msg, &sig_bytes, &pk_bytes)
        .map_err(|e| format!("operator approval signature verification failed: {e}"))?;
    Ok((
        encode_hex_lower(&pk_bytes),
        nonce.to_string(),
        expires_at_ms,
    ))
}

/// Verify an ML-DSA-65 signed operator approval record with explicit clock, TTL and optional replay cache.
#[allow(clippy::too_many_arguments)]
pub fn verify_operator_approval_at(
    record: &Value,
    expected_action_path: &str,
    expected_agent_id: &str,
    expected_scope: &str,
    trusted_keys_hex: &[String],
    now_ms: i64,
    ttl_ms: i64,
    replay_cache: Option<&mut ApprovalReplayCache>,
) -> Result<(), String> {
    let (canon_signer, nonce, expires_at_ms) = verify_operator_approval_inner(
        record,
        expected_action_path,
        expected_agent_id,
        expected_scope,
        trusted_keys_hex,
        now_ms,
        ttl_ms,
    )?;
    if let Some(cache) = replay_cache {
        if !cache.record(canon_signer, nonce, now_ms, expires_at_ms) {
            return Err(String::from("operator approval nonce replay detected"));
        }
    }
    Ok(())
}

/// Verify an ML-DSA-65 signed operator approval record against trusted operator keys and live clock.
pub fn verify_operator_approval(
    record: &Value,
    expected_action_path: &str,
    expected_agent_id: &str,
    expected_scope: &str,
    trusted_keys_hex: &[String],
) -> Result<(), String> {
    verify_operator_approval_at(
        record,
        expected_action_path,
        expected_agent_id,
        expected_scope,
        trusted_keys_hex,
        current_unix_ms(),
        DEFAULT_OPERATOR_APPROVAL_TTL_MS,
        None,
    )
}

fn resolve_trusted_operator_keys(input: &PolicySystemCompileInput) -> Vec<String> {
    if !input.trusted_operator_keys.is_empty() {
        return input.trusted_operator_keys.clone();
    }
    std::env::var(ENV_OPERATOR_APPROVAL_KEYS)
        .ok()
        .map(|raw| {
            raw.split([',', '\n', ';'])
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn has_verified_claim(input: &PolicySystemCompileInput, claim: &str) -> bool {
    input.verified_claims.contains(claim)
}

pub(super) fn has_verified_operator_approval(
    input: &PolicySystemCompileInput,
    expected_scope: &str,
    call_accepted: &mut BTreeSet<(String, String)>,
) -> bool {
    let keys = resolve_trusted_operator_keys(input);
    if keys.is_empty() {
        return false;
    }
    let candidate = input
        .operator_approval
        .as_ref()
        .or_else(|| input.event.get("operator_approval"))
        .or_else(|| {
            input
                .event
                .get("payload")
                .and_then(|p| p.get("operator_approval"))
        });
    let Some(record) = candidate else {
        return false;
    };
    let now_ms = input.now_ms.unwrap_or_else(current_unix_ms);
    let ttl_ms = input
        .approval_ttl_ms
        .unwrap_or(DEFAULT_OPERATOR_APPROVAL_TTL_MS);
    let Ok((canon_signer, nonce, expires_at_ms)) = verify_operator_approval_inner(
        record,
        &input.action_path,
        &input.agent_id,
        expected_scope,
        &keys,
        now_ms,
        ttl_ms,
    ) else {
        return false;
    };
    let pair = (canon_signer, nonce);
    if call_accepted.contains(&pair) {
        return true;
    }
    let cache_mutex: &Mutex<ApprovalReplayCache> = match input.approval_replay_cache.as_deref() {
        Some(m) => m,
        None => default_replay_cache(),
    };
    let Ok(mut cache) = cache_mutex.lock() else {
        return false;
    };
    if cache.record(pair.0.clone(), pair.1.clone(), now_ms, expires_at_ms) {
        call_accepted.insert(pair);
        true
    } else {
        false
    }
}
