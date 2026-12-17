//! Cryptographic AgentMesh identity binding for UCB ingress.
//!
//! Replaces dummy `agent_id.as_bytes()` public keys and throwaway per-call X.509 minting
//! with verified signed W3C `did:aep` records backed by real cryptographic public keys.

use aep_agentmesh::did::{
    build_did_document, sign_did_ed25519, verify_did_document, DidDocument, DidRegistry,
    DidTrustAnchors,
};
use aep_agentmesh::tls::now_unix;
use aep_agentmesh::{create_bundle_in, AgentMeshBundle, AgentMeshError};
use aep_wall_set_backpressure::{ClosedWall, DenyReport, CLASS_SECURITY};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

const DID_ANCHOR_CACHE_CAP: usize = 32;

type AnchorStamp = (
    Option<(Option<SystemTime>, u64)>,
    Option<(Option<SystemTime>, u64)>,
);

fn anchor_file_stamp(path: &Path) -> Option<(Option<SystemTime>, u64)> {
    let meta = fs::metadata(path).ok()?;
    Some((meta.modified().ok(), meta.len()))
}

/// Relative path under `AEP_DATA` holding explicit AgentMesh DID trust anchors.
pub const DID_TRUST_ANCHORS_FILE: &str = "agentmesh/did-trust-anchors.json";

/// True when `data_dir` carries explicit DID trust anchors (either in
/// `agentmesh/did-trust-anchors.json` or `did_public_hex` entries inside `ucb-agent-keys.json`).
pub fn has_configured_did_anchors(data_dir: &Path) -> bool {
    if data_dir.join(DID_TRUST_ANCHORS_FILE).is_file() {
        return true;
    }
    if let Ok(text) = fs::read_to_string(data_dir.join(crate::auth::AGENT_KEYS_FILE)) {
        if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
            if let Some(arr) = parsed.get("agents").and_then(Value::as_array) {
                return arr.iter().any(|item| {
                    item.get("did_public_hex")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .is_some_and(|s| !s.is_empty())
                });
            }
        }
    }
    false
}

/// Load trust-anchored Ed25519 DID verification keys from `agentmesh/did-trust-anchors.json`
/// and `ucb-agent-keys.json` (`did_public_hex` field), cached by `(mtime, len)` stamp.
pub fn load_did_trust_anchors(data_dir: &Path) -> DidTrustAnchors {
    let anchors_path = data_dir.join(DID_TRUST_ANCHORS_FILE);
    let keys_path = data_dir.join(crate::auth::AGENT_KEYS_FILE);
    let stamp = (
        anchor_file_stamp(&anchors_path),
        anchor_file_stamp(&keys_path),
    );
    let cache = {
        static CACHE: OnceLock<Mutex<HashMap<PathBuf, (AnchorStamp, DidTrustAnchors)>>> =
            OnceLock::new();
        CACHE.get_or_init(|| Mutex::new(HashMap::new()))
    };
    if let Ok(guard) = cache.lock() {
        if let Some((cached_stamp, anchors)) = guard.get(data_dir) {
            if *cached_stamp == stamp {
                return anchors.clone();
            }
        }
    }
    let anchors = load_did_trust_anchors_uncached(&anchors_path, &keys_path);
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= DID_ANCHOR_CACHE_CAP && !guard.contains_key(data_dir) {
            guard.clear();
        }
        guard.insert(data_dir.to_path_buf(), (stamp, anchors.clone()));
    }
    anchors
}

fn load_did_trust_anchors_uncached(anchors_path: &Path, keys_path: &Path) -> DidTrustAnchors {
    let mut anchors = DidTrustAnchors::new();
    if let Ok(text) = fs::read_to_string(anchors_path) {
        if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
            if let Some(obj) = parsed.get("pinned_keys").and_then(Value::as_object) {
                for (agent_id, val) in obj {
                    if let Some(hex_str) = val.as_str().map(str::trim) {
                        if let Ok(bytes) = hex::decode(hex_str) {
                            anchors.pin_key(agent_id, bytes);
                        }
                    }
                }
            }
            if let Some(arr) = parsed.get("agents").and_then(Value::as_array) {
                for item in arr {
                    let id = item.get("agent_id").and_then(Value::as_str).unwrap_or("");
                    let pk = item
                        .get("did_public_hex")
                        .or_else(|| item.get("public_key_hex"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if !id.is_empty() && !pk.is_empty() {
                        if let Ok(bytes) = hex::decode(pk) {
                            anchors.pin_key(id, bytes);
                        }
                    }
                }
            }
        }
    }
    if let Ok(text) = fs::read_to_string(keys_path) {
        if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
            if let Some(arr) = parsed.get("agents").and_then(Value::as_array) {
                for item in arr {
                    let id = item.get("agent_id").and_then(Value::as_str).unwrap_or("");
                    let pk = item
                        .get("did_public_hex")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if !id.is_empty() && !pk.is_empty() {
                        if let Ok(bytes) = hex::decode(pk) {
                            anchors.pin_key(id, bytes);
                        }
                    }
                }
            }
        }
    }
    anchors
}

/// Enforce live `did:aep` verification against `data_dir` trust anchors.
/// Returns a kernel-shape `DenyReport` when the DID is missing, tampered, expired or revoked.
pub fn enforce_agent_did(data_dir: &Path, agent_id: &str) -> Result<(), DenyReport> {
    let anchors = load_did_trust_anchors(data_dir);
    validate_bundle_present_in(data_dir, agent_id, &anchors).map_err(|reason| {
        DenyReport::from_error_and_closed(
            &format!("did:aep verification refused for {agent_id}: {reason}"),
            &[ClosedWall::with_class(
                "ucb.identity.did",
                reason,
                CLASS_SECURITY,
            )],
        )
    })
}

/// Minimum length of a real cryptographic public key (32 bytes for Ed25519).
const MIN_CRYPTO_PUBLIC_KEY_BYTES: usize = 32;

/// Validate that `public_key` is real cryptographic key material rather than a placeholder
/// or the raw bytes of `agent_id`.
fn validate_real_public_key(agent_id: &str, public_key: &[u8]) -> Result<(), AgentMeshError> {
    if agent_id.trim().is_empty() {
        return Err(AgentMeshError::Identity("agent_id required".into()));
    }
    if public_key.len() < MIN_CRYPTO_PUBLIC_KEY_BYTES || public_key == agent_id.as_bytes() {
        return Err(AgentMeshError::Identity(
            "real cryptographic public key (>= 32 bytes, distinct from agent_id) required".into(),
        ));
    }
    Ok(())
}

/// Issue an AgentMesh bundle in `data_dir` bound to a real cryptographic `public_key`.
pub fn bundle_for_agent_with_key(
    data_dir: &Path,
    agent_id: &str,
    public_key: &[u8],
) -> Result<AgentMeshBundle, AgentMeshError> {
    validate_real_public_key(agent_id, public_key)?;
    create_bundle_in(
        data_dir,
        agent_id,
        public_key,
        vec![
            "lattice.channel".into(),
            "ucb.ingress".into(),
            "task.manifest".into(),
        ],
        now_unix(),
    )
}

/// Register a signed W3C `did:aep` identity for a UCB agent backed by its Ed25519 keypair
/// and optional mTLS certificate DER SHA-256 fingerprint.
pub fn register_agent_did(
    data_dir: &Path,
    agent_id: &str,
    ed25519_pkcs8_der: &[u8],
    ed25519_public: &[u8],
    mtls_cert_fingerprint: Option<String>,
) -> Result<DidDocument, AgentMeshError> {
    validate_real_public_key(agent_id, ed25519_public)?;
    let now = now_unix();
    let mut doc = build_did_document(
        agent_id,
        ed25519_public,
        "Ed25519VerificationKey2020",
        vec![
            "lattice.channel".into(),
            "ucb.ingress".into(),
            "task.manifest".into(),
        ],
        vec![],
        mtls_cert_fingerprint,
        now,
    );
    sign_did_ed25519(&mut doc, ed25519_pkcs8_der, None, now)
        .map_err(|e| AgentMeshError::Identity(e.to_string()))?;
    let reg = DidRegistry::in_data_dir(data_dir);
    reg.save(&doc)
        .map_err(|e| AgentMeshError::Identity(e.to_string()))?;
    Ok(doc)
}

/// Resolve and cryptographically verify an agent's persisted `did:aep` record against
/// explicit `anchors` without minting ephemeral throwaway certificates.
pub fn agentmesh_json_verified(
    data_dir: &Path,
    agent_id: &str,
    anchors: &DidTrustAnchors,
) -> Result<Value, AgentMeshError> {
    if agent_id.trim().is_empty() {
        return Err(AgentMeshError::Identity(
            "agent_id required for AgentMesh binding".into(),
        ));
    }
    let reg = DidRegistry::in_data_dir(data_dir);
    let doc = reg
        .resolve_verified(agent_id, anchors, now_unix())
        .map_err(|e| AgentMeshError::Identity(e.to_string()))?;
    let spiffe_id = doc.also_known_as.first().cloned().unwrap_or_default();
    let mut m = serde_json::Map::new();
    m.insert(
        String::from("agent_id"),
        Value::String(agent_id.to_string()),
    );
    m.insert(String::from("spiffe_id"), Value::String(spiffe_id));
    m.insert(String::from("did"), Value::String(doc.id));
    m.insert(
        String::from("verification_key_hex"),
        Value::String(doc.verification_key_hex),
    );
    if let Some(fp) = doc.mtls_cert_fingerprint {
        m.insert(String::from("mtls_fingerprint"), Value::String(fp));
    }
    Ok(Value::Object(m))
}

/// Verify that `agent_id` has a valid, non-revoked, trust-anchored `did:aep` record in `data_dir`.
pub fn validate_bundle_present_in(
    data_dir: &Path,
    agent_id: &str,
    anchors: &DidTrustAnchors,
) -> Result<(), String> {
    if agent_id.trim().is_empty() {
        return Err("agent_id required for AgentMesh binding".into());
    }
    let reg = DidRegistry::in_data_dir(data_dir);
    let doc = reg.load(agent_id).map_err(|e| e.to_string())?;
    verify_did_document(&doc, anchors, now_unix()).map_err(|e| e.to_string())
}

pub fn validate_bundle_present(agent_id: &str) -> Result<(), String> {
    if agent_id.trim().is_empty() || agent_id == aep_agentmesh::tls::DOCK_SERVER_NAME {
        return Err("valid non-reserved agent_id required for AgentMesh binding".into());
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use aep_agentmesh::did::generate_ed25519_keypair;

    #[test]
    fn ucb_identity_refuses_dummy_key_and_verifies_signed_did() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Dummy agent_id bytes are refused.
        let err = bundle_for_agent_with_key(dir.path(), "AG-UCB-1", b"AG-UCB-1")
            .expect_err("dummy key must fail");
        assert!(err.to_string().contains("real cryptographic public key"));

        // Real Ed25519 key registers and verifies without minting ephemeral certs.
        let (sk, pk) = generate_ed25519_keypair().expect("kp");
        let fp = "b".repeat(64);
        let doc = register_agent_did(dir.path(), "AG-UCB-1", &sk, &pk, Some(fp.clone()))
            .expect("register");
        assert_eq!(doc.id, "did:aep:AG-UCB-1");

        // Untrusted anchors DENY on miss.
        let empty = DidTrustAnchors::new();
        assert!(validate_bundle_present_in(dir.path(), "AG-UCB-1", &empty).is_err());

        // Pinned key verifies cleanly.
        let mut anchors = DidTrustAnchors::new();
        anchors.pin_key("AG-UCB-1", pk.clone());
        validate_bundle_present_in(dir.path(), "AG-UCB-1", &anchors).expect("valid");
        let json = agentmesh_json_verified(dir.path(), "AG-UCB-1", &anchors).expect("json");
        assert_eq!(json["did"], "did:aep:AG-UCB-1");
        assert_eq!(json["verification_key_hex"], hex::encode(&pk));
        assert_eq!(json["mtls_fingerprint"], fp);
    }

    #[test]
    fn aep_perf_001_did_anchor_cache_reloads_on_change() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (sk, pk) = generate_ed25519_keypair().expect("kp");
        register_agent_did(dir.path(), "AG-CACHE", &sk, &pk, None).expect("register");
        let empty = load_did_trust_anchors(dir.path());
        assert!(validate_bundle_present_in(dir.path(), "AG-CACHE", &empty).is_err());
        std::thread::sleep(std::time::Duration::from_millis(15));
        let anchors_path = dir.path().join(DID_TRUST_ANCHORS_FILE);
        std::fs::create_dir_all(anchors_path.parent().expect("parent")).expect("mkdir");
        std::fs::write(
            &anchors_path,
            serde_json::json!({ "pinned_keys": { "AG-CACHE": hex::encode(&pk) } }).to_string(),
        )
        .expect("write anchors");
        let refreshed = load_did_trust_anchors(dir.path());
        validate_bundle_present_in(dir.path(), "AG-CACHE", &refreshed).expect("reloaded");
    }
}
