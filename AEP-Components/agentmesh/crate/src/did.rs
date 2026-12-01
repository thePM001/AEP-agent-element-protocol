//! W3C DID Core v1.0 `did:aep` documents, cryptographic signing/verification
//! (Ed25519 via `ring` and ML-DSA-65 via `aep-lattice-crypto`), key rotation,
//! deactivation and atomic local `DidRegistry`.
//!
//! Canonical JSON serialization sorts object keys recursively so Rust and TypeScript
//! (`@aep/identity`) verify each other's `did:aep` documents byte-for-byte.

use crate::tls::{
    configured_trust_domain, expected_spiffe_uri, write_secret_pem, TlsIdentityError,
};
use aep_lattice_crypto::{mldsa65_sign_detached, mldsa65_verify_detached, SignKeypair};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as RingKeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub const W3C_DID_CONTEXT: &str = "https://www.w3.org/ns/did/v1";
pub const DEFAULT_DID_FUTURE_SKEW_SECS: u64 = 300;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationMethod {
    pub id: String,
    #[serde(rename = "type")]
    pub key_type: String,
    pub controller: String,
    pub public_key_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DidProof {
    #[serde(rename = "type")]
    pub proof_type: String,
    pub algorithm: String,
    pub verification_method: String,
    pub created_unix: u64,
    pub signature_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_signature_b64: Option<String>,
}

/// W3C DID Core v1.0 compatible `did:aep` document with backward-compatible fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DidDocument {
    #[serde(rename = "@context", default = "default_did_context")]
    pub context: Vec<String>,
    pub id: String,
    #[serde(default)]
    pub controller: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also_known_as: Vec<String>,
    pub verification_key_hex: String,
    #[serde(default)]
    pub verification_method: Vec<VerificationMethod>,
    #[serde(default)]
    pub authentication: Vec<String>,
    #[serde(default)]
    pub assertion_method: Vec<String>,
    pub capabilities: Vec<String>,
    pub service_endpoints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtls_cert_fingerprint: Option<String>,
    #[serde(default)]
    pub created_at_unix: u64,
    #[serde(default)]
    pub updated_at_unix: u64,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<DidProof>,
}

fn default_did_context() -> Vec<String> {
    vec![W3C_DID_CONTEXT.to_string()]
}

/// Explicit trust anchors required to accept a `did:aep` document (DENY on miss).
#[derive(Debug, Default, Clone)]
pub struct DidTrustAnchors {
    /// Pinned controller/agent keys: map of `did` (or `agent_id`) -> raw public key bytes.
    pub pinned_keys: BTreeMap<String, Vec<u8>>,
    /// Trusted issuer public keys (Ed25519 32-byte raw or ML-DSA-65) keyed by `issuer_id`.
    pub trusted_issuers: BTreeMap<String, Vec<u8>>,
    /// Revoked DIDs (full `did:aep:...` IDs).
    pub revoked_dids: BTreeSet<String>,
}

impl DidTrustAnchors {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn pin_key(&mut self, did_or_agent: impl Into<String>, public_key: Vec<u8>) {
        self.pinned_keys.insert(did_or_agent.into(), public_key);
    }

    pub fn add_trusted_issuer(&mut self, issuer_id: impl Into<String>, public_key: Vec<u8>) {
        self.trusted_issuers.insert(issuer_id.into(), public_key);
    }

    pub fn revoke_did(&mut self, did: impl Into<String>) {
        self.revoked_dids.insert(did.into());
    }
}

/// Recursively sort JSON object keys for canonical cross-language signing parity.
pub fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut ordered = Map::new();
            for k in keys {
                if let Some(v) = map.get(k) {
                    ordered.insert(k.clone(), canonicalize_json(v));
                }
            }
            Value::Object(ordered)
        }
        other => other.clone(),
    }
}

/// Canonical JSON string of `doc` with `proof` omitted, matching TypeScript `serializeDidForSigning`.
pub fn canonical_did_signing_payload(doc: &DidDocument) -> Result<String, TlsIdentityError> {
    let mut unsigned = doc.clone();
    unsigned.proof = None;
    let val = serde_json::to_value(&unsigned)
        .map_err(|e| TlsIdentityError::Other(format!("serialize did value: {e}")))?;
    let canon = canonicalize_json(&val);
    serde_json::to_string(&canon)
        .map_err(|e| TlsIdentityError::Other(format!("serialize canonical did: {e}")))
}

/// Generate a fresh Ed25519 keypair returning `(pkcs8_der, raw_32_byte_public_key)`.
pub fn generate_ed25519_keypair() -> Result<(Vec<u8>, Vec<u8>), TlsIdentityError> {
    let rng = SystemRandom::new();
    let doc = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| TlsIdentityError::Other("failed to generate Ed25519 keypair".into()))?;
    let kp = Ed25519KeyPair::from_pkcs8(doc.as_ref())
        .map_err(|_| TlsIdentityError::Other("failed to load generated Ed25519 PKCS#8".into()))?;
    Ok((doc.as_ref().to_vec(), kp.public_key().as_ref().to_vec()))
}

/// Parse `did:aep:<agent_id>` or `did:aep:<trust_domain>:<agent_id>` returning `(trust_domain, agent_id)`.
pub fn parse_did_aep(did: &str) -> Result<(String, String), TlsIdentityError> {
    let rest = did
        .strip_prefix("did:aep:")
        .ok_or_else(|| TlsIdentityError::Other(format!("invalid did:aep prefix '{did}'")))?;
    if rest.is_empty() {
        return Err(TlsIdentityError::Other("empty did:aep identifier".into()));
    }
    if let Some((td, agent)) = rest.split_once(':') {
        if td.is_empty() || agent.is_empty() || agent.contains(':') {
            return Err(TlsIdentityError::Other(format!(
                "malformed did:aep identifier '{did}'"
            )));
        }
        Ok((td.to_string(), agent.to_string()))
    } else {
        Ok((configured_trust_domain(), rest.to_string()))
    }
}

/// Construct an unsigned W3C `did:aep` document. Call [`sign_did_ed25519`] or
/// [`sign_did_mldsa65`] to attach a verifiable cryptographic proof.
pub fn build_did_document(
    agent_id: &str,
    public_key: &[u8],
    key_type: &str,
    capabilities: Vec<String>,
    service_endpoints: Vec<String>,
    mtls_cert_fingerprint: Option<String>,
    now_unix: u64,
) -> DidDocument {
    let trust_domain = configured_trust_domain();
    let id = format!("did:{}:{agent_id}", crate::DID_METHOD);
    let vm_id = format!("{id}#key-1");
    let pk_hex = hex::encode(public_key);
    let spiffe_uri = expected_spiffe_uri(&trust_domain, agent_id, false);
    DidDocument {
        context: default_did_context(),
        id: id.clone(),
        controller: id.clone(),
        also_known_as: vec![spiffe_uri],
        verification_key_hex: pk_hex.clone(),
        verification_method: vec![VerificationMethod {
            id: vm_id.clone(),
            key_type: key_type.to_string(),
            controller: id,
            public_key_hex: pk_hex,
        }],
        authentication: vec![vm_id.clone()],
        assertion_method: vec![vm_id],
        capabilities,
        service_endpoints,
        mtls_cert_fingerprint,
        created_at_unix: now_unix,
        updated_at_unix: now_unix,
        revoked: false,
        proof: None,
    }
}

/// Sign `doc` with an Ed25519 PKCS#8 private key (and optional Ed25519 issuer countersignature).
pub fn sign_did_ed25519(
    doc: &mut DidDocument,
    agent_pkcs8_der: &[u8],
    issuer: Option<(&str, &[u8])>,
    now_unix: u64,
) -> Result<(), TlsIdentityError> {
    let kp = Ed25519KeyPair::from_pkcs8(agent_pkcs8_der)
        .map_err(|_| TlsIdentityError::Other("invalid Ed25519 PKCS#8 private key".into()))?;
    let expected_hex = hex::encode(kp.public_key().as_ref());
    if doc.verification_key_hex != expected_hex {
        return Err(TlsIdentityError::Other(
            "DID verification_key_hex does not match signing Ed25519 key".into(),
        ));
    }
    let payload = canonical_did_signing_payload(doc)?;
    let sig = kp.sign(payload.as_bytes());
    let (issuer_id, issuer_signature_b64) = match issuer {
        Some((iid, issuer_pkcs8)) => {
            let ikp = Ed25519KeyPair::from_pkcs8(issuer_pkcs8).map_err(|_| {
                TlsIdentityError::Other("invalid issuer Ed25519 PKCS#8 private key".into())
            })?;
            let isig = ikp.sign(payload.as_bytes());
            (Some(iid.to_string()), Some(B64.encode(isig.as_ref())))
        }
        None => (None, None),
    };
    let vm = doc
        .authentication
        .first()
        .cloned()
        .unwrap_or_else(|| format!("{}#key-1", doc.id));
    doc.proof = Some(DidProof {
        proof_type: "Ed25519Signature2020".into(),
        algorithm: "ed25519".into(),
        verification_method: vm,
        created_unix: now_unix,
        signature_b64: B64.encode(sig.as_ref()),
        issuer_id,
        issuer_signature_b64,
    });
    Ok(())
}

/// Sign `doc` with an ML-DSA-65 signing keypair (post-quantum FIPS 204).
pub fn sign_did_mldsa65(
    doc: &mut DidDocument,
    signer: &SignKeypair,
    now_unix: u64,
) -> Result<(), TlsIdentityError> {
    let payload = canonical_did_signing_payload(doc)?;
    let sig = mldsa65_sign_detached(payload.as_bytes(), signer)
        .map_err(|e| TlsIdentityError::Other(format!("ML-DSA-65 DID sign failed: {e}")))?;
    let vm = doc
        .authentication
        .first()
        .cloned()
        .unwrap_or_else(|| format!("{}#key-1", doc.id));
    doc.proof = Some(DidProof {
        proof_type: "MlDsa65Signature2026".into(),
        algorithm: "ml-dsa-65".into(),
        verification_method: vm,
        created_unix: now_unix,
        signature_b64: B64.encode(&sig),
        issuer_id: None,
        issuer_signature_b64: None,
    });
    Ok(())
}

fn verify_sig_by_alg(alg: &str, pubkey: &[u8], payload: &[u8], sig: &[u8]) -> bool {
    match alg {
        "ed25519" => UnparsedPublicKey::new(&ED25519, pubkey)
            .verify(payload, sig)
            .is_ok(),
        "ml-dsa-65" => mldsa65_verify_detached(payload, sig, pubkey).is_ok(),
        _ => false,
    }
}

/// Verify a signed `did:aep` document against explicit `anchors` at `now_unix` (DENY on miss).
pub fn verify_did_document(
    doc: &DidDocument,
    anchors: &DidTrustAnchors,
    now_unix: u64,
) -> Result<(), TlsIdentityError> {
    let (_, agent_id) = parse_did_aep(&doc.id)?;
    if doc.revoked || anchors.revoked_dids.contains(&doc.id) {
        return Err(TlsIdentityError::Other(format!(
            "DID '{}' is revoked/deactivated",
            doc.id
        )));
    }
    if doc.created_at_unix > now_unix.saturating_add(DEFAULT_DID_FUTURE_SKEW_SECS) {
        return Err(TlsIdentityError::Other(format!(
            "DID '{}' created_at_unix exceeds allowed future skew",
            doc.id
        )));
    }
    let proof = doc.proof.as_ref().ok_or_else(|| {
        TlsIdentityError::Other(format!("DID '{}' missing cryptographic proof", doc.id))
    })?;
    let doc_pub = hex::decode(&doc.verification_key_hex)
        .map_err(|e| TlsIdentityError::Other(format!("invalid verification_key_hex: {e}")))?;
    if doc_pub.is_empty() {
        return Err(TlsIdentityError::Other("empty verification key".into()));
    }
    let sig_bytes = B64
        .decode(&proof.signature_b64)
        .map_err(|e| TlsIdentityError::Other(format!("invalid proof signature_b64: {e}")))?;
    let payload = canonical_did_signing_payload(doc)?;

    // Self-signature check over canonical document.
    if !verify_sig_by_alg(&proof.algorithm, &doc_pub, payload.as_bytes(), &sig_bytes) {
        return Err(TlsIdentityError::Other(format!(
            "DID '{}' self-signature verification failed",
            doc.id
        )));
    }

    // Trust-anchor check (DENY on miss): either pinned controller key OR trusted issuer countersignature.
    let pinned_match = anchors
        .pinned_keys
        .get(&doc.id)
        .or_else(|| anchors.pinned_keys.get(&agent_id))
        .is_some_and(|pinned| pinned.as_slice() == doc_pub.as_slice());

    let issuer_match = match (&proof.issuer_id, &proof.issuer_signature_b64) {
        (Some(iid), Some(isig_b64)) => {
            if let (Some(issuer_pub), Ok(isig)) =
                (anchors.trusted_issuers.get(iid), B64.decode(isig_b64))
            {
                verify_sig_by_alg(&proof.algorithm, issuer_pub, payload.as_bytes(), &isig)
            } else {
                false
            }
        }
        _ => false,
    };

    if !pinned_match && !issuer_match {
        return Err(TlsIdentityError::Other(format!(
            "DID '{}' rejected: no matching pinned key or trusted issuer anchor (DENY on miss)",
            doc.id
        )));
    }
    Ok(())
}

/// Rotate the key inside a `did:aep` document and re-sign with the new Ed25519 key.
const ED25519_VM_TYPE: &str = "Ed25519VerificationKey2020";

pub fn rotate_did_key_ed25519(
    doc: &mut DidDocument,
    new_pkcs8_der: &[u8],
    issuer: Option<(&str, &[u8])>,
    now_unix: u64,
) -> Result<(), TlsIdentityError> {
    if doc.revoked {
        return Err(TlsIdentityError::Other(
            "cannot rotate key on a deactivated DID".into(),
        ));
    }
    let kp = Ed25519KeyPair::from_pkcs8(new_pkcs8_der)
        .map_err(|_| TlsIdentityError::Other("invalid new Ed25519 PKCS#8 key".into()))?;
    let new_hex = hex::encode(kp.public_key().as_ref());
    let next_idx = doc.verification_method.len().saturating_add(1);
    let vm_id = format!("{}#key-{next_idx}", doc.id);
    doc.verification_key_hex = new_hex.clone();
    doc.verification_method.push(VerificationMethod {
        id: vm_id.clone(),
        key_type: ED25519_VM_TYPE.into(),
        controller: doc.controller.clone(),
        public_key_hex: new_hex,
    });
    doc.authentication = vec![vm_id.clone()];
    doc.assertion_method = vec![vm_id];
    doc.updated_at_unix = now_unix;
    sign_did_ed25519(doc, new_pkcs8_der, issuer, now_unix)
}

/// Deactivate a `did:aep` document and re-sign the deactivated state.
pub fn deactivate_did_ed25519(
    doc: &mut DidDocument,
    pkcs8_der: &[u8],
    issuer: Option<(&str, &[u8])>,
    now_unix: u64,
) -> Result<(), TlsIdentityError> {
    doc.revoked = true;
    doc.updated_at_unix = now_unix;
    sign_did_ed25519(doc, pkcs8_der, issuer, now_unix)
}

/// File-backed local registry of `did:aep` documents under `<data_dir>/agentmesh/dids/`.
#[derive(Debug, Clone)]
pub struct DidRegistry {
    dir: PathBuf,
}

impl DidRegistry {
    pub fn in_data_dir(data_dir: &Path) -> Self {
        Self {
            dir: data_dir.join("agentmesh").join("dids"),
        }
    }

    fn validate_agent_filename(agent_id: &str) -> Result<(), TlsIdentityError> {
        if agent_id.is_empty()
            || agent_id.len() > 128
            || !agent_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            || agent_id.contains("..")
        {
            return Err(TlsIdentityError::Other(format!(
                "invalid agent_id for DID registry: '{agent_id}'"
            )));
        }
        Ok(())
    }

    pub fn path_for(&self, agent_id: &str) -> Result<PathBuf, TlsIdentityError> {
        Self::validate_agent_filename(agent_id)?;
        Ok(self.dir.join(format!("{agent_id}.did.json")))
    }

    pub fn save(&self, doc: &DidDocument) -> Result<PathBuf, TlsIdentityError> {
        let (_, agent_id) = parse_did_aep(&doc.id)?;
        let path = self.path_for(&agent_id)?;
        let text = serde_json::to_string_pretty(doc)
            .map_err(|e| TlsIdentityError::Other(format!("serialize DID document: {e}")))?;
        write_secret_pem(&path, &format!("{text}\n"))?;
        Ok(path)
    }

    pub fn load(&self, agent_id: &str) -> Result<DidDocument, TlsIdentityError> {
        let path = self.path_for(agent_id)?;
        let raw = fs::read_to_string(&path)?;
        serde_json::from_str::<DidDocument>(&raw)
            .map_err(|e| TlsIdentityError::Other(format!("parse DID document: {e}")))
    }

    pub fn resolve_verified(
        &self,
        agent_id: &str,
        anchors: &DidTrustAnchors,
        now_unix: u64,
    ) -> Result<DidDocument, TlsIdentityError> {
        let doc = self.load(agent_id)?;
        verify_did_document(&doc, anchors, now_unix)?;
        Ok(doc)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use aep_lattice_crypto::generate_sign_keypair;

    #[test]
    fn signed_did_ed25519_verify_rotate_deactivate_and_deny_untrusted() {
        let (agent_sk, agent_pk) = generate_ed25519_keypair().expect("agent kp");
        let (issuer_sk, issuer_pk) = generate_ed25519_keypair().expect("issuer kp");
        let now = 1_750_000_000u64;

        let mut doc = build_did_document(
            "AG-DID-1",
            &agent_pk,
            "Ed25519VerificationKey2020",
            vec!["dock.frame".into()],
            vec!["tls://127.0.0.1:28426".into()],
            Some("a".repeat(64)),
            now,
        );
        sign_did_ed25519(&mut doc, &agent_sk, Some(("mesh-ca", &issuer_sk)), now).expect("sign");

        // Empty trust anchors DENY on miss.
        let empty = DidTrustAnchors::new();
        assert!(verify_did_document(&doc, &empty, now).is_err());

        // Trusted issuer passes.
        let mut anchors = DidTrustAnchors::new();
        anchors.add_trusted_issuer("mesh-ca", issuer_pk);
        verify_did_document(&doc, &anchors, now).expect("trusted issuer verifies");

        // Tampering fails verification.
        let mut tampered = doc.clone();
        tampered.capabilities.push("admin:all".into());
        assert!(verify_did_document(&tampered, &anchors, now).is_err());

        // Key rotation succeeds and re-verifies.
        let (new_sk, _) = generate_ed25519_keypair().expect("new kp");
        rotate_did_key_ed25519(&mut doc, &new_sk, Some(("mesh-ca", &issuer_sk)), now + 60)
            .expect("rotate");
        verify_did_document(&doc, &anchors, now + 60).expect("rotated verifies");
        assert_eq!(doc.verification_method.len(), 2);

        // Deactivation causes verification to DENY.
        deactivate_did_ed25519(&mut doc, &new_sk, Some(("mesh-ca", &issuer_sk)), now + 120)
            .expect("deactivate");
        assert!(verify_did_document(&doc, &anchors, now + 120).is_err());
    }

    #[test]
    fn signed_did_mldsa65_and_registry_roundtrip() {
        let kp = generate_sign_keypair();
        let now = 1_750_000_000u64;
        let mut doc = build_did_document(
            "AG-PQ-1",
            &kp.public,
            "MlDsa65VerificationKey2026",
            vec!["ucb.ingress".into()],
            vec![],
            None,
            now,
        );
        sign_did_mldsa65(&mut doc, &kp, now).expect("mldsa sign");

        let mut anchors = DidTrustAnchors::new();
        anchors.pin_key("AG-PQ-1", kp.public.clone());
        let dir = tempfile::tempdir().expect("tempdir");
        let reg = DidRegistry::in_data_dir(dir.path());
        reg.save(&doc).expect("save");
        let loaded = reg
            .resolve_verified("AG-PQ-1", &anchors, now)
            .expect("resolve");
        assert_eq!(loaded.id, "did:aep:AG-PQ-1");
    }
}
