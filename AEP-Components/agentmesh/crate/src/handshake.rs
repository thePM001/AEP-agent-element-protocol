//! Trust-anchored, replay-safe counterparty handshake verification in Rust
//! backed by AgentMesh ML-DSA-65 public keys (WP6 parity with
//! `AEP-Components/verification/lib/handshake.ts`).

use aep_lattice_crypto::{mldsa65_sign_detached, mldsa65_verify_detached, SignKeypair};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const DEFAULT_MAX_AGE_SECS: u64 = 300;
pub const DEFAULT_MAX_FUTURE_SKEW_SECS: u64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CounterpartyProofBundle {
    pub agent_id: String,
    pub merkle_root: String,
    pub action_count: u64,
    pub timestamp_unix: u64,
    pub merkle_leaf: String,
    pub merkle_proof: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default)]
    pub permitted_actions: Vec<String>,
    #[serde(default)]
    pub signature_hex: String,
}

#[derive(Debug, Default, Clone)]
pub struct HandshakeTrustStore {
    pinned_keys: BTreeMap<String, Vec<u8>>,
}

impl HandshakeTrustStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn pin_agent_key(&mut self, agent_id: impl Into<String>, mldsa_public_key: Vec<u8>) {
        self.pinned_keys.insert(agent_id.into(), mldsa_public_key);
    }

    pub fn pinned_key(&self, agent_id: &str) -> Option<&[u8]> {
        self.pinned_keys.get(agent_id).map(Vec::as_slice)
    }
}

#[derive(Debug, Clone)]
pub struct HandshakePolicy {
    pub now_unix: u64,
    pub max_age_secs: u64,
    pub max_future_skew_secs: u64,
    pub expected_nonce: Option<String>,
    pub required_actions: Vec<String>,
    pub forbidden_actions: Vec<String>,
}

impl HandshakePolicy {
    pub fn at(now_unix: u64) -> Self {
        Self {
            now_unix,
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            max_future_skew_secs: DEFAULT_MAX_FUTURE_SKEW_SECS,
            expected_nonce: None,
            required_actions: Vec::new(),
            forbidden_actions: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeOutcome {
    pub verified: bool,
    pub reasons: Vec<String>,
    pub counterparty_id: Option<String>,
}

fn normalize_action(action: &str) -> String {
    action
        .split_whitespace()
        .collect::<Vec<&str>>()
        .join(" ")
        .to_ascii_uppercase()
}

fn sha256_hex(input: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(input);
    hex::encode(h.finalize())
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Verify a SHA-256 Merkle inclusion proof matching `AEP-Components/evidence-ledger/lib/ledger/merkle.ts`.
pub fn verify_merkle_inclusion(leaf: &str, proof: &[String], expected_root: &str) -> bool {
    if proof.is_empty() {
        return false;
    }
    let root_norm = expected_root
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or_else(|| expected_root.trim());
    if !is_hex64(root_norm) {
        return false;
    }
    let mut acc = sha256_hex(leaf.as_bytes());
    for step in proof {
        let Some((dir, sibling)) = step.split_once(':') else {
            return false;
        };
        if !is_hex64(sibling) {
            return false;
        }
        let sib_lower = sibling.to_ascii_lowercase();
        let combined = match dir {
            "L" => format!("{sib_lower}{acc}"),
            "R" => format!("{acc}{sib_lower}"),
            _ => return false,
        };
        acc = sha256_hex(combined.as_bytes());
    }
    acc.eq_ignore_ascii_case(root_norm)
}

/// Deterministic canonical signing payload covering every bundle field except `signature_hex`.
pub fn canonical_bundle_signing_bytes(bundle: &CounterpartyProofBundle) -> Vec<u8> {
    let mut normalized_actions: Vec<String> = bundle
        .permitted_actions
        .iter()
        .map(|a| normalize_action(a))
        .collect();
    normalized_actions.sort();
    let payload = serde_json::json!({
        "action_count": bundle.action_count,
        "agent_id": bundle.agent_id,
        "merkle_leaf": bundle.merkle_leaf,
        "merkle_proof": bundle.merkle_proof,
        "merkle_root": bundle.merkle_root,
        "nonce": bundle.nonce,
        "permitted_actions": normalized_actions,
        "timestamp_unix": bundle.timestamp_unix,
    });
    let mut out = b"aep-counterparty-handshake-v1\n".to_vec();
    out.extend_from_slice(payload.to_string().as_bytes());
    out
}

pub fn sign_counterparty_bundle(
    mut bundle: CounterpartyProofBundle,
    keypair: &SignKeypair,
) -> Result<CounterpartyProofBundle, String> {
    let msg = canonical_bundle_signing_bytes(&bundle);
    let sig = mldsa65_sign_detached(&msg, keypair).map_err(|e| e.to_string())?;
    bundle.signature_hex = hex::encode(sig);
    Ok(bundle)
}

fn deny(reason: impl Into<String>) -> HandshakeOutcome {
    HandshakeOutcome {
        verified: false,
        reasons: vec![reason.into()],
        counterparty_id: None,
    }
}

/// Verify a counterparty proof bundle against pinned ML-DSA-65 trust roots,
/// freshness bounds, optional nonce replay cache, Merkle inclusion proof and
/// action requirements.
pub fn verify_counterparty_bundle(
    bundle: &CounterpartyProofBundle,
    trust_store: &HandshakeTrustStore,
    policy: &HandshakePolicy,
    mut seen_nonces: Option<&mut BTreeSet<String>>,
) -> HandshakeOutcome {
    let Some(pinned_pk) = trust_store.pinned_key(&bundle.agent_id) else {
        return deny("Untrusted counterparty: agent_id has no pinned ML-DSA-65 public key.");
    };

    if policy.now_unix > bundle.timestamp_unix
        && policy.now_unix - bundle.timestamp_unix > policy.max_age_secs
    {
        return deny("ProofBundle timestamp is stale.");
    }
    if bundle.timestamp_unix > policy.now_unix
        && bundle.timestamp_unix - policy.now_unix > policy.max_future_skew_secs
    {
        return deny("ProofBundle timestamp exceeds future skew.");
    }

    if let Some(ref want_nonce) = policy.expected_nonce {
        if bundle.nonce.as_deref() != Some(want_nonce.as_str()) {
            return deny("ProofBundle challenge nonce mismatch.");
        }
    }
    if let Some(ref seen) = seen_nonces {
        let Some(ref nonce) = bundle.nonce else {
            return deny("ProofBundle nonce is required when replay protection is enabled.");
        };
        if nonce.trim().is_empty() {
            return deny("ProofBundle nonce is required when replay protection is enabled.");
        }
        if seen.contains(nonce) {
            return deny("ProofBundle nonce replay detected.");
        }
    }

    let Ok(sig_bytes) = hex::decode(bundle.signature_hex.trim()) else {
        return deny("ProofBundle signature_hex is missing or malformed.");
    };
    if sig_bytes.is_empty() {
        return deny("ProofBundle signature_hex is missing or malformed.");
    }
    let msg = canonical_bundle_signing_bytes(bundle);
    if mldsa65_verify_detached(&msg, &sig_bytes, pinned_pk).is_err() {
        return deny("ProofBundle ML-DSA-65 signature verification failed.");
    }

    if bundle.action_count == 0 {
        return deny("action_count must be positive.");
    }
    if !verify_merkle_inclusion(
        &bundle.merkle_leaf,
        &bundle.merkle_proof,
        &bundle.merkle_root,
    ) {
        return deny("Merkle inclusion proof does not verify against merkle_root.");
    }

    let permitted: BTreeSet<String> = bundle
        .permitted_actions
        .iter()
        .map(|a| normalize_action(a))
        .collect();
    let mut reasons = Vec::new();
    for req in &policy.required_actions {
        if !permitted.contains(&normalize_action(req)) {
            reasons.push(format!(
                "Counterparty covenant does not permit required action: {req}"
            ));
        }
    }
    for forbid in &policy.forbidden_actions {
        if permitted.contains(&normalize_action(forbid)) {
            reasons.push(format!(
                "Counterparty covenant permits forbidden action: {forbid}"
            ));
        }
    }
    if !reasons.is_empty() {
        return HandshakeOutcome {
            verified: false,
            reasons,
            counterparty_id: None,
        };
    }

    if let (Some(seen), Some(ref nonce)) = (seen_nonces.as_mut(), &bundle.nonce) {
        seen.insert(nonce.clone());
    }

    HandshakeOutcome {
        verified: true,
        reasons: vec![String::from("All verification checks passed.")],
        counterparty_id: Some(bundle.agent_id.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aep_lattice_crypto::generate_sign_keypair;

    fn two_leaf_merkle(a: &str, b: &str) -> (String, Vec<String>) {
        let ha = sha256_hex(a.as_bytes());
        let hb = sha256_hex(b.as_bytes());
        let root = sha256_hex(format!("{ha}{hb}").as_bytes());
        (root, vec![format!("L:{ha}")])
    }

    fn signed_fixture(
        agent_id: &str,
        kp: &SignKeypair,
        ts: u64,
        nonce: Option<&str>,
    ) -> CounterpartyProofBundle {
        let (root, proof) = two_leaf_merkle("e0", "e1");
        let unsigned = CounterpartyProofBundle {
            agent_id: agent_id.to_string(),
            merkle_root: format!("sha256:{root}"),
            action_count: 2,
            timestamp_unix: ts,
            merkle_leaf: String::from("e1"),
            merkle_proof: proof,
            nonce: nonce.map(str::to_string),
            permitted_actions: vec![String::from("file:read")],
            signature_hex: String::new(),
        };
        match sign_counterparty_bundle(unsigned, kp) {
            Ok(b) => b,
            Err(e) => panic!("sign failed: {e}"),
        }
    }

    #[test]
    fn mldsa65_pinned_handshake_passes_and_rejects_replay() {
        let kp = generate_sign_keypair();
        let mut store = HandshakeTrustStore::new();
        store.pin_agent_key("AG-PEER-1", kp.public.clone());
        let now = 1_800_000_000u64;
        let bundle = signed_fixture("AG-PEER-1", &kp, now, Some("nonce-1"));
        let mut policy = HandshakePolicy::at(now);
        policy.expected_nonce = Some(String::from("nonce-1"));
        policy.required_actions = vec![String::from("FILE:READ")];
        policy.forbidden_actions = vec![String::from("file:delete")];
        let mut seen = BTreeSet::new();

        let ok = verify_counterparty_bundle(&bundle, &store, &policy, Some(&mut seen));
        assert!(ok.verified, "{:?}", ok.reasons);
        assert_eq!(ok.counterparty_id.as_deref(), Some("AG-PEER-1"));

        let replay = verify_counterparty_bundle(&bundle, &store, &policy, Some(&mut seen));
        assert!(!replay.verified);
        assert_eq!(replay.reasons, vec!["ProofBundle nonce replay detected."]);
    }

    #[test]
    fn untrusted_self_signed_and_tampered_bundles_are_denied() {
        let kp_trusted = generate_sign_keypair();
        let kp_rogue = generate_sign_keypair();
        let mut store = HandshakeTrustStore::new();
        store.pin_agent_key("AG-PEER-1", kp_trusted.public.clone());
        let now = 1_800_000_000u64;
        let policy = HandshakePolicy::at(now);

        // Unpinned agent denied.
        let unknown = signed_fixture("AG-UNKNOWN", &kp_rogue, now, None);
        assert!(!verify_counterparty_bundle(&unknown, &store, &policy, None).verified);

        // Rogue key impersonating pinned agent denied.
        let forged = signed_fixture("AG-PEER-1", &kp_rogue, now, None);
        assert!(!verify_counterparty_bundle(&forged, &store, &policy, None).verified);

        // Stale timestamp denied.
        let stale = signed_fixture("AG-PEER-1", &kp_trusted, now - 400, None);
        assert_eq!(
            verify_counterparty_bundle(&stale, &store, &policy, None).reasons,
            vec!["ProofBundle timestamp is stale."]
        );

        // Future timestamp denied.
        let future = signed_fixture("AG-PEER-1", &kp_trusted, now + 120, None);
        assert_eq!(
            verify_counterparty_bundle(&future, &store, &policy, None).reasons,
            vec!["ProofBundle timestamp exceeds future skew."]
        );

        // Forged Merkle leaf denied even when signed by trusted key.
        let mut bad_leaf = signed_fixture("AG-PEER-1", &kp_trusted, now, None);
        bad_leaf.merkle_leaf = String::from("tampered");
        let bad_leaf = match sign_counterparty_bundle(bad_leaf, &kp_trusted) {
            Ok(b) => b,
            Err(e) => panic!("sign failed: {e}"),
        };
        assert_eq!(
            verify_counterparty_bundle(&bad_leaf, &store, &policy, None).reasons,
            vec!["Merkle inclusion proof does not verify against merkle_root."]
        );
    }
}
