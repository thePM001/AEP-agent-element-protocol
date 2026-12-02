//! Native pure-Rust post-quantum ML-DSA-65 (FIPS 204 via aep-lattice-crypto) and Ed25519
//! (via ring) witness signing and verification with zero subprocess overhead.

use aep_lattice_crypto::{
    generate_sign_keypair, mldsa65_sign_detached, mldsa65_verify_detached, SignKeypair,
    SIGNATURE_LABEL,
};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const ALG_ML_DSA_65: &str = SIGNATURE_LABEL;
pub const ALG_ED25519: &str = "Ed25519";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid hex encoding for {0}")]
    InvalidHex(&'static str),
    #[error("unsupported signature algorithm: {0}")]
    UnsupportedAlgorithm(String),
    #[error("ML-DSA-65 signing failed: {0}")]
    MlDsaSign(String),
    #[error("Ed25519 keygen or signing failed: {0}")]
    Ed25519(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessSignature {
    pub algorithm: String,
    pub witness_id: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone)]
pub struct MlDsaWitnessKey {
    pub witness_id: String,
    pub public_hex: String,
    pub secret_hex: String,
}

impl MlDsaWitnessKey {
    pub fn generate(witness_id: impl Into<String>) -> Self {
        let kp: SignKeypair = generate_sign_keypair();
        Self {
            witness_id: witness_id.into(),
            public_hex: hex::encode(&kp.public),
            secret_hex: hex::encode(&kp.secret),
        }
    }

    pub fn sign(&self, message: &[u8]) -> Result<WitnessSignature, CryptoError> {
        let public = hex::decode(self.public_hex.trim())
            .map_err(|_| CryptoError::InvalidHex("mldsa_public"))?;
        let secret = hex::decode(self.secret_hex.trim())
            .map_err(|_| CryptoError::InvalidHex("mldsa_secret"))?;
        let kp = SignKeypair { public, secret };
        let sig = mldsa65_sign_detached(message, &kp)
            .map_err(|e| CryptoError::MlDsaSign(e.to_string()))?;
        Ok(WitnessSignature {
            algorithm: ALG_ML_DSA_65.to_string(),
            witness_id: self.witness_id.clone(),
            public_key_hex: self.public_hex.clone(),
            signature_hex: hex::encode(sig),
        })
    }
}

#[derive(Debug, Clone)]
pub struct Ed25519WitnessKey {
    pub witness_id: String,
    pub public_hex: String,
    pub pkcs8_hex: String,
}

impl Ed25519WitnessKey {
    pub fn generate(witness_id: impl Into<String>) -> Result<Self, CryptoError> {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| CryptoError::Ed25519("pkcs8 generation rejected".into()))?;
        let kp = Ed25519KeyPair::from_pkcs8(doc.as_ref())
            .map_err(|_| CryptoError::Ed25519("pkcs8 parse rejected".into()))?;
        Ok(Self {
            witness_id: witness_id.into(),
            public_hex: hex::encode(kp.public_key().as_ref()),
            pkcs8_hex: hex::encode(doc.as_ref()),
        })
    }

    pub fn sign(&self, message: &[u8]) -> Result<WitnessSignature, CryptoError> {
        let pkcs8 = hex::decode(self.pkcs8_hex.trim())
            .map_err(|_| CryptoError::InvalidHex("ed25519_pkcs8"))?;
        let kp = Ed25519KeyPair::from_pkcs8(&pkcs8)
            .map_err(|_| CryptoError::Ed25519("invalid pkcs8 key material".into()))?;
        let sig = kp.sign(message);
        Ok(WitnessSignature {
            algorithm: ALG_ED25519.to_string(),
            witness_id: self.witness_id.clone(),
            public_key_hex: self.public_hex.clone(),
            signature_hex: hex::encode(sig.as_ref()),
        })
    }
}

/// Verify a detached witness signature (ML-DSA-65 or Ed25519). DENY on miss for unknown algorithms or malformed keys.
pub fn verify_witness_signature(message: &[u8], sig: &WitnessSignature) -> bool {
    let pub_bytes = match hex::decode(sig.public_key_hex.trim()) {
        Ok(b) if !b.is_empty() => b,
        _ => return false,
    };
    let sig_bytes = match hex::decode(sig.signature_hex.trim()) {
        Ok(b) if !b.is_empty() => b,
        _ => return false,
    };

    let alg = sig.algorithm.trim();
    if alg.eq_ignore_ascii_case("ML-DSA-65") || alg.eq_ignore_ascii_case("MLDSA65") {
        // Reject legacy 64-byte HMAC-sim signatures explicitly.
        if pub_bytes.len() == 64 && sig_bytes.len() == 64 {
            return false;
        }
        return mldsa65_verify_detached(message, &sig_bytes, &pub_bytes).is_ok();
    }

    if alg.eq_ignore_ascii_case("Ed25519") {
        let verifier = UnparsedPublicKey::new(&ED25519, &pub_bytes);
        return verifier.verify(message, &sig_bytes).is_ok();
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mldsa65_and_ed25519_roundtrip_and_tamper_reject() {
        let msg = b"sha256:abcdef0123456789";

        let pq = MlDsaWitnessKey::generate("pq-witness-1");
        let pq_sig = pq.sign(msg).ok();
        assert!(pq_sig.is_some());
        if let Some(s) = pq_sig {
            assert!(verify_witness_signature(msg, &s));
            assert!(!verify_witness_signature(b"tampered", &s));
        }

        let ed = Ed25519WitnessKey::generate("ed-witness-1").ok();
        assert!(ed.is_some());
        if let Some(k) = ed {
            let ed_sig = k.sign(msg).ok();
            assert!(ed_sig.is_some());
            if let Some(s) = ed_sig {
                assert!(verify_witness_signature(msg, &s));
                assert!(!verify_witness_signature(b"tampered", &s));
            }
        }
    }
}
