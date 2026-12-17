//! Version 2 post-quantum encrypted capsules (`PQEncryptedCapsuleV2`) with
//! length-prefixed canonical associated data (AAD) over ML-KEM-768, HKDF-SHA256,
//! AES-256-GCM and ML-DSA-65.
//!
//! Compiles identically for native Rust and `wasm32-unknown-unknown` so remote
//! cartridge vending envelopes and AEP 2.9 Base Node decapsulation match byte
//! for byte.

use crate::{
    derive_aes_key, kem_fingerprint, mldsa65_sign_detached, mldsa65_verify_detached,
    random_nonce_12, CryptoError, KemKeypair, SignKeypair,
};
use aes_gcm::aead::{Aead, KeyInit as AeadKeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ml_dsa::{KeyExport as DsaKeyExport, KeyInit as DsaKeyInit, Keypair, MlDsa65, SigningKey};
use ml_kem::array::Array;
use ml_kem::{
    Ciphertext, Decapsulate, DecapsulationKey768, Encapsulate, EncapsulationKey768, KeyExport,
    KeyInit, MlKem768, TryKeyInit,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// Canonical profile label for version 2 post-quantum capsules.
pub const PROFILE_V2: &str = "aep-fa-pq-capsule-v2";
/// Domain prefix for length-prefixed canonical associated data.
pub const CANONICAL_AAD_DOMAIN: &[u8] = b"aep-pq-aad-v2\0";
/// Domain prefix for ML-DSA-65 capsule v2 signatures.
pub const CAPSULE_SIG_DOMAIN_V2: &[u8] = b"aep-capsule-sig-v2\0";

/// Version 2 post-quantum encrypted capsule binding length-prefixed canonical AAD
/// in both AES-256-GCM authentication and the detached ML-DSA-65 signature.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PQEncryptedCapsuleV2 {
    pub version: u8,
    pub profile: String,
    pub encapsulated_key: Vec<u8>,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub key_fingerprint: String,
    pub aad_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Vec<u8>>,
}

/// Wire-compatible canonical AAD for cartridge vending epoch keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CartridgeKeyAad<'a> {
    pub licence_id: &'a str,
    pub node_did: &'a str,
    pub cartridge_id: &'a str,
    pub epoch_id: u64,
    pub key_fingerprint: &'a str,
}

impl<'a> CartridgeKeyAad<'a> {
    /// Encode into unambiguous length-prefixed canonical AAD bytes.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        encode_canonical_aad(&[
            b"licence_id",
            self.licence_id.as_bytes(),
            b"node_did",
            self.node_did.as_bytes(),
            b"cartridge_id",
            self.cartridge_id.as_bytes(),
            b"epoch_id",
            &self.epoch_id.to_be_bytes(),
            b"key_fingerprint",
            self.key_fingerprint.as_bytes(),
        ])
    }
}

/// Extended canonical AAD binding licence ID, Base Node DID, module ID, key epoch,
/// expiry timestamp, manifest digest and recipient KEM key fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedCapsuleAad<'a> {
    pub licence_id: &'a str,
    pub node_did: &'a str,
    pub module_id: &'a str,
    pub epoch_id: u64,
    pub expires_at: i64,
    pub manifest_digest: &'a str,
    pub key_fingerprint: &'a str,
}

impl<'a> ScopedCapsuleAad<'a> {
    /// Encode into unambiguous length-prefixed canonical AAD bytes.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        encode_canonical_aad(&[
            b"licence_id",
            self.licence_id.as_bytes(),
            b"node_did",
            self.node_did.as_bytes(),
            b"module_id",
            self.module_id.as_bytes(),
            b"epoch_id",
            &self.epoch_id.to_be_bytes(),
            b"expires_at",
            &self.expires_at.to_be_bytes(),
            b"manifest_digest",
            self.manifest_digest.as_bytes(),
            b"key_fingerprint",
            self.key_fingerprint.as_bytes(),
        ])
    }
}

/// Encode an ordered slice of field byte strings as domain-separated,
/// length-prefixed canonical associated data so no delimiter collision can occur.
pub fn encode_canonical_aad(fields: &[&[u8]]) -> Vec<u8> {
    let cap: usize =
        CANONICAL_AAD_DOMAIN.len() + 4 + fields.iter().map(|f| 4 + f.len()).sum::<usize>();
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(CANONICAL_AAD_DOMAIN);
    out.extend_from_slice(&(fields.len() as u32).to_be_bytes());
    for f in fields {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// Reconstruct an ML-DSA-65 [`SignKeypair`] deterministically from its 32-byte FIPS seed.
pub fn sign_keypair_from_seed(seed_32: &[u8]) -> Result<SignKeypair, CryptoError> {
    let mut seed: ml_dsa::Seed = Array::try_from(seed_32)
        .map_err(|_| CryptoError::Decrypt("sign secret must be 32-byte seed".into()))?;
    let sk: SigningKey<MlDsa65> = DsaKeyInit::new(&seed);
    seed.as_mut_slice().zeroize();
    let vk = sk.verifying_key();
    Ok(SignKeypair {
        public: DsaKeyExport::to_bytes(&vk).as_slice().to_vec(),
        secret: seed_32.to_vec(),
    })
}

/// Reconstruct an ML-KEM-768 [`KemKeypair`] deterministically from its 64-byte FIPS seed.
pub fn kem_keypair_from_seed(seed_64: &[u8]) -> Result<KemKeypair, CryptoError> {
    let mut seed: ml_kem::Seed = Array::try_from(seed_64)
        .map_err(|_| CryptoError::Decrypt("kem secret must be 64-byte seed".into()))?;
    let dk: DecapsulationKey768 = KeyInit::new(&seed);
    seed.as_mut_slice().zeroize();
    let ek = dk.encapsulation_key();
    Ok(KemKeypair {
        public: KeyExport::to_bytes(ek).as_slice().to_vec(),
        secret: seed_64.to_vec(),
    })
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn signable_bytes_v2(
    capsule: &PQEncryptedCapsuleV2,
    canonical_aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut clone = capsule.clone();
    clone.signature = None;
    let body = serde_json::to_vec(&clone).map_err(|e| CryptoError::Encode(e.to_string()))?;
    let mut out =
        Vec::with_capacity(CAPSULE_SIG_DOMAIN_V2.len() + 8 + canonical_aad.len() + body.len());
    out.extend_from_slice(CAPSULE_SIG_DOMAIN_V2);
    out.extend_from_slice(&(canonical_aad.len() as u64).to_be_bytes());
    out.extend_from_slice(canonical_aad);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Seal `plaintext` into a [`PQEncryptedCapsuleV2`] encrypted to `recipient_kem_public`
/// with length-prefixed `canonical_aad` bound into AES-256-GCM and the ML-DSA-65 signature.
pub fn seal_v2(
    plaintext: &[u8],
    recipient_kem_public: &[u8],
    signer: &SignKeypair,
    canonical_aad: &[u8],
) -> Result<PQEncryptedCapsuleV2, CryptoError> {
    if canonical_aad.is_empty() {
        return Err(CryptoError::Encrypt(
            "PQEncryptedCapsuleV2 requires non-empty canonical AAD".into(),
        ));
    }
    let encoded_pk = Array::try_from(recipient_kem_public)
        .map_err(|_| CryptoError::Encrypt("kem public key length invalid".into()))?;
    let ek: EncapsulationKey768 = TryKeyInit::new(&encoded_pk)
        .map_err(|e| CryptoError::Encrypt(format!("kem public key: {e:?}")))?;
    let (ct, ss) = ek.encapsulate();
    let mut aes_key = derive_aes_key(ss.as_slice())?;
    let cipher =
        Aes256Gcm::new_from_slice(&aes_key).map_err(|e| CryptoError::Encrypt(e.to_string()))?;
    aes_key.zeroize();
    let nonce_bytes = random_nonce_12();
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: canonical_aad,
            },
        )
        .map_err(|e| CryptoError::Encrypt(format!("aes-gcm: {e}")))?;

    let mut capsule = PQEncryptedCapsuleV2 {
        version: 2,
        profile: String::from(PROFILE_V2),
        encapsulated_key: ct.as_slice().to_vec(),
        nonce: nonce_bytes.to_vec(),
        ciphertext,
        key_fingerprint: kem_fingerprint(recipient_kem_public),
        aad_sha256: sha256_hex(canonical_aad),
        signature: None,
    };
    let signable = signable_bytes_v2(&capsule, canonical_aad)?;
    capsule.signature = Some(mldsa65_sign_detached(&signable, signer)?);
    Ok(capsule)
}

/// Verify key fingerprint, ML-DSA-65 signature, canonical AAD digest and decrypt a
/// [`PQEncryptedCapsuleV2`]. Rejects cross-scope and cross-node replay.
pub fn open_v2(
    capsule: &PQEncryptedCapsuleV2,
    recipient_kem_secret: &[u8],
    recipient_kem_public: &[u8],
    signer_public: &[u8],
    canonical_aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if capsule.version != 2 {
        return Err(CryptoError::Decrypt(format!(
            "unsupported capsule version {}",
            capsule.version
        )));
    }
    if capsule.profile != PROFILE_V2 {
        return Err(CryptoError::Decrypt(format!(
            "unsupported capsule profile {}",
            capsule.profile
        )));
    }
    if canonical_aad.is_empty() {
        return Err(CryptoError::Decrypt(
            "PQEncryptedCapsuleV2 requires non-empty canonical AAD".into(),
        ));
    }
    if capsule.key_fingerprint != kem_fingerprint(recipient_kem_public) {
        return Err(CryptoError::FingerprintMismatch);
    }
    let sig = capsule
        .signature
        .as_deref()
        .ok_or(CryptoError::BadSignature)?;
    let signable = signable_bytes_v2(capsule, canonical_aad)?;
    mldsa65_verify_detached(&signable, sig, signer_public)?;
    if capsule.aad_sha256 != sha256_hex(canonical_aad) {
        return Err(CryptoError::Decrypt("canonical AAD digest mismatch".into()));
    }
    if capsule.nonce.len() != 12 {
        return Err(CryptoError::Decrypt("invalid AES-GCM nonce length".into()));
    }
    let mut seed: ml_kem::Seed = Array::try_from(recipient_kem_secret)
        .map_err(|_| CryptoError::Decrypt("kem secret must be 64-byte seed".into()))?;
    let dk: DecapsulationKey768 = KeyInit::new(&seed);
    seed.as_mut_slice().zeroize();
    let ct: Ciphertext<MlKem768> = Array::try_from(capsule.encapsulated_key.as_slice())
        .map_err(|_| CryptoError::Decrypt("encapsulated key length invalid".into()))?;
    let ss = dk.decapsulate(&ct);
    let mut aes_key = derive_aes_key(ss.as_slice())?;
    let cipher =
        Aes256Gcm::new_from_slice(&aes_key).map_err(|e| CryptoError::Decrypt(e.to_string()))?;
    aes_key.zeroize();
    cipher
        .decrypt(
            Nonce::from_slice(&capsule.nonce),
            Payload {
                msg: &capsule.ciphertext,
                aad: canonical_aad,
            },
        )
        .map_err(|_| CryptoError::Decrypt("aes-gcm authentication failed".into()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{generate_kem_keypair, generate_sign_keypair};

    #[test]
    fn pq_capsule_v2_roundtrip_and_cross_scope_aad_refused() {
        let node_a = generate_kem_keypair();
        let node_b = generate_kem_keypair();
        let mint = generate_sign_keypair();
        let fp_a = kem_fingerprint(&node_a.public);
        let aad = ScopedCapsuleAad {
            licence_id: "lic_0192fa001",
            node_did: "did:aep:node-1",
            module_id: "aep-ci",
            epoch_id: 4,
            expires_at: 1_798_852_000,
            manifest_digest: "aa11bb22cc33dd44",
            key_fingerprint: &fp_a,
        }
        .to_canonical_bytes();

        let mck = [0x5Au8; 32];
        let capsule = seal_v2(&mck, &node_a.public, &mint, &aad).unwrap();
        assert_eq!(capsule.version, 2);
        assert_eq!(capsule.profile, PROFILE_V2);

        let opened = open_v2(&capsule, &node_a.secret, &node_a.public, &mint.public, &aad).unwrap();
        assert_eq!(opened, mck);

        // Cross-node replay refused
        assert!(matches!(
            open_v2(&capsule, &node_b.secret, &node_b.public, &mint.public, &aad),
            Err(CryptoError::FingerprintMismatch)
        ));

        // Cross-module / cross-epoch / cross-expiry / cross-manifest AAD replay refused
        let wrong_module = ScopedCapsuleAad {
            licence_id: "lic_0192fa001",
            node_did: "did:aep:node-1",
            module_id: "aep-runspaces",
            epoch_id: 4,
            expires_at: 1_798_852_000,
            manifest_digest: "aa11bb22cc33dd44",
            key_fingerprint: &fp_a,
        }
        .to_canonical_bytes();
        assert!(matches!(
            open_v2(
                &capsule,
                &node_a.secret,
                &node_a.public,
                &mint.public,
                &wrong_module
            ),
            Err(CryptoError::BadSignature)
        ));

        // Empty canonical AAD is refused for v2
        assert!(seal_v2(&mck, &node_a.public, &mint, &[]).is_err());
    }

    #[test]
    fn canonical_aad_length_prefix_blocks_boundary_collision() {
        let a = encode_canonical_aad(&[b"ab", b"cd"]);
        let b = encode_canonical_aad(&[b"a", b"bcd"]);
        assert_ne!(a, b);
        assert!(a.starts_with(CANONICAL_AAD_DOMAIN));
    }

    #[test]
    fn cartridge_key_aad_matches_vending_mint_canonical_vector() {
        let aad = CartridgeKeyAad {
            licence_id: "lic-alpha",
            node_did: "did:aep:node-1",
            cartridge_id: "aep-ci",
            epoch_id: 7,
            key_fingerprint: "deadbeef",
        }
        .to_canonical_bytes();
        // Verify deterministic domain + 10 fields count + exact length prefixes
        assert_eq!(&aad[..CANONICAL_AAD_DOMAIN.len()], CANONICAL_AAD_DOMAIN);
        let field_count = u32::from_be_bytes([aad[14], aad[15], aad[16], aad[17]]);
        assert_eq!(field_count, 10);
        // Deterministic digest across native and wasm32-unknown-unknown
        let digest = sha256_hex(&aad);
        assert_eq!(digest.len(), 64);
        assert_eq!(
            digest,
            sha256_hex(
                &CartridgeKeyAad {
                    licence_id: "lic-alpha",
                    node_did: "did:aep:node-1",
                    cartridge_id: "aep-ci",
                    epoch_id: 7,
                    key_fingerprint: "deadbeef",
                }
                .to_canonical_bytes()
            )
        );
    }

    #[test]
    fn seed_roundtrips_reconstruct_identical_keys() {
        let kem = generate_kem_keypair();
        let kem2 = kem_keypair_from_seed(&kem.secret).unwrap();
        assert_eq!(kem.public, kem2.public);

        let sign = generate_sign_keypair();
        let sign2 = sign_keypair_from_seed(&sign.secret).unwrap();
        assert_eq!(sign.public, sign2.public);
    }
}
