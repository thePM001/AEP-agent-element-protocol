//! Offline `RUNSPACE.LEASE` (`gaplune.aep.fa.lease.v2`) ML-DSA-65 verification and
//! encrypted `.aep-cart` v2 (`NLACART2` + `PQEncryptedCapsuleV2`) air-gapped unsealing
//! for AEP 2.9 Base Node.
//!
//! Strictly open-protocol dock boundary: contains ZERO commercial engine execution logic
//! and ZERO internal routing references.

use crate::{
    ct_eq_bytes, CartridgeDock, CartridgeDockError, DockedCartridgeLease, DockedRunspaceCartridge,
    ENTITLEMENT_REQUIRED_CODE, FA_RUNSPACES_SKU, REQUIRED_FORENSIC_TABLE_BYTES,
};
use aep_lattice_crypto::v2::{
    encode_canonical_aad, open_v2, CartridgeKeyAad, PQEncryptedCapsuleV2,
};
use aep_lattice_crypto::{
    kem_fingerprint, mldsa65_sign_detached, mldsa65_verify_detached, KemKeypair, SignKeypair,
};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

/// Canonical schema ID for offline ML-DSA-65 `RUNSPACE.LEASE` artifacts.
pub const RUNSPACE_LEASE_V2_SCHEMA_ID: &str = "gaplune.aep.fa.lease.v2";
/// Canonical domain prefix shared across offline `gaplune.aep.fa.lease.v2` leases.
pub const RUNSPACE_LEASE_V2_SIG_DOMAIN: &[u8] = b"aep-fa-runspace-lease-v2\0";
/// Canonical lease kind label for Runspaces offline docking.
pub const LEASE_KIND_RUNSPACE: &str = "RUNSPACE.LEASE";
/// Canonical FIPS 204 ML-DSA-65 algorithm identifier.
pub const LEASE_V2_ALGO_MLDSA65: &str = "fips204-ml-dsa-65-v2";
/// Raw WebAssembly magic prefix refused on R2 encrypted downloads (`\0asm`).
pub const RAW_WASM_MAGIC: [u8; 4] = [0x00, 0x61, 0x73, 0x6D];
/// Encrypted `.aep-cart` v2 container prefix (`NLACART2`).
pub const CART_V2_MAGIC: &[u8; 8] = b"NLACART2";

/// Offline-verifiable `RUNSPACE.LEASE` (`gaplune.aep.fa.lease.v2`) signed by FIPS 204 ML-DSA-65.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunspaceOfflineLeaseV2 {
    pub schema_id: String,
    pub lease_kind: String,
    pub lease_id: String,
    pub box_id: String,
    pub chain_id: String,
    pub tx_hash: String,
    pub payer_wallet: String,
    pub host_fingerprint_sha256: String,
    pub sku_id: String,
    pub issued_at_utc: i64,
    pub valid_until_utc: i64,
    pub grade: String,
    pub revocation_epoch: u64,
    pub mint_key_id: String,
    pub successor_key_id: String,
    pub digest_salt: u32,
    pub canonical_payload_sha256: String,
    pub signature_algorithm: String,
    pub signature_mldsa65_hex: String,
}

fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Deterministic length-prefixed canonical bytes covered by `RUNSPACE.LEASE` ML-DSA-65 signature.
pub fn canonical_runspace_lease_v2_bytes(lease: &RunspaceOfflineLeaseV2) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(RUNSPACE_LEASE_V2_SIG_DOMAIN);
    for field in [
        RUNSPACE_LEASE_V2_SCHEMA_ID,
        lease.lease_kind.as_str(),
        lease.lease_id.as_str(),
        lease.box_id.as_str(),
        lease.chain_id.as_str(),
        lease.tx_hash.as_str(),
        lease.payer_wallet.as_str(),
        lease.host_fingerprint_sha256.as_str(),
        lease.sku_id.as_str(),
        lease.grade.as_str(),
        lease.mint_key_id.as_str(),
        lease.successor_key_id.as_str(),
    ] {
        push_lp(&mut out, field.as_bytes());
    }
    out.extend_from_slice(&lease.issued_at_utc.to_be_bytes());
    out.extend_from_slice(&lease.valid_until_utc.to_be_bytes());
    out.extend_from_slice(&lease.revocation_epoch.to_be_bytes());
    out.extend_from_slice(&lease.digest_salt.to_be_bytes());
    out
}

/// Seal and sign a `RunspaceOfflineLeaseV2` using a FIPS 204 ML-DSA-65 issuer keypair.
pub fn sign_runspace_lease_v2(
    lease: &mut RunspaceOfflineLeaseV2,
    issuer_keypair: &SignKeypair,
) -> Result<(), CartridgeDockError> {
    lease.schema_id = RUNSPACE_LEASE_V2_SCHEMA_ID.to_string();
    lease.lease_kind = LEASE_KIND_RUNSPACE.to_string();
    lease.signature_algorithm = LEASE_V2_ALGO_MLDSA65.to_string();
    let canon = canonical_runspace_lease_v2_bytes(lease);
    lease.canonical_payload_sha256 = hex::encode(Sha256::digest(&canon));
    let sig = mldsa65_sign_detached(&canon, issuer_keypair).map_err(|_| {
        CartridgeDockError::entitlement_required("RUNSPACE.LEASE ML-DSA-65 signing failed")
    })?;
    lease.signature_mldsa65_hex = hex::encode(sig);
    Ok(())
}

/// Air-gapped offline policy anchor verifying `RUNSPACE.LEASE` without network access.
#[derive(Debug, Clone)]
pub struct OfflineRunspaceLeaseVerifier {
    pub local_host_fingerprint_sha256: String,
    pub trusted_mint_public_keys_hex: Vec<String>,
    pub revoked_lease_ids: BTreeSet<String>,
    pub min_revocation_epoch: u64,
}

/// Verify an offline `RUNSPACE.LEASE` against pinned ML-DSA-65 issuer keys, host fingerprint,
/// validity window and local CRL/revocation epoch with zero network calls.
pub fn verify_runspace_lease_v2_offline(
    lease: &RunspaceOfflineLeaseV2,
    verifier: &OfflineRunspaceLeaseVerifier,
    now_unix: i64,
) -> Result<(), CartridgeDockError> {
    if lease.schema_id != RUNSPACE_LEASE_V2_SCHEMA_ID {
        return Err(CartridgeDockError::entitlement_required(format!(
            "unexpected lease schema '{}'",
            lease.schema_id
        )));
    }
    if lease.lease_kind != LEASE_KIND_RUNSPACE {
        return Err(CartridgeDockError::entitlement_required(format!(
            "expected {LEASE_KIND_RUNSPACE}, got '{}'",
            lease.lease_kind
        )));
    }
    if lease.signature_algorithm != LEASE_V2_ALGO_MLDSA65 {
        return Err(CartridgeDockError::entitlement_required(
            "unsupported lease signature algorithm",
        ));
    }
    if verifier.revoked_lease_ids.contains(&lease.lease_id) {
        return Err(CartridgeDockError::entitlement_required(format!(
            "RUNSPACE.LEASE '{}' is revoked offline",
            lease.lease_id
        )));
    }
    if lease.revocation_epoch < verifier.min_revocation_epoch {
        return Err(CartridgeDockError::entitlement_required(format!(
            "RUNSPACE.LEASE revocation_epoch {} below required {}",
            lease.revocation_epoch, verifier.min_revocation_epoch
        )));
    }
    if now_unix < lease.issued_at_utc || now_unix > lease.valid_until_utc {
        return Err(CartridgeDockError::entitlement_required(format!(
            "RUNSPACE.LEASE outside validity window [{}, {}] at {}",
            lease.issued_at_utc, lease.valid_until_utc, now_unix
        )));
    }
    let expected_fp = verifier.local_host_fingerprint_sha256.trim().as_bytes();
    let lease_fp = lease.host_fingerprint_sha256.trim().as_bytes();
    if expected_fp.len() != 64 || lease_fp.len() != 64 {
        return Err(CartridgeDockError::entitlement_required(
            "RUNSPACE.LEASE host_fingerprint_sha256 mismatch (DENY on miss)",
        ));
    }
    let mut exp_lower = [0u8; 64];
    let mut lease_lower = [0u8; 64];
    for i in 0..64 {
        exp_lower[i] = expected_fp[i].to_ascii_lowercase();
        lease_lower[i] = lease_fp[i].to_ascii_lowercase();
    }
    if !ct_eq_bytes(&exp_lower, &lease_lower) {
        return Err(CartridgeDockError::entitlement_required(
            "RUNSPACE.LEASE host_fingerprint_sha256 mismatch (DENY on miss)",
        ));
    }

    let canon = canonical_runspace_lease_v2_bytes(lease);
    let computed_sha = hex::encode(Sha256::digest(&canon));
    if !ct_eq_bytes(
        computed_sha.as_bytes(),
        lease.canonical_payload_sha256.trim().as_bytes(),
    ) {
        return Err(CartridgeDockError::entitlement_required(
            "RUNSPACE.LEASE canonical payload digest mismatch",
        ));
    }
    let sig = hex::decode(lease.signature_mldsa65_hex.trim())
        .map_err(|_| CartridgeDockError::entitlement_required("malformed lease signature hex"))?;
    if sig.is_empty() || verifier.trusted_mint_public_keys_hex.is_empty() {
        return Err(CartridgeDockError::entitlement_required(
            "missing RUNSPACE.LEASE signature or trusted issuer key",
        ));
    }
    for pk_hex in &verifier.trusted_mint_public_keys_hex {
        if let Ok(pk) = hex::decode(pk_hex.trim()) {
            if !pk.is_empty() && mldsa65_verify_detached(&canon, &sig, &pk).is_ok() {
                return Ok(());
            }
        }
    }
    Err(CartridgeDockError::entitlement_required(
        "RUNSPACE.LEASE ML-DSA-65 signature invalid",
    ))
}

/// Header JSON stored inside an encrypted `NLACART2` R2 cartridge artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NlaCartV2Header {
    pub format: String,
    pub cartridge_id: String,
    pub version: String,
    pub epoch_id: u64,
    pub plaintext_sha256: String,
    pub nonce_hex: String,
    pub aad_sha256: String,
}

/// Unsealed in-memory cartridge artifact ready for local Wasmtime docking.
#[derive(Clone)]
pub struct UnsealedCartridgePayload {
    pub header: NlaCartV2Header,
    pub wasm_bytes: Zeroizing<Vec<u8>>,
    pub forensic_table_sha256: String,
}

/// Refuses raw plaintext `\0asm` downloads from R2, parses the `NLACART2` container,
/// unseals the ML-KEM-768 + AES-256-GCM `PQEncryptedCapsuleV2` carrying the Module Content Key,
/// validates the 4 KiB forensic table and decrypts the `.wasm` payload strictly in RAM.
#[allow(clippy::too_many_arguments)]
pub fn unseal_encrypted_cartridge_v2_offline(
    encrypted_r2_blob: &[u8],
    mck_capsule: &PQEncryptedCapsuleV2,
    node_kem_keypair: &KemKeypair,
    mint_mldsa65_public_key: &[u8],
    expected_node_did: &str,
    expected_licence_id: &str,
    forensic_table_bytes: &[u8],
) -> Result<UnsealedCartridgePayload, CartridgeDockError> {
    if encrypted_r2_blob.len() >= 4 && encrypted_r2_blob[0..4] == RAW_WASM_MAGIC {
        return Err(CartridgeDockError::entitlement_required(
            "plaintext \\0asm WASM artifact refused on R2 download (DENY on miss)",
        ));
    }
    if encrypted_r2_blob.len() < 12 || &encrypted_r2_blob[0..8] != CART_V2_MAGIC {
        return Err(CartridgeDockError::entitlement_required(
            "missing NLACART2 encrypted container header",
        ));
    }
    if forensic_table_bytes.len() != REQUIRED_FORENSIC_TABLE_BYTES {
        return Err(CartridgeDockError::entitlement_required(format!(
            "forensic table must be {REQUIRED_FORENSIC_TABLE_BYTES} bytes"
        )));
    }
    let header_len = u32::from_be_bytes([
        encrypted_r2_blob[8],
        encrypted_r2_blob[9],
        encrypted_r2_blob[10],
        encrypted_r2_blob[11],
    ]) as usize;
    let body_offset = 12usize
        .checked_add(header_len)
        .ok_or_else(|| CartridgeDockError::entitlement_required("header length overflow"))?;
    if body_offset >= encrypted_r2_blob.len() {
        return Err(CartridgeDockError::entitlement_required(
            "truncated NLACART2 header",
        ));
    }
    let header: NlaCartV2Header = serde_json::from_slice(&encrypted_r2_blob[12..body_offset])
        .map_err(|_| CartridgeDockError::entitlement_required("malformed NLACART2 JSON header"))?;
    if header.format != "aep-cart-v2" {
        return Err(CartridgeDockError::entitlement_required(
            "unsupported cartridge container format",
        ));
    }

    let cart_aad = encode_canonical_aad(&[
        b"aep-cart-v2",
        header.cartridge_id.as_bytes(),
        header.version.as_bytes(),
        &header.epoch_id.to_be_bytes(),
        header.plaintext_sha256.as_bytes(),
    ]);
    let computed_aad_sha = hex::encode(Sha256::digest(&cart_aad));
    if !ct_eq_bytes(computed_aad_sha.as_bytes(), header.aad_sha256.as_bytes()) {
        return Err(CartridgeDockError::entitlement_required(
            "NLACART2 canonical AAD digest mismatch",
        ));
    }

    // Open ML-KEM-768 + ML-DSA-65 PQEncryptedCapsuleV2 to recover the 32-byte MCK strictly in RAM.
    let key_fp = kem_fingerprint(&node_kem_keypair.public);
    let capsule_aad = CartridgeKeyAad {
        cartridge_id: &header.cartridge_id,
        epoch_id: header.epoch_id,
        node_did: expected_node_did,
        licence_id: expected_licence_id,
        key_fingerprint: &key_fp,
    }
    .to_canonical_bytes();
    let mck_raw = Zeroizing::new(
        open_v2(
            mck_capsule,
            &node_kem_keypair.secret,
            &node_kem_keypair.public,
            mint_mldsa65_public_key,
            &capsule_aad,
        )
        .map_err(|_| {
            CartridgeDockError::entitlement_required(
                "PQEncryptedCapsuleV2 ML-KEM-768 / ML-DSA-65 unseal failed",
            )
        })?,
    );
    if mck_raw.len() != 32 {
        return Err(CartridgeDockError::entitlement_required(
            "unsealed MCK must be 32 bytes",
        ));
    }

    let nonce_bytes = hex::decode(header.nonce_hex.trim())
        .map_err(|_| CartridgeDockError::entitlement_required("malformed AES-GCM nonce hex"))?;
    if nonce_bytes.len() != 12 {
        return Err(CartridgeDockError::entitlement_required(
            "AES-GCM nonce must be 12 bytes",
        ));
    }

    let cipher = Aes256Gcm::new_from_slice(&mck_raw).map_err(|_| {
        CartridgeDockError::entitlement_required("AES-256-GCM key initialization failed")
    })?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &encrypted_r2_blob[body_offset..],
                    aad: &cart_aad,
                },
            )
            .map_err(|_| {
                CartridgeDockError::entitlement_required("AES-256-GCM cartridge decryption failed")
            })?,
    );

    let plaintext_sha = hex::encode(Sha256::digest(&plaintext));
    if !ct_eq_bytes(plaintext_sha.as_bytes(), header.plaintext_sha256.as_bytes()) {
        return Err(CartridgeDockError::entitlement_required(
            "decrypted cartridge plaintext SHA-256 mismatch",
        ));
    }
    if plaintext.len() < 4 || plaintext[0..4] != RAW_WASM_MAGIC {
        return Err(CartridgeDockError::entitlement_required(
            "decrypted cartridge payload is not a valid WebAssembly binary",
        ));
    }

    Ok(UnsealedCartridgePayload {
        header,
        wasm_bytes: plaintext,
        forensic_table_sha256: hex::encode(Sha256::digest(forensic_table_bytes)),
    })
}

impl CartridgeDock {
    /// Verifies an offline `RUNSPACE.LEASE` (`gaplune.aep.fa.lease.v2`) against pinned keys,
    /// host fingerprint and local revocation list, registers `FA_RUNSPACES_SKU` if needed and
    /// mounts the verified lease + decrypted cartridge runtime offline.
    pub fn mount_with_verified_runspace_lease_v2(
        &mut self,
        offline_lease: &RunspaceOfflineLeaseV2,
        verifier: &OfflineRunspaceLeaseVerifier,
        dock_lease: DockedCartridgeLease,
        cartridge: Box<dyn DockedRunspaceCartridge>,
        now_unix: i64,
    ) -> Result<(), CartridgeDockError> {
        verify_runspace_lease_v2_offline(offline_lease, verifier, now_unix)?;
        if offline_lease.sku_id != dock_lease.sku_id {
            return Err(CartridgeDockError::entitlement_required_with_code(
                ENTITLEMENT_REQUIRED_CODE,
                "RUNSPACE.LEASE SKU does not match docked Biscuit lease SKU",
            ));
        }
        if offline_lease.sku_id == FA_RUNSPACES_SKU {
            self.add_accepted_sku(FA_RUNSPACES_SKU);
        }
        self.mount(dock_lease, cartridge);
        let _ = self.verify_entitlement(now_unix)?;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{sign_lease_mldsa65, DockOpenRunspaceRequest, DockOpenRunspaceResponse};
    use aep_lattice_crypto::v2::seal_v2;
    use aep_lattice_crypto::{generate_kem_keypair, generate_sign_keypair};
    use aes_gcm::aead::Aead;
    use serde_json::json;

    struct OfflineDockedRunspaceStub {
        sku: String,
        wasm_len: usize,
    }

    impl DockedRunspaceCartridge for OfflineDockedRunspaceStub {
        fn sku_id(&self) -> &str {
            &self.sku
        }

        fn open_runspace(
            &mut self,
            lease: &DockedCartridgeLease,
            req: &DockOpenRunspaceRequest,
        ) -> Result<DockOpenRunspaceResponse, String> {
            Ok(DockOpenRunspaceResponse {
                sku_id: lease.sku_id.clone(),
                session_id: req.session_id.clone(),
                lease_id: lease.licence_id.clone(),
                projected_verbs: vec![
                    "http_get_scoped".to_string(),
                    "schema_validate".to_string(),
                    "dry_run_diff".to_string(),
                    "kv_session_state".to_string(),
                ],
                metadata: json!({ "wasm_len": self.wasm_len, "offline": true }),
            })
        }
    }

    fn make_encrypted_cart(
        wasm_plaintext: &[u8],
        mck: &[u8; 32],
        cartridge_id: &str,
        version: &str,
        epoch_id: u64,
    ) -> Vec<u8> {
        let plaintext_sha256 = hex::encode(Sha256::digest(wasm_plaintext));
        let aad = encode_canonical_aad(&[
            b"aep-cart-v2",
            cartridge_id.as_bytes(),
            version.as_bytes(),
            &epoch_id.to_be_bytes(),
            plaintext_sha256.as_bytes(),
        ]);
        let nonce_bytes = [0x42u8; 12];
        let cipher = Aes256Gcm::new_from_slice(mck).expect("cipher");
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: wasm_plaintext,
                    aad: &aad,
                },
            )
            .expect("encrypt");
        let header = NlaCartV2Header {
            format: "aep-cart-v2".to_string(),
            cartridge_id: cartridge_id.to_string(),
            version: version.to_string(),
            epoch_id,
            plaintext_sha256,
            nonce_hex: hex::encode(nonce_bytes),
            aad_sha256: hex::encode(Sha256::digest(&aad)),
        };
        let hdr_bytes = serde_json::to_vec(&header).expect("hdr json");
        let mut blob = Vec::with_capacity(12 + hdr_bytes.len() + ct.len());
        blob.extend_from_slice(CART_V2_MAGIC);
        blob.extend_from_slice(&(hdr_bytes.len() as u32).to_be_bytes());
        blob.extend_from_slice(&hdr_bytes);
        blob.extend_from_slice(&ct);
        blob
    }

    #[test]
    fn nc07_offline_runspace_lease_v2_and_encrypted_cart_docking_roundtrip() {
        let now = 1_797_500_000i64;
        let mint_kp = generate_sign_keypair();
        let mint_pk_hex = hex::encode(&mint_kp.public);
        let node_kem = generate_kem_keypair();
        let host_fp = "a".repeat(64);
        let node_did = "did:aep:base-node-offline-01";
        let licence_id = "lic-runspaces-49eur-01";

        // 1. Plaintext \0asm blob MUST be refused on R2 download unseal.
        let minimal_wasm = b"\0asm\x01\x00\x00\x00";
        let mck = [0x31u8; 32];
        let key_fp = kem_fingerprint(&node_kem.public);
        let capsule_aad = CartridgeKeyAad {
            cartridge_id: "aep-runspaces",
            epoch_id: 1,
            node_did,
            licence_id,
            key_fingerprint: &key_fp,
        }
        .to_canonical_bytes();
        let capsule = seal_v2(&mck, &node_kem.public, &mint_kp, &capsule_aad).expect("seal v2");
        let forensic_table = vec![0x5Au8; REQUIRED_FORENSIC_TABLE_BYTES];

        let plaintext_err = unseal_encrypted_cartridge_v2_offline(
            minimal_wasm,
            &capsule,
            &node_kem,
            &mint_kp.public,
            node_did,
            licence_id,
            &forensic_table,
        );
        assert!(plaintext_err.is_err());

        // 2. Encrypted NLACART2 blob unseals cleanly offline and recovers exact WASM bytes.
        let encrypted_blob = make_encrypted_cart(minimal_wasm, &mck, "aep-runspaces", "3.0.0", 1);
        assert!(
            !encrypted_blob.windows(4).any(|w| w == RAW_WASM_MAGIC),
            "encrypted .aep-cart must contain zero plaintext \\0asm bytes"
        );
        let unsealed = unseal_encrypted_cartridge_v2_offline(
            &encrypted_blob,
            &capsule,
            &node_kem,
            &mint_kp.public,
            node_did,
            licence_id,
            &forensic_table,
        )
        .expect("encrypted .aep-cart unseals cleanly offline");
        assert_eq!(unsealed.wasm_bytes.as_slice(), minimal_wasm);

        // 3. Valid RUNSPACE.LEASE verifies and docks offline on AEP 2.9.
        let mut rlease = RunspaceOfflineLeaseV2 {
            schema_id: RUNSPACE_LEASE_V2_SCHEMA_ID.to_string(),
            lease_kind: LEASE_KIND_RUNSPACE.to_string(),
            lease_id: "rl-0001".to_string(),
            box_id: "node-01".to_string(),
            chain_id: "eip155:8453".to_string(),
            tx_hash: format!("0x{}", "b".repeat(64)),
            payer_wallet: "0x2222222222222222222222222222222222222222".to_string(),
            host_fingerprint_sha256: host_fp.clone(),
            sku_id: FA_RUNSPACES_SKU.to_string(),
            issued_at_utc: now - 60,
            valid_until_utc: now + 30 * 24 * 3600,
            grade: "Bounded(4)".to_string(),
            revocation_epoch: 1,
            mint_key_id: "mint-key-1".to_string(),
            successor_key_id: "mint-key-2".to_string(),
            digest_salt: 0,
            canonical_payload_sha256: String::new(),
            signature_algorithm: LEASE_V2_ALGO_MLDSA65.to_string(),
            signature_mldsa65_hex: String::new(),
        };
        sign_runspace_lease_v2(&mut rlease, &mint_kp).expect("sign RUNSPACE.LEASE");

        let verifier = OfflineRunspaceLeaseVerifier {
            local_host_fingerprint_sha256: host_fp.clone(),
            trusted_mint_public_keys_hex: vec![mint_pk_hex.clone()],
            revoked_lease_ids: BTreeSet::new(),
            min_revocation_epoch: 1,
        };

        let mut dock_lease = DockedCartridgeLease {
            sku_id: FA_RUNSPACES_SKU.to_string(),
            licence_id: licence_id.to_string(),
            node_did: node_did.to_string(),
            seat_slot: 1,
            max_active_nodes: 4,
            not_before_unix: now - 60,
            not_after_unix: now + 30 * 24 * 3600,
            revoked: false,
            biscuit_seal_sha256: String::new(),
            biscuit_signature_hex: String::new(),
            forensic_table_bytes: REQUIRED_FORENSIC_TABLE_BYTES,
        };
        sign_lease_mldsa65(&mut dock_lease, &mint_kp).expect("sign dock lease");

        let mut dock = CartridgeDock::new(node_did).with_trusted_issuer(mint_pk_hex);
        dock.mount_with_verified_runspace_lease_v2(
            &rlease,
            &verifier,
            dock_lease,
            Box::new(OfflineDockedRunspaceStub {
                sku: FA_RUNSPACES_SKU.to_string(),
                wasm_len: unsealed.wasm_bytes.len(),
            }),
            now,
        )
        .expect("valid RUNSPACE.LEASE must dock offline");
        let opened = dock
            .open_runspace(
                &DockOpenRunspaceRequest {
                    session_id: "sess-offline-dock-1".to_string(),
                    actor_id: "agent-29".to_string(),
                    initial_state: "open".to_string(),
                    manifest_gaplune: "edition: aep29-fa-wasm".to_string(),
                },
                now,
            )
            .expect("open_runspace offline");
        assert_eq!(opened.sku_id, FA_RUNSPACES_SKU);

        // 4. Negative checks: host mismatch, expired, revoked and signature bit-flip DENY.
        let mut wrong_host = verifier.clone();
        wrong_host.local_host_fingerprint_sha256 = "f".repeat(64);
        assert!(verify_runspace_lease_v2_offline(&rlease, &wrong_host, now).is_err());

        assert!(
            verify_runspace_lease_v2_offline(&rlease, &verifier, rlease.valid_until_utc + 1)
                .is_err()
        );

        let mut revoked_verifier = verifier.clone();
        revoked_verifier
            .revoked_lease_ids
            .insert(rlease.lease_id.clone());
        assert!(verify_runspace_lease_v2_offline(&rlease, &revoked_verifier, now).is_err());

        let mut bad_sig = rlease.clone();
        let mut sig_chars: Vec<char> = bad_sig.signature_mldsa65_hex.chars().collect();
        sig_chars[0] = if sig_chars[0] == 'a' { 'b' } else { 'a' };
        bad_sig.signature_mldsa65_hex = sig_chars.into_iter().collect();
        assert!(verify_runspace_lease_v2_offline(&bad_sig, &verifier, now).is_err());
    }
}
