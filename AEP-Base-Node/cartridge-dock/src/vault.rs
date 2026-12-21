//! Atomic `O_NOFOLLOW` cartridge vault, `ZeroizeOnDrop` credential/key storage,
//! Vending Mint `aep-fa-biscuit-v2` offline ML-DSA-65 verifier and signed CRL snapshot persistence.
//!
//! Security invariants (`DENY on miss`):
//! - Zero `unsafe` code.
//! - Every directory is mode `0700` and verified non-symlink (`O_NOFOLLOW | O_DIRECTORY`).
//! - Every lease, revocation snapshot, keypair and activation credential file is written atomically
//!   via temp file + `O_NOFOLLOW` + mode `0600` + `sync_all` + `rename` and verified non-symlink /
//!   non-group-readable on load.
//! - Plaintext `.wasm` bytes are NEVER persisted to disk; only encrypted `NLACART2` ciphertext blobs
//!   and PQ-wrapped MCK capsules reside on disk.

#![forbid(unsafe_code)]

use crate::{
    ct_eq_bytes, CartridgeDockError, DockedCartridgeLease, PAM_ENTITLEMENT_REQUIRED_CODE,
    REQUIRED_FORENSIC_TABLE_BYTES,
};
use aep_lattice_crypto::v2::PQEncryptedCapsuleV2;
use aep_lattice_crypto::{
    generate_kem_keypair, generate_sign_keypair, mldsa65_verify_detached, KemKeypair, SignKeypair,
};
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::{Zeroize, Zeroizing};

/// Canonical Vending Mint Biscuit v2 format label (`api.fa.newlisbon.agency`).
pub const VENDING_BISCUIT_FORMAT_V2: &str = "aep-fa-biscuit-v2";
/// Canonical Vending Mint Biscuit v2 authority signing domain (`FA-AUD-08`).
pub const VENDING_BISCUIT_SIG_DOMAIN_V2: &[u8] = b"aep-fa-lease-v2\0";
/// Canonical Vending Mint CRL signing domain (`GET /v1/revocations`).
pub const VENDING_CRL_SIG_DOMAIN_V1: &[u8] = b"aep-fa-revocations-crl-v1\0";
/// Default Vending Mint HTTPS origin (`api.fa.newlisbon.agency`).
pub const DEFAULT_VENDING_MINT_URL: &str = "https://api.fa.newlisbon.agency";

static ATOMIC_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Sensitive UTF-8 secret wrapper that zeroes heap bytes on drop and redacts `Debug`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ZeroizedSecretString(String);

impl ZeroizedSecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.trim().is_empty()
    }
}

impl fmt::Debug for ZeroizedSecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizedSecretString([REDACTED])")
    }
}

impl Zeroize for ZeroizedSecretString {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for ZeroizedSecretString {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Authority block inside an `aep-fa-biscuit-v2` offline thirty-day lease from Vending Mint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VendingBiscuitAuthority {
    pub lease_id: String,
    pub licence_id: String,
    pub node_did: String,
    pub cartridge_id: String,
    pub epoch_id: u64,
    pub seat_slot: u32,
    pub max_active_nodes: u32,
    pub forensic_table_sha256: String,
    pub issued_at: i64,
    pub expires_at: i64,
    #[serde(default)]
    pub digest_salt: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_attenuation_pk_hex: Option<String>,
    pub facts: Vec<String>,
    pub checks: Vec<String>,
}

/// Optional offline attenuation block chained onto a Vending Mint Biscuit v2 token.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VendingBiscuitAttenuationBlock {
    pub block_index: u32,
    pub checks: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restricted_cartridge: Option<String>,
    pub prev_sig_sha256: String,
    pub signature_hex: String,
}

/// Wire JSON decoded from the Base64URL `biscuit_lease` token returned by Vending Mint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VendingBiscuitToken {
    pub format: String,
    pub authority: VendingBiscuitAuthority,
    #[serde(default)]
    pub canonical_payload_sha256: String,
    pub authority_sig_hex: String,
    #[serde(default)]
    pub blocks: Vec<VendingBiscuitAttenuationBlock>,
}

/// Single revocation entry returned by `GET /v1/revocations`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevocationEntry {
    pub revocation_id: String,
    pub target_kind: String,
    pub target_id: String,
    #[serde(default)]
    pub licence_id: Option<String>,
    pub reason: String,
    pub revoked_at: i64,
}

/// Signed CRL snapshot returned by `GET /v1/revocations` and stored atomically via `O_NOFOLLOW`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedRevocationSnapshot {
    pub ok: bool,
    pub schema_id: String,
    pub revocation_epoch: u64,
    pub generated_at: i64,
    pub revocations: Vec<RevocationEntry>,
    pub crl_sha256: String,
    pub mint_public_key_hex: String,
    pub signature_mldsa65_hex: String,
}

impl SignedRevocationSnapshot {
    /// Collect all revoked licence IDs, node DIDs, lease IDs and epochs into a quick lookup set.
    pub fn revoked_target_ids(&self) -> BTreeSet<String> {
        self.revocations
            .iter()
            .map(|r| r.target_id.clone())
            .collect()
    }

    pub fn is_revoked(&self, licence_id: &str, node_did: &str, lease_id: Option<&str>) -> bool {
        self.revocations.iter().any(|r| {
            (r.target_kind == "licence" && r.target_id == licence_id)
                || (r.target_kind == "node"
                    && r.target_id == node_did
                    && r.licence_id
                        .as_deref()
                        .map(|lid| lid == licence_id)
                        .unwrap_or(true))
                || (r.target_kind == "lease" && lease_id == Some(r.target_id.as_str()))
        })
    }
}

fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Deterministic length-prefixed canonical bytes covered by a Vending Mint `aep-fa-biscuit-v2` signature.
pub fn vending_biscuit_authority_canonical_bytes(authority: &VendingBiscuitAuthority) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(VENDING_BISCUIT_SIG_DOMAIN_V2);
    for s in [
        authority.lease_id.as_str(),
        authority.licence_id.as_str(),
        authority.node_did.as_str(),
        authority.cartridge_id.as_str(),
        authority.forensic_table_sha256.as_str(),
        authority.holder_attenuation_pk_hex.as_deref().unwrap_or(""),
    ] {
        push_lp(&mut out, s.as_bytes());
    }
    out.extend_from_slice(&authority.epoch_id.to_be_bytes());
    out.extend_from_slice(&authority.seat_slot.to_be_bytes());
    out.extend_from_slice(&authority.max_active_nodes.to_be_bytes());
    out.extend_from_slice(&authority.issued_at.to_be_bytes());
    out.extend_from_slice(&authority.expires_at.to_be_bytes());
    out.extend_from_slice(&authority.digest_salt.to_be_bytes());
    out.extend_from_slice(&(authority.facts.len() as u32).to_be_bytes());
    for f in &authority.facts {
        push_lp(&mut out, f.as_bytes());
    }
    out.extend_from_slice(&(authority.checks.len() as u32).to_be_bytes());
    for c in &authority.checks {
        push_lp(&mut out, c.as_bytes());
    }
    out
}

/// Deterministic canonical signing bytes for `GET /v1/revocations` ML-DSA-65 CRL verification.
pub fn vending_crl_canonical_bytes(snapshot: &SignedRevocationSnapshot) -> Vec<u8> {
    let mut msg = Vec::with_capacity(256 + snapshot.revocations.len() * 96);
    msg.extend_from_slice(VENDING_CRL_SIG_DOMAIN_V1);
    msg.extend_from_slice(&snapshot.revocation_epoch.to_be_bytes());
    msg.extend_from_slice(&snapshot.generated_at.to_be_bytes());
    for r in &snapshot.revocations {
        for f in [
            r.revocation_id.as_bytes(),
            r.target_kind.as_bytes(),
            r.target_id.as_bytes(),
            r.reason.as_bytes(),
        ] {
            push_lp(&mut msg, f);
        }
        msg.extend_from_slice(&r.revoked_at.to_be_bytes());
    }
    msg
}

/// Verifies a signed CRL returned by `GET /v1/revocations` against pinned ML-DSA-65 issuer keys.
pub fn verify_signed_revocation_snapshot(
    snapshot: &SignedRevocationSnapshot,
    trusted_issuer_public_keys_hex: &[String],
    min_revocation_epoch: u64,
) -> Result<(), CartridgeDockError> {
    if !snapshot.ok {
        return Err(CartridgeDockError::pam_entitlement_required(
            "revocation snapshot reported ok=false",
        ));
    }
    if snapshot.revocation_epoch < min_revocation_epoch {
        return Err(CartridgeDockError::pam_entitlement_required(format!(
            "CRL rollback refused: epoch {} < local watermark {}",
            snapshot.revocation_epoch, min_revocation_epoch
        )));
    }
    if trusted_issuer_public_keys_hex.is_empty() {
        return Err(CartridgeDockError::pam_entitlement_required(
            "no trusted ML-DSA-65 issuer keys configured for CRL verification",
        ));
    }
    let msg = vending_crl_canonical_bytes(snapshot);
    let computed_sha = hex::encode(Sha256::digest(&msg));
    if !ct_eq_bytes(
        computed_sha.as_bytes(),
        snapshot.crl_sha256.trim().as_bytes(),
    ) {
        return Err(CartridgeDockError::pam_entitlement_required(
            "signed CRL SHA-256 mismatch",
        ));
    }
    let sig = hex::decode(snapshot.signature_mldsa65_hex.trim()).map_err(|_| {
        CartridgeDockError::pam_entitlement_required("malformed CRL ML-DSA-65 signature hex")
    })?;
    for pk_hex in trusted_issuer_public_keys_hex {
        if let Ok(pk) = hex::decode(pk_hex.trim()) {
            if !pk.is_empty() && mldsa65_verify_detached(&msg, &sig, &pk).is_ok() {
                return Ok(());
            }
        }
    }
    Err(CartridgeDockError::pam_entitlement_required(
        "CRL ML-DSA-65 signature did not match any trusted issuer key",
    ))
}

/// Verifies a Vending Mint `aep-fa-biscuit-v2` thirty-day offline lease token against pinned
/// ML-DSA-65 issuer public keys, `expected_node_did`, `expected_sku_id`, `now_unix` and optional CRL.
pub fn verify_vending_biscuit_v2_offline(
    encoded_token: &str,
    trusted_issuer_public_keys_hex: &[String],
    expected_node_did: &str,
    expected_sku_id: &str,
    now_unix: i64,
    crl: Option<&SignedRevocationSnapshot>,
    error_code: &'static str,
) -> Result<VendingBiscuitToken, CartridgeDockError> {
    let raw = B64_URL
        .decode(encoded_token.trim().as_bytes())
        .or_else(|_| B64_STD.decode(encoded_token.trim().as_bytes()))
        .map_err(|_| {
            CartridgeDockError::entitlement_required_with_code(
                error_code,
                "malformed Biscuit v2 Base64 encoding",
            )
        })?;
    let token: VendingBiscuitToken = serde_json::from_slice(&raw).map_err(|_| {
        CartridgeDockError::entitlement_required_with_code(
            error_code,
            "malformed Biscuit v2 JSON payload",
        )
    })?;
    if token.format != VENDING_BISCUIT_FORMAT_V2 {
        return Err(CartridgeDockError::entitlement_required_with_code(
            error_code,
            format!("unsupported Biscuit lease format '{}'", token.format),
        ));
    }
    if trusted_issuer_public_keys_hex.is_empty() {
        return Err(CartridgeDockError::entitlement_required_with_code(
            error_code,
            "no trusted ML-DSA-65 issuer keys configured",
        ));
    }
    let canon = vending_biscuit_authority_canonical_bytes(&token.authority);
    let computed_sha = hex::encode(Sha256::digest(&canon));
    if !token.canonical_payload_sha256.is_empty()
        && !ct_eq_bytes(
            computed_sha.as_bytes(),
            token.canonical_payload_sha256.trim().as_bytes(),
        )
    {
        return Err(CartridgeDockError::entitlement_required_with_code(
            error_code,
            "Biscuit v2 canonical payload SHA-256 mismatch",
        ));
    }
    let sig = hex::decode(token.authority_sig_hex.trim()).map_err(|_| {
        CartridgeDockError::entitlement_required_with_code(
            error_code,
            "malformed Biscuit v2 ML-DSA-65 signature hex",
        )
    })?;
    let mut sig_ok = false;
    for pk_hex in trusted_issuer_public_keys_hex {
        if let Ok(pk) = hex::decode(pk_hex.trim()) {
            if !pk.is_empty() && mldsa65_verify_detached(&canon, &sig, &pk).is_ok() {
                sig_ok = true;
                break;
            }
        }
    }
    if !sig_ok {
        return Err(CartridgeDockError::entitlement_required_with_code(
            error_code,
            "Biscuit v2 ML-DSA-65 signature invalid",
        ));
    }
    if token.authority.node_did != expected_node_did {
        return Err(CartridgeDockError::entitlement_required_with_code(
            error_code,
            format!(
                "Biscuit v2 node DID '{}' does not match local node '{}'",
                token.authority.node_did, expected_node_did
            ),
        ));
    }
    if token.authority.cartridge_id != expected_sku_id {
        return Err(CartridgeDockError::entitlement_required_with_code(
            error_code,
            format!(
                "Biscuit v2 SKU '{}' does not match expected '{}'",
                token.authority.cartridge_id, expected_sku_id
            ),
        ));
    }
    if token.authority.seat_slot == 0
        || token.authority.seat_slot > token.authority.max_active_nodes
    {
        return Err(CartridgeDockError::entitlement_required_with_code(
            error_code,
            format!(
                "Biscuit v2 invalid seat slot {}/{}",
                token.authority.seat_slot, token.authority.max_active_nodes
            ),
        ));
    }
    if now_unix < token.authority.issued_at || now_unix > token.authority.expires_at {
        return Err(CartridgeDockError::entitlement_required_with_code(
            error_code,
            format!(
                "Biscuit v2 lease outside validity window [{}, {}] at {}",
                token.authority.issued_at, token.authority.expires_at, now_unix
            ),
        ));
    }
    for block in &token.blocks {
        if let Some(max_exp) = block.max_expires_at {
            if now_unix > max_exp {
                return Err(CartridgeDockError::entitlement_required_with_code(
                    error_code,
                    format!("Biscuit v2 attenuated expiry {max_exp} exceeded at {now_unix}"),
                ));
            }
        }
        if let Some(ref restricted) = block.restricted_cartridge {
            if restricted != expected_sku_id {
                return Err(CartridgeDockError::entitlement_required_with_code(
                    error_code,
                    format!("Biscuit v2 restricted to SKU '{restricted}'"),
                ));
            }
        }
    }
    if let Some(snapshot) = crl {
        if snapshot.is_revoked(
            &token.authority.licence_id,
            &token.authority.node_did,
            Some(&token.authority.lease_id),
        ) {
            return Err(CartridgeDockError::entitlement_required_with_code(
                error_code,
                format!(
                    "Biscuit v2 licence '{}' or node '{}' is revoked in signed CRL",
                    token.authority.licence_id, token.authority.node_did
                ),
            ));
        }
    }
    Ok(token)
}

/// Converts a verified Vending Mint `VendingBiscuitToken` into a `DockedCartridgeLease`
/// preserving all authority metadata.
pub fn vending_token_to_docked_lease(token: &VendingBiscuitToken) -> DockedCartridgeLease {
    DockedCartridgeLease {
        sku_id: token.authority.cartridge_id.clone(),
        licence_id: token.authority.licence_id.clone(),
        node_did: token.authority.node_did.clone(),
        seat_slot: token.authority.seat_slot,
        max_active_nodes: token.authority.max_active_nodes,
        not_before_unix: token.authority.issued_at,
        not_after_unix: token.authority.expires_at,
        revoked: false,
        biscuit_seal_sha256: token.canonical_payload_sha256.clone(),
        biscuit_signature_hex: token.authority_sig_hex.clone(),
        forensic_table_bytes: REQUIRED_FORENSIC_TABLE_BYTES,
    }
}

/// Persisted per-SKU bundle received from `POST /v1/unlock` or `POST /v1/x402/unlock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredCartridgeBundle {
    pub licence_id: String,
    pub cartridge_id: String,
    pub version: String,
    pub epoch_id: u64,
    pub seat_slot: u32,
    pub active_nodes: u32,
    pub max_active_nodes: u32,
    pub wrapped_mck: PQEncryptedCapsuleV2,
    pub biscuit_lease: String,
    pub lease_expires_at: i64,
    pub forensic_table_b64: String,
    pub forensic_table_sha256: String,
    pub r2_key: String,
    pub ciphertext_sha256: String,
    pub mint_public_key_hex: String,
    /// Renewal channel: `"stripe"` or `"x402"`.
    pub billing_channel: String,
    pub updated_at_unix: i64,
}

/// Local node cryptographic identity persisted under `<data_dir>/cartridges/node-identity.json`
/// (`O_NOFOLLOW`, mode `0600`, `Zeroize` on drop).
pub struct NodeCartridgeIdentity {
    pub node_did: String,
    kem_public: Vec<u8>,
    kem_secret: Zeroizing<Vec<u8>>,
    pop_public: Vec<u8>,
    pop_secret: Zeroizing<Vec<u8>>,
}

impl NodeCartridgeIdentity {
    pub fn kem_keypair(&self) -> KemKeypair {
        KemKeypair {
            public: self.kem_public.clone(),
            secret: (*self.kem_secret).clone(),
        }
    }

    pub fn pop_keypair(&self) -> SignKeypair {
        SignKeypair {
            public: self.pop_public.clone(),
            secret: (*self.pop_secret).clone(),
        }
    }

    pub fn kem_public_hex(&self) -> String {
        hex::encode(&self.kem_public)
    }

    pub fn pop_public_hex(&self) -> String {
        hex::encode(&self.pop_public)
    }
}

impl fmt::Debug for NodeCartridgeIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeCartridgeIdentity")
            .field("node_did", &self.node_did)
            .field("kem_public_len", &self.kem_public.len())
            .field("kem_secret", &"[REDACTED]")
            .field("pop_public_len", &self.pop_public.len())
            .field("pop_secret", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
struct NodeIdentityWire {
    node_did: String,
    kem_public_hex: String,
    kem_secret_hex: String,
    pop_public_hex: String,
    pop_secret_hex: String,
}

/// Stored Vending Mint client credentials (`O_NOFOLLOW`, mode `0600`, zeroized on drop).
#[derive(Clone)]
pub struct StoredVendingCredentials {
    pub api_base_url: String,
    pub activation_code: Option<ZeroizedSecretString>,
    pub trusted_issuer_public_keys_hex: Vec<String>,
}

impl fmt::Debug for StoredVendingCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredVendingCredentials")
            .field("api_base_url", &self.api_base_url)
            .field(
                "activation_code",
                &self.activation_code.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "trusted_issuer_public_keys_hex",
                &self.trusted_issuer_public_keys_hex.len(),
            )
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
struct CredentialsWire {
    api_base_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    activation_code: Option<String>,
    #[serde(default)]
    trusted_issuer_public_keys_hex: Vec<String>,
}

/// Ensures `dir` exists as a non-symlink directory with mode `0700` (`O_NOFOLLOW | O_DIRECTORY`).
pub fn ensure_private_dir_nofollow(dir: &Path) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing symlink cartridge vault directory {}",
                    dir.display()
                ),
            ));
        }
    }
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let d = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(dir)?;
        let mut perms = d.metadata()?.permissions();
        if (perms.mode() & 0o777) != 0o700 {
            perms.set_mode(0o700);
            d.set_permissions(perms)?;
        }
    }
    Ok(())
}

/// Atomically writes `bytes` to `path` using a sibling `O_NOFOLLOW` `0600` temp file + `sync_all` + `rename`.
/// Refuses symlink targets and symlink parent directories (`DENY on miss`).
pub fn write_private_atomic_nofollow(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "target path has no parent"))?;
    ensure_private_dir_nofollow(parent)?;

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing symlink write target {}", path.display()),
            ));
        }
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid file name"))?;
    let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
    }
    let mut tmp = opts.open(&tmp_path)?;
    if let Err(e) = tmp.write_all(bytes).and_then(|()| tmp.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(tmp);

    // Re-check destination is not a symlink immediately prior to atomic rename.
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            let _ = fs::remove_file(&tmp_path);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing symlink target {}", path.display()),
            ));
        }
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

/// Reads an existing private file strictly with `O_NOFOLLOW`, rejecting symlinks, non-regular
/// files and group/world-readable modes (`DENY on miss`). Returns a `Zeroizing<Vec<u8>>`.
pub fn read_private_nofollow(path: &Path) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing symlink file {}", path.display()),
            );
        }
        e
    })?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing non-regular file {}", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing group/world-accessible file {} (mode {:04o})",
                    path.display(),
                    mode
                ),
            ));
        }
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.read_to_end(&mut buf)?;
    Ok(buf)
}

fn sanitize_sku_filename(sku_id: &str) -> Result<String, CartridgeDockError> {
    let trimmed = sku_id.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(CartridgeDockError::entitlement_required_with_code(
            PAM_ENTITLEMENT_REQUIRED_CODE,
            format!("invalid cartridge SKU identifier '{sku_id}'"),
        ));
    }
    Ok(trimmed.to_string())
}

/// Persistent `O_NOFOLLOW` storage manager for headless AEP 2.9 cartridges, leases and CRLs.
#[derive(Debug, Clone)]
pub struct CartridgeVault {
    root_dir: PathBuf,
}

impl CartridgeVault {
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        Self {
            root_dir: data_dir.as_ref().join("cartridges"),
        }
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn identity_path(&self) -> PathBuf {
        self.root_dir.join("node-identity.json")
    }

    pub fn credentials_path(&self) -> PathBuf {
        self.root_dir.join("credentials.json")
    }

    pub fn revocations_path(&self) -> PathBuf {
        self.root_dir.join("revocations.json")
    }

    pub fn lease_bundle_path(&self, sku_id: &str) -> Result<PathBuf, CartridgeDockError> {
        let safe = sanitize_sku_filename(sku_id)?;
        Ok(self.root_dir.join("leases").join(format!("{safe}.json")))
    }

    pub fn encrypted_blob_path(&self, sku_id: &str) -> Result<PathBuf, CartridgeDockError> {
        let safe = sanitize_sku_filename(sku_id)?;
        Ok(self.root_dir.join("blobs").join(format!("{safe}.enc")))
    }

    /// Loads or atomically mints the node's DID, ML-KEM-768 keypair and ML-DSA-65 PoP keypair.
    pub fn load_or_create_identity(
        &self,
        preferred_node_did: Option<&str>,
    ) -> Result<NodeCartridgeIdentity, CartridgeDockError> {
        let path = self.identity_path();
        if path.exists() {
            let raw = read_private_nofollow(&path).map_err(|e| {
                CartridgeDockError::pam_entitlement_required(format!(
                    "failed to load node cartridge identity: {e}"
                ))
            })?;
            let mut wire: NodeIdentityWire = serde_json::from_slice(&raw).map_err(|e| {
                CartridgeDockError::pam_entitlement_required(format!(
                    "malformed node cartridge identity: {e}"
                ))
            })?;
            let kem_public = hex::decode(wire.kem_public_hex.trim()).map_err(|_| {
                CartridgeDockError::pam_entitlement_required("invalid kem_public_hex")
            })?;
            let kem_secret =
                Zeroizing::new(hex::decode(wire.kem_secret_hex.trim()).map_err(|_| {
                    CartridgeDockError::pam_entitlement_required("invalid kem_secret_hex")
                })?);
            let pop_public = hex::decode(wire.pop_public_hex.trim()).map_err(|_| {
                CartridgeDockError::pam_entitlement_required("invalid pop_public_hex")
            })?;
            let pop_secret =
                Zeroizing::new(hex::decode(wire.pop_secret_hex.trim()).map_err(|_| {
                    CartridgeDockError::pam_entitlement_required("invalid pop_secret_hex")
                })?);
            wire.kem_secret_hex.zeroize();
            wire.pop_secret_hex.zeroize();
            return Ok(NodeCartridgeIdentity {
                node_did: wire.node_did,
                kem_public,
                kem_secret,
                pop_public,
                pop_secret,
            });
        }

        let kem = generate_kem_keypair();
        let pop = generate_sign_keypair();
        let fp = hex::encode(&Sha256::digest(&kem.public)[..16]);
        let node_did = preferred_node_did
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("did:aep:node-{fp}"));
        let mut wire = NodeIdentityWire {
            node_did: node_did.clone(),
            kem_public_hex: hex::encode(&kem.public),
            kem_secret_hex: hex::encode(&kem.secret),
            pop_public_hex: hex::encode(&pop.public),
            pop_secret_hex: hex::encode(&pop.secret),
        };
        let encoded = Zeroizing::new(serde_json::to_vec_pretty(&wire).map_err(|e| {
            CartridgeDockError::pam_entitlement_required(format!("identity encode failed: {e}"))
        })?);
        wire.kem_secret_hex.zeroize();
        wire.pop_secret_hex.zeroize();
        write_private_atomic_nofollow(&path, &encoded).map_err(|e| {
            CartridgeDockError::pam_entitlement_required(format!(
                "atomic O_NOFOLLOW identity write failed: {e}"
            ))
        })?;

        Ok(NodeCartridgeIdentity {
            node_did,
            kem_public: kem.public.clone(),
            kem_secret: Zeroizing::new(kem.secret.clone()),
            pop_public: pop.public.clone(),
            pop_secret: Zeroizing::new(pop.secret.clone()),
        })
    }

    pub fn save_credentials(
        &self,
        creds: &StoredVendingCredentials,
    ) -> Result<(), CartridgeDockError> {
        let mut wire = CredentialsWire {
            api_base_url: creds.api_base_url.clone(),
            activation_code: creds
                .activation_code
                .as_ref()
                .map(|c| c.as_str().to_string()),
            trusted_issuer_public_keys_hex: creds.trusted_issuer_public_keys_hex.clone(),
        };
        let bytes = Zeroizing::new(serde_json::to_vec_pretty(&wire).map_err(|e| {
            CartridgeDockError::pam_entitlement_required(format!("credentials encode failed: {e}"))
        })?);
        if let Some(ref mut code) = wire.activation_code {
            code.zeroize();
        }
        write_private_atomic_nofollow(&self.credentials_path(), &bytes).map_err(|e| {
            CartridgeDockError::pam_entitlement_required(format!(
                "atomic O_NOFOLLOW credentials write failed: {e}"
            ))
        })
    }

    pub fn load_credentials(&self) -> Result<Option<StoredVendingCredentials>, CartridgeDockError> {
        let path = self.credentials_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = read_private_nofollow(&path).map_err(|e| {
            CartridgeDockError::pam_entitlement_required(format!(
                "failed to load cartridge credentials: {e}"
            ))
        })?;
        let mut wire: CredentialsWire = serde_json::from_slice(&raw).map_err(|e| {
            CartridgeDockError::pam_entitlement_required(format!(
                "malformed cartridge credentials: {e}"
            ))
        })?;
        let activation_code = wire
            .activation_code
            .take()
            .filter(|s| !s.trim().is_empty())
            .map(ZeroizedSecretString::new);
        Ok(Some(StoredVendingCredentials {
            api_base_url: wire.api_base_url,
            activation_code,
            trusted_issuer_public_keys_hex: wire.trusted_issuer_public_keys_hex,
        }))
    }

    pub fn save_bundle(
        &self,
        bundle: &StoredCartridgeBundle,
    ) -> Result<PathBuf, CartridgeDockError> {
        let path = self.lease_bundle_path(&bundle.cartridge_id)?;
        let bytes = Zeroizing::new(serde_json::to_vec_pretty(bundle).map_err(|e| {
            CartridgeDockError::pam_entitlement_required(format!("bundle encode failed: {e}"))
        })?);
        write_private_atomic_nofollow(&path, &bytes).map_err(|e| {
            CartridgeDockError::pam_entitlement_required(format!(
                "atomic O_NOFOLLOW lease persist failed: {e}"
            ))
        })?;
        Ok(path)
    }

    pub fn load_bundle(
        &self,
        sku_id: &str,
    ) -> Result<Option<StoredCartridgeBundle>, CartridgeDockError> {
        let path = self.lease_bundle_path(sku_id)?;
        if !path.exists() {
            return Ok(None);
        }
        let raw = read_private_nofollow(&path).map_err(|e| {
            CartridgeDockError::pam_entitlement_required(format!(
                "failed to load stored lease bundle: {e}"
            ))
        })?;
        let bundle: StoredCartridgeBundle = serde_json::from_slice(&raw).map_err(|e| {
            CartridgeDockError::pam_entitlement_required(format!(
                "malformed stored lease bundle: {e}"
            ))
        })?;
        Ok(Some(bundle))
    }

    /// Atomically persists an encrypted `NLACART2` ciphertext blob (`O_NOFOLLOW`, mode `0600`).
    /// Strictly refuses plaintext `\0asm` binaries on disk (`DENY on miss`).
    pub fn save_encrypted_blob(
        &self,
        sku_id: &str,
        encrypted_blob: &[u8],
    ) -> Result<PathBuf, CartridgeDockError> {
        if encrypted_blob.len() >= 4 && encrypted_blob[0..4] == crate::RAW_WASM_MAGIC {
            return Err(CartridgeDockError::pam_entitlement_required(
                "plaintext \\0asm WASM artifact refused for on-disk persistence (DENY on miss)",
            ));
        }
        if encrypted_blob.len() < 12 || &encrypted_blob[0..8] != crate::CART_V2_MAGIC {
            return Err(CartridgeDockError::pam_entitlement_required(
                "only encrypted NLACART2 cartridge blobs may be persisted to disk",
            ));
        }
        let path = self.encrypted_blob_path(sku_id)?;
        write_private_atomic_nofollow(&path, encrypted_blob).map_err(|e| {
            CartridgeDockError::pam_entitlement_required(format!(
                "atomic O_NOFOLLOW blob persist failed: {e}"
            ))
        })?;
        Ok(path)
    }

    pub fn load_encrypted_blob(&self, sku_id: &str) -> Result<Option<Vec<u8>>, CartridgeDockError> {
        let path = self.encrypted_blob_path(sku_id)?;
        if !path.exists() {
            return Ok(None);
        }
        let raw = read_private_nofollow(&path).map_err(|e| {
            CartridgeDockError::pam_entitlement_required(format!(
                "failed to load encrypted cartridge blob: {e}"
            ))
        })?;
        Ok(Some(raw.to_vec()))
    }

    /// Atomically saves a verified `SignedRevocationSnapshot` (`O_NOFOLLOW`, mode `0600`) after
    /// enforcing monotonic `revocation_epoch` rollback protection.
    pub fn save_revocations(
        &self,
        snapshot: &SignedRevocationSnapshot,
        trusted_issuer_public_keys_hex: &[String],
    ) -> Result<PathBuf, CartridgeDockError> {
        let min_epoch = self
            .load_revocations()?
            .map(|prev| prev.revocation_epoch)
            .unwrap_or(0);
        verify_signed_revocation_snapshot(snapshot, trusted_issuer_public_keys_hex, min_epoch)?;
        let path = self.revocations_path();
        let bytes = Zeroizing::new(serde_json::to_vec_pretty(snapshot).map_err(|e| {
            CartridgeDockError::pam_entitlement_required(format!("CRL encode failed: {e}"))
        })?);
        write_private_atomic_nofollow(&path, &bytes).map_err(|e| {
            CartridgeDockError::pam_entitlement_required(format!(
                "atomic O_NOFOLLOW CRL persist failed: {e}"
            ))
        })?;
        Ok(path)
    }

    pub fn load_revocations(&self) -> Result<Option<SignedRevocationSnapshot>, CartridgeDockError> {
        let path = self.revocations_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = read_private_nofollow(&path).map_err(|e| {
            CartridgeDockError::pam_entitlement_required(format!(
                "failed to load stored revocation snapshot: {e}"
            ))
        })?;
        let snapshot: SignedRevocationSnapshot = serde_json::from_slice(&raw).map_err(|e| {
            CartridgeDockError::pam_entitlement_required(format!(
                "malformed stored revocation snapshot: {e}"
            ))
        })?;
        Ok(Some(snapshot))
    }
}
