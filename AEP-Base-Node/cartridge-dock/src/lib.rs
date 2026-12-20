//! Thin DENY-on-miss Cartridge Dock bridge for AEP 2.9 Base Node.
//!
//! This open-source crate contains ZERO commercial Runspace engine logic.
//! It validates the local docked `.aep-cart` v2 Biscuit lease using FIPS 204
//! ML-DSA-65 (`aep-lattice-crypto`) and delegates `open_runspace` strictly to a
//! mounted external cartridge runtime, returning deterministic
//! `aep.runspace.entitlement_required` whenever unlicensed, expired, revoked or
//! unbound to the local Base Node DID.

use aep_lattice_crypto::{mldsa65_sign_detached, mldsa65_verify_detached, SignKeypair};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Domain prefix bound into canonical `.aep-cart` v2 Biscuit lease seals and signatures.
pub const LEASE_CANONICAL_DOMAIN: &[u8] = b"aep.cartridge.lease.v2\0";

/// Canonical deterministic error code returned on any missing or invalid Runspaces entitlement.
pub const ENTITLEMENT_REQUIRED_CODE: &str = "aep.runspace.entitlement_required";
/// Canonical deterministic error code returned on any missing or invalid PAM entitlement.
pub const PAM_ENTITLEMENT_REQUIRED_CODE: &str = "aep.pam.entitlement_required";
/// Open-protocol `.aep-cart` v2 SKU identifier for local AEP 2.9 Runspaces execution.
pub const RUNSPACES_CARTRIDGE_SKU: &str = "aep-runspaces-addon-v1.aep-cart";
/// Open-protocol `.aep-cart` v2 SKU identifier for local AEP 2.9 PAM add-on execution.
pub const PAM_CARTRIDGE_SKU: &str = "aep-pam-addon-v1.aep-cart";
/// Default `.aep-cart` SKU identifiers accepted by the AEP 2.9 Cartridge Dock.
pub const ACCEPTED_CARTRIDGE_SKUS: &[&str] = &[RUNSPACES_CARTRIDGE_SKU, PAM_CARTRIDGE_SKU];
/// Mandatory forensic attribution table length in bytes (4 KiB).
pub const REQUIRED_FORENSIC_TABLE_BYTES: usize = 4096;

/// Returns true iff `sku_id` is a default open-protocol `.aep-cart` SKU.
pub fn is_accepted_cartridge_sku(sku_id: &str) -> bool {
    ACCEPTED_CARTRIDGE_SKUS.contains(&sku_id)
}

/// Verified offline Biscuit lease mounted alongside a decrypted local cartridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockedCartridgeLease {
    pub sku_id: String,
    pub licence_id: String,
    pub node_did: String,
    pub seat_slot: u32,
    pub max_active_nodes: u32,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub revoked: bool,
    pub biscuit_seal_sha256: String,
    #[serde(default)]
    pub biscuit_signature_hex: String,
    pub forensic_table_bytes: usize,
}

/// Deterministic length-prefixed canonical encoding for an `.aep-cart` v2 Biscuit lease.
pub fn canonical_lease_bytes(lease: &DockedCartridgeLease) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        LEASE_CANONICAL_DOMAIN.len()
            + 12
            + lease.sku_id.len()
            + lease.licence_id.len()
            + lease.node_did.len()
            + 33,
    );
    out.extend_from_slice(LEASE_CANONICAL_DOMAIN);
    for field in [&lease.sku_id, &lease.licence_id, &lease.node_did] {
        let b = field.as_bytes();
        out.extend_from_slice(&(b.len() as u32).to_be_bytes());
        out.extend_from_slice(b);
    }
    out.extend_from_slice(&lease.seat_slot.to_be_bytes());
    out.extend_from_slice(&lease.max_active_nodes.to_be_bytes());
    out.extend_from_slice(&lease.not_before_unix.to_be_bytes());
    out.extend_from_slice(&lease.not_after_unix.to_be_bytes());
    out.push(u8::from(lease.revoked));
    out.extend_from_slice(&(lease.forensic_table_bytes as u64).to_be_bytes());
    out
}

/// Compute lowercase 64-hex SHA-256 over [`canonical_lease_bytes`].
pub fn compute_lease_seal_sha256(lease: &DockedCartridgeLease) -> String {
    hex::encode(Sha256::digest(canonical_lease_bytes(lease)))
}

/// Seal and sign `lease` in place with a FIPS 204 ML-DSA-65 issuer keypair.
pub fn sign_lease_mldsa65(
    lease: &mut DockedCartridgeLease,
    issuer_keypair: &SignKeypair,
) -> Result<(), CartridgeDockError> {
    let canon = canonical_lease_bytes(lease);
    lease.biscuit_seal_sha256 = hex::encode(Sha256::digest(&canon));
    let sig = mldsa65_sign_detached(&canon, issuer_keypair)
        .map_err(|_| CartridgeDockError::entitlement_required("ML-DSA-65 lease signing failed"))?;
    lease.biscuit_signature_hex = hex::encode(sig);
    Ok(())
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a
        .iter()
        .zip(b.iter())
        .fold(0u8, |acc, (&x, &y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// Verify `biscuit_seal_sha256` and detached FIPS 204 ML-DSA-65 `biscuit_signature_hex`
/// against pinned issuer ML-DSA-65 public keys (DENY on miss).
pub fn verify_lease_signature(
    lease: &DockedCartridgeLease,
    trusted_issuer_public_keys_hex: &[String],
) -> Result<(), CartridgeDockError> {
    if trusted_issuer_public_keys_hex.is_empty() {
        return Err(CartridgeDockError::entitlement_required(
            "no trusted ML-DSA-65 Biscuit issuer public keys configured",
        ));
    }
    let seal = hex::decode(lease.biscuit_seal_sha256.trim())
        .map_err(|_| CartridgeDockError::entitlement_required("malformed Biscuit seal hex"))?;
    let canon = canonical_lease_bytes(lease);
    let expected = Sha256::digest(&canon);
    if seal.len() != 32 || !ct_eq_bytes(&seal, expected.as_slice()) {
        return Err(CartridgeDockError::entitlement_required(
            "Biscuit seal SHA-256 mismatch",
        ));
    }
    let sig = hex::decode(lease.biscuit_signature_hex.trim())
        .map_err(|_| CartridgeDockError::entitlement_required("malformed Biscuit signature hex"))?;
    if sig.is_empty() {
        return Err(CartridgeDockError::entitlement_required(
            "missing ML-DSA-65 Biscuit signature",
        ));
    }
    for pk_hex in trusted_issuer_public_keys_hex {
        if let Ok(pk) = hex::decode(pk_hex.trim()) {
            if !pk.is_empty() && mldsa65_verify_detached(&canon, &sig, &pk).is_ok() {
                return Ok(());
            }
        }
    }
    Err(CartridgeDockError::entitlement_required(
        "Biscuit ML-DSA-65 signature did not match any trusted issuer key",
    ))
}

/// Request forwarded from an AEP 2.9 client (`openRunspace`) into the docked cartridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockOpenRunspaceRequest {
    pub session_id: String,
    pub actor_id: String,
    pub initial_state: String,
    pub manifest_gaplune: String,
}

/// Opaque session descriptor returned by a mounted external cartridge upon `openRunspace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockOpenRunspaceResponse {
    pub sku_id: String,
    pub session_id: String,
    pub lease_id: String,
    pub projected_verbs: Vec<String>,
    pub metadata: Value,
}

/// Thin open-protocol PAM verb selector forwarded strictly to a docked commercial PAM cartridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PamDockVerb {
    OcapMintLease,
    OcapRevokeLease,
    ReachabilityCompileProof,
    PrincipalVerifyCosign,
    EscalateFreezeCheckpoint,
    EscalateApplyDecision,
    DiscoverScanVirtualTree,
}

/// Open-protocol request forwarded from an AEP 2.9 client into a mounted PAM cartridge runtime.
/// Carries strictly opaque handles, digests and policy payloads (zero raw secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockPamRequest {
    pub session_id: String,
    pub agent_did: String,
    pub verb: PamDockVerb,
    pub policy_sha256: String,
    pub payload: Value,
}

/// Opaque PAM execution response returned by a mounted external `.aep-cart` v2 PAM runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockPamResponse {
    pub sku_id: String,
    pub session_id: String,
    pub lease_id: String,
    pub verb: PamDockVerb,
    pub verdict: String,
    pub output: Value,
}

/// Deterministic entitlement status summary for one docked cartridge slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockedCartridgeSlotStatus {
    pub slot_kind: String,
    pub expected_sku_id: String,
    pub mounted: bool,
    pub entitled: bool,
    pub licence_id: Option<String>,
    pub seat_slot: Option<u32>,
    pub not_after_unix: Option<i64>,
    pub error_code: Option<String>,
}

/// Deterministic Cartridge Dock errors (DENY on miss).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CartridgeDockError {
    #[error("{code}: {detail}")]
    EntitlementRequired { code: &'static str, detail: String },
    #[error("docked cartridge execution failed: {detail}")]
    CartridgeExecutionFailed { detail: String },
}

impl CartridgeDockError {
    pub fn entitlement_required(detail: impl Into<String>) -> Self {
        Self::EntitlementRequired {
            code: ENTITLEMENT_REQUIRED_CODE,
            detail: detail.into(),
        }
    }

    pub fn pam_entitlement_required(detail: impl Into<String>) -> Self {
        Self::EntitlementRequired {
            code: PAM_ENTITLEMENT_REQUIRED_CODE,
            detail: detail.into(),
        }
    }

    pub fn entitlement_required_with_code(code: &'static str, detail: impl Into<String>) -> Self {
        Self::EntitlementRequired {
            code,
            detail: detail.into(),
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::EntitlementRequired { code, .. } => code,
            Self::CartridgeExecutionFailed { .. } => "aep.cartridge.execution_failed",
        }
    }
}

/// Host bridge trait implemented exclusively by a decrypted external `.aep-cart` v2 Runspaces runtime.
pub trait DockedRunspaceCartridge {
    fn sku_id(&self) -> &str;

    fn open_runspace(
        &mut self,
        lease: &DockedCartridgeLease,
        req: &DockOpenRunspaceRequest,
    ) -> Result<DockOpenRunspaceResponse, String>;
}

/// Host bridge trait implemented exclusively by a decrypted external `.aep-cart` v2 PAM runtime.
pub trait DockedPamCartridge {
    fn sku_id(&self) -> &str;

    fn invoke_pam(
        &mut self,
        lease: &DockedCartridgeLease,
        req: &DockPamRequest,
    ) -> Result<DockPamResponse, String>;
}

/// Local AEP 2.9 Base Node Cartridge Dock enforcing strict DENY-on-miss entitlement gating
/// across Runspaces and PAM `.aep-cart` v2 cartridges.
pub struct CartridgeDock {
    local_node_did: String,
    trusted_issuer_public_keys_hex: Vec<String>,
    accepted_skus: Vec<String>,
    pam_sku: String,
    mounted_lease: Option<DockedCartridgeLease>,
    mounted_cartridge: Option<Box<dyn DockedRunspaceCartridge>>,
    mounted_pam_lease: Option<DockedCartridgeLease>,
    mounted_pam_cartridge: Option<Box<dyn DockedPamCartridge>>,
}

impl CartridgeDock {
    /// Creates an empty unlicensed Cartridge Dock bound to `local_node_did`.
    pub fn new(local_node_did: impl Into<String>) -> Self {
        Self {
            local_node_did: local_node_did.into(),
            trusted_issuer_public_keys_hex: Vec::new(),
            accepted_skus: ACCEPTED_CARTRIDGE_SKUS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            pam_sku: PAM_CARTRIDGE_SKU.to_string(),
            mounted_lease: None,
            mounted_cartridge: None,
            mounted_pam_lease: None,
            mounted_pam_cartridge: None,
        }
    }

    /// Adds a pinned FIPS 204 ML-DSA-65 issuer public key (hex) using builder style.
    pub fn with_trusted_issuer(mut self, public_key_hex: impl Into<String>) -> Self {
        self.add_trusted_issuer(public_key_hex);
        self
    }

    /// Appends a pinned FIPS 204 ML-DSA-65 issuer public key (hex) to this dock.
    pub fn add_trusted_issuer(&mut self, public_key_hex: impl Into<String>) {
        self.trusted_issuer_public_keys_hex
            .push(public_key_hex.into());
    }

    /// Registers an additional external distributor cartridge SKU identifier using builder style.
    pub fn with_accepted_sku(mut self, sku_id: impl Into<String>) -> Self {
        self.add_accepted_sku(sku_id);
        self
    }

    /// Registers an additional external distributor cartridge SKU identifier on this dock.
    pub fn add_accepted_sku(&mut self, sku_id: impl Into<String>) {
        let sku = sku_id.into();
        if !sku.is_empty() && !self.accepted_skus.iter().any(|existing| existing == &sku) {
            self.accepted_skus.push(sku);
        }
    }

    /// Configures the expected PAM cartridge SKU identifier using builder style and adds it to accepted SKUs.
    pub fn with_pam_sku(mut self, sku_id: impl Into<String>) -> Self {
        self.set_pam_sku(sku_id);
        self
    }

    /// Configures the expected PAM cartridge SKU identifier and adds it to accepted SKUs.
    pub fn set_pam_sku(&mut self, sku_id: impl Into<String>) {
        let sku = sku_id.into();
        if !sku.is_empty() {
            self.add_accepted_sku(sku.clone());
            self.pam_sku = sku;
        }
    }

    fn is_sku_accepted(&self, sku_id: &str) -> bool {
        self.accepted_skus.iter().any(|s| s == sku_id)
    }

    pub fn local_node_did(&self) -> &str {
        &self.local_node_did
    }

    /// Mounts a verified lease and decrypted Runspaces cartridge bridge into this local dock.
    pub fn mount(
        &mut self,
        lease: DockedCartridgeLease,
        cartridge: Box<dyn DockedRunspaceCartridge>,
    ) {
        self.mounted_lease = Some(lease);
        self.mounted_cartridge = Some(cartridge);
    }

    /// Mounts a verified lease and decrypted PAM cartridge bridge into this local dock.
    pub fn mount_pam(
        &mut self,
        lease: DockedCartridgeLease,
        cartridge: Box<dyn DockedPamCartridge>,
    ) {
        self.mounted_pam_lease = Some(lease);
        self.mounted_pam_cartridge = Some(cartridge);
    }

    /// Revokes the currently mounted Runspaces lease so subsequent calls hit DENY on miss.
    pub fn revoke_mounted_lease(&mut self) {
        if let Some(ref mut lease) = self.mounted_lease {
            lease.revoked = true;
        }
    }

    /// Revokes the currently mounted PAM lease so subsequent PAM calls hit DENY on miss.
    pub fn revoke_mounted_pam_lease(&mut self) {
        if let Some(ref mut lease) = self.mounted_pam_lease {
            lease.revoked = true;
        }
    }

    /// Unmounts the Runspaces cartridge and clears its local lease.
    pub fn unmount(&mut self) {
        self.mounted_lease = None;
        self.mounted_cartridge = None;
    }

    /// Unmounts the PAM cartridge and clears its local lease.
    pub fn unmount_pam(&mut self) {
        self.mounted_pam_lease = None;
        self.mounted_pam_cartridge = None;
    }

    fn verify_lease_for_sku<'a>(
        &self,
        lease_slot: &'a Option<DockedCartridgeLease>,
        expected_sku: Option<&str>,
        error_code: &'static str,
        now_unix: i64,
    ) -> Result<&'a DockedCartridgeLease, CartridgeDockError> {
        let Some(ref lease) = lease_slot else {
            let label = expected_sku.unwrap_or(".aep-cart");
            return Err(CartridgeDockError::entitlement_required_with_code(
                error_code,
                format!("no licensed '{label}' cartridge mounted in local AEP 2.9 Cartridge Dock"),
            ));
        };
        let sku_ok = match expected_sku {
            Some(req_sku) => self.is_sku_accepted(&lease.sku_id) && lease.sku_id == req_sku,
            None => self.is_sku_accepted(&lease.sku_id),
        };
        if !sku_ok {
            return Err(CartridgeDockError::entitlement_required_with_code(
                error_code,
                format!(
                    "mounted SKU '{}' is not permitted for this cartridge dock slot",
                    lease.sku_id
                ),
            ));
        }
        if lease.revoked {
            return Err(CartridgeDockError::entitlement_required_with_code(
                error_code,
                "mounted Biscuit lease has been revoked",
            ));
        }
        if lease.node_did != self.local_node_did {
            return Err(CartridgeDockError::entitlement_required_with_code(
                error_code,
                format!(
                    "lease node DID '{}' does not match local Base Node '{}'",
                    lease.node_did, self.local_node_did
                ),
            ));
        }
        if lease.seat_slot == 0 || lease.seat_slot > lease.max_active_nodes {
            return Err(CartridgeDockError::entitlement_required_with_code(
                error_code,
                format!(
                    "invalid seat slot {}/{}",
                    lease.seat_slot, lease.max_active_nodes
                ),
            ));
        }
        if now_unix < lease.not_before_unix || now_unix > lease.not_after_unix {
            return Err(CartridgeDockError::entitlement_required_with_code(
                error_code,
                format!(
                    "offline Biscuit lease outside validity window [{}, {}] at {}",
                    lease.not_before_unix, lease.not_after_unix, now_unix
                ),
            ));
        }
        verify_lease_signature(lease, &self.trusted_issuer_public_keys_hex).map_err(
            |e| match e {
                CartridgeDockError::EntitlementRequired { detail, .. } => {
                    CartridgeDockError::entitlement_required_with_code(error_code, detail)
                }
                other => other,
            },
        )?;
        if lease.forensic_table_bytes != REQUIRED_FORENSIC_TABLE_BYTES {
            return Err(CartridgeDockError::entitlement_required_with_code(
                error_code,
                format!("forensic attribution table must be {REQUIRED_FORENSIC_TABLE_BYTES} bytes"),
            ));
        }
        Ok(lease)
    }

    /// Verifies that an active, non-expired, non-revoked, node-bound `.aep-cart` lease is mounted.
    pub fn verify_entitlement(
        &self,
        now_unix: i64,
    ) -> Result<&DockedCartridgeLease, CartridgeDockError> {
        self.verify_lease_for_sku(
            &self.mounted_lease,
            None,
            ENTITLEMENT_REQUIRED_CODE,
            now_unix,
        )
    }

    /// Verifies that an active, non-expired, non-revoked, node-bound PAM `.aep-cart` lease is mounted.
    pub fn verify_pam_entitlement(
        &self,
        now_unix: i64,
    ) -> Result<&DockedCartridgeLease, CartridgeDockError> {
        self.verify_lease_for_sku(
            &self.mounted_pam_lease,
            Some(self.pam_sku.as_str()),
            PAM_ENTITLEMENT_REQUIRED_CODE,
            now_unix,
        )
    }

    /// Delegates `openRunspace` strictly to the mounted decrypted cartridge after lease validation.
    pub fn open_runspace(
        &mut self,
        req: &DockOpenRunspaceRequest,
        now_unix: i64,
    ) -> Result<DockOpenRunspaceResponse, CartridgeDockError> {
        let lease = self.verify_entitlement(now_unix)?.clone();
        let Some(ref mut cartridge) = self.mounted_cartridge else {
            return Err(CartridgeDockError::entitlement_required(
                "cartridge runtime handle is not mounted",
            ));
        };
        if !self.accepted_skus.iter().any(|s| s == cartridge.sku_id())
            || cartridge.sku_id() != lease.sku_id
        {
            return Err(CartridgeDockError::entitlement_required(format!(
                "mounted cartridge runtime '{}' does not match lease SKU '{}'",
                cartridge.sku_id(),
                lease.sku_id
            )));
        }
        cartridge
            .open_runspace(&lease, req)
            .map_err(|detail| CartridgeDockError::CartridgeExecutionFailed { detail })
    }

    /// Delegates a PAM verb strictly to the mounted decrypted PAM cartridge after ML-DSA-65
    /// Biscuit lease verification (DENY on miss returning `aep.pam.entitlement_required`).
    pub fn invoke_pam(
        &mut self,
        req: &DockPamRequest,
        now_unix: i64,
    ) -> Result<DockPamResponse, CartridgeDockError> {
        let lease = self.verify_pam_entitlement(now_unix)?.clone();
        let Some(ref mut cartridge) = self.mounted_pam_cartridge else {
            return Err(CartridgeDockError::pam_entitlement_required(
                "PAM cartridge runtime handle is not mounted",
            ));
        };
        if cartridge.sku_id() != self.pam_sku || cartridge.sku_id() != lease.sku_id {
            return Err(CartridgeDockError::pam_entitlement_required(format!(
                "mounted PAM cartridge runtime '{}' does not match lease SKU '{}'",
                cartridge.sku_id(),
                lease.sku_id
            )));
        }
        cartridge
            .invoke_pam(&lease, req)
            .map_err(|detail| CartridgeDockError::CartridgeExecutionFailed { detail })
    }

    /// Returns a deterministic status summary for both the Runspaces and PAM cartridge slots
    /// without invoking either cartridge runtime.
    pub fn status_summary(&self, now_unix: i64) -> Vec<DockedCartridgeSlotStatus> {
        let runspaces_status = match self.verify_entitlement(now_unix) {
            Ok(lease) => DockedCartridgeSlotStatus {
                slot_kind: "runspaces".to_string(),
                expected_sku_id: RUNSPACES_CARTRIDGE_SKU.to_string(),
                mounted: self.mounted_cartridge.is_some(),
                entitled: self.mounted_cartridge.is_some(),
                licence_id: Some(lease.licence_id.clone()),
                seat_slot: Some(lease.seat_slot),
                not_after_unix: Some(lease.not_after_unix),
                error_code: None,
            },
            Err(err) => DockedCartridgeSlotStatus {
                slot_kind: "runspaces".to_string(),
                expected_sku_id: RUNSPACES_CARTRIDGE_SKU.to_string(),
                mounted: self.mounted_cartridge.is_some(),
                entitled: false,
                licence_id: self.mounted_lease.as_ref().map(|l| l.licence_id.clone()),
                seat_slot: self.mounted_lease.as_ref().map(|l| l.seat_slot),
                not_after_unix: self.mounted_lease.as_ref().map(|l| l.not_after_unix),
                error_code: Some(err.code().to_string()),
            },
        };
        let pam_status = match self.verify_pam_entitlement(now_unix) {
            Ok(lease) => DockedCartridgeSlotStatus {
                slot_kind: "pam".to_string(),
                expected_sku_id: self.pam_sku.clone(),
                mounted: self.mounted_pam_cartridge.is_some(),
                entitled: self.mounted_pam_cartridge.is_some(),
                licence_id: Some(lease.licence_id.clone()),
                seat_slot: Some(lease.seat_slot),
                not_after_unix: Some(lease.not_after_unix),
                error_code: None,
            },
            Err(err) => DockedCartridgeSlotStatus {
                slot_kind: "pam".to_string(),
                expected_sku_id: self.pam_sku.clone(),
                mounted: self.mounted_pam_cartridge.is_some(),
                entitled: false,
                licence_id: self
                    .mounted_pam_lease
                    .as_ref()
                    .map(|l| l.licence_id.clone()),
                seat_slot: self.mounted_pam_lease.as_ref().map(|l| l.seat_slot),
                not_after_unix: self.mounted_pam_lease.as_ref().map(|l| l.not_after_unix),
                error_code: Some(err.code().to_string()),
            },
        };
        vec![runspaces_status, pam_status]
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use aep_lattice_crypto::generate_sign_keypair;
    use serde_json::json;

    struct MockDecryptedCartridge {
        sku: &'static str,
    }

    impl DockedRunspaceCartridge for MockDecryptedCartridge {
        fn sku_id(&self) -> &str {
            self.sku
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
                projected_verbs: vec!["http_get_scoped".to_string()],
                metadata: json!({ "seat_slot": lease.seat_slot }),
            })
        }
    }

    fn make_issuer() -> (SignKeypair, String) {
        let kp = generate_sign_keypair();
        let pub_hex = hex::encode(&kp.public);
        (kp, pub_hex)
    }

    fn valid_lease(now: i64, sku: &str, kp: &SignKeypair) -> DockedCartridgeLease {
        let mut lease = DockedCartridgeLease {
            sku_id: sku.to_string(),
            licence_id: "lic-runspaces-001".to_string(),
            node_did: "did:aep:customer-node-1".to_string(),
            seat_slot: 1,
            max_active_nodes: 4,
            not_before_unix: now - 60,
            not_after_unix: now + 30 * 24 * 60 * 60,
            revoked: false,
            biscuit_seal_sha256: String::new(),
            biscuit_signature_hex: String::new(),
            forensic_table_bytes: REQUIRED_FORENSIC_TABLE_BYTES,
        };
        sign_lease_mldsa65(&mut lease, kp).expect("sign ML-DSA-65 lease");
        lease
    }

    fn sample_req() -> DockOpenRunspaceRequest {
        DockOpenRunspaceRequest {
            session_id: "sess-dock-1".into(),
            actor_id: "agent-1".into(),
            initial_state: "open".into(),
            manifest_gaplune: "edition: aep29-fa-wasm".into(),
        }
    }

    #[test]
    fn unlicensed_expired_revoked_and_wrong_node_hit_entitlement_required() {
        let now = 1_796_434_000i64;
        let (kp, pub_hex) = make_issuer();
        let mut dock = CartridgeDock::new("did:aep:customer-node-1").with_trusted_issuer(pub_hex);

        // 1. Unlicensed dock -> aep.runspace.entitlement_required
        let err_unlicensed = dock.open_runspace(&sample_req(), now);
        assert!(matches!(
            err_unlicensed,
            Err(CartridgeDockError::EntitlementRequired { code, .. })
                if code == ENTITLEMENT_REQUIRED_CODE
        ));

        // 2. Wrong node DID lease -> aep.runspace.entitlement_required
        let mut wrong_node = valid_lease(now, RUNSPACES_CARTRIDGE_SKU, &kp);
        wrong_node.node_did = "did:aep:other-node-9".into();
        dock.mount(
            wrong_node,
            Box::new(MockDecryptedCartridge {
                sku: RUNSPACES_CARTRIDGE_SKU,
            }),
        );
        assert!(matches!(
            dock.open_runspace(&sample_req(), now),
            Err(CartridgeDockError::EntitlementRequired { code, .. })
                if code == ENTITLEMENT_REQUIRED_CODE
        ));

        // 3. Valid Runspaces .aep-cart ML-DSA-65 lease delegates cleanly
        dock.mount(
            valid_lease(now, RUNSPACES_CARTRIDGE_SKU, &kp),
            Box::new(MockDecryptedCartridge {
                sku: RUNSPACES_CARTRIDGE_SKU,
            }),
        );
        let Ok(resp) = dock.open_runspace(&sample_req(), now) else {
            panic!("valid entitled Runspaces lease must delegate cleanly");
        };
        assert_eq!(resp.sku_id, RUNSPACES_CARTRIDGE_SKU);
        assert_eq!(resp.projected_verbs, vec!["http_get_scoped".to_string()]);

        // 4. Valid PAM .aep-cart ML-DSA-65 lease also delegates cleanly
        dock.mount(
            valid_lease(now, PAM_CARTRIDGE_SKU, &kp),
            Box::new(MockDecryptedCartridge {
                sku: PAM_CARTRIDGE_SKU,
            }),
        );
        let Ok(pam_resp) = dock.open_runspace(&sample_req(), now) else {
            panic!("valid entitled PAM lease must delegate cleanly");
        };
        assert_eq!(pam_resp.sku_id, PAM_CARTRIDGE_SKU);

        // 5. Unregistered SKU is rejected unless explicitly configured via with_accepted_sku
        let unregistered = valid_lease(now, "unregistered-vendor-v1.cart", &kp);
        dock.mount(
            unregistered,
            Box::new(MockDecryptedCartridge {
                sku: "unregistered-vendor-v1.cart",
            }),
        );
        assert!(dock.open_runspace(&sample_req(), now).is_err());

        // 6. Expired lease (day 31) -> aep.runspace.entitlement_required
        dock.mount(
            valid_lease(now, RUNSPACES_CARTRIDGE_SKU, &kp),
            Box::new(MockDecryptedCartridge {
                sku: RUNSPACES_CARTRIDGE_SKU,
            }),
        );
        let day_31 = now + 31 * 24 * 60 * 60;
        assert!(matches!(
            dock.open_runspace(&sample_req(), day_31),
            Err(CartridgeDockError::EntitlementRequired { code, .. })
                if code == ENTITLEMENT_REQUIRED_CODE
        ));

        // 7. Revoked lease -> aep.runspace.entitlement_required
        dock.revoke_mounted_lease();
        assert!(matches!(
            dock.open_runspace(&sample_req(), now),
            Err(CartridgeDockError::EntitlementRequired { code, .. })
                if code == ENTITLEMENT_REQUIRED_CODE
        ));
    }

    #[test]
    fn aep_sec_040_dummy_64hex_biscuit_seal_denied() {
        let fault = std::env::var("AEP_SEC040_FAULT").as_deref() == Ok("1");
        let now = 1_796_434_000i64;
        let (kp, pub_hex) = make_issuer();
        // Empty trusted issuers denies even a validly signed ML-DSA-65 lease.
        let mut unpinned = CartridgeDock::new("did:aep:customer-node-1");
        unpinned.mount(
            valid_lease(now, RUNSPACES_CARTRIDGE_SKU, &kp),
            Box::new(MockDecryptedCartridge {
                sku: RUNSPACES_CARTRIDGE_SKU,
            }),
        );
        let unpinned_err = unpinned.open_runspace(&sample_req(), now);
        assert!(unpinned_err.is_err());
        assert!(matches!(
            unpinned_err,
            Err(CartridgeDockError::EntitlementRequired { code, .. })
                if code == ENTITLEMENT_REQUIRED_CODE
        ));

        // Dummy 64-hex seal with missing or forged signature is denied.
        let mut dock = CartridgeDock::new("did:aep:customer-node-1").with_trusted_issuer(pub_hex);
        let mut dummy = valid_lease(now, RUNSPACES_CARTRIDGE_SKU, &kp);
        dummy.biscuit_seal_sha256 = "a".repeat(64);
        dummy.biscuit_signature_hex = "b".repeat(128);
        assert_eq!(dummy.biscuit_seal_sha256.len(), 64);
        assert_eq!(dummy.biscuit_signature_hex.len(), 128);
        dock.mount(
            dummy,
            Box::new(MockDecryptedCartridge {
                sku: RUNSPACES_CARTRIDGE_SKU,
            }),
        );
        let dummy_res = dock.open_runspace(&sample_req(), now);
        let admitted = dummy_res.is_ok();
        assert_eq!(admitted, fault, "dummy 64-hex Biscuit seal must be denied");
        assert!(dummy_res.is_err());

        // Recomputed seal signed by untrusted ML-DSA-65 issuer is denied.
        let (rogue_kp, _) = make_issuer();
        let rogue = valid_lease(now, RUNSPACES_CARTRIDGE_SKU, &rogue_kp);
        assert_eq!(rogue.biscuit_seal_sha256, compute_lease_seal_sha256(&rogue));
        assert!(!rogue.biscuit_signature_hex.is_empty());
        dock.mount(
            rogue,
            Box::new(MockDecryptedCartridge {
                sku: RUNSPACES_CARTRIDGE_SKU,
            }),
        );
        let rogue_res = dock.open_runspace(&sample_req(), now);
        assert!(rogue_res.is_err());
        assert!(matches!(
            rogue_res,
            Err(CartridgeDockError::EntitlementRequired { code, .. })
                if code == ENTITLEMENT_REQUIRED_CODE
        ));
    }

    #[test]
    fn cross_language_canonical_lease_sha256_vector_matches() {
        // Historical cross-language canonicalization vector remains bit-exact.
        let legacy_sku_lease = DockedCartridgeLease {
            sku_id: "aep-runspaces-addon-v1.aep-cart".into(),
            licence_id: "lic-vec-01".into(),
            node_did: "did:aep:node-vec-1".into(),
            seat_slot: 1,
            max_active_nodes: 4,
            not_before_unix: 1_796_500_000,
            not_after_unix: 1_799_092_000,
            revoked: false,
            biscuit_seal_sha256: String::new(),
            biscuit_signature_hex: String::new(),
            forensic_table_bytes: REQUIRED_FORENSIC_TABLE_BYTES,
        };
        assert_eq!(
            compute_lease_seal_sha256(&legacy_sku_lease),
            "b3bf38fc533202a0014b9f520bf5a33ad6b76fff968ec796c52f667ba6a4ef51"
        );

        // PAM SKU canonical seal is deterministic and 64 lowercase hex chars.
        let pam_lease = DockedCartridgeLease {
            sku_id: PAM_CARTRIDGE_SKU.into(),
            ..legacy_sku_lease
        };
        let digest = compute_lease_seal_sha256(&pam_lease);
        assert_eq!(digest.len(), 64);
        assert_eq!(digest, compute_lease_seal_sha256(&pam_lease));
    }

    struct MockDecryptedPamCartridge {
        sku: &'static str,
    }

    impl DockedPamCartridge for MockDecryptedPamCartridge {
        fn sku_id(&self) -> &str {
            self.sku
        }

        fn invoke_pam(
            &mut self,
            lease: &DockedCartridgeLease,
            req: &DockPamRequest,
        ) -> Result<DockPamResponse, String> {
            Ok(DockPamResponse {
                sku_id: lease.sku_id.clone(),
                session_id: req.session_id.clone(),
                lease_id: lease.licence_id.clone(),
                verb: req.verb,
                verdict: "allow".to_string(),
                output: json!({ "seat_slot": lease.seat_slot, "agent_did": req.agent_did }),
            })
        }
    }

    fn sample_pam_req(verb: PamDockVerb) -> DockPamRequest {
        DockPamRequest {
            session_id: "sess-pam-dock-1".into(),
            agent_did: "did:aep:agent-pam-1".into(),
            verb,
            policy_sha256: "a".repeat(64),
            payload: json!({ "action": "verify" }),
        }
    }

    #[test]
    fn pam_dock_enforces_entitlement_required_on_unlicensed_expired_revoked_did_and_cross_sku() {
        let now = 1_797_700_000i64;
        let (kp, pub_hex) = make_issuer();
        let mut dock = CartridgeDock::new("did:aep:customer-node-1").with_trusted_issuer(pub_hex);

        // 1. Unlicensed PAM dock -> aep.pam.entitlement_required
        assert!(matches!(
            dock.invoke_pam(&sample_pam_req(PamDockVerb::OcapMintLease), now),
            Err(CartridgeDockError::EntitlementRequired { code, .. })
                if code == PAM_ENTITLEMENT_REQUIRED_CODE
        ));

        // 2. Cross-SKU misuse: mounting a valid Runspaces lease in the PAM slot MUST be refused!
        let runspaces_lease = valid_lease(now, RUNSPACES_CARTRIDGE_SKU, &kp);
        dock.mount_pam(
            runspaces_lease.clone(),
            Box::new(MockDecryptedPamCartridge {
                sku: PAM_CARTRIDGE_SKU,
            }),
        );
        assert!(matches!(
            dock.invoke_pam(&sample_pam_req(PamDockVerb::ReachabilityCompileProof), now),
            Err(CartridgeDockError::EntitlementRequired { code, .. })
                if code == PAM_ENTITLEMENT_REQUIRED_CODE
        ));

        // 3. Wrong node DID -> aep.pam.entitlement_required
        let mut wrong_did = valid_lease(now, PAM_CARTRIDGE_SKU, &kp);
        wrong_did.node_did = "did:aep:rogue-node-9".into();
        sign_lease_mldsa65(&mut wrong_did, &kp).expect("sign wrong_did");
        dock.mount_pam(
            wrong_did,
            Box::new(MockDecryptedPamCartridge {
                sku: PAM_CARTRIDGE_SKU,
            }),
        );
        assert!(matches!(
            dock.invoke_pam(&sample_pam_req(PamDockVerb::PrincipalVerifyCosign), now),
            Err(CartridgeDockError::EntitlementRequired { code, .. })
                if code == PAM_ENTITLEMENT_REQUIRED_CODE
        ));

        // 4. Seat cap exceeded (5/4) -> aep.pam.entitlement_required
        let mut fifth_seat = valid_lease(now, PAM_CARTRIDGE_SKU, &kp);
        fifth_seat.seat_slot = 5;
        sign_lease_mldsa65(&mut fifth_seat, &kp).expect("sign fifth_seat");
        dock.mount_pam(
            fifth_seat,
            Box::new(MockDecryptedPamCartridge {
                sku: PAM_CARTRIDGE_SKU,
            }),
        );
        assert!(matches!(
            dock.invoke_pam(&sample_pam_req(PamDockVerb::EscalateFreezeCheckpoint), now),
            Err(CartridgeDockError::EntitlementRequired { code, .. })
                if code == PAM_ENTITLEMENT_REQUIRED_CODE
        ));

        // 5. Wrong forensic table length -> aep.pam.entitlement_required
        let mut bad_forensic = valid_lease(now, PAM_CARTRIDGE_SKU, &kp);
        bad_forensic.forensic_table_bytes = 1024;
        sign_lease_mldsa65(&mut bad_forensic, &kp).expect("sign bad_forensic");
        dock.mount_pam(
            bad_forensic,
            Box::new(MockDecryptedPamCartridge {
                sku: PAM_CARTRIDGE_SKU,
            }),
        );
        assert!(matches!(
            dock.invoke_pam(&sample_pam_req(PamDockVerb::DiscoverScanVirtualTree), now),
            Err(CartridgeDockError::EntitlementRequired { code, .. })
                if code == PAM_ENTITLEMENT_REQUIRED_CODE
        ));

        // 6. Valid PAM + Runspaces mounted side-by-side succeed cleanly across all PAM verbs!
        let pam_lease = valid_lease(now, PAM_CARTRIDGE_SKU, &kp);
        dock.mount(
            runspaces_lease,
            Box::new(MockDecryptedCartridge {
                sku: RUNSPACES_CARTRIDGE_SKU,
            }),
        );
        dock.mount_pam(
            pam_lease,
            Box::new(MockDecryptedPamCartridge {
                sku: PAM_CARTRIDGE_SKU,
            }),
        );
        assert!(dock.open_runspace(&sample_req(), now).is_ok());
        for verb in [
            PamDockVerb::OcapMintLease,
            PamDockVerb::OcapRevokeLease,
            PamDockVerb::ReachabilityCompileProof,
            PamDockVerb::PrincipalVerifyCosign,
            PamDockVerb::EscalateFreezeCheckpoint,
            PamDockVerb::EscalateApplyDecision,
            PamDockVerb::DiscoverScanVirtualTree,
        ] {
            let resp = dock
                .invoke_pam(&sample_pam_req(verb), now)
                .expect("valid PAM lease must invoke verb");
            assert_eq!(resp.sku_id, PAM_CARTRIDGE_SKU);
            assert_eq!(resp.verb, verb);
        }

        // 7. Expired PAM lease (day 31) -> aep.pam.entitlement_required
        let day_31 = now + 31 * 24 * 60 * 60;
        assert!(matches!(
            dock.invoke_pam(&sample_pam_req(PamDockVerb::OcapMintLease), day_31),
            Err(CartridgeDockError::EntitlementRequired { code, .. })
                if code == PAM_ENTITLEMENT_REQUIRED_CODE
        ));

        // 8. Revoked PAM lease -> aep.pam.entitlement_required (while Runspaces remains unaffected)
        dock.revoke_mounted_pam_lease();
        assert!(matches!(
            dock.invoke_pam(&sample_pam_req(PamDockVerb::OcapMintLease), now),
            Err(CartridgeDockError::EntitlementRequired { code, .. })
                if code == PAM_ENTITLEMENT_REQUIRED_CODE
        ));
        assert!(dock.open_runspace(&sample_req(), now).is_ok());

        // 9. status_summary reports Runspaces entitled and PAM denied with deterministic error code.
        let summary = dock.status_summary(now);
        assert_eq!(summary.len(), 2);
        assert_eq!(summary[0].slot_kind, "runspaces");
        assert!(summary[0].entitled);
        assert!(summary[0].error_code.is_none());
        assert_eq!(summary[1].slot_kind, "pam");
        assert!(!summary[1].entitled);
        assert_eq!(
            summary[1].error_code.as_deref(),
            Some(PAM_ENTITLEMENT_REQUIRED_CODE)
        );
    }

    #[test]
    fn distributor_sku_registration_gates_custom_pam_and_runspace_skus() {
        let now = 1_797_700_000i64;
        let (kp, pub_hex) = make_issuer();
        const VENDOR_RUNSPACES_SKU: &str = "acme-runspaces-addon-v1.cart";
        const VENDOR_PAM_SKU: &str = "acme-pam-addon-v1.cart";

        let mut dock = CartridgeDock::new("did:aep:customer-node-1")
            .with_trusted_issuer(pub_hex)
            .with_accepted_sku(VENDOR_RUNSPACES_SKU)
            .with_pam_sku(VENDOR_PAM_SKU);

        dock.mount(
            valid_lease(now, VENDOR_RUNSPACES_SKU, &kp),
            Box::new(MockDecryptedCartridge {
                sku: VENDOR_RUNSPACES_SKU,
            }),
        );
        let rs_resp = dock
            .open_runspace(&sample_req(), now)
            .expect("registered distributor Runspaces SKU must succeed");
        assert_eq!(rs_resp.sku_id, VENDOR_RUNSPACES_SKU);

        dock.mount_pam(
            valid_lease(now, VENDOR_PAM_SKU, &kp),
            Box::new(MockDecryptedPamCartridge {
                sku: VENDOR_PAM_SKU,
            }),
        );
        let pam_resp = dock
            .invoke_pam(&sample_pam_req(PamDockVerb::OcapMintLease), now)
            .expect("registered distributor PAM SKU must succeed");
        assert_eq!(pam_resp.sku_id, VENDOR_PAM_SKU);

        let summary = dock.status_summary(now);
        assert_eq!(summary[1].expected_sku_id, VENDOR_PAM_SKU);
        assert!(summary[1].entitled);
    }
}
