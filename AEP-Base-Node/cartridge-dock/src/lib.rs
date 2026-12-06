//! Thin DENY-on-miss Cartridge Dock bridge for AEP 2.9 Base Node.
//!
//! This open-source crate contains ZERO commercial Runspace engine logic.
//! It validates the local docked `.aep-cart` v2 Biscuit lease and delegates
//! `open_runspace` strictly to a mounted external cartridge runtime, returning
//! deterministic `aep.runspace.entitlement_required` whenever unlicensed,
//! expired, revoked or unbound to the local Base Node DID.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Canonical deterministic error code returned on any missing or invalid entitlement.
pub const ENTITLEMENT_REQUIRED_CODE: &str = "aep.runspace.entitlement_required";
/// Commercial `.aep-cart` v2 SKU identifier required for local AEP 2.9 Runspaces execution.
pub const RUNSPACES_CARTRIDGE_SKU: &str = "aep-runspaces-addon-v1.aep-cart";
/// Mandatory forensic attribution table length in bytes (4 KiB).
pub const REQUIRED_FORENSIC_TABLE_BYTES: usize = 4096;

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
    pub forensic_table_bytes: usize,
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

    pub fn code(&self) -> &'static str {
        match self {
            Self::EntitlementRequired { code, .. } => code,
            Self::CartridgeExecutionFailed { .. } => "aep.cartridge.execution_failed",
        }
    }
}

/// Host bridge trait implemented exclusively by a decrypted external `.aep-cart` v2 runtime.
pub trait DockedRunspaceCartridge {
    fn sku_id(&self) -> &str;

    fn open_runspace(
        &mut self,
        lease: &DockedCartridgeLease,
        req: &DockOpenRunspaceRequest,
    ) -> Result<DockOpenRunspaceResponse, String>;
}

/// Local AEP 2.9 Base Node Cartridge Dock enforcing strict DENY-on-miss entitlement gating.
pub struct CartridgeDock {
    local_node_did: String,
    mounted_lease: Option<DockedCartridgeLease>,
    mounted_cartridge: Option<Box<dyn DockedRunspaceCartridge>>,
}

impl CartridgeDock {
    /// Creates an empty unlicensed Cartridge Dock bound to `local_node_did`.
    pub fn new(local_node_did: impl Into<String>) -> Self {
        Self {
            local_node_did: local_node_did.into(),
            mounted_lease: None,
            mounted_cartridge: None,
        }
    }

    pub fn local_node_did(&self) -> &str {
        &self.local_node_did
    }

    /// Mounts a verified lease and decrypted cartridge bridge into this local Base Node dock.
    pub fn mount(
        &mut self,
        lease: DockedCartridgeLease,
        cartridge: Box<dyn DockedRunspaceCartridge>,
    ) {
        self.mounted_lease = Some(lease);
        self.mounted_cartridge = Some(cartridge);
    }

    /// Marks the currently mounted lease revoked so all subsequent calls hit DENY on miss.
    pub fn revoke_mounted_lease(&mut self) {
        if let Some(ref mut lease) = self.mounted_lease {
            lease.revoked = true;
        }
    }

    /// Unmounts the cartridge and clears the local lease.
    pub fn unmount(&mut self) {
        self.mounted_lease = None;
        self.mounted_cartridge = None;
    }

    /// Verifies that an active, non-expired, non-revoked, node-bound Runspaces lease is mounted.
    pub fn verify_entitlement(
        &self,
        now_unix: i64,
    ) -> Result<&DockedCartridgeLease, CartridgeDockError> {
        let Some(ref lease) = self.mounted_lease else {
            return Err(CartridgeDockError::entitlement_required(
                "no licensed Runspaces cartridge mounted in local AEP 2.9 Cartridge Dock",
            ));
        };
        if lease.sku_id != RUNSPACES_CARTRIDGE_SKU {
            return Err(CartridgeDockError::entitlement_required(format!(
                "mounted SKU '{}' does not match required '{}'",
                lease.sku_id, RUNSPACES_CARTRIDGE_SKU
            )));
        }
        if lease.revoked {
            return Err(CartridgeDockError::entitlement_required(
                "mounted Runspaces Biscuit lease has been revoked",
            ));
        }
        if lease.node_did != self.local_node_did {
            return Err(CartridgeDockError::entitlement_required(format!(
                "lease node DID '{}' does not match local Base Node '{}'",
                lease.node_did, self.local_node_did
            )));
        }
        if lease.seat_slot == 0 || lease.seat_slot > lease.max_active_nodes {
            return Err(CartridgeDockError::entitlement_required(format!(
                "invalid seat slot {}/{}",
                lease.seat_slot, lease.max_active_nodes
            )));
        }
        if now_unix < lease.not_before_unix || now_unix > lease.not_after_unix {
            return Err(CartridgeDockError::entitlement_required(format!(
                "offline Biscuit lease outside validity window [{}, {}] at {}",
                lease.not_before_unix, lease.not_after_unix, now_unix
            )));
        }
        if lease.biscuit_seal_sha256.len() != 64 {
            return Err(CartridgeDockError::entitlement_required(
                "missing or malformed 64-hex Biscuit seal digest",
            ));
        }
        if lease.forensic_table_bytes != REQUIRED_FORENSIC_TABLE_BYTES {
            return Err(CartridgeDockError::entitlement_required(format!(
                "forensic attribution table must be {REQUIRED_FORENSIC_TABLE_BYTES} bytes"
            )));
        }
        Ok(lease)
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
        if cartridge.sku_id() != RUNSPACES_CARTRIDGE_SKU {
            return Err(CartridgeDockError::entitlement_required(format!(
                "mounted cartridge runtime '{}' does not match required SKU '{}'",
                cartridge.sku_id(),
                RUNSPACES_CARTRIDGE_SKU
            )));
        }
        cartridge
            .open_runspace(&lease, req)
            .map_err(|detail| CartridgeDockError::CartridgeExecutionFailed { detail })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct MockDecryptedCartridge;

    impl DockedRunspaceCartridge for MockDecryptedCartridge {
        fn sku_id(&self) -> &str {
            RUNSPACES_CARTRIDGE_SKU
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

    fn valid_lease(now: i64) -> DockedCartridgeLease {
        DockedCartridgeLease {
            sku_id: RUNSPACES_CARTRIDGE_SKU.to_string(),
            licence_id: "lic-runspaces-001".to_string(),
            node_did: "did:aep:customer-node-1".to_string(),
            seat_slot: 1,
            max_active_nodes: 4,
            not_before_unix: now - 60,
            not_after_unix: now + 30 * 24 * 60 * 60,
            revoked: false,
            biscuit_seal_sha256: "a".repeat(64),
            forensic_table_bytes: REQUIRED_FORENSIC_TABLE_BYTES,
        }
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
        let mut dock = CartridgeDock::new("did:aep:customer-node-1");

        // 1. Unlicensed dock -> aep.runspace.entitlement_required
        let err_unlicensed = dock.open_runspace(&sample_req(), now);
        assert!(matches!(
            err_unlicensed,
            Err(CartridgeDockError::EntitlementRequired { code, .. })
                if code == ENTITLEMENT_REQUIRED_CODE
        ));

        // 2. Wrong node DID lease -> aep.runspace.entitlement_required
        let mut wrong_node = valid_lease(now);
        wrong_node.node_did = "did:aep:other-node-9".into();
        dock.mount(wrong_node, Box::new(MockDecryptedCartridge));
        assert!(matches!(
            dock.open_runspace(&sample_req(), now),
            Err(CartridgeDockError::EntitlementRequired { code, .. })
                if code == ENTITLEMENT_REQUIRED_CODE
        ));

        // 3. Valid lease delegates cleanly to mounted cartridge
        dock.mount(valid_lease(now), Box::new(MockDecryptedCartridge));
        let Ok(resp) = dock.open_runspace(&sample_req(), now) else {
            panic!("valid entitled lease must delegate cleanly");
        };
        assert_eq!(resp.sku_id, RUNSPACES_CARTRIDGE_SKU);
        assert_eq!(resp.projected_verbs, vec!["http_get_scoped".to_string()]);

        // 4. Expired lease (day 31) -> aep.runspace.entitlement_required
        let day_31 = now + 31 * 24 * 60 * 60;
        assert!(matches!(
            dock.open_runspace(&sample_req(), day_31),
            Err(CartridgeDockError::EntitlementRequired { code, .. })
                if code == ENTITLEMENT_REQUIRED_CODE
        ));

        // 5. Revoked lease -> aep.runspace.entitlement_required
        dock.revoke_mounted_lease();
        assert!(matches!(
            dock.open_runspace(&sample_req(), now),
            Err(CartridgeDockError::EntitlementRequired { code, .. })
                if code == ENTITLEMENT_REQUIRED_CODE
        ));
    }
}
