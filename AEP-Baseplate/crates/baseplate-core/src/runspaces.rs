//! Local Runspaces add-on entitlement, seat management and 30-day Biscuit lease
//! state store for NLA Baseplate (`aep-runspaces-addon-v1.aep-cart`).
//!
//! Persists strictly in GAPLUNE format under `<home>/runspaces/entitlement.gaplune`.

use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::{CoreError, Home};

/// Paid AEP 2.9 Runspaces add-on cartridge SKU.
pub const RUNSPACES_SKU: &str = "aep-runspaces-addon-v1.aep-cart";
/// Public checkout page for acquiring an AEP-FA Runspaces license.
pub const RUNSPACES_PURCHASE_URL: &str =
    "https://fa.newlisbon.agency/checkout/aep-runspaces-addon-v1";
/// Vending Mint API base URL serving encrypted `.aep-cart` v2 bundles and Biscuit leases.
pub const VENDING_MINT_URL: &str = "https://api.fa.newlisbon.agency";
/// Default maximum active Base Nodes per license.
pub const MAX_ACTIVE_SEATS: u32 = 4;
/// Thirty-day offline Biscuit lease duration in seconds.
pub const THIRTY_DAYS_SECS: i64 = 30 * 24 * 60 * 60;

/// One active Base Node seat unlocked under the Runspaces add-on license.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunspaceSeat {
    pub seat_slot: u32,
    pub node_did: String,
    pub lease_issued_unix: i64,
    pub lease_expires_unix: i64,
}

/// Persisted Runspaces add-on entitlement state rendered in the NLA Baseplate UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunspaceEntitlementState {
    pub sku: String,
    pub purchase_url: String,
    pub vending_mint_url: String,
    pub activation_code: Option<String>,
    pub max_seats: u32,
    pub seats: Vec<RunspaceSeat>,
}

impl Default for RunspaceEntitlementState {
    fn default() -> Self {
        Self {
            sku: RUNSPACES_SKU.to_string(),
            purchase_url: RUNSPACES_PURCHASE_URL.to_string(),
            vending_mint_url: VENDING_MINT_URL.to_string(),
            activation_code: None,
            max_seats: MAX_ACTIVE_SEATS,
            seats: Vec::new(),
        }
    }
}

fn state_path(home: &Home) -> PathBuf {
    home.root().join("runspaces").join("entitlement.gaplune")
}

/// Loads the persisted GAPLUNE Runspaces entitlement state (or returns unlicensed default).
pub fn load_entitlement(home: &Home) -> Result<RunspaceEntitlementState, CoreError> {
    let path = state_path(home);
    if !path.is_file() {
        return Ok(RunspaceEntitlementState::default());
    }
    let raw = fs::read_to_string(&path)?;
    let mut state = RunspaceEntitlementState::default();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "activation_code" if !val.is_empty() && val != "none" => {
                state.activation_code = Some(val.to_string());
            }
            "max_seats" => {
                if let Ok(n) = val.parse::<u32>() {
                    state.max_seats = n.max(1);
                }
            }
            "seat" => {
                let parts: Vec<&str> = val.split('|').map(str::trim).collect();
                if parts.len() == 4 {
                    if let (Ok(slot), Ok(issued), Ok(expires)) = (
                        parts[0].parse::<u32>(),
                        parts[2].parse::<i64>(),
                        parts[3].parse::<i64>(),
                    ) {
                        state.seats.push(RunspaceSeat {
                            seat_slot: slot,
                            node_did: parts[1].to_string(),
                            lease_issued_unix: issued,
                            lease_expires_unix: expires,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    Ok(state)
}

fn save_entitlement(home: &Home, state: &RunspaceEntitlementState) -> Result<(), CoreError> {
    let path = state_path(home);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut out = String::new();
    out.push_str("@PAD: gaplune.aep.baseplate.runspaces-entitlement.v1\n");
    out.push_str("schema_id: gaplune.aep.baseplate.runspaces-entitlement.v1\n");
    out.push_str("format: gaplune\n");
    out.push_str(&format!("sku: {}\n", state.sku));
    out.push_str(&format!(
        "activation_code: {}\n",
        state.activation_code.as_deref().unwrap_or("none")
    ));
    out.push_str(&format!("max_seats: {}\n", state.max_seats));
    for s in &state.seats {
        out.push_str(&format!(
            "seat: {} | {} | {} | {}\n",
            s.seat_slot, s.node_did, s.lease_issued_unix, s.lease_expires_unix
        ));
    }
    fs::write(&path, out)?;
    Ok(())
}

/// Unlocks or binds a Base Node seat under `activation_code`, enforcing the 4-seat cap.
pub fn unlock_seat(
    home: &Home,
    activation_code: &str,
    node_did: &str,
    now_unix: i64,
) -> Result<RunspaceEntitlementState, CoreError> {
    let code = activation_code.trim();
    let did = node_did.trim();
    if code.is_empty() || (!code.starts_with("AEP-") && !code.starts_with("NLA-")) {
        return Err(CoreError::Io(
            "activation_code must start with 'AEP-' or 'NLA-'".to_string(),
        ));
    }
    if did.is_empty() || !did.starts_with("did:aep:") {
        return Err(CoreError::Io(
            "node_did must start with 'did:aep:'".to_string(),
        ));
    }

    let mut state = load_entitlement(home)?;
    state.activation_code = Some(code.to_string());

    if let Some(existing) = state.seats.iter_mut().find(|s| s.node_did == did) {
        existing.lease_issued_unix = now_unix;
        existing.lease_expires_unix = now_unix.saturating_add(THIRTY_DAYS_SECS);
        save_entitlement(home, &state)?;
        return Ok(state);
    }

    if state.seats.len() as u32 >= state.max_seats {
        return Err(CoreError::Io(format!(
            "seat limit reached ({}/{} active Base Nodes)",
            state.seats.len(),
            state.max_seats
        )));
    }

    let mut next_slot = 1u32;
    while state.seats.iter().any(|s| s.seat_slot == next_slot) {
        next_slot = next_slot.saturating_add(1);
    }
    state.seats.push(RunspaceSeat {
        seat_slot: next_slot,
        node_did: did.to_string(),
        lease_issued_unix: now_unix,
        lease_expires_unix: now_unix.saturating_add(THIRTY_DAYS_SECS),
    });
    save_entitlement(home, &state)?;
    Ok(state)
}

/// Refreshes the 30-day offline Biscuit lease for an already unlocked Base Node seat.
pub fn refresh_lease(
    home: &Home,
    node_did: &str,
    now_unix: i64,
) -> Result<RunspaceEntitlementState, CoreError> {
    let did = node_did.trim();
    let mut state = load_entitlement(home)?;
    let Some(seat) = state.seats.iter_mut().find(|s| s.node_did == did) else {
        return Err(CoreError::NotAdded(did.to_string()));
    };
    seat.lease_issued_unix = now_unix;
    seat.lease_expires_unix = now_unix.saturating_add(THIRTY_DAYS_SECS);
    save_entitlement(home, &state)?;
    Ok(state)
}

/// Revokes one active Base Node seat and frees its slot for rebinding.
pub fn revoke_seat(home: &Home, node_did: &str) -> Result<RunspaceEntitlementState, CoreError> {
    let did = node_did.trim();
    let mut state = load_entitlement(home)?;
    let before = state.seats.len();
    state.seats.retain(|s| s.node_did != did);
    if state.seats.len() == before {
        return Err(CoreError::NotAdded(did.to_string()));
    }
    save_entitlement(home, &state)?;
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlock_4_seat_cap_refresh_and_revoke_work_end_to_end() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = Home::open(dir.path()).expect("home");
        let now = 1_796_434_000i64;

        let init = load_entitlement(&home).expect("default");
        assert_eq!(init.sku, RUNSPACES_SKU);
        assert!(init.seats.is_empty());

        for i in 1..=4u32 {
            let st = unlock_seat(&home, "AEP-RUN-0001", &format!("did:aep:node-{i}"), now)
                .expect("unlock seat");
            assert_eq!(st.seats.len(), i as usize);
        }

        // 5th seat hits 4-seat cap cleanly.
        assert!(unlock_seat(&home, "AEP-RUN-0001", "did:aep:node-5", now).is_err());

        // Lease refresh advances expiry by 30 days.
        let refreshed = refresh_lease(&home, "did:aep:node-1", now + 500).expect("refresh");
        assert_eq!(
            refreshed.seats[0].lease_expires_unix,
            now + 500 + THIRTY_DAYS_SECS
        );

        // Revoking seat 2 frees capacity so node-5 can unlock.
        let after_revoke = revoke_seat(&home, "did:aep:node-2").expect("revoke");
        assert_eq!(after_revoke.seats.len(), 3);
        let rebound =
            unlock_seat(&home, "AEP-RUN-0001", "did:aep:node-5", now + 600).expect("rebind");
        assert_eq!(rebound.seats.len(), 4);
    }

    #[test]
    fn gaplune_persistence_and_empty_inputs_are_enforced() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = Home::open(dir.path()).expect("home");
        let now = 1_796_434_000i64;

        assert!(unlock_seat(&home, "   ", "did:aep:node-1", now).is_err());
        assert!(unlock_seat(&home, "AEP-RUN-0002", "   ", now).is_err());
        assert!(refresh_lease(&home, "did:aep:node-missing", now).is_err());

        unlock_seat(&home, "AEP-RUN-0002", "did:aep:node-alpha", now).expect("unlock alpha");
        let reloaded = load_entitlement(&home).expect("reload persisted gaplune");
        assert_eq!(reloaded.sku, RUNSPACES_SKU);
        assert_eq!(reloaded.seats.len(), 1);
        assert_eq!(reloaded.seats[0].node_did, "did:aep:node-alpha");
    }
}
