# AEP Base Node Cartridge Dock

Thin DENY-on-miss bridge enabling AEP 2.9 Base Node to mount and invoke licensed .aep-cart v2 WebAssembly cartridges locally inside Wasmtime 48.0.11.

This open-source crate contains zero proprietary engine code. It verifies local docked .aep-cart v2 offline Biscuit lease signatures using FIPS 204 ML-DSA-65 via aep-lattice-crypto and delegates open_runspace plus invoke_pam strictly to mounted external cartridge runtimes (DockedRunspaceCartridge plus DockedPamCartridge). Whenever a Base Node is unlicensed or expired or revoked or cross-SKU mismatched or unbound to the local Base Node DID, the dock returns deterministic aep.runspace.entitlement_required or aep.pam.entitlement_required.

## Security and Entitlement Contract

- Runspaces deterministic entitlement error code: ENTITLEMENT_REQUIRED_CODE = "aep.runspace.entitlement_required".
- PAM deterministic entitlement error code: PAM_ENTITLEMENT_REQUIRED_CODE = "aep.pam.entitlement_required".
- Default Runspaces add-on SKU: RUNSPACES_CARTRIDGE_SKU = "aep-runspaces-addon-v1.aep-cart".
- Default PAM add-on SKU: PAM_CARTRIDGE_SKU = "aep-pam-addon-v1.aep-cart".
- Distributor SKU registration: with_accepted_sku plus with_pam_sku configure external issuer SKU identifiers alongside with_trusted_issuer ML-DSA-65 public keys.
- Offline lease signature algorithm: FIPS 204 ML-DSA-65 (aep_lattice_crypto::ml_dsa_65).
- Mandatory forensic attribution table length: REQUIRED_FORENSIC_TABLE_BYTES = 4096 (4 KiB).
- DockedCartridgeLease (serde deny_unknown_fields) binds sku_id plus licence_id plus node_did plus seat_slot plus max_active_nodes plus not_before_unix plus not_after_unix plus revoked plus biscuit_seal_sha256 plus forensic_table_bytes.
- DockOpenRunspaceRequest (serde deny_unknown_fields) forwards session_id plus actor_id plus initial_state plus manifest_gaplune strictly after Runspaces lease verification succeeds.
- DockPamRequest (serde deny_unknown_fields) forwards opaque session_id plus agent_did plus PamDockVerb plus policy_sha256 plus structured payload strictly after PAM SKU ML-DSA-65 lease verification succeeds via mount_pam plus verify_pam_entitlement plus invoke_pam plus revoke_mounted_pam_lease.
- CartridgeDock::status_summary reports deterministic entitlement status for both slots without executing untrusted cartridge code.

## Paired Open-Source Contracts

- Signed WebAssembly extensions: [AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/README.md](../../AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/README.md)
- Dual-language openRunspace connectors: [AEP-User-Experience/AEP-FA-CONNECTORS/README.md](../../AEP-User-Experience/AEP-FA-CONNECTORS/README.md)

## Build and Test

```bash
cargo test --manifest-path AEP-Base-Node/cartridge-dock/Cargo.toml
```
