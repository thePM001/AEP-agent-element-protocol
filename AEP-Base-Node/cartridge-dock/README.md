# AEP Base Node Cartridge Dock (`cartridge-dock`)

Thin DENY-on-miss bridge enabling AEP 2.9 Base Node to mount and invoke licensed `.aep-cart` v2 WebAssembly cartridges locally inside Wasmtime `48.0.11`.

This open-source crate contains zero proprietary engine code. It validates the local docked `.aep-cart` v2 offline Biscuit lease and delegates `open_runspace` strictly to a mounted external cartridge runtime, returning deterministic `aep.runspace.entitlement_required` whenever a Base Node is unlicensed, expired, revoked or unbound to the local Base Node DID.

## Security and Entitlement Contract

- Deterministic entitlement error code: `ENTITLEMENT_REQUIRED_CODE = "aep.runspace.entitlement_required"`.
- Supported Runspaces add-on SKU: `RUNSPACES_CARTRIDGE_SKU = "aep-runspaces-addon-v1.aep-cart"`.
- Mandatory forensic attribution table length: `REQUIRED_FORENSIC_TABLE_BYTES = 4096` (4 KiB).
- `DockedCartridgeLease` (`#[serde(deny_unknown_fields)]`) binds `sku_id` plus `licence_id` plus `node_did` plus `seat_slot` plus `max_active_nodes` plus `not_before_unix` plus `not_after_unix` plus `revoked` plus `biscuit_seal_sha256` plus `forensic_table_bytes`.
- `DockOpenRunspaceRequest` (`#[serde(deny_unknown_fields)]`) forwards `session_id` plus `actor_id` plus `initial_state` plus `manifest_gaplune` strictly after lease verification succeeds.

## Paired Open-Source Contracts

- Signed WebAssembly extensions: [`AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/README.md`](../../AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/README.md)
- Dual-language `openRunspace` connectors: [`AEP-User-Experience/AEP-FA-CONNECTORS/README.md`](../../AEP-User-Experience/AEP-FA-CONNECTORS/README.md)

## Build and Test

```bash
cargo test --manifest-path AEP-Base-Node/cartridge-dock/Cargo.toml
```
