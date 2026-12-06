# AEP-FA-CONNECTORS

Unified `openRunspace` connectors to NLA Fa across native AEP 3.0 AX endpoints and paid docked AEP 2.9 cartridges.

## Packages

- `AEP-User-Experience/AEP-FA-CONNECTORS/rust/aep-runspace-sdk`: Rust crate exposing `open_runspace` plus `project_capabilities` plus `dry_run` plus `propose_batch` plus `invoke_verb` plus `verify_receipt` plus `teardown` over dual `AxHttpTransport` and `CartridgeDockTransport` adapters.
- `AEP-User-Experience/AEP-FA-CONNECTORS/typescript/aep-sdk`: Strict TypeScript `@aep/sdk` package exposing matching `openRunspace` plus typed UCB verb schemas plus idempotency helpers plus RFC 6962 Merkle receipt verification plus typed `aep.runspace.entitlement_required` error handling.

`AEP-User-Experience/AEP-FA-CONNECTORS/` carries zero proprietary Runspace runtime logic.
