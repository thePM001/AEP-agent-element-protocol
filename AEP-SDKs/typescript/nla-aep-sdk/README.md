# `@aep/sdk`

Strict TypeScript `openRunspace` SDK shared across native AEP 3.0 AX Hangar and paid docked AEP 2.9 cartridges.

## Capabilities

Exposes `openRunspace` plus `projectCapabilities` plus `dryRun` plus `proposeBatch` plus `invokeVerb` plus `verifyReceipt` plus `teardown` behind one `RunspaceTransport` interface. Includes typed UCB verb schemas plus deterministic SHA-256 idempotency key helpers plus RFC 6962 Merkle receipt verification plus typed `aep.runspace.entitlement_required` error handling for unlicensed AEP 2.9 Base Nodes.

## Dual transports

- `AxHttpTransport` connects to native AEP 3.0 AX Hangar over REST/HTTP (`/v1/runspaces/...`) or Streamable-HTTP MCP (`/mcp`).
- `CartridgeDockTransport` connects to paid docked AEP 2.9 `.aep-cart` v2 cartridges and enforces local node DID plus lease expiry plus revocation plus 4 KiB forensic attribution table checks.

Carries zero proprietary Runspace runtime logic.
