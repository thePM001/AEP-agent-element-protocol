# 13 / AgentMesh

Status: normative. Stability: stable. Local issuance is tested, CRL revocation and dual-root CA rotation are live and SPIFFE Workload API attestation is an opt-in backed by a pure-Rust UDS client.

## What it is

AgentMesh is the identity layer for agents in pure Rust and TypeScript. It issues constrained X.509 certificates, signed W3C `did:aep` documents, RFC 5280 CRLs and mutual TLS credentials for agents on the local node. The Base Node uses these identities to verify which agent presented a frame over mTLS and to bind peer certificates to agent frames. Default issuance is strictly local issuance: no external certificate authority, no attestation by other nodes and no consensus network takes part unless SPIFFE Workload API mode is explicitly opted in.

## Place among the 20

Base Node (01) asks AgentMesh for dock server identities, hot-reloading dual-root CA bundles, live CRL verification and client identities. Lattice Channels (08) use the mTLS settings for TCP endpoints (including the in-process TypeScript `LatticeTlsClient`), UCB (02) binds agents to verified signed `did:aep` records and Admit (04) judges the signer AgentMesh verified.

## What ships in 2.9

- Pure-Rust crate and CLI `aep-agentmesh` with zero `unsafe_code`:
  - Constrained local Mesh CA (`BasicConstraints::Constrained(0)`), CA cert/key public-key match enforcement, crash-safe atomic `0600` secret writes, `Zeroize` key scrubbing on drop and dual-root `ca-bundle.pem` rotation overlap.
  - Client-only identity issuance (`issue_client_identity`, `aep-agentmesh issue`, `aep-base-node --issue-mesh-identity`) refusing reserved `aep-dock-server`, enforcing `/dock/` vs `/agent/` SPIFFE URI SAN separation and configurable `AEP_TRUST_DOMAIN`.
  - Signed RFC 5280 X.509 CRLs (`crl.pem`) plus atomic fingerprint/serial revocation store (`revoked.json`) enforced live on Base Node mTLS handshakes via `HotReloadingClientVerifier` with TLS session resumption disabled.
  - Real pure-Rust SPIFFE Workload API UDS client (`spiffe_workload.rs`) over `SPIFFE_ENDPOINT_SOCKET` with DENY on miss when `AEP_AGENTMESH_SPIFFE_WORKLOAD_API=1` is set without a reachable socket.
  - Signed W3C DID Core v1.0 `did:aep` documents (`did.rs`) with Ed25519 and ML-DSA-65 signatures, trust-anchor verification, key rotation, deactivation and atomic `DidRegistry`.
  - Standalone `aep-agentmesh` CLI (`ca`, `issue`, `revoke`, `crl`, `did`, `verify-cert`, `spiffe`).
- Local issuance wording check in `AEP-Components/agentmesh-local-issuance/` ensuring local X.509 issuance is accurately documented.
- Trust-anchored TypeScript identity manager and AgentMesh SDK (`AEP-Components/identity/`) with DENY-on-miss `TrustAnchorStore`, verifiable `CompactIdentity`, clock-skew/TTL/revocation bounds and pure-Node `X509Certificate` / SPIFFE / `did:aep` / CRL parity.

## Certificate lifetimes

Every issued certificate carries a validity window, unique positive serial number, explicit EKU and mandatory SPIFFE URI SAN. No leaf outlives the CA that signed it.

| Certificate | Lifetime constant | Value (s) | Issued by |
| - | - | - | - |
| Mesh CA (`pathlen=0`) | `MESH_CA_LIFETIME_SECS` | 31536000 | `ensure_mesh_ca`, `rotate_mesh_ca` |
| Dock server (`ServerAuth`, `/dock/`) | `DOCK_SERVER_LIFETIME_SECS` | 2592000 | `ensure_dock_server_identity` |
| Client identity (`ClientAuth`, `/agent/`) | `CLIENT_IDENTITY_LIFETIME_SECS` | 604800 | `aep-agentmesh issue`, `aep-base-node --issue-mesh-identity` |
| Workload identity of a bundle | `WORKLOAD_IDENTITY_LIFETIME_SECS` | 3600 | `create_bundle_in`, `create_bundle`, `create_mtls` |
| Signed X.509 CRL | `CRL_LIFETIME_SECS` | 604800 | `revoke_certificate`, `export_crl_pem` |

A stored CA is rotated once less than a quarter of its lifetime remains, preserving the retiring still-valid root inside `ca-bundle.pem` for dual-root overlap continuity. The dock TLS port hot-reloads `ca-bundle.pem` and `crl.pem` / `revoked.json` on handshakes without restart and disables TLS session resumption so revoked credentials are refused immediately.

The Evidence Ledger records `PresentedCertificate` for every mTLS frame: DER SHA-256 fingerprint, subject CN, SPIFFE URI SAN, serial hex, issuer fingerprint, `ClientAuth` EKU flag and validity window. Frames from Unix socket docks or local seals record no certificate.

## Layout

| Path | Role |
| - | - |
| `crate/src/lib.rs` | Core types, bundle issuance, SPIFFE capability gate |
| `crate/src/tls.rs` | Zero-unsafe local CA, dual-root rotation, atomic `0600` store, hot-reloading mTLS verifier |
| `crate/src/revocation.rs` | RFC 5280 CRL builder/verifier and atomic revocation store |
| `crate/src/spiffe_workload.rs` | Pure-Rust SPIFFE Workload API UDS client and protobuf codec |
| `crate/src/did.rs` | Signed W3C `did:aep` documents, Ed25519 + ML-DSA-65 verifier, resolver and `DidRegistry` |
| `crate/src/handshake.rs` | Trust-anchored ML-DSA-65 counterparty handshake verification |
| `crate/src/main.rs` | Standalone `aep-agentmesh` CLI binary |
| `AEP-Components/agentmesh-local-issuance/` | Source check on local issuance wording |
| `AEP-Components/identity/` | Trust-anchored TypeScript identity manager and AgentMesh SDK |

## Interfaces

- **Rust library (`aep-agentmesh`)**: `ensure_mesh_ca`, `rotate_mesh_ca`, `ensure_dock_server_identity`, `issue_client_identity`, `build_server_config_in`, `verify_client_cert_pem`, `revoke_certificate`, `export_crl_pem`, `verify_crl_pem`, `fetch_x509_svids_from_socket`, `build_did_document`, `sign_did_ed25519`, `sign_did_ml_dsa_65`, `verify_did_document` and `DidRegistry`.
- **Standalone CLI (`aep-agentmesh`)**: `ca init|status|rotate|bundle`, `issue`, `revoke`, `crl export|verify`, `did create|verify|rotate|deactivate`, `verify-cert` and `spiffe probe`.
- **TypeScript SDK (`AEP-Components/identity/`)**: `AgentIdentityManager`, `TrustAnchorStore`, `verifyX509Peer`, `verifyCrlPem`, `parseCaBundlePem`, `buildDidDocument`, `signDidDocumentEd25519`, `verifyDidDocument`, plus in-process `LatticeTlsClient` in `AEP-Components/lattice-channels/lib/lattice-tls-client.ts`.

## Limits

- Default issuance is strictly local node issuance with a single constrained (`pathlen=0`) Mesh CA per data directory; no cross-host trust federation or external ACME/PKI federation runs by default.
- SPIFFE Workload API attestation (`AEP_AGENTMESH_SPIFFE_WORKLOAD_API=1`) requires an external SPIRE agent listening on `SPIFFE_ENDPOINT_SOCKET` and enforces DENY on miss when unavailable.
- CRL distribution is local file-backed (`crl.pem` and `revoked.json`) with hot reload on the Base Node; OCSP stapling and networked CRL distribution points are out of scope for 2.9.

## Run and test

```bash
cargo test -p aep-agentmesh -p aep-agentmesh-local-issuance
cargo clippy -p aep-agentmesh --all-targets
npx vitest run AEP-Components/identity AEP-Components/proof-bundle AEP-Components/lattice-channels
```

## Related documents

- [Root README](../../README.md)
- [Identity TypeScript component](../identity/README.md)
- [Local issuance check](../agentmesh-local-issuance/README.md)
- [Lattice Channels](../lattice-channels/README.md)
