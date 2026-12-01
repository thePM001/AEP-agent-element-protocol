# Agent Identity

Status: normative. Stability: hardened.

Trust-anchored TypeScript agent identity manager, independently verifiable `CompactIdentity` and pure-TypeScript AgentMesh SDK (`X509Certificate`, SPIFFE URI, signed W3C `did:aep` and CRL verification) with byte-for-byte canonical parity with Rust `aep-agentmesh`.

- **Component ID:** `identity`
- **Path:** `AEP-Components/identity/`
- **Manifest:** `AEP-Base-Node/AEP-Registry/components/identity.json`

## Key Modules

- `lib/types.ts`: `AgentIdentity`, `CompactIdentity`, `TrustAnchorStore`, `IdentityVerifyOptions`, `PresentedCertificate`, `DidDocument`, `RevocationStore` and `SpiffeUriParts`.
- `lib/manager.ts`: `AgentIdentityManager` with DENY-on-miss trust-anchor verification, issuer countersignatures, clock-skew and TTL bounds, revocation checks and `verifyCompact()`.
- `lib/agentmesh.ts`: pure Node `node:crypto` X.509 DER SHA-256 fingerprint, SPIFFE URI parser, CA-bundle chain + CRL verifier and W3C `did:aep` Ed25519 signer/verifier.
- `lib/index.ts`: public barrel export.
