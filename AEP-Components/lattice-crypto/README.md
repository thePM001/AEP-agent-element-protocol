# Lattice Crypto

Post-quantum cryptography for AEP 2.9 Lattice Channels.

## Implementation

| Path | Crate |
|------|-------|
| `crate/` | `aep-lattice-crypto` |

ML-KEM-768 encapsulation, HKDF-SHA256 key derivation, AES-256-GCM encryption and ML-DSA-65 signatures via `pqcrypto-*` crates for native and `wasm32-unknown-unknown` targets, including `PQEncryptedCapsuleV2` with length-prefixed canonical AAD and zeroize-on-drop secrets.
