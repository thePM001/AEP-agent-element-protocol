# x402-airlock

Buyer-side x402 v2 spend firewall plus bounded wire airlock crate plus optional self-hosted UCB seller feature for AEP 2.9 (aep-x402-airlock).

## Overview

AEP-Components/x402-airlock/crate provides pure-Rust Apache-2.0 x402 v2 governance with zero unsafe_code and zero third-party x402 packages:

- Bounded Base64 JSON codecs for PAYMENT-REQUIRED plus PAYMENT-SIGNATURE plus PAYMENT-RESPONSE plus EXTENSION-RESPONSES with a 16384 byte cap and nesting depth 32.
- Fixed-point percent-decoding URI canonicalizer blocking %2F plus %2E plus %5C plus %00 plus %25 plus double-dot segments plus double slashes plus canonical SHA-256 request digest binding.
- Draft 2020-12 extensions.bazaar schema validation via aep-gap validate_draft202012_bounded with MAX_SCHEMA_DEPTH = 32.
- Compact extensions.aep KYA metadata carrying AgentMesh local issuance workload identity (local-issuance) and detached Evidence Ledger witness references.
- Six collect-all WALL_X402_BUYER_* Admit walls paired with Component 14 WALL_ECONOMICS_* walls inside LiveEntry via the pure X402WallProvider boundary in live_entry_walls.rs (keeping aep-live-entry pure wasm32-wasip2 and decoupled from Lattice Memory).
- BuyerSpendFsm state machine plus IsolatedPaymentSigner and UnixSocketSigner (SO_PEERCRED host socket outside gVisor CAW with zeroized secret buffers).

## Optional Feature seller-ucb (Off by Default)

Feature seller-ucb (AEP-Components/x402-airlock/crate/src/seller_ucb.rs plus the feature-gated hook AEP-Base-Node/AEP-Docks/ucb/crate/src/x402_seller.rs) is disabled in default Cargo builds (default = []):

- Intended audience and deployment boundary: feature seller-ucb is intended exclusively for independent open-source AEP 2.9 self-hosters operating outside private managed deployments. It must never be deployed inside reserved internal environments. It emits HTTP resources only with zero MCP servers.
- Base Node pulse cadence: self-hosted seller-ucb runs behind Base Node's 1000 ms pulse beat (SELLER_UCB_PULSE_BEAT_MS = 1000). It uses the unpruned SQLite x402_nonce_locks table (direction = seller) plus pre-router %2F and %25 URI rejection.
- AgentMesh identity labels: all seller responses and recovery vouchers carry explicit local-issuance AgentMesh labels (identity_mode = local-issuance).
- Post-settlement failure recovery: when a monetized downstream UCB handler aborts after payment settlement, seller-ucb transitions the x402_nonce_locks row to refund_claim. It emits a bounded 30-day ML-DSA-65 signed RefundClaimVoucher with zero hot refund wallet on the UCB host.

## Layout

- AEP-Components/x402-airlock/crate/src/codec.rs
- AEP-Components/x402-airlock/crate/src/uri.rs
- AEP-Components/x402-airlock/crate/src/bazaar.rs
- AEP-Components/x402-airlock/crate/src/extensions_aep.rs
- AEP-Components/x402-airlock/crate/src/nonce_store.rs
- AEP-Components/x402-airlock/crate/src/live_entry_walls.rs
- AEP-Components/x402-airlock/crate/src/signer.rs
- AEP-Components/x402-airlock/crate/src/buyer_firewall.rs
- AEP-Components/x402-airlock/crate/src/seller_ucb.rs (feature seller-ucb off by default)
