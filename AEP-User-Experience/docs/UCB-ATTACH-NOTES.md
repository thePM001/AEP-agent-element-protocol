# UCB attach notes (AEP 2.9)

This page is the public attach record for AEP 2.9.

The optional Universal Connect Bridge uses Predicate Profile `perimeter-v1` by default and supports the opt-in deterministic bounded fractional block-diagonal `paper005-vsa` diagnostic profile layered on top of `perimeter-v1` when `UCB_PREDICATE_PROFILE=paper005-vsa` is set. Content checks run collect-all scanning across payload and metadata fields, returning every closed wall and scanner id. Ingest uses a 256 KiB default cap, a 2 MiB hard cap, depth-32 and 4096-key iterative JSON bounds and raw-byte parsing inside the confined validator. Dock wait is 5 s and the node-keyed HMAC-SHA256 journal rotates at 32 MiB with `prev_segment_digest` linkage, `0o600` permissions and `fsync`.

`UCB_PROVENANCE_STRICT` defaults to 1 (requiring ML-DSA-65 signed provenance with +/- 30 s `timestamp_ms` and `nonce`, with explicit `=0` opt-out for legacy fixtures). The operator key remains `UCB_API_KEY`. Foreign agents use per-agent keys with constant-time comparison, expiry, revocation and hot reload. Live AgentMesh `did:aep` verification plus optional mTLS bind request identities. Inline task manifests stage in isolated `.staging/` leases invisible to `ManifestStore::load` until Base Node Admit returns ALLOW. Unsigned or provisional manifests cannot enable egress. Egress enforces a strict caller header allowlist, confined outbound and inbound scanning, pre-Admit access rules and Base Node `UCB_EGRESS` Admit gating. Rollback holds the journal lock across Base Node ACK, emits a structured inverse delta (`delta_inv`) and names the tail record only.

Validation runs under a fair per-agent slot pool backed by fresh `aep-ucb-validate` processes (never forked children). Each validator installs `RLIMIT` bounds (`AS`, `CPU`, `NOFILE`, `NPROC`), `no_new_privs` and a seccomp W^X allowlist that kills `PROT_EXEC` on `mmap` or `mprotect` with `SIGSYS`. The 2 s timeout kills any stalled validator and frees its slot. `UCB_REQUIRE_CONFINEMENT=1` refuses startup when confinement or `aep-ucb-validate` is unavailable. Native dock transport runs in-process through the shared `aep-dock-transport` crate (ML-KEM-768 + ML-DSA-65 frame sealing, bounded line reading and post-beat collect) with zero per-frame `aep-lattice-log` subprocess forks.

Hyperlattice uses a GAP engine URL from the environment only when one is set and does not invent a docker gateway. MCP JSON-RPC on `POST /ucb/v1/mcp` uses the same auth, rate limits and DID binding as ingest; malformed tool arguments are refused. Paper 005 Safety Invariants S1 through S5 are machine-checked in `AEP-Components/tla/specs/UcbAirlock.tla.md` and pinned to live Rust traces.

Catalog setup writes protocol 2.9 and strips trust fields. Base Node health always runs. Enqueue is not Admit.

CAW runtime identifiers use `aep-caw`. Origin helper docs are gone from the public tree. `LICENSE` plus `NOTICE` copyright remain.
