# AEP Dock Transport (`aep-dock-transport`)

Shared native Rust dock transport foundation unifying Base Node docking (`AEP-Base-Node/AEP-Crate/src/docking/`) and the Universal Connect Bridge (`AEP-Base-Node/AEP-Docks/ucb/`).

## Responsibilities

- Canonical `DockVerdict` and `DockWireResponse` verdict classification shared by Base Node and UCB
- Re-exported bounded line reading (`aep-dock-line-reader`), post-beat collect protocol (`aep-dock-post-beat-collect`) and mutex poison helpers (`aep-dock-request-poison`)
- In-process ML-KEM-768 + ML-DSA-65 + AES-256-GCM frame sealing via `aep-lattice-channel` without spawning `aep-lattice-log` subprocesses
- Bounded Unix-socket dock client enforcing `MAX_LINE_BYTES` line limits, post-beat collect-by-digest and explicit timeout bounds
- Rejection of relative `AEP_LATTICE_LOG_BIN` override paths
