# COSHELL Basic (`aep-coshell`)

Status: reference. Stability: evolving.

![COSHELL Basic architecture](AEP_2.9_COSHELL_BASIC.jpg)

## What it is

COSHELL Basic (`aep-coshell`) is a bounded session cell runner built strictly on top of the open-source AEP 2.9 components:

- **Rust and gVisor CAWs (`AEP-CAWs-RustGvisor/`)**: creates isolated session sandboxes from GAP profiles, enforces deny-by-default egress via `aep-caw-egress` and runs each command inside its own gVisor `runsc` container.
- **AEP Base Node admission (`AEP-Base-Node/` and `AEP-Components/scanners/`)**: gates every execution through `aep-caw-dock` sealed `root:ping` (`DENY on miss`) and scans commands plus delivered text artifacts with `aep-scanners`.
- **Embedded dynAEP 2.0 (`AEP-Components/dynAEP/`)**: enforces per-cell Action Lattice parent closure (`spawn -> exec -> deliver` and `spawn -> terminate`), Hybrid Logical Clock bounds and `CausalOrderingEngine` vector clocks in process, with an opt-in `onnx-gliner2` Cargo feature.
- **AEP Workspaces and EDE pairing (`AEP-Workspaces/` and `AEP-Components/ede/`)**: validates identifiers and enforces clean workspace boundaries that refuse `.git`, `.ssh`, `.gnupg`, private key files (`*.pem`, `*.key`) and symlinks while recording a deterministic SHA-256 tree digest.
- **Hash-chained session audit log**: every lifecycle allow and deny event appends a SHA-256 hash-chained record (`audit.jsonl`) verifiable offline via `aep-coshell audit-verify`.

## Layout

- `AEP-COSHELL-BASIC/Cargo.toml` - crate manifest for `aep-coshell` (`[lints] workspace = true`)
- `AEP-COSHELL-BASIC/src/lib.rs` - crate root and unified `CoshellError`
- `AEP-COSHELL-BASIC/src/cell.rs` - bounded session cell lifecycle manager (`spawn`, `exec`, `deliver`, `status`, `terminate`)
- `AEP-COSHELL-BASIC/src/caw.rs` - Rust and gVisor CAW, Base Node dock admission and `aep-scanners` checks
- `AEP-COSHELL-BASIC/src/dynaep.rs` - embedded `aep-dynaep` 2.0 Action Lattice and `CausalOrderingEngine` integration
- `AEP-COSHELL-BASIC/src/workspace.rs` - `AEP-Workspaces` identifier checks and workspace boundary digest binding
- `AEP-COSHELL-BASIC/src/audit.rs` - tamper-evident SHA-256 session audit chain
- `AEP-COSHELL-BASIC/src/main.rs` - CLI entry point (`aep-coshell`)
- `AEP-COSHELL-BASIC/proof/coshell-basic-e2e.sh` - end-to-end verification script

## Interfaces

CLI commands:

```bash
aep-coshell spawn            --state <dir> --cell <id> --agent <id> --profile <id> --workspace <dir> [--lane <name>] [--caw-data <dir>] [--var K=V]...
aep-coshell exec             --state <dir> --cell <id> [--caw-data <dir>] [--base-node <dir>] [--time-limit <sec>] --run <cmd> [args...]
aep-coshell deliver          --state <dir> --cell <id> --artifact <rel-path> --to <dest-path>
aep-coshell freeze           --state <dir> --cell <id> --checkpoint <id> --action <path> --diff-sha256 <hex> [--reason <text>] [--ttl <sec>]
aep-coshell checkpoint       --state <dir> --cell <id> [--checkpoint <id>]
aep-coshell resume           --state <dir> --cell <id> --checkpoint <id> --approval <sig-hex> --diff-sha256 <hex> --ocap-lease <id> --ocap-sig <sig-hex> --ocap-expires <unix>
aep-coshell rollback         --state <dir> --cell <id> --checkpoint <id> [--reason <text>] [--timeout <true|false>]
aep-coshell pause            --state <dir> --cell <id> --checkpoint <id>
aep-coshell resume-bundle    --state <dir> --cell <id> --checkpoint <id>
aep-coshell snapshot         --state <dir> --cell <id> --snapshot <id>
aep-coshell branch           --state <dir> --cell <id> --snapshot <id> --branch <new-cell-id> --workspace <dir> [--caw-data <dir>]
aep-coshell status           --state <dir> --cell <id>
aep-coshell terminate        --state <dir> --cell <id>
aep-coshell audit-verify     --state <dir> --cell <id>
aep-coshell doctor           --state <dir> [--caw-data <dir>] [--base-node <dir>]
```

## Limits

- COSHELL Basic does not run a network server, multi-tenant cluster or external memory database. Every CLI invocation is single-shot and stores local session state under `--state`.
- Execution requires a configured `aep-caw` data directory with compiled GAP profiles, a pinned Linux amd64 gVisor `runsc` binary and a running AEP Base Node validation dock socket.

## Run and test

```bash
cargo test -p aep-coshell
cargo clippy -p aep-coshell --all-targets
bash AEP-COSHELL-BASIC/proof/coshell-basic-e2e.sh
```

## Related documents

- [AEP 2.9 README](../README.md)
- [Threat model](../THREAT_MODEL.md)
- [Rust and gVisor CAWs](../AEP-CAWs-RustGvisor/README.md)
- [AEP Workspaces](../AEP-Workspaces/README.md)
- [dynAEP 2.0](../AEP-Components/dynAEP/README.md)
