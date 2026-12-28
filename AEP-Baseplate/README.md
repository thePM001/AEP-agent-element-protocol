# NLA Baseplate

One local runtime that verifies, compiles ahead of time and hosts AEP 2.9 plus independent ML-DSA-65 signed WebAssembly application bundles (.nlab) inside Wasmtime 48 with DENY on miss capability grants and a local obsidian-and-gold control interface.

## Workspace Layout

- crates/baseplate-bundle: .nlab tar archive format, nlab.v1 manifest validation, additive Base Nodelet metadata and FIPS 204 ML-DSA-65 signature verification (aep-baseplate-bundle-v1).
- crates/baseplate-caps: Plain-word capability grants (folder, port and egress) with symlink refusal and SSRF DENY on miss checks.
- crates/baseplate-core: Wasmtime 48 Component Model runtime, ahead-of-time .cwasm cache, Base Nodelet WIT host bridge (aep:nodelet-ext@0.1.0), loopback HTTP control API on port 8400 and embedded ui assets.
- crates/baseplate-service: Cross-platform background service registration, Desktop icon and Start Menu / Applications shortcuts, .nlab file association and ML-DSA-65 signed self-update verification.
- crates/baseplate-cli: baseplate CLI covering keygen, trust add, trust list, pack, add, list, topology, run, serve, verify --walls, egress allow, egress revoke, egress list, service, shortcuts, associate and remove.
- tools/componentize: Offline WASI Component Model packager targeting wit/baseplate.wit (aep:baseplate/app@0.1.0).
- bundles/aep: AEP 2.9 packaged as a standalone signed .nlab WASM bundle enforcing all 15 default Validation Walls with sandboxed verdict logging and an obsidian-and-gold Verdict Console.
- bundles/receipt-verifier: Second independent signed .nlab WASM bundle proving Baseplate co-hosts multiple isolated applications with pure-Rust FIPS 180-4 SHA-256 hash-chain verification and zero runtime edits.
- shell: Tauri 2 desktop wrapper around baseplate-core, baseplate-service and ui.
- installers: Linux verified installer (installers/linux/install.sh) and Windows NSIS setup script (installers/windows/aep-baseplate.nsi creating Desktop icon and Start Menu shortcuts plus .nlab association).

## Build and Test

Execute the full standalone Baseplate workspace suite from the repository root:

    cargo test --manifest-path AEP-Baseplate/Cargo.toml

Build the release CLI binary and create a reproducible Linux archive plus SHA256SUMS:

    cargo build --release --manifest-path AEP-Baseplate/Cargo.toml -p baseplate-cli
    bash AEP-Baseplate/tools/build-linux-release.sh AEP-Baseplate/target/release/baseplate ./dist-baseplate

## Quickstart CLI

Official New Lisbon Agency .nlab applications verify automatically using the built-in ML-DSA-65 publisher key (245e15386ed29f18) with zero manual .pub upload. Inside the local Baseplate interface, users install verified official applications with one click from the Applications catalog and connect external REST, GraphQL, webhook or MCP applications without .nlab or .pub files. Third-party .pub key import remains optional for custom external .nlab publishers.

    baseplate trust list
    baseplate verify --walls 15
    baseplate add aep-2.9.0.nlab --allow folder:data --allow port:18429
    baseplate egress allow api.example.com
    baseplate serve

## Linux and Windows Installation

On Linux, AEP-Baseplate/installers/linux/install.sh enforces TLS-only downloads or a verified local release folder via BASEPLATE_RELEASE_DIR, checks SHA256SUMS before extraction, installs the user systemd service, registers .nlab MIME handling, creates Desktop and Applications shortcuts and verifies all 15 default Validation Walls.

On Windows, AEP-Baseplate/installers/windows/aep-baseplate.nsi packages baseplate-shell.exe and baseplate.exe into AEP-Baseplate-Setup.exe, registers the Apps list uninstall entry, creates Desktop icon and Start Menu shortcuts, binds .nlab double-clicks to the Baseplate Allow screen and registers the background service.

## Starter Signed .nlab Bundles

Rebuild either starter WASI component bundle with the stable wasm32-unknown-unknown target:

    bash AEP-Baseplate/bundles/aep/build.sh
    bash AEP-Baseplate/bundles/receipt-verifier/build.sh
