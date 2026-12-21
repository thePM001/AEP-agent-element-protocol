# Mini Weightspace Re-Programming Baseplate Bundle (.nlab)

Drop-in ML-DSA-65 signed WebAssembly application bundle for unmodified NLA Baseplate.

## Zero-edit Baseplate install

Users pack, sign and add weight-reprogram-mini.nlab directly to any existing NLA Baseplate installation with zero edits to Baseplate crates or binaries using the shipped WASI component (weight-reprogram-mini.component.wasm):

    baseplate keygen ./weight-mini-publisher
    baseplate trust add ./weight-mini-publisher.pub
    baseplate pack --manifest AEP-Components/weight-reprogram-mini/nlab-bundle/manifest.toml --component AEP-Components/weight-reprogram-mini/nlab-bundle/weight-reprogram-mini.component.wasm --key ./weight-mini-publisher.key --out ./weight-reprogram-mini.nlab
    baseplate add ./weight-reprogram-mini.nlab --allow folder:checkpoints --allow folder:staging --allow port:18431
    baseplate serve

On Linux and Windows desktops with NLA Baseplate installed, double-clicking weight-reprogram-mini.nlab opens the Baseplate Allow screen directly so operators review folder and port grants before activation.

## Declared Baseplate capabilities

| Capability | Purpose |
|------------|---------|
| folder:checkpoints | Stores immutable base Safetensors checkpoints and active promoted checkpoints |
| folder:staging | Stores user policy bounds, sealed probe, proposal and evaluation receipts, uncompressed AEPWMRJ1 rollback journals and hash-chained history |
| port:18431 | Serves the local obsidian-and-gold workbench UI and JSON endpoints for all five governed lifecycle verbs |

Zero outbound network egress is declared or allowed.

## Rebuild and sign with your own publisher key

Pack directly from the shipped WASI component with zero Rust compilation:

    bash AEP-Components/weight-reprogram-mini/nlab-bundle/pack-nlab.sh

Or recompile the WASI component from Rust source and sign with your own ML-DSA-65 key:

    baseplate keygen ./my-publisher
    bash AEP-Components/weight-reprogram-mini/nlab-bundle/build-nlab.sh --key ./my-publisher.key
