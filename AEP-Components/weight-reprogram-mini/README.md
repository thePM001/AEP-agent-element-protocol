# AEP 2.9 Mini Weightspace Re-Programming

Clean-room Apache-2.0 local Safetensors weight editing governed by AEP 2.9 Base Node policies.

## What this component does

Crate aep-weight-reprogram-mini lets open-source AEP 2.9 adopters apply bounded, reversible weight modifications to local F32, F16 and BF16 Safetensors checkpoints on CPU with zero GPU requirement and exact 0-bit-drift rollback verified against the immutable base SHA-256 digest.

Every numeric control limit lives inside the user's GAP v1.3 policy (AEP-Policy-System/reference/weight-reprogram-mini.gap). Safe initial defaults ship out of the box and users can tighten or widen editable tensor patterns, frozen prefixes, element counts, relative Frobenius norm caps, operator strength ranges, sliding-window quotas and evaluation floors in their own policy file. Missing or invalid policy bounds return DENY on miss.

## Three classical CPU operators

1. subtract_direction: Rank-1 projection removal W' = W - alpha * (W d) d^T along a host-validated unit activation direction sealed during weight_mini:probe plus explicit rank-1 outer product subtraction W' = W - alpha * (u v^T).
2. scale_slice: Bounded uniform scalar gain beta applied to an allowlisted row slice to dampen or tune over-active neuron groups.
3. sparse_patch: Bounded coordinate diff list (flat_index, delta_f32) capped by the user policy element count, ratio and norm limits.

## Governance model

All five lifecycle actions (weight_mini:probe, weight_mini:propose, weight_mini:evaluate, weight_mini:commit and weight_mini:rollback) clear AEP 2.9 collect-all Admit walls under the 1000 ms Base Node Pulse hold, 3-role separation (weight_proposer, weight_verifier and weight_committer), sliding-window quotas, scanner checks on untrusted notes, hash-chained Evidence Ledger receipts and isolated staging with uncompressed binary rollback journals.

## Tuning your GAP policy

Duplicate AEP-Policy-System/reference/weight-reprogram-mini.gap and adjust allowed_tensors, frozen_prefixes, bounds, budget or evaluator thresholds for your checkpoint. Pass your custom file to the CLI with the policy flag. Missing fields always trigger DENY on miss.

## Add directly to NLA Baseplate (.nlab bundle)

Users can pack, ML-DSA-65 sign and add Mini Weightspace Re-Programming straight into an unmodified NLA Baseplate runtime from the shipped WASI component in nlab-bundle/weight-reprogram-mini.component.wasm with zero edits to Baseplate crates or binaries. See [nlab-bundle/README.md](nlab-bundle/README.md) for the pack, trust, add and serve commands or rebuilding from Rust source.

## Local inference integration (llama.cpp and local Safetensors)

1. Launch your local activation probe script inside the read-only CAW gVisor profile at caw-profile/read-only-probe.yaml so the base checkpoint remains read-only with network egress denied.
2. Feed the resulting JSON activation summary into aep-weight-mini probe, then propose a bounded edit using the returned probe_id.
3. Execute your local holdout and refusal-canary suite against the staged candidate Safetensors checkpoint, pass the evaluation JSON into aep-weight-mini evaluate under actor weight_verifier, then promote with aep-weight-mini commit under actor weight_committer.
4. Reload your local Safetensors checkpoint in llama.cpp or your local inference runner. If any unexpected behavior appears, invoke aep-weight-mini rollback to restore exact base SHA-256 bytes with 0 bit drift.

## Runnable zero-GPU example

See AEP-User-Experience/examples/weight-reprogram-mini-demo/README.md for an offline synthetic Safetensors demo executing all five verbs plus linear-projection evaluation and 0-bit-drift rollback in milliseconds.

## Verification and negative-control walls

Crate tests prove four negative-control walls with zero disk mutations on denial: W1 refuses frozen prefixes, unlisted layers and symlink traversal; W2 refuses proposals lacking a valid ProbeReceipt bound to the base checkpoint digest; W3 refuses cross-role privilege escalation and unverified commits; W4 refuses NaN or Inf values, norm cap violations, omitted policy bounds and sliding-window budget exhaustion. Foundation tests also prove 0 bit drift across 100 consecutive apply and rollback cycles on F32, F16 and BF16 tensors.

## Intentional scope limits

This open-source component is designed for offline CPU workstation patching rather than live GPU overlay streaming or full gradient training. Patches run offline on local Safetensors files, store uncompressed rollback journals on disk and rely on conservative user-configured norm caps plus local deterministic holdout and refusal-canary checks to guard against collateral drift.
