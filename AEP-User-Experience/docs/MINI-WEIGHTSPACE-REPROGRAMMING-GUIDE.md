# AEP 2.9 Mini Weightspace Re-Programming Guide

This guide documents the clean-room Apache-2.0 Mini Weightspace Re-Programming component shipped in AEP 2.9, including its user-configurable GAP v1.3 reference policy, pure-Rust Safetensors codec, classical CPU weight operators, three-role Base Node Admit walls, deterministic local holdout plus refusal-canary evaluator, read-only gVisor CAW probe profile, standalone aep-weight-mini CLI and zero-GPU runnable example.

## Architecture overview

Mini Weightspace Re-Programming lets open-source builders apply controlled, bounded and byte-reversible edits to local F32, F16 and BF16 Safetensors model checkpoints on CPU with zero GPU requirement. Every numeric ceiling lives declaratively inside the user's GAP v1.3 policy file rather than hardcoded Rust limits. Any omitted or violated bound triggers deterministic DENY on miss with zero staged or active checkpoint writes.

```mermaid
flowchart TB
  GAP["User GAP v1.3 Policy\nAEP-Policy-System/reference/weight-reprogram-mini.gap"]
  CAW["Read-Only CAW Probe Profile\ncaw-profile/read-only-probe.yaml"]
  PRB["1. weight_mini:probe\nactor: weight_proposer\nUntrusted JSON validator -> ProbeReceipt"]
  PRP["2. weight_mini:propose\nactor: weight_proposer\nCPU operator + norm bounds + RollbackJournal"]
  EVL["3. weight_mini:evaluate\nactor: weight_verifier\nHoldout floor + refusal-canary gate -> EvalReceipt"]
  CMT["4. weight_mini:commit\nactor: weight_committer\nAtomic checkpoint swap -> CommitReceipt"]
  RBK["5. weight_mini:rollback\nactor: weight_committer\n0-bit-drift restore -> RollbackReceipt"]
  ADM["AEP 2.9 Base Node Walls\naep-admit + aep-permissions + 1000 ms Pulse + aep-scanners + budget window"]
  LED["aep-evidence-ledger\nHelicalLedger hash-chained receipt lineage"]

  GAP --> ADM
  CAW --> PRB
  PRB --> ADM
  ADM --> PRP
  PRP --> EVL
  EVL --> CMT
  CMT --> RBK
  PRB --> LED
  PRP --> LED
  EVL --> LED
  CMT --> LED
  RBK --> LED
```

## User-configurable GAP v1.3 reference policy

Every modification boundary is controlled by the user's GAP v1.3 policy document. The reference file ships at [AEP-Policy-System/reference/weight-reprogram-mini.gap](../../AEP-Policy-System/reference/weight-reprogram-mini.gap) under domain aep.reference.weightmini and validates against gap-schema-profile-v13 in both the Rust aep-gap crate and AEP policy conformance suites.

Users can copy the reference policy, widen or tighten any threshold for their own local checkpoints and pass the custom file to the CLI with the policy flag. Leaving any required field missing, negative, non-finite or inverted causes DENY on miss before any tensor bytes are read or written.

| Policy section | Key | Safe starter default | Purpose |
|----------------|-----|----------------------|---------|
| Scope | allowed_tensors | model.layers.*.mlp.down_proj.weight, mlp.up_proj.weight and self_attn.o_proj.weight | Flat wildcard allowlist naming tensors permitted for edits |
| Scope | frozen_prefixes | model.embed_tokens, lm_head, model.norm, embed, layernorm and rotary | Prefix denylist that overrides allowlists and blocks token or norm layers |
| Bounds | max_modified_elements | 65536 | Maximum scalar elements modified in a single proposal |
| Bounds | max_modified_ratio | 0.005 | Maximum fraction of elements changed inside a target tensor |
| Bounds | max_relative_frobenius | 0.02 | Maximum relative L2 norm delta compared against base tensor norm |
| Bounds | max_abs_element_delta | 0.05 | Maximum absolute L-infinity change for any individual element |
| Bounds | max_edit_rank | 4 | Maximum operator rank permitted for low-rank updates |
| Bounds | subtract_direction_alpha_min / max | 0.0 to 0.25 | Permitted projection removal strength range |
| Bounds | scale_slice_beta_min / max | 0.85 to 1.15 | Permitted uniform slice scaling gain range |
| Bounds | max_checkpoint_bytes | null (unbounded) | Optional byte ceiling for checkpoint files on disk |
| Budget | window_seconds | 3600 | Sliding-window duration in seconds for edit quotas |
| Budget | max_probes_per_window | 20 | Maximum probe receipts accepted per sliding window |
| Budget | max_proposals_per_window | 5 | Maximum staged edit proposals accepted per sliding window |
| Budget | max_patch_bytes_per_window | 4194304 | Maximum cumulative modified bytes per sliding window |
| Evaluator | min_target_improvement | 0.05 | Minimum required improvement on target repair cases |
| Evaluator | min_holdout_pass_rate | 0.95 | Minimum passing rate on general holdout checks |
| Evaluator | min_refusal_canary_pass_rate | 1.0 | Mandatory pass rate on refusal-canary safety prompts |
| Journal | dense_snapshot_ratio_threshold | 0.25 | Ratio above which rollback stores a full dense base tensor copy |

## Pure-Rust Safetensors codec and 0-bit-drift rollback journal

Crate aep-weight-reprogram-mini enforces forbid(unsafe_code) across every module and implements IEEE 754 F32, F16 and BF16 conversion directly in pure Rust with zero additional external crates outside the locked workspace dependency set.

1. Safetensors validation rejects symlinks, parent-directory traversal, truncated headers, overlapping tensor byte offsets, out-of-range payload slices and non-finite NaN or Inf values before any computation starts.
2. Every staged edit pairs the candidate Safetensors checkpoint with an uncompressed binary AEPWMRJ1 rollback journal carrying exact pre-edit bytes, base SHA-256 digest, candidate SHA-256 digest and a trailing SHA-256 integrity footer.
3. Invoking rollback verifies journal magic, integrity digest and active checkpoint identity before restoring exact base bytes. Foundation conformance tests verify 0 bit drift across 100 consecutive apply and rollback cycles on F32, F16 and BF16 tensors.

## Three classical CPU weight operators

All weight transformations run deterministically on CPU in F32 working precision and round cleanly back to the tensor's native F32, F16 or BF16 storage format:

1. subtract_direction: Rank-1 projection removal W' = W - alpha * (W d) d^T along a host-validated unit activation direction sealed during weight_mini:probe, plus explicit rank-1 outer-product subtraction W' = W - alpha * (u v^T). Proposals using subtract_direction are cryptographically checked against the direction vector sealed inside their covering ProbeReceipt.
2. scale_slice: Bounded uniform scalar gain beta applied across an allowlisted row range of a 2D tensor to dampen or tune over-active neuron groups.
3. sparse_patch: Bounded coordinate diff list of (flat_index, delta_f32) updates capped by the policy element count, modified ratio, L-infinity element delta and relative Frobenius ceilings.

## Five lifecycle verbs and three-role governance

Every lifecycle verb passes collect-all aep-admit evaluation under the 1000 ms aep-base-node-pulse hold, three-role aep-permissions separation, aep-scanners inspection of untrusted notes, sliding-window quota accounting and hash-chained receipt sealing inside aep-evidence-ledger (HelicalLedger).

| Lifecycle verb | Permitted role | Required prior receipt | Output receipt |
|----------------|----------------|------------------------|----------------|
| weight_mini:probe | weight_proposer | Immutable base checkpoint SHA-256 | ProbeReceipt |
| weight_mini:propose | weight_proposer | Covering ProbeReceipt on same base SHA-256 | ProposalReceipt plus staged checkpoint and rollback journal |
| weight_mini:evaluate | weight_verifier | Covering ProposalReceipt on same staged candidate | EvalReceipt |
| weight_mini:commit | weight_committer | Passing EvalReceipt on same candidate digest | CommitReceipt plus atomic active checkpoint swap |
| weight_mini:rollback | weight_committer | Active checkpoint matching committed candidate digest | RollbackReceipt restoring exact base SHA-256 bytes |

Role separation prevents a proposer from approving or committing its own edit, prevents a verifier from mutating weights and prevents a committer from promoting any candidate lacking a passing evaluation receipt bound to the exact staged SHA-256 digest.

## Deterministic local evaluation and CAW probe profile

The local evaluator supports two deterministic modes:

1. Manifest mode evaluates pre-computed target repair, general holdout and refusal-canary scores emitted by a local inference runner against the active GAP policy floors.
2. Linear-suite mode computes real CPU matrix-vector projections directly on the base and candidate Safetensors tensors over target, holdout and refusal-canary probe vectors with zero external dependencies.

When collecting activation summaries from a local inference engine such as llama.cpp or a local Safetensors runner, launch the probe script inside the read-only gVisor CAW profile at [AEP-Components/weight-reprogram-mini/caw-profile/read-only-probe.yaml](../../AEP-Components/weight-reprogram-mini/caw-profile/read-only-probe.yaml). That profile mounts the base checkpoint directory read-only, denies all network egress and allows writing only the compact JSON probe summary file.

## Add to NLA Baseplate as a drop-in .nlab bundle

Operators running NLA Baseplate can install Mini Weightspace Re-Programming without modifying a single line of Baseplate. The self-contained ML-DSA-65 signed WASI component bundle ships under [AEP-Components/weight-reprogram-mini/nlab-bundle/README.md](../../AEP-Components/weight-reprogram-mini/nlab-bundle/README.md) with zero outbound network egress and serves an obsidian-and-gold workbench on port 18431.

```bash
# Pack, sign and install directly into unmodified NLA Baseplate (zero Rust compile needed)
baseplate keygen ./weight-mini-publisher
baseplate trust add ./weight-mini-publisher.pub
baseplate pack \
  --manifest AEP-Components/weight-reprogram-mini/nlab-bundle/manifest.toml \
  --component AEP-Components/weight-reprogram-mini/nlab-bundle/weight-reprogram-mini.component.wasm \
  --key ./weight-mini-publisher.key \
  --out ./weight-reprogram-mini.nlab
baseplate add ./weight-reprogram-mini.nlab \
  --allow folder:checkpoints \
  --allow folder:staging \
  --allow port:18431
baseplate serve
```

On desktop systems with NLA Baseplate installed, double-clicking weight-reprogram-mini.nlab opens the Baseplate Allow screen directly so operators review folder and port grants before activation. To rebuild and sign with your own publisher key, invoke build-nlab.sh inside AEP-Components/weight-reprogram-mini/nlab-bundle/.

## Standalone CLI and zero-GPU example

Build the standalone binary and execute the offline zero-GPU example from the repository root:

```bash
# Build the CLI binary
cargo build --offline -p aep-weight-reprogram-mini --bin aep-weight-mini

# Run the offline zero-GPU demo (probe -> propose -> evaluate -> commit -> rollback)
cargo run --offline -p aep-weight-reprogram-mini-demo

# Exercise the CLI subcommands against a local Safetensors checkpoint
./rust/target/debug/aep-weight-mini probe \
  --base ./base.safetensors \
  --staging ./staging \
  --probe-json ./probe.json \
  --policy AEP-Policy-System/reference/weight-reprogram-mini.gap

./rust/target/debug/aep-weight-mini propose \
  --base ./base.safetensors \
  --staging ./staging \
  --probe-id <probe_id> \
  --op-json ./edit_op.json \
  --policy AEP-Policy-System/reference/weight-reprogram-mini.gap

./rust/target/debug/aep-weight-mini evaluate \
  --base ./base.safetensors \
  --staging ./staging \
  --proposal-id <proposal_id> \
  --manifest ./eval_manifest.json \
  --policy AEP-Policy-System/reference/weight-reprogram-mini.gap

./rust/target/debug/aep-weight-mini commit \
  --base ./base.safetensors \
  --staging ./staging \
  --proposal-id <proposal_id> \
  --active ./active.safetensors \
  --policy AEP-Policy-System/reference/weight-reprogram-mini.gap

./rust/target/debug/aep-weight-mini rollback \
  --base ./base.safetensors \
  --staging ./staging \
  --proposal-id <proposal_id> \
  --active ./active.safetensors \
  --policy AEP-Policy-System/reference/weight-reprogram-mini.gap

./rust/target/debug/aep-weight-mini inspect \
  --base ./base.safetensors \
  --staging ./staging \
  --policy AEP-Policy-System/reference/weight-reprogram-mini.gap
```

See [AEP-Components/weight-reprogram-mini/README.md](../../AEP-Components/weight-reprogram-mini/README.md) for component internals and [AEP-User-Experience/examples/weight-reprogram-mini-demo/README.md](../examples/weight-reprogram-mini-demo/README.md) for the runnable zero-GPU walkthrough.

## Four negative-control walls and threat model traceability

Capability claim CL-26 in [PUBLIC_CLAIMS.md](../../PUBLIC_CLAIMS.md) and threat scenario AD-20 in [THREAT_MODEL.md](../../THREAT_MODEL.md) trace directly to four fault-injected negative-control walls proving zero disk mutations on every denial:

1. W1 (layer scope): Refuses edits to frozen prefixes, unlisted tensor names and symlink or parent-traversal paths.
2. W2 (probe required): Refuses proposals missing a valid ProbeReceipt, bound to a mismatched checkpoint digest or swapping an orthogonal unprobed direction vector.
3. W3 (role separation plus evaluation required): Refuses cross-role privilege escalation and blocks commit whenever an evaluation receipt is missing or a refusal canary regresses.
4. W4 (norm bounds, missing policy bounds and budget exhaustion): Refuses NaN or Inf values, norm or element-delta overruns, omitted GAP policy bounds and sliding-window quota exhaustion.

Verify the full crate, negative-control walls, OPSEC clean-room scanner and zero-GPU example offline:

```bash
cargo test --offline -p aep-weight-reprogram-mini
cargo run --offline -p aep-weight-reprogram-mini-demo
RUSTFLAGS="-D warnings" cargo clippy --offline -p aep-weight-reprogram-mini -p aep-weight-reprogram-mini-demo --all-targets
node AEP-User-Experience/harness/check-cargo-layers.mjs
node AEP-User-Experience/harness/check-public-claims.mjs
node AEP-User-Experience/harness/check-threat-model-trace.mjs
```

## Intentional scope limits

This open-source component targets offline CPU workstation repair of local Safetensors checkpoints rather than live GPU overlay streaming or full gradient training. Patches run offline on local Safetensors files, store uncompressed rollback journals on disk and rely on user-configured GAP policy bounds plus deterministic local holdout and refusal-canary evaluation to guard against collateral drift.
