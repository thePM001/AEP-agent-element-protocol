# Visual GAP Capability Graph IR

Status: normative. Stability: evolving.

This external-safe pure Rust crate (aep-vgraph-ir) belongs to GAP (06) and defines the Visual GAP multi-input multi-output capability graph intermediate representation for AEP 2.9. Every topology lives in a canonical .gap file with schema_id gap.aep.vgraph.v1, format gap, json prohibited, strict deny_unknown_fields parsing and zero ambient authority.

## Core capabilities

- Canonical Visual GAP parsing and lossless round-trip serialization (parse_topology_gap, emit_topology_gap) rejecting duplicate header keys, raw JSON inputs and unknown fields, paired with order-invariant SHA-256 hashing over nodes, pins, edges, budgets, WIT imports and consumer allowlists.
- Deterministic acyclic composite macro expansion (expand_macros) enforcing per-macro max_depth, rejecting duplicate inner nodes and verifying exposed pin type and authority compatibility.
- Static graph safety verification (verify_topology, verify_topology_collect_all) using flat-indexed Tarjan strongly connected component decomposition, bounded Johnson elementary cycle enumeration for both pure Barrier and mixed Stream-Barrier deadlocks, linear capability out-degree and cycle checks, cumulative boundary spend ceilings, consumer allowlists, forged-capability rejection and mandatory taint declassification.
- Deterministic lowering to Graph Engine (05) execution schedules (compile_to_graph_schedule) and wasm32-wasip2 leaf component manifests (compile_to_wasm_manifests) denying raw WASI host filesystem, socket and environment imports.

## Run and test

Execute cargo test in release mode for package aep-vgraph-ir and cargo clippy with warnings denied across all targets from the repository root to verify all schema, macro, deadlock, authority, budget and compiler invariants.

## Related documents

- AEP-Components/gap/README.md for GAP (06) and how Visual GAP maps the six native GAP composition primitives
- AEP-Components/graph-engine/README.md for the Graph Engine (05) lowering target
- AEP-Workspaces/README.md for aep-workspace graph-check and graph-export
- AEP-User-Experience/vgraph-inspector/README.md for the zero-eval 2D Visual GAP browser inspector
