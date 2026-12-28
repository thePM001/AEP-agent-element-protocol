# Visual GAP Capability Graph IR

Status: normative. Stability: evolving.

This external-safe pure Rust crate (aep-vgraph-ir) belongs to GAP (06) and defines the Visual GAP multi-input multi-output capability graph intermediate representation for AEP 2.9. Every topology lives in a canonical .gap file with schema_id gap.aep.vgraph.v1, format gap, json prohibited, strict deny_unknown_fields parsing and zero ambient authority. Its core modules are byte-pinned against packages/gap-vgraph in GAP-OPEN-SOURCE and run standalone on standard stable Rust Cargo with zero private dependencies.

## Core capabilities

- Canonical Visual GAP parsing and lossless round-trip serialization (parse_topology_gap and emit_topology_gap) rejecting duplicate header keys, raw JSON inputs and unknown fields, paired with order-invariant SHA-256 hashing over nodes, pins, edges, budgets, WIT imports, consumer allowlists and macro_def bodies.
- Deterministic acyclic composite macro expansion (expand_macros) enforcing per-macro max_depth, rejecting duplicate inner nodes and verifying exposed pin type and authority compatibility.
- Collect-all static safety verification (verify_topology and verify_topology_collect_all) using flat-indexed Tarjan SCC decomposition, bounded Johnson elementary cycle enumeration (refusing >64 cycles with CycleLimitExceeded), multigraph pure Barrier and mixed Stream plus Barrier deadlock rejection (BarrierDeadlock), transitive linear-capability non-cloning across relays (LinearCapabilityFanout and LinearCapabilityInCycle), mandatory explicit spend caps (UncappedSpendConsumer) plus cumulative spend ceilings, consumer allowlists, forged-capability rejection, raw WASI refusal (wasi:filesystem/, wasi:sockets/, wasi:http/ and wasi:cli/environment) and transitive node-level taint declassification.
- Direct lowering to AEP-Components/graph-engine GraphSpec schedules (compile_to_graph_schedule, executed live via aep-graph-engine run-vgraph) and wasm32-wasip2 leaf component manifests (compile_to_wasm_manifests).
- Three standalone runnable .gap example topologies under examples/ (audit-pipeline.gap, bounded-stream-loop.gap and macro-declassify-pipeline.gap).

## Run and test

From the repository root using standard stable Rust Cargo:

    cargo build -p aep-graph-engine -p aep-gap
    cargo test -p aep-vgraph-ir -p aep-graph-engine -p aep-gap -p aep-workspaces
    rust/target/debug/aep-graph-engine run-vgraph AEP-Components/vgraph-ir/examples/audit-pipeline.gap --allow-all
    rust/target/debug/aep-gap check AEP-Components/vgraph-ir/examples/audit-pipeline.gap

## Related documents

- [AEP-Components/gap/README.md](../gap/README.md) for GAP (06) and aep-gap vgraph-project
- [AEP-Components/graph-engine/README.md](../graph-engine/README.md) for aep-graph-engine run-vgraph
- [AEP-Workspaces/README.md](../../AEP-Workspaces/README.md) for aep-workspace graph-check, graph-export and promote gating
- [AEP-User-Experience/vgraph-inspector/README.md](../../AEP-User-Experience/vgraph-inspector/README.md) for the offline zero-eval interactive Visual GAP Studio
