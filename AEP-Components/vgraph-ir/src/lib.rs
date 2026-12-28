#![forbid(unsafe_code)]
//! Clean-room Visual GAP MIMO-FSM Capability Topology IR (`gap.aep.vgraph.v1`).
//!
//! Pure external-safe Track 1 Rust crate defining the Visual GAP dialect for
//! Governed Agentic Programming (`AEP-Components/gap`), implementing typed directed
//! multigraphs, bipartite Stream versus Barrier pin firing semantics, acyclic composite
//! macro expansion, linear object-capability boundary proofs and lowering to
//! `AEP-Components/graph-engine` schedules plus `wasm32-wasip2` component manifests.
//!
//! Track 1 external-safe pure-Rust crate with `#![forbid(unsafe_code)]`, zero Track 2
//! dependencies and strict `deny_unknown_fields` deserialization.

pub mod compiler;
pub mod digest;
pub mod macros;
pub mod parser;
pub mod policy_checks;
pub mod schema;
pub mod tokens;
pub mod verifier;

pub use compiler::{
    compile_to_graph_schedule, compile_to_wasm_manifests, GraphEngineSchedule, ScheduledGraphNode,
    ScheduledLoopConfig, WasmComponentManifest, WasmSandboxPolicy, WitInterfaceBinding,
};
pub use digest::{
    canonical_topology_digest, canonical_topology_digest_bytes, check_node_wasi_sandbox_imports,
    is_opaque_uuid_token, scan_cleanroom_source, validate_cleanroom_identifier,
    vgraph_sha256_bytes,
};
pub use macros::expand_macros;
pub use parser::{emit_topology_gap, parse_topology_gap};
pub use schema::{
    AuthorityKind, BoundaryCapability, CanvasCoordinate, EdgeCapabilityMeta, MacroDefinition,
    NodeExecutionBudget, NodePinInterface, PinDataType, PinEndpoint, PinMode, PinSpec, TaintLevel,
    TopologyHeader, VGraphEdge, VGraphError, VGraphNode, VGraphNodeKind, VisualTopology,
    DEFAULT_MAX_CYCLES, FORBIDDEN_RAW_WASI_PREFIXES, MAX_MACRO_EXPANSION_DEPTH, VGRAPH_FORMAT,
    VGRAPH_JSON_PROHIBITED, VGRAPH_KIND, VGRAPH_SCHEMA_ID,
};
pub use verifier::{
    find_cycles_in_graph, find_cycles_indexed, tarjan_scc, tarjan_scc_indexed, verify_topology,
    verify_topology_collect_all, AuthorityChainProof, CycleWitness, VerifiedTopology,
};
