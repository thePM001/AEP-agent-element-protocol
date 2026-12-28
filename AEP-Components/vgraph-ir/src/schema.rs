//! Core IR data structures for Visual GAP (`gap.aep.vgraph.v1`).

pub use crate::tokens::{AuthorityKind, PinDataType, PinMode, TaintLevel, VGraphNodeKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Canonical Visual GAP schema identifier for MIMO-FSM visual capability topologies.
pub const VGRAPH_SCHEMA_ID: &str = "gap.aep.vgraph.v1";
/// Canonical GAP document kind for visual capability topologies.
pub const VGRAPH_KIND: &str = "aep.visual.topology";
/// Mandatory serialization format tag for external-safe Visual GAP documents.
pub const VGRAPH_FORMAT: &str = "gap";
/// Mandatory JSON prohibition tag.
pub const VGRAPH_JSON_PROHIBITED: &str = "prohibited";
/// Maximum bounded elementary cycles enumerated per topology verification.
pub const DEFAULT_MAX_CYCLES: usize = 64;
/// Maximum recursive composite macro expansion depth.
pub const MAX_MACRO_EXPANSION_DEPTH: usize = 8;

/// Prohibited raw host WASI interface prefixes inside pure leaf nodelets.
pub const FORBIDDEN_RAW_WASI_PREFIXES: &[&str] =
    &["wasi:filesystem/", "wasi:sockets/", "wasi:cli/environment"];

/// Deterministic errors produced during parsing, verification or compilation (DENY on miss).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VGraphError {
    #[error("raw JSON topology input is prohibited (require Visual GAP gap.aep.vgraph.v1)")]
    JsonProhibited,
    #[error("clean-room identifier policy rejected '{token}' at line {line}: {reason}")]
    CleanRoomViolation {
        line: usize,
        token: String,
        reason: &'static str,
    },
    #[error("unknown Visual GAP key '{key}' at line {line} (deny_unknown_fields)")]
    UnknownKey { line: usize, key: String },
    #[error("parse error at line {line}: {detail}")]
    Parse { line: usize, detail: String },
    #[error("schema violation: {0}")]
    Schema(String),
    #[error("duplicate identifier ({kind}): {id}")]
    DuplicateId { kind: &'static str, id: String },
    #[error("unknown reference ({kind}): {id}")]
    UnknownReference { kind: &'static str, id: String },
    #[error("pin type mismatch on edge '{edge_id}': {from_type} -> {to_type}")]
    PinTypeMismatch {
        edge_id: String,
        from_type: String,
        to_type: String,
    },
    #[error("cyclic Barrier-Pin deadlock detected: {cycle}")]
    BarrierDeadlock { cycle: String },
    #[error("unbounded Stream cycle detected without max_iterations bound: {cycle}")]
    UnboundedStreamCycle { cycle: String },
    #[error("ambient authority violation on node '{node_id}': required '{authority}' lacks explicit wired boundary capability pin")]
    AmbientAuthorityViolation { node_id: String, authority: String },
    #[error("forged capability edge '{edge_id}' from non-boundary node '{node_id}' lacking verified '{authority}' provenance")]
    ForgedCapabilityEdge {
        edge_id: String,
        node_id: String,
        authority: String,
    },
    #[error("linear capability fan-out violation on '{source_node}.{source_pin}': linear capability cannot split across {fanout} consumers")]
    LinearCapabilityFanout {
        source_node: String,
        source_pin: String,
        fanout: usize,
    },
    #[error(
        "linear capability edge '{edge_id}' cannot participate in cyclic feedback loop: {cycle}"
    )]
    LinearCapabilityInCycle { edge_id: String, cycle: String },
    #[error("budget ceiling exceeded for boundary '{boundary_source}': consumer demand {requested_micro_usd} micro-USD exceeds ceiling {ceiling_micro_usd} micro-USD")]
    BudgetCeilingExceeded {
        boundary_source: String,
        requested_micro_usd: u64,
        ceiling_micro_usd: u64,
    },
    #[error("boundary '{boundary_source}' does not permit consumer '{consumer_node}'")]
    ConsumerNotAllowed {
        boundary_source: String,
        consumer_node: String,
    },
    #[error("prohibited raw WASI import '{interface}' on node '{node_id}'")]
    ForbiddenWasiImport { node_id: String, interface: String },
    #[error("raw_http bypass edge '{edge_id}' is prohibited")]
    RawHttpBypass { edge_id: String },
    #[error(
        "taint escalation without declassifier on edge '{edge_id}': {from_taint} -> {to_taint}"
    )]
    TaintEscalation {
        edge_id: String,
        from_taint: String,
        to_taint: String,
    },
    #[error("macro expansion violation: {0}")]
    MacroExpansion(String),
}

/// Typed pin declaration on a visual topology node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinSpec {
    pub name: String,
    pub data_type: PinDataType,
    pub mode: PinMode,
    pub taint: TaintLevel,
    pub authority: AuthorityKind,
    pub multiplicity_bounds: (u16, u16),
}

/// 2D compliance inspector layout coordinate for one visual node.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanvasCoordinate {
    pub xy: [i32; 2],
    pub layer_band: u8,
    pub tier2_visible: bool,
}

/// Deterministic fuel, iteration and spend ceilings bound to one topology node.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeExecutionBudget {
    pub fuel_limit: Option<u64>,
    pub max_iterations: Option<usize>,
    pub spend_cap_micro_usd: Option<u64>,
    pub enforce_strict_fuel: bool,
    pub max_memory_pages: u32,
}

/// Typed MIMO pin interface and explicit authority declarations of one topology node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodePinInterface {
    pub inputs: Vec<PinSpec>,
    pub outputs: Vec<PinSpec>,
    pub required_authorities: Vec<AuthorityKind>,
    pub wit_imports: Vec<String>,
    pub required_authority_mask: u8,
    pub barrier_input_slots: u16,
}

/// Node declaration inside a visual capability topology.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VGraphNode {
    pub id: String,
    pub kind: VGraphNodeKind,
    pub component_ref: Option<String>,
    pub macro_name: Option<String>,
    pub capability_binding: Option<String>,
    pub budget: NodeExecutionBudget,
    pub interface: NodePinInterface,
    pub position: CanvasCoordinate,
    pub governance_tags: BTreeSet<String>,
}

/// Typed `(node, pin)` endpoint reference for directed topology wires.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinEndpoint {
    pub node: String,
    pub pin: String,
    pub is_input: bool,
}

/// Capability, lease and taint policy annotations carried by one wire.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeCapabilityMeta {
    pub linear_capability: bool,
    pub raw_http: bool,
    pub requires_declassification: bool,
    pub capability_lease_id: Option<String>,
    pub policy_label: Option<String>,
    pub weight_priority: u16,
}

/// Directed typed pin-to-pin wire inside a visual capability topology.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VGraphEdge {
    pub id: String,
    pub source: PinEndpoint,
    pub target: PinEndpoint,
    pub meta: EdgeCapabilityMeta,
}

/// Explicit boundary capability granted from the enclosing sandbox or host runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundaryCapability {
    pub source_node: String,
    pub authority: AuthorityKind,
    pub scope: String,
    pub allowed_scopes: Vec<String>,
    pub allowed_consumers: BTreeSet<String>,
    pub max_spend_micro_usd: Option<u64>,
    pub lease_window_bounds: Option<(u64, u64)>,
}

/// Reusable composite macro-node definition flattened prior to static verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MacroDefinition {
    pub name: String,
    pub exposed_inputs: Vec<PinSpec>,
    pub exposed_outputs: Vec<PinSpec>,
    pub nodes: Vec<VGraphNode>,
    pub edges: Vec<VGraphEdge>,
    pub max_expansion_depth: u8,
}

/// Sealed Visual GAP header envelope of a visual capability topology.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TopologyHeader {
    pub schema_id: String,
    pub kind: String,
    pub format: String,
    pub topology_id: String,
    pub version: String,
    pub schema_semver: [u16; 3],
    pub spec_anchor_prefix: [u8; 8],
    pub json_prohibited: bool,
    pub cleanroom_firewall_active: bool,
    pub header_annotations: BTreeMap<String, String>,
}

/// Complete declarative Visual GAP capability topology (`gap.aep.vgraph.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VisualTopology {
    pub header: TopologyHeader,
    pub boundaries: Vec<BoundaryCapability>,
    pub macros: BTreeMap<String, MacroDefinition>,
    pub nodes: Vec<VGraphNode>,
    pub edges: Vec<VGraphEdge>,
}
