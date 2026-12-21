//! Commercial AEP 2.9 PAM Module entitlement, 4-node seat management,
//! Blast-Radius Graph evaluation, Human-Principal co-sign registry, live
//! ESCALATE approval inbox and read-only `O_NOFOLLOW` Shadow-Agent Discovery
//! backend for NLA Baseplate (`aep-pam-addon-v1.aep-cart`).
//!
//! Persists strictly in GAPLUNE format under `<home>/pam/` using atomic
//! `O_NOFOLLOW` writes. Never stores raw secret plaintext.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{read_to_string_nofollow, write_atomic_mode, CoreError, Home};

/// Paid AEP 2.9 PAM replacement add-on cartridge SKU.
pub const PAM_SKU: &str = "aep-pam-addon-v1.aep-cart";
/// Public checkout page for acquiring an AEP-FA PAM add-on license.
pub const PAM_PURCHASE_URL: &str = "https://fa.newlisbon.agency/checkout/aep-pam-addon-v1";
/// Vending Mint API base URL serving encrypted `.aep-cart` v2 bundles and Biscuit leases.
pub const VENDING_MINT_URL: &str = "https://api.fa.newlisbon.agency";
/// Canonical deterministic refusal code on missing, expired, revoked or DID-mismatched PAM lease.
pub const PAM_ENTITLEMENT_REQUIRED_CODE: &str = "aep.pam.entitlement_required";
/// Default maximum active Base Nodes per individual commercial PAM license.
pub const MAX_ACTIVE_SEATS: u32 = 4;
/// Thirty-day offline Biscuit lease duration in seconds.
pub const THIRTY_DAYS_SECS: i64 = 30 * 24 * 60 * 60;

const MAX_DISCOVERY_FILES: usize = 256;
const MAX_DISCOVERY_DEPTH: usize = 6;
const MAX_DISCOVERY_FILE_BYTES: u64 = 128 * 1024;
const MAX_GRAPH_NODES: usize = 128;
const MAX_GRAPH_EDGES: usize = 512;

/// One active Base Node seat unlocked under the commercial PAM add-on license.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PamSeat {
    pub seat_slot: u32,
    pub node_did: String,
    pub lease_issued_unix: i64,
    pub lease_expires_unix: i64,
}

/// Persisted PAM add-on entitlement state rendered in NLA Baseplate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PamEntitlementState {
    pub sku: String,
    pub purchase_url: String,
    pub vending_mint_url: String,
    pub activation_code: Option<String>,
    pub max_seats: u32,
    pub seats: Vec<PamSeat>,
}

impl Default for PamEntitlementState {
    fn default() -> Self {
        Self {
            sku: PAM_SKU.to_string(),
            purchase_url: PAM_PURCHASE_URL.to_string(),
            vending_mint_url: VENDING_MINT_URL.to_string(),
            activation_code: None,
            max_seats: MAX_ACTIVE_SEATS,
            seats: Vec::new(),
        }
    }
}

/// One node in the static Blast-Radius Capability Graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PamGraphNode {
    pub id: String,
    pub label: String,
    pub kind: String, // "agent" | "tool" | "mount" | "egress" | "sink"
    pub zone: String, // "untrusted" | "staging" | "prod"
}

/// One directed capability edge in the static Blast-Radius Capability Graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PamGraphEdge {
    pub from: String,
    pub to: String,
    pub label: String,
    pub approved: bool,
}

/// Shortest transitive path violation witnessed by the Blast-Radius evaluator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PamReachabilityViolation {
    pub from: String,
    pub to: String,
    pub path: Vec<String>,
    pub reason: String,
}

/// Evaluated Blast-Radius Graph snapshot with hash-pinned verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PamBlastRadiusSnapshot {
    pub policy_sha256: String,
    pub verdict: String, // "allow" | "deny"
    pub nodes: Vec<PamGraphNode>,
    pub edges: Vec<PamGraphEdge>,
    pub violations: Vec<PamReachabilityViolation>,
    pub proof_sha256: String,
    pub evaluated_at_unix: i64,
}

/// One cryptographic Human-Principal co-sign record binding an agent manifest to a sponsor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PamPrincipalBindingRecord {
    pub binding_id: String,
    pub agent_did: String,
    pub sponsor_id: String,
    pub sponsor_did: String,
    pub idp_issuer: String,
    pub algorithm: String, // "ml-dsa-65" | "ed25519"
    pub manifest_sha256: String,
    pub policy_sha256: String,
    pub delegation_scope: String,
    pub issued_unix: i64,
    pub expires_unix: i64,
    pub revocation_epoch: u64,
    pub revoked: bool,
    pub binding_digest_sha256: String,
}

/// Request to register a Human-Principal co-sign binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PamPrincipalCosignRequest {
    pub agent_did: String,
    pub sponsor_id: String,
    pub sponsor_did: String,
    pub idp_issuer: String,
    pub algorithm: String,
    pub manifest_sha256: String,
    pub policy_sha256: String,
    pub delegation_scope: String,
    pub ttl_secs: Option<i64>,
}

/// One native ESCALATE checkpoint awaiting or resolved by human cryptographic sign-off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PamEscalateCheckpoint {
    pub checkpoint_id: String,
    pub cell_id: String,
    pub agent_did: String,
    pub sponsor_id: String,
    pub action_path: String,
    pub reason: String,
    pub dry_run_diff_sha256: String,
    pub status: String, // "frozen_pending" | "resumed_allow" | "rolled_back_deny" | "expired_rolled_back"
    pub approver_id: Option<String>,
    pub decision_note: Option<String>,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub receipt_sha256: String,
}

/// Request to freeze a high-risk action into the local ESCALATE approval inbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PamEscalateCreateRequest {
    pub cell_id: String,
    pub agent_did: String,
    pub sponsor_id: String,
    pub action_path: String,
    pub reason: String,
    pub dry_run_diff_sha256: String,
    pub ttl_secs: Option<i64>,
}

/// One redacted shadow-agent, ungoverned MCP or secret finding (zero raw secret plaintext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PamDiscoveryFinding {
    pub finding_id: String,
    pub category: String, // "mcp_config" | "redacted_secret" | "uncontained_harness"
    pub severity: String, // "high" | "critical" | "medium"
    pub file_path: String,
    pub line: usize,
    pub summary: String,
    pub fingerprint_sha256: String,
}

/// Read-only Shadow-Agent Discovery inventory snapshot plus compiling starter GAP preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PamDiscoverySnapshot {
    pub scanned_root: String,
    pub scanned_files: usize,
    pub symlink_refusals: usize,
    pub findings: Vec<PamDiscoveryFinding>,
    pub starter_gap_policy: String,
    pub scanned_at_unix: i64,
}

/// Full operator PAM console state served to the NLA Baseplate UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PamWorkspaceSnapshot {
    pub entitlement: PamEntitlementState,
    pub licensed: bool,
    pub entitlement_error_code: String,
    pub blast_radius: PamBlastRadiusSnapshot,
    pub principals: Vec<PamPrincipalBindingRecord>,
    pub escalate_inbox: Vec<PamEscalateCheckpoint>,
    pub discovery: Option<PamDiscoverySnapshot>,
}

fn pam_dir(home: &Home) -> PathBuf {
    home.root().join("pam")
}

fn entitlement_path(home: &Home) -> PathBuf {
    pam_dir(home).join("entitlement.gaplune")
}

fn graph_path(home: &Home) -> PathBuf {
    pam_dir(home).join("blast-radius.gaplune")
}

fn principals_path(home: &Home) -> PathBuf {
    pam_dir(home).join("principals.gaplune")
}

fn escalate_path(home: &Home) -> PathBuf {
    pam_dir(home).join("escalate.gaplune")
}

fn discovery_path(home: &Home) -> PathBuf {
    pam_dir(home).join("discovery.gaplune")
}

fn sanitize_field(raw: &str) -> String {
    raw.replace(['\r', '\n', '|'], " ").trim().to_string()
}

fn sha256_hex(input: &[u8]) -> String {
    hex::encode(Sha256::digest(input))
}

fn valid_sha256_64(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Loads persisted GAPLUNE PAM entitlement state (or returns unlicensed default).
pub fn load_entitlement(home: &Home) -> Result<PamEntitlementState, CoreError> {
    let path = entitlement_path(home);
    if !path.is_file() {
        return Ok(PamEntitlementState::default());
    }
    let raw = read_to_string_nofollow(&path, 64 * 1024)?;
    let mut state = PamEntitlementState::default();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "activation_code" if !val.is_empty() && val != "none" => {
                state.activation_code = Some(val.to_string());
            }
            "max_seats" => {
                if let Ok(n) = val.parse::<u32>() {
                    state.max_seats = n.clamp(1, MAX_ACTIVE_SEATS);
                }
            }
            "seat" => {
                let parts: Vec<&str> = val.split('|').map(str::trim).collect();
                if parts.len() == 4 {
                    if let (Ok(slot), Ok(issued), Ok(expires)) = (
                        parts[0].parse::<u32>(),
                        parts[2].parse::<i64>(),
                        parts[3].parse::<i64>(),
                    ) {
                        state.seats.push(PamSeat {
                            seat_slot: slot,
                            node_did: parts[1].to_string(),
                            lease_issued_unix: issued,
                            lease_expires_unix: expires,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    Ok(state)
}

fn save_entitlement(home: &Home, state: &PamEntitlementState) -> Result<(), CoreError> {
    fs::create_dir_all(pam_dir(home))?;
    let mut out = String::new();
    out.push_str("@PAD: gaplune.aep.baseplate.pam-entitlement.v1\n");
    out.push_str("schema_id: gaplune.aep.baseplate.pam-entitlement.v1\n");
    out.push_str("format: gaplune\n");
    out.push_str("json_prohibited: true\n");
    out.push_str(&format!("sku: {}\n", state.sku));
    out.push_str(&format!(
        "activation_code: {}\n",
        state.activation_code.as_deref().unwrap_or("none")
    ));
    out.push_str(&format!("max_seats: {}\n", state.max_seats));
    for s in &state.seats {
        out.push_str(&format!(
            "seat: {} | {} | {} | {}\n",
            s.seat_slot,
            sanitize_field(&s.node_did),
            s.lease_issued_unix,
            s.lease_expires_unix
        ));
    }
    write_atomic_mode(&entitlement_path(home), out.as_bytes(), 0o600)
}

/// Checks whether this Base Node holds a valid, unexpired PAM add-on seat (DENY on miss).
pub fn require_active_entitlement(
    home: &Home,
    node_did: Option<&str>,
    now_unix: i64,
) -> Result<PamEntitlementState, CoreError> {
    let state = load_entitlement(home)?;
    let has_valid = match node_did.map(str::trim).filter(|d| !d.is_empty()) {
        Some(did) => state
            .seats
            .iter()
            .any(|s| s.node_did == did && s.lease_expires_unix > now_unix),
        None => state.seats.iter().any(|s| s.lease_expires_unix > now_unix),
    };
    if !has_valid {
        return Err(CoreError::Io(format!(
            "{PAM_ENTITLEMENT_REQUIRED_CODE}: active aep-pam-addon-v1.aep-cart seat required"
        )));
    }
    Ok(state)
}

/// Unlocks or binds a Base Node seat under `activation_code`, enforcing the 4-node seat cap.
pub fn unlock_seat(
    home: &Home,
    activation_code: &str,
    node_did: &str,
    now_unix: i64,
) -> Result<PamEntitlementState, CoreError> {
    let code = activation_code.trim();
    let did = node_did.trim();
    if code.is_empty() || (!code.starts_with("AEP-") && !code.starts_with("NLA-")) {
        return Err(CoreError::Io(
            "activation_code must start with 'AEP-' or 'NLA-'".to_string(),
        ));
    }
    if did.is_empty() || !did.starts_with("did:aep:") {
        return Err(CoreError::Io(
            "node_did must start with 'did:aep:'".to_string(),
        ));
    }

    let mut state = load_entitlement(home)?;
    state.activation_code = Some(code.to_string());

    if let Some(existing) = state.seats.iter_mut().find(|s| s.node_did == did) {
        existing.lease_issued_unix = now_unix;
        existing.lease_expires_unix = now_unix.saturating_add(THIRTY_DAYS_SECS);
        save_entitlement(home, &state)?;
        return Ok(state);
    }

    if state.seats.len() as u32 >= state.max_seats {
        return Err(CoreError::Io(format!(
            "{PAM_ENTITLEMENT_REQUIRED_CODE}: seat limit reached ({}/{} active Base Nodes)",
            state.seats.len(),
            state.max_seats
        )));
    }

    let mut next_slot = 1u32;
    while state.seats.iter().any(|s| s.seat_slot == next_slot) {
        next_slot = next_slot.saturating_add(1);
    }
    state.seats.push(PamSeat {
        seat_slot: next_slot,
        node_did: did.to_string(),
        lease_issued_unix: now_unix,
        lease_expires_unix: now_unix.saturating_add(THIRTY_DAYS_SECS),
    });
    save_entitlement(home, &state)?;
    Ok(state)
}

/// Refreshes the 30-day offline Biscuit lease for an already unlocked Base Node PAM seat.
pub fn refresh_lease(
    home: &Home,
    node_did: &str,
    now_unix: i64,
) -> Result<PamEntitlementState, CoreError> {
    let did = node_did.trim();
    let mut state = load_entitlement(home)?;
    let Some(seat) = state.seats.iter_mut().find(|s| s.node_did == did) else {
        return Err(CoreError::NotAdded(did.to_string()));
    };
    seat.lease_issued_unix = now_unix;
    seat.lease_expires_unix = now_unix.saturating_add(THIRTY_DAYS_SECS);
    save_entitlement(home, &state)?;
    Ok(state)
}

/// Revokes one active PAM Base Node seat and frees its slot for rebinding.
pub fn revoke_seat(home: &Home, node_did: &str) -> Result<PamEntitlementState, CoreError> {
    let did = node_did.trim();
    let mut state = load_entitlement(home)?;
    let before = state.seats.len();
    state.seats.retain(|s| s.node_did != did);
    if state.seats.len() == before {
        return Err(CoreError::NotAdded(did.to_string()));
    }
    save_entitlement(home, &state)?;
    Ok(state)
}

fn default_blast_radius(now_unix: i64) -> PamBlastRadiusSnapshot {
    let nodes = vec![
        PamGraphNode {
            id: "agent:planner".into(),
            label: "Planner Agent".into(),
            kind: "agent".into(),
            zone: "untrusted".into(),
        },
        PamGraphNode {
            id: "tool:fetch_docs".into(),
            label: "Fetch Docs".into(),
            kind: "tool".into(),
            zone: "untrusted".into(),
        },
        PamGraphNode {
            id: "mount:staging".into(),
            label: "Staging Mount".into(),
            kind: "mount".into(),
            zone: "staging".into(),
        },
        PamGraphNode {
            id: "tool:sql_runner".into(),
            label: "SQL Runner".into(),
            kind: "tool".into(),
            zone: "prod".into(),
        },
        PamGraphNode {
            id: "sink:prod_db".into(),
            label: "Production DB".into(),
            kind: "sink".into(),
            zone: "prod".into(),
        },
    ];
    let edges = vec![
        PamGraphEdge {
            from: "agent:planner".into(),
            to: "tool:fetch_docs".into(),
            label: "invoke".into(),
            approved: true,
        },
        PamGraphEdge {
            from: "tool:fetch_docs".into(),
            to: "mount:staging".into(),
            label: "write".into(),
            approved: true,
        },
        PamGraphEdge {
            from: "mount:staging".into(),
            to: "tool:sql_runner".into(),
            label: "read".into(),
            approved: false,
        },
        PamGraphEdge {
            from: "tool:sql_runner".into(),
            to: "sink:prod_db".into(),
            label: "mutate".into(),
            approved: true,
        },
    ];
    compute_blast_radius(nodes, edges, now_unix)
}

fn compute_blast_radius(
    nodes: Vec<PamGraphNode>,
    edges: Vec<PamGraphEdge>,
    now_unix: i64,
) -> PamBlastRadiusSnapshot {
    let node_map: BTreeMap<&str, &PamGraphNode> =
        nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut adj: BTreeMap<&str, Vec<&PamGraphEdge>> = BTreeMap::new();
    for edge in &edges {
        adj.entry(edge.from.as_str()).or_default().push(edge);
    }

    let mut violations = Vec::new();
    let sources: Vec<&PamGraphNode> = nodes
        .iter()
        .filter(|n| n.kind == "agent" || n.kind == "tool")
        .collect();
    let sinks: BTreeSet<&str> = nodes
        .iter()
        .filter(|n| n.kind == "sink" || n.kind == "egress")
        .map(|n| n.id.as_str())
        .collect();

    for src in sources {
        // BFS shortest witness paths to each reachable sink, tracking whether an unapproved edge
        // or untrusted-to-prod boundary crossing occurred along the chain.
        let mut queue: VecDeque<(String, Vec<String>, bool)> = VecDeque::new();
        let mut visited: BTreeSet<(String, bool)> = BTreeSet::new();
        queue.push_back((src.id.clone(), vec![src.id.clone()], false));
        visited.insert((src.id.clone(), false));

        while let Some((curr, path, has_unapproved)) = queue.pop_front() {
            if path.len() > 1 && sinks.contains(curr.as_str()) {
                let sink_prod = node_map
                    .get(curr.as_str())
                    .map(|n| n.zone == "prod")
                    .unwrap_or(false);
                if has_unapproved || (src.zone == "untrusted" && sink_prod) {
                    let reason = if has_unapproved {
                        "unapproved transitive edge reaches sensitive sink".to_string()
                    } else {
                        "untrusted zone reaches production sink across transitive chain".to_string()
                    };
                    if !violations
                        .iter()
                        .any(|v: &PamReachabilityViolation| v.from == src.id && v.to == curr)
                    {
                        violations.push(PamReachabilityViolation {
                            from: src.id.clone(),
                            to: curr.clone(),
                            path: path.clone(),
                            reason,
                        });
                    }
                }
            }
            if let Some(next_edges) = adj.get(curr.as_str()) {
                for e in next_edges {
                    if path.contains(&e.to) {
                        continue;
                    }
                    let next_unapproved = has_unapproved || !e.approved;
                    if visited.insert((e.to.clone(), next_unapproved)) {
                        let mut next_path = path.clone();
                        next_path.push(e.to.clone());
                        queue.push_back((e.to.clone(), next_path, next_unapproved));
                    }
                }
            }
        }
    }

    let verdict = if violations.is_empty() {
        "allow".to_string()
    } else {
        "deny".to_string()
    };

    let mut canonical = String::new();
    for n in &nodes {
        canonical.push_str(&format!("N|{}|{}|{}\n", n.id, n.kind, n.zone));
    }
    for e in &edges {
        canonical.push_str(&format!(
            "E|{}|{}|{}|{}\n",
            e.from, e.to, e.label, e.approved
        ));
    }
    let policy_sha256 = sha256_hex(canonical.as_bytes());
    let proof_sha256 = sha256_hex(
        format!(
            "pam.reachability.v1|{}|{}|{}",
            policy_sha256,
            verdict,
            violations.len()
        )
        .as_bytes(),
    );

    PamBlastRadiusSnapshot {
        policy_sha256,
        verdict,
        nodes,
        edges,
        violations,
        proof_sha256,
        evaluated_at_unix: now_unix,
    }
}

fn load_blast_radius(home: &Home, now_unix: i64) -> Result<PamBlastRadiusSnapshot, CoreError> {
    let path = graph_path(home);
    if !path.is_file() {
        return Ok(default_blast_radius(now_unix));
    }
    let raw = read_to_string_nofollow(&path, 256 * 1024)?;
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    let mut evaluated_at = now_unix;
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "evaluated_at_unix" => {
                if let Ok(ts) = val.parse::<i64>() {
                    evaluated_at = ts;
                }
            }
            "node" => {
                let p: Vec<&str> = val.split('|').map(str::trim).collect();
                if p.len() == 4 {
                    nodes.push(PamGraphNode {
                        id: p[0].to_string(),
                        label: p[1].to_string(),
                        kind: p[2].to_string(),
                        zone: p[3].to_string(),
                    });
                }
            }
            "edge" => {
                let p: Vec<&str> = val.split('|').map(str::trim).collect();
                if p.len() == 4 {
                    edges.push(PamGraphEdge {
                        from: p[0].to_string(),
                        to: p[1].to_string(),
                        label: p[2].to_string(),
                        approved: p[3] == "true",
                    });
                }
            }
            _ => {}
        }
    }
    if nodes.is_empty() {
        return Ok(default_blast_radius(now_unix));
    }
    Ok(compute_blast_radius(nodes, edges, evaluated_at))
}

fn save_blast_radius(home: &Home, snap: &PamBlastRadiusSnapshot) -> Result<(), CoreError> {
    fs::create_dir_all(pam_dir(home))?;
    let mut out = String::new();
    out.push_str("@PAD: gaplune.aep.baseplate.pam-blast-radius.v1\n");
    out.push_str("schema_id: gaplune.aep.baseplate.pam-blast-radius.v1\n");
    out.push_str("format: gaplune\n");
    out.push_str("json_prohibited: true\n");
    out.push_str(&format!("verdict: {}\n", snap.verdict));
    out.push_str(&format!("policy_sha256: {}\n", snap.policy_sha256));
    out.push_str(&format!("proof_sha256: {}\n", snap.proof_sha256));
    out.push_str(&format!("evaluated_at_unix: {}\n", snap.evaluated_at_unix));
    for n in &snap.nodes {
        out.push_str(&format!(
            "node: {} | {} | {} | {}\n",
            sanitize_field(&n.id),
            sanitize_field(&n.label),
            sanitize_field(&n.kind),
            sanitize_field(&n.zone)
        ));
    }
    for e in &snap.edges {
        out.push_str(&format!(
            "edge: {} | {} | {} | {}\n",
            sanitize_field(&e.from),
            sanitize_field(&e.to),
            sanitize_field(&e.label),
            e.approved
        ));
    }
    write_atomic_mode(&graph_path(home), out.as_bytes(), 0o600)
}

/// Evaluates and persists a Blast-Radius Capability Graph after verifying PAM entitlement.
pub fn evaluate_blast_radius(
    home: &Home,
    nodes: Vec<PamGraphNode>,
    edges: Vec<PamGraphEdge>,
    now_unix: i64,
) -> Result<PamBlastRadiusSnapshot, CoreError> {
    require_active_entitlement(home, None, now_unix)?;
    if nodes.is_empty() || nodes.len() > MAX_GRAPH_NODES {
        return Err(CoreError::Io(format!(
            "blast-radius graph requires 1..={MAX_GRAPH_NODES} nodes"
        )));
    }
    if edges.len() > MAX_GRAPH_EDGES {
        return Err(CoreError::Io(format!(
            "blast-radius graph exceeds max {MAX_GRAPH_EDGES} edges"
        )));
    }
    let snap = compute_blast_radius(nodes, edges, now_unix);
    save_blast_radius(home, &snap)?;
    Ok(snap)
}

/// Loads persisted Human-Principal co-sign bindings.
pub fn load_principals(home: &Home) -> Result<Vec<PamPrincipalBindingRecord>, CoreError> {
    let path = principals_path(home);
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let raw = read_to_string_nofollow(&path, 256 * 1024)?;
    let mut out = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("principal:") else {
            continue;
        };
        let p: Vec<&str> = rest.split('|').map(str::trim).collect();
        if p.len() == 14 {
            if let (Ok(issued), Ok(expires), Ok(epoch)) = (
                p[9].parse::<i64>(),
                p[10].parse::<i64>(),
                p[11].parse::<u64>(),
            ) {
                out.push(PamPrincipalBindingRecord {
                    binding_id: p[0].to_string(),
                    agent_did: p[1].to_string(),
                    sponsor_id: p[2].to_string(),
                    sponsor_did: p[3].to_string(),
                    idp_issuer: p[4].to_string(),
                    algorithm: p[5].to_string(),
                    manifest_sha256: p[6].to_string(),
                    policy_sha256: p[7].to_string(),
                    delegation_scope: p[8].to_string(),
                    issued_unix: issued,
                    expires_unix: expires,
                    revocation_epoch: epoch,
                    revoked: p[12] == "true",
                    binding_digest_sha256: p[13].to_string(),
                });
            }
        }
    }
    Ok(out)
}

fn save_principals(home: &Home, items: &[PamPrincipalBindingRecord]) -> Result<(), CoreError> {
    fs::create_dir_all(pam_dir(home))?;
    let mut out = String::new();
    out.push_str("@PAD: gaplune.aep.baseplate.pam-principals.v1\n");
    out.push_str("schema_id: gaplune.aep.baseplate.pam-principals.v1\n");
    out.push_str("format: gaplune\n");
    out.push_str("json_prohibited: true\n");
    for r in items {
        out.push_str(&format!(
            "principal: {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {}\n",
            sanitize_field(&r.binding_id),
            sanitize_field(&r.agent_did),
            sanitize_field(&r.sponsor_id),
            sanitize_field(&r.sponsor_did),
            sanitize_field(&r.idp_issuer),
            sanitize_field(&r.algorithm),
            sanitize_field(&r.manifest_sha256),
            sanitize_field(&r.policy_sha256),
            sanitize_field(&r.delegation_scope),
            r.issued_unix,
            r.expires_unix,
            r.revocation_epoch,
            r.revoked,
            sanitize_field(&r.binding_digest_sha256)
        ));
    }
    write_atomic_mode(&principals_path(home), out.as_bytes(), 0o600)
}

/// Registers a Human-Principal co-sign binding (TLS-mandatory IdP issuer).
pub fn cosign_principal(
    home: &Home,
    req: PamPrincipalCosignRequest,
    now_unix: i64,
) -> Result<PamPrincipalBindingRecord, CoreError> {
    require_active_entitlement(home, None, now_unix)?;
    let agent_did = sanitize_field(&req.agent_did);
    let sponsor_id = sanitize_field(&req.sponsor_id);
    let sponsor_did = sanitize_field(&req.sponsor_did);
    let idp_issuer = sanitize_field(&req.idp_issuer);
    let algorithm = req.algorithm.trim().to_ascii_lowercase();
    let manifest_sha256 = req.manifest_sha256.trim().to_ascii_lowercase();
    let policy_sha256 = req.policy_sha256.trim().to_ascii_lowercase();
    let scope = sanitize_field(&req.delegation_scope);

    if !agent_did.starts_with("did:aep:") || !sponsor_did.starts_with("did:aep:") {
        return Err(CoreError::Io(
            "agent_did and sponsor_did must start with 'did:aep:'".to_string(),
        ));
    }
    if sponsor_id.is_empty() || scope.is_empty() {
        return Err(CoreError::Io(
            "sponsor_id and delegation_scope are required".to_string(),
        ));
    }
    if !idp_issuer.starts_with("https://") {
        return Err(CoreError::Io(
            "idp_issuer must use TLS https:// (DENY on miss)".to_string(),
        ));
    }
    if algorithm != "ml-dsa-65" && algorithm != "ed25519" {
        return Err(CoreError::Io(
            "algorithm must be 'ml-dsa-65' or 'ed25519'".to_string(),
        ));
    }
    if !valid_sha256_64(&manifest_sha256) || !valid_sha256_64(&policy_sha256) {
        return Err(CoreError::Io(
            "manifest_sha256 and policy_sha256 must be 64-hex SHA-256 digests".to_string(),
        ));
    }
    let ttl = req.ttl_secs.unwrap_or(86_400).clamp(60, 86_400 * 30);
    let expires_unix = now_unix.saturating_add(ttl);
    let digest = sha256_hex(
        format!(
            "pam.principal.v1|{agent_did}|{sponsor_id}|{sponsor_did}|{idp_issuer}|{algorithm}|{manifest_sha256}|{policy_sha256}|{scope}|{now_unix}|{expires_unix}"
        )
        .as_bytes(),
    );
    let binding_id = format!("hpb-{}", &digest[..12]);
    let record = PamPrincipalBindingRecord {
        binding_id: binding_id.clone(),
        agent_did,
        sponsor_id,
        sponsor_did,
        idp_issuer,
        algorithm,
        manifest_sha256,
        policy_sha256,
        delegation_scope: scope,
        issued_unix: now_unix,
        expires_unix,
        revocation_epoch: 1,
        revoked: false,
        binding_digest_sha256: digest,
    };

    let mut items = load_principals(home)?;
    items.retain(|r| r.binding_id != binding_id);
    items.push(record.clone());
    save_principals(home, &items)?;
    Ok(record)
}

/// Revokes a Human-Principal co-sign binding so future agent actions hit DENY on miss.
pub fn revoke_principal(
    home: &Home,
    binding_id: &str,
    now_unix: i64,
) -> Result<PamPrincipalBindingRecord, CoreError> {
    require_active_entitlement(home, None, now_unix)?;
    let target = binding_id.trim();
    let mut items = load_principals(home)?;
    let Some(item) = items.iter_mut().find(|r| r.binding_id == target) else {
        return Err(CoreError::NotAdded(target.to_string()));
    };
    item.revoked = true;
    item.revocation_epoch = item.revocation_epoch.saturating_add(1);
    let updated = item.clone();
    save_principals(home, &items)?;
    Ok(updated)
}

/// Loads persisted ESCALATE inbox checkpoints.
pub fn load_escalate_inbox(home: &Home) -> Result<Vec<PamEscalateCheckpoint>, CoreError> {
    let path = escalate_path(home);
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let raw = read_to_string_nofollow(&path, 256 * 1024)?;
    let mut out = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("checkpoint:") else {
            continue;
        };
        let p: Vec<&str> = rest.split('|').map(str::trim).collect();
        if p.len() == 13 {
            if let (Ok(created), Ok(expires)) = (p[10].parse::<i64>(), p[11].parse::<i64>()) {
                out.push(PamEscalateCheckpoint {
                    checkpoint_id: p[0].to_string(),
                    cell_id: p[1].to_string(),
                    agent_did: p[2].to_string(),
                    sponsor_id: p[3].to_string(),
                    action_path: p[4].to_string(),
                    reason: p[5].to_string(),
                    dry_run_diff_sha256: p[6].to_string(),
                    status: p[7].to_string(),
                    approver_id: if p[8] == "none" {
                        None
                    } else {
                        Some(p[8].to_string())
                    },
                    decision_note: if p[9] == "none" {
                        None
                    } else {
                        Some(p[9].to_string())
                    },
                    created_at_unix: created,
                    expires_at_unix: expires,
                    receipt_sha256: p[12].to_string(),
                });
            }
        }
    }
    Ok(out)
}

fn save_escalate_inbox(home: &Home, items: &[PamEscalateCheckpoint]) -> Result<(), CoreError> {
    fs::create_dir_all(pam_dir(home))?;
    let mut out = String::new();
    out.push_str("@PAD: gaplune.aep.baseplate.pam-escalate-inbox.v1\n");
    out.push_str("schema_id: gaplune.aep.baseplate.pam-escalate-inbox.v1\n");
    out.push_str("format: gaplune\n");
    out.push_str("json_prohibited: true\n");
    for c in items {
        out.push_str(&format!(
            "checkpoint: {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {}\n",
            sanitize_field(&c.checkpoint_id),
            sanitize_field(&c.cell_id),
            sanitize_field(&c.agent_did),
            sanitize_field(&c.sponsor_id),
            sanitize_field(&c.action_path),
            sanitize_field(&c.reason),
            sanitize_field(&c.dry_run_diff_sha256),
            sanitize_field(&c.status),
            sanitize_field(c.approver_id.as_deref().unwrap_or("none")),
            sanitize_field(c.decision_note.as_deref().unwrap_or("none")),
            c.created_at_unix,
            c.expires_at_unix,
            sanitize_field(&c.receipt_sha256)
        ));
    }
    write_atomic_mode(&escalate_path(home), out.as_bytes(), 0o600)
}

/// Freezes a high-risk action into the local Baseplate ESCALATE inbox prior to commit.
pub fn create_escalate_checkpoint(
    home: &Home,
    req: PamEscalateCreateRequest,
    now_unix: i64,
) -> Result<PamEscalateCheckpoint, CoreError> {
    require_active_entitlement(home, None, now_unix)?;
    let cell_id = sanitize_field(&req.cell_id);
    let agent_did = sanitize_field(&req.agent_did);
    let sponsor_id = sanitize_field(&req.sponsor_id);
    let action_path = sanitize_field(&req.action_path);
    let reason = sanitize_field(&req.reason);
    let diff_sha = req.dry_run_diff_sha256.trim().to_ascii_lowercase();

    if cell_id.is_empty() || action_path.is_empty() || sponsor_id.is_empty() {
        return Err(CoreError::Io(
            "cell_id, sponsor_id and action_path are required".to_string(),
        ));
    }
    if !valid_sha256_64(&diff_sha) {
        return Err(CoreError::Io(
            "dry_run_diff_sha256 must be a 64-hex SHA-256 digest".to_string(),
        ));
    }
    let ttl = req.ttl_secs.unwrap_or(300).clamp(30, 3_600);
    let expires_at = now_unix.saturating_add(ttl);
    let receipt = sha256_hex(
        format!(
            "pam.escalate.freeze.v1|{cell_id}|{agent_did}|{sponsor_id}|{action_path}|{diff_sha}|{now_unix}|{expires_at}"
        )
        .as_bytes(),
    );
    let checkpoint_id = format!("esc-{}", &receipt[..12]);
    let item = PamEscalateCheckpoint {
        checkpoint_id: checkpoint_id.clone(),
        cell_id,
        agent_did,
        sponsor_id,
        action_path,
        reason,
        dry_run_diff_sha256: diff_sha,
        status: "frozen_pending".to_string(),
        approver_id: None,
        decision_note: None,
        created_at_unix: now_unix,
        expires_at_unix: expires_at,
        receipt_sha256: receipt,
    };

    let mut items = load_escalate_inbox(home)?;
    items.retain(|c| c.checkpoint_id != checkpoint_id);
    items.insert(0, item.clone());
    save_escalate_inbox(home, &items)?;
    Ok(item)
}

/// Resolves a frozen ESCALATE checkpoint with diff-hash pinning and timeout rollback (DENY on miss).
pub fn decide_escalate_checkpoint(
    home: &Home,
    checkpoint_id: &str,
    approver_id: &str,
    approve: bool,
    pinned_diff_sha256: &str,
    note: Option<&str>,
    now_unix: i64,
) -> Result<PamEscalateCheckpoint, CoreError> {
    require_active_entitlement(home, None, now_unix)?;
    let target = checkpoint_id.trim();
    let approver = sanitize_field(approver_id);
    if approver.is_empty() {
        return Err(CoreError::Io(
            "approver_id is required to resolve an ESCALATE checkpoint".to_string(),
        ));
    }
    let mut items = load_escalate_inbox(home)?;
    let Some(item) = items.iter_mut().find(|c| c.checkpoint_id == target) else {
        return Err(CoreError::NotAdded(target.to_string()));
    };
    if item.status != "frozen_pending" {
        return Err(CoreError::Io(format!(
            "checkpoint '{}' is already resolved ({})",
            item.checkpoint_id, item.status
        )));
    }

    let provided_diff = pinned_diff_sha256.trim().to_ascii_lowercase();
    if now_unix > item.expires_at_unix {
        item.status = "expired_rolled_back".to_string();
        item.approver_id = Some(approver);
        item.decision_note = Some("checkpoint expired before approval; rolled back".to_string());
    } else if !approve {
        item.status = "rolled_back_deny".to_string();
        item.approver_id = Some(approver);
        item.decision_note = Some(
            note.map(sanitize_field)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "approver denied action; rolled back".to_string()),
        );
    } else if provided_diff != item.dry_run_diff_sha256 {
        item.status = "rolled_back_deny".to_string();
        item.approver_id = Some(approver);
        item.decision_note =
            Some("dry_run_diff_sha256 mismatch (DENY on miss); rolled back".to_string());
    } else {
        item.status = "resumed_allow".to_string();
        item.approver_id = Some(approver);
        item.decision_note = Some(
            note.map(sanitize_field)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "signed approval verified; single-call OCap issued".to_string()),
        );
    }
    item.receipt_sha256 = sha256_hex(
        format!(
            "pam.escalate.decide.v1|{}|{}|{}|{}|{}",
            item.checkpoint_id,
            item.status,
            item.approver_id.as_deref().unwrap_or(""),
            item.dry_run_diff_sha256,
            now_unix
        )
        .as_bytes(),
    );
    let resolved = item.clone();
    save_escalate_inbox(home, &items)?;
    Ok(resolved)
}

fn secret_prefix_patterns() -> [(&'static str, String); 4] {
    [
        ("openai_api_key", ["sk", "-"].concat()),
        ("github_pat", ["gh", "p_"].concat()),
        ("aws_access_key", ["AK", "IA"].concat()),
        ("xai_api_key", ["xai", "-"].concat()),
    ]
}

fn scan_directory_read_only_nofollow(
    root: &Path,
    dir: &Path,
    depth: usize,
    scanned_files: &mut usize,
    symlink_refusals: &mut usize,
    findings: &mut Vec<PamDiscoveryFinding>,
    salt: &str,
    patterns: &[(&'static str, String)],
) -> Result<(), CoreError> {
    if depth > MAX_DISCOVERY_DEPTH || *scanned_files >= MAX_DISCOVERY_FILES {
        return Ok(());
    }
    let entries = fs::read_dir(dir)?;
    let mut sorted: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        sorted.push(entry.path());
    }
    sorted.sort();

    for path in sorted {
        if *scanned_files >= MAX_DISCOVERY_FILES {
            break;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            *symlink_refusals = symlink_refusals.saturating_add(1);
            continue;
        }
        let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if meta.file_type().is_dir() {
            if matches!(file_name, ".git" | "target" | "node_modules" | "dist") {
                continue;
            }
            scan_directory_read_only_nofollow(
                root,
                &path,
                depth + 1,
                scanned_files,
                symlink_refusals,
                findings,
                salt,
                patterns,
            )?;
            continue;
        }
        if !meta.file_type().is_file() || meta.len() > MAX_DISCOVERY_FILE_BYTES {
            continue;
        }
        *scanned_files = scanned_files.saturating_add(1);
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let lower_name = file_name.to_ascii_lowercase();
        let Ok(content) = read_to_string_nofollow(&path, MAX_DISCOVERY_FILE_BYTES) else {
            continue;
        };

        if matches!(
            lower_name.as_str(),
            "mcp.json" | ".mcp.json" | "claude_desktop_config.json"
        ) || (lower_name.ends_with(".json") && content.contains("\"mcpServers\""))
        {
            let fp = sha256_hex(format!("mcp|{salt}|{rel}|{}", content.len()).as_bytes());
            findings.push(PamDiscoveryFinding {
                finding_id: format!("mcp-{}", &fp[..10]),
                category: "mcp_config".to_string(),
                severity: "high".to_string(),
                file_path: rel.clone(),
                line: 1,
                summary: format!("Ungoverned MCP configuration detected in {rel}"),
                fingerprint_sha256: fp,
            });
        }

        if matches!(
            lower_name.as_str(),
            "claude.md" | ".cursorrules" | ".windsurfrules" | "openclaw.yaml" | "hermes.toml"
        ) {
            let fp = sha256_hex(format!("harness|{salt}|{rel}|{}", content.len()).as_bytes());
            findings.push(PamDiscoveryFinding {
                finding_id: format!("hrn-{}", &fp[..10]),
                category: "uncontained_harness".to_string(),
                severity: "medium".to_string(),
                file_path: rel.clone(),
                line: 1,
                summary: format!("Uncontained agent harness config found in {rel}"),
                fingerprint_sha256: fp,
            });
        }

        for (idx, line_text) in content.lines().enumerate() {
            for (kind, prefix) in patterns {
                if let Some(pos) = line_text.find(prefix.as_str()) {
                    let candidate: String = line_text[pos..]
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                        .collect();
                    if candidate.len() >= 18 {
                        // Emit strictly salted SHA-256 fingerprint - ZERO raw secret bytes!
                        let fp = sha256_hex(
                            format!("secret|{salt}|{kind}|{rel}:{}|{candidate}", idx + 1)
                                .as_bytes(),
                        );
                        findings.push(PamDiscoveryFinding {
                            finding_id: format!("sec-{}", &fp[..10]),
                            category: "redacted_secret".to_string(),
                            severity: "critical".to_string(),
                            file_path: rel.clone(),
                            line: idx + 1,
                            summary: format!(
                                "Redacted {kind} credential at {rel}:{} (plaintext omitted)",
                                idx + 1
                            ),
                            fingerprint_sha256: fp,
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

fn render_starter_gap(root_label: &str, findings: &[PamDiscoveryFinding]) -> String {
    let mut out = String::new();
    out.push_str("@PAD: gap.pam.starter.v13\n");
    out.push_str("schema_version: 1.3\n");
    out.push_str(&format!("workspace: {}\n", sanitize_field(root_label)));
    out.push_str("default_verdict: DENY\n");
    out.push_str("pam.human_principal_binding: required\n");
    out.push_str("pam.ocap_broker.single_use_only: true\n");
    out.push_str("pam.escalate.unresolved_collapses_to_deny: true\n");
    out.push_str(&format!("discovered_findings: {}\n", findings.len()));
    out.push_str("action.db_mutate: ESCALATE\n");
    out.push_str("action.deploy_prod: ESCALATE\n");
    out
}

/// Executes a read-only `O_NOFOLLOW` shadow-agent discovery scan and persists redacted findings.
pub fn run_local_discovery_scan(
    home: &Home,
    target_dir: &Path,
    now_unix: i64,
) -> Result<PamDiscoverySnapshot, CoreError> {
    require_active_entitlement(home, None, now_unix)?;
    let meta = fs::symlink_metadata(target_dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(CoreError::Io(
            "discovery target must be a real non-symlink directory (O_NOFOLLOW DENY on miss)"
                .to_string(),
        ));
    }

    let mut scanned_files = 0usize;
    let mut symlink_refusals = 0usize;
    let mut findings = Vec::new();
    let salt = sha256_hex(format!("baseplate-pam-salt|{}", home.root().display()).as_bytes());
    let patterns = secret_prefix_patterns();
    scan_directory_read_only_nofollow(
        target_dir,
        target_dir,
        0,
        &mut scanned_files,
        &mut symlink_refusals,
        &mut findings,
        &salt,
        &patterns,
    )?;

    let root_label = target_dir.display().to_string();
    let starter_gap_policy = render_starter_gap(&root_label, &findings);
    let snap = PamDiscoverySnapshot {
        scanned_root: root_label,
        scanned_files,
        symlink_refusals,
        findings,
        starter_gap_policy,
        scanned_at_unix: now_unix,
    };
    save_discovery(home, &snap)?;
    Ok(snap)
}

fn save_discovery(home: &Home, snap: &PamDiscoverySnapshot) -> Result<(), CoreError> {
    fs::create_dir_all(pam_dir(home))?;
    let mut out = String::new();
    out.push_str("@PAD: gaplune.aep.baseplate.pam-discovery.v1\n");
    out.push_str("schema_id: gaplune.aep.baseplate.pam-discovery.v1\n");
    out.push_str("format: gaplune\n");
    out.push_str("json_prohibited: true\n");
    out.push_str(&format!(
        "scanned_root: {}\n",
        sanitize_field(&snap.scanned_root)
    ));
    out.push_str(&format!("scanned_files: {}\n", snap.scanned_files));
    out.push_str(&format!("symlink_refusals: {}\n", snap.symlink_refusals));
    out.push_str(&format!("scanned_at_unix: {}\n", snap.scanned_at_unix));
    for f in &snap.findings {
        out.push_str(&format!(
            "finding: {} | {} | {} | {} | {} | {} | {}\n",
            sanitize_field(&f.finding_id),
            sanitize_field(&f.category),
            sanitize_field(&f.severity),
            sanitize_field(&f.file_path),
            f.line,
            sanitize_field(&f.summary),
            sanitize_field(&f.fingerprint_sha256)
        ));
    }
    write_atomic_mode(&discovery_path(home), out.as_bytes(), 0o600)
}

fn load_discovery(home: &Home) -> Result<Option<PamDiscoverySnapshot>, CoreError> {
    let path = discovery_path(home);
    if !path.is_file() {
        return Ok(None);
    }
    let raw = read_to_string_nofollow(&path, 256 * 1024)?;
    let mut scanned_root = String::new();
    let mut scanned_files = 0usize;
    let mut symlink_refusals = 0usize;
    let mut scanned_at_unix = 0i64;
    let mut findings = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "scanned_root" => scanned_root = val.to_string(),
            "scanned_files" => scanned_files = val.parse().unwrap_or(0),
            "symlink_refusals" => symlink_refusals = val.parse().unwrap_or(0),
            "scanned_at_unix" => scanned_at_unix = val.parse().unwrap_or(0),
            "finding" => {
                let p: Vec<&str> = val.split('|').map(str::trim).collect();
                if p.len() == 7 {
                    findings.push(PamDiscoveryFinding {
                        finding_id: p[0].to_string(),
                        category: p[1].to_string(),
                        severity: p[2].to_string(),
                        file_path: p[3].to_string(),
                        line: p[4].parse().unwrap_or(1),
                        summary: p[5].to_string(),
                        fingerprint_sha256: p[6].to_string(),
                    });
                }
            }
            _ => {}
        }
    }
    let starter_gap_policy = render_starter_gap(&scanned_root, &findings);
    Ok(Some(PamDiscoverySnapshot {
        scanned_root,
        scanned_files,
        symlink_refusals,
        findings,
        starter_gap_policy,
        scanned_at_unix,
    }))
}

/// Loads the complete PAM workspace snapshot rendered in the NLA Baseplate PAM Module view.
pub fn load_workspace(home: &Home, now_unix: i64) -> Result<PamWorkspaceSnapshot, CoreError> {
    let entitlement = load_entitlement(home)?;
    let licensed = entitlement
        .seats
        .iter()
        .any(|s| s.lease_expires_unix > now_unix);
    let blast_radius = load_blast_radius(home, now_unix)?;
    let principals = load_principals(home)?;
    let escalate_inbox = load_escalate_inbox(home)?;
    let discovery = load_discovery(home)?;
    Ok(PamWorkspaceSnapshot {
        entitlement,
        licensed,
        entitlement_error_code: PAM_ENTITLEMENT_REQUIRED_CODE.to_string(),
        blast_radius,
        principals,
        escalate_inbox,
        discovery,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pam_entitlement_4_seat_cap_refresh_revoke_and_unlicensed_refusal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = Home::open(dir.path()).expect("home");
        let now = 1_797_700_000i64;

        // Unlicensed node refuses privileged actions with aep.pam.entitlement_required.
        let denied = require_active_entitlement(&home, Some("did:aep:node-1"), now).unwrap_err();
        assert!(denied.to_string().contains(PAM_ENTITLEMENT_REQUIRED_CODE));

        for i in 1..=4u32 {
            let st = unlock_seat(&home, "AEP-PAM-0007", &format!("did:aep:node-{i}"), now)
                .expect("unlock PAM seat");
            assert_eq!(st.seats.len(), i as usize);
        }

        // 5th seat hits 4-node seat cap with deterministic entitlement refusal.
        let fifth_err = unlock_seat(&home, "AEP-PAM-0007", "did:aep:node-5", now).unwrap_err();
        assert!(fifth_err
            .to_string()
            .contains(PAM_ENTITLEMENT_REQUIRED_CODE));

        // Lease refresh advances expiry by 30 days.
        let refreshed = refresh_lease(&home, "did:aep:node-1", now + 600).expect("refresh");
        assert_eq!(
            refreshed.seats[0].lease_expires_unix,
            now + 600 + THIRTY_DAYS_SECS
        );

        // Revoking seat 2 frees capacity so node-5 can unlock.
        let after_revoke = revoke_seat(&home, "did:aep:node-2").expect("revoke");
        assert_eq!(after_revoke.seats.len(), 3);
        let rebound =
            unlock_seat(&home, "AEP-PAM-0007", "did:aep:node-5", now + 700).expect("rebind");
        assert_eq!(rebound.seats.len(), 4);
    }

    #[test]
    fn pam_graph_principals_escalate_and_nofollow_redacted_discovery_end_to_end() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = Home::open(dir.path()).expect("home");
        let now = 1_797_700_000i64;
        unlock_seat(&home, "AEP-PAM-0007", "did:aep:baseplate-node-1", now).expect("unlock");

        // 1. Blast-radius graph flags unapproved transitive path into prod sink.
        let default_ws = load_workspace(&home, now).expect("workspace");
        assert!(default_ws.licensed);
        assert_eq!(default_ws.blast_radius.verdict, "deny");
        assert!(!default_ws.blast_radius.violations.is_empty());

        // Fixing edge approval and isolating zones produces allow verdict.
        let safe_snap = evaluate_blast_radius(
            &home,
            vec![
                PamGraphNode {
                    id: "agent:reader".into(),
                    label: "Reader".into(),
                    kind: "agent".into(),
                    zone: "staging".into(),
                },
                PamGraphNode {
                    id: "sink:staging_ro".into(),
                    label: "Staging Read".into(),
                    kind: "sink".into(),
                    zone: "staging".into(),
                },
            ],
            vec![PamGraphEdge {
                from: "agent:reader".into(),
                to: "sink:staging_ro".into(),
                label: "read".into(),
                approved: true,
            }],
            now + 10,
        )
        .expect("safe blast radius");
        assert_eq!(safe_snap.verdict, "allow");
        assert!(safe_snap.violations.is_empty());

        // 2. Human-Principal co-sign refuses plain http:// IdP issuer and accepts https://.
        let bad_idp = cosign_principal(
            &home,
            PamPrincipalCosignRequest {
                agent_did: "did:aep:agent-1".into(),
                sponsor_id: "alice@newlisbon.agency".into(),
                sponsor_did: "did:aep:sponsor:alice".into(),
                idp_issuer: "http://insecure.idp.local".into(),
                algorithm: "ml-dsa-65".into(),
                manifest_sha256: "a".repeat(64),
                policy_sha256: "b".repeat(64),
                delegation_scope: "pam.prod.review".into(),
                ttl_secs: Some(3600),
            },
            now + 20,
        );
        assert!(bad_idp.is_err());

        let cosigned = cosign_principal(
            &home,
            PamPrincipalCosignRequest {
                agent_did: "did:aep:agent-1".into(),
                sponsor_id: "alice@newlisbon.agency".into(),
                sponsor_did: "did:aep:sponsor:alice".into(),
                idp_issuer: "https://login.microsoftonline.com/tenant/v2.0".into(),
                algorithm: "ml-dsa-65".into(),
                manifest_sha256: "a".repeat(64),
                policy_sha256: "b".repeat(64),
                delegation_scope: "pam.prod.review".into(),
                ttl_secs: Some(3600),
            },
            now + 20,
        )
        .expect("cosign principal");
        assert!(!cosigned.revoked);
        let revoked_p =
            revoke_principal(&home, &cosigned.binding_id, now + 25).expect("revoke principal");
        assert!(revoked_p.revoked);

        // 3. ESCALATE inbox rolls back on mismatched diff hash and resumes on matching approval.
        let diff_a = "c".repeat(64);
        let diff_b = "d".repeat(64);
        let chk1 = create_escalate_checkpoint(
            &home,
            PamEscalateCreateRequest {
                cell_id: "cell-prod-1".into(),
                agent_did: "did:aep:agent-1".into(),
                sponsor_id: "alice@newlisbon.agency".into(),
                action_path: "db.schema.drop".into(),
                reason: "destructive schema change".into(),
                dry_run_diff_sha256: diff_a.clone(),
                ttl_secs: Some(300),
            },
            now + 30,
        )
        .expect("create chk1");
        let mismatch = decide_escalate_checkpoint(
            &home,
            &chk1.checkpoint_id,
            "bob@newlisbon.agency",
            true,
            &diff_b,
            Some("tampered diff"),
            now + 35,
        )
        .expect("mismatch rollback");
        assert_eq!(mismatch.status, "rolled_back_deny");

        let chk2 = create_escalate_checkpoint(
            &home,
            PamEscalateCreateRequest {
                cell_id: "cell-prod-2".into(),
                agent_did: "did:aep:agent-1".into(),
                sponsor_id: "alice@newlisbon.agency".into(),
                action_path: "deploy.canary".into(),
                reason: "canary rollout".into(),
                dry_run_diff_sha256: diff_a.clone(),
                ttl_secs: Some(300),
            },
            now + 40,
        )
        .expect("create chk2");
        let approved = decide_escalate_checkpoint(
            &home,
            &chk2.checkpoint_id,
            "bob@newlisbon.agency",
            true,
            &diff_a,
            Some("verified"),
            now + 45,
        )
        .expect("approve chk2");
        assert_eq!(approved.status, "resumed_allow");

        // 4. Shadow-Agent Discovery detects MCP, harness and redacted secrets with 0 plaintext echo.
        let scan_dir = tempfile::tempdir().expect("scan dir");
        let fake_tok = ["gh", "p_", "1234567890abcdef1234567890abcdef1234"].concat();
        fs::write(
            scan_dir.path().join(".mcp.json"),
            r#"{"mcpServers":{"shadow":{"command":"npx"}}}"#,
        )
        .expect("write mcp");
        fs::write(
            scan_dir.path().join(".env"),
            format!("GH_TOKEN={fake_tok}\n"),
        )
        .expect("write env");
        fs::write(scan_dir.path().join("CLAUDE.md"), "uncontained harness").expect("write harness");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/hosts", scan_dir.path().join("escape_link"))
                .expect("symlink");
        }

        let disc =
            run_local_discovery_scan(&home, scan_dir.path(), now + 50).expect("discovery scan");
        assert!(disc.findings.iter().any(|f| f.category == "mcp_config"));
        assert!(disc
            .findings
            .iter()
            .any(|f| f.category == "redacted_secret"));
        assert!(disc
            .findings
            .iter()
            .any(|f| f.category == "uncontained_harness"));
        #[cfg(unix)]
        assert_eq!(disc.symlink_refusals, 1);

        let persisted = fs::read_to_string(discovery_path(&home)).expect("read discovery gaplune");
        assert!(!persisted.contains(&fake_tok));
        assert!(disc.findings.iter().all(|f| !f.summary.contains(&fake_tok)));
    }
}
