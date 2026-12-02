// Product Admit wall crates fold into envelope_admit collect-all.
// Extra temporal walls measure 50 ms drift against freeze, not live now.
// Pass LatticeNode.wrap into policy-system compile.
use aep_admit::{admit_collect_all, pure_walls, AdmitWall, LatticeCompileInput};
// The types of the read-only memory view, for the callers of the live pass.
pub use aep_admit::{MemoryView, NoMemo, PureWallMemo, PureWallTrace};
use aep_admit_budget_window::{compile_live_budget, BudgetCharge, BudgetInput};
use aep_admit_channel_order_walls::{
    compile_channel_walls, compile_partial_order_walls, ChannelCompileInput,
    PartialOrderCompileInput,
};
use aep_admit_temporal_bounds::{compile_temporal_walls, TemporalCompileInput};
use aep_admit_writing_walls::compile_writing_walls;
use aep_covenant::{compile_covenant_walls, CovenantContext, CovenantSpec};
use aep_envelope_walls::compile_live_lattice_walls;
use aep_live_entry::LiveEntry;
use aep_policy_system_admit::{compile_policy_system_walls, PolicySystemCompileInput};
use aep_scanners::rule_table_loaded as scanners_rule_table_loaded;
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const PRODUCT_WALL_CRATES: &[&str] = &[
    "aep-admit",
    "aep-admit-writing-walls",
    "aep-admit-channel-order-walls",
    "aep-admit-temporal-bounds",
    "aep-admit-budget-window",
    "aep-envelope-walls",
    "aep-policy-system-admit",
    "aep-scanners",
];

pub const LIVE_PATH_CRATES: &[&str] = &[
    "aep-admit",
    "aep-admit-writing-walls",
    "aep-admit-channel-order-walls",
    "aep-admit-temporal-bounds",
    "aep-admit-budget-window",
    "aep-envelope-walls",
    "aep-envelope",
    "aep-live-entry",
    "aep-admit-live-dock",
    "aep-one-live-evaluation",
    "aep-policy-system-admit",
    "aep-scanners",
];

pub const CI_ONLY_ADMIT_CRATES: &[&str] = &[
    "aep-admit-parity",
    "aep-admit-opa-sole",
    "aep-process-event-admit-walls",
];

/// Closes when the opened event names an agent that is not the signer of the frame.
pub const WALL_FRAME_AGENT_BINDING: &str = "frame.agent_binding";
/// Closes when the Agent Control Hub holds no permission of the signer for the action.
pub const WALL_HUB_AGENT_PERMISSION: &str = "hub.agent_permission";
/// Closes when a request of the gateway path is malformed or sits on no operator route.
pub const WALL_GATEWAY_ROUTE: &str = "gateway.route";
/// Closes when the signer already holds its share of outbound requests in flight.
pub const WALL_GATEWAY_AGENT_BOUND: &str = "gateway.agent_bound";

#[derive(Clone, Debug, PartialEq)]
pub struct LiveDockContext {
    pub channel_id: String,
    /// Signer of the opened frame. Every agent keyed wall judges this agent.
    pub agent_id: String,
    pub session_id: String,
    pub docking_port: String,
    pub contract_id: String,
    pub has_capsule: bool,
    pub contract_active: bool,
    pub docking_wire: String,
    pub rate_limited: bool,
    /// Answer of the Agent Control Hub for the signer and the action path. None when the
    /// caller holds no hub, so the hub wall is not compiled.
    pub hub_permission: Option<bool>,
    /// Gateway path only: the route list answer for the request of the event, with the
    /// reason of a refusal. None for every other action path.
    pub gateway_route: Option<Result<(), String>>,
    /// Gateway path only: whether the signer holds a free outbound request slot. None for
    /// every other action path.
    pub gateway_slot: Option<bool>,
    /// Operator-configured active LRP policy IDs from the Base Node runtime. Non-opt-in:
    /// untrusted events can never disable or strip these LRPs.
    pub active_lrps: Vec<String>,
    /// Live opened frames require a non-empty signer identity on frame.agent_binding.
    pub require_signer: bool,
    /// Optional covenant specifications folded into the single live collect-all Admit pass.
    pub covenants: Vec<CovenantSpec>,
    /// Hex-encoded ML-DSA-65 public keys of operators authorized to sign approval records.
    pub trusted_operator_keys: Vec<String>,
    /// Optional out-of-band signed operator approval record supplied by the dock or runtime.
    pub operator_approval: Option<Value>,
    /// Optional operator-registered scene IDs. When non-empty, scene membership checks against
    /// this trusted set rather than accepting arbitrary event target_id strings.
    pub registered_scenes: Vec<String>,
}

impl LiveDockContext {
    pub fn unit_open() -> Self {
        Self {
            channel_id: String::from("ex.dynaep.event"),
            agent_id: String::from("agent-a"),
            session_id: String::from("sess-unit"),
            docking_port: String::from("inference_engine"),
            contract_id: String::from("PM-DYNAEP-001"),
            has_capsule: true,
            contract_active: true,
            docking_wire: String::from("frame"),
            rate_limited: false,
            hub_permission: None,
            gateway_route: None,
            gateway_slot: None,
            active_lrps: Vec::new(),
            require_signer: false,
            covenants: Vec::new(),
            trusted_operator_keys: Vec::new(),
            operator_approval: None,
            registered_scenes: Vec::new(),
        }
    }

    pub fn from_open_frame(
        channel_id: &str,
        agent_id: &str,
        session_id: &str,
        docking_port: &str,
        contract_id: &str,
    ) -> Self {
        Self {
            channel_id: String::from(channel_id),
            agent_id: String::from(agent_id),
            session_id: String::from(session_id),
            docking_port: String::from(docking_port),
            contract_id: String::from(contract_id),
            has_capsule: true,
            contract_active: true,
            docking_wire: String::from("frame"),
            rate_limited: false,
            // DENY on miss for live frames until caller binds Hub check.
            hub_permission: Some(false),
            gateway_route: None,
            gateway_slot: None,
            active_lrps: Vec::new(),
            require_signer: true,
            covenants: Vec::new(),
            trusted_operator_keys: Vec::new(),
            operator_approval: None,
            registered_scenes: Vec::new(),
        }
    }

    /// The same context with the answer of the Agent Control Hub for the signer.
    pub fn with_hub_permission(mut self, permitted: bool) -> Self {
        self.hub_permission = Some(permitted);
        self
    }

    /// The same context with operator-configured active LRP IDs from the Base Node runtime.
    pub fn with_active_lrps(mut self, lrps: Vec<String>) -> Self {
        self.active_lrps = lrps;
        self
    }

    /// The same context with loaded covenants folded into the single live Admit pass.
    pub fn with_covenants(mut self, covenants: Vec<CovenantSpec>) -> Self {
        self.covenants = covenants;
        self
    }

    /// The same context with trusted ML-DSA-65 operator public keys for signed approvals.
    pub fn with_trusted_operator_keys(mut self, keys: Vec<String>) -> Self {
        self.trusted_operator_keys = keys;
        self
    }

    /// The same context with a signed operator approval record.
    pub fn with_operator_approval(mut self, approval: Value) -> Self {
        self.operator_approval = Some(approval);
        self
    }

    /// The same context with operator-registered scene IDs for scene membership checks.
    pub fn with_registered_scenes(mut self, scenes: Vec<String>) -> Self {
        self.registered_scenes = scenes;
        self
    }

    /// The same context with the gateway answers for an event on the gateway path: the
    /// route list verdict and whether the signer holds a free request slot.
    pub fn with_gateway(mut self, route: Result<(), String>, slot: bool) -> Self {
        self.gateway_route = Some(route);
        self.gateway_slot = Some(slot);
        self
    }
}

/// The agent that every agent keyed wall judges. The signer of the opened frame is the
/// agent. The agent_id of the event text is read only when no signer is known.
pub fn bound_agent_id(event: &Value, dock: &LiveDockContext) -> String {
    if !dock.agent_id.is_empty() {
        return dock.agent_id.clone();
    }
    event
        .get("agent_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

/// Binding of the event to the signer of its frame. Live frames require a non-empty signer.
/// An event may leave agent_id out or repeat the signer. An event that names any other agent closes.
pub fn compile_agent_binding_wall(event: &Value, dock: &LiveDockContext) -> AdmitWall {
    if dock.require_signer && dock.agent_id.trim().is_empty() {
        return AdmitWall::close(
            WALL_FRAME_AGENT_BINDING,
            "live frame requires a non-empty signer identity",
        );
    }
    let named = match event.get("agent_id") {
        None | Some(Value::Null) => return AdmitWall::open(WALL_FRAME_AGENT_BINDING),
        Some(Value::String(s)) => s.as_str(),
        Some(_) => {
            return AdmitWall::close(WALL_FRAME_AGENT_BINDING, "event agent_id is not a string");
        }
    };
    if named.is_empty() || dock.agent_id.is_empty() || named == dock.agent_id {
        return AdmitWall::open(WALL_FRAME_AGENT_BINDING);
    }
    AdmitWall::close(
        WALL_FRAME_AGENT_BINDING,
        "event names an agent that is not the signer of the frame",
    )
}

/// Hub permission as an Admit wall, so a hub deny is decided before Apply.
pub fn compile_hub_permission_wall(dock: &LiveDockContext) -> Option<AdmitWall> {
    match dock.hub_permission {
        None => None,
        Some(true) => Some(AdmitWall::open(WALL_HUB_AGENT_PERMISSION)),
        Some(false) => Some(AdmitWall::close(
            WALL_HUB_AGENT_PERMISSION,
            "hub permission denied",
        )),
    }
}

/// The gateway walls, compiled only for an event on the gateway path. The route list and
/// the request bound are Admit walls, so a refused destination or a full share is decided
/// before Apply and leaves the live entry unchanged.
pub fn compile_gateway_walls(dock: &LiveDockContext) -> Vec<AdmitWall> {
    let mut walls = Vec::new();
    match &dock.gateway_route {
        None => {}
        Some(Ok(())) => walls.push(AdmitWall::open(WALL_GATEWAY_ROUTE)),
        Some(Err(reason)) => walls.push(AdmitWall::close(WALL_GATEWAY_ROUTE, reason.clone())),
    }
    match dock.gateway_slot {
        None => {}
        Some(true) => walls.push(AdmitWall::open(WALL_GATEWAY_AGENT_BOUND)),
        Some(false) => walls.push(AdmitWall::close(
            WALL_GATEWAY_AGENT_BOUND,
            "the agent holds its share of outbound requests in flight",
        )),
    }
    walls
}

fn deny_prefix(reasons: &[String]) -> String {
    let mut s = String::from("Admit collect-all walls then Apply");
    if !reasons.is_empty() {
        s.push_str(": ");
        s.push_str(&reasons.join("; "));
    }
    s
}

fn collect_strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => {
            for x in a {
                collect_strings(x, out);
            }
        }
        Value::Object(m) => {
            for (k, x) in m {
                out.push(k.clone());
                collect_strings(x, out);
            }
        }
        _ => {}
    }
}

fn payload_empty(v: &Value) -> bool {
    match v.get("payload") {
        None => true,
        Some(Value::Null) => true,
        Some(Value::Object(m)) => m.is_empty(),
        Some(Value::Array(a)) => a.is_empty(),
        Some(Value::String(s)) => s.is_empty(),
        _ => false,
    }
}

fn channel_input(dock: &LiveDockContext) -> ChannelCompileInput {
    ChannelCompileInput {
        channel_id: dock.channel_id.clone(),
        agent_id: dock.agent_id.clone(),
        session_id: dock.session_id.clone(),
        docking_port: dock.docking_port.clone(),
        contract_id: dock.contract_id.clone(),
        has_capsule: dock.has_capsule,
        contract_active: dock.contract_active,
        docking_wire: dock.docking_wire.clone(),
        rate_limited: dock.rate_limited,
    }
}

/// The one pure wall family of the live pass: the writing rules over the text of the
/// event. Its rows depend on that text and on the compiled writing rules alone.
pub const PURE_FAMILY_WRITING: &str = "writing";

/// The walls of one live pass, the budget charge of the action and the rows of the
/// pure wall family with their origin.
pub struct LiveWalls {
    pub walls: Vec<AdmitWall>,
    pub charge: Option<BudgetCharge>,
    pub pure: PureWallTrace,
}

/// The writing rows of a text: one wall per writing rule in table order computed in a
/// single pass (AEP-SEC-010 WP1: removes redundant double execution).
pub fn compile_writing_block(text: &str) -> Vec<AdmitWall> {
    let _ = aep_admit_writing_walls::writing_wall_id(aep_admit::RULE_NO_EM_DASHES);
    compile_writing_walls(text)
}

/// True when rows have the form of a writing block: one row per writing rule in table
/// order first and writing rows only. Stored rows of any other form are not replayed.
pub fn writing_block_is_well_formed(rows: &[AdmitWall]) -> bool {
    let rules = aep_admit::WRITING_RULES;
    if rows.len() < rules.len() {
        return false;
    }
    for (row, rule) in rows.iter().zip(rules.iter()) {
        if row.id != aep_admit::writing_wall_id(rule.id) {
            return false;
        }
    }
    rows.iter().all(|row| row.id.starts_with("writing:"))
}

/// Compile product Admit wall crates and the budget charge of the action in the view of
/// a memory. This is not a combinator. The view may hand over stored rows of the pure
/// writing family for byte identical text. Every other wall is computed here on every
/// call: the walls of time, order, budget, channel, hub, gateway, lattice and policy.
pub fn compile_live_walls_in_view(
    live: &LiveEntry,
    event: &Value,
    dock: &LiveDockContext,
    view: &MemoryView<'_>,
) -> LiveWalls {
    let action_path = event
        .get("action_path")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    // The signer of the frame is the agent of every wall below: the lattice permission,
    // the parent closure, the temporal walls, the policy walls and the budget charge.
    let agent_id = bound_agent_id(event, dock);
    let timestamp = event.get("timestamp").and_then(|v| v.as_i64()).unwrap_or(0);
    // Extra temporal walls measure 50 ms drift against freeze, not live now.
    let bridge = live.wall_bridge_ts_ms();
    let node = live.snapshot.lattice_nodes.get(&action_path);
    let category = node.map(|n| n.category.clone()).unwrap_or_default();
    let parents = node.map(|n| n.parents.clone()).unwrap_or_default();
    let agent_permission = node.map(|n| n.agent_permission.clone()).unwrap_or_default();
    let wrap = node.map(|n| n.wrap.clone()).unwrap_or_default();
    let all_actions: Vec<String> = live.snapshot.lattice_nodes.keys().cloned().collect();
    let satisfied: Vec<String> = live.snapshot.satisfied_actions.iter().cloned().collect();

    let mut strings = Vec::new();
    // Signature material of trusted UCM receipts is not text. See ucm_claims::text_view.
    collect_strings(
        &aep_policy_system_admit::ucm_claims::text_view(event),
        &mut strings,
    );
    let writing_text = strings.join("\n");
    let pure = pure_walls(
        view,
        PURE_FAMILY_WRITING,
        &writing_text,
        writing_block_is_well_formed,
        compile_writing_block,
    );
    let mut walls: Vec<AdmitWall> = pure.rows.clone();

    walls.extend(compile_channel_walls(&channel_input(dock)));
    walls.push(compile_agent_binding_wall(event, dock));
    walls.extend(compile_hub_permission_wall(dock));
    walls.extend(compile_gateway_walls(dock));
    let order = PartialOrderCompileInput {
        action_path: action_path.clone(),
        parents: parents.clone(),
        satisfied: satisfied.clone(),
        agent_id: agent_id.clone(),
        session_id: dock.session_id.clone(),
    };
    walls.extend(compile_partial_order_walls(&order));

    let mut temporal = TemporalCompileInput::with_defaults();
    temporal.has_agent_time = timestamp != 0;
    temporal.agent_time_ms = timestamp;
    temporal.bridge_time_ms = bridge;
    temporal.max_drift_ms = live.snapshot.max_drift_ms;
    temporal.max_future_ms = live.snapshot.max_future_ms;
    temporal.max_staleness_ms = live.snapshot.max_age_ms;
    temporal.causal_parents = parents.clone();
    temporal.causal_satisfied = satisfied.clone();
    temporal.agent_id = agent_id.clone();
    temporal.session_id = dock.session_id.clone();
    walls.extend(compile_temporal_walls(&temporal));

    let agent_rate = live.snapshot.agent_event_rate(&agent_id);
    let lattice_in = LatticeCompileInput {
        action_path,
        category,
        agent_id,
        session_id: dock.session_id.clone(),
        agent_permission,
        satisfied_actions: satisfied,
        parents_of: parents.clone(),
        is_root: parents.is_empty(),
        all_actions,
        simultaneous_outputs: live.snapshot.simultaneous_outputs,
        event_rate: agent_rate as f64,
        payload_empty: payload_empty(event),
        payload_repeated_violation: false,
    };
    walls.extend(compile_live_lattice_walls(&lattice_in));
    // Sliding window budgets per agent and wrap from the budget GAP policy. The wrap is the
    // wrap of the lattice node, so the event cannot move its spend into another wrap.
    let budget_in =
        BudgetInput::from_event(event, &lattice_in.agent_id, &wrap, &writing_text, bridge);
    let policy_dir = aep_policy_system_admit::discover_policy_system_dir();
    let (budget_walls, charge) =
        compile_live_budget(policy_dir.as_deref(), &live.budget_ledger, &budget_in);
    let policy_in = PolicySystemCompileInput {
        text: writing_text,
        action_path: lattice_in.action_path.clone(),
        action_category: lattice_in.category.clone(),
        docking_wire: dock.docking_wire.clone(),
        docking_port: dock.docking_port.clone(),
        event_type: event
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        wrap,
        agent_id: lattice_in.agent_id.clone(),
        action: lattice_in.action_path.clone(),
        operator_lrp_ids: dock.active_lrps.clone(),
        trusted_operator_keys: dock.trusted_operator_keys.clone(),
        operator_approval: dock.operator_approval.clone(),
        event: event.clone(),
        ..Default::default()
    };
    walls.extend(compile_policy_system_walls(&policy_in));
    walls.extend(budget_walls);
    if !dock.covenants.is_empty() {
        let cov_ctx = CovenantContext::from_event(&lattice_in.action_path, event);
        for cov in &dock.covenants {
            walls.extend(compile_covenant_walls(cov, &cov_ctx));
        }
    }
    LiveWalls {
        walls,
        charge,
        pure,
    }
}

/// Compile product Admit wall crates without a memory. This is not a combinator.
pub fn compile_live_walls(
    live: &LiveEntry,
    event: &Value,
    dock: &LiveDockContext,
) -> Vec<AdmitWall> {
    compile_live_walls_in_view(live, event, dock, &MemoryView::without_memory()).walls
}

/// Compile product Admit wall crates and the budget charge of the action without a
/// memory. The live entry holds the charge until Admit answers and records it only
/// after an allow.
pub fn compile_live_walls_and_charge(
    live: &LiveEntry,
    event: &Value,
    dock: &LiveDockContext,
) -> (Vec<AdmitWall>, Option<BudgetCharge>) {
    let compiled = compile_live_walls_in_view(live, event, dock, &MemoryView::without_memory());
    (compiled.walls, compiled.charge)
}

/// Fold every product Admit wall crate into one live collect-all pass.
/// Product live dock does not call this beside process_event Admit. See the earlier law change.
pub fn live_collect_all(
    live: &LiveEntry,
    event: &Value,
    dock: &LiveDockContext,
) -> Result<(), String> {
    let walls = compile_live_walls(live, event, dock);
    let result = admit_collect_all(&walls);
    if result.allow {
        Ok(())
    } else {
        let reasons: Vec<String> = result.closed.iter().map(|w| w.reason.clone()).collect();
        Err(deny_prefix(&reasons))
    }
}

fn quoted_strings(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            i = i.saturating_add(1);
            let start = i;
            while i < bytes.len() && bytes[i] != b'"' {
                i = i.saturating_add(1);
            }
            if i <= bytes.len() && start <= i {
                if let Ok(s) = std::str::from_utf8(&bytes[start..i]) {
                    if !s.is_empty() {
                        out.push(s.to_string());
                    }
                }
            }
            i = i.saturating_add(1);
        } else {
            i = i.saturating_add(1);
        }
    }
    out
}

fn package_name(cargo: &str) -> String {
    let mut in_pkg = false;
    for line in cargo.lines() {
        let t = line.trim();
        if t == "[package]" {
            in_pkg = true;
            continue;
        }
        if t.starts_with('[') {
            in_pkg = false;
            continue;
        }
        if in_pkg && t.starts_with("name") {
            if let Some(q) = t.split('"').nth(1) {
                return q.to_string();
            }
        }
    }
    String::new()
}

fn dep_names(cargo: &str) -> Vec<String> {
    let mut in_deps = false;
    let mut out = Vec::new();
    for line in cargo.lines() {
        let t = line.trim();
        if t == "[dependencies]" || t == "[dev-dependencies]" {
            in_deps = true;
            continue;
        }
        if t.starts_with('[') {
            in_deps = false;
            continue;
        }
        if !in_deps || t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some((k, _)) = t.split_once('=') {
            let name = k.trim();
            if name.starts_with("aep-") {
                out.push(name.to_string());
            }
        }
    }
    out
}

fn workspace_members(cargo: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_members = false;
    for line in cargo.lines() {
        let t = line.trim();
        if t.starts_with("members") && t.contains('[') {
            in_members = true;
        }
        if in_members {
            out.extend(quoted_strings(t).into_iter().filter(|s| s.contains('/')));
            if t.contains(']') {
                in_members = false;
            }
        }
    }
    out
}

fn set_has(items: &[String], needle: &str) -> bool {
    items.iter().any(|s| s == needle)
}

pub fn walk_to_workspace() -> PathBuf {
    let mut dir = if let Ok(m) = std::env::var("CARGO_MANIFEST_DIR") {
        PathBuf::from(m)
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    };
    let mut i = 0usize;
    while i < 10 {
        let cargo = dir.join("Cargo.toml");
        let admit = dir.join("AEP-Components/admit/crate/Cargo.toml");
        if cargo.is_file() && admit.is_file() {
            return dir;
        }
        match dir.parent() {
            Some(parent) => dir = parent.to_path_buf(),
            None => break,
        }
        i = i.saturating_add(1);
    }
    PathBuf::from(".")
}

fn read_text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

fn classify_admit_package(name: &str) -> &'static str {
    if name == "aep-admit-live-dock" {
        return "live-dock";
    }
    if PRODUCT_WALL_CRATES.contains(&name) {
        return "wall";
    }
    if CI_ONLY_ADMIT_CRATES.contains(&name) {
        return "ci-only";
    }
    "unknown"
}

/// Fail if a product Admit wall crate is a workspace member and not on the live dock path.
pub fn live_path_wall_gate(root: &Path) -> Result<String, String> {
    let ws = read_text(&root.join("Cargo.toml"));
    if ws.is_empty() {
        return Err(String::from("workspace Cargo.toml missing"));
    }
    let members = workspace_members(&ws);
    let mut member_names: Vec<String> = Vec::new();
    for rel in &members {
        let cargo = root.join(rel).join("Cargo.toml");
        let name = package_name(&read_text(&cargo));
        if !name.is_empty() {
            member_names.push(name);
        }
    }
    // Every Admit crate of the workspace is a wall, a CI crate or the live dock. Any other
    // is an unused product wall crate and fails here, before the live path checks.
    for name in &member_names {
        if !name.starts_with("aep-admit") && name != "aep-envelope-walls" {
            continue;
        }
        if classify_admit_package(name) == "unknown" {
            let mut msg = String::from("unused product wall crate: ");
            msg.push_str(name);
            return Err(msg);
        }
    }
    let live_dock_cargo = read_text(&root.join("AEP-Components/admit-live-dock/crate/Cargo.toml"));
    let live_dock_deps = dep_names(&live_dock_cargo);
    let base_deps = dep_names(&read_text(&root.join("AEP-Base-Node/AEP-Crate/Cargo.toml")));
    let live_entry_deps = dep_names(&read_text(
        &root.join("AEP-Components/live-entry/crate/Cargo.toml"),
    ));
    let mut union = live_dock_deps.clone();
    union.extend(base_deps);
    union.extend(live_entry_deps);
    union.push(String::from("aep-admit-live-dock"));
    union.sort();
    union.dedup();

    for wall in PRODUCT_WALL_CRATES {
        if !member_names.iter().any(|n| n == wall) {
            let mut msg = String::from("product wall crate missing from workspace: ");
            msg.push_str(wall);
            return Err(msg);
        }
        if !set_has(&live_dock_deps, wall) {
            let mut msg = String::from("product wall crate not imported on live dock: ");
            msg.push_str(wall);
            return Err(msg);
        }
    }
    for live in LIVE_PATH_CRATES {
        if !set_has(&union, live) {
            let mut msg = String::from("live-path crate missing from dock union: ");
            msg.push_str(live);
            return Err(msg);
        }
    }
    let base_cargo = dep_names(&read_text(&root.join("AEP-Base-Node/AEP-Crate/Cargo.toml")));
    if !set_has(&base_cargo, "aep-admit-live-dock") {
        return Err(String::from("aep-base-node missing aep-admit-live-dock"));
    }
    if !set_has(&base_cargo, "aep-one-live-evaluation") {
        return Err(String::from(
            "aep-base-node missing aep-one-live-evaluation",
        ));
    }
    if !scanners_rule_table_loaded() {
        return Err(String::from("aep-scanners rule table failed to load"));
    }
    let mut proof = String::from("ok live-path=");
    proof.push_str(&LIVE_PATH_CRATES.join(","));
    Ok(proof)
}

pub fn run_gate() -> Result<i32, String> {
    let root = walk_to_workspace();
    let proof = live_path_wall_gate(&root)?;
    let mut line = String::from("aep-admit-live-dock ");
    line.push_str(&proof);
    line.push('\n');
    let _ = std::io::stdout().write_all(line.as_bytes());
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aep_admit::writing_wall_id;

    fn yaml() -> &'static str {
        "actions:\n  root:ping:\n    category: system_event\n    parents: []\n    children: []\n    agent_permission: [\"*\"]\n  action:write:\n    category: agent_action\n    parents: [\"root:ping\"]\n    children: []\n    agent_permission: [\"agent-a\"]\n"
    }

    fn must(cond: bool) {
        if !cond {
            std::process::abort();
        }
    }
    #[test]
    fn unit_open_allows_known_ping() {
        let mut live = LiveEntry::from_yaml(yaml()).expect("yaml");
        live.set_clock_ms(1000000);
        let event: Value = serde_json::from_str(
            "{\"type\":\"PING\",\"action_path\":\"root:ping\",\"payload\":{\"ok\":true},\"timestamp\":1000000,\"target_id\":\"scene-a\",\"dest_dock\":\"inference_engine\",\"_sequenceNumber\":1}",
        )
        .unwrap();
        must(live_collect_all(&live, &event, &LiveDockContext::unit_open()).is_ok());
    }

    #[test]
    fn unknown_path_denies() {
        let mut live = LiveEntry::from_yaml(yaml()).expect("yaml");
        live.set_clock_ms(1000000);
        let event: Value = serde_json::from_str(
            "{\"type\":\"CUSTOM\",\"action_path\":\"bogus:path\",\"payload\":{\"ok\":true},\"timestamp\":1000000}",
        )
        .unwrap();
        let err = live_collect_all(&live, &event, &LiveDockContext::unit_open()).expect_err("deny");
        must(err.contains("Admit collect-all walls then Apply"));
    }

    #[test]
    fn writing_wall_closes_on_live_pass() {
        let mut live = LiveEntry::from_yaml(yaml()).expect("yaml");
        live.set_clock_ms(1000000);
        let mut body = String::from(
            "{\"type\":\"PING\",\"action_path\":\"root:ping\",\"payload\":{\"note\":\"bad",
        );
        body.push('\u{2014}');
        body.push_str("dash\"},\"timestamp\":1000000}");
        let event: Value = serde_json::from_str(&body).unwrap();
        let err = live_collect_all(&live, &event, &LiveDockContext::unit_open()).expect_err("deny");
        must(err.contains("Admit collect-all walls then Apply"));
        let _ = writing_wall_id(aep_admit::RULE_NO_EM_DASHES);
    }

    #[test]
    fn missing_capsule_closes_channel_wall() {
        let mut live = LiveEntry::from_yaml(yaml()).expect("yaml");
        live.set_clock_ms(1000000);
        let mut dock = LiveDockContext::unit_open();
        dock.has_capsule = false;
        dock.docking_wire = String::from("ping");
        dock.channel_id = String::new();
        let event: Value = serde_json::from_str(
            "{\"type\":\"PING\",\"action_path\":\"root:ping\",\"payload\":{\"ok\":true},\"timestamp\":1000000,\"target_id\":\"scene-a\",\"dest_dock\":\"inference_engine\",\"_sequenceNumber\":1}",
        )
        .unwrap();
        let err = live_collect_all(&live, &event, &dock).expect_err("deny");
        must(err.contains("Admit collect-all walls then Apply"));
    }

    #[test]
    fn known_write_allows_when_parent_satisfied() {
        let mut live = LiveEntry::from_yaml(yaml()).expect("yaml");
        live.set_clock_ms(1000000);
        live.snapshot
            .satisfied_actions
            .insert(String::from("root:ping"));
        let event: Value = serde_json::from_str(
            "{\"type\":\"CUSTOM\",\"action_path\":\"action:write\",\"agent_id\":\"agent-a\",\"payload\":{\"ok\":true},\"timestamp\":1000000,\"target_id\":\"scene-a\",\"dest_dock\":\"inference_engine\",\"_sequenceNumber\":1}",
        )
        .unwrap();
        must(live_collect_all(&live, &event, &LiveDockContext::unit_open()).is_ok());
    }

    #[test]
    fn live_collect_all_on_an_empty_entry_denies() {
        let event = serde_json::json!({"type": "PING"});
        let err = live_collect_all(&LiveEntry::new(), &event, &LiveDockContext::unit_open())
            .expect_err("an empty live entry admits nothing");
        must(err.contains("Admit collect-all walls then Apply"));
    }

    #[test]
    fn unused_gate_fails_unknown_admit_member() {
        let tmp = std::env::temp_dir().join("aep28-env-032-unknown-admit");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("AEP-Components/admit/crate")).expect("mkdir");
        fs::write(
            tmp.join("Cargo.toml"),
            "[workspace]\nmembers = [\n    \"AEP-Components/admit-retired/crate\",\n]\n",
        )
        .expect("ws");
        fs::create_dir_all(tmp.join("AEP-Components/admit-retired/crate")).expect("mkdir");
        fs::write(
            tmp.join("AEP-Components/admit-retired/crate/Cargo.toml"),
            "[package]\nname = \"aep-admit-retired\"\nversion = \"0.1.0\"\n",
        )
        .expect("pkg");
        let err = live_path_wall_gate(&tmp).expect_err("deny");
        must(err.contains("unused product wall crate: aep-admit-retired"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn unused_gate_fails_wall_not_on_live_dock() {
        let tmp = std::env::temp_dir().join("aep28-env-032-missing-dep");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("AEP-Components/admit/crate")).expect("mkdir");
        fs::create_dir_all(tmp.join("AEP-Components/admit-writing-walls/crate")).expect("mkdir");
        fs::create_dir_all(tmp.join("AEP-Components/admit-channel-order-walls/crate"))
            .expect("mkdir");
        fs::create_dir_all(tmp.join("AEP-Components/admit-temporal-bounds/crate")).expect("mkdir");
        fs::create_dir_all(tmp.join("AEP-Components/envelope-walls/crate")).expect("mkdir");
        fs::create_dir_all(tmp.join("AEP-Components/admit-live-dock/crate")).expect("mkdir");
        fs::create_dir_all(tmp.join("AEP-Base-Node/AEP-Crate/src")).expect("mkdir");
        fs::create_dir_all(tmp.join("AEP-Components/live-entry/crate")).expect("mkdir");
        fs::write(
            tmp.join("Cargo.toml"),
            "[workspace]\nmembers = [\n    \"AEP-Components/admit/crate\",\n    \"AEP-Components/admit-writing-walls/crate\",\n    \"AEP-Components/admit-channel-order-walls/crate\",\n    \"AEP-Components/admit-temporal-bounds/crate\",\n    \"AEP-Components/envelope-walls/crate\",\n    \"AEP-Components/admit-live-dock/crate\",\n]\n",
        )
        .expect("ws");
        fs::write(
            tmp.join("AEP-Components/admit/crate/Cargo.toml"),
            "[package]\nname = \"aep-admit\"\nversion = \"0.1.0\"\n",
        )
        .expect("pkg");
        fs::write(
            tmp.join("AEP-Components/admit-writing-walls/crate/Cargo.toml"),
            "[package]\nname = \"aep-admit-writing-walls\"\nversion = \"0.1.0\"\n",
        )
        .expect("pkg");
        fs::write(
            tmp.join("AEP-Components/admit-channel-order-walls/crate/Cargo.toml"),
            "[package]\nname = \"aep-admit-channel-order-walls\"\nversion = \"0.1.0\"\n",
        )
        .expect("pkg");
        fs::write(
            tmp.join("AEP-Components/admit-temporal-bounds/crate/Cargo.toml"),
            "[package]\nname = \"aep-admit-temporal-bounds\"\nversion = \"0.1.0\"\n",
        )
        .expect("pkg");
        fs::write(
            tmp.join("AEP-Components/envelope-walls/crate/Cargo.toml"),
            "[package]\nname = \"aep-envelope-walls\"\nversion = \"0.1.0\"\n",
        )
        .expect("pkg");
        fs::write(
            tmp.join("AEP-Components/admit-live-dock/crate/Cargo.toml"),
            "[package]\nname = \"aep-admit-live-dock\"\nversion = \"0.1.0\"\n[dependencies]\naep-admit = { path = \"../admit/crate\" }\n",
        )
        .expect("pkg");
        fs::write(
            tmp.join("AEP-Base-Node/AEP-Crate/Cargo.toml"),
            "[package]\nname = \"aep-base-node\"\nversion = \"0.1.0\"\n[dependencies]\naep-admit-live-dock = { path = \"x\" }\n",
        )
        .expect("pkg");
        fs::write(
            tmp.join("AEP-Components/live-entry/crate/Cargo.toml"),
            "[package]\nname = \"aep-live-entry\"\nversion = \"0.1.0\"\n[dependencies]\naep-envelope = { path = \"x\" }\n",
        )
        .expect("pkg");
        fs::write(
            tmp.join("AEP-Base-Node/AEP-Crate/src/envelope_admit.rs"),
            "use aep_admit_live_dock::live_collect_all;\n",
        )
        .expect("src");
        let err = live_path_wall_gate(&tmp).expect_err("deny");
        must(err.contains("not imported on live dock"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn live_workspace_unused_wall_gate() {
        let root = walk_to_workspace();
        match live_path_wall_gate(&root) {
            Ok(proof) => must(proof.contains("ok live-path=")),
            Err(e) => {
                let _ = std::io::stderr().write_all(e.as_bytes());
                std::process::abort();
            }
        }
    }
    #[test]
    fn compile_live_walls_returns_walls() {
        let mut live = LiveEntry::from_yaml(yaml()).expect("yaml");
        live.set_clock_ms(1000000);
        let event = serde_json::json !({
            "type": "PING",
            "action_path": "root:ping",
            "payload": { "ok": true },
            "timestamp": 1000000
        });
        let walls = compile_live_walls(&live, &event, &LiveDockContext::unit_open());
        must(!walls.is_empty());
    }

    #[test]
    fn compile_live_walls_drift_against_freeze() {
        let mut live = LiveEntry::from_yaml(yaml()).expect("yaml");
        live.set_clock_ms(1000000);
        live.freeze_temporal_snapshot(1000000);
        live.set_clock_ms(1001000);
        let event = serde_json::json !({"type":"PING","action_path":"root:ping","payload":{"ok":true},"timestamp":1000040,"target_id":"scene-a","_sequenceNumber":1});
        let walls = compile_live_walls(&live, &event, &LiveDockContext::unit_open());
        let mut saw = false;
        for w in &walls {
            if w.id == "temporal:drift_exceeded" {
                saw = true;
                must(!w.closed);
            }
            if w.id == "temporal:stale_event" {
                must(!w.closed);
            }
        }
        must(saw);
        // The one view function binds the drift to the frozen time, never to live now.
        let view = own_source()
            .function("compile_live_walls_in_view")
            .expect("compile_live_walls_in_view");
        must(view.contains("let bridge = live.wall_bridge_ts_ms();"));
        must(!view.contains("live.now_ms()"));
        let mut live2 = LiveEntry::from_yaml(yaml()).expect("yaml");
        live2.set_clock_ms(1001000);
        let event2 = serde_json::json !({"type":"PING","action_path":"root:ping","payload":{"ok":true},"timestamp":1000000,"target_id":"scene-a","_sequenceNumber":1});
        let walls2 = compile_live_walls(&live2, &event2, &LiveDockContext::unit_open());
        must(
            walls2
                .iter()
                .any(|w| w.id == "temporal:drift_exceeded" && w.closed),
        );
    }

    fn write_event(named: &str) -> Value {
        let mut event = serde_json::json!({
            "type": "CUSTOM",
            "action_path": "action:write",
            "payload": {"ok": true},
            "timestamp": 1000000,
            "target_id": "scene-a",
            "dest_dock": "inference_engine",
            "_sequenceNumber": 1
        });
        if !named.is_empty() {
            event["agent_id"] = Value::from(named);
        }
        event
    }

    fn wall_closed(walls: &[AdmitWall], id: &str) -> Option<bool> {
        walls.iter().find(|w| w.id == id).map(|w| w.closed)
    }

    #[test]
    fn event_that_names_another_agent_closes_the_binding_wall() {
        let mut live = LiveEntry::from_yaml(yaml()).expect("yaml");
        live.set_clock_ms(1000000);
        live.snapshot
            .satisfied_actions
            .insert(String::from("root:ping"));
        // agent-b signed the frame. Its event names agent-a, who holds the grant.
        let mut dock = LiveDockContext::unit_open();
        dock.agent_id = String::from("agent-b");
        let forged = write_event("agent-a");
        must(bound_agent_id(&forged, &dock) == "agent-b");
        let (walls, charge) = compile_live_walls_and_charge(&live, &forged, &dock);
        must(wall_closed(&walls, WALL_FRAME_AGENT_BINDING) == Some(true));
        must(live_collect_all(&live, &forged, &dock).is_err());
        // The budget charge is keyed by the signer, so the named agent spends nothing.
        if let Some(c) = charge {
            must(c.agent_key.contains("agent-b"));
            must(!c.agent_key.contains("agent-a"));
        }
        // An event that leaves the field out or repeats the signer keeps the wall open.
        let unnamed = compile_live_walls(&live, &write_event(""), &dock);
        must(wall_closed(&unnamed, WALL_FRAME_AGENT_BINDING) == Some(false));
        let own = compile_live_walls(&live, &write_event("agent-b"), &dock);
        must(wall_closed(&own, WALL_FRAME_AGENT_BINDING) == Some(false));
        // The grant holder that signs its own frame is admitted.
        let holder = LiveDockContext::unit_open();
        must(live_collect_all(&live, &write_event("agent-a"), &holder).is_ok());
        must(live_collect_all(&live, &write_event(""), &holder).is_ok());
    }

    #[test]
    fn hub_permission_is_an_admit_wall() {
        let mut live = LiveEntry::from_yaml(yaml()).expect("yaml");
        live.set_clock_ms(1000000);
        live.snapshot
            .satisfied_actions
            .insert(String::from("root:ping"));
        let event = write_event("");
        // No hub on the path: the wall is not compiled.
        let none = compile_live_walls(&live, &event, &LiveDockContext::unit_open());
        must(wall_closed(&none, WALL_HUB_AGENT_PERMISSION).is_none());
        let granted = LiveDockContext::unit_open().with_hub_permission(true);
        must(
            wall_closed(
                &compile_live_walls(&live, &event, &granted),
                WALL_HUB_AGENT_PERMISSION,
            ) == Some(false),
        );
        must(live_collect_all(&live, &event, &granted).is_ok());
        let denied = LiveDockContext::unit_open().with_hub_permission(false);
        must(
            wall_closed(
                &compile_live_walls(&live, &event, &denied),
                WALL_HUB_AGENT_PERMISSION,
            ) == Some(true),
        );
        let err = live_collect_all(&live, &event, &denied).expect_err("deny");
        must(err.contains("hub permission denied"));
    }

    #[test]
    fn gateway_route_and_bound_are_admit_walls() {
        let mut live = LiveEntry::from_yaml(yaml()).expect("yaml");
        live.set_clock_ms(1000000);
        live.snapshot
            .satisfied_actions
            .insert(String::from("root:ping"));
        let event = write_event("");
        // Outside the gateway path neither wall is compiled.
        let none = compile_live_walls(&live, &event, &LiveDockContext::unit_open());
        must(wall_closed(&none, WALL_GATEWAY_ROUTE).is_none());
        must(wall_closed(&none, WALL_GATEWAY_AGENT_BOUND).is_none());
        let open = LiveDockContext::unit_open().with_gateway(Ok(()), true);
        let walls = compile_live_walls(&live, &event, &open);
        must(wall_closed(&walls, WALL_GATEWAY_ROUTE) == Some(false));
        must(wall_closed(&walls, WALL_GATEWAY_AGENT_BOUND) == Some(false));
        must(live_collect_all(&live, &event, &open).is_ok());
        let off_route = LiveDockContext::unit_open().with_gateway(
            Err(String::from(
                "GET http://x.example:80 is on no gateway route",
            )),
            true,
        );
        must(
            wall_closed(
                &compile_live_walls(&live, &event, &off_route),
                WALL_GATEWAY_ROUTE,
            ) == Some(true),
        );
        let err = live_collect_all(&live, &event, &off_route).expect_err("deny");
        must(err.contains("on no gateway route"));
        let full = LiveDockContext::unit_open().with_gateway(Ok(()), false);
        must(
            wall_closed(
                &compile_live_walls(&live, &event, &full),
                WALL_GATEWAY_AGENT_BOUND,
            ) == Some(true),
        );
        must(live_collect_all(&live, &event, &full).is_err());
    }

    /// The production source of this crate, read through the one source check.
    fn own_source() -> aep_source_check::RustSource {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("lib.rs");
        aep_source_check::RustSource::read(&path).expect("lib.rs parses")
    }

    #[test]
    fn compile_live_walls_passes_agent_and_action_into_policy() {
        let view = own_source()
            .function("compile_live_walls_in_view")
            .expect("compile_live_walls_in_view");
        let policy_in = view
            .after_last("let policy_in = PolicySystemCompileInput {")
            .expect("the policy input of the view");
        must(policy_in.contains("agent_id: lattice_in.agent_id.clone(),"));
        must(policy_in.contains("action: lattice_in.action_path.clone(),"));
    }

    /// A memo that hands back what it was given for one text and counts its lookups.
    struct OneText {
        text: String,
        rows: Vec<AdmitWall>,
        asked: std::cell::Cell<u32>,
    }

    impl PureWallMemo for OneText {
        fn replay(&self, family: &str, input: &str) -> Option<Vec<AdmitWall>> {
            self.asked.set(self.asked.get() + 1);
            if family == PURE_FAMILY_WRITING && input == self.text {
                Some(self.rows.clone())
            } else {
                None
            }
        }
    }

    fn note_event(note: &str) -> Value {
        let mut payload = serde_json::Map::new();
        payload.insert(String::from("note"), Value::String(String::from(note)));
        let mut map = serde_json::Map::new();
        map.insert(String::from("type"), Value::String(String::from("PING")));
        map.insert(
            String::from("action_path"),
            Value::String(String::from("root:ping")),
        );
        map.insert(String::from("timestamp"), Value::from(1000000));
        map.insert(String::from("payload"), Value::Object(payload));
        Value::Object(map)
    }

    fn live_at_clock() -> LiveEntry {
        let mut le = match LiveEntry::from_yaml(yaml()) {
            Ok(v) => v,
            Err(_) => std::process::abort(),
        };
        le.set_clock_ms(1000000);
        le
    }

    #[test]
    fn writing_block_is_one_row_per_rule_in_table_order() {
        for text in ["plain words", "red, white, and blue", "first -- second", ""] {
            let block = compile_writing_block(text);
            must(writing_block_is_well_formed(&block));
            must(block.len() >= aep_admit::WRITING_RULES.len());
            // The block is a pure function of the text.
            must(block == compile_writing_block(text));
        }
        let closed = compile_writing_block("red, white, and blue");
        must(wall_closed(&closed, &writing_wall_id(aep_admit::RULE_NO_OXFORD_COMMA)) == Some(true));
    }

    #[test]
    fn rows_of_another_form_are_not_a_writing_block() {
        let good = compile_writing_block("plain words");
        must(!writing_block_is_well_formed(&[]));
        must(!writing_block_is_well_formed(&good[1..]));
        let mut swapped = good.clone();
        swapped.swap(0, 1);
        must(!writing_block_is_well_formed(&swapped));
        let mut foreign = good.clone();
        foreign.push(AdmitWall::open("gap.agent_permission"));
        must(!writing_block_is_well_formed(&foreign));
    }

    #[test]
    fn a_view_gives_the_same_walls_as_no_view() {
        let le = live_at_clock();
        let dock = LiveDockContext::unit_open();
        for note in ["plain words", "red, white, and blue"] {
            let event = note_event(note);
            let cold =
                compile_live_walls_in_view(&le, &event, &dock, &MemoryView::without_memory());
            must(!cold.pure.replayed);
            must(cold.pure.family == PURE_FAMILY_WRITING);
            must(cold.walls.starts_with(&cold.pure.rows));
            // A memo that holds the rows of this text: the rows are replayed and
            // every wall of the pass is the same.
            let memo = OneText {
                text: cold.pure.input.clone(),
                rows: cold.pure.rows.clone(),
                asked: std::cell::Cell::new(0),
            };
            let view = MemoryView { memo: &memo };
            let warm = compile_live_walls_in_view(&le, &event, &dock, &view);
            must(warm.pure.replayed);
            must(memo.asked.get() == 1);
            must(warm.walls == cold.walls);
            must(warm.charge.is_some() == cold.charge.is_some());
            // The memo is asked once for every pass.
            let again = compile_live_walls_in_view(&le, &event, &dock, &view);
            must(again.pure.replayed);
            must(memo.asked.get() == 2);
            must(again.walls == cold.walls);
            // The functions without a view give the same walls.
            must(compile_live_walls(&le, &event, &dock) == cold.walls);
            must(compile_live_walls_and_charge(&le, &event, &dock).0 == cold.walls);
        }
    }

    #[test]
    fn a_memo_of_another_text_or_of_a_wrong_form_is_not_replayed() {
        let le = live_at_clock();
        let dock = LiveDockContext::unit_open();
        let event = note_event("red, white, and blue");
        let cold = compile_live_walls_in_view(&le, &event, &dock, &MemoryView::without_memory());
        // Rows of a clean text stored under another text: a miss, so the closed
        // writing wall of this text is computed and present.
        let other = OneText {
            text: String::from("some other text"),
            rows: compile_writing_block("plain words"),
            asked: std::cell::Cell::new(0),
        };
        let view = MemoryView { memo: &other };
        let walls = compile_live_walls_in_view(&le, &event, &dock, &view);
        must(!walls.pure.replayed);
        must(walls.walls == cold.walls);
        // Rows of a wrong form stored under this very text: refused, computed.
        let wrong = OneText {
            text: cold.pure.input.clone(),
            rows: vec![AdmitWall::open("writing:no_oxford_comma")],
            asked: std::cell::Cell::new(0),
        };
        let view = MemoryView { memo: &wrong };
        let walls = compile_live_walls_in_view(&le, &event, &dock, &view);
        must(wrong.asked.get() == 1);
        must(!walls.pure.replayed);
        must(walls.walls == cold.walls);
        must(
            wall_closed(
                &walls.walls,
                &writing_wall_id(aep_admit::RULE_NO_OXFORD_COMMA),
            ) == Some(true),
        );
    }

    /// The rows of the writing family are what the memo of a node stores under the
    /// text alone. That holds only when nothing else feeds them: not the lattice the
    /// node runs, not the signer, not the port and not the clock. The rules of the
    /// family are compiled into the process, so they cannot change while it runs.
    #[test]
    fn the_writing_rows_follow_from_the_text_alone() {
        let other_lattice = "actions:\n  root:ping:\n    category: agent_action\n    parents: []\n    children: []\n    agent_permission: [\"someone\"]\n  other:act:\n    category: system_event\n    parents: [\"root:ping\"]\n    children: []\n    agent_permission: [\"*\"]\n";
        let mut second = match LiveEntry::from_yaml(other_lattice) {
            Ok(v) => v,
            Err(_) => std::process::abort(),
        };
        second.set_clock_ms(99_000_000);
        second.snapshot.event_rate = 9;
        let first = live_at_clock();
        let mut elsewhere = LiveDockContext::unit_open();
        elsewhere.agent_id = String::from("another-agent");
        elsewhere.docking_port = String::from("inference_engine");
        elsewhere.contract_id = String::from("another-contract");
        for note in ["plain words", "red, white, and blue", "first -- second"] {
            let event = note_event(note);
            let a = compile_live_walls_in_view(
                &first,
                &event,
                &LiveDockContext::unit_open(),
                &MemoryView::without_memory(),
            );
            let b = compile_live_walls_in_view(
                &second,
                &event,
                &elsewhere,
                &MemoryView::without_memory(),
            );
            must(a.pure.input == b.pure.input);
            must(a.pure.rows == b.pure.rows);
            must(a.pure.rows == compile_writing_block(&a.pure.input));
            // The other walls of the two passes differ, so the passes did differ.
            must(a.walls != b.walls);
        }
        // The rule table and the rule source are constants of the build.
        let rules: &'static [aep_admit::WritingRule] = aep_admit::WRITING_RULES;
        let source: &'static str = aep_admit::WRITING_GAP_SOURCE;
        must(!rules.is_empty() && !source.is_empty());
    }

    #[test]
    fn json_object_keys_are_scanned_and_empty_live_signer_closes() {
        let le = live_at_clock();
        let dock = LiveDockContext::unit_open();
        let key_smuggle = serde_json::json!({
            "action_path": "root:ping",
            "timestamp": 1000000,
            "payload": { "red, white, and blue": "clean" }
        });
        let walls = compile_live_walls(&le, &key_smuggle, &dock);
        must(wall_closed(&walls, &writing_wall_id(aep_admit::RULE_NO_OXFORD_COMMA)) == Some(true));

        let empty_signer = LiveDockContext::from_open_frame(
            "ex.dynaep.event",
            "",
            "sess-1",
            "inference_engine",
            "PM-DYNAEP-001",
        )
        .with_hub_permission(true);
        let binding = compile_agent_binding_wall(&note_event("clean"), &empty_signer);
        must(binding.closed);
        must(binding.id == WALL_FRAME_AGENT_BINDING);
    }

    #[test]
    fn live_dock_folds_covenant_and_active_lrp_walls() {
        let le = live_at_clock();
        let cov = match aep_covenant::parse_covenant(
            "covenant LiveCov {\n  forbid root:ping [hard];\n  permit root:other;\n}",
        ) {
            Ok(c) => c,
            Err(_) => std::process::abort(),
        };
        let dock = LiveDockContext::unit_open()
            .with_covenants(vec![cov])
            .with_active_lrps(vec![String::from("gdpr")]);
        let event = note_event("user@example.invalid");
        let walls = compile_live_walls(&le, &event, &dock);
        must(
            walls
                .iter()
                .any(|w| w.id == "covenant:LiveCov:forbid:root:ping" && w.closed),
        );
        must(
            walls
                .iter()
                .any(|w| w.id.starts_with("policy:gdpr:") && w.closed),
        );
    }

    #[test]
    fn per_agent_rate_wall_isolates_agent_b_from_agent_a_burst() {
        let mut le = live_at_clock();
        let key_a = aep_live_entry::session_rate_key(&le.snapshot.session_id, "agent-a");
        le.snapshot.event_rate_by_agent.insert(key_a, 11);
        le.snapshot.event_rate = 11;

        let ev_a = serde_json::json!({
            "type": "CUSTOM",
            "action_path": "action:write",
            "agent_id": "agent-a",
            "timestamp": 1000000,
            "payload": { "ok": true }
        });
        let mut dock_a = LiveDockContext::unit_open();
        dock_a.agent_id = String::from("agent-a");
        let walls_a = compile_live_walls(&le, &ev_a, &dock_a);
        must(wall_closed(&walls_a, "lattice.rate_limit") == Some(true));

        let ev_b = serde_json::json!({
            "type": "CUSTOM",
            "action_path": "action:write",
            "agent_id": "agent-b",
            "timestamp": 1000000,
            "payload": { "ok": true }
        });
        let mut dock_b = LiveDockContext::unit_open();
        dock_b.agent_id = String::from("agent-b");
        let walls_b = compile_live_walls(&le, &ev_b, &dock_b);
        must(wall_closed(&walls_b, "lattice.rate_limit") != Some(true));
    }
}
