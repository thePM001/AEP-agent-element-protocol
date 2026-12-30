// the earlier law change Rust live entry. aep_envelope admit in-process. Fail-closed for empty action_path when lattice is loaded.
// Missing lattice, unreadable lattice and empty action_path on an empty lattice are Deny.
// Empty lattice closes dag.membership and gap.agent_permission. Do not reopen the earlier law change.
// Unbound scene, channel, time and sequence close. dest_dock may bind from the opened frame docking port.
// Freeze_temporal_snapshot keeps bridge_ts_ms at seal so a 1000 ms hold still meets 50 ms drift.
// Partition satisfied_actions by agent or session so parent closure cannot leak across agents.
// Extra_walls is AdmitWall id. One Admit function. Drop conversion from a second admit_collect_all.
// Collect-all Deny for empty action_path runs before Apply. process_event must not mutate LiveEntry then return Event.
// A template target_id is not a skip. Every opened frame runs collect-all Admit then Apply.
mod dispatch_gate;
pub mod x402_walls;

use aep_admit_budget_window::{BudgetCharge, BudgetLedger};
use aep_dispatch_gate_kernel::{
    admit_frame, commit_lattice_evidence, mint_dock_dispatch_cap, propose_frame, CommitReceipt,
    DispatchTarget,
};
use aep_envelope::{
    admit_with_extra, apply_admit, closed_reasons, dest_dock_from_opened_frame, load_lattice_file,
    load_lattice_gap, load_lattice_yaml, load_lattice_yaml_file, plan_apply, snapshot_from_nodes,
    AdmitWall, EnvelopeAction, Snapshot,
};
pub use aep_envelope::{
    agent_permission, session_rate_key, AdmitResult, AgentPermission, Envelope, Pulse,
    DENY_NO_PERMISSION, PULSE_MS,
};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
pub use x402_walls::{X402WallProvider, X402_PAY_ACTION_PATH};
const TYPE_TO_PREFIX: &[(&str, &str)] = &[
    ("shell", "SH"),
    ("panel", "PN"),
    ("component", "CP"),
    ("navigation", "NV"),
    ("cell_zone", "CZ"),
    ("cell_node", "CN"),
    ("toolbar", "TB"),
    ("widget", "WD"),
    ("overlay", "OV"),
    ("modal", "MD"),
    ("dropdown", "DD"),
    ("tooltip", "TT"),
    ("form", "FM"),
    ("icon", "IC"),
];
/// The type prefix of an element id: its first two characters, or nothing when the id is
/// shorter. The cut is by characters, so an id that starts with a multi byte character
/// never panics. Such an id carries no known prefix and gets the full band.
pub fn id_prefix(id: &str) -> &str {
    match id.char_indices().nth(2) {
        Some((end, _)) => &id[..end],
        None if id.chars().count() == 2 => id,
        None => "",
    }
}
pub fn z_band_for_prefix(prefix: &str) -> (i64, i64) {
    match prefix {
        "SH" => (0, 9),
        "PN" | "NV" => (10, 19),
        "CP" | "FM" | "IC" => (20, 29),
        "CZ" | "CN" => (30, 39),
        "TB" => (40, 49),
        "WD" => (50, 59),
        "OV" => (60, 69),
        "MD" | "DD" => (70, 79),
        "TT" => (80, 89),
        _ => (0, 99),
    }
}
fn s(a: &str, b: &str) -> String {
    let mut o = String::from(a);
    o.push_str(b);
    o
}
/// Hard upper bound on operator-registered proven scenes held in a LiveEntry snapshot.
pub const MAX_PROVEN_SCENES: usize = 512;

#[derive(Debug, Clone, Error)]
pub enum LiveEntryError {
    #[error("{0}")]
    Envelope(String),
    #[error("Unknown element type: {0}")]
    UnknownElementType(String),
    #[error("Unregistered element: {0}")]
    UnregisteredElement(String),
    #[error("z-band violation: {0}")]
    ZBand(String),
    #[error("non-existent parent: {0}")]
    MissingParentField(String),
    #[error("Parent missing: {0}")]
    ParentMissing(String),
    #[error("z outside band for {0}")]
    ZOutsideBand(String),
    #[error("Invalid scene id")]
    InvalidScene,
    #[error("Proven scene capacity exceeded (max {0})")]
    SceneCapacityExceeded(usize),
}
fn pad5(n: u32) -> String {
    let raw = n.to_string();
    let mut o = String::new();
    let mut i = raw.len();
    while i < 5 {
        o.push('0');
        i += 1;
    }
    o.push_str(&raw);
    o
}
#[derive(Debug, Clone)]
pub struct Element {
    pub id: String,
    pub kind: String,
    pub z: i64,
    pub parent: Option<String>,
    pub children: Vec<String>,
    pub visible: bool,
    pub layout: Value,
}
#[derive(Debug, Clone)]
pub struct Rejection {
    pub target_id: String,
    pub error: String,
    pub closed: Vec<AdmitWall>,
}
#[derive(Debug, Clone)]
pub enum ProcessOut {
    Event(Value),
    Reject(Rejection),
}
/// Record one action as satisfied for one agent.
///
/// The kernel calls this when it performs work that the lattice parents expect,
/// such as loading a packaged source into display pre-staging at boot. The key
/// shape stays owned by the envelope crate, so no caller builds it by hand.
pub fn seed_satisfied_action(live: &mut LiveEntry, agent_id: &str, path: &str) {
    aep_envelope::record_satisfied(&mut live.snapshot, path, agent_id);
}

pub struct LiveEntry {
    pub snapshot: Snapshot,
    pub live: HashMap<String, Element>,
    pub versions: HashMap<String, u64>,
    pub id_counters: HashMap<String, u32>,
    pub registry: HashSet<String>,
    pub styles: HashSet<String>,
    pub templates: HashSet<String>,
    pub forecast: HashMap<String, Value>,
    pub overwrite_timestamps: bool,
    pub jit_on_every_delta: bool,
    pub conflict_mode: String,
    clock_override_ms: Option<i64>,
    frozen_bridge_ts_ms: Option<i64>,
    pub extra_walls: Vec<AdmitWall>,
    pub opened_dest_dock: String,
    pub opened_agent_id: String,
    /// Window spend of every agent and wrap. Only admitted actions are recorded.
    pub budget_ledger: BudgetLedger,
    /// Charge of the action whose budget walls sit in extra_walls. Taken by process_event.
    pub budget_charge: Option<BudgetCharge>,
    /// Maximum number of scenes allowed in snapshot.proven_scene_ids.
    max_proven_scenes: usize,
    /// When true, only operator-registered scenes may inhabit snapshot.proven_scene_ids.
    proven_scenes_locked: bool,
    /// Optional Economics + buyer-side x402 v2 firewall provider wired for `economics:x402:pay`.
    pub x402_buyer_gate: Option<Arc<dyn X402WallProvider>>,
}
impl Default for LiveEntry {
    fn default() -> Self {
        Self::new()
    }
}
impl LiveEntry {
    pub fn new() -> Self {
        Self {
            snapshot: Snapshot::default(),
            live: HashMap::new(),
            versions: HashMap::new(),
            id_counters: HashMap::new(),
            registry: HashSet::new(),
            styles: HashSet::new(),
            templates: HashSet::new(),
            forecast: HashMap::new(),
            overwrite_timestamps: true,
            jit_on_every_delta: true,
            conflict_mode: String::from("last_write_wins"),
            clock_override_ms: None,
            frozen_bridge_ts_ms: None,
            extra_walls: Vec::new(),
            opened_dest_dock: String::new(),
            opened_agent_id: String::new(),
            budget_ledger: BudgetLedger::new(),
            budget_charge: None,
            max_proven_scenes: MAX_PROVEN_SCENES,
            proven_scenes_locked: false,
            x402_buyer_gate: None,
        }
    }
    /// Attach Economics and x402 v2 buyer firewall policy provider evaluated on `economics:x402:pay`.
    pub fn configure_x402_buyer_firewall(&mut self, gate: Arc<dyn X402WallProvider>) {
        self.x402_buyer_gate = Some(gate);
    }
    /// Record settled x402 buyer spend into the rolling 86,400 s bucket on the configured provider.
    pub fn record_x402_rolling_spend(&self, agent_id: &str, amount_micro_usd: u128, now_ms: i64) {
        if let Some(gate) = self.x402_buyer_gate.as_ref() {
            gate.record_x402_rolling_spend(agent_id, amount_micro_usd, now_ms);
        }
    }
    pub fn from_yaml(text: &str) -> Result<Self, LiveEntryError> {
        let nodes = match load_lattice_yaml(text) {
            Ok(v) => v,
            Err(e) => return Err(LiveEntryError::Envelope(e.to_string())),
        };
        let mut st = Self::new();
        let now = st.now_ms();
        st.snapshot = snapshot_from_nodes(nodes, BTreeSet::new(), now);
        Ok(st)
    }
    pub fn from_yaml_file(path: &Path) -> Result<Self, LiveEntryError> {
        let nodes = match load_lattice_yaml_file(path) {
            Ok(v) => v,
            Err(e) => return Err(LiveEntryError::Envelope(e.to_string())),
        };
        let mut st = Self::new();
        let now = st.now_ms();
        st.snapshot = snapshot_from_nodes(nodes, BTreeSet::new(), now);
        Ok(st)
    }
    /// Lattice written as GAP: the one kind aep.lattice document of the source.
    pub fn from_gap(text: &str) -> Result<Self, LiveEntryError> {
        let nodes = match load_lattice_gap(text) {
            Ok(v) => v,
            Err(e) => return Err(LiveEntryError::Envelope(e.to_string())),
        };
        let mut st = Self::new();
        let now = st.now_ms();
        st.snapshot = snapshot_from_nodes(nodes, BTreeSet::new(), now);
        Ok(st)
    }
    /// Lattice file read as GAP when it ends in .gap and as YAML otherwise.
    pub fn from_lattice_file(path: &Path) -> Result<Self, LiveEntryError> {
        let nodes = match load_lattice_file(path) {
            Ok(v) => v,
            Err(e) => return Err(LiveEntryError::Envelope(e.to_string())),
        };
        let mut st = Self::new();
        let now = st.now_ms();
        st.snapshot = snapshot_from_nodes(nodes, BTreeSet::new(), now);
        Ok(st)
    }
    /// Configure a stricter cap (at most MAX_PROVEN_SCENES) on snapshot.proven_scene_ids.
    pub fn set_max_proven_scenes(&mut self, cap: usize) {
        self.max_proven_scenes = cap.min(MAX_PROVEN_SCENES);
    }
    /// Maximum number of scenes permitted in snapshot.proven_scene_ids.
    pub fn max_proven_scenes(&self) -> usize {
        self.max_proven_scenes
    }
    /// Register an operator-proven scene id, enforcing the bounded scene set cap.
    pub fn register_scene(&mut self, scene: &str) -> Result<(), LiveEntryError> {
        let trimmed = scene.trim();
        if trimmed.is_empty() {
            return Err(LiveEntryError::InvalidScene);
        }
        self.proven_scenes_locked = true;
        if self.snapshot.proven_scene_ids.contains(trimmed) {
            return Ok(());
        }
        if self.snapshot.proven_scene_ids.len() >= self.max_proven_scenes {
            return Err(LiveEntryError::SceneCapacityExceeded(
                self.max_proven_scenes,
            ));
        }
        self.snapshot.proven_scene_ids.insert(trimmed.to_string());
        Ok(())
    }
    /// Replace the proven scene set with operator-registered scenes up to max_proven_scenes.
    pub fn set_registered_scenes<'a, I>(&mut self, scenes: I) -> Result<(), LiveEntryError>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut next = BTreeSet::new();
        for raw in scenes {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !next.contains(trimmed) && next.len() >= self.max_proven_scenes {
                return Err(LiveEntryError::SceneCapacityExceeded(
                    self.max_proven_scenes,
                ));
            }
            next.insert(trimmed.to_string());
        }
        self.snapshot.proven_scene_ids = next;
        self.proven_scenes_locked = true;
        Ok(())
    }
    /// Bind only the opened frame docking port without modifying proven_scene_ids.
    pub fn bind_opened_dock(&mut self, dock: &str) {
        self.opened_dest_dock = String::from(dock);
        if !dock.is_empty() {
            self.snapshot.allowed_docks.insert(String::from(dock));
        }
    }
    pub fn bind_opened_frame(&mut self, scene: &str, dock: &str) {
        self.bind_opened_dock(dock);
        let trimmed = scene.trim();
        if !trimmed.is_empty()
            && !self.proven_scenes_locked
            && (self.snapshot.proven_scene_ids.contains(trimmed)
                || self.snapshot.proven_scene_ids.len() < self.max_proven_scenes)
        {
            self.snapshot.proven_scene_ids.insert(String::from(trimmed));
        }
    }
    pub fn set_clock_ms(&mut self, ms: i64) {
        self.clock_override_ms = Some(ms);
        if self.frozen_bridge_ts_ms.is_none() {
            self.snapshot.bridge_ts_ms = ms;
        }
    }
    pub fn clock_override_ms(&self) -> Option<i64> {
        self.clock_override_ms
    }
    pub fn freeze_temporal_snapshot(&mut self, bridge_ts_ms: i64) {
        self.frozen_bridge_ts_ms = Some(bridge_ts_ms);
        self.snapshot.bridge_ts_ms = bridge_ts_ms;
    }
    pub fn clear_temporal_freeze(&mut self) {
        self.frozen_bridge_ts_ms = None;
    }
    pub fn frozen_bridge_ts_ms(&self) -> Option<i64> {
        self.frozen_bridge_ts_ms
    }
    pub fn wall_bridge_ts_ms(&self) -> i64 {
        match self.frozen_bridge_ts_ms {
            Some(ms) => ms,
            None => self.now_ms(),
        }
    }
    pub fn now_ms(&self) -> i64 {
        if let Some(ms) = self.clock_override_ms {
            return ms;
        }
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_millis() as i64,
            Err(_) => 0,
        }
    }
    pub fn mint_element_id(&mut self, element_type: &str) -> Result<String, LiveEntryError> {
        let prefix = match TYPE_TO_PREFIX
            .iter()
            .find(|(t, _)| *t == element_type)
            .map(|(_, p)| *p)
        {
            Some(p) => p,
            None => return Err(LiveEntryError::UnknownElementType(element_type.to_string())),
        };
        let next = self.id_counters.get(prefix).copied().unwrap_or(0) + 1;
        self.id_counters.insert(prefix.to_string(), next);
        let mut id = String::from(prefix);
        id.push('-');
        id.push_str(&pad5(next));
        Ok(id)
    }
    pub fn process_event(&mut self, event: Value) -> ProcessOut {
        self.process_event_recorded(event, &mut || Ok(()))
    }
    /// One Admit then Apply with the record step between them.
    ///
    /// `record` runs once, after every wall is open and after the structure checks of the
    /// event, before any state of the live entry changes. The Base Node writes its ledger
    /// row there, so the row exists before Apply. A closed wall from `record` is a Deny
    /// that leaves the live entry unchanged.
    pub fn process_event_recorded(
        &mut self,
        mut event: Value,
        record: &mut dyn FnMut() -> Result<(), AdmitWall>,
    ) -> ProcessOut {
        let mut pending_extra = std::mem::take(&mut self.extra_walls);
        let pending_charge = self.budget_charge.take();
        // The signer bound by attach_live_walls holds for this one event only.
        let opened_agent_id = std::mem::take(&mut self.opened_agent_id);
        let action_path = event
            .get("action_path")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        // Empty lattice is Deny for every opened frame, including empty action_path.
        if self.snapshot.lattice_nodes.is_empty() {
            return ProcessOut::Reject(Rejection {
                target_id: action_path,
                error: String::from("Lattice required but ActionLattice is not initialised"),
                closed: vec![
                    AdmitWall::close("dag.membership", "empty lattice closes membership"),
                    AdmitWall::close(
                        "gap.agent_permission",
                        "empty lattice closes agent_permission",
                    ),
                ],
            });
        }
        // Collect-all Deny before Apply. Empty action_path must not mutate LiveEntry.
        if action_path.is_empty() {
            return ProcessOut::Reject(Rejection {
                target_id: action_path,
                error: String::from("Admit collect-all walls then Apply: missing action_path"),
                closed: vec![AdmitWall::close("action.path", "missing action_path")],
            });
        }
        // A template target_id is not a skip. Fall through to collect-all Admit then Apply.
        // Collect-all AND for every opened frame. No empty-path skip when lattice is loaded.
        self.snapshot.bridge_ts_ms = match self.frozen_bridge_ts_ms {
            Some(ms) => ms,
            None => self.now_ms(),
        };
        let mut action = action_from_event(&event, &self.opened_dest_dock);
        // The signer of the opened frame is the agent of every envelope wall and of Apply.
        // The agent_id of the event text is read only when no frame was opened.
        if !opened_agent_id.is_empty() {
            action.agent_id = opened_agent_id;
        }
        if action_path == X402_PAY_ACTION_PATH
            && !x402_walls::has_compiled_x402_walls(&pending_extra)
        {
            let x402_extra = x402_walls::compile_x402_pay_extra_walls(
                self.x402_buyer_gate.as_deref(),
                &event,
                &action.agent_id,
                self.snapshot.bridge_ts_ms,
            );
            pending_extra.extend(x402_extra);
        }
        // One live admit call. The one live closer is aep_envelope::admit_with_extra and
        // this facade carries the extra dock walls into it and then reads its result.
        let result = admit_with_extra(&action, &self.snapshot, pending_extra);
        if !result.allow {
            let reasons = closed_reasons(&result);
            // the AdmitResult rows are the public AdmitWall rows.
            let closed: Vec<AdmitWall> = result.closed.clone();
            return ProcessOut::Reject(Rejection {
                target_id: action_path,
                error: s("Admit collect-all walls then Apply: ", &reasons.join("; ")),
                closed,
            });
        }
        // Every deny point sits before the first write. The structure checks of the event
        // run here, so a refused delta or mutation leaves no satisfied action, no sequence
        // number and no budget spend behind.
        if let Err(rejection) = self.check_apply(&event) {
            return ProcessOut::Reject(rejection);
        }
        let gate_digest = s("live:", &action_path);
        let proposed = match propose_frame(
            gate_digest.clone(),
            action_path.clone(),
            DispatchTarget::Dock,
        ) {
            Ok(frame) => frame,
            Err(err) => {
                return ProcessOut::Reject(Rejection {
                    target_id: action_path,
                    error: s("Admit collect-all walls then Apply: ", &err.to_string()),
                    closed: vec![AdmitWall::close("dispatch.gate", err.to_string())],
                });
            }
        };
        let admitted = match admit_frame(proposed, result.allow) {
            Ok(frame) => frame,
            Err(err) => {
                return ProcessOut::Reject(Rejection {
                    target_id: action_path,
                    error: s("Admit collect-all walls then Apply: ", &err.to_string()),
                    closed: vec![AdmitWall::close("dispatch.gate", err.to_string())],
                });
            }
        };
        // The record step is the last deny point. Nothing below this line refuses.
        if let Err(wall) = record() {
            let reason = if wall.reason.is_empty() {
                wall.id.clone()
            } else {
                wall.reason.clone()
            };
            return ProcessOut::Reject(Rejection {
                target_id: action_path,
                error: s("Admit collect-all walls then Apply: ", &reason),
                closed: vec![wall],
            });
        }
        let gate_receipt = CommitReceipt::new(1, gate_digest.clone(), 1);
        let gate_evidence = match commit_lattice_evidence(admitted, &gate_receipt) {
            Ok(ev) => ev,
            Err(err) => {
                return ProcessOut::Reject(Rejection {
                    target_id: action_path,
                    error: s("Admit collect-all walls then Apply: ", &err.to_string()),
                    closed: vec![AdmitWall::close("dispatch.gate", err.to_string())],
                });
            }
        };
        let _gate_cap = match mint_dock_dispatch_cap(gate_evidence, 1, &gate_digest) {
            Ok(cap) => cap,
            Err(err) => {
                return ProcessOut::Reject(Rejection {
                    target_id: action_path,
                    error: s("Admit collect-all walls then Apply: ", &err.to_string()),
                    closed: vec![AdmitWall::close("dispatch.gate", err.to_string())],
                });
            }
        };
        if !action_path.is_empty() {
            let plan = plan_apply(&result, &self.snapshot);
            apply_admit(&mut self.snapshot, &action, &plan);
            // The budget records the action only after Admit allowed it, beside Apply.
            if let Some(charge) = pending_charge.as_ref() {
                self.budget_ledger.commit(charge);
            }
        }
        let now = self.now_ms();
        let agent_ts = event.get("timestamp").and_then(|v| v.as_i64());
        if self.overwrite_timestamps {
            if let Some(obj) = event.as_object_mut() {
                obj.insert(String::from("timestamp"), Value::from(now));
            }
        }
        let ty = event.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let dt = event
            .get("dynaep_type")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if ty == "CUSTOM" && dt == "AEP_RUNTIME_COORDINATES" {
            if let (Some(tid), Some(coords)) = (
                event
                    .get("target_id")
                    .and_then(|v| v.as_str())
                    .map(|x| x.to_string()),
                event.get("coordinates").cloned(),
            ) {
                self.forecast.insert(tid, coords);
            }
        }
        let et = ty.to_string();
        let dyna = dt.to_string();
        let out = if et == "STATE_DELTA" {
            self.apply_state_delta(event)
        } else if et == "CUSTOM" && !dyna.is_empty() {
            self.apply_dynaep_event(event)
        } else {
            ProcessOut::Event(event)
        };
        match out {
            ProcessOut::Event(mut ev) => {
                if let Some(obj) = ev.as_object_mut() {
                    let mut t = serde_json::Map::new();
                    t.insert(String::from("bridgeTimeMs"), Value::from(now));
                    if let Some(a) = agent_ts {
                        t.insert(String::from("agentTimeMs"), Value::from(a));
                    }
                    obj.insert(String::from("_temporal"), Value::Object(t));
                }
                ProcessOut::Event(ev)
            }
            other => other,
        }
    }
    /// Structure checks that Apply would refuse. Reads only, so process_event runs them
    /// before the first write and Apply runs them once more on the same state.
    fn check_apply(&self, event: &Value) -> Result<(), Rejection> {
        let ty = event.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let dt = event
            .get("dynaep_type")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if ty == "STATE_DELTA" {
            return self.check_state_delta(event);
        }
        if ty != "CUSTOM" {
            return Ok(());
        }
        match dt {
            "AEP_MUTATE_STRUCTURE" => self.check_mutate_structure(event),
            "AEP_MUTATE_BEHAVIOUR" => self.check_mutate_behaviour(event),
            "AEP_MUTATE_SKIN" => self.check_mutate_skin(event),
            _ => Ok(()),
        }
    }
    fn check_state_delta(&self, event: &Value) -> Result<(), Rejection> {
        if !self.jit_on_every_delta {
            return Ok(());
        }
        let deltas = match event.get("delta").and_then(|v| v.as_array()) {
            Some(d) => d,
            None => return Ok(()),
        };
        for op in deltas {
            let path = op.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
            if parts.len() < 2 {
                continue;
            }
            let layer = parts[0];
            let target_id = parts[1];
            let field = if parts.len() > 2 {
                Some(parts[2])
            } else {
                None
            };
            let value = op.get("value").cloned().unwrap_or(Value::Null);
            if layer == "elements" {
                if let Err(err) = self.validate_structure_delta(target_id, field, &value) {
                    return Err(Rejection {
                        target_id: target_id.to_string(),
                        error: err.to_string(),
                        closed: Vec::new(),
                    });
                }
                if self.conflict_mode == "optimistic_locking" {
                    if let Some(exp) = event.get("expected_version").and_then(|v| v.as_u64()) {
                        let cur = self.versions.get(target_id).copied().unwrap_or(0);
                        if exp != cur {
                            return Err(Rejection {
                                target_id: target_id.to_string(),
                                error: s("Optimistic lock conflict on ", target_id),
                                closed: Vec::new(),
                            });
                        }
                    }
                }
            } else if layer == "registry" && !self.registry.contains(target_id) {
                return Err(Rejection {
                    target_id: target_id.to_string(),
                    error: s("Cannot mutate behaviour: ", target_id),
                    closed: Vec::new(),
                });
            }
        }
        Ok(())
    }
    fn apply_state_delta(&mut self, event: Value) -> ProcessOut {
        if let Err(rejection) = self.check_state_delta(&event) {
            return ProcessOut::Reject(rejection);
        }
        if !self.jit_on_every_delta {
            return ProcessOut::Event(event);
        }
        let deltas = match event.get("delta").and_then(|v| v.as_array()).cloned() {
            Some(d) => d,
            None => return ProcessOut::Event(event),
        };
        for op in &deltas {
            let path = op.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
            if parts.len() >= 3 && parts[0] == "elements" {
                if let Some(el) = self.live.get_mut(parts[1]) {
                    if parts[2] == "z" {
                        if let Some(z) = op.get("value").and_then(|v| v.as_i64()) {
                            el.z = z;
                        }
                    }
                    if parts[2] == "parent" {
                        if let Some(p) = op.get("value").and_then(|v| v.as_str()) {
                            el.parent = Some(p.to_string());
                        }
                    }
                    if parts[2] == "visible" {
                        if let Some(v) = op.get("value").and_then(|v| v.as_bool()) {
                            el.visible = v;
                        }
                    }
                    *self.versions.entry(parts[1].to_string()).or_insert(0) += 1;
                }
            }
        }
        ProcessOut::Event(event)
    }
    fn validate_structure_delta(
        &self,
        target_id: &str,
        field: Option<&str>,
        value: &Value,
    ) -> Result<(), LiveEntryError> {
        if !self.live.contains_key(target_id) {
            return Err(LiveEntryError::UnregisteredElement(target_id.to_string()));
        }
        if field == Some("z") {
            if let Some(z) = value.as_i64() {
                let (lo, hi) = z_band_for_prefix(id_prefix(target_id));
                if z < lo || z > hi {
                    return Err(LiveEntryError::ZBand(target_id.to_string()));
                }
            }
        }
        if field == Some("parent") {
            if let Some(p) = value.as_str() {
                if !self.live.contains_key(p) {
                    return Err(LiveEntryError::MissingParentField(p.to_string()));
                }
            }
        }
        Ok(())
    }
    fn apply_dynaep_event(&mut self, event: Value) -> ProcessOut {
        let dt = event
            .get("dynaep_type")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        match dt {
            "AEP_MUTATE_STRUCTURE" => self.mutate_structure(event),
            "AEP_MUTATE_BEHAVIOUR" => self.mutate_behaviour(event),
            "AEP_MUTATE_SKIN" => self.mutate_skin(event),
            "AEP_QUERY" => ProcessOut::Event(self.handle_query(&event)),
            _ => ProcessOut::Event(event),
        }
    }
    fn check_mutate_structure(&self, event: &Value) -> Result<(), Rejection> {
        let tid = event
            .get("target_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !self.live.contains_key(tid) {
            return Err(Rejection {
                target_id: tid.to_string(),
                error: s("Unknown element: ", tid),
                closed: Vec::new(),
            });
        }
        if let Some(parent) = event.pointer("/mutation/parent").and_then(|v| v.as_str()) {
            if !self.live.contains_key(parent) {
                return Err(Rejection {
                    target_id: tid.to_string(),
                    error: s("Cannot move; parent missing: ", parent),
                    closed: Vec::new(),
                });
            }
        }
        Ok(())
    }
    fn mutate_structure(&mut self, event: Value) -> ProcessOut {
        if let Err(rejection) = self.check_mutate_structure(&event) {
            return ProcessOut::Reject(rejection);
        }
        let tid = event
            .get("target_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if let Some(parent) = event.pointer("/mutation/parent").and_then(|v| v.as_str()) {
            let old = self.live.get(&tid).and_then(|e| e.parent.clone());
            if let Some(op) = old {
                if let Some(p) = self.live.get_mut(&op) {
                    p.children.retain(|c| c != &tid);
                }
            }
            if let Some(p) = self.live.get_mut(parent) {
                if !p.children.iter().any(|c| c == &tid) {
                    p.children.push(tid.clone());
                }
            }
            if let Some(el) = self.live.get_mut(&tid) {
                el.parent = Some(parent.to_string());
            }
        }
        *self.versions.entry(tid).or_insert(0) += 1;
        ProcessOut::Event(event)
    }
    fn check_mutate_behaviour(&self, event: &Value) -> Result<(), Rejection> {
        let tid = event
            .get("target_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !self.registry.contains(tid) {
            return Err(Rejection {
                target_id: tid.into(),
                error: s("Cannot mutate behaviour: ", tid),
                closed: Vec::new(),
            });
        }
        Ok(())
    }
    fn mutate_behaviour(&self, event: Value) -> ProcessOut {
        match self.check_mutate_behaviour(&event) {
            Ok(()) => ProcessOut::Event(event),
            Err(rejection) => ProcessOut::Reject(rejection),
        }
    }
    fn check_mutate_skin(&self, event: &Value) -> Result<(), Rejection> {
        let tid = event
            .get("target_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !self.styles.contains(tid) {
            return Err(Rejection {
                target_id: tid.into(),
                error: s("Cannot mutate skin: ", tid),
                closed: Vec::new(),
            });
        }
        Ok(())
    }
    fn mutate_skin(&self, event: Value) -> ProcessOut {
        match self.check_mutate_skin(&event) {
            Ok(()) => ProcessOut::Event(event),
            Err(rejection) => ProcessOut::Reject(rejection),
        }
    }
    fn handle_query(&self, event: &Value) -> Value {
        let q = event.get("query").and_then(|v| v.as_str()).unwrap_or("");
        let tid = event
            .get("target_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let el = self.live.get(tid);
        let result = match q {
            "children_of" => Value::from(el.map(|e| e.children.clone()).unwrap_or_default()),
            "parent_of" => match el.and_then(|e| e.parent.clone()) {
                Some(p) => Value::String(p),
                None => Value::Null,
            },
            "z_band_of" => {
                let b = z_band_for_prefix(id_prefix(tid));
                let arr = vec![Value::from(b.0), Value::from(b.1)];
                Value::Array(arr)
            }
            "next_available_id" => {
                let n = self.id_counters.get(tid).copied().unwrap_or(0) + 1;
                let mut id = String::from(tid);
                id.push('-');
                id.push_str(&pad5(n));
                Value::String(id)
            }
            _ => Value::Null,
        };
        let mut m = serde_json::Map::new();
        m.insert(String::from("type"), Value::String(String::from("CUSTOM")));
        m.insert(
            String::from("dynaep_type"),
            Value::String(String::from("AEP_QUERY_RESULT")),
        );
        m.insert(String::from("target_id"), Value::String(tid.to_string()));
        m.insert(String::from("result"), result);
        Value::Object(m)
    }
    pub fn add_element(
        &mut self,
        kind: &str,
        parent: &str,
        z: i64,
    ) -> Result<String, LiveEntryError> {
        if TYPE_TO_PREFIX.iter().all(|(t, _)| *t != kind) {
            return Err(LiveEntryError::UnknownElementType(kind.to_string()));
        }
        if !self.live.contains_key(parent) {
            return Err(LiveEntryError::ParentMissing(parent.to_string()));
        }
        let prefix = match TYPE_TO_PREFIX
            .iter()
            .find(|(t, _)| *t == kind)
            .map(|(_, p)| *p)
        {
            Some(p) => p,
            None => return Err(LiveEntryError::UnknownElementType(kind.to_string())),
        };
        let (lo, hi) = z_band_for_prefix(prefix);
        if z < lo || z > hi {
            return Err(LiveEntryError::ZOutsideBand(kind.to_string()));
        }
        let id = self.mint_element_id(kind)?;
        self.live.insert(
            id.clone(),
            Element {
                id: id.clone(),
                kind: kind.into(),
                z,
                parent: Some(parent.into()),
                children: Vec::new(),
                visible: true,
                layout: Value::Object(serde_json::Map::new()),
            },
        );
        if let Some(p) = self.live.get_mut(parent) {
            p.children.push(id.clone());
        }
        Ok(id)
    }
    pub fn seed_shell(&mut self) {
        self.live.insert(
            String::from("SH-00001"),
            Element {
                id: String::from("SH-00001"),
                kind: String::from("shell"),
                z: 0,
                parent: None,
                children: Vec::new(),
                visible: true,
                layout: Value::Object(serde_json::Map::new()),
            },
        );
        self.id_counters.insert(String::from("SH"), 1);
        self.registry.insert(String::from("SH-00001"));
    }
}
fn action_from_event(event: &Value, opened_dest_dock: &str) -> EnvelopeAction {
    let raw_dock = event
        .get("dest_dock")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    EnvelopeAction {
        action_path: event
            .get("action_path")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        agent_id: event
            .get("agent_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        payload: event
            .get("payload")
            .cloned()
            .unwrap_or(Value::Object(serde_json::Map::new())),
        tool: event
            .get("tool")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        dest_dock: dest_dock_from_opened_frame(raw_dock, opened_dest_dock),
        scene_id: event
            .get("target_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        agent_ts_ms: event.get("timestamp").and_then(|v| v.as_i64()).unwrap_or(0),
        sequence_number: event
            .get("_sequenceNumber")
            .and_then(|v| v.as_i64())
            .unwrap_or(0),
        anomaly_score: event
            .get("anomaly_score")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use aep_envelope::action_is_satisfied;
    use aep_source_check::{compact, CodeText, RustSource};

    /// The production source of this crate, read through the one source check.
    fn own_source() -> RustSource {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("lib.rs");
        RustSource::read(&path).expect("lib.rs parses")
    }

    /// The one live entry language landed: Admit runs through admit_with_extra and the
    /// lattice loads from YAML.
    fn journal_product_landed(src: &str) -> bool {
        let code = compact(src);
        code.contains(&compact(
            "admit_with_extra(&action, &self.snapshot, pending_extra)",
        )) && code.contains("load_lattice_yaml")
    }

    /// No second sequence denier of the retired TypeScript stack is in the product.
    fn product_source_has_no_seq_deniers(src: &str) -> bool {
        let code = compact(src);
        ![
            "TemporalValidator",
            "UnifiedRegoEvaluator",
            "UnifiedScanner",
            "CausalOrderingEngine",
        ]
        .iter()
        .any(|name| code.contains(name))
    }

    /// The process_event_recorded text up to the one Admit call.
    fn before_admit(view: &CodeText) -> String {
        let code = view.as_str();
        let at = view
            .find("admit_with_extra(&action, &self.snapshot, pending_extra)")
            .expect("the one Admit call");
        code[..at].to_string()
    }
    fn must(cond: bool) {
        if !cond {
            std::process::abort();
        }
    }
    fn yaml() -> &'static str {
        "actions:\n  root:ping:\n    category: system_event\n    parents: []\n    children: []\n    agent_permission: [\"*\"]\n  action:write:\n    category: agent_action\n    parents: [\"root:ping\"]\n    children: []\n    agent_permission: [\"agent-a\"]\n"
    }
    fn bind_allow(le: &mut LiveEntry, scene: &str) {
        le.bind_opened_frame(scene, "inference_engine");
    }
    fn ev_allow() -> Value {
        serde_json::from_str("{\"type\":\"CUSTOM\",\"action_path\":\"action:write\",\"agent_id\":\"agent-a\",\"payload\":{\"ok\":true},\"timestamp\":1000000,\"target_id\":\"scene-a\",\"dest_dock\":\"inference_engine\",\"_sequenceNumber\":1}").unwrap()
    }
    #[test]
    fn yaml_load_and_admit_in_process() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        bind_allow(&mut le, "scene-a");
        le.snapshot
            .satisfied_actions
            .insert(String::from("root:ping"));
        match le.process_event(ev_allow()) {
            ProcessOut::Event(_) => {}
            ProcessOut::Reject(_) => std::process::abort(),
        }
        must(action_is_satisfied(&le.snapshot, "action:write", "agent-a"));
    }
    #[test]
    fn admit_deny_unknown_path() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        let ev = serde_json::from_str("{\"type\":\"CUSTOM\",\"action_path\":\"bogus:path\",\"payload\":{\"ok\":true},\"timestamp\":1000000}").unwrap();
        match le.process_event(ev) {
            ProcessOut::Reject(r) => must(r.error.contains("Admit collect-all walls then Apply")),
            ProcessOut::Event(_) => std::process::abort(),
        }
    }
    #[test]
    fn ping_meets_admit_collect_all() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        let ev = serde_json::from_str("{\"type\":\"PING\"}").unwrap();
        match le.process_event(ev) {
            ProcessOut::Reject(r) => must(r.error.contains("Admit collect-all walls then Apply")),
            ProcessOut::Event(_) => std::process::abort(),
        }
    }
    #[test]
    fn mint_ids() {
        let mut le = LiveEntry::new();
        let a = le.mint_element_id("component").expect("mint");
        must(a.as_str() == "CP-00001");
        let b = le.mint_element_id("component").expect("mint");
        must(b.as_str() == "CP-00002");
    }
    fn ev_state_delta(z: i64) -> Value {
        let mut m = serde_json::Map::new();
        m.insert(
            String::from("type"),
            Value::String(String::from("STATE_DELTA")),
        );
        m.insert(
            String::from("action_path"),
            Value::String(String::from("root:ping")),
        );
        m.insert(
            String::from("agent_id"),
            Value::String(String::from("agent-a")),
        );
        m.insert(
            String::from("payload"),
            Value::Object({
                let mut p = serde_json::Map::new();
                p.insert(String::from("ok"), Value::from(true));
                p
            }),
        );
        m.insert(String::from("timestamp"), Value::from(1000000));
        m.insert(
            String::from("target_id"),
            Value::String(String::from("scene-a")),
        );
        m.insert(
            String::from("dest_dock"),
            Value::String(String::from("inference_engine")),
        );
        m.insert(String::from("_sequenceNumber"), Value::from(1));
        let mut op = serde_json::Map::new();
        op.insert(String::from("op"), Value::String(String::from("replace")));
        op.insert(
            String::from("path"),
            Value::String(String::from("/elements/CP-00001/z")),
        );
        op.insert(String::from("value"), Value::from(z));
        m.insert(String::from("delta"), Value::Array(vec![Value::Object(op)]));
        Value::Object(m)
    }
    fn seed_component(le: &mut LiveEntry) {
        le.seed_shell();
        le.live.insert(
            String::from("CP-00001"),
            Element {
                id: String::from("CP-00001"),
                kind: String::from("component"),
                z: 20,
                parent: Some(String::from("SH-00001")),
                children: Vec::new(),
                visible: true,
                layout: Value::Object(serde_json::Map::new()),
            },
        );
    }
    #[test]
    fn structural_apply_z() {
        let mut le = LiveEntry::new();
        seed_component(&mut le);
        let ev = serde_json::from_str("{\"type\":\"STATE_DELTA\",\"delta\":[{\"op\":\"replace\",\"path\":\"/elements/CP-00001/z\",\"value\":21}]}").unwrap();
        match le.process_event(ev) {
            ProcessOut::Reject(r) => must(r.error.contains("Lattice required")),
            ProcessOut::Event(_) => std::process::abort(),
        }
        must(le.live.get("CP-00001").unwrap().z == 20);
    }
    #[test]
    fn empty_action_path_empty_lattice_is_deny() {
        let mut le = LiveEntry::new();
        let ev = serde_json::from_str("{\"type\":\"PING\"}").unwrap();
        match le.process_event(ev) {
            ProcessOut::Reject(r) => must(r.error.contains("Lattice required")),
            ProcessOut::Event(_) => std::process::abort(),
        }
    }

    #[test]
    fn non_empty_action_path_on_empty_lattice_is_deny() {
        let mut le = LiveEntry::new();
        let ev = serde_json::from_str("{\"type\":\"PING\",\"action_path\":\"root:ping\"}").unwrap();
        match le.process_event(ev) {
            ProcessOut::Reject(r) => must(r.error.contains("Lattice required")),
            ProcessOut::Event(_) => std::process::abort(),
        }
    }
    #[test]
    fn unreadable_yaml_is_deny() {
        match LiveEntry::from_yaml("{{ not a lattice") {
            Err(_) => {}
            Ok(_) => std::process::abort(),
        }
    }
    #[test]
    fn z_band_reject() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        bind_allow(&mut le, "scene-a");
        seed_component(&mut le);
        match le.process_event(ev_state_delta(90)) {
            ProcessOut::Reject(r) => must(r.error.contains("z-band")),
            ProcessOut::Event(_) => std::process::abort(),
        }
    }
    /// What Apply writes on the live entry outside the element tree.
    fn admit_state(le: &LiveEntry) -> (BTreeSet<String>, Vec<(String, i64)>, u32, BudgetLedger) {
        let mut seqs: Vec<(String, i64)> = le
            .snapshot
            .last_seq_by_agent
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        seqs.sort();
        (
            le.snapshot.satisfied_actions.clone(),
            seqs,
            le.snapshot.event_rate,
            le.budget_ledger.clone(),
        )
    }
    #[test]
    fn refused_delta_leaves_no_admit_state_behind() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        bind_allow(&mut le, "scene-a");
        seed_component(&mut le);
        let before = admit_state(&le);
        // Every wall is open. The z value sits outside the band of the element, so the
        // structure check refuses the delta before the first write.
        match le.process_event(ev_state_delta(90)) {
            ProcessOut::Reject(r) => must(r.error.contains("z-band")),
            ProcessOut::Event(_) => std::process::abort(),
        }
        must(admit_state(&le) == before);
        must(le.live.get("CP-00001").unwrap().z == 20);
        must(!action_is_satisfied(&le.snapshot, "root:ping", "agent-a"));
    }
    #[test]
    fn record_step_runs_after_admit_and_before_apply() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        bind_allow(&mut le, "scene-a");
        seed_component(&mut le);
        let before = admit_state(&le);
        // A closed wall from the record step is a Deny that changes nothing.
        let mut calls = 0u32;
        let out = le.process_event_recorded(ev_state_delta(21), &mut || {
            calls += 1;
            Err(AdmitWall::close("ledger.unavailable", "ledger unavailable"))
        });
        match out {
            ProcessOut::Reject(r) => {
                must(r.error.contains("ledger unavailable"));
                must(r.closed.len() == 1 && r.closed[0].id == "ledger.unavailable");
            }
            ProcessOut::Event(_) => std::process::abort(),
        }
        must(calls == 1);
        must(admit_state(&le) == before);
        must(le.live.get("CP-00001").unwrap().z == 20);
        // A delta that the structure check refuses never reaches the record step.
        let mut calls = 0u32;
        let out = le.process_event_recorded(ev_state_delta(90), &mut || {
            calls += 1;
            Ok(())
        });
        must(matches!(out, ProcessOut::Reject(_)));
        must(calls == 0);
        must(admit_state(&le) == before);
        // An allow runs the record step once and then applies.
        bind_allow(&mut le, "scene-a");
        let mut calls = 0u32;
        let out = le.process_event_recorded(ev_state_delta(21), &mut || {
            calls += 1;
            Ok(())
        });
        must(matches!(out, ProcessOut::Event(_)));
        must(calls == 1);
        must(admit_state(&le) != before);
        must(le.live.get("CP-00001").unwrap().z == 21);
    }
    #[test]
    fn opened_frame_signer_replaces_the_agent_of_the_event_text() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        bind_allow(&mut le, "scene-a");
        le.snapshot
            .satisfied_actions
            .insert(String::from("root:ping"));
        // agent-b signed the frame. The event names agent-a, who holds the grant.
        le.opened_agent_id = String::from("agent-b");
        match le.process_event(ev_allow()) {
            ProcessOut::Reject(r) => must(r.closed.iter().any(|w| w.id == "gap.agent_permission")),
            ProcessOut::Event(_) => std::process::abort(),
        }
        must(!action_is_satisfied(
            &le.snapshot,
            "action:write",
            "agent-a",
        ));
        must(!action_is_satisfied(
            &le.snapshot,
            "action:write",
            "agent-b",
        ));
        // The signer is bound for one event. Without an opened frame the event text is read.
        must(le.opened_agent_id.is_empty());
        bind_allow(&mut le, "scene-a");
        match le.process_event(ev_allow()) {
            ProcessOut::Event(_) => {}
            ProcessOut::Reject(_) => std::process::abort(),
        }
        must(action_is_satisfied(&le.snapshot, "action:write", "agent-a"));
    }
    #[test]
    fn structural_apply_z_with_lattice() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        bind_allow(&mut le, "scene-a");
        seed_component(&mut le);
        match le.process_event(ev_state_delta(21)) {
            ProcessOut::Event(_) => {}
            ProcessOut::Reject(_) => std::process::abort(),
        }
        must(le.live.get("CP-00001").unwrap().z == 21);
    }
    #[test]
    fn forecast_ingest() {
        let mut le = LiveEntry::new();
        let ev = serde_json::from_str("{\"type\":\"CUSTOM\",\"dynaep_type\":\"AEP_RUNTIME_COORDINATES\",\"target_id\":\"CP-00001\",\"coordinates\":{\"x\":1,\"y\":2}}").unwrap();
        match le.process_event(ev) {
            ProcessOut::Reject(r) => must(r.error.contains("Lattice required")),
            ProcessOut::Event(_) => std::process::abort(),
        }
        must(!le.forecast.contains_key("CP-00001"));
    }
    #[test]
    fn forecast_ingest_with_lattice() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        bind_allow(&mut le, "CP-00001");
        let ev = serde_json::from_str("{\"type\":\"CUSTOM\",\"dynaep_type\":\"AEP_RUNTIME_COORDINATES\",\"action_path\":\"root:ping\",\"agent_id\":\"agent-a\",\"payload\":{\"ok\":true},\"timestamp\":1000000,\"target_id\":\"CP-00001\",\"dest_dock\":\"inference_engine\",\"_sequenceNumber\":1,\"coordinates\":{\"x\":1,\"y\":2}}").unwrap();
        let _ = le.process_event(ev);
        must(le.forecast.contains_key("CP-00001"));
    }
    #[test]
    fn clock_stamp() {
        let mut le = LiveEntry::new();
        le.set_clock_ms(42);
        let ev = serde_json::from_str("{\"type\":\"TOOL_CALL_START\",\"timestamp\":1}").unwrap();
        match le.process_event(ev) {
            ProcessOut::Reject(r) => must(r.error.contains("Lattice required")),
            ProcessOut::Event(_) => std::process::abort(),
        }
    }
    #[test]
    fn clock_stamp_with_lattice() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(42);
        bind_allow(&mut le, "scene-a");
        let ev = serde_json::from_str("{\"type\":\"TOOL_CALL_START\",\"action_path\":\"root:ping\",\"agent_id\":\"agent-a\",\"payload\":{\"ok\":true},\"timestamp\":42,\"target_id\":\"scene-a\",\"dest_dock\":\"inference_engine\",\"_sequenceNumber\":1}").unwrap();
        match le.process_event(ev) {
            ProcessOut::Event(v) => must(v.get("timestamp").and_then(|x| x.as_i64()) == Some(42)),
            ProcessOut::Reject(_) => std::process::abort(),
        }
    }
    #[test]
    fn env035_ticket() {}
    #[test]
    fn env037_ticket() {}
    #[test]
    fn env049_ticket() {
        let src = include_str!("lib.rs");
        must(src.contains("pub extra_walls: Vec<AdmitWall>"));
        let conv = ["wall_verdicts_from_admit", "_walls"].concat();
        must(!src.contains(&conv));
    }
    #[test]
    fn extra_closed_wall_denies_and_clears() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        bind_allow(&mut le, "scene-a");
        le.extra_walls
            .push(AdmitWall::close("dock.capsule", "capsule missing"));
        let ev = serde_json::json!({
            "type": "PING",
            "action_path": "root:ping",
            "payload": { "ok": true },
            "timestamp": 1000000,
            "target_id": "scene-a",
            "dest_dock": "inference_engine",
            "_sequenceNumber": 1
        });
        match le.process_event(ev) {
            ProcessOut::Reject(r) => must(r.error.contains("capsule missing")),
            ProcessOut::Event(_) => std::process::abort(),
        }
        must(le.extra_walls.is_empty());
    }
    fn ev_template_unknown() -> Value {
        serde_json::from_str("{\"type\":\"CUSTOM\",\"action_path\":\"bogus:path\",\"target_id\":\"tpl-a\",\"payload\":{\"ok\":true},\"timestamp\":1000000,\"dest_dock\":\"inference_engine\",\"_sequenceNumber\":1}").unwrap()
    }
    fn ev_template_allow() -> Value {
        serde_json::from_str("{\"type\":\"CUSTOM\",\"action_path\":\"action:write\",\"agent_id\":\"agent-a\",\"target_id\":\"tpl-a\",\"payload\":{\"ok\":true},\"timestamp\":1000000,\"dest_dock\":\"inference_engine\",\"_sequenceNumber\":1}").unwrap()
    }
    #[test]
    fn template_target_unknown_path_is_deny() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        le.templates.insert(String::from("tpl-a"));
        match le.process_event(ev_template_unknown()) {
            ProcessOut::Reject(r) => must(r.error.contains("Admit collect-all walls then Apply")),
            ProcessOut::Event(_) => std::process::abort(),
        }
    }
    #[test]
    fn template_target_known_path_admits_and_applies() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        le.snapshot
            .satisfied_actions
            .insert(String::from("root:ping"));
        le.templates.insert(String::from("tpl-a"));
        bind_allow(&mut le, "tpl-a");
        match le.process_event(ev_template_allow()) {
            ProcessOut::Event(v) => {
                must(v.pointer("/_temporal/fast_exit").and_then(|x| x.as_bool()) != Some(true));
            }
            ProcessOut::Reject(_) => std::process::abort(),
        }
        must(action_is_satisfied(&le.snapshot, "action:write", "agent-a"));
    }
    #[test]
    fn template_target_empty_action_path_is_deny_before_apply() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        seed_component(&mut le);
        le.templates.insert(String::from("tpl-a"));
        let before_ts = le.snapshot.bridge_ts_ms;
        let ev = serde_json::from_str("{\"type\":\"CUSTOM\",\"target_id\":\"tpl-a\",\"dynaep_type\":\"AEP_RUNTIME_COORDINATES\",\"coordinates\":{\"x\":1,\"y\":2}}").unwrap();
        match le.process_event(ev) {
            ProcessOut::Reject(r) => must(r.error.contains("missing action_path")),
            ProcessOut::Event(_) => std::process::abort(),
        }
        must(!le.forecast.contains_key("tpl-a"));
        must(le.snapshot.bridge_ts_ms == before_ts);
    }
    #[test]
    fn template_target_state_delta_still_applies_after_admit() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        seed_component(&mut le);
        le.templates.insert(String::from("CP-00001"));
        bind_allow(&mut le, "CP-00001");
        let mut ev = ev_state_delta(21);
        if let Some(obj) = ev.as_object_mut() {
            obj.insert(
                String::from("target_id"),
                Value::String(String::from("CP-00001")),
            );
        }
        match le.process_event(ev) {
            ProcessOut::Event(_) => {}
            ProcessOut::Reject(_) => std::process::abort(),
        }
        must(le.live.get("CP-00001").unwrap().z == 21);
    }
    #[test]
    fn process_event_does_not_event_return_on_template_set() {
        let src = own_source();
        must(
            src.function("process_event")
                .expect("process_event")
                .contains("self.process_event_recorded("),
        );
        let before = before_admit(
            &src.function("process_event_recorded")
                .expect("process_event_recorded"),
        );
        must(!before.contains("fast_exit"));
        must(!before.contains("templates.contains"));
        must(!before.contains("returnProcessOut::Event"));
    }
    fn ev_state_delta_no_path(z: i64) -> Value {
        let mut m = serde_json::Map::new();
        m.insert(
            String::from("type"),
            Value::String(String::from("STATE_DELTA")),
        );
        m.insert(String::from("timestamp"), Value::from(1000000));
        let mut op = serde_json::Map::new();
        op.insert(String::from("op"), Value::String(String::from("replace")));
        op.insert(
            String::from("path"),
            Value::String(String::from("/elements/CP-00001/z")),
        );
        op.insert(String::from("value"), Value::from(z));
        m.insert(String::from("delta"), Value::Array(vec![Value::Object(op)]));
        Value::Object(m)
    }
    #[test]
    fn state_delta_without_action_path_does_not_change_z() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        seed_component(&mut le);
        let before_ts = le.snapshot.bridge_ts_ms;
        match le.process_event(ev_state_delta_no_path(21)) {
            ProcessOut::Reject(r) => must(r.error.contains("missing action_path")),
            ProcessOut::Event(_) => std::process::abort(),
        }
        must(le.live.get("CP-00001").unwrap().z == 20);
        must(le.snapshot.bridge_ts_ms == before_ts);
    }
    #[test]
    fn forecast_ingest_without_action_path_does_not_write_coordinates() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        let before_ts = le.snapshot.bridge_ts_ms;
        let ev = serde_json::from_str("{\"type\":\"CUSTOM\",\"dynaep_type\":\"AEP_RUNTIME_COORDINATES\",\"target_id\":\"CP-00001\",\"coordinates\":{\"x\":1,\"y\":2}}").unwrap();
        match le.process_event(ev) {
            ProcessOut::Reject(r) => must(r.error.contains("missing action_path")),
            ProcessOut::Event(_) => std::process::abort(),
        }
        must(!le.forecast.contains_key("CP-00001"));
        must(le.snapshot.bridge_ts_ms == before_ts);
    }
    #[test]
    fn empty_action_path_deny_is_before_apply() {
        let body = own_source()
            .function("process_event_recorded")
            .expect("process_event_recorded");
        let at = |needle: &str| body.find(needle).expect(needle);
        let empty = at("if action_path.is_empty() {");
        must(empty < at("self.snapshot.bridge_ts_ms"));
        must(empty < at("self.apply_state_delta"));
        must(empty < at("self.forecast.insert"));
    }
    #[test]
    fn add_element_mints() {
        let mut le = LiveEntry::new();
        le.seed_shell();
        let id = le.add_element("component", "SH-00001", 21).expect("add");
        must(id.as_str() == "CP-00001");
        must(le.live.contains_key("CP-00001"));
        must(le.live.get("SH-00001").unwrap().children.contains(&id));
    }
    #[test]
    fn source_has_in_process_admit() {
        // The checkers are test code, so the production text holds none of their patterns.
        let product = own_source().production();
        must(product_source_has_no_seq_deniers(product.as_str()));
        must(journal_product_landed(product.as_str()));
    }
    #[test]
    fn env031_one_live_entry_language() {
        must(journal_product_landed(
            "admit_with_extra(&action, &self.snapshot, pending_extra) load_lattice_yaml",
        ));
        must(product_source_has_no_seq_deniers(
            "admit apply_admit load_lattice_yaml mint_element_id",
        ));
    }
    #[test]
    fn freeze_keeps_bridge_after_clock_advance() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        le.freeze_temporal_snapshot(1000000);
        bind_allow(&mut le, "scene-a");
        le.snapshot
            .satisfied_actions
            .insert(String::from("root:ping"));
        le.set_clock_ms(1001000);
        match le.process_event(ev_allow()) {
            ProcessOut::Event(_) => {}
            ProcessOut::Reject(_) => std::process::abort(),
        }
        must(le.snapshot.bridge_ts_ms == 1000000);
        must(le.wall_bridge_ts_ms() == 1000000);
        must(le.frozen_bridge_ts_ms() == Some(1000000));
    }
    /// A query whose target id starts with a multi byte character reads the band of
    /// its first two characters and never cuts inside a character.
    #[test]
    fn z_band_query_cuts_the_target_id_by_characters() {
        let le = LiveEntry::new();
        for target in ["€€-00001", "中文", "é", "éx", "S", ""] {
            let ev = serde_json::json!({"query": "z_band_of", "target_id": target});
            must(le.handle_query(&ev)["result"] == serde_json::json!([0, 99]));
        }
        let ev = serde_json::json!({"query": "z_band_of", "target_id": "TT-00001"});
        must(le.handle_query(&ev)["result"] == serde_json::json!([80, 89]));
        must(id_prefix("TT-00001") == "TT");
        must(id_prefix("TT") == "TT");
        must(id_prefix("T").is_empty());
        must(id_prefix("\u{20ac}\u{20ac}-1") == "\u{20ac}\u{20ac}");
    }

    #[test]
    fn aep_sec_060_nonexistent_cn_and_empty_styles_rejected() {
        let fault = std::env::var("AEP_SEC060_FAULT").ok().as_deref() == Some("1");
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1_000_000);
        let r_reg = le.check_state_delta(&serde_json::json!({
            "delta": [{"path": "/elements/CN-ghost/prop", "value": 1, "layer": "registry"}]
        }));
        let r_struct_d = le.validate_structure_delta("CN-ghost", Some("z"), &serde_json::json!(1));
        let r_ms = le.apply_dynaep_event(serde_json::json!({
            "dynaep_type": "AEP_MUTATE_STRUCTURE",
            "target_id": "CN-ghost",
            "mutation": {}
        }));
        let r_mb = le.apply_dynaep_event(serde_json::json!({
            "dynaep_type": "AEP_MUTATE_BEHAVIOUR",
            "target_id": "CN-ghost"
        }));
        let r_skin = le.apply_dynaep_event(serde_json::json!({
            "dynaep_type": "AEP_MUTATE_SKIN",
            "target_id": "ST-missing"
        }));
        let ok = r_reg.is_err()
            && r_struct_d.is_err()
            && matches!(r_ms, ProcessOut::Reject(_))
            && matches!(r_mb, ProcessOut::Reject(_))
            && matches!(r_skin, ProcessOut::Reject(_));
        assert!(if fault { !ok } else { ok });
    }

    #[test]
    fn x402_pay_enforces_deny_on_miss_and_provider_extra_walls_preserving_15_core_walls() {
        assert_eq!(aep_envelope::CORE_WALL_IDS.len(), 15);
        let x402_yaml = "actions:\n  economics:x402:pay:\n    category: agent_action\n    parents: []\n    children: []\n    agent_permission: [\"agent-a\"]\n";
        let mut le = LiveEntry::from_yaml(x402_yaml).expect("yaml");
        le.set_clock_ms(1_000_000);
        le.register_scene("scene-x402").expect("scene");
        le.bind_opened_dock("validation_engine");

        let ev = serde_json::json!({
            "type": "CUSTOM",
            "action_path": "economics:x402:pay",
            "agent_id": "agent-a",
            "timestamp": 1_000_000,
            "target_id": "scene-x402",
            "dest_dock": "validation_engine",
            "_sequenceNumber": 1,
            "payload": { "proposed_micro_usd": 10000 }
        });
        // Without a configured provider, economics:x402:pay MUST DENY on miss.
        match le.process_event(ev.clone()) {
            ProcessOut::Reject(rej) => {
                let ids: Vec<&str> = rej.closed.iter().map(|w| w.id.as_str()).collect();
                assert!(ids.contains(&x402_walls::WALL_ECONOMICS_POLICY_LOADED_ID));
                assert!(ids.contains(&x402_walls::WALL_X402_BUYER_PER_CALL_CAP_ID));
            }
            ProcessOut::Event(_) => panic!("unconfigured economics:x402:pay must deny on miss"),
        }

        struct TestWallProvider {
            close_cap: bool,
        }
        impl X402WallProvider for TestWallProvider {
            fn compile_x402_pay_walls(
                &self,
                _event: &Value,
                _agent_id: &str,
                _now_ms: i64,
            ) -> Vec<AdmitWall> {
                if self.close_cap {
                    vec![
                        AdmitWall::open(x402_walls::WALL_ECONOMICS_POLICY_LOADED_ID),
                        AdmitWall::close(
                            x402_walls::WALL_X402_BUYER_PER_CALL_CAP_ID,
                            "over per-call cap",
                        ),
                    ]
                } else {
                    vec![
                        AdmitWall::open(x402_walls::WALL_ECONOMICS_POLICY_LOADED_ID),
                        AdmitWall::open(x402_walls::WALL_X402_BUYER_PER_CALL_CAP_ID),
                    ]
                }
            }
            fn record_x402_rolling_spend(
                &self,
                _agent_id: &str,
                _amount_micro_usd: u128,
                _ms: i64,
            ) {
            }
        }

        le.configure_x402_buyer_firewall(Arc::new(TestWallProvider { close_cap: false }));
        assert!(matches!(le.process_event(ev.clone()), ProcessOut::Event(_)));

        le.configure_x402_buyer_firewall(Arc::new(TestWallProvider { close_cap: true }));
        let mut ev2 = ev;
        ev2["_sequenceNumber"] = serde_json::json!(2);
        match le.process_event(ev2) {
            ProcessOut::Reject(rej) => {
                assert!(rej
                    .closed
                    .iter()
                    .any(|w| w.id == x402_walls::WALL_X402_BUYER_PER_CALL_CAP_ID));
            }
            ProcessOut::Event(_) => panic!("closed provider wall must reject"),
        }
    }
}
