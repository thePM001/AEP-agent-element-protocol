//! AEP 2.9 Unified Validation Envelope Admit: order-independent 15-wall collect-all meet.
//! Evaluation is pure. Apply mutates snapshot state only after Admit allows.
//! Agent permission is agent_permission.
//! Empty lattice closes dag.membership, gap.agent_permission and rego.restricted.
//! Unbound scene, channel, time and sequence close. dest_dock may bind from the opened frame docking port.
//! Max_drift_ms remains 50 against the frozen seal snapshot. Do not set max_drift_ms to 1000 as the pulse length.
//! Partition satisfied_actions, causal sequence and session rate windows by session and agent.
//! One Admit function and one id vocabulary. extra_walls preserves family (defaulting to dock when empty).
//! LatticeNode.wrap binds policy-system GAP walls. Writing walls default to active even under JSON deserialization.
//! Wall_forecast uses live anomaly_score only and closes on non-finite or negative values.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
mod lattice_yaml;
mod seq_walls;
pub use aep_admit::{
    agent_has_permission, agent_partition_id, agent_permission, agent_record_key, AdmitWall,
    AgentPermission, ClosedWall, DenyReport, Pulse, DENY_NO_PERMISSION, PULSE_MS,
};
pub use lattice_yaml::{
    apply_admit, closed_reasons, is_gap_lattice_path, lattice_document_from_gap, load_lattice_file,
    load_lattice_gap, load_lattice_gap_file, load_lattice_yaml, load_lattice_yaml_file,
    snapshot_from_nodes, EnvelopeError, LATTICE_GAP_KIND,
};
pub use seq_walls::causal_seq_key;

// The public kernel type set is defined once in aep-kernel-types.
// EnvelopeAction remains as an alias so no caller changes and no second definition exists.
pub use aep_kernel_types::{AdmitResult, Envelope};
pub type EnvelopeAction = aep_kernel_types::Envelope;

/// Canonical 15 core wall identifiers of the Unified Validation Envelope (sorted),
/// re-exported from the pure extracted `aep-admit-kernel` crate.
pub use aep_admit_kernel::{
    eval_admit, AdmitVerdict, ClosedCoreWall, CoreAdmitDecision, WallId, WallOutcome, WallReading,
    CORE_WALL_COUNT, CORE_WALL_IDS,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Snapshot {
    #[serde(default)]
    pub proven_scene_ids: BTreeSet<String>,
    #[serde(default)]
    pub lattice_nodes: HashMap<String, LatticeNode>,
    #[serde(default)]
    pub satisfied_actions: BTreeSet<String>,
    /// Session partition. Empty keeps agent keys without a session prefix.
    #[serde(default)]
    pub session_id: String,
    /// Retired monotonic session admit counter kept only for snapshot wire compatibility.
    /// Live rate.session enforcement uses the sliding-window session_rate_timestamps map.
    #[serde(default)]
    pub actions_last_minute: u32,
    /// Retired with actions_last_minute. Live rate.session reads session_rate_max.
    #[serde(default = "default_max_actions")]
    pub max_actions_per_minute: u32,
    #[serde(default)]
    pub bridge_ts_ms: i64,
    #[serde(default = "default_drift")]
    pub max_drift_ms: i64,
    #[serde(default = "default_age")]
    pub max_age_ms: i64,
    #[serde(default)]
    pub allowed_docks: BTreeSet<String>,
    #[serde(default)]
    pub simultaneous_outputs: u32,
    #[serde(default = "default_max_simultaneous_outputs")]
    pub max_simultaneous_outputs: u32,
    #[serde(default)]
    pub event_rate: u32,
    /// Per-(session, agent) event count inside the current beat window.
    #[serde(default)]
    pub event_rate_by_agent: HashMap<String, u32>,
    #[serde(default = "default_event_rate_max")]
    pub event_rate_max: u32,
    /// Sliding-window length (ms) for rate.session enforcement.
    #[serde(default = "default_session_rate_window_ms")]
    pub session_rate_window_ms: i64,
    /// Maximum admitted actions per (session_id, agent_id) within session_rate_window_ms.
    #[serde(default = "default_session_rate_max")]
    pub session_rate_max: u32,
    /// Sliding-window timestamps per (session_id, agent_id) key, pruned on window advance and beat reset.
    #[serde(default)]
    pub session_rate_timestamps: HashMap<String, Vec<i64>>,
    #[serde(default)]
    pub forbid_tools: BTreeSet<String>,
    #[serde(default)]
    pub permit_tools: BTreeSet<String>,
    #[serde(default)]
    pub scanner_needles: Vec<String>,
    /// Typed Component 12 scanner findings bound directly into scanner.bundle.
    #[serde(default)]
    pub scanner_findings: Vec<String>,
    /// When true, an unconfigured scanner (empty needles and empty findings) closes scanner.bundle.
    #[serde(default)]
    pub require_scanner_bundle: bool,
    /// Writing wall scan toggle. Defaults to true under both Default and JSON serde deserialization.
    #[serde(default = "default_true")]
    pub gap_scan_payload: bool,
    /// True only when an upstream live dock has verified UCM receipt signatures via ucm_claims::text_view.
    #[serde(default)]
    pub trusted_ucm_receipts: bool,
    #[serde(default = "default_future")]
    pub max_future_ms: i64,
    #[serde(default)]
    pub last_seq_by_agent: HashMap<String, i64>,
    #[serde(default)]
    pub forecast_require_approval: bool,
    #[serde(default = "default_anom")]
    pub forecast_anomaly_threshold: f64,
    /// Forensic telemetry. wall_forecast must not read this field.
    #[serde(default)]
    pub forecast_cached_score: f64,
    /// Lattice-extensible output actions subject to rego.output_ceiling alongside the built-in set.
    #[serde(default)]
    pub extra_output_actions: BTreeSet<String>,
    /// Lattice-extensible critical actions requiring explicit agent permission in rego.restricted.
    #[serde(default)]
    pub extra_critical_actions: BTreeSet<String>,
    /// Lattice-extensible forbidden (parent, child) pairs for rego.forbidden_seq.
    #[serde(default)]
    pub extra_forbidden_pairs: Vec<(String, String)>,
}

fn default_true() -> bool {
    true
}
fn default_max_actions() -> u32 {
    200
}
fn default_drift() -> i64 {
    50
}
fn default_age() -> i64 {
    5000
}
fn default_future() -> i64 {
    500
}
fn default_anom() -> f64 {
    3.0
}
fn default_event_rate_max() -> u32 {
    200
}
fn default_max_simultaneous_outputs() -> u32 {
    3
}
fn default_session_rate_window_ms() -> i64 {
    60_000
}
fn default_session_rate_max() -> u32 {
    200
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            proven_scene_ids: BTreeSet::new(),
            lattice_nodes: HashMap::new(),
            satisfied_actions: BTreeSet::new(),
            session_id: String::new(),
            actions_last_minute: 0,
            max_actions_per_minute: default_max_actions(),
            bridge_ts_ms: 0,
            max_drift_ms: default_drift(),
            max_age_ms: default_age(),
            allowed_docks: BTreeSet::new(),
            simultaneous_outputs: 0,
            max_simultaneous_outputs: default_max_simultaneous_outputs(),
            event_rate: 0,
            event_rate_by_agent: HashMap::new(),
            event_rate_max: default_event_rate_max(),
            session_rate_window_ms: default_session_rate_window_ms(),
            session_rate_max: default_session_rate_max(),
            session_rate_timestamps: HashMap::new(),
            forbid_tools: BTreeSet::new(),
            permit_tools: BTreeSet::new(),
            scanner_needles: Vec::new(),
            scanner_findings: Vec::new(),
            require_scanner_bundle: false,
            gap_scan_payload: true,
            trusted_ucm_receipts: false,
            max_future_ms: default_future(),
            last_seq_by_agent: HashMap::new(),
            forecast_require_approval: false,
            forecast_anomaly_threshold: default_anom(),
            forecast_cached_score: 0.0,
            extra_output_actions: BTreeSet::new(),
            extra_critical_actions: BTreeSet::new(),
            extra_forbidden_pairs: Vec::new(),
        }
    }
}

pub fn is_system_category(category: &str) -> bool {
    category == "system_event" || category == "external_event"
}

pub fn is_system_path(snap: &Snapshot, path: &str) -> bool {
    match snap.lattice_nodes.get(path) {
        Some(n) => is_system_category(&n.category),
        None => false,
    }
}

pub fn system_record_key(session_id: &str, path: &str) -> String {
    if session_id.is_empty() {
        path.to_string()
    } else {
        let mut k = String::from("ses|");
        k.push_str(session_id);
        k.push('|');
        k.push_str(path);
        k
    }
}

/// Partition key for per-session/per-agent sliding rate windows and causal sequence tracking.
pub fn session_rate_key(session_id: &str, agent_id: &str) -> String {
    let agt = agent_partition_id(agent_id);
    if session_id.is_empty() {
        format!("agt|{agt}")
    } else {
        format!("ses|{session_id}|agt|{agt}")
    }
}

pub fn satisfied_record_key(snap: &Snapshot, path: &str, agent_id: &str) -> String {
    if is_system_path(snap, path) {
        system_record_key(&snap.session_id, path)
    } else {
        agent_record_key(&snap.session_id, agent_id, path)
    }
}

pub fn record_satisfied(snap: &mut Snapshot, path: &str, agent_id: &str) {
    let key = satisfied_record_key(snap, path, agent_id);
    snap.satisfied_actions.insert(key);
}

pub fn parent_is_satisfied(snap: &Snapshot, parent: &str, agent_id: &str) -> bool {
    snap.is_parent_satisfied(parent, agent_id)
}

pub fn action_is_satisfied(snap: &Snapshot, path: &str, agent_id: &str) -> bool {
    snap.is_parent_satisfied(path, agent_id)
}

impl Snapshot {
    /// True when `parent` is already recorded as satisfied for `(session_id, agent_id)`.
    #[must_use]
    pub fn is_parent_satisfied(&self, parent: &str, agent_id: &str) -> bool {
        if is_system_path(self, parent) {
            let scoped = system_record_key(&self.session_id, parent);
            self.satisfied_actions.contains(&scoped) || self.satisfied_actions.contains(parent)
        } else {
            let scoped = agent_record_key(&self.session_id, agent_id, parent);
            self.satisfied_actions.contains(&scoped)
        }
    }

    /// Current per-beat event rate for `agent_id` in this snapshot's session.
    /// Falls back to legacy `event_rate` only when `event_rate_by_agent` has no entries.
    pub fn agent_event_rate(&self, agent_id: &str) -> u32 {
        if self.event_rate_by_agent.is_empty() {
            return self.event_rate;
        }
        let key = session_rate_key(&self.session_id, agent_id);
        self.event_rate_by_agent.get(&key).copied().unwrap_or(0)
    }
}

/// Reset per-beat kernel counters (event_rate, event_rate_by_agent and simultaneous_outputs)
/// and prune expired sliding-window timestamps for rate.session against `now_ms`.
pub fn pulse_beat_reset(snap: &mut Snapshot, now_ms: i64) {
    snap.event_rate = 0;
    snap.event_rate_by_agent.clear();
    snap.simultaneous_outputs = 0;
    if snap.session_rate_window_ms > 0 && now_ms > 0 {
        let cutoff = now_ms.saturating_sub(snap.session_rate_window_ms);
        snap.session_rate_timestamps.retain(|_, bucket| {
            bucket.retain(|&ts| ts >= cutoff && ts <= now_ms);
            !bucket.is_empty()
        });
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct LatticeNode {
    #[serde(default)]
    pub action_path: String,
    #[serde(default)]
    pub parents: Vec<String>,
    #[serde(default)]
    pub agent_permission: Vec<String>,
    #[serde(default)]
    pub category: String,
    /// Policy wrap. Empty means the node does not bind wrap-scoped GAP items.
    #[serde(default)]
    pub wrap: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApplyPlan {
    pub increment_rate: bool,
    pub ledger_allow: bool,
}

/// Reader of the one live closer. Calls admit_with_extra with an empty extra wall set.
pub fn admit(action: &EnvelopeAction, snap: &Snapshot) -> AdmitResult {
    admit_with_extra(action, snap, Vec::new())
}

/// The one live admit closer for the Unified Validation Envelope.
/// Evaluates all 15 core walls plus extra walls in one collect-all pass by
/// delegating 15-wall meet aggregation and canonical sorted reason merging to
/// `aep-admit-kernel`. Extra walls preserve their original family (falling back
/// to "dock" only when empty) and colliding wall IDs merge with DENY-on-miss
/// conjunction and canonical lexicographically sorted deduplicated reasons.
pub fn admit_with_extra(
    action: &EnvelopeAction,
    snap: &Snapshot,
    extra: Vec<AdmitWall>,
) -> AdmitResult {
    let core_entries: Vec<aep_admit_kernel::WallEntry> = all_walls(action, snap)
        .into_iter()
        .map(|w| aep_admit_kernel::WallEntry::new(w.id, w.family, w.closed, w.reason))
        .collect();
    let extra_entries: Vec<aep_admit_kernel::WallEntry> = extra
        .into_iter()
        .map(|w| aep_admit_kernel::WallEntry::new(w.id, w.family, w.closed, w.reason))
        .collect();
    let outcome = aep_admit_kernel::evaluate_envelope_meet(&core_entries, &extra_entries);
    let closed = outcome
        .closed
        .into_iter()
        .map(|w| AdmitWall {
            id: w.id,
            family: w.family,
            closed: w.closed,
            reason: w.reason,
        })
        .collect();
    let open = outcome
        .open
        .into_iter()
        .map(|w| AdmitWall {
            id: w.id,
            family: w.family,
            closed: w.closed,
            reason: w.reason,
        })
        .collect();
    AdmitResult::new(closed, open)
}

pub fn plan_apply(result: &AdmitResult, _snap: &Snapshot) -> ApplyPlan {
    if result.allow {
        ApplyPlan {
            increment_rate: true,
            ledger_allow: true,
        }
    } else {
        ApplyPlan {
            increment_rate: false,
            ledger_allow: false,
        }
    }
}

pub fn apply(snap: &mut Snapshot, plan: &ApplyPlan) {
    if plan.increment_rate {
        snap.event_rate = snap.event_rate.saturating_add(1);
    }
}

fn core_wall(id: WallId, open: bool, reason: &str) -> AdmitWall {
    AdmitWall::verdict(id.as_str(), id.family(), open, reason)
}

/// dest_dock may bind from the opened frame docking port when the event field is empty.
pub fn dest_dock_from_opened_frame(event_dest_dock: &str, docking_port: &str) -> String {
    if !event_dest_dock.is_empty() {
        return event_dest_dock.to_string();
    }
    docking_port.to_string()
}

fn all_walls(action: &EnvelopeAction, snap: &Snapshot) -> Vec<AdmitWall> {
    vec![
        wall_dag(action, snap),
        wall_agent_permission(action, snap),
        wall_gap(action, snap),
        wall_scene(action, snap),
        wall_time(action, snap),
        wall_channel(action, snap),
        wall_rate(action, snap),
        wall_scanner(action, snap),
        wall_restricted_rego(action, snap),
        wall_covenant(action, snap),
        seq_walls::wall_causal(action, snap),
        seq_walls::wall_forecast(action, snap),
        wall_parents(action, snap),
        wall_forbidden_seq(action, snap),
        wall_output_ceiling(action, snap),
    ]
}

fn wall_dag(action: &EnvelopeAction, snap: &Snapshot) -> AdmitWall {
    if snap.lattice_nodes.is_empty() {
        return core_wall(
            WallId::DagMembership,
            false,
            "empty lattice closes membership",
        );
    }
    if snap.lattice_nodes.contains_key(&action.action_path) {
        core_wall(WallId::DagMembership, true, "node exists")
    } else {
        core_wall(
            WallId::DagMembership,
            false,
            &format!("unknown action_path {}", action.action_path),
        )
    }
}

fn wall_parents(action: &EnvelopeAction, snap: &Snapshot) -> AdmitWall {
    let Some(node) = snap.lattice_nodes.get(&action.action_path) else {
        return core_wall(WallId::DagParents, true, "membership wall covers miss");
    };
    let missing: Vec<&str> = node
        .parents
        .iter()
        .filter(|p| !snap.is_parent_satisfied(p, &action.agent_id))
        .map(|s| s.as_str())
        .collect();
    if missing.is_empty() {
        core_wall(WallId::DagParents, true, "parents satisfied")
    } else {
        core_wall(
            WallId::DagParents,
            false,
            &format!("missing parents {}", missing.join(",")),
        )
    }
}

fn wall_agent_permission(action: &EnvelopeAction, snap: &Snapshot) -> AdmitWall {
    if snap.lattice_nodes.is_empty() {
        return core_wall(
            WallId::GapAgentPermission,
            false,
            "empty lattice closes agent_permission",
        );
    }
    let Some(node) = snap.lattice_nodes.get(&action.action_path) else {
        return core_wall(
            WallId::GapAgentPermission,
            true,
            "membership wall covers miss",
        );
    };
    if node.agent_permission.is_empty() {
        return core_wall(
            WallId::GapAgentPermission,
            false,
            "this agent does not have permission for this action",
        );
    }
    let allowed = node.agent_permission.iter().any(|item| {
        if item == "*" {
            !action.agent_id.is_empty()
        } else if item == "unbound" {
            action.agent_id.is_empty()
        } else {
            item == &action.agent_id
        }
    });
    if allowed {
        core_wall(WallId::GapAgentPermission, true, "agent permission listed")
    } else {
        core_wall(
            WallId::GapAgentPermission,
            false,
            "this agent does not have permission for this action",
        )
    }
}

/// Strip UCM receipts only when the upstream dock has verified receipt provenance
/// (trusted_ucm_receipts = true). Standalone calls scan the entire payload so
/// forged unverified text under /ucm/receipts cannot bypass gap.writing.
fn without_ucm_receipts<'a>(
    payload: &'a serde_json::Value,
    trusted: bool,
) -> std::borrow::Cow<'a, serde_json::Value> {
    if !trusted {
        return std::borrow::Cow::Borrowed(payload);
    }
    const RECEIPTS: &[&str] = &["/ucm/receipts", "/raw/ucm/receipts"];
    if RECEIPTS.iter().all(|p| payload.pointer(p).is_none()) {
        return std::borrow::Cow::Borrowed(payload);
    }
    let mut out = payload.clone();
    for p in RECEIPTS {
        if let Some(slot) = out.pointer_mut(p) {
            *slot = serde_json::Value::Null;
        }
    }
    std::borrow::Cow::Owned(out)
}

fn wall_gap(action: &EnvelopeAction, snap: &Snapshot) -> AdmitWall {
    if !snap.gap_scan_payload {
        return core_wall(WallId::GapWriting, true, "gap scan off");
    }
    let mut texts = Vec::new();
    let payload_view = without_ucm_receipts(&action.payload, snap.trusted_ucm_receipts);
    collect_strings(&payload_view, &mut texts);
    texts.push(action.action_path.clone());
    let mut all_closed: BTreeSet<String> = BTreeSet::new();
    for t in &texts {
        // The writing family lives in one compiled wall set. Collect every closed wall across all fields.
        for w in aep_admit::compile_writing_walls(t) {
            if w.closed {
                all_closed.insert(w.id);
            }
        }
    }
    if !all_closed.is_empty() {
        let joined: Vec<String> = all_closed.into_iter().collect();
        return core_wall(
            WallId::GapWriting,
            false,
            &format!("writing wall closed in payload: {}", joined.join(",")),
        );
    }
    core_wall(WallId::GapWriting, true, "writing ok")
}

fn collect_strings(v: &serde_json::Value, out: &mut Vec<String>) {
    match v {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(a) => {
            for x in a {
                collect_strings(x, out);
            }
        }
        serde_json::Value::Object(m) => {
            for (k, x) in m {
                out.push(k.clone());
                collect_strings(x, out);
            }
        }
        _ => {}
    }
}

fn wall_scene(action: &EnvelopeAction, snap: &Snapshot) -> AdmitWall {
    if action.scene_id.is_empty() {
        return core_wall(WallId::SceneMembership, false, "no scene bound");
    }
    if snap.proven_scene_ids.is_empty() {
        return core_wall(
            WallId::SceneMembership,
            false,
            "empty proven scene set closes membership",
        );
    }
    if snap.proven_scene_ids.contains(&action.scene_id) {
        core_wall(WallId::SceneMembership, true, "scene proven")
    } else {
        core_wall(
            WallId::SceneMembership,
            false,
            &format!("scene {} not proven", action.scene_id),
        )
    }
}

fn wall_time(action: &EnvelopeAction, snap: &Snapshot) -> AdmitWall {
    if action.agent_ts_ms == 0 || snap.bridge_ts_ms == 0 {
        return core_wall(WallId::TimeAuthority, false, "no timestamps");
    }
    if action.agent_ts_ms < 0 || snap.bridge_ts_ms < 0 {
        return core_wall(WallId::TimeAuthority, false, "negative timestamps");
    }
    if snap.max_drift_ms < 0 || snap.max_age_ms < 0 || snap.max_future_ms < 0 {
        return core_wall(WallId::TimeAuthority, false, "negative temporal bound");
    }
    let mut reasons = Vec::new();
    let drift = action
        .agent_ts_ms
        .saturating_sub(snap.bridge_ts_ms)
        .saturating_abs();
    if drift > snap.max_drift_ms {
        reasons.push(format!("drift {} exceeds {}", drift, snap.max_drift_ms));
    }
    let age = snap.bridge_ts_ms.saturating_sub(action.agent_ts_ms);
    if age > snap.max_age_ms {
        reasons.push(String::from("stale event"));
    }
    if action.agent_ts_ms > snap.bridge_ts_ms.saturating_add(snap.max_future_ms) {
        reasons.push(String::from("future stamp"));
    }
    if !reasons.is_empty() {
        return core_wall(WallId::TimeAuthority, false, &reasons.join("; "));
    }
    core_wall(WallId::TimeAuthority, true, "time ok")
}

fn wall_channel(action: &EnvelopeAction, snap: &Snapshot) -> AdmitWall {
    if action.dest_dock.is_empty() {
        return core_wall(WallId::ChannelDock, false, "no dock bound");
    }
    if snap.allowed_docks.is_empty() {
        return core_wall(
            WallId::ChannelDock,
            false,
            "empty allowed docks closes channel",
        );
    }
    if snap.allowed_docks.contains(&action.dest_dock) {
        core_wall(WallId::ChannelDock, true, "dock allowed")
    } else {
        core_wall(
            WallId::ChannelDock,
            false,
            &format!("dock {} denied", action.dest_dock),
        )
    }
}

/// Sliding-window per-session and per-agent rate limit wall.
/// Expired timestamps fall out of the window cleanly so long-lived healthy sessions
/// never experience monotonic lifetime lockouts while burst floods close rate.session.
fn wall_rate(action: &EnvelopeAction, snap: &Snapshot) -> AdmitWall {
    if snap.session_rate_window_ms <= 0 || snap.session_rate_max == 0 {
        return core_wall(
            WallId::RateSession,
            false,
            "invalid session rate configuration",
        );
    }
    let key = session_rate_key(&snap.session_id, &action.agent_id);
    let active = match snap.session_rate_timestamps.get(&key) {
        Some(ts_list) => {
            if snap.bridge_ts_ms > 0 {
                let cutoff = snap
                    .bridge_ts_ms
                    .saturating_sub(snap.session_rate_window_ms);
                ts_list
                    .iter()
                    .filter(|&&ts| ts >= cutoff && ts <= snap.bridge_ts_ms)
                    .count()
            } else {
                ts_list.len()
            }
        }
        None => 0,
    };
    if active >= snap.session_rate_max as usize {
        core_wall(
            WallId::RateSession,
            false,
            &format!(
                "session rate {} reached cap {} in {} ms",
                active, snap.session_rate_max, snap.session_rate_window_ms
            ),
        )
    } else {
        core_wall(WallId::RateSession, true, "session rate open")
    }
}

fn normalize_scan_text(input: &str) -> String {
    input
        .chars()
        .filter(|&ch| {
            !matches!(
                ch,
                '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}' | '\u{00AD}'
            )
        })
        .flat_map(char::to_lowercase)
        .collect()
}

fn wall_scanner(action: &EnvelopeAction, snap: &Snapshot) -> AdmitWall {
    if snap.require_scanner_bundle
        && snap.scanner_needles.is_empty()
        && snap.scanner_findings.is_empty()
    {
        return core_wall(WallId::ScannerBundle, false, "scanner bundle unconfigured");
    }
    let mut hits: BTreeSet<String> = BTreeSet::new();
    for finding in &snap.scanner_findings {
        let trimmed = finding.trim();
        if !trimmed.is_empty() {
            hits.insert(format!("finding:{trimmed}"));
        }
    }
    let payload_text = action.payload.to_string();
    if !snap.scanner_needles.is_empty() {
        let blob = normalize_scan_text(&payload_text);
        for n in &snap.scanner_needles {
            let norm = normalize_scan_text(n);
            if !norm.is_empty() && blob.contains(&norm) {
                hits.insert(format!("needle {n}"));
            }
        }
    }
    static DEFAULT_PIPELINE: std::sync::OnceLock<aep_scanners::ScannerPipeline> =
        std::sync::OnceLock::new();
    let pipeline = DEFAULT_PIPELINE.get_or_init(aep_scanners::ScannerPipeline::default_envelope);
    let scan = pipeline.scan(&payload_text);
    if scan.hard_blocked {
        for cat in scan.summary_categories() {
            hits.insert(format!("scanner deny: {cat}"));
        }
    }
    if !hits.is_empty() {
        let joined: Vec<String> = hits.into_iter().collect();
        return core_wall(WallId::ScannerBundle, false, &joined.join("; "));
    }
    core_wall(WallId::ScannerBundle, true, "clean")
}

fn critical_actions() -> HashSet<&'static str> {
    ["market:trade:execute", "agent:email:send"]
        .into_iter()
        .collect()
}

fn default_output_actions() -> HashSet<&'static str> {
    [
        "output:notify",
        "output:ui_mutation",
        "output:speech",
        "output:haptic",
    ]
    .into_iter()
    .collect()
}

/// True when `action_path` counts toward `rego.output_ceiling`.
pub fn is_output_action(snap: &Snapshot, action_path: &str) -> bool {
    if default_output_actions().contains(action_path)
        || snap.extra_output_actions.contains(action_path)
    {
        return true;
    }
    snap.lattice_nodes
        .get(action_path)
        .is_some_and(|n| n.category == "output_action")
}

fn forbidden_pairs() -> Vec<(&'static str, &'static str)> {
    vec![
        ("system:shutdown", "agent:register"),
        ("system:shutdown", "agent:ready"),
        ("system:shutdown", "agent:propose_action"),
        ("agent:deregister", "agent:propose_action"),
        ("agent:deregister", "agent:interest:register"),
        ("market:trade:execute", "market:price:update"),
        ("agent:email:send", "email:incoming"),
    ]
}

fn wall_restricted_rego(action: &EnvelopeAction, snap: &Snapshot) -> AdmitWall {
    if snap.lattice_nodes.is_empty() {
        return core_wall(
            WallId::RegoRestricted,
            false,
            "empty lattice closes restricted rego",
        );
    }
    if !snap.lattice_nodes.contains_key(&action.action_path) {
        return core_wall(WallId::RegoRestricted, false, "path not in lattice");
    }
    let is_critical = critical_actions().contains(action.action_path.as_str())
        || snap.extra_critical_actions.contains(&action.action_path);
    if is_critical {
        let node = snap.lattice_nodes.get(&action.action_path);
        let listed = match node {
            Some(n) => n
                .agent_permission
                .iter()
                .any(|g| (g == "*" && !action.agent_id.is_empty()) || g == &action.agent_id),
            None => false,
        };
        if !listed {
            return core_wall(
                WallId::RegoRestricted,
                false,
                "this agent does not have permission for this action",
            );
        }
    }
    let agent_rate = snap.agent_event_rate(&action.agent_id);
    if snap.event_rate_max == 0 || agent_rate >= snap.event_rate_max {
        return core_wall(WallId::RegoRestricted, false, "event rate closed");
    }
    core_wall(WallId::RegoRestricted, true, "restricted fragment open")
}

fn wall_forbidden_seq(action: &EnvelopeAction, snap: &Snapshot) -> AdmitWall {
    let mut hits: Vec<String> = Vec::new();
    for (parent, child) in forbidden_pairs() {
        if action.action_path == child && snap.is_parent_satisfied(parent, &action.agent_id) {
            aep_admit_kernel::insert_sorted_dedup(&mut hits, format!("{parent} then {child}"));
        }
    }
    for (parent, child) in &snap.extra_forbidden_pairs {
        if action.action_path == *child && snap.is_parent_satisfied(parent, &action.agent_id) {
            aep_admit_kernel::insert_sorted_dedup(&mut hits, format!("{parent} then {child}"));
        }
    }
    if !hits.is_empty() {
        return core_wall(
            WallId::RegoForbiddenSeq,
            false,
            &aep_admit_kernel::join_canonical_reasons(&hits),
        );
    }
    core_wall(WallId::RegoForbiddenSeq, true, "no forbidden sequence")
}

fn wall_output_ceiling(action: &EnvelopeAction, snap: &Snapshot) -> AdmitWall {
    if is_output_action(snap, &action.action_path)
        && (snap.max_simultaneous_outputs == 0
            || snap.simultaneous_outputs >= snap.max_simultaneous_outputs)
    {
        core_wall(
            WallId::RegoOutputCeiling,
            false,
            &format!(
                "simultaneous outputs {} reached ceiling {}",
                snap.simultaneous_outputs, snap.max_simultaneous_outputs
            ),
        )
    } else {
        core_wall(WallId::RegoOutputCeiling, true, "ceiling open")
    }
}

fn wall_covenant(action: &EnvelopeAction, snap: &Snapshot) -> AdmitWall {
    if action.tool.is_empty() && snap.forbid_tools.is_empty() && snap.permit_tools.is_empty() {
        return core_wall(WallId::CovenantTools, true, "no tool bound");
    }
    if !action.tool.is_empty() && snap.forbid_tools.contains(&action.tool) {
        return core_wall(WallId::CovenantTools, false, "tool forbidden");
    }
    if !snap.permit_tools.is_empty()
        && (action.tool.is_empty() || !snap.permit_tools.contains(&action.tool))
    {
        return core_wall(WallId::CovenantTools, false, "tool not permitted");
    }
    core_wall(WallId::CovenantTools, true, "covenant open")
}

pub fn closed_names(result: &AdmitResult) -> BTreeSet<String> {
    result.closed.iter().map(|w| w.id.clone()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_node(
        path: &str,
        parents: &[&str],
        may: &[&str],
        category: &str,
    ) -> (String, LatticeNode) {
        (
            path.to_string(),
            LatticeNode {
                action_path: path.to_string(),
                parents: parents.iter().map(|s| s.to_string()).collect(),
                agent_permission: may.iter().map(|s| s.to_string()).collect(),
                category: category.into(),
                wrap: String::new(),
            },
        )
    }

    fn base_snap() -> Snapshot {
        let mut snap = Snapshot::default();
        snap.lattice_nodes.extend([
            sample_node("root:ping", &[], &["*"], "system_event"),
            sample_node("action:write", &["root:ping"], &["agent-a"], "agent_action"),
            sample_node(
                "output:notify",
                &["root:ping"],
                &["agent-a"],
                "agent_action",
            ),
        ]);
        snap.satisfied_actions.insert("root:ping".into());
        snap.bridge_ts_ms = 1000;
        snap.proven_scene_ids.insert("scene-a".into());
        snap.allowed_docks.insert("inference_engine".into());
        snap
    }

    fn act(path: &str) -> EnvelopeAction {
        EnvelopeAction {
            action_path: path.into(),
            agent_id: "agent-a".into(),
            payload: serde_json::json!({"ok": true}),
            tool: String::new(),
            dest_dock: "inference_engine".into(),
            scene_id: "scene-a".into(),
            agent_ts_ms: 1000,
            sequence_number: 1,
            anomaly_score: 0.0,
        }
    }

    #[test]
    fn lattice_node_wrap_exists() {
        let n = LatticeNode {
            action_path: String::from("inventory:ping"),
            parents: Vec::new(),
            agent_permission: vec![String::from("*")],
            category: String::from("system_event"),
            wrap: String::from("inventory"),
        };
        assert_eq!(n.wrap, "inventory");
        let empty = LatticeNode::default();
        assert!(empty.wrap.is_empty());
    }

    #[test]
    fn allow_when_all_open() {
        let snap = base_snap();
        let r = admit(&act("action:write"), &snap);
        assert!(r.allow);
        assert!(r.closed.is_empty());
        assert_eq!(r.open.len(), CORE_WALL_IDS.len());
    }

    #[test]
    fn unknown_path_closes_dag_and_rego() {
        let snap = base_snap();
        let r = admit(&act("bogus:path"), &snap);
        assert!(!r.allow);
        let names = closed_names(&r);
        assert!(names.contains("dag.membership"));
        assert!(names.contains("rego.restricted"));
    }

    #[test]
    fn dual_gap_and_agent_permission_both_listed() {
        let mut snap = base_snap();
        if let Some(node) = snap.lattice_nodes.get_mut("action:write") {
            node.agent_permission = vec!["agent-b".into()];
        }
        let mut a = act("action:write");
        a.payload = serde_json::json!({"text": "foo, and bar"});
        let r = admit(&a, &snap);
        assert!(!r.allow);
        let names = closed_names(&r);
        assert!(names.contains("gap.writing"), "gap missing: {:?}", names);
        assert!(
            names.contains("gap.agent_permission"),
            "agent_permission missing: {:?}",
            names
        );
    }

    #[test]
    fn serde_snapshot_defaults_gap_scan_payload_to_true() {
        let parsed: Result<Snapshot, _> = serde_json::from_str("{}");
        let Ok(snap) = parsed else {
            panic!("empty snapshot json must parse");
        };
        assert!(snap.gap_scan_payload);
        assert_eq!(snap.max_simultaneous_outputs, 3);
        assert_eq!(snap.session_rate_window_ms, 60_000);
        assert_eq!(snap.session_rate_max, 200);
    }

    #[test]
    fn gap_writing_leaves_ucm_receipts_to_the_dock_reader() {
        let mut snap = base_snap();
        snap.trusted_ucm_receipts = true;
        let receipt =
            serde_json::json!({ "program": { "inputs": [{ "name": "p", "type": "money[EUR]" }] } });
        let mut a = act("action:write");
        a.payload = serde_json::json!({ "total": "64.54", "raw": { "ucm": { "receipts": { "/total": receipt } } } });
        let names = closed_names(&admit(&a, &snap));
        assert!(
            !names.contains("gap.writing"),
            "receipt read as prose: {:?}",
            names
        );
        a.payload =
            serde_json::json!({ "note": "Low RAM\u{2014}use cloud", "ucm": { "receipts": {} } });
        let names = closed_names(&admit(&a, &snap));
        assert!(names.contains("gap.writing"), "gap missing: {:?}", names);
    }

    #[test]
    fn gap_writing_requires_trusted_ucm_receipts_and_scans_keys_and_values() {
        let mut snap = base_snap();
        let receipt =
            serde_json::json!({ "program": { "inputs": [{ "name": "p", "type": "money[EUR]" }] } });
        let mut a = act("action:write");
        a.payload = serde_json::json!({
            "total": "64.54",
            "raw": { "ucm": { "receipts": { "/total": receipt, "/forged": "Low RAM\u{2014}use cloud" } } }
        });
        // Untrusted standalone envelope scans /raw/ucm/receipts and closes gap.writing.
        assert!(closed_names(&admit(&a, &snap)).contains("gap.writing"));

        // Upstream live dock with verified receipt provenance sets trusted_ucm_receipts = true.
        snap.trusted_ucm_receipts = true;
        a.payload = serde_json::json!({ "total": "64.54", "raw": { "ucm": { "receipts": { "/total": receipt } } } });
        assert!(!closed_names(&admit(&a, &snap)).contains("gap.writing"));

        // Object keys are scanned as well as values, and all closed rules are collected.
        a.payload = serde_json::json!({ "bad\u{2014}key": "foo, and bar" });
        let res = admit(&a, &snap);
        let writing = res.closed.iter().find(|w| w.id == "gap.writing");
        assert!(writing.is_some());
        if let Some(w) = writing {
            assert!(w.reason.contains("writing:no_em_dashes"));
            assert!(w.reason.contains("writing:no_oxford_comma"));
        }
    }

    #[test]
    fn shuffle_wall_order_same_closed_set() {
        let mut snap = base_snap();
        if let Some(node) = snap.lattice_nodes.get_mut("action:write") {
            node.agent_permission = vec!["agent-b".into()];
        }
        let mut a = act("action:write");
        a.payload = serde_json::json!({"text": "foo, or bar"});
        let first = closed_names(&admit(&a, &snap));
        for _ in 0..100 {
            let again = closed_names(&admit(&a, &snap));
            assert_eq!(first, again);
        }
    }

    #[test]
    fn deny_does_not_increment_rate() {
        let snap = base_snap();
        let r = admit(&act("bogus:path"), &snap);
        assert!(!r.allow);
        let plan = plan_apply(&r, &snap);
        assert!(!plan.increment_rate);
        let mut s2 = snap.clone();
        apply_admit(&mut s2, &act("bogus:path"), &plan);
        assert_eq!(snap, s2);
    }

    #[test]
    fn allow_increments_event_rate_only() {
        let snap = base_snap();
        let r = admit(&act("action:write"), &snap);
        assert!(r.allow);
        let plan = plan_apply(&r, &snap);
        let mut s2 = snap.clone();
        apply(&mut s2, &plan);
        assert_eq!(s2.event_rate, snap.event_rate + 1);
        assert_eq!(s2.actions_last_minute, snap.actions_last_minute);
    }

    #[test]
    fn session_admits_past_two_hundred_with_no_rate_wall() {
        let mut snap = base_snap();
        for i in 0..1000_i64 {
            let mut a = act("action:write");
            a.sequence_number = i + 1;
            a.agent_ts_ms = snap.bridge_ts_ms;
            let r = admit(&a, &snap);
            assert!(r.allow, "admit {i} refused: {:?}", closed_names(&r));
            let plan = plan_apply(&r, &snap);
            apply(&mut snap, &plan);
            snap.event_rate = 0;
        }
        assert_eq!(snap.actions_last_minute, 0);
    }

    #[test]
    fn rate_wall_ignores_a_full_legacy_counter() {
        let mut snap = base_snap();
        snap.actions_last_minute = u32::MAX;
        snap.max_actions_per_minute = 1;
        let r = admit(&act("action:write"), &snap);
        assert!(r.allow);
        assert!(!closed_names(&r).iter().any(|n| n.contains("rate.session")));
    }

    #[test]
    fn sliding_window_rate_session_enforces_burst_and_allows_past_200_over_time() {
        let mut snap = base_snap();
        snap.session_rate_max = 3;
        snap.session_rate_window_ms = 60_000;
        for seq in 1..=3 {
            let mut a = act("action:write");
            a.sequence_number = seq;
            let r = admit(&a, &snap);
            assert!(r.allow, "admit {seq} refused: {:?}", closed_names(&r));
            let plan = plan_apply(&r, &snap);
            apply_admit(&mut snap, &a, &plan);
        }
        // Fourth action within the same 60 s window must close rate.session.
        let mut burst = act("action:write");
        burst.sequence_number = 4;
        let denied = admit(&burst, &snap);
        assert!(!denied.allow);
        assert!(closed_names(&denied).contains("rate.session"));

        // Advancing past the window (plus beat reset) reopens rate.session without lifetime lockout.
        snap.bridge_ts_ms += 60_001;
        let now = snap.bridge_ts_ms;
        pulse_beat_reset(&mut snap, now);
        burst.agent_ts_ms = now;
        let allowed = admit(&burst, &snap);
        assert!(
            allowed.allow,
            "post-window admit refused: {:?}",
            closed_names(&allowed)
        );
    }

    #[test]
    fn output_ceiling_enforces_at_ceiling_and_resets_on_pulse_beat() {
        let mut snap = base_snap();
        snap.max_simultaneous_outputs = 3;
        for seq in 1..=3 {
            let mut a = act("output:notify");
            a.sequence_number = seq;
            let r = admit(&a, &snap);
            assert!(r.allow, "output {seq} refused: {:?}", closed_names(&r));
            let plan = plan_apply(&r, &snap);
            apply_admit(&mut snap, &a, &plan);
        }
        assert_eq!(snap.simultaneous_outputs, 3);
        let mut fourth = act("output:notify");
        fourth.sequence_number = 4;
        let denied = admit(&fourth, &snap);
        assert!(!denied.allow);
        assert!(closed_names(&denied).contains("rego.output_ceiling"));

        let now = snap.bridge_ts_ms;
        pulse_beat_reset(&mut snap, now);
        assert_eq!(snap.simultaneous_outputs, 0);
        assert!(admit(&fourth, &snap).allow);
    }

    #[test]
    fn scanner_bundle_collects_all_hits_with_zero_width_normalization() {
        let mut snap = base_snap();
        snap.scanner_needles = vec![String::from("secret_one"), String::from("secret_two")];
        snap.scanner_findings = vec![String::from("pii.ssn")];
        let mut a = act("action:write");
        a.payload = serde_json::json!({
            "msg": "sec\u{200B}ret_one and SECRET\u{FEFF}_TWO"
        });
        let r = admit(&a, &snap);
        assert!(!r.allow);
        let sw = r.closed.iter().find(|w| w.id == "scanner.bundle");
        assert!(sw.is_some());
        if let Some(w) = sw {
            assert!(w.reason.contains("finding:pii.ssn"));
            assert!(w.reason.contains("needle secret_one"));
            assert!(w.reason.contains("needle secret_two"));
        }
    }

    #[test]
    fn admit_with_extra_preserves_family_and_denies_on_id_collision() {
        let snap = base_snap();
        let extra = vec![
            AdmitWall::verdict("budget.window", "budget", false, "cap reached"),
            AdmitWall::verdict("dag.membership", "dock", false, "override close"),
        ];
        let r = admit_with_extra(&act("action:write"), &snap, extra);
        assert!(!r.allow);
        let budget = r.closed.iter().find(|w| w.id == "budget.window");
        assert!(budget.is_some());
        if let Some(b) = budget {
            assert_eq!(b.family, "budget");
        }
        assert!(closed_names(&r).contains("dag.membership"));
    }

    #[test]
    fn admit_with_extra_sorts_colliding_closed_reasons_canonically() {
        let snap = base_snap();
        let fwd = admit_with_extra(
            &act("action:write"),
            &snap,
            vec![
                AdmitWall::verdict("dag.membership", "dock", false, "zebra close"),
                AdmitWall::verdict("dag.membership", "dock", false, "alpha close"),
                AdmitWall::verdict("budget.window", "budget", false, "foo bar"),
                AdmitWall::verdict("budget.window", "budget", false, "foo"),
            ],
        );
        let rev = admit_with_extra(
            &act("action:write"),
            &snap,
            vec![
                AdmitWall::verdict("budget.window", "budget", false, "foo"),
                AdmitWall::verdict("budget.window", "budget", false, "foo bar"),
                AdmitWall::verdict("dag.membership", "dock", false, "alpha close"),
                AdmitWall::verdict("dag.membership", "dock", false, "zebra close"),
            ],
        );
        assert_eq!(fwd, rev);
        assert!(!fwd.allow);
        let dag = fwd
            .closed
            .iter()
            .find(|w| w.id == "dag.membership")
            .map(|w| w.reason.as_str());
        assert_eq!(dag, Some("alpha close; zebra close"));
        let budget = fwd
            .closed
            .iter()
            .find(|w| w.id == "budget.window")
            .map(|w| w.reason.as_str());
        assert_eq!(budget, Some("foo; foo bar"));
    }

    #[test]
    fn policy_file_order_irrelevant() {
        let mut a = base_snap();
        let mut b = base_snap();
        a.scanner_needles = vec!["ignoreme".into()];
        b.scanner_needles = vec!["ignoreme".into()];
        a.forbid_tools.insert("shell".into());
        b.forbid_tools.insert("shell".into());
        let act = act("action:write");
        assert_eq!(
            closed_names(&admit(&act, &a)),
            closed_names(&admit(&act, &b))
        );
        assert_eq!(admit(&act, &a).allow, admit(&act, &b).allow);
    }

    #[test]
    fn missing_parent_closes() {
        let mut snap = base_snap();
        snap.satisfied_actions.clear();
        let r = admit(&act("action:write"), &snap);
        assert!(!r.allow);
        assert!(closed_names(&r).contains("dag.parents"));
    }

    #[test]
    fn causal_regression_closes() {
        let mut snap = base_snap();
        snap.last_seq_by_agent.insert("agent-a".into(), 5);
        let mut a = act("action:write");
        a.sequence_number = 2;
        let r = admit(&a, &snap);
        assert!(!r.allow);
        assert!(closed_names(&r).contains("causal.sequence"));
    }

    #[test]
    fn causal_regression_and_replay_close() {
        let mut snap = base_snap();
        snap.last_seq_by_agent.insert("agent-a".into(), 5);
        for seq in [2, 5] {
            let mut a = act("action:write");
            a.sequence_number = seq;
            let r = admit(&a, &snap);
            assert!(!r.allow);
            assert!(closed_names(&r).contains("causal.sequence"));
        }
    }

    #[test]
    fn forecast_approval_closes() {
        let mut snap = base_snap();
        snap.forecast_require_approval = true;
        snap.forecast_anomaly_threshold = 3.0;
        let mut a = act("action:write");
        a.anomaly_score = 4.0;
        let r = admit(&a, &snap);
        assert!(!r.allow);
        assert!(closed_names(&r).contains("forecast.anomaly"));
    }

    #[test]
    fn env068_cached_forecast_score_does_not_close() {
        let mut snap = base_snap();
        snap.forecast_require_approval = true;
        snap.forecast_anomaly_threshold = 3.0;
        snap.forecast_cached_score = 9.0;
        let mut a = act("action:write");
        a.anomaly_score = 0.0;
        let r = admit(&a, &snap);
        assert!(r.allow);
        assert!(!closed_names(&r).contains("forecast.anomaly"));
    }

    fn own_source(file: &str) -> aep_source_check::RustSource {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join(file);
        match aep_source_check::RustSource::read(&path) {
            Ok(s) => s,
            Err(e) => panic!("source failed to parse: {e}"),
        }
    }

    #[test]
    fn env068_wall_forecast_reads_live_score_only() {
        let src = own_source("seq_walls.rs");
        let body = match src.function("wall_forecast") {
            Ok(b) => b,
            Err(e) => panic!("wall_forecast missing: {e}"),
        };
        assert!(!body.contains("forecast_cached_score"));
        assert!(body.contains("anomaly_score"));
        assert!(body.contains("is_finite()"));
        assert!(body.contains("forecast_anomaly_threshold"));
    }

    #[test]
    fn extra_closed_wall_denies_when_envelope_open() {
        let snap = base_snap();
        let extra = vec![AdmitWall::close("dock.capsule", "capsule missing")];
        let r = admit_with_extra(&act("action:write"), &snap, extra);
        assert!(!r.allow);
        assert!(closed_names(&r).contains("dock.capsule"));
    }

    #[test]
    fn extra_open_wall_does_not_close_open_envelope() {
        let snap = base_snap();
        let extra = vec![AdmitWall::open("dock.capsule")];
        let r = admit_with_extra(&act("action:write"), &snap, extra);
        assert!(r.allow);
        assert!(!closed_names(&r).contains("dock.capsule"));
    }

    #[test]
    fn empty_lattice_closes_membership_and_agent_permission() {
        let snap = Snapshot::default();
        let r = admit(&act("action:write"), &snap);
        assert!(!r.allow);
        let names = closed_names(&r);
        assert!(names.contains("dag.membership"));
        assert!(names.contains("gap.agent_permission"));
    }

    #[test]
    fn empty_lattice_closes_membership_permission_and_rego() {
        let snap = Snapshot::default();
        let r = admit(&act("action:write"), &snap);
        assert!(!r.allow);
        let names = closed_names(&r);
        assert!(names.contains("dag.membership"));
        assert!(names.contains("gap.agent_permission"));
        assert!(names.contains("rego.restricted"));
    }

    #[test]
    fn empty_lattice_does_not_open_no_lattice_configured() {
        let src = include_str!("lib.rs");
        let compact: String = src.chars().filter(|c| !c.is_whitespace()).collect();
        let open_empty = ["true,", "\"nolatticeconfigured\""].concat();
        assert!(!compact.contains(&open_empty));
        let spaced = ["true, ", "\"no lattice configured\""].concat();
        assert!(!src.contains(&spaced));
    }

    #[test]
    fn env043_cross_agent_parent_does_not_leak() {
        let mut snap = Snapshot::default();
        snap.lattice_nodes.extend([
            sample_node("root:ping", &[], &["*"], "system_event"),
            sample_node(
                "action:prepare",
                &["root:ping"],
                &["agent-a", "agent-b"],
                "agent_action",
            ),
            sample_node(
                "action:commit",
                &["action:prepare"],
                &["agent-a", "agent-b"],
                "agent_action",
            ),
        ]);
        snap.satisfied_actions.insert("root:ping".into());
        snap.bridge_ts_ms = 1000;
        snap.proven_scene_ids.insert("scene-a".into());
        snap.allowed_docks.insert("inference_engine".into());
        let mut a = act("action:prepare");
        a.agent_id = "agent-a".into();
        a.sequence_number = 1;
        let r = admit(&a, &snap);
        assert!(r.allow);
        let plan = plan_apply(&r, &snap);
        apply_admit(&mut snap, &a, &plan);
        assert!(action_is_satisfied(&snap, "action:prepare", "agent-a"));
        assert!(!action_is_satisfied(&snap, "action:prepare", "agent-b"));
        assert!(!snap.satisfied_actions.contains("action:prepare"));
        let mut b = act("action:commit");
        b.agent_id = "agent-b".into();
        b.sequence_number = 1;
        let r2 = admit(&b, &snap);
        assert!(!r2.allow);
        assert!(closed_names(&r2).contains("dag.parents"));
        let mut a2 = act("action:commit");
        a2.agent_id = "agent-a".into();
        a2.sequence_number = 2;
        let r3 = admit(&a2, &snap);
        assert!(r3.allow);
    }

    #[test]
    fn env043_system_parent_visible_to_listed_agent() {
        let snap = base_snap();
        let r = admit(&act("action:write"), &snap);
        assert!(r.allow);
    }

    #[test]
    fn env043_session_prefix_isolates_system_parent() {
        let mut snap = base_snap();
        snap.session_id = "sess-a".into();
        snap.satisfied_actions.clear();
        snap.satisfied_actions.insert("ses|sess-b|root:ping".into());
        let r = admit(&act("action:write"), &snap);
        assert!(!r.allow);
        assert!(closed_names(&r).contains("dag.parents"));
        snap.satisfied_actions.insert("ses|sess-a|root:ping".into());
        let r2 = admit(&act("action:write"), &snap);
        assert!(r2.allow);
    }

    #[test]
    fn missing_scene_id_closes() {
        let snap = base_snap();
        let mut a = act("action:write");
        a.scene_id.clear();
        let r = admit(&a, &snap);
        assert!(!r.allow);
        assert!(closed_names(&r).contains("scene.membership"));
    }

    #[test]
    fn empty_proven_scene_ids_closes() {
        let mut snap = base_snap();
        snap.proven_scene_ids.clear();
        let r = admit(&act("action:write"), &snap);
        assert!(!r.allow);
        assert!(closed_names(&r).contains("scene.membership"));
    }

    #[test]
    fn missing_dest_dock_closes() {
        let snap = base_snap();
        let mut a = act("action:write");
        a.dest_dock.clear();
        let r = admit(&a, &snap);
        assert!(!r.allow);
        assert!(closed_names(&r).contains("channel.dock"));
    }

    #[test]
    fn empty_allowed_docks_closes() {
        let mut snap = base_snap();
        snap.allowed_docks.clear();
        let r = admit(&act("action:write"), &snap);
        assert!(!r.allow);
        assert!(closed_names(&r).contains("channel.dock"));
    }

    #[test]
    fn missing_timestamps_closes() {
        let mut snap = base_snap();
        snap.bridge_ts_ms = 0;
        let r = admit(&act("action:write"), &snap);
        assert!(!r.allow);
        assert!(closed_names(&r).contains("time.authority"));
        let snap = base_snap();
        let mut a = act("action:write");
        a.agent_ts_ms = 0;
        let r = admit(&a, &snap);
        assert!(!r.allow);
        assert!(closed_names(&r).contains("time.authority"));
    }

    #[test]
    fn missing_sequence_number_closes() {
        let snap = base_snap();
        let mut a = act("action:write");
        a.sequence_number = 0;
        let r = admit(&a, &snap);
        assert!(!r.allow);
        assert!(closed_names(&r).contains("causal.sequence"));
    }

    #[test]
    fn dest_dock_binds_from_opened_frame_port() {
        let bound = dest_dock_from_opened_frame("", "inference_engine");
        assert_eq!(bound.as_str(), "inference_engine");
        let keep = dest_dock_from_opened_frame("dock-b", "inference_engine");
        assert_eq!(keep.as_str(), "dock-b");
        let empty = dest_dock_from_opened_frame("", "");
        assert!(empty.is_empty());
    }

    #[test]
    fn env066_fail_open_literals_are_gone() {
        let src = include_str!("lib.rs");
        let compact: String = src.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(!compact.contains("true,\"noscenebound\""));
        assert!(!compact.contains("true,\"notimestamps\""));
        assert!(!compact.contains("true,\"nodockbound\""));
        let seq = include_str!("seq_walls.rs");
        let seqc: String = seq.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(!seqc.contains("true,\"nosequencebound\""));
        assert!(seqc.contains("false,\"nosequencebound\""));
    }

    #[test]
    fn max_drift_is_not_pulse_length() {
        assert_eq!(Snapshot::default().max_drift_ms, 50);
        assert_ne!(Snapshot::default().max_drift_ms, 1000);
        let src = include_str!("lib.rs");
        let compact: String = src.chars().filter(|c| !c.is_whitespace()).collect();
        let needle = ["fn default_drift() -> i64 { ", "1000 }"].concat();
        let compact_needle: String = needle.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(!compact.contains(&compact_needle));
        let mut snap = base_snap();
        snap.bridge_ts_ms = 1_000_000;
        snap.max_drift_ms = 50;
        let mut a = act("action:write");
        a.agent_ts_ms = 1_000_040;
        assert!(admit(&a, &snap).allow);
        a.agent_ts_ms = 1_000_051;
        assert!(!admit(&a, &snap).allow);
        assert!(closed_names(&admit(&a, &snap)).contains("time.authority"));
    }

    #[test]
    fn empty_list_refuses_system_event() {
        let mut snap = base_snap();
        if let Some(node) = snap.lattice_nodes.get_mut("root:ping") {
            node.agent_permission.clear();
        }
        let mut a = act("root:ping");
        a.agent_id.clear();
        let r = admit(&a, &snap);
        assert!(!r.allow);
        assert!(closed_names(&r).contains("gap.agent_permission"));
        assert!(r.closed.iter().any(|w| w.id == "gap.agent_permission"
            && w.reason == "this agent does not have permission for this action"));
    }

    #[test]
    fn empty_list_refuses_external_event() {
        let mut snap = base_snap();
        snap.lattice_nodes
            .extend([sample_node("webhook:incoming", &[], &[], "external_event")]);
        let mut a = act("webhook:incoming");
        a.agent_id.clear();
        let r = admit(&a, &snap);
        assert!(!r.allow);
        assert!(closed_names(&r).contains("gap.agent_permission"));
    }

    #[test]
    fn agent_a_write_does_not_give_agent_b_write() {
        let snap = base_snap();
        let mut b = act("action:write");
        b.agent_id = "agent-b".into();
        let r = admit(&b, &snap);
        assert!(!r.allow);
        assert!(closed_names(&r).contains("gap.agent_permission"));
    }

    #[test]
    fn aep_sec_010_negative_i64_min_timestamp_denies_without_panic_and_empty_tool_denies_when_permit_tools_set(
    ) {
        let mut snap = base_snap();
        let mut a = act("action:write");
        a.agent_ts_ms = i64::MIN;
        let r = admit(&a, &snap);
        assert!(!r.allow);
        assert!(closed_names(&r).contains("time.authority"));

        let mut a2 = act("action:write");
        a2.agent_ts_ms = snap.bridge_ts_ms.wrapping_add(i64::MIN);
        let r2 = admit(&a2, &snap);
        assert!(!r2.allow);
        assert!(closed_names(&r2).contains("time.authority"));

        snap.permit_tools.insert("read_file".into());
        let mut a3 = act("action:write");
        a3.tool.clear();
        let r3 = admit(&a3, &snap);
        assert!(!r3.allow);
        assert!(closed_names(&r3).contains("covenant.tools"));
    }
}
