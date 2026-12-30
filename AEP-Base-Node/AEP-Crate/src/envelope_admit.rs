//! Live action_path admit for Base Node docks.
//! Fail-closed Admit on live dock. No skip for non-JSON or missing action_path.
//! Product live path is Rust LiveEntry. TypeScript processEvent is not a second product Admit.
//! Missing lattice, unreadable lattice YAML and empty action_path on an empty lattice are Deny.
//! Collect-all Deny for empty action_path runs before Apply. process_event must not mutate LiveEntry then return Event.
//! One Admit function. attach_live_walls then process_event. live_collect_all is not a second combinator.
//! Empty lattice closes dag.membership and gap.agent_permission. Do not reopen the earlier law change.
//! Unbound scene, channel, time and sequence close. dest_dock may bind from the opened frame docking port.
//! Admit collect-all then Apply runs on the Base Node pulse beat against the frozen seal snapshot.
//! aep-lattice-log Record must call admit_sealed_payload_on_live_dock before kernel INSERT.
//! Every ClosedWall construction sets class. Writing walls stay on the Admit pass.
use crate::BaseNodeError;
use aep_admit::AdmitWall;
use aep_admit_live_dock::{LiveDockContext, MemoryView, PureWallTrace};
use aep_dispatch_gate_kernel::{AdmittedFrame, CommitReceipt, DockDispatchCap};
use aep_evaluation_chain::{project_from_admit, MeetResult};
use aep_live_entry::{LiveEntry, ProcessOut};
use aep_one_live_evaluation::attach_live_walls_in_view;
use aep_wall_set_backpressure::{classify_wall, ClosedWall, DenyReport, CLASS_STRUCTURAL};
use serde_json::Value;
use std::path::Path;

/// Derive the 15-row evaluation-chain ledger directly from one live AdmitResult.
/// This is a read-only projection over the live closer and never decides traffic.
pub fn derive_evaluation_chain(result: &aep_envelope::AdmitResult) -> MeetResult {
    project_from_admit(result)
}

/// Derive the 15-row evaluation-chain ledger from a live Base Node verdict (`Ok(())` or `DenyReport`).
pub fn derive_evaluation_chain_from_verdict(verdict: &Result<(), DenyReport>) -> MeetResult {
    let admit_res = match verdict {
        Ok(()) => aep_envelope::AdmitResult::new(Vec::new(), Vec::new()),
        Err(report) => {
            let closed: Vec<AdmitWall> = report
                .closed
                .iter()
                .map(|w| AdmitWall::close(w.id.clone(), w.reason.clone()))
                .collect();
            aep_envelope::AdmitResult::new(closed, Vec::new())
        }
    };
    project_from_admit(&admit_res)
}

pub fn load_live_entry(data_dir: &Path) -> Result<LiveEntry, BaseNodeError> {
    let env_path = std::env::var("AEP_LATTICE_YAML")
        .ok()
        .filter(|p| !p.is_empty());
    load_live_entry_from_paths(env_path.as_deref().map(Path::new), data_dir)
}

fn bind_operator_proven_scenes(le: &mut LiveEntry, data_dir: &Path) {
    let mut scenes: Vec<String> = Vec::new();
    if let Ok(raw) = std::env::var("AEP_PROVEN_SCENES") {
        scenes.extend(
            raw.split([',', ';', '\n'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from),
        );
    }
    let file_path = data_dir.join("proven-scenes.txt");
    if let Ok(raw) = std::fs::read_to_string(&file_path) {
        scenes.extend(
            raw.lines()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('#'))
                .map(String::from),
        );
    }
    if !scenes.is_empty() {
        let _ = le.set_registered_scenes(scenes.iter().map(String::as_str));
    }
}

/// A set env path that is missing or unreadable is Deny. Do not fall through to data_dir.
/// A path that ends in .gap is read as a GAP lattice. Without an
/// env path the data dir lattice.yaml wins and lattice.gap is read when it is absent.
pub fn load_live_entry_from_paths(
    env_yaml: Option<&Path>,
    data_dir: &Path,
) -> Result<LiveEntry, BaseNodeError> {
    if let Some(p) = env_yaml {
        return match LiveEntry::from_lattice_file(p) {
            Ok(mut le) => {
                bind_operator_proven_scenes(&mut le, data_dir);
                Ok(le)
            }
            Err(_) => Err(BaseNodeError::LatticeYamlUnreadable),
        };
    }
    for name in ["lattice.yaml", "lattice.gap"] {
        let p = data_dir.join(name);
        if p.is_file() {
            return match LiveEntry::from_lattice_file(&p) {
                Ok(mut le) => {
                    bind_operator_proven_scenes(&mut le, data_dir);
                    Ok(le)
                }
                Err(_) => Err(BaseNodeError::LatticeYamlUnreadable),
            };
        }
    }
    Err(BaseNodeError::LatticeYamlMissing)
}

/// Public `process_sealed` entry point: evaluates Admit with `AgentControlHub` enforcement
/// resolved from `AEP_GAP_ROOT` (or default `AEP-Components/gap`, DENY on miss when missing
/// or unauthorized) so no public entry point bypasses Hub permissions (AEP-SEC-010 WP2).
pub fn admit_sealed_payload(live: &mut LiveEntry, plaintext: &[u8]) -> Result<(), BaseNodeError> {
    let hub = aep_agent_control_hub::AgentControlHub::load_from_gap(
        &aep_agent_control_hub::resolve_gap_root(),
    )
    .unwrap_or_else(|_| aep_agent_control_hub::AgentControlHub::empty());
    admit_sealed_payload_with_hub(live, plaintext, &hub)
}

/// Evaluate Admit for a sealed payload against an explicit `AgentControlHub` (DENY on miss).
pub fn admit_sealed_payload_with_hub(
    live: &mut LiveEntry,
    plaintext: &[u8],
    hub: &aep_agent_control_hub::AgentControlHub,
) -> Result<(), BaseNodeError> {
    let (agent_id, action_path) = serde_json::from_slice::<Value>(plaintext)
        .ok()
        .map(|val| {
            let agent = val
                .get("agent_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let action = val
                .get("action_path")
                .or_else(|| val.get("action"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            (agent, action)
        })
        .unwrap_or_default();
    let hub_permitted =
        !agent_id.is_empty() && !action_path.is_empty() && hub.agent_may(&agent_id, &action_path);
    let mut dock = LiveDockContext::unit_open().with_hub_permission(hub_permitted);
    if !agent_id.is_empty() {
        dock.agent_id = agent_id;
    }
    match admit_sealed_payload_report(live, plaintext, &dock) {
        Ok(()) => Ok(()),
        Err(r) => Err(BaseNodeError::from(r)),
    }
}

pub fn admit_sealed_payload_on_live_dock(
    live: &mut LiveEntry,
    plaintext: &[u8],
    dock: &LiveDockContext,
) -> Result<(), BaseNodeError> {
    match admit_sealed_payload_report(live, plaintext, dock) {
        Ok(()) => Ok(()),
        Err(r) => Err(BaseNodeError::from(r)),
    }
}

/// Admit, then the record step, then Apply, in one call under the live entry lock and
/// in the view of a memory.
///
/// `record` runs once after every wall is open and before the live entry changes. The
/// dock writes the ledger row there, so a frame is applied only with its row written.
/// A closed wall from `record` is a Deny that leaves the live entry unchanged.
///
/// `view` is read and never written. It may hand over the stored rows of the pure
/// wall family for byte identical text. Every wall still stands in the collect-all
/// pass and the verdict is the one that pass gives. The second part of the answer
/// names the rows of the pure family once the walls were compiled.
pub fn admit_sealed_payload_report_in_view(
    live: &mut LiveEntry,
    plaintext: &[u8],
    dock: &LiveDockContext,
    record: &mut dyn FnMut() -> Result<(), AdmitWall>,
    view: &MemoryView<'_>,
) -> (Result<(), DenyReport>, Option<PureWallTrace>) {
    let value: Value = match serde_json::from_slice(plaintext) {
        Ok(v) => v,
        Err(_) => {
            return (
                Err(DenyReport::from_error_and_closed(
                    "Admit collect-all walls then Apply: plaintext is not JSON",
                    &[ClosedWall::with_class(
                        "payload.json",
                        "plaintext is not JSON",
                        CLASS_STRUCTURAL,
                    )],
                )),
                None,
            );
        }
    };
    let action_path = value
        .get("action_path")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    // Empty action_path is collect-all Deny before Apply.
    if action_path.is_empty() {
        return (
            Err(DenyReport::from_error_and_closed(
                "Admit collect-all walls then Apply: missing action_path",
                &[ClosedWall::with_class(
                    "action.path",
                    "missing action_path",
                    CLASS_STRUCTURAL,
                )],
            )),
            None,
        );
    }
    let trace = attach_live_walls_in_view(live, &value, dock, view);
    let verdict = match live.process_event_recorded(value, record) {
        ProcessOut::Event(_) => Ok(()),
        ProcessOut::Reject(r) => {
            let closed: Vec<ClosedWall> = r
                .closed
                .iter()
                .map(|w| {
                    ClosedWall::with_class(
                        w.id.clone(),
                        w.reason.clone(),
                        classify_wall(&w.id, &w.reason),
                    )
                })
                .collect();
            Err(DenyReport::from_error_and_closed(&r.error, &closed))
        }
    };
    if tracing::enabled!(tracing::Level::DEBUG) {
        let chain = derive_evaluation_chain_from_verdict(&verdict);
        tracing::debug!(
            allow = chain.allow,
            closed_steps = chain.closed.len(),
            ledger_rows = chain.ledger.len(),
            "derived 15-row evaluation-chain projection"
        );
    }
    (verdict, Some(trace))
}

/// Admit, commit durable lattice-log evidence with a sealed [`AdmittedFrame`], mint a
/// linear [`DockDispatchCap`] and only then run Apply in the view of a memory.
///
/// Enforces the verified `aep-dispatch-gate-kernel` write-ahead progression so no
/// Base Node dock dispatch or bound outbound request starts without a committed receipt
/// matching `(event_id, payload_digest)`.
pub fn admit_sealed_payload_report_with_cap<F>(
    live: &mut LiveEntry,
    plaintext: &[u8],
    payload_digest: &str,
    dock: &LiveDockContext,
    commit_ledger: F,
    view: &MemoryView<'_>,
) -> (Result<DockDispatchCap, DenyReport>, Option<PureWallTrace>)
where
    F: FnOnce(&AdmittedFrame) -> Result<CommitReceipt, AdmitWall>,
{
    let value: Value = match serde_json::from_slice(plaintext) {
        Ok(v) => v,
        Err(_) => {
            return (
                Err(DenyReport::from_error_and_closed(
                    "Admit collect-all walls then Apply: plaintext is not JSON",
                    &[ClosedWall::with_class(
                        "payload.json",
                        "plaintext is not JSON",
                        CLASS_STRUCTURAL,
                    )],
                )),
                None,
            );
        }
    };
    let action_path = value
        .get("action_path")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if action_path.is_empty() {
        return (
            Err(DenyReport::from_error_and_closed(
                "Admit collect-all walls then Apply: missing action_path",
                &[ClosedWall::with_class(
                    "action.path",
                    "missing action_path",
                    CLASS_STRUCTURAL,
                )],
            )),
            None,
        );
    }
    let trace = attach_live_walls_in_view(live, &value, dock, view);
    let cap_res = match live.process_event_with_dispatch_cap(value, payload_digest, commit_ledger) {
        Ok((_ev, cap)) => Ok(cap),
        Err(r) => {
            let closed: Vec<ClosedWall> = r
                .closed
                .iter()
                .map(|w| {
                    ClosedWall::with_class(
                        w.id.clone(),
                        w.reason.clone(),
                        classify_wall(&w.id, &w.reason),
                    )
                })
                .collect();
            Err(DenyReport::from_error_and_closed(&r.error, &closed))
        }
    };
    if tracing::enabled!(tracing::Level::DEBUG) {
        let verdict_unit = cap_res.as_ref().map(|_| ()).map_err(Clone::clone);
        let chain = derive_evaluation_chain_from_verdict(&verdict_unit);
        tracing::debug!(
            allow = chain.allow,
            closed_steps = chain.closed.len(),
            ledger_rows = chain.ledger.len(),
            "derived 15-row evaluation-chain projection"
        );
    }
    (cap_res, Some(trace))
}

/// Admit, then the record step, then Apply, without a memory.
pub fn admit_sealed_payload_report_recorded(
    live: &mut LiveEntry,
    plaintext: &[u8],
    dock: &LiveDockContext,
    record: &mut dyn FnMut() -> Result<(), AdmitWall>,
) -> Result<(), DenyReport> {
    admit_sealed_payload_report_in_view(
        live,
        plaintext,
        dock,
        record,
        &MemoryView::without_memory(),
    )
    .0
}

/// Admit then Apply with no record step. The lattice log and the unit paths use this.
pub fn admit_sealed_payload_report(
    live: &mut LiveEntry,
    plaintext: &[u8],
    dock: &LiveDockContext,
) -> Result<(), DenyReport> {
    admit_sealed_payload_report_recorded(live, plaintext, dock, &mut || Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aep_live_entry::Element;
    use aep_wall_set_backpressure::{CLASS_CAPABILITY, CLASS_WRITING};
    fn yaml() -> &'static str {
        "actions:\n  root:ping:\n    category: system_event\n    parents: []\n    children: []\n    agent_permission: [\"*\"]\n  action:write:\n    category: agent_action\n    parents: [\"root:ping\"]\n    children: []\n    agent_permission: [\"agent-a\"]\n"
    }
    #[test]
    fn denies_non_json() {
        let mut le = LiveEntry::new();
        let err = admit_sealed_payload(&mut le, b"not-json").expect_err("deny");
        assert!(err
            .to_string()
            .contains("Admit collect-all walls then Apply"));
    }
    #[test]
    fn denies_without_action_path() {
        let mut le = LiveEntry::new();
        let err = admit_sealed_payload(&mut le, br#"{"type":"PING"}"#).expect_err("deny");
        assert!(err
            .to_string()
            .contains("Admit collect-all walls then Apply"));
    }
    #[test]
    fn ping_meets_admit() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        let err = admit_sealed_payload(&mut le, br#"{"type":"PING"}"#).expect_err("deny");
        assert!(err
            .to_string()
            .contains("Admit collect-all walls then Apply"));
    }
    #[test]
    fn ping_with_action_path_allows() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        le.register_scene("scene-a").expect("register scene");
        let mut hub = aep_agent_control_hub::AgentControlHub::empty();
        hub.permissions
            .push(aep_agent_control_hub::HubAgentPermission {
                agent_id: String::from("agent-a"),
                action: String::from("root:ping"),
            });
        let body = br#"{"type":"PING","action_path":"root:ping","agent_id":"agent-a","payload":{"ok":true},"timestamp":1000000,"target_id":"scene-a","_sequenceNumber":1}"#;
        assert!(admit_sealed_payload_with_hub(&mut le, body, &hub).is_ok());
    }
    #[test]
    fn denies_unknown_path() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        let body = br#"{"type":"CUSTOM","action_path":"bogus:path","payload":{"ok":true},"timestamp":1000000}"#;
        let err = admit_sealed_payload(&mut le, body).expect_err("deny");
        assert!(err
            .to_string()
            .contains("Admit collect-all walls then Apply"));
    }
    #[test]
    fn allows_known_path() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        le.register_scene("scene-a").expect("register scene");
        le.snapshot
            .satisfied_actions
            .insert(String::from("root:ping"));
        let mut hub = aep_agent_control_hub::AgentControlHub::empty();
        hub.permissions
            .push(aep_agent_control_hub::HubAgentPermission {
                agent_id: String::from("agent-a"),
                action: String::from("action:write"),
            });
        let body = br#"{"type":"CUSTOM","action_path":"action:write","agent_id":"agent-a","payload":{"ok":true},"timestamp":1000000,"target_id":"scene-a","_sequenceNumber":1}"#;
        assert!(admit_sealed_payload_with_hub(&mut le, body, &hub).is_ok());
    }
    #[test]
    fn aep_sec_010_process_sealed_enforces_hub_permissions() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        le.register_scene("scene-a").expect("register scene");
        // Even though lattice YAML permits "*" on root:ping, process_sealed enforces
        // AgentControlHub (DENY on miss) and refuses unauthorized callers.
        let body = br#"{"type":"PING","action_path":"root:ping","agent_id":"ungranted-agent","payload":{"ok":true},"timestamp":1000000,"target_id":"scene-a","_sequenceNumber":1}"#;
        let err = admit_sealed_payload(&mut le, body).expect_err("unauthorized caller must deny");
        assert!(
            err.to_string().contains("hub permission denied"),
            "expected hub permission denied wall, got: {err}"
        );
        // With an explicit grant in AgentControlHub, admit_sealed_payload_with_hub allows.
        let mut hub = aep_agent_control_hub::AgentControlHub::empty();
        hub.permissions
            .push(aep_agent_control_hub::HubAgentPermission {
                agent_id: String::from("granted-agent"),
                action: String::from("root:ping"),
            });
        let granted_body = br#"{"type":"PING","action_path":"root:ping","agent_id":"granted-agent","payload":{"ok":true},"timestamp":1000000,"target_id":"scene-a","_sequenceNumber":1}"#;
        assert!(admit_sealed_payload_with_hub(&mut le, granted_body, &hub).is_ok());
    }
    #[test]
    fn skip_tests_are_gone() {
        let src = include_str!("envelope_admit.rs");
        let a = ["skips", "_non_json"].concat();
        let b = ["skips", "_without_action_path"].concat();
        let c = ["Err(_) => return Ok", "(())"].concat();
        assert!(!src.contains(&a));
        assert!(!src.contains(&b));
        assert!(!src.contains(&c));
    }
    /// envelope_admit.rs read through the one source check.
    fn own_source() -> aep_source_check::RustSource {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("envelope_admit.rs");
        aep_source_check::RustSource::read(&path).expect("envelope_admit.rs parses")
    }

    #[test]
    fn live_dock_is_on_path() {
        let src = own_source();
        let prod = src.production();
        assert!(prod.contains("aep_admit_live_dock"));
        assert!(prod.contains("aep_one_live_evaluation"));
        let admit = src
            .function("admit_sealed_payload_report_in_view")
            .expect("admit_sealed_payload_report_in_view");
        assert!(admit.contains("attach_live_walls"));
        assert!(admit.contains("process_event"));
        assert!(!prod.contains("live_collect_all("));
    }
    #[test]
    fn non_json_report_has_payload_wall() {
        let mut le = LiveEntry::new();
        let err = admit_sealed_payload_report(&mut le, b"not-json", &LiveDockContext::unit_open())
            .expect_err("deny");
        assert!(err.closed.iter().any(|w| w.id == "payload.json"));
        assert!(err
            .closed
            .iter()
            .any(|w| w.id == "payload.json" && w.class == "structural"));
        assert!(err.reseal_required);
        assert!(err.repairs.iter().any(|h| h.kind == "reseal_new_capsule"));
    }
    #[test]
    fn missing_action_path_report_has_action_path_wall() {
        let mut le = LiveEntry::new();
        let err = admit_sealed_payload_report(
            &mut le,
            br#"{"type":"PING"}"#,
            &LiveDockContext::unit_open(),
        )
        .expect_err("deny");
        assert!(err.closed.iter().any(|w| w.id == "action.path"));
        assert!(err
            .closed
            .iter()
            .any(|w| w.id == "action.path" && w.class == "structural"));
        assert!(err.repairs.iter().any(|h| h.field == "action_path"));
    }
    #[test]
    fn empty_lattice_agent_permission_is_capability_class() {
        let mut le = LiveEntry::new();
        let mut map = serde_json::Map::new();
        map.insert(String::from("type"), Value::String(String::from("PING")));
        map.insert(
            String::from("action_path"),
            Value::String(String::from("root:ping")),
        );
        let body = serde_json::to_vec(&Value::Object(map)).expect("body");
        let err = admit_sealed_payload_report(&mut le, &body, &LiveDockContext::unit_open())
            .expect_err("deny");
        assert!(err
            .closed
            .iter()
            .any(|w| w.id == "gap.agent_permission" && w.class == CLASS_CAPABILITY));
        assert!(err
            .closed
            .iter()
            .any(|w| w.id == "dag.membership" && w.class == CLASS_STRUCTURAL));
    }
    #[test]
    fn writing_wall_maps_to_writing_class() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        let mut map = serde_json::Map::new();
        map.insert(String::from("type"), Value::String(String::from("PING")));
        map.insert(
            String::from("action_path"),
            Value::String(String::from("root:ping")),
        );
        map.insert(String::from("timestamp"), Value::from(1000000));
        map.insert(
            String::from("target_id"),
            Value::String(String::from("scene-a")),
        );
        map.insert(String::from("_sequenceNumber"), Value::from(1));
        let mut payload = serde_json::Map::new();
        let mut note = String::from("hello");
        note.push('\u{2014}');
        note.push_str("world");
        payload.insert(String::from("note"), Value::String(note));
        map.insert(String::from("payload"), Value::Object(payload));
        let body = serde_json::to_vec(&Value::Object(map)).expect("body");
        let err = admit_sealed_payload_report(&mut le, &body, &LiveDockContext::unit_open())
            .expect_err("deny");
        assert!(err
            .closed
            .iter()
            .any(|w| w.id == "writing:no_em_dashes" && w.class == CLASS_WRITING));
    }
    fn deny_empty_lattice(le: &mut LiveEntry, body: &[u8]) {
        let err = admit_sealed_payload(le, body).expect_err("deny");
        assert!(
            err.to_string()
                .contains("Admit collect-all walls then Apply")
                || err.to_string().contains("Lattice required")
        );
    }
    #[test]
    fn missing_lattice_is_start_failure() {
        let dir = tempfile::tempdir().expect("tmp");
        let loaded = load_live_entry(dir.path());
        let err = match loaded {
            Ok(_) => panic!("deny"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("lattice yaml missing"));
    }
    #[test]
    fn unreadable_lattice_yaml_is_start_failure() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::write(dir.path().join("lattice.yaml"), "{{ not a lattice").expect("bad yaml");
        let loaded = load_live_entry(dir.path());
        let err = match loaded {
            Ok(_) => panic!("deny"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("unreadable lattice yaml"));
    }
    #[test]
    fn env_yaml_unreadable_is_start_failure() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::write(dir.path().join("lattice.yaml"), yaml()).expect("good yaml");
        let bad = dir.path().join("bad.yaml");
        std::fs::write(&bad, "{{ not a lattice").expect("bad yaml");
        let loaded = load_live_entry_from_paths(Some(&bad), dir.path());
        let err = match loaded {
            Ok(_) => panic!("deny"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("unreadable lattice yaml"));
    }
    fn gap_of(yaml_text: &str) -> String {
        format!("address:\n  domain: aep.lattice\n  id: test.v1\npattern: test lattice\n---\nkind: aep.lattice\n{yaml_text}")
    }
    fn node_ids(le: &LiveEntry) -> Vec<String> {
        let mut ids: Vec<String> = le.snapshot.lattice_nodes.keys().cloned().collect();
        ids.sort();
        ids
    }
    #[test]
    fn data_dir_lattice_gap_boots_like_its_yaml_twin() {
        let yaml_dir = tempfile::tempdir().expect("tmp");
        std::fs::write(yaml_dir.path().join("lattice.yaml"), yaml()).expect("yaml");
        let gap_dir = tempfile::tempdir().expect("tmp");
        std::fs::write(gap_dir.path().join("lattice.gap"), gap_of(yaml())).expect("gap");
        let from_yaml = load_live_entry_from_paths(None, yaml_dir.path()).expect("yaml boot");
        let from_gap = load_live_entry_from_paths(None, gap_dir.path()).expect("gap boot");
        assert!(!node_ids(&from_gap).is_empty());
        assert_eq!(node_ids(&from_yaml), node_ids(&from_gap));
    }
    #[test]
    fn env_gap_path_is_read_as_gap() {
        let dir = tempfile::tempdir().expect("tmp");
        let g = dir.path().join("cluster-lattice.gap");
        std::fs::write(&g, gap_of(yaml())).expect("gap");
        let le = load_live_entry_from_paths(Some(&g), dir.path()).expect("env gap boot");
        assert!(!node_ids(&le).is_empty());
    }
    #[test]
    fn gap_without_lattice_document_is_start_failure() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::write(
            dir.path().join("lattice.gap"),
            "address:\n  id: x\npattern: none\n",
        )
        .expect("gap");
        let err = match load_live_entry_from_paths(None, dir.path()) {
            Ok(_) => panic!("deny"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("unreadable lattice yaml"));
    }
    #[test]
    fn data_dir_yaml_wins_over_gap() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::write(dir.path().join("lattice.yaml"), yaml()).expect("yaml");
        std::fs::write(dir.path().join("lattice.gap"), "address:\n  id: x\n").expect("gap");
        assert!(load_live_entry_from_paths(None, dir.path()).is_ok());
    }
    #[test]
    fn empty_action_path_on_empty_lattice_is_deny() {
        let mut le = LiveEntry::new();
        deny_empty_lattice(&mut le, br#"{"type":"STATE_DELTA"}"#);
    }

    #[test]
    fn non_empty_action_path_on_empty_lattice_is_deny() {
        let mut le = LiveEntry::new();
        deny_empty_lattice(&mut le, br#"{"type":"PING","action_path":"root:ping"}"#);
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
    fn empty_action_path_is_deny_with_no_live_entry_mutation() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        seed_component(&mut le);
        let before_ts = le.snapshot.bridge_ts_ms;
        let body = br#"{"type":"STATE_DELTA","delta":[{"op":"replace","path":"/elements/CP-00001/z","value":21}]}"#;
        let err = admit_sealed_payload(&mut le, body).expect_err("deny");
        assert!(err
            .to_string()
            .contains("Admit collect-all walls then Apply"));
        assert!(err.to_string().contains("missing action_path"));
        assert_eq!(le.live.get("CP-00001").unwrap().z, 20);
        assert_eq!(le.snapshot.bridge_ts_ms, before_ts);
        assert!(!le.forecast.contains_key("CP-00001"));
    }
    #[test]
    fn forecast_without_action_path_does_not_write_coordinates() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1000000);
        let before_ts = le.snapshot.bridge_ts_ms;
        let body = br#"{"type":"CUSTOM","dynaep_type":"AEP_RUNTIME_COORDINATES","target_id":"CP-00001","coordinates":{"x":1,"y":2}}"#;
        let err = admit_sealed_payload(&mut le, body).expect_err("deny");
        assert!(err
            .to_string()
            .contains("Admit collect-all walls then Apply"));
        assert!(!le.forecast.contains_key("CP-00001"));
        assert_eq!(le.snapshot.bridge_ts_ms, before_ts);
    }
    #[test]
    fn process_event_must_not_mutate_then_envelope_admit_err() {
        let mut pe_live = LiveEntry::from_yaml(yaml()).expect("yaml");
        pe_live.set_clock_ms(1000000);
        seed_component(&mut pe_live);
        let mut admit_live = LiveEntry::from_yaml(yaml()).expect("yaml");
        admit_live.set_clock_ms(1000000);
        seed_component(&mut admit_live);
        let body = br#"{"type":"STATE_DELTA","delta":[{"op":"replace","path":"/elements/CP-00001/z","value":21}]}"#;
        let ev: Value = serde_json::from_slice(body).unwrap();
        let pe = pe_live.process_event(ev);
        let admit = admit_sealed_payload(&mut admit_live, body);
        assert!(admit.is_err());
        match pe {
            ProcessOut::Event(_) => panic!("process_event returned Event then envelope_admit Err"),
            ProcessOut::Reject(_) => {}
        }
        assert_eq!(pe_live.live.get("CP-00001").unwrap().z, 20);
        assert_eq!(admit_live.live.get("CP-00001").unwrap().z, 20);
        assert_eq!(pe_live.snapshot.bridge_ts_ms, 1000000);
        assert_eq!(admit_live.snapshot.bridge_ts_ms, 1000000);
        assert!(!pe_live.forecast.contains_key("CP-00001"));
        assert!(!admit_live.forecast.contains_key("CP-00001"));
    }
    #[test]
    fn collect_all_deny_runs_before_process_event() {
        let src = own_source();
        let body = src
            .function("admit_sealed_payload_report_in_view")
            .expect("admit_sealed_payload_report_in_view");
        let empty = body.find("action_path.is_empty()").expect("empty check");
        let pe = body.find("live.process_event").expect("process_event");
        assert!(
            empty < pe,
            "empty action_path Deny must run before process_event"
        );
        let late = ["ProcessOut::Event(_) =>", "{ if action_path.is_empty() }"].concat();
        assert!(!src.production().contains(&late));
    }

    #[test]
    fn dispatch_cap_entry_rejects_mismatched_commit_and_mints_on_match() {
        let mut le = LiveEntry::from_yaml(yaml()).expect("yaml");
        le.set_clock_ms(1_000_000);
        le.register_scene("scene-a").expect("register scene");
        let body = br#"{"type":"PING","action_path":"root:ping","agent_id":"agent-a","payload":{"ok":true},"timestamp":1000000,"target_id":"scene-a","_sequenceNumber":1}"#;
        let dock = LiveDockContext::unit_open();
        let (bad_res, _) = admit_sealed_payload_report_with_cap(
            &mut le,
            body,
            "sha256:frame-1",
            &dock,
            |_admitted| Ok(CommitReceipt::new(5, "sha256:tampered", 5)),
            &MemoryView::without_memory(),
        );
        assert!(bad_res.is_err());

        let (ok_res, _) = admit_sealed_payload_report_with_cap(
            &mut le,
            body,
            "sha256:frame-1",
            &dock,
            |admitted| {
                assert!(admitted.is_allowed());
                Ok(CommitReceipt::new(
                    9,
                    admitted.payload_digest().to_string(),
                    9,
                ))
            },
            &MemoryView::without_memory(),
        );
        let cap = ok_res.expect("matching receipt mints DockDispatchCap");
        assert_eq!(cap.event_id(), 9);
        assert_eq!(cap.payload_digest(), "sha256:frame-1");
    }
}
