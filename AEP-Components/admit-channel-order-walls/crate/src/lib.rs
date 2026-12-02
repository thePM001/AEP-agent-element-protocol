// Fold channel and partial-order into Admit walls.

use aep_admit::{admit_collect_all, AdmitResult, AdmitWall};

pub const WALL_CHANNEL_LATTICE_ONLY: &str = "channel:lattice_only";
pub const WALL_CHANNEL_NON_FRAME: &str = "channel:non_frame_docking";
pub const WALL_CHANNEL_REQUIRED: &str = "channel:required_fields";
pub const WALL_CHANNEL_CONTRACT: &str = "channel:contract_inactive";
pub const WALL_CHANNEL_RATE: &str = "channel:rate_limit";
pub const WALL_ORDER_ROOT: &str = "order:root";
pub const WALL_ORDER_PARTIAL: &str = "order:partial_order";

pub const ALLOWED_FRAME_WIRES: &[&str] = &["frame", "lattice_channel", "lattice_frame"];
const DOCKING_PORTS: &[&str] = &[
    "inference_engine",
    "validation_engine",
    "future_features",
    "regulation_module",
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChannelCompileInput {
    pub channel_id: String,
    pub agent_id: String,
    pub session_id: String,
    pub docking_port: String,
    pub contract_id: String,
    pub has_capsule: bool,
    pub contract_active: bool,
    pub docking_wire: String,
    pub rate_limited: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PartialOrderCompileInput {
    pub action_path: String,
    pub parents: Vec<String>,
    pub satisfied: Vec<String>,
    pub agent_id: String,
    pub session_id: String,
}

fn emit(id: &str, closed: bool, reason: &str) -> AdmitWall {
    if closed {
        AdmitWall::close(id, reason)
    } else {
        AdmitWall::open(id)
    }
}

pub fn wire_is_allowed_frame(wire: &str) -> bool {
    let w = wire.trim().to_ascii_lowercase();
    ALLOWED_FRAME_WIRES.iter().any(|n| *n == w)
}

fn port_known(port: &str) -> bool {
    let p = port.trim().to_ascii_lowercase();
    DOCKING_PORTS.iter().any(|n| *n == p)
}

/// Compile lattice channel invariants into Admit walls. One wall per rule.
pub fn compile_channel_walls(input: &ChannelCompileInput) -> Vec<AdmitWall> {
    let mut walls = Vec::new();
    let wire = input.docking_wire.trim();
    let non_frame = !wire_is_allowed_frame(wire);
    let frame_ok = !input.channel_id.trim().is_empty() && input.has_capsule && !non_frame;
    walls.push(emit(
        WALL_CHANNEL_LATTICE_ONLY,
        !frame_ok,
        "Lattice channel frame required. Missing channel_id or capsule",
    ));
    let non_frame_closed = non_frame;
    let mut non_frame_reason = String::from("Plain docking wire '");
    if wire.is_empty() {
        non_frame_reason.push_str("empty");
    } else {
        non_frame_reason.push_str(wire);
    }
    non_frame_reason.push_str("' is not a lattice frame");
    walls.push(emit(
        WALL_CHANNEL_NON_FRAME,
        non_frame_closed,
        &non_frame_reason,
    ));
    let port_ok = port_known(&input.docking_port);
    let required_closed = input.agent_id.trim().is_empty()
        || input.session_id.trim().is_empty()
        || input.contract_id.trim().is_empty()
        || !port_ok;
    walls.push(emit(
        WALL_CHANNEL_REQUIRED,
        required_closed,
        "Lattice channel required fields missing or docking port unknown",
    ));
    walls.push(emit(
        WALL_CHANNEL_CONTRACT,
        !input.contract_active,
        "Lattice channel contract is not active",
    ));
    walls.push(emit(
        WALL_CHANNEL_RATE,
        input.rate_limited,
        "Lattice channel rate limit closed",
    ));
    walls
}

fn parent_satisfied(parent: &str, satisfied: &[String], agent_id: &str, session_id: &str) -> bool {
    aep_admit::parent_satisfied_partitioned(session_id, agent_id, parent, satisfied)
}

pub fn order_parent_wall_id(parent: &str) -> String {
    let mut id = String::from("order:parent:");
    id.push_str(parent);
    id
}

/// Compile all-parents per-agent partial-order into Admit walls. Collect-all later.
pub fn compile_partial_order_walls(input: &PartialOrderCompileInput) -> Vec<AdmitWall> {
    let mut walls = Vec::new();
    if input.parents.is_empty() {
        walls.push(emit(WALL_ORDER_ROOT, false, ""));
        walls.push(emit(WALL_ORDER_PARTIAL, false, ""));
        return walls;
    }
    let mut missing: Vec<String> = Vec::new();
    for parent in &input.parents {
        let ok = parent_satisfied(parent, &input.satisfied, &input.agent_id, &input.session_id);
        let id = order_parent_wall_id(parent);
        if ok {
            walls.push(emit(&id, false, ""));
        } else {
            let mut reason = String::from("Missing parent action '");
            reason.push_str(parent);
            reason.push_str("' for '");
            reason.push_str(&input.action_path);
            reason.push('\'');
            walls.push(emit(&id, true, &reason));
            missing.push(parent.clone());
        }
    }
    if missing.is_empty() {
        walls.push(emit(WALL_ORDER_PARTIAL, false, ""));
    } else {
        let mut reason = String::from("Partial-order violation: missing parents for '");
        reason.push_str(&input.action_path);
        reason.push_str("': ");
        reason.push_str(&missing.join(", "));
        walls.push(emit(WALL_ORDER_PARTIAL, true, &reason));
    }
    walls
}

/// Fold channel walls and partial-order walls plus extras into one collect-all pass.
pub fn fold_channel_order_into_admit(
    channel: &ChannelCompileInput,
    order: &PartialOrderCompileInput,
    extra: &[AdmitWall],
) -> AdmitResult {
    let mut walls = compile_channel_walls(channel);
    walls.extend(compile_partial_order_walls(order));
    walls.extend(extra.iter().cloned());
    admit_collect_all(&walls)
}

pub fn parse_bool(raw: &str) -> bool {
    let s = raw.trim().to_ascii_lowercase();
    s == "true" || s == "1" || s == "yes" || s == "closed"
}

fn kv_line(line: &str) -> Option<(String, String)> {
    line.split_once('=')
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
}

pub fn parse_channel_from_text(text: &str) -> ChannelCompileInput {
    let mut input = ChannelCompileInput::default();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
            continue;
        }
        let (k, v) = match kv_line(line) {
            Some(p) => p,
            None => continue,
        };
        match k.as_str() {
            "channel_id" => input.channel_id = v,
            "agent_id" => input.agent_id = v,
            "session_id" => input.session_id = v,
            "docking_port" => input.docking_port = v,
            "contract_id" => input.contract_id = v,
            "capsule" | "has_capsule" => input.has_capsule = parse_bool(&v),
            "contract_active" => input.contract_active = parse_bool(&v),
            "docking_wire" | "docking" => input.docking_wire = v,
            "rate_limited" => input.rate_limited = parse_bool(&v),
            _ => {}
        }
    }
    input
}

pub fn parse_order_from_text(text: &str) -> PartialOrderCompileInput {
    let mut input = PartialOrderCompileInput::default();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
            continue;
        }
        let (k, v) = match kv_line(line) {
            Some(p) => p,
            None => continue,
        };
        match k.as_str() {
            "action_path" => input.action_path = v,
            "parent" => {
                if !v.is_empty() {
                    input.parents.push(v);
                }
            }
            "satisfied" => {
                if !v.is_empty() {
                    input.satisfied.push(v);
                }
            }
            "agent_id" => input.agent_id = v,
            "session_id" => input.session_id = v,
            _ => {}
        }
    }
    input
}

pub fn parse_extra_walls(text: &str) -> Vec<AdmitWall> {
    let mut extra = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
            continue;
        }
        if !line.contains('\t') && !line.starts_with("id=") {
            continue;
        }
        let mut id = String::new();
        let mut closed = false;
        let mut reason = String::new();
        for part in line.split('\t') {
            if let Some((k, v)) = part.split_once('=') {
                match k.trim() {
                    "id" => id = v.trim().to_string(),
                    "closed" => closed = parse_bool(v),
                    "reason" => reason = v.trim().to_string(),
                    _ => {}
                }
            }
        }
        if id.is_empty() {
            continue;
        }
        if id.starts_with("channel:") || id.starts_with("order:") || id.starts_with("parent=") {
            continue;
        }
        if closed {
            extra.push(AdmitWall::close(id, reason));
        } else {
            extra.push(AdmitWall::open(id));
        }
    }
    extra
}

/// Run the fold on a fixed frame and check that channel, partial-order and extra walls all close.
pub fn run_gate() -> Result<i32, String> {
    let channel = ChannelCompileInput {
        channel_id: String::new(),
        agent_id: String::new(),
        session_id: String::new(),
        docking_port: String::new(),
        contract_id: String::new(),
        has_capsule: false,
        contract_active: false,
        docking_wire: String::from("ping"),
        rate_limited: false,
    };
    let mut order = PartialOrderCompileInput {
        action_path: String::from("agent:execute"),
        ..Default::default()
    };
    order.parents.push(String::from("agent:propose_action"));
    order.agent_id = String::from("agent-a");
    let extra = vec![AdmitWall::close(
        "constraint:required_field:alpha",
        "alpha required",
    )];
    let admit = fold_channel_order_into_admit(&channel, &order, &extra);
    if admit.allow {
        return Err(String::from("expected closed walls"));
    }
    let ids: Vec<&str> = admit.closed.iter().map(|w| w.id.as_str()).collect();
    if !ids.contains(&WALL_CHANNEL_LATTICE_ONLY) {
        return Err(String::from("channel lattice_only wall missing"));
    }
    if !ids.contains(&WALL_CHANNEL_NON_FRAME) {
        return Err(String::from("channel non_frame wall missing"));
    }
    let parent_id = order_parent_wall_id("agent:propose_action");
    if !ids.contains(&parent_id.as_str()) {
        return Err(String::from("partial-order parent wall missing"));
    }
    if !ids.contains(&"constraint:required_field:alpha") {
        return Err(String::from("extra constraint wall dropped"));
    }
    println!(
        "aep-admit-channel-order-walls ok closed={}",
        admit.closed.len()
    );
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_channel() -> ChannelCompileInput {
        ChannelCompileInput {
            channel_id: String::from("ex.dynaep.event"),
            agent_id: String::from("agent-a"),
            session_id: String::from("sess-1"),
            docking_port: String::from("inference_engine"),
            contract_id: String::from("PM-DYNAEP-001"),
            has_capsule: true,
            contract_active: true,
            docking_wire: String::from("frame"),
            rate_limited: false,
        }
    }

    #[test]
    fn valid_frame_opens_channel_walls() {
        let walls = compile_channel_walls(&valid_channel());
        let admit = admit_collect_all(&walls);
        assert!(admit.allow);
        assert!(admit.closed.is_empty());
    }

    #[test]
    fn ping_wire_and_missing_capsule_both_close() {
        let mut ch = valid_channel();
        ch.has_capsule = false;
        ch.docking_wire = String::from("ping");
        ch.channel_id = String::new();
        let admit = admit_collect_all(&compile_channel_walls(&ch));
        assert!(!admit.allow);
        let ids: Vec<&str> = admit.closed.iter().map(|w| w.id.as_str()).collect();
        assert!(ids.contains(&WALL_CHANNEL_LATTICE_ONLY));
        assert!(ids.contains(&WALL_CHANNEL_NON_FRAME));
    }

    #[test]
    fn register_lrp_is_plain_docking() {
        let mut ch = valid_channel();
        ch.docking_wire = String::from("register_lrp");
        let admit = admit_collect_all(&compile_channel_walls(&ch));
        assert!(!admit.allow);
        assert!(admit.closed.iter().any(|w| w.id == WALL_CHANNEL_NON_FRAME));
    }

    #[test]
    fn inactive_contract_closes() {
        let mut ch = valid_channel();
        ch.contract_active = false;
        let admit = admit_collect_all(&compile_channel_walls(&ch));
        assert!(!admit.allow);
        assert!(admit.closed.iter().any(|w| w.id == WALL_CHANNEL_CONTRACT));
    }

    #[test]
    fn root_action_opens_order_walls() {
        let order = PartialOrderCompileInput {
            action_path: String::from("webhook:incoming"),
            parents: Vec::new(),
            satisfied: Vec::new(),
            agent_id: String::from("agent-a"),
            session_id: String::new(),
        };
        let admit = admit_collect_all(&compile_partial_order_walls(&order));
        assert!(admit.allow);
    }

    #[test]
    fn all_parents_required_not_any_parent() {
        let order = PartialOrderCompileInput {
            action_path: String::from("agent:execute"),
            parents: vec![
                String::from("agent:propose_action"),
                String::from("agent:validate"),
            ],
            satisfied: vec![String::from("agent-a:agent:propose_action")],
            agent_id: String::from("agent-a"),
            session_id: String::new(),
        };
        let admit = admit_collect_all(&compile_partial_order_walls(&order));
        assert!(!admit.allow);
        let ids: Vec<&str> = admit.closed.iter().map(|w| w.id.as_str()).collect();
        let missing = order_parent_wall_id("agent:validate");
        let ok_parent = order_parent_wall_id("agent:propose_action");
        assert!(ids.contains(&missing.as_str()));
        assert!(!ids.contains(&ok_parent.as_str()));
        assert!(ids.contains(&WALL_ORDER_PARTIAL));
    }

    #[test]
    fn per_agent_key_or_global_parent_counts() {
        let order = PartialOrderCompileInput {
            action_path: String::from("agent:execute"),
            parents: vec![String::from("agent:propose_action")],
            satisfied: vec![String::from("agent:propose_action")],
            agent_id: String::from("agent-a"),
            session_id: String::new(),
        };
        let admit = admit_collect_all(&compile_partial_order_walls(&order));
        assert!(admit.allow);
    }

    #[test]
    fn env043_other_agent_key_does_not_open_parent() {
        let order = PartialOrderCompileInput {
            action_path: String::from("agent:execute"),
            parents: vec![String::from("agent:propose_action")],
            satisfied: vec![String::from("agt|agent-a|agent:propose_action")],
            agent_id: String::from("agent-b"),
            session_id: String::new(),
        };
        let admit = admit_collect_all(&compile_partial_order_walls(&order));
        assert!(!admit.allow);
    }

    #[test]
    fn session_partition_isolates_parent_satisfaction() {
        let blocked = PartialOrderCompileInput {
            action_path: String::from("agent:execute"),
            parents: vec![String::from("agent:propose_action")],
            satisfied: vec![String::from("ses|sess-1|agt|agent-a|agent:propose_action")],
            agent_id: String::from("agent-a"),
            session_id: String::from("sess-2"),
        };
        assert!(!admit_collect_all(&compile_partial_order_walls(&blocked)).allow);

        let allowed = PartialOrderCompileInput {
            session_id: String::from("sess-1"),
            ..blocked
        };
        assert!(admit_collect_all(&compile_partial_order_walls(&allowed)).allow);
    }

    #[test]
    fn fold_keeps_channel_order_and_constraint_on_one_pass() {
        let mut ch = valid_channel();
        ch.docking_wire = String::from("event");
        let order = PartialOrderCompileInput {
            action_path: String::from("agent:execute"),
            parents: vec![String::from("agent:propose_action")],
            satisfied: Vec::new(),
            agent_id: String::from("agent-a"),
            session_id: String::new(),
        };
        let extra = vec![AdmitWall::close(
            "constraint:required_field:alpha",
            "alpha required",
        )];
        let result = fold_channel_order_into_admit(&ch, &order, &extra);
        assert!(!result.allow);
        let ids: Vec<&str> = result.closed.iter().map(|w| w.id.as_str()).collect();
        assert!(ids.contains(&WALL_CHANNEL_NON_FRAME));
        let parent_id = order_parent_wall_id("agent:propose_action");
        assert!(ids.contains(&parent_id.as_str()));
        assert!(ids.contains(&"constraint:required_field:alpha"));
    }

    #[test]
    fn wall_order_does_not_change_closed_set() {
        let mut ch = valid_channel();
        ch.contract_active = false;
        let order = PartialOrderCompileInput {
            action_path: String::from("agent:execute"),
            parents: vec![String::from("p1"), String::from("p2")],
            satisfied: Vec::new(),
            agent_id: String::from("a"),
            session_id: String::new(),
        };
        let extra_a = vec![AdmitWall::close("constraint:a", "a")];
        let extra_b = vec![AdmitWall::close("constraint:a", "a")];
        let left = fold_channel_order_into_admit(&ch, &order, &extra_a);
        let right = fold_channel_order_into_admit(&ch, &order, &extra_b);
        assert_eq!(left.closed_set_key(), right.closed_set_key());
    }

    #[test]
    fn parsed_ping_frame_without_channel_id_closes_channel_walls() {
        let input = parse_channel_from_text("channel_id=\ndocking_wire=ping\nhas_capsule=false\n");
        let admit = admit_collect_all(&compile_channel_walls(&input));
        assert!(!admit.allow);
    }

    #[test]
    fn run_gate_self_check_passes() {
        assert_eq!(run_gate(), Ok(0));
    }

    #[test]
    fn has_capsule_false_parses_false_and_unknown_wire_is_refused() {
        let parsed = parse_channel_from_text(
            "channel_id=ch-1\nagent_id=ag-1\nsession_id=s-1\ndocking_port=inference_engine\ncontract_id=c-1\ncontract_active=true\ndocking_wire=frame\nhas_capsule=false\n",
        );
        assert!(!parsed.has_capsule);
        let admit = admit_collect_all(&compile_channel_walls(&parsed));
        assert!(!admit.allow);
        assert!(admit
            .closed
            .iter()
            .any(|w| w.id == WALL_CHANNEL_LATTICE_ONLY));

        let mut bad_wire = valid_channel();
        bad_wire.docking_wire = String::from("raw_http_bypass");
        let admit_wire = admit_collect_all(&compile_channel_walls(&bad_wire));
        assert!(!admit_wire.allow);
        assert!(admit_wire
            .closed
            .iter()
            .any(|w| w.id == WALL_CHANNEL_NON_FRAME));
    }
}
