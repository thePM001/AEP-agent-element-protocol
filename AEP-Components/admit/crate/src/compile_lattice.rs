// HVVCAS: compile_lattice_walls domain:policy type:library
// Compile lattice-policy.rego deny_lattice into Admit walls.
// Live action_path uses these walls. OPA evaluate is lab only.
// Agent permission is GAP dimension Conjunction.

use super::compile_permission::{agent_has_permission, AgentPermission};
use super::AdmitWall;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default)]
pub struct LatticeCompileInput {
    pub action_path: String,
    pub category: String,
    pub agent_id: String,
    pub session_id: String,
    pub agent_permission: Vec<String>,
    pub satisfied_actions: Vec<String>,
    pub parents_of: Vec<String>,
    pub is_root: bool,
    pub all_actions: Vec<String>,
    pub simultaneous_outputs: u32,
    pub event_rate: f64,
    pub payload_empty: bool,
    pub payload_repeated_violation: bool,
}

#[derive(Clone, Debug, Default)]
pub struct CompiledPolicy {
    pub walls: Vec<AdmitWall>,
    pub deny: Vec<String>,
    pub warn: Vec<String>,
    pub escalate: Vec<String>,
}

pub struct PolicySets {
    pub critical_actions: Vec<String>,
    pub output_actions: Vec<String>,
    pub forbidden_pairs: Vec<(String, String)>,
}

fn quoted_strings(block: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = block.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1;
            }
            if i <= bytes.len() && start <= i {
                if let Ok(s) = std::str::from_utf8(&bytes[start..i]) {
                    out.push(s.to_string());
                }
            }
            i += 1;
        } else {
            i += 1;
        }
    }
    out
}

fn slice_named_block(src: &str, key: &str) -> String {
    let start_key = match src.find(key) {
        Some(v) => v,
        None => return String::new(),
    };
    let tail = &src[start_key..];
    let (open_off, open_ch, close_ch) = match (tail.find('{'), tail.find('[')) {
        (Some(b), Some(a)) if a < b => (a, '[', ']'),
        (Some(b), _) => (b, '{', '}'),
        (None, Some(a)) => (a, '[', ']'),
        (None, None) => return String::new(),
    };
    let start = start_key + open_off;
    let mut depth = 0;
    let mut end = start;
    for (idx, ch) in src[start..].char_indices() {
        if ch == open_ch {
            depth += 1;
        } else if ch == close_ch {
            depth -= 1;
            if depth == 0 {
                end = start + idx + 1;
                break;
            }
        }
    }
    if end <= start {
        return String::new();
    }
    src[start..end].to_string()
}

fn parse_concat_bindings(rego: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for line in rego.lines() {
        let trimmed = line.trim();
        let Some((lhs, rhs)) = trimmed.split_once(":=") else {
            continue;
        };
        let name = lhs.trim();
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let rhs = rhs.trim();
        if !rhs.starts_with("concat(") {
            continue;
        }
        let parts = quoted_strings(rhs);
        if parts.len() >= 2 {
            let sep = &parts[0];
            let joined = parts[1..].join(sep);
            map.insert(name.to_string(), joined);
        }
    }
    map
}

fn expand_block_strings(
    block: &str,
    bindings: &std::collections::HashMap<String, String>,
) -> Vec<String> {
    if bindings.is_empty() {
        return quoted_strings(block);
    }
    let mut out = Vec::new();
    let mut rest = block;
    while let Some(q1) = rest.find('"') {
        let after_q1 = &rest[q1 + 1..];
        let Some(q2) = after_q1.find('"') else {
            break;
        };
        let mut val = after_q1[..q2].to_string();
        rest = &after_q1[q2 + 1..];
        if val.contains("%s") {
            let trimmed = rest.trim_start();
            if let Some(after_comma) = trimmed.strip_prefix(',') {
                let after_comma = after_comma.trim_start();
                if let Some(after_br) = after_comma.strip_prefix('[') {
                    if let Some(end_br) = after_br.find(']') {
                        let var = after_br[..end_br].trim();
                        if let Some(bound) = bindings.get(var) {
                            val = val.replacen("%s", bound, 1);
                        }
                    }
                }
            }
        }
        out.push(val);
    }
    out
}

pub fn parse_policy_sets(rego: &str) -> PolicySets {
    let bindings = parse_concat_bindings(rego);
    let critical = expand_block_strings(&slice_named_block(rego, "critical_actions"), &bindings);
    let outputs = expand_block_strings(&slice_named_block(rego, "output_actions"), &bindings);
    let forbidden_block = slice_named_block(rego, "forbidden_sequences");
    let names = expand_block_strings(&forbidden_block, &bindings);
    let mut pairs = Vec::new();
    let mut i = 0;
    while i + 1 < names.len() {
        pairs.push((names[i].clone(), names[i + 1].clone()));
        i += 2;
    }
    PolicySets {
        critical_actions: critical,
        output_actions: outputs,
        forbidden_pairs: pairs,
    }
}

pub fn load_policy_sets(path: &Path) -> Result<PolicySets, String> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(parse_policy_sets(&text)),
        Err(err) => Err(err.to_string()),
    }
}

fn set_has(items: &[String], needle: &str) -> bool {
    items.iter().any(|s| s == needle)
}

pub fn agent_partition_id(agent_id: &str) -> &str {
    if agent_id.is_empty() {
        "unbound"
    } else {
        agent_id
    }
}

pub fn agent_record_key(session_id: &str, agent_id: &str, path: &str) -> String {
    let agt = agent_partition_id(agent_id);
    if session_id.is_empty() {
        let mut k = String::from("agt|");
        k.push_str(agt);
        k.push('|');
        k.push_str(path);
        k
    } else {
        let mut k = String::from("ses|");
        k.push_str(session_id);
        k.push_str("|agt|");
        k.push_str(agt);
        k.push('|');
        k.push_str(path);
        k
    }
}

/// Shared (session_id, agent_id) partitioned parent check used across compile_lattice,
/// admit-channel-order-walls and admit-temporal-bounds. Prevents cross-session and
/// cross-agent parent satisfaction spoofing while keeping plain unit keys compatible.
pub fn parent_satisfied_partitioned(
    session_id: &str,
    agent_id: &str,
    parent: &str,
    satisfied: &[String],
) -> bool {
    let suffix = {
        let mut s = String::from("|");
        s.push_str(parent);
        s
    };
    let session_scoped = satisfied
        .iter()
        .any(|s| s.starts_with("ses|") && s.ends_with(&suffix));
    if !session_id.is_empty() {
        let ses_key = agent_record_key(session_id, agent_id, parent);
        if set_has(satisfied, &ses_key) {
            return true;
        }
    }
    if session_scoped {
        return false;
    }
    let key = agent_record_key("", agent_id, parent);
    if set_has(satisfied, &key) {
        return true;
    }
    if !agent_id.is_empty() {
        let mut legacy = String::from(agent_id);
        legacy.push(':');
        legacy.push_str(parent);
        if set_has(satisfied, &legacy) {
            return true;
        }
    }
    let agent_scoped = satisfied
        .iter()
        .any(|s| s.contains("agt|") && s.ends_with(&suffix));
    if agent_scoped {
        return false;
    }
    set_has(satisfied, parent)
}

fn parent_recorded(items: &[String], parent: &str, agent_id: &str, session_id: &str) -> bool {
    parent_satisfied_partitioned(session_id, agent_id, parent, items)
}

fn rate_text(rate: f64) -> String {
    if rate.fract() == 0.0 {
        (rate as u64).to_string()
    } else {
        rate.to_string()
    }
}

fn close_wall(id: &str, reason: String, out: &mut CompiledPolicy) {
    out.deny.push(reason.clone());
    out.walls.push(AdmitWall::close(id, reason));
}

fn permissions_from_allowed(allowed: &[String]) -> Vec<AgentPermission> {
    allowed
        .iter()
        .map(|a| AgentPermission {
            agent_id: a.clone(),
            action: String::from("*"),
        })
        .collect()
}

pub fn compile_lattice_policy(input: &LatticeCompileInput, sets: &PolicySets) -> CompiledPolicy {
    let mut out = CompiledPolicy::default();
    let known = set_has(&input.all_actions, &input.action_path);

    if !known {
        let mut reason = String::from("Unknown action path: '");
        reason.push_str(&input.action_path);
        reason.push_str("' - not found in lattice registry");
        close_wall("lattice.unknown_path", reason, &mut out);
    }

    let records = permissions_from_allowed(&input.agent_permission);
    if !agent_has_permission(&input.agent_id, &input.action_path, &records) {
        close_wall(
            "lattice.agent_permission",
            String::from("this agent does not have permission for this action"),
            &mut out,
        );
    }

    if !input.is_root && !input.parents_of.is_empty() {
        let mut any_parent = false;
        for p in &input.parents_of {
            if parent_recorded(
                &input.satisfied_actions,
                p,
                &input.agent_id,
                &input.session_id,
            ) {
                any_parent = true;
            }
        }
        if !any_parent {
            let mut reason =
                String::from("Partial-order violation: none of the parent actions for '");
            reason.push_str(&input.action_path);
            reason.push_str("' have been satisfied (parents: ");
            reason.push_str(&input.parents_of.join(", "));
            reason.push(')');
            close_wall("lattice.partial_order", reason, &mut out);
        }
    }

    for (parent, child) in &sets.forbidden_pairs {
        if parent_recorded(
            &input.satisfied_actions,
            parent,
            &input.agent_id,
            &input.session_id,
        ) && child == &input.action_path
        {
            let mut reason = String::from("Forbidden sequence: '");
            reason.push_str(&input.action_path);
            reason.push_str("' must not follow '");
            reason.push_str(parent);
            reason.push('\'');
            close_wall("lattice.forbidden_sequence", reason, &mut out);
        }
    }

    if input.category == "agent_action" && input.event_rate > 10.0 {
        let mut reason = String::from("Rate limit exceeded: agent '");
        reason.push_str(&input.agent_id);
        reason.push_str("' at ");
        reason.push_str(&rate_text(input.event_rate));
        reason.push_str(" events/sec for agent_action category (max: 10)");
        close_wall("lattice.rate_limit", reason, &mut out);
    }

    if set_has(&sets.output_actions, &input.action_path) && input.simultaneous_outputs > 3 {
        let mut reason = String::from("Cross-modality ceiling exceeded: ");
        reason.push_str(&input.simultaneous_outputs.to_string());
        reason.push_str(" simultaneous outputs active (max: 3) for action '");
        reason.push_str(&input.action_path);
        reason.push('\'');
        close_wall("lattice.cross_modality", reason, &mut out);
    }

    if input.category == "agent_action" && input.event_rate > 7.0 && input.event_rate <= 10.0 {
        let mut msg = String::from("Agent '");
        msg.push_str(&input.agent_id);
        msg.push_str("' approaching rate limit: ");
        msg.push_str(&rate_text(input.event_rate));
        msg.push_str(" events/sec (limit: 10)");
        out.warn.push(msg);
    }

    if set_has(&sets.output_actions, &input.action_path) && input.simultaneous_outputs == 3 {
        out.warn.push(String::from(
            "Cross-modality at ceiling: 3 simultaneous outputs active",
        ));
    }

    if input.payload_repeated_violation && input.event_rate > 10.0 {
        let mut msg = String::from("Repeated rate-limit violation by agent '");
        msg.push_str(&input.agent_id);
        msg.push_str("' at ");
        msg.push_str(&rate_text(input.event_rate));
        msg.push_str(" events/sec - human review recommended");
        out.escalate.push(msg);
    }

    if !known && !input.action_path.is_empty() {
        let mut msg = String::from("Unknown action path '");
        msg.push_str(&input.action_path);
        msg.push_str("' detected - possible agent hallucination, manual review recommended");
        out.escalate.push(msg);
    }

    out
}

pub fn compile_lattice_walls(input: &LatticeCompileInput, sets: &PolicySets) -> Vec<AdmitWall> {
    compile_lattice_policy(input, sets).walls
}

pub fn prove_rego_source(rego: &str) -> Result<String, String> {
    let needles = [
        "package dynaep",
        "deny_lattice[",
        "critical_actions",
        "forbidden_sequences",
        "Unknown action path",
        "Partial-order violation",
        "Rate limit exceeded",
        "Cross-modality ceiling",
        "agent_permission",
    ];
    let mut missing = Vec::new();
    for n in needles {
        if !rego.contains(n) {
            missing.push(n);
        }
    }
    if !missing.is_empty() {
        let mut msg = String::from("lattice-policy.rego missing compiled-wall source: ");
        msg.push_str(&missing.join(","));
        return Err(msg);
    }
    let sets = parse_policy_sets(rego);
    if sets.critical_actions.is_empty()
        || sets.output_actions.is_empty()
        || sets.forbidden_pairs.is_empty()
    {
        return Err(String::from(
            "lattice-policy.rego did not yield critical, output or forbidden sets",
        ));
    }
    let mut proof = String::from("ok critical=");
    proof.push_str(&sets.critical_actions.len().to_string());
    proof.push_str(" output=");
    proof.push_str(&sets.output_actions.len().to_string());
    proof.push_str(" forbidden=");
    proof.push_str(&sets.forbidden_pairs.len().to_string());
    Ok(proof)
}

pub fn default_rego_path() -> PathBuf {
    let mut p =
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| String::from(".")));
    p.push("../../dynAEP/policies/lattice-policy.rego");
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_sets() -> PolicySets {
        let path = default_rego_path();
        load_policy_sets(&path).unwrap_or_else(|_| {
            let critical_actions = vec![String::from("agent:email:send")];
            let output_actions = vec![String::from("output:notify")];
            let forbidden_pairs = vec![(
                String::from("system:shutdown"),
                String::from("agent:register"),
            )];
            PolicySets {
                critical_actions,
                output_actions,
                forbidden_pairs,
            }
        })
    }

    #[test]
    fn unknown_path_reason_is_a_closed_wall() -> Result<(), String> {
        let mut input = LatticeCompileInput {
            action_path: String::from("bogus:path"),
            category: String::from("agent_action"),
            ..Default::default()
        };
        input.all_actions.push(String::from("webhook:incoming"));
        let compiled = compile_lattice_policy(&input, &sample_sets());
        if !compiled
            .deny
            .iter()
            .any(|d| d.contains("Unknown action path"))
        {
            return Err(String::from("expected unknown path deny"));
        }
        if !compiled
            .walls
            .iter()
            .any(|w| w.closed && w.id == "lattice.unknown_path")
        {
            return Err(String::from("expected closed lattice.unknown_path wall"));
        }
        Ok(())
    }

    #[test]
    fn agent_permission_denied_closes() -> Result<(), String> {
        let mut input = LatticeCompileInput {
            action_path: String::from("webhook:incoming"),
            category: String::from("agent_action"),
            agent_id: String::from("agent-b"),
            ..Default::default()
        };
        input.agent_permission.push(String::from("agent-a"));
        input.all_actions.push(String::from("webhook:incoming"));
        input.is_root = true;
        let compiled = compile_lattice_policy(&input, &sample_sets());
        if !compiled
            .walls
            .iter()
            .any(|w| w.closed && w.id == "lattice.agent_permission")
        {
            return Err(String::from(
                "expected closed lattice.agent_permission wall",
            ));
        }
        if !compiled
            .deny
            .iter()
            .any(|d| d == "this agent does not have permission for this action")
        {
            return Err(String::from("expected agent permission deny"));
        }
        Ok(())
    }

    #[test]
    fn listed_agent_does_not_close_agent_permission() -> Result<(), String> {
        let mut input = LatticeCompileInput {
            action_path: String::from("webhook:incoming"),
            category: String::from("agent_action"),
            agent_id: String::from("agent-a"),
            ..Default::default()
        };
        input.agent_permission.push(String::from("agent-a"));
        input.all_actions.push(String::from("webhook:incoming"));
        input.is_root = true;
        let compiled = compile_lattice_policy(&input, &sample_sets());
        if compiled
            .walls
            .iter()
            .any(|w| w.closed && w.id == "lattice.agent_permission")
        {
            return Err(String::from("listed agent must not close agent_permission"));
        }
        Ok(())
    }

    #[test]
    fn empty_list_refuses_system_event() -> Result<(), String> {
        let mut input = LatticeCompileInput {
            action_path: String::from("root:ping"),
            category: String::from("system_event"),
            ..Default::default()
        };
        input.all_actions.push(String::from("root:ping"));
        input.is_root = true;
        let compiled = compile_lattice_policy(&input, &sample_sets());
        if !compiled
            .walls
            .iter()
            .any(|w| w.closed && w.id == "lattice.agent_permission")
        {
            return Err(String::from(
                "empty list must close lattice.agent_permission for system_event",
            ));
        }
        if !compiled
            .deny
            .iter()
            .any(|d| d == "this agent does not have permission for this action")
        {
            return Err(String::from("expected exact deny text"));
        }
        Ok(())
    }

    #[test]
    fn empty_list_refuses_external_event() -> Result<(), String> {
        let mut input = LatticeCompileInput {
            action_path: String::from("webhook:incoming"),
            category: String::from("external_event"),
            ..Default::default()
        };
        input.all_actions.push(String::from("webhook:incoming"));
        input.is_root = true;
        let compiled = compile_lattice_policy(&input, &sample_sets());
        if !compiled
            .walls
            .iter()
            .any(|w| w.closed && w.id == "lattice.agent_permission")
        {
            return Err(String::from(
                "empty list must close lattice.agent_permission for external_event",
            ));
        }
        Ok(())
    }

    #[test]
    fn live_rego_source_proves() -> Result<(), String> {
        let path = default_rego_path();
        if !path.is_file() {
            return Ok(());
        }
        match fs::read_to_string(&path) {
            Ok(text) => match prove_rego_source(&text) {
                Ok(_) => Ok(()),
                Err(e) => Err(e),
            },
            Err(e) => Err(e.to_string()),
        }
    }
}
