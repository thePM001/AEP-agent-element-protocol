// ActionLattice YAML and GAP load plus atomic apply in aep-envelope.

use crate::seq_walls::causal_seq_key;
use crate::{is_output_action, session_rate_key, ApplyPlan, EnvelopeAction, LatticeNode, Snapshot};
use serde::Deserialize;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

#[derive(Debug)]
pub enum EnvelopeError {
    Yaml(String),
    Cycle(String),
    UnknownParent { id: String, parent: String },
    UnknownChild { id: String, child: String },
    Io(String),
}

impl std::fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnvelopeError::Yaml(s) => write!(f, "yaml: {}", s),
            EnvelopeError::Cycle(s) => write!(f, "lattice cycle involving {}", s),
            EnvelopeError::UnknownParent { id, parent } => {
                write!(f, "action {} references unknown parent {}", id, parent)
            }
            EnvelopeError::UnknownChild { id, child } => {
                write!(f, "action {} references unknown child {}", id, child)
            }
            EnvelopeError::Io(s) => write!(f, "io: {}", s),
        }
    }
}

impl std::error::Error for EnvelopeError {}

#[derive(Debug, Deserialize)]
struct YamlLattice {
    #[serde(default)]
    actions: HashMap<String, YamlNode>,
}

#[derive(Debug, Deserialize, Default)]
struct YamlNode {
    #[serde(default)]
    category: String,
    #[serde(default)]
    parents: Vec<String>,
    #[serde(default)]
    children: Vec<String>,
    #[serde(default)]
    agent_permission: Vec<String>,
    #[serde(default)]
    wrap: String,
}

fn mapping_colon(rest: &str) -> Option<usize> {
    if let Some(i) = rest.find(": ") {
        return Some(i);
    }
    if let Some(i) = rest.find(":\t") {
        return Some(i);
    }
    if rest.ends_with(':') {
        return Some(rest.len() - 1);
    }
    None
}

fn starts_block_scalar(after_colon: &str) -> bool {
    let trimmed = after_colon.trim();
    matches!(trimmed, "|" | "|-" | "|+" | ">" | ">-" | ">+" | "|2" | ">2")
}

fn quote_colon_keys(raw: &str) -> String {
    let mut out = String::new();
    let mut block_scalar_indent: Option<usize> = None;
    for line in raw.lines() {
        let trimmed = line.trim_start();
        let indent = line.len().saturating_sub(trimmed.len());
        if let Some(base_indent) = block_scalar_indent {
            if trimmed.is_empty() || indent > base_indent {
                out.push_str(line);
                out.push('\n');
                continue;
            }
            block_scalar_indent = None;
        }
        if trimmed.starts_with('#') || trimmed.is_empty() || trimmed.starts_with("- ") {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if let Some(colon) = mapping_colon(trimmed) {
            let key = trimmed[..colon].trim();
            let after = &trimmed[colon + 1..];
            if starts_block_scalar(after) {
                block_scalar_indent = Some(indent);
            }
            if key.contains(':')
                && !key.starts_with('"')
                && !key.starts_with('\'')
                && !key.contains(' ')
            {
                for _ in 0..indent {
                    out.push(' ');
                }
                out.push('"');
                out.push_str(key);
                out.push('"');
                out.push(':');
                out.push_str(after);
                out.push('\n');
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

pub fn load_lattice_yaml(text: &str) -> Result<HashMap<String, LatticeNode>, EnvelopeError> {
    let quoted = quote_colon_keys(text);
    let parsed: YamlLattice =
        serde_yaml::from_str(&quoted).map_err(|e| EnvelopeError::Yaml(e.to_string()))?;
    if parsed.actions.is_empty() {
        return Err(EnvelopeError::Yaml(String::from(
            "lattice defines zero actions",
        )));
    }
    let mut nodes: HashMap<String, LatticeNode> = HashMap::new();
    let mut declared_children: Vec<(String, Vec<String>)> = Vec::new();
    for (id, n) in parsed.actions {
        if !n.children.is_empty() {
            declared_children.push((id.clone(), n.children));
        }
        nodes.insert(
            id.clone(),
            LatticeNode {
                action_path: id,
                parents: n.parents,
                agent_permission: n.agent_permission,
                category: n.category,
                wrap: n.wrap,
            },
        );
    }
    validate_refs(&nodes, &declared_children)?;
    detect_cycle(&nodes)?;
    Ok(nodes)
}

pub fn load_lattice_yaml_file(path: &Path) -> Result<HashMap<String, LatticeNode>, EnvelopeError> {
    let raw = std::fs::read_to_string(path).map_err(|e| EnvelopeError::Io(e.to_string()))?;
    load_lattice_yaml(&raw)
}

/// GAP document kind that carries an action lattice. The document holds the
/// same keys as lattice.yaml next to `kind: aep.lattice`.
pub const LATTICE_GAP_KIND: &str = "aep.lattice";

/// Split GAP source into its `---` separated documents, dropping empty ones.
fn gap_documents(text: &str) -> Vec<String> {
    let mut docs = Vec::new();
    let mut cur = String::new();
    for line in text.lines() {
        if line.trim_end() == "---" {
            docs.push(std::mem::take(&mut cur));
            continue;
        }
        cur.push_str(line);
        cur.push('\n');
    }
    docs.push(cur);
    docs.into_iter()
        .filter(|d| {
            d.lines().any(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with('#')
            })
        })
        .collect()
}

/// The top-level `kind:` value of one GAP document, unquoted.
fn gap_document_kind(doc: &str) -> Option<String> {
    for line in doc.lines() {
        if let Some(rest) = line.strip_prefix("kind:") {
            let v = rest.trim().trim_matches('"').trim_matches('\'');
            return Some(String::from(v));
        }
    }
    None
}

/// The one `kind: aep.lattice` document of a GAP file. None or more than one is an error.
pub fn lattice_document_from_gap(text: &str) -> Result<String, EnvelopeError> {
    let mut found: Vec<String> = gap_documents(text)
        .into_iter()
        .filter(|d| gap_document_kind(d).as_deref() == Some(LATTICE_GAP_KIND))
        .collect();
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => Err(EnvelopeError::Yaml(format!(
            "GAP source has no kind: {LATTICE_GAP_KIND} document"
        ))),
        n => Err(EnvelopeError::Yaml(format!(
            "GAP source has {n} kind: {LATTICE_GAP_KIND} documents, want one"
        ))),
    }
}

/// Load a lattice written as GAP. The lattice document is read by the same
/// loader as lattice.yaml, so a GAP lattice and its YAML twin admit alike.
pub fn load_lattice_gap(text: &str) -> Result<HashMap<String, LatticeNode>, EnvelopeError> {
    load_lattice_yaml(&lattice_document_from_gap(text)?)
}

pub fn load_lattice_gap_file(path: &Path) -> Result<HashMap<String, LatticeNode>, EnvelopeError> {
    let raw = std::fs::read_to_string(path).map_err(|e| EnvelopeError::Io(e.to_string()))?;
    load_lattice_gap(&raw)
}

/// True when a lattice path names a GAP file.
pub fn is_gap_lattice_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("gap"))
        == Some(true)
}

/// Load a lattice file as GAP when it ends in .gap and as YAML otherwise.
pub fn load_lattice_file(path: &Path) -> Result<HashMap<String, LatticeNode>, EnvelopeError> {
    if is_gap_lattice_path(path) {
        load_lattice_gap_file(path)
    } else {
        load_lattice_yaml_file(path)
    }
}

fn validate_refs(
    nodes: &HashMap<String, LatticeNode>,
    declared_children: &[(String, Vec<String>)],
) -> Result<(), EnvelopeError> {
    for (id, node) in nodes {
        for p in &node.parents {
            if !nodes.contains_key(p) {
                return Err(EnvelopeError::UnknownParent {
                    id: id.clone(),
                    parent: p.clone(),
                });
            }
        }
    }
    for (id, children) in declared_children {
        for c in children {
            if !nodes.contains_key(c) {
                return Err(EnvelopeError::UnknownChild {
                    id: id.clone(),
                    child: c.clone(),
                });
            }
        }
    }
    Ok(())
}

fn detect_cycle(nodes: &HashMap<String, LatticeNode>) -> Result<(), EnvelopeError> {
    let mut children: HashMap<String, Vec<String>> = HashMap::new();
    for (id, node) in nodes {
        for p in &node.parents {
            children.entry(p.clone()).or_default().push(id.clone());
        }
    }
    let mut visited: HashSet<String> = HashSet::new();
    let mut stack: HashSet<String> = HashSet::new();
    fn dfs(
        id: &str,
        children: &HashMap<String, Vec<String>>,
        visited: &mut HashSet<String>,
        stack: &mut HashSet<String>,
    ) -> Option<String> {
        if stack.contains(id) {
            return Some(id.to_string());
        }
        if visited.contains(id) {
            return None;
        }
        visited.insert(id.to_string());
        stack.insert(id.to_string());
        if let Some(chs) = children.get(id) {
            for c in chs {
                if let Some(hit) = dfs(c, children, visited, stack) {
                    return Some(hit);
                }
            }
        }
        stack.remove(id);
        None
    }
    for id in nodes.keys() {
        if let Some(hit) = dfs(id, &children, &mut visited, &mut stack) {
            return Err(EnvelopeError::Cycle(hit));
        }
    }
    Ok(())
}

pub fn snapshot_from_nodes(
    nodes: HashMap<String, LatticeNode>,
    satisfied: BTreeSet<String>,
    bridge_ts_ms: i64,
) -> Snapshot {
    Snapshot {
        lattice_nodes: nodes,
        satisfied_actions: satisfied,
        bridge_ts_ms,
        ..Default::default()
    }
}

/// Atomic Apply after Admit allows: updates per-second event_rate, sliding-window session
/// timestamps, simultaneous_outputs for output actions, partitioned satisfied_actions and
/// partitioned causal sequence numbers. Denied plans leave the snapshot untouched.
pub fn apply_admit(snap: &mut Snapshot, action: &EnvelopeAction, plan: &ApplyPlan) {
    crate::apply(snap, plan);
    if plan.increment_rate {
        let rate_key = session_rate_key(&snap.session_id, &action.agent_id);
        let entry = snap.event_rate_by_agent.entry(rate_key).or_insert(0);
        *entry = entry.saturating_add(1);
    }
    if plan.ledger_allow {
        crate::record_satisfied(snap, &action.action_path, &action.agent_id);
        if action.sequence_number > 0 {
            let seq_key = causal_seq_key(&snap.session_id, &action.agent_id);
            let e = snap.last_seq_by_agent.entry(seq_key).or_insert(0);
            if action.sequence_number > *e {
                *e = action.sequence_number;
            }
        }
        if snap.session_rate_window_ms > 0 {
            let rate_key = session_rate_key(&snap.session_id, &action.agent_id);
            let now = snap.bridge_ts_ms;
            let cutoff = now.saturating_sub(snap.session_rate_window_ms);
            let bucket = snap.session_rate_timestamps.entry(rate_key).or_default();
            if now > 0 {
                bucket.retain(|&ts| ts >= cutoff && ts <= now);
            }
            bucket.push(now);
        }
        if is_output_action(snap, &action.action_path) {
            snap.simultaneous_outputs = snap.simultaneous_outputs.saturating_add(1);
        }
    }
}

pub fn closed_reasons(result: &crate::AdmitResult) -> Vec<String> {
    result
        .closed
        .iter()
        .map(|w| {
            if w.reason.is_empty() {
                w.id.clone()
            } else {
                w.reason.clone()
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn must(cond: bool) {
        assert!(cond);
    }

    #[test]
    fn loads_colon_keys() {
        let yaml = "actions:\n  root:ping:\n    category: system_event\n    parents: []\n    children: []\n    agent_permission: [\"*\"]\n  action:write:\n    category: agent_action\n    parents: [\"root:ping\"]\n    children: []\n    agent_permission: [\"agent-a\"]\n";
        let Ok(nodes) = load_lattice_yaml(yaml) else {
            panic!("load failed");
        };
        must(nodes.contains_key("root:ping"));
        must(nodes.contains_key("action:write"));
        let Some(write_node) = nodes.get("action:write") else {
            panic!("action:write missing");
        };
        must(write_node.parents[0] == "root:ping");
        must(write_node.agent_permission == vec![String::from("agent-a")]);
        must(write_node.wrap.is_empty());
    }

    #[test]
    fn loads_wrap_on_lattice_node() {
        let yaml = "actions:\n  inventory:ping:\n    category: system_event\n    wrap: inventory\n    parents: []\n    children: []\n    agent_permission: [\"*\"]\n  finance:pay:\n    category: agent_action\n    wrap: finance\n    parents: [\"inventory:ping\"]\n    children: []\n    agent_permission: [\"agent-a\"]\n";
        let Ok(nodes) = load_lattice_yaml(yaml) else {
            panic!("load failed");
        };
        must(nodes.get("inventory:ping").map(|n| n.wrap.as_str()) == Some("inventory"));
        must(nodes.get("finance:pay").map(|n| n.wrap.as_str()) == Some("finance"));
    }

    #[test]
    fn cycle_denies() {
        let yaml = "actions:\n  a:x:\n    parents: [\"b:y\"]\n    children: []\n  b:y:\n    parents: [\"a:x\"]\n    children: []\n";
        must(load_lattice_yaml(yaml).is_err());
    }

    #[test]
    fn apply_admit_records_satisfied() {
        let mut snap = Snapshot::default();
        let action = EnvelopeAction {
            action_path: "root:ping".into(),
            agent_id: "agent-a".into(),
            payload: serde_json::json!({"ok": true}),
            tool: String::new(),
            dest_dock: String::new(),
            scene_id: String::new(),
            agent_ts_ms: 0,
            sequence_number: 3,
            anomaly_score: 0.0,
        };
        let plan = ApplyPlan {
            increment_rate: true,
            ledger_allow: true,
        };
        apply_admit(&mut snap, &action, &plan);
        let key = crate::agent_record_key("", "agent-a", "root:ping");
        let seq_key = causal_seq_key("", "agent-a");
        must(snap.satisfied_actions.contains(&key));
        must(snap.last_seq_by_agent.get(&seq_key) == Some(&3));
        must(snap.actions_last_minute == 0);
        must(snap.event_rate == 1);
    }

    const TWIN_YAML: &str = "actions:\n  root:ping:\n    category: system_event\n    parents: []\n    children: [\"action:write\"]\n    agent_permission: [\"*\"]\n  action:write:\n    category: agent_action\n    parents: [\"root:ping\"]\n    children: []\n    agent_permission: [\"agent-a\"]\n";

    fn twin_gap() -> String {
        format!(
            "address:\n  domain: aep.lattice\n  id: twin.v1\npattern: |\n  Test lattice written as GAP.\nweight: 1.0\ncomposition:\n  type: atomic\nmetadata:\n  wrap: kernel\n---\nkind: aep.lattice\n{TWIN_YAML}"
        )
    }

    fn sorted(
        nodes: &HashMap<String, LatticeNode>,
    ) -> Vec<(String, Vec<String>, Vec<String>, String)> {
        let mut v: Vec<_> = nodes
            .values()
            .map(|n| {
                (
                    n.action_path.clone(),
                    n.parents.clone(),
                    n.agent_permission.clone(),
                    n.category.clone(),
                )
            })
            .collect();
        v.sort();
        v
    }

    #[test]
    fn gap_lattice_loads_the_same_nodes_as_its_yaml_twin() {
        let yaml = load_lattice_yaml(TWIN_YAML).ok();
        let gap = load_lattice_gap(&twin_gap()).ok();
        let (Some(yaml), Some(gap)) = (yaml, gap) else {
            panic!("twin lattice failed to load");
        };
        must(sorted(&yaml) == sorted(&gap));
        must(gap.contains_key("root:ping") && gap.contains_key("action:write"));
    }

    #[test]
    fn gap_without_a_lattice_document_is_refused() {
        let only_instruction = "address:\n  id: x\npattern: none\n";
        must(load_lattice_gap(only_instruction).is_err());
    }

    #[test]
    fn gap_with_two_lattice_documents_is_refused() {
        let two = format!("{}\n---\nkind: aep.lattice\n{TWIN_YAML}", twin_gap());
        must(load_lattice_gap(&two).is_err());
    }

    #[test]
    fn gap_lattice_keeps_the_yaml_validation() {
        let bad = "---\nkind: aep.lattice\nactions:\n  action:write:\n    category: agent_action\n    parents: [\"root:missing\"]\n    agent_permission: [\"agent-a\"]\n";
        must(load_lattice_gap(bad).is_err());
    }

    #[test]
    fn empty_actions_and_unknown_child_are_refused() {
        must(load_lattice_yaml("actions: {}\n").is_err());
        let bad_child = "actions:\n  root:ping:\n    category: system_event\n    parents: []\n    children: [\"ghost:child\"]\n    agent_permission: [\"*\"]\n";
        must(matches!(
            load_lattice_yaml(bad_child),
            Err(EnvelopeError::UnknownChild { .. })
        ));
    }

    #[test]
    fn lattice_file_dispatches_on_the_extension() {
        let dir = std::env::temp_dir().join(format!("gap-lattice-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let g = dir.join("lattice.gap");
        let y = dir.join("lattice.yaml");
        assert!(std::fs::write(&g, twin_gap()).is_ok());
        assert!(std::fs::write(&y, TWIN_YAML).is_ok());
        must(is_gap_lattice_path(&g) && !is_gap_lattice_path(&y));
        let a = load_lattice_file(&g);
        let b = load_lattice_file(&y);
        let _ = std::fs::remove_dir_all(&dir);
        let (Ok(a), Ok(b)) = (a, b) else {
            panic!("file load failed");
        };
        must(sorted(&a) == sorted(&b));
    }

    #[test]
    fn apply_admit_records_satisfied_sequence_rate_window_and_outputs() {
        let mut snap = Snapshot {
            bridge_ts_ms: 10_000,
            session_id: String::from("sess-1"),
            ..Default::default()
        };
        snap.lattice_nodes.insert(
            String::from("output:notify"),
            LatticeNode {
                action_path: String::from("output:notify"),
                parents: Vec::new(),
                agent_permission: vec![String::from("agent-a")],
                category: String::from("agent_action"),
                wrap: String::new(),
            },
        );
        let action = EnvelopeAction {
            action_path: String::from("output:notify"),
            agent_id: String::from("agent-a"),
            sequence_number: 3,
            ..Default::default()
        };
        let plan = ApplyPlan {
            increment_rate: true,
            ledger_allow: true,
        };
        apply_admit(&mut snap, &action, &plan);
        assert!(crate::action_is_satisfied(
            &snap,
            "output:notify",
            "agent-a"
        ));
        assert_eq!(snap.simultaneous_outputs, 1);
        assert_eq!(snap.event_rate, 1);
        let key = causal_seq_key("sess-1", "agent-a");
        assert_eq!(snap.last_seq_by_agent.get(&key), Some(&3));
        assert_eq!(
            snap.session_rate_timestamps.get(&key).map(Vec::len),
            Some(1)
        );
    }
}
