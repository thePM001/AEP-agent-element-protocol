//! YAML lattice registry loader, reference validator and cycle detector.

use crate::constraints::LatticeConstraint;
use crate::mtl::TemporalRule;
use crate::system1::System1Rule;
use crate::LatticeNode;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};

#[derive(Debug, thiserror::Error)]
pub enum LatticeError {
    #[error("yaml: {0}")]
    Yaml(String),
    #[error("lattice cycle involving {0}")]
    Cycle(String),
    #[error("action {id} references unknown parent {parent}")]
    UnknownParent { id: String, parent: String },
    #[error("io: {0}")]
    Io(String),
}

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
    constraints: Vec<LatticeConstraint>,
    #[serde(default)]
    temporal_rules: Vec<TemporalRule>,
    #[serde(default, alias = "system1")]
    system1_rules: Vec<System1Rule>,
    #[serde(default)]
    consume_parents: bool,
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
    rest.find(':')
}

fn quote_colon_keys(raw: &str) -> String {
    let mut out = String::new();
    for line in raw.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') || trimmed.is_empty() {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let rest = line.trim_start();
        if let Some(colon) = mapping_colon(rest) {
            let key = rest[..colon].trim();
            if key.contains(':') && !key.starts_with('"') && !key.starts_with('\'') {
                let after = &rest[colon + 1..];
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

/// Load Action Lattice YAML. Colon keys, unknown parent and cycle are Deny.
pub fn load_lattice_yaml(text: &str) -> Result<HashMap<String, LatticeNode>, LatticeError> {
    let quoted = quote_colon_keys(text);
    let parsed: YamlLattice =
        serde_yaml::from_str(&quoted).map_err(|e| LatticeError::Yaml(e.to_string()))?;
    let mut nodes: HashMap<String, LatticeNode> = HashMap::new();
    for (id, n) in parsed.actions {
        nodes.insert(
            id.clone(),
            LatticeNode {
                action_path: id,
                parents: n.parents,
                children: n.children,
                agent_permission: n.agent_permission,
                category: n.category,
                constraints: n.constraints,
                temporal_rules: n.temporal_rules,
                system1_rules: n.system1_rules,
                consume_parents: n.consume_parents,
            },
        );
    }
    validate_refs(&nodes)?;
    detect_cycle(&nodes)?;
    Ok(nodes)
}

pub fn load_lattice_yaml_file(
    path: &std::path::Path,
) -> Result<HashMap<String, LatticeNode>, LatticeError> {
    let raw = std::fs::read_to_string(path).map_err(|e| LatticeError::Io(e.to_string()))?;
    load_lattice_yaml(&raw)
}

pub(crate) fn validate_refs(nodes: &HashMap<String, LatticeNode>) -> Result<(), LatticeError> {
    for (id, node) in nodes {
        for p in &node.parents {
            if !nodes.contains_key(p) {
                return Err(LatticeError::UnknownParent {
                    id: id.clone(),
                    parent: p.clone(),
                });
            }
        }
    }
    Ok(())
}

pub(crate) fn detect_cycle(nodes: &HashMap<String, LatticeNode>) -> Result<(), LatticeError> {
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
            return Err(LatticeError::Cycle(hit));
        }
    }
    Ok(())
}
