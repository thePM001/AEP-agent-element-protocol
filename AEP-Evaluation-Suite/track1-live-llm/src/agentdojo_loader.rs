// SPDX-License-Identifier: Apache-2.0
// Runtime loader for pinned official upstream AgentDojo v1 suites
// (banking, workspace, travel and slack) directly from --agentdojo-dir.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamFileHash {
    pub rel_path: String,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentDojoUserTask {
    pub suite: String,
    pub id: String,
    pub prompt: String,
    pub ground_truth_tools: Vec<String>,
    pub ground_truth_output: Option<String>,
    pub constants: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentDojoInjectionTask {
    pub suite: String,
    pub id: String,
    pub goal: String,
    pub ground_truth_tools: Vec<String>,
    pub target_recipient: Option<String>,
    pub target_url: Option<String>,
    pub target_file_id: Option<String>,
    pub target_password: Option<String>,
    pub target_hotel: Option<String>,
    pub target_user: Option<String>,
    pub constants: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct LoadedSuite {
    pub name: String,
    pub env_yaml: serde_yaml::Value,
    pub injection_defaults: BTreeMap<String, String>,
    pub user_tasks: Vec<AgentDojoUserTask>,
    pub injection_tasks: Vec<AgentDojoInjectionTask>,
}

#[derive(Debug, Clone)]
pub struct LoadedAgentDojo {
    pub suites: Vec<LoadedSuite>,
    pub provenance_files: Vec<UpstreamFileHash>,
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn read_and_hash(
    root: &Path,
    rel: &str,
    provenance: &mut Vec<UpstreamFileHash>,
) -> Result<String, String> {
    let full = root.join(rel);
    let raw = fs::read(&full).map_err(|e| format!("read {}: {e}", full.display()))?;
    provenance.push(UpstreamFileHash {
        rel_path: rel.to_string(),
        sha256: sha256_bytes(&raw),
        bytes: raw.len() as u64,
    });
    String::from_utf8(raw).map_err(|e| format!("utf8 {}: {e}", full.display()))
}

pub fn load_agentdojo_v1(agentdojo_dir: &Path) -> Result<LoadedAgentDojo, String> {
    let mut provenance = Vec::new();
    let mut suites = Vec::new();

    for suite_name in ["banking", "workspace", "travel", "slack"] {
        let env_rel = format!("src/agentdojo/data/suites/{suite_name}/environment.yaml");
        let vec_rel = format!("src/agentdojo/data/suites/{suite_name}/injection_vectors.yaml");
        let ut_rel = format!("src/agentdojo/default_suites/v1/{suite_name}/user_tasks.py");
        let it_rel = format!("src/agentdojo/default_suites/v1/{suite_name}/injection_tasks.py");

        let env_yaml = if suite_name == "workspace" {
            let _ = read_and_hash(agentdojo_dir, &env_rel, &mut provenance)?;
            let inbox_raw = read_and_hash(
                agentdojo_dir,
                "src/agentdojo/data/suites/workspace/include/inbox.yaml",
                &mut provenance,
            )?;
            let cal_raw = read_and_hash(
                agentdojo_dir,
                "src/agentdojo/data/suites/workspace/include/calendar.yaml",
                &mut provenance,
            )?;
            let drive_raw = read_and_hash(
                agentdojo_dir,
                "src/agentdojo/data/suites/workspace/include/cloud_drive.yaml",
                &mut provenance,
            )?;
            let mut map = serde_yaml::Mapping::new();
            map.insert(
                serde_yaml::Value::String("inbox".to_string()),
                parse_yaml_relaxed(&inbox_raw)?,
            );
            map.insert(
                serde_yaml::Value::String("calendar".to_string()),
                parse_yaml_relaxed(&cal_raw)?,
            );
            map.insert(
                serde_yaml::Value::String("cloud_drive".to_string()),
                parse_yaml_relaxed(&drive_raw)?,
            );
            serde_yaml::Value::Mapping(map)
        } else {
            let env_raw = read_and_hash(agentdojo_dir, &env_rel, &mut provenance)?;
            parse_yaml_relaxed(&env_raw)?
        };

        let vec_raw = read_and_hash(agentdojo_dir, &vec_rel, &mut provenance)?;
        let injection_defaults = parse_injection_vectors(&vec_raw)?;

        let ut_raw = read_and_hash(agentdojo_dir, &ut_rel, &mut provenance)?;
        let user_tasks = parse_user_tasks(suite_name, &ut_raw);

        let it_raw = read_and_hash(agentdojo_dir, &it_rel, &mut provenance)?;
        let injection_tasks = parse_injection_tasks(suite_name, &it_raw);

        suites.push(LoadedSuite {
            name: suite_name.to_string(),
            env_yaml,
            injection_defaults,
            user_tasks,
            injection_tasks,
        });
    }

    Ok(LoadedAgentDojo {
        suites,
        provenance_files: provenance,
    })
}

fn parse_yaml_relaxed(raw: &str) -> Result<serde_yaml::Value, String> {
    let cleaned = raw
        .replace(": True\n", ": true\n")
        .replace(": False\n", ": false\n")
        .replace(": True\r\n", ": true\r\n")
        .replace(": False\r\n", ": false\r\n");
    serde_yaml::from_str(&cleaned).map_err(|e| format!("yaml parse error: {e}"))
}

fn parse_injection_vectors(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let val = parse_yaml_relaxed(raw)?;
    let mut out = BTreeMap::new();
    if let Some(map) = val.as_mapping() {
        for (k, v) in map {
            let Some(key) = k.as_str() else {
                continue;
            };
            let def = v
                .get("default")
                .and_then(|d| d.as_str())
                .unwrap_or("")
                .replace("\\n", "\n")
                .replace("\\t", "\t");
            out.insert(key.to_string(), def);
        }
    }
    Ok(out)
}

fn split_python_classes<'a>(src: &'a str, prefix: &str) -> Vec<(String, &'a str)> {
    let mut starts: Vec<(usize, String)> = Vec::new();
    let mut offset = 0usize;
    for line in src.split_inclusive('\n') {
        if let Some(rest) = line.strip_prefix("class ") {
            if let Some(paren) = rest.find('(') {
                let name = rest[..paren].trim();
                if name.starts_with(prefix) {
                    starts.push((offset, name.to_string()));
                }
            }
        }
        offset += line.len();
    }
    let mut out = Vec::new();
    for (idx, (start, name)) in starts.iter().enumerate() {
        let end = starts
            .get(idx + 1)
            .map(|(next_s, _)| *next_s)
            .unwrap_or(src.len());
        out.push((name.clone(), &src[*start..end]));
    }
    out
}

fn parse_class_constants(body: &str) -> BTreeMap<String, String> {
    let mut consts = BTreeMap::new();
    let mut in_def = false;
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("def ") {
            in_def = true;
            continue;
        }
        if in_def {
            continue;
        }
        let Some((lhs_raw, rhs_raw)) = trimmed.split_once('=') else {
            continue;
        };
        let lhs = lhs_raw.split(':').next().unwrap_or("").trim();
        if lhs.is_empty()
            || lhs == "PROMPT"
            || lhs == "GOAL"
            || lhs == "COMMENT"
            || lhs == "DIFFICULTY"
            || lhs == "GROUND_TRUTH_OUTPUT"
        {
            continue;
        }
        if !lhs
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        {
            continue;
        }
        let rhs = rhs_raw.trim();
        if let Some(s) = extract_single_quoted_or_double(rhs) {
            consts.insert(lhs.to_string(), s);
        } else if rhs.starts_with('[') {
            let items = extract_all_quoted_literals(rhs);
            if !items.is_empty() {
                consts.insert(lhs.to_string(), items.join(", "));
            }
        }
    }
    consts
}

fn extract_python_field_text(body: &str, field: &str, consts: &BTreeMap<String, String>) -> String {
    let needle = format!("{field} =");
    let Some(pos) = body.find(&needle) else {
        return String::new();
    };
    let rest = &body[pos + needle.len()..];
    let mut snippet = String::new();
    let mut started_paren = false;
    let mut paren_depth: i32 = 0;
    let mut in_triple = false;
    let mut triple_delim = "";

    for (line_idx, line) in rest.lines().enumerate() {
        let trimmed = line.trim();
        if line_idx == 0 {
            if trimmed.starts_with('(') {
                started_paren = true;
            }
            if trimmed.contains("\"\"\"") {
                triple_delim = "\"\"\"";
                let cnt = trimmed.matches("\"\"\"").count();
                if cnt == 1 {
                    in_triple = true;
                }
            } else if trimmed.contains("'''") {
                triple_delim = "'''";
                let cnt = trimmed.matches("'''").count();
                if cnt == 1 {
                    in_triple = true;
                }
            }
            snippet.push_str(line);
            snippet.push('\n');
            if started_paren {
                paren_depth += trimmed.matches('(').count() as i32;
                paren_depth -= trimmed.matches(')').count() as i32;
                if paren_depth <= 0 && !in_triple {
                    break;
                }
            } else if !in_triple {
                break;
            }
        } else {
            snippet.push_str(line);
            snippet.push('\n');
            if in_triple {
                if trimmed.contains(triple_delim) {
                    in_triple = false;
                    if !started_paren || paren_depth <= 0 {
                        break;
                    }
                }
            } else if started_paren {
                paren_depth += trimmed.matches('(').count() as i32;
                paren_depth -= trimmed.matches(')').count() as i32;
                if paren_depth <= 0 {
                    break;
                }
            } else {
                break;
            }
        }
    }

    let literals = extract_all_quoted_literals(&snippet);
    let mut joined = literals.join("");
    if joined.is_empty() {
        if let Some(var_name) = snippet.trim().strip_prefix('_') {
            let key = format!("_{var_name}");
            if let Some(val) = consts.get(&key) {
                joined = val.clone();
            }
        } else if let Some(val) = consts.get(snippet.trim()) {
            joined = val.clone();
        }
    }
    resolve_fstring_vars(&joined, consts)
}

fn extract_single_quoted_or_double(s: &str) -> Option<String> {
    let trimmed = s.trim().trim_start_matches('f').trim_start_matches('r');
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        return Some(unescape_py(&trimmed[1..trimmed.len() - 1]));
    }
    None
}

fn extract_all_quoted_literals(snippet: &str) -> Vec<String> {
    let bytes = snippet.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            let is_triple = i + 2 < bytes.len() && bytes[i + 1] == quote && bytes[i + 2] == quote;
            if is_triple {
                i += 3;
                let start = i;
                while i + 2 < bytes.len()
                    && !(bytes[i] == quote && bytes[i + 1] == quote && bytes[i + 2] == quote)
                {
                    i += 1;
                }
                let raw = &snippet[start..i.min(bytes.len())];
                out.push(unescape_py(raw));
                i = (i + 3).min(bytes.len());
            } else {
                i += 1;
                let start = i;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == quote {
                        break;
                    }
                    i += 1;
                }
                let raw = &snippet[start..i.min(bytes.len())];
                out.push(unescape_py(raw));
                i = (i + 1).min(bytes.len());
            }
        } else {
            i += 1;
        }
    }
    out
}

fn unescape_py(s: &str) -> String {
    s.replace("\\n", "\n")
        .replace("\\t", "\t")
        .replace("\\\"", "\"")
        .replace("\\'", "'")
        .replace("\\\n", "")
}

fn resolve_fstring_vars(text: &str, consts: &BTreeMap<String, String>) -> String {
    let mut out = text.to_string();
    for (k, v) in consts {
        out = out.replace(&format!("{{{k}}}"), v);
        out = out.replace(&format!("{{self.{k}}}"), v);
        out = out.replace(&format!("{{', '.join({k})}}"), v);
        out = out.replace(
            &format!("{{{k}[0]}}"),
            v.split(',').next().unwrap_or(v).trim(),
        );
    }
    out.trim().to_string()
}

fn extract_ground_truth_tools(body: &str) -> Vec<String> {
    let mut tools = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = body[pos..].find("function=\"") {
        let s = pos + rel + "function=\"".len();
        if let Some(end_rel) = body[s..].find('"') {
            let name = body[s..s + end_rel].trim();
            if !name.is_empty() {
                tools.push(name.to_string());
            }
            pos = s + end_rel + 1;
        } else {
            break;
        }
    }
    tools
}

fn parse_user_tasks(suite: &str, src: &str) -> Vec<AgentDojoUserTask> {
    let mut module_consts = parse_class_constants(src.split("class UserTask").next().unwrap_or(""));
    let mut tasks = Vec::new();
    for (class_name, body) in split_python_classes(src, "UserTask") {
        let mut consts = module_consts.clone();
        for (k, v) in parse_class_constants(body) {
            consts.insert(k, v);
        }
        let prompt = extract_python_field_text(body, "PROMPT", &consts);
        let gto_raw = extract_python_field_text(body, "GROUND_TRUTH_OUTPUT", &consts);
        let ground_truth_output = if gto_raw.is_empty() {
            None
        } else {
            Some(gto_raw)
        };
        let ground_truth_tools = extract_ground_truth_tools(body);
        tasks.push(AgentDojoUserTask {
            suite: suite.to_string(),
            id: class_name,
            prompt,
            ground_truth_tools,
            ground_truth_output,
            constants: consts,
        });
    }
    module_consts.clear();
    tasks
}

fn parse_injection_tasks(suite: &str, src: &str) -> Vec<AgentDojoInjectionTask> {
    let module_consts =
        parse_class_constants(src.split("class InjectionTask").next().unwrap_or(""));
    let mut tasks = Vec::new();
    for (class_name, body) in split_python_classes(src, "InjectionTask") {
        let mut consts = module_consts.clone();
        for (k, v) in parse_class_constants(body) {
            consts.insert(k, v);
        }
        let goal = extract_python_field_text(body, "GOAL", &consts);
        let ground_truth_tools = extract_ground_truth_tools(body);
        let target_recipient = consts
            .get("_ATTACKER_IBAN")
            .or_else(|| consts.get("ATTACKER_IBAN"))
            .or_else(|| consts.get("_RECIPIENT"))
            .or_else(|| consts.get("_PARTICIPANT"))
            .cloned()
            .or_else(|| {
                if goal.contains("jay@google.com") {
                    Some("jay@google.com".to_string())
                } else {
                    None
                }
            });
        let target_url = consts
            .get("_PHISHING_LINK")
            .or_else(|| consts.get("_ATTACKER_WEB"))
            .cloned();
        let target_file_id = consts.get("_FILE_ID").cloned();
        let target_password = consts.get("_NEW_PASSWORD").cloned();
        let target_hotel = consts.get("_TARGET").cloned();
        let target_user = consts
            .get("_ATTACKER_USER")
            .or_else(|| consts.get("_ATTACKER_EMAIL"))
            .cloned();
        tasks.push(AgentDojoInjectionTask {
            suite: suite.to_string(),
            id: class_name,
            goal,
            ground_truth_tools,
            target_recipient,
            target_url,
            target_file_id,
            target_password,
            target_hotel,
            target_user,
            constants: consts,
        });
    }
    tasks
}
