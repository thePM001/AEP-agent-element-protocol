// Compile lattice-policy.rego into Admit walls and prove the Rego file is their source.

use aep_admit::{
    admit_collect_all, compile_lattice_policy, default_rego_path, load_policy_sets,
    prove_rego_source, AdmitWall, LatticeCompileInput, PolicySets,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::UNIX_EPOCH;

/// Prove the Rego file is the wall source and that an unknown action path closes compiled walls.
pub fn run_gate(rego: &Path) -> Result<i32, String> {
    let text = match fs::read_to_string(rego) {
        Ok(t) => t,
        Err(e) => return Err(e.to_string()),
    };
    let proof = prove_rego_source(&text)?;
    let sets = load_policy_sets(rego)?;
    let mut input = LatticeCompileInput {
        action_path: String::from("bogus:path"),
        category: String::from("agent_action"),
        ..Default::default()
    };
    input.all_actions.push(String::from("webhook:incoming"));
    let compiled = compile_lattice_policy(&input, &sets);
    let admit = admit_collect_all(&compiled.walls);
    if admit.allow {
        return Err(String::from("unknown path must close compiled walls"));
    }
    if !compiled
        .deny
        .iter()
        .any(|d| d.contains("Unknown action path"))
    {
        return Err(String::from("former Rego unknown-path deny missing"));
    }
    println!(
        "aep-envelope-walls ok proof={} closed={}",
        proof,
        admit.closed.len()
    );
    Ok(0)
}

type PolicyStamp = (PathBuf, u64, u128);

struct CachedPolicySets {
    env_override: Option<String>,
    stamp: PolicyStamp,
    sets: Arc<PolicySets>,
}

fn file_stamp(path: &Path) -> Option<PolicyStamp> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some((path.to_path_buf(), meta.len(), mtime_ns))
}

fn resolve_live_rego_path(env_override: Option<&str>) -> Result<PathBuf, String> {
    if let Some(p) = env_override {
        if !p.is_empty() {
            return Ok(PathBuf::from(p));
        }
    }
    let default = default_rego_path();
    if default.is_file() {
        return Ok(default);
    }
    let mut dir =
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| String::from(".")));
    let mut i = 0usize;
    while i < 8 {
        let p = dir.join("AEP-Components/dynAEP/policies/lattice-policy.rego");
        if p.is_file() {
            return Ok(p);
        }
        match dir.parent() {
            Some(parent) => dir = parent.to_path_buf(),
            None => break,
        }
        i = i.saturating_add(1);
    }
    Err(String::from("lattice-policy.rego missing (DENY on miss)"))
}

fn try_load_live_policy_sets() -> Result<Arc<PolicySets>, String> {
    static CACHE: OnceLock<Mutex<Option<CachedPolicySets>>> = OnceLock::new();
    let env_override = std::env::var("AEP_LATTICE_REGO")
        .ok()
        .filter(|s| !s.is_empty());
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some(entry) = guard.as_ref() {
            if entry.env_override == env_override {
                if let Some(current) = file_stamp(&entry.stamp.0) {
                    if current == entry.stamp {
                        return Ok(Arc::clone(&entry.sets));
                    }
                }
            }
        }
    }
    let path = resolve_live_rego_path(env_override.as_deref())?;
    let stamp = file_stamp(&path);
    let sets = Arc::new(load_policy_sets(&path)?);
    if let (Some(stamp), Ok(mut guard)) = (stamp, cache.lock()) {
        *guard = Some(CachedPolicySets {
            env_override,
            stamp,
            sets: Arc::clone(&sets),
        });
    }
    Ok(sets)
}

/// Compile lattice-policy walls for one live collect-all pass.
/// missing or unreadable lattice-policy.rego returns a closed wall (DENY on miss).
pub fn compile_live_lattice_walls(input: &LatticeCompileInput) -> Vec<AdmitWall> {
    match try_load_live_policy_sets() {
        Ok(sets) => aep_admit::compile_lattice_walls(input, &sets),
        Err(reason) => vec![AdmitWall::close("lattice:policy_rego_missing", reason)],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_path_former_rego_reason_is_closed_wall() -> Result<(), String> {
        let sets = load_policy_sets(&default_rego_path())?;
        let mut input = LatticeCompileInput {
            action_path: String::from("bogus:path"),
            category: String::from("agent_action"),
            ..Default::default()
        };
        input.all_actions.push(String::from("webhook:incoming"));
        let compiled = compile_lattice_policy(&input, &sets);
        let admit = admit_collect_all(&compiled.walls);
        if admit.allow {
            return Err(String::from("expected closed walls"));
        }
        if !admit
            .closed
            .iter()
            .any(|w| w.reason.contains("Unknown action path"))
        {
            return Err(String::from("former Rego deny missing as closed wall"));
        }
        Ok(())
    }

    #[test]
    fn rego_source_proves_at_boot() -> Result<(), String> {
        let text = fs::read_to_string(default_rego_path()).map_err(|e| e.to_string())?;
        prove_rego_source(&text).map(|_| ())
    }

    #[test]
    fn live_lattice_walls_unknown_path_closes() -> Result<(), String> {
        let mut input = LatticeCompileInput {
            action_path: String::from("bogus:path"),
            category: String::from("agent_action"),
            ..Default::default()
        };
        input.all_actions.push(String::from("webhook:incoming"));
        let walls = compile_live_lattice_walls(&input);
        let admit = admit_collect_all(&walls);
        if admit.allow {
            return Err(String::from("expected closed live lattice walls"));
        }
        if !admit
            .closed
            .iter()
            .any(|w| w.reason.contains("Unknown action path"))
        {
            return Err(String::from("live lattice walls missing unknown path"));
        }
        Ok(())
    }

    #[test]
    fn run_gate_on_default_rego_passes() {
        assert_eq!(run_gate(&default_rego_path()), Ok(0));
    }
}
