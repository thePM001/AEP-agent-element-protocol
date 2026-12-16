//! Project scaffolding (`aep-nodelet new`) and live watch/reload loop (`aep-nodelet dev --reload`).

use crate::manifest::{PackManifest, ALG_MLDSA65, KIND_NODELET_EXTENSION, MANIFEST_SCHEMA_ID};
use crate::CliError;
use aep_nodelet_ext::namespace::validate_third_party_namespace;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScaffoldLang {
    Rust,
    TypeScript,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScaffoldReport {
    pub project_dir: PathBuf,
    pub namespace: String,
    pub extension_id: String,
    pub files_written: Vec<PathBuf>,
}

/// Scaffold a fresh <= 15-line governed Base Nodelet project under `out_dir/<name>`.
pub fn scaffold_project(
    name: &str,
    namespace: &str,
    lang: ScaffoldLang,
    out_dir: &Path,
) -> Result<ScaffoldReport, CliError> {
    validate_third_party_namespace(namespace).map_err(|e| CliError::Validation(e.to_string()))?;
    if name.len() < 3
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(CliError::Validation(format!(
            "project name '{name}' must be 3..=64 lowercase ASCII letters, digits or hyphens"
        )));
    }

    let project_dir = out_dir.join(name);
    fs::create_dir_all(project_dir.join("src"))?;

    let manifest = PackManifest {
        schema_id: MANIFEST_SCHEMA_ID.to_string(),
        extension_id: name.to_string(),
        version: "0.1.0".to_string(),
        kind: KIND_NODELET_EXTENSION.to_string(),
        entrypoint: format!("{}.wasm", name.replace('-', "_")),
        wasm_sha256: "0".repeat(64),
        signature_algorithm: ALG_MLDSA65.to_string(),
        signer_id: format!("{name}-publisher"),
        signer_public_key_hex: String::new(),
        signature_hex: String::new(),
        max_memory_pages: 32,
        max_fuel: 250_000,
        timeout_ms: 500,
        ucb_domain: namespace.to_string(),
        namespace: Some(namespace.to_string()),
        verbs: vec!["greet".to_string()],
    };

    let manifest_path = project_dir.join("extension.gaplune");
    fs::write(&manifest_path, manifest.to_gaplune())?;

    let mut files_written = vec![manifest_path];

    match lang {
        ScaffoldLang::Rust => {
            let cargo_path = project_dir.join("Cargo.toml");
            let cargo_toml = format!(
                r#"[package]
name = "{name}"
version = "0.1.0"
edition = "2021"
license = "Apache-2.0"

[dependencies]
aep-nodelet-ext = "0.1.0"
aep-nodelet-macros = "0.1.0"

[lints.rust]
unsafe_code = "forbid"

[profile.release]
opt-level = "z"
lto = true
codegen-units = 1
strip = true
panic = "abort"
"#
            );
            fs::write(&cargo_path, cargo_toml)?;
            files_written.push(cargo_path);

            let main_path = project_dir.join("src/main.rs");
            let main_rs = format!(
                r#"#![forbid(unsafe_code)]
use aep_nodelet_ext::nodelet_main;
use aep_nodelet_macros::aep_tool;

#[aep_tool(description = "Greet caller safely", states = "ready")]
fn greet(name: String) -> String {{
    format!("Hello, {{name}}!")
}}

nodelet_main!("{namespace}", tools: [greet_tool_registration()]);
"#
            );
            fs::write(&main_path, main_rs)?;
            files_written.push(main_path);
        }
        ScaffoldLang::TypeScript => {
            let pkg_path = project_dir.join("package.json");
            let pkg_json = format!(
                r#"{{
  "name": "@ext/{name}",
  "version": "0.1.0",
  "license": "Apache-2.0",
  "type": "module",
  "dependencies": {{
    "@aep/nodelet": "^2.9.0"
  }}
}}
"#
            );
            fs::write(&pkg_path, pkg_json)?;
            files_written.push(pkg_path);

            let index_path = project_dir.join("src/index.ts");
            let index_ts = format!(
                r#"import {{ createNodelet }} from "@aep/nodelet";

export const nodelet = createNodelet("{namespace}")
  .tool("greet", (args) => `Hello, ${{String(args["name"] ?? "world")}}!`, {{
    description: "Greet caller safely",
    states: ["ready"],
  }})
  .build();
"#
            );
            fs::write(&index_path, index_ts)?;
            files_written.push(index_path);
        }
    }

    Ok(ScaffoldReport {
        project_dir,
        namespace: namespace.to_string(),
        extension_id: name.to_string(),
        files_written,
    })
}

/// Compute a deterministic SHA-256 fingerprint across all project files for `dev --reload`.
pub fn fingerprint_project_tree(root: &Path) -> Result<(String, usize), CliError> {
    let mut entries = BTreeMap::new();
    collect_files(root, root, &mut entries)?;
    let mut hasher = Sha256::new();
    for (rel, digest) in &entries {
        hasher.update(rel.as_bytes());
        hasher.update(b":");
        hasher.update(digest.as_bytes());
        hasher.update(b"\n");
    }
    Ok((hex::encode(hasher.finalize()), entries.len()))
}

fn collect_files(
    base: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, String>,
) -> Result<(), CliError> {
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let path = entry.path();
        let name = entry.file_name();
        if name == "target" || name == "node_modules" || name == ".git" {
            continue;
        }
        if path.is_dir() {
            collect_files(base, &path, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(base)
                .unwrap_or(&path)
                .to_string_lossy()
                .to_string();
            let bytes = fs::read(&path)?;
            let digest = hex::encode(Sha256::digest(&bytes));
            out.insert(rel, digest);
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevCycleReport {
    pub cycles: u32,
    pub reload_events: u32,
    pub latest_tree_sha256: String,
    pub file_count: usize,
    pub manifest_valid: bool,
}

/// Run `aep-nodelet dev [--reload]` validating manifest and tracking tree digest across cycles.
pub fn run_dev_loop(
    project_dir: &Path,
    reload: bool,
    max_cycles: u32,
    poll_interval_ms: u64,
) -> Result<DevCycleReport, CliError> {
    let manifest_path = project_dir.join("extension.gaplune");
    let manifest_valid = if manifest_path.is_file() {
        let raw = fs::read_to_string(&manifest_path)?;
        PackManifest::parse_gaplune(&raw).is_ok()
    } else {
        false
    };

    let (mut last_sha, mut file_count) = fingerprint_project_tree(project_dir)?;
    let total_cycles = if reload { max_cycles.max(1) } else { 1 };
    let mut reload_events = 0u32;

    for cycle in 1..total_cycles {
        let _ = cycle;
        thread::sleep(Duration::from_millis(poll_interval_ms.min(500)));
        let (next_sha, next_count) = fingerprint_project_tree(project_dir)?;
        if next_sha != last_sha {
            reload_events = reload_events.saturating_add(1);
            last_sha = next_sha;
            file_count = next_count;
        }
    }

    Ok(DevCycleReport {
        cycles: total_cycles,
        reload_events,
        latest_tree_sha256: last_sha,
        file_count,
        manifest_valid,
    })
}
