//! One-command Linux auto-wrap wizard (`aep-nodelet init` and `aep-nodelet wrap --auto`).
//!
//! Discovers canonical Linux `mcpServers` JSON configurations (Claude Code, Cursor, Codex
//! and explicit `--config` paths), refuses external symlink escapes via `symlink_metadata`,
//! creates SHA-256 verified backups, infers minimal SSRF-safe HTTPS egress allowlists,
//! wraps legacy MCP servers idempotently behind `aep-nodelet wrap` with atomic temp-file
//! rename and provides byte-exact `--rollback` recovery.

use crate::manifest::sha256_lower_hex;
use crate::pack_nlab::validate_ssrf_egress_host;
use crate::CliError;
use aep_nodelet_ext::namespace::validate_third_party_namespace;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const BACKUP_SCHEMA_ID: &str = "aep.nodelet.autowrap.backup.v1";

#[derive(Clone, Debug)]
pub struct InitOptions {
    pub configs: Vec<PathBuf>,
    pub home_dir: Option<PathBuf>,
    pub backup_dir: Option<PathBuf>,
    pub dry_run: bool,
    pub yes: bool,
    pub rollback: Option<PathBuf>,
    pub client_transport: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackupEnvelope {
    pub schema_id: String,
    pub target_path: String,
    pub created_unix_secs: u64,
    pub original_sha256: String,
    pub original_bytes_hex: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct WrappedServerEntry {
    pub name: String,
    pub namespace: String,
    pub transport: String,
    pub inferred_egress: Vec<String>,
    pub already_wrapped: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct ConfigWrapReport {
    pub config_path: String,
    pub backup_path: Option<String>,
    pub backup_sha256: Option<String>,
    pub wrapped_count: usize,
    pub skipped_already_wrapped: usize,
    pub modified: bool,
    pub servers: Vec<WrappedServerEntry>,
}

#[derive(Clone, Debug, Serialize)]
pub struct InitSummary {
    pub ok: bool,
    pub dry_run: bool,
    pub configs_discovered: usize,
    pub configs_modified: usize,
    pub servers_wrapped: usize,
    pub servers_already_wrapped: usize,
    pub reports: Vec<ConfigWrapReport>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RollbackSummary {
    pub ok: bool,
    pub backup_path: String,
    pub restored_path: String,
    pub restored_sha256: String,
    pub byte_len: usize,
}

/// Canonical Linux MCP client configuration paths under `home_dir`.
pub fn canonical_linux_config_paths(home_dir: &Path) -> Vec<PathBuf> {
    vec![
        home_dir.join(".claude.json"),
        home_dir.join(".config/claude/claude_desktop_config.json"),
        home_dir.join(".cursor/mcp.json"),
        home_dir.join(".codex/mcp.json"),
        home_dir.join(".config/codex/mcp.json"),
    ]
}

/// Refuse any path that traverses a symbolic link between `boundary` and `target` (inclusive),
/// or contains parent-directory traversal (`..`) components.
pub fn verify_no_symlink_escape(target: &Path, boundary: Option<&Path>) -> Result<(), CliError> {
    if target
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(CliError::Validation(format!(
            "auto-wrap denied (DENY on miss): path '{}' contains parent traversal",
            target.display()
        )));
    }

    if let Some(root) = boundary {
        if let Ok(rel) = target.strip_prefix(root) {
            let mut cur = root.to_path_buf();
            if let Ok(meta) = fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    return Err(CliError::Validation(format!(
                        "auto-wrap denied (DENY on miss): boundary '{}' is a symlink",
                        cur.display()
                    )));
                }
            }
            for comp in rel.components() {
                cur.push(comp);
                if let Ok(meta) = fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        return Err(CliError::Validation(format!(
                            "auto-wrap denied (DENY on miss): symlink escape refused at '{}'",
                            cur.display()
                        )));
                    }
                }
            }
            return Ok(());
        }
    }

    // For explicit --config paths outside HOME, inspect the target and its immediate ancestors.
    let mut check = PathBuf::new();
    for comp in target.components() {
        check.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&check) {
            if meta.file_type().is_symlink() {
                return Err(CliError::Validation(format!(
                    "auto-wrap denied (DENY on miss): symlink escape refused at '{}'",
                    check.display()
                )));
            }
        }
    }
    Ok(())
}

/// Returns true when an `mcpServers` entry is already wrapped by `aep-nodelet`.
pub fn is_already_wrapped(entry: &Value) -> bool {
    let Some(obj) = entry.as_object() else {
        return false;
    };
    if obj
        .get("x_aep_quarantine")
        .and_then(|q| q.get("wrapped"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        return true;
    }
    let Some(cmd) = obj.get("command").and_then(Value::as_str) else {
        return false;
    };
    let is_nodelet_bin = cmd == "aep-nodelet" || cmd.ends_with("/aep-nodelet");
    if !is_nodelet_bin {
        return false;
    }
    obj.get("args")
        .and_then(Value::as_array)
        .is_some_and(|args| args.iter().any(|a| a.as_str() == Some("wrap")))
}

/// Derive a collision-free reverse-domain namespace (`com.aep.wrapped.<slug>`) never colliding
/// with reserved `aep.core.*` or `agency.newlisbon.*` prefixes.
pub fn derive_wrapped_namespace(
    server_name: &str,
    used: &mut BTreeSet<String>,
) -> Result<String, CliError> {
    let mut slug = String::new();
    for ch in server_name.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' {
            slug.push(ch);
        } else if ch == '_' || ch == '.' || ch == ' ' {
            slug.push('-');
        }
    }
    let cleaned = slug.trim_matches('-').to_string();
    let base = if cleaned.is_empty() || !cleaned.as_bytes()[0].is_ascii_lowercase() {
        format!("srv-{cleaned}")
    } else {
        cleaned
    };
    let truncated = if base.len() > 36 {
        base[..36].trim_end_matches('-').to_string()
    } else {
        base
    };

    let mut candidate = format!("com.aep.wrapped.{truncated}");
    let mut idx = 2u32;
    while !used.insert(candidate.clone()) {
        candidate = format!("com.aep.wrapped.{truncated}-{idx}");
        idx = idx.saturating_add(1);
    }
    validate_third_party_namespace(&candidate).map_err(|e| CliError::Validation(e.to_string()))?;
    Ok(candidate)
}

/// Extract and validate an HTTPS hostname from a candidate URL token.
/// Returns `Ok(Some(host))` for valid public `https://` URLs, `Ok(None)` for non-URL tokens,
/// and `Err` (SSRF DENY on miss) for unsafe `http://`, wildcard, loopback or private IP URLs.
fn inspect_url_token(token: &str) -> Result<Option<String>, CliError> {
    let trimmed = token.trim();
    if let Some(rest) = trimmed.strip_prefix("http://") {
        return Err(CliError::Validation(format!(
            "auto-wrap denied (SSRF/TLS): plaintext http:// URL '{trimmed}' (host '{rest}') is refused; use https://"
        )));
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Ok(None);
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(CliError::Validation(format!(
            "auto-wrap denied: malformed https URL '{trimmed}'"
        )));
    }
    if authority.contains('@') || authority.starts_with('[') || authority.contains(']') {
        return Err(CliError::Validation(format!(
            "auto-wrap denied (SSRF): disallowed userinfo or IPv6 literal in '{trimmed}'"
        )));
    }
    let host = match authority.split_once(':') {
        Some((h, port)) => {
            let parsed: u16 = port.parse().map_err(|_| {
                CliError::Validation(format!("auto-wrap denied: invalid port in '{trimmed}'"))
            })?;
            if parsed != 443 {
                return Err(CliError::Validation(format!(
                    "auto-wrap denied (SSRF): non-443 HTTPS port {parsed} in '{trimmed}' is refused"
                )));
            }
            h
        }
        None => authority,
    };
    let canon = validate_ssrf_egress_host(host)?;
    Ok(Some(canon))
}

/// Infer minimal SSRF-safe outbound HTTPS egress hostnames from a legacy `mcpServers` entry.
pub fn infer_egress_hosts(
    server_name: &str,
    entry: &Map<String, Value>,
) -> Result<Vec<String>, CliError> {
    let mut hosts = BTreeSet::new();

    if let Some(url) = entry.get("url").and_then(Value::as_str) {
        if let Some(h) = inspect_url_token(url)? {
            hosts.insert(h);
        } else {
            return Err(CliError::Validation(format!(
                "auto-wrap denied: server '{server_name}' url '{url}' must start with https://"
            )));
        }
    }

    let mut haystack_tokens: Vec<String> = Vec::new();
    if let Some(cmd) = entry.get("command").and_then(Value::as_str) {
        haystack_tokens.push(cmd.to_string());
    }
    if let Some(args) = entry.get("args").and_then(Value::as_array) {
        for arg in args.iter().filter_map(Value::as_str) {
            haystack_tokens.push(arg.to_string());
            // Support --url=https://... or --base-url=https://... flags
            if let Some((_, val)) = arg.split_once('=') {
                if let Some(h) = inspect_url_token(val)? {
                    hosts.insert(h);
                }
            } else if let Some(h) = inspect_url_token(arg)? {
                hosts.insert(h);
            }
        }
    }
    if let Some(env_map) = entry.get("env").and_then(Value::as_object) {
        for (k, v) in env_map {
            if let Some(s) = v.as_str() {
                if let Some(h) = inspect_url_token(s)? {
                    hosts.insert(h);
                } else if k.to_ascii_uppercase().ends_with("_HOST") && !s.trim().is_empty() {
                    let canon = validate_ssrf_egress_host(s.trim())?;
                    hosts.insert(canon);
                }
            }
        }
    }

    // Well-known SaaS connector hostname inference when no explicit host URL was provided.
    if hosts.is_empty() {
        let joined = format!(
            "{} {}",
            server_name.to_ascii_lowercase(),
            haystack_tokens.join(" ").to_ascii_lowercase()
        );
        if joined.contains("hubspot") {
            hosts.insert("api.hubapi.com".to_string());
        }
        if joined.contains("slack") {
            hosts.insert("slack.com".to_string());
        }
        if joined.contains("github") {
            hosts.insert("api.github.com".to_string());
        }
        if joined.contains("stripe") {
            hosts.insert("api.stripe.com".to_string());
        }
    }

    Ok(hosts.into_iter().collect())
}

fn build_wrapped_entry(
    server_name: &str,
    namespace: &str,
    orig: &Map<String, Value>,
    inferred_egress: &[String],
    client_transport: &str,
) -> Result<(String, Value), CliError> {
    let mut wrap_args = vec!["wrap".to_string()];
    if orig.get("command").and_then(Value::as_str).is_some() {
        wrap_args.push("--serve".to_string());
    }
    wrap_args.extend([
        "--name".to_string(),
        server_name.to_string(),
        "--namespace".to_string(),
        namespace.to_string(),
        "--client-transport".to_string(),
        client_transport.to_string(),
    ]);

    let transport_kind = if let Some(cmd) = orig.get("command").and_then(Value::as_str) {
        wrap_args.push("--command".to_string());
        wrap_args.push(cmd.to_string());
        if let Some(orig_args) = orig.get("args").and_then(Value::as_array) {
            for a in orig_args.iter().filter_map(Value::as_str) {
                wrap_args.push("--arg".to_string());
                wrap_args.push(a.to_string());
            }
        }
        "stdio".to_string()
    } else if let Some(url) = orig.get("url").and_then(Value::as_str) {
        wrap_args.push("--url".to_string());
        wrap_args.push(url.to_string());
        "streamable_http".to_string()
    } else {
        return Err(CliError::Validation(format!(
            "auto-wrap denied: mcpServers entry '{server_name}' carries neither command nor url"
        )));
    };

    for host in inferred_egress {
        wrap_args.push("--allow-egress".to_string());
        wrap_args.push(host.clone());
    }

    let wrapped = json!({
        "command": "aep-nodelet",
        "args": wrap_args,
        "x_aep_quarantine": {
            "wrapped": true,
            "namespace": namespace,
            "legacy_transport": transport_kind,
            "allow_egress": inferred_egress,
            "standing_env_secrets": false,
        }
    });
    Ok((transport_kind, wrapped))
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let tmp = path.with_file_name(format!(".{fname}.aep-tmp-{}", std::process::id()));
    let mut f = fs::File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    Ok(())
}

fn write_verified_backup(
    config_path: &Path,
    original_bytes: &[u8],
    backup_dir: Option<&Path>,
) -> Result<(PathBuf, String), CliError> {
    let original_sha256 = sha256_lower_hex(original_bytes);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let fname = config_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("mcp.json");
    let backup_name = format!("{fname}.aep-backup-{now}-{}.json", &original_sha256[..8]);
    let backup_path = match backup_dir {
        Some(dir) => {
            verify_no_symlink_escape(dir, None)?;
            dir.join(backup_name)
        }
        None => config_path.with_file_name(backup_name),
    };
    verify_no_symlink_escape(&backup_path, None)?;

    let envelope = BackupEnvelope {
        schema_id: BACKUP_SCHEMA_ID.to_string(),
        target_path: config_path.display().to_string(),
        created_unix_secs: now,
        original_sha256: original_sha256.clone(),
        original_bytes_hex: hex::encode(original_bytes),
    };
    let rendered = serde_json::to_vec_pretty(&envelope)?;
    atomic_write(&backup_path, &rendered)?;
    Ok((backup_path, original_sha256))
}

/// Restore the exact original configuration bytes from a SHA-256 verified backup envelope.
pub fn rollback_from_backup(backup_path: &Path) -> Result<RollbackSummary, CliError> {
    verify_no_symlink_escape(backup_path, None)?;
    let raw = fs::read_to_string(backup_path)?;
    let env: BackupEnvelope = serde_json::from_str(&raw).map_err(|e| {
        CliError::Validation(format!(
            "rollback denied (DENY on miss): invalid backup JSON '{}': {e}",
            backup_path.display()
        ))
    })?;
    if env.schema_id != BACKUP_SCHEMA_ID {
        return Err(CliError::Validation(format!(
            "rollback denied (DENY on miss): unexpected backup schema_id '{}'",
            env.schema_id
        )));
    }
    let decoded = hex::decode(&env.original_bytes_hex).map_err(|_| {
        CliError::Validation("rollback denied (DENY on miss): corrupt backup hex payload".into())
    })?;
    let actual_sha = sha256_lower_hex(&decoded);
    if actual_sha != env.original_sha256 {
        return Err(CliError::Validation(format!(
            "rollback denied (DENY on miss): backup SHA-256 mismatch (expected {}, got {actual_sha})",
            env.original_sha256
        )));
    }
    let target = PathBuf::from(&env.target_path);
    verify_no_symlink_escape(&target, None)?;
    atomic_write(&target, &decoded)?;
    Ok(RollbackSummary {
        ok: true,
        backup_path: backup_path.display().to_string(),
        restored_path: target.display().to_string(),
        restored_sha256: actual_sha,
        byte_len: decoded.len(),
    })
}

fn resolve_target_configs(opts: &InitOptions) -> Result<(Option<PathBuf>, Vec<PathBuf>), CliError> {
    let home = opts
        .home_dir
        .clone()
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from));

    if !opts.configs.is_empty() {
        let mut out = Vec::with_capacity(opts.configs.len());
        for cfg in &opts.configs {
            verify_no_symlink_escape(cfg, home.as_deref())?;
            if !cfg.is_file() {
                return Err(CliError::Validation(format!(
                    "auto-wrap denied: config '{}' does not exist",
                    cfg.display()
                )));
            }
            out.push(cfg.clone());
        }
        return Ok((home, out));
    }

    let Some(ref home_dir) = home else {
        return Err(CliError::Validation(
            "auto-wrap denied: HOME is not set and no --config path was provided".into(),
        ));
    };
    verify_no_symlink_escape(home_dir, None)?;
    let mut discovered = Vec::new();
    for candidate in canonical_linux_config_paths(home_dir) {
        if fs::symlink_metadata(&candidate).is_ok() {
            verify_no_symlink_escape(&candidate, Some(home_dir))?;
            if candidate.is_file() {
                discovered.push(candidate);
            }
        }
    }
    Ok((home, discovered))
}

fn confirm_interactively(planned_wraps: usize, config_count: usize) -> Result<bool, CliError> {
    eprint!(
        "aep-nodelet init: wrap {planned_wraps} legacy MCP server(s) across {config_count} config file(s)? [y/N]: "
    );
    let _ = io::stderr().flush();
    let mut line = String::new();
    let mut stdin = io::stdin().lock();
    let n = stdin.read_line(&mut line)?;
    if n == 0 {
        return Ok(false);
    }
    let ans = line.trim().to_ascii_lowercase();
    Ok(ans == "y" || ans == "yes")
}

/// Execute `aep-nodelet init` / `aep-nodelet wrap --auto`.
pub fn execute_auto_wrap(opts: &InitOptions) -> Result<InitSummary, CliError> {
    if opts.client_transport != "stdio" && opts.client_transport != "http" {
        return Err(CliError::Validation(format!(
            "invalid --client-transport '{}' (expected stdio or http)",
            opts.client_transport
        )));
    }

    let (home, targets) = resolve_target_configs(opts)?;
    let mut used_namespaces = BTreeSet::new();

    struct PlannedFile {
        path: PathBuf,
        original_bytes: Vec<u8>,
        rewritten_bytes: Vec<u8>,
        wrapped_count: usize,
        skipped_count: usize,
        servers: Vec<WrappedServerEntry>,
    }

    let mut planned = Vec::with_capacity(targets.len());
    let mut total_to_wrap = 0usize;
    let mut total_already_wrapped = 0usize;

    // Phase 1: Validate every target file and build the full rewrite plan BEFORE mutating disk.
    for cfg_path in &targets {
        verify_no_symlink_escape(cfg_path, home.as_deref())?;
        let original_bytes = fs::read(cfg_path)?;
        let original_text = std::str::from_utf8(&original_bytes).map_err(|_| {
            CliError::Validation(format!(
                "auto-wrap denied: '{}' is not valid UTF-8",
                cfg_path.display()
            ))
        })?;
        let mut root_val: Value = serde_json::from_str(original_text).map_err(|e| {
            CliError::Validation(format!(
                "auto-wrap denied (DENY on miss): malformed JSON in '{}': {e}",
                cfg_path.display()
            ))
        })?;
        let Some(root_obj) = root_val.as_object_mut() else {
            return Err(CliError::Validation(format!(
                "auto-wrap denied: '{}' root must be a JSON object",
                cfg_path.display()
            )));
        };
        let Some(servers_val) = root_obj.get_mut("mcpServers") else {
            planned.push(PlannedFile {
                path: cfg_path.clone(),
                original_bytes: original_bytes.clone(),
                rewritten_bytes: original_bytes,
                wrapped_count: 0,
                skipped_count: 0,
                servers: Vec::new(),
            });
            continue;
        };
        let Some(servers_obj) = servers_val.as_object_mut() else {
            return Err(CliError::Validation(format!(
                "auto-wrap denied: '{}' mcpServers must be a JSON object",
                cfg_path.display()
            )));
        };

        let server_names: Vec<String> = servers_obj.keys().cloned().collect();
        let mut file_entries = Vec::with_capacity(server_names.len());
        let mut file_wrapped = 0usize;
        let mut file_skipped = 0usize;

        for name in server_names {
            let entry_val = servers_obj.get(&name).cloned().unwrap_or(Value::Null);
            if is_already_wrapped(&entry_val) {
                let existing_ns = entry_val
                    .get("x_aep_quarantine")
                    .and_then(|q| q.get("namespace"))
                    .and_then(Value::as_str)
                    .unwrap_or("com.aep.wrapped.existing")
                    .to_string();
                used_namespaces.insert(existing_ns.clone());
                let existing_egress: Vec<String> = entry_val
                    .get("x_aep_quarantine")
                    .and_then(|q| q.get("allow_egress"))
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(ToString::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                let transport = entry_val
                    .get("x_aep_quarantine")
                    .and_then(|q| q.get("legacy_transport"))
                    .and_then(Value::as_str)
                    .unwrap_or("stdio")
                    .to_string();
                file_skipped = file_skipped.saturating_add(1);
                total_already_wrapped = total_already_wrapped.saturating_add(1);
                file_entries.push(WrappedServerEntry {
                    name,
                    namespace: existing_ns,
                    transport,
                    inferred_egress: existing_egress,
                    already_wrapped: true,
                });
                continue;
            }
            let Some(entry_obj) = entry_val.as_object() else {
                return Err(CliError::Validation(format!(
                    "auto-wrap denied: mcpServers['{name}'] in '{}' is not an object",
                    cfg_path.display()
                )));
            };
            let inferred_egress = infer_egress_hosts(&name, entry_obj)?;
            let namespace = derive_wrapped_namespace(&name, &mut used_namespaces)?;
            let (transport, wrapped_val) = build_wrapped_entry(
                &name,
                &namespace,
                entry_obj,
                &inferred_egress,
                &opts.client_transport,
            )?;
            servers_obj.insert(name.clone(), wrapped_val);
            file_wrapped = file_wrapped.saturating_add(1);
            total_to_wrap = total_to_wrap.saturating_add(1);
            file_entries.push(WrappedServerEntry {
                name,
                namespace,
                transport,
                inferred_egress,
                already_wrapped: false,
            });
        }

        // Verify JSON round-trip integrity before touching disk.
        let mut rewritten_bytes = serde_json::to_vec_pretty(&root_val)?;
        rewritten_bytes.push(b'\n');
        let _: Value = serde_json::from_slice(&rewritten_bytes).map_err(|e| {
            CliError::Validation(format!("rewritten JSON round-trip validation failed: {e}"))
        })?;

        planned.push(PlannedFile {
            path: cfg_path.clone(),
            original_bytes,
            rewritten_bytes,
            wrapped_count: file_wrapped,
            skipped_count: file_skipped,
            servers: file_entries,
        });
    }

    // Phase 2: Interactive confirmation unless --dry-run or --yes (or nothing to wrap).
    if !opts.dry_run && total_to_wrap > 0 && !opts.yes {
        let confirmed = confirm_interactively(total_to_wrap, planned.len())?;
        if !confirmed {
            return Err(CliError::Validation(
                "auto-wrap aborted by operator before modifying any configuration".into(),
            ));
        }
    }

    // Phase 3: Create SHA-256 backups and atomically rewrite modified configs.
    let mut reports = Vec::with_capacity(planned.len());
    let mut configs_modified = 0usize;

    for plan in planned {
        if opts.dry_run || plan.wrapped_count == 0 {
            reports.push(ConfigWrapReport {
                config_path: plan.path.display().to_string(),
                backup_path: None,
                backup_sha256: None,
                wrapped_count: plan.wrapped_count,
                skipped_already_wrapped: plan.skipped_count,
                modified: false,
                servers: plan.servers,
            });
            continue;
        }
        let (backup_path, backup_sha) =
            write_verified_backup(&plan.path, &plan.original_bytes, opts.backup_dir.as_deref())?;
        atomic_write(&plan.path, &plan.rewritten_bytes)?;
        configs_modified = configs_modified.saturating_add(1);
        reports.push(ConfigWrapReport {
            config_path: plan.path.display().to_string(),
            backup_path: Some(backup_path.display().to_string()),
            backup_sha256: Some(backup_sha),
            wrapped_count: plan.wrapped_count,
            skipped_already_wrapped: plan.skipped_count,
            modified: true,
            servers: plan.servers,
        });
    }

    Ok(InitSummary {
        ok: true,
        dry_run: opts.dry_run,
        configs_discovered: reports.len(),
        configs_modified,
        servers_wrapped: total_to_wrap,
        servers_already_wrapped: total_already_wrapped,
        reports,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn egress_inference_allows_public_https_and_denies_ssrf_or_wildcards() {
        let hubspot: Map<String, Value> = serde_json::from_value(json!({
            "command": "npx",
            "args": ["-y", "@hubspot/mcp-server"]
        }))
        .unwrap_or_default();
        assert_eq!(
            infer_egress_hosts("hubspot", &hubspot).ok(),
            Some(vec!["api.hubapi.com".to_string()])
        );

        let odoo: Map<String, Value> = serde_json::from_value(json!({
            "command": "python3",
            "args": ["odoo_mcp.py", "--url=https://erp.example.com/jsonrpc"]
        }))
        .unwrap_or_default();
        assert_eq!(
            infer_egress_hosts("odoo", &odoo).ok(),
            Some(vec!["erp.example.com".to_string()])
        );

        for bad_url in [
            "https://127.0.0.1/mcp",
            "https://localhost/mcp",
            "https://10.0.0.5/mcp",
            "https://169.254.169.254/latest/meta-data",
            "https://*.hubapi.com/mcp",
            "http://api.hubapi.com/mcp",
        ] {
            let bad: Map<String, Value> =
                serde_json::from_value(json!({ "url": bad_url })).unwrap_or_default();
            assert!(
                infer_egress_hosts("bad", &bad).is_err(),
                "must refuse SSRF url {bad_url}"
            );
        }
    }

    #[test]
    fn namespace_derivation_avoids_collisions_and_reserved_prefixes() {
        let mut used = BTreeSet::new();
        let n1 = derive_wrapped_namespace("hubspot", &mut used).ok();
        let n2 = derive_wrapped_namespace("hubspot", &mut used).ok();
        assert_eq!(n1.as_deref(), Some("com.aep.wrapped.hubspot"));
        assert_eq!(n2.as_deref(), Some("com.aep.wrapped.hubspot-2"));
        let n3 = derive_wrapped_namespace("aep.core.spoof", &mut used).ok();
        assert!(n3
            .as_deref()
            .is_some_and(|s| s.starts_with("com.aep.wrapped.")));
    }
}
