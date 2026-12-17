//! Standalone Linux systemd service installer (`aep-nodelet service install|status|uninstall`).
//!
//! Non-root execution is mandatory (`root`, UID `0` or empty user names are refused) and
//! every generated systemd unit carries full Linux sandboxing directives plus AgentMesh
//! `--tls-dir` enforcement.

#![forbid(unsafe_code)]

pub use crate::agentmesh_tls::{
    build_agentmesh_client_config, build_agentmesh_mtls_client_config, configured_trust_domain,
    load_validated_server_tls, now_unix_secs, provision_agentmesh_tls, provision_agentmesh_tls_at,
    AgentMeshTlsPaths, LoadedServerTls, AGENTMESH_CA_LIFETIME_SECS, AGENTMESH_SERVER_LIFETIME_SECS,
    DEFAULT_TRUST_DOMAIN,
};

use crate::agentmesh_tls::{verify_no_symlink_target, write_secret_file};
use crate::CliError;
use aep_nodelet_ext::validate_third_party_namespace;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};

/// Options for `aep-nodelet service install`.
#[derive(Debug, Clone)]
pub struct ServiceInstallOptions {
    pub name: String,
    pub namespace: String,
    pub bind: String,
    pub user: String,
    pub group: Option<String>,
    pub unit_dir: PathBuf,
    pub tls_dir: PathBuf,
    pub binary: PathBuf,
    pub dry_run: bool,
    pub wasm: Option<PathBuf>,
    pub manifest: Option<PathBuf>,
    pub nlab: Option<PathBuf>,
    pub pubkey: Option<PathBuf>,
}

/// Summary of every required systemd hardening check on a unit file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemdHardeningReport {
    pub valid: bool,
    pub passed_checks: usize,
    pub total_checks: usize,
    pub checks: BTreeMap<String, bool>,
    pub failures: Vec<String>,
}

/// Output JSON for `aep-nodelet service install`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceInstallSummary {
    pub ok: bool,
    pub dry_run: bool,
    pub service_name: String,
    pub unit_file: PathBuf,
    pub unit_sha256: String,
    pub user: String,
    pub group: String,
    pub bind: String,
    pub namespace: String,
    pub tls_dir: PathBuf,
    pub tls_provisioned: bool,
    pub tls_fingerprint_sha256: Option<String>,
    pub tls_spiffe_uri: Option<String>,
    pub hardening: SystemdHardeningReport,
}

/// Output JSON for `aep-nodelet service status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatusSummary {
    pub ok: bool,
    pub installed: bool,
    pub service_name: String,
    pub unit_file: PathBuf,
    pub tls_dir: Option<PathBuf>,
    pub tls_valid: bool,
    pub tls_error: Option<String>,
    pub tls_spiffe_uri: Option<String>,
    pub tls_not_after_unix: Option<u64>,
    pub hardening: Option<SystemdHardeningReport>,
}

/// Output JSON for `aep-nodelet service uninstall`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceUninstallSummary {
    pub ok: bool,
    pub service_name: String,
    pub unit_file: PathBuf,
    pub unit_removed: bool,
    pub tls_purged: bool,
}

/// Validate a service instance name (`[a-zA-Z0-9._-]`, 1..=64 chars, no traversal).
pub fn validate_service_name(name: &str) -> Result<String, CliError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(CliError::Validation(
            "service name must be between 1 and 64 ASCII characters".to_string(),
        ));
    }
    if trimmed.contains("..")
        || trimmed.starts_with('.')
        || trimmed.starts_with('-')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CliError::Validation(format!(
            "invalid service name '{trimmed}': only ASCII letters, digits, '.', '_' and '-' are permitted"
        )));
    }
    Ok(trimmed.to_string())
}

/// Canonical unit filename (`aep-nodelet-<name>.service`).
pub fn canonical_unit_filename(name: &str) -> Result<String, CliError> {
    let clean = validate_service_name(name)?;
    if clean.starts_with("aep-nodelet-") && clean.ends_with(".service") {
        Ok(clean)
    } else if clean.starts_with("aep-nodelet-") {
        Ok(format!("{clean}.service"))
    } else if clean.ends_with(".service") {
        Ok(format!("aep-nodelet-{clean}"))
    } else {
        Ok(format!("aep-nodelet-{clean}.service"))
    }
}

/// Validate that the systemd `User=` / `Group=` target is strictly non-root and safe.
pub fn validate_non_root_account(label: &str, account: &str) -> Result<String, CliError> {
    let trimmed = account.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(CliError::Validation(format!(
            "systemd {label} must be a non-empty non-root account name"
        )));
    }
    if trimmed.eq_ignore_ascii_case("root") || trimmed == "0" {
        return Err(CliError::Validation(format!(
            "refusing privileged systemd {label}='{trimmed}': non-root account is mandatory"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(CliError::Validation(format!(
            "systemd {label}='{trimmed}' contains forbidden characters"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validate a bind address (`host:port` parseable as `SocketAddr` or `localhost:<port>`).
pub fn validate_bind_addr(bind: &str) -> Result<String, CliError> {
    let trimmed = bind.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(CliError::Validation(
            "bind address must not be empty or contain whitespace".to_string(),
        ));
    }
    if trimmed.parse::<SocketAddr>().is_ok() {
        return Ok(trimmed.to_string());
    }
    if let Some((host, port_s)) = trimmed.rsplit_once(':') {
        let _port: u16 = port_s.parse().map_err(|_| {
            CliError::Validation(format!("bind address '{trimmed}' has invalid port"))
        })?;
        if host.eq_ignore_ascii_case("localhost") {
            return Ok(trimmed.to_string());
        }
    }
    Err(CliError::Validation(format!(
        "invalid bind address '{trimmed}': expected IP:port (for example 127.0.0.1:8910) or localhost:port"
    )))
}

/// Return true if a bind address targets the local loopback interface only.
pub fn is_loopback_bind_addr(bind: &str) -> bool {
    let trimmed = bind.trim();
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return sock.ip().is_loopback();
    }
    if let Some((host, _)) = trimmed.rsplit_once(':') {
        return host.eq_ignore_ascii_case("localhost");
    }
    false
}

fn validate_systemd_path(label: &str, path: &Path) -> Result<String, CliError> {
    let text = path.to_string_lossy();
    if text.is_empty()
        || text.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, '"' | '\'' | ';' | '`' | '%' | '$' | '\\' | '&' | '|')
        })
    {
        return Err(CliError::Validation(format!(
            "{label} path '{}' contains characters disallowed in systemd directives",
            path.display()
        )));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(CliError::Validation(format!(
                "{label} path '{}' must not contain '..' traversal segments",
                path.display()
            )));
        }
    }
    Ok(text.into_owned())
}

/// Render a hardened Linux systemd unit file for `aep-nodelet run --transport http --tls-dir ...`.
pub fn render_hardened_systemd_unit(opts: &ServiceInstallOptions) -> Result<String, CliError> {
    let service_name = validate_service_name(&opts.name)?;
    validate_third_party_namespace(&opts.namespace)
        .map_err(|e| CliError::Validation(e.to_string()))?;
    let bind = validate_bind_addr(&opts.bind)?;
    let user = validate_non_root_account("User", &opts.user)?;
    let group_raw = opts.group.as_deref().unwrap_or(&user);
    let group = validate_non_root_account("Group", group_raw)?;
    let binary_str = validate_systemd_path("binary", &opts.binary)?;
    let tls_dir_str = validate_systemd_path("tls_dir", &opts.tls_dir)?;
    let _ = validate_systemd_path("unit_dir", &opts.unit_dir)?;

    let mut extra_exec = String::new();
    let mut extra_ro_paths = vec![tls_dir_str.clone()];
    if let Some(ref nlab) = opts.nlab {
        let s = validate_systemd_path("nlab", nlab)?;
        extra_exec.push_str(&format!(" --nlab {s}"));
        extra_ro_paths.push(s);
    }
    if let Some(ref wasm) = opts.wasm {
        let s = validate_systemd_path("wasm", wasm)?;
        extra_exec.push_str(&format!(" --wasm {s}"));
        extra_ro_paths.push(s);
    }
    if let Some(ref manifest) = opts.manifest {
        let s = validate_systemd_path("manifest", manifest)?;
        extra_exec.push_str(&format!(" --manifest {s}"));
        extra_ro_paths.push(s);
    }
    if let Some(ref pubkey) = opts.pubkey {
        let s = validate_systemd_path("pubkey", pubkey)?;
        extra_exec.push_str(&format!(" --pubkey {s}"));
        extra_ro_paths.push(s);
    }
    let ro_joined = extra_ro_paths.join(" ");

    let unit = format!(
        "[Unit]\n\
Description=AEP Governed Base Nodelet ({service_name} / {ns})\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
User={user}\n\
Group={group}\n\
ExecStart={binary_str} run --transport http --namespace {ns} --bind {bind} --tls-dir {tls_dir_str}{extra_exec}\n\
Restart=on-failure\n\
RestartSec=3\n\
NoNewPrivileges=yes\n\
ProtectSystem=strict\n\
ProtectHome=yes\n\
PrivateTmp=yes\n\
PrivateDevices=yes\n\
ProtectKernelTunables=yes\n\
ProtectKernelModules=yes\n\
ProtectControlGroups=yes\n\
RestrictSUIDSGID=yes\n\
LockPersonality=yes\n\
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n\
ReadOnlyPaths={ro_joined}\n\
MemoryMax=256M\n\
CPUQuota=50%\n\
UMask=0077\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n",
        ns = opts.namespace
    );

    let report = validate_hardened_systemd_unit(&unit);
    if !report.valid {
        return Err(CliError::Validation(format!(
            "rendered systemd unit failed hardening verification: {}",
            report.failures.join("; ")
        )));
    }
    Ok(unit)
}

/// Inspect a systemd unit file and verify every mandatory Linux hardening control.
pub fn validate_hardened_systemd_unit(unit_text: &str) -> SystemdHardeningReport {
    let mut in_service = false;
    let mut service_kv: BTreeMap<String, String> = BTreeMap::new();
    for raw_line in unit_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_service = line == "[Service]";
            continue;
        }
        if in_service {
            if let Some((k, v)) = line.split_once('=') {
                service_kv.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }

    let mut checks: BTreeMap<String, bool> = BTreeMap::new();
    let mut failures: Vec<String> = Vec::new();

    let user_ok = service_kv
        .get("User")
        .is_some_and(|u| validate_non_root_account("User", u).is_ok());
    checks.insert("non_root_user".to_string(), user_ok);
    if !user_ok {
        failures.push("User= must specify a valid non-root account".to_string());
    }

    let group_ok = service_kv
        .get("Group")
        .is_some_and(|g| validate_non_root_account("Group", g).is_ok());
    checks.insert("non_root_group".to_string(), group_ok);
    if !group_ok {
        failures.push("Group= must specify a valid non-root group".to_string());
    }

    let exact_rules: [(&str, &str, &str); 11] = [
        ("no_new_privileges", "NoNewPrivileges", "yes"),
        ("protect_system_strict", "ProtectSystem", "strict"),
        ("protect_home_yes", "ProtectHome", "yes"),
        ("private_tmp_yes", "PrivateTmp", "yes"),
        ("private_devices_yes", "PrivateDevices", "yes"),
        ("protect_kernel_tunables", "ProtectKernelTunables", "yes"),
        ("protect_kernel_modules", "ProtectKernelModules", "yes"),
        ("protect_control_groups", "ProtectControlGroups", "yes"),
        ("restrict_suid_sgid", "RestrictSUIDSGID", "yes"),
        ("lock_personality", "LockPersonality", "yes"),
        ("restart_on_failure", "Restart", "on-failure"),
    ];
    for (check_name, key, expected) in exact_rules {
        let ok = service_kv.get(key).is_some_and(|v| v == expected);
        checks.insert(check_name.to_string(), ok);
        if !ok {
            failures.push(format!("{key}={expected} is mandatory"));
        }
    }

    let af_ok = service_kv.get("RestrictAddressFamilies").is_some_and(|v| {
        v.contains("AF_INET") && v.contains("AF_UNIX") && !v.contains("AF_PACKET")
    });
    checks.insert("restrict_address_families".to_string(), af_ok);
    if !af_ok {
        failures.push(
            "RestrictAddressFamilies must allow AF_INET/AF_UNIX and exclude AF_PACKET".to_string(),
        );
    }

    let mem_ok = service_kv.get("MemoryMax").is_some_and(|v| !v.is_empty());
    checks.insert("memory_max_bound".to_string(), mem_ok);
    if !mem_ok {
        failures.push("MemoryMax must bound service memory".to_string());
    }

    let cpu_ok = service_kv
        .get("CPUQuota")
        .is_some_and(|v| v.ends_with('%') && v.len() >= 2);
    checks.insert("cpu_quota_bound".to_string(), cpu_ok);
    if !cpu_ok {
        failures.push("CPUQuota must bound service CPU".to_string());
    }

    let exec_tls_ok = service_kv.get("ExecStart").is_some_and(|v| {
        v.contains("run")
            && v.contains("--transport http")
            && v.contains("--tls-dir ")
            && !v.contains("--allow-plaintext")
    });
    checks.insert("exec_start_agentmesh_tls".to_string(), exec_tls_ok);
    if !exec_tls_ok {
        failures.push(
            "ExecStart must launch 'run --transport http --tls-dir <dir>' without plaintext overrides"
                .to_string(),
        );
    }

    let passed_checks = checks.values().filter(|ok| **ok).count();
    let total_checks = checks.len();
    SystemdHardeningReport {
        valid: failures.is_empty(),
        passed_checks,
        total_checks,
        checks,
        failures,
    }
}

/// Install a hardened non-root Linux systemd service unit and provision AgentMesh TLS.
pub fn install_systemd_service(
    opts: &ServiceInstallOptions,
) -> Result<ServiceInstallSummary, CliError> {
    let unit_filename = canonical_unit_filename(&opts.name)?;
    verify_no_symlink_target(&opts.unit_dir)?;
    verify_no_symlink_target(&opts.tls_dir)?;

    let user = validate_non_root_account("User", &opts.user)?;
    let group = validate_non_root_account("Group", opts.group.as_deref().unwrap_or(&user))?;
    let unit_text = render_hardened_systemd_unit(opts)?;
    let hardening = validate_hardened_systemd_unit(&unit_text);
    let unit_sha256 = hex::encode(Sha256::digest(unit_text.as_bytes()));
    let unit_file = opts.unit_dir.join(&unit_filename);

    let (tls_provisioned, tls_fp, tls_spiffe) = if opts.dry_run {
        (false, None, None)
    } else {
        fs::create_dir_all(&opts.unit_dir)?;
        let tls = provision_agentmesh_tls(&opts.tls_dir, &opts.namespace, &opts.bind)?;
        let verified = load_validated_server_tls(&opts.tls_dir, now_unix_secs())?;
        write_secret_file(&unit_file, &unit_text, 0o644)?;
        (
            true,
            Some(verified.cert_fingerprint_sha256),
            Some(tls.spiffe_uri),
        )
    };

    Ok(ServiceInstallSummary {
        ok: true,
        dry_run: opts.dry_run,
        service_name: unit_filename,
        unit_file,
        unit_sha256,
        user,
        group,
        bind: opts.bind.clone(),
        namespace: opts.namespace.clone(),
        tls_dir: opts.tls_dir.clone(),
        tls_provisioned,
        tls_fingerprint_sha256: tls_fp,
        tls_spiffe_uri: tls_spiffe,
        hardening,
    })
}

fn extract_tls_dir_from_unit(unit_text: &str) -> Option<PathBuf> {
    for line in unit_text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("ExecStart=") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            for pair in tokens.windows(2) {
                if pair[0] == "--tls-dir" {
                    return Some(PathBuf::from(pair[1]));
                }
            }
        }
    }
    None
}

/// Inspect an installed systemd service unit, its hardening controls and AgentMesh TLS state.
pub fn status_systemd_service(
    name: &str,
    unit_dir: &Path,
    explicit_tls_dir: Option<&Path>,
) -> Result<ServiceStatusSummary, CliError> {
    let unit_filename = canonical_unit_filename(name)?;
    verify_no_symlink_target(unit_dir)?;
    let unit_file = unit_dir.join(&unit_filename);
    if !unit_file.is_file() {
        return Ok(ServiceStatusSummary {
            ok: false,
            installed: false,
            service_name: unit_filename,
            unit_file,
            tls_dir: explicit_tls_dir.map(Path::to_path_buf),
            tls_valid: false,
            tls_error: Some("systemd unit file is not installed".to_string()),
            tls_spiffe_uri: None,
            tls_not_after_unix: None,
            hardening: None,
        });
    }

    let unit_text = fs::read_to_string(&unit_file)?;
    let hardening = validate_hardened_systemd_unit(&unit_text);
    let resolved_tls = explicit_tls_dir
        .map(Path::to_path_buf)
        .or_else(|| extract_tls_dir_from_unit(&unit_text));

    let (tls_valid, tls_error, tls_spiffe_uri, tls_not_after_unix) = match resolved_tls.as_deref() {
        Some(dir) => match load_validated_server_tls(dir, now_unix_secs()) {
            Ok(loaded) => (
                true,
                None,
                Some(loaded.spiffe_uri),
                Some(loaded.not_after_unix),
            ),
            Err(e) => (false, Some(e.to_string()), None, None),
        },
        None => (
            false,
            Some("no --tls-dir configured on service unit".to_string()),
            None,
            None,
        ),
    };

    Ok(ServiceStatusSummary {
        ok: hardening.valid && tls_valid,
        installed: true,
        service_name: unit_filename,
        unit_file,
        tls_dir: resolved_tls,
        tls_valid,
        tls_error,
        tls_spiffe_uri,
        tls_not_after_unix,
        hardening: Some(hardening),
    })
}

/// Remove an installed systemd unit file (and optionally purge its AgentMesh TLS directory).
pub fn uninstall_systemd_service(
    name: &str,
    unit_dir: &Path,
    purge_tls: bool,
    explicit_tls_dir: Option<&Path>,
) -> Result<ServiceUninstallSummary, CliError> {
    let unit_filename = canonical_unit_filename(name)?;
    verify_no_symlink_target(unit_dir)?;
    let unit_file = unit_dir.join(&unit_filename);
    let unit_tls_dir = if unit_file.is_file() {
        fs::read_to_string(&unit_file)
            .ok()
            .and_then(|t| extract_tls_dir_from_unit(&t))
    } else {
        None
    };

    let unit_removed = if unit_file.is_file() {
        verify_no_symlink_target(&unit_file)?;
        fs::remove_file(&unit_file)?;
        true
    } else {
        false
    };

    let mut tls_purged = false;
    if purge_tls {
        if let Some(dir) = explicit_tls_dir.map(Path::to_path_buf).or(unit_tls_dir) {
            verify_no_symlink_target(&dir)?;
            if dir.is_dir() {
                fs::remove_dir_all(&dir)?;
                tls_purged = true;
            }
        }
    }

    Ok(ServiceUninstallSummary {
        ok: true,
        service_name: unit_filename,
        unit_file,
        unit_removed,
        tls_purged,
    })
}
