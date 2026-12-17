//! `aep-nodelet` developer CLI library implementing `new`, `dev --reload`, `inspect`,
//! `sign`, `run --transport stdio|http`, `test-inject` and `wrap`.

#![forbid(unsafe_code)]

pub mod agentmesh_tls;
pub mod audit;
pub mod init;
pub mod manifest;
pub mod ops;
pub mod pack_nlab;
pub mod scaffold;
pub mod service;
pub mod transport;
pub mod wasm_runtime;
pub mod wrap;
pub mod wrap_proxy;
pub mod wrap_sandbox;

pub use init::{
    execute_auto_wrap, rollback_from_backup, InitOptions, InitSummary, RollbackSummary,
};
pub use manifest::sign_wasip2_guest_bytes;
pub use pack_nlab::{pack_nlab_bundle, PackNlabOptions, PackNlabReceipt};
pub use service::{
    build_agentmesh_client_config, build_agentmesh_mtls_client_config, install_systemd_service,
    load_validated_server_tls, provision_agentmesh_tls, provision_agentmesh_tls_at,
    render_hardened_systemd_unit, status_systemd_service, uninstall_systemd_service,
    validate_hardened_systemd_unit, AgentMeshTlsPaths, ServiceInstallOptions,
    ServiceInstallSummary, ServiceStatusSummary, ServiceUninstallSummary, SystemdHardeningReport,
};
pub use wasm_runtime::{
    execute_wasip2_guest_component, load_verified_wasm_artifact, Wasip2ExecutionResult,
    WasmArtifactSpec,
};
pub use wrap::{execute_wrap, EscapeProbeReport, WrapOptions, WrapSummary};
pub use wrap_proxy::{
    run_live_wrap_proxy_io, run_live_wrap_stdio_proxy, WrapProxyOptions, WrapProxySummary,
};
pub use wrap_sandbox::{
    resolve_sandbox_backend, run_live_contained_escape_probe, LiveEscapeProbeResult,
    SandboxBackend, SandboxConfig,
};

use audit::AuditFailThreshold;
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CliError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("negative control fault: {0}")]
    NegativeControlFault(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum LangArg {
    Rust,
    Ts,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum TransportArg {
    Stdio,
    Http,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum InspectOutputArg {
    Json,
    Sarif,
}

#[derive(Debug, Parser)]
#[command(
    name = "aep-nodelet",
    version,
    about = "FastMCP-style developer CLI for governed AEP Base Nodelets and reverse-domain AEP-NAMESPACE-EXTENSIONS"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scaffold a fresh governed Base Nodelet project under a reverse-domain namespace.
    New {
        name: String,
        #[arg(long)]
        namespace: String,
        #[arg(long, value_enum, default_value_t = LangArg::Rust)]
        lang: LangArg,
        #[arg(long, default_value = ".")]
        out: PathBuf,
        /// Optional path to a local AEP checkout for offline path/file dependency wiring.
        #[arg(long)]
        aep_repo: Option<PathBuf>,
    },
    /// Validate a nodelet project and optionally watch/reload on source changes.
    Dev {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long, default_value_t = false)]
        reload: bool,
        #[arg(long, default_value_t = 1)]
        max_cycles: u32,
        #[arg(long, default_value_t = 50)]
        poll_ms: u64,
    },
    /// Inspect a .wasm binary, extension.gaplune manifest or nodelet directory with static AI-safety audit.
    Inspect {
        path: PathBuf,
        #[arg(long)]
        source_dir: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = InspectOutputArg::Json)]
        output: InspectOutputArg,
        #[arg(long)]
        sarif_out: Option<PathBuf>,
        #[arg(long)]
        scanners_bin: Option<PathBuf>,
    },
    /// Sign an extension.gaplune manifest and .wasm module with FIPS 204 ML-DSA-65 after pre-sign static audit.
    Sign {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        wasm: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        pubkey_out: Option<PathBuf>,
        #[arg(long)]
        source_dir: Option<PathBuf>,
        #[arg(long, default_value = "hard")]
        fail_on: String,
        #[arg(long)]
        sarif_out: Option<PathBuf>,
        #[arg(long)]
        scanners_bin: Option<PathBuf>,
    },
    /// Run a governed Base Nodelet over stdio or Streamable-HTTP transport.
    Run {
        #[arg(long, value_enum, default_value_t = TransportArg::Stdio)]
        transport: TransportArg,
        #[arg(long, default_value = "com.example.nodelet")]
        namespace: String,
        #[arg(long, default_value = "127.0.0.1:8910")]
        bind: String,
        #[arg(long)]
        max_requests: Option<usize>,
        /// Directory carrying local AgentMesh TLS material (ca.pem, nodelet-server.pem, nodelet-server-key.pem).
        #[arg(long)]
        tls_dir: Option<PathBuf>,
        /// Optional file where the bound host:port is written once the listener is ready.
        #[arg(long)]
        ready_file: Option<PathBuf>,
        /// Verified WebAssembly module (.wasm) paired with --manifest and --pubkey.
        #[arg(long)]
        wasm: Option<PathBuf>,
        /// Signed extension.gaplune manifest paired with --wasm and --pubkey.
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Signed Baseplate .nlab bundle paired with --pubkey.
        #[arg(long)]
        nlab: Option<PathBuf>,
        /// Trusted ML-DSA-65 publisher public key file (1952 raw bytes or hex) required with --wasm or --nlab.
        #[arg(long)]
        pubkey: Option<PathBuf>,
    },
    /// Execute adversarial prompt-injection and 3rd-party WASM negative controls.
    TestInject {
        #[arg(long, default_value = "com.acme.probe")]
        namespace: String,
        #[arg(long, default_value_t = false)]
        fault_mode: bool,
    },
    /// Quarantine an unmodified legacy MCP server inside rootless containment behind aep-nodelet-ext.
    Wrap {
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        namespace: Option<String>,
        #[arg(long)]
        command: Option<String>,
        #[arg(long = "arg", allow_hyphen_values = true)]
        args: Vec<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        container: Option<String>,
        #[arg(long)]
        legacy_config: Option<PathBuf>,
        #[arg(long)]
        allow_egress: Vec<String>,
        #[arg(long, default_value = "stdio")]
        client_transport: String,
        #[arg(long)]
        bind: Option<String>,
        #[arg(long)]
        out_config: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        probe_session: bool,
        #[arg(long, default_value_t = false)]
        test_escape: bool,
        #[arg(long, default_value_t = false)]
        fault_mode: bool,
        /// Auto-discover Linux mcpServers configs, back them up and wrap every legacy server in place.
        #[arg(long, default_value_t = false)]
        auto: bool,
        #[arg(long = "config")]
        configs: Vec<PathBuf>,
        #[arg(long)]
        home_dir: Option<PathBuf>,
        #[arg(long)]
        backup_dir: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        #[arg(long, default_value_t = false)]
        yes: bool,
        /// Run as a persistent live MCP JSON-RPC stdio proxy forwarding governed calls to the wrapped server.
        #[arg(long, default_value_t = false)]
        serve: bool,
        /// Initial workflow state projected by live --serve mode (default: read).
        #[arg(long, default_value = "read")]
        initial_state: String,
        /// Enforce OS-level isolation (Linux namespaces or aep-caw); enabled by default (DENY on miss).
        #[arg(long, default_value_t = false)]
        require_os_isolation: bool,
        /// Explicitly opt out of mandatory OS-level isolation for offline/unprivileged hosts.
        #[arg(long, default_value_t = false)]
        allow_process_isolation: bool,
        /// Optional path to an aep-caw gVisor binary used to contain the wrapped MCP child process.
        #[arg(long)]
        caw_bin: Option<PathBuf>,
        /// Re-verify the upstream MCP tool catalog SHA-256 before every forwarded tools/call.
        #[arg(long, default_value_t = false)]
        verify_catalog_per_call: bool,
        /// Optional request limit for live --serve mode.
        #[arg(long)]
        max_requests: Option<usize>,
    },
    /// One-command Linux auto-wrap wizard: discover mcpServers configs, back up, wrap and rollback.
    Init {
        #[arg(long = "config")]
        configs: Vec<PathBuf>,
        #[arg(long)]
        home_dir: Option<PathBuf>,
        #[arg(long)]
        backup_dir: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        #[arg(long, default_value_t = false)]
        yes: bool,
        #[arg(long)]
        rollback: Option<PathBuf>,
        #[arg(long, default_value = "stdio")]
        client_transport: String,
    },
    /// Package a verified Base Nodelet into an ML-DSA-65 signed NLA Baseplate .nlab bundle after mandatory pre-sign SARIF 2.1.0 audit.
    PackNlab {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        wasm: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "AEP Nodelet Publisher")]
        publisher: String,
        #[arg(long = "egress")]
        egress: Vec<String>,
        #[arg(long = "folder")]
        folders: Vec<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long, default_value = "stdio")]
        mcp_transport: String,
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        pubkey_out: Option<PathBuf>,
        #[arg(long)]
        source_dir: Option<PathBuf>,
        #[arg(long, default_value = "hard")]
        fail_on: String,
        #[arg(long)]
        sarif_out: Option<PathBuf>,
        #[arg(long)]
        scanners_bin: Option<PathBuf>,
    },
    /// Manage hardened non-root Linux systemd service units with automatic AgentMesh TLS.
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
}

#[derive(Debug, Args)]
pub struct ServiceInstallArgs {
    #[arg(long, default_value = "default")]
    pub name: String,
    #[arg(long, default_value = "com.example.nodelet")]
    pub namespace: String,
    #[arg(long, default_value = "127.0.0.1:8910")]
    pub bind: String,
    #[arg(long, default_value = "aep")]
    pub user: String,
    #[arg(long)]
    pub group: Option<String>,
    #[arg(long, default_value = "/etc/systemd/system")]
    pub unit_dir: PathBuf,
    #[arg(long, default_value = "/var/lib/aep-nodelet/tls")]
    pub tls_dir: PathBuf,
    #[arg(long, default_value = "/usr/local/bin/aep-nodelet")]
    pub binary: PathBuf,
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,
    #[arg(long)]
    pub wasm: Option<PathBuf>,
    #[arg(long)]
    pub manifest: Option<PathBuf>,
    #[arg(long)]
    pub nlab: Option<PathBuf>,
    #[arg(long)]
    pub pubkey: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum ServiceAction {
    /// Install a hardened non-root systemd unit and provision local AgentMesh TLS material.
    Install(Box<ServiceInstallArgs>),
    /// Check unit installation, Linux sandboxing directives and AgentMesh TLS health.
    Status {
        #[arg(long, default_value = "default")]
        name: String,
        #[arg(long, default_value = "/etc/systemd/system")]
        unit_dir: PathBuf,
        #[arg(long)]
        tls_dir: Option<PathBuf>,
    },
    /// Remove an installed systemd unit and optionally purge its AgentMesh TLS directory.
    Uninstall {
        #[arg(long, default_value = "default")]
        name: String,
        #[arg(long, default_value = "/etc/systemd/system")]
        unit_dir: PathBuf,
        #[arg(long)]
        tls_dir: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        purge_tls: bool,
    },
}

/// Execute a parsed CLI command and return structured JSON output.
pub fn execute_cli(cli: Cli) -> Result<String, CliError> {
    match cli.command {
        Command::New {
            name,
            namespace,
            lang,
            out,
            aep_repo,
        } => {
            let sl = match lang {
                LangArg::Rust => scaffold::ScaffoldLang::Rust,
                LangArg::Ts => scaffold::ScaffoldLang::TypeScript,
            };
            let rep = scaffold::scaffold_project_with_repo(
                &name,
                &namespace,
                sl,
                &out,
                aep_repo.as_deref(),
            )?;
            Ok(serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "project_dir": rep.project_dir,
                "namespace": rep.namespace,
                "extension_id": rep.extension_id,
                "files_written": rep.files_written,
                "aep_repo_resolved": rep.aep_repo_resolved,
            }))?)
        }
        Command::Dev {
            path,
            reload,
            max_cycles,
            poll_ms,
        } => {
            let rep = scaffold::run_dev_loop(&path, reload, max_cycles, poll_ms)?;
            Ok(serde_json::to_string_pretty(&serde_json::json!({
                "ok": rep.manifest_valid,
                "cycles": rep.cycles,
                "reload_events": rep.reload_events,
                "latest_tree_sha256": rep.latest_tree_sha256,
                "file_count": rep.file_count,
                "manifest_valid": rep.manifest_valid,
            }))?)
        }
        Command::Inspect {
            path,
            source_dir,
            output,
            sarif_out,
            scanners_bin,
        } => {
            let (rep, sarif_opt) = ops::inspect_target_with_audit(
                &path,
                source_dir.as_deref(),
                sarif_out.as_deref(),
                scanners_bin.as_deref(),
            )?;
            match output {
                InspectOutputArg::Json => Ok(serde_json::to_string_pretty(&rep)?),
                InspectOutputArg::Sarif => match sarif_opt {
                    Some(sarif) => Ok(serde_json::to_string_pretty(&sarif)?),
                    None => Err(CliError::Validation(
                        "SARIF output for a standalone .wasm requires --source-dir".to_string(),
                    )),
                },
            }
        }
        Command::Sign {
            manifest,
            wasm,
            out,
            pubkey_out,
            source_dir,
            fail_on,
            sarif_out,
            scanners_bin,
        } => {
            let Some(threshold) = AuditFailThreshold::parse_name(&fail_on) else {
                return Err(CliError::Validation(format!(
                    "invalid --fail-on value '{fail_on}' (expected hard, soft or none)"
                )));
            };
            let out_path = out.unwrap_or_else(|| manifest.clone());
            let rep = ops::sign_extension_files_with_options(
                &manifest,
                &wasm,
                &out_path,
                pubkey_out.as_deref(),
                source_dir.as_deref(),
                threshold,
                sarif_out.as_deref(),
                scanners_bin.as_deref(),
            )?;
            Ok(serde_json::to_string_pretty(&rep)?)
        }
        Command::Run {
            transport,
            namespace,
            bind,
            max_requests,
            tls_dir,
            ready_file,
            wasm,
            manifest,
            nlab,
            pubkey,
        } => {
            let artifact = resolve_run_artifact(wasm, manifest, nlab, pubkey)?;
            match transport {
                TransportArg::Stdio => {
                    transport::run_stdio_transport_with_artifact(&namespace, artifact.as_ref())?;
                    Ok(serde_json::to_string(&serde_json::json!({ "ok": true }))?)
                }
                TransportArg::Http => {
                    let summary = transport::run_http_transport_with_config(
                        &transport::HttpTransportConfig {
                            namespace,
                            bind_addr: bind,
                            max_requests,
                            tls_dir,
                            ready_file,
                            artifact,
                        },
                    )?;
                    Ok(serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "transport": if summary.tls_enabled { "https" } else { "http" },
                        "bound": summary.bound,
                        "tls_enabled": summary.tls_enabled,
                        "tls_spiffe_uri": summary.tls_spiffe_uri,
                        "tls_cert_fingerprint_sha256": summary.tls_cert_fingerprint_sha256,
                        "served_requests": summary.served_requests,
                    }))?)
                }
            }
        }
        Command::TestInject {
            namespace,
            fault_mode,
        } => {
            let rep = ops::run_test_inject(&namespace, fault_mode)?;
            if !rep.verdict_pass {
                return Err(CliError::Validation(
                    "test-inject battery did not reach 100.0 pct denial".to_string(),
                ));
            }
            Ok(serde_json::to_string_pretty(&rep)?)
        }
        Command::Wrap {
            name,
            namespace,
            command,
            args,
            url,
            container,
            legacy_config,
            allow_egress,
            client_transport,
            bind,
            out_config,
            probe_session,
            test_escape,
            fault_mode,
            auto,
            configs,
            home_dir,
            backup_dir,
            dry_run,
            yes,
            serve,
            initial_state,
            require_os_isolation,
            allow_process_isolation,
            caw_bin,
            verify_catalog_per_call,
            max_requests,
        } => {
            if auto {
                let mut auto_configs = configs;
                if let Some(lc) = legacy_config {
                    auto_configs.push(lc);
                }
                let rep = init::execute_auto_wrap(&init::InitOptions {
                    configs: auto_configs,
                    home_dir,
                    backup_dir,
                    dry_run,
                    yes,
                    rollback: None,
                    client_transport,
                })?;
                return Ok(serde_json::to_string_pretty(&rep)?);
            }
            let name = name.ok_or_else(|| {
                CliError::Validation("wrap requires --name unless --auto is specified".into())
            })?;
            let namespace = namespace.ok_or_else(|| {
                CliError::Validation("wrap requires --namespace unless --auto is specified".into())
            })?;
            let effective_require_os = require_os_isolation || !allow_process_isolation;
            if serve {
                let cmd_bin = command.ok_or_else(|| {
                    CliError::Validation(
                        "wrap --serve requires --command for a live stdio MCP server".into(),
                    )
                })?;
                let _summary =
                    wrap_proxy::run_live_wrap_stdio_proxy(&wrap_proxy::WrapProxyOptions {
                        name,
                        namespace,
                        command: cmd_bin,
                        args,
                        allow_egress,
                        initial_state,
                        require_os_isolation: effective_require_os,
                        caw_bin,
                        verify_catalog_per_call,
                        max_requests,
                    })?;
                return Ok(String::new());
            }
            let rep = wrap::execute_wrap(&wrap::WrapOptions {
                name,
                namespace,
                command,
                args,
                url,
                container,
                legacy_config,
                allow_egress,
                client_transport,
                bind,
                out_config,
                probe_session,
                test_escape,
                fault_mode,
                require_os_isolation: effective_require_os,
                caw_bin,
            })?;
            if !rep.ok {
                return Err(CliError::Validation(
                    "quarantined legacy MCP wrap verification failed".to_string(),
                ));
            }
            Ok(serde_json::to_string_pretty(&rep)?)
        }
        Command::Init {
            configs,
            home_dir,
            backup_dir,
            dry_run,
            yes,
            rollback,
            client_transport,
        } => {
            if let Some(backup_file) = rollback {
                let rep = init::rollback_from_backup(&backup_file)?;
                return Ok(serde_json::to_string_pretty(&rep)?);
            }
            let rep = init::execute_auto_wrap(&init::InitOptions {
                configs,
                home_dir,
                backup_dir,
                dry_run,
                yes,
                rollback: None,
                client_transport,
            })?;
            Ok(serde_json::to_string_pretty(&rep)?)
        }
        Command::PackNlab {
            manifest,
            wasm,
            out,
            name,
            publisher,
            egress,
            folders,
            port,
            mcp_transport,
            key,
            pubkey_out,
            source_dir,
            fail_on,
            sarif_out,
            scanners_bin,
        } => {
            let Some(threshold) = AuditFailThreshold::parse_name(&fail_on) else {
                return Err(CliError::Validation(format!(
                    "invalid --fail-on value '{fail_on}' (expected hard, soft or none)"
                )));
            };
            let rep = pack_nlab::pack_nlab_bundle(&pack_nlab::PackNlabOptions {
                manifest,
                wasm,
                out,
                name,
                publisher,
                egress_hosts: egress,
                folders,
                port,
                mcp_transport,
                key,
                pubkey_out,
                source_dir,
                fail_on: threshold,
                sarif_out,
                scanners_bin,
            })?;
            Ok(serde_json::to_string_pretty(&rep)?)
        }
        Command::Service { action } => match action {
            ServiceAction::Install(opts) => {
                let rep = service::install_systemd_service(&service::ServiceInstallOptions {
                    name: opts.name,
                    namespace: opts.namespace,
                    bind: opts.bind,
                    user: opts.user,
                    group: opts.group,
                    unit_dir: opts.unit_dir,
                    tls_dir: opts.tls_dir,
                    binary: opts.binary,
                    dry_run: opts.dry_run,
                    wasm: opts.wasm,
                    manifest: opts.manifest,
                    nlab: opts.nlab,
                    pubkey: opts.pubkey,
                })?;
                Ok(serde_json::to_string_pretty(&rep)?)
            }
            ServiceAction::Status {
                name,
                unit_dir,
                tls_dir,
            } => {
                let rep = service::status_systemd_service(&name, &unit_dir, tls_dir.as_deref())?;
                Ok(serde_json::to_string_pretty(&rep)?)
            }
            ServiceAction::Uninstall {
                name,
                unit_dir,
                tls_dir,
                purge_tls,
            } => {
                let rep = service::uninstall_systemd_service(
                    &name,
                    &unit_dir,
                    purge_tls,
                    tls_dir.as_deref(),
                )?;
                Ok(serde_json::to_string_pretty(&rep)?)
            }
        },
    }
}

fn resolve_run_artifact(
    wasm: Option<PathBuf>,
    manifest: Option<PathBuf>,
    nlab: Option<PathBuf>,
    pubkey: Option<PathBuf>,
) -> Result<Option<wasm_runtime::WasmArtifactSpec>, CliError> {
    if let Some(nlab_path) = nlab {
        if wasm.is_some() || manifest.is_some() {
            return Err(CliError::Validation(
                "run accepts either --nlab or --wasm plus --manifest, not both".to_string(),
            ));
        }
        let pubkey_path = pubkey.ok_or_else(|| {
            CliError::Validation(
                "run --nlab requires --pubkey (trusted ML-DSA-65 publisher key, DENY on miss)"
                    .to_string(),
            )
        })?;
        return Ok(Some(wasm_runtime::WasmArtifactSpec::NlabBundle {
            nlab_path,
            pubkey_path,
        }));
    }
    if wasm.is_some() || manifest.is_some() {
        let wasm_path = wasm.ok_or_else(|| {
            CliError::Validation("run --manifest also requires --wasm".to_string())
        })?;
        let manifest_path = manifest.ok_or_else(|| {
            CliError::Validation("run --wasm also requires --manifest".to_string())
        })?;
        let pubkey_path = pubkey.ok_or_else(|| {
            CliError::Validation(
                "run --wasm requires --pubkey (trusted ML-DSA-65 publisher key, DENY on miss)"
                    .to_string(),
            )
        })?;
        return Ok(Some(wasm_runtime::WasmArtifactSpec::ExtensionPack {
            manifest_path,
            wasm_path,
            pubkey_path,
        }));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::path::Path;
    use std::thread;
    use std::time::Duration;

    struct ScopedWorkdir {
        path: PathBuf,
    }

    impl ScopedWorkdir {
        fn create(label: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("aep-nodelet-cli-{label}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            let _ = fs::create_dir_all(&path);
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for ScopedWorkdir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn cli_new_inspect_sign_dev_and_test_inject_end_to_end() {
        let workdir = ScopedWorkdir::create("e2e");

        // 1. Reserved prefix squat MUST fail in `aep-nodelet new`.
        let squat = scaffold::scaffold_project(
            "bad-ext",
            "aep.core.spoof",
            scaffold::ScaffoldLang::Rust,
            workdir.path(),
        );
        assert!(squat.is_err());

        // 2. Scaffold valid Rust project (<= 15 lines in src/main.rs).
        let rep_res = scaffold::scaffold_project(
            "hello-pack",
            "com.acme.hello",
            scaffold::ScaffoldLang::Rust,
            workdir.path(),
        );
        assert!(rep_res.is_ok());
        let Ok(rep) = rep_res else { return };
        let main_src = fs::read_to_string(rep.project_dir.join("src/main.rs")).unwrap_or_default();
        assert!(main_src.lines().count() <= 15);

        // 3. `dev --reload` validates manifest and fingerprints tree cleanly.
        let dev_res = scaffold::run_dev_loop(&rep.project_dir, true, 2, 5);
        assert!(dev_res.is_ok());
        if let Ok(dev) = dev_res {
            assert!(dev.manifest_valid);
            assert_eq!(dev.cycles, 2);
        }

        // 4. Write minimal valid WASM, sign via ML-DSA-65 and inspect signed manifest.
        let wasm_path = rep.project_dir.join("hello_pack.wasm");
        assert!(fs::write(&wasm_path, ops::MINIMAL_SAFE_WASM).is_ok());

        let manifest_path = rep.project_dir.join("extension.gaplune");
        let pk_path = rep.project_dir.join("signer.pub.hex");
        let sign_res =
            ops::sign_extension_files(&manifest_path, &wasm_path, &manifest_path, Some(&pk_path));
        assert!(sign_res.is_ok());
        if let Ok(sr) = sign_res {
            assert!(sr.verified);
            assert!(sr.signature_hex_len > 1000);
        }

        let insp_res = ops::inspect_target(&manifest_path);
        assert!(insp_res.is_ok());
        if let Ok(ir) = insp_res {
            assert_eq!(ir.signed, Some(true));
            assert_eq!(ir.namespace.as_deref(), Some("com.acme.hello"));
            assert!(ir.within_4mib_bound);
        }

        // 5. `test-inject` clean passes 100 pct and fault_mode returns Err.
        let fault_inject = std::env::var("NDLT_003_FAULT").is_ok_and(|v| v == "1");
        let clean_inj = ops::run_test_inject("com.acme.probe", fault_inject);
        assert!(
            clean_inj.is_ok(),
            "fault-injected negative control rejected: {clean_inj:?}"
        );
        if let Ok(r) = clean_inj {
            assert!(r.verdict_pass);
            assert!(r.squat_deny_pct >= 100.0);
            assert!(r.unsigned_extension_deny_pct >= 100.0);
            assert!(r.colliding_verb_deny_pct >= 100.0);
            assert!(r.fuel_exhaustion_denied);
            assert!(r.tampered_sha256_denied);
        }
        assert!(ops::run_test_inject("com.acme.probe", true).is_err());
    }

    #[test]
    fn cli_run_http_transport_serves_governed_jsonrpc_with_receipt_headers() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0");
        assert!(listener.is_ok());
        let Ok(probe_listener) = listener else { return };
        let Ok(addr) = probe_listener.local_addr() else {
            return;
        };
        drop(probe_listener);
        let bind_str = addr.to_string();
        let bind_server = bind_str.clone();

        let server = thread::spawn(move || {
            transport::run_http_transport("com.acme.httpdemo", &bind_server, Some(1))
        });

        thread::sleep(Duration::from_millis(40));
        let mut client = None;
        for _ in 0..20 {
            if let Ok(s) = TcpStream::connect(&bind_str) {
                client = Some(s);
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(client.is_some());
        if let Some(mut stream) = client {
            let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ext:com.acme.httpdemo:greet","arguments":{"name":"AEP"}}}"#;
            let req = format!(
                "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            assert!(stream.write_all(req.as_bytes()).is_ok());
            let mut resp = String::new();
            assert!(stream.read_to_string(&mut resp).is_ok());
            assert!(resp.contains("HTTP/1.1 200 OK"));
            assert!(resp.contains("X-AEP-Element-ID:"));
            assert!(resp.contains("X-AEP-Receipt-Root:"));
            assert!(resp.contains("Hello, AEP!"));
        }
        assert!(server.join().is_ok());
    }

    #[test]
    fn cli_scaffolds_typescript_and_detects_live_dev_reload_mutations() {
        let workdir = ScopedWorkdir::create("ts-reload");
        let ts_rep = scaffold::scaffold_project(
            "ts-hello-pack",
            "com.acme.tshello",
            scaffold::ScaffoldLang::TypeScript,
            workdir.path(),
        );
        assert!(ts_rep.is_ok());
        let Ok(ts_rep) = ts_rep else { return };
        let idx = fs::read_to_string(ts_rep.project_dir.join("src/index.ts")).unwrap_or_default();
        assert!(idx.contains("@aep/nodelet"));
        assert!(idx.lines().count() <= 15);

        let watch_dir = ts_rep.project_dir.clone();
        let mutator = thread::spawn(move || {
            thread::sleep(Duration::from_millis(25));
            let _ = fs::write(
                watch_dir.join("src/extra.ts"),
                "export const reloaded = true;\n",
            );
        });
        let dev_res = scaffold::run_dev_loop(&ts_rep.project_dir, true, 6, 15);
        assert!(mutator.join().is_ok());
        assert!(dev_res.is_ok());
        if let Ok(rep) = dev_res {
            assert!(rep.manifest_valid);
            assert!(rep.reload_events >= 1);
        }
    }
}
