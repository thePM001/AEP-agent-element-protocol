use aep_agent_control_hub::{resolve_gap_root, AgentControlHub};
use aep_base_node::cartridge_runtime::{
    cli_seats, cli_status, cli_unlock_or_renew, HeadlessUnlockOptions, LiveCartridgeRuntime,
    DEFAULT_X402_MAX_PER_CALL_MICRO_USD, DEFAULT_X402_ROLLING_24H_MICRO_USD,
};
use aep_base_node::dock_event;
use aep_base_node::dock_keys::{load_or_create_dock_kem, AgentSignKeyStore};
use aep_base_node::dock_log::{DockEvent, LogConfig};
use aep_base_node::lattice_memory::MemoryReport;
use aep_base_node::wasm_kernel_config::WasmKernelConfig;
use aep_base_node::{
    bootstrap_contracts_from_lrps, drain_docking_servers, health, now_unix, open_lattice_db,
    record_lattice_event, run_docking_servers, sockets_exist, BaseNodeHealth, DockingRuntime,
    HealthInput, PlaneProof, COMPONENT_ID, CORRECTWRITING_EN_PRIORITY,
};
use aep_cartridge_dock::{DEFAULT_VENDING_MINT_URL, FA_PAM_SKU};
use aep_lattice_channel::{build_frame_for_dock, frame_digest, DockingPort};
use clap::{Parser, Subcommand};
use rustls::pki_types::pem::PemObject;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use tracing::info;

#[derive(Debug, serde::Deserialize)]
struct BaseNodeConfigFile {
    version: String,
    base_node: BaseNodeConfigSection,
}

fn default_aep_data_dir() -> PathBuf {
    if let Ok(d) = std::env::var("AEP_DATA") {
        if !d.trim().is_empty() {
            return PathBuf::from(d);
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/var/lib/aep".into());
    PathBuf::from(home).join(".aep")
}

fn default_socket_base() -> String {
    default_aep_data_dir()
        .join("sockets")
        .join("aep-base-node.sock")
        .display()
        .to_string()
}

fn default_lattice_db() -> PathBuf {
    default_aep_data_dir().join("aep-action-lattice.db")
}

#[derive(Debug, serde::Deserialize)]
struct BaseNodeConfigSection {
    socket_base: String,
    lattice_db: String,
    #[serde(default)]
    correctwriting_en_priority: u8,
    #[serde(default)]
    lrps: Vec<String>,
    #[serde(default)]
    internet_up: bool,
    #[serde(default)]
    mesh_peers: u32,
    #[serde(default)]
    wasm_kernel: WasmKernelConfig,
}

#[derive(Debug, Parser)]
#[command(
    name = "aep-base-node",
    about = "AEP 2.9 mandatory local governance daemon"
)]
struct Cli {
    #[arg(long)]
    config: Option<PathBuf>,
    /// Default under $HOME/.aep (or AEP_DATA) - not world-writable /tmp.
    #[arg(long, default_value_t = default_socket_base())]
    socket_base: String,
    /// Default under $HOME/.aep (or AEP_DATA). Not tmp.
    #[arg(long, default_value_os_t = default_lattice_db())]
    lattice_db: PathBuf,
    /// Test flag. Allows a world-writable parent of lattice_db.
    #[arg(long, default_value_t = false)]
    #[cfg(test)]
    allow_world_writable_lattice_parent: bool,
    #[arg(long, default_value_t = false)]
    internet_up: bool,
    #[arg(long, default_value_t = 0)]
    mesh_peers: u32,
    #[arg(long, default_value_t = false)]
    self_test: bool,
    /// Print BaseNodeHealth JSON without binding any dock. Exit 0 ok, 1 degraded, 2 error.
    #[arg(long, default_value_t = false, conflicts_with_all = ["daemon", "self_test"])]
    health: bool,
    /// Verify the store of Lattice Memory of a node that is not running: every frame of
    /// every log, each snapshot against its log and each head of the Evidence Ledger
    /// against its log. Prints JSON. Exit 0 when the store verifies, 2 when it does not.
    #[arg(long, default_value_t = false, conflicts_with_all = ["daemon", "self_test", "health"])]
    verify_memory: bool,
    /// Run as daemon with Unix socket docking port listeners (Phase 4).
    #[arg(long, default_value_t = false)]
    daemon: bool,
    /// Operator provision: mint an agent sign key. First-mint is not the issuer.
    #[arg(long, default_value_t = false)]
    provision_agent_sign_key: bool,
    /// Agent id for --provision-agent-sign-key.
    #[arg(long)]
    agent_id: Option<String>,
    /// Issue an AgentMesh client identity for an agent. Missing material DENY on miss.
    #[arg(long, default_value_t = false)]
    issue_mesh_identity: bool,
    /// Include private key PEM in --issue-mesh-identity stdout JSON (file-only by default).
    #[arg(long, default_value_t = false)]
    include_key_stdout: bool,
    /// Suppress optional stderr upgrade hints (emits 0 hint bytes).
    #[arg(long, short = 'q', default_value_t = false)]
    quiet: bool,
    /// Opt-in NLA Fa escalation pointer to https://fa.newlisbon.agency/SKILL.md.
    #[arg(long, default_value_t = false)]
    fa: bool,
    /// Opt-in x402 v2 autonomous commerce escalation pointer.
    #[arg(long, default_value_t = false)]
    x402: bool,
    /// Optional headless cartridge management subcommand (`unlock`, `renew`, `seats`, `status`).
    #[command(subcommand)]
    command: Option<CartridgeCommand>,
}

#[derive(Debug, Subcommand)]
enum CartridgeCommand {
    /// Headless AEP 2.9 cartridge unlock via Stripe activation code or buyer-side x402 USDC.
    Unlock {
        #[arg(long, default_value = FA_PAM_SKU)]
        sku: String,
        #[arg(long, default_value = DEFAULT_VENDING_MINT_URL)]
        api_url: String,
        #[arg(long)]
        activation_code: Option<String>,
        #[arg(long, default_value_t = false)]
        x402: bool,
        #[arg(long)]
        signer_socket: Option<PathBuf>,
        #[arg(long, default_value_t = DEFAULT_X402_MAX_PER_CALL_MICRO_USD)]
        max_per_call_micro_usd: u128,
        #[arg(long, default_value_t = DEFAULT_X402_ROLLING_24H_MICRO_USD)]
        rolling_24h_micro_usd: u128,
        #[arg(long)]
        issuer_pubkey_hex: Option<String>,
        #[arg(long)]
        node_did: Option<String>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        allow_loopback_http: bool,
    },
    /// Renew an expiring 30-day offline cartridge lease via Stripe or x402 in-place renewal.
    Renew {
        #[arg(long, default_value = FA_PAM_SKU)]
        sku: String,
        #[arg(long, default_value = DEFAULT_VENDING_MINT_URL)]
        api_url: String,
        #[arg(long)]
        activation_code: Option<String>,
        #[arg(long, default_value_t = false)]
        x402: bool,
        #[arg(long)]
        signer_socket: Option<PathBuf>,
        #[arg(long, default_value_t = DEFAULT_X402_MAX_PER_CALL_MICRO_USD)]
        max_per_call_micro_usd: u128,
        #[arg(long, default_value_t = DEFAULT_X402_ROLLING_24H_MICRO_USD)]
        rolling_24h_micro_usd: u128,
        #[arg(long)]
        issuer_pubkey_hex: Option<String>,
        #[arg(long)]
        node_did: Option<String>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        allow_loopback_http: bool,
    },
    /// List active node seats (`GET /v1/seats`) or revoke a seat (`POST /v1/seats/revoke`).
    Seats {
        #[arg(long, default_value = DEFAULT_VENDING_MINT_URL)]
        api_url: String,
        #[arg(long)]
        activation_code: Option<String>,
        #[arg(long)]
        revoke_node_did: Option<String>,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        allow_loopback_http: bool,
    },
    /// Inspect local headless Cartridge Dock entitlement and CRL status without Baseplate.
    Status {
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
}

struct ResolvedConfig {
    socket_base: String,
    lattice_db: PathBuf,
    internet_up: bool,
    mesh_peers: u32,
    correctwriting_en_priority: u8,
    lrps: Vec<String>,
    wasm_kernel: WasmKernelConfig,
}

fn arg_present(flag: &str) -> bool {
    std::env::args().any(|a| a == flag || a.starts_with(&format!("{flag}=")))
}

fn load_config_file(path: &PathBuf) -> Result<BaseNodeConfigFile, Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(path)?;
    let parsed: BaseNodeConfigFile = serde_json::from_str(&raw)?;
    if parsed.version != "2.9" {
        return Err(format!("unsupported config version: {}", parsed.version).into());
    }
    Ok(parsed)
}

fn resolve_config(cli: &Cli) -> Result<ResolvedConfig, Box<dyn std::error::Error>> {
    let mut resolved = ResolvedConfig {
        socket_base: cli.socket_base.clone(),
        lattice_db: cli.lattice_db.clone(),
        internet_up: cli.internet_up,
        mesh_peers: cli.mesh_peers,
        correctwriting_en_priority: CORRECTWRITING_EN_PRIORITY,
        lrps: Vec::new(),
        wasm_kernel: WasmKernelConfig::default(),
    };

    if let Some(path) = &cli.config {
        let file = load_config_file(path)?;
        resolved.socket_base = file.base_node.socket_base;
        resolved.lattice_db = PathBuf::from(file.base_node.lattice_db);
        resolved.internet_up = file.base_node.internet_up;
        resolved.mesh_peers = file.base_node.mesh_peers;
        if file.base_node.correctwriting_en_priority > 0 {
            resolved.correctwriting_en_priority = file.base_node.correctwriting_en_priority;
        }
        resolved.lrps = file.base_node.lrps;
        resolved.wasm_kernel = file.base_node.wasm_kernel;
    }

    if arg_present("--socket-base") {
        resolved.socket_base = cli.socket_base.clone();
    }
    if arg_present("--lattice-db") {
        resolved.lattice_db = cli.lattice_db.clone();
    }
    if arg_present("--internet-up") {
        resolved.internet_up = true;
    }
    if arg_present("--mesh-peers") {
        resolved.mesh_peers = cli.mesh_peers;
    }

    Ok(resolved)
}

/// Exit code for a daemon that could not reach a healthy bind.
const EXIT_BOOT_ERROR: u8 = 2;

const FA_SKILL_URL: &str = "https://fa.newlisbon.agency/SKILL.md";
const ENV_NO_UPGRADE_HINT: &str = "AEP_NO_UPGRADE_HINT";

fn base_node_hint_suppressed(quiet: bool) -> bool {
    if quiet {
        return true;
    }
    if let Ok(raw) = std::env::var(ENV_NO_UPGRADE_HINT) {
        let low = raw.trim().to_ascii_lowercase();
        if matches!(low.as_str(), "1" | "true" | "yes" | "on") {
            return true;
        }
    }
    false
}

fn emit_base_node_entitlement_hint(err_text: &str, quiet: bool) {
    if base_node_hint_suppressed(quiet) {
        return;
    }
    if err_text.contains("aep.runspace.entitlement_required") {
        eprintln!(
            "hint: aep.runspace.entitlement_required requires SKU aep-runspaces-addon-v1.aep-cart; see {FA_SKILL_URL} (suppress with --quiet or {ENV_NO_UPGRADE_HINT}=1)"
        );
    } else if err_text.contains("aep.pam.entitlement_required") {
        eprintln!(
            "hint: aep.pam.entitlement_required requires SKU aep-pam-addon-v1.aep-cart; see {FA_SKILL_URL} (suppress with --quiet or {ENV_NO_UPGRADE_HINT}=1)"
        );
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let quiet = cli.quiet;
    let fa_flag = cli.fa;
    let x402_flag = cli.x402;
    if (fa_flag || x402_flag)
        && cli.command.is_none()
        && !cli.daemon
        && !cli.health
        && !cli.verify_memory
        && !cli.self_test
        && !cli.provision_agent_sign_key
        && !cli.issue_mesh_identity
    {
        let mode = if x402_flag { "x402-v2" } else { "fa" };
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "escalation_mode": mode,
                "fa_skill_url": FA_SKILL_URL,
                "x402_discovery_url": "https://fa.newlisbon.agency/.well-known/x402.json",
                "runspaces_sku": "aep-runspaces-addon-v1.aep-cart",
                "pam_sku": "aep-pam-addon-v1.aep-cart",
                "entitlement_codes": [
                    "aep.runspace.entitlement_required",
                    "aep.pam.entitlement_required"
                ]
            })
        );
        if !base_node_hint_suppressed(quiet) {
            let flag = if x402_flag { "--x402" } else { "--fa" };
            eprintln!(
                "hint: opt-in {flag} escalation enabled; see {FA_SKILL_URL} (suppress with --quiet or {ENV_NO_UPGRADE_HINT}=1)"
            );
        }
        return ExitCode::SUCCESS;
    }
    // Apply strict process environment flags strictly before spawning Tokio worker threads.
    if cli.daemon && !cli.provision_agent_sign_key && !cli.issue_mesh_identity && !cli.verify_memory
    {
        std::env::set_var("AEP_LATTICE_STRICT", "1");
        std::env::set_var("AEP_HUB_STRICT", "1");
    }
    #[cfg(test)]
    if cli.allow_world_writable_lattice_parent {
        std::env::set_var(aep_base_node::ALLOW_WORLD_WRITABLE_LATTICE_PARENT_ENV, "1");
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Error: failed to start async runtime: {e}");
            return ExitCode::from(1);
        }
    };
    match rt.block_on(run(cli)) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            let text = e.to_string();
            eprintln!("Error: {text}");
            emit_base_node_entitlement_hint(&text, quiet);
            ExitCode::from(1)
        }
    }
}

fn data_dir_for(lattice_db: &Path) -> PathBuf {
    lattice_db
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(default_aep_data_dir)
}

fn load_hub(data_dir: &Path) -> Option<AgentControlHub> {
    match AgentControlHub::load_from_gap(&data_dir.join("gap")) {
        Ok(h) => Some(h),
        Err(_) => AgentControlHub::load_from_gap(&resolve_gap_root()).ok(),
    }
}

/// Health of a node that is not running here. Nothing binds. A lattice
/// database that cannot be opened reads as a closed ledger.
fn offline_health(cfg: &ResolvedConfig, lattice_db: &Path) -> BaseNodeHealth {
    let data_dir = data_dir_for(lattice_db);
    let (events, sqlite_closed) = match open_lattice_db(lattice_db) {
        Ok(conn) => match aep_base_node::event_count(&conn) {
            Ok(n) => (n, false),
            Err(_) => (0, true),
        },
        Err(_) => (0, true),
    };
    let (mesh_peers, mesh_load_error) =
        aep_base_node::resolve_mesh_peers(Some(&data_dir), cfg.internet_up, cfg.mesh_peers);
    let hub = load_hub(&data_dir);
    health(HealthInput {
        version: env!("CARGO_PKG_VERSION"),
        mesh_peers,
        internet_up: cfg.internet_up,
        base_socket: &cfg.socket_base,
        lattice_events: events,
        correctwriting_en_priority: cfg.correctwriting_en_priority,
        hub_loaded: hub.as_ref().map(|h| h.is_loaded()).unwrap_or(false),
        hub_sessions: hub.as_ref().map(|h| h.sessions.len() as u32).unwrap_or(0),
        hub_mounts: hub.as_ref().map(|h| h.mounts.len() as u32).unwrap_or(0),
        hub_permissions: hub
            .as_ref()
            .map(|h| h.permissions.len() as u32)
            .unwrap_or(0),
        mesh_peers_load_error: mesh_load_error,
        lattice_memory: MemoryReport::offline(&data_dir),
        docking_ports_listening: sockets_exist(&cfg.socket_base),
        // A node that is not running here binds no mesh plane.
        mesh_plane: PlaneProof::unbound(),
        data_dir: Some(&data_dir),
        sqlite_closed,
        last_tls_handshake_err: None,
        drain_aborted_tasks: 0,
    })
}

/// Health of the running daemon from its live parts. The same object drives
/// the ready log and the Data Dock health route.
fn daemon_health(
    runtime: &DockingRuntime,
    cfg: &ResolvedConfig,
    data_dir: &Path,
) -> BaseNodeHealth {
    let sqlite_closed = runtime.sqlite_is_closed();
    let events = if sqlite_closed {
        0
    } else {
        match runtime.record.db.lock() {
            Ok(db) => aep_base_node::event_count(&db).unwrap_or(0),
            Err(p) => aep_base_node::event_count(&p.into_inner()).unwrap_or(0),
        }
    };
    let (mesh_peers, mesh_load_error) =
        aep_base_node::resolve_mesh_peers(Some(data_dir), cfg.internet_up, cfg.mesh_peers);
    let hub = &runtime.admit.hub;
    health(HealthInput {
        version: env!("CARGO_PKG_VERSION"),
        mesh_peers,
        internet_up: cfg.internet_up,
        base_socket: &cfg.socket_base,
        lattice_events: events,
        correctwriting_en_priority: cfg.correctwriting_en_priority,
        hub_loaded: hub.is_loaded(),
        hub_sessions: hub.sessions.len() as u32,
        hub_mounts: hub.mounts.len() as u32,
        hub_permissions: hub.permissions.len() as u32,
        mesh_peers_load_error: mesh_load_error,
        lattice_memory: MemoryReport::of_runtime(&runtime.record),
        docking_ports_listening: runtime.docking_ports_listening(),
        // The daemon binds no mesh plane, so health claims no mesh path.
        mesh_plane: PlaneProof::unbound(),
        data_dir: Some(data_dir),
        sqlite_closed,
        last_tls_handshake_err: runtime.last_tls_handshake_err(),
        drain_aborted_tasks: runtime.drain_aborted_tasks(),
    })
}

async fn run_daemon(
    cfg: &ResolvedConfig,
    lattice_db: &Path,
) -> Result<u8, Box<dyn std::error::Error>> {
    let mut data_dock_cfg = aep_base_node::data_dock::DataDockConfig::from_env();
    if data_dock_cfg.enabled {
        // On every bind (including loopback) without DATA_DOCK_API_KEY the key
        // file is loaded or minted here, before any dock binds.
        data_dock_cfg = match data_dock_cfg.resolve_key(&data_dir_for(lattice_db)) {
            Ok(c) => c,
            Err(e) => {
                dock_event!(error, DockEvent::BootError, error = %e, "Data Dock key refused");
                return Ok(EXIT_BOOT_ERROR);
            }
        };
        if let Err(e) = data_dock_cfg.check_bind() {
            dock_event!(error, DockEvent::BootError, error = %e, "Data Dock refused to listen");
            return Ok(EXIT_BOOT_ERROR);
        }
    }
    let conn = match open_lattice_db(lattice_db) {
        Ok(c) => c,
        Err(e) => {
            dock_event!(error, DockEvent::BootError, error = %e, "lattice database open failed");
            return Ok(EXIT_BOOT_ERROR);
        }
    };
    let data_dir = data_dir_for(lattice_db);
    // The store before this one kept its rows in the ledger file and an index file
    // beside it. Lattice Memory starts fresh in a folder of its own.
    if aep_base_node::lattice_memory::retire_old_store(&conn, lattice_db) {
        info!("the rows and the index file of the earlier memory store were removed");
    }
    let runtime =
        match DockingRuntime::with_data_dir(cfg.socket_base.clone(), conn, &cfg.lrps, &data_dir) {
            Ok(r) => r,
            Err(e) => {
                dock_event!(error, DockEvent::BootError, error = %e, "docking runtime failed");
                return Ok(EXIT_BOOT_ERROR);
            }
        };
    // The CAW kernel dock probe signs its sealed root:ping as caw-kernel-dock. Its sign
    // key and task manifest are written before the first docking socket opens: a CAW
    // takes an open validation socket as a ready dock and signs at once, so the key
    // must exist by then. A failure ends the boot before any socket exists.
    if let Err(e) =
        aep_base_node::caw_kernel_dock::provision_caw_kernel_dock_identity(&runtime, &data_dir)
    {
        dock_event!(error, DockEvent::BootError, error = %e, "CAW kernel dock identity failed");
        return Ok(EXIT_BOOT_ERROR);
    }
    let (runtime, handles) = match run_docking_servers(runtime).await {
        Ok(v) => v,
        Err(e) => {
            dock_event!(error, DockEvent::BootError, error = %e, "docking bind failed");
            return Ok(EXIT_BOOT_ERROR);
        }
    };
    if !sockets_exist(&cfg.socket_base) {
        dock_event!(error, DockEvent::BootError, socket_base = %cfg.socket_base, "docking sockets not present after bind");
        drain_docking_servers(&runtime, handles).await;
        return Ok(EXIT_BOOT_ERROR);
    }
    info!(
        component = COMPONENT_ID,
        socket_base = %cfg.socket_base,
        ports = handles.len(),
        "AEP Base Node daemon listening on docking ports"
    );
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let cartridge_runtime = match LiveCartridgeRuntime::load(&data_dir, now_unix() as i64) {
        Ok(rt) => Some(std::sync::Arc::new(rt)),
        Err(e) => {
            tracing::warn!(error = %e, "headless Cartridge Dock unavailable at startup (DENY on miss)");
            None
        }
    };
    let renewal_poll_secs = std::env::var("AEP_FA_RENEWAL_POLL_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok());
    let renew_before_secs = std::env::var("AEP_FA_RENEW_BEFORE_EXPIRY_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok());
    let cartridge_renewal = cartridge_runtime
        .as_ref()
        .and_then(|rt| rt.spawn_background_renewal(renewal_poll_secs, renew_before_secs));

    let mut data_dock_handle = None;
    if data_dock_cfg.enabled {
        if let Err(e) = aep_base_node::data_dock::provision_server_identity(&runtime, &data_dir) {
            dock_event!(error, DockEvent::BootError, error = %e, "Data Dock identity failed");
            if let Some((tx, h)) = cartridge_renewal {
                let _ = tx.send(true);
                h.abort();
            }
            drain_docking_servers(&runtime, handles).await;
            return Ok(EXIT_BOOT_ERROR);
        }
        let mut state = aep_base_node::data_dock::DataDockState::new(
            runtime.clone(),
            &data_dock_cfg,
            data_dir.clone(),
            cfg.internet_up,
        );
        if let Some(ref crt) = cartridge_runtime {
            state = state.with_cartridge_runtime(std::sync::Arc::clone(crt));
        }
        match aep_base_node::data_dock::serve(state, &data_dock_cfg).await {
            Ok((h, addr)) => {
                info!(addr = %addr, "Data Dock HTTP listening");
                data_dock_handle = Some(h);
            }
            Err(e) => {
                dock_event!(error, DockEvent::BootError, error = %e, "Data Dock bind failed");
                if let Some((tx, h)) = cartridge_renewal {
                    let _ = tx.send(true);
                    h.abort();
                }
                drain_docking_servers(&runtime, handles).await;
                return Ok(EXIT_BOOT_ERROR);
            }
        }
    }
    let report = daemon_health(&runtime, cfg, &data_dir);
    match report.status {
        "ok" => dock_event!(
            info,
            DockEvent::BootReady,
            component = COMPONENT_ID,
            status = report.status,
            "AEP Base Node ready"
        ),
        "degraded" => dock_event!(
            warn,
            DockEvent::BootDegraded,
            component = COMPONENT_ID,
            status = report.status,
            hub_loaded = report.hub_loaded,
            "AEP Base Node running degraded"
        ),
        _ => {
            dock_event!(
                error,
                DockEvent::BootError,
                component = COMPONENT_ID,
                status = report.status,
                "AEP Base Node health is error after bind"
            );
            if let Some(h) = data_dock_handle.take() {
                h.abort();
            }
            drain_docking_servers(&runtime, handles).await;
            return Ok(EXIT_BOOT_ERROR);
        }
    }
    let signal = tokio::select! {
        _ = sigterm.recv() => "SIGTERM",
        _ = sigint.recv() => "SIGINT",
    };
    dock_event!(
        info,
        DockEvent::StopSignal,
        signal,
        "AEP Base Node daemon shutting down"
    );
    if let Some((tx, h)) = cartridge_renewal {
        let _ = tx.send(true);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), h).await;
    }
    if let Some(h) = data_dock_handle {
        h.abort();
    }
    drain_docking_servers(&runtime, handles).await;
    Ok(0)
}

fn run_self_test(
    lattice_db: &Path,
    contracts: &aep_lattice_channel::ContractRegistry,
) -> Result<(), Box<dyn std::error::Error>> {
    let conn = open_lattice_db(lattice_db)?;
    let data_dir = data_dir_for(lattice_db);
    let dock_kem = load_or_create_dock_kem(&data_dir);
    let mut sign_store = AgentSignKeyStore::load(&data_dir);
    let sign = sign_store
        .provision("AG-BOOT")
        .map_err(|e| format!("self-test: {e}"))?;
    let frame = build_frame_for_dock(
        "ch-selftest",
        "AG-BOOT",
        "boot-session",
        DockingPort::ValidationEngine,
        "dynaep-action-lattice",
        b"AEP-Base-Node-self-test",
        &dock_kem.public,
        &sign,
        now_unix(),
    )?;
    let digest = frame_digest(&frame)?;
    record_lattice_event(
        &conn,
        &frame.agent_id,
        &frame.channel_id,
        &frame.contract_id,
        &digest,
        frame.sent_at_unix,
    )?;
    info!(digest, "self-test lattice frame recorded");
    if !contracts.is_active("dynaep-action-lattice") {
        return Err("self-test failed: dynaep-action-lattice contract inactive".into());
    }

    // The memory is tested in the process. The self-test writes no record to any store.
    let attractors = aep_base_node::lattice_memory::self_test()?;
    info!(attractors, "self-test lattice memory ok");
    Ok(())
}

async fn run(cli: Cli) -> Result<u8, Box<dyn std::error::Error>> {
    let log_cfg = LogConfig::from_env();
    let log_file = aep_base_node::dock_log::init(&log_cfg)?;
    dock_event!(
        info,
        DockEvent::BootStart,
        version = env!("CARGO_PKG_VERSION"),
        json = log_cfg.json,
        log_file = %log_file.as_ref().map(|p| p.display().to_string()).unwrap_or_default(),
        "aep-base-node start"
    );

    // rustls 0.23 requires an explicit process-wide provider when both ring/aws-lc are linked.
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cfg = resolve_config(&cli)?;
    if let Some(cmd) = cli.command {
        let default_dir = data_dir_for(&cfg.lattice_db);
        let output = match cmd {
            CartridgeCommand::Unlock {
                sku,
                api_url,
                activation_code,
                x402,
                signer_socket,
                max_per_call_micro_usd,
                rolling_24h_micro_usd,
                issuer_pubkey_hex,
                node_did,
                data_dir,
                allow_loopback_http,
            } => {
                cli_unlock_or_renew(
                    &HeadlessUnlockOptions {
                        data_dir: data_dir.unwrap_or(default_dir),
                        sku_id: sku,
                        api_url,
                        activation_code,
                        use_x402: x402,
                        signer_socket,
                        max_per_call_micro_usd,
                        rolling_24h_micro_usd,
                        trusted_issuer_pubkey_hex: issuer_pubkey_hex,
                        node_did,
                        allow_loopback_http,
                    },
                    false,
                )
                .await
            }
            CartridgeCommand::Renew {
                sku,
                api_url,
                activation_code,
                x402,
                signer_socket,
                max_per_call_micro_usd,
                rolling_24h_micro_usd,
                issuer_pubkey_hex,
                node_did,
                data_dir,
                allow_loopback_http,
            } => {
                cli_unlock_or_renew(
                    &HeadlessUnlockOptions {
                        data_dir: data_dir.unwrap_or(default_dir),
                        sku_id: sku,
                        api_url,
                        activation_code,
                        use_x402: x402,
                        signer_socket,
                        max_per_call_micro_usd,
                        rolling_24h_micro_usd,
                        trusted_issuer_pubkey_hex: issuer_pubkey_hex,
                        node_did,
                        allow_loopback_http,
                    },
                    true,
                )
                .await
            }
            CartridgeCommand::Seats {
                api_url,
                activation_code,
                revoke_node_did,
                reason,
                data_dir,
                allow_loopback_http,
            } => {
                cli_seats(
                    &data_dir.unwrap_or(default_dir),
                    &api_url,
                    activation_code.as_deref(),
                    revoke_node_did.as_deref(),
                    reason.as_deref(),
                    allow_loopback_http,
                )
                .await
            }
            CartridgeCommand::Status { data_dir } => cli_status(&data_dir.unwrap_or(default_dir)),
        };
        let value = output.map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(0);
    }
    let lattice_db = if cli.self_test {
        let tmp =
            std::env::temp_dir().join(format!("aep-base-node-self-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        tmp.join("aep-action-lattice.db")
    } else {
        cfg.lattice_db.clone()
    };

    if cli.provision_agent_sign_key {
        let agent_id = cli.agent_id.as_deref().unwrap_or("").trim();
        if agent_id.is_empty() {
            return Err("provision-agent-sign-key requires --agent-id".into());
        }
        let data_dir = data_dir_for(&lattice_db);
        let sign = aep_base_node::dock_keys::provision_agent_sign_key(&data_dir, agent_id)?;
        println!(
            "provisioned agent_id={agent_id} public_hex={}",
            hex::encode(&sign.public)
        );
        return Ok(0);
    }

    if cli.issue_mesh_identity {
        let agent_id = cli.agent_id.as_deref().unwrap_or("").trim();
        let data_dir = data_dir_for(&lattice_db);
        match issue_mesh_identity(&data_dir, agent_id, cli.include_key_stdout) {
            Ok(()) => return Ok(0),
            Err(text) => return Err(text.into()),
        }
    }
    if cli.verify_memory {
        return Ok(verify_memory(&lattice_db));
    }
    if cli.daemon {
        #[cfg(feature = "wasm-kernel")]
        if cfg.wasm_kernel.enabled {
            let data_dir = data_dir_for(&lattice_db);
            let _kernel = aep_base_node::wasm_kernel::BaseNodeWasmKernel::load_from_config(
                &data_dir,
                &cfg.wasm_kernel,
                None,
            )?;
            info!(
                component = COMPONENT_ID,
                components = cfg.wasm_kernel.pinned_digests.len(),
                "verified signed wasm-kernel components"
            );
        }
        #[cfg(not(feature = "wasm-kernel"))]
        if cfg.wasm_kernel.enabled {
            return Err(
                "base-node.json enables wasm_kernel, but aep-base-node was built without --features wasm-kernel"
                    .into(),
            );
        }
        return run_daemon(&cfg, &lattice_db).await;
    }

    if cli.self_test {
        let contracts = bootstrap_contracts_from_lrps(&cfg.lrps);
        run_self_test(&lattice_db, &contracts)?;
    }

    let report = offline_health(&cfg, &lattice_db);
    println!("{}", serde_json::to_string_pretty(&report)?);
    if cli.health {
        dock_event!(
            info,
            DockEvent::HealthProbe,
            component = COMPONENT_ID,
            status = report.status,
            "health probe"
        );
        return Ok(report.exit_code());
    }
    if !cli.self_test {
        info!(
            component = COMPONENT_ID,
            events = report.action_lattice_events,
            listening = report.docking_ports_listening,
            "AEP Base Node ready"
        );
    }
    Ok(0)
}

/// Verify the store of Lattice Memory of a node that is not running and print the
/// result as JSON. The exit code is 0 when the store verifies and 2 when it does not.
fn verify_memory(lattice_db: &Path) -> u8 {
    let data_dir = data_dir_for(lattice_db);
    let verified = open_lattice_db(lattice_db)
        .map_err(|e| format!("the Evidence Ledger does not open: {e}"))
        .and_then(|conn| aep_base_node::lattice_memory::verify_store(&data_dir, &conn));
    match verified {
        Ok(report) => {
            let domains: Vec<serde_json::Value> = report
                .domains
                .iter()
                .map(|domain| {
                    serde_json::json!({
                        "domain": domain.domain,
                        "records": domain.records,
                        "attractors": domain.attractors,
                        "head_hash": hex::encode(domain.head_hash),
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::json!({
                    "ok": true,
                    "records": report.records,
                    "attractors": report.attractors,
                    "domains": domains,
                })
            );
            0
        }
        Err(error) => {
            println!("{}", serde_json::json!({ "ok": false, "error": error }));
            2
        }
    }
}

fn issue_mesh_identity(
    data_dir: &std::path::Path,
    agent_id: &str,
    include_key_stdout: bool,
) -> Result<(), String> {
    if agent_id.is_empty() || agent_id == aep_agentmesh::tls::DOCK_SERVER_NAME {
        return Err(String::from("invalid or reserved agent id DENY on miss"));
    }
    if aep_base_node::dock_keys::validate_agent_id_path_component(agent_id).is_err() {
        return Err(String::from("invalid agent_id path component DENY on miss"));
    }
    let now = aep_agentmesh::tls::now_unix();
    let (ca_pem, ca_key_pem) = match aep_agentmesh::tls::ensure_mesh_ca(data_dir, now) {
        Ok(value) => value,
        Err(_) => return Err(String::from("missing mesh ca DENY on miss")),
    };
    let validity =
        aep_agentmesh::Validity::starting(now, aep_agentmesh::tls::CLIENT_IDENTITY_LIFETIME_SECS);
    let identity =
        match aep_agentmesh::tls::issue_client_identity(&ca_pem, &ca_key_pem, agent_id, validity) {
            Ok(value) => value,
            Err(_) => return Err(String::from("missing mesh identity DENY on miss")),
        };
    let dir = data_dir.join("agentmesh").join("clients");
    let cert_path = dir.join(format!("{agent_id}.cert.pem"));
    let key_path = dir.join(format!("{agent_id}.key.pem"));
    let ca_path = data_dir.join("agentmesh").join("tls").join("ca.pem");
    let bundle_path = aep_agentmesh::tls::ca_bundle_path(data_dir);
    if aep_base_node::dock_keys::write_secret_file_atomic(&cert_path, identity.cert_pem.as_bytes())
        .is_err()
    {
        return Err(String::from("missing mesh identity DENY on miss"));
    }
    if aep_base_node::dock_keys::write_secret_file_atomic(&key_path, identity.key_pem.as_bytes())
        .is_err()
    {
        return Err(String::from("missing mesh identity DENY on miss"));
    }
    let presented = rustls::pki_types::CertificateDer::pem_slice_iter(identity.cert_pem.as_bytes())
        .next()
        .and_then(Result::ok)
        .and_then(|der| aep_agentmesh::tls::presented_certificate(der.as_ref()).ok());
    let mut out = serde_json::json!({
        "agent_id": agent_id,
        "ca_pem": ca_pem,
        "cert_pem": identity.cert_pem,
        "ca_path": ca_path.to_string_lossy(),
        "ca_bundle_path": bundle_path.to_string_lossy(),
        "cert_path": cert_path.to_string_lossy(),
        "key_path": key_path.to_string_lossy(),
        "cert_fingerprint": identity.cert_fingerprint,
        "serial_hex": presented.as_ref().and_then(|p| p.serial_hex.clone()),
        "spiffe_uri": presented.as_ref().and_then(|p| p.spiffe_uri.clone()),
        "not_before_unix": identity.validity.not_before_unix,
        "not_after_unix": identity.validity.not_after_unix,
    });
    if include_key_stdout {
        if let Some(map) = out.as_object_mut() {
            map.insert(
                String::from("key_pem"),
                serde_json::Value::String(identity.key_pem.clone()),
            );
        }
    }
    match serde_json::to_string(&out) {
        Ok(text) => {
            println!("{text}");
            Ok(())
        }
        Err(_) => Err(String::from("missing mesh identity DENY on miss")),
    }
}
