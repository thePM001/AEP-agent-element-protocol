//! `baseplate`: the command of NLA Baseplate. It reaches the same actions as the interface.

use std::io::{BufRead, IsTerminal, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;

use anyhow::{Context, Result};
use baseplate_bundle::{pack, validate_egress_host, Manifest, PublisherKey};
use baseplate_caps::{asked_items, AccessItem};
use baseplate_core::{serve, Home};
use baseplate_service::assoc::{allow_screen_url, install_nlab_association};
use baseplate_service::service::{
    install_service_files, render_service_descriptor, service_status, uninstall_service_files,
    Platform, ServiceConfig,
};
use baseplate_service::shortcuts::{
    install_shortcuts, list_shortcuts, remove_shortcuts, AppShortcutSpec,
};
use baseplate_service::update::{
    apply_verified_update, current_target_triple, pack_update, SignedUpdate, UpdateManifest,
};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "baseplate",
    version,
    about = "NLA Baseplate: add and run signed NLA apps"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Add an app from an .nlab file. Access is granted with --allow or answered as questions.
    Add {
        bundle: PathBuf,
        /// Grant one access item: folder:<name>, port:<number> or egress:<host>. Repeat for more.
        #[arg(long = "allow", value_name = "ITEM")]
        allow: Vec<AccessItem>,
        /// Grant every access item the app asks for without a question.
        #[arg(long)]
        allow_all: bool,
    },
    /// List the added apps.
    List,
    /// Run every added app and the interface on the configured loopback control address.
    Serve {
        /// Loopback address of the interface.
        #[arg(long, default_value = baseplate_core::control::DEFAULT_ADDR)]
        addr: String,
    },
    /// Run an app in the foreground on its granted port.
    Run { name: String },
    /// Remove an app.
    Remove {
        name: String,
        /// Also delete the folders of the app.
        #[arg(long)]
        delete_data: bool,
    },
    /// Trust a publisher key file (`baseplate trust <key.pub>`, `baseplate trust add <key.pub>` or `baseplate trust list`).
    Trust {
        /// Either a key file path or sub-action (`add`, `list`).
        target: String,
        /// Public key path when invoking `baseplate trust add <key.pub>`.
        public_key: Option<PathBuf>,
    },
    /// Verify armed Validation Walls on the local Base Node (`baseplate verify --walls 15`).
    Verify {
        /// Minimum number of armed Validation Walls required (default 15).
        #[arg(long, default_value_t = 15)]
        walls: usize,
        /// Output machine-readable verification summary.
        #[arg(long)]
        json: bool,
    },
    /// Manage SSRF-safe outbound HTTPS egress grants for an installed bundle (`baseplate egress allow <bundle> <host>`).
    Egress {
        #[command(subcommand)]
        action: EgressAction,
    },
    /// Make a publisher key pair: <out>.key (secret) and <out>.pub.
    Keygen { out: PathBuf },
    /// Sign a component into an .nlab bundle.
    Pack {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        component: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Enable, disable or inspect the Base Node WebAssembly kernel mode.
    WasmKernel {
        /// Activate the Base Node WebAssembly kernel sandbox.
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        /// Return the Base Node kernel to native Rust mode.
        #[arg(long, conflicts_with = "enable")]
        disable: bool,
        /// Optional path to signed kernel components directory.
        #[arg(long)]
        components_dir: Option<PathBuf>,
        /// Optional path to AI-authored wasm_extension walls directory.
        #[arg(long)]
        extensions_dir: Option<PathBuf>,
        /// Per-call Wasmtime fuel ceiling.
        #[arg(long)]
        fuel: Option<u64>,
        /// Per-call Wasmtime linear memory ceiling in MiB.
        #[arg(long)]
        memory_mb: Option<u32>,
    },
    /// Open an .nlab file in the running Baseplate interface directly on the Allow screen.
    Open {
        bundle: PathBuf,
        /// Loopback address of the running Baseplate control server.
        #[arg(long, default_value = baseplate_core::control::DEFAULT_ADDR)]
        addr: String,
    },
    /// Install, remove, render or inspect the platform background service.
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Manage Desktop and Start Menu / Applications shortcuts for Baseplate and every app.
    Shortcuts {
        #[command(subcommand)]
        action: ShortcutAction,
    },
    /// Install the platform .nlab file association descriptor.
    Associate {
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        shell_bin: Option<PathBuf>,
        #[arg(long)]
        user_home: Option<PathBuf>,
    },
    /// Pack, verify or atomically apply an ML-DSA-65 signed self-update package.
    Update {
        #[command(subcommand)]
        action: UpdateAction,
    },
}

#[derive(Subcommand)]
enum EgressAction {
    /// Grant one declared outbound HTTPS host to an installed bundle after SSRF validation.
    Allow {
        bundle: String,
        host: String,
    },
    /// Revoke a granted outbound HTTPS host from an installed bundle.
    Revoke {
        bundle: String,
        host: String,
    },
    /// List granted outbound HTTPS hosts for an installed bundle.
    List {
        bundle: String,
    },
}

#[derive(Subcommand)]
enum ServiceAction {
    Install {
        #[arg(long)]
        platform: Option<String>,
        #[arg(long, default_value = baseplate_core::control::DEFAULT_ADDR)]
        addr: String,
        #[arg(long)]
        binary: Option<PathBuf>,
        #[arg(long)]
        user_home: Option<PathBuf>,
    },
    Uninstall {
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        user_home: Option<PathBuf>,
    },
    Status {
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        user_home: Option<PathBuf>,
    },
    Render {
        #[arg(long)]
        platform: Option<String>,
        #[arg(long, default_value = baseplate_core::control::DEFAULT_ADDR)]
        addr: String,
        #[arg(long)]
        binary: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ShortcutAction {
    /// Sync Desktop and Start Menu shortcuts for Baseplate and every installed app.
    Sync {
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        shell_bin: Option<PathBuf>,
        #[arg(long, default_value = "http://127.0.0.1:8400")]
        control_url: String,
        #[arg(long)]
        user_home: Option<PathBuf>,
    },
    /// List installed Baseplate shortcuts.
    List {
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        user_home: Option<PathBuf>,
    },
    /// Remove Desktop and Start Menu shortcuts for one app.
    Remove {
        id: String,
        display_name: String,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        user_home: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum UpdateAction {
    /// Sign a binary payload into an .nlab-update archive.
    Pack {
        #[arg(long)]
        version: String,
        #[arg(long, default_value = current_target_triple())]
        target: String,
        #[arg(long, default_value = "New Lisbon Agency")]
        publisher: String,
        #[arg(long)]
        payload: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a signed .nlab-update archive against trusted keys.
    Verify {
        archive: PathBuf,
        #[arg(long, default_value = env!("CARGO_PKG_VERSION"))]
        current_version: String,
        #[arg(long, default_value = current_target_triple())]
        target: String,
    },
    /// Verify and atomically replace a target binary with a signed .nlab-update archive.
    Apply {
        archive: PathBuf,
        #[arg(long)]
        target_binary: PathBuf,
        #[arg(long, default_value = env!("CARGO_PKG_VERSION"))]
        current_version: String,
        #[arg(long, default_value = current_target_triple())]
        target: String,
    },
}

fn main() {
    if let Err(e) = run() {
        eprintln!("baseplate: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Add {
            bundle,
            allow,
            allow_all,
        } => add(&bundle, allow, allow_all),
        Command::List => {
            let home = Home::from_env()?;
            for app in home.list()? {
                let port = app
                    .grants
                    .port
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "-".into());
                if let Some(nodelet) = &app.nodelet {
                    let egress = if app.grants.egress.is_empty() {
                        "-".to_string()
                    } else {
                        app.grants.egress.join(",")
                    };
                    println!(
                        "{}\t{}\t{}\tport {}\tnodelet {}\tverbs {}\tegress {}",
                        app.name,
                        app.version,
                        app.publisher,
                        port,
                        nodelet.namespace,
                        nodelet.verbs.len(),
                        egress
                    );
                } else {
                    println!(
                        "{}\t{}\t{}\tport {}",
                        app.name, app.version, app.publisher, port
                    );
                }
            }
            Ok(())
        }
        Command::Serve { addr } => {
            let home = Home::from_env()?;
            let sup = baseplate_core::supervisor::Supervisor::new(home);
            for (name, e) in sup.start_all() {
                eprintln!("baseplate: {name} did not start: {e}");
            }
            let control = baseplate_core::control::serve_control(sup.clone(), &addr)?;
            println!("NLA Baseplate on http://{}", control.addr());
            control.wait();
            sup.stop_all();
            Ok(())
        }
        Command::Run { name } => {
            let home = Home::from_env()?;
            let app = home.load(&name)?;
            let port = app
                .grants()
                .port
                .with_context(|| format!("{name} has no granted port"))?;
            let front = serve(app, port)?;
            println!("{name} answers on http://{}", front.addr());
            front.wait();
            Ok(())
        }
        Command::Remove { name, delete_data } => {
            Home::from_env()?.remove(&name, !delete_data)?;
            println!("removed {name}");
            Ok(())
        }
        Command::Trust { target, public_key } => run_trust(&target, public_key),
        Command::Verify { walls, json } => run_verify(walls, json),
        Command::Egress { action } => run_egress(action),
        Command::Keygen { out } => {
            let key = PublisherKey::generate();
            let secret = out.with_extension("key");
            let public = out.with_extension("pub");
            write_private(&secret, key.seed())?;
            std::fs::write(&public, key.public().to_bytes())?;
            println!(
                "key {} in {} and {}",
                key.public().key_id(),
                secret.display(),
                public.display()
            );
            Ok(())
        }
        Command::Pack {
            manifest,
            component,
            key,
            out,
        } => {
            let text = std::fs::read(&manifest)
                .with_context(|| format!("reading {}", manifest.display()))?;
            let mut parsed: Manifest = toml::from_str(std::str::from_utf8(&text)?)?;
            let key = PublisherKey::from_seed(&std::fs::read(&key)?)?;
            parsed.key_id = key.public().key_id();
            let component = std::fs::read(&component)
                .with_context(|| format!("reading {}", component.display()))?;
            std::fs::write(&out, pack(&parsed, &component, &key)?)?;
            println!("{} signed by {}", out.display(), key.public().key_id());
            Ok(())
        }
        Command::WasmKernel {
            enable,
            disable,
            components_dir,
            extensions_dir,
            fuel,
            memory_mb,
        } => {
            let home = Home::from_env()?;
            let mut cfg = baseplate_core::canvas::load_basenode_settings(&home)?;
            let mut changed = false;
            if enable {
                cfg.wasm_kernel_enabled = true;
                changed = true;
            }
            if disable {
                cfg.wasm_kernel_enabled = false;
                changed = true;
            }
            if let Some(dir) = components_dir {
                cfg.wasm_components_dir = dir.to_string_lossy().into_owned();
                changed = true;
            }
            if let Some(dir) = extensions_dir {
                cfg.wasm_extensions_dir = dir.to_string_lossy().into_owned();
                changed = true;
            }
            if let Some(f) = fuel {
                cfg.wasm_fuel_limit = f;
                changed = true;
            }
            if let Some(m) = memory_mb {
                cfg.wasm_memory_mb = m;
                changed = true;
            }
            if changed {
                baseplate_core::canvas::save_basenode_settings(&home, cfg)?;
            }
            let status = baseplate_core::canvas::wasm_kernel_status(&home)?;
            println!("{}", serde_json::to_string_pretty(&status)?);
            Ok(())
        }
        Command::Open { bundle, addr } => open_bundle_in_allow(&bundle, &addr),
        Command::Service { action } => run_service(action),
        Command::Shortcuts { action } => run_shortcuts(action),
        Command::Associate {
            platform,
            shell_bin,
            user_home,
        } => {
            let plat = parse_platform(platform)?;
            let home_dir = resolve_user_home(user_home)?;
            let bin = resolve_binary(shell_bin)?;
            let path = install_nlab_association(plat, &home_dir, &bin)?;
            println!("{}", path.display());
            Ok(())
        }
        Command::Update { action } => run_update(action),
    }
}

fn run_trust(target: &str, public_key: Option<PathBuf>) -> Result<()> {
    let home = Home::from_env()?;
    match target {
        "list" => {
            for key in home.trusted()? {
                println!("{}", key.key_id());
            }
            Ok(())
        }
        "add" => {
            let key_path =
                public_key.context("missing publisher public key path: usage `baseplate trust add <key.pub>`")?;
            let bytes = std::fs::read(&key_path)
                .with_context(|| format!("reading {}", key_path.display()))?;
            let id = home.trust(&bytes)?;
            println!("trusted publisher key {id}");
            Ok(())
        }
        other => {
            if public_key.is_some() {
                anyhow::bail!("unexpected extra argument after `{other}`; use `baseplate trust add <key.pub>` or `baseplate trust <key.pub>`");
            }
            let key_path = PathBuf::from(other);
            let bytes = std::fs::read(&key_path)
                .with_context(|| format!("reading {}", key_path.display()))?;
            let id = home.trust(&bytes)?;
            println!("trusted publisher key {id}");
            Ok(())
        }
    }
}

fn run_verify(min_walls: usize, json_out: bool) -> Result<()> {
    let home = Home::from_env()?;
    let walls = baseplate_core::canvas::load_walls(&home)?;
    let total = walls.len();
    let armed = walls.iter().filter(|w| w.enabled).count();
    let passed = armed >= min_walls;
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "verified": passed,
                "armed_walls": armed,
                "total_walls": total,
                "required_walls": min_walls,
            }))?
        );
    } else {
        println!("validation walls armed: {armed}/{total} (required >= {min_walls})");
    }
    if !passed {
        anyhow::bail!(
            "DENY on miss: only {armed}/{total} Validation Walls armed (required >= {min_walls})"
        );
    }
    Ok(())
}

fn entry_grant_items(entry: &baseplate_core::AppEntry) -> Vec<AccessItem> {
    let mut items = Vec::new();
    for folder in &entry.grants.folders {
        items.push(AccessItem::Folder(folder.clone()));
    }
    if let Some(port) = entry.grants.port {
        items.push(AccessItem::Port(port));
    }
    for host in &entry.grants.egress {
        items.push(AccessItem::Egress(host.clone()));
    }
    items
}

fn run_egress(action: EgressAction) -> Result<()> {
    let home = Home::from_env()?;
    match action {
        EgressAction::Allow { bundle, host } => {
            let canon = validate_egress_host(&host)
                .map_err(|e| anyhow::anyhow!("SSRF DENY on miss for host `{host}`: {e}"))?;
            let entry = home.entry(&bundle)?;
            let declared = entry
                .asked
                .egress
                .iter()
                .filter_map(|h| validate_egress_host(h).ok())
                .any(|h| h == canon);
            if !declared {
                anyhow::bail!(
                    "DENY on miss: bundle `{bundle}` did not declare outbound HTTPS host `{canon}` in its signed manifest"
                );
            }
            let mut items = entry_grant_items(&entry);
            let candidate = AccessItem::Egress(canon.clone());
            if !items.contains(&candidate) {
                items.push(candidate);
            }
            let grants = home.set_grants(&bundle, &items)?;
            println!(
                "granted outbound HTTPS host {canon} to {bundle} (total egress grants: {})",
                grants.egress.len()
            );
            Ok(())
        }
        EgressAction::Revoke { bundle, host } => {
            let canon = validate_egress_host(&host)
                .map_err(|e| anyhow::anyhow!("invalid egress host `{host}`: {e}"))?;
            let entry = home.entry(&bundle)?;
            let items: Vec<AccessItem> = entry_grant_items(&entry)
                .into_iter()
                .filter(|item| !matches!(item, AccessItem::Egress(h) if h == &canon))
                .collect();
            let grants = home.set_grants(&bundle, &items)?;
            println!(
                "revoked outbound HTTPS host {canon} from {bundle} (remaining egress grants: {})",
                grants.egress.len()
            );
            Ok(())
        }
        EgressAction::List { bundle } => {
            let entry = home.entry(&bundle)?;
            for host in &entry.grants.egress {
                println!("{host}");
            }
            Ok(())
        }
    }
}

fn parse_platform(raw: Option<String>) -> Result<Platform> {
    match raw {
        Some(s) => Ok(Platform::parse(&s)?),
        None => Ok(Platform::current()),
    }
}

fn resolve_user_home(explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(dir) = explicit {
        return Ok(dir);
    }
    if let Some(h) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        return Ok(PathBuf::from(h));
    }
    anyhow::bail!("HOME or USERPROFILE is not set")
}

fn resolve_binary(explicit: Option<PathBuf>) -> Result<PathBuf> {
    match explicit {
        Some(p) => Ok(p),
        None => Ok(std::env::current_exe().context("locating current baseplate binary")?),
    }
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn open_bundle_in_allow(bundle: &PathBuf, addr: &str) -> Result<()> {
    if addr.is_empty() || addr.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        anyhow::bail!("invalid control address (DENY on miss)");
    }
    let bytes = std::fs::read(bundle).with_context(|| format!("reading {}", bundle.display()))?;
    let source_raw = bundle
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "bundle.nlab".to_string());
    let source = percent_encode_query(&source_raw);
    let mut stream = TcpStream::connect(addr)
        .with_context(|| format!("connecting to running Baseplate at http://{addr}"))?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(10)));
    let token_hdr = Home::from_env()
        .ok()
        .and_then(|h| {
            baseplate_core::read_to_string_nofollow(&h.root().join(".control-token"), 4096).ok()
        })
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty() && !t.bytes().any(|b| b <= 0x20 || b == 0x7f))
        .map(|t| format!("x-baseplate-token: {t}\r\n"))
        .unwrap_or_default();
    let path = format!("/api/pending-bundle?source={source}");
    let head = format!(
        "POST {path} HTTP/1.1\r\nhost: {addr}\r\nx-baseplate: 1\r\n{token_hdr}content-length: {}\r\nconnection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&bytes)?;
    let mut raw = Vec::new();
    stream.take(256 * 1024).read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw);
    let status_line = text.lines().next().unwrap_or("");
    if !status_line.contains(" 200 ") {
        let body = text.split("\r\n\r\n").nth(1).unwrap_or(status_line);
        anyhow::bail!("pending bundle refused: {body}");
    }
    println!("{}", allow_screen_url(&format!("http://{addr}")));
    Ok(())
}

fn run_service(action: ServiceAction) -> Result<()> {
    match action {
        ServiceAction::Install {
            platform,
            addr,
            binary,
            user_home,
        } => {
            let plat = parse_platform(platform)?;
            let home = Home::from_env()?;
            let user = resolve_user_home(user_home)?;
            let mut cfg = ServiceConfig::new(resolve_binary(binary)?, home.root());
            cfg.listen_addr = addr;
            let path = install_service_files(plat, &user, &cfg)?;
            println!("{}", path.display());
            Ok(())
        }
        ServiceAction::Uninstall {
            platform,
            user_home,
        } => {
            let plat = parse_platform(platform)?;
            let user = resolve_user_home(user_home)?;
            let removed = uninstall_service_files(plat, &user)?;
            println!(
                "{}",
                serde_json::json!({"platform": plat.as_str(), "removed": removed})
            );
            Ok(())
        }
        ServiceAction::Status {
            platform,
            user_home,
        } => {
            let plat = parse_platform(platform)?;
            let user = resolve_user_home(user_home)?;
            let st = service_status(plat, &user);
            println!("{}", serde_json::to_string_pretty(&st)?);
            Ok(())
        }
        ServiceAction::Render {
            platform,
            addr,
            binary,
        } => {
            let plat = parse_platform(platform)?;
            let home = Home::from_env()?;
            let mut cfg = ServiceConfig::new(resolve_binary(binary)?, home.root());
            cfg.listen_addr = addr;
            print!("{}", render_service_descriptor(plat, &cfg)?);
            Ok(())
        }
    }
}

fn run_shortcuts(action: ShortcutAction) -> Result<()> {
    match action {
        ShortcutAction::Sync {
            platform,
            shell_bin,
            control_url,
            user_home,
        } => {
            let plat = parse_platform(platform)?;
            let user = resolve_user_home(user_home)?;
            let bin = resolve_binary(shell_bin)?;
            let home = Home::from_env()?;
            let mut created = Vec::new();
            created.push(install_shortcuts(
                plat,
                &user,
                &AppShortcutSpec::baseplate(&bin, &control_url),
            )?);
            for app in home.list()? {
                let display = app.name.to_uppercase();
                created.push(install_shortcuts(
                    plat,
                    &user,
                    &AppShortcutSpec::app(&app.name, &display, &bin, &control_url),
                )?);
            }
            println!("{}", serde_json::to_string_pretty(&created)?);
            Ok(())
        }
        ShortcutAction::List {
            platform,
            user_home,
        } => {
            let plat = parse_platform(platform)?;
            let user = resolve_user_home(user_home)?;
            for p in list_shortcuts(plat, &user)? {
                println!("{}", p.display());
            }
            Ok(())
        }
        ShortcutAction::Remove {
            id,
            display_name,
            platform,
            user_home,
        } => {
            let plat = parse_platform(platform)?;
            let user = resolve_user_home(user_home)?;
            remove_shortcuts(plat, &user, &id, &display_name)?;
            println!("removed shortcuts for {id}");
            Ok(())
        }
    }
}

fn run_update(action: UpdateAction) -> Result<()> {
    match action {
        UpdateAction::Pack {
            version,
            target,
            publisher,
            payload,
            key,
            out,
        } => {
            let payload_bytes = std::fs::read(&payload)
                .with_context(|| format!("reading {}", payload.display()))?;
            let key = PublisherKey::from_seed(&std::fs::read(&key)?)?;
            let manifest = UpdateManifest::for_payload(
                version,
                target,
                publisher,
                key.public().key_id(),
                &payload_bytes,
            );
            let archive = pack_update(&manifest, &payload_bytes, &key)?;
            std::fs::write(&out, archive)?;
            println!("{} signed by {}", out.display(), key.public().key_id());
            Ok(())
        }
        UpdateAction::Verify {
            archive,
            current_version,
            target,
        } => {
            let bytes = std::fs::read(&archive)
                .with_context(|| format!("reading {}", archive.display()))?;
            let trusted = Home::from_env()?.trusted()?;
            let update = SignedUpdate::read(&bytes)?;
            update.verify(&trusted, &current_version, &target)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "verified": true,
                    "version": update.manifest.version,
                    "target": update.manifest.target,
                    "key_id": update.manifest.key_id,
                }))?
            );
            Ok(())
        }
        UpdateAction::Apply {
            archive,
            target_binary,
            current_version,
            target,
        } => {
            let bytes = std::fs::read(&archive)
                .with_context(|| format!("reading {}", archive.display()))?;
            let trusted = Home::from_env()?.trusted()?;
            let receipt =
                apply_verified_update(&bytes, &trusted, &current_version, &target, &target_binary)?;
            println!("{}", serde_json::to_string_pretty(&receipt)?);
            Ok(())
        }
    }
}

fn add(bundle: &PathBuf, mut allow: Vec<AccessItem>, allow_all: bool) -> Result<()> {
    let home = Home::from_env()?;
    let bytes = std::fs::read(bundle).with_context(|| format!("reading {}", bundle.display()))?;
    let manifest = home.inspect(&bytes)?;
    let asked = asked_items(&manifest.access);
    if allow_all {
        allow = asked.clone();
    } else {
        let open: Vec<AccessItem> = asked
            .iter()
            .filter(|i| !allow.contains(i))
            .cloned()
            .collect();
        if !open.is_empty() && std::io::stdin().is_terminal() {
            println!(
                "{} {} by {} asks for access:",
                manifest.name, manifest.version, manifest.publisher
            );
            let stdin = std::io::stdin();
            for item in open {
                print!("  allow {item} ? [y/N] ");
                std::io::stdout().flush()?;
                let mut answer = String::new();
                stdin.lock().read_line(&mut answer)?;
                if matches!(answer.trim(), "y" | "Y" | "yes") {
                    allow.push(item);
                }
            }
        }
    }
    let added = home.add(&bytes, &allow)?;
    println!("added {} {}", added.name, added.version);
    Ok(())
}

#[cfg(unix)]
fn write_private(path: &PathBuf, data: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("{} exists already or cannot be made", path.display()))?;
    file.write_all(data)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &PathBuf, data: &[u8]) -> Result<()> {
    if path.exists() {
        anyhow::bail!("{} exists already", path.display());
    }
    std::fs::write(path, data)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_encode_query_escapes_request_line_and_delimiters() {
        assert_eq!(
            percent_encode_query("demo-1.0_a~b.nlab"),
            "demo-1.0_a~b.nlab"
        );
        assert_eq!(
            percent_encode_query("a b&x=1\r\nHost: evil"),
            "a%20b%26x%3D1%0D%0AHost%3A%20evil"
        );
    }

    #[test]
    fn open_bundle_in_allow_rejects_control_chars_and_empty_addr() {
        let dummy = PathBuf::from("/nonexistent.nlab");
        assert!(open_bundle_in_allow(&dummy, "").is_err());
        let default_addr = baseplate_core::control::DEFAULT_ADDR;
        assert!(open_bundle_in_allow(&dummy, &format!("{default_addr}\r\nX-Test: 1")).is_err());
        assert!(open_bundle_in_allow(&dummy, &format!("{default_addr} extra")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn read_to_string_nofollow_reads_regular_and_rejects_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real-token");
        let link = dir.path().join(".control-token");
        std::fs::write(&target, "tok-secret\n").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(
            baseplate_core::read_to_string_nofollow(&target, 4096).unwrap(),
            "tok-secret\n"
        );
        assert!(baseplate_core::read_to_string_nofollow(&link, 4096).is_err());
    }
}
