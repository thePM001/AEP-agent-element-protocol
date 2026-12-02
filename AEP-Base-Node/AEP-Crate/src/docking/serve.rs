//! Dock listeners plus drain. The earlier law change facade split. The earlier law change drain.
//!
//! The async workers only read lines and write answers. Admit, Apply and every beat run on
//! the blocking pool, and the outbound request of the gateway path runs on a thread of its
//! own, so one slow frame never holds a worker that other connections need.

use super::pulse::{collect_applied, pulse_next_wake_ms, pulse_periodic_beat, DockingRuntime};
use super::{
    deny_closed, deny_resp, lock_or_deny, process_request_presented, DockFrameResponse, DockVerdict,
};
use crate::dock_event;
use crate::dock_log::DockEvent;
use crate::{
    docking_port_specs, record_side_channel_anomaly, DynAepEventInput, SideChannelAnomalyKind,
};
use aep_agentmesh::tls::presented_certificate;
use aep_agentmesh::PresentedCertificate;
use aep_base_node_pulse::PULSE_MS;
use aep_dock_line_reader::{read_line_limited, MAX_LINE_BYTES, READ_CHUNK};
use aep_lattice_channel::DockingPort;
use aep_lattice_channel::LatticeChannelFrame;
use aep_wall_set_backpressure::CLASS_SECURITY;
use serde::Deserialize;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::warn;

/// Connection slots of the whole dock.
pub(crate) const MAX_CONNECTIONS: usize = 64;
/// Connection slots of one docking port: an even share of [`MAX_CONNECTIONS`], so the
/// connections of one port never take the slots of another.
pub(crate) const PORT_CONNECTION_SHARE: usize = MAX_CONNECTIONS / 4;
/// A connection that completes no line within this time is closed.
pub(crate) const DOCK_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Refused lines one connection may draw before the dock closes it. A refusal writes at
/// most one anomaly row, so this bounds the anomaly rows of one connection.
pub(crate) const MAX_REFUSALS_PER_CONNECTION: usize = 32;
const DRAIN_JOIN_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum DockRequest {
    Collect {
        collect: String,
    },
    Ping {
        #[allow(dead_code)]
        ping: bool,
    },
    Frame {
        frame: LatticeChannelFrame,
        #[serde(default)]
        signer_public_hex: Option<String>,
    },
    Event {
        event: DynAepEventInput,
    },
    RegisterLrp {
        register_lrp: RegisterLrpWire,
    },
}

#[derive(Debug, Deserialize)]
pub(crate) struct RegisterLrpWire {
    pub(crate) lrp_id: String,
}

pub(crate) fn prepare_socket_dir(socket_base: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(socket_base)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(socket_base, std::fs::Permissions::from_mode(0o700))?;
        let mode = std::fs::metadata(socket_base)?.permissions().mode() & 0o777;
        if mode != 0o700 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                String::from("socket dir mode must be 0700"),
            ));
        }
    }
    Ok(())
}

pub(crate) fn bind_listener(path: &str) -> std::io::Result<UnixListener> {
    let p = Path::new(path);
    if p.exists() {
        std::fs::remove_file(p)?;
    }
    let listener = UnixListener::bind(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                String::from("socket mode must be 0600"),
            ));
        }
    }
    Ok(listener)
}

fn is_collect_pending(resp: &DockFrameResponse) -> bool {
    resp.pending == Some(true) && resp.event_id.is_none()
}

fn line_is_collect(line: &str) -> bool {
    matches!(
        serde_json::from_str::<DockRequest>(line),
        Ok(DockRequest::Collect { .. })
    )
}

async fn write_response_line(
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    resp: &DockFrameResponse,
) -> std::io::Result<()> {
    let line = serde_json::to_string(resp).unwrap_or_else(|_| {
        r#"{"ok":false,"error":"internal response serialization failed"}"#.into()
    });
    writer.write_all(format!("{line}\n").as_bytes()).await
}

/// Run one dock call on the blocking pool. A call that panics answers a Deny.
pub(crate) async fn on_blocking_pool<F>(call: F) -> DockFrameResponse
where
    F: FnOnce() -> DockFrameResponse + Send + 'static,
{
    match tokio::task::spawn_blocking(call).await {
        Ok(resp) => resp,
        Err(e) => deny_closed(
            None,
            format!("dock request ended without an answer: {e}"),
            "dock.interrupted",
            CLASS_SECURITY,
        ),
    }
}

async fn wait_collect_if_needed(
    runtime: &Arc<DockingRuntime>,
    port: DockingPort,
    line: String,
    collect: bool,
    presented: Option<PresentedCertificate>,
) -> DockFrameResponse {
    let mut settle_rx = runtime.record.settle_notify.subscribe();
    let mut stop_rx = runtime.io.stop.subscribe();
    let rt = runtime.clone();
    let first =
        on_blocking_pool(move || process_request_presented(&rt, &port, &line, presented.as_ref()))
            .await;
    if !collect {
        return first;
    }
    if !is_collect_pending(&first) {
        return first;
    }
    let digest = match first.digest.clone() {
        Some(d) => d,
        None => return first,
    };
    let deadline = tokio::time::Instant::now() + Duration::from_millis((3 * PULSE_MS as u64) + 250);
    loop {
        let now = tokio::time::Instant::now();
        if runtime.is_stopping() || now >= deadline {
            let rt = runtime.clone();
            let d = digest.clone();
            return on_blocking_pool(move || collect_applied(&rt, &d)).await;
        }
        // Event-driven wakeup on settlement notification, with a bounded sleep up to
        // the earliest maturing capsule (no 25 ms polling storm).
        let next_ms = pulse_next_wake_ms(runtime)
            .map(|ms| ms.clamp(10, PULSE_MS as u64))
            .unwrap_or(50);
        let wake_at = (now + Duration::from_millis(next_ms)).min(deadline);
        tokio::select! {
            biased;
            _ = async { let _ = stop_rx.wait_for(|v| *v).await; } => {
                let rt = runtime.clone();
                let d = digest.clone();
                return on_blocking_pool(move || collect_applied(&rt, &d)).await;
            }
            _ = settle_rx.changed() => {}
            _ = tokio::time::sleep_until(wake_at) => {}
        }
        let rt = runtime.clone();
        let d = digest.clone();
        let resp = on_blocking_pool(move || collect_applied(&rt, &d)).await;
        if !is_collect_pending(&resp) {
            return resp;
        }
    }
}

fn note_connection_closed(port: DockingPort, reason: &'static str) {
    dock_event!(
        info,
        DockEvent::DockConnectionClosed,
        port = super::port_event_type(&port),
        reason,
        "docking connection closed by the dock"
    );
}

/// Serve a connection that presented no certificate: a Unix socket dock.
pub(crate) async fn serve_connection<R, W>(
    runtime: Arc<DockingRuntime>,
    port: DockingPort,
    reader: R,
    writer: W,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    serve_connection_presented(runtime, port, reader, writer, None).await
}

/// The certificate the TLS peer presented in the handshake. The client verifier of the
/// dock requires one, so a stream without one or with one the node cannot read is refused.
fn presented_by<IO>(
    tls: &tokio_rustls::server::TlsStream<IO>,
) -> Result<PresentedCertificate, String> {
    let certs = tls
        .get_ref()
        .1
        .peer_certificates()
        .ok_or_else(|| String::from("TLS peer presented no certificate"))?;
    let leaf = certs
        .first()
        .ok_or_else(|| String::from("TLS peer presented an empty chain"))?;
    presented_certificate(leaf.as_ref())
        .map_err(|e| format!("TLS peer certificate unreadable: {e}"))
}

/// Serve one dock connection. `presented` is the certificate the peer presented, which
/// every ledger row of a frame from this connection names.
pub(crate) async fn serve_connection_presented<R, W>(
    runtime: Arc<DockingRuntime>,
    port: DockingPort,
    reader: R,
    mut writer: W,
    presented: Option<PresentedCertificate>,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = BufReader::with_capacity(READ_CHUNK, reader);
    let mut stop_rx = runtime.io.stop.subscribe();
    let idle = runtime.io.idle_timeout;
    let mut refusals = 0usize;
    loop {
        if runtime.is_stopping() {
            break;
        }
        let read_res = tokio::select! {
            biased;
            _ = async { let _ = stop_rx.wait_for(|v| *v).await; } => {
                None
            }
            res = tokio::time::timeout(idle, read_line_limited(&mut reader, MAX_LINE_BYTES)) => {
                match res {
                    Ok(r) => Some(r?),
                    Err(_) => {
                        note_connection_closed(port, "idle");
                        break;
                    }
                }
            }
        };
        let line = match read_res {
            None => break,
            Some(Some(l)) => l,
            Some(None) => {
                // The line reader reports a clean end of stream and a line past
                // the cap the same way, so probe the stream. Pending bytes mean
                // the line crossed the cap. An empty probe means the peer
                // closed, which is not a side channel anomaly.
                let pending =
                    match tokio::time::timeout(Duration::from_millis(250), reader.fill_buf()).await
                    {
                        Ok(Ok(buf)) => !buf.is_empty(),
                        // A read error or a quiet stream after a full cap is not a
                        // clean close, so the line counts as over the cap.
                        Ok(Err(_)) => true,
                        Err(_) => true,
                    };
                if !pending {
                    break;
                }
                let rt = runtime.clone();
                let resp = on_blocking_pool(move || match lock_or_deny(&rt.record.db, "db") {
                    Ok(db) => {
                        let _ = record_side_channel_anomaly(
                            &db,
                            SideChannelAnomalyKind::OversizedLine,
                            "unknown",
                            &port,
                            format!("line exceeds {MAX_LINE_BYTES} bytes"),
                        );
                        deny_resp(None, String::from("line exceeds 4MB limit"))
                    }
                    Err(resp) => resp,
                })
                .await;
                write_response_line(&mut writer, &resp).await?;
                break;
            }
        };
        let collect = line_is_collect(&line);
        let resp = wait_collect_if_needed(&runtime, port, line, collect, presented.clone()).await;
        write_response_line(&mut writer, &resp).await?;
        if !collect && resp.verdict() == DockVerdict::Refused {
            refusals += 1;
            if refusals >= MAX_REFUSALS_PER_CONNECTION {
                note_connection_closed(port, "refusal bound");
                break;
            }
        }
    }
    Ok(())
}

async fn serve_port(
    runtime: Arc<DockingRuntime>,
    port: DockingPort,
    listener: UnixListener,
    listen_path: String,
) -> std::io::Result<()> {
    dock_event!(info, DockEvent::DockBind, port = %format!("{port:?}"), path = %listen_path, "docking port listening");
    let mut stop_rx = runtime.io.stop.subscribe();
    loop {
        if runtime.is_stopping() {
            break;
        }
        let permit = tokio::select! {
            biased;
            _ = async { let _ = stop_rx.wait_for(|v| *v).await; } => {
                break;
            }
            p = runtime.io.port_slot(port).acquire_owned() => {
                p.map_err(|e| std::io::Error::other(e.to_string()))?
            }
        };
        if runtime.is_stopping() {
            break;
        }
        let (stream, _) = tokio::select! {
            biased;
            _ = async { let _ = stop_rx.wait_for(|v| *v).await; } => {
                break;
            }
            accepted = listener.accept() => accepted?,
        };
        let rt = runtime.clone();
        let handle = tokio::spawn(async move {
            let _permit = permit;
            let (reader, writer) = stream.into_split();
            if let Err(e) = serve_connection(rt, port, reader, writer).await {
                warn!(error = %e, "docking connection closed with error");
            }
        });
        runtime.track_task(handle);
    }
    Ok(())
}

pub(crate) fn tls_dock_port(port: DockingPort) -> u16 {
    match port {
        DockingPort::InferenceEngine => 28425,
        DockingPort::ValidationEngine => 28426,
        DockingPort::FutureFeatures => 28427,
        DockingPort::RegulationModule => 28428,
    }
}

pub(crate) fn note_tls_handshake_err(runtime: &DockingRuntime, error: impl std::fmt::Display) {
    let detail = error.to_string();
    dock_event!(warn, DockEvent::DockTlsHandshakeRefused, error = %detail, "docking TLS handshake refused");
    runtime.note_last_tls_handshake_err(detail);
}

async fn serve_tls_port(
    runtime: Arc<DockingRuntime>,
    port: DockingPort,
    listener: TcpListener,
    acceptor: TlsAcceptor,
    bind_addr: String,
) -> std::io::Result<()> {
    dock_event!(info, DockEvent::DockBind, port = %format!("{port:?}"), addr = %bind_addr, "docking TLS port listening");
    let mut stop_rx = runtime.io.stop.subscribe();
    loop {
        if runtime.is_stopping() {
            break;
        }
        let permit = tokio::select! {
            biased;
            _ = async { let _ = stop_rx.wait_for(|v| *v).await; } => {
                break;
            }
            p = runtime.io.port_slot(port).acquire_owned() => {
                p.map_err(|e| std::io::Error::other(e.to_string()))?
            }
        };
        if runtime.is_stopping() {
            break;
        }
        let (tcp, _) = tokio::select! {
            biased;
            _ = async { let _ = stop_rx.wait_for(|v| *v).await; } => {
                break;
            }
            accepted = listener.accept() => accepted?,
        };
        let acceptor = acceptor.clone();
        let rt = runtime.clone();
        let handle = tokio::spawn(async move {
            let _permit = permit;
            // AEP-SEC-010 WP2: bound TLS handshake so silent TCP peers cannot hold shared
            // port permits indefinitely and lock out TLS or local Unix dock clients.
            let tls_timeout = std::time::Duration::from_secs(5);
            match tokio::time::timeout(tls_timeout, acceptor.accept(tcp)).await {
                Ok(Ok(tls)) => match presented_by(&tls) {
                    Ok(presented) => {
                        let (reader, writer) = tokio::io::split(tls);
                        if let Err(e) =
                            serve_connection_presented(rt, port, reader, writer, Some(presented))
                                .await
                        {
                            dock_event!(warn, DockEvent::DockTlsConnectionClosed, error = %e, "docking TLS connection closed with error");
                        }
                    }
                    Err(e) => note_tls_handshake_err(&rt, e),
                },
                Ok(Err(e)) => note_tls_handshake_err(&rt, e),
                Err(_) => note_tls_handshake_err(
                    &rt,
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "TLS handshake timed out"),
                ),
            }
        });
        runtime.track_task(handle);
    }
    Ok(())
}

fn spawn_pulse_task(runtime: Arc<DockingRuntime>) -> JoinHandle<()> {
    let mut stop_rx = runtime.io.stop.subscribe();
    tokio::spawn(async move {
        // Fixed-cadence 1 Hz interval eliminates cumulative beat drift across slow batches.
        let mut ticker = tokio::time::interval(Duration::from_millis(PULSE_MS as u64));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate t=0 tick so the first periodic beat runs after one PULSE_MS.
        ticker.tick().await;
        loop {
            if runtime.is_stopping() {
                break;
            }
            tokio::select! {
                biased;
                _ = async { let _ = stop_rx.wait_for(|v| *v).await; } => break,
                _ = ticker.tick() => {
                    // Beat evaluation, rate-counter reset and held-digest pruning run
                    // serialized under beat_lock on the blocking pool.
                    let rt = runtime.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = pulse_periodic_beat(&rt);
                    })
                    .await;
                }
            }
        }
    })
}

pub async fn run_docking_servers(
    runtime: DockingRuntime,
) -> std::io::Result<(Arc<DockingRuntime>, Vec<JoinHandle<()>>)> {
    prepare_socket_dir(&runtime.io.socket_base)?;
    let shared = Arc::new(runtime);
    let mut handles = Vec::new();
    handles.push(spawn_pulse_task(shared.clone()));
    if std::env::var("AEP_LATTICE_TRANSPORT").unwrap_or_default() == "tls" {
        let data_dir = std::env::var("AEP_DATA").unwrap_or_else(|_| "/data/aep".into());
        let data_path = std::path::Path::new(&data_dir);
        let now = aep_agentmesh::tls::now_unix();
        // The server identity is loaded first: it reissues the CA when the CA is due, so
        // the CA read next is the one the server certificate chains to.
        let server = aep_agentmesh::tls::ensure_dock_server_identity(data_path, now)
            .map_err(std::io::Error::other)?;
        let (ca_pem, ca_key_pem) =
            aep_agentmesh::tls::ensure_mesh_ca(data_path, now).map_err(std::io::Error::other)?;
        let server_cfg =
            aep_agentmesh::tls::build_server_config_in(data_path, &ca_pem, &ca_key_pem, &server)
                .map_err(std::io::Error::other)?;
        let acceptor = TlsAcceptor::from(server_cfg);
        let host = std::env::var("AEP_LATTICE_TLS_BIND").unwrap_or_else(|_| "127.0.0.1".into());
        let mut tls_bound = Vec::new();
        for spec in shared.port_specs() {
            let port = spec.port;
            let tcp_port = tls_dock_port(port);
            let bind_addr = format!("{host}:{tcp_port}");
            let listener = TcpListener::bind(&bind_addr).await.map_err(|e| {
                warn!(error = %e, addr = %bind_addr, port = %format!("{port:?}"), "docking TLS bind failed");
                e
            })?;
            tls_bound.push((port, listener, bind_addr));
        }
        for (port, listener, addr) in tls_bound {
            let rt = shared.clone();
            let acceptor = acceptor.clone();
            handles.push(tokio::spawn(async move {
                if let Err(e) = serve_tls_port(rt, port, listener, acceptor, addr).await {
                    warn!(error = %e, port = %format!("{port:?}"), "docking TLS listener exited");
                }
            }));
        }
    }
    let mut unix_bound = Vec::new();
    for spec in shared.port_specs() {
        let listen_path = spec.listen_path.clone();
        let port = spec.port;
        let listener = bind_listener(&listen_path).map_err(|e| {
            warn!(error = %e, path = %listen_path, port = %format!("{port:?}"), "docking port bind failed");
            e
        })?;
        unix_bound.push((port, listener, listen_path));
    }
    for (port, listener, listen_path) in unix_bound {
        let rt = shared.clone();
        handles.push(tokio::spawn(async move {
            if let Err(e) = serve_port(rt, port, listener, listen_path).await {
                warn!(error = %e, port = %format!("{port:?}"), "docking port listener exited");
            }
        }));
    }
    Ok((shared, handles))
}

pub fn sockets_exist(socket_base: &str) -> bool {
    docking_port_specs(socket_base)
        .iter()
        .all(|spec| Path::new(&spec.listen_path).exists())
}

pub fn unlink_sockets(socket_base: &str) {
    for spec in docking_port_specs(socket_base) {
        let p = Path::new(&spec.listen_path);
        if p.exists() {
            if let Err(e) = std::fs::remove_file(p) {
                warn!(error = %e, path = %spec.listen_path, "docking socket unlink failed");
            }
        }
    }
}

/// Joins each task until the shared deadline. A task still running at the
/// deadline is aborted, because dropping a tokio JoinHandle only detaches it.
/// Returns (joined, aborted).
pub(crate) async fn join_or_abort(
    handles: Vec<JoinHandle<()>>,
    deadline: tokio::time::Instant,
) -> (u64, u64) {
    let mut joined = 0u64;
    let mut aborted = 0u64;
    for mut handle in handles {
        if handle.is_finished() {
            let _ = handle.await;
            joined += 1;
            continue;
        }
        match tokio::time::timeout_at(deadline, &mut handle).await {
            Ok(_) => joined += 1,
            Err(_) => {
                handle.abort();
                let _ = handle.await;
                aborted += 1;
            }
        }
    }
    (joined, aborted)
}

pub async fn drain_docking_servers(runtime: &DockingRuntime, handles: Vec<JoinHandle<()>>) {
    runtime.request_stop();
    let deadline = tokio::time::Instant::now() + DRAIN_JOIN_TIMEOUT;
    let (joined_listeners, aborted_listeners) = join_or_abort(handles, deadline).await;
    let (joined_inflight, aborted_inflight) =
        join_or_abort(runtime.take_inflight(), deadline).await;
    let joined = joined_listeners + joined_inflight;
    let aborted = aborted_listeners + aborted_inflight;
    runtime
        .io
        .drain_aborted_tasks
        .store(aborted, std::sync::atomic::Ordering::SeqCst);
    dock_event!(
        info,
        DockEvent::DockDrain,
        joined,
        aborted,
        "docking drain: stop accept, join tasks, remove sockets, close sqlite"
    );
    unlink_sockets(&runtime.io.socket_base);
    // Stop and flush Lattice Memory before closing SQLite so HeadLedger anchors every
    // pending verdict into lattice_memory_heads on clean shutdown (AEP-SEC-010 WP1).
    if let Some(memory) = runtime.record.memory.as_deref() {
        memory.stop();
    }
    runtime.close_sqlite();
    dock_event!(
        info,
        DockEvent::SqliteClose,
        closed = runtime.sqlite_is_closed(),
        "lattice sqlite closed"
    );
}
