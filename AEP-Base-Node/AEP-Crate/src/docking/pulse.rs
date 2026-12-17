//! Pulse queue enqueue, dual-clock freeze and serialized 1 Hz beat driver.

use super::apply::{apply_held_capsule, dock_port_name};
use super::outbound::{outbound_pending_response, DockOutbound, OutboundBook};
use super::rate::{GLOBAL_RATE_LIMIT, SIGNER_RATE_LIMIT};
use super::serve::{DOCK_IDLE_TIMEOUT, PORT_CONNECTION_SHARE};
use super::{
    deny_closed, deny_resp, dock_lock, lock_or_deny, pending_held_response, DockFrameResponse,
};
use crate::dock_keys::{load_or_create_dock_kem, AgentSignKeyStore};
use crate::envelope_admit::load_live_entry;
use crate::{
    docking_port_specs, record_side_channel_anomaly, BaseNodeError, DockingPortSpec, ReplayGuard,
    SideChannelAnomalyKind,
};
use aep_agent_control_hub::{resolve_gap_root, AgentControlHub};
use aep_base_node_pulse::{
    check_stamp_window, clamp_temporal_bounds, freeze_temporal_snapshot_dual, BeatRelease,
    EnqueueDeny, PulseQueue, QueuedCapsule, MAX_FRAME_AGE_SECS, MAX_FRAME_FUTURE_SKEW_SECS,
};
use aep_lattice_channel::{DockingPort, LatticeChannelFrame, RateLimiter};
use aep_wall_set_backpressure::{CLASS_POISON, CLASS_SECURITY, CLASS_TEMPORAL};
use rusqlite::Connection;
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;

/// Retention TTL for settled `last_applied` answers in monotonic seconds.
const LAST_APPLIED_TTL_SECS: u64 = 600;
/// Maximum settled entries retained in `last_applied`.
const LAST_APPLIED_CAP: usize = 4096;
/// Safety margin added to the wire freshness horizon before pruning `held_frame_digests`.
const HELD_DIGEST_PRUNE_MARGIN_SECS: u64 = 60;

#[derive(Clone)]
pub(crate) struct HeldCapsule {
    pub(crate) frame: LatticeChannelFrame,
    pub(crate) plaintext: Vec<u8>,
    pub(crate) parsed_plaintext: Option<Arc<serde_json::Value>>,
    pub(crate) expected_port: DockingPort,
    /// AgentMesh column of the ledger row: the certificate the peer presented, or none.
    pub(crate) mesh: aep_agentmesh::LedgerMeshRecord,
    /// Event time that the time walls of Admit measure against: the stamp of the agent
    /// once the kernel checked it against its own wall clock at enqueue, or the arrival
    /// reading of the kernel wall clock when the event carries no stamp.
    pub(crate) wall_bridge_ms: i64,
}

pub struct PulseState {
    pub(crate) queue: PulseQueue,
    pub(crate) held: HashMap<String, HeldCapsule>,
    /// Unified test clock override (sets both wall and monotonic clock when present).
    pub(crate) clock_ms: Option<i64>,
    /// Independent wall-clock override for NTP-step isolation tests.
    pub(crate) wall_clock_override_ms: Option<i64>,
    /// Independent monotonic-clock override for NTP-step isolation tests.
    pub(crate) mono_clock_override_ms: Option<i64>,
    pub(crate) mono_origin: std::time::Instant,
    pub(crate) last_applied: HashMap<String, DockFrameResponse>,
    /// Monotonic seconds since `mono_origin` when each digest settled.
    pub(crate) last_applied_at: HashMap<String, u64>,
    /// Eviction queue maintaining TLA+ `LastApplied::BookExact` (exact 1:1 with `last_applied`).
    pub(crate) last_applied_order: VecDeque<String>,
    /// Slots and in-flight digests of outbound requests on the gateway path.
    pub(crate) outbound: OutboundBook,
    /// Broadcast channel bumped on every settlement to wake waiting collect handlers.
    pub(crate) settle_notify: Option<Arc<watch::Sender<u64>>>,
}

impl Default for PulseState {
    fn default() -> Self {
        Self {
            queue: PulseQueue::new(),
            held: HashMap::new(),
            clock_ms: None,
            wall_clock_override_ms: None,
            mono_clock_override_ms: None,
            mono_origin: std::time::Instant::now(),
            last_applied_at: HashMap::new(),
            last_applied_order: VecDeque::new(),
            last_applied: HashMap::new(),
            outbound: OutboundBook::default(),
            settle_notify: None,
        }
    }
}

impl PulseState {
    fn with_notify(settle_notify: Arc<watch::Sender<u64>>) -> Self {
        Self {
            settle_notify: Some(settle_notify),
            ..Self::default()
        }
    }

    pub(crate) fn mono_elapsed_secs(&self) -> u64 {
        self.mono_origin.elapsed().as_secs()
    }

    pub(crate) fn mono_elapsed_ms(&self) -> i64 {
        self.mono_origin.elapsed().as_millis().min(i64::MAX as u128) as i64
    }

    fn bump_settled(&self) {
        if let Some(tx) = &self.settle_notify {
            tx.send_modify(|n| *n = n.wrapping_add(1));
        }
    }
}

pub(crate) fn remember_applied(pulse: &mut PulseState, digest: String, resp: DockFrameResponse) {
    // Preserve TLA+ LastApplied::BookExact: never insert duplicate keys into last_applied_order.
    if pulse.last_applied.contains_key(&digest) {
        pulse.last_applied_order.retain(|d| d != &digest);
    }
    while pulse.last_applied.len() >= LAST_APPLIED_CAP {
        let Some(old) = pulse.last_applied_order.pop_front() else {
            break;
        };
        pulse.last_applied.remove(&old);
        pulse.last_applied_at.remove(&old);
    }
    let now_mono_secs = pulse.mono_elapsed_secs();
    pulse.last_applied_at.insert(digest.clone(), now_mono_secs);
    pulse.last_applied.insert(digest.clone(), resp);
    pulse.last_applied_order.push_back(digest);
    pulse.bump_settled();
}

/// Record the answer for a held digest and drop it from the held map in one step.
///
/// A digest sits in `held`, in the outbound book or in `last_applied` at every
/// instant that the pulse lock is free, so a collect never finds it nowhere.
pub(crate) fn settle_held(pulse: &mut PulseState, digest: &str, resp: DockFrameResponse) {
    pulse.held.remove(digest);
    remember_applied(pulse, String::from(digest), resp);
}

pub struct DockingRuntime {
    pub io: crate::dock_parts::DockIo,
    pub keys: crate::dock_parts::DockKeys,
    pub defence: crate::dock_parts::DockDefence,
    pub admit: crate::dock_parts::DockAdmit,
    pub record: crate::dock_parts::DockRecord,
    /// The route list and the address policy of the gateway path.
    pub outbound: DockOutbound,
}

impl DockingRuntime {
    pub fn new(
        socket_base: impl Into<String>,
        conn: Connection,
        lrps: &[String],
    ) -> Result<Self, BaseNodeError> {
        let data_dir = conn
            .path()
            .and_then(|p| Path::new(p).parent().map(Path::to_path_buf))
            .unwrap_or_else(crate::default_aep_data_dir);
        Self::with_data_dir(socket_base, conn, lrps, &data_dir)
    }

    pub fn with_data_dir(
        socket_base: impl Into<String>,
        conn: Connection,
        lrps: &[String],
        data_dir: &Path,
    ) -> Result<Self, BaseNodeError> {
        let live_entry = load_live_entry(data_dir)?;
        // Memory keeps the heads of its logs in the ledger, so it takes the ledger.
        let db = Arc::new(Mutex::new(conn));
        let memory = crate::lattice_memory::start_for(data_dir, &db);
        let outbound = DockOutbound::load(data_dir);
        if let Some(e) = &outbound.routes_error {
            tracing::warn!(error = %e, "gateway route list refused: the gateway path opens no route");
        }
        let settle_notify = Arc::new(watch::channel(0u64).0);
        Ok(Self {
            io: crate::dock_parts::DockIo {
                socket_base: socket_base.into(),
                port_slots: std::array::from_fn(|_| {
                    Arc::new(Semaphore::new(PORT_CONNECTION_SHARE))
                }),
                idle_timeout: DOCK_IDLE_TIMEOUT,
                stop: watch::channel(false).0,
                inflight: Arc::new(Mutex::new(Vec::new())),
                last_tls_handshake_err: Mutex::new(None),
                drain_aborted_tasks: AtomicU64::new(0),
            },
            keys: crate::dock_parts::DockKeys {
                data_dir: data_dir.to_path_buf(),
                dock_kem: Arc::new(load_or_create_dock_kem(data_dir)),
                agent_sign_keys: Arc::new(Mutex::new(AgentSignKeyStore::load(data_dir))),
            },
            defence: crate::dock_parts::DockDefence {
                rate_limiter: Arc::new(Mutex::new(RateLimiter::new(
                    SIGNER_RATE_LIMIT,
                    Duration::from_secs(60),
                ))),
                global_rate_limiter: Arc::new(Mutex::new(RateLimiter::new(
                    GLOBAL_RATE_LIMIT,
                    Duration::from_secs(60),
                ))),
                replay_guard: Arc::new(Mutex::new(ReplayGuard::default())),
            },
            admit: crate::dock_parts::DockAdmit {
                contracts: Arc::new(Mutex::new(crate::bootstrap_contracts_from_lrps(lrps))),
                lrps: lrps.to_vec(),
                manifests: {
                    let manifest_dir = std::env::var("AEP_TASK_MANIFEST_DIR")
                        .map(std::path::PathBuf::from)
                        .unwrap_or_else(|_| data_dir.join("ucb").join("manifests"));
                    let _ = std::fs::create_dir_all(&manifest_dir);
                    Arc::new(Mutex::new(crate::task_manifest::ManifestRegistry::new(
                        manifest_dir,
                        true,
                    )))
                },
                live_entry: Arc::new(Mutex::new(live_entry)),
                hub: {
                    let loaded = match AgentControlHub::load_from_gap(&data_dir.join("gap")) {
                        Ok(h) => h,
                        Err(_) => match AgentControlHub::load_from_gap(&resolve_gap_root()) {
                            Ok(h) => h,
                            Err(e) => return Err(BaseNodeError::HubLoad(e.to_string())),
                        },
                    };
                    Arc::new(loaded)
                },
            },
            record: crate::dock_parts::DockRecord {
                db,
                pulse: Arc::new(Mutex::new(PulseState::with_notify(settle_notify.clone()))),
                beat_lock: Arc::new(Mutex::new(())),
                settle_notify,
                sqlite_closed: AtomicBool::new(false),
                memory: memory.memory,
                memory_status: memory.status,
                memory_error: memory.error,
            },
            outbound,
        })
    }

    pub fn port_specs(&self) -> Vec<DockingPortSpec> {
        docking_port_specs(&self.io.socket_base)
    }

    pub fn dock_kem_public(&self) -> &[u8] {
        &self.keys.dock_kem.public
    }

    pub fn request_stop(&self) {
        self.io.stop.send_replace(true);
    }

    pub fn is_stopping(&self) -> bool {
        *self.io.stop.borrow()
    }

    pub fn sqlite_is_closed(&self) -> bool {
        self.record.sqlite_closed.load(Ordering::SeqCst)
    }

    /// True when all four Unix dock sockets exist on disk.
    pub fn docking_ports_listening(&self) -> bool {
        super::serve::sockets_exist(&self.io.socket_base)
    }

    pub fn last_tls_handshake_err(&self) -> Option<String> {
        match self.io.last_tls_handshake_err.lock() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    pub(crate) fn note_last_tls_handshake_err(&self, detail: String) {
        match self.io.last_tls_handshake_err.lock() {
            Ok(mut g) => *g = Some(detail),
            Err(p) => *p.into_inner() = Some(detail),
        }
    }

    pub fn drain_aborted_tasks(&self) -> u64 {
        self.io.drain_aborted_tasks.load(Ordering::SeqCst)
    }

    /// Keep the handle of a connection task. Handles of ended tasks are released
    /// first, so the list holds live connections and never grows with daemon age.
    pub(crate) fn track_task(&self, handle: JoinHandle<()>) {
        let mut g = match self.io.inflight.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        g.retain(|h| !h.is_finished());
        g.push(handle);
    }

    pub(crate) fn take_inflight(&self) -> Vec<JoinHandle<()>> {
        match self.io.inflight.lock() {
            Ok(mut g) => std::mem::take(&mut *g),
            Err(p) => std::mem::take(&mut *p.into_inner()),
        }
    }

    pub fn close_sqlite(&self) {
        if self.record.sqlite_closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let mut g = match self.record.db.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let dummy = match Connection::open_in_memory() {
            Ok(c) => c,
            Err(_) => return,
        };
        let old = std::mem::replace(&mut *g, dummy);
        drop(g);
        let _ = old.close();
    }
}

/// Strictly standardized on `_sequenceNumber` (matching `live-entry`).
fn sequence_from_value(value: Option<&serde_json::Value>) -> i64 {
    value
        .and_then(|v| v.get("_sequenceNumber").and_then(|x| x.as_i64()))
        .unwrap_or(0)
}

/// Strictly standardized on `_sequenceNumber` for callers holding raw plaintext bytes.
#[allow(dead_code)]
pub(crate) fn sequence_from_plaintext(plaintext: &[u8]) -> i64 {
    let parsed = serde_json::from_slice::<serde_json::Value>(plaintext).ok();
    parsed
        .as_ref()
        .and_then(|v| v.get("_sequenceNumber").and_then(|x| x.as_i64()))
        .unwrap_or(0)
}

fn system_wall_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

/// Read `(wall_ms, mono_ms)` in one consistent pair.
///
/// - `wall_ms` reflects NTP-disciplined UTC wall time (or test override) for comparing
///   agent timestamps against the kernel clock.
/// - `mono_ms` reflects strictly monotonic `Instant::elapsed()` time (or test override)
///   for enforcing the compiled 1000 ms hold and 5000 ms age ceiling cleanly across NTP steps.
// DockFrameResponse is the reply the node sends as is, so the deny path returns it unboxed.
#[allow(clippy::result_large_err)]
pub(crate) fn pulse_clocks_ms(runtime: &DockingRuntime) -> Result<(i64, i64), DockFrameResponse> {
    let (wall_ov, mono_ov, unified_ov, mono_elapsed) = {
        let pulse = lock_or_deny(&runtime.record.pulse, "pulse")?;
        (
            pulse.wall_clock_override_ms,
            pulse.mono_clock_override_ms,
            pulse.clock_ms,
            pulse.mono_elapsed_ms(),
        )
    };
    let explicit_wall = wall_ov.or(unified_ov);
    let explicit_mono = mono_ov.or(unified_ov);
    // Avoid taking `live_entry` lock when pulse overrides already supply both clocks
    // (critical when a caller holds `live_entry` while a beat drains the queue).
    if let (Some(wall_ms), Some(mono_ms)) = (explicit_wall, explicit_mono) {
        return Ok((wall_ms, mono_ms));
    }
    let live_ov = {
        let live = lock_or_deny(&runtime.admit.live_entry, "live_entry")?;
        live.clock_override_ms()
    };
    let wall_ms = explicit_wall.or(live_ov).unwrap_or_else(system_wall_ms);
    let mono_ms = explicit_mono.or(live_ov).unwrap_or(mono_elapsed);
    Ok((wall_ms, mono_ms))
}

#[allow(clippy::result_large_err)]
pub(crate) fn pulse_mono_ms(runtime: &DockingRuntime) -> Result<i64, DockFrameResponse> {
    pulse_clocks_ms(runtime).map(|(_, mono)| mono)
}

#[allow(clippy::result_large_err)]
pub(crate) fn pulse_wall_ms(runtime: &DockingRuntime) -> Result<i64, DockFrameResponse> {
    pulse_clocks_ms(runtime).map(|(wall, _)| wall)
}

/// Remaining monotonic milliseconds until the earliest queued capsule matures.
/// Returns `None` when the queue is empty or pulse lock is unavailable.
pub(crate) fn pulse_next_wake_ms(runtime: &DockingRuntime) -> Option<u64> {
    let now_mono = pulse_mono_ms(runtime).ok()?;
    let pulse = lock_or_deny(&runtime.record.pulse, "pulse").ok()?;
    pulse.queue.next_due_in_ms(now_mono)
}

/// Async-safe wrapper around [`pulse_next_wake_ms`] that runs on Tokio's blocking pool
/// so async worker threads never lock `std::sync::Mutex` on the collect wait path.
pub(crate) async fn pulse_next_wake_ms_async(runtime: &Arc<DockingRuntime>) -> Option<u64> {
    let rt = Arc::clone(runtime);
    tokio::task::spawn_blocking(move || pulse_next_wake_ms(&rt))
        .await
        .ok()
        .flatten()
}

pub(crate) fn agent_stamp_ms_from_value(value: &serde_json::Value) -> Option<i64> {
    let ms = value.get("timestamp")?.as_i64()?;
    if ms <= 0 {
        return None;
    }
    Some(ms)
}

/// Stamp of the agent in milliseconds, when the opened event carries a positive `i64`.
///
/// The stamp is a claim of the agent. The kernel never adopts it as its own clock:
/// the freeze reads the kernel clocks and the stamp is compared with the kernel wall clock.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn agent_stamp_ms(plaintext: &[u8]) -> Option<i64> {
    let value: serde_json::Value = serde_json::from_slice(plaintext).ok()?;
    agent_stamp_ms_from_value(&value)
}

/// Closed wall id and detail when the stamp of the agent sits outside its clamped window
/// around the kernel wall clock. None when inside the window.
pub(crate) fn stamp_outside_window(
    stamp_ms: i64,
    kernel_ms: i64,
    max_drift_ms: i64,
    max_age_ms: i64,
) -> Option<(&'static str, String)> {
    check_stamp_window(stamp_ms, kernel_ms, max_drift_ms, max_age_ms)
}

pub(crate) fn collect_applied(runtime: &DockingRuntime, digest: &str) -> DockFrameResponse {
    if digest.is_empty() {
        return deny_resp(None, String::from("collect requires digest"));
    }
    // Only run a beat when a queued capsule has actually matured, avoiding beat_lock
    // contention and empty-queue epoch spin.
    let _ = pulse_beat_if_due(runtime);
    let mut pulse = dock_lock!(&runtime.record.pulse, "pulse");
    let now_mono_secs = pulse.mono_elapsed_secs();
    if let Some(&at) = pulse.last_applied_at.get(digest) {
        if now_mono_secs.saturating_sub(at) > LAST_APPLIED_TTL_SECS {
            pulse.last_applied.remove(digest);
            pulse.last_applied_at.remove(digest);
            // Maintain TLA+ LastApplied::BookExact on TTL expiry.
            pulse.last_applied_order.retain(|d| d != digest);
        }
    }
    if let Some(resp) = pulse.last_applied.get(digest) {
        if resp.ok && resp.event_id.is_none() {
            return deny_closed(
                Some(String::from(digest)),
                String::from("collect allow missing event_id"),
                "collect.event_id",
                CLASS_SECURITY,
            );
        }
        return resp.clone();
    }
    if pulse.held.contains_key(digest) {
        return pending_held_response(String::from(digest));
    }
    if pulse.outbound.is_in_flight(digest) {
        return outbound_pending_response(digest);
    }
    deny_resp(
        Some(String::from(digest)),
        format!("collect unknown digest: {digest}"),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn pulse_enqueue(
    runtime: &DockingRuntime,
    frame: &LatticeChannelFrame,
    plaintext: &[u8],
    parsed_plaintext: Option<Arc<serde_json::Value>>,
    expected_port: &DockingPort,
    digest: String,
    mesh: aep_agentmesh::LedgerMeshRecord,
    kernel_wall_ms: i64,
    kernel_mono_ms: i64,
) -> DockFrameResponse {
    // Clamp policy bounds against compiled ceilings so policy may tighten only and
    // never relax MAX_DRIFT_MS (50 ms) or MAX_AGE_MS (5000 ms).
    let (max_drift_ms, max_age_ms) = {
        let live = dock_lock!(&runtime.admit.live_entry, "live_entry");
        clamp_temporal_bounds(live.snapshot.max_drift_ms, live.snapshot.max_age_ms)
    };
    // Reject any explicitly present timestamp that is non-integer, out of i64 range
    // (including u64 > i64::MAX), or <= 0 before consuming a queue slot. Absent
    // timestamps continue to Admit per TemporalBounds.tla collect-all contract.
    if let Some(serde_json::Value::Object(map)) = parsed_plaintext.as_deref() {
        if let Some(ts_val) = map.get("timestamp") {
            match ts_val.as_i64() {
                Some(raw_ts) if raw_ts > 0 => {}
                Some(raw_ts) => {
                    let detail = format!("non-positive agent timestamp {raw_ts} refused");
                    let db = dock_lock!(&runtime.record.db, "db");
                    let _ = record_side_channel_anomaly(
                        &db,
                        SideChannelAnomalyKind::StaleFrameRejected,
                        &frame.agent_id,
                        expected_port,
                        detail.clone(),
                    );
                    return deny_closed(None, detail, "time.authority", CLASS_TEMPORAL);
                }
                None => {
                    let detail = String::from("malformed or out-of-range agent timestamp refused");
                    let db = dock_lock!(&runtime.record.db, "db");
                    let _ = record_side_channel_anomaly(
                        &db,
                        SideChannelAnomalyKind::StaleFrameRejected,
                        &frame.agent_id,
                        expected_port,
                        detail.clone(),
                    );
                    return deny_closed(None, detail, "time.authority", CLASS_TEMPORAL);
                }
            }
        }
    }
    let stamp = parsed_plaintext
        .as_deref()
        .and_then(agent_stamp_ms_from_value);
    if let Some(stamp_ms) = stamp {
        if let Some((wall_id, detail)) =
            stamp_outside_window(stamp_ms, kernel_wall_ms, max_drift_ms, max_age_ms)
        {
            let db = dock_lock!(&runtime.record.db, "db");
            let _ = record_side_channel_anomaly(
                &db,
                SideChannelAnomalyKind::StaleFrameRejected,
                &frame.agent_id,
                expected_port,
                detail.clone(),
            );
            return deny_closed(None, detail, wall_id, CLASS_TEMPORAL);
        }
    }
    let wall_bridge_ms = stamp.unwrap_or(kernel_wall_ms);
    let seq = sequence_from_value(parsed_plaintext.as_deref());
    // Record the held digest before the capsule enters the queue. When the ledger
    // refuses the record the caller reads a deny and no capsule exists that a later beat
    // could apply.
    {
        let db = dock_lock!(&runtime.record.db, "db");
        if let Err(e) = crate::persist_held_digest(&db, &digest, crate::now_unix() as i64) {
            return deny_closed(
                Some(digest),
                format!("ledger unavailable: {e}"),
                "ledger.unavailable",
                "ledger.unavailable",
            );
        }
    }
    let refused = {
        let mut pulse = dock_lock!(&runtime.record.pulse, "pulse");
        let epoch_id = pulse.queue.epoch_id();
        let freeze = freeze_temporal_snapshot_dual(
            kernel_wall_ms,
            kernel_mono_ms,
            epoch_id,
            max_drift_ms,
            max_age_ms,
        );
        let cap = QueuedCapsule {
            digest: digest.clone(),
            agent_id: frame.agent_id.clone(),
            sequence_number: seq,
            byte_len: plaintext.len(),
            freeze,
        };
        match pulse.queue.enqueue(cap) {
            Ok(()) => {
                pulse.held.insert(
                    digest.clone(),
                    HeldCapsule {
                        frame: frame.clone(),
                        plaintext: plaintext.to_vec(),
                        parsed_plaintext,
                        expected_port: *expected_port,
                        mesh,
                        wall_bridge_ms,
                    },
                );
                None
            }
            Err(e) => Some(e),
        }
    };
    if let Some(e) = refused {
        // Queue refused the capsule, so its held record is taken back. A duplicate
        // digest keeps the record belonging to the already queued capsule.
        if e != EnqueueDeny::DuplicateDigest {
            if let Ok(db) = lock_or_deny(&runtime.record.db, "db") {
                let _ = crate::forget_held_digest(&db, &digest);
            }
        }
        return deny_resp(None, String::from(e.as_str()));
    }
    DockFrameResponse {
        ok: false,
        event_id: None,
        digest: Some(digest),
        error: None,
        pong: None,
        http: None,
        deny: None,
        pending: Some(true),
        http_queued: None,
    }
}

/// Clear per-second action counters for the live entry.
///
/// The periodic 1 Hz beat driver calls this inside `beat_lock` strictly after the
/// batch finishes Admit/Apply, so a burst inside one second reaches the rate wall
/// and counters never reset mid-batch.
pub fn pulse_decay_rate(runtime: &DockingRuntime) {
    let now_ms = pulse_wall_ms(runtime).unwrap_or(0);
    if let Ok(mut live) = lock_or_deny(&runtime.admit.live_entry, "live_entry") {
        aep_envelope::pulse_beat_reset(&mut live.snapshot, now_ms);
    }
}

/// DENY on miss handler when `beat_lock` is poisoned: settles every currently held
/// capsule with `lock.poison` (`CLASS_POISON`) and drains the queue so no caller
/// stalls forever.
fn settle_all_held_poisoned(runtime: &DockingRuntime) {
    let detail = String::from("pulse beat lock poisoned");
    let drained: Vec<(String, String, DockingPort)> = match runtime.record.pulse.lock() {
        Ok(mut pulse) => {
            let keys: Vec<String> = pulse.held.keys().cloned().collect();
            let mut info = Vec::with_capacity(keys.len());
            for digest in keys {
                if let Some(held) = pulse.held.get(&digest) {
                    info.push((
                        digest.clone(),
                        held.frame.agent_id.clone(),
                        held.expected_port,
                    ));
                }
                settle_held(
                    &mut pulse,
                    &digest,
                    deny_closed(
                        Some(digest.clone()),
                        detail.clone(),
                        "lock.poison",
                        CLASS_POISON,
                    ),
                );
            }
            pulse.queue = PulseQueue::new();
            pulse.bump_settled();
            info
        }
        Err(p) => {
            let mut pulse = p.into_inner();
            let keys: Vec<String> = pulse.held.keys().cloned().collect();
            let mut info = Vec::with_capacity(keys.len());
            for digest in keys {
                if let Some(held) = pulse.held.get(&digest) {
                    info.push((
                        digest.clone(),
                        held.frame.agent_id.clone(),
                        held.expected_port,
                    ));
                }
                settle_held(
                    &mut pulse,
                    &digest,
                    deny_closed(
                        Some(digest.clone()),
                        detail.clone(),
                        "lock.poison",
                        CLASS_POISON,
                    ),
                );
            }
            pulse.queue = PulseQueue::new();
            pulse.bump_settled();
            info
        }
    };
    if let Ok(db) = lock_or_deny(&runtime.record.db, "db") {
        if drained.is_empty() {
            let _ = record_side_channel_anomaly(
                &db,
                SideChannelAnomalyKind::EnvelopeAdmitRejected,
                "kernel",
                &DockingPort::ValidationEngine,
                detail,
            );
        } else {
            for (_digest, agent_id, port) in drained {
                let _ = record_side_channel_anomaly(
                    &db,
                    SideChannelAnomalyKind::EnvelopeAdmitRejected,
                    &agent_id,
                    &port,
                    detail.clone(),
                );
            }
        }
    }
}

fn pulse_beat_inner(runtime: &DockingRuntime, periodic: bool, only_if_due: bool) -> BeatRelease {
    if only_if_due {
        let is_empty = match lock_or_deny(&runtime.record.pulse, "pulse") {
            Ok(pulse) => pulse.queue.is_empty(),
            Err(_) => return BeatRelease::default(),
        };
        if is_empty {
            return BeatRelease::default();
        }
    }
    let now_mono = match pulse_mono_ms(runtime) {
        Ok(ms) => ms,
        Err(_) => return BeatRelease::default(),
    };
    if only_if_due {
        let due = match lock_or_deny(&runtime.record.pulse, "pulse") {
            Ok(pulse) => pulse.queue.has_due_at(now_mono),
            Err(_) => return BeatRelease::default(),
        };
        if !due {
            return BeatRelease::default();
        }
    }
    let _beat_guard = match runtime.record.beat_lock.try_lock() {
        Ok(g) => g,
        Err(TryLockError::WouldBlock) => return BeatRelease::default(),
        Err(TryLockError::Poisoned(_)) => {
            settle_all_held_poisoned(runtime);
            return BeatRelease::default();
        }
    };
    let now_mono = match pulse_mono_ms(runtime) {
        Ok(ms) => ms,
        Err(_) => return BeatRelease::default(),
    };
    let release = match lock_or_deny(&runtime.record.pulse, "pulse") {
        Ok(mut pulse) => {
            if only_if_due {
                pulse.queue.beat_if_due(now_mono).unwrap_or_default()
            } else {
                pulse.queue.beat(now_mono)
            }
        }
        Err(_) => return BeatRelease::default(),
    };
    for cap in &release.aged {
        finish_aged(runtime, cap);
    }
    for cap in &release.ready {
        apply_held_capsule(runtime, cap);
    }
    if periodic {
        // Rate reset and expired held-digest pruning execute strictly after batch
        // commit while still holding `beat_lock`, never mid-batch.
        pulse_decay_rate(runtime);
        let horizon = (MAX_FRAME_AGE_SECS
            + MAX_FRAME_FUTURE_SKEW_SECS
            + HELD_DIGEST_PRUNE_MARGIN_SECS) as i64;
        let cutoff = (crate::now_unix() as i64).saturating_sub(horizon);
        if let Ok(db) = lock_or_deny(&runtime.record.db, "db") {
            let _ = crate::prune_held_digests(&db, cutoff);
        }
    }
    release
}

/// Run an explicit pulse beat (used by synchronous test harnesses and direct callers).
pub fn pulse_beat(runtime: &DockingRuntime) -> BeatRelease {
    pulse_beat_inner(runtime, false, false)
}

/// Run a pulse beat only when at least one queued capsule has reached `PULSE_MS`.
/// Avoids lock contention and empty-queue epoch spin on collect/arrival paths.
pub(crate) fn pulse_beat_if_due(runtime: &DockingRuntime) -> BeatRelease {
    pulse_beat_inner(runtime, false, true)
}

/// Authoritative 1 Hz periodic beat invoked by `spawn_pulse_task`.
/// Serializes batch evaluation, rate-counter reset and held-digest pruning under `beat_lock`.
pub(crate) fn pulse_periodic_beat(runtime: &DockingRuntime) -> BeatRelease {
    pulse_beat_inner(runtime, true, false)
}

fn finish_aged(runtime: &DockingRuntime, cap: &QueuedCapsule) {
    let detail = String::from("pulse capsule aged out");
    let (expected_port, contract_id, plaintext) =
        if let Ok(mut pulse) = lock_or_deny(&runtime.record.pulse, "pulse") {
            let meta = pulse
                .held
                .get(&cap.digest)
                .map(|h| {
                    (
                        h.expected_port,
                        h.frame.contract_id.clone(),
                        h.plaintext.clone(),
                    )
                })
                .unwrap_or((DockingPort::ValidationEngine, String::new(), Vec::new()));
            settle_held(
                &mut pulse,
                &cap.digest,
                deny_closed(
                    Some(cap.digest.clone()),
                    detail.clone(),
                    "time.authority",
                    CLASS_TEMPORAL,
                ),
            );
            meta
        } else {
            (DockingPort::ValidationEngine, String::new(), Vec::new())
        };
    let ledger_recorded = if let Ok(db) = lock_or_deny(&runtime.record.db, "db") {
        record_side_channel_anomaly(
            &db,
            SideChannelAnomalyKind::EnvelopeAdmitRejected,
            &cap.agent_id,
            &expected_port,
            detail,
        )
        .is_ok()
    } else {
        false
    };
    if ledger_recorded {
        if let Some(memory) = runtime.record.memory.as_deref() {
            let at_unix = crate::now_unix() as i64;
            let closed = [String::from("time.authority")];
            let note = crate::lattice_memory::VerdictNote {
                entry_id: &cap.digest,
                agent_id: &cap.agent_id,
                docking_port: dock_port_name(&expected_port),
                contract_id: &contract_id,
                plaintext: &plaintext,
                accepted: false,
                at_unix,
                closed: &closed,
            };
            memory.note_verdict(&note, None);
        }
    }
}
