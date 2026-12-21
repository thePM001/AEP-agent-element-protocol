//! The supervisor keeps every app of one home running, stopped or failed, collects access
//! requests for the home row and tells the interface about every change.

use std::collections::HashMap;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;

use baseplate_caps::{asked_items, AccessItem, Grants};

use crate::canvas::{now_unix, AmbientSnapshot, PressureEngine, UiSettings};
use crate::{serve, AppEntry, AppRuntime, AppStats, CoreError, Home, ServeHandle, StatsSnapshot};

/// State of one app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppState {
    Running,
    Stopped,
    /// The last start failed with this reason.
    Failed(String),
}

impl AppState {
    pub fn word(&self) -> &'static str {
        match self {
            AppState::Running => "running",
            AppState::Stopped => "stopped",
            AppState::Failed(_) => "failed",
        }
    }
}

/// An access that a running app asked for after the user did not grant it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessRequest {
    pub id: u64,
    pub app: String,
    pub item: AccessItem,
}

/// One app with its state and live counters.
#[derive(Debug, Clone)]
pub struct AppStatus {
    pub entry: AppEntry,
    pub state: AppState,
    pub stats: StatsSnapshot,
    pub uptime_secs: u64,
}

struct Running {
    handle: ServeHandle,
    stats: Arc<AppStats>,
    started: Instant,
}

/// A verified `.nlab` bundle staged by an OS file association or CLI `baseplate open`
/// waiting for the user on the Allow screen.
#[derive(Debug, Clone)]
pub struct PendingBundle {
    pub bytes: Vec<u8>,
    pub manifest: baseplate_bundle::Manifest,
    pub source_name: String,
}

struct CachedNodelet {
    grants: Grants,
    version: String,
    runtime: Arc<AppRuntime>,
}

#[derive(Default)]
struct Inner {
    running: HashMap<String, Running>,
    stdio_cache: HashMap<String, CachedNodelet>,
    failed: HashMap<String, String>,
    requests: Vec<AccessRequest>,
    next_request: u64,
    subscribers: Vec<Sender<String>>,
    pressure: PressureEngine,
    pending_bundle: Option<PendingBundle>,
}

/// The supervisor of one home.
pub struct Supervisor {
    home: Home,
    inner: Mutex<Inner>,
    me: Weak<Supervisor>,
}

impl Supervisor {
    pub fn new(home: Home) -> Arc<Self> {
        Arc::new_cyclic(|me| Supervisor {
            home,
            inner: Mutex::new(Inner::default()),
            me: me.clone(),
        })
    }

    pub fn home(&self) -> &Home {
        &self.home
    }

    /// Return whether a verified stdio/inactive nodelet runtime is currently cached in memory.
    pub fn has_cached_nodelet(&self, name: &str) -> bool {
        self.lock().stdio_cache.contains_key(name)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A receiver that gets one line for every change. The interface refreshes on each line.
    pub fn subscribe(&self) -> Receiver<String> {
        let (tx, rx) = channel();
        self.lock().subscribers.push(tx);
        rx
    }

    fn notify(&self, what: &str) {
        self.lock()
            .subscribers
            .retain(|tx| tx.send(what.to_string()).is_ok());
    }

    /// Notify connected Control Canvas clients of a state change.
    pub fn emit_change(&self, what: &str) {
        self.notify(what);
    }

    /// Evaluate the gradual volume-gated ambient mood from rolling invalidation pressure.
    pub fn evaluate_ambient(&self, ts: u64, failed_lanes: u32, ui: &UiSettings) -> AmbientSnapshot {
        self.lock().pressure.evaluate(ts, failed_lanes, ui)
    }

    /// Record invalidation events into the rolling 60 s accumulator.
    pub fn record_invalidations(&self, count: u32) {
        self.lock().pressure.record_invalidations(now_unix(), count);
        self.notify("canvas");
    }

    /// Record a completed verified CI green run (takes effect only when fault pressure is zero).
    pub fn record_ci_green(&self, hold_secs: u32) {
        self.lock().pressure.record_ci_green(now_unix(), hold_secs);
        self.notify("canvas");
    }

    /// Explicitly switch ambient mood for operator Test Modes without hysteresis blocking.
    pub fn set_test_mood(&self, mode: crate::canvas::AmbientMood, ui: &UiSettings) {
        self.lock().pressure.set_test_mood(now_unix(), mode, ui);
        self.notify("canvas");
    }

    /// Start an app on its granted port. An app that runs already is left as it is.
    pub fn start(&self, name: &str) -> Result<(), CoreError> {
        if self.lock().running.contains_key(name) {
            return Ok(());
        }
        let result = self.start_inner(name);
        match &result {
            Ok(()) => {
                self.lock().failed.remove(name);
            }
            Err(e) => {
                self.lock().failed.insert(name.to_string(), e.to_string());
                self.home.log(name, &format!("start failed: {e}"));
            }
        }
        self.notify("apps");
        result
    }

    fn start_inner(&self, name: &str) -> Result<(), CoreError> {
        let me = self.me.clone();
        let app = self.home.load(name)?.with_access_requests(Arc::new(
            move |app: &str, item: AccessItem| {
                if let Some(sup) = me.upgrade() {
                    sup.record_request(app, item);
                }
            },
        ));
        let port = app.grants().port.ok_or_else(|| {
            CoreError::AccessNotGranted(
                app.manifest()
                    .access
                    .port
                    .map(AccessItem::Port)
                    .into_iter()
                    .collect(),
            )
        })?;
        let stats = app.stats();
        let started = app.started();
        let handle = serve(app, port)?;
        let mut inner = self.lock();
        inner.stdio_cache.remove(name);
        inner.running.insert(
            name.to_string(),
            Running {
                handle,
                stats,
                started,
            },
        );
        Ok(())
    }

    /// Stop an app. A stopped app is left as it is.
    pub fn stop(&self, name: &str) {
        let running = {
            let mut inner = self.lock();
            inner.stdio_cache.remove(name);
            inner.running.remove(name)
        };
        if let Some(running) = running {
            running.handle.stop();
            self.notify("apps");
        }
    }

    /// Start every added app that has a granted port. Returns the apps that failed.
    pub fn start_all(&self) -> Vec<(String, CoreError)> {
        let mut failed = Vec::new();
        for entry in self.home.list().unwrap_or_default() {
            if entry.grants.port.is_some() {
                if let Err(e) = self.start(&entry.name) {
                    failed.push((entry.name, e));
                }
            }
        }
        failed
    }

    /// Stop every running app.
    pub fn stop_all(&self) {
        let names: Vec<String> = self.lock().running.keys().cloned().collect();
        for name in names {
            self.stop(&name);
        }
    }

    /// Add an app and start it when its port is granted.
    pub fn add(&self, bundle: &[u8], granted: &[AccessItem]) -> Result<AppEntry, CoreError> {
        let entry = self.home.add(bundle, granted)?;
        self.lock().stdio_cache.remove(&entry.name);
        self.notify("apps");
        if entry.grants.port.is_some() {
            let _ = self.start(&entry.name);
        }
        Ok(entry)
    }

    /// Stop and remove an app.
    pub fn remove(&self, name: &str, keep_data: bool) -> Result<(), CoreError> {
        self.stop(name);
        self.home.remove(name, keep_data)?;
        let mut inner = self.lock();
        inner.stdio_cache.remove(name);
        inner.failed.remove(name);
        inner.requests.retain(|r| r.app != name);
        drop(inner);
        self.notify("apps");
        Ok(())
    }

    /// Change the access of an app. A running app restarts so the change takes effect.
    pub fn set_grants(&self, name: &str, granted: &[AccessItem]) -> Result<(), CoreError> {
        self.home.set_grants(name, granted)?;
        let was_running = {
            let mut inner = self.lock();
            inner.stdio_cache.remove(name);
            inner.running.contains_key(name)
        };
        {
            let entry = self.home.entry(name)?;
            let mut inner = self.lock();
            inner.requests.retain(|r| {
                r.app != name
                    || !match &r.item {
                        AccessItem::Folder(f) => entry.grants.folders.contains(f),
                        AccessItem::Port(p) => entry.grants.port == Some(*p),
                        AccessItem::Egress(h) => entry.grants.egress.contains(h),
                    }
            });
        }
        if was_running {
            self.stop(name);
            let _ = self.start(name);
        }
        self.notify("apps");
        Ok(())
    }

    fn record_request(&self, app: &str, item: AccessItem) {
        {
            let mut inner = self.lock();
            inner.pressure.record_invalidations(now_unix(), 1);
            if inner
                .requests
                .iter()
                .any(|r| r.app == app && r.item == item)
            {
                return;
            }
            inner.next_request += 1;
            let id = inner.next_request;
            inner.requests.push(AccessRequest {
                id,
                app: app.to_string(),
                item,
            });
        }
        self.notify("requests");
    }

    /// Open access requests, oldest first.
    pub fn requests(&self) -> Vec<AccessRequest> {
        self.lock().requests.clone()
    }

    /// Answer a request. Allow grants the item, Deny drops the request.
    pub fn answer(&self, id: u64, allow: bool) -> Result<(), CoreError> {
        let request = {
            let mut inner = self.lock();
            let pos = inner
                .requests
                .iter()
                .position(|r| r.id == id)
                .ok_or_else(|| CoreError::Io(format!("request {id} is not open")))?;
            inner.requests.remove(pos)
        };
        if allow {
            let entry = self.home.entry(&request.app)?;
            let mut items: Vec<AccessItem> = asked_items(&entry.asked)
                .into_iter()
                .filter(|i| match i {
                    AccessItem::Folder(f) => entry.grants.folders.contains(f),
                    AccessItem::Port(p) => entry.grants.port == Some(*p),
                    AccessItem::Egress(h) => entry.grants.egress.contains(h),
                })
                .collect();
            items.push(request.item.clone());
            self.set_grants(&request.app, &items)?;
            self.home
                .log(&request.app, &format!("allowed {}", request.item));
        } else {
            self.home
                .log(&request.app, &format!("denied {}", request.item));
            self.notify("requests");
        }
        Ok(())
    }

    /// Stage a verified `.nlab` bundle for the Allow screen (triggered by double-clicking `.nlab`).
    pub fn stage_pending_bundle(
        &self,
        bytes: Vec<u8>,
        source_name: String,
    ) -> Result<baseplate_bundle::Manifest, CoreError> {
        let manifest = self.home.inspect(&bytes)?;
        self.lock().pending_bundle = Some(PendingBundle {
            bytes,
            manifest: manifest.clone(),
            source_name,
        });
        self.notify("pending-bundle");
        Ok(manifest)
    }

    /// Return the currently staged bundle metadata for the Allow screen, if any.
    pub fn pending_bundle(&self) -> Option<(baseplate_bundle::Manifest, usize, String)> {
        self.lock()
            .pending_bundle
            .as_ref()
            .map(|p| (p.manifest.clone(), p.bytes.len(), p.source_name.clone()))
    }

    /// Clear any staged bundle without installing it.
    pub fn clear_pending_bundle(&self) {
        if self.lock().pending_bundle.take().is_some() {
            self.notify("pending-bundle");
        }
    }

    /// Confirm the staged bundle with the chosen Allow switches, installing and starting it.
    pub fn confirm_pending_bundle(&self, allow: &[AccessItem]) -> Result<AppEntry, CoreError> {
        let bytes = self
            .lock()
            .pending_bundle
            .as_ref()
            .map(|p| p.bytes.clone())
            .ok_or_else(|| CoreError::Io("no pending bundle is staged".into()))?;
        let entry = self.add(&bytes, allow)?;
        self.lock().pending_bundle = None;
        self.notify("pending-bundle");
        Ok(entry)
    }

    /// Check an outbound HTTPS egress host or URL for a mounted Base Nodelet.
    ///
    /// Enforces SSRF DENY on miss; if the destination is an asked egress host that was
    /// revoked by the operator, emits a live Allow / Deny request row on port 8400.
    pub fn check_nodelet_egress(&self, name: &str, target: &str) -> Result<String, CoreError> {
        let entry = self.home.entry(name)?;
        let Some(nodelet) = entry.nodelet.clone() else {
            return Err(CoreError::Io(format!(
                "{name} is not a mounted Base Nodelet"
            )));
        };
        let manifest = baseplate_bundle::Manifest {
            schema: baseplate_bundle::MANIFEST_SCHEMA.into(),
            name: entry.name.clone(),
            version: entry.version.clone(),
            publisher: entry.publisher.clone(),
            key_id: entry.key_id.clone(),
            access: entry.asked.clone(),
            nodelet: Some(nodelet),
        };
        let stats = self
            .lock()
            .running
            .get(name)
            .map(|r| r.stats.clone())
            .unwrap_or_else(|| Arc::new(AppStats::default()));
        let me = self.me.clone();
        let hook: crate::AccessRequestHook = Arc::new(move |app: &str, item: AccessItem| {
            if let Some(sup) = me.upgrade() {
                sup.record_request(app, item);
            }
        });
        let mut host = crate::nodelet::NodeletHostState::new(
            self.home.clone(),
            &manifest,
            &entry.grants,
            stats,
            Some(hook),
            crate::nodelet::NODELET_CORE_MAX_MEMORY,
        )?;
        let res = if target.contains("://") {
            host.enforce_egress_url(target)
        } else {
            host.enforce_egress_host(target)
        };
        res.map_err(|reason| {
            if reason.contains("not granted") {
                if let Ok(canon) = baseplate_bundle::validate_egress_host(target) {
                    return CoreError::AccessNotGranted(vec![AccessItem::Egress(canon)]);
                }
            }
            CoreError::Io(reason)
        })
    }

    /// Dispatch a real request directly against a mounted Base Nodelet runtime.
    ///
    /// Running nodelets share the active `AppRuntime` instance (preserving live stats and the
    /// `AccessRequestHook`). Stopped or failed port-backed nodelets return HTTP 409 on `POST`
    /// (`DENY on miss`) so callers must start them first. Stdio nodelets (`port == None`) and
    /// read-only `GET` probes load the verified bundle with the same access request hook.
    pub fn dispatch_nodelet(
        &self,
        name: &str,
        method: &str,
        path: &str,
        body: Vec<u8>,
    ) -> Result<crate::runtime::Response, CoreError> {
        let entry = self.home.entry(name)?;
        if entry.nodelet.is_none() {
            return Err(CoreError::Io(format!(
                "{name} is not a mounted Base Nodelet"
            )));
        }
        let req = crate::runtime::Request {
            method: method.to_string(),
            path: path.to_string(),
            headers: Vec::new(),
            body,
        };
        let running_app = self.lock().running.get(name).map(|r| r.handle.runtime());
        let response = if let Some(app) = running_app {
            app.handle(&req)?
        } else if method == "POST" && entry.grants.port.is_some() {
            crate::runtime::Response {
                status: 409,
                headers: vec![crate::runtime::Header {
                    name: "content-type".into(),
                    value: "application/json".into(),
                }],
                body: serde_json::json!({
                    "ok": false,
                    "error": format!("Base Nodelet {name} is not running; start it before invoking"),
                })
                .to_string()
                .into_bytes(),
            }
        } else {
            let cached = self
                .lock()
                .stdio_cache
                .get(name)
                .filter(|c| c.grants == entry.grants && c.version == entry.version)
                .map(|c| Arc::clone(&c.runtime));
            let app = if let Some(app) = cached {
                app
            } else {
                let me = self.me.clone();
                let loaded = Arc::new(self.home.load(name)?.with_access_requests(Arc::new(
                    move |app_name: &str, item: AccessItem| {
                        if let Some(sup) = me.upgrade() {
                            sup.record_request(app_name, item);
                        }
                    },
                )));
                let mut inner = self.lock();
                if !inner.running.contains_key(name) {
                    inner.stdio_cache.insert(
                        name.to_string(),
                        CachedNodelet {
                            grants: entry.grants.clone(),
                            version: entry.version.clone(),
                            runtime: Arc::clone(&loaded),
                        },
                    );
                }
                loaded
            };
            app.handle(&req)?
        };
        if method == "POST" {
            self.notify("apps");
            self.notify("canvas");
        }
        Ok(response)
    }

    fn status_for_entry(inner: &Inner, entry: AppEntry) -> AppStatus {
        let (state, stats, uptime_secs) = match inner.running.get(&entry.name) {
            Some(r) => (
                AppState::Running,
                r.stats.snapshot(),
                r.started.elapsed().as_secs(),
            ),
            None => match inner.failed.get(&entry.name) {
                Some(reason) => (
                    AppState::Failed(reason.clone()),
                    StatsSnapshot::default(),
                    0,
                ),
                None => (AppState::Stopped, StatsSnapshot::default(), 0),
            },
        };
        AppStatus {
            entry,
            state,
            stats,
            uptime_secs,
        }
    }

    /// Return the current status of one mounted Base Nodelet via direct entry lookup.
    pub fn nodelet_status(&self, name: &str) -> Result<AppStatus, CoreError> {
        let entry = self.home.entry(name)?;
        if entry.nodelet.is_none() {
            return Err(CoreError::Io(format!(
                "{name} is not a mounted Base Nodelet"
            )));
        }
        let inner = self.lock();
        Ok(Self::status_for_entry(&inner, entry))
    }

    /// Every added app with its state and counters, sorted by name.
    pub fn status(&self) -> Result<Vec<AppStatus>, CoreError> {
        let entries = self.home.list()?;
        let inner = self.lock();
        Ok(entries
            .into_iter()
            .map(|entry| Self::status_for_entry(&inner, entry))
            .collect())
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        let running: Vec<Running> = self.lock().running.drain().map(|(_, r)| r).collect();
        for r in running {
            r.handle.stop();
        }
    }
}
