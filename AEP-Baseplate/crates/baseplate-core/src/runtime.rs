//! Wasmtime engine, ahead of time cache and the call of one app.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use baseplate_bundle::{Bundle, Manifest};
use baseplate_caps::{AccessItem, FolderGate, Grants};
use wasmtime::component::{Component, HasSelf, Linker};
use wasmtime::{
    Config, Engine, InstanceAllocationStrategy, PoolingAllocationConfig, ResourceLimiter, Store,
};

use crate::{CoreError, Home};

wasmtime::component::bindgen!({
    path: "../../wit",
    world: "app",
});

pub use aep::baseplate::types::{Header, Request, Response};

/// Fuel of one request. A component that loops runs out of fuel and the request fails.
pub const FUEL_PER_REQUEST: u64 = 2_000_000_000;
/// Memory cap of one app instance.
pub const MAX_MEMORY: usize = 256 * 1024 * 1024;

/// The one engine of the process with the pooling allocator and fuel.
pub(crate) fn engine() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let mut pool = PoolingAllocationConfig::default();
        pool.total_component_instances(64);
        pool.total_core_instances(256);
        pool.total_memories(128);
        pool.total_tables(256);
        pool.max_memory_size(MAX_MEMORY);
        let mut config = Config::new();
        config.wasm_component_model(true);
        config.consume_fuel(true);
        config.allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
        Engine::new(&config).expect("the engine configuration is valid")
    })
}

/// A component compiled ahead of time and loaded from the cache.
pub(crate) struct Compiled {
    pub component: Component,
    /// True when the component came from the cache without a compile.
    pub cache_hit: bool,
}

/// Either a compiled WebAssembly Component or a bounded core `wasm32` Base Nodelet module.
pub(crate) enum CompiledBundle {
    Component(Compiled),
    CoreNodelet(wasmtime::Module),
}

impl CompiledBundle {
    pub fn load(home: &Home, bundle: &Bundle) -> Result<Self, CoreError> {
        if bundle.manifest.nodelet.is_some()
            && crate::nodelet::is_core_wasm_module(&bundle.component)
        {
            let module = crate::nodelet::compile_core_nodelet_module(engine(), &bundle.component)?;
            return Ok(Self::CoreNodelet(module));
        }
        Ok(Self::Component(Compiled::load(home, bundle)?))
    }

    pub fn cache_hit(&self) -> bool {
        match self {
            CompiledBundle::Component(c) => c.cache_hit,
            CompiledBundle::CoreNodelet(_) => false,
        }
    }
}

impl Compiled {
    pub fn load(home: &Home, bundle: &Bundle) -> Result<Self, CoreError> {
        let engine = engine();
        let mut hasher = DefaultHasher::new();
        engine.precompile_compatibility_hash().hash(&mut hasher);
        let path: PathBuf = home.cache_dir().join(format!(
            "{}-{:016x}.cwasm",
            bundle.component_digest(),
            hasher.finish()
        ));
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                let _ = std::fs::remove_file(&path);
            }
        }
        if path.exists() {
            // SAFETY: the cache folder belongs to this home and is written only below, from the
            // output of `precompile_component` of the same engine configuration. The file name
            // binds the component digest and the compatibility hash of the engine.
            match unsafe { Component::deserialize_file(engine, &path) } {
                Ok(component) => {
                    return Ok(Self {
                        component,
                        cache_hit: true,
                    })
                }
                Err(_) => {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        let artifact = engine
            .precompile_component(&bundle.component)
            .map_err(|e| CoreError::Component(e.to_string()))?;
        crate::write_atomic(&path, &artifact)?;
        // SAFETY: as above, the artifact was just produced by this engine.
        let component = unsafe { Component::deserialize_file(engine, &path) }
            .map_err(|e| CoreError::Component(e.to_string()))?;
        Ok(Self {
            component,
            cache_hit: false,
        })
    }
}

/// Called when an app is denied an access that its manifest asks for but the user has not
/// granted. The supervisor turns it into a request row on the home screen.
pub type AccessRequestHook = Arc<dyn Fn(&str, AccessItem) + Send + Sync>;

/// Live counters of one app for the Activity tab.
#[derive(Debug, Default)]
pub struct AppStats {
    requests: AtomicU64,
    denied: AtomicU64,
    busy_nanos: AtomicU64,
    peak_memory: AtomicU64,
}

/// A copy of the counters at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatsSnapshot {
    pub requests: u64,
    pub denied: u64,
    pub busy_nanos: u64,
    pub peak_memory: u64,
}

impl AppStats {
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            requests: self.requests.load(Ordering::Relaxed),
            denied: self.denied.load(Ordering::Relaxed),
            busy_nanos: self.busy_nanos.load(Ordering::Relaxed),
            peak_memory: self.peak_memory.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn record_denied(&self) {
        self.denied.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_peak_memory(&self, memory: u64) {
        self.peak_memory.fetch_max(memory, Ordering::Relaxed);
    }
}

/// The data of one store: the capabilities of the app for one request.
pub(crate) struct HostState {
    home: Home,
    app: String,
    asked: Vec<String>,
    gate: FolderGate,
    stats: Arc<AppStats>,
    hook: Option<AccessRequestHook>,
    memory: u64,
}

impl HostState {
    fn denied(&mut self, verb: &str, folder: &str, path: &str, reason: &str) {
        self.stats.denied.fetch_add(1, Ordering::Relaxed);
        self.home
            .log(&self.app, &format!("deny {verb} {folder}/{path}: {reason}"));
        if self.asked.iter().any(|f| f == folder) && reason.contains("not granted") {
            if let Some(hook) = &self.hook {
                hook(&self.app, AccessItem::Folder(folder.to_string()));
            }
        }
    }
}

impl ResourceLimiter for HostState {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if desired > MAX_MEMORY || maximum.is_some_and(|m| desired > m) {
            return Ok(false);
        }
        self.memory = self.memory.max(desired as u64);
        self.stats
            .peak_memory
            .fetch_max(self.memory, Ordering::Relaxed);
        Ok(true)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        Ok(desired <= 100_000 && maximum.is_none_or(|m| desired <= m))
    }
}

impl aep::baseplate::types::Host for HostState {}

impl aep::baseplate::files::Host for HostState {
    fn read(&mut self, folder: String, path: String) -> Result<Vec<u8>, String> {
        let result = self.gate.read(&folder, &path);
        if let Err(reason) = &result {
            self.denied("read", &folder, &path, reason);
        }
        result
    }

    fn write(&mut self, folder: String, path: String, data: Vec<u8>) -> Result<(), String> {
        let result = self.gate.write(&folder, &path, &data);
        if let Err(reason) = &result {
            self.denied("write", &folder, &path, reason);
        }
        result
    }
}

impl aep::baseplate::log::Host for HostState {
    fn info(&mut self, message: String) {
        let message: String = message
            .chars()
            .take(2048)
            .filter(|c| !c.is_control())
            .collect();
        self.home.log(&self.app, &format!("app: {message}"));
    }
}

enum RuntimeKind {
    App(AppPre<HostState>),
    NodeletComponent(crate::nodelet::AepNodeletExtPre<crate::nodelet::NodeletHostState>),
    CoreNodelet(wasmtime::Module),
}

/// A loaded app or Base Nodelet, ready to answer requests.
pub struct AppRuntime {
    home: Home,
    manifest: Manifest,
    grants: Grants,
    folders: PathBuf,
    kind: RuntimeKind,
    cache_hit: bool,
    stats: Arc<AppStats>,
    hook: Option<AccessRequestHook>,
    started: Instant,
    nodelet_ctx: Option<crate::nodelet::PrecomputedNodeletContext>,
}

impl AppRuntime {
    pub(crate) fn new(
        home: Home,
        manifest: Manifest,
        grants: Grants,
        folders: PathBuf,
        compiled: CompiledBundle,
    ) -> Result<Self, CoreError> {
        let cache_hit = compiled.cache_hit();
        let kind = match compiled {
            CompiledBundle::CoreNodelet(module) => RuntimeKind::CoreNodelet(module),
            CompiledBundle::Component(c) => {
                if manifest.nodelet.is_some() {
                    let mut n_linker: Linker<crate::nodelet::NodeletHostState> =
                        Linker::new(engine());
                    crate::nodelet::link_nodelet_host(&mut n_linker)?;
                    if let Ok(pre) = n_linker
                        .instantiate_pre(&c.component)
                        .and_then(crate::nodelet::AepNodeletExtPre::new)
                    {
                        RuntimeKind::NodeletComponent(pre)
                    } else {
                        let mut linker: Linker<HostState> = Linker::new(engine());
                        App::add_to_linker::<HostState, HasSelf<HostState>>(&mut linker, |state| {
                            state
                        })
                        .map_err(|e| CoreError::Component(e.to_string()))?;
                        let pre = linker
                            .instantiate_pre(&c.component)
                            .map_err(|e| CoreError::Component(e.to_string()))?;
                        let pre =
                            AppPre::new(pre).map_err(|e| CoreError::Component(e.to_string()))?;
                        RuntimeKind::App(pre)
                    }
                } else {
                    let mut linker: Linker<HostState> = Linker::new(engine());
                    App::add_to_linker::<HostState, HasSelf<HostState>>(&mut linker, |state| state)
                        .map_err(|e| CoreError::Component(e.to_string()))?;
                    let pre = linker
                        .instantiate_pre(&c.component)
                        .map_err(|e| CoreError::Component(e.to_string()))?;
                    let pre = AppPre::new(pre).map_err(|e| CoreError::Component(e.to_string()))?;
                    RuntimeKind::App(pre)
                }
            }
        };
        let nodelet_ctx = manifest
            .nodelet
            .as_ref()
            .map(|_| crate::nodelet::PrecomputedNodeletContext::new(&home, &manifest));
        Ok(Self {
            home,
            manifest,
            grants,
            folders,
            kind,
            cache_hit,
            stats: Arc::new(AppStats::default()),
            hook: None,
            started: Instant::now(),
            nodelet_ctx,
        })
    }

    /// Report denied access that the manifest asks for, so the user can be asked once more.
    pub fn with_access_requests(mut self, hook: AccessRequestHook) -> Self {
        self.hook = Some(hook);
        self
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    pub fn grants(&self) -> &Grants {
        &self.grants
    }

    /// True when the component came from the ahead of time cache.
    pub fn cache_hit(&self) -> bool {
        self.cache_hit
    }

    pub fn stats(&self) -> Arc<AppStats> {
        self.stats.clone()
    }

    pub fn started(&self) -> Instant {
        self.started
    }

    pub(crate) fn home(&self) -> &Home {
        &self.home
    }

    /// Answer one request in a fresh instance. A trap, an exhausted fuel budget or a missing
    /// answer is an error and the request fails.
    pub fn handle(&self, request: &Request) -> Result<Response, CoreError> {
        let begin = Instant::now();
        let result = match &self.kind {
            RuntimeKind::App(pre) => {
                let state = HostState {
                    home: self.home.clone(),
                    app: self.manifest.name.clone(),
                    asked: self.manifest.access.folders.clone(),
                    gate: FolderGate::new(&self.folders, &self.grants),
                    stats: self.stats.clone(),
                    hook: self.hook.clone(),
                    memory: 0,
                };
                let mut store = Store::new(engine(), state);
                store.limiter(|state| state);
                store
                    .set_fuel(FUEL_PER_REQUEST)
                    .map_err(|e| CoreError::Component(e.to_string()))?;
                pre.instantiate(&mut store)
                    .map_err(|e| CoreError::Component(e.to_string()))
                    .and_then(|app| {
                        app.aep_baseplate_http_handler()
                            .call_handle(&mut store, request)
                            .map_err(|e| CoreError::Component(format!("{e:#}")))
                    })
            }
            RuntimeKind::CoreNodelet(module) => {
                crate::nodelet::handle_core_nodelet_http_with_context(
                    engine(),
                    module,
                    &self.home,
                    &self.manifest,
                    &self.grants,
                    &self.stats,
                    &self.hook,
                    request,
                    self.nodelet_ctx.as_ref(),
                )
            }
            RuntimeKind::NodeletComponent(pre) => {
                let state = match self.nodelet_ctx.as_ref() {
                    Some(ctx) => crate::nodelet::NodeletHostState::new_with_context(
                        self.home.clone(),
                        &self.manifest,
                        &self.grants,
                        self.stats.clone(),
                        self.hook.clone(),
                        crate::nodelet::NODELET_COMPONENT_MAX_MEMORY,
                        ctx,
                    )?,
                    None => crate::nodelet::NodeletHostState::new(
                        self.home.clone(),
                        &self.manifest,
                        &self.grants,
                        self.stats.clone(),
                        self.hook.clone(),
                        crate::nodelet::NODELET_COMPONENT_MAX_MEMORY,
                    )?,
                };
                let mut store = Store::new(engine(), state);
                store.limiter(|state| state);
                store
                    .set_fuel(FUEL_PER_REQUEST)
                    .map_err(|e| CoreError::Component(e.to_string()))?;
                let airlock_req =
                    crate::nodelet::exports::aep::nodelet_ext::sideways_airlock::AirlockRequest {
                        transport: "streamable_http".into(),
                        caller_did: "did:aep:baseplate".into(),
                        active_state_id: "default".into(),
                        timestamp_ms: std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_millis() as u64)
                            .unwrap_or(0),
                        raw_frame: String::from_utf8_lossy(&request.body).into_owned(),
                    };
                pre.instantiate(&mut store)
                    .map_err(|e| CoreError::Component(e.to_string()))
                    .and_then(|inst| {
                        inst.aep_nodelet_ext_sideways_airlock()
                            .call_handle_airlock_frame(&mut store, &airlock_req)
                            .map_err(|e| CoreError::Component(format!("{e:#}")))
                    })
                    .map(|res| match res {
                        Ok(air) => Response {
                            status: air.status_code,
                            headers: vec![Header {
                                name: "content-type".into(),
                                value: "application/json".into(),
                            }],
                            body: air.body_frame.into_bytes(),
                        },
                        Err(err) => Response {
                            status: 403,
                            headers: vec![Header {
                                name: "content-type".into(),
                                value: "application/json".into(),
                            }],
                            body: serde_json::json!({"error": err}).to_string().into_bytes(),
                        },
                    })
            }
        };
        self.stats.requests.fetch_add(1, Ordering::Relaxed);
        self.stats.busy_nanos.fetch_add(
            begin.elapsed().as_nanos().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
        result
    }
}
