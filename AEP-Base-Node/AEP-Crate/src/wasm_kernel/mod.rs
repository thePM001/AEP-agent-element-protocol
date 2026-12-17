//! Optional `wasm-kernel` Base Node host runtime for loading and executing the five signed,
//! digest-pinned AEP 2.9 WebAssembly kernel components (`aep:admit`, `aep:envelope`, `aep:policy`,
//! `aep:ucm` and `aep:lattice`) under strict fuel, memory, table and stack limits from `base-node.json`.
//!
//! Private signing keys never enter any WebAssembly component; signing is strictly host-owned
//! through `aep:host/signer@2.9.0`. Any component trap, fuel exhaustion or resource limit violation
//! counts as DENY.

use crate::wasm_kernel_config::{WasmKernelConfig, WasmKernelLimits};
use aep_kernel_types::{AdmitResult, AdmitWall};
use aep_lattice_crypto::{mldsa65_sign_detached, mldsa65_verify_detached, SignKeypair};
use aep_ucm_receipt::node_id_for;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;
use wasmparser::{Validator, WasmFeatures};
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::{Config, Engine, ResourceLimiter, Store, Trap};
use wasmtime_wasi::cli::{WasiCli, WasiCliView as _};
use wasmtime_wasi::random::WasiRandom;
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};

/// Generated host bindings for `aep:admit@2.9.0`.
#[allow(clippy::all)]
pub mod admit_world {
    wasmtime::component::bindgen!({
        world: "admit",
        path: "../../AEP-Components/wit/admit",
    });
}

/// Generated host bindings for `aep:envelope@2.9.0`.
#[allow(clippy::all)]
pub mod envelope_world {
    wasmtime::component::bindgen!({
        world: "envelope",
        path: "../../AEP-Components/wit/envelope",
    });
}

/// Generated host bindings for `aep:policy@2.9.0`.
#[allow(clippy::all)]
pub mod policy_world {
    wasmtime::component::bindgen!({
        world: "policy",
        path: "../../AEP-Components/wit/policy",
    });
}

/// Generated host bindings for `aep:ucm@2.9.0`.
#[allow(clippy::all)]
pub mod ucm_world {
    wasmtime::component::bindgen!({
        world: "ucm",
        path: "../../AEP-Components/wit/ucm",
    });
}

/// Generated host bindings for `aep:lattice@2.9.0`.
#[allow(clippy::all)]
pub mod lattice_world {
    wasmtime::component::bindgen!({
        world: "lattice",
        path: "../../AEP-Components/wit/lattice",
    });
}

/// Minimal non-filesystem, non-socket WASI Preview 2 interfaces permitted when Rust `std`
/// links a `wasm32-wasip2` cdylib. Every `wasi:filesystem/*` and `wasi:sockets/*` import
/// is strictly forbidden.
const ALLOWED_BASE_WASI_IMPORTS: &[&str] = &[
    "wasi:cli/environment@0.2.",
    "wasi:cli/exit@0.2.",
    "wasi:cli/stdin@0.2.",
    "wasi:cli/stdout@0.2.",
    "wasi:cli/stderr@0.2.",
    "wasi:cli/terminal-input@0.2.",
    "wasi:cli/terminal-output@0.2.",
    "wasi:cli/terminal-stdin@0.2.",
    "wasi:cli/terminal-stdout@0.2.",
    "wasi:cli/terminal-stderr@0.2.",
    "wasi:clocks/monotonic-clock@0.2.",
    "wasi:clocks/wall-clock@0.2.",
    "wasi:io/error@0.2.",
    "wasi:io/poll@0.2.",
    "wasi:io/streams@0.2.",
    "wasi:random/insecure-seed@0.2.",
    "wasi:random/insecure@0.2.",
    "wasi:random/random@0.2.",
];

/// The five AEP 2.9 pure kernel component kinds loadable by the Base Node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum KernelComponentKind {
    Admit,
    Envelope,
    Policy,
    Ucm,
    Lattice,
}

impl KernelComponentKind {
    pub const ALL: [Self; 5] = [
        Self::Admit,
        Self::Envelope,
        Self::Policy,
        Self::Ucm,
        Self::Lattice,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Admit => "admit",
            Self::Envelope => "envelope",
            Self::Policy => "policy",
            Self::Ucm => "ucm",
            Self::Lattice => "lattice",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "admit" => Some(Self::Admit),
            "envelope" => Some(Self::Envelope),
            "policy" => Some(Self::Policy),
            "ucm" => Some(Self::Ucm),
            "lattice" => Some(Self::Lattice),
            _ => None,
        }
    }

    pub fn required_export(self) -> &'static str {
        match self {
            Self::Admit => "aep:admit/gate@2.9.0",
            Self::Envelope => "aep:envelope/collector@2.9.0",
            Self::Policy => "aep:policy/evaluator@2.9.0",
            Self::Ucm => "aep:ucm/engine@2.9.0",
            Self::Lattice => "aep:lattice/verifier@2.9.0",
        }
    }

    pub fn allowed_host_imports(self) -> &'static [&'static str] {
        match self {
            Self::Admit => &["aep:host/clock@2.9.0", "aep:host/policy-source@2.9.0"],
            Self::Envelope => &["aep:host/clock@2.9.0"],
            Self::Policy => &[],
            Self::Ucm => &["aep:host/signer@2.9.0", "aep:host/tzdb@2.9.0"],
            Self::Lattice => &["aep:host/keys@2.9.0"],
        }
    }
}

#[derive(Debug, Error)]
pub enum WasmKernelError {
    #[error("wasm-kernel is disabled in base-node.json (native kernel remains default)")]
    Disabled,
    #[error("unknown kernel component name `{0}`")]
    UnknownComponent(String),
    #[error("unsafe component path `{0}` escapes components directory")]
    PathTraversal(String),
    #[error("read {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("missing pinned SHA-256 digest for component `{0}` in base-node.json")]
    MissingDigestPin(String),
    #[error("invalid pinned SHA-256 digest for component `{component}`: {detail}")]
    InvalidDigestPin { component: String, detail: String },
    #[error(
        "SHA-256 digest mismatch for component `{component}` (expected {expected}, got {actual})"
    )]
    DigestMismatch {
        component: String,
        expected: String,
        actual: String,
    },
    #[error("no trusted ML-DSA-65 signing keys configured in base-node.json")]
    NoTrustedSigningKeys,
    #[error("invalid trusted ML-DSA-65 signing key in base-node.json: {0}")]
    InvalidTrustedKey(String),
    #[error("missing ML-DSA-65 signature file `{path}` for component `{component}`")]
    MissingSignature { component: String, path: String },
    #[error("ML-DSA-65 signature verification failed for component `{component}`: {detail}")]
    InvalidSignature { component: String, detail: String },
    #[error("invalid WebAssembly component `{component}`: {detail}")]
    InvalidComponent { component: String, detail: String },
    #[error("forbidden component import `{import}` in `{component}` refused by strict allowlist")]
    ForbiddenImport { component: String, import: String },
    #[error("missing required WIT export `{export}` in `{component}`")]
    MissingExport { component: String, export: String },
    #[error("wasmtime runtime error: {0}")]
    Runtime(String),
    #[error("component `{0}` is not loaded")]
    ComponentNotLoaded(String),
}

/// Host-owned ML-DSA-65 signing key wrapper. Private key bytes never leave this native struct.
#[derive(Clone)]
pub struct HostSigner {
    keypair: SignKeypair,
    public_key_hex: String,
    node_id: String,
}

impl HostSigner {
    pub fn from_keypair(keypair: SignKeypair) -> Self {
        let public_key_hex = hex::encode(&keypair.public);
        let node_id = node_id_for(&public_key_hex);
        Self {
            keypair,
            public_key_hex,
            node_id,
        }
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn public_key_hex(&self) -> &str {
        &self.public_key_hex
    }

    pub fn sign_receipt_hex(&self, payload: &[u8]) -> Result<String, String> {
        let sig = mldsa65_sign_detached(payload, &self.keypair).map_err(|e| e.to_string())?;
        Ok(hex::encode(sig))
    }
}

/// Compute lowercase SHA-256 hex digest of raw bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Constant-time byte slice equality for digest comparisons.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Sign raw component bytes with an ML-DSA-65 keypair, returning `(sha256_hex, detached_sig_bytes)`.
pub fn sign_component_bytes(
    wasm_bytes: &[u8],
    signer: &SignKeypair,
) -> Result<(String, Vec<u8>), WasmKernelError> {
    let digest = sha256_hex(wasm_bytes);
    let sig = mldsa65_sign_detached(wasm_bytes, signer)
        .map_err(|e| WasmKernelError::Runtime(format!("sign component failed: {e}")))?;
    Ok((digest, sig))
}

/// Per-store Wasmtime resource limiter enforcing memory and table caps from `base-node.json`.
struct KernelResourceLimiter {
    max_memory_bytes: usize,
    max_table_elements: usize,
}

impl ResourceLimiter for KernelResourceLimiter {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if let Some(max) = maximum {
            if desired > max {
                return Ok(false);
            }
        }
        Ok(desired <= self.max_memory_bytes)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if let Some(max) = maximum {
            if desired > max {
                return Ok(false);
            }
        }
        Ok(desired <= self.max_table_elements)
    }
}

struct KernelHostState {
    table: ResourceTable,
    wasi: WasiCtx,
    limiter: KernelResourceLimiter,
    now_ms: i64,
    now_rfc3339: String,
    policies: Arc<BTreeMap<String, String>>,
    signer: Option<HostSigner>,
    issued_at: String,
    public_keys: Arc<BTreeMap<String, Vec<u8>>>,
}

impl KernelHostState {
    fn new(
        limits: &WasmKernelLimits,
        now_ms: i64,
        now_rfc3339: impl Into<String>,
        policies: Arc<BTreeMap<String, String>>,
        signer: Option<HostSigner>,
        issued_at: impl Into<String>,
        public_keys: Arc<BTreeMap<String, Vec<u8>>>,
    ) -> Self {
        Self {
            table: ResourceTable::new(),
            wasi: WasiCtx::builder().build(),
            limiter: KernelResourceLimiter {
                max_memory_bytes: limits.max_memory_bytes,
                max_table_elements: limits.max_table_elements,
            },
            now_ms,
            now_rfc3339: now_rfc3339.into(),
            policies,
            signer,
            issued_at: issued_at.into(),
            public_keys,
        }
    }
}

impl WasiView for KernelHostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl admit_world::aep::host::clock::Host for KernelHostState {
    fn now_ms(&mut self) -> i64 {
        self.now_ms
    }

    fn now_rfc3339(&mut self) -> String {
        self.now_rfc3339.clone()
    }
}

impl admit_world::aep::host::policy_source::Host for KernelHostState {
    fn get_policy(&mut self, name: String) -> Option<String> {
        self.policies.get(&name).cloned()
    }
}

impl envelope_world::aep::host::clock::Host for KernelHostState {
    fn now_ms(&mut self) -> i64 {
        self.now_ms
    }

    fn now_rfc3339(&mut self) -> String {
        self.now_rfc3339.clone()
    }
}

impl ucm_world::aep::host::signer::Host for KernelHostState {
    fn identity(&mut self) -> Result<ucm_world::aep::host::signer::SignerIdentity, String> {
        let signer = self
            .signer
            .as_ref()
            .ok_or_else(|| "host signer not configured".to_string())?;
        Ok(ucm_world::aep::host::signer::SignerIdentity {
            node_id: signer.node_id().to_string(),
            public_key_hex: signer.public_key_hex().to_string(),
            issued_at: self.issued_at.clone(),
        })
    }

    fn sign_receipt(&mut self, payload: Vec<u8>) -> Result<String, String> {
        let signer = self
            .signer
            .as_ref()
            .ok_or_else(|| "host signer not configured".to_string())?;
        signer.sign_receipt_hex(&payload)
    }
}

fn safe_iana_tz_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('/')
        && !name.contains("..")
        && !name.contains('\\')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+'))
}

impl ucm_world::aep::host::tzdb::Host for KernelHostState {
    fn version(&mut self) -> String {
        aep_ucm_core::time::tzdb_version().to_string()
    }

    fn get_tzif(&mut self, iana_name: String) -> Option<Vec<u8>> {
        if !safe_iana_tz_name(&iana_name) {
            return None;
        }
        let mut bases = Vec::new();
        if let Ok(dir) = std::env::var("TZDIR") {
            bases.push(PathBuf::from(dir));
        }
        bases.push(PathBuf::from("/usr/share/zoneinfo"));
        for base in bases {
            let path = base.join(&iana_name);
            if let Ok(bytes) = std::fs::read(&path) {
                if bytes.starts_with(b"TZif") {
                    return Some(bytes);
                }
            }
        }
        None
    }
}

impl lattice_world::aep::host::keys::Host for KernelHostState {
    fn get_public_key(&mut self, key_id: String) -> Option<Vec<u8>> {
        self.public_keys.get(&key_id).cloned()
    }
}

fn import_is_allowed(kind: KernelComponentKind, import_name: &str) -> bool {
    if import_name.starts_with("wasi:filesystem") || import_name.starts_with("wasi:sockets") {
        return false;
    }
    if kind.allowed_host_imports().contains(&import_name) {
        return true;
    }
    ALLOWED_BASE_WASI_IMPORTS
        .iter()
        .any(|prefix| import_name.starts_with(prefix))
}

fn add_restricted_wasi_sync<T: WasiView>(linker: &mut Linker<T>) -> Result<(), WasmKernelError> {
    use wasmtime_wasi::p2::bindings::{cli, random};

    wasmtime_wasi::p2::add_to_linker_proxy_interfaces_sync(linker)
        .map_err(|e| WasmKernelError::Runtime(e.to_string()))?;
    random::insecure::add_to_linker::<T, WasiRandom>(linker, |t| t.ctx().ctx.random())
        .map_err(|e| WasmKernelError::Runtime(e.to_string()))?;
    random::insecure_seed::add_to_linker::<T, WasiRandom>(linker, |t| t.ctx().ctx.random())
        .map_err(|e| WasmKernelError::Runtime(e.to_string()))?;
    cli::environment::add_to_linker::<T, WasiCli>(linker, T::cli)
        .map_err(|e| WasmKernelError::Runtime(e.to_string()))?;
    cli::exit::add_to_linker::<T, WasiCli>(linker, T::cli)
        .map_err(|e| WasmKernelError::Runtime(e.to_string()))?;
    cli::terminal_input::add_to_linker::<T, WasiCli>(linker, T::cli)
        .map_err(|e| WasmKernelError::Runtime(e.to_string()))?;
    cli::terminal_output::add_to_linker::<T, WasiCli>(linker, T::cli)
        .map_err(|e| WasmKernelError::Runtime(e.to_string()))?;
    cli::terminal_stdin::add_to_linker::<T, WasiCli>(linker, T::cli)
        .map_err(|e| WasmKernelError::Runtime(e.to_string()))?;
    cli::terminal_stdout::add_to_linker::<T, WasiCli>(linker, T::cli)
        .map_err(|e| WasmKernelError::Runtime(e.to_string()))?;
    cli::terminal_stderr::add_to_linker::<T, WasiCli>(linker, T::cli)
        .map_err(|e| WasmKernelError::Runtime(e.to_string()))?;
    Ok(())
}

fn decode_signature_file(raw: &[u8]) -> Result<Vec<u8>, String> {
    let trimmed = std::str::from_utf8(raw).ok().map(str::trim);
    if let Some(text) = trimmed {
        if !text.is_empty()
            && text.len().is_multiple_of(2)
            && text.bytes().all(|b| b.is_ascii_hexdigit())
        {
            if let Ok(decoded) = hex::decode(text) {
                return Ok(decoded);
            }
        }
    }
    if raw.is_empty() {
        return Err("signature file is empty".to_string());
    }
    Ok(raw.to_vec())
}

fn parse_trusted_keys(hex_keys: &[String]) -> Result<Vec<Vec<u8>>, WasmKernelError> {
    if hex_keys.is_empty() {
        return Err(WasmKernelError::NoTrustedSigningKeys);
    }
    let mut keys = Vec::with_capacity(hex_keys.len());
    for raw in hex_keys {
        let decoded = hex::decode(raw.trim())
            .map_err(|e| WasmKernelError::InvalidTrustedKey(e.to_string()))?;
        if decoded.is_empty() {
            return Err(WasmKernelError::InvalidTrustedKey(
                "empty public key".to_string(),
            ));
        }
        keys.push(decoded);
    }
    Ok(keys)
}

fn resolve_confined_file(base: &Path, file_name: &str) -> Result<PathBuf, WasmKernelError> {
    if file_name.contains('/') || file_name.contains('\\') || file_name.contains("..") {
        return Err(WasmKernelError::PathTraversal(file_name.to_string()));
    }
    let base_canon = std::fs::canonicalize(base).map_err(|source| WasmKernelError::Read {
        path: base.display().to_string(),
        source,
    })?;
    let candidate = base_canon.join(file_name);
    let canon = std::fs::canonicalize(&candidate).map_err(|source| WasmKernelError::Read {
        path: candidate.display().to_string(),
        source,
    })?;
    if !canon.starts_with(&base_canon) {
        return Err(WasmKernelError::PathTraversal(canon.display().to_string()));
    }
    Ok(canon)
}

/// Summary of one verified and loaded component.
#[derive(Debug, Clone, Serialize)]
pub struct LoadedComponentInfo {
    pub kind: KernelComponentKind,
    pub sha256: String,
    pub size_bytes: usize,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
}

/// Summary returned by `BaseNodeWasmKernel::load_gap`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GapProfileResult {
    pub valid: bool,
    pub error: Option<String>,
    pub document_count: u32,
    pub permission_count: u32,
    pub canonical_json: Option<String>,
}

/// Summary returned by `BaseNodeWasmKernel::verify_lattice_*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LatticeVerifyResult {
    pub valid: bool,
    pub reason: Option<String>,
    pub frame_digest: Option<String>,
    pub kem_fingerprint: Option<String>,
}

/// Summary returned by `BaseNodeWasmKernel::collect_envelope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CollectedEnvelopeResult {
    pub verdict: AdmitResult,
    pub action_path: String,
    pub bridge_ts_ms: i64,
    pub evaluation_chain_json: String,
}

/// Base Node WebAssembly kernel host. Loads only SHA-256 pinned, ML-DSA-65 signed,
/// allowlist-verified components from `$AEP_DATA/components/`.
pub struct BaseNodeWasmKernel {
    engine: Engine,
    limits: WasmKernelLimits,
    components: BTreeMap<KernelComponentKind, Component>,
    inspections: BTreeMap<KernelComponentKind, LoadedComponentInfo>,
    extension_walls: BTreeMap<String, extensions::LoadedExtensionWall>,
    admit_pre: Option<admit_world::AdmitPre<KernelHostState>>,
    envelope_pre: Option<envelope_world::EnvelopePre<KernelHostState>>,
    policy_pre: Option<policy_world::PolicyPre<KernelHostState>>,
    lattice_pre: Option<lattice_world::LatticePre<KernelHostState>>,
    ucm_pre: Option<ucm_world::UcmPre<KernelHostState>>,
    signer: Option<HostSigner>,
    public_keys: Arc<BTreeMap<String, Vec<u8>>>,
    policies: Arc<BTreeMap<String, String>>,
}

impl BaseNodeWasmKernel {
    /// Create a deterministic Wasmtime engine configured with NaN canonicalization,
    /// no relaxed SIMD, threads compiled out, fuel metering and stack cap from `limits`.
    pub fn create_engine(limits: &WasmKernelLimits) -> Result<Engine, WasmKernelError> {
        let mut cfg = Config::new();
        cfg.wasm_component_model(true);
        cfg.cranelift_nan_canonicalization(true);
        cfg.wasm_relaxed_simd(false);
        cfg.consume_fuel(true);
        cfg.max_wasm_stack(limits.max_wasm_stack_bytes.max(64 * 1024));
        Engine::new(&cfg).map_err(|e| WasmKernelError::Runtime(e.to_string()))
    }

    /// Create an empty host instance with configured limits, optional host signer and public keys.
    pub fn new(
        limits: WasmKernelLimits,
        signer: Option<HostSigner>,
    ) -> Result<Self, WasmKernelError> {
        let engine = Self::create_engine(&limits)?;
        Ok(Self {
            engine,
            limits,
            components: BTreeMap::new(),
            inspections: BTreeMap::new(),
            extension_walls: BTreeMap::new(),
            admit_pre: None,
            envelope_pre: None,
            policy_pre: None,
            lattice_pre: None,
            ucm_pre: None,
            signer,
            public_keys: Arc::new(BTreeMap::new()),
            policies: Arc::new(BTreeMap::new()),
        })
    }

    /// Load all components pinned in `cfg.pinned_digests` from `cfg.resolve_components_dir(data_dir)`
    /// after strict SHA-256, ML-DSA-65 signature and import allowlist verification.
    pub fn load_from_config(
        data_dir: &Path,
        cfg: &WasmKernelConfig,
        signer: Option<HostSigner>,
    ) -> Result<Self, WasmKernelError> {
        if !cfg.enabled {
            return Err(WasmKernelError::Disabled);
        }
        let mut host = Self::new(cfg.limits.clone(), signer)?;
        let dir = cfg.resolve_components_dir(data_dir);
        for name in cfg.pinned_digests.keys() {
            let kind = KernelComponentKind::from_name(name)
                .ok_or_else(|| WasmKernelError::UnknownComponent(name.clone()))?;
            host.load_component(&dir, kind, cfg)?;
        }
        if let Some(ext_reg) = &cfg.extensions_registry_dir {
            if !ext_reg.trim().is_empty() {
                let artifacts_dir = cfg.resolve_extensions_dir(data_dir);
                host.load_extension_walls_from_registry(
                    Path::new(ext_reg),
                    &artifacts_dir,
                    Some(cfg),
                )?;
            }
        }
        Ok(host)
    }

    /// Register a trusted public verifying key for `aep:host/keys@2.9.0`.
    /// Only public keys are accepted; private keys never enter this map.
    pub fn register_public_key(&mut self, key_id: impl Into<String>, public_key: Vec<u8>) {
        Arc::make_mut(&mut self.public_keys).insert(key_id.into(), public_key);
    }

    /// Register a host policy document for `aep:host/policy-source@2.9.0`.
    pub fn register_policy(&mut self, name: impl Into<String>, body: impl Into<String>) {
        Arc::make_mut(&mut self.policies).insert(name.into(), body.into());
    }

    /// Inspect metadata for a loaded component.
    pub fn loaded_info(&self, kind: KernelComponentKind) -> Option<&LoadedComponentInfo> {
        self.inspections.get(&kind)
    }

    /// Verify and load one component `<name>.wasm` + `<name>.wasm.sig` from `components_dir`.
    /// Refuses tampered, unsigned, untrusted-signer, invalid or over-importing components BEFORE load.
    pub fn load_component(
        &mut self,
        components_dir: &Path,
        kind: KernelComponentKind,
        cfg: &WasmKernelConfig,
    ) -> Result<LoadedComponentInfo, WasmKernelError> {
        let name = kind.name();
        let expected_pin = cfg
            .pinned_digests
            .get(name)
            .ok_or_else(|| WasmKernelError::MissingDigestPin(name.to_string()))?
            .trim()
            .to_ascii_lowercase();
        if expected_pin.len() != 64 || !expected_pin.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(WasmKernelError::InvalidDigestPin {
                component: name.to_string(),
                detail: "expected 64 lowercase hex characters".to_string(),
            });
        }
        let trusted_keys = parse_trusted_keys(&cfg.trusted_signing_keys)?;

        let wasm_file = format!("{name}.wasm");
        let sig_file = format!("{name}.wasm.sig");

        let wasm_path = resolve_confined_file(components_dir, &wasm_file)?;
        let wasm_bytes = std::fs::read(&wasm_path).map_err(|source| WasmKernelError::Read {
            path: wasm_path.display().to_string(),
            source,
        })?;

        // 1. Constant-time SHA-256 pin check BEFORE signature or compilation.
        let actual_digest = sha256_hex(&wasm_bytes);
        if !ct_eq(actual_digest.as_bytes(), expected_pin.as_bytes()) {
            return Err(WasmKernelError::DigestMismatch {
                component: name.to_string(),
                expected: expected_pin,
                actual: actual_digest,
            });
        }

        // 2. Mandatory ML-DSA-65 detached signature check against trusted keys BEFORE compilation.
        let sig_path = resolve_confined_file(components_dir, &sig_file).map_err(|_| {
            WasmKernelError::MissingSignature {
                component: name.to_string(),
                path: components_dir.join(&sig_file).display().to_string(),
            }
        })?;
        let sig_raw = std::fs::read(&sig_path).map_err(|source| WasmKernelError::Read {
            path: sig_path.display().to_string(),
            source,
        })?;
        let sig_bytes = decode_signature_file(&sig_raw).map_err(|detail| {
            WasmKernelError::InvalidSignature {
                component: name.to_string(),
                detail,
            }
        })?;

        let sig_ok = trusted_keys
            .iter()
            .any(|pk| mldsa65_verify_detached(&wasm_bytes, &sig_bytes, pk).is_ok());
        if !sig_ok {
            return Err(WasmKernelError::InvalidSignature {
                component: name.to_string(),
                detail: "signature does not verify under any trusted ML-DSA-65 key".to_string(),
            });
        }

        // 3. Static Wasm component validation + strict import allowlist + required export check.
        let mut features = WasmFeatures::WASM2;
        features.insert(WasmFeatures::COMPONENT_MODEL);
        features.remove(WasmFeatures::THREADS);
        features.remove(WasmFeatures::RELAXED_SIMD);
        let mut validator = Validator::new_with_features(features);
        validator
            .validate_all(&wasm_bytes)
            .map_err(|e| WasmKernelError::InvalidComponent {
                component: name.to_string(),
                detail: e.to_string(),
            })?;

        let component = Component::from_binary(&self.engine, &wasm_bytes).map_err(|e| {
            WasmKernelError::InvalidComponent {
                component: name.to_string(),
                detail: e.to_string(),
            }
        })?;

        let ty = component.component_type();
        let mut imports: Vec<String> = ty
            .imports(&self.engine)
            .map(|(n, _)| n.to_string())
            .collect();
        imports.sort();
        for imp in &imports {
            if !import_is_allowed(kind, imp) {
                return Err(WasmKernelError::ForbiddenImport {
                    component: name.to_string(),
                    import: imp.clone(),
                });
            }
        }

        let mut exports: Vec<String> = ty
            .exports(&self.engine)
            .map(|(n, _)| n.to_string())
            .collect();
        exports.sort();
        if !exports.iter().any(|e| e == kind.required_export()) {
            return Err(WasmKernelError::MissingExport {
                component: name.to_string(),
                export: kind.required_export().to_string(),
            });
        }

        let info = LoadedComponentInfo {
            kind,
            sha256: actual_digest,
            size_bytes: wasm_bytes.len(),
            imports,
            exports,
        };
        let mut linker = Linker::<KernelHostState>::new(&self.engine);
        add_restricted_wasi_sync(&mut linker)?;
        match kind {
            KernelComponentKind::Admit => {
                admit_world::Admit::add_to_linker::<_, wasmtime::component::HasSelf<_>>(
                    &mut linker,
                    |s| s,
                )
                .map_err(|e| WasmKernelError::Runtime(e.to_string()))?;
                let pre = linker
                    .instantiate_pre(&component)
                    .and_then(admit_world::AdmitPre::new)
                    .map_err(|e| WasmKernelError::Runtime(e.to_string()))?;
                self.admit_pre = Some(pre);
            }
            KernelComponentKind::Envelope => {
                envelope_world::Envelope::add_to_linker::<_, wasmtime::component::HasSelf<_>>(
                    &mut linker,
                    |s| s,
                )
                .map_err(|e| WasmKernelError::Runtime(e.to_string()))?;
                let pre = linker
                    .instantiate_pre(&component)
                    .and_then(envelope_world::EnvelopePre::new)
                    .map_err(|e| WasmKernelError::Runtime(e.to_string()))?;
                self.envelope_pre = Some(pre);
            }
            KernelComponentKind::Policy => {
                let pre = linker
                    .instantiate_pre(&component)
                    .and_then(policy_world::PolicyPre::new)
                    .map_err(|e| WasmKernelError::Runtime(e.to_string()))?;
                self.policy_pre = Some(pre);
            }
            KernelComponentKind::Lattice => {
                lattice_world::Lattice::add_to_linker::<_, wasmtime::component::HasSelf<_>>(
                    &mut linker,
                    |s| s,
                )
                .map_err(|e| WasmKernelError::Runtime(e.to_string()))?;
                let pre = linker
                    .instantiate_pre(&component)
                    .and_then(lattice_world::LatticePre::new)
                    .map_err(|e| WasmKernelError::Runtime(e.to_string()))?;
                self.lattice_pre = Some(pre);
            }
            KernelComponentKind::Ucm => {
                ucm_world::Ucm::add_to_linker::<_, wasmtime::component::HasSelf<_>>(
                    &mut linker,
                    |s| s,
                )
                .map_err(|e| WasmKernelError::Runtime(e.to_string()))?;
                let pre = linker
                    .instantiate_pre(&component)
                    .and_then(ucm_world::UcmPre::new)
                    .map_err(|e| WasmKernelError::Runtime(e.to_string()))?;
                self.ucm_pre = Some(pre);
            }
        }
        self.components.insert(kind, component);
        self.inspections.insert(kind, info.clone());
        Ok(info)
    }

    fn make_store(
        &self,
        now_ms: i64,
        now_rfc3339: &str,
        issued_at: &str,
    ) -> Result<Store<KernelHostState>, WasmKernelError> {
        let state = KernelHostState::new(
            &self.limits,
            now_ms,
            now_rfc3339,
            Arc::clone(&self.policies),
            self.signer.clone(),
            issued_at,
            Arc::clone(&self.public_keys),
        );
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limiter);
        store
            .set_fuel(self.limits.fuel_per_call)
            .map_err(|e| WasmKernelError::Runtime(e.to_string()))?;
        Ok(store)
    }

    fn trap_wall(store: &Store<KernelHostState>, err: &wasmtime::Error) -> AdmitWall {
        let out_of_fuel = err
            .downcast_ref::<Trap>()
            .is_some_and(|t| matches!(t, Trap::OutOfFuel))
            || store.get_fuel().ok() == Some(0);
        if out_of_fuel {
            AdmitWall::close(
                "wasm.kernel.fuel_exhausted",
                format!("wasm kernel component exhausted fuel budget: {err}"),
            )
        } else {
            AdmitWall::close(
                "wasm.kernel.trap",
                format!("wasm kernel component trapped: {err}"),
            )
        }
    }

    fn wit_verdict_to_admit_result(
        v: admit_world::exports::aep::admit::gate::Verdict,
    ) -> AdmitResult {
        if v.allow {
            AdmitResult::new(Vec::new(), Vec::new())
        } else {
            let closed: Vec<AdmitWall> = v
                .closed_walls
                .into_iter()
                .map(|w| AdmitWall::close(w.id, w.reason))
                .collect();
            if closed.is_empty() {
                AdmitResult::from_walls(&[AdmitWall::close(
                    "wasm.kernel.empty_deny",
                    "component returned allow = false with empty closed wall list",
                )])
            } else {
                AdmitResult::new(closed, Vec::new())
            }
        }
    }
}

mod extensions;
mod invoke;

pub use extensions::{
    extension_wall_world, ExtensionWallContract, ExtensionWallImplementation,
    ExtensionWallManifest, LoadedExtensionWallInfo, EXTENSION_WALL_EXPORT,
    REGISTRY_KIND_WASM_EXTENSION,
};
