//! Deterministic Wasmtime host, strict component import allowlist validator and
//! byte-for-byte differential verification harness for AEP 2.9 WebAssembly components.

pub mod admit_diff;
pub mod evidence_ledger_diff;
pub mod extra_diff;
pub mod ucm_diff;

use aep_lattice_crypto::{mldsa65_sign_detached, SignKeypair};
use aep_ucm_receipt::node_id_for;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::Path;
use thiserror::Error;
use wasmparser::{Validator, WasmFeatures};
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::{Config, Engine, Store};
use wasmtime_wasi::cli::{WasiCli, WasiCliView as _};
use wasmtime_wasi::random::WasiRandom;
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};

/// Generated host bindings for `aep:admit@2.9.0`.
#[allow(clippy::all)]
pub mod admit_world {
    wasmtime::component::bindgen!({
        world: "admit",
        path: "../../wit/admit",
    });
}

/// Generated host bindings for `aep:ucm@2.9.0`.
#[allow(clippy::all)]
pub mod ucm_world {
    wasmtime::component::bindgen!({
        world: "ucm",
        path: "../../wit/ucm",
    });
}

/// Generated host bindings for `aep:envelope@2.9.0`.
#[allow(clippy::all)]
pub mod envelope_world {
    wasmtime::component::bindgen!({
        world: "envelope",
        path: "../../wit/envelope",
    });
}

/// Generated host bindings for `aep:policy@2.9.0`.
#[allow(clippy::all)]
pub mod policy_world {
    wasmtime::component::bindgen!({
        world: "policy",
        path: "../../wit/policy",
    });
}

/// Generated host bindings for `aep:lattice@2.9.0`.
#[allow(clippy::all)]
pub mod lattice_world {
    wasmtime::component::bindgen!({
        world: "lattice",
        path: "../../wit/lattice",
    });
}

/// Generated host bindings for `aep:evidence-ledger@2.9.0`.
#[allow(clippy::all)]
pub mod evidence_ledger_world {
    wasmtime::component::bindgen!({
        world: "evidence-ledger",
        path: "../../wit/evidence-ledger",
    });
}

/// Fuel budget per WebAssembly call (deterministic ceiling against runaway loops).
pub const DEFAULT_CALL_FUEL: u64 = 200_000_000;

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

/// Component kinds validated by this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentKind {
    Admit,
    Envelope,
    Policy,
    Ucm,
    Lattice,
    EvidenceLedger,
}

impl ComponentKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Admit => "admit",
            Self::Envelope => "envelope",
            Self::Policy => "policy",
            Self::Ucm => "ucm",
            Self::Lattice => "lattice",
            Self::EvidenceLedger => "evidence-ledger",
        }
    }

    pub fn required_export(self) -> &'static str {
        match self {
            Self::Admit => "aep:admit/gate@2.9.0",
            Self::Envelope => "aep:envelope/collector@2.9.0",
            Self::Policy => "aep:policy/evaluator@2.9.0",
            Self::Ucm => "aep:ucm/engine@2.9.0",
            Self::Lattice => "aep:lattice/verifier@2.9.0",
            Self::EvidenceLedger => "aep:evidence-ledger/verifier@2.9.0",
        }
    }

    pub fn allowed_host_imports(self) -> &'static [&'static str] {
        match self {
            Self::Admit => &["aep:host/clock@2.9.0", "aep:host/policy-source@2.9.0"],
            Self::Envelope => &["aep:host/clock@2.9.0"],
            Self::Policy => &[],
            Self::Ucm => &["aep:host/signer@2.9.0", "aep:host/tzdb@2.9.0"],
            Self::Lattice => &["aep:host/keys@2.9.0"],
            Self::EvidenceLedger => &[],
        }
    }
}

#[derive(Debug, Error)]
pub enum HostError {
    #[error("read {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("wasm component validation failed: {0}")]
    InvalidComponent(String),
    #[error("forbidden component import `{0}` refused by strict allowlist")]
    ForbiddenImport(String),
    #[error("missing required component export `{0}`")]
    MissingExport(String),
    #[error("wasmtime error: {0}")]
    Runtime(String),
    #[error("differential mismatch in {suite}/{case}: {detail}")]
    Mismatch {
        suite: String,
        case: String,
        detail: String,
    },
    #[error("vector load error: {0}")]
    Vector(String),
}

/// Summary produced by validating one WebAssembly component binary.
#[derive(Debug, Clone, Serialize)]
pub struct ComponentInspection {
    pub kind: String,
    pub size_bytes: usize,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
}

/// Create the deterministic Wasmtime engine required for AEP kernel components:
/// NaN canonicalization enabled, WebAssembly threads compiled out (default-features = false),
/// relaxed SIMD disabled, Component Model enabled and deterministic fuel metering enabled.
pub fn create_deterministic_engine() -> Result<Engine, HostError> {
    let mut cfg = Config::new();
    cfg.wasm_component_model(true);
    cfg.cranelift_nan_canonicalization(true);
    cfg.wasm_relaxed_simd(false);
    cfg.consume_fuel(true);
    Engine::new(&cfg).map_err(|e| HostError::Runtime(e.to_string()))
}

fn import_is_allowed(kind: ComponentKind, import_name: &str) -> bool {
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

/// Validate raw component bytes with `wasmparser` and `wasmtime`, enforce the strict
/// import allowlist (zero `wasi:filesystem`, zero `wasi:sockets`, zero undeclared host
/// imports) and confirm the required WIT export is present.
pub fn validate_component_bytes(
    engine: &Engine,
    kind: ComponentKind,
    bytes: &[u8],
) -> Result<(Component, ComponentInspection), HostError> {
    let mut features = WasmFeatures::WASM2;
    features.insert(WasmFeatures::COMPONENT_MODEL);
    features.remove(WasmFeatures::THREADS);
    features.remove(WasmFeatures::RELAXED_SIMD);
    let mut validator = Validator::new_with_features(features);
    validator
        .validate_all(bytes)
        .map_err(|e| HostError::InvalidComponent(e.to_string()))?;

    let component = Component::from_binary(engine, bytes)
        .map_err(|e| HostError::InvalidComponent(e.to_string()))?;
    let ty = component.component_type();

    let mut imports: Vec<String> = ty.imports(engine).map(|(n, _)| n.to_string()).collect();
    imports.sort();
    for imp in &imports {
        if !import_is_allowed(kind, imp) {
            return Err(HostError::ForbiddenImport(imp.clone()));
        }
    }

    let mut exports: Vec<String> = ty.exports(engine).map(|(n, _)| n.to_string()).collect();
    exports.sort();
    if !exports.iter().any(|e| e == kind.required_export()) {
        return Err(HostError::MissingExport(kind.required_export().to_string()));
    }

    let inspection = ComponentInspection {
        kind: kind.name().to_string(),
        size_bytes: bytes.len(),
        imports,
        exports,
    };
    Ok((component, inspection))
}

pub fn load_and_validate_component(
    engine: &Engine,
    kind: ComponentKind,
    path: &Path,
) -> Result<(Component, ComponentInspection), HostError> {
    let bytes = std::fs::read(path).map_err(|source| HostError::Read {
        path: path.display().to_string(),
        source,
    })?;
    validate_component_bytes(engine, kind, &bytes)
}

/// Host state for `aep:admit@2.9.0`.
pub struct AdmitHostState {
    pub table: ResourceTable,
    pub wasi: WasiCtx,
    pub now_ms: i64,
    pub now_rfc3339: String,
    pub policies: BTreeMap<String, String>,
}

impl AdmitHostState {
    pub fn new(now_ms: i64, now_rfc3339: impl Into<String>) -> Self {
        Self {
            table: ResourceTable::new(),
            wasi: WasiCtx::builder().build(),
            now_ms,
            now_rfc3339: now_rfc3339.into(),
            policies: BTreeMap::new(),
        }
    }
}

impl WasiView for AdmitHostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl admit_world::aep::host::clock::Host for AdmitHostState {
    fn now_ms(&mut self) -> i64 {
        self.now_ms
    }

    fn now_rfc3339(&mut self) -> String {
        self.now_rfc3339.clone()
    }
}

impl admit_world::aep::host::policy_source::Host for AdmitHostState {
    fn get_policy(&mut self, name: String) -> Option<String> {
        self.policies.get(&name).cloned()
    }
}

/// Host state for `aep:ucm@2.9.0`. Holds the private ML-DSA-65 signing key strictly on the host.
pub struct UcmHostState {
    pub table: ResourceTable,
    pub wasi: WasiCtx,
    pub signer_key: SignKeypair,
    pub node_id: String,
    pub public_hex: String,
    pub issued_at: String,
}

impl UcmHostState {
    pub fn new(signer_key: SignKeypair, issued_at: impl Into<String>) -> Self {
        let public_hex = hex::encode(&signer_key.public);
        let node_id = node_id_for(&public_hex);
        Self {
            table: ResourceTable::new(),
            wasi: WasiCtx::builder().build(),
            signer_key,
            node_id,
            public_hex,
            issued_at: issued_at.into(),
        }
    }
}

impl WasiView for UcmHostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl ucm_world::aep::host::signer::Host for UcmHostState {
    fn identity(&mut self) -> Result<ucm_world::aep::host::signer::SignerIdentity, String> {
        Ok(ucm_world::aep::host::signer::SignerIdentity {
            node_id: self.node_id.clone(),
            public_key_hex: self.public_hex.clone(),
            issued_at: self.issued_at.clone(),
        })
    }

    fn sign_receipt(&mut self, payload: Vec<u8>) -> Result<String, String> {
        let sig = mldsa65_sign_detached(&payload, &self.signer_key).map_err(|e| e.to_string())?;
        Ok(hex::encode(sig))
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

impl ucm_world::aep::host::tzdb::Host for UcmHostState {
    fn version(&mut self) -> String {
        aep_ucm_core::time::tzdb_version().to_string()
    }

    fn get_tzif(&mut self, iana_name: String) -> Option<Vec<u8>> {
        if !safe_iana_tz_name(&iana_name) {
            return None;
        }
        let mut bases = Vec::new();
        if let Ok(dir) = std::env::var("TZDIR") {
            bases.push(std::path::PathBuf::from(dir));
        }
        bases.push(std::path::PathBuf::from("/usr/share/zoneinfo"));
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

/// Register ONLY non-filesystem, non-socket WASI Preview 2 runtime interfaces on `linker`.
/// `wasi:filesystem/*` and `wasi:sockets/*` are intentionally never added to the linker.
fn add_restricted_wasi_sync<T: WasiView>(linker: &mut Linker<T>) -> Result<(), HostError> {
    use wasmtime_wasi::p2::bindings::{cli, random};

    wasmtime_wasi::p2::add_to_linker_proxy_interfaces_sync(linker)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    random::insecure::add_to_linker::<T, WasiRandom>(linker, |t| t.ctx().ctx.random())
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    random::insecure_seed::add_to_linker::<T, WasiRandom>(linker, |t| t.ctx().ctx.random())
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    cli::environment::add_to_linker::<T, WasiCli>(linker, T::cli)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    cli::exit::add_to_linker::<T, WasiCli>(linker, T::cli)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    cli::terminal_input::add_to_linker::<T, WasiCli>(linker, T::cli)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    cli::terminal_output::add_to_linker::<T, WasiCli>(linker, T::cli)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    cli::terminal_stdin::add_to_linker::<T, WasiCli>(linker, T::cli)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    cli::terminal_stdout::add_to_linker::<T, WasiCli>(linker, T::cli)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    cli::terminal_stderr::add_to_linker::<T, WasiCli>(linker, T::cli)
        .map_err(|e| HostError::Runtime(e.to_string()))?;
    Ok(())
}

/// Build the strict linker for `aep:admit@2.9.0`. Refuses any undeclared import.
pub fn create_admit_linker(engine: &Engine) -> Result<Linker<AdmitHostState>, HostError> {
    let mut linker = Linker::<AdmitHostState>::new(engine);
    add_restricted_wasi_sync(&mut linker)?;
    admit_world::Admit::add_to_linker::<AdmitHostState, wasmtime::component::HasSelf<AdmitHostState>>(
        &mut linker,
        |s| s,
    )
    .map_err(|e| HostError::Runtime(e.to_string()))?;
    Ok(linker)
}

/// Host state for `aep:envelope@2.9.0`.
pub struct EnvelopeHostState {
    pub table: ResourceTable,
    pub wasi: WasiCtx,
    pub now_ms: i64,
    pub now_rfc3339: String,
}

impl EnvelopeHostState {
    pub fn new(now_ms: i64, now_rfc3339: impl Into<String>) -> Self {
        Self {
            table: ResourceTable::new(),
            wasi: WasiCtx::builder().build(),
            now_ms,
            now_rfc3339: now_rfc3339.into(),
        }
    }
}

impl WasiView for EnvelopeHostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl envelope_world::aep::host::clock::Host for EnvelopeHostState {
    fn now_ms(&mut self) -> i64 {
        self.now_ms
    }

    fn now_rfc3339(&mut self) -> String {
        self.now_rfc3339.clone()
    }
}

/// Host state for `aep:policy@2.9.0` (imports zero host capabilities).
pub struct PolicyHostState {
    pub table: ResourceTable,
    pub wasi: WasiCtx,
}

impl PolicyHostState {
    pub fn new() -> Self {
        Self {
            table: ResourceTable::new(),
            wasi: WasiCtx::builder().build(),
        }
    }
}

impl Default for PolicyHostState {
    fn default() -> Self {
        Self::new()
    }
}

impl WasiView for PolicyHostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

/// Host state for `aep:lattice@2.9.0` (public keys only; zero private keys).
pub struct LatticeHostState {
    pub table: ResourceTable,
    pub wasi: WasiCtx,
    pub public_keys: BTreeMap<String, Vec<u8>>,
}

impl LatticeHostState {
    pub fn new() -> Self {
        Self {
            table: ResourceTable::new(),
            wasi: WasiCtx::builder().build(),
            public_keys: BTreeMap::new(),
        }
    }

    pub fn register_public_key(&mut self, key_id: impl Into<String>, public_key: Vec<u8>) {
        self.public_keys.insert(key_id.into(), public_key);
    }
}

impl Default for LatticeHostState {
    fn default() -> Self {
        Self::new()
    }
}

impl WasiView for LatticeHostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl lattice_world::aep::host::keys::Host for LatticeHostState {
    fn get_public_key(&mut self, key_id: String) -> Option<Vec<u8>> {
        self.public_keys.get(&key_id).cloned()
    }
}

/// Build the strict linker for `aep:ucm@2.9.0`. Refuses any undeclared import.
pub fn create_ucm_linker(engine: &Engine) -> Result<Linker<UcmHostState>, HostError> {
    let mut linker = Linker::<UcmHostState>::new(engine);
    add_restricted_wasi_sync(&mut linker)?;
    ucm_world::Ucm::add_to_linker::<UcmHostState, wasmtime::component::HasSelf<UcmHostState>>(
        &mut linker,
        |s| s,
    )
    .map_err(|e| HostError::Runtime(e.to_string()))?;
    Ok(linker)
}

/// Build the strict linker for `aep:envelope@2.9.0`. Refuses any undeclared import.
pub fn create_envelope_linker(engine: &Engine) -> Result<Linker<EnvelopeHostState>, HostError> {
    let mut linker = Linker::<EnvelopeHostState>::new(engine);
    add_restricted_wasi_sync(&mut linker)?;
    envelope_world::Envelope::add_to_linker::<
        EnvelopeHostState,
        wasmtime::component::HasSelf<EnvelopeHostState>,
    >(&mut linker, |s| s)
    .map_err(|e| HostError::Runtime(e.to_string()))?;
    Ok(linker)
}

/// Build the strict linker for `aep:policy@2.9.0`. Refuses any undeclared import.
pub fn create_policy_linker(engine: &Engine) -> Result<Linker<PolicyHostState>, HostError> {
    let mut linker = Linker::<PolicyHostState>::new(engine);
    add_restricted_wasi_sync(&mut linker)?;
    Ok(linker)
}

/// Build the strict linker for `aep:lattice@2.9.0`. Refuses any undeclared import.
pub fn create_lattice_linker(engine: &Engine) -> Result<Linker<LatticeHostState>, HostError> {
    let mut linker = Linker::<LatticeHostState>::new(engine);
    add_restricted_wasi_sync(&mut linker)?;
    lattice_world::Lattice::add_to_linker::<
        LatticeHostState,
        wasmtime::component::HasSelf<LatticeHostState>,
    >(&mut linker, |s| s)
    .map_err(|e| HostError::Runtime(e.to_string()))?;
    Ok(linker)
}

/// Synthesize a minimal valid WebAssembly Component importing `forbidden_import` (such as
/// `wasi:filesystem/types@0.2.0` or `wasi:sockets/tcp@0.2.0`) to prove that both static
/// allowlist inspection and the Wasmtime host linker refuse it.
fn build_forbidden_import_component(forbidden_import: &str) -> Vec<u8> {
    use wasm_encoder::{
        Component as EncComponent, ComponentTypeRef, ComponentTypeSection, InstanceType,
    };

    let mut comp = EncComponent::new();
    let mut inst = InstanceType::new();
    inst.ty()
        .function()
        .params(std::iter::empty::<(&str, wasm_encoder::ComponentValType)>())
        .result(None);
    inst.export("probe", ComponentTypeRef::Func(0));
    let mut types = ComponentTypeSection::new();
    types.instance(&inst);
    comp.section(&types);
    let mut imports = wasm_encoder::ComponentImportSection::new();
    imports.import(forbidden_import, ComponentTypeRef::Instance(0));
    comp.section(&imports);
    comp.finish()
}

/// Prove that both `validate_component_bytes` and the strict Wasmtime `Linker` refuse
/// components importing `wasi:filesystem`, `wasi:sockets` or an undeclared custom interface.
pub fn prove_strict_allowlist_refusals(engine: &Engine) -> Result<usize, HostError> {
    let forbidden = [
        "wasi:filesystem/types@0.2.0",
        "wasi:filesystem/preopens@0.2.0",
        "wasi:sockets/tcp@0.2.0",
        "wasi:sockets/network@0.2.0",
        "evil:exfil/channel@0.1.0",
    ];
    let admit_linker = create_admit_linker(engine)?;
    let ucm_linker = create_ucm_linker(engine)?;

    for name in forbidden {
        let bytes = build_forbidden_import_component(name);
        match validate_component_bytes(engine, ComponentKind::Admit, &bytes) {
            Err(HostError::ForbiddenImport(got)) if got == name => {}
            other => {
                return Err(HostError::Mismatch {
                    suite: "allowlist".into(),
                    case: name.into(),
                    detail: format!("admit static validator did not refuse {name}: {other:?}"),
                });
            }
        }
        match validate_component_bytes(engine, ComponentKind::Ucm, &bytes) {
            Err(HostError::ForbiddenImport(got)) if got == name => {}
            other => {
                return Err(HostError::Mismatch {
                    suite: "allowlist".into(),
                    case: name.into(),
                    detail: format!("ucm static validator did not refuse {name}: {other:?}"),
                });
            }
        }
        let comp = Component::from_binary(engine, &bytes)
            .map_err(|e| HostError::InvalidComponent(e.to_string()))?;
        let mut admit_store = Store::new(engine, AdmitHostState::new(0, "2026-12-03T00:00:00Z"));
        admit_store
            .set_fuel(DEFAULT_CALL_FUEL)
            .map_err(|e| HostError::Runtime(e.to_string()))?;
        if admit_linker.instantiate(&mut admit_store, &comp).is_ok() {
            return Err(HostError::Mismatch {
                suite: "allowlist".into(),
                case: name.into(),
                detail: format!("admit linker unexpectedly instantiated forbidden import {name}"),
            });
        }
        let key = aep_lattice_crypto::generate_sign_keypair();
        let mut ucm_store = Store::new(engine, UcmHostState::new(key, "2026-12-03T00:00:00Z"));
        ucm_store
            .set_fuel(DEFAULT_CALL_FUEL)
            .map_err(|e| HostError::Runtime(e.to_string()))?;
        if ucm_linker.instantiate(&mut ucm_store, &comp).is_ok() {
            return Err(HostError::Mismatch {
                suite: "allowlist".into(),
                case: name.into(),
                detail: format!("ucm linker unexpectedly instantiated forbidden import {name}"),
            });
        }
    }
    Ok(forbidden.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_engine_and_strict_allowlist_refuse_forbidden_imports() {
        let engine = create_deterministic_engine().expect("deterministic engine");
        let checked = prove_strict_allowlist_refusals(&engine).expect("refusals");
        assert_eq!(checked, 5);
    }
}
