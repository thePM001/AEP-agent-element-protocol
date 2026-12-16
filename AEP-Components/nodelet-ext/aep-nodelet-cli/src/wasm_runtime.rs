//! Real bounded Wasmtime runtime execution for verified `.wasm` packs, signed `.nlab`
//! Baseplate bundles and compiled `wasm32-wasip2` `aep-nodelet-ext.wasm` guest components.

#![forbid(unsafe_code)]

use crate::manifest::{sha256_lower_hex, PackManifest, PackRegistry, MAX_FUEL_1M, MAX_PAGES_4MIB};
use crate::pack_nlab::{NLAB_SCHEMA, NLAB_SIGNATURE_DOMAIN};
use crate::CliError;
use aep_nodelet_ext::namespace::validate_third_party_namespace;
use aep_nodelet_ext::prelude::*;
use ml_dsa::{EncodedVerifyingKey, KeyInit, MlDsa65, Signature, Verifier, VerifyingKey};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use wasmtime::component::{Component, Linker as ComponentLinker, ResourceTable};
use wasmtime::{Config, Engine, Instance, Module, ResourceLimiter, Store};
use wasmtime_wasi::p2::bindings::sync::Command as WasiCommand;
use wasmtime_wasi::p2::pipe::{MemoryInputPipe, MemoryOutputPipe};
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};

#[derive(Clone, Debug)]
pub enum WasmArtifactSpec {
    ExtensionPack {
        manifest_path: PathBuf,
        wasm_path: PathBuf,
        pubkey_path: PathBuf,
    },
    NlabBundle {
        nlab_path: PathBuf,
        pubkey_path: PathBuf,
    },
}

struct BoundedWasmMemory {
    max_bytes: usize,
}

impl ResourceLimiter for BoundedWasmMemory {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool, wasmtime::Error> {
        let cap = maximum.map_or(self.max_bytes, |m| m.min(self.max_bytes));
        Ok(desired <= cap)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool, wasmtime::Error> {
        let cap = maximum.unwrap_or(10_000);
        Ok(desired <= cap)
    }
}

/// Verified core WebAssembly module bound to deterministic fuel and memory limits.
pub struct VerifiedWasmArtifact {
    pub namespace: String,
    pub verbs: Vec<String>,
    pub wasm_sha256: String,
    pub max_memory_pages: u32,
    pub max_fuel: u64,
    wasm_bytes: Vec<u8>,
    engine: Engine,
}

impl VerifiedWasmArtifact {
    /// Execute exported `evaluate(code: i32) -> i32` inside bounded Wasmtime.
    /// Returns `Ok(Some(rc))` when `evaluate` is exported or `Ok(None)` when the module
    /// validates and instantiates cleanly without a scalar `evaluate` export.
    pub fn invoke_evaluate(&self, code: i32) -> Result<Option<i32>, CliError> {
        let module = Module::from_binary(&self.engine, &self.wasm_bytes)
            .map_err(|e| CliError::Validation(format!("wasmtime module compile failed: {e}")))?;
        let max_bytes = (self.max_memory_pages as usize).saturating_mul(65_536);
        let mut store = Store::new(&self.engine, BoundedWasmMemory { max_bytes });
        store.limiter(|lim| lim);
        store
            .set_fuel(self.max_fuel)
            .map_err(|e| CliError::Validation(format!("wasmtime fuel config failed: {e}")))?;
        let instance = Instance::new(&mut store, &module, &[])
            .map_err(|e| CliError::Validation(format!("wasmtime instantiate failed: {e}")))?;
        let Ok(func) = instance.get_typed_func::<i32, i32>(&mut store, "evaluate") else {
            return Ok(None);
        };
        let rc = func.call(&mut store, code).map_err(|e| {
            CliError::Validation(format!("wasmtime evaluate trap or fuel exhaustion: {e}"))
        })?;
        Ok(Some(rc))
    }
}

fn parse_trusted_pubkey(path: &Path) -> Result<Vec<u8>, CliError> {
    let raw = fs::read(path)?;
    if raw.len() == 1952 {
        return Ok(raw);
    }
    let text = String::from_utf8(raw).map_err(|_| {
        CliError::Validation(format!(
            "trusted public key '{}' must be 1952 raw bytes or 3904 hex chars",
            path.display()
        ))
    })?;
    let decoded = hex::decode(text.trim()).map_err(|e| {
        CliError::Validation(format!("invalid hex public key '{}': {e}", path.display()))
    })?;
    if decoded.len() != 1952 {
        return Err(CliError::Validation(format!(
            "invalid ML-DSA-65 public key '{}': expected 1952 bytes, got {}",
            path.display(),
            decoded.len()
        )));
    }
    Ok(decoded)
}

fn build_bounded_engine() -> Result<Engine, CliError> {
    let mut cfg = Config::new();
    cfg.consume_fuel(true);
    cfg.max_wasm_stack(256 * 1024);
    cfg.cranelift_nan_canonicalization(true);
    Engine::new(&cfg)
        .map_err(|e| CliError::Validation(format!("failed to create wasmtime engine: {e}")))
}

/// Load and cryptographically verify either a signed `extension.gaplune` + `.wasm` pair
/// or a signed `.nlab` Baseplate tar bundle (DENY on miss).
pub fn load_verified_wasm_artifact(
    spec: &WasmArtifactSpec,
) -> Result<VerifiedWasmArtifact, CliError> {
    match spec {
        WasmArtifactSpec::ExtensionPack {
            manifest_path,
            wasm_path,
            pubkey_path,
        } => {
            let raw_manifest = fs::read_to_string(manifest_path)?;
            let manifest = PackManifest::parse_gaplune(&raw_manifest)
                .map_err(|e| CliError::Validation(e.to_string()))?;
            let wasm_bytes = fs::read(wasm_path)?;
            let pk = parse_trusted_pubkey(pubkey_path)?;
            let mut reg = PackRegistry::new();
            reg.trust_signer(&manifest.signer_id, pk);
            let verified = reg
                .verify_pack(&manifest, &wasm_bytes)
                .map_err(|e| CliError::Validation(e.to_string()))?;
            let ns = verified.manifest.namespace.clone().ok_or_else(|| {
                CliError::Validation("extension manifest missing namespace".into())
            })?;
            let verbs = verified.manifest.verbs.clone();
            if verbs.is_empty() {
                return Err(CliError::Validation(
                    "extension manifest declares zero verbs".to_string(),
                ));
            }
            let engine = build_bounded_engine()?;
            Ok(VerifiedWasmArtifact {
                namespace: ns,
                verbs,
                wasm_sha256: verified.manifest.wasm_sha256.clone(),
                max_memory_pages: verified.manifest.max_memory_pages.min(MAX_PAGES_4MIB),
                max_fuel: verified.manifest.max_fuel.min(MAX_FUEL_1M),
                wasm_bytes,
                engine,
            })
        }
        WasmArtifactSpec::NlabBundle {
            nlab_path,
            pubkey_path,
        } => load_and_verify_nlab_bundle(nlab_path, pubkey_path),
    }
}

fn read_ustar_entries(archive: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, CliError> {
    let mut out = BTreeMap::new();
    let mut offset = 0usize;
    while offset + 512 <= archive.len() {
        let header = &archive[offset..offset + 512];
        if header.iter().all(|&b| b == 0) {
            break;
        }
        let name_end = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = String::from_utf8(header[..name_end].to_vec())
            .map_err(|_| CliError::Validation("invalid UTF-8 tar entry name in .nlab".into()))?;
        let size_str = std::str::from_utf8(&header[124..136])
            .map_err(|_| CliError::Validation("invalid tar size header in .nlab".into()))?
            .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
        let size = usize::from_str_radix(size_str, 8).map_err(|_| {
            CliError::Validation(format!("invalid octal size in .nlab: {size_str}"))
        })?;
        let data_start = offset + 512;
        let data_end = data_start.saturating_add(size);
        if data_end > archive.len() {
            return Err(CliError::Validation(
                "truncated tar entry inside .nlab bundle".to_string(),
            ));
        }
        if out
            .insert(name.clone(), archive[data_start..data_end].to_vec())
            .is_some()
        {
            return Err(CliError::Validation(format!(
                "duplicate tar entry '{name}' in .nlab bundle"
            )));
        }
        let padded = size.div_ceil(512) * 512;
        offset = data_start.saturating_add(padded);
    }
    Ok(out)
}

fn parse_nlab_toml_field(toml_text: &str, key: &str) -> Option<String> {
    for line in toml_text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(key) {
            let rest = rest.trim_start();
            if let Some(val) = rest.strip_prefix('=') {
                let v = val.trim();
                if v.starts_with('"') && v.ends_with('"') && v.len() >= 2 {
                    return Some(v[1..v.len() - 1].to_string());
                }
            }
        }
    }
    None
}

fn parse_nlab_toml_string_array(toml_text: &str, key: &str) -> Vec<String> {
    for line in toml_text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(key) {
            let rest = rest.trim_start();
            if let Some(val) = rest.strip_prefix('=') {
                let v = val.trim();
                if v.starts_with('[') && v.ends_with(']') {
                    let inner = &v[1..v.len() - 1];
                    return inner
                        .split(',')
                        .map(|s| s.trim().trim_matches('"').to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                }
            }
        }
    }
    Vec::new()
}

fn load_and_verify_nlab_bundle(
    nlab_path: &Path,
    pubkey_path: &Path,
) -> Result<VerifiedWasmArtifact, CliError> {
    let raw = fs::read(nlab_path)?;
    let entries = read_ustar_entries(&raw)?;
    let manifest_bytes = entries
        .get("manifest.toml")
        .ok_or_else(|| CliError::Validation(".nlab bundle missing manifest.toml".into()))?;
    let wasm_bytes = entries
        .get("app.wasm")
        .ok_or_else(|| CliError::Validation(".nlab bundle missing app.wasm".into()))?;
    let sig_bytes = entries.get("signature.bin").ok_or_else(|| {
        CliError::Validation(".nlab bundle missing signature.bin (unsigned)".into())
    })?;

    let pk = parse_trusted_pubkey(pubkey_path)?;
    let vk_enc = EncodedVerifyingKey::<MlDsa65>::try_from(pk.as_slice())
        .map_err(|_| CliError::Validation("malformed ML-DSA-65 verifying key".into()))?;
    let vk: VerifyingKey<MlDsa65> = KeyInit::new(&vk_enc);
    let sig = Signature::<MlDsa65>::try_from(sig_bytes.as_slice())
        .map_err(|_| CliError::Validation("malformed ML-DSA-65 signature in .nlab".into()))?;

    let m_hash = Sha256::digest(manifest_bytes);
    let w_hash = Sha256::digest(wasm_bytes);
    let mut msg = Vec::with_capacity(NLAB_SIGNATURE_DOMAIN.len() + 64);
    msg.extend_from_slice(NLAB_SIGNATURE_DOMAIN);
    msg.extend_from_slice(&m_hash);
    msg.extend_from_slice(&w_hash);
    if vk.verify(&msg, &sig).is_err() {
        return Err(CliError::Validation(
            ".nlab ML-DSA-65 signature verification failed (DENY on miss)".to_string(),
        ));
    }

    let manifest_text = std::str::from_utf8(manifest_bytes)
        .map_err(|_| CliError::Validation(".nlab manifest.toml must be UTF-8".into()))?;
    let schema = parse_nlab_toml_field(manifest_text, "schema").unwrap_or_default();
    if schema != NLAB_SCHEMA {
        return Err(CliError::Validation(format!(
            ".nlab unsupported schema '{schema}' (expected '{NLAB_SCHEMA}')"
        )));
    }
    let namespace = parse_nlab_toml_field(manifest_text, "namespace")
        .ok_or_else(|| CliError::Validation(".nlab manifest missing [nodelet].namespace".into()))?;
    validate_third_party_namespace(&namespace).map_err(|e| CliError::Validation(e.to_string()))?;
    let verbs = parse_nlab_toml_string_array(manifest_text, "verbs");
    if verbs.is_empty() {
        return Err(CliError::Validation(
            ".nlab manifest declares zero nodelet verbs".to_string(),
        ));
    }

    let engine = build_bounded_engine()?;
    Ok(VerifiedWasmArtifact {
        namespace,
        verbs,
        wasm_sha256: sha256_lower_hex(wasm_bytes),
        max_memory_pages: MAX_PAGES_4MIB,
        max_fuel: MAX_FUEL_1M,
        wasm_bytes: wasm_bytes.clone(),
        engine,
    })
}

/// Build a governed `ComposedNodelet` backed by a verified WebAssembly artifact so
/// `aep-nodelet run --wasm/--nlab` dispatches real Wasmtime calls instead of the demo `greet` tool.
pub fn build_wasm_backed_nodelet(
    artifact: VerifiedWasmArtifact,
    host: &ReferenceHost,
) -> Result<ComposedNodelet, CliError> {
    let ns = artifact.namespace.clone();
    let verbs = artifact.verbs.clone();
    let wasm_sha = artifact.wasm_sha256.clone();
    let shared = Arc::new(artifact);

    let mut builder = Nodelet::try_new(&ns).map_err(|e| CliError::Validation(e.to_string()))?;

    for (idx, verb) in verbs.into_iter().enumerate() {
        let mut schema = BTreeMap::new();
        schema.insert("type".to_string(), JsonValue::Str("object".to_string()));
        schema.insert("additionalProperties".to_string(), JsonValue::Bool(true));

        let art_ref = Arc::clone(&shared);
        let verb_name = verb.clone();
        let sha_ref = wasm_sha.clone();
        let default_code = 200i32.saturating_add(idx as i32);

        let tool = RegisteredTool::new(
            verb,
            format!("Verified WebAssembly nodelet verb '{verb_name}'"),
            JsonValue::Object(schema),
            move |args, element_id, _| {
                let action_code = args
                    .get("action_code")
                    .and_then(|v| match v {
                        JsonValue::Int(i) => i32::try_from(*i).ok(),
                        _ => None,
                    })
                    .unwrap_or(default_code);
                let eval_rc = art_ref
                    .invoke_evaluate(action_code)
                    .map_err(|e| e.to_string())?;
                let mut out = BTreeMap::new();
                out.insert("__aep_inert_data".to_string(), JsonValue::Bool(true));
                out.insert("verb".to_string(), JsonValue::Str(verb_name.clone()));
                out.insert("wasm_sha256".to_string(), JsonValue::Str(sha_ref.clone()));
                out.insert("wasm_executed".to_string(), JsonValue::Bool(true));
                out.insert(
                    "wasm_evaluate_rc".to_string(),
                    match eval_rc {
                        Some(rc) => JsonValue::Int(i64::from(rc)),
                        None => JsonValue::Int(1),
                    },
                );
                out.insert(
                    "element_id".to_string(),
                    JsonValue::Str(element_id.to_string()),
                );
                Ok(VerbDispatchOutcome {
                    payload: JsonValue::Object(out),
                    marks_session_tainted: None,
                    wrap_output_as_inert: true,
                })
            },
        )
        .in_states(["ready"]);

        builder = builder.tool(tool);
    }

    builder
        .middleware(RateLimitMiddleware::new(32, 1_000))
        .middleware(SanitizeMiddleware::new(true))
        .middleware(AdmitWallMiddleware::new(|_| Ok(())))
        .middleware(EgressFilterMiddleware::new(false))
        .build(host)
        .map_err(|e| CliError::Validation(e.to_string()))
}

struct Wasip2GuestState {
    wasi: WasiCtx,
    table: ResourceTable,
    limiter: BoundedWasmMemory,
}

impl WasiView for Wasip2GuestState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Wasip2ExecutionResult {
    pub stdout: String,
    pub stderr: String,
    pub wasm_bytes: usize,
    pub fuel_consumed: u64,
    pub forbidden_imports_checked: usize,
}

/// Execute a compiled `wasm32-wasip2` `aep-nodelet-ext.wasm` command component directly inside
/// bounded Wasmtime with zero host filesystem and zero socket capabilities.
pub fn execute_wasip2_guest_component(
    wasm_path: &Path,
    args: &[&str],
    stdin_bytes: &[u8],
    max_fuel: u64,
) -> Result<Wasip2ExecutionResult, CliError> {
    let bytes = fs::read(wasm_path)?;
    let mut cfg = Config::new();
    cfg.wasm_component_model(true);
    cfg.consume_fuel(true);
    cfg.cranelift_nan_canonicalization(true);
    let engine = Engine::new(&cfg)
        .map_err(|e| CliError::Validation(format!("wasip2 engine init failed: {e}")))?;

    let component = Component::from_binary(&engine, &bytes)
        .map_err(|e| CliError::Validation(format!("wasip2 component load failed: {e}")))?;

    let mut import_count = 0usize;
    for (imp_name, _) in component.component_type().imports(&engine) {
        import_count = import_count.saturating_add(1);
        if imp_name.starts_with("wasi:filesystem") || imp_name.starts_with("wasi:sockets") {
            return Err(CliError::Validation(format!(
                "wasip2 guest denied (DENY on miss): forbidden host import '{imp_name}'"
            )));
        }
    }

    let mut linker: ComponentLinker<Wasip2GuestState> = ComponentLinker::new(&engine);
    wasmtime_wasi::p2::add_to_linker_sync(&mut linker)
        .map_err(|e| CliError::Validation(format!("wasip2 linker setup failed: {e}")))?;

    let stdout_pipe = MemoryOutputPipe::new(256 * 1024);
    let stderr_pipe = MemoryOutputPipe::new(64 * 1024);
    let stdin_pipe = MemoryInputPipe::new(stdin_bytes.to_vec());

    let mut cli_args: Vec<String> = vec!["aep-nodelet-ext.wasm".to_string()];
    cli_args.extend(args.iter().map(|s| (*s).to_string()));

    let wasi = WasiCtx::builder()
        .args(&cli_args)
        .stdin(stdin_pipe)
        .stdout(stdout_pipe.clone())
        .stderr(stderr_pipe.clone())
        .build();

    let mut store = Store::new(
        &engine,
        Wasip2GuestState {
            wasi,
            table: ResourceTable::new(),
            limiter: BoundedWasmMemory {
                max_bytes: 16 * 1024 * 1024,
            },
        },
    );
    store.limiter(|s| &mut s.limiter);
    store
        .set_fuel(max_fuel)
        .map_err(|e| CliError::Validation(format!("wasip2 fuel budget setup failed: {e}")))?;

    let command = WasiCommand::instantiate(&mut store, &component, &linker)
        .map_err(|e| CliError::Validation(format!("wasip2 component instantiate failed: {e}")))?;
    let run_res = command
        .wasi_cli_run()
        .call_run(&mut store)
        .map_err(|e| CliError::Validation(format!("wasip2 component trap: {e}")))?;
    if run_res.is_err() {
        return Err(CliError::Validation(
            "wasip2 component returned non-zero exit status".to_string(),
        ));
    }

    let remaining = store.get_fuel().unwrap_or(0);
    let fuel_consumed = max_fuel.saturating_sub(remaining);
    let stdout = String::from_utf8_lossy(&stdout_pipe.contents()).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_pipe.contents()).into_owned();

    Ok(Wasip2ExecutionResult {
        stdout,
        stderr,
        wasm_bytes: bytes.len(),
        fuel_consumed,
        forbidden_imports_checked: import_count,
    })
}
