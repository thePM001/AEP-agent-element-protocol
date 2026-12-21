//! Live Wasmtime host adapter executing mounted decrypted `.aep-cart` v2
//! `aep-pam.wasm` cartridges inside open-source AEP 2.9 without Baseplate.
//!
//! Enforces strict deterministic sandboxing (`DENY on miss`):
//! - Cranelift NaN canonicalization enabled
//! - Strict fuel, linear memory, table element and WASM stack limits
//! - Zero `wasi:filesystem/*`, `wasi:sockets/*` or host I/O imports (pre-validated with `wasmparser`
//!   and instantiated with an empty `Linker`)
//! - RAM-only decryption from `NLACART2` encrypted blobs with immediate `Zeroizing` drop.

#![forbid(unsafe_code)]

use crate::offline_epoch::unseal_encrypted_cartridge_v2_offline;
use crate::{
    CartridgeDockError, DockPamRequest, DockPamResponse, DockedCartridgeLease, DockedPamCartridge,
    PamDockVerb, PAM_ENTITLEMENT_REQUIRED_CODE, REQUIRED_FORENSIC_TABLE_BYTES,
};
use aep_lattice_crypto::v2::PQEncryptedCapsuleV2;
use aep_lattice_crypto::KemKeypair;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use wasmparser::{Parser, Payload, Validator, WasmFeatures};
use wasmtime::{Config, Engine, InstancePre, Linker, Module, ResourceLimiter, Store};

/// Default per-invocation Wasmtime fuel budget for a docked PAM cartridge.
pub const DEFAULT_PAM_WASM_MAX_FUEL: u64 = 2_000_000;
/// Default linear memory ceiling per PAM cartridge invocation (16 MiB).
pub const DEFAULT_PAM_WASM_MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;
/// Default table element ceiling per PAM cartridge invocation.
pub const DEFAULT_PAM_WASM_MAX_TABLE_ELEMENTS: usize = 1024;
/// Default WebAssembly execution stack ceiling (256 KiB).
pub const DEFAULT_PAM_WASM_MAX_STACK_BYTES: usize = 256 * 1024;
/// Maximum JSON request/response payload copied across WASM linear memory (256 KiB).
pub const MAX_PAM_WASM_IPC_BYTES: usize = 256 * 1024;

/// Hard resource bounds enforced on every Wasmtime PAM cartridge invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmtimePamLimits {
    pub max_fuel: u64,
    pub max_memory_bytes: usize,
    pub max_table_elements: usize,
    pub max_wasm_stack_bytes: usize,
}

impl Default for WasmtimePamLimits {
    fn default() -> Self {
        Self {
            max_fuel: DEFAULT_PAM_WASM_MAX_FUEL,
            max_memory_bytes: DEFAULT_PAM_WASM_MAX_MEMORY_BYTES,
            max_table_elements: DEFAULT_PAM_WASM_MAX_TABLE_ELEMENTS,
            max_wasm_stack_bytes: DEFAULT_PAM_WASM_MAX_STACK_BYTES,
        }
    }
}

/// Deterministic audit summary of a compiled WebAssembly PAM cartridge binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PamWasmAuditSummary {
    pub byte_len: usize,
    pub sha256_hex: String,
    pub import_count: usize,
    pub exports: Vec<String>,
    pub has_json_abi: bool,
    pub has_numeric_abi: bool,
}

/// Returns `true` when an import module or field attempts WASI filesystem, socket or host I/O.
pub fn is_forbidden_cartridge_import(module: &str, field: &str) -> bool {
    let m = module.trim().to_ascii_lowercase();
    let f = field.trim().to_ascii_lowercase();
    m.starts_with("wasi")
        || m.contains("filesystem")
        || m.contains("socket")
        || m.contains("env_io")
        || f.starts_with("fd_")
        || f.starts_with("path_")
        || f.starts_with("sock_")
        || f.starts_with("proc_")
        || f.starts_with("environ_")
        || f.starts_with("args_")
}

/// Validates WebAssembly structural integrity via `wasmparser` and refuses any WASI filesystem,
/// socket or host I/O import before Wasmtime compilation (`DENY on miss`).
pub fn audit_pam_wasm_binary(wasm_bytes: &[u8]) -> Result<PamWasmAuditSummary, CartridgeDockError> {
    if wasm_bytes.len() < 8 {
        return Err(CartridgeDockError::CartridgeExecutionFailed {
            detail: String::from("truncated WebAssembly binary (< 8 bytes)"),
        });
    }
    let features = WasmFeatures::WASM2;
    let mut validator = Validator::new_with_features(features);
    validator.validate_all(wasm_bytes).map_err(|e| {
        CartridgeDockError::CartridgeExecutionFailed {
            detail: format!("wasmparser validation failed: {e}"),
        }
    })?;

    let import_count = 0usize;
    let mut exports: Vec<String> = Vec::new();
    for payload in Parser::new(0).parse_all(wasm_bytes) {
        let payload = payload.map_err(|e| CartridgeDockError::CartridgeExecutionFailed {
            detail: format!("wasmparser section decode failed: {e}"),
        })?;
        match payload {
            Payload::ImportSection(reader) => {
                if let Some(import) = reader.into_imports().next() {
                    let import =
                        import.map_err(|e| CartridgeDockError::CartridgeExecutionFailed {
                            detail: format!("wasmparser import entry failed: {e}"),
                        })?;
                    if is_forbidden_cartridge_import(import.module, import.name) {
                        return Err(CartridgeDockError::CartridgeExecutionFailed {
                            detail: format!(
                                "forbidden WASI or host I/O import refused: {}::{}",
                                import.module, import.name
                            ),
                        });
                    }
                    // PAM cartridges are pure sandboxed compute modules with zero host imports.
                    return Err(CartridgeDockError::CartridgeExecutionFailed {
                        detail: format!(
                            "unexpected host import refused in PAM cartridge: {}::{}",
                            import.module, import.name
                        ),
                    });
                }
            }
            Payload::ExportSection(reader) => {
                for export in reader {
                    let export =
                        export.map_err(|e| CartridgeDockError::CartridgeExecutionFailed {
                            detail: format!("wasmparser export entry failed: {e}"),
                        })?;
                    exports.push(export.name.to_string());
                }
            }
            _ => {}
        }
    }

    let has_memory = exports.iter().any(|e| e == "memory");
    let has_alloc = exports.iter().any(|e| e == "pam_alloc");
    let has_invoke = exports.iter().any(|e| e == "pam_invoke");
    let has_json_abi = has_memory && has_alloc && has_invoke;
    let has_numeric_abi = exports.iter().any(|e| e == "pam_evaluate_verb");

    if !has_json_abi && !has_numeric_abi {
        return Err(CartridgeDockError::CartridgeExecutionFailed {
            detail: String::from(
                "PAM cartridge missing required export (pam_invoke+pam_alloc+memory or pam_evaluate_verb)",
            ),
        });
    }

    Ok(PamWasmAuditSummary {
        byte_len: wasm_bytes.len(),
        sha256_hex: hex::encode(Sha256::digest(wasm_bytes)),
        import_count,
        exports,
        has_json_abi,
        has_numeric_abi,
    })
}

struct PamStoreLimiter {
    max_memory_bytes: usize,
    max_table_elements: usize,
}

impl ResourceLimiter for PamStoreLimiter {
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

struct PamStoreState {
    limiter: PamStoreLimiter,
}

/// Deterministic numeric verb code passed to compact `pam_evaluate_verb(verb_code, payload_len)`.
pub const fn pam_verb_code(verb: PamDockVerb) -> i32 {
    match verb {
        PamDockVerb::OcapMintLease => 1,
        PamDockVerb::OcapRevokeLease => 2,
        PamDockVerb::ReachabilityCompileProof => 3,
        PamDockVerb::PrincipalVerifyCosign => 4,
        PamDockVerb::EscalateFreezeCheckpoint => 5,
        PamDockVerb::EscalateApplyDecision => 6,
        PamDockVerb::DiscoverScanVirtualTree => 7,
    }
}

#[derive(Debug, Deserialize)]
struct WasmJsonReply {
    verdict: String,
    #[serde(default)]
    output: Value,
}

/// Live Wasmtime host adapter executing a mounted decrypted `.aep-cart` v2
/// `aep-pam.wasm` cartridge with NaN canonicalization, strict fuel/memory/table/stack caps
/// and zero WASI filesystem or socket imports.
pub struct WasmtimePamCartridge {
    sku_id: String,
    engine: Engine,
    instance_pre: InstancePre<PamStoreState>,
    limits: WasmtimePamLimits,
    audit: PamWasmAuditSummary,
    forensic_table_sha256: Option<String>,
}

impl WasmtimePamCartridge {
    /// Compiles and validates plaintext WebAssembly bytes strictly in RAM with hardened Wasmtime
    /// configuration (NaN canonicalization, fuel metering, memory/table/stack bounds and zero WASI I/O).
    pub fn from_wasm_bytes(
        sku_id: impl Into<String>,
        wasm_bytes: &[u8],
        limits: WasmtimePamLimits,
    ) -> Result<Self, CartridgeDockError> {
        let audit = audit_pam_wasm_binary(wasm_bytes)?;
        let mut config = Config::new();
        config.cranelift_nan_canonicalization(true);
        config.consume_fuel(true);
        config.max_wasm_stack(limits.max_wasm_stack_bytes);

        let engine =
            Engine::new(&config).map_err(|e| CartridgeDockError::CartridgeExecutionFailed {
                detail: format!("wasmtime engine initialization failed: {e}"),
            })?;
        let module = Module::new(&engine, wasm_bytes).map_err(|e| {
            CartridgeDockError::CartridgeExecutionFailed {
                detail: format!("wasmtime module compilation failed: {e}"),
            }
        })?;
        let linker: Linker<PamStoreState> = Linker::new(&engine);
        let instance_pre = linker.instantiate_pre(&module).map_err(|e| {
            CartridgeDockError::CartridgeExecutionFailed {
                detail: format!("wasmtime pre-instantiation failed: {e}"),
            }
        })?;

        let adapter = Self {
            sku_id: sku_id.into(),
            engine,
            instance_pre,
            limits,
            audit,
            forensic_table_sha256: None,
        };
        adapter.verify_attestation_exports()?;
        Ok(adapter)
    }

    /// Unseals an encrypted `NLACART2` cartridge blob strictly in RAM using `node_kem_keypair`
    /// and pinned `mint_mldsa65_public_key`, compiles it into Wasmtime and drops the plaintext
    /// `Zeroizing<Vec<u8>>` buffer immediately.
    #[allow(clippy::too_many_arguments)]
    pub fn from_encrypted_cart(
        sku_id: impl Into<String>,
        encrypted_r2_blob: &[u8],
        mck_capsule: &PQEncryptedCapsuleV2,
        node_kem_keypair: &KemKeypair,
        mint_mldsa65_public_key: &[u8],
        expected_node_did: &str,
        expected_licence_id: &str,
        forensic_table_bytes: &[u8],
        limits: WasmtimePamLimits,
    ) -> Result<Self, CartridgeDockError> {
        let unsealed = unseal_encrypted_cartridge_v2_offline(
            encrypted_r2_blob,
            mck_capsule,
            node_kem_keypair,
            mint_mldsa65_public_key,
            expected_node_did,
            expected_licence_id,
            forensic_table_bytes,
        )
        .map_err(|err| match err {
            CartridgeDockError::EntitlementRequired { detail, .. } => {
                CartridgeDockError::entitlement_required_with_code(
                    PAM_ENTITLEMENT_REQUIRED_CODE,
                    detail,
                )
            }
            other => other,
        })?;
        let mut adapter = Self::from_wasm_bytes(sku_id, &unsealed.wasm_bytes, limits)?;
        adapter.forensic_table_sha256 = Some(unsealed.forensic_table_sha256.clone());
        drop(unsealed);
        Ok(adapter)
    }

    pub fn audit_summary(&self) -> &PamWasmAuditSummary {
        &self.audit
    }

    pub fn limits(&self) -> WasmtimePamLimits {
        self.limits
    }

    pub fn forensic_table_sha256(&self) -> Option<&str> {
        self.forensic_table_sha256.as_deref()
    }

    fn new_bounded_store(&self) -> Result<Store<PamStoreState>, String> {
        let mut store = Store::new(
            &self.engine,
            PamStoreState {
                limiter: PamStoreLimiter {
                    max_memory_bytes: self.limits.max_memory_bytes,
                    max_table_elements: self.limits.max_table_elements,
                },
            },
        );
        store.limiter(|s| &mut s.limiter);
        store
            .set_fuel(self.limits.max_fuel)
            .map_err(|e| format!("wasmtime fuel configuration failed: {e}"))?;
        Ok(store)
    }

    fn verify_attestation_exports(&self) -> Result<(), CartridgeDockError> {
        let mut store = self
            .new_bounded_store()
            .map_err(|detail| CartridgeDockError::CartridgeExecutionFailed { detail })?;
        let instance = self.instance_pre.instantiate(&mut store).map_err(|e| {
            CartridgeDockError::CartridgeExecutionFailed {
                detail: format!("wasmtime instantiation failed: {e}"),
            }
        })?;

        if let Ok(f) = instance.get_typed_func::<(), u32>(&mut store, "pam_fa_has_onnx_weights") {
            let v = f.call(&mut store, ()).map_err(|e| {
                CartridgeDockError::CartridgeExecutionFailed {
                    detail: format!("attestation pam_fa_has_onnx_weights trap: {e}"),
                }
            })?;
            if v != 0 {
                return Err(CartridgeDockError::CartridgeExecutionFailed {
                    detail: String::from("PAM cartridge reported bundled ONNX weights (refused)"),
                });
            }
        }
        if let Ok(f) = instance.get_typed_func::<(), u32>(&mut store, "pam_fa_has_wasi_io") {
            let v = f.call(&mut store, ()).map_err(|e| {
                CartridgeDockError::CartridgeExecutionFailed {
                    detail: format!("attestation pam_fa_has_wasi_io trap: {e}"),
                }
            })?;
            if v != 0 {
                return Err(CartridgeDockError::CartridgeExecutionFailed {
                    detail: String::from("PAM cartridge reported WASI I/O capability (refused)"),
                });
            }
        }
        if let Ok(f) = instance.get_typed_func::<(), u32>(&mut store, "pam_fa_edition_code") {
            let v = f.call(&mut store, ()).map_err(|e| {
                CartridgeDockError::CartridgeExecutionFailed {
                    detail: format!("attestation pam_fa_edition_code trap: {e}"),
                }
            })?;
            if v != 29 {
                return Err(CartridgeDockError::CartridgeExecutionFailed {
                    detail: format!("unexpected PAM cartridge edition code {v} (expected 29)"),
                });
            }
        }
        if let Ok(f) = instance.get_typed_func::<(), u32>(&mut store, "pam_fa_forensic_table_bytes")
        {
            let v = f.call(&mut store, ()).map_err(|e| {
                CartridgeDockError::CartridgeExecutionFailed {
                    detail: format!("attestation pam_fa_forensic_table_bytes trap: {e}"),
                }
            })?;
            if v as usize != REQUIRED_FORENSIC_TABLE_BYTES {
                return Err(CartridgeDockError::CartridgeExecutionFailed {
                    detail: format!(
                        "unexpected forensic table size {v} (expected {REQUIRED_FORENSIC_TABLE_BYTES})"
                    ),
                });
            }
        }
        Ok(())
    }

    fn invoke_json_abi(
        &self,
        store: &mut Store<PamStoreState>,
        instance: &wasmtime::Instance,
        lease: &DockedCartridgeLease,
        req: &DockPamRequest,
    ) -> Result<(String, Value), String> {
        let memory = instance
            .get_memory(&mut *store, "memory")
            .ok_or_else(|| String::from("PAM cartridge missing exported linear memory"))?;
        let alloc = instance
            .get_typed_func::<i32, i32>(&mut *store, "pam_alloc")
            .map_err(|e| format!("missing pam_alloc export: {e}"))?;
        let invoke = instance
            .get_typed_func::<(i32, i32), i64>(&mut *store, "pam_invoke")
            .map_err(|e| format!("missing pam_invoke export: {e}"))?;

        let wire_req = serde_json::to_vec(&json!({
            "sku_id": lease.sku_id,
            "licence_id": lease.licence_id,
            "seat_slot": lease.seat_slot,
            "session_id": req.session_id,
            "agent_did": req.agent_did,
            "verb": req.verb,
            "policy_sha256": req.policy_sha256,
            "payload": req.payload,
        }))
        .map_err(|e| format!("PAM request encode failed: {e}"))?;
        if wire_req.len() > MAX_PAM_WASM_IPC_BYTES {
            return Err(format!(
                "PAM request exceeds {} byte IPC cap",
                MAX_PAM_WASM_IPC_BYTES
            ));
        }

        let in_len = i32::try_from(wire_req.len())
            .map_err(|_| String::from("PAM request length overflow"))?;
        let in_ptr = alloc
            .call(&mut *store, in_len)
            .map_err(|e| format!("wasmtime pam_alloc trap: {e}"))?;
        if in_ptr < 0 {
            return Err(String::from("pam_alloc returned negative pointer"));
        }
        let in_offset = usize::try_from(in_ptr)
            .map_err(|_| String::from("pam_alloc pointer conversion failed"))?;
        memory
            .write(&mut *store, in_offset, &wire_req)
            .map_err(|e| format!("wasmtime linear memory write failed: {e}"))?;

        let packed = invoke
            .call(&mut *store, (in_ptr, in_len))
            .map_err(|e| format!("wasmtime pam_invoke trap: {e}"))?;
        let packed_u64 = u64::from_ne_bytes(packed.to_ne_bytes());
        let out_ptr = (packed_u64 >> 32) as usize;
        let out_len = (packed_u64 & 0xFFFF_FFFF) as usize;
        if out_len == 0 || out_len > MAX_PAM_WASM_IPC_BYTES {
            return Err(format!(
                "pam_invoke returned invalid output length {out_len}"
            ));
        }
        let mut out_buf = vec![0u8; out_len];
        memory
            .read(&mut *store, out_ptr, &mut out_buf)
            .map_err(|e| format!("wasmtime linear memory read failed: {e}"))?;
        let reply: WasmJsonReply = serde_json::from_slice(&out_buf)
            .map_err(|e| format!("pam_invoke JSON reply decode failed: {e}"))?;
        let verdict = match reply.verdict.trim().to_ascii_lowercase().as_str() {
            "allow" => String::from("allow"),
            "deny" => String::from("deny"),
            "escalate" => String::from("escalate"),
            "freeze" => String::from("freeze"),
            other => {
                return Err(format!(
                    "PAM cartridge emitted unsupported verdict '{other}' (DENY on miss)"
                ))
            }
        };
        Ok((verdict, reply.output))
    }

    fn invoke_numeric_abi(
        &self,
        store: &mut Store<PamStoreState>,
        instance: &wasmtime::Instance,
        req: &DockPamRequest,
    ) -> Result<(String, Value), String> {
        let eval_fn = instance
            .get_typed_func::<(i32, i32), i32>(&mut *store, "pam_evaluate_verb")
            .map_err(|e| format!("missing pam_evaluate_verb export: {e}"))?;
        let payload_len = serde_json::to_vec(&req.payload)
            .map(|b| b.len())
            .unwrap_or(0);
        let payload_i32 = i32::try_from(payload_len.min(MAX_PAM_WASM_IPC_BYTES)).unwrap_or(0);
        let code = eval_fn
            .call(&mut *store, (pam_verb_code(req.verb), payload_i32))
            .map_err(|e| format!("wasmtime pam_evaluate_verb trap: {e}"))?;
        let verdict = match code {
            1 => String::from("allow"),
            2 => String::from("escalate"),
            3 => String::from("freeze"),
            _ => String::from("deny"),
        };
        Ok((
            verdict,
            json!({
                "abi": "compact-numeric-v1",
                "verdict_code": code,
                "verb": req.verb,
                "session_id": req.session_id,
            }),
        ))
    }
}

impl DockedPamCartridge for WasmtimePamCartridge {
    fn sku_id(&self) -> &str {
        &self.sku_id
    }

    fn invoke_pam(
        &mut self,
        lease: &DockedCartridgeLease,
        req: &DockPamRequest,
    ) -> Result<DockPamResponse, String> {
        let mut store = self.new_bounded_store()?;
        let instance = self
            .instance_pre
            .instantiate(&mut store)
            .map_err(|e| format!("wasmtime instantiation failed: {e}"))?;

        let (verdict, mut output) = if self.audit.has_json_abi {
            self.invoke_json_abi(&mut store, &instance, lease, req)?
        } else {
            self.invoke_numeric_abi(&mut store, &instance, req)?
        };

        let fuel_remaining = store.get_fuel().unwrap_or(0);
        let fuel_consumed = self.limits.max_fuel.saturating_sub(fuel_remaining);
        if let Some(map) = output.as_object_mut() {
            map.insert(String::from("wasmtime_fuel_consumed"), json!(fuel_consumed));
            map.insert(
                String::from("wasm_sha256"),
                json!(self.audit.sha256_hex.as_str()),
            );
            map.insert(String::from("nan_canonicalization"), json!(true));
            if let Some(ref fsha) = self.forensic_table_sha256 {
                map.insert(String::from("forensic_table_sha256"), json!(fsha));
            }
        } else {
            output = json!({
                "value": output,
                "wasmtime_fuel_consumed": fuel_consumed,
                "wasm_sha256": self.audit.sha256_hex,
                "nan_canonicalization": true,
            });
        }

        Ok(DockPamResponse {
            sku_id: lease.sku_id.clone(),
            session_id: req.session_id.clone(),
            lease_id: lease.licence_id.clone(),
            verb: req.verb,
            verdict,
            output,
        })
    }
}
