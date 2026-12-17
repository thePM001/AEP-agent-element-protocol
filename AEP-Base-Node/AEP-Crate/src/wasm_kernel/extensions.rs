//! Registry-loaded custom Admit walls of kind `wasm_extension` (`aep:extension-wall@2.9.0`).
//!
//! Extension walls run inside the same single collect-all Admit pass as the built-in walls,
//! under clamped fuel, memory, table and stack limits from `base-node.json`.
//! They never receive private signing keys, never see host public keys, never write the ledger
//! and may import zero `aep:host/*`, `wasi:filesystem/*` or `wasi:sockets/*` interfaces.
//! Any trap, fuel exhaustion or resource limit violation closes the extension wall as DENY
//! without altering any built-in wall verdict.

use super::*;
use aep_envelope::{admit as native_envelope_admit, EnvelopeAction, Snapshot};
use serde::Deserialize;

/// Generated host bindings for `aep:extension-wall@2.9.0`.
#[allow(clippy::all)]
pub mod extension_wall_world {
    wasmtime::component::bindgen!({
        world: "extension-wall",
        path: "../../AEP-Components/wit/extension-wall",
    });
}

/// Required component registry `kind` value for custom Admit walls.
pub const REGISTRY_KIND_WASM_EXTENSION: &str = "wasm_extension";

/// Required WIT export interface for every `wasm_extension` Admit wall component.
pub const EXTENSION_WALL_EXPORT: &str = "aep:extension-wall/wall@2.9.0";

/// Optional resource bounds declared inside a `wasm_extension` registry manifest.
/// Values are always clamped to at most the Base Node `base-node.json` limits.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ExtensionWallContract {
    #[serde(default)]
    pub wall_id: Option<String>,
    #[serde(default)]
    pub max_fuel: Option<u64>,
    #[serde(default)]
    pub max_memory_bytes: Option<usize>,
    #[serde(default)]
    pub max_table_elements: Option<usize>,
    #[serde(default)]
    pub max_wasm_stack_bytes: Option<usize>,
}

/// Optional implementation locator inside a `wasm_extension` registry manifest.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ExtensionWallImplementation {
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub wasm_artifact: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub signature_file: Option<String>,
}

/// Subset of `component-manifest-v1.json` required to load a `wasm_extension` Admit wall.
#[derive(Debug, Clone, Deserialize)]
pub struct ExtensionWallManifest {
    pub id: String,
    pub kind: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub implementation: ExtensionWallImplementation,
    #[serde(default)]
    pub extension_contract: ExtensionWallContract,
}

/// Metadata for one validated and loaded `wasm_extension` Admit wall.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoadedExtensionWallInfo {
    pub id: String,
    pub sha256: String,
    pub size_bytes: usize,
    pub limits: WasmKernelLimits,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
}

pub(crate) struct LoadedExtensionWall {
    pub(crate) id: String,
    pub(crate) component: Component,
    pub(crate) limits: WasmKernelLimits,
    pub(crate) info: LoadedExtensionWallInfo,
}

#[derive(Debug, Deserialize)]
struct NativeEnvelopeRequest {
    action: EnvelopeAction,
    snapshot: Snapshot,
}

/// Extension walls may ONLY use minimal non-filesystem, non-socket WASI Preview 2 shims
/// (or zero imports at all). Every `aep:host/*`, `wasi:filesystem/*` and `wasi:sockets/*`
/// import is strictly forbidden.
fn extension_import_is_allowed(import_name: &str) -> bool {
    if import_name.starts_with("wasi:filesystem/")
        || import_name.starts_with("wasi:sockets/")
        || import_name.starts_with("aep:host/")
    {
        return false;
    }
    ALLOWED_BASE_WASI_IMPORTS
        .iter()
        .any(|prefix| import_name.starts_with(prefix))
}

fn clamp_extension_limits(
    base: &WasmKernelLimits,
    contract: &ExtensionWallContract,
) -> WasmKernelLimits {
    let clamp_u64 = |opt: Option<u64>, max: u64| match opt {
        Some(v) if v > 0 => v.min(max),
        _ => max,
    };
    let clamp_usize = |opt: Option<usize>, max: usize| match opt {
        Some(v) if v > 0 => v.min(max),
        _ => max,
    };
    WasmKernelLimits {
        fuel_per_call: clamp_u64(contract.max_fuel, base.fuel_per_call),
        max_memory_bytes: clamp_usize(contract.max_memory_bytes, base.max_memory_bytes),
        max_table_elements: clamp_usize(contract.max_table_elements, base.max_table_elements),
        max_wasm_stack_bytes: clamp_usize(contract.max_wasm_stack_bytes, base.max_wasm_stack_bytes),
    }
}

fn evaluate_native_envelope(envelope_json: &str, now_ms: i64) -> AdmitResult {
    let mut parsed: NativeEnvelopeRequest = match serde_json::from_str(envelope_json) {
        Ok(req) => req,
        Err(err) => {
            return AdmitResult::from_walls(&[AdmitWall::close(
                "admit.malformed_envelope",
                format!("envelope JSON parse error: {err}"),
            )]);
        }
    };
    if parsed.snapshot.bridge_ts_ms == 0 && now_ms > 0 {
        parsed.snapshot.bridge_ts_ms = now_ms;
    }
    native_envelope_admit(&parsed.action, &parsed.snapshot)
}

impl BaseNodeWasmKernel {
    /// Inspect metadata for all loaded `wasm_extension` Admit walls in deterministic sorted order.
    pub fn loaded_extension_walls(&self) -> Vec<LoadedExtensionWallInfo> {
        self.extension_walls
            .values()
            .map(|w| w.info.clone())
            .collect()
    }

    /// Validate and load a single `wasm_extension` Admit wall component directly from raw bytes.
    /// Enforces `wasmparser` component validation, strict zero-host/zero-fs/zero-socket import
    /// allowlist, required `aep:extension-wall/wall@2.9.0` export and clamped resource limits.
    pub fn load_extension_wall_bytes(
        &mut self,
        id: &str,
        wasm_bytes: &[u8],
        contract: Option<&ExtensionWallContract>,
    ) -> Result<LoadedExtensionWallInfo, WasmKernelError> {
        let clean_id = id.trim();
        if clean_id.is_empty() {
            return Err(WasmKernelError::InvalidComponent {
                component: "<empty>".to_string(),
                detail: "extension wall id must not be empty".to_string(),
            });
        }

        let mut features = WasmFeatures::WASM2;
        features.insert(WasmFeatures::COMPONENT_MODEL);
        features.remove(WasmFeatures::THREADS);
        features.remove(WasmFeatures::RELAXED_SIMD);
        let mut validator = Validator::new_with_features(features);
        validator
            .validate_all(wasm_bytes)
            .map_err(|e| WasmKernelError::InvalidComponent {
                component: clean_id.to_string(),
                detail: e.to_string(),
            })?;

        let component = Component::from_binary(&self.engine, wasm_bytes).map_err(|e| {
            WasmKernelError::InvalidComponent {
                component: clean_id.to_string(),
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
            if !extension_import_is_allowed(imp) {
                return Err(WasmKernelError::ForbiddenImport {
                    component: clean_id.to_string(),
                    import: imp.clone(),
                });
            }
        }

        let mut exports: Vec<String> = ty
            .exports(&self.engine)
            .map(|(n, _)| n.to_string())
            .collect();
        exports.sort();
        if !exports.iter().any(|e| e == EXTENSION_WALL_EXPORT) {
            return Err(WasmKernelError::MissingExport {
                component: clean_id.to_string(),
                export: EXTENSION_WALL_EXPORT.to_string(),
            });
        }

        let clamped_limits = match contract {
            Some(c) => clamp_extension_limits(&self.limits, c),
            None => self.limits.clone(),
        };
        let actual_digest = sha256_hex(wasm_bytes);
        let info = LoadedExtensionWallInfo {
            id: clean_id.to_string(),
            sha256: actual_digest,
            size_bytes: wasm_bytes.len(),
            limits: clamped_limits.clone(),
            imports,
            exports,
        };
        self.extension_walls.insert(
            clean_id.to_string(),
            LoadedExtensionWall {
                id: clean_id.to_string(),
                component,
                limits: clamped_limits,
                info: info.clone(),
            },
        );
        Ok(info)
    }

    /// Parse a registry entry of kind `wasm_extension`, verify optional SHA-256 pin and ML-DSA-65
    /// signature and load the component from `artifacts_dir`.
    pub fn load_extension_wall_manifest(
        &mut self,
        manifest: &ExtensionWallManifest,
        artifacts_dir: &Path,
        cfg: Option<&WasmKernelConfig>,
    ) -> Result<LoadedExtensionWallInfo, WasmKernelError> {
        if manifest.kind != REGISTRY_KIND_WASM_EXTENSION {
            return Err(WasmKernelError::InvalidComponent {
                component: manifest.id.clone(),
                detail: format!(
                    "expected registry kind `{REGISTRY_KIND_WASM_EXTENSION}`, got `{}`",
                    manifest.kind
                ),
            });
        }

        let artifact_name = manifest
            .implementation
            .wasm_artifact
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| WasmKernelError::InvalidComponent {
                component: manifest.id.clone(),
                detail: "manifest missing implementation.wasm_artifact".to_string(),
            })?;
        let wasm_path = resolve_confined_file(artifacts_dir, artifact_name)?;
        let wasm_bytes = std::fs::read(&wasm_path).map_err(|source| WasmKernelError::Read {
            path: wasm_path.display().to_string(),
            source,
        })?;

        let actual_digest = sha256_hex(&wasm_bytes);

        let require_verified = cfg.is_some_and(|c| c.enabled);

        // Enforce SHA-256 pin (mandatory when cfg.enabled, always verified when supplied).
        let pinned_from_cfg = cfg
            .and_then(|c| c.pinned_digests.get(&manifest.id))
            .map(String::as_str);
        let pinned_from_manifest = manifest
            .implementation
            .sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let expected_opt = pinned_from_cfg.or(pinned_from_manifest);
        if require_verified && expected_opt.is_none() {
            return Err(WasmKernelError::MissingDigestPin(manifest.id.clone()));
        }
        if let Some(expected_raw) = expected_opt {
            let expected = expected_raw.trim().to_ascii_lowercase();
            if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(WasmKernelError::InvalidDigestPin {
                    component: manifest.id.clone(),
                    detail: "expected 64 lowercase hex characters".to_string(),
                });
            }
            if !ct_eq(actual_digest.as_bytes(), expected.as_bytes()) {
                return Err(WasmKernelError::DigestMismatch {
                    component: manifest.id.clone(),
                    expected,
                    actual: actual_digest,
                });
            }
        }

        // Enforce detached ML-DSA-65 signature (mandatory when cfg.enabled, DENY on miss when keys absent).
        if let Some(c) = cfg {
            if c.trusted_signing_keys.is_empty() {
                if require_verified {
                    return Err(WasmKernelError::NoTrustedSigningKeys);
                }
            } else {
                let trusted_keys = parse_trusted_keys(&c.trusted_signing_keys)?;
                let sig_name = manifest
                    .implementation
                    .signature_file
                    .clone()
                    .unwrap_or_else(|| format!("{artifact_name}.sig"));
                let sig_path = resolve_confined_file(artifacts_dir, &sig_name).map_err(|_| {
                    WasmKernelError::MissingSignature {
                        component: manifest.id.clone(),
                        path: artifacts_dir.join(&sig_name).display().to_string(),
                    }
                })?;
                let sig_raw = std::fs::read(&sig_path).map_err(|source| WasmKernelError::Read {
                    path: sig_path.display().to_string(),
                    source,
                })?;
                let sig_bytes = decode_signature_file(&sig_raw).map_err(|detail| {
                    WasmKernelError::InvalidSignature {
                        component: manifest.id.clone(),
                        detail,
                    }
                })?;
                let sig_ok = trusted_keys
                    .iter()
                    .any(|pk| mldsa65_verify_detached(&wasm_bytes, &sig_bytes, pk).is_ok());
                if !sig_ok {
                    return Err(WasmKernelError::InvalidSignature {
                        component: manifest.id.clone(),
                        detail:
                            "extension signature does not verify under any trusted ML-DSA-65 key"
                                .to_string(),
                    });
                }
            }
        }

        self.load_extension_wall_bytes(
            &manifest.id,
            &wasm_bytes,
            Some(&manifest.extension_contract),
        )
    }

    /// Scan `registry_dir` for `*.json` entries of `kind == "wasm_extension"` (sorted by file
    /// name / id) and load every matching extension wall from `artifacts_dir`. Non-extension
    /// registry entries are ignored.
    pub fn load_extension_walls_from_registry(
        &mut self,
        registry_dir: &Path,
        artifacts_dir: &Path,
        cfg: Option<&WasmKernelConfig>,
    ) -> Result<Vec<LoadedExtensionWallInfo>, WasmKernelError> {
        let mut paths: Vec<PathBuf> = std::fs::read_dir(registry_dir)
            .map_err(|source| WasmKernelError::Read {
                path: registry_dir.display().to_string(),
                source,
            })?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
            .collect();
        paths.sort();

        let mut loaded = Vec::new();
        for path in paths {
            let raw = std::fs::read_to_string(&path).map_err(|source| WasmKernelError::Read {
                path: path.display().to_string(),
                source,
            })?;
            let val: serde_json::Value = match serde_json::from_str(&raw) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if val.get("kind").and_then(serde_json::Value::as_str)
                != Some(REGISTRY_KIND_WASM_EXTENSION)
            {
                continue;
            }
            let manifest: ExtensionWallManifest =
                serde_json::from_value(val).map_err(|e| WasmKernelError::InvalidComponent {
                    component: path.display().to_string(),
                    detail: format!("invalid wasm_extension manifest: {e}"),
                })?;
            let info = self.load_extension_wall_manifest(&manifest, artifacts_dir, cfg)?;
            loaded.push(info);
        }
        Ok(loaded)
    }

    /// Run ONE extension wall in an isolated store with zero host signer, zero host keys and
    /// clamped fuel/memory/table limits. Traps or fuel exhaustion count as a closed wall.
    fn run_single_extension_wall(
        &self,
        ext: &LoadedExtensionWall,
        envelope_json: &str,
    ) -> AdmitWall {
        let mut linker = Linker::<KernelHostState>::new(&self.engine);
        if let Err(e) = add_restricted_wasi_sync(&mut linker) {
            return AdmitWall::close(
                format!("ext.{}.linker", ext.id),
                format!("extension wall linker setup failed: {e}"),
            );
        }

        // Strict isolation: zero host signer, zero public keys, zero policies.
        let state = KernelHostState::new(
            &ext.limits,
            0,
            "1970-01-01T00:00:00Z",
            BTreeMap::new(),
            None,
            "1970-01-01T00:00:00Z",
            BTreeMap::new(),
        );
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limiter);
        if let Err(e) = store.set_fuel(ext.limits.fuel_per_call) {
            return AdmitWall::close(
                format!("ext.{}.fuel_config", ext.id),
                format!("extension fuel configuration failed: {e}"),
            );
        }

        let instance = match extension_wall_world::ExtensionWall::instantiate(
            &mut store,
            &ext.component,
            &linker,
        ) {
            Ok(inst) => inst,
            Err(err) => return Self::extension_trap_wall(&ext.id, &store, &err),
        };

        match instance
            .aep_extension_wall_wall()
            .call_evaluate(&mut store, envelope_json)
        {
            Ok(verdict) => {
                let wall_id = if verdict.id.trim().is_empty() {
                    format!("ext.{}", ext.id)
                } else {
                    verdict.id
                };
                if verdict.closed {
                    let reason = if verdict.reason.trim().is_empty() {
                        format!("extension wall `{wall_id}` closed")
                    } else {
                        verdict.reason
                    };
                    AdmitWall::close(wall_id, reason)
                } else {
                    AdmitWall::open(wall_id)
                }
            }
            Err(err) => Self::extension_trap_wall(&ext.id, &store, &err),
        }
    }

    fn extension_trap_wall(
        ext_id: &str,
        store: &Store<KernelHostState>,
        err: &wasmtime::Error,
    ) -> AdmitWall {
        let out_of_fuel = err
            .downcast_ref::<Trap>()
            .is_some_and(|t| matches!(t, Trap::OutOfFuel))
            || store.get_fuel().ok() == Some(0);
        if out_of_fuel {
            AdmitWall::close(
                format!("ext.{ext_id}.fuel_exhausted"),
                format!("wasm_extension wall `{ext_id}` exhausted fuel budget: {err}"),
            )
        } else {
            AdmitWall::close(
                format!("ext.{ext_id}.trap"),
                format!("wasm_extension wall `{ext_id}` trapped: {err}"),
            )
        }
    }

    /// Evaluate all built-in Admit walls AND every registered `wasm_extension` wall in ONE
    /// single collect-all Admit pass. Built-in wall verdicts come first and remain byte-identical
    /// to standard Admit; extension walls follow in deterministic sorted `id` order.
    pub fn judge_envelope_with_extensions(
        &self,
        envelope_json: &str,
        now_ms: i64,
        now_rfc3339: &str,
    ) -> AdmitResult {
        let builtin = if self.components.contains_key(&KernelComponentKind::Admit) {
            self.judge_envelope_json(envelope_json, now_ms, now_rfc3339)
        } else {
            evaluate_native_envelope(envelope_json, now_ms)
        };

        if self.extension_walls.is_empty() {
            return builtin;
        }

        let mut closed = builtin.closed;
        let mut open = builtin.open;
        for ext in self.extension_walls.values() {
            let wall = self.run_single_extension_wall(ext, envelope_json);
            if wall.closed {
                closed.push(wall);
            } else {
                open.push(wall);
            }
        }
        AdmitResult::new(closed, open)
    }
}
