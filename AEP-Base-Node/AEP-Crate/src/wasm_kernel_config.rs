//! Configuration schema for the optional `wasm-kernel` Base Node feature in `base-node.json`.
//! Always compiled so `base-node.json` files carrying a `wasm_kernel` block parse cleanly
//! in both the default native build and `--features wasm-kernel`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Default per-call Wasmtime fuel ceiling (deterministic protection against infinite loops).
pub const DEFAULT_WASM_FUEL_PER_CALL: u64 = 200_000_000;
/// Default per-call linear memory cap (64 MiB).
pub const DEFAULT_WASM_MAX_MEMORY_BYTES: usize = 64 * 1024 * 1024;
/// Default per-call Wasm table element cap.
pub const DEFAULT_WASM_MAX_TABLE_ELEMENTS: usize = 10_000;
/// Default per-call Wasm stack cap (256 KiB).
pub const DEFAULT_WASM_MAX_STACK_BYTES: usize = 256 * 1024;

fn default_fuel_per_call() -> u64 {
    DEFAULT_WASM_FUEL_PER_CALL
}

fn default_max_memory_bytes() -> usize {
    DEFAULT_WASM_MAX_MEMORY_BYTES
}

fn default_max_table_elements() -> usize {
    DEFAULT_WASM_MAX_TABLE_ELEMENTS
}

fn default_max_wasm_stack_bytes() -> usize {
    DEFAULT_WASM_MAX_STACK_BYTES
}

/// Resource limits enforced on every WebAssembly kernel component invocation.
/// Configured in `base-node.json` under `base_node.wasm_kernel.limits`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmKernelLimits {
    #[serde(default = "default_fuel_per_call")]
    pub fuel_per_call: u64,
    #[serde(default = "default_max_memory_bytes")]
    pub max_memory_bytes: usize,
    #[serde(default = "default_max_table_elements")]
    pub max_table_elements: usize,
    #[serde(default = "default_max_wasm_stack_bytes")]
    pub max_wasm_stack_bytes: usize,
}

impl Default for WasmKernelLimits {
    fn default() -> Self {
        Self {
            fuel_per_call: DEFAULT_WASM_FUEL_PER_CALL,
            max_memory_bytes: DEFAULT_WASM_MAX_MEMORY_BYTES,
            max_table_elements: DEFAULT_WASM_MAX_TABLE_ELEMENTS,
            max_wasm_stack_bytes: DEFAULT_WASM_MAX_STACK_BYTES,
        }
    }
}

/// Optional `base_node.wasm_kernel` configuration in `base-node.json`.
/// Native execution remains the default (`enabled = false`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmKernelConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Optional override for the component directory. Defaults to `$AEP_DATA/components`.
    #[serde(default)]
    pub components_dir: Option<String>,
    /// Optional registry directory scanned for `kind: "wasm_extension"` Admit wall manifests.
    #[serde(default)]
    pub extensions_registry_dir: Option<String>,
    /// Optional directory holding compiled `wasm_extension` `.wasm` artifacts. Defaults to `$AEP_DATA/extensions`.
    #[serde(default)]
    pub extensions_dir: Option<String>,
    /// Hex-encoded ML-DSA-65 public verifying keys trusted to sign `.wasm` kernel artifacts.
    #[serde(default)]
    pub trusted_signing_keys: Vec<String>,
    /// Component name (`admit`, `envelope`, `policy`, `ucm`, `lattice`) -> expected lowercase SHA-256 hex.
    #[serde(default)]
    pub pinned_digests: BTreeMap<String, String>,
    /// Fuel, memory, table and stack limits enforced on every component call.
    #[serde(default)]
    pub limits: WasmKernelLimits,
}

impl WasmKernelConfig {
    /// Resolve the directory holding signed kernel components (`$AEP_DATA/components` by default).
    pub fn resolve_components_dir(&self, data_dir: &Path) -> PathBuf {
        match &self.components_dir {
            Some(dir) if !dir.trim().is_empty() => PathBuf::from(dir),
            _ => data_dir.join("components"),
        }
    }

    /// Resolve the directory holding `wasm_extension` Admit wall binaries (`$AEP_DATA/extensions` by default).
    pub fn resolve_extensions_dir(&self, data_dir: &Path) -> PathBuf {
        match &self.extensions_dir {
            Some(dir) if !dir.trim().is_empty() => PathBuf::from(dir),
            _ => data_dir.join("extensions"),
        }
    }
}
