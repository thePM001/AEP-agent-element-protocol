//! WASM sandbox execution with memory, fuel and epoch limits.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{mpsc, Mutex};
use std::time::Duration;
use thiserror::Error;
use wasmtime::{Config, Engine, Instance, Module, ResourceLimiter, Store};

pub const DEFAULT_MAX_MEMORY_PAGES: u32 = 64;
pub const DEFAULT_TIMEOUT_MS: u64 = 250;
pub const MAX_UCB_ENVELOPE_BYTES: usize = 4096;

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("timeout after {0}ms")]
    Timeout(u64),
    #[error("fuel exhausted after budget {budget}")]
    FuelExhausted { budget: u64 },
    #[error("sandbox violation: {0}")]
    Violation(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxLimits {
    pub max_memory_pages: u32,
    pub timeout_ms: u64,
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self {
            max_memory_pages: DEFAULT_MAX_MEMORY_PAGES,
            timeout_ms: DEFAULT_TIMEOUT_MS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxResult {
    pub ok: bool,
    pub output: i32,
    pub fuel_consumed: u64,
}

struct SandboxStoreState {
    limiter: MemoryLimiter,
}

struct MemoryLimiter {
    max_memory_bytes: usize,
}

impl ResourceLimiter for MemoryLimiter {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> Result<bool, wasmtime::Error> {
        Ok(desired <= self.max_memory_bytes)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool, wasmtime::Error> {
        if let Some(max) = maximum {
            return Ok(desired <= max);
        }
        Ok(desired <= 10_000)
    }
}

const MAX_CACHED_MODULES: usize = 32;

pub struct WasmSandbox {
    engine: Engine,
    limits: SandboxLimits,
    modules: Mutex<HashMap<Vec<u8>, Module>>,
}

impl WasmSandbox {
    pub fn new(limits: SandboxLimits) -> Result<Self, SandboxError> {
        let mut config = Config::new();
        config.consume_fuel(true);
        config.epoch_interruption(true);
        config.max_wasm_stack(256 * 1024);
        let engine = Engine::new(&config).map_err(|e| SandboxError::Violation(e.to_string()))?;
        Ok(Self {
            engine,
            limits,
            modules: Mutex::new(HashMap::new()),
        })
    }

    fn compile_cached(&self, wasm_bytes: &[u8]) -> Result<Module, SandboxError> {
        if let Ok(guard) = self.modules.lock() {
            if let Some(m) = guard.get(wasm_bytes) {
                return Ok(m.clone());
            }
        }
        let module = Module::from_binary(&self.engine, wasm_bytes)
            .map_err(|e| SandboxError::Violation(format!("invalid WASM binary: {e}")))?;
        if let Ok(mut guard) = self.modules.lock() {
            if guard.len() >= MAX_CACHED_MODULES {
                guard.clear();
            }
            guard.insert(wasm_bytes.to_vec(), module.clone());
        }
        Ok(module)
    }

    pub fn limits(&self) -> &SandboxLimits {
        &self.limits
    }

    /// Evaluates a WebAssembly text (`wat`) module exporting `evaluate(i32) -> i32`.
    pub fn evaluate_wat(&self, wat_src: &str, input: i32) -> Result<SandboxResult, SandboxError> {
        let wasm_bytes = wat::parse_str(wat_src)
            .map_err(|e| SandboxError::Violation(format!("invalid WAT: {e}")))?;
        self.evaluate_wasm_bytes(&wasm_bytes, input, None)
    }

    /// Evaluates a binary `.wasm` module exporting `evaluate(i32) -> i32` under
    /// deterministic memory, fuel and wall-clock epoch bounds.
    pub fn evaluate_wasm_bytes(
        &self,
        wasm_bytes: &[u8],
        input: i32,
        fuel_override: Option<u64>,
    ) -> Result<SandboxResult, SandboxError> {
        let module = self.compile_cached(wasm_bytes)?;
        let (mut store, fuel_budget) = self.build_store(fuel_override)?;
        let instance = Instance::new(&mut store, &module, &[])
            .map_err(|e| SandboxError::Violation(e.to_string()))?;
        let func = instance
            .get_typed_func::<i32, i32>(&mut store, "evaluate")
            .map_err(|e| SandboxError::Violation(format!("missing evaluate export: {e}")))?;
        let (tx, epoch_thread) = self.spawn_epoch_watchdog();

        let started = std::time::Instant::now();
        let call_outcome = func
            .call(&mut store, input)
            .map_err(|e| self.classify_trap(&store, started, fuel_budget, e));

        let _ = tx.send(());
        let _ = epoch_thread.join();

        let output = call_outcome?;
        let fuel_left = store.get_fuel().unwrap_or(0);
        Ok(SandboxResult {
            ok: true,
            output,
            fuel_consumed: fuel_budget.saturating_sub(fuel_left),
        })
    }

    /// Evaluates a binary `.wasm` UCB schema validator extension exporting
    /// `reset_envelope() -> ()`, `push_envelope_byte(i32) -> i32` and
    /// `validate_envelope() -> i32`.
    pub fn evaluate_ucb_envelope(
        &self,
        wasm_bytes: &[u8],
        payload: &[u8],
        fuel_override: Option<u64>,
    ) -> Result<SandboxResult, SandboxError> {
        if payload.len() > MAX_UCB_ENVELOPE_BYTES {
            return Err(SandboxError::Violation(format!(
                "UCB envelope exceeds {} bytes",
                MAX_UCB_ENVELOPE_BYTES
            )));
        }
        let module = self.compile_cached(wasm_bytes)?;
        let (mut store, fuel_budget) = self.build_store(fuel_override)?;
        let instance = Instance::new(&mut store, &module, &[])
            .map_err(|e| SandboxError::Violation(e.to_string()))?;
        let fast_path = match (
            instance.get_memory(&mut store, "memory"),
            instance.get_typed_func::<(), i32>(&mut store, "envelope_buf"),
            instance.get_typed_func::<i32, i32>(&mut store, "validate_envelope_len"),
        ) {
            (Some(mem), Ok(buf_fn), Ok(val_len_fn)) => Some((mem, buf_fn, val_len_fn)),
            _ => None,
        };
        let legacy_path = if fast_path.is_none() {
            let reset = instance
                .get_typed_func::<(), ()>(&mut store, "reset_envelope")
                .map_err(|e| {
                    SandboxError::Violation(format!("missing reset_envelope export: {e}"))
                })?;
            let push = instance
                .get_typed_func::<i32, i32>(&mut store, "push_envelope_byte")
                .map_err(|e| {
                    SandboxError::Violation(format!("missing push_envelope_byte export: {e}"))
                })?;
            let validate = instance
                .get_typed_func::<(), i32>(&mut store, "validate_envelope")
                .map_err(|e| {
                    SandboxError::Violation(format!("missing validate_envelope export: {e}"))
                })?;
            Some((reset, push, validate))
        } else {
            None
        };
        let (tx, epoch_thread) = self.spawn_epoch_watchdog();

        let call_outcome = if let Some((mem, buf_fn, val_len_fn)) = fast_path {
            let started = std::time::Instant::now();
            buf_fn
                .call(&mut store, ())
                .map_err(|e| self.classify_trap(&store, started, fuel_budget, e))
                .and_then(|ptr| {
                    let offset = usize::try_from(ptr)
                        .map_err(|_| SandboxError::Violation("negative envelope_buf ptr".into()))?;
                    mem.write(&mut store, offset, payload).map_err(|e| {
                        SandboxError::Violation(format!("envelope slice copy: {e}"))
                    })?;
                    let len = i32::try_from(payload.len())
                        .map_err(|_| SandboxError::Violation("envelope length overflow".into()))?;
                    val_len_fn
                        .call(&mut store, len)
                        .map_err(|e| self.classify_trap(&store, started, fuel_budget, e))
                })
        } else if let Some((reset, push, validate)) = legacy_path {
            (|| -> Result<i32, SandboxError> {
                let started = std::time::Instant::now();
                reset
                    .call(&mut store, ())
                    .map_err(|e| self.classify_trap(&store, started, fuel_budget, e))?;
                for &byte in payload {
                    let status = push
                        .call(&mut store, i32::from(byte))
                        .map_err(|e| self.classify_trap(&store, started, fuel_budget, e))?;
                    if status == 0 {
                        return Ok(0);
                    }
                }
                validate
                    .call(&mut store, ())
                    .map_err(|e| self.classify_trap(&store, started, fuel_budget, e))
            })()
        } else {
            Err(SandboxError::Violation(
                "missing envelope validator exports".into(),
            ))
        };

        let _ = tx.send(());
        let _ = epoch_thread.join();

        let output = call_outcome?;
        let fuel_left = store.get_fuel().unwrap_or(0);
        Ok(SandboxResult {
            ok: true,
            output,
            fuel_consumed: fuel_budget.saturating_sub(fuel_left),
        })
    }

    fn build_store(
        &self,
        fuel_override: Option<u64>,
    ) -> Result<(Store<SandboxStoreState>, u64), SandboxError> {
        let max_memory_bytes = (self.limits.max_memory_pages as usize).saturating_mul(65536);
        let mut store = Store::new(
            &self.engine,
            SandboxStoreState {
                limiter: MemoryLimiter { max_memory_bytes },
            },
        );
        store.limiter(|state| &mut state.limiter);
        let fuel_budget = fuel_override
            .unwrap_or_else(|| self.limits.timeout_ms.saturating_mul(4_000).max(10_000));
        store
            .set_fuel(fuel_budget)
            .map_err(|e| SandboxError::Violation(e.to_string()))?;
        store.set_epoch_deadline(1);
        Ok((store, fuel_budget))
    }

    fn spawn_epoch_watchdog(&self) -> (mpsc::Sender<()>, std::thread::JoinHandle<()>) {
        let (tx, rx) = mpsc::channel::<()>();
        let engine = self.engine.clone();
        let timeout_ms = self.limits.timeout_ms;
        let handle = std::thread::spawn(move || {
            if rx.recv_timeout(Duration::from_millis(timeout_ms)).is_err() {
                engine.increment_epoch();
            }
        });
        (tx, handle)
    }

    fn classify_trap(
        &self,
        store: &Store<SandboxStoreState>,
        started: std::time::Instant,
        fuel_budget: u64,
        err: wasmtime::Error,
    ) -> SandboxError {
        if store.get_fuel().unwrap_or(0) == 0 {
            SandboxError::FuelExhausted {
                budget: fuel_budget,
            }
        } else if started.elapsed() >= Duration::from_millis(self.limits.timeout_ms) {
            SandboxError::Timeout(self.limits.timeout_ms)
        } else {
            SandboxError::Violation(err.to_string())
        }
    }
}

pub const POLICY_WAT_TEMPLATE: &str = r#"
(module
  (memory (export "memory") 1)
  (func (export "evaluate") (param $x i32) (result i32)
    local.get $x
    i32.const 1
    i32.add)
)
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_simple_policy_module() {
        let sandbox_res = WasmSandbox::new(SandboxLimits::default());
        assert!(sandbox_res.is_ok());
        let Ok(sandbox) = sandbox_res else {
            return;
        };
        let eval_res = sandbox.evaluate_wat(POLICY_WAT_TEMPLATE, 41);
        assert!(eval_res.is_ok());
        let Ok(res) = eval_res else {
            return;
        };
        assert!(res.ok);
        assert_eq!(res.output, 42);
        assert!(res.fuel_consumed > 0);
    }

    #[test]
    fn rejects_infinite_loop_with_fuel_exhaustion() {
        let Ok(sandbox) = WasmSandbox::new(SandboxLimits {
            max_memory_pages: 4,
            timeout_ms: 500,
        }) else {
            panic!("sandbox must initialize");
        };
        let loop_wat = r#"
        (module
          (func (export "evaluate") (param $x i32) (result i32)
            (loop $l
              br $l)
            i32.const 0)
        )
        "#;
        let Ok(wasm) = wat::parse_str(loop_wat) else {
            panic!("wat must parse");
        };
        let err = sandbox.evaluate_wasm_bytes(&wasm, 1, Some(2_000));
        assert!(matches!(
            err,
            Err(SandboxError::FuelExhausted { budget: 2_000 })
        ));
    }

    #[test]
    fn aep_perf_001_module_cache_and_slice_copy() {
        let Ok(sandbox) = WasmSandbox::new(SandboxLimits::default()) else {
            panic!("sandbox must initialize");
        };
        let wat_src = r#"
        (module
          (memory (export "memory") 1)
          (func (export "envelope_buf") (result i32)
            i32.const 64)
          (func (export "validate_envelope_len") (param $len i32) (result i32)
            (local.get $len))
        )
        "#;
        let Ok(wasm) = wat::parse_str(wat_src) else {
            panic!("wat must parse");
        };
        let r1 = sandbox.evaluate_ucb_envelope(&wasm, b"hello", None);
        let r2 = sandbox.evaluate_ucb_envelope(&wasm, b"hello-world", None);
        assert!(matches!(r1, Ok(res) if res.output == 5));
        assert!(matches!(r2, Ok(res) if res.output == 11));
        let cached = sandbox.modules.lock().map(|g| g.len()).unwrap_or(0);
        assert_eq!(
            cached, 1,
            "repeated module bytes must reuse single cache entry"
        );
    }
}
