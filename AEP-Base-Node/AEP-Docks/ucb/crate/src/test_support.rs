//! Test fixtures shared by the unit tests of the crate: a stand-in for
//! aep-lattice-log that records every call and a dock that allows every frame.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

static RECORDING_DIRS: OnceLock<Mutex<HashMap<PathBuf, PathBuf>>> = OnceLock::new();

fn recording_registry() -> &'static Mutex<HashMap<PathBuf, PathBuf>> {
    RECORDING_DIRS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Register an in-process stand-in aep-lattice-log in `dir`. Every `build-frame`
/// call appends `"build-frame"` to `calls.log` and its serialized event as one JSON
/// line to `inputs.log`, returning a fixture frame with zero `/bin/sh` forks and
/// zero Linux `ETXTBSY` races under parallel test load.
pub fn recording_lattice_log(dir: &Path) -> PathBuf {
    let path = dir.join("recording-lattice-log");
    let mut reg = recording_registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    reg.insert(path.clone(), dir.to_path_buf());
    path
}

/// Intercept `LatticeRuntime::build_frame` in-process when `bin` was registered via
/// [`recording_lattice_log`]. Unregistered override binaries return `Ok(None)` so
/// subprocess timeout tests still execute the real child path.
pub fn try_record_build_frame(
    bin: &Path,
    event: &crate::translator::LatticeEvent,
) -> Result<Option<crate::lattice::BuiltFrame>, String> {
    let reg = recording_registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(dir) = reg.get(bin) else {
        return Ok(None);
    };
    let calls = dir.join("calls.log");
    let inputs = dir.join("inputs.log");
    let line = serde_json::to_string(event).map_err(|e| e.to_string())?;
    let mut calls_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&calls)
        .map_err(|e| format!("open {}: {e}", calls.display()))?;
    calls_file
        .write_all(b"build-frame\n")
        .map_err(|e| format!("write {}: {e}", calls.display()))?;
    let mut inputs_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&inputs)
        .map_err(|e| format!("open {}: {e}", inputs.display()))?;
    inputs_file
        .write_all(line.as_bytes())
        .and_then(|()| inputs_file.write_all(b"\n"))
        .map_err(|e| format!("write {}: {e}", inputs.display()))?;
    Ok(Some(crate::lattice::BuiltFrame {
        frame: serde_json::json!({ "kind": "fixture" }),
        digest: Some(String::from("abc")),
        signer_public_hex: Some(String::from("ab")),
    }))
}

/// The hex ML-DSA-65 signature of `manifest` as an operator makes it with aep-ml-dsa.
pub fn sign_task(
    manifest: &crate::store::TaskManifestV1,
    key: &aep_lattice_crypto::SignKeypair,
) -> String {
    let digest = crate::manifest::compute_manifest_digest(manifest);
    let message = aep_ucb_perimeter_v1::manifest_signing_message(&digest);
    hex::encode(aep_lattice_crypto::mldsa65_sign_detached(&message, key).expect("sign"))
}

/// Sign a complete provided manifest in place. The manifest must already carry
/// agent_id and session_id so that UCB fills nothing that the signature misses.
pub fn sign_provided(raw: &mut serde_json::Value, key: &aep_lattice_crypto::SignKeypair) {
    raw["signature"] = serde_json::Value::String(String::from("00"));
    let compiled = crate::gap_manifest::compile_provided_json(raw.clone()).expect("compile");
    raw["signature"] = serde_json::Value::String(sign_task(&compiled, key));
}

/// Signers with one fresh key registered for `agent_id`.
pub fn signers_for(
    agent_id: &str,
) -> (
    aep_ucb_perimeter_v1::ManifestSigners,
    aep_lattice_crypto::SignKeypair,
) {
    let key = aep_lattice_crypto::generate_sign_keypair();
    let mut signers = aep_ucb_perimeter_v1::ManifestSigners::new();
    signers.insert(agent_id, key.public.clone());
    (signers, key)
}

/// The subcommands the stand-in received, in order.
pub fn lattice_calls(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(dir.join("calls.log"))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

/// The events the stand-in received on standard input, in order.
pub fn lattice_inputs(dir: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(dir.join("inputs.log"))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

/// A dock at `socket` that answers every frame with an Admit allow and event id 7
/// until the returned task is aborted. `UnixListener::bind` runs synchronously before
/// spawning so the listening socket is ready before this function returns, and each
/// accepted connection runs in its own task with explicit write flush.
pub fn allowing_dock(socket: &Path) -> tokio::task::JoinHandle<()> {
    if let Some(parent) = socket.parent() {
        std::fs::create_dir_all(parent).expect("socket folder");
    }
    let listener = tokio::net::UnixListener::bind(socket).expect("bind dock fixture");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (reader, mut writer) = stream.into_split();
                let mut reader = tokio::io::BufReader::new(reader);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut out =
                    serde_json::json!({"ok": true, "event_id": 7, "digest": "abc"}).to_string();
                out.push('\n');
                let _ = writer.write_all(out.as_bytes()).await;
                let _ = writer.flush().await;
            });
        }
    })
}
