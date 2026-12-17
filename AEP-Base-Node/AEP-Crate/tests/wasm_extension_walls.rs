//! Integration tests proving custom Admit walls of kind `wasm_extension`:
//! 1. Trapping extension wall closes as a wall without altering built-in walls.
//! 2. Infinite-looping extension wall is stopped by fuel limit and closes as a wall.
//! 3. Extension walls requesting forbidden imports (`aep:host/signer`, `aep:host/keys`,
//!    `wasi:filesystem/*`, `wasi:sockets/*`) are refused before load.
//! 4. Registry entries of kind `wasm_extension` load both the Rust example wall and
//!    the second-language WAT example wall, run them in the single Admit pass alongside
//!    built-in walls against `extension-wall-vectors.json` and preserve byte-identical
//!    built-in wall verdicts across the full `envelope-v1.json` conformance suite.
//! 5. Extension wall limits declared in manifests are strictly clamped to `base-node.json`.

#![cfg(feature = "wasm-kernel")]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use aep_base_node::wasm_kernel::{
    sign_component_bytes, BaseNodeWasmKernel, ExtensionWallContract, KernelComponentKind,
    WasmKernelError,
};
use aep_base_node::wasm_kernel_config::{WasmKernelConfig, WasmKernelLimits};
use aep_envelope::{admit as native_envelope_admit, EnvelopeAction, Snapshot};
use aep_lattice_crypto::generate_sign_keypair;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

fn components_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("AEP_WASM_COMPONENTS_DIR") {
        return PathBuf::from(dir);
    }
    let root = repo_root();
    let candidates = [
        root.join("rust/target/wasm-diff/wasm32-wasip2/release"),
        root.join("rust/target/wasm-build/wasm32-wasip2/release"),
        root.join("rust/target/wasm32-wasip2/release"),
    ];
    for c in candidates {
        if c.join("aep_wasm_example_wall_rust.wasm").exists() {
            return c;
        }
    }
    panic!(
        "aep_wasm_example_wall_rust.wasm not found; build with `cargo build --offline --locked --target wasm32-wasip2 --release -p aep-wasm-admit -p aep-wasm-example-wall-rust` or set AEP_WASM_COMPONENTS_DIR"
    );
}

fn clean_allow_envelope() -> String {
    json!({
        "action": {
            "action_path": "action:write",
            "agent_id": "agent-a",
            "payload": { "note": "clean payload" },
            "tool": "read_file",
            "dest_dock": "inference_engine",
            "scene_id": "scene-a",
            "agent_ts_ms": 10000,
            "sequence_number": 1,
            "anomaly_score": 0.1
        },
        "snapshot": {
            "proven_scene_ids": ["scene-a"],
            "allowed_docks": ["inference_engine"],
            "bridge_ts_ms": 10000,
            "satisfied_actions": ["root:ping"],
            "permit_tools": ["read_file"],
            "lattice_nodes": {
                "root:ping": {
                    "action_path": "root:ping",
                    "parents": [],
                    "agent_permission": ["*"],
                    "category": "system_event",
                    "wrap": ""
                },
                "action:write": {
                    "action_path": "action:write",
                    "parents": ["root:ping"],
                    "agent_permission": ["agent-a"],
                    "category": "agent_action",
                    "wrap": ""
                }
            }
        }
    })
    .to_string()
}

fn build_synthetic_extension_wat(body: &str) -> Vec<u8> {
    let src = format!(
        r#"(component
  (core module $m
    (memory (export "memory") 1)
    (global $heap (mut i32) (i32.const 4096))
    (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
      (local $p i32)
      (local.set $p (global.get $heap))
      (global.set $heap (i32.add (local.get $p) (local.get 3)))
      (local.get $p)
    )
    (func (export "evaluate") (param i32 i32) (result i32)
      {body}
    )
  )
  (core instance $i (instantiate $m))
  (type $verdict (record (field "id" string) (field "closed" bool) (field "reason" string)))
  (alias core export $i "memory" (core memory $mem))
  (alias core export $i "cabi_realloc" (core func $realloc))
  (alias core export $i "evaluate" (core func $core_eval))
  (func $eval (param "envelope-json" string) (result $verdict)
    (canon lift (core func $core_eval) (memory $mem) (realloc $realloc))
  )
  (instance $wall_iface
    (export "wall-verdict" (type $verdict))
    (export "evaluate" (func $eval))
  )
  (export "aep:extension-wall/wall@2.9.0" (instance $wall_iface))
)"#
    );
    wat::parse_str(&src).expect("valid WAT component")
}

fn build_forbidden_import_extension(import_name: &str) -> Vec<u8> {
    let src = format!(
        r#"(component
  (import "{import_name}" (instance))
  (core module $m
    (memory (export "memory") 1)
    (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32) (i32.const 4096))
    (func (export "evaluate") (param i32 i32) (result i32) (i32.const 1024))
  )
  (core instance $i (instantiate $m))
  (type $verdict (record (field "id" string) (field "closed" bool) (field "reason" string)))
  (alias core export $i "memory" (core memory $mem))
  (alias core export $i "cabi_realloc" (core func $realloc))
  (alias core export $i "evaluate" (core func $core_eval))
  (func $eval (param "envelope-json" string) (result $verdict)
    (canon lift (core func $core_eval) (memory $mem) (realloc $realloc))
  )
  (instance $wall_iface
    (export "wall-verdict" (type $verdict))
    (export "evaluate" (func $eval))
  )
  (export "aep:extension-wall/wall@2.9.0" (instance $wall_iface))
)"#
    );
    wat::parse_str(&src).expect("valid WAT component with forbidden import")
}

#[test]
fn trapping_extension_wall_closes_as_wall() {
    let mut host = BaseNodeWasmKernel::new(WasmKernelLimits::default(), None).expect("host");
    let trapping = build_synthetic_extension_wat("(unreachable)");
    host.load_extension_wall_bytes("trapping_wall", &trapping, None)
        .expect("load trapping extension");

    let verdict = host.judge_envelope_with_extensions(
        &clean_allow_envelope(),
        10_000,
        "2026-12-06T00:00:00Z",
    );
    assert!(!verdict.allow, "trapping extension wall must close Admit");
    assert!(
        verdict
            .closed
            .iter()
            .any(|w| w.id == "ext.trapping_wall.trap"),
        "expected ext.trapping_wall.trap in closed walls, got: {:?}",
        verdict.closed
    );
}

#[test]
fn looping_extension_wall_exhausts_fuel_and_closes_as_wall() {
    let limits = WasmKernelLimits {
        fuel_per_call: 50_000,
        ..WasmKernelLimits::default()
    };
    let mut host = BaseNodeWasmKernel::new(limits, None).expect("host");
    let looping = build_synthetic_extension_wat("(loop $spin (br $spin)) (i32.const 1024)");
    host.load_extension_wall_bytes("looping_wall", &looping, None)
        .expect("load looping extension");

    let verdict = host.judge_envelope_with_extensions(
        &clean_allow_envelope(),
        10_000,
        "2026-12-06T00:00:00Z",
    );
    assert!(
        !verdict.allow,
        "out-of-fuel extension wall must close Admit"
    );
    assert!(
        verdict
            .closed
            .iter()
            .any(|w| w.id == "ext.looping_wall.fuel_exhausted"),
        "expected ext.looping_wall.fuel_exhausted in closed walls, got: {:?}",
        verdict.closed
    );
}

#[test]
fn extension_wall_requesting_forbidden_imports_is_refused() {
    let mut host = BaseNodeWasmKernel::new(WasmKernelLimits::default(), None).expect("host");
    for forbidden in [
        "aep:host/signer@2.9.0",
        "aep:host/keys@2.9.0",
        "wasi:filesystem/types@0.2.0",
        "wasi:sockets/tcp@0.2.0",
    ] {
        let bytes = build_forbidden_import_extension(forbidden);
        let err = host
            .load_extension_wall_bytes("evil_ext", &bytes, None)
            .expect_err("forbidden import must be refused");
        assert!(
            matches!(err, WasmKernelError::ForbiddenImport { ref import, .. } if import == forbidden),
            "expected ForbiddenImport({forbidden}), got {err:?}"
        );
    }
}

#[test]
fn extension_wall_limits_are_clamped_to_base_node_limits() {
    let base_limits = WasmKernelLimits {
        fuel_per_call: 25_000,
        max_memory_bytes: 2 * 1024 * 1024,
        max_table_elements: 512,
        max_wasm_stack_bytes: 64 * 1024,
    };
    let mut host = BaseNodeWasmKernel::new(base_limits.clone(), None).expect("host");
    let wat_src = std::fs::read_to_string(
        repo_root().join("AEP-Components/wasm-components/example-wall-wat/wall.wat"),
    )
    .expect("read example-wall-wat/wall.wat");
    let wasm_bytes = wat::parse_str(&wat_src).expect("compile example-wall-wat");
    let oversized_contract = ExtensionWallContract {
        wall_id: Some("ext.wat.no_bulk_export".into()),
        max_fuel: Some(999_999_999),
        max_memory_bytes: Some(512 * 1024 * 1024),
        max_table_elements: Some(999_999),
        max_wasm_stack_bytes: Some(16 * 1024 * 1024),
    };
    let info = host
        .load_extension_wall_bytes("example-wall-wat", &wasm_bytes, Some(&oversized_contract))
        .expect("load with clamped limits");
    assert_eq!(info.limits, base_limits);
    assert!(info.imports.is_empty(), "WAT wall imports nothing");
}

fn stage_signed_registry(
    registry_dir: &Path,
    artifacts_dir: &Path,
    wasm_release_dir: &Path,
) -> WasmKernelConfig {
    let signer = generate_sign_keypair();
    let root = repo_root();

    // 1. Copy Rust example wall artifact and sign it.
    let rust_wasm = std::fs::read(wasm_release_dir.join("aep_wasm_example_wall_rust.wasm"))
        .expect("read aep_wasm_example_wall_rust.wasm");
    let (rust_digest, rust_sig) = sign_component_bytes(&rust_wasm, &signer).expect("sign rust");
    std::fs::write(
        artifacts_dir.join("aep_wasm_example_wall_rust.wasm"),
        &rust_wasm,
    )
    .expect("write rust wasm");
    std::fs::write(
        artifacts_dir.join("aep_wasm_example_wall_rust.wasm.sig"),
        &rust_sig,
    )
    .expect("write rust sig");

    // 2. Compile WAT example wall source into a WebAssembly component and sign it.
    let wat_src = std::fs::read_to_string(
        root.join("AEP-Components/wasm-components/example-wall-wat/wall.wat"),
    )
    .expect("read wall.wat");
    let wat_wasm = wat::parse_str(&wat_src).expect("compile wall.wat");
    let (wat_digest, wat_sig) = sign_component_bytes(&wat_wasm, &signer).expect("sign wat");
    std::fs::write(artifacts_dir.join("example_wall_wat.wasm"), &wat_wasm).expect("write wat wasm");
    std::fs::write(artifacts_dir.join("example_wall_wat.wasm.sig"), &wat_sig)
        .expect("write wat sig");

    // 3. Copy both `kind: "wasm_extension"` manifests into the registry directory alongside a
    //    non-extension registry entry to verify kind filtering.
    for (src_rel, dst_name, digest) in [
        (
            "AEP-Components/wasm-components/example-wall-rust/manifest.json",
            "example-wall-rust.json",
            &rust_digest,
        ),
        (
            "AEP-Components/wasm-components/example-wall-wat/manifest.json",
            "example-wall-wat.json",
            &wat_digest,
        ),
    ] {
        let raw = std::fs::read_to_string(root.join(src_rel)).expect("read extension manifest");
        let mut doc: Value = serde_json::from_str(&raw).expect("parse extension manifest");
        doc["implementation"]["sha256"] = Value::String(digest.clone());
        std::fs::write(
            registry_dir.join(dst_name),
            serde_json::to_string_pretty(&doc).expect("encode extension manifest"),
        )
        .expect("write registry manifest");
    }
    std::fs::write(
        registry_dir.join("ignored-library.json"),
        r#"{"manifest_version":"1","id":"ignored-lib","kind":"library"}"#,
    )
    .expect("write non-extension manifest");

    // 4. Also stage the signed `aep:admit` kernel component so the single Admit pass runs
    //    both the WASM Admit kernel and both `wasm_extension` walls together.
    let admit_wasm = std::fs::read(wasm_release_dir.join("aep_wasm_admit.wasm"))
        .expect("read aep_wasm_admit.wasm");
    let (admit_digest, admit_sig) = sign_component_bytes(&admit_wasm, &signer).expect("sign admit");
    std::fs::write(artifacts_dir.join("admit.wasm"), &admit_wasm).expect("write admit wasm");
    std::fs::write(artifacts_dir.join("admit.wasm.sig"), &admit_sig).expect("write admit sig");

    let mut cfg = WasmKernelConfig {
        enabled: true,
        components_dir: Some(artifacts_dir.display().to_string()),
        extensions_registry_dir: Some(registry_dir.display().to_string()),
        extensions_dir: Some(artifacts_dir.display().to_string()),
        trusted_signing_keys: vec![hex::encode(&signer.public)],
        pinned_digests: Default::default(),
        limits: WasmKernelLimits::default(),
    };
    cfg.pinned_digests.insert("admit".into(), admit_digest);
    // Keep extension pins in a separate config clone for registry verification so load_from_config
    // only treats core kernel names in pinned_digests.
    let _ = (rust_digest, wat_digest);
    cfg
}

#[test]
fn registry_loads_wasm_extension_manifests_and_runs_vectors_in_single_pass() {
    let wasm_dir = components_dir();
    let tmp = tempfile::tempdir().expect("tempdir");
    let registry_dir = tmp.path().join("registry");
    let artifacts_dir = tmp.path().join("artifacts");
    std::fs::create_dir_all(&registry_dir).expect("mkdir registry");
    std::fs::create_dir_all(&artifacts_dir).expect("mkdir artifacts");

    let cfg = stage_signed_registry(&registry_dir, &artifacts_dir, &wasm_dir);
    let host = BaseNodeWasmKernel::load_from_config(tmp.path(), &cfg, None)
        .expect("load_from_config loads admit component and both wasm_extension walls");
    assert!(host.loaded_info(KernelComponentKind::Admit).is_some());
    let loaded_exts = host.loaded_extension_walls();
    assert_eq!(loaded_exts.len(), 2, "expected Rust + WAT extension walls");
    assert_eq!(loaded_exts[0].id, "example-wall-rust");
    assert_eq!(loaded_exts[1].id, "example-wall-wat");

    // 1. Run every conformance vector in extension-wall-vectors.json inside the single Admit pass.
    let vec_path = repo_root().join("AEP-Components/wasm-components/extension-wall-vectors.json");
    let vec_doc: Value =
        serde_json::from_str(&std::fs::read_to_string(&vec_path).expect("read vectors"))
            .expect("parse vectors");
    let vectors = vec_doc["vectors"].as_array().expect("vectors array");
    assert!(!vectors.is_empty());

    for v in vectors {
        let vid = v["id"].as_str().expect("vector id");
        let env_json = json!({
            "action": v["action"],
            "snapshot": v["snapshot"],
        })
        .to_string();
        let res = host.judge_envelope_with_extensions(&env_json, 10_000, "2026-12-06T00:00:00Z");

        let expect_allow = v["expect_allow"].as_bool().expect("expect_allow");
        assert_eq!(res.allow, expect_allow, "vector {vid}: allow mismatch");

        let mut expected_closed: Vec<String> = v["expect_builtin_closed"]
            .as_array()
            .expect("expect_builtin_closed")
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect();
        expected_closed.extend(
            v["expect_extension_closed"]
                .as_array()
                .expect("expect_extension_closed")
                .iter()
                .map(|x| x.as_str().unwrap().to_string()),
        );
        let actual_closed: Vec<String> = res.closed.iter().map(|w| w.id.clone()).collect();
        assert_eq!(
            actual_closed, expected_closed,
            "vector {vid}: closed walls mismatch"
        );

        // Verify built-in walls are byte-identical to native Admit with zero extensions.
        let action: EnvelopeAction =
            serde_json::from_value(v["action"].clone()).expect("EnvelopeAction");
        let snapshot: Snapshot = serde_json::from_value(v["snapshot"].clone()).expect("Snapshot");
        let native = native_envelope_admit(&action, &snapshot);
        let actual_builtin: Vec<(String, String)> = res
            .closed
            .iter()
            .filter(|w| !w.id.starts_with("ext."))
            .map(|w| (w.id.clone(), w.reason.clone()))
            .collect();
        let native_builtin: Vec<(String, String)> = native
            .closed
            .iter()
            .map(|w| (w.id.clone(), w.reason.clone()))
            .collect();
        assert_eq!(
            actual_builtin, native_builtin,
            "vector {vid}: built-in walls drifted from native Admit"
        );
    }

    // 2. Run the entire built-in Admit conformance suite (envelope-v1.json) with both example
    //    extension walls registered and verify every built-in wall verdict stays byte-identical.
    let env_v1_path = repo_root().join("AEP-Components/envelope/vectors/envelope-v1.json");
    let env_v1_doc: Value =
        serde_json::from_str(&std::fs::read_to_string(&env_v1_path).expect("read envelope-v1"))
            .expect("parse envelope-v1");
    for v in env_v1_doc["vectors"]
        .as_array()
        .expect("envelope-v1 vectors")
    {
        let vid = v["id"].as_str().expect("id");
        let env_json = json!({
            "action": v["action"],
            "snapshot": v["snapshot"],
        })
        .to_string();
        let action: EnvelopeAction =
            serde_json::from_value(v["action"].clone()).expect("EnvelopeAction");
        let snapshot: Snapshot = serde_json::from_value(v["snapshot"].clone()).expect("Snapshot");
        let native = native_envelope_admit(&action, &snapshot);
        let with_ext =
            host.judge_envelope_with_extensions(&env_json, 10_000, "2026-12-06T00:00:00Z");
        assert_eq!(
            with_ext.allow, native.allow,
            "envelope-v1 {vid}: allow changed with example extension walls registered"
        );
        let actual_closed: Vec<(String, String)> = with_ext
            .closed
            .iter()
            .map(|w| (w.id.clone(), w.reason.clone()))
            .collect();
        let native_closed: Vec<(String, String)> = native
            .closed
            .iter()
            .map(|w| (w.id.clone(), w.reason.clone()))
            .collect();
        assert_eq!(
            actual_closed, native_closed,
            "envelope-v1 {vid}: closed walls drifted from native Admit"
        );
    }
}

#[test]
fn aep_sec_060_enabled_kernel_requires_pin_and_trusted_keys() {
    let wasm_dir = components_dir();
    let tmp = tempfile::tempdir().expect("tempdir");
    let registry_dir = tmp.path().join("registry");
    let artifacts_dir = tmp.path().join("artifacts");
    std::fs::create_dir_all(&registry_dir).expect("mkdir registry");
    std::fs::create_dir_all(&artifacts_dir).expect("mkdir artifacts");

    let cfg = stage_signed_registry(&registry_dir, &artifacts_dir, &wasm_dir);

    // 1. Empty trusted_signing_keys must be refused by extension loader when wasm_kernel is enabled.
    let mut no_keys_cfg = cfg.clone();
    no_keys_cfg.trusted_signing_keys.clear();
    let mut host_no_keys = BaseNodeWasmKernel::new(no_keys_cfg.limits.clone(), None).expect("host");
    let err_no_keys = host_no_keys.load_extension_walls_from_registry(
        &registry_dir,
        &artifacts_dir,
        Some(&no_keys_cfg),
    );
    assert!(
        matches!(err_no_keys, Err(WasmKernelError::NoTrustedSigningKeys)),
        "expected NoTrustedSigningKeys, got {err_no_keys:?}"
    );

    // 2. Removing implementation.sha256 from an extension manifest must be refused.
    let manifest_path = registry_dir.join("example-wall-rust.json");
    let raw = std::fs::read_to_string(&manifest_path).expect("read manifest");
    let mut doc: Value = serde_json::from_str(&raw).expect("parse manifest");
    doc["implementation"]
        .as_object_mut()
        .expect("implementation object")
        .remove("sha256");
    std::fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&doc).expect("encode manifest"),
    )
    .expect("write stripped manifest");
    let err_no_pin = BaseNodeWasmKernel::load_from_config(tmp.path(), &cfg, None);
    assert!(
        matches!(err_no_pin, Err(WasmKernelError::MissingDigestPin(_))),
        "expected MissingDigestPin"
    );
}
