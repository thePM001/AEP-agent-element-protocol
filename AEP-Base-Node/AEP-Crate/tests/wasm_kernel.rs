//! Integration and refusal proofs for the Base Node `wasm-kernel` feature:
//! 1. Tampered component refused before load (`DigestMismatch`).
//! 2. Unsigned or untrusted-key component refused before load (`MissingSignature` / `InvalidSignature`).
//! 3. Looping component stopped by fuel ceiling and counted as DENY (`wasm.kernel.fuel_exhausted`).
//! 4. Trapping component stopped and counted as DENY (`wasm.kernel.trap`).
//! 5. Component requesting extra/forbidden imports refused before load (`ForbiddenImport`).
//! 6. Private signing keys never reach any component (`aep:host/signer` stays strictly host-side).
//! 7. Full Admit conformance suite (golden writing, collect-all, envelope v1 and conformance v2 writing)
//!    matches native verdicts byte for byte through signed, digest-pinned `BaseNodeWasmKernel`.

#![cfg(feature = "wasm-kernel")]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use aep_admit::{admit_collect_all, admit_collect_all_strict, compile_writing_walls, AdmitWall};
use aep_base_node::wasm_kernel::{
    sign_component_bytes, BaseNodeWasmKernel, HostSigner, KernelComponentKind, WasmKernelError,
};
use aep_base_node::wasm_kernel_config::{WasmKernelConfig, WasmKernelLimits};
use aep_envelope::{admit as envelope_admit, EnvelopeAction, Snapshot};
use aep_kernel_types::{from_closed, AdmitResult, ClosedWall};
use aep_lattice_channel::{build_frame, frame_digest, DockingPort};
use aep_lattice_crypto::{generate_kem_keypair, generate_sign_keypair, mldsa65_sign_detached};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("AEP-Base-Node")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn find_built_component(stem: &str) -> PathBuf {
    let filename = format!("aep_wasm_{stem}.wasm");
    if let Ok(dir) = std::env::var("AEP_WASM_COMPONENTS_DIR") {
        let candidate = PathBuf::from(dir).join(&filename);
        if candidate.is_file() {
            return candidate;
        }
    }
    let mut roots = Vec::new();
    if let Ok(td) = std::env::var("CARGO_TARGET_DIR") {
        roots.push(PathBuf::from(td));
    }
    let root = repo_root();
    roots.push(root.join("rust/target/wasm-diff"));
    roots.push(root.join("rust/target/wasm-build"));
    roots.push(root.join("rust/target"));
    for base in &roots {
        for profile in ["release", "debug"] {
            let candidate = base.join("wasm32-wasip2").join(profile).join(&filename);
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    panic!(
        "built component {filename} not found; build with `cargo build --target wasm32-wasip2 --release -p aep-wasm-{stem}` or set AEP_WASM_COMPONENTS_DIR"
    );
}

#[derive(Clone, Copy)]
enum SyntheticBehavior {
    InfiniteLoop,
    Trap,
}

/// Build a valid WebAssembly Component that exports `aep:admit/gate@2.9.0` with no forbidden
/// imports whose core `judge` (and `collect-all` / `check-writing`) executes either an
/// infinite loop or an `unreachable` trap.
fn build_synthetic_admit_component(behavior: SyntheticBehavior) -> Vec<u8> {
    use wasm_encoder::{
        BlockType, CanonicalOption, CodeSection, Component as EncComponent, ComponentExportKind,
        ComponentExportSection, ComponentInstanceSection, ComponentTypeSection, ExportKind,
        ExportSection, Function, FunctionSection, Instruction, MemorySection, MemoryType, Module,
        ModuleSection, PrimitiveValType, TypeSection, ValType,
    };

    // 1. Minimal core module with memory, cabi_realloc and a start function that loops or traps.
    let mut core = Module::new();
    let mut core_types = TypeSection::new();
    // type 0: () -> ()
    core_types.ty().function([], []);
    // type 1: (i32, i32, i32, i32) -> i32  (cabi_realloc)
    core_types.ty().function(
        [ValType::I32, ValType::I32, ValType::I32, ValType::I32],
        [ValType::I32],
    );
    // type 2: (i32, i32) -> i32 (judge(ptr, len) -> retptr)
    core_types
        .ty()
        .function([ValType::I32, ValType::I32], [ValType::I32]);
    // type 3: (i32, i32, i32) -> i32 (collect-all(ptr, len, strict) -> retptr)
    core_types
        .ty()
        .function([ValType::I32, ValType::I32, ValType::I32], [ValType::I32]);
    core.section(&core_types);

    let mut funcs = FunctionSection::new();
    funcs.function(1); // func 0: cabi_realloc
    funcs.function(2); // func 1: judge
    funcs.function(3); // func 2: collect-all
    funcs.function(2); // func 3: check-writing
    core.section(&funcs);

    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: Some(2),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    core.section(&mems);

    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export("cabi_realloc", ExportKind::Func, 0);
    exports.export("judge", ExportKind::Func, 1);
    exports.export("collect-all", ExportKind::Func, 2);
    exports.export("check-writing", ExportKind::Func, 3);
    core.section(&exports);

    let mut code = CodeSection::new();
    // cabi_realloc: return fixed offset 1024 inside linear memory
    let mut realloc_fn = Function::new([]);
    realloc_fn.instruction(&Instruction::I32Const(1024));
    realloc_fn.instruction(&Instruction::End);
    code.function(&realloc_fn);

    let make_body = |beh: SyntheticBehavior| {
        let mut f = Function::new([]);
        match beh {
            SyntheticBehavior::InfiniteLoop => {
                f.instruction(&Instruction::Loop(BlockType::Empty));
                f.instruction(&Instruction::Br(0));
                f.instruction(&Instruction::End);
                f.instruction(&Instruction::I32Const(0));
            }
            SyntheticBehavior::Trap => {
                f.instruction(&Instruction::Unreachable);
            }
        }
        f.instruction(&Instruction::End);
        f
    };
    code.function(&make_body(behavior));
    code.function(&make_body(behavior));
    code.function(&make_body(behavior));
    core.section(&code);

    // 2. Wrap into a valid WebAssembly Component exporting `aep:admit/gate@2.9.0`.
    let mut comp = EncComponent::new();
    comp.section(&ModuleSection(&core));

    // Core instance 0 = instantiate core module 0 with no args.
    let mut core_insts = wasm_encoder::InstanceSection::new();
    core_insts.instantiate(0, std::iter::empty::<(&str, wasm_encoder::ModuleArg)>());
    comp.section(&core_insts);

    // Alias core memory, realloc and functions from core instance 0.
    let mut aliases = wasm_encoder::ComponentAliasSection::new();
    aliases.alias(wasm_encoder::Alias::CoreInstanceExport {
        instance: 0,
        kind: ExportKind::Memory,
        name: "memory",
    });
    aliases.alias(wasm_encoder::Alias::CoreInstanceExport {
        instance: 0,
        kind: ExportKind::Func,
        name: "cabi_realloc",
    });
    aliases.alias(wasm_encoder::Alias::CoreInstanceExport {
        instance: 0,
        kind: ExportKind::Func,
        name: "judge",
    });
    aliases.alias(wasm_encoder::Alias::CoreInstanceExport {
        instance: 0,
        kind: ExportKind::Func,
        name: "collect-all",
    });
    aliases.alias(wasm_encoder::Alias::CoreInstanceExport {
        instance: 0,
        kind: ExportKind::Func,
        name: "check-writing",
    });
    comp.section(&aliases);

    // Component types matching `aep:admit/gate@2.9.0`:
    // type 0: record wall-input { id: string, closed: bool, reason: string }
    // type 1: record closed-wall { id: string, reason: string, wall-class: string }
    // type 2: list<closed-wall>
    // type 3: list<string>
    // type 4: option<string>
    // type 5: record verdict { allow: bool, closed-walls: list<closed-wall>, closed-ids: list<string>, closed-set-key: string, deny-report-json: option<string> }
    // type 6: list<wall-input>
    // type 7: func(envelope-json: string) -> verdict
    // type 8: func(walls: list<wall-input>, strict: bool) -> verdict
    // type 9: func(text: string) -> verdict
    let mut ctypes = ComponentTypeSection::new();
    ctypes.defined_type().record([
        (
            "id",
            wasm_encoder::ComponentValType::Primitive(PrimitiveValType::String),
        ),
        (
            "closed",
            wasm_encoder::ComponentValType::Primitive(PrimitiveValType::Bool),
        ),
        (
            "reason",
            wasm_encoder::ComponentValType::Primitive(PrimitiveValType::String),
        ),
    ]);
    ctypes.defined_type().record([
        (
            "id",
            wasm_encoder::ComponentValType::Primitive(PrimitiveValType::String),
        ),
        (
            "reason",
            wasm_encoder::ComponentValType::Primitive(PrimitiveValType::String),
        ),
        (
            "wall-class",
            wasm_encoder::ComponentValType::Primitive(PrimitiveValType::String),
        ),
    ]);
    ctypes
        .defined_type()
        .list(wasm_encoder::ComponentValType::Type(1));
    ctypes
        .defined_type()
        .list(wasm_encoder::ComponentValType::Primitive(
            PrimitiveValType::String,
        ));
    ctypes
        .defined_type()
        .option(wasm_encoder::ComponentValType::Primitive(
            PrimitiveValType::String,
        ));
    ctypes.defined_type().record([
        (
            "allow",
            wasm_encoder::ComponentValType::Primitive(PrimitiveValType::Bool),
        ),
        ("closed-walls", wasm_encoder::ComponentValType::Type(2)),
        ("closed-ids", wasm_encoder::ComponentValType::Type(3)),
        (
            "closed-set-key",
            wasm_encoder::ComponentValType::Primitive(PrimitiveValType::String),
        ),
        ("deny-report-json", wasm_encoder::ComponentValType::Type(4)),
    ]);
    ctypes
        .defined_type()
        .list(wasm_encoder::ComponentValType::Type(0));
    ctypes
        .function()
        .params([(
            "envelope-json",
            wasm_encoder::ComponentValType::Primitive(PrimitiveValType::String),
        )])
        .result(Some(wasm_encoder::ComponentValType::Type(5)));
    ctypes
        .function()
        .params([
            ("walls", wasm_encoder::ComponentValType::Type(6)),
            (
                "strict",
                wasm_encoder::ComponentValType::Primitive(PrimitiveValType::Bool),
            ),
        ])
        .result(Some(wasm_encoder::ComponentValType::Type(5)));
    ctypes
        .function()
        .params([(
            "text",
            wasm_encoder::ComponentValType::Primitive(PrimitiveValType::String),
        )])
        .result(Some(wasm_encoder::ComponentValType::Type(5)));
    comp.section(&ctypes);

    // Lift core funcs 1, 2, 3 to component funcs 0, 1, 2 using memory 0 and realloc func 0.
    let opts = [
        CanonicalOption::UTF8,
        CanonicalOption::Memory(0),
        CanonicalOption::Realloc(0),
    ];
    let mut canons = wasm_encoder::CanonicalFunctionSection::new();
    canons.lift(1, 7, opts);
    canons.lift(2, 8, opts);
    canons.lift(3, 9, opts);
    comp.section(&canons);

    // Export an instance implementing `aep:admit/gate@2.9.0`.
    let mut comp_insts = ComponentInstanceSection::new();
    comp_insts.export_items([
        ("wall-input", ComponentExportKind::Type, 0),
        ("closed-wall", ComponentExportKind::Type, 1),
        ("verdict", ComponentExportKind::Type, 5),
        ("judge", ComponentExportKind::Func, 0),
        ("collect-all", ComponentExportKind::Func, 1),
        ("check-writing", ComponentExportKind::Func, 2),
    ]);
    comp.section(&comp_insts);

    let mut comp_exports = ComponentExportSection::new();
    comp_exports.export(
        "aep:admit/gate@2.9.0",
        ComponentExportKind::Instance,
        0,
        None,
    );
    comp.section(&comp_exports);

    comp.finish()
}

/// Build a minimal valid component importing an undeclared / forbidden interface.
fn build_forbidden_import_component(import_name: &str) -> Vec<u8> {
    use wasm_encoder::{
        Component as EncComponent, ComponentImportSection, ComponentTypeRef, ComponentTypeSection,
        ComponentValType, InstanceType,
    };

    let mut comp = EncComponent::new();
    let mut inst = InstanceType::new();
    inst.ty()
        .function()
        .params(std::iter::empty::<(&str, ComponentValType)>())
        .result(None);
    inst.export("probe", ComponentTypeRef::Func(0));
    let mut types = ComponentTypeSection::new();
    types.instance(&inst);
    comp.section(&types);
    let mut imports = ComponentImportSection::new();
    imports.import(import_name, ComponentTypeRef::Instance(0));
    comp.section(&imports);
    comp.finish()
}

fn write_signed_component(
    components_dir: &Path,
    name: &str,
    wasm_bytes: &[u8],
    signer: &aep_lattice_crypto::SignKeypair,
) -> String {
    let (digest, sig) = sign_component_bytes(wasm_bytes, signer).expect("sign component");
    std::fs::write(components_dir.join(format!("{name}.wasm")), wasm_bytes).expect("write wasm");
    std::fs::write(components_dir.join(format!("{name}.wasm.sig")), sig).expect("write sig");
    digest
}

fn config_with_single(
    components_dir: &Path,
    name: &str,
    digest: String,
    trusted_pub: &[u8],
    limits: WasmKernelLimits,
) -> WasmKernelConfig {
    let mut pins = BTreeMap::new();
    pins.insert(name.to_string(), digest);
    WasmKernelConfig {
        enabled: true,
        components_dir: Some(components_dir.display().to_string()),
        extensions_registry_dir: None,
        extensions_dir: None,
        trusted_signing_keys: vec![hex::encode(trusted_pub)],
        pinned_digests: pins,
        limits,
    }
}

#[test]
fn refuses_tampered_component_before_load() {
    let dir = TempDir::new().expect("tempdir");
    let comp_dir = dir.path().join("components");
    std::fs::create_dir_all(&comp_dir).expect("mkdir");
    let signer = generate_sign_keypair();
    let mut bytes = build_synthetic_admit_component(SyntheticBehavior::Trap);
    let pinned = write_signed_component(&comp_dir, "admit", &bytes, &signer);

    // Tamper 1 byte on disk after signing and pinning.
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    std::fs::write(comp_dir.join("admit.wasm"), &bytes).expect("tamper write");

    let cfg = config_with_single(
        &comp_dir,
        "admit",
        pinned,
        &signer.public,
        WasmKernelLimits::default(),
    );
    let err = BaseNodeWasmKernel::load_from_config(dir.path(), &cfg, None)
        .err()
        .expect("tampered component must be refused before load");
    assert!(
        matches!(err, WasmKernelError::DigestMismatch { ref component, .. } if component == "admit"),
        "expected DigestMismatch, got {err:?}"
    );
}

#[test]
fn refuses_unsigned_component_before_load() {
    let dir = TempDir::new().expect("tempdir");
    let comp_dir = dir.path().join("components");
    std::fs::create_dir_all(&comp_dir).expect("mkdir");
    let trusted_signer = generate_sign_keypair();
    let untrusted_signer = generate_sign_keypair();
    let bytes = build_synthetic_admit_component(SyntheticBehavior::Trap);

    // Case 1: Missing .sig file altogether.
    let pinned = write_signed_component(&comp_dir, "admit", &bytes, &trusted_signer);
    std::fs::remove_file(comp_dir.join("admit.wasm.sig")).expect("remove sig");
    let cfg = config_with_single(
        &comp_dir,
        "admit",
        pinned.clone(),
        &trusted_signer.public,
        WasmKernelLimits::default(),
    );
    let err = BaseNodeWasmKernel::load_from_config(dir.path(), &cfg, None)
        .err()
        .expect("unsigned component must be refused before load");
    assert!(
        matches!(err, WasmKernelError::MissingSignature { ref component, .. } if component == "admit"),
        "expected MissingSignature, got {err:?}"
    );

    // Case 2: Signed by an untrusted ML-DSA-65 key.
    let _ = write_signed_component(&comp_dir, "admit", &bytes, &untrusted_signer);
    let err2 = BaseNodeWasmKernel::load_from_config(dir.path(), &cfg, None)
        .err()
        .expect("untrusted-signer component must be refused before load");
    assert!(
        matches!(err2, WasmKernelError::InvalidSignature { ref component, .. } if component == "admit"),
        "expected InvalidSignature, got {err2:?}"
    );
}

#[test]
fn looping_component_stopped_by_fuel_counts_as_deny() {
    let dir = TempDir::new().expect("tempdir");
    let comp_dir = dir.path().join("components");
    std::fs::create_dir_all(&comp_dir).expect("mkdir");
    let signer = generate_sign_keypair();
    let bytes = build_synthetic_admit_component(SyntheticBehavior::InfiniteLoop);
    let pinned = write_signed_component(&comp_dir, "admit", &bytes, &signer);

    let limits = WasmKernelLimits {
        fuel_per_call: 50_000,
        ..WasmKernelLimits::default()
    };
    let cfg = config_with_single(&comp_dir, "admit", pinned, &signer.public, limits);
    let host = BaseNodeWasmKernel::load_from_config(dir.path(), &cfg, None)
        .expect("signed looping component loads for runtime fuel test");

    let verdict = host.judge_envelope_json("{}", 1_700_000_000_000, "2026-12-06T00:00:00Z");
    assert!(!verdict.allow, "looping component must deny");
    assert_eq!(
        verdict.closed_ids(),
        vec!["wasm.kernel.fuel_exhausted"],
        "looping component must close wasm.kernel.fuel_exhausted"
    );
}

#[test]
fn trapping_component_counts_as_deny() {
    let dir = TempDir::new().expect("tempdir");
    let comp_dir = dir.path().join("components");
    std::fs::create_dir_all(&comp_dir).expect("mkdir");
    let signer = generate_sign_keypair();
    let bytes = build_synthetic_admit_component(SyntheticBehavior::Trap);
    let pinned = write_signed_component(&comp_dir, "admit", &bytes, &signer);

    let cfg = config_with_single(
        &comp_dir,
        "admit",
        pinned,
        &signer.public,
        WasmKernelLimits::default(),
    );
    let host = BaseNodeWasmKernel::load_from_config(dir.path(), &cfg, None)
        .expect("signed trapping component loads for runtime trap test");

    let verdict = host.judge_envelope_json("{}", 1_700_000_000_000, "2026-12-06T00:00:00Z");
    assert!(!verdict.allow, "trapping component must deny");
    assert_eq!(
        verdict.closed_ids(),
        vec!["wasm.kernel.trap"],
        "trapping component must close wasm.kernel.trap"
    );
}

#[test]
fn refuses_extra_import_component_before_load() {
    let dir = TempDir::new().expect("tempdir");
    let comp_dir = dir.path().join("components");
    std::fs::create_dir_all(&comp_dir).expect("mkdir");
    let signer = generate_sign_keypair();

    for forbidden in [
        "wasi:filesystem/types@0.2.0",
        "wasi:sockets/tcp@0.2.0",
        "evil:exfil/channel@0.1.0",
    ] {
        let bytes = build_forbidden_import_component(forbidden);
        let pinned = write_signed_component(&comp_dir, "admit", &bytes, &signer);
        let cfg = config_with_single(
            &comp_dir,
            "admit",
            pinned,
            &signer.public,
            WasmKernelLimits::default(),
        );
        let err = BaseNodeWasmKernel::load_from_config(dir.path(), &cfg, None)
            .err()
            .expect("forbidden import component must be refused before load");
        assert!(
            matches!(err, WasmKernelError::ForbiddenImport { ref import, .. } if import == forbidden),
            "expected ForbiddenImport({forbidden}), got {err:?}"
        );
    }
}

#[test]
fn base_node_json_parses_limits_and_defaults_to_native() {
    let default_json = r#"{
        "version": "2.9",
        "base_node": {
            "socket_base": "/tmp/aep.sock",
            "lattice_db": "/tmp/aep.db"
        }
    }"#;
    #[derive(Deserialize)]
    struct TestBaseNodeFile {
        base_node: TestSection,
    }
    #[derive(Deserialize)]
    struct TestSection {
        #[serde(default)]
        wasm_kernel: WasmKernelConfig,
    }
    let parsed_default: TestBaseNodeFile =
        serde_json::from_str(default_json).expect("parse default");
    assert!(!parsed_default.base_node.wasm_kernel.enabled);
    assert_eq!(
        parsed_default.base_node.wasm_kernel.limits,
        WasmKernelLimits::default()
    );

    let custom_json = r#"{
        "version": "2.9",
        "base_node": {
            "socket_base": "/tmp/aep.sock",
            "lattice_db": "/tmp/aep.db",
            "wasm_kernel": {
                "enabled": true,
                "trusted_signing_keys": ["abcd"],
                "pinned_digests": {
                    "admit": "0000000000000000000000000000000000000000000000000000000000000000"
                },
                "limits": {
                    "fuel_per_call": 123456,
                    "max_memory_bytes": 16777216,
                    "max_table_elements": 4096,
                    "max_wasm_stack_bytes": 131072
                }
            }
        }
    }"#;
    let parsed_custom: TestBaseNodeFile = serde_json::from_str(custom_json).expect("parse custom");
    let wk = parsed_custom.base_node.wasm_kernel;
    assert!(wk.enabled);
    assert_eq!(wk.limits.fuel_per_call, 123_456);
    assert_eq!(wk.limits.max_memory_bytes, 16_777_216);
    assert_eq!(wk.limits.max_table_elements, 4_096);
    assert_eq!(wk.limits.max_wasm_stack_bytes, 131_072);
    assert_eq!(
        wk.resolve_components_dir(Path::new("/data/aep")),
        PathBuf::from("/data/aep/components")
    );
}

#[derive(Debug, Deserialize)]
struct EnvelopePayload {
    action: EnvelopeAction,
    snapshot: Snapshot,
}

fn normalized_json(res: &AdmitResult) -> Vec<u8> {
    let closed_kernel: Vec<ClosedWall> = res
        .closed
        .iter()
        .map(|w| ClosedWall::new(w.id.clone(), w.reason.clone()))
        .collect();
    let deny_report = if res.allow {
        None
    } else {
        serde_json::to_string(&from_closed(&closed_kernel)).ok()
    };
    serde_json::to_vec(&serde_json::json!({
        "allow": res.allow,
        "closed_ids": res.closed_ids(),
        "closed_set_key": res.closed_set_key(),
        "deny_report_json": deny_report,
    }))
    .expect("serialize normalized verdict")
}

#[test]
fn private_key_stays_in_host_and_full_admit_conformance_matches_native() {
    let dir = TempDir::new().expect("tempdir");
    let comp_dir = dir.path().join("components");
    std::fs::create_dir_all(&comp_dir).expect("mkdir");

    let bundle_signer = generate_sign_keypair();
    let host_receipt_key = generate_sign_keypair();
    let host_signer = HostSigner::from_keypair(host_receipt_key.clone());

    let mut pins = BTreeMap::new();
    for kind in KernelComponentKind::ALL {
        let wasm_path = find_built_component(kind.name());
        let bytes = std::fs::read(&wasm_path).expect("read built component");
        let digest = write_signed_component(&comp_dir, kind.name(), &bytes, &bundle_signer);
        pins.insert(kind.name().to_string(), digest);
    }

    let cfg = WasmKernelConfig {
        enabled: true,
        components_dir: None, // proves default $AEP_DATA/components resolution
        extensions_registry_dir: None,
        extensions_dir: None,
        trusted_signing_keys: vec![hex::encode(&bundle_signer.public)],
        pinned_digests: pins,
        limits: WasmKernelLimits::default(),
    };
    let mut kernel =
        BaseNodeWasmKernel::load_from_config(dir.path(), &cfg, Some(host_signer.clone()))
            .expect("load all 5 signed components from $AEP_DATA/components");

    // 1. Prove zero private key reaches a component: UCM signs strictly through host aep:host/signer,
    //    and Lattice verifies frames/detached signatures strictly with public keys from aep:host/keys.
    let agent_sign = generate_sign_keypair();
    let agent_kem = generate_kem_keypair();
    kernel.register_public_key("agent-1", agent_sign.public.clone());

    let ucm_req = serde_json::json!({
        "program": "input p: money[EUR];\nround(p * 1.081, 2, \"half_even\")",
        "inputs": { "p": "19.90 EUR" },
        "sign": true,
        "program_source": "agent"
    })
    .to_string();
    let ucm_out = kernel
        .eval_ucm(&ucm_req, "2026-12-06T18:00:00Z")
        .expect("ucm host-signed eval");
    let ucm_val: Value = serde_json::from_str(&ucm_out).expect("ucm json");
    let receipt = ucm_val.get("receipt").expect("host-signed receipt present");
    // Host secret key bytes must never appear anywhere in component output or imports.
    let secret_hex = hex::encode(&host_receipt_key.secret);
    assert!(
        !ucm_out.contains(&secret_hex),
        "private key leaked in ucm output"
    );
    let ucm_info = kernel
        .loaded_info(KernelComponentKind::Ucm)
        .expect("ucm info");
    assert!(ucm_info
        .imports
        .iter()
        .any(|i| i == "aep:host/signer@2.9.0"));

    let verify_req = serde_json::json!({
        "receipt": receipt,
        "trusted_keys": [host_signer.public_key_hex()],
        "replay": true
    })
    .to_string();
    let verify_out = kernel
        .verify_ucm(&verify_req)
        .expect("verify host-signed ucm receipt");
    let verify_val: Value = serde_json::from_str(&verify_out).expect("verify json");
    assert_eq!(verify_val["trusted"], Value::Bool(true));

    // Lattice public-key verification of signed channel frame + detached signature.
    let frame = build_frame(
        "chan-1",
        "agent-1",
        "sess-1",
        DockingPort::ValidationEngine,
        "contract-1",
        b"{\"action_path\":\"dock.entry\"}",
        &agent_kem,
        &agent_sign,
        1_700_000_000,
    )
    .expect("build frame");
    let frame_json = serde_json::to_string(&frame).expect("frame json");
    let expected_digest = frame_digest(&frame).expect("native frame digest");
    let lat_res = kernel.verify_lattice_frame(&frame_json, "agent-1");
    assert!(
        lat_res.valid,
        "lattice frame verification should pass: {lat_res:?}"
    );
    assert_eq!(
        lat_res.frame_digest.as_deref(),
        Some(expected_digest.as_str())
    );
    let lat_missing = kernel.verify_lattice_frame(&frame_json, "unknown-key");
    assert!(!lat_missing.valid, "missing public key must deny");

    let det_sig = mldsa65_sign_detached(b"kernel-check", &agent_sign).expect("sign");
    assert!(
        kernel
            .verify_lattice_detached(b"kernel-check", &det_sig, "agent-1")
            .valid
    );
    assert!(
        !kernel
            .verify_lattice_detached(b"kernel-tamper", &det_sig, "agent-1")
            .valid
    );

    // Policy component: GAP v1.3 validation + dynAEP check.
    let gap_doc = "address:\n  domain: com.example.aep\n  id: sample.v1\npattern: \"allow read\"\naction:\n  type: allow\ncomposition:\n  type: atomic\nweight: 1.0\nmetadata:\n  version: \"1.0.0\"\n";
    let gap_res = kernel.load_gap(gap_doc);
    assert!(gap_res.valid, "valid GAP v1.3 doc must pass: {gap_res:?}");
    assert!(!kernel.load_gap("").valid);

    // 2. Full Admit conformance suite through BaseNodeWasmKernel vs native kernel byte-for-byte.
    let root = repo_root();

    // 2a. Admit golden vectors (writing + collect-all forward & reverse).
    let golden_raw =
        std::fs::read_to_string(root.join("AEP-Components/admit/vectors/admit-golden.json"))
            .expect("read admit-golden.json");
    let golden: Value = serde_json::from_str(&golden_raw).expect("parse admit-golden.json");
    let mut checked = 0usize;
    for case in golden["writing_cases"].as_array().expect("writing_cases") {
        let text = case["text"].as_str().expect("text");
        let native = admit_collect_all(&compile_writing_walls(text));
        let wasm = kernel.check_writing(text);
        assert_eq!(normalized_json(&native), normalized_json(&wasm));
        checked += 1;
    }
    for case in golden["collect_all_cases"]
        .as_array()
        .expect("collect_all_cases")
    {
        let strict = case["strict"].as_bool().unwrap_or(false);
        let walls: Vec<AdmitWall> = case["walls"]
            .as_array()
            .expect("walls")
            .iter()
            .map(|w| {
                let id = w["id"].as_str().expect("id");
                if w["closed"].as_bool().unwrap_or(false) {
                    AdmitWall::close(id, w["reason"].as_str().unwrap_or(""))
                } else {
                    AdmitWall::open(id)
                }
            })
            .collect();
        let native = if strict {
            admit_collect_all_strict(&walls)
        } else {
            admit_collect_all(&walls)
        };
        let wasm = kernel.collect_all(&walls, strict);
        assert_eq!(normalized_json(&native), normalized_json(&wasm));
        checked += 1;
    }

    // 2b. Unified Validation Envelope v1 vectors through both `admit` and `envelope` components.
    let env_raw =
        std::fs::read_to_string(root.join("AEP-Components/envelope/vectors/envelope-v1.json"))
            .expect("read envelope-v1.json");
    let env_doc: Value = serde_json::from_str(&env_raw).expect("parse envelope-v1.json");
    for case in env_doc["vectors"].as_array().expect("envelope vectors") {
        let payload = serde_json::json!({
            "action": case["action"],
            "snapshot": case["snapshot"],
        });
        let parsed: EnvelopePayload = serde_json::from_value(payload.clone()).expect("payload");
        let native = envelope_admit(&parsed.action, &parsed.snapshot);
        let wasm_admit =
            kernel.judge_envelope_json(&payload.to_string(), 0, "2026-12-06T00:00:00Z");
        assert_eq!(normalized_json(&native), normalized_json(&wasm_admit));
        let wasm_env = kernel.collect_envelope(
            &case["action"].to_string(),
            &case["snapshot"].to_string(),
            0,
            "2026-12-06T00:00:00Z",
        );
        assert_eq!(normalized_json(&native), normalized_json(&wasm_env.verdict));
        checked += 1;
    }

    // 2c. Conformance v2 writing vectors.
    let v2_raw =
        std::fs::read_to_string(root.join("AEP-Components/conformance/vectors/v2/writing.json"))
            .expect("read v2/writing.json");
    let v2_doc: Value = serde_json::from_str(&v2_raw).expect("parse v2/writing.json");
    for case in v2_doc["cases"].as_array().expect("v2 writing cases") {
        let text = case["input"]["text"].as_str().unwrap_or("");
        let native = admit_collect_all(&compile_writing_walls(text));
        let wasm = kernel.check_writing(text);
        assert_eq!(normalized_json(&native), normalized_json(&wasm));
        checked += 1;
    }

    assert!(
        checked >= 55,
        "expected full Admit conformance coverage, checked {checked}"
    );
}
