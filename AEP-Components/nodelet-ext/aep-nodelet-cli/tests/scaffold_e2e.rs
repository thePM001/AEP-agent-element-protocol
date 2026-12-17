#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct ScopedDir {
    path: PathBuf,
}

impl ScopedDir {
    fn create(label: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aep-nodelet-scaffold-e2e-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        assert!(fs::create_dir_all(&path).is_ok());
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScopedDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn repo_root() -> PathBuf {
    let raw = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    fs::canonicalize(&raw).unwrap_or(raw)
}

#[test]
fn scaffolded_rust_and_ts_projects_resolve_local_repo_and_compile_offline() {
    let bin = env!("CARGO_BIN_EXE_aep-nodelet");
    let root = repo_root();
    let root_str = root.to_string_lossy().to_string();
    let work = ScopedDir::create("build");
    let out_str = work.path().to_string_lossy().to_string();

    // 1. Explicit --aep-repo Rust scaffold.
    let new_rust = match Command::new(bin)
        .args([
            "new",
            "demo-rust-pack",
            "--namespace",
            "com.acme.demorust",
            "--lang",
            "rust",
            "--out",
            &out_str,
            "--aep-repo",
            &root_str,
        ])
        .current_dir(work.path())
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("failed to run aep-nodelet new rust: {e}"),
    };
    assert!(
        new_rust.status.success(),
        "aep-nodelet new rust failed: {}",
        String::from_utf8_lossy(&new_rust.stderr)
    );
    let parsed_rust: serde_json::Value = match serde_json::from_slice(&new_rust.stdout) {
        Ok(v) => v,
        Err(e) => panic!("invalid JSON from aep-nodelet new rust: {e}"),
    };
    assert_eq!(parsed_rust["ok"], serde_json::json!(true));
    assert_eq!(
        parsed_rust["aep_repo_resolved"].as_str(),
        Some(root_str.as_str())
    );

    let rust_proj = work.path().join("demo-rust-pack");
    let cargo_toml = fs::read_to_string(rust_proj.join("Cargo.toml")).unwrap_or_default();
    assert!(
        cargo_toml.contains("[workspace]"),
        "Cargo.toml={cargo_toml}"
    );
    assert!(
        cargo_toml.contains("AEP-Components/nodelet-ext\""),
        "Cargo.toml={cargo_toml}"
    );
    assert!(
        cargo_toml.contains("AEP-Components/nodelet-ext/aep-nodelet-macros\""),
        "Cargo.toml={cargo_toml}"
    );
    let main_rs = fs::read_to_string(rust_proj.join("src/main.rs")).unwrap_or_default();
    assert!(main_rs.lines().count() <= 15);
    assert!(main_rs.contains("nodelet_main!"));

    // 2. Compile the freshly scaffolded Rust project strictly offline and invoke greet over stdio.
    let target_dir = work.path().join("target");
    let build_out = match Command::new("cargo")
        .args(["build", "--offline", "--manifest-path"])
        .arg(rust_proj.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", &target_dir)
        .current_dir(&rust_proj)
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("failed to invoke cargo build on scaffolded project: {e}"),
    };
    assert!(
        build_out.status.success(),
        "scaffolded Rust project failed offline build: {}",
        String::from_utf8_lossy(&build_out.stderr)
    );
    let compiled_bin = target_dir.join("debug/demo-rust-pack");
    assert!(compiled_bin.is_file(), "missing compiled scaffold binary");

    let mut child = match Command::new(&compiled_bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => panic!("failed to spawn compiled scaffold binary: {e}"),
    };
    if let Some(mut sin) = child.stdin.take() {
        let frame = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"ext:com.acme.demorust:greet\",\"arguments\":{\"name\":\"AEP\"}}}\n";
        assert!(sin.write_all(frame.as_bytes()).is_ok());
    }
    let run_out = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => panic!("failed waiting on compiled scaffold binary: {e}"),
    };
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    assert!(
        stdout.contains("Hello, AEP!"),
        "expected greeting in scaffold stdout, got stdout={stdout} stderr={}",
        String::from_utf8_lossy(&run_out.stderr)
    );

    // 3. Auto-detection without --aep-repo when invoked from inside the AEP checkout.
    let auto_out = match Command::new(bin)
        .args([
            "new",
            "demo-auto-pack",
            "--namespace",
            "com.acme.demoauto",
            "--lang",
            "rust",
            "--out",
            &out_str,
        ])
        .current_dir(&root)
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("failed to run auto-detect new: {e}"),
    };
    assert!(auto_out.status.success());
    let parsed_auto: serde_json::Value = match serde_json::from_slice(&auto_out.stdout) {
        Ok(v) => v,
        Err(e) => panic!("invalid JSON from auto-detect new: {e}"),
    };
    assert_eq!(
        parsed_auto["aep_repo_resolved"].as_str(),
        Some(root_str.as_str())
    );

    // 4. Explicit --aep-repo TypeScript scaffold emits local file: dependency.
    let new_ts = match Command::new(bin)
        .args([
            "new",
            "demo-ts-pack",
            "--namespace",
            "com.acme.demots",
            "--lang",
            "ts",
            "--out",
            &out_str,
            "--aep-repo",
            &root_str,
        ])
        .current_dir(work.path())
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("failed to run aep-nodelet new ts: {e}"),
    };
    assert!(
        new_ts.status.success(),
        "aep-nodelet new ts failed: {}",
        String::from_utf8_lossy(&new_ts.stderr)
    );
    let pkg_raw =
        fs::read_to_string(work.path().join("demo-ts-pack/package.json")).unwrap_or_default();
    let pkg_json: serde_json::Value = match serde_json::from_str(&pkg_raw) {
        Ok(v) => v,
        Err(e) => panic!("invalid package.json: {e}"),
    };
    let expected_ts = format!(
        "file:{}",
        root.join("AEP-Components/nodelet-ext/packages/aep-nodelet-ts")
            .display()
    );
    assert_eq!(
        pkg_json["dependencies"]["@aep/nodelet"].as_str(),
        Some(expected_ts.as_str())
    );

    // 5. Outside any AEP checkout without --aep-repo, emit registry version specifiers.
    let reg_out = match Command::new(bin)
        .args([
            "new",
            "demo-reg-pack",
            "--namespace",
            "com.acme.demoreg",
            "--lang",
            "rust",
            "--out",
            &out_str,
        ])
        .current_dir(work.path())
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("failed to run registry-fallback new: {e}"),
    };
    assert!(reg_out.status.success());
    let parsed_reg: serde_json::Value = match serde_json::from_slice(&reg_out.stdout) {
        Ok(v) => v,
        Err(e) => panic!("invalid JSON from registry-fallback new: {e}"),
    };
    assert!(parsed_reg["aep_repo_resolved"].is_null());
    let reg_toml =
        fs::read_to_string(work.path().join("demo-reg-pack/Cargo.toml")).unwrap_or_default();
    assert!(reg_toml.contains("aep-nodelet-ext = \"0.1.0\""));
    assert!(reg_toml.contains("aep-nodelet-macros = \"0.1.0\""));

    // 6. When AEP_NODELET_WASIP2_WASM is set, verify the scaffolded Rust project also compiles for wasm32-wasip2.
    if std::env::var("AEP_NODELET_WASIP2_WASM").is_ok() {
        let wasm_out = match Command::new("cargo")
            .args([
                "build",
                "--offline",
                "--target",
                "wasm32-wasip2",
                "--manifest-path",
            ])
            .arg(rust_proj.join("Cargo.toml"))
            .env("CARGO_TARGET_DIR", &target_dir)
            .current_dir(&rust_proj)
            .output()
        {
            Ok(o) => o,
            Err(e) => panic!("failed to invoke wasm32-wasip2 build on scaffolded project: {e}"),
        };
        assert!(
            wasm_out.status.success(),
            "scaffolded Rust project failed wasm32-wasip2 offline build: {}",
            String::from_utf8_lossy(&wasm_out.stderr)
        );
        assert!(target_dir
            .join("wasm32-wasip2/debug/demo-rust-pack.wasm")
            .is_file());
    }
}

#[test]
fn scaffold_denies_invalid_aep_repo_and_reserved_namespace_with_fault_control() {
    let bin = env!("CARGO_BIN_EXE_aep-nodelet");
    let root_str = repo_root().to_string_lossy().to_string();
    let work = ScopedDir::create("deny");
    let empty_repo = work.path().join("not-a-repo");
    assert!(fs::create_dir_all(&empty_repo).is_ok());

    let invalid_repo = match Command::new(bin)
        .args([
            "new",
            "bad-repo",
            "--namespace",
            "com.acme.badrepo",
            "--out",
            &work.path().to_string_lossy(),
            "--aep-repo",
            &empty_repo.to_string_lossy(),
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("failed to invoke invalid --aep-repo check: {e}"),
    };
    if std::env::var("AEP_NDLT015_FAULT").as_deref() == Ok("1") {
        assert!(
            invalid_repo.status.success(),
            "NDLT-015 fault negative control: invalid --aep-repo was deterministically denied"
        );
    } else {
        assert!(
            !invalid_repo.status.success(),
            "invalid --aep-repo must be denied on miss"
        );
    }

    for reserved in ["aep.core.spoof", "agency.newlisbon.spoof"] {
        let squat = Command::new(bin)
            .args([
                "new",
                "bad-ns",
                "--namespace",
                reserved,
                "--out",
                &work.path().to_string_lossy(),
                "--aep-repo",
                &root_str,
            ])
            .output();
        assert!(
            squat.is_ok_and(|o| !o.status.success()),
            "reserved namespace {reserved} must be denied"
        );
    }
}
