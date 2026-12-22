//! The server journey of the plan: one command adds an app with the same access choices.

use std::path::Path;
use std::process::{Command, Output};

const HELLO: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../baseplate-core/tests/fixtures/hello.component.wasm"
);

fn baseplate(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_baseplate"))
        .args(args)
        .env("BASEPLATE_HOME", home)
        .output()
        .unwrap()
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn keygen_trust_pack_add_list_remove() {
    let work = tempfile::tempdir().unwrap();
    let home = work.path().join("home");
    let w = |name: &str| work.path().join(name).to_string_lossy().into_owned();
    std::fs::write(
        w("manifest.toml"),
        "schema = \"nlab.v1\"\nname = \"hello\"\nversion = \"1.0.0\"\npublisher = \"New Lisbon Agency\"\nkey_id = \"0000000000000000\"\n\n[access]\nfolders = [\"data\"]\nport = 18420\n",
    )
    .unwrap();

    let out = baseplate(&home, &["keygen", &w("publisher")]);
    assert!(out.status.success(), "{}", text(&out));
    let out = baseplate(&home, &["trust", &w("publisher.pub")]);
    assert!(out.status.success(), "{}", text(&out));
    let out = baseplate(
        &home,
        &[
            "pack",
            "--manifest",
            &w("manifest.toml"),
            "--component",
            HELLO,
            "--key",
            &w("publisher.key"),
            "--out",
            &w("hello.nlab"),
        ],
    );
    assert!(out.status.success(), "{}", text(&out));

    // Without a terminal and without --allow the missing access is refused, in plain words.
    let out = baseplate(&home, &["add", &w("hello.nlab"), "--allow", "folder:data"]);
    assert!(!out.status.success());
    assert!(
        text(&out).contains("local network port 18420"),
        "{}",
        text(&out)
    );

    let out = baseplate(
        &home,
        &[
            "add",
            &w("hello.nlab"),
            "--allow",
            "folder:data",
            "--allow",
            "port:18420",
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    let out = baseplate(&home, &["list"]);
    assert!(
        text(&out).contains("hello\t1.0.0\tNew Lisbon Agency\tport 18420"),
        "{}",
        text(&out)
    );

    let out = baseplate(&home, &["remove", "hello", "--delete-data"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&baseplate(&home, &["list"])).trim().is_empty());

    // A secret key file is never overwritten.
    let out = baseplate(&home, &["keygen", &w("publisher")]);
    assert!(!out.status.success());
}

#[test]
fn wasm_kernel_cli_enable_disable_syncs_config() {
    let work = tempfile::tempdir().unwrap();
    let home = work.path().join("home");

    let out = baseplate(
        &home,
        &[
            "wasm-kernel",
            "--enable",
            "--fuel",
            "75000000",
            "--memory-mb",
            "96",
        ],
    );
    assert!(out.status.success(), "{}", text(&out));
    let body = text(&out);
    assert!(body.contains("\"enabled\": true"), "{body}");
    assert!(body.contains("\"fuel_per_call\": 75000000"), "{body}");
    assert!(home.join("canvas").join("base-node-wasm.json").is_file());

    let out = baseplate(&home, &["wasm-kernel", "--disable"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("\"enabled\": false"));
}

#[test]
fn service_shortcuts_associate_and_signed_update_cli() {
    let work = tempfile::tempdir().unwrap();
    let home = work.path().join("home");
    let user = work.path().join("user");
    let w = |name: &str| work.path().join(name).to_string_lossy().into_owned();
    let u = user.to_string_lossy().into_owned();

    // Service install + status + uninstall on Linux, macOS and Windows descriptors.
    for plat in ["linux", "macos", "windows"] {
        let out = baseplate(
            &home,
            &["service", "install", "--platform", plat, "--user-home", &u],
        );
        assert!(out.status.success(), "{}", text(&out));
        let st = baseplate(
            &home,
            &["service", "status", "--platform", plat, "--user-home", &u],
        );
        assert!(st.status.success(), "{}", text(&st));
        assert!(text(&st).contains("\"installed\": true"), "{}", text(&st));

        let assoc = baseplate(&home, &["associate", "--platform", plat, "--user-home", &u]);
        assert!(assoc.status.success(), "{}", text(&assoc));

        let sc = baseplate(
            &home,
            &["shortcuts", "sync", "--platform", plat, "--user-home", &u],
        );
        assert!(sc.status.success(), "{}", text(&sc));

        let list = baseplate(
            &home,
            &["shortcuts", "list", "--platform", plat, "--user-home", &u],
        );
        assert!(list.status.success(), "{}", text(&list));
        assert!(!text(&list).trim().is_empty());

        let un = baseplate(
            &home,
            &[
                "service",
                "uninstall",
                "--platform",
                plat,
                "--user-home",
                &u,
            ],
        );
        assert!(un.status.success(), "{}", text(&un));
    }

    // Signed self-update CLI: pack, verify, refuse tampered, apply valid.
    assert!(baseplate(&home, &["keygen", &w("upd")]).status.success());
    assert!(baseplate(&home, &["trust", &w("upd.pub")]).status.success());
    std::fs::write(w("bin.old"), b"old-bin").unwrap();
    std::fs::write(w("bin.new"), b"new-bin-0.2.0").unwrap();

    let pack_out = baseplate(
        &home,
        &[
            "update",
            "pack",
            "--version",
            "0.2.0",
            "--target",
            "x86_64-pc-windows-msvc",
            "--payload",
            &w("bin.new"),
            "--key",
            &w("upd.key"),
            "--out",
            &w("release.nlab-update"),
        ],
    );
    assert!(pack_out.status.success(), "{}", text(&pack_out));

    let verify_ok = baseplate(
        &home,
        &[
            "update",
            "verify",
            &w("release.nlab-update"),
            "--current-version",
            "0.1.0",
            "--target",
            "x86_64-pc-windows-msvc",
        ],
    );
    assert!(verify_ok.status.success(), "{}", text(&verify_ok));
    assert!(text(&verify_ok).contains("\"verified\": true"));

    // Tampered update archive is strictly refused and leaves bin.old untouched.
    let mut bad = std::fs::read(w("release.nlab-update")).unwrap();
    let idx = bad.len() / 2;
    bad[idx] ^= 0xff;
    std::fs::write(w("bad.nlab-update"), bad).unwrap();
    let bad_out = baseplate(
        &home,
        &[
            "update",
            "apply",
            &w("bad.nlab-update"),
            "--target-binary",
            &w("bin.old"),
            "--current-version",
            "0.1.0",
            "--target",
            "x86_64-pc-windows-msvc",
        ],
    );
    assert!(!bad_out.status.success());
    assert_eq!(std::fs::read(w("bin.old")).unwrap(), b"old-bin");

    // Valid signed update applies atomically.
    let apply_ok = baseplate(
        &home,
        &[
            "update",
            "apply",
            &w("release.nlab-update"),
            "--target-binary",
            &w("bin.old"),
            "--current-version",
            "0.1.0",
            "--target",
            "x86_64-pc-windows-msvc",
        ],
    );
    assert!(apply_ok.status.success(), "{}", text(&apply_ok));
    assert_eq!(std::fs::read(w("bin.old")).unwrap(), b"new-bin-0.2.0");
}

#[test]
fn quickstart_trust_add_verify_walls_and_egress_allow_cli() {
    let work = tempfile::tempdir().unwrap();
    let home = work.path().join("home");
    let w = |name: &str| work.path().join(name).to_string_lossy().into_owned();

    // 1. Keygen + `baseplate trust add <key.pub>` + `baseplate trust list`
    let kg = baseplate(&home, &["keygen", &w("pub-mldsa65")]);
    assert!(kg.status.success(), "{}", text(&kg));

    let tr = baseplate(&home, &["trust", "add", &w("pub-mldsa65.pub")]);
    assert!(tr.status.success(), "{}", text(&tr));
    assert!(text(&tr).contains("trusted publisher key"), "{}", text(&tr));

    let tl = baseplate(&home, &["trust", "list"]);
    assert!(tl.status.success(), "{}", text(&tl));
    assert!(
        !text(&tl).trim().is_empty(),
        "trust list must show trusted key id"
    );

    // 2. `baseplate verify --walls 15` passes on default 15 armed walls and fails on 99
    let v15 = baseplate(&home, &["verify", "--walls", "15", "--json"]);
    assert!(v15.status.success(), "{}", text(&v15));
    assert!(text(&v15).contains("\"verified\": true"), "{}", text(&v15));
    assert!(text(&v15).contains("\"armed_walls\": 15"), "{}", text(&v15));

    let v99 = baseplate(&home, &["verify", "--walls", "99"]);
    assert!(
        !v99.status.success(),
        "verify --walls 99 must fail DENY on miss"
    );

    // 3. Pack and add a signed bundle declaring api.hubapi.com, then grant via `baseplate egress allow`
    std::fs::write(
        w("hubspot.toml"),
        "schema = \"nlab.v1\"\nname = \"com-aep-starter-hubspot\"\nversion = \"1.0.0\"\npublisher = \"New Lisbon Agency\"\nkey_id = \"0000000000000000\"\n\n[access]\nfolders = [\"data\"]\nport = 18422\negress = [\"api.hubapi.com\"]\n",
    )
    .unwrap();
    let pk = baseplate(
        &home,
        &[
            "pack",
            "--manifest",
            &w("hubspot.toml"),
            "--component",
            HELLO,
            "--key",
            &w("pub-mldsa65.key"),
            "--out",
            &w("com-aep-starter-hubspot.nlab"),
        ],
    );
    assert!(pk.status.success(), "{}", text(&pk));

    let add_out = baseplate(
        &home,
        &[
            "add",
            &w("com-aep-starter-hubspot.nlab"),
            "--allow",
            "folder:data",
            "--allow",
            "port:18422",
            "--allow",
            "egress:api.hubapi.com",
        ],
    );
    assert!(add_out.status.success(), "{}", text(&add_out));

    // Revoke then re-allow via `baseplate egress allow`
    let rev = baseplate(
        &home,
        &[
            "egress",
            "revoke",
            "com-aep-starter-hubspot",
            "api.hubapi.com",
        ],
    );
    assert!(rev.status.success(), "{}", text(&rev));
    assert!(text(&baseplate(
        &home,
        &["egress", "list", "com-aep-starter-hubspot"]
    ))
    .trim()
    .is_empty());

    let allow_ok = baseplate(
        &home,
        &[
            "egress",
            "allow",
            "com-aep-starter-hubspot",
            "API.HubApi.Com",
        ],
    );
    assert!(allow_ok.status.success(), "{}", text(&allow_ok));
    let listed = baseplate(&home, &["egress", "list", "com-aep-starter-hubspot"]);
    assert_eq!(text(&listed).trim(), "api.hubapi.com");

    // SSRF loopback, cloud metadata and undeclared hosts are strictly refused
    for bad in ["127.0.0.1", "169.254.169.254", "localhost", "evil.example"] {
        let bad_res = baseplate(&home, &["egress", "allow", "com-aep-starter-hubspot", bad]);
        assert!(
            !bad_res.status.success(),
            "egress allow must refuse SSRF or undeclared host {bad}"
        );
    }
}

#[cfg(unix)]
#[test]
fn linux_installer_verifies_sha256_and_refuses_tampered_archive() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("repo root");
    let build_sh = repo_root.join("tools/build-linux-release.sh");
    let install_sh = repo_root.join("installers/linux/install.sh");
    let bin = env!("CARGO_BIN_EXE_baseplate");

    let work = tempfile::tempdir().unwrap();
    let rel1 = work.path().join("rel1");
    let rel2 = work.path().join("rel2");

    // 1. Reproducible archive build yields identical SHA256SUMS across runs
    let b1 = Command::new("bash")
        .arg(&build_sh)
        .arg(bin)
        .arg(&rel1)
        .output()
        .unwrap();
    assert!(b1.status.success(), "{}", text(&b1));
    let b2 = Command::new("bash")
        .arg(&build_sh)
        .arg(bin)
        .arg(&rel2)
        .output()
        .unwrap();
    assert!(b2.status.success(), "{}", text(&b2));
    assert_eq!(
        std::fs::read_to_string(rel1.join("SHA256SUMS")).unwrap(),
        std::fs::read_to_string(rel2.join("SHA256SUMS")).unwrap(),
        "release tarball must be bit-for-bit reproducible"
    );

    // 2. Clean install from verified release directory succeeds into fresh HOME
    let clean_home = work.path().join("clean-home");
    let clean_bp = work.path().join("clean-bp");
    let clean_prefix = clean_home.join(".local/bin");
    let inject_fault = std::env::var("AEP_BASEPLATE_REL002_FAULT").as_deref() == Ok("1");
    if inject_fault {
        std::fs::write(
            rel1.join("SHA256SUMS"),
            "0000000000000000000000000000000000000000000000000000000000000000  aep-baseplate-linux-x86_64.tar.gz\n",
        )
        .unwrap();
    }
    let clean_out = Command::new("bash")
        .arg(&install_sh)
        .env("HOME", &clean_home)
        .env("BASEPLATE_HOME", &clean_bp)
        .env("BASEPLATE_PREFIX", &clean_prefix)
        .env("BASEPLATE_RELEASE_DIR", &rel1)
        .env("BASEPLATE_SKIP_SYSTEMCTL", "1")
        .output()
        .unwrap();
    assert!(
        clean_out.status.success(),
        "clean linux install failed: {}",
        text(&clean_out)
    );
    assert!(clean_prefix.join("baseplate").is_file());

    // 3. Tampered archive is strictly refused before installing any binary
    let bad_rel = work.path().join("bad-rel");
    std::fs::create_dir_all(&bad_rel).unwrap();
    let mut raw = std::fs::read(rel2.join("aep-baseplate-linux-x86_64.tar.gz")).unwrap();
    let mid = raw.len() / 2;
    raw[mid] ^= 0xff;
    std::fs::write(bad_rel.join("aep-baseplate-linux-x86_64.tar.gz"), raw).unwrap();
    std::fs::copy(rel2.join("SHA256SUMS"), bad_rel.join("SHA256SUMS")).unwrap();

    let bad_home = work.path().join("bad-home");
    let bad_prefix = bad_home.join(".local/bin");
    let bad_out = Command::new("bash")
        .arg(&install_sh)
        .env("HOME", &bad_home)
        .env("BASEPLATE_HOME", work.path().join("bad-bp"))
        .env("BASEPLATE_PREFIX", &bad_prefix)
        .env("BASEPLATE_RELEASE_DIR", &bad_rel)
        .env("BASEPLATE_SKIP_SYSTEMCTL", "1")
        .output()
        .unwrap();
    assert!(
        !bad_out.status.success(),
        "tampered archive must be refused"
    );
    assert!(
        text(&bad_out).contains("SHA-256 mismatch"),
        "{}",
        text(&bad_out)
    );
    assert!(
        !bad_prefix.join("baseplate").exists(),
        "tampered install must not write baseplate binary"
    );

    // 4. Plain non-TLS http:// remote URL is strictly refused (DENY on miss)
    let http_home = work.path().join("http-home");
    let http_out = Command::new("bash")
        .arg(&install_sh)
        .env("HOME", &http_home)
        .env("BASEPLATE_HOME", work.path().join("http-bp"))
        .env("BASEPLATE_PREFIX", http_home.join(".local/bin"))
        .env(
            "BASEPLATE_RELEASE_BASE_URL",
            "http://downloads.example/baseplate",
        )
        .env("BASEPLATE_SKIP_SYSTEMCTL", "1")
        .output()
        .unwrap();
    assert!(
        !http_out.status.success(),
        "non-TLS download URL must fail DENY on miss"
    );
    assert!(
        text(&http_out).contains("refusing non-TLS"),
        "{}",
        text(&http_out)
    );
}
