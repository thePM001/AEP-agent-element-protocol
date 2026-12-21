//! BASEPLATE-030 verification tests:
//! 1. Background service registration across Linux (systemd), macOS (launchd) and Windows.
//! 2. Desktop and Start Menu / Applications shortcuts for Baseplate and every installed app.
//! 3. `.nlab` file association across all three platforms and `--open-bundle` Allow routing.
//! 4. ML-DSA-65 signed self-updates: valid update applies atomically; unsigned, unknown publisher,
//!    wrong signature, tampered payload, target mismatch and downgrade updates are all refused.
//! 5. Installer contract audit on `installers/windows`, `installers/macos`, `installers/linux`
//!    and `shell/tauri.conf.json`.

use std::fs;
use std::path::{Path, PathBuf};

use baseplate_bundle::PublisherKey;
use baseplate_service::assoc::{
    allow_screen_url, has_nlab_extension, install_nlab_association, parse_open_bundle_arg,
    parse_open_url_arg, NLAB_MIME_TYPE, NLAB_PROG_ID, NLAB_UTI,
};
use baseplate_service::installer::{
    verify_linux_installer, verify_macos_installer, verify_windows_nsi,
};
use baseplate_service::service::{
    install_service_files, service_status, uninstall_service_files, Platform, ServiceConfig,
    WINDOWS_UNINSTALL_KEY,
};
use baseplate_service::shortcuts::{
    install_shortcuts, list_shortcuts, remove_shortcuts, AppShortcutSpec,
};
use baseplate_service::update::{
    apply_verified_update, pack_raw, pack_update, SignedUpdate, UpdateError, UpdateManifest,
};
use tempfile::tempdir;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

#[test]
fn service_install_status_and_uninstall_across_all_platforms() {
    for platform in [Platform::Linux, Platform::MacOs, Platform::Windows] {
        let dir = tempdir().unwrap();
        let cfg = ServiceConfig::new(
            dir.path().join("bin").join("baseplate"),
            dir.path().join("home"),
        );
        assert!(!service_status(platform, dir.path()).installed);

        let path = install_service_files(platform, dir.path(), &cfg).unwrap();
        assert!(path.is_file());
        let st = service_status(platform, dir.path());
        assert!(st.installed);
        assert_eq!(st.descriptor_path, path);

        let body = fs::read_to_string(&path).unwrap();
        match platform {
            Platform::Linux => {
                assert!(body.contains("ExecStart="));
                assert!(body.contains("serve --addr 127.0.0.1:8400"));
                assert!(body.contains("WantedBy=default.target"));
            }
            Platform::MacOs => {
                assert!(body.contains("agency.newlisbon.baseplate"));
                assert!(body.contains("<key>RunAtLoad</key>"));
                assert!(body.contains("<key>KeepAlive</key>"));
            }
            Platform::Windows => {
                assert!(body.contains("Register-ScheduledTask"));
                assert!(body.contains(WINDOWS_UNINSTALL_KEY));
                assert!(body.contains("UninstallString"));
            }
        }

        assert!(uninstall_service_files(platform, dir.path()).unwrap());
        assert!(!service_status(platform, dir.path()).installed);
    }
}

#[test]
fn desktop_and_start_menu_shortcuts_for_baseplate_and_each_app() {
    for platform in [Platform::Linux, Platform::MacOs, Platform::Windows] {
        let dir = tempdir().unwrap();
        let shell_bin = dir.path().join("baseplate-shell");
        let bp = AppShortcutSpec::baseplate(&shell_bin, "http://127.0.0.1:8400");
        let aep = AppShortcutSpec::app("aep", "AEP", &shell_bin, "http://127.0.0.1:8400");

        let bp_paths = install_shortcuts(platform, dir.path(), &bp).unwrap();
        let aep_paths = install_shortcuts(platform, dir.path(), &aep).unwrap();
        assert!(bp_paths.desktop_path.exists());
        assert!(bp_paths.menu_path.exists());
        assert!(aep_paths.desktop_path.exists());
        assert!(aep_paths.menu_path.exists());

        let listed = list_shortcuts(platform, dir.path()).unwrap();
        assert!(
            listed.len() >= 4,
            "expected >= 4 shortcuts on {platform:?}, got {listed:?}"
        );

        remove_shortcuts(platform, dir.path(), "aep", "AEP").unwrap();
        assert!(!aep_paths.desktop_path.exists());
        assert!(!aep_paths.menu_path.exists());
        assert!(bp_paths.desktop_path.exists());
    }
}

#[test]
fn nlab_file_association_and_allow_routing_work_across_platforms() {
    for platform in [Platform::Linux, Platform::MacOs, Platform::Windows] {
        let dir = tempdir().unwrap();
        let shell_bin = dir.path().join("baseplate-shell.exe");
        let path = install_nlab_association(platform, dir.path(), &shell_bin).unwrap();
        let body = fs::read_to_string(&path).unwrap();
        match platform {
            Platform::Linux => {
                assert!(body.contains(NLAB_MIME_TYPE));
                assert!(body.contains("*.nlab"));
            }
            Platform::MacOs => {
                assert!(body.contains("CFBundleDocumentTypes"));
                assert!(body.contains(NLAB_UTI));
            }
            Platform::Windows => {
                assert!(body.contains(NLAB_PROG_ID));
                assert!(body.contains("--open-bundle"));
            }
        }
    }

    let args = vec![
        "baseplate-shell".to_string(),
        "--open-bundle".to_string(),
        "/tmp/aep.nlab".to_string(),
    ];
    assert_eq!(
        parse_open_bundle_arg(&args),
        Some(PathBuf::from("/tmp/aep.nlab"))
    );
    let bare = vec![
        "baseplate-shell".to_string(),
        "C:\\Apps\\aep.NLAB".to_string(),
    ];
    assert_eq!(
        parse_open_bundle_arg(&bare),
        Some(PathBuf::from("C:\\Apps\\aep.NLAB"))
    );
    assert!(has_nlab_extension(Path::new("demo.nlab")));
    assert!(!has_nlab_extension(Path::new("demo.tar")));
    assert_eq!(
        allow_screen_url("http://127.0.0.1:8400/"),
        "http://127.0.0.1:8400/#/allow"
    );

    let url_args = vec![
        "baseplate-shell".to_string(),
        "--open-url".to_string(),
        "http://127.0.0.1:8400/#/app/aep".to_string(),
    ];
    assert_eq!(
        parse_open_url_arg(&url_args).as_deref(),
        Some("http://127.0.0.1:8400/#/app/aep")
    );
}

#[test]
fn signed_self_update_applies_valid_package_and_refuses_bad_signatures() {
    let dir = tempdir().unwrap();
    let bin_path = dir.path().join("baseplate-shell");
    let original_bin = b"#!/bin/sh\necho baseplate-0.1.0\n";
    fs::write(&bin_path, original_bin).unwrap();

    let trusted_key = PublisherKey::generate();
    let untrusted_key = PublisherKey::generate();
    let trusted_list = vec![trusted_key.public()];
    let target = "x86_64-pc-windows-msvc";
    let new_payload = b"AEP-BASEPLATE-BINARY-0.2.0";

    // 1. Unsigned update is refused without touching the binary.
    let unsigned_manifest = UpdateManifest::for_payload(
        "0.2.0",
        target,
        "New Lisbon Agency",
        trusted_key.public().key_id(),
        new_payload,
    );
    let unsigned_archive =
        pack_raw(unsigned_manifest.to_toml().as_bytes(), new_payload, None).unwrap();
    let err = apply_verified_update(&unsigned_archive, &trusted_list, "0.1.0", target, &bin_path)
        .unwrap_err();
    assert_eq!(err, UpdateError::Unsigned);
    assert_eq!(fs::read(&bin_path).unwrap(), original_bin);

    // 2. Update with a wrong signature is refused without touching the binary.
    let bad_sig_archive = pack_raw(
        unsigned_manifest.to_toml().as_bytes(),
        new_payload,
        Some(&vec![0x55u8; 3309]),
    )
    .unwrap();
    let err = apply_verified_update(&bad_sig_archive, &trusted_list, "0.1.0", target, &bin_path)
        .unwrap_err();
    assert_eq!(err, UpdateError::BadSignature);
    assert_eq!(fs::read(&bin_path).unwrap(), original_bin);

    // 3. Update signed by an untrusted publisher is refused.
    let untrusted_manifest = UpdateManifest::for_payload(
        "0.2.0",
        target,
        "Unknown",
        untrusted_key.public().key_id(),
        new_payload,
    );
    let untrusted_archive = pack_update(&untrusted_manifest, new_payload, &untrusted_key).unwrap();
    let err = apply_verified_update(
        &untrusted_archive,
        &trusted_list,
        "0.1.0",
        target,
        &bin_path,
    )
    .unwrap_err();
    assert_eq!(
        err,
        UpdateError::UnknownPublisher(untrusted_key.public().key_id())
    );
    assert_eq!(fs::read(&bin_path).unwrap(), original_bin);

    // 4. Tampered payload after signing is refused.
    let valid_archive = pack_update(&unsigned_manifest, new_payload, &trusted_key).unwrap();
    let parsed = SignedUpdate::read(&valid_archive).unwrap();
    let mut tampered_payload = parsed.payload.clone();
    tampered_payload[0] ^= 0xff;
    let tampered_archive = pack_raw(
        &parsed.manifest_bytes,
        &tampered_payload,
        parsed.signature.as_deref(),
    )
    .unwrap();
    let err = apply_verified_update(&tampered_archive, &trusted_list, "0.1.0", target, &bin_path)
        .unwrap_err();
    assert_eq!(err, UpdateError::BadSignature);
    assert_eq!(fs::read(&bin_path).unwrap(), original_bin);

    // 5. Wrong target triple is refused.
    let err = apply_verified_update(
        &valid_archive,
        &trusted_list,
        "0.1.0",
        "aarch64-apple-darwin",
        &bin_path,
    )
    .unwrap_err();
    assert!(matches!(err, UpdateError::TargetMismatch { .. }));

    // 6. Downgrade or same-version replay is refused.
    let err = apply_verified_update(&valid_archive, &trusted_list, "0.2.0", target, &bin_path)
        .unwrap_err();
    assert!(matches!(err, UpdateError::DowngradeNotAllowed { .. }));

    // 7. Valid signed upgrade succeeds atomically and preserves backup.
    let receipt =
        apply_verified_update(&valid_archive, &trusted_list, "0.1.0", target, &bin_path).unwrap();
    assert_eq!(receipt.version, "0.2.0");
    assert_eq!(receipt.target, target);
    assert_eq!(fs::read(&bin_path).unwrap(), new_payload);
    let backup = receipt.backup_path.expect("backup created");
    assert_eq!(fs::read(&backup).unwrap(), original_bin);
}

#[test]
fn windows_macos_linux_installers_and_tauri_shell_meet_baseplate_030_contract() {
    let root = repo_root();

    let nsi_path = root.join("installers/windows/aep-baseplate.nsi");
    let nsi = fs::read_to_string(&nsi_path)
        .unwrap_or_else(|e| panic!("missing {}: {e}", nsi_path.display()));
    verify_windows_nsi(&nsi).expect("Windows NSIS script failed BASEPLATE-030 audit");

    let plist = fs::read_to_string(root.join("installers/macos/Info.plist"))
        .expect("missing installers/macos/Info.plist");
    let dist = fs::read_to_string(root.join("installers/macos/distribution.xml"))
        .expect("missing installers/macos/distribution.xml");
    let postinstall = fs::read_to_string(root.join("installers/macos/scripts/postinstall"))
        .expect("missing installers/macos/scripts/postinstall");
    verify_macos_installer(&plist, &dist, &postinstall)
        .expect("macOS installer failed BASEPLATE-030 audit");

    let linux_sh = fs::read_to_string(root.join("installers/linux/install.sh"))
        .expect("missing installers/linux/install.sh");
    verify_linux_installer(&linux_sh).expect("Linux installer failed BASEPLATE-030 audit");

    let tauri_conf = fs::read_to_string(root.join("shell/tauri.conf.json"))
        .expect("missing shell/tauri.conf.json");
    let parsed: serde_json::Value =
        serde_json::from_str(&tauri_conf).expect("valid shell/tauri.conf.json");
    assert_eq!(parsed["productName"].as_str(), Some("NLA Baseplate"));
    assert_eq!(
        parsed["identifier"].as_str(),
        Some("agency.newlisbon.baseplate")
    );
    let assocs = parsed["bundle"]["fileAssociations"]
        .as_array()
        .expect("fileAssociations configured in tauri.conf.json");
    assert!(assocs.iter().any(|a| {
        a["ext"]
            .as_array()
            .map(|exts| exts.iter().any(|e| e.as_str() == Some("nlab")))
            .unwrap_or(false)
    }));
}
