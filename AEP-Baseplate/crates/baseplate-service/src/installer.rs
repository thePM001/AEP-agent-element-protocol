//! Deterministic audits of the Windows NSIS setup EXE script, macOS package manifests
//! and Linux installer script against the BASEPLATE-030 release contract.

use crate::assoc::{NLAB_EXTENSION, NLAB_MIME_TYPE, NLAB_PROG_ID, NLAB_UTI};
use crate::service::{DEFAULT_LABEL, WINDOWS_UNINSTALL_KEY};

/// Verify that the Windows NSIS installer script satisfies every BASEPLATE-030 requirement:
/// 1. Registers Uninstall entry in Windows Apps list (`DisplayName`, `DisplayVersion`,
///    `Publisher`, `UninstallString`).
/// 2. Creates Desktop and Start Menu shortcuts.
/// 3. Registers `.nlab` file association routing `--open-bundle` to the Allow screen.
/// 4. Registers the background service.
/// 5. Auto-opens NLA Baseplate by itself after install finishes.
pub fn verify_windows_nsi(script: &str) -> Result<(), Vec<String>> {
    let required: &[(&str, &str)] = &[
        (
            WINDOWS_UNINSTALL_KEY,
            "missing Windows Apps list Uninstall registry key",
        ),
        ("DisplayName", "missing Uninstall DisplayName"),
        ("DisplayVersion", "missing Uninstall DisplayVersion"),
        ("Publisher", "missing Uninstall Publisher"),
        ("UninstallString", "missing Uninstall UninstallString"),
        (
            r"$DESKTOP\NLA Baseplate.lnk",
            "missing Desktop shortcut creation",
        ),
        (
            r"$SMPROGRAMS\NLA Baseplate\NLA Baseplate.lnk",
            "missing Start Menu shortcut creation",
        ),
        (
            r"Software\Classes\.nlab",
            "missing .nlab extension association",
        ),
        (NLAB_PROG_ID, "missing NlaBaseplate.Bundle ProgID"),
        (
            "--open-bundle",
            "missing --open-bundle handler for .nlab double-click",
        ),
        (
            "register-baseplate-service.ps1",
            "missing background service registration step",
        ),
        (
            "Exec \"$INSTDIR\\baseplate-shell.exe\"",
            "missing automatic launch of NLA Baseplate after install",
        ),
    ];
    collect_missing(script, required)
}

/// Verify that the macOS `.pkg` installer artifacts (`Info.plist`, `distribution.xml` and
/// `postinstall`) satisfy every BASEPLATE-030 requirement:
/// 1. Declares `CFBundleIdentifier` `agency.newlisbon.baseplate`.
/// 2. Declares `.nlab` `CFBundleDocumentTypes` and `UTExportedTypeDeclarations`.
/// 3. Installs LaunchAgent `agency.newlisbon.baseplate.plist`.
/// 4. Creates Applications and Desktop access and opens NLA Baseplate automatically after install.
pub fn verify_macos_installer(
    info_plist: &str,
    distribution_xml: &str,
    postinstall: &str,
) -> Result<(), Vec<String>> {
    let mut missing = Vec::new();
    for (needle, msg) in [
        (DEFAULT_LABEL, "Info.plist missing CFBundleIdentifier"),
        (
            "CFBundleDocumentTypes",
            "Info.plist missing CFBundleDocumentTypes",
        ),
        (
            "UTExportedTypeDeclarations",
            "Info.plist missing UTExportedTypeDeclarations",
        ),
        (NLAB_UTI, "Info.plist missing agency.newlisbon.nlab UTI"),
        (NLAB_EXTENSION, "Info.plist missing nlab filename extension"),
        (NLAB_MIME_TYPE, "Info.plist missing nlab MIME type"),
    ] {
        if !info_plist.contains(needle) {
            missing.push(msg.to_string());
        }
    }
    for (needle, msg) in [
        ("installer-gui-script", "distribution.xml missing root"),
        ("NLA Baseplate", "distribution.xml missing product title"),
        (
            "baseplate-app.pkg",
            "distribution.xml missing app component pkg-ref",
        ),
    ] {
        if !distribution_xml.contains(needle) {
            missing.push(msg.to_string());
        }
    }
    for (needle, msg) in [
        (
            "agency.newlisbon.baseplate.plist",
            "postinstall missing LaunchAgent installation",
        ),
        (
            "launchctl",
            "postinstall missing launchctl bootstrap for background service",
        ),
        (
            "Desktop/NLA Baseplate.app",
            "postinstall missing Desktop shortcut creation",
        ),
        (
            "open \"/Applications/NLA Baseplate.app\"",
            "postinstall missing automatic open of NLA Baseplate after install",
        ),
    ] {
        if !postinstall.contains(needle) {
            missing.push(msg.to_string());
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(missing)
    }
}

/// Verify that the Linux one-line installer installs the binary, systemd user service,
/// Desktop + applications `.desktop` entries and `.nlab` MIME association.
pub fn verify_linux_installer(script: &str) -> Result<(), Vec<String>> {
    let required: &[(&str, &str)] = &[
        (
            "aep-baseplate.service",
            "missing systemd user service setup",
        ),
        (
            "aep-baseplate-baseplate.desktop",
            "missing .desktop shortcut",
        ),
        (NLAB_MIME_TYPE, "missing .nlab MIME type registration"),
        ("baseplate", "missing baseplate binary installation"),
    ];
    collect_missing(script, required)
}

fn collect_missing(haystack: &str, required: &[(&str, &str)]) -> Result<(), Vec<String>> {
    let missing: Vec<String> = required
        .iter()
        .filter(|(needle, _)| !haystack.contains(needle))
        .map(|(_, msg)| (*msg).to_string())
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(missing)
    }
}
