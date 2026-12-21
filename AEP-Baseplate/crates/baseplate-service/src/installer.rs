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
            "/SILENT",
            "missing /SILENT unattended installer flag handling",
        ),
        (
            "VIProductVersion",
            "missing PE version metadata (VIProductVersion)",
        ),
        (
            "Environment",
            "missing HKCU Environment Path registration",
        ),
        (
            "Icon ",
            "missing Windows setup EXE Icon directive",
        ),
    ];
    let mut missing = match collect_missing(script, required) {
        Ok(()) => Vec::new(),
        Err(v) => v,
    };
    let has_auto_launch = script.contains("Exec \"$INSTDIR\\baseplate-shell.exe\"")
        || script.contains("ExecShell \"open\" \"$INSTDIR\\baseplate-shell.exe\"");
    if !has_auto_launch {
        missing.push("missing automatic launch of NLA Baseplate after install".to_string());
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(missing)
    }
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

/// Generate a deterministic 4-resolution (16, 32, 48, 256 px) 32-bit RGBA BMP-DIB Windows `.ico`
/// binary matching the NLA Baseplate hexagon emblem (`#D4C84A` ring, `#06060C` inset, `#F8E56D` core).
pub fn generate_windows_ico_bytes() -> Vec<u8> {
    let sizes: &[u32] = &[16, 32, 48, 256];
    let frames: Vec<(u32, Vec<u8>)> = sizes
        .iter()
        .map(|&sz| (sz, render_bmp_dib_frame(sz)))
        .collect();
    let dir_len = 6 + frames.len() * 16;
    let total_len = dir_len + frames.iter().map(|(_, d)| d.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&(frames.len() as u16).to_le_bytes());
    let mut offset = dir_len as u32;
    for &(sz, ref data) in &frames {
        let dim = if sz >= 256 { 0u8 } else { sz as u8 };
        out.push(dim);
        out.push(dim);
        out.push(0);
        out.push(0);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset = offset.saturating_add(data.len() as u32);
    }
    for (_, data) in frames {
        out.extend_from_slice(&data);
    }
    out
}

fn hex_sdf(px: f64, py: f64, radius: f64) -> f64 {
    let ax = px.abs();
    let ay = py.abs();
    let k = 0.866_025_403_784_438_6_f64;
    ay.max(k * ax + 0.5 * ay) - radius * k
}

fn render_bmp_dib_frame(size: u32) -> Vec<u8> {
    let s = size as usize;
    let half = size as f64 / 2.0;
    let outer_r = size as f64 * 0.46;
    let inner_r = size as f64 * 0.31;
    let core_r = size as f64 * 0.16;
    let ss = 4usize;
    let xor_size = s * s * 4;
    let and_stride = size.div_ceil(32) as usize * 4;
    let and_size = and_stride * s;

    let mut frame = Vec::with_capacity(40 + xor_size + and_size);
    frame.extend_from_slice(&40u32.to_le_bytes());
    frame.extend_from_slice(&(size as i32).to_le_bytes());
    frame.extend_from_slice(&((size * 2) as i32).to_le_bytes());
    frame.extend_from_slice(&1u16.to_le_bytes());
    frame.extend_from_slice(&32u16.to_le_bytes());
    frame.extend_from_slice(&0u32.to_le_bytes());
    frame.extend_from_slice(&((xor_size + and_size) as u32).to_le_bytes());
    frame.extend_from_slice(&[0u8; 16]);

    let mut xor = vec![0u8; xor_size];
    let mut and_mask = vec![0u8; and_size];
    for y in 0..s {
        let dst_y = s - 1 - y;
        for x in 0..s {
            let (mut ra, mut ga, mut ba, mut aa) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
            for sy in 0..ss {
                for sx in 0..ss {
                    let px = (x as f64 + (sx as f64 + 0.5) / ss as f64) - half;
                    let py = (y as f64 + (sy as f64 + 0.5) / ss as f64) - half;
                    if hex_sdf(px, py, outer_r) <= 0.0 {
                        let (r, g, b) = if hex_sdf(px, py, core_r) <= 0.0 {
                            (0xF8 as f64, 0xE5 as f64, 0x6D as f64)
                        } else if hex_sdf(px, py, inner_r) <= 0.0 {
                            (0x06 as f64, 0x06 as f64, 0x0C as f64)
                        } else {
                            (0xD4 as f64, 0xC8 as f64, 0x4A as f64)
                        };
                        ra += r;
                        ga += g;
                        ba += b;
                        aa += 255.0;
                    }
                }
            }
            let d = (dst_y * s + x) * 4;
            let alpha = (aa / (ss * ss) as f64).round() as u8;
            if aa > 0.0 {
                let samples = aa / 255.0;
                xor[d] = (ba / samples).round() as u8;
                xor[d + 1] = (ga / samples).round() as u8;
                xor[d + 2] = (ra / samples).round() as u8;
                xor[d + 3] = alpha;
            }
            if alpha == 0 {
                and_mask[dst_y * and_stride + (x >> 3)] |= 0x80u8 >> (x & 7);
            }
        }
    }
    frame.extend_from_slice(&xor);
    frame.extend_from_slice(&and_mask);
    frame
}
