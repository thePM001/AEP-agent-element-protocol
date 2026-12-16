//! `aep-nodelet pack-nlab`: package a verified external Base Nodelet into an ML-DSA-65 signed
//! NLA Baseplate `.nlab` tar bundle (`nlab.v1`) after enforcing the mandatory pre-sign
//! `aep-scanners repo-scan` SARIF 2.1.0 audit gate.
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`) with zero new Cargo dependencies: produces a
//! canonical GNU/ustar tar archive (`manifest.toml`, `app.wasm`, `signature.bin`) signed with
//! FIPS 204 ML-DSA-65 over `aep-baseplate-bundle-v1\n || SHA-256(manifest.toml) || SHA-256(app.wasm)`.

use crate::audit::{
    enforce_presign_static_audit, resolve_audit_root, AuditFailThreshold, StaticAuditSummary,
};
use crate::manifest::{sha256_lower_hex, PackManifest};
use crate::CliError;
use aep_nodelet_ext::namespace::{validate_third_party_namespace, validate_verb};
use ml_dsa::{
    Generate as DsaGenerate, KeyExport as DsaKeyExport, KeyInit as DsaKeyInit, Keypair, MlDsa65,
    Signer, SigningKey,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

pub const NLAB_SCHEMA: &str = "nlab.v1";
pub const NLAB_SIGNATURE_DOMAIN: &[u8] = b"aep-baseplate-bundle-v1\n";
const MAX_NLAB_WASM_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct PackNlabOptions {
    pub manifest: PathBuf,
    pub wasm: PathBuf,
    pub out: PathBuf,
    pub name: Option<String>,
    pub publisher: String,
    pub egress_hosts: Vec<String>,
    pub folders: Vec<String>,
    pub port: Option<u16>,
    pub mcp_transport: String,
    pub key: Option<PathBuf>,
    pub pubkey_out: Option<PathBuf>,
    pub source_dir: Option<PathBuf>,
    pub fail_on: AuditFailThreshold,
    pub sarif_out: Option<PathBuf>,
    pub scanners_bin: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PackNlabReceipt {
    pub ok: bool,
    pub schema: String,
    pub out_path: String,
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub key_id: String,
    pub namespace: String,
    pub verbs: Vec<String>,
    pub egress_hosts: Vec<String>,
    pub folders: Vec<String>,
    pub port: Option<u16>,
    pub mcp_transport: String,
    pub wasm_sha256: String,
    pub bundle_sha256: String,
    pub bundle_bytes: usize,
    pub signature_bytes: usize,
    pub pubkey_out: Option<String>,
    pub static_audit: StaticAuditSummary,
}

struct ZeroizingSeed(Vec<u8>);

impl Drop for ZeroizingSeed {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Validate a Baseplate `.nlab` app or folder identifier (`1..=48` lowercase `[a-z0-9-]`,
/// starting with an ASCII lowercase letter).
pub fn validate_nlab_name(what: &str, name: &str) -> Result<(), CliError> {
    let ok = !name.is_empty()
        && name.len() <= 48
        && name.as_bytes()[0].is_ascii_lowercase()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(CliError::Validation(format!(
            "{what} {name:?} must be 1 to 48 lowercase ASCII letters, digits or hyphens starting with a letter"
        )))
    }
}

/// Normalize an `extension_id` or project slug into a valid `.nlab` app name.
pub fn normalize_nlab_name(raw: &str) -> Result<String, CliError> {
    let mut out = String::new();
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' {
            out.push(ch);
        } else if ch == '_' || ch == '.' || ch == ' ' {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    let candidate = if trimmed.len() > 48 {
        trimmed[..48].trim_end_matches('-').to_string()
    } else {
        trimmed
    };
    validate_nlab_name("name", &candidate)?;
    Ok(candidate)
}

/// Strict SSRF-safe outbound HTTPS hostname validation (DENY on miss).
///
/// Refuses wildcards, schemes, paths, ports, userinfo, raw IPv4/IPv6 literals,
/// IPv6-mapped IPv4 literals, numeric IP shorthands, loopback, RFC 1918 private ranges,
/// link-local metadata endpoints and single-label internal hostnames.
pub fn validate_ssrf_egress_host(raw: &str) -> Result<String, CliError> {
    if raw.is_empty() || raw.len() > 253 {
        return Err(CliError::Validation(
            "egress host must be 1 to 253 characters".into(),
        ));
    }
    if raw.trim() != raw {
        return Err(CliError::Validation(format!(
            "egress host {raw:?} must not contain leading or trailing whitespace"
        )));
    }
    if raw.contains('*')
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains(':')
        || raw.contains('@')
        || raw.contains('?')
        || raw.contains('#')
        || raw.contains('[')
        || raw.contains(']')
        || raw.contains('%')
    {
        return Err(CliError::Validation(format!(
            "egress host {raw:?} contains disallowed wildcard, scheme, IPv6, port or path characters"
        )));
    }
    let lower = raw.to_ascii_lowercase();
    if lower.ends_with('.') {
        return Err(CliError::Validation(format!(
            "egress host {raw:?} must not end with a trailing dot"
        )));
    }
    if lower.parse::<IpAddr>().is_ok() || is_numeric_ip_shorthand(&lower) {
        return Err(CliError::Validation(format!(
            "egress host {raw:?} is a raw or numeric IP literal, refused for SSRF defence"
        )));
    }
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".localdomain")
        || lower == "metadata.google.internal"
    {
        return Err(CliError::Validation(format!(
            "egress host {raw:?} targets loopback or private local metadata, refused"
        )));
    }
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return Err(CliError::Validation(format!(
            "egress host {raw:?} must be a fully qualified public DNS hostname"
        )));
    }
    for label in &labels {
        let ok = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok {
            return Err(CliError::Validation(format!(
                "egress host {raw:?} contains invalid DNS label {label:?}"
            )));
        }
    }
    if let Some(tld) = labels.last() {
        if tld.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CliError::Validation(format!(
                "egress host {raw:?} must end with an alphabetic DNS TLD"
            )));
        }
    }
    Ok(lower)
}

fn is_numeric_ip_shorthand(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    parts.iter().all(|part| {
        if part.is_empty() {
            return false;
        }
        if let Some(hex_part) = part.strip_prefix("0x") {
            !hex_part.is_empty() && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            part.bytes().all(|b| b.is_ascii_digit())
        }
    })
}

/// Package a verified Base Nodelet project into a signed NLA Baseplate `.nlab` bundle.
pub fn pack_nlab_bundle(opts: &PackNlabOptions) -> Result<PackNlabReceipt, CliError> {
    let manifest_file = if opts.manifest.is_dir() {
        opts.manifest.join("extension.gaplune")
    } else {
        opts.manifest.clone()
    };
    if !manifest_file.is_file() {
        return Err(CliError::Validation(format!(
            "pack-nlab denied: manifest '{}' does not exist",
            manifest_file.display()
        )));
    }

    // 1. Mandatory pre-sign static AI-safety SARIF 2.1.0 audit gate (DENY on miss).
    let audit_root = resolve_audit_root(&opts.manifest, opts.source_dir.as_deref());
    let static_audit = enforce_presign_static_audit(
        &audit_root,
        opts.fail_on,
        opts.sarif_out.as_deref(),
        opts.scanners_bin.as_deref(),
    )?;

    // 2. Parse & validate extension.gaplune + reverse-domain namespace + verbs.
    let raw_manifest = fs::read_to_string(&manifest_file)?;
    let ext = PackManifest::parse_gaplune(&raw_manifest)
        .map_err(|e| CliError::Validation(e.to_string()))?;
    let namespace = ext.namespace.clone().ok_or_else(|| {
        CliError::Validation(
            "pack-nlab requires a reverse-domain namespace in extension.gaplune".into(),
        )
    })?;
    validate_third_party_namespace(&namespace).map_err(|e| CliError::Validation(e.to_string()))?;
    if ext.verbs.is_empty() {
        return Err(CliError::Validation(
            "pack-nlab requires at least one declared verb in extension.gaplune".into(),
        ));
    }
    let mut verbs = Vec::with_capacity(ext.verbs.len());
    let mut seen_verbs = BTreeSet::new();
    for v in &ext.verbs {
        validate_verb(v).map_err(|e| CliError::Validation(e.to_string()))?;
        if seen_verbs.insert(v.clone()) {
            verbs.push(v.clone());
        }
    }

    // 3. Validate bundle app name, publisher, port, folders, egress hosts and transport.
    let app_name = match &opts.name {
        Some(n) => {
            validate_nlab_name("name", n)?;
            n.clone()
        }
        None => normalize_nlab_name(&ext.extension_id)?,
    };
    if opts.publisher.trim().is_empty() || opts.publisher.len() > 128 {
        return Err(CliError::Validation(
            "publisher must have 1 to 128 characters".into(),
        ));
    }
    if let Some(port) = opts.port {
        if port < 1024 {
            return Err(CliError::Validation(format!("port {port} is below 1024")));
        }
    }
    let mcp_transport = match opts.mcp_transport.trim() {
        "stdio" => "stdio".to_string(),
        "streamable_http" | "http" => "streamable_http".to_string(),
        other => {
            return Err(CliError::Validation(format!(
                "invalid --mcp-transport {other:?} (expected stdio or streamable_http)"
            )))
        }
    };

    let mut folder_set = BTreeSet::new();
    for f in &opts.folders {
        validate_nlab_name("folder", f)?;
        folder_set.insert(f.clone());
    }
    let folders: Vec<String> = folder_set.into_iter().collect();

    let mut egress_set = BTreeSet::new();
    for h in &opts.egress_hosts {
        let canon = validate_ssrf_egress_host(h)?;
        egress_set.insert(canon);
    }
    let egress_hosts: Vec<String> = egress_set.into_iter().collect();

    // 4. Read and validate compiled WASM artifact.
    let wasm_bytes = fs::read(&opts.wasm)?;
    if wasm_bytes.len() < 8 || &wasm_bytes[0..4] != b"\0asm" {
        return Err(CliError::Validation(format!(
            "pack-nlab denied: '{}' is not a valid WebAssembly binary",
            opts.wasm.display()
        )));
    }
    if wasm_bytes.len() > MAX_NLAB_WASM_BYTES {
        return Err(CliError::Validation(format!(
            "pack-nlab denied: wasm binary {} bytes exceeds {} byte cap",
            wasm_bytes.len(),
            MAX_NLAB_WASM_BYTES
        )));
    }
    let wasm_sha256 = sha256_lower_hex(&wasm_bytes);

    // 5. Load or generate FIPS 204 ML-DSA-65 publisher signing key (zeroized on drop).
    let (sk, pubkey_bytes, _seed_guard) = load_or_generate_key(opts.key.as_deref())?;
    let key_id = sha256_lower_hex(&pubkey_bytes)[..16].to_string();

    // 6. Render canonical nlab.v1 manifest.toml and sign the Baseplate bundle message.
    let manifest_toml = render_nlab_manifest_toml(
        &app_name,
        &ext.version,
        &opts.publisher,
        &key_id,
        &folders,
        opts.port,
        &egress_hosts,
        &namespace,
        &verbs,
        &mcp_transport,
    );
    let manifest_bytes = manifest_toml.as_bytes();
    let msg = build_nlab_bundle_message(manifest_bytes, &wasm_bytes);
    let sig = sk
        .try_sign(&msg)
        .map_err(|e| CliError::Validation(format!("ML-DSA-65 signing failed: {e}")))?;
    let sig_bytes = sig.encode().as_slice().to_vec();

    // 7. Write canonical tar archive atomically (temp file then rename).
    let archive = build_nlab_tar(manifest_bytes, &wasm_bytes, &sig_bytes)?;
    let bundle_sha256 = sha256_lower_hex(&archive);
    write_atomic(&opts.out, &archive)?;

    let pubkey_out_str = if let Some(pk_path) = &opts.pubkey_out {
        write_atomic(pk_path, &pubkey_bytes)?;
        Some(pk_path.display().to_string())
    } else {
        None
    };

    Ok(PackNlabReceipt {
        ok: true,
        schema: NLAB_SCHEMA.to_string(),
        out_path: opts.out.display().to_string(),
        name: app_name,
        version: ext.version,
        publisher: opts.publisher.clone(),
        key_id,
        namespace,
        verbs,
        egress_hosts,
        folders,
        port: opts.port,
        mcp_transport,
        wasm_sha256,
        bundle_sha256,
        bundle_bytes: archive.len(),
        signature_bytes: sig_bytes.len(),
        pubkey_out: pubkey_out_str,
        static_audit,
    })
}

fn load_or_generate_key(
    key_path: Option<&Path>,
) -> Result<(SigningKey<MlDsa65>, Vec<u8>, ZeroizingSeed), CliError> {
    let seed_bytes = match key_path {
        Some(p) => {
            let bytes = fs::read(p)?;
            if bytes.len() != 32 {
                return Err(CliError::Validation(format!(
                    "ML-DSA-65 publisher secret key must be 32 bytes, got {}",
                    bytes.len()
                )));
            }
            ZeroizingSeed(bytes)
        }
        None => {
            let generated = SigningKey::<MlDsa65>::generate();
            ZeroizingSeed(DsaKeyExport::to_bytes(&generated).as_slice().to_vec())
        }
    };
    let seed_arr = ml_dsa::Seed::try_from(seed_bytes.0.as_slice())
        .map_err(|_| CliError::Validation("invalid 32-byte ML-DSA-65 seed".into()))?;
    let sk: SigningKey<MlDsa65> = DsaKeyInit::new(&seed_arr);
    let vk = sk.verifying_key();
    let pubkey_bytes = DsaKeyExport::to_bytes(&vk).as_slice().to_vec();
    Ok((sk, pubkey_bytes, seed_bytes))
}

fn build_nlab_bundle_message(manifest: &[u8], component: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(NLAB_SIGNATURE_DOMAIN.len() + 64);
    msg.extend_from_slice(NLAB_SIGNATURE_DOMAIN);
    msg.extend_from_slice(&Sha256::digest(manifest));
    msg.extend_from_slice(&Sha256::digest(component));
    msg
}

fn toml_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn toml_string_array(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| toml_quote(s)).collect();
    format!("[{}]", inner.join(", "))
}

#[allow(clippy::too_many_arguments)]
fn render_nlab_manifest_toml(
    name: &str,
    version: &str,
    publisher: &str,
    key_id: &str,
    folders: &[String],
    port: Option<u16>,
    egress_hosts: &[String],
    namespace: &str,
    verbs: &[String],
    mcp_transport: &str,
) -> String {
    let mut out = String::new();
    out.push_str(&format!("schema = {}\n", toml_quote(NLAB_SCHEMA)));
    out.push_str(&format!("name = {}\n", toml_quote(name)));
    out.push_str(&format!("version = {}\n", toml_quote(version)));
    out.push_str(&format!("publisher = {}\n", toml_quote(publisher)));
    out.push_str(&format!("key_id = {}\n", toml_quote(key_id)));
    out.push_str("\n[access]\n");
    out.push_str(&format!("folders = {}\n", toml_string_array(folders)));
    if let Some(p) = port {
        out.push_str(&format!("port = {p}\n"));
    }
    out.push_str(&format!("egress = {}\n", toml_string_array(egress_hosts)));
    out.push_str("\n[nodelet]\n");
    out.push_str(&format!("namespace = {}\n", toml_quote(namespace)));
    out.push_str(&format!("verbs = {}\n", toml_string_array(verbs)));
    out.push_str(&format!(
        "egress_hosts = {}\n",
        toml_string_array(egress_hosts)
    ));
    out.push_str(&format!("mcp_transport = {}\n", toml_quote(mcp_transport)));
    out
}

/// Emit a canonical POSIX ustar tar archive containing `manifest.toml`, `app.wasm` and
/// `signature.bin` compatible with `baseplate_bundle::Bundle::read`.
fn build_nlab_tar(
    manifest: &[u8],
    component: &[u8],
    signature: &[u8],
) -> Result<Vec<u8>, CliError> {
    let mut out = Vec::new();
    append_tar_entry(&mut out, "manifest.toml", manifest)?;
    append_tar_entry(&mut out, "app.wasm", component)?;
    append_tar_entry(&mut out, "signature.bin", signature)?;
    // End-of-archive marker: two 512-byte zero blocks.
    out.extend_from_slice(&[0u8; 1024]);
    Ok(out)
}

fn append_tar_entry(out: &mut Vec<u8>, name: &str, data: &[u8]) -> Result<(), CliError> {
    let name_bytes = name.as_bytes();
    if name_bytes.is_empty() || name_bytes.len() > 100 {
        return Err(CliError::Validation(format!(
            "tar entry name {name:?} exceeds 100 bytes"
        )));
    }
    let mut header = [0u8; 512];
    header[..name_bytes.len()].copy_from_slice(name_bytes);
    write_octal(&mut header[100..108], 0o644);
    write_octal(&mut header[108..116], 0);
    write_octal(&mut header[116..124], 0);
    write_octal(&mut header[124..136], data.len() as u64);
    write_octal(&mut header[136..148], 0);
    header[148..156].fill(b' ');
    header[156] = b'0'; // regular file
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");

    let cksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let cksum_str = format!("{cksum:06o}\0 ");
    header[148..156].copy_from_slice(cksum_str.as_bytes());

    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
    Ok(())
}

fn write_octal(field: &mut [u8], val: u64) {
    let width = field.len().saturating_sub(1);
    let s = format!("{val:0width$o}");
    let bytes = s.as_bytes();
    let copy_len = bytes.len().min(width);
    let start = bytes.len().saturating_sub(copy_len);
    field[..copy_len].copy_from_slice(&bytes[start..]);
    field[copy_len] = 0;
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension("nlab-tmp");
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_egress_host_validation_matches_baseplate_rules() {
        assert_eq!(
            validate_ssrf_egress_host("API.HubApi.Com").unwrap(),
            "api.hubapi.com"
        );
        for bad in [
            "*.hubapi.com",
            "localhost",
            "a.localhost",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "::1",
            "::ffff:127.0.0.1",
            "0x7f000001",
            "metadata.google.internal",
            "https://api.hubapi.com",
            "api.hubapi.com:443",
            "api.hubapi.com.",
        ] {
            assert!(
                validate_ssrf_egress_host(bad).is_err(),
                "must refuse SSRF host {bad}"
            );
        }
    }

    #[test]
    fn tar_archive_and_manifest_render_cleanly() {
        let toml = render_nlab_manifest_toml(
            "hubspot-starter",
            "0.1.0",
            "AEP Publisher",
            "0123456789abcdef",
            &[],
            Some(8420),
            &["api.hubapi.com".to_string()],
            "com.aep.starter.hubspot",
            &["list_contacts".to_string()],
            "streamable_http",
        );
        assert!(toml.contains("schema = \"nlab.v1\""));
        assert!(toml.contains("[nodelet]"));
        assert!(toml.contains("namespace = \"com.aep.starter.hubspot\""));
        let tar = build_nlab_tar(toml.as_bytes(), b"\0asm\x01\0\0\0", &[0x55; 64]).unwrap();
        assert_eq!(tar.len() % 512, 0);
        assert!(tar.len() >= 512 * 8);
        assert_eq!(
            normalize_nlab_name("com_acme.Tools").unwrap(),
            "com-acme-tools"
        );
        assert!(validate_nlab_name("name", "BadUpper").is_err());
    }
}
