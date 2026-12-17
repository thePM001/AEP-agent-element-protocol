//! Local AgentMesh X.509 CA plus server leaf provisioning and strict DENY-on-miss
//! `rustls` TLS verification for `aep-nodelet`.

#![forbid(unsafe_code)]

use crate::service::validate_bind_addr;
use crate::CliError;
use aep_nodelet_ext::validate_third_party_namespace;
use rand::RngCore;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyIdMethod, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::parse_x509_certificate;
use zeroize::Zeroizing;

const DAY_SECS: u64 = 24 * 3600;
/// Local AgentMesh CA lifetime (365 days).
pub const AGENTMESH_CA_LIFETIME_SECS: u64 = 365 * DAY_SECS;
/// Local AgentMesh server leaf lifetime (30 days).
pub const AGENTMESH_SERVER_LIFETIME_SECS: u64 = 30 * DAY_SECS;
/// Default AgentMesh trust domain matching `AEP_TRUST_DOMAIN`.
pub const DEFAULT_TRUST_DOMAIN: &str = "aep.protocol.local";

/// Current unix epoch timestamp in seconds.
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Active trust domain from `AEP_TRUST_DOMAIN` or [`DEFAULT_TRUST_DOMAIN`].
pub fn configured_trust_domain() -> String {
    std::env::var("AEP_TRUST_DOMAIN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        })
        .unwrap_or_else(|| DEFAULT_TRUST_DOMAIN.to_string())
}

/// On-disk AgentMesh TLS material paths and fingerprints.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentMeshTlsPaths {
    pub tls_dir: PathBuf,
    pub ca_cert: PathBuf,
    pub ca_key: PathBuf,
    pub ca_bundle: PathBuf,
    pub server_cert: PathBuf,
    pub server_key: PathBuf,
    pub spiffe_uri: String,
    pub cert_fingerprint_sha256: String,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
}

/// Loaded and verified TLS server configuration ready for `rustls`.
pub struct LoadedServerTls {
    pub config: Arc<ServerConfig>,
    pub spiffe_uri: String,
    pub cert_fingerprint_sha256: String,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
}

/// Reject `..` path traversal and symlink targets across every existing ancestor component.
pub(crate) fn verify_no_symlink_target(path: &Path) -> Result<(), CliError> {
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(CliError::Validation(format!(
                "refusing path traversal in '{}'",
                path.display()
            )));
        }
    }
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(CliError::Validation(format!(
                    "refusing symlink path '{}'",
                    cur.display()
                )));
            }
        }
    }
    Ok(())
}

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
pub(crate) fn unix_o_nofollow_flag() -> i32 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
        {
            0o100_000
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
        {
            0o400_000
        }
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
    {
        0x0100
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd"
    )))]
    {
        0
    }
}

/// Read a bounded regular UTF-8 file without following symlinks (DENY on miss).
pub(crate) fn read_string_nofollow(path: &Path, max_bytes: u64) -> Result<String, CliError> {
    verify_no_symlink_target(path)?;
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(CliError::Validation(format!(
            "refusing non-regular file '{}' (DENY on miss)",
            path.display()
        )));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow_flag());
    }
    let file = opts.open(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes).read_to_end(&mut buf)?;
    String::from_utf8(buf)
        .map_err(|_| CliError::Validation(format!("file '{}' is not valid UTF-8", path.display())))
}

/// Atomically write bytes using `O_NOFOLLOW`, `create_new(true)` and an unpredictable temp name.
pub(crate) fn write_atomic_bytes(path: &Path, contents: &[u8], mode: u32) -> Result<(), CliError> {
    verify_no_symlink_target(path)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("nodelet");
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut nonce = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let tmp = parent.join(format!(
        ".{fname}.{}.{seq}.{}.tmp",
        std::process::id(),
        hex::encode(nonce)
    ));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode).custom_flags(unix_o_nofollow_flag());
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    let mut f = opts.open(&tmp)?;
    if let Err(err) = f.write_all(contents).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    drop(f);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)) {
            let _ = fs::remove_file(&tmp);
            return Err(err.into());
        }
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

pub(crate) fn write_secret_file(path: &Path, contents: &str, mode: u32) -> Result<(), CliError> {
    write_atomic_bytes(path, contents.as_bytes(), mode)
}

#[cfg(unix)]
fn verify_private_key_permissions(path: &Path) -> Result<(), CliError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(CliError::Validation(format!(
            "refusing symlink AgentMesh TLS private key '{}' (DENY on miss)",
            path.display()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(CliError::Validation(format!(
            "AgentMesh TLS private key '{}' has insecure permissions {:04o}; expected 0600 (DENY on miss)",
            path.display(),
            mode
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_private_key_permissions(_path: &Path) -> Result<(), CliError> {
    Ok(())
}

fn random_positive_serial() -> SerialNumber {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes[0] &= 0x7f;
    bytes[0] |= 0x01;
    SerialNumber::from_slice(&bytes)
}

fn apply_validity(params: &mut CertificateParams, not_before_unix: u64, not_after_unix: u64) {
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    params.not_before = epoch + Duration::from_secs(not_before_unix);
    params.not_after = epoch + Duration::from_secs(not_after_unix);
}

fn parse_pem_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>, CliError> {
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let cert =
            item.map_err(|e| CliError::Validation(format!("invalid PEM X.509 certificate: {e}")))?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(CliError::Validation(
            "PEM file contains zero X.509 certificates".to_string(),
        ));
    }
    Ok(certs)
}

fn parse_pem_private_key(pem: &str) -> Result<PrivateKeyDer<'static>, CliError> {
    PrivateKeyDer::from_pem_slice(pem.as_bytes())
        .map_err(|e| CliError::Validation(format!("invalid PEM private key: {e}")))
}

fn inspect_x509_leaf(
    der: &[u8],
    require_server_eku: bool,
) -> Result<(u64, u64, Option<String>, String), CliError> {
    let (_, cert) = parse_x509_certificate(der)
        .map_err(|e| CliError::Validation(format!("failed to parse X.509 certificate: {e}")))?;
    let nb = u64::try_from(cert.validity().not_before.timestamp()).unwrap_or(0);
    let na = u64::try_from(cert.validity().not_after.timestamp()).unwrap_or(0);
    if require_server_eku {
        let has_server_auth = cert
            .extended_key_usage()
            .ok()
            .flatten()
            .is_some_and(|eku| eku.value.server_auth);
        if !has_server_auth {
            return Err(CliError::Validation(
                "AgentMesh server certificate is missing mandatory ServerAuth EKU".to_string(),
            ));
        }
    }
    let spiffe_uri = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .and_then(|san| {
            san.value.general_names.iter().find_map(|gn| match gn {
                GeneralName::URI(uri) if uri.starts_with("spiffe://") => Some((*uri).to_string()),
                _ => None,
            })
        });
    let fingerprint = hex::encode(Sha256::digest(der));
    Ok((nb, na, spiffe_uri, fingerprint))
}

/// Provision local AgentMesh CA plus server leaf certificate/key into `tls_dir`.
pub fn provision_agentmesh_tls(
    tls_dir: &Path,
    namespace: &str,
    bind_addr: &str,
) -> Result<AgentMeshTlsPaths, CliError> {
    provision_agentmesh_tls_at(
        tls_dir,
        namespace,
        bind_addr,
        now_unix_secs(),
        AGENTMESH_SERVER_LIFETIME_SECS,
    )
}

/// Provision AgentMesh TLS material using an explicit clock and leaf lifetime.
pub fn provision_agentmesh_tls_at(
    tls_dir: &Path,
    namespace: &str,
    bind_addr: &str,
    now_unix: u64,
    leaf_lifetime_secs: u64,
) -> Result<AgentMeshTlsPaths, CliError> {
    validate_third_party_namespace(namespace).map_err(|e| CliError::Validation(e.to_string()))?;
    let bind_clean = validate_bind_addr(bind_addr)?;
    verify_no_symlink_target(tls_dir)?;
    fs::create_dir_all(tls_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tls_dir, fs::Permissions::from_mode(0o700))?;
    }

    let ca_cert_path = tls_dir.join("ca.pem");
    let ca_key_path = tls_dir.join("ca-key.pem");
    let ca_bundle_path = tls_dir.join("ca-bundle.pem");
    let server_cert_path = tls_dir.join("nodelet-server.pem");
    let server_key_path = tls_dir.join("nodelet-server-key.pem");

    let ca_key = KeyPair::generate()
        .map_err(|e| CliError::Validation(format!("failed to generate AgentMesh CA key: {e}")))?;
    let mut ca_params = CertificateParams::default();
    ca_params.serial_number = Some(random_positive_serial());
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_identifier_method = KeyIdMethod::Sha256;
    ca_params.use_authority_key_identifier_extension = true;
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.distinguished_name = DistinguishedName::new();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "AEP AgentMesh Local CA");
    ca_params
        .distinguished_name
        .push(DnType::OrganizationName, "AEP AgentMesh");
    let ca_not_before = now_unix.saturating_sub(60);
    let ca_not_after = now_unix.saturating_add(AGENTMESH_CA_LIFETIME_SECS);
    apply_validity(&mut ca_params, ca_not_before, ca_not_after);

    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|e| CliError::Validation(format!("failed to self-sign AgentMesh CA: {e}")))?;
    let ca_cert_pem = ca_cert.pem();
    let ca_key_pem = Zeroizing::new(ca_key.serialize_pem());
    write_secret_file(&ca_cert_path, &ca_cert_pem, 0o644)?;
    write_secret_file(&ca_bundle_path, &ca_cert_pem, 0o644)?;
    write_secret_file(&ca_key_path, &ca_key_pem, 0o600)?;
    drop(ca_key_pem);

    let trust_domain = configured_trust_domain();
    let spiffe_uri = format!("spiffe://{trust_domain}/nodelet/{namespace}");

    let ee_key = KeyPair::generate().map_err(|e| {
        CliError::Validation(format!("failed to generate AgentMesh server key: {e}"))
    })?;
    let mut leaf_params = CertificateParams::new(vec![
        "localhost".to_string(),
        "nodelet.aep.local".to_string(),
    ])
    .map_err(|e| CliError::Validation(format!("failed to configure server cert params: {e}")))?;
    leaf_params.serial_number = Some(random_positive_serial());
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_identifier_method = KeyIdMethod::Sha256;
    leaf_params.use_authority_key_identifier_extension = true;
    leaf_params.distinguished_name = DistinguishedName::new();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, namespace);
    leaf_params
        .distinguished_name
        .push(DnType::OrganizationName, "AEP AgentMesh");
    leaf_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let mut sans: Vec<SanType> = vec![
        SanType::DnsName(
            "localhost"
                .try_into()
                .map_err(|e| CliError::Validation(format!("invalid DNS SAN localhost: {e}")))?,
        ),
        SanType::DnsName(
            "nodelet.aep.local"
                .try_into()
                .map_err(|e| CliError::Validation(format!("invalid DNS SAN: {e}")))?,
        ),
        SanType::IpAddress(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        SanType::IpAddress(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
        SanType::URI(
            spiffe_uri
                .as_str()
                .try_into()
                .map_err(|e| CliError::Validation(format!("invalid SPIFFE URI SAN: {e}")))?,
        ),
    ];
    if let Ok(sock) = bind_clean.parse::<SocketAddr>() {
        let ip = sock.ip();
        if !ip.is_unspecified() && !ip.is_loopback() {
            sans.push(SanType::IpAddress(ip));
        }
    }
    leaf_params.subject_alt_names = sans;

    let leaf_not_before = now_unix.saturating_sub(30);
    let leaf_not_after = now_unix
        .saturating_add(leaf_lifetime_secs)
        .min(ca_not_after);
    apply_validity(&mut leaf_params, leaf_not_before, leaf_not_after);

    let leaf_cert = leaf_params
        .signed_by(&ee_key, &ca_cert, &ca_key)
        .map_err(|e| CliError::Validation(format!("failed to sign AgentMesh server cert: {e}")))?;
    let leaf_cert_pem = leaf_cert.pem();
    let leaf_key_pem = Zeroizing::new(ee_key.serialize_pem());
    write_secret_file(&server_cert_path, &leaf_cert_pem, 0o644)?;
    write_secret_file(&server_key_path, &leaf_key_pem, 0o600)?;
    drop(leaf_key_pem);

    // Also provision a local mTLS client certificate/key signed by the same AgentMesh CA.
    let client_spiffe = format!("spiffe://{trust_domain}/client/{namespace}");
    let client_key = KeyPair::generate().map_err(|e| {
        CliError::Validation(format!("failed to generate AgentMesh client key: {e}"))
    })?;
    let mut client_params = CertificateParams::default();
    client_params.serial_number = Some(random_positive_serial());
    client_params.is_ca = IsCa::NoCa;
    client_params.key_identifier_method = KeyIdMethod::Sha256;
    client_params.use_authority_key_identifier_extension = true;
    client_params.distinguished_name = DistinguishedName::new();
    client_params
        .distinguished_name
        .push(DnType::CommonName, format!("client.{namespace}"));
    client_params
        .distinguished_name
        .push(DnType::OrganizationName, "AEP AgentMesh");
    client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    client_params.subject_alt_names =
        vec![SanType::URI(client_spiffe.as_str().try_into().map_err(
            |e| CliError::Validation(format!("invalid client SPIFFE URI SAN: {e}")),
        )?)];
    apply_validity(&mut client_params, leaf_not_before, leaf_not_after);
    let client_cert = client_params
        .signed_by(&client_key, &ca_cert, &ca_key)
        .map_err(|e| CliError::Validation(format!("failed to sign AgentMesh client cert: {e}")))?;
    let client_cert_pem = client_cert.pem();
    let client_key_pem = Zeroizing::new(client_key.serialize_pem());
    write_secret_file(&tls_dir.join("nodelet-client.pem"), &client_cert_pem, 0o644)?;
    write_secret_file(
        &tls_dir.join("nodelet-client-key.pem"),
        &client_key_pem,
        0o600,
    )?;
    drop(client_key_pem);

    let parsed = parse_pem_certs(&leaf_cert_pem)?;
    let (nb, na, parsed_spiffe, fingerprint) = inspect_x509_leaf(parsed[0].as_ref(), true)?;

    Ok(AgentMeshTlsPaths {
        tls_dir: tls_dir.to_path_buf(),
        ca_cert: ca_cert_path,
        ca_key: ca_key_path,
        ca_bundle: ca_bundle_path,
        server_cert: server_cert_path,
        server_key: server_key_path,
        spiffe_uri: parsed_spiffe.unwrap_or(spiffe_uri),
        cert_fingerprint_sha256: fingerprint,
        not_before_unix: nb,
        not_after_unix: na,
    })
}

/// Strictly load and verify AgentMesh TLS server material from `tls_dir` at `now_unix`.
pub fn load_validated_server_tls(
    tls_dir: &Path,
    now_unix: u64,
) -> Result<LoadedServerTls, CliError> {
    verify_no_symlink_target(tls_dir)?;
    if !tls_dir.is_dir() {
        return Err(CliError::Validation(format!(
            "AgentMesh TLS directory '{}' does not exist (DENY on miss)",
            tls_dir.display()
        )));
    }

    let ca_path = tls_dir.join("ca.pem");
    let cert_path = tls_dir.join("nodelet-server.pem");
    let key_path = tls_dir.join("nodelet-server-key.pem");

    for (label, p) in [
        ("AgentMesh CA certificate", &ca_path),
        ("AgentMesh server certificate", &cert_path),
        ("AgentMesh server private key", &key_path),
    ] {
        verify_no_symlink_target(p)?;
        if !p.is_file() {
            return Err(CliError::Validation(format!(
                "missing {label} at '{}' (DENY on miss)",
                p.display()
            )));
        }
    }

    verify_private_key_permissions(&key_path)?;

    let ca_pem = read_string_nofollow(&ca_path, 256 * 1024)?;
    let cert_pem = read_string_nofollow(&cert_path, 256 * 1024)?;
    let key_pem = Zeroizing::new(read_string_nofollow(&key_path, 256 * 1024)?);

    let ca_certs = parse_pem_certs(&ca_pem)?;
    let (ca_nb, ca_na, _, _) = inspect_x509_leaf(ca_certs[0].as_ref(), false)?;
    if now_unix < ca_nb || now_unix > ca_na {
        return Err(CliError::Validation(format!(
            "AgentMesh CA certificate at '{}' is expired or outside validity window ({ca_nb}..={ca_na}, now={now_unix})",
            ca_path.display()
        )));
    }

    let server_certs = parse_pem_certs(&cert_pem)?;
    let (leaf_nb, leaf_na, spiffe_opt, fingerprint) =
        inspect_x509_leaf(server_certs[0].as_ref(), true)?;
    if now_unix < leaf_nb || now_unix > leaf_na {
        return Err(CliError::Validation(format!(
            "AgentMesh server certificate at '{}' is expired or outside validity window ({leaf_nb}..={leaf_na}, now={now_unix})",
            cert_path.display()
        )));
    }
    let Some(spiffe_uri) = spiffe_opt else {
        return Err(CliError::Validation(format!(
            "AgentMesh server certificate at '{}' is missing mandatory spiffe:// URI SAN",
            cert_path.display()
        )));
    };

    let (_, parsed_ca) = parse_x509_certificate(ca_certs[0].as_ref())
        .map_err(|e| CliError::Validation(format!("parse AgentMesh CA DER: {e}")))?;
    let (_, parsed_leaf) = parse_x509_certificate(server_certs[0].as_ref())
        .map_err(|e| CliError::Validation(format!("parse AgentMesh leaf DER: {e}")))?;
    if parsed_leaf
        .verify_signature(Some(parsed_ca.public_key()))
        .is_err()
    {
        return Err(CliError::Validation(
            "AgentMesh server certificate signature does not chain to local ca.pem".to_string(),
        ));
    }

    let key_der = parse_pem_private_key(&key_pem)?;
    drop(key_pem);

    let mut client_roots = RootCertStore::empty();
    for cert in &ca_certs {
        client_roots.add(cert.clone()).map_err(|e| {
            CliError::Validation(format!(
                "failed to load AgentMesh CA into mTLS client verifier: {e}"
            ))
        })?;
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client_verifier = WebPkiClientVerifier::builder(Arc::new(client_roots))
        .build()
        .map_err(|e| {
            CliError::Validation(format!("failed to build AgentMesh mTLS verifier: {e}"))
        })?;
    let mut cfg = ServerConfig::builder()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(server_certs, key_der)
        .map_err(|e| {
            CliError::Validation(format!(
                "AgentMesh server key/certificate pair rejected by rustls: {e}"
            ))
        })?;
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    cfg.send_tls13_tickets = 0;

    Ok(LoadedServerTls {
        config: Arc::new(cfg),
        spiffe_uri,
        cert_fingerprint_sha256: fingerprint,
        not_before_unix: leaf_nb,
        not_after_unix: leaf_na,
    })
}

/// Extract the verified caller identity (`spiffe://` URI SAN or SHA-256 fingerprint) and
/// session fingerprint from a completed mTLS peer certificate chain.
pub(crate) fn extract_peer_identity(
    certs: Option<&[CertificateDer<'_>]>,
) -> Option<(String, String)> {
    let leaf = certs?.first()?;
    let (_, _, spiffe, fp) = inspect_x509_leaf(leaf.as_ref(), false).ok()?;
    let caller = spiffe.unwrap_or_else(|| format!("did:aep:mtls:{}", &fp[..fp.len().min(24)]));
    let session = format!("mtls-{}", &fp[..fp.len().min(16)]);
    Some((caller, session))
}

/// Build an mTLS `rustls::ClientConfig` pinned to the AgentMesh CA bundle and presenting a
/// verified client certificate/key pair.
pub fn build_agentmesh_mtls_client_config(
    ca_pem_path: &Path,
    client_cert_path: &Path,
    client_key_path: &Path,
) -> Result<Arc<ClientConfig>, CliError> {
    let ca_pem = read_string_nofollow(ca_pem_path, 256 * 1024)?;
    let cert_pem = read_string_nofollow(client_cert_path, 256 * 1024)?;
    verify_private_key_permissions(client_key_path)?;
    let key_pem = Zeroizing::new(read_string_nofollow(client_key_path, 256 * 1024)?);
    let ca_certs = parse_pem_certs(&ca_pem)?;
    let client_certs = parse_pem_certs(&cert_pem)?;
    let client_key = parse_pem_private_key(&key_pem)?;
    drop(key_pem);
    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        roots.add(cert).map_err(|e| {
            CliError::Validation(format!(
                "failed to load AgentMesh CA into RootCertStore: {e}"
            ))
        })?;
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| {
            CliError::Validation(format!("AgentMesh client cert/key rejected by rustls: {e}"))
        })?;
    Ok(Arc::new(cfg))
}

/// Build a `rustls::ClientConfig` pinned strictly to the local AgentMesh CA bundle without a
/// client certificate (used for negative-control verification that mTLS rejects anonymous peers).
pub fn build_agentmesh_client_config(ca_pem_path: &Path) -> Result<Arc<ClientConfig>, CliError> {
    let ca_pem = read_string_nofollow(ca_pem_path, 256 * 1024)?;
    let ca_certs = parse_pem_certs(&ca_pem)?;
    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        roots.add(cert).map_err(|e| {
            CliError::Validation(format!(
                "failed to load AgentMesh CA into RootCertStore: {e}"
            ))
        })?;
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}
