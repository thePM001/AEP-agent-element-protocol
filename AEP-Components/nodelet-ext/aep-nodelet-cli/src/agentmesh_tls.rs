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
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::parse_x509_certificate;
use zeroize::Zeroize;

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

#[cfg(unix)]
pub(crate) fn write_secret_file(path: &Path, contents: &str, mode: u32) -> Result<(), CliError> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    verify_no_symlink_target(path)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp.new");
    verify_no_symlink_target(&tmp)?;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(mode)
        .open(&tmp)?;
    f.write_all(contents.as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn write_secret_file(path: &Path, contents: &str, _mode: u32) -> Result<(), CliError> {
    verify_no_symlink_target(path)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, contents)?;
    Ok(())
}

#[cfg(unix)]
fn verify_private_key_permissions(path: &Path) -> Result<(), CliError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::metadata(path)?;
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
    let mut ca_key_pem = ca_key.serialize_pem();
    write_secret_file(&ca_cert_path, &ca_cert_pem, 0o644)?;
    write_secret_file(&ca_bundle_path, &ca_cert_pem, 0o644)?;
    write_secret_file(&ca_key_path, &ca_key_pem, 0o600)?;
    ca_key_pem.zeroize();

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
    let mut leaf_key_pem = ee_key.serialize_pem();
    write_secret_file(&server_cert_path, &leaf_cert_pem, 0o644)?;
    write_secret_file(&server_key_path, &leaf_key_pem, 0o600)?;
    leaf_key_pem.zeroize();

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

    let ca_pem = fs::read_to_string(&ca_path)?;
    let cert_pem = fs::read_to_string(&cert_path)?;
    let mut key_pem = fs::read_to_string(&key_path)?;

    let ca_certs = parse_pem_certs(&ca_pem)?;
    let (ca_nb, ca_na, _, _) = inspect_x509_leaf(ca_certs[0].as_ref(), false)?;
    if now_unix < ca_nb || now_unix > ca_na {
        key_pem.zeroize();
        return Err(CliError::Validation(format!(
            "AgentMesh CA certificate at '{}' is expired or outside validity window ({ca_nb}..={ca_na}, now={now_unix})",
            ca_path.display()
        )));
    }

    let server_certs = parse_pem_certs(&cert_pem)?;
    let (leaf_nb, leaf_na, spiffe_opt, fingerprint) =
        inspect_x509_leaf(server_certs[0].as_ref(), true)?;
    if now_unix < leaf_nb || now_unix > leaf_na {
        key_pem.zeroize();
        return Err(CliError::Validation(format!(
            "AgentMesh server certificate at '{}' is expired or outside validity window ({leaf_nb}..={leaf_na}, now={now_unix})",
            cert_path.display()
        )));
    }
    let Some(spiffe_uri) = spiffe_opt else {
        key_pem.zeroize();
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
        key_pem.zeroize();
        return Err(CliError::Validation(
            "AgentMesh server certificate signature does not chain to local ca.pem".to_string(),
        ));
    }

    let key_der = parse_pem_private_key(&key_pem)?;
    key_pem.zeroize();

    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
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

/// Build a `rustls::ClientConfig` pinned strictly to the local AgentMesh CA bundle.
pub fn build_agentmesh_client_config(ca_pem_path: &Path) -> Result<Arc<ClientConfig>, CliError> {
    verify_no_symlink_target(ca_pem_path)?;
    let ca_pem = fs::read_to_string(ca_pem_path)?;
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
