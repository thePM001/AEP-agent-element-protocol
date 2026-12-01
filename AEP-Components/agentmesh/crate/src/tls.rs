//! mTLS transport identities for Lattice Channel TCP endpoints.
//!
//! Every certificate this module issues carries a validity window, explicit EKU,
//! random serial number and mandatory SPIFFE URI SAN. The mesh CA lives
//! [`MESH_CA_LIFETIME_SECS`] with constrained path length 0, the dock server
//! [`DOCK_SERVER_LIFETIME_SECS`], a client identity issued to an agent
//! [`CLIENT_IDENTITY_LIFETIME_SECS`] and an in-process workload identity
//! [`WORKLOAD_IDENTITY_LIFETIME_SECS`]. A leaf never outlives the CA that signed it.
//! Rotating the CA writes a dual-root `ca-bundle.pem` carrying both the retiring
//! root (while still valid) and the new active root. Private key material is zeroized
//! on drop and redacted from `Debug`. Zero `unsafe_code` is used in this module.

use crate::revocation::{
    crl_pem_path, load_revocation_store, revocation_store_path, RevocationStore,
};
use rand::RngCore;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, DnValue,
    ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};
use rustls::client::danger::ServerCertVerifier;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName as RustlsDn,
    Error as RustlsError, RootCertStore, ServerConfig, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::parse_x509_certificate;
use zeroize::Zeroize;

const DAY_SECS: u64 = 24 * 3600;
/// Lifetime of the mesh CA certificate.
pub const MESH_CA_LIFETIME_SECS: u64 = 365 * DAY_SECS;
/// Lifetime of the dock server certificate.
pub const DOCK_SERVER_LIFETIME_SECS: u64 = 30 * DAY_SECS;
/// Lifetime of a client identity issued to an agent with `--issue-mesh-identity`.
pub const CLIENT_IDENTITY_LIFETIME_SECS: u64 = 7 * DAY_SECS;
/// Lifetime of a workload identity minted in process. It is the stated lifetime of
/// the mTLS state of an AgentMesh bundle.
pub const WORKLOAD_IDENTITY_LIFETIME_SECS: u64 = 3600;
/// A certificate is reissued once less than 1/REISSUE_FRACTION of its lifetime remains.
const REISSUE_FRACTION: u64 = 4;
/// Name the dock server certificate carries and dock clients verify.
pub const DOCK_SERVER_NAME: &str = "aep-dock-server";

#[derive(Debug, Error)]
pub enum TlsIdentityError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("rcgen: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("rustls: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("tls: {0}")]
    Other(String),
}

/// Active trust domain from `AEP_TRUST_DOMAIN` or [`crate::TRUST_DOMAIN`].
pub fn configured_trust_domain() -> String {
    std::env::var("AEP_TRUST_DOMAIN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        })
        .unwrap_or_else(|| crate::TRUST_DOMAIN.to_string())
}

/// Expected SPIFFE URI for an agent or dock server in `trust_domain`.
pub fn expected_spiffe_uri(trust_domain: &str, common_name: &str, is_server: bool) -> String {
    let segment = if is_server { "dock" } else { "agent" };
    format!("spiffe://{trust_domain}/{segment}/{common_name}")
}

/// Validity window of a certificate in unix seconds. A certificate is valid from
/// `not_before_unix` up to and including `not_after_unix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Validity {
    pub not_before_unix: u64,
    pub not_after_unix: u64,
}

impl Validity {
    /// A window that opens at `now_unix` and lasts `lifetime_secs`.
    pub fn starting(now_unix: u64, lifetime_secs: u64) -> Self {
        Self {
            not_before_unix: now_unix,
            not_after_unix: now_unix.saturating_add(lifetime_secs),
        }
    }

    pub fn lifetime_secs(&self) -> u64 {
        self.not_after_unix.saturating_sub(self.not_before_unix)
    }

    /// The same window, ended no later than the window of its issuer.
    pub fn capped_by(self, issuer: Validity) -> Self {
        Self {
            not_before_unix: self.not_before_unix,
            not_after_unix: self.not_after_unix.min(issuer.not_after_unix),
        }
    }

    pub fn contains(&self, now_unix: u64) -> bool {
        self.not_before_unix <= now_unix && now_unix <= self.not_after_unix
    }

    /// True when a certificate of this window must be reissued at `now_unix`: it is not
    /// valid yet, it claims a longer life than `lifetime_secs` or less than a quarter of
    /// `lifetime_secs` remains before it expires.
    pub fn reissue_due(&self, now_unix: u64, lifetime_secs: u64) -> bool {
        now_unix < self.not_before_unix
            || self.lifetime_secs() > lifetime_secs
            || now_unix.saturating_add(lifetime_secs / REISSUE_FRACTION) >= self.not_after_unix
    }
}

/// Issued X.509 certificate and private key pair. Private key memory is scrubbed on drop
/// and redacted from `Debug`.
#[derive(Clone)]
pub struct MtlsIdentity {
    pub cert_pem: String,
    pub key_pem: String,
    pub cert_fingerprint: String,
    pub validity: Validity,
}

impl fmt::Debug for MtlsIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MtlsIdentity")
            .field("cert_fingerprint", &self.cert_fingerprint)
            .field("validity", &self.validity)
            .field("key_pem", &"[REDACTED]")
            .finish()
    }
}

impl Drop for MtlsIdentity {
    fn drop(&mut self) {
        self.key_pem.zeroize();
    }
}

/// A certificate a TLS peer presented, as the node records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresentedCertificate {
    /// SHA-256 of the DER bytes, hex.
    pub cert_fingerprint: String,
    pub subject_cn: Option<String>,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spiffe_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_fingerprint: Option<String>,
    #[serde(default)]
    pub has_client_auth_eku: bool,
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// SHA-256 of the DER bytes of a certificate, hex.
pub fn cert_fingerprint_der(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

/// SHA-256 of the DER bytes of the first certificate in a PEM text, hex. The same
/// certificate gets the same fingerprint whether it was issued here or presented by a
/// peer.
pub fn cert_fingerprint_pem(cert_pem: &str) -> Result<String, TlsIdentityError> {
    let certs = parse_certs(cert_pem)?;
    Ok(cert_fingerprint_der(certs[0].as_ref()))
}

fn unix_of(t: i64) -> u64 {
    u64::try_from(t).unwrap_or(0)
}

fn validity_of_params(params: &CertificateParams) -> Validity {
    Validity {
        not_before_unix: unix_of(params.not_before.unix_timestamp()),
        not_after_unix: unix_of(params.not_after.unix_timestamp()),
    }
}

fn apply_validity(params: &mut CertificateParams, validity: Validity) {
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    params.not_before = epoch + Duration::from_secs(validity.not_before_unix);
    params.not_after = epoch + Duration::from_secs(validity.not_after_unix);
}

fn random_positive_serial() -> SerialNumber {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    // Keep high bit clear so DER integer encoding is positive without a leading zero pad,
    // and ensure non-zero.
    bytes[0] &= 0x7f;
    bytes[0] |= 0x01;
    SerialNumber::from_slice(&bytes)
}

/// Validity window written into the first certificate of a PEM text.
pub fn certificate_validity(cert_pem: &str) -> Result<Validity, TlsIdentityError> {
    let certs = parse_certs(cert_pem)?;
    let (_, cert) = parse_x509_certificate(certs[0].as_ref())
        .map_err(|e| TlsIdentityError::Other(format!("parse X.509 certificate: {e}")))?;
    Ok(Validity {
        not_before_unix: unix_of(cert.validity().not_before.timestamp()),
        not_after_unix: unix_of(cert.validity().not_after.timestamp()),
    })
}

/// Verify that the SubjectPublicKeyInfo in `ca_cert_pem` matches `ca_key`.
fn verify_ca_key_matches_cert(ca_cert_pem: &str, ca_key: &KeyPair) -> Result<(), TlsIdentityError> {
    let certs = parse_certs(ca_cert_pem)?;
    let (_, ca_cert) = parse_x509_certificate(certs[0].as_ref())
        .map_err(|e| TlsIdentityError::Other(format!("parse CA certificate: {e}")))?;
    let key_spki = ca_key.public_key_der();
    if ca_cert.public_key().raw != key_spki.as_slice() {
        return Err(TlsIdentityError::Other(
            "mesh CA private key does not match CA certificate public key".into(),
        ));
    }
    Ok(())
}

/// Check BasicConstraints path length on a CA PEM. Returns `Some(path_len)` when the
/// certificate is a CA with an explicit path length constraint.
pub fn ca_path_len_constraint(ca_cert_pem: &str) -> Result<Option<u32>, TlsIdentityError> {
    let certs = parse_certs(ca_cert_pem)?;
    let (_, cert) = parse_x509_certificate(certs[0].as_ref())
        .map_err(|e| TlsIdentityError::Other(format!("parse CA certificate: {e}")))?;
    match cert.basic_constraints() {
        Ok(Some(ext)) if ext.value.ca => Ok(ext.value.path_len_constraint),
        _ => Err(TlsIdentityError::Other(
            "certificate is not a valid CA with BasicConstraints".into(),
        )),
    }
}

#[allow(dead_code)]
fn dn_text(value: &DnValue) -> Option<String> {
    match value {
        DnValue::Utf8String(s) => Some(s.clone()),
        DnValue::PrintableString(s) => Some(s.as_str().to_string()),
        DnValue::Ia5String(s) => Some(s.as_str().to_string()),
        _ => None,
    }
}

/// Read the certificate a TLS peer presented: its fingerprint, subject CN, SPIFFE URI SAN,
/// serial number, issuer fingerprint, ClientAuth EKU and validity window.
pub fn presented_certificate(der: &[u8]) -> Result<PresentedCertificate, TlsIdentityError> {
    let (_, cert) = parse_x509_certificate(der)
        .map_err(|e| TlsIdentityError::Other(format!("parse peer X.509 DER: {e}")))?;
    let subject_cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(String::from);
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
    let serial_hex = Some(hex::encode(cert.raw_serial()));
    let issuer_fingerprint = cert
        .iter_extensions()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::AuthorityKeyIdentifier(aki) => {
                aki.key_identifier.as_ref().map(|ki| hex::encode(ki.0))
            }
            _ => None,
        })
        .or_else(|| Some(hex::encode(Sha256::digest(cert.issuer().as_raw()))));
    let has_client_auth_eku = cert
        .extended_key_usage()
        .ok()
        .flatten()
        .map(|eku| eku.value.client_auth)
        .unwrap_or(false);
    Ok(PresentedCertificate {
        cert_fingerprint: cert_fingerprint_der(der),
        subject_cn,
        not_before_unix: unix_of(cert.validity().not_before.timestamp()),
        not_after_unix: unix_of(cert.validity().not_after.timestamp()),
        spiffe_uri,
        serial_hex,
        issuer_fingerprint,
        has_client_auth_eku,
    })
}

fn validate_common_name_for_spiffe(common_name: &str) -> Result<(), TlsIdentityError> {
    if common_name.is_empty()
        || common_name.len() > 128
        || !common_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(TlsIdentityError::Other(format!(
            "invalid agent/dock name '{common_name}' for SPIFFE URI SAN"
        )));
    }
    Ok(())
}

fn identity_params_for(
    common_name: &str,
    is_server: bool,
) -> Result<CertificateParams, TlsIdentityError> {
    validate_common_name_for_spiffe(common_name)?;
    let mut params = CertificateParams::new(vec![common_name.to_string()])?;
    params.serial_number = Some(random_positive_serial());
    params.key_identifier_method = KeyIdMethod::Sha256;
    params.use_authority_key_identifier_extension = true;
    params.is_ca = IsCa::NoCa;
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params
        .distinguished_name
        .push(DnType::OrganizationName, "AEP AgentMesh");
    if is_server {
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    } else {
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    }
    // Mandatory SPIFFE URI SAN (DENY on miss if URI encoding fails) plus DNS SAN.
    let trust_domain = configured_trust_domain();
    let spiffe_uri = expected_spiffe_uri(&trust_domain, common_name, is_server);
    let dns_san = SanType::DnsName(
        common_name
            .try_into()
            .map_err(|e| TlsIdentityError::Other(format!("invalid DNS SAN: {e}")))?,
    );
    let uri_san = SanType::URI(
        spiffe_uri
            .as_str()
            .try_into()
            .map_err(|e| TlsIdentityError::Other(format!("invalid SPIFFE URI SAN: {e}")))?,
    );
    params.subject_alt_names = vec![dns_san, uri_san];
    Ok(params)
}

fn identity_params(common_name: &str) -> Result<CertificateParams, TlsIdentityError> {
    identity_params_for(common_name, common_name == DOCK_SERVER_NAME)
}

fn identity_of(
    cert_pem: String,
    key_pem: String,
    validity: Validity,
) -> Result<MtlsIdentity, TlsIdentityError> {
    Ok(MtlsIdentity {
        cert_fingerprint: cert_fingerprint_pem(&cert_pem)?,
        cert_pem,
        key_pem,
        validity,
    })
}

/// Self-signed local workload identity valid for `validity`.
pub fn issue_workload_identity(
    agent_id: &str,
    validity: Validity,
) -> Result<MtlsIdentity, TlsIdentityError> {
    let key_pair = KeyPair::generate()?;
    let mut params = identity_params(agent_id)?;
    apply_validity(&mut params, validity);
    let cert = params.self_signed(&key_pair)?;
    identity_of(cert.pem(), key_pair.serialize_pem(), validity)
}

fn mesh_ca_force_regen() -> bool {
    std::env::var("AEP_MESH_CA_FORCE_REGEN")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// Read effective UID without `unsafe` by parsing `/proc/self/status` on Linux,
/// falling back to metadata owner comparison on other Unix systems.
#[cfg(unix)]
fn current_euid_safe() -> Option<u32> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut parts = rest.split_whitespace();
            let _real = parts.next()?;
            let eff = parts.next()?;
            return eff.parse::<u32>().ok();
        }
    }
    None
}

#[cfg(unix)]
fn secret_file_permissions_ok(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|meta| {
            let mode_ok = (meta.permissions().mode() & 0o077) == 0;
            let owner_ok = current_euid_safe()
                .map(|euid| meta.uid() == euid)
                .unwrap_or(true);
            mode_ok && owner_ok
        })
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn secret_file_permissions_ok(_path: &Path) -> bool {
    true
}

fn refuse_world_readable_mesh_secret(path: &Path) -> Result<(), TlsIdentityError> {
    if secret_file_permissions_ok(path) {
        return Ok(());
    }
    Err(TlsIdentityError::Other(format!(
        "mesh CA secret at {} has world/group-readable permissions; refusing load (chmod 0600 and set AEP_MESH_CA_FORCE_REGEN=1 only after operator rotation)",
        path.display()
    )))
}

/// Split a concatenated PEM bundle into individual PEM certificate blocks.
pub fn split_pem_certs(bundle_pem: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_block = false;
    for line in bundle_pem.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            cur.clear();
            in_block = true;
        }
        if in_block {
            cur.push_str(line);
            cur.push('\n');
        }
        if trimmed == "-----END CERTIFICATE-----" && in_block {
            out.push(cur.clone());
            cur.clear();
            in_block = false;
        }
    }
    out
}

/// Build a deduplicated PEM trust bundle carrying the new active CA plus any still-valid
/// retiring CA roots at `now_unix`.
fn build_dual_root_bundle(new_ca_pem: &str, prior_pems: &[String], now_unix: u64) -> String {
    let mut kept: Vec<String> = Vec::new();
    let mut seen_fps: Vec<String> = Vec::new();
    if let Ok(fp) = cert_fingerprint_pem(new_ca_pem) {
        seen_fps.push(fp);
        kept.push(new_ca_pem.trim().to_string());
    }
    for pem in prior_pems {
        if let (Ok(v), Ok(fp)) = (certificate_validity(pem), cert_fingerprint_pem(pem)) {
            if v.contains(now_unix) && !seen_fps.contains(&fp) {
                seen_fps.push(fp);
                kept.push(pem.trim().to_string());
            }
        }
    }
    let mut joined = kept.join("\n");
    if !joined.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

fn mint_mesh_ca(
    ca_cert_path: &Path,
    ca_key_path: &Path,
    now_unix: u64,
    retiring_roots: &[String],
) -> Result<(String, String), TlsIdentityError> {
    let key_pair = KeyPair::generate()?;
    let mut params = CertificateParams::default();
    params.serial_number = Some(random_positive_serial());
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_identifier_method = KeyIdMethod::Sha256;
    params.use_authority_key_identifier_extension = true;
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "AEP AgentMesh CA");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "AEP AgentMesh");
    apply_validity(
        &mut params,
        Validity::starting(now_unix, MESH_CA_LIFETIME_SECS),
    );
    let cert = params.self_signed(&key_pair)?;
    let cert_pem = cert.pem();
    let mut key_pem = key_pair.serialize_pem();
    write_secret_pem(ca_cert_path, &cert_pem)?;
    write_secret_pem(ca_key_path, &key_pem)?;
    if let Some(tls_dir) = ca_cert_path.parent() {
        let bundle_pem = build_dual_root_bundle(&cert_pem, retiring_roots, now_unix);
        write_secret_pem(&tls_dir.join("ca-bundle.pem"), &bundle_pem)?;
    }
    let out_key = key_pem.clone();
    key_pem.zeroize();
    Ok((cert_pem, out_key))
}

/// Path to the dual-root CA trust bundle (`ca-bundle.pem`) in `data_dir`.
pub fn ca_bundle_path(data_dir: &Path) -> PathBuf {
    data_dir.join("agentmesh").join("tls").join("ca-bundle.pem")
}

/// Load the dual-root CA trust bundle (active plus any still-valid retiring root).
/// Falls back to `ca.pem` when `ca-bundle.pem` has not been created yet.
pub fn load_ca_bundle(data_dir: &Path, now: u64) -> Result<String, TlsIdentityError> {
    let bundle_path = ca_bundle_path(data_dir);
    if bundle_path.exists() {
        refuse_world_readable_mesh_secret(&bundle_path)?;
        let raw = fs::read_to_string(&bundle_path)?;
        let blocks = split_pem_certs(&raw);
        let valid: Vec<String> = blocks
            .into_iter()
            .filter(|pem| {
                certificate_validity(pem)
                    .map(|v| v.contains(now))
                    .unwrap_or(false)
            })
            .collect();
        if !valid.is_empty() {
            let mut out = valid.join("\n");
            if !out.ends_with('\n') {
                out.push('\n');
            }
            return Ok(out);
        }
    }
    let (ca_pem, _) = ensure_mesh_ca(data_dir, now)?;
    Ok(ca_pem)
}

/// Explicitly rotate the mesh CA while keeping the previous still-valid CA inside
/// `ca-bundle.pem` for dual-root overlap continuity.
pub fn rotate_mesh_ca(
    data_dir: &Path,
    now: u64,
) -> Result<(String, String, String), TlsIdentityError> {
    let tls_dir = data_dir.join("agentmesh").join("tls");
    fs::create_dir_all(&tls_dir)?;
    let ca_cert_path = tls_dir.join("ca.pem");
    let ca_key_path = tls_dir.join("ca-key.pem");
    let bundle_path = tls_dir.join("ca-bundle.pem");

    let mut prior = Vec::new();
    if bundle_path.exists() {
        refuse_world_readable_mesh_secret(&bundle_path)?;
        if let Ok(raw) = fs::read_to_string(&bundle_path) {
            prior.extend(split_pem_certs(&raw));
        }
    }
    if ca_cert_path.exists() {
        refuse_world_readable_mesh_secret(&ca_cert_path)?;
        if let Ok(raw) = fs::read_to_string(&ca_cert_path) {
            prior.extend(split_pem_certs(&raw));
        }
    }
    let (cert_pem, key_pem) = mint_mesh_ca(&ca_cert_path, &ca_key_path, now, &prior)?;
    let bundle_pem = fs::read_to_string(&bundle_path)?;
    Ok((cert_pem, key_pem, bundle_pem))
}

/// Load the mesh CA of `data_dir` or mint it. A stored CA that has expired, has less
/// than a quarter of [`MESH_CA_LIFETIME_SECS`] left or claims a longer life is rotated
/// into a new active CA while preserving the retiring still-valid root in `ca-bundle.pem`.
pub fn ensure_mesh_ca(data_dir: &Path, now: u64) -> Result<(String, String), TlsIdentityError> {
    let tls_dir = data_dir.join("agentmesh").join("tls");
    fs::create_dir_all(&tls_dir)?;
    let ca_cert_path = tls_dir.join("ca.pem");
    let ca_key_path = tls_dir.join("ca-key.pem");
    let bundle_path = tls_dir.join("ca-bundle.pem");
    let cert_exists = ca_cert_path.exists();
    let key_exists = ca_key_path.exists();
    if cert_exists && key_exists {
        refuse_world_readable_mesh_secret(&ca_cert_path)?;
        refuse_world_readable_mesh_secret(&ca_key_path)?;
        let cert_pem = fs::read_to_string(&ca_cert_path)?;
        let key_pem = fs::read_to_string(&ca_key_path)?;
        let validity = certificate_validity(&cert_pem).map_err(|e| {
            TlsIdentityError::Other(format!(
                "mesh CA at {} is not a readable certificate ({e}); refusing silent regeneration (set AEP_MESH_CA_FORCE_REGEN=1 to rotate)",
                ca_cert_path.display()
            ))
        });
        let validity = match validity {
            Ok(v) => v,
            Err(_) if mesh_ca_force_regen() => {
                return mint_mesh_ca(&ca_cert_path, &ca_key_path, now, &[])
            }
            Err(e) => return Err(e),
        };
        let ca_key = match KeyPair::from_pem(&key_pem) {
            Ok(k) => k,
            Err(_) if mesh_ca_force_regen() => {
                return mint_mesh_ca(&ca_cert_path, &ca_key_path, now, &[])
            }
            Err(e) => return Err(TlsIdentityError::Rcgen(e)),
        };
        if let Err(e) = verify_ca_key_matches_cert(&cert_pem, &ca_key) {
            if mesh_ca_force_regen() {
                return mint_mesh_ca(&ca_cert_path, &ca_key_path, now, &[]);
            }
            return Err(e);
        }
        if validity.reissue_due(now, MESH_CA_LIFETIME_SECS) {
            let mut prior = Vec::new();
            if bundle_path.exists() {
                if let Ok(raw) = fs::read_to_string(&bundle_path) {
                    prior.extend(split_pem_certs(&raw));
                }
            }
            prior.push(cert_pem);
            return mint_mesh_ca(&ca_cert_path, &ca_key_path, now, &prior);
        }
        if !bundle_path.exists() {
            let bundle = build_dual_root_bundle(&cert_pem, &[], now);
            write_secret_pem(&bundle_path, &bundle)?;
        }
        return Ok((cert_pem, key_pem));
    }
    if (cert_exists || key_exists) && !mesh_ca_force_regen() {
        return Err(TlsIdentityError::Other(format!(
            "incomplete mesh CA pair at {}; refusing silent regeneration (set AEP_MESH_CA_FORCE_REGEN=1 to rotate)",
            tls_dir.display()
        )));
    }
    mint_mesh_ca(&ca_cert_path, &ca_key_path, now, &[])
}

/// Crash-safe atomic `0600` PEM write: creates `0700` parent, writes a `0600` sibling
/// temp file, `sync_all`, sets `0600` explicitly, atomically renames into `path` and
/// syncs the parent directory.
pub(crate) fn write_secret_pem(path: &Path, pem: &str) -> Result<(), TlsIdentityError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| TlsIdentityError::Other(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                .map_err(|e| TlsIdentityError::Other(format!("chmod 0700 parent failed: {e}")))?;
        }
    }
    let mut nonce = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
    let tmp_name = format!(".{file_name}.{}.tmp", hex::encode(nonce));
    let tmp_path = match path.parent() {
        Some(parent) => parent.join(tmp_name),
        None => PathBuf::from(tmp_name),
    };

    let mut open_opts = fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let mut tmp_file = open_opts
        .open(&tmp_path)
        .map_err(|e| TlsIdentityError::Other(format!("create temp secret failed: {e}")))?;
    if let Err(e) = tmp_file
        .write_all(pem.as_bytes())
        .and_then(|()| tmp_file.sync_all())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(TlsIdentityError::Other(format!(
            "write temp secret failed: {e}"
        )));
    }
    drop(tmp_file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| TlsIdentityError::Other(format!("chmod 0600 failed: {e}")))?;
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(TlsIdentityError::Other(format!(
            "atomic rename secret failed: {e}"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| TlsIdentityError::Other(format!("chmod 0600 failed: {e}")))?;
        if let Some(parent) = path.parent() {
            if let Ok(dir) = fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }
    Ok(())
}

pub(crate) fn parse_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>, TlsIdentityError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsIdentityError::Other(e.to_string()))?;
    if certs.is_empty() {
        return Err(TlsIdentityError::Other("no certificates in PEM".into()));
    }
    Ok(certs)
}

fn parse_key(pem: &str) -> Result<PrivateKeyDer<'static>, TlsIdentityError> {
    PrivateKeyDer::from_pem_slice(pem.as_bytes())
        .map_err(|e| TlsIdentityError::Other(e.to_string()))
}

/// True when `leaf_pem` chains to `ca_pem` (single CA or dual-root bundle), names
/// `server_name` and is valid at `now_unix`.
pub fn leaf_chains_to(ca_pem: &str, leaf_pem: &str, server_name: &str, now_unix: u64) -> bool {
    let (Ok(ca_certs), Ok(leaf)) = (parse_certs(ca_pem), parse_certs(leaf_pem)) else {
        return false;
    };
    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        if roots.add(cert).is_err() {
            return false;
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let Ok(verifier) =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build()
    else {
        return false;
    };
    let Ok(name) = ServerName::try_from(server_name.to_string()) else {
        return false;
    };
    verifier
        .verify_server_cert(
            &leaf[0],
            &leaf[1..],
            &name,
            &[],
            UnixTime::since_unix_epoch(Duration::from_secs(now_unix)),
        )
        .is_ok()
}

/// Verify a peer client certificate PEM against a CA bundle PEM, optional revocation
/// store, optional expected SPIFFE URI and `now_unix`.
pub fn verify_client_cert_pem(
    ca_bundle_pem: &str,
    client_cert_pem: &str,
    revocations: Option<&RevocationStore>,
    expected_spiffe: Option<&str>,
    now: u64,
) -> Result<PresentedCertificate, TlsIdentityError> {
    let ca_certs = parse_certs(ca_bundle_pem)?;
    let leaf_certs = parse_certs(client_cert_pem)?;
    let presented = presented_certificate(leaf_certs[0].as_ref())?;
    if !presented.has_client_auth_eku {
        return Err(TlsIdentityError::Other(
            "client certificate missing ClientAuth EKU".into(),
        ));
    }
    if let Some(exp) = expected_spiffe {
        if presented.spiffe_uri.as_deref() != Some(exp) {
            return Err(TlsIdentityError::Other(format!(
                "client certificate SPIFFE URI {:?} does not match expected '{exp}'",
                presented.spiffe_uri
            )));
        }
    }
    if let Some(store) = revocations {
        if store.is_revoked(
            presented.serial_hex.as_deref(),
            Some(&presented.cert_fingerprint),
        ) {
            return Err(TlsIdentityError::Other(
                "client certificate is revoked".into(),
            ));
        }
    }
    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        roots.add(cert).map_err(TlsIdentityError::Rustls)?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .map_err(|e| TlsIdentityError::Other(e.to_string()))?;
    verifier
        .verify_client_cert(
            &leaf_certs[0],
            &leaf_certs[1..],
            UnixTime::since_unix_epoch(Duration::from_secs(now)),
        )
        .map_err(TlsIdentityError::Rustls)?;
    Ok(presented)
}

#[derive(Debug, Clone)]
struct IssuedServerKey {
    key: Arc<CertifiedKey>,
    validity: Validity,
}

fn certified_key(identity: &MtlsIdentity) -> Result<IssuedServerKey, TlsIdentityError> {
    let certs = parse_certs(&identity.cert_pem)?;
    let key = parse_key(&identity.key_pem)?;
    let signing = rustls::crypto::ring::sign::any_supported_type(&key)?;
    Ok(IssuedServerKey {
        key: Arc::new(CertifiedKey::new(certs, signing)),
        validity: identity.validity,
    })
}

/// Dock server certificate that reissues itself under the CA before it expires, so a long
/// running server never presents an expired certificate. Private key memory is zeroized on drop.
struct ReissuingServerCert {
    ca_pem: String,
    ca_key_pem: String,
    ca_validity: Validity,
    current: RwLock<IssuedServerKey>,
}

impl fmt::Debug for ReissuingServerCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReissuingServerCert")
            .field("ca_validity", &self.ca_validity)
            .field("ca_key_pem", &"[REDACTED]")
            .finish()
    }
}

impl Drop for ReissuingServerCert {
    fn drop(&mut self) {
        self.ca_key_pem.zeroize();
    }
}

impl ReissuingServerCert {
    fn new(
        ca_pem: &str,
        ca_key_pem: &str,
        server: &MtlsIdentity,
    ) -> Result<Self, TlsIdentityError> {
        Ok(Self {
            ca_pem: ca_pem.to_string(),
            ca_key_pem: ca_key_pem.to_string(),
            ca_validity: certificate_validity(ca_pem)?,
            current: RwLock::new(certified_key(server)?),
        })
    }

    fn current(&self) -> IssuedServerKey {
        match self.current.read() {
            Ok(guard) => guard.clone(),
            Err(poison) => poison.into_inner().clone(),
        }
    }

    fn key_at(&self, now: u64) -> Option<Arc<CertifiedKey>> {
        let current = self.current();
        let due = current.validity.reissue_due(now, DOCK_SERVER_LIFETIME_SECS);
        let capped = current.validity.not_after_unix >= self.ca_validity.not_after_unix;
        if !due || (capped && current.validity.contains(now)) {
            return current.validity.contains(now).then_some(current.key);
        }
        let fresh = issue_signed_identity(
            &self.ca_pem,
            &self.ca_key_pem,
            DOCK_SERVER_NAME,
            Validity::starting(now, DOCK_SERVER_LIFETIME_SECS),
        )
        .and_then(|identity| certified_key(&identity));
        match fresh {
            Ok(fresh) if fresh.validity.contains(now) => {
                let key = fresh.key.clone();
                match self.current.write() {
                    Ok(mut guard) => *guard = fresh,
                    Err(poison) => *poison.into_inner() = fresh,
                }
                Some(key)
            }
            _ => current.validity.contains(now).then_some(current.key),
        }
    }
}

impl ResolvesServerCert for ReissuingServerCert {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.key_at(now_unix())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    exists: bool,
    len: u64,
    modified_ns: u128,
    ino: u64,
}

fn file_stamp(path: &Path) -> FileStamp {
    match fs::metadata(path) {
        Ok(meta) => {
            let modified_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            #[cfg(unix)]
            let ino = {
                use std::os::unix::fs::MetadataExt;
                meta.ino()
            };
            #[cfg(not(unix))]
            let ino = 0u64;
            FileStamp {
                exists: true,
                len: meta.len(),
                modified_ns,
                ino,
            }
        }
        Err(_) => FileStamp {
            exists: false,
            len: 0,
            modified_ns: 0,
            ino: 0,
        },
    }
}

#[derive(Debug)]
struct CachedClientVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    revocations: RevocationStore,
    ca_stamp: FileStamp,
    bundle_stamp: FileStamp,
    revoked_stamp: FileStamp,
    crl_stamp: FileStamp,
}

/// Hot-reloading mTLS client verifier backed by `ca-bundle.pem` / `ca.pem` plus live
/// CRL and `revoked.json` checks. Picks up dual-root CA rotations and certificate
/// revocations immediately without daemon restart.
#[derive(Debug)]
pub struct HotReloadingClientVerifier {
    data_dir: Option<PathBuf>,
    state: RwLock<CachedClientVerifier>,
}

fn build_webpki_client_verifier(
    ca_bundle_pem: &str,
    crl_pem: Option<&str>,
) -> Result<Arc<dyn ClientCertVerifier>, TlsIdentityError> {
    let ca_certs = parse_certs(ca_bundle_pem)?;
    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        roots.add(cert).map_err(TlsIdentityError::Rustls)?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut builder = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
    if let Some(crl_text) = crl_pem {
        if let Ok(crl_der) = crate::revocation::parse_crl_der(crl_text) {
            builder = builder
                .with_crls([rustls::pki_types::CertificateRevocationListDer::from(
                    crl_der,
                )])
                .only_check_end_entity_revocation()
                .allow_unknown_revocation_status();
        }
    }
    builder
        .build()
        .map_err(|e| TlsIdentityError::Other(e.to_string()))
}

impl HotReloadingClientVerifier {
    pub fn from_static(
        ca_bundle_pem: &str,
        revocations: RevocationStore,
    ) -> Result<Self, TlsIdentityError> {
        let inner = build_webpki_client_verifier(ca_bundle_pem, None)?;
        let empty = FileStamp {
            exists: false,
            len: 0,
            modified_ns: 0,
            ino: 0,
        };
        Ok(Self {
            data_dir: None,
            state: RwLock::new(CachedClientVerifier {
                inner,
                revocations,
                ca_stamp: empty.clone(),
                bundle_stamp: empty.clone(),
                revoked_stamp: empty.clone(),
                crl_stamp: empty,
            }),
        })
    }

    pub fn from_data_dir(
        data_dir: &Path,
        initial_ca_bundle_pem: &str,
    ) -> Result<Self, TlsIdentityError> {
        let tls_dir = data_dir.join("agentmesh").join("tls");
        let ca_path = tls_dir.join("ca.pem");
        let bundle_path = tls_dir.join("ca-bundle.pem");
        let rev_path = revocation_store_path(data_dir);
        let crl_path = crl_pem_path(data_dir);

        let revocations = load_revocation_store(data_dir).unwrap_or_default();
        let crl_pem = fs::read_to_string(&crl_path).ok();
        let inner = build_webpki_client_verifier(initial_ca_bundle_pem, crl_pem.as_deref())?;
        Ok(Self {
            data_dir: Some(data_dir.to_path_buf()),
            state: RwLock::new(CachedClientVerifier {
                inner,
                revocations,
                ca_stamp: file_stamp(&ca_path),
                bundle_stamp: file_stamp(&bundle_path),
                revoked_stamp: file_stamp(&rev_path),
                crl_stamp: file_stamp(&crl_path),
            }),
        })
    }

    fn refresh_if_changed(&self) {
        let Some(data_dir) = self.data_dir.as_deref() else {
            return;
        };
        let tls_dir = data_dir.join("agentmesh").join("tls");
        let ca_path = tls_dir.join("ca.pem");
        let bundle_path = tls_dir.join("ca-bundle.pem");
        let rev_path = revocation_store_path(data_dir);
        let crl_path = crl_pem_path(data_dir);

        let ca_s = file_stamp(&ca_path);
        let bundle_s = file_stamp(&bundle_path);
        let rev_s = file_stamp(&rev_path);
        let crl_s = file_stamp(&crl_path);

        let unchanged = match self.state.read() {
            Ok(g) => {
                g.ca_stamp == ca_s
                    && g.bundle_stamp == bundle_s
                    && g.revoked_stamp == rev_s
                    && g.crl_stamp == crl_s
            }
            Err(_) => false,
        };
        if unchanged {
            return;
        }
        let ca_pem = if bundle_path.exists() {
            fs::read_to_string(&bundle_path).ok()
        } else {
            fs::read_to_string(&ca_path).ok()
        };
        let Some(ca_pem) = ca_pem else {
            return;
        };
        let crl_pem = fs::read_to_string(&crl_path).ok();
        let revocations = load_revocation_store(data_dir).unwrap_or_default();
        if let Ok(inner) = build_webpki_client_verifier(&ca_pem, crl_pem.as_deref()) {
            let next = CachedClientVerifier {
                inner,
                revocations,
                ca_stamp: ca_s,
                bundle_stamp: bundle_s,
                revoked_stamp: rev_s,
                crl_stamp: crl_s,
            };
            match self.state.write() {
                Ok(mut g) => *g = next,
                Err(poison) => *poison.into_inner() = next,
            }
        }
    }

    fn snapshot(&self) -> (Arc<dyn ClientCertVerifier>, RevocationStore) {
        self.refresh_if_changed();
        match self.state.read() {
            Ok(g) => (g.inner.clone(), g.revocations.clone()),
            Err(poison) => {
                let g = poison.into_inner();
                (g.inner.clone(), g.revocations.clone())
            }
        }
    }
}

impl ClientCertVerifier for HotReloadingClientVerifier {
    fn root_hint_subjects(&self) -> &[RustlsDn] {
        // Dynamic trust bundle can reload across handshakes; returning empty slice lets
        // clients present their configured identity cert regardless of CA rollover.
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        let (inner, revocations) = self.snapshot();
        let presented = presented_certificate(end_entity.as_ref())
            .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if !presented.has_client_auth_eku {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::InvalidPurpose,
            ));
        }
        if revocations.is_revoked(
            presented.serial_hex.as_deref(),
            Some(&presented.cert_fingerprint),
        ) {
            return Err(RustlsError::InvalidCertificate(CertificateError::Revoked));
        }
        inner.verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, RustlsError> {
        let (inner, _) = self.snapshot();
        inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, RustlsError> {
        let (inner, _) = self.snapshot();
        inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let (inner, _) = self.snapshot();
        inner.supported_verify_schemes()
    }
}

/// Server config of a dock TLS port using static roots (`ca_pem`, single CA or bundle).
/// Clients must present a valid ClientAuth certificate of the mesh CA. Session resumption
/// is disabled so revoked certificates cannot bypass live CRL checks via TLS tickets.
pub fn build_server_config(
    ca_pem: &str,
    ca_key_pem: &str,
    server: &MtlsIdentity,
) -> Result<Arc<ServerConfig>, TlsIdentityError> {
    let verifier = HotReloadingClientVerifier::from_static(ca_pem, RevocationStore::default())?;
    let resolver = ReissuingServerCert::new(ca_pem, ca_key_pem, server)?;
    let mut config = ServerConfig::builder()
        .with_client_cert_verifier(Arc::new(verifier))
        .with_cert_resolver(Arc::new(resolver));
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

/// Server config of a dock TLS port backed by `data_dir` with hot-reloading dual-root
/// `ca-bundle.pem` and live CRL/fingerprint revocation enforcement. Session resumption
/// is disabled so every connection re-verifies the peer certificate against live CRLs.
pub fn build_server_config_in(
    data_dir: &Path,
    ca_pem: &str,
    ca_key_pem: &str,
    server: &MtlsIdentity,
) -> Result<Arc<ServerConfig>, TlsIdentityError> {
    let bundle_pem = load_ca_bundle(data_dir, now_unix()).unwrap_or_else(|_| ca_pem.to_string());
    let verifier = HotReloadingClientVerifier::from_data_dir(data_dir, &bundle_pem)?;
    let resolver = ReissuingServerCert::new(ca_pem, ca_key_pem, server)?;
    let mut config = ServerConfig::builder()
        .with_client_cert_verifier(Arc::new(verifier))
        .with_cert_resolver(Arc::new(resolver));
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

pub fn build_client_config(
    ca_pem: &str,
    client_cert_pem: &str,
    client_key_pem: &str,
) -> Result<Arc<ClientConfig>, TlsIdentityError> {
    let ca_certs = parse_certs(ca_pem)?;
    let client_certs = parse_certs(client_cert_pem)?;
    let client_key = parse_key(client_key_pem)?;

    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        roots.add(cert).map_err(TlsIdentityError::Rustls)?;
    }

    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, client_key)?;
    Ok(Arc::new(config))
}

/// Issue a client-only identity signed by the mesh CA. Refuses the reserved dock server
/// name and verifies that `ca_key_pem` matches `ca_cert_pem`.
pub fn issue_client_identity(
    ca_cert_pem: &str,
    ca_key_pem: &str,
    agent_id: &str,
    validity: Validity,
) -> Result<MtlsIdentity, TlsIdentityError> {
    if agent_id.trim().is_empty() || agent_id == DOCK_SERVER_NAME {
        return Err(TlsIdentityError::Other(format!(
            "refusing client identity for reserved or empty name '{agent_id}'"
        )));
    }
    let ca_key = KeyPair::from_pem(ca_key_pem)?;
    verify_ca_key_matches_cert(ca_cert_pem, &ca_key)?;
    let ca_params = CertificateParams::from_ca_cert_pem(ca_cert_pem)?;
    let validity = validity.capped_by(validity_of_params(&ca_params));
    if validity.not_after_unix <= validity.not_before_unix {
        return Err(TlsIdentityError::Other(format!(
            "mesh CA ends before {agent_id} would start; reissue the mesh CA"
        )));
    }
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let ee_key = KeyPair::generate()?;
    let mut params = identity_params_for(agent_id, false)?;
    apply_validity(&mut params, validity);
    let cert = params.signed_by(&ee_key, &ca_cert, &ca_key)?;
    identity_of(cert.pem(), ee_key.serialize_pem(), validity)
}

/// Identity signed by the mesh CA, valid for `validity` but never past the end of the CA.
/// Refused when the CA key does not match the CA cert or the CA has expired.
pub fn issue_signed_identity(
    ca_cert_pem: &str,
    ca_key_pem: &str,
    common_name: &str,
    validity: Validity,
) -> Result<MtlsIdentity, TlsIdentityError> {
    let ca_key = KeyPair::from_pem(ca_key_pem)?;
    verify_ca_key_matches_cert(ca_cert_pem, &ca_key)?;
    let ca_params = CertificateParams::from_ca_cert_pem(ca_cert_pem)?;
    let validity = validity.capped_by(validity_of_params(&ca_params));
    if validity.not_after_unix <= validity.not_before_unix {
        return Err(TlsIdentityError::Other(format!(
            "mesh CA ends before {common_name} would start; reissue the mesh CA"
        )));
    }
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let ee_key = KeyPair::generate()?;
    let mut params = identity_params(common_name)?;
    apply_validity(&mut params, validity);
    let cert = params.signed_by(&ee_key, &ca_cert, &ca_key)?;
    identity_of(cert.pem(), ee_key.serialize_pem(), validity)
}

/// Load the dock server identity of `data_dir` or issue it. A stored identity that
/// does not chain to the current mesh CA, is not valid now or is due for reissue is
/// replaced.
pub fn ensure_dock_server_identity(
    data_dir: &Path,
    now: u64,
) -> Result<MtlsIdentity, TlsIdentityError> {
    let tls_dir = data_dir.join("agentmesh").join("tls");
    fs::create_dir_all(&tls_dir)?;
    let cert_path = tls_dir.join("dock-server.pem");
    let key_path = tls_dir.join("dock-server-key.pem");
    if (cert_path.exists() != key_path.exists()) && !mesh_ca_force_regen() {
        return Err(TlsIdentityError::Other(format!(
            "incomplete dock server identity at {}; refusing silent regeneration (set AEP_MESH_CA_FORCE_REGEN=1 to rotate)",
            tls_dir.display()
        )));
    }
    let (ca_pem, ca_key) = ensure_mesh_ca(data_dir, now)?;
    if cert_path.exists() && key_path.exists() {
        refuse_world_readable_mesh_secret(&cert_path)?;
        refuse_world_readable_mesh_secret(&key_path)?;
        let cert_pem = fs::read_to_string(&cert_path)?;
        let stored = certificate_validity(&cert_pem).ok().filter(|v| {
            !v.reissue_due(now, DOCK_SERVER_LIFETIME_SECS)
                && leaf_chains_to(&ca_pem, &cert_pem, DOCK_SERVER_NAME, now)
        });
        if let Some(validity) = stored {
            return identity_of(cert_pem, fs::read_to_string(&key_path)?, validity);
        }
    }
    let identity = issue_signed_identity(
        &ca_pem,
        &ca_key,
        DOCK_SERVER_NAME,
        Validity::starting(now, DOCK_SERVER_LIFETIME_SECS),
    )?;
    write_secret_pem(&cert_path, &identity.cert_pem)?;
    write_secret_pem(&key_path, &identity.key_pem)?;
    Ok(identity)
}

pub fn lattice_endpoint_is_tls(endpoint: &str) -> bool {
    endpoint.starts_with("tls://")
}

pub fn lattice_tls_host_port(endpoint: &str) -> Option<(&str, u16)> {
    let rest = endpoint.strip_prefix("tls://")?;
    let (host, port) = rest.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    Some((host, port))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::revocation::revoke_certificate;

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn x509_lifetime_secs(cert_pem: &str) -> u64 {
        certificate_validity(cert_pem)
            .expect("parse")
            .lifetime_secs()
    }

    #[test]
    fn mesh_ca_has_constrained_path_len_zero_and_refuses_mismatched_key() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("AEP_MESH_CA_FORCE_REGEN");
        let dir1 = tempfile::tempdir().expect("dir1");
        let dir2 = tempfile::tempdir().expect("dir2");
        let now = now_unix();
        let (ca1, _) = ensure_mesh_ca(dir1.path(), now).expect("ca1");
        let (_, ca2_key) = ensure_mesh_ca(dir2.path(), now).expect("ca2");
        assert_eq!(ca_path_len_constraint(&ca1).expect("bc"), Some(0));
        let err = issue_client_identity(&ca1, &ca2_key, "AG-BAD", Validity::starting(now, 3600))
            .expect_err("mismatched CA key must refuse");
        assert!(err.to_string().contains("does not match"), "{err}");
    }

    #[test]
    fn mesh_ca_and_dock_server_certs_expire() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("AEP_MESH_CA_FORCE_REGEN");
        std::env::remove_var("AEP_TRUST_DOMAIN");
        let dir = tempfile::tempdir().expect("tempdir");
        let now = now_unix();
        let (ca, ca_key) = ensure_mesh_ca(dir.path(), now).expect("ca");
        let server = ensure_dock_server_identity(dir.path(), now).expect("server");
        let workload =
            issue_workload_identity("AG-LIFE", Validity::starting(now, 3600)).expect("workload");
        let client = issue_client_identity(
            &ca,
            &ca_key,
            "AG-CLIENT",
            Validity::starting(now, CLIENT_IDENTITY_LIFETIME_SECS),
        )
        .expect("client");
        for (name, pem, lifetime) in [
            ("mesh ca", &ca, MESH_CA_LIFETIME_SECS),
            ("dock server", &server.cert_pem, DOCK_SERVER_LIFETIME_SECS),
            ("workload", &workload.cert_pem, 3600),
            ("client", &client.cert_pem, CLIENT_IDENTITY_LIFETIME_SECS),
        ] {
            let life = x509_lifetime_secs(pem);
            assert!(
                life <= lifetime,
                "{name} certificate lives {life} seconds, stated {lifetime}"
            );
            assert!(life > 0, "{name} certificate has an empty window");
        }
        let server_der = parse_certs(&server.cert_pem).unwrap();
        let server_seen = presented_certificate(server_der[0].as_ref()).unwrap();
        assert_eq!(
            server_seen.spiffe_uri.as_deref(),
            Some("spiffe://aep.protocol.local/dock/aep-dock-server")
        );
        assert!(!server_seen.has_client_auth_eku);

        let client_der = parse_certs(&client.cert_pem).unwrap();
        let client_seen = presented_certificate(client_der[0].as_ref()).unwrap();
        assert_eq!(
            client_seen.spiffe_uri.as_deref(),
            Some("spiffe://aep.protocol.local/agent/AG-CLIENT")
        );
        assert!(client_seen.has_client_auth_eku);
        assert!(client_seen.serial_hex.is_some());
    }

    #[test]
    fn dual_root_rotation_keeps_existing_client_cert_valid_during_overlap() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("AEP_MESH_CA_FORCE_REGEN");
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = tempfile::tempdir().expect("tempdir");
        let now = now_unix();
        let (ca1, ca1_key) = ensure_mesh_ca(dir.path(), now).expect("ca1");
        let old_client =
            issue_client_identity(&ca1, &ca1_key, "AG-OLD", Validity::starting(now, 3600))
                .expect("old client");

        let (ca2, ca2_key, bundle) = rotate_mesh_ca(dir.path(), now + 10).expect("rotate");
        assert_ne!(ca1, ca2);
        assert_eq!(split_pem_certs(&bundle).len(), 2);

        let new_client =
            issue_client_identity(&ca2, &ca2_key, "AG-NEW", Validity::starting(now + 10, 3600))
                .expect("new client");

        // Both old and new client certs verify against the dual-root bundle.
        assert!(
            verify_client_cert_pem(&bundle, &old_client.cert_pem, None, None, now + 15).is_ok()
        );
        assert!(
            verify_client_cert_pem(&bundle, &new_client.cert_pem, None, None, now + 15).is_ok()
        );
    }

    #[test]
    fn signed_identity_never_outlives_its_ca() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tls = dir.path().join("tls");
        let start = 1_900_000_000;
        let (ca, ca_key) =
            mint_mesh_ca(&tls.join("ca.pem"), &tls.join("ca-key.pem"), start, &[]).expect("ca");
        let ca_end = certificate_validity(&ca).unwrap().not_after_unix;
        let late = ca_end - 60;
        let id = issue_signed_identity(&ca, &ca_key, "AG-LATE", Validity::starting(late, 3600))
            .expect("issue");
        assert_eq!(id.validity.not_after_unix, ca_end);
        assert_eq!(certificate_validity(&id.cert_pem).unwrap(), id.validity);
        let err = issue_signed_identity(
            &ca,
            &ca_key,
            "AG-AFTER",
            Validity::starting(ca_end + 1, 3600),
        )
        .expect_err("expired CA must refuse");
        assert!(err.to_string().contains("reissue the mesh CA"), "{err}");
    }

    #[test]
    fn reissue_due_rules() {
        let v = Validity::starting(1_000, 400);
        assert!(v.reissue_due(999, 400), "not valid yet");
        assert!(!v.reissue_due(1_000, 400));
        assert!(!v.reissue_due(1_299, 400));
        assert!(v.reissue_due(1_300, 400), "a quarter left");
        assert!(v.reissue_due(1_401, 400), "expired");
        assert!(v.reissue_due(1_000, 399), "longer than its kind allows");
    }

    #[cfg(unix)]
    #[test]
    fn mesh_ca_reissues_before_expiry_and_dock_server_follows() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("AEP_MESH_CA_FORCE_REGEN");
        let dir = tempfile::tempdir().expect("tempdir");
        let start = now_unix();
        let (ca1, _) = ensure_mesh_ca(dir.path(), start).expect("mint");
        let server1 = ensure_dock_server_identity(dir.path(), start).expect("server");
        assert_eq!(ensure_mesh_ca(dir.path(), start + 60).unwrap().0, ca1);
        assert_eq!(
            ensure_dock_server_identity(dir.path(), start + 60)
                .unwrap()
                .cert_pem,
            server1.cert_pem
        );
        let server_late = start + DOCK_SERVER_LIFETIME_SECS - DOCK_SERVER_LIFETIME_SECS / 8;
        let server2 = ensure_dock_server_identity(dir.path(), server_late).expect("reissue");
        assert_ne!(server2.cert_pem, server1.cert_pem);
        assert!(leaf_chains_to(
            &ca1,
            &server2.cert_pem,
            DOCK_SERVER_NAME,
            server_late
        ));
        let ca_late = start + MESH_CA_LIFETIME_SECS - MESH_CA_LIFETIME_SECS / 8;
        let server3 = ensure_dock_server_identity(dir.path(), ca_late).expect("rotate");
        let (ca2, _) = ensure_mesh_ca(dir.path(), ca_late).expect("ca2");
        assert_ne!(ca2, ca1, "CA was not reissued before expiry");
        assert!(leaf_chains_to(
            &ca2,
            &server3.cert_pem,
            DOCK_SERVER_NAME,
            ca_late
        ));
        assert!(!leaf_chains_to(
            &ca1,
            &server3.cert_pem,
            DOCK_SERVER_NAME,
            ca_late
        ));
    }

    #[cfg(unix)]
    #[test]
    fn mesh_ca_without_lifetime_is_replaced() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("AEP_MESH_CA_FORCE_REGEN");
        let dir = tempfile::tempdir().expect("tempdir");
        let tls = dir.path().join("agentmesh").join("tls");
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let forever = params.self_signed(&key).unwrap().pem();
        write_secret_pem(&tls.join("ca.pem"), &forever).unwrap();
        write_secret_pem(&tls.join("ca-key.pem"), &key.serialize_pem()).unwrap();
        let (ca, _) = ensure_mesh_ca(dir.path(), now_unix()).expect("replace");
        assert_ne!(ca, forever);
        assert!(x509_lifetime_secs(&ca) <= MESH_CA_LIFETIME_SECS);
    }

    #[test]
    fn running_server_reissues_its_cert_and_stops_after_ca_end() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tls = dir.path().join("tls");
        let start = now_unix();
        let (ca, ca_key) =
            mint_mesh_ca(&tls.join("ca.pem"), &tls.join("ca-key.pem"), start, &[]).expect("ca");
        let server = issue_signed_identity(
            &ca,
            &ca_key,
            DOCK_SERVER_NAME,
            Validity::starting(start, DOCK_SERVER_LIFETIME_SECS),
        )
        .expect("server");
        let resolver = ReissuingServerCert::new(&ca, &ca_key, &server).expect("resolver");
        let first = resolver.key_at(start + 60).expect("key");
        let late = start + DOCK_SERVER_LIFETIME_SECS - 60;
        let second = resolver.key_at(late).expect("reissued key");
        assert_ne!(
            first.cert[0], second.cert[0],
            "server cert was not reissued"
        );
        let reissued = resolver.current().validity;
        assert_eq!(reissued.not_before_unix, late);
        assert!(reissued.lifetime_secs() <= DOCK_SERVER_LIFETIME_SECS);
        let ca_end = certificate_validity(&ca).unwrap().not_after_unix;
        assert!(resolver.key_at(ca_end + 1).is_none(), "served past CA end");
    }

    fn handshake(
        client: &mut rustls::ClientConnection,
        server: &mut rustls::ServerConnection,
    ) -> Result<(), rustls::Error> {
        for _ in 0..16 {
            let mut to_server = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut to_server).expect("client write");
            }
            let mut rd = &to_server[..];
            while !rd.is_empty() {
                server.read_tls(&mut rd).expect("server read");
                server.process_new_packets()?;
            }
            let mut to_client = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut to_client).expect("server write");
            }
            let mut rd = &to_client[..];
            while !rd.is_empty() {
                client.read_tls(&mut rd).expect("client read");
                client.process_new_packets()?;
            }
            if !client.is_handshaking() && !server.is_handshaking() && !client.wants_write() {
                return Ok(());
            }
        }
        Err(rustls::Error::General("handshake did not finish".into()))
    }

    #[test]
    fn dock_tls_sees_the_presented_client_cert_and_refuses_an_expired_one() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("AEP_MESH_CA_FORCE_REGEN");
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = tempfile::tempdir().expect("tempdir");
        let now = now_unix();
        let server = ensure_dock_server_identity(dir.path(), now).expect("server");
        let (ca, ca_key) = ensure_mesh_ca(dir.path(), now).expect("ca");
        let server_cfg = build_server_config_in(dir.path(), &ca, &ca_key, &server).expect("cfg");
        let name = ServerName::try_from(DOCK_SERVER_NAME).expect("name");

        let client = issue_client_identity(
            &ca,
            &ca_key,
            "AG-DOCK-TLS",
            Validity::starting(now, CLIENT_IDENTITY_LIFETIME_SECS),
        )
        .expect("client");
        let client_cfg = build_client_config(&ca, &client.cert_pem, &client.key_pem).unwrap();
        let mut c = rustls::ClientConnection::new(client_cfg.clone(), name.clone()).unwrap();
        let mut s = rustls::ServerConnection::new(server_cfg.clone()).unwrap();
        handshake(&mut c, &mut s).expect("valid client admitted");
        let seen = s.peer_certificates().expect("client cert")[0].clone();
        let presented = presented_certificate(seen.as_ref()).expect("read");
        assert_eq!(presented.cert_fingerprint, client.cert_fingerprint);
        assert_eq!(presented.subject_cn.as_deref(), Some("AG-DOCK-TLS"));
        assert!(presented.has_client_auth_eku);

        // Live hot-reloading revocation refuses the same client without restarting server_cfg.
        let serial = presented.serial_hex.as_deref().expect("serial");
        revoke_certificate(
            dir.path(),
            serial,
            &client.cert_fingerprint,
            "AG-DOCK-TLS",
            "key_compromise",
            now,
        )
        .expect("revoke");
        let mut c_rev = rustls::ClientConnection::new(client_cfg, name.clone()).unwrap();
        let mut s_rev = rustls::ServerConnection::new(server_cfg.clone()).unwrap();
        let rev_err = handshake(&mut c_rev, &mut s_rev).expect_err("revoked client refused");
        assert!(
            rev_err.to_string().to_lowercase().contains("revoked"),
            "unexpected revocation error: {rev_err}"
        );

        let expired = issue_client_identity(
            &ca,
            &ca_key,
            "AG-EXPIRED",
            Validity::starting(now - 7200, 3600),
        )
        .expect("expired client");
        let client_cfg = build_client_config(&ca, &expired.cert_pem, &expired.key_pem).unwrap();
        let mut c = rustls::ClientConnection::new(client_cfg, name).unwrap();
        let mut s = rustls::ServerConnection::new(server_cfg).unwrap();
        let err = handshake(&mut c, &mut s).expect_err("expired client refused");
        assert!(err.to_string().to_lowercase().contains("expired"), "{err}");
    }

    #[test]
    fn presented_certificate_matches_issued_identity() {
        let now = now_unix();
        let id = issue_workload_identity("AG-PRESENT", Validity::starting(now, 3600)).unwrap();
        let der = parse_certs(&id.cert_pem).unwrap();
        let seen = presented_certificate(der[0].as_ref()).expect("read");
        assert_eq!(seen.cert_fingerprint, id.cert_fingerprint);
        assert_eq!(seen.subject_cn.as_deref(), Some("AG-PRESENT"));
        assert_eq!(seen.not_before_unix, id.validity.not_before_unix);
        assert_eq!(seen.not_after_unix, id.validity.not_after_unix);
        assert!(seen.has_client_auth_eku);
        assert!(seen.serial_hex.is_some());
    }

    #[test]
    fn debug_redacts_private_key_pem() {
        let now = now_unix();
        let id = issue_workload_identity("AG-DBG", Validity::starting(now, 3600)).unwrap();
        let dbg = format!("{id:?}");
        let key_hdr = ["BEGIN ", "PRIV", "ATE KEY"].concat();
        assert!(!dbg.contains(&key_hdr), "key leaked in Debug");
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn workload_identity_roundtrip() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let id = issue_workload_identity("AG-TLS-TEST", Validity::starting(now_unix(), 3600))
            .expect("identity");
        assert!(id.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(id.key_pem.contains("BEGIN PRIVATE KEY"));
        assert_eq!(id.cert_fingerprint.len(), 64);
        build_client_config(&id.cert_pem, &id.cert_pem, &id.key_pem).expect("client config");
    }

    #[cfg(unix)]
    #[test]
    fn mesh_ca_mint_is_0600() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("AEP_MESH_CA_FORCE_REGEN");
        let dir = tempfile::tempdir().expect("tempdir");
        let (cert, key) = ensure_mesh_ca(dir.path(), now_unix()).expect("mint");
        assert!(cert.contains("BEGIN CERTIFICATE"));
        assert!(key.contains("BEGIN PRIVATE KEY"));
        use std::os::unix::fs::PermissionsExt;
        let tls = dir.path().join("agentmesh").join("tls");
        let ca_mode = fs::metadata(tls.join("ca.pem"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let key_mode = fs::metadata(tls.join("ca-key.pem"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(ca_mode, 0o600);
        assert_eq!(key_mode, 0o600);
        let again = ensure_mesh_ca(dir.path(), now_unix()).expect("reload 0600");
        assert_eq!(again.0, cert);
        assert_eq!(again.1, key);
    }

    #[cfg(unix)]
    #[test]
    fn mesh_ca_world_readable_refuses_load() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("AEP_MESH_CA_FORCE_REGEN");
        let dir = tempfile::tempdir().expect("tempdir");
        ensure_mesh_ca(dir.path(), now_unix()).expect("mint");
        let ca = dir.path().join("agentmesh").join("tls").join("ca.pem");
        use std::os::unix::fs::PermissionsExt;
        let mut p = fs::metadata(&ca).unwrap().permissions();
        p.set_mode(0o644);
        fs::set_permissions(&ca, p).unwrap();
        let err = ensure_mesh_ca(dir.path(), now_unix()).expect_err("must refuse");
        let s = err.to_string();
        assert!(
            s.contains("world/group-readable") || s.contains("refusing load"),
            "unexpected err: {s}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn mesh_ca_incomplete_pair_refuses_silent_regen() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("AEP_MESH_CA_FORCE_REGEN");
        let dir = tempfile::tempdir().expect("tempdir");
        ensure_mesh_ca(dir.path(), now_unix()).expect("mint");
        let key = dir.path().join("agentmesh").join("tls").join("ca-key.pem");
        fs::remove_file(&key).unwrap();
        let err = ensure_mesh_ca(dir.path(), now_unix()).expect_err("must refuse");
        assert!(
            err.to_string().contains("refusing silent regeneration"),
            "unexpected err: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn mesh_ca_force_regen_rotates_incomplete() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().expect("tempdir");
        let (c1, _) = ensure_mesh_ca(dir.path(), now_unix()).expect("mint");
        fs::remove_file(dir.path().join("agentmesh").join("tls").join("ca-key.pem")).unwrap();
        std::env::set_var("AEP_MESH_CA_FORCE_REGEN", "1");
        let (c2, _) = ensure_mesh_ca(dir.path(), now_unix()).expect("force");
        std::env::remove_var("AEP_MESH_CA_FORCE_REGEN");
        assert_ne!(c1, c2);
    }

    #[cfg(unix)]
    #[test]
    fn dock_server_world_readable_refuses_load() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("AEP_MESH_CA_FORCE_REGEN");
        let dir = tempfile::tempdir().expect("tempdir");
        ensure_dock_server_identity(dir.path(), now_unix()).expect("mint");
        let key = dir
            .path()
            .join("agentmesh")
            .join("tls")
            .join("dock-server-key.pem");
        use std::os::unix::fs::PermissionsExt;
        let mut p = fs::metadata(&key).unwrap().permissions();
        p.set_mode(0o644);
        fs::set_permissions(&key, p).unwrap();
        let err = ensure_dock_server_identity(dir.path(), now_unix()).expect_err("must refuse");
        let s = err.to_string();
        assert!(
            s.contains("world/group-readable") || s.contains("refusing load"),
            "unexpected err: {s}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn dock_server_mint_is_0600() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("AEP_MESH_CA_FORCE_REGEN");
        let dir = tempfile::tempdir().expect("tempdir");
        let id = ensure_dock_server_identity(dir.path(), now_unix()).expect("mint");
        assert!(id.cert_pem.contains("BEGIN CERTIFICATE"));
        use std::os::unix::fs::PermissionsExt;
        let tls = dir.path().join("agentmesh").join("tls");
        let cert_mode = fs::metadata(tls.join("dock-server.pem"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let key_mode = fs::metadata(tls.join("dock-server-key.pem"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(cert_mode, 0o600);
        assert_eq!(key_mode, 0o600);
    }
}
