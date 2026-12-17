//! X.509 CRL generation, verification and atomic revocation store for AgentMesh.
//!
//! Revoked certificates are tracked by normalized lowercase hex serial number and
//! DER SHA-256 fingerprint in `<data_dir>/agentmesh/tls/revoked.json` alongside a
//! CA-signed RFC 5280 CRL at `<data_dir>/agentmesh/tls/crl.pem`.

use crate::tls::{ensure_mesh_ca, parse_certs, write_secret_pem, TlsIdentityError};
use rcgen::{
    CertificateParams, CertificateRevocationListParams, KeyIdMethod, KeyPair, RevocationReason,
    RevokedCertParams, SerialNumber,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use time::OffsetDateTime;
use x509_parser::prelude::{parse_x509_certificate, parse_x509_crl};

/// Default validity horizon of an issued CRL (7 days).
pub const CRL_LIFETIME_SECS: u64 = 7 * 24 * 3600;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationEntry {
    pub serial_hex: String,
    pub cert_fingerprint: String,
    pub agent_id: String,
    pub revoked_at_unix: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationStore {
    pub version: u32,
    pub crl_number: u64,
    pub entries: Vec<RevocationEntry>,
}

impl RevocationStore {
    pub fn normalize_hex(raw: &str) -> String {
        raw.trim()
            .trim_start_matches("0x")
            .replace(':', "")
            .to_ascii_lowercase()
    }

    pub fn contains_serial(&self, serial_hex: &str) -> bool {
        let needle = Self::normalize_hex(serial_hex);
        if needle.is_empty() {
            return false;
        }
        self.entries
            .iter()
            .any(|e| !e.serial_hex.is_empty() && Self::normalize_hex(&e.serial_hex) == needle)
    }

    pub fn contains_fingerprint(&self, fingerprint: &str) -> bool {
        let needle = Self::normalize_hex(fingerprint);
        if needle.is_empty() {
            return false;
        }
        self.entries.iter().any(|e| {
            !e.cert_fingerprint.is_empty() && Self::normalize_hex(&e.cert_fingerprint) == needle
        })
    }

    pub fn is_revoked(&self, serial_hex: Option<&str>, cert_fingerprint: Option<&str>) -> bool {
        serial_hex.is_some_and(|s| self.contains_serial(s))
            || cert_fingerprint.is_some_and(|f| self.contains_fingerprint(f))
    }

    pub fn add_entry(&mut self, entry: RevocationEntry) -> bool {
        let norm_serial = Self::normalize_hex(&entry.serial_hex);
        let norm_fp = Self::normalize_hex(&entry.cert_fingerprint);
        if (!norm_serial.is_empty() && self.contains_serial(&norm_serial))
            || (!norm_fp.is_empty() && self.contains_fingerprint(&norm_fp))
        {
            return false;
        }
        self.version = 1;
        self.crl_number = self.crl_number.saturating_add(1);
        self.entries.push(RevocationEntry {
            serial_hex: norm_serial,
            cert_fingerprint: norm_fp,
            agent_id: entry.agent_id,
            revoked_at_unix: entry.revoked_at_unix,
            reason: entry.reason,
        });
        true
    }
}

pub fn revocation_store_path(data_dir: &Path) -> PathBuf {
    data_dir.join("agentmesh").join("tls").join("revoked.json")
}

pub fn crl_pem_path(data_dir: &Path) -> PathBuf {
    data_dir.join("agentmesh").join("tls").join("crl.pem")
}

pub fn load_revocation_store(data_dir: &Path) -> Result<RevocationStore, TlsIdentityError> {
    let path = revocation_store_path(data_dir);
    let raw = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RevocationStore {
                version: 1,
                crl_number: 0,
                entries: Vec::new(),
            });
        }
        Err(e) => return Err(TlsIdentityError::Io(e)),
    };
    serde_json::from_str::<RevocationStore>(&raw)
        .map_err(|e| TlsIdentityError::Other(format!("invalid revocation store: {e}")))
}

fn save_revocation_store(data_dir: &Path, store: &RevocationStore) -> Result<(), TlsIdentityError> {
    let path = revocation_store_path(data_dir);
    let body = serde_json::to_string_pretty(store)
        .map_err(|e| TlsIdentityError::Other(format!("serialize revocation store: {e}")))?;
    write_secret_pem(&path, &format!("{body}\n"))
}

fn unix_to_offset_dt(unix: u64) -> Result<OffsetDateTime, TlsIdentityError> {
    let ts = i64::try_from(unix)
        .map_err(|_| TlsIdentityError::Other(format!("timestamp out of range: {unix}")))?;
    OffsetDateTime::from_unix_timestamp(ts)
        .map_err(|e| TlsIdentityError::Other(format!("invalid unix timestamp {unix}: {e}")))
}

fn parse_revocation_reason(reason: &str) -> Option<RevocationReason> {
    match reason.trim().to_ascii_lowercase().as_str() {
        "key_compromise" | "keycompromise" => Some(RevocationReason::KeyCompromise),
        "ca_compromise" | "cacompromise" => Some(RevocationReason::CaCompromise),
        "affiliation_changed" | "affiliationchanged" => Some(RevocationReason::AffiliationChanged),
        "superseded" => Some(RevocationReason::Superseded),
        "cessation_of_operation" | "cessationofoperation" => {
            Some(RevocationReason::CessationOfOperation)
        }
        "privilege_withdrawn" | "privilegewithdrawn" => Some(RevocationReason::PrivilegeWithdrawn),
        "" | "unspecified" => Some(RevocationReason::Unspecified),
        _ => Some(RevocationReason::Unspecified),
    }
}

/// Build a CA-signed RFC 5280 X.509 CRL PEM from `store`.
pub fn build_crl_pem(
    ca_cert_pem: &str,
    ca_key_pem: &str,
    store: &RevocationStore,
    now_unix: u64,
) -> Result<String, TlsIdentityError> {
    let ca_key = KeyPair::from_pem(ca_key_pem)?;
    let ca_params = CertificateParams::from_ca_cert_pem(ca_cert_pem)?;
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let mut revoked_certs = Vec::new();
    for entry in &store.entries {
        if entry.serial_hex.is_empty() {
            continue;
        }
        let serial_bytes =
            hex::decode(RevocationStore::normalize_hex(&entry.serial_hex)).map_err(|e| {
                TlsIdentityError::Other(format!(
                    "invalid revoked serial hex '{}': {e}",
                    entry.serial_hex
                ))
            })?;
        if serial_bytes.is_empty() {
            continue;
        }
        revoked_certs.push(RevokedCertParams {
            serial_number: SerialNumber::from_slice(&serial_bytes),
            revocation_time: unix_to_offset_dt(entry.revoked_at_unix)?,
            reason_code: parse_revocation_reason(&entry.reason),
            invalidity_date: None,
        });
    }

    let crl_num = store.crl_number.max(1);
    let params = CertificateRevocationListParams {
        this_update: unix_to_offset_dt(now_unix)?,
        next_update: unix_to_offset_dt(now_unix.saturating_add(CRL_LIFETIME_SECS))?,
        crl_number: SerialNumber::from(crl_num),
        issuing_distribution_point: None,
        revoked_certs,
        key_identifier_method: KeyIdMethod::Sha256,
    };
    let crl = params.signed_by(&ca_cert, &ca_key)?;
    crl.pem().map_err(TlsIdentityError::Rcgen)
}

/// Revoke a certificate by serial number and/or DER SHA-256 fingerprint, persisting both
/// `revoked.json` and a freshly signed `crl.pem`.
pub fn revoke_certificate(
    data_dir: &Path,
    serial_hex: &str,
    cert_fingerprint: &str,
    agent_id: &str,
    reason: &str,
    now_unix: u64,
) -> Result<RevocationStore, TlsIdentityError> {
    let norm_serial = RevocationStore::normalize_hex(serial_hex);
    let norm_fp = RevocationStore::normalize_hex(cert_fingerprint);
    if norm_serial.is_empty() && norm_fp.is_empty() {
        return Err(TlsIdentityError::Other(
            "revocation requires serial_hex or cert_fingerprint".into(),
        ));
    }
    if !norm_serial.is_empty() && hex::decode(&norm_serial).is_err() {
        return Err(TlsIdentityError::Other(format!(
            "invalid serial_hex '{serial_hex}'"
        )));
    }
    if !norm_fp.is_empty() && (norm_fp.len() != 64 || hex::decode(&norm_fp).is_err()) {
        return Err(TlsIdentityError::Other(format!(
            "invalid cert_fingerprint '{cert_fingerprint}'"
        )));
    }
    let (ca_pem, ca_key_pem) = ensure_mesh_ca(data_dir, now_unix)?;
    let mut store = load_revocation_store(data_dir)?;
    store.add_entry(RevocationEntry {
        serial_hex: norm_serial,
        cert_fingerprint: norm_fp,
        agent_id: agent_id.to_string(),
        revoked_at_unix: now_unix,
        reason: if reason.trim().is_empty() {
            "unspecified".into()
        } else {
            reason.trim().to_string()
        },
    });
    save_revocation_store(data_dir, &store)?;
    let crl_pem = build_crl_pem(&ca_pem, &ca_key_pem, &store, now_unix)?;
    write_secret_pem(&crl_pem_path(data_dir), &crl_pem)?;
    Ok(store)
}

/// Export or regenerate the signed X.509 CRL PEM for `data_dir`.
pub fn export_crl_pem(data_dir: &Path, now_unix: u64) -> Result<String, TlsIdentityError> {
    let (ca_pem, ca_key_pem) = ensure_mesh_ca(data_dir, now_unix)?;
    let store = load_revocation_store(data_dir)?;
    let crl_pem = build_crl_pem(&ca_pem, &ca_key_pem, &store, now_unix)?;
    write_secret_pem(&crl_pem_path(data_dir), &crl_pem)?;
    Ok(crl_pem)
}

/// Parse DER bytes from a CRL PEM block.
pub fn parse_crl_der(crl_pem: &str) -> Result<Vec<u8>, TlsIdentityError> {
    use rustls::pki_types::{pem::PemObject, CertificateRevocationListDer};
    let crl = CertificateRevocationListDer::from_pem_slice(crl_pem.as_bytes())
        .map_err(|e| TlsIdentityError::Other(format!("parse CRL PEM: {e}")))?;
    Ok(crl.as_ref().to_vec())
}

/// Verify a signed X.509 CRL PEM against a CA PEM (or multi-CA bundle) and return
/// the list of revoked normalized lowercase hex serial numbers.
pub fn verify_crl_pem(ca_bundle_pem: &str, crl_pem: &str) -> Result<Vec<String>, TlsIdentityError> {
    let crl_der = parse_crl_der(crl_pem)?;
    let (_, crl) = parse_x509_crl(&crl_der)
        .map_err(|e| TlsIdentityError::Other(format!("parse X.509 CRL DER: {e}")))?;
    let ca_certs = parse_certs(ca_bundle_pem)?;
    let mut verified = false;
    for ca_der in &ca_certs {
        if let Ok((_, ca_cert)) = parse_x509_certificate(ca_der.as_ref()) {
            if crl.verify_signature(ca_cert.public_key()).is_ok() {
                verified = true;
                break;
            }
        }
    }
    if !verified {
        return Err(TlsIdentityError::Other(
            "CRL signature failed verification against CA bundle".into(),
        ));
    }
    let serials = crl
        .iter_revoked_certificates()
        .map(|entry| hex::encode(entry.raw_serial()))
        .collect();
    Ok(serials)
}

/// True when `serial_hex` or `cert_fingerprint` appears in the persisted revocation store.
pub fn is_revoked_in(
    data_dir: &Path,
    serial_hex: Option<&str>,
    cert_fingerprint: Option<&str>,
) -> Result<bool, TlsIdentityError> {
    let store = load_revocation_store(data_dir)?;
    Ok(store.is_revoked(serial_hex, cert_fingerprint))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::tls::{
        ensure_mesh_ca, issue_client_identity, now_unix, presented_certificate, Validity,
    };
    use rustls::pki_types::{pem::PemObject, CertificateDer};

    #[test]
    fn revoke_generates_verified_x509_crl_and_matches_serial_and_fingerprint() {
        let dir = tempfile::tempdir().expect("tempdir");
        let now = now_unix();
        let (ca, ca_key) = ensure_mesh_ca(dir.path(), now).expect("ca");
        let leaf = issue_client_identity(&ca, &ca_key, "AG-REV", Validity::starting(now, 3600))
            .expect("leaf");
        let der = CertificateDer::from_pem_slice(leaf.cert_pem.as_bytes()).expect("der");
        let presented = presented_certificate(der.as_ref()).expect("presented");
        let serial = presented.serial_hex.as_deref().expect("serial");

        assert!(!is_revoked_in(dir.path(), Some(serial), Some(&leaf.cert_fingerprint)).unwrap());

        let store = revoke_certificate(
            dir.path(),
            serial,
            &leaf.cert_fingerprint,
            "AG-REV",
            "key_compromise",
            now,
        )
        .expect("revoke");
        assert_eq!(store.entries.len(), 1);
        assert!(is_revoked_in(dir.path(), Some(serial), None).unwrap());
        assert!(is_revoked_in(dir.path(), None, Some(&leaf.cert_fingerprint)).unwrap());

        let crl_pem = fs::read_to_string(crl_pem_path(dir.path())).expect("crl pem");
        let revoked_serials = verify_crl_pem(&ca, &crl_pem).expect("verify crl");
        assert!(
            revoked_serials.iter().any(|s| s == serial),
            "CRL serials {revoked_serials:?} missing {serial}"
        );

        // Wrong CA fails CRL verification.
        let other_dir = tempfile::tempdir().expect("other");
        let (other_ca, _) = ensure_mesh_ca(other_dir.path(), now).expect("other ca");
        assert!(verify_crl_pem(&other_ca, &crl_pem).is_err());
    }
}
