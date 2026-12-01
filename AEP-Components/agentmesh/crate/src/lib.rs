//! AgentMesh provides local issuance identity for Lattice Channel transport in AEP 2.9.
//! Local X.509 issuance is not mesh attestation; SPIFFE Workload API enforcement requires
//! an explicit opt-in (`AEP_AGENTMESH_SPIFFE_WORKLOAD_API=1`) backed by a live reachable
//! `SPIFFE_ENDPOINT_SOCKET` (DENY on miss).

pub mod did;
pub mod handshake;
pub mod revocation;
pub mod spiffe_workload;
pub mod tls;

pub use did::{DidDocument, DidProof, DidRegistry, DidTrustAnchors, VerificationMethod};
use serde::{Deserialize, Serialize};
use std::fmt;
pub use tls::{
    configured_trust_domain, expected_spiffe_uri, issue_workload_identity, PresentedCertificate,
    Validity,
};
use zeroize::Zeroize;

pub const TRUST_DOMAIN: &str = "aep.protocol.local";
pub const DID_METHOD: &str = "aep";
/// Stated lifetime of the mTLS state of a bundle. The issued certificate ends no later.
pub const MTLS_TTL_SECS: u64 = tls::WORKLOAD_IDENTITY_LIFETIME_SECS;

/// How a frame reached the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerTransport {
    /// A local Unix socket dock. No certificate is presented on it.
    UnixSocket,
    /// A dock TLS port. The peer presented a client certificate of the mesh CA.
    Mtls,
    /// Sealed and recorded in process by the node itself. No peer exists.
    LocalSeal,
}

/// The AgentMesh column of a ledger row. It names the certificate the peer presented
/// on the connection that carried the frame. It names none when no certificate was
/// presented and never a certificate the node minted for itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerMeshRecord {
    pub agent_id: String,
    pub transport: PeerTransport,
    pub presented_certificate: Option<PresentedCertificate>,
}

impl LedgerMeshRecord {
    /// Record of a frame that arrived with `presented` or without a certificate.
    pub fn for_frame(agent_id: &str, presented: Option<PresentedCertificate>) -> Self {
        Self {
            agent_id: agent_id.to_string(),
            transport: if presented.is_some() {
                PeerTransport::Mtls
            } else {
                PeerTransport::UnixSocket
            },
            presented_certificate: presented,
        }
    }

    /// Record of a frame the node sealed and recorded in process.
    pub fn local_seal(agent_id: &str) -> Self {
        Self {
            agent_id: agent_id.to_string(),
            transport: PeerTransport::LocalSeal,
            presented_certificate: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpiffeIdentity {
    pub spiffe_id: String,
    pub svid: String,
    pub expires_at_unix: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct MtlsCertState {
    pub agent_id: String,
    pub cert_fingerprint: String,
    pub issued_at_unix: u64,
    pub not_after_unix: u64,
    pub cert_pem: String,
    /// Workload private key (never serialize into logs/API dumps; zeroized on drop).
    #[serde(skip_serializing, default, skip_deserializing)]
    pub key_pem: Option<String>,
    pub subject: String,
}

impl fmt::Debug for MtlsCertState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MtlsCertState")
            .field("agent_id", &self.agent_id)
            .field("cert_fingerprint", &self.cert_fingerprint)
            .field("issued_at_unix", &self.issued_at_unix)
            .field("not_after_unix", &self.not_after_unix)
            .field("subject", &self.subject)
            .field("key_pem", &self.key_pem.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl Drop for MtlsCertState {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.key_pem {
            k.zeroize();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentMeshBundle {
    pub agent_id: String,
    pub spiffe: SpiffeIdentity,
    pub did: DidDocument,
    pub mtls: MtlsCertState,
}

/// Derive a `SpiffeIdentity` directly from an issued, held `MtlsIdentity` without
/// minting an unheld throwaway certificate.
pub fn spiffe_from_identity(agent_id: &str, identity: &tls::MtlsIdentity) -> SpiffeIdentity {
    let trust_domain = configured_trust_domain();
    let spiffe_id = expected_spiffe_uri(&trust_domain, agent_id, false);
    SpiffeIdentity {
        svid: format!("x509-svid:{spiffe_id}:sha256:{}", identity.cert_fingerprint),
        spiffe_id,
        expires_at_unix: identity.validity.not_after_unix,
    }
}

/// Build SPIFFE identity bound to an X.509 workload cert with SPIFFE URI SAN.
/// Prefer [`spiffe_from_identity`] or [`create_bundle_in`] so the caller retains the
/// certificate and private key rather than discarding them.
pub fn create_spiffe(
    agent_id: &str,
    ttl_secs: u64,
    now_unix: u64,
) -> Result<SpiffeIdentity, String> {
    let id = issue_agent_identity(agent_id, Validity::starting(now_unix, ttl_secs))?;
    Ok(spiffe_from_identity(agent_id, &id))
}

/// Issue an agent identity signed by the mesh CA in `data_dir`.
fn issue_agent_identity_in(
    data_dir: &std::path::Path,
    agent_id: &str,
    validity: Validity,
) -> Result<tls::MtlsIdentity, String> {
    if !data_dir.is_dir() {
        return Err(format!(
            "mesh CA data dir '{}' does not exist",
            data_dir.display()
        ));
    }
    let (ca_pem, ca_key) = tls::ensure_mesh_ca(data_dir, validity.not_before_unix)
        .map_err(|e| format!("mesh CA unavailable: {e}"))?;
    tls::issue_client_identity(&ca_pem, &ca_key, agent_id, validity).map_err(|e| e.to_string())
}

/// Issue an agent identity valid for `validity`.
///
/// When `AEP_AGENTMESH_SPIFFE_WORKLOAD_API=1` is enabled, fetches a verified X.509-SVID
/// from `SPIFFE_ENDPOINT_SOCKET` (DENY on miss; zero fallback to local X.509).
/// Otherwise requires `AEP_DATA` pointing to a valid mesh CA directory (DENY on miss;
/// self-signed fallback bypass is removed).
fn issue_agent_identity(agent_id: &str, validity: Validity) -> Result<tls::MtlsIdentity, String> {
    if agent_id.trim().is_empty() || agent_id == tls::DOCK_SERVER_NAME {
        return Err(format!(
            "refusing agent identity for reserved or empty name '{agent_id}'"
        ));
    }
    if spiffe_workload::workload_api_env_enabled() {
        let resp = spiffe_workload::fetch_from_env(validity.not_before_unix)
            .map_err(|e| format!("SPIFFE Workload API enforcement failed: {e}"))?;
        let svid = resp
            .svids
            .into_iter()
            .next()
            .ok_or_else(|| String::from("SPIFFE Workload API returned no SVID"))?;
        return Ok(tls::MtlsIdentity {
            cert_pem: svid.cert_pem(),
            key_pem: svid.key_pem(),
            cert_fingerprint: svid.cert_fingerprint.clone(),
            validity: svid.validity,
        });
    }
    if let Ok(data) = std::env::var("AEP_DATA") {
        let path = std::path::Path::new(data.trim());
        if !data.trim().is_empty() && path.is_dir() {
            return issue_agent_identity_in(path, agent_id, validity);
        }
        return Err(format!(
            "AEP_DATA '{}' is not a valid mesh CA directory",
            data.trim()
        ));
    }
    Err(String::from(
        "AEP_DATA is unset: mesh CA required (self-signed fallback refused)",
    ))
}

/// Capability check: returns true only when SPIFFE Workload API attestation is opted in
/// AND actively backed by a verified SVID fetched from `SPIFFE_ENDPOINT_SOCKET`.
/// Local X.509 issuance alone does not claim Workload API enforcement.
pub fn spiffe_cryptographically_enforced() -> bool {
    spiffe_workload::is_workload_api_actively_enforced()
}

/// Issuance kind for AgentMesh identity.
/// Local X.509 issuance is the default. It is not mesh attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuanceKind {
    LocalX509,
    SpiffeWorkloadApi,
}

/// Default issuance is local X.509 unless a verified SPIFFE Workload API SVID is active.
pub fn issuance_kind() -> IssuanceKind {
    if spiffe_cryptographically_enforced() {
        IssuanceKind::SpiffeWorkloadApi
    } else {
        IssuanceKind::LocalX509
    }
}

/// Build an unsigned W3C `did:aep` document for `agent_id`. Sign it via
/// [`did::sign_did_ed25519`] or [`did::sign_did_mldsa65`] before verification.
pub fn create_did(agent_id: &str, public_key: &[u8], capabilities: Vec<String>) -> DidDocument {
    did::build_did_document(
        agent_id,
        public_key,
        "Ed25519VerificationKey2020",
        capabilities,
        vec![],
        None,
        tls::now_unix(),
    )
}

/// mTLS state of an issued identity. The stated window is the window of the certificate.
fn mtls_from_identity(agent_id: &str, identity: &tls::MtlsIdentity) -> MtlsCertState {
    MtlsCertState {
        agent_id: agent_id.into(),
        cert_fingerprint: identity.cert_fingerprint.clone(),
        issued_at_unix: identity.validity.not_before_unix,
        not_after_unix: identity.validity.not_after_unix,
        cert_pem: identity.cert_pem.clone(),
        key_pem: Some(identity.key_pem.clone()),
        subject: format!("CN={agent_id},O=AEP AgentMesh"),
    }
}

/// Failure to build an AgentMesh identity. Issuance enforces DENY on miss, so the caller
/// gets this error and no bundle, never a placeholder identity.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AgentMeshError {
    #[error("workload identity required (DENY on miss): {0}")]
    Identity(String),
}

/// Issue the mTLS state of one workload identity.
pub fn create_mtls(agent_id: &str, now_unix: u64) -> Result<MtlsCertState, AgentMeshError> {
    let identity = issue_agent_identity(agent_id, Validity::starting(now_unix, MTLS_TTL_SECS))
        .map_err(AgentMeshError::Identity)?;
    Ok(mtls_from_identity(agent_id, &identity))
}

/// Issue one EE identity signed under the mesh CA in `data_dir`.
pub fn create_bundle_in(
    data_dir: &std::path::Path,
    agent_id: &str,
    public_key: &[u8],
    capabilities: Vec<String>,
    now_unix: u64,
) -> Result<AgentMeshBundle, AgentMeshError> {
    let identity = issue_agent_identity_in(
        data_dir,
        agent_id,
        Validity::starting(now_unix, MTLS_TTL_SECS),
    )
    .map_err(AgentMeshError::Identity)?;
    let spiffe = spiffe_from_identity(agent_id, &identity);
    let mtls = mtls_from_identity(agent_id, &identity);
    let mut doc = did::build_did_document(
        agent_id,
        public_key,
        "Ed25519VerificationKey2020",
        capabilities,
        vec![],
        Some(identity.cert_fingerprint.clone()),
        now_unix,
    );
    doc.also_known_as = vec![spiffe.spiffe_id.clone()];
    Ok(AgentMeshBundle {
        agent_id: agent_id.into(),
        spiffe,
        did: doc,
        mtls,
    })
}

/// Issue one EE identity; bind SPIFFE fingerprint and mTLS state to the same cert/key.
pub fn create_bundle(
    agent_id: &str,
    public_key: &[u8],
    capabilities: Vec<String>,
    now_unix: u64,
) -> Result<AgentMeshBundle, AgentMeshError> {
    let identity = issue_agent_identity(agent_id, Validity::starting(now_unix, MTLS_TTL_SECS))
        .map_err(AgentMeshError::Identity)?;
    let spiffe = spiffe_from_identity(agent_id, &identity);
    let mtls = mtls_from_identity(agent_id, &identity);
    let mut doc = did::build_did_document(
        agent_id,
        public_key,
        "Ed25519VerificationKey2020",
        capabilities,
        vec![],
        Some(identity.cert_fingerprint.clone()),
        now_unix,
    );
    doc.also_known_as = vec![spiffe.spiffe_id.clone()];
    Ok(AgentMeshBundle {
        agent_id: agent_id.into(),
        spiffe,
        did: doc,
        mtls,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn mtls_cert_is_real_x509_pem() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().expect("tempdir");
        std::env::set_var("AEP_DATA", dir.path());
        std::env::remove_var("AEP_AGENTMESH_SPIFFE_WORKLOAD_API");
        let mtls = create_mtls("AG-TEST", 1_700_000_000).unwrap();
        std::env::remove_var("AEP_DATA");
        assert!(mtls.cert_pem.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(mtls.cert_fingerprint.len() == 64);
        assert!(mtls.not_after_unix > mtls.issued_at_unix);
        assert!(mtls
            .key_pem
            .as_ref()
            .is_some_and(|k| k.contains("BEGIN PRIVATE KEY")));
    }

    #[test]
    fn create_bundle_binds_spiffe_fingerprint_to_mtls_cert() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().expect("tempdir");
        let bundle = create_bundle_in(
            dir.path(),
            "AG-00001",
            b"pk",
            vec!["validate".into()],
            1_700_000_000,
        )
        .unwrap();
        assert!(
            bundle.spiffe.svid.contains(&bundle.mtls.cert_fingerprint),
            "SPIFFE svid must reference mtls cert fingerprint"
        );
        assert_eq!(
            bundle.did.mtls_cert_fingerprint.as_deref(),
            Some(bundle.mtls.cert_fingerprint.as_str())
        );
        assert!(bundle.mtls.key_pem.is_some());
        let json = serde_json::to_string(&bundle).expect("serialize");
        assert!(
            !json.contains("BEGIN PRIVATE KEY"),
            "private key must not serialize into AgentMeshBundle JSON"
        );
    }

    fn x509_validity(cert_pem: &str) -> (i64, i64) {
        let v = tls::certificate_validity(cert_pem).expect("parse cert");
        (v.not_before_unix as i64, v.not_after_unix as i64)
    }

    #[test]
    fn issued_mtls_cert_lives_no_longer_than_its_stated_lifetime() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().expect("tempdir");
        std::env::set_var("AEP_DATA", dir.path());
        std::env::remove_var("AEP_AGENTMESH_SPIFFE_WORKLOAD_API");
        let now = 1_900_000_000u64;
        let mtls = create_mtls("AG-LIFETIME", now).unwrap();
        std::env::remove_var("AEP_DATA");
        let (not_before, not_after) = x509_validity(&mtls.cert_pem);
        assert!(
            not_before >= mtls.issued_at_unix as i64,
            "cert starts {not_before} before its stated issue time {}",
            mtls.issued_at_unix
        );
        assert!(
            not_after <= mtls.not_after_unix as i64,
            "cert ends {not_after} after its stated not_after {}",
            mtls.not_after_unix
        );
    }

    #[test]
    fn default_issuance_is_local_x509() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        spiffe_workload::clear_active_verified_svid();
        std::env::remove_var("AEP_AGENTMESH_SPIFFE_WORKLOAD_API");
        std::env::remove_var("SPIFFE_ENDPOINT_SOCKET");
        assert_eq!(issuance_kind(), IssuanceKind::LocalX509);
        assert!(!spiffe_cryptographically_enforced());

        // Setting the env flag WITHOUT a reachable SPIFFE_ENDPOINT_SOCKET must NOT claim enforced.
        std::env::set_var("AEP_AGENTMESH_SPIFFE_WORKLOAD_API", "1");
        assert!(!spiffe_cryptographically_enforced());
        assert_eq!(issuance_kind(), IssuanceKind::LocalX509);
        let err = create_mtls("AG-SPIFFE-FAIL", tls::now_unix()).unwrap_err();
        assert!(err.to_string().contains("SPIFFE Workload API"), "{err}");
        std::env::remove_var("AEP_AGENTMESH_SPIFFE_WORKLOAD_API");
    }

    #[test]
    fn unset_aep_data_refuses_silent_self_signed_fallback_and_blocks_server_name() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("AEP_DATA");
        std::env::remove_var("AEP_AGENTMESH_SPIFFE_WORKLOAD_API");
        std::env::set_var("AEP_AGENTMESH_ALLOW_SELF_SIGNED", "1");
        let err = create_mtls("AG-NO-CA", tls::now_unix()).unwrap_err();
        std::env::remove_var("AEP_AGENTMESH_ALLOW_SELF_SIGNED");
        assert!(err.to_string().contains("AEP_DATA is unset"), "{err}");

        let dir = tempfile::tempdir().expect("tempdir");
        let reserved = create_bundle_in(
            dir.path(),
            tls::DOCK_SERVER_NAME,
            b"pk",
            vec![],
            tls::now_unix(),
        )
        .unwrap_err();
        assert!(reserved.to_string().contains("reserved"), "{reserved}");
    }
}
