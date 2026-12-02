//! Optional TLS and mTLS listener support bound to AgentMesh `did:aep` certificate
//! fingerprints (AEP29-UCB-003).

use aep_agentmesh::did::{DidRegistry, DidTrustAnchors};
use aep_agentmesh::tls::now_unix;
use aep_wall_set_backpressure::{ClosedWall, DenyReport, CLASS_SECURITY};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

/// Verified TLS peer certificate SHA-256 hex fingerprint attached as an Axum request extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCertFingerprint(pub String);

#[derive(Debug, Clone, Default)]
pub struct TlsSettings {
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub client_ca_path: Option<PathBuf>,
}

impl TlsSettings {
    pub fn from_env() -> Self {
        let opt = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        };
        Self {
            cert_path: opt("UCB_TLS_CERT"),
            key_path: opt("UCB_TLS_KEY"),
            client_ca_path: opt("UCB_TLS_CLIENT_CA"),
        }
    }

    pub fn enabled(&self) -> bool {
        self.cert_path.is_some() || self.key_path.is_some() || self.client_ca_path.is_some()
    }
}

/// Build a rustls `TlsAcceptor` from PEM cert/key and optional client CA bundle (mTLS).
pub fn build_tls_acceptor(settings: &TlsSettings) -> Result<TlsAcceptor, String> {
    let cert_path = settings
        .cert_path
        .as_ref()
        .ok_or_else(|| String::from("UCB_TLS_CERT required when TLS is enabled"))?;
    let key_path = settings
        .key_path
        .as_ref()
        .ok_or_else(|| String::from("UCB_TLS_KEY required when TLS is enabled"))?;

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| format!("failed to read UCB_TLS_CERT: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid PEM in UCB_TLS_CERT: {e}"))?;
    if certs.is_empty() {
        return Err(String::from("UCB_TLS_CERT contains no certificates"));
    }
    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| format!("failed to read UCB_TLS_KEY: {e}"))?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol version config error: {e}"))?;

    let server_config = if let Some(ca_path) = &settings.client_ca_path {
        let mut roots = RootCertStore::empty();
        let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca_path)
            .map_err(|e| format!("failed to read UCB_TLS_CLIENT_CA: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid PEM in UCB_TLS_CLIENT_CA: {e}"))?;
        let (added, _) = roots.add_parsable_certificates(ca_certs);
        if added == 0 {
            return Err(String::from("UCB_TLS_CLIENT_CA contains no valid CA certs"));
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|e| format!("mTLS verifier build failed: {e}"))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| format!("mTLS server config error: {e}"))?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| format!("TLS server config error: {e}"))?
    };

    Ok(TlsAcceptor::from(Arc::new(server_config)))
}

/// Compute lowercase hex SHA-256 fingerprint of the leaf peer certificate DER bytes.
pub fn peer_cert_sha256_hex(certs: &[CertificateDer<'_>]) -> Option<String> {
    let leaf = certs.first()?;
    let mut h = Sha256::new();
    h.update(leaf.as_ref());
    Some(hex::encode(h.finalize()))
}

/// Verify that a presented mTLS leaf certificate fingerprint matches the agent's
/// verified `did:aep` record `mtls_cert_fingerprint` when pinned.
pub fn verify_mtls_did_binding(
    data_dir: &Path,
    agent_id: &str,
    peer_fp: &str,
    anchors: &DidTrustAnchors,
) -> Result<(), DenyReport> {
    let reg = DidRegistry::in_data_dir(data_dir);
    let doc = reg
        .resolve_verified(agent_id, anchors, now_unix())
        .map_err(|e| {
            DenyReport::from_error_and_closed(
                &format!("mTLS DID verification failed for {agent_id}: {e}"),
                &[ClosedWall::with_class(
                    "ucb.identity.mtls_did",
                    format!("unverified did:aep record for {agent_id}"),
                    CLASS_SECURITY,
                )],
            )
        })?;
    let Some(expected) = doc.mtls_cert_fingerprint.as_deref() else {
        return Err(DenyReport::from_error_and_closed(
            &format!("did:aep for {agent_id} lacks mtls_cert_fingerprint"),
            &[ClosedWall::with_class(
                "ucb.identity.mtls_did",
                "agent DID has no pinned mTLS certificate fingerprint",
                CLASS_SECURITY,
            )],
        ));
    };
    if !aep_ucb_perimeter_v1::ct_eq(
        expected.trim().to_ascii_lowercase().as_bytes(),
        peer_fp.trim().to_ascii_lowercase().as_bytes(),
    ) {
        return Err(DenyReport::from_error_and_closed(
            &format!("mTLS client certificate fingerprint mismatch for {agent_id}"),
            &[ClosedWall::with_class(
                "ucb.identity.mtls_did",
                "presented client certificate does not match did:aep mtls_cert_fingerprint",
                CLASS_SECURITY,
            )],
        ));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::identity::register_agent_did;
    use aep_agentmesh::did::generate_ed25519_keypair;

    #[test]
    fn mtls_did_binding_accepts_matching_cert_and_refuses_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let (sk, pk) = generate_ed25519_keypair().unwrap();
        let fake_der = CertificateDer::from(b"test-client-cert-der-bytes".to_vec());
        let fp = peer_cert_sha256_hex(std::slice::from_ref(&fake_der)).unwrap();
        register_agent_did(dir.path(), "agent-mtls", &sk, &pk, Some(fp.clone())).unwrap();

        let mut anchors = DidTrustAnchors::new();
        anchors.pin_key("agent-mtls", pk);

        assert!(verify_mtls_did_binding(dir.path(), "agent-mtls", &fp, &anchors).is_ok());
        let err = verify_mtls_did_binding(dir.path(), "agent-mtls", &"0".repeat(64), &anchors)
            .unwrap_err();
        assert_eq!(err.closed[0].id, "ucb.identity.mtls_did");
    }

    #[test]
    fn build_tls_acceptor_loads_agentmesh_ca_and_server_cert() {
        let dir = tempfile::tempdir().unwrap();
        let now = aep_agentmesh::tls::now_unix();
        let _srv = aep_agentmesh::tls::ensure_dock_server_identity(dir.path(), now).unwrap();
        let tls_dir = dir.path().join("agentmesh").join("tls");
        let settings = TlsSettings {
            cert_path: Some(tls_dir.join("dock-server.pem")),
            key_path: Some(tls_dir.join("dock-server-key.pem")),
            client_ca_path: Some(tls_dir.join("ca.pem")),
        };
        assert!(build_tls_acceptor(&settings).is_ok());
    }
}
