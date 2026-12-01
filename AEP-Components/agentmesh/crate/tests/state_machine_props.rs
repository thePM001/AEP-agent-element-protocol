//! Pure-Rust `proptest` state-machine property tests for AgentMesh invariants:
//! - `NoExpiredCertAdmitted`
//! - `RevocationMonotonicity`
//! - `SpiffeSanMatchesAgentId`
//! - `ServerNameNeverIssuedAsClient`
//! - `DualRootOverlapContinuity`

#![allow(clippy::unwrap_used, clippy::expect_used)]

use aep_agentmesh::revocation::{revoke_certificate, RevocationStore};
use aep_agentmesh::tls::{
    ensure_mesh_ca, expected_spiffe_uri, issue_client_identity, load_ca_bundle,
    presented_certificate, rotate_mesh_ca, verify_client_cert_pem, DOCK_SERVER_NAME,
};
use aep_agentmesh::{configured_trust_domain, Validity};
use proptest::prelude::*;
use rustls::pki_types::{pem::PemObject, CertificateDer};
use std::collections::BTreeSet;

#[derive(Debug, Clone)]
enum MeshOp {
    Issue { agent_idx: u8, ttl_secs: u64 },
    RevokeLast,
    RotateCa,
    AdvanceClock { delta_secs: u64 },
}

fn op_strategy() -> impl Strategy<Value = MeshOp> {
    prop_oneof![
        (0u8..6u8, 60u64..7200u64).prop_map(|(agent_idx, ttl_secs)| MeshOp::Issue {
            agent_idx,
            ttl_secs,
        }),
        Just(MeshOp::RevokeLast),
        Just(MeshOp::RotateCa),
        (1u64..3600u64).prop_map(|delta_secs| MeshOp::AdvanceClock { delta_secs }),
    ]
}

struct IssuedLeaf {
    agent_id: String,
    cert_pem: String,
    serial_hex: String,
    fingerprint: String,
    validity: Validity,
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn agentmesh_state_machine_preserves_safety_invariants(
        ops in prop::collection::vec(op_strategy(), 1..12)
    ) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = tempfile::tempdir().expect("tempdir");
        let trust_domain = configured_trust_domain();
        let mut now: u64 = 1_800_000_000;
        let (mut ca_pem, mut ca_key) = ensure_mesh_ca(dir.path(), now).expect("init ca");

        // Invariant: ServerNameNeverIssuedAsClient
        let reserved = issue_client_identity(&ca_pem, &ca_key, DOCK_SERVER_NAME, Validity::starting(now, 600));
        prop_assert!(reserved.is_err());

        let mut issued: Vec<IssuedLeaf> = Vec::new();
        let mut revoked_fps: BTreeSet<String> = BTreeSet::new();
        let mut rev_store = RevocationStore::default();

        for op in ops {
            match op {
                MeshOp::Issue { agent_idx, ttl_secs } => {
                    let agent_id = format!("AG-PROP-{agent_idx}");
                    let id = issue_client_identity(
                        &ca_pem,
                        &ca_key,
                        &agent_id,
                        Validity::starting(now, ttl_secs),
                    )
                    .expect("issue client");
                    let der = CertificateDer::from_pem_slice(id.cert_pem.as_bytes()).expect("der");
                    let presented = presented_certificate(der.as_ref()).expect("parse");

                    // Invariant: SpiffeSanMatchesAgentId
                    let expected = expected_spiffe_uri(&trust_domain, &agent_id, false);
                    prop_assert_eq!(presented.spiffe_uri.as_deref(), Some(expected.as_str()));
                    prop_assert!(presented.has_client_auth_eku);

                    issued.push(IssuedLeaf {
                        agent_id,
                        cert_pem: id.cert_pem.clone(),
                        serial_hex: presented.serial_hex.expect("serial"),
                        fingerprint: id.cert_fingerprint.clone(),
                        validity: id.validity,
                    });
                }
                MeshOp::RevokeLast => {
                    if let Some(last) = issued.last() {
                        rev_store = revoke_certificate(
                            dir.path(),
                            &last.serial_hex,
                            &last.fingerprint,
                            &last.agent_id,
                            "key_compromise",
                            now,
                        )
                        .expect("revoke");
                        revoked_fps.insert(last.fingerprint.clone());
                    }
                }
                MeshOp::RotateCa => {
                    let (new_ca, new_key, _bundle) = rotate_mesh_ca(dir.path(), now).expect("rotate");
                    ca_pem = new_ca;
                    ca_key = new_key;
                }
                MeshOp::AdvanceClock { delta_secs } => {
                    now = now.saturating_add(delta_secs);
                }
            }

            let bundle = load_ca_bundle(dir.path(), now).expect("bundle");
            for leaf in &issued {
                let expected_spiffe = expected_spiffe_uri(&trust_domain, &leaf.agent_id, false);
                let res = verify_client_cert_pem(
                    &bundle,
                    &leaf.cert_pem,
                    Some(&rev_store),
                    Some(&expected_spiffe),
                    now,
                );
                let is_rev = revoked_fps.contains(&leaf.fingerprint);
                let is_valid_time = leaf.validity.contains(now);

                // Invariant: NoExpiredCertAdmitted
                if !is_valid_time {
                    prop_assert!(res.is_err(), "expired cert {} admitted at {now}", leaf.agent_id);
                }
                // Invariant: RevocationMonotonicity
                if is_rev {
                    prop_assert!(res.is_err(), "revoked cert {} admitted at {now}", leaf.agent_id);
                }
                // Invariant: DualRootOverlapContinuity (valid non-revoked leaf remains accepted across CA rotations)
                if is_valid_time && !is_rev {
                    prop_assert!(res.is_ok(), "valid non-revoked leaf {} rejected during overlap: {:?}", leaf.agent_id, res);
                }
            }
        }
    }
}
