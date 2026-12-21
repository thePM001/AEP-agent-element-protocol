//! Unified Rust `openRunspace` SDK (`aep-runspace-sdk`) shared across AEP 3.0
//! native AX Hangar and paid docked AEP 2.9 cartridges.
//!
//! Exposes `open_runspace`, `project_capabilities`, `dry_run`, `propose_batch`,
//! `invoke_verb`, `verify_receipt` and `teardown` behind one `RunspaceTransport`
//! interface with zero proprietary Runspace runtime code.

pub mod lease;
pub mod merkle;
pub mod transports;
pub mod types;
pub mod x402;

pub use lease::{
    canonical_lease_bytes, compute_lease_seal_sha256, sign_lease_ed25519, validate_session_id,
    verify_lease_signature, LEASE_CANONICAL_DOMAIN,
};
pub use merkle::{
    canonical_leaf_bytes, compute_idempotency_key, compute_merkle_root, verify_receipt_bundle,
};
pub use transports::{
    AxHttpTransport, AxTransportMode, CartridgeDockTransport, DockedCartridgeHandler, HttpRequest,
    HttpResponse, HttpRoundTripper, InMemoryAxServer, LoopbackHttpRoundTripper, RunspaceTransport,
};
pub use types::{
    DockedLeaseInfo, DryRunPreview, DryRunResponse, InvokeVerbRequest, InvokeVerbResponse,
    MerkleReceiptBundle, OpenRunspaceRequest, OpenRunspaceResponse, ProjectCapabilitiesResponse,
    ProjectedVerbDescriptor, ProposeBatchRequest, ProposeBatchResponse, RunspaceEdition,
    RunspaceSdkError, StepReceiptEntry, TeardownResponse, ENTITLEMENT_REQUIRED_CODE,
    REQUIRED_FORENSIC_TABLE_BYTES, RUNSPACES_CARTRIDGE_SKU,
};
pub use x402::{
    check_x402_json_depth, encode_payment_required_header, encode_payment_response_header,
    parse_aep_extension, parse_aep_kya_request, parse_aep_witness_response,
    parse_payment_required_header, parse_payment_response_header, verify_detached_witness_sha256,
    AepExtension, AepKyaRequestExtension, AepWitnessResponseExtension, X402Accept,
    X402PaymentRequired, X402PaymentResponse, X402Resource, AEP_EXTENSION_VERSION,
    AGENTMESH_IDENTITY_MODE_LOCAL_ISSUANCE, HEADER_EXTENSION_RESPONSES, HEADER_PAYMENT_REQUIRED,
    HEADER_PAYMENT_RESPONSE, HEADER_PAYMENT_SIGNATURE, MAX_AEP_KYA_REQUEST_JSON_BYTES,
    MAX_AEP_WITNESS_RESPONSE_JSON_BYTES, MAX_PAYMENT_RESPONSE_HEADER_B64_BYTES,
    MAX_X402_HEADER_BYTES, MAX_X402_JSON_DEPTH, X402_VERSION_V2,
};

/// Unified product client operating identically over native AEP 3.0 AX and
/// docked AEP 2.9 Cartridge Dock backends.
pub struct RunspaceClient<T: RunspaceTransport> {
    transport: T,
}

impl<T: RunspaceTransport> RunspaceClient<T> {
    /// Creates a new `RunspaceClient` bound to the chosen transport adapter.
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    /// Returns a shared reference to the underlying transport adapter.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Returns a mutable reference to the underlying transport adapter.
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Opens a Runspace session over the configured transport (`openRunspace`).
    pub fn open_runspace(
        &mut self,
        req: &OpenRunspaceRequest,
    ) -> Result<OpenRunspaceResponse, RunspaceSdkError> {
        req.validate()?;
        validate_session_id(&req.session_id)?;
        self.transport.open_runspace(req)
    }

    /// Projects the currently permitted UCB verbs for an active session (`projectCapabilities`).
    pub fn project_capabilities(
        &self,
        session_id: &str,
    ) -> Result<ProjectCapabilitiesResponse, RunspaceSdkError> {
        validate_session_id(session_id)?;
        self.transport.project_capabilities(session_id)
    }

    /// Executes a side-effect-free `dryRun` preview for a projected UCB verb.
    pub fn dry_run(
        &self,
        session_id: &str,
        req: &InvokeVerbRequest,
    ) -> Result<DryRunResponse, RunspaceSdkError> {
        validate_session_id(session_id)?;
        req.validate()?;
        self.transport.dry_run(session_id, req)
    }

    /// Evaluates and executes an ordered batch of projected UCB verbs (`proposeBatch`).
    pub fn propose_batch(
        &mut self,
        session_id: &str,
        req: &ProposeBatchRequest,
    ) -> Result<ProposeBatchResponse, RunspaceSdkError> {
        validate_session_id(session_id)?;
        req.validate()?;
        self.transport.propose_batch(session_id, req)
    }

    /// Invokes one projected UCB verb with deterministic idempotency key binding (`invokeVerb`).
    pub fn invoke_verb(
        &mut self,
        session_id: &str,
        req: &InvokeVerbRequest,
    ) -> Result<InvokeVerbResponse, RunspaceSdkError> {
        validate_session_id(session_id)?;
        req.validate()?;
        self.transport.invoke_verb(session_id, req)
    }

    /// Verifies an RFC 6962 SHA-256 Merkle receipt bundle independently on the client (`verifyReceipt`).
    pub fn verify_receipt(&self, bundle: &MerkleReceiptBundle) -> Result<(), RunspaceSdkError> {
        verify_receipt_bundle(bundle)
    }

    /// Tears down an active Runspace session and returns its sealed Merkle receipt summary (`teardown`).
    pub fn teardown(&mut self, session_id: &str) -> Result<TeardownResponse, RunspaceSdkError> {
        validate_session_id(session_id)?;
        self.transport.teardown(session_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transports::{AxHttpTransport, InMemoryAxServer, SimulatedDockedCartridge};
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::json;
    use std::sync::{
        atomic::{AtomicI64, Ordering},
        Arc,
    };

    #[derive(Debug, PartialEq, Eq)]
    struct WorkflowSnapshot {
        projected_verbs: Vec<String>,
        dry_run_allowed: bool,
        batch_len: usize,
        invoke_step_seq: u64,
        merkle_root: String,
        sealed: bool,
    }

    /// Identical product workflow executed against BOTH native AEP 3.0 AX
    /// and docked AEP 2.9 backends without changing any application code.
    fn run_product_workflow<T: RunspaceTransport>(
        client: &mut RunspaceClient<T>,
    ) -> Result<WorkflowSnapshot, RunspaceSdkError> {
        let open_req = OpenRunspaceRequest {
            session_id: "sess-parity-01".into(),
            actor_id: "product-agent".into(),
            initial_state: "ready".into(),
            manifest_gaplune: "edition: unified".into(),
            allowed_verbs_override: Some(vec![
                "http_get_scoped".into(),
                "schema_validate".into(),
                "dry_run_diff".into(),
                "kv_session_state".into(),
            ]),
            tenant_cap_usd_cents: Some(50),
        };
        let opened = client.open_runspace(&open_req)?;
        let projection = client.project_capabilities(&opened.session_id)?;

        let idemp_1 = compute_idempotency_key(
            &opened.session_id,
            1,
            "http_get_scoped",
            &json!({"url": "https://example.org/spec"}),
        );
        let dry_req = InvokeVerbRequest {
            verb_id: "http_get_scoped".into(),
            args: json!({"url": "https://example.org/spec"}),
            idempotency_key: idemp_1.clone(),
            next_state: None,
            estimated_cost_usd_cents: 1,
            dry_run_only: true,
        };
        let dry = client.dry_run(&opened.session_id, &dry_req)?;

        let batch_req = ProposeBatchRequest {
            steps: vec![
                InvokeVerbRequest {
                    verb_id: "schema_validate".into(),
                    args: json!({"schema": "ucb.v1"}),
                    idempotency_key: compute_idempotency_key(
                        &opened.session_id,
                        1,
                        "schema_validate",
                        &json!({"schema": "ucb.v1"}),
                    ),
                    next_state: None,
                    estimated_cost_usd_cents: 1,
                    dry_run_only: false,
                },
                InvokeVerbRequest {
                    verb_id: "dry_run_diff".into(),
                    args: json!({"target": "plan.md"}),
                    idempotency_key: compute_idempotency_key(
                        &opened.session_id,
                        2,
                        "dry_run_diff",
                        &json!({"target": "plan.md"}),
                    ),
                    next_state: None,
                    estimated_cost_usd_cents: 1,
                    dry_run_only: false,
                },
            ],
        };
        let batch = client.propose_batch(&opened.session_id, &batch_req)?;

        let invoke_req = InvokeVerbRequest {
            verb_id: "kv_session_state".into(),
            args: json!({"key": "cursor", "value": "done"}),
            idempotency_key: compute_idempotency_key(
                &opened.session_id,
                3,
                "kv_session_state",
                &json!({"key": "cursor", "value": "done"}),
            ),
            next_state: Some("complete".into()),
            estimated_cost_usd_cents: 1,
            dry_run_only: false,
        };
        let invoked = client.invoke_verb(&opened.session_id, &invoke_req)?;
        let teardown = client.teardown(&opened.session_id)?;
        client.verify_receipt(&teardown.receipts)?;

        Ok(WorkflowSnapshot {
            projected_verbs: projection
                .projected_verbs
                .into_iter()
                .map(|v| v.verb_id)
                .collect(),
            dry_run_allowed: dry.preview.allowed,
            batch_len: batch.results.len(),
            invoke_step_seq: invoked.step_seq,
            merkle_root: teardown.receipts.merkle_root,
            sealed: teardown.receipts.sealed,
        })
    }

    fn make_issuer() -> (Vec<u8>, String) {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).expect("pkcs8");
        let kp = Ed25519KeyPair::from_pkcs8(doc.as_ref()).expect("kp");
        (doc.as_ref().to_vec(), hex::encode(kp.public_key().as_ref()))
    }

    fn valid_lease(now: i64, pkcs8: &[u8]) -> DockedLeaseInfo {
        let mut lease = DockedLeaseInfo {
            sku_id: RUNSPACES_CARTRIDGE_SKU.into(),
            licence_id: "lic-parity-01".into(),
            node_did: "did:aep:node-parity-1".into(),
            seat_slot: 1,
            max_active_nodes: 4,
            not_before_unix: now - 60,
            not_after_unix: now + 30 * 24 * 60 * 60,
            revoked: false,
            biscuit_seal_sha256: String::new(),
            biscuit_signature_hex: String::new(),
            forensic_table_bytes: REQUIRED_FORENSIC_TABLE_BYTES,
        };
        sign_lease_ed25519(&mut lease, pkcs8).expect("sign lease");
        lease
    }

    #[test]
    fn dual_backend_parity_between_ax_http_ax_mcp_and_entitled_dock() {
        let now = 1_796_500_000i64;

        let mut ax_rest = RunspaceClient::new(AxHttpTransport::new(
            "http://127.0.0.1:8090",
            AxTransportMode::RestHttp,
            InMemoryAxServer::new(),
        ));
        let Ok(rest_snap) = run_product_workflow(&mut ax_rest) else {
            panic!("AX REST/HTTP workflow must succeed");
        };

        let mut ax_mcp = RunspaceClient::new(AxHttpTransport::new(
            "http://127.0.0.1:8090",
            AxTransportMode::StreamableHttpMcp,
            InMemoryAxServer::new(),
        ));
        let Ok(mcp_snap) = run_product_workflow(&mut ax_mcp) else {
            panic!("AX Streamable-HTTP MCP workflow must succeed");
        };

        let (pkcs8, pub_hex) = make_issuer();
        let mut dock_transport = CartridgeDockTransport::new("did:aep:node-parity-1")
            .with_clock(move || now)
            .with_trusted_issuer(pub_hex);
        dock_transport.mount(
            valid_lease(now, &pkcs8),
            Box::new(SimulatedDockedCartridge::new()),
        );
        let mut dock_client = RunspaceClient::new(dock_transport);
        let Ok(dock_snap) = run_product_workflow(&mut dock_client) else {
            panic!("Entitled Cartridge Dock workflow must succeed");
        };

        assert_eq!(rest_snap, mcp_snap);
        assert_eq!(rest_snap, dock_snap);
        assert!(rest_snap.sealed);
        assert_eq!(rest_snap.batch_len, 2);
        assert_eq!(rest_snap.invoke_step_seq, 3);
        assert_eq!(rest_snap.merkle_root.len(), 64);
    }

    #[test]
    fn unlicensed_expired_and_revoked_aep29_nodes_return_entitlement_required() {
        let now = 1_796_500_000i64;
        let open_req = OpenRunspaceRequest {
            session_id: "sess-unlicensed".into(),
            actor_id: "agent-1".into(),
            initial_state: "ready".into(),
            manifest_gaplune: "edition: aep29".into(),
            allowed_verbs_override: None,
            tenant_cap_usd_cents: None,
        };

        let (pkcs8, pub_hex) = make_issuer();
        // 1. Unlicensed AEP 2.9 dock
        let mut unlicensed = RunspaceClient::new(
            CartridgeDockTransport::new("did:aep:node-1")
                .with_clock(move || now)
                .with_trusted_issuer(pub_hex.clone()),
        );
        let err = unlicensed.open_runspace(&open_req);
        assert!(matches!(
            err,
            Err(RunspaceSdkError::EntitlementRequired { code, .. })
                if code == ENTITLEMENT_REQUIRED_CODE
        ));

        // 2. Expired lease (day 31) via live advancing clock
        let clock = Arc::new(AtomicI64::new(now + 31 * 24 * 60 * 60));
        let clock_ref = Arc::clone(&clock);
        let mut expired_transport = CartridgeDockTransport::new("did:aep:node-parity-1")
            .with_clock(move || clock_ref.load(Ordering::SeqCst))
            .with_trusted_issuer(pub_hex.clone());
        expired_transport.mount(
            valid_lease(now, &pkcs8),
            Box::new(SimulatedDockedCartridge::new()),
        );
        let mut expired = RunspaceClient::new(expired_transport);
        let err_exp = expired.open_runspace(&open_req);
        assert!(matches!(
            err_exp,
            Err(RunspaceSdkError::EntitlementRequired { code, .. })
                if code == ENTITLEMENT_REQUIRED_CODE
        ));

        // 3. Revoked lease
        let mut revoked_lease = valid_lease(now, &pkcs8);
        revoked_lease.revoked = true;
        let mut revoked_transport = CartridgeDockTransport::new("did:aep:node-parity-1")
            .with_clock(move || now)
            .with_trusted_issuer(pub_hex);
        revoked_transport.mount(revoked_lease, Box::new(SimulatedDockedCartridge::new()));
        let mut revoked = RunspaceClient::new(revoked_transport);
        let err_rev = revoked.open_runspace(&open_req);
        assert!(matches!(
            err_rev,
            Err(RunspaceSdkError::EntitlementRequired { code, .. })
                if code == ENTITLEMENT_REQUIRED_CODE
        ));
    }

    #[test]
    fn verify_receipt_rejects_tampered_merkle_root_or_broken_chain() {
        let mut ax_rest = RunspaceClient::new(AxHttpTransport::new(
            "http://127.0.0.1:8090",
            AxTransportMode::RestHttp,
            InMemoryAxServer::new(),
        ));
        let Ok(snap) = run_product_workflow(&mut ax_rest) else {
            panic!("baseline workflow must pass");
        };
        let mut tampered = MerkleReceiptBundle {
            session_id: "sess-parity-01".into(),
            merkle_root: snap.merkle_root,
            sealed: true,
            entries: vec![StepReceiptEntry {
                step_seq: 1,
                leaf_id: "bad-leaf".into(),
                prev_leaf_id: "genesis".into(),
                actor_id: "product-agent".into(),
                verb_id: "schema_validate".into(),
                admitted: true,
                cost_micro_usd: 10_000,
                payload_sha256: "b".repeat(64),
            }],
        };
        assert!(matches!(
            ax_rest.verify_receipt(&tampered),
            Err(RunspaceSdkError::ReceiptVerificationFailed(_))
        ));
        tampered.entries.clear();
        assert!(matches!(
            ax_rest.verify_receipt(&tampered),
            Err(RunspaceSdkError::ReceiptVerificationFailed(_))
        ));
    }

    #[test]
    fn aep_sec_040_rejects_traversal_session_id_and_advancing_clock_expiry() {
        let fault = std::env::var("AEP_SEC040_FAULT").as_deref() == Ok("1");
        let now = 1_796_500_000i64;
        let (pkcs8, pub_hex) = make_issuer();
        let clock = Arc::new(AtomicI64::new(now));
        let clock_ref = Arc::clone(&clock);
        let mut dock = CartridgeDockTransport::new("did:aep:node-parity-1")
            .with_clock(move || clock_ref.load(Ordering::SeqCst))
            .with_trusted_issuer(pub_hex);
        dock.mount(
            valid_lease(now, &pkcs8),
            Box::new(SimulatedDockedCartridge::new()),
        );
        let mut client = RunspaceClient::new(dock);
        let bad_req = OpenRunspaceRequest {
            session_id: "../other".into(),
            actor_id: "agent-1".into(),
            initial_state: "ready".into(),
            manifest_gaplune: "edition: aep29".into(),
            allowed_verbs_override: None,
            tenant_cap_usd_cents: None,
        };
        let bad_allowed = client.open_runspace(&bad_req).is_ok();
        assert_eq!(bad_allowed, fault, "traversal session_id must be denied");
        let mut ok_req = bad_req;
        ok_req.session_id = "sess-live-clock".into();
        assert!(client.open_runspace(&ok_req).is_ok());
        // Advance clock past lease expiry on the live transport.
        clock.store(now + 31 * 24 * 60 * 60, Ordering::SeqCst);
        assert!(matches!(
            client.project_capabilities("sess-live-clock"),
            Err(RunspaceSdkError::EntitlementRequired { .. })
        ));
    }

    #[test]
    fn cross_language_canonical_lease_sha256_vector_matches() {
        let lease = DockedLeaseInfo {
            sku_id: RUNSPACES_CARTRIDGE_SKU.into(),
            licence_id: "lic-vec-01".into(),
            node_did: "did:aep:node-vec-1".into(),
            seat_slot: 1,
            max_active_nodes: 4,
            not_before_unix: 1_796_500_000,
            not_after_unix: 1_799_092_000,
            revoked: false,
            biscuit_seal_sha256: String::new(),
            biscuit_signature_hex: String::new(),
            forensic_table_bytes: REQUIRED_FORENSIC_TABLE_BYTES,
        };
        assert_eq!(
            compute_lease_seal_sha256(&lease),
            "b3bf38fc533202a0014b9f520bf5a33ad6b76fff968ec796c52f667ba6a4ef51"
        );
    }
}
