//! Live PAM Cartridge Dock verdict bridge for `AEP-COSHELL-BASIC` freeze/resume,
//! `aep-caw-egress` PAM enforcement and headless CLI subcommands (`unlock`, `renew`, `seats`, `status`).

#![forbid(unsafe_code)]

use crate::caw::SignedOcapLease;
use crate::cell::{CellCheckpoint, CellManager, CellRecord};
use crate::{CoshellError, Result};
use aep_cartridge_dock::{
    CartridgeClientError, CartridgeDock, CartridgeDockError, CartridgeVault, DockPamRequest,
    DockPamResponse, PamDockVerb, StoredVendingCredentials, VendingMintClient,
    VendingMintClientConfig, X402BuyerUnlockRequest, X402PaymentExecutor, X402RetryReply,
    X402SettledReply, ZeroizedSecretString, DEFAULT_VENDING_MINT_URL, FA_PAM_SKU,
    PAM_ENTITLEMENT_REQUIRED_CODE,
};
use aep_caw_egress::{PamEgressDecision, PamEgressHook, PamEgressRequest};
use aep_economics::{
    EconomicsGapPolicy, MicroUsd, VelocityRule, X402BuyerPolicy, MAX_X402_V2_HEADER_BYTES,
    MAX_X402_V2_JSON_DEPTH,
};
use aep_x402_airlock::buyer_firewall::RetryHttpReply;
use aep_x402_airlock::{
    BuyerFirewallConfig, BuyerSpendFsm, FirewallVerdict, InMemoryNonceLockStore,
    IsolatedPaymentSigner, NonceLockStore, UnixSocketSigner, UnixSocketSignerConfig,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

fn now_unix_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Combined receipt returned when `AEP-COSHELL-BASIC` freezes a cell under a live Wasmtime PAM verdict.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PamFreezeReceipt {
    pub checkpoint: CellCheckpoint,
    pub pam_response: DockPamResponse,
}

/// Combined receipt returned when `AEP-COSHELL-BASIC` resumes a frozen cell under a live Wasmtime PAM verdict.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PamResumeReceipt {
    pub cell: CellRecord,
    pub pam_response: DockPamResponse,
}

/// Live `aep-caw-egress` PAM verdict hook backed by an open-source AEP 2.9 `CartridgeDock`
/// executing mounted decrypted Wasmtime PAM cartridges without Baseplate.
pub struct CoshellPamEgressHook {
    dock: Arc<Mutex<CartridgeDock>>,
    session_id: String,
    agent_did: String,
    policy_sha256: String,
    clock_override: Option<i64>,
}

impl CoshellPamEgressHook {
    pub fn new(
        dock: Arc<Mutex<CartridgeDock>>,
        session_id: impl Into<String>,
        agent_did: impl Into<String>,
        policy_sha256: impl Into<String>,
    ) -> Self {
        Self {
            dock,
            session_id: session_id.into(),
            agent_did: agent_did.into(),
            policy_sha256: policy_sha256.into(),
            clock_override: None,
        }
    }

    pub fn with_fixed_clock(mut self, now_unix: i64) -> Self {
        self.clock_override = Some(now_unix);
        self
    }
}

impl PamEgressHook for CoshellPamEgressHook {
    fn evaluate_egress(&self, req: &PamEgressRequest) -> PamEgressDecision {
        let now_unix = self.clock_override.unwrap_or_else(now_unix_i64);
        let Ok(mut guard) = self.dock.lock() else {
            return PamEgressDecision::EntitlementRequired {
                code: String::from(PAM_ENTITLEMENT_REQUIRED_CODE),
                detail: String::from("cartridge dock mutex poisoned"),
            };
        };
        let pam_req = DockPamRequest {
            session_id: self.session_id.clone(),
            agent_did: self.agent_did.clone(),
            verb: PamDockVerb::OcapMintLease,
            policy_sha256: self.policy_sha256.clone(),
            payload: json!({
                "scheme": req.scheme,
                "host": req.host,
                "port": req.port,
                "route": req.route,
                "method": req.method,
            }),
        };
        match guard.invoke_pam(&pam_req, now_unix) {
            Ok(resp) => match resp.verdict.as_str() {
                "allow" => PamEgressDecision::Allow {
                    ocap_lease_id: Some(resp.lease_id),
                },
                other => PamEgressDecision::Deny {
                    reason: format!(
                        "PAM cartridge verdict '{other}' refused egress to {}:{}",
                        req.host, req.port
                    ),
                },
            },
            Err(CartridgeDockError::EntitlementRequired { code, detail }) => {
                PamEgressDecision::EntitlementRequired {
                    code: code.to_string(),
                    detail,
                }
            }
            Err(CartridgeDockError::CartridgeExecutionFailed { detail }) => {
                PamEgressDecision::Deny {
                    reason: format!("PAM cartridge execution failed: {detail}"),
                }
            }
        }
    }
}

/// Evaluates a high-risk action against the live mounted Wasmtime PAM cartridge (`EscalateFreezeCheckpoint`)
/// before freezing the COSHELL Basic cell (`DENY on miss` returning `aep.pam.entitlement_required`
/// whenever unlicensed, expired, revoked or DID-mismatched).
#[allow(clippy::too_many_arguments)]
pub fn freeze_cell_with_pam_verdict(
    mgr: &CellManager,
    dock: &Arc<Mutex<CartridgeDock>>,
    cell_id: &str,
    checkpoint_id: &str,
    agent_did: &str,
    action_path: &str,
    reason: &str,
    dry_run_diff_sha256: &str,
    ttl_secs: u64,
    now_unix: i64,
) -> Result<PamFreezeReceipt> {
    let policy_sha256 = hex::encode(Sha256::digest(
        format!("{cell_id}:{checkpoint_id}:{action_path}").as_bytes(),
    ));
    let pam_req = DockPamRequest {
        session_id: cell_id.to_string(),
        agent_did: agent_did.to_string(),
        verb: PamDockVerb::EscalateFreezeCheckpoint,
        policy_sha256,
        payload: json!({
            "checkpoint_id": checkpoint_id,
            "action_path": action_path,
            "diff_sha256": dry_run_diff_sha256,
            "ttl_secs": ttl_secs,
        }),
    };
    let pam_response = {
        let mut guard = dock.lock().map_err(|_| {
            CoshellError::PolicyDenied(format!(
                "{PAM_ENTITLEMENT_REQUIRED_CODE}: cartridge dock mutex poisoned"
            ))
        })?;
        guard
            .invoke_pam(&pam_req, now_unix)
            .map_err(|e| CoshellError::PolicyDenied(e.to_string()))?
    };
    if pam_response.verdict == "deny" {
        return Err(CoshellError::PolicyDenied(format!(
            "PAM cartridge denied freeze checkpoint '{checkpoint_id}' for action '{action_path}'"
        )));
    }
    let effective_reason = format!(
        "{reason} [pam_verdict={} lease_id={}]",
        pam_response.verdict, pam_response.lease_id
    );
    let checkpoint = mgr.freeze(
        cell_id,
        checkpoint_id,
        action_path,
        &effective_reason,
        dry_run_diff_sha256,
        ttl_secs,
        Some(u64::try_from(now_unix.max(0)).unwrap_or(0)),
    )?;
    Ok(PamFreezeReceipt {
        checkpoint,
        pam_response,
    })
}

/// Evaluates a frozen checkpoint approval against the live mounted Wasmtime PAM cartridge
/// (`EscalateApplyDecision`) before resuming the COSHELL Basic cell. If PAM lacks a valid
/// entitlement or returns `deny`, automatically rolls back the checkpoint and refuses resume.
#[allow(clippy::too_many_arguments)]
pub fn resume_cell_with_pam_verdict(
    mgr: &CellManager,
    dock: &Arc<Mutex<CartridgeDock>>,
    cell_id: &str,
    checkpoint_id: &str,
    agent_did: &str,
    approval_signature_hex: &str,
    presented_diff_sha256: &str,
    ocap_lease: &SignedOcapLease,
    now_unix: i64,
) -> Result<PamResumeReceipt> {
    let now_u64 = u64::try_from(now_unix.max(0)).unwrap_or(0);
    let policy_sha256 = hex::encode(Sha256::digest(
        format!("{cell_id}:{checkpoint_id}:{presented_diff_sha256}").as_bytes(),
    ));
    let pam_req = DockPamRequest {
        session_id: cell_id.to_string(),
        agent_did: agent_did.to_string(),
        verb: PamDockVerb::EscalateApplyDecision,
        policy_sha256,
        payload: json!({
            "checkpoint_id": checkpoint_id,
            "diff_sha256": presented_diff_sha256,
            "ocap_lease_id": ocap_lease.lease_id,
        }),
    };
    let pam_result = {
        let mut guard = dock.lock().map_err(|_| {
            CoshellError::PolicyDenied(format!(
                "{PAM_ENTITLEMENT_REQUIRED_CODE}: cartridge dock mutex poisoned"
            ))
        })?;
        guard.invoke_pam(&pam_req, now_unix)
    };
    let pam_response = match pam_result {
        Ok(resp) if resp.verdict == "allow" => resp,
        Ok(resp) => {
            let _ = mgr.rollback(
                cell_id,
                checkpoint_id,
                &format!("pam verdict '{}' refused resume", resp.verdict),
                false,
                Some(now_u64),
            );
            return Err(CoshellError::PolicyDenied(format!(
                "PAM cartridge verdict '{}' refused resume on checkpoint '{checkpoint_id}'",
                resp.verdict
            )));
        }
        Err(err) => {
            let _ = mgr.rollback(
                cell_id,
                checkpoint_id,
                &format!("pam entitlement check refused resume: {err}"),
                false,
                Some(now_u64),
            );
            return Err(CoshellError::PolicyDenied(err.to_string()));
        }
    };

    let cell = mgr.resume(
        cell_id,
        checkpoint_id,
        approval_signature_hex,
        presented_diff_sha256,
        ocap_lease,
        Some(now_u64),
    )?;
    Ok(PamResumeReceipt { cell, pam_response })
}

struct CoshellAirlockExecutor {
    firewall_config: BuyerFirewallConfig,
    lock_store: Arc<dyn NonceLockStore>,
    signer: Arc<dyn IsolatedPaymentSigner>,
}

impl CoshellAirlockExecutor {
    fn for_unix_socket(
        api_url: &str,
        signer_socket: &Path,
        max_per_call_micro_usd: u128,
        rolling_24h_micro_usd: u128,
    ) -> std::result::Result<Self, String> {
        let after_scheme = api_url
            .trim()
            .split_once("://")
            .map(|(_, rest)| rest)
            .ok_or_else(|| format!("invalid api_url '{api_url}': missing scheme"))?;
        let authority = after_scheme.split('/').next().unwrap_or("");
        let host_port = authority.rsplit('@').next().unwrap_or("");
        let host = if let Some(rest) = host_port.strip_prefix('[') {
            rest.split(']').next().unwrap_or("")
        } else {
            host_port.split(':').next().unwrap_or("")
        }
        .to_ascii_lowercase();
        let mut allowed_hosts = vec![String::from("api.fa.newlisbon.agency")];
        let is_loopback = host == "127.0.0.1" || host == "localhost" || host == "::1";
        if !host.is_empty()
            && !is_loopback
            && !allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(&host))
        {
            allowed_hosts.push(host);
        }
        let effective_rolling = rolling_24h_micro_usd.max(max_per_call_micro_usd);
        let buyer_policy = X402BuyerPolicy {
            max_per_call_micro_usd: MicroUsd::new(max_per_call_micro_usd),
            rolling_24h_micro_usd: MicroUsd::new(effective_rolling),
            human_fallback_above_micro_usd: MicroUsd::new(max_per_call_micro_usd),
            max_header_bytes: MAX_X402_V2_HEADER_BYTES,
            max_json_depth: MAX_X402_V2_JSON_DEPTH,
            reject_approval_only: true,
            require_signer_isolation: true,
            allowed_networks: vec![
                String::from("eip155:8453"),
                String::from("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"),
            ],
            allowed_assets: vec![
                String::from("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
                String::from("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"),
            ],
            allowed_facilitators: vec![
                String::from("api.cdp.coinbase.com"),
                String::from("api.fa.newlisbon.agency"),
            ],
            allowed_hosts,
            attach_agentmesh_kya: false,
            echo_bazaar_extension: true,
        };
        let economics_policy = EconomicsGapPolicy {
            deny_unknown_model: true,
            request_cap_micro_usd: MicroUsd::new(max_per_call_micro_usd),
            session_cap_micro_usd: MicroUsd::new(effective_rolling),
            agent_cap_micro_usd: MicroUsd::new(effective_rolling),
            workspace_cap_micro_usd: MicroUsd::new(effective_rolling),
            velocity: VelocityRule {
                window_ms: 86_400_000,
                max_spend_micro_usd: MicroUsd::new(effective_rolling),
                max_calls: 64,
            },
            max_consecutive_governed_blocks: 3,
            governed_block_cooldown_ms: 60_000,
            x402_max_unsettled_micro_usd: MicroUsd::new(effective_rolling),
            strict_audit: true,
        };
        Ok(Self {
            firewall_config: BuyerFirewallConfig {
                buyer_policy,
                economics_policy,
                require_bazaar_validation: false,
            },
            lock_store: Arc::new(InMemoryNonceLockStore::default()),
            signer: Arc::new(UnixSocketSigner::new(UnixSocketSignerConfig::new(
                signer_socket,
            ))),
        })
    }
}

impl X402PaymentExecutor for CoshellAirlockExecutor {
    fn settle_402_challenge(
        &self,
        req: &X402BuyerUnlockRequest,
        canonical_resource_url: &str,
        outbound_body: &[u8],
        payment_required_b64: &str,
        now_unix: i64,
        retry_sender: &(dyn Fn(&str) -> std::result::Result<X402RetryReply, String> + Send + Sync),
    ) -> std::result::Result<X402SettledReply, CartridgeClientError> {
        let mut fsm = BuyerSpendFsm::new(self.firewall_config.clone());
        let verdict = fsm
            .handle_402_challenge(
                &req.agent_id,
                &req.session_id,
                "POST",
                canonical_resource_url,
                outbound_body,
                payment_required_b64,
                &req.auth_nonce,
                now_unix,
                None,
                self.lock_store.as_ref(),
                self.signer.as_ref(),
                |proposal, buyer_walls| {
                    let closed: Vec<_> = buyer_walls.into_iter().filter(|w| w.closed).collect();
                    if !closed.is_empty() {
                        return Err(closed);
                    }
                    let receipt = hex::encode(Sha256::digest(
                        format!(
                            "aep29-coshell-admit:{}:{}:{}",
                            proposal.agent_id,
                            proposal.canonical_request_sha256,
                            proposal.proposed_micro_usd.raw()
                        )
                        .as_bytes(),
                    ));
                    Ok((now_unix, receipt))
                },
                |payment_signature_b64| {
                    let reply = retry_sender(payment_signature_b64)?;
                    Ok(RetryHttpReply {
                        status: reply.status,
                        content_type: reply.content_type,
                        body: reply.body,
                        payment_response_header: reply.payment_response_header,
                        extension_responses_header: reply.extension_responses_header,
                    })
                },
            )
            .map_err(|e| CartridgeClientError::SpendFirewallDenied {
                reason: e.to_string(),
                human_fallback_url: None,
            })?;
        match verdict {
            FirewallVerdict::Settled {
                status,
                body,
                settled_micro_usd,
                auth_nonce,
                ..
            } => Ok(X402SettledReply {
                status,
                body,
                settled_micro_usd: settled_micro_usd.raw(),
                auth_nonce,
            }),
            FirewallVerdict::HumanFallbackReturned {
                human_fallback_url,
                proposed_micro_usd,
                max_per_call_micro_usd,
                ..
            } => Err(CartridgeClientError::SpendFirewallDenied {
                reason: format!(
                    "proposed {} micro-USD exceeds per-call cap {} micro-USD (human fallback required)",
                    proposed_micro_usd.raw(),
                    max_per_call_micro_usd.raw()
                ),
                human_fallback_url: Some(human_fallback_url),
            }),
            FirewallVerdict::Denied { reason, .. }
            | FirewallVerdict::ReleasedDenied { reason, .. }
            | FirewallVerdict::UncertainReconcile { reason, .. } => {
                Err(CartridgeClientError::SpendFirewallDenied {
                    reason,
                    human_fallback_url: None,
                })
            }
        }
    }
}

/// Runs headless `aep-coshell unlock` or `aep-coshell renew` against Vending Mint (`https://api.fa.newlisbon.agency`),
/// supporting both Stripe activation codes and spend-firewall-gated x402 USDC autonomous unlocks/renewals.
#[allow(clippy::too_many_arguments)]
pub fn run_coshell_cartridge_unlock(
    state_root: &Path,
    sku_id: &str,
    api_url: Option<&str>,
    activation_code: Option<&str>,
    use_x402: bool,
    signer_socket: Option<&Path>,
    max_per_call_micro_usd: u128,
    rolling_24h_micro_usd: u128,
    trusted_issuer_pubkey_hex: Option<&str>,
    node_did: Option<&str>,
    allow_loopback_http: bool,
    is_renew: bool,
) -> Result<Value> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| CoshellError::InvalidInput(format!("tokio runtime failed: {e}")))?;
    let now_unix = now_unix_i64();
    let vault = CartridgeVault::new(state_root);
    let identity = vault
        .load_or_create_identity(node_did)
        .map_err(|e| CoshellError::PolicyDenied(e.to_string()))?;
    let stored = vault
        .load_credentials()
        .map_err(|e| CoshellError::PolicyDenied(e.to_string()))?;
    let effective_url = api_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| stored.as_ref().map(|c| c.api_base_url.clone()))
        .unwrap_or_else(|| String::from(DEFAULT_VENDING_MINT_URL));
    let mut issuers = stored
        .as_ref()
        .map(|c| c.trusted_issuer_public_keys_hex.clone())
        .unwrap_or_default();
    if let Some(pk) = trusted_issuer_pubkey_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !issuers.iter().any(|e| e.eq_ignore_ascii_case(pk)) {
            issuers.push(pk.to_string());
        }
    }

    let client = VendingMintClient::new(VendingMintClientConfig {
        base_url: effective_url.clone(),
        allow_loopback_http,
        ..VendingMintClientConfig::default()
    })
    .map_err(|e| CoshellError::PolicyDenied(e.to_string()))?;

    if use_x402 {
        let sock_path = signer_socket.ok_or_else(|| {
            CoshellError::PolicyDenied(format!(
                "{PAM_ENTITLEMENT_REQUIRED_CODE}: --x402 requires --signer-socket pointing to isolated host signer"
            ))
        })?;
        let executor: Arc<dyn X402PaymentExecutor> = Arc::new(
            CoshellAirlockExecutor::for_unix_socket(
                &effective_url,
                sock_path,
                max_per_call_micro_usd,
                rolling_24h_micro_usd,
            )
            .map_err(CoshellError::PolicyDenied)?,
        );
        let existing_licence = vault
            .load_bundle(sku_id)
            .ok()
            .flatten()
            .map(|b| b.licence_id);
        let nonce_seed = format!(
            "aep29-coshell-x402:{}:{}:{}:{}",
            identity.node_did, sku_id, now_unix, is_renew
        );
        let auth_nonce = format!("0x{}", hex::encode(Sha256::digest(nonce_seed.as_bytes())));
        let (bundle, _blob, outcome) = rt
            .block_on(client.unlock_download_and_persist_x402(
                &vault,
                &identity,
                &X402BuyerUnlockRequest {
                    agent_id: identity.node_did.clone(),
                    session_id: format!("coshell-cli-{now_unix}"),
                    cartridge_id: sku_id.to_string(),
                    existing_licence_id: existing_licence,
                    auth_nonce,
                    customer_email: None,
                },
                executor,
                &issuers,
                now_unix,
            ))
            .map_err(|e| CoshellError::PolicyDenied(e.to_string()))?;
        if !bundle.mint_public_key_hex.trim().is_empty()
            && !issuers
                .iter()
                .any(|k| k.eq_ignore_ascii_case(&bundle.mint_public_key_hex))
        {
            issuers.push(bundle.mint_public_key_hex.clone());
        }
        vault
            .save_credentials(&StoredVendingCredentials {
                api_base_url: effective_url,
                activation_code: stored.and_then(|c| c.activation_code),
                trusted_issuer_public_keys_hex: issuers,
            })
            .map_err(|e| CoshellError::PolicyDenied(e.to_string()))?;
        return Ok(json!({
            "ok": true,
            "mode": "x402",
            "action": if is_renew { "renew" } else { "unlock" },
            "renewed_in_place": outcome.response.renewed_in_place,
            "tx_hash": outcome.response.tx_hash,
            "licence_id": bundle.licence_id,
            "cartridge_id": bundle.cartridge_id,
            "seat_slot": bundle.seat_slot,
            "active_nodes": bundle.active_nodes,
            "max_active_nodes": bundle.max_active_nodes,
            "lease_expires_at": bundle.lease_expires_at,
            "node_did": identity.node_did,
        }));
    }

    let code = activation_code
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            stored
                .as_ref()
                .and_then(|c| c.activation_code.as_ref())
                .map(|c| c.as_str().to_string())
        })
        .ok_or_else(|| {
            CoshellError::PolicyDenied(format!(
                "{PAM_ENTITLEMENT_REQUIRED_CODE}: --activation-code or --x402 required for headless cartridge unlock"
            ))
        })?;

    let (bundle, _blob) = rt
        .block_on(client.unlock_download_and_persist_stripe(
            &vault, &identity, &code, sku_id, &issuers, now_unix,
        ))
        .map_err(|e| CoshellError::PolicyDenied(e.to_string()))?;

    if !bundle.mint_public_key_hex.trim().is_empty()
        && !issuers
            .iter()
            .any(|k| k.eq_ignore_ascii_case(&bundle.mint_public_key_hex))
    {
        issuers.push(bundle.mint_public_key_hex.clone());
    }
    vault
        .save_credentials(&StoredVendingCredentials {
            api_base_url: effective_url,
            activation_code: Some(ZeroizedSecretString::new(code)),
            trusted_issuer_public_keys_hex: issuers,
        })
        .map_err(|e| CoshellError::PolicyDenied(e.to_string()))?;

    Ok(json!({
        "ok": true,
        "mode": "stripe",
        "action": if is_renew { "renew" } else { "unlock" },
        "licence_id": bundle.licence_id,
        "cartridge_id": bundle.cartridge_id,
        "seat_slot": bundle.seat_slot,
        "active_nodes": bundle.active_nodes,
        "max_active_nodes": bundle.max_active_nodes,
        "lease_expires_at": bundle.lease_expires_at,
        "node_did": identity.node_did,
    }))
}

/// Runs headless `aep-coshell seats` (`GET /v1/seats` or `POST /v1/seats/revoke`).
pub fn run_coshell_cartridge_seats(
    state_root: &Path,
    api_url: Option<&str>,
    activation_code: Option<&str>,
    revoke_node_did: Option<&str>,
    reason: Option<&str>,
    allow_loopback_http: bool,
) -> Result<Value> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| CoshellError::InvalidInput(format!("tokio runtime failed: {e}")))?;
    let vault = CartridgeVault::new(state_root);
    let stored = vault
        .load_credentials()
        .map_err(|e| CoshellError::PolicyDenied(e.to_string()))?;
    let effective_url = api_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| stored.as_ref().map(|c| c.api_base_url.clone()))
        .unwrap_or_else(|| String::from(DEFAULT_VENDING_MINT_URL));
    let code = activation_code
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            stored
                .as_ref()
                .and_then(|c| c.activation_code.as_ref())
                .map(|c| c.as_str().to_string())
        })
        .ok_or_else(|| {
            CoshellError::InvalidInput(String::from(
                "missing --activation-code or stored vault credentials",
            ))
        })?;
    let client = VendingMintClient::new(VendingMintClientConfig {
        base_url: effective_url,
        allow_loopback_http,
        ..VendingMintClientConfig::default()
    })
    .map_err(|e| CoshellError::PolicyDenied(e.to_string()))?;

    if let Some(node_did) = revoke_node_did.map(str::trim).filter(|s| !s.is_empty()) {
        let out = rt
            .block_on(client.revoke_seat(&code, node_did, reason))
            .map_err(|e| CoshellError::PolicyDenied(e.to_string()))?;
        return serde_json::to_value(&out).map_err(Into::into);
    }
    let out = rt
        .block_on(client.list_seats(&code))
        .map_err(|e| CoshellError::PolicyDenied(e.to_string()))?;
    serde_json::to_value(&out).map_err(Into::into)
}

/// Returns local headless cartridge entitlement status under `state_root` without Baseplate.
pub fn run_coshell_cartridge_status(state_root: &Path) -> Result<Value> {
    let now_unix = now_unix_i64();
    let vault = CartridgeVault::new(state_root);
    let identity = vault
        .load_or_create_identity(None)
        .map_err(|e| CoshellError::PolicyDenied(e.to_string()))?;
    let creds = vault
        .load_credentials()
        .map_err(|e| CoshellError::PolicyDenied(e.to_string()))?;
    let crl = vault.load_revocations().ok().flatten();
    let pam_bundle = vault.load_bundle(FA_PAM_SKU).ok().flatten();
    let entitled = match (&pam_bundle, &creds) {
        (Some(bundle), Some(c)) => aep_cartridge_dock::verify_vending_biscuit_v2_offline(
            &bundle.biscuit_lease,
            &c.trusted_issuer_public_keys_hex,
            &identity.node_did,
            &bundle.cartridge_id,
            now_unix,
            crl.as_ref(),
            PAM_ENTITLEMENT_REQUIRED_CODE,
        )
        .is_ok(),
        _ => false,
    };
    Ok(json!({
        "ok": true,
        "headless": true,
        "node_did": identity.node_did,
        "sku_id": FA_PAM_SKU,
        "entitled": entitled,
        "crl_epoch": crl.as_ref().map(|c| c.revocation_epoch).unwrap_or(0),
        "licence_id": pam_bundle.as_ref().map(|b| b.licence_id.clone()),
        "lease_expires_at": pam_bundle.as_ref().map(|b| b.lease_expires_at),
        "error_code": if entitled { Value::Null } else { Value::String(String::from(PAM_ENTITLEMENT_REQUIRED_CODE)) },
    }))
}
