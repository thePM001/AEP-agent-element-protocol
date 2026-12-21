//! Live headless AEP 2.9 Cartridge Dock runtime, background 30-day lease renewal
//! scheduler wiring and CLI subcommand handlers (`unlock`, `renew`, `seats`, `status`)
//! operating without Baseplate.

#![forbid(unsafe_code)]

use aep_cartridge_dock::{
    CartridgeClientError, CartridgeDock, CartridgeDockError, CartridgeRenewalScheduler,
    CartridgeVault, DockPamRequest, DockPamResponse, NodeCartridgeIdentity, RenewalAuthMode,
    RenewalSchedulerConfig, StoredVendingCredentials, VendingMintClient, VendingMintClientConfig,
    WasmtimePamLimits, X402BuyerUnlockRequest, X402PaymentExecutor, X402RetryReply,
    X402SettledReply, ZeroizedSecretString, DEFAULT_POLL_INTERVAL_SECS,
    DEFAULT_RENEW_BEFORE_EXPIRY_SECS, DEFAULT_VENDING_MINT_URL, FA_PAM_SKU,
    PAM_ENTITLEMENT_REQUIRED_CODE,
};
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
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Default x402 buyer auto-renewal per-call spend ceiling ($15.00 = 15,000,000 micro-USD).
pub const DEFAULT_X402_MAX_PER_CALL_MICRO_USD: u128 = 15_000_000;
/// Default x402 buyer auto-renewal rolling 24h budget ceiling ($25.00 = 25,000,000 micro-USD).
pub const DEFAULT_X402_ROLLING_24H_MICRO_USD: u128 = 25_000_000;

fn extract_host_lowercase(api_url: &str) -> Result<String, String> {
    let trimmed = api_url.trim();
    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .ok_or_else(|| format!("invalid api_url '{trimmed}': missing scheme"))?;
    let authority = after_scheme.split('/').next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err(format!("invalid api_url '{trimmed}': missing host"));
    }
    Ok(host.to_ascii_lowercase())
}

/// Builds a canonical Layer 2+ buyer-side `BuyerFirewallConfig` enforcing per-call and rolling 24h caps.
pub fn build_buyer_firewall_config(
    api_url: &str,
    max_per_call_micro_usd: u128,
    rolling_24h_micro_usd: u128,
) -> Result<BuyerFirewallConfig, String> {
    let host = extract_host_lowercase(api_url)?;
    let mut allowed_hosts = vec![String::from("api.fa.newlisbon.agency")];
    let is_loopback = host == "127.0.0.1" || host == "localhost" || host == "::1";
    if !is_loopback && !allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(&host)) {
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
    Ok(BuyerFirewallConfig {
        buyer_policy,
        economics_policy,
        require_bazaar_validation: false,
    })
}

/// Layer 3 buyer-side `aep-x402-airlock` executor bridging `BuyerSpendFsm` and isolated host
/// payment signing into Layer 0 [`aep_cartridge_dock::VendingMintClient`].
pub struct AirlockX402Executor {
    firewall_config: BuyerFirewallConfig,
    lock_store: Arc<dyn NonceLockStore>,
    signer: Arc<dyn IsolatedPaymentSigner>,
}

impl AirlockX402Executor {
    pub fn new(
        firewall_config: BuyerFirewallConfig,
        lock_store: Arc<dyn NonceLockStore>,
        signer: Arc<dyn IsolatedPaymentSigner>,
    ) -> Self {
        Self {
            firewall_config,
            lock_store,
            signer,
        }
    }

    pub fn for_unix_socket(
        api_url: &str,
        signer_socket: &Path,
        max_per_call_micro_usd: u128,
        rolling_24h_micro_usd: u128,
    ) -> Result<Self, String> {
        let firewall_config =
            build_buyer_firewall_config(api_url, max_per_call_micro_usd, rolling_24h_micro_usd)?;
        let lock_store: Arc<dyn NonceLockStore> = Arc::new(InMemoryNonceLockStore::default());
        let signer: Arc<dyn IsolatedPaymentSigner> = Arc::new(UnixSocketSigner::new(
            UnixSocketSignerConfig::new(signer_socket),
        ));
        Ok(Self::new(firewall_config, lock_store, signer))
    }
}

impl X402PaymentExecutor for AirlockX402Executor {
    fn settle_402_challenge(
        &self,
        req: &X402BuyerUnlockRequest,
        canonical_resource_url: &str,
        outbound_body: &[u8],
        payment_required_b64: &str,
        now_unix: i64,
        retry_sender: &(dyn Fn(&str) -> Result<X402RetryReply, String> + Send + Sync),
    ) -> Result<X402SettledReply, CartridgeClientError> {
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
                            "aep29-headless-admit:{}:{}:{}",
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

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Live headless Cartridge Dock runtime instantiated directly inside `aep-base-node --daemon`
/// without Baseplate.
pub struct LiveCartridgeRuntime {
    vault: CartridgeVault,
    identity: Arc<NodeCartridgeIdentity>,
    dock: Arc<Mutex<CartridgeDock>>,
    api_base_url: String,
    trusted_issuers: Vec<String>,
    activation_code: Option<ZeroizedSecretString>,
    x402_signer_socket: Option<PathBuf>,
    x402_max_per_call_micro_usd: u128,
    x402_rolling_24h_micro_usd: u128,
    allow_loopback_http: bool,
    wasm_limits: WasmtimePamLimits,
}

impl LiveCartridgeRuntime {
    /// Initializes the live Cartridge Dock from `<data_dir>/cartridges`, verifies any stored
    /// signed CRL snapshot and mounts any valid encrypted PAM `.aep-cart` bundle strictly in RAM
    /// into [`aep_cartridge_dock::WasmtimePamCartridge`].
    pub fn load(data_dir: &Path, now_unix: i64) -> Result<Self, String> {
        let vault = CartridgeVault::new(data_dir);
        let preferred_did = std::env::var("AEP_NODE_DID").ok();
        let identity = Arc::new(
            vault
                .load_or_create_identity(preferred_did.as_deref())
                .map_err(|e| e.to_string())?,
        );
        let creds = vault.load_credentials().map_err(|e| e.to_string())?;
        let api_base_url = std::env::var("AEP_FA_API_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| creds.as_ref().map(|c| c.api_base_url.clone()))
            .unwrap_or_else(|| String::from(DEFAULT_VENDING_MINT_URL));
        let mut trusted_issuers = creds
            .as_ref()
            .map(|c| c.trusted_issuer_public_keys_hex.clone())
            .unwrap_or_default();
        if let Ok(env_pk) = std::env::var("AEP_FA_ISSUER_PUBKEY_HEX") {
            for pk in env_pk.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if !trusted_issuers.iter().any(|e| e.eq_ignore_ascii_case(pk)) {
                    trusted_issuers.push(pk.to_string());
                }
            }
        }
        let activation_code = std::env::var("AEP_FA_ACTIVATION_CODE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(ZeroizedSecretString::new)
            .or_else(|| creds.and_then(|c| c.activation_code));
        let x402_signer_socket = std::env::var("AEP_FA_X402_SIGNER_SOCKET")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        let x402_max_per_call_micro_usd = std::env::var("AEP_FA_X402_MAX_PER_CALL_MICRO_USD")
            .ok()
            .and_then(|v| v.trim().parse::<u128>().ok())
            .unwrap_or(DEFAULT_X402_MAX_PER_CALL_MICRO_USD);
        let x402_rolling_24h_micro_usd = std::env::var("AEP_FA_X402_ROLLING_24H_MICRO_USD")
            .ok()
            .and_then(|v| v.trim().parse::<u128>().ok())
            .unwrap_or(DEFAULT_X402_ROLLING_24H_MICRO_USD);

        let allow_loopback_http = matches!(
            std::env::var("AEP_FA_ALLOW_LOOPBACK_HTTP")
                .ok()
                .as_deref()
                .map(str::trim),
            Some("1" | "true")
        );

        let mut dock = CartridgeDock::new(identity.node_did.clone()).with_fa_commercial_skus();
        for pk in &trusted_issuers {
            dock.add_trusted_issuer(pk.clone());
        }
        let stored_crl = vault.load_revocations().ok().flatten();
        if let Some(ref crl) = stored_crl {
            dock.apply_revocation_snapshot(crl);
        }
        let dock_arc = Arc::new(Mutex::new(dock));
        let wasm_limits = WasmtimePamLimits::default();

        // Best-effort mount of stored encrypted PAM cartridge strictly in RAM; any expired,
        // revoked, tampered or missing bundle leaves the slot cleanly unmounted (DENY on miss).
        if let Ok(Some(bundle)) = vault.load_bundle(FA_PAM_SKU) {
            if let Ok(Some(blob)) = vault.load_encrypted_blob(FA_PAM_SKU) {
                let mut issuers = trusted_issuers.clone();
                if issuers.is_empty() && !bundle.mint_public_key_hex.trim().is_empty() {
                    issuers.push(bundle.mint_public_key_hex.clone());
                }
                let _ = CartridgeRenewalScheduler::mount_bundle_into_dock(
                    &dock_arc,
                    &identity,
                    &bundle,
                    &blob,
                    &issuers,
                    stored_crl.as_ref(),
                    wasm_limits,
                    now_unix,
                );
            }
        }

        Ok(Self {
            vault,
            identity,
            dock: dock_arc,
            api_base_url,
            trusted_issuers,
            activation_code,
            x402_signer_socket,
            x402_max_per_call_micro_usd,
            x402_rolling_24h_micro_usd,
            allow_loopback_http,
            wasm_limits,
        })
    }

    pub fn node_did(&self) -> &str {
        &self.identity.node_did
    }

    pub fn dock(&self) -> Arc<Mutex<CartridgeDock>> {
        Arc::clone(&self.dock)
    }

    pub fn vault(&self) -> &CartridgeVault {
        &self.vault
    }

    /// Invokes a live PAM verb through the mounted Wasmtime PAM cartridge (`DENY on miss`
    /// returning `aep.pam.entitlement_required` when unlicensed, expired, revoked or DID-mismatched).
    pub fn invoke_pam(
        &self,
        req: &DockPamRequest,
        now_unix: i64,
    ) -> Result<DockPamResponse, CartridgeDockError> {
        let mut guard = self.dock.lock().map_err(|_| {
            CartridgeDockError::pam_entitlement_required("cartridge dock mutex poisoned")
        })?;
        guard.invoke_pam(req, now_unix)
    }

    /// Deterministic JSON status view for `GET /v1/cartridges/status` and `aep-base-node status`.
    pub fn status_json(&self, now_unix: i64) -> Value {
        let (slots, crl_epoch) = match self.dock.lock() {
            Ok(guard) => (guard.status_summary(now_unix), guard.revocation_epoch()),
            Err(_) => (Vec::new(), 0),
        };
        let stored_pam = self.vault.load_bundle(FA_PAM_SKU).ok().flatten();
        json!({
            "ok": true,
            "headless": true,
            "baseplate_required": false,
            "node_did": self.identity.node_did,
            "api_base_url": self.api_base_url,
            "crl_epoch": crl_epoch,
            "has_stored_activation_code": self.activation_code.is_some(),
            "stored_pam_licence_id": stored_pam.as_ref().map(|b| b.licence_id.clone()),
            "stored_pam_expires_at": stored_pam.as_ref().map(|b| b.lease_expires_at),
            "stored_pam_billing_channel": stored_pam.as_ref().map(|b| b.billing_channel.clone()),
            "slots": slots,
        })
    }

    /// Spawns the bounded background 30-day lease renewal and CRL polling scheduler inside
    /// `aep-base-node --daemon` whenever credentials or an active bundle exist.
    pub fn spawn_background_renewal(
        &self,
        poll_interval_secs: Option<u64>,
        renew_before_expiry_secs: Option<i64>,
    ) -> Option<(watch::Sender<bool>, JoinHandle<()>)> {
        let auth_mode = if let Some(ref code) = self.activation_code {
            RenewalAuthMode::StripeActivationCode(code.clone())
        } else if let Some(ref signer_sock) = self.x402_signer_socket {
            let executor = AirlockX402Executor::for_unix_socket(
                &self.api_base_url,
                signer_sock,
                self.x402_max_per_call_micro_usd,
                self.x402_rolling_24h_micro_usd,
            )
            .ok()?;
            RenewalAuthMode::X402BuyerAutoRenew {
                agent_id: self.identity.node_did.clone(),
                session_id: format!("daemon-auto-renew-{}", current_unix_secs()),
                executor: Arc::new(executor),
                customer_email: None,
            }
        } else {
            RenewalAuthMode::OfflineOnly
        };
        let client = VendingMintClient::new(VendingMintClientConfig {
            base_url: self.api_base_url.clone(),
            allow_loopback_http: self.allow_loopback_http,
            ..VendingMintClientConfig::default()
        })
        .ok()?;
        let mut sched_cfg =
            RenewalSchedulerConfig::for_pam(self.trusted_issuers.clone(), auth_mode);
        sched_cfg.wasm_limits = self.wasm_limits;
        sched_cfg.poll_interval = Duration::from_secs(
            poll_interval_secs
                .unwrap_or(DEFAULT_POLL_INTERVAL_SECS)
                .max(1),
        );
        sched_cfg.renew_before_expiry_secs =
            renew_before_expiry_secs.unwrap_or(DEFAULT_RENEW_BEFORE_EXPIRY_SECS);
        let scheduler = Arc::new(CartridgeRenewalScheduler::new(
            client,
            self.vault.clone(),
            Arc::clone(&self.identity),
            Arc::clone(&self.dock),
            sched_cfg,
        ));
        let (tx, rx) = watch::channel(false);
        let handle = scheduler.spawn_background(rx);
        Some((tx, handle))
    }
}

/// CLI options for headless cartridge unlock / renew / seats / status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeadlessUnlockOptions {
    pub data_dir: PathBuf,
    pub sku_id: String,
    pub api_url: String,
    pub activation_code: Option<String>,
    pub use_x402: bool,
    pub signer_socket: Option<PathBuf>,
    pub max_per_call_micro_usd: u128,
    pub rolling_24h_micro_usd: u128,
    pub trusted_issuer_pubkey_hex: Option<String>,
    pub node_did: Option<String>,
    pub allow_loopback_http: bool,
}

/// Executes headless `unlock` or `renew` talking to `https://api.fa.newlisbon.agency` (Stripe
/// activation code or buyer-side x402 USDC gated by `aep-x402-airlock` spend firewall) and
/// persists the verified 30-day Biscuit lease + encrypted `NLACART2` cartridge atomically via `O_NOFOLLOW`.
pub async fn cli_unlock_or_renew(
    opts: &HeadlessUnlockOptions,
    is_renew: bool,
) -> Result<Value, String> {
    let now_unix = current_unix_secs();
    let vault = CartridgeVault::new(&opts.data_dir);
    let identity = Arc::new(
        vault
            .load_or_create_identity(opts.node_did.as_deref())
            .map_err(|e| e.to_string())?,
    );
    let stored_creds = vault.load_credentials().map_err(|e| e.to_string())?;
    let mut issuers = stored_creds
        .as_ref()
        .map(|c| c.trusted_issuer_public_keys_hex.clone())
        .unwrap_or_default();
    if let Some(ref pk) = opts.trusted_issuer_pubkey_hex {
        let t = pk.trim();
        if !t.is_empty() && !issuers.iter().any(|e| e.eq_ignore_ascii_case(t)) {
            issuers.push(t.to_string());
        }
    }

    let client = VendingMintClient::new(VendingMintClientConfig {
        base_url: opts.api_url.clone(),
        allow_loopback_http: opts.allow_loopback_http,
        ..VendingMintClientConfig::default()
    })
    .map_err(|e| e.to_string())?;

    if opts.use_x402 {
        let signer_path = opts.signer_socket.as_ref().ok_or_else(|| {
            format!(
                "{PAM_ENTITLEMENT_REQUIRED_CODE}: --x402 requires --signer-socket pointing to isolated host SO_PEERCRED signer"
            )
        })?;
        let executor: Arc<dyn X402PaymentExecutor> =
            Arc::new(AirlockX402Executor::for_unix_socket(
                &opts.api_url,
                signer_path,
                opts.max_per_call_micro_usd,
                opts.rolling_24h_micro_usd,
            )?);
        let existing_licence = vault
            .load_bundle(&opts.sku_id)
            .ok()
            .flatten()
            .map(|b| b.licence_id);
        let nonce_seed = format!(
            "aep29-cli-x402:{}:{}:{}:{}",
            identity.node_did, opts.sku_id, now_unix, is_renew
        );
        let auth_nonce = format!(
            "0x{}",
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(
                nonce_seed.as_bytes()
            ))
        );
        let (bundle, _blob, outcome) = client
            .unlock_download_and_persist_x402(
                &vault,
                &identity,
                &X402BuyerUnlockRequest {
                    agent_id: identity.node_did.clone(),
                    session_id: format!("headless-cli-{now_unix}"),
                    cartridge_id: opts.sku_id.clone(),
                    existing_licence_id: existing_licence,
                    auth_nonce,
                    customer_email: None,
                },
                executor,
                &issuers,
                now_unix,
            )
            .await
            .map_err(|e| e.to_string())?;
        if !bundle.mint_public_key_hex.trim().is_empty()
            && !issuers
                .iter()
                .any(|k| k.eq_ignore_ascii_case(&bundle.mint_public_key_hex))
        {
            issuers.push(bundle.mint_public_key_hex.clone());
        }
        vault
            .save_credentials(&StoredVendingCredentials {
                api_base_url: opts.api_url.clone(),
                activation_code: stored_creds.and_then(|c| c.activation_code),
                trusted_issuer_public_keys_hex: issuers,
            })
            .map_err(|e| e.to_string())?;
        return Ok(json!({
            "ok": true,
            "mode": "x402",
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

    let code = opts
        .activation_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            stored_creds
                .as_ref()
                .and_then(|c| c.activation_code.as_ref())
                .map(|s| s.as_str().to_string())
        })
        .ok_or_else(|| {
            format!(
                "{PAM_ENTITLEMENT_REQUIRED_CODE}: --activation-code or --x402 required for headless cartridge unlock"
            )
        })?;

    if !issuers.is_empty() {
        let min_epoch = vault
            .load_revocations()
            .ok()
            .flatten()
            .map(|c| c.revocation_epoch)
            .unwrap_or(0);
        if let Ok(crl) = client.fetch_signed_revocations(&issuers, min_epoch).await {
            let _ = vault.save_revocations(&crl, &issuers);
        }
    }

    let (bundle, _blob) = client
        .unlock_download_and_persist_stripe(
            &vault,
            &identity,
            &code,
            &opts.sku_id,
            &issuers,
            now_unix,
        )
        .await
        .map_err(|e| e.to_string())?;

    if !bundle.mint_public_key_hex.trim().is_empty()
        && !issuers
            .iter()
            .any(|k| k.eq_ignore_ascii_case(&bundle.mint_public_key_hex))
    {
        issuers.push(bundle.mint_public_key_hex.clone());
    }
    vault
        .save_credentials(&StoredVendingCredentials {
            api_base_url: opts.api_url.clone(),
            activation_code: Some(ZeroizedSecretString::new(code)),
            trusted_issuer_public_keys_hex: issuers,
        })
        .map_err(|e| e.to_string())?;

    Ok(json!({
        "ok": true,
        "mode": "stripe",
        "action": if is_renew { "renew" } else { "unlock" },
        "licence_id": bundle.licence_id,
        "cartridge_id": bundle.cartridge_id,
        "version": bundle.version,
        "epoch_id": bundle.epoch_id,
        "seat_slot": bundle.seat_slot,
        "active_nodes": bundle.active_nodes,
        "max_active_nodes": bundle.max_active_nodes,
        "lease_expires_at": bundle.lease_expires_at,
        "node_did": identity.node_did,
    }))
}

/// Executes headless `seats` (`GET /v1/seats` or `POST /v1/seats/revoke`).
pub async fn cli_seats(
    data_dir: &Path,
    api_url: &str,
    activation_code: Option<&str>,
    revoke_node_did: Option<&str>,
    reason: Option<&str>,
    allow_loopback_http: bool,
) -> Result<Value, String> {
    let vault = CartridgeVault::new(data_dir);
    let stored = vault.load_credentials().map_err(|e| e.to_string())?;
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
            String::from(
                "activation code required via --activation-code or stored vault credentials",
            )
        })?;
    let client = VendingMintClient::new(VendingMintClientConfig {
        base_url: api_url.to_string(),
        allow_loopback_http,
        ..VendingMintClientConfig::default()
    })
    .map_err(|e| e.to_string())?;

    if let Some(node_did) = revoke_node_did.map(str::trim).filter(|s| !s.is_empty()) {
        let revoked = client
            .revoke_seat(&code, node_did, reason)
            .await
            .map_err(|e| e.to_string())?;
        return serde_json::to_value(&revoked).map_err(|e| e.to_string());
    }
    let seats = client.list_seats(&code).await.map_err(|e| e.to_string())?;
    serde_json::to_value(&seats).map_err(|e| e.to_string())
}

/// Executes headless `status` inspecting the local live Cartridge Dock + vault leases.
pub fn cli_status(data_dir: &Path) -> Result<Value, String> {
    let now_unix = current_unix_secs();
    let rt = LiveCartridgeRuntime::load(data_dir, now_unix)?;
    Ok(rt.status_json(now_unix))
}
