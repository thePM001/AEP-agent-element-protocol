//! Bounded background 30-day offline lease renewal scheduler for headless AEP 2.9 Base Nodes.
//!
//! Periodically:
//! 1. Polls `GET /v1/revocations`, verifies the ML-DSA-65 CRL signature and monotonic epoch,
//!    atomically persists the revocation snapshot (`O_NOFOLLOW`) and immediately revokes any
//!    mounted lease whose licence, node DID or lease ID appears in the CRL.
//! 2. Checks remaining TTL on the mounted 30-day Biscuit v2 lease and proactively refreshes it
//!    prior to expiry via either:
//!    - stored Stripe activation code (`POST /v1/unlock`), or
//!    - buyer-side x402 USDC in-place auto-renewal (`POST /v1/x402/unlock`) strictly gated by
//!      `aep-x402-airlock` spend firewall and rolling 24h caps.
//! 3. Unseals any updated encrypted `NLACART2` cartridge strictly in RAM into [`WasmtimePamCartridge`]
//!    and remounts the live [`CartridgeDock`] without Baseplate.
//! 4. Returns deterministic `aep.pam.entitlement_required` on revocation, expiry or spend-cap refusal.

#![forbid(unsafe_code)]

use crate::client::{
    CartridgeClientError, VendingMintClient, X402BuyerUnlockRequest, X402PaymentExecutor,
};
use crate::vault::{
    verify_vending_biscuit_v2_offline, CartridgeVault, NodeCartridgeIdentity,
    SignedRevocationSnapshot, StoredCartridgeBundle, ZeroizedSecretString,
};
use crate::wasm_pam::{WasmtimePamCartridge, WasmtimePamLimits};
use crate::{CartridgeDock, CartridgeDockError, FA_PAM_SKU, PAM_ENTITLEMENT_REQUIRED_CODE};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Default renewal lead window before 30-day Biscuit lease expiry (5 days = 432,000 s).
pub const DEFAULT_RENEW_BEFORE_EXPIRY_SECS: i64 = 5 * 24 * 60 * 60;
/// Default background revocation + renewal poll cadence (15 minutes = 900 s).
pub const DEFAULT_POLL_INTERVAL_SECS: u64 = 900;

/// Configured payment/renewal rail for automatic 30-day lease refresh.
#[derive(Clone)]
pub enum RenewalAuthMode {
    /// Refresh via stored Stripe activation code (`POST /v1/unlock`).
    StripeActivationCode(ZeroizedSecretString),
    /// Refresh via autonomous buyer-side x402 USDC spend-firewall renewal (`POST /v1/x402/unlock`).
    X402BuyerAutoRenew {
        agent_id: String,
        session_id: String,
        executor: Arc<dyn X402PaymentExecutor>,
        customer_email: Option<String>,
    },
    /// Offline-only mode: verifies CRL + local lease without attempting network renewal.
    OfflineOnly,
}

/// Configuration for [`CartridgeRenewalScheduler`].
#[derive(Clone)]
pub struct RenewalSchedulerConfig {
    pub sku_id: String,
    pub renew_before_expiry_secs: i64,
    pub poll_interval: Duration,
    pub trusted_issuer_public_keys_hex: Vec<String>,
    pub wasm_limits: WasmtimePamLimits,
    pub auth_mode: RenewalAuthMode,
}

impl RenewalSchedulerConfig {
    pub fn for_pam(
        trusted_issuer_public_keys_hex: Vec<String>,
        auth_mode: RenewalAuthMode,
    ) -> Self {
        Self {
            sku_id: String::from(FA_PAM_SKU),
            renew_before_expiry_secs: DEFAULT_RENEW_BEFORE_EXPIRY_SECS,
            poll_interval: Duration::from_secs(DEFAULT_POLL_INTERVAL_SECS),
            trusted_issuer_public_keys_hex,
            wasm_limits: WasmtimePamLimits::default(),
            auth_mode,
        }
    }
}

/// Deterministic outcome reported by one tick of [`CartridgeRenewalScheduler`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewalTickReport {
    pub sku_id: String,
    pub now_unix: i64,
    pub crl_epoch: u64,
    pub action: String,
    pub entitled: bool,
    pub licence_id: Option<String>,
    pub lease_expires_at: Option<i64>,
    pub error_code: Option<String>,
    pub detail: Option<String>,
}

/// Bounded background scheduler keeping a live [`CartridgeDock`] synchronized with Vending Mint
/// CRLs and 30-day offline ML-DSA-65 Biscuit v2 leases.
pub struct CartridgeRenewalScheduler {
    client: VendingMintClient,
    vault: CartridgeVault,
    identity: Arc<NodeCartridgeIdentity>,
    dock: Arc<Mutex<CartridgeDock>>,
    config: RenewalSchedulerConfig,
    nonce_counter: std::sync::atomic::AtomicU64,
}

impl CartridgeRenewalScheduler {
    pub fn new(
        client: VendingMintClient,
        vault: CartridgeVault,
        identity: Arc<NodeCartridgeIdentity>,
        dock: Arc<Mutex<CartridgeDock>>,
        config: RenewalSchedulerConfig,
    ) -> Self {
        Self {
            client,
            vault,
            identity,
            dock,
            config,
            nonce_counter: std::sync::atomic::AtomicU64::new(1),
        }
    }

    /// Mounts a stored bundle + encrypted `NLACART2` blob from `vault` into `dock` strictly after
    /// verifying the ML-DSA-65 Biscuit v2 lease and optional CRL snapshot (`DENY on miss`).
    #[allow(clippy::too_many_arguments)]
    pub fn mount_bundle_into_dock(
        dock: &Arc<Mutex<CartridgeDock>>,
        identity: &NodeCartridgeIdentity,
        bundle: &StoredCartridgeBundle,
        encrypted_blob: &[u8],
        trusted_issuer_public_keys_hex: &[String],
        crl: Option<&SignedRevocationSnapshot>,
        limits: WasmtimePamLimits,
        now_unix: i64,
    ) -> Result<(), CartridgeDockError> {
        let verified_token = verify_vending_biscuit_v2_offline(
            &bundle.biscuit_lease,
            trusted_issuer_public_keys_hex,
            &identity.node_did,
            &bundle.cartridge_id,
            now_unix,
            crl,
            PAM_ENTITLEMENT_REQUIRED_CODE,
        )?;
        let forensic_bytes = B64_STD
            .decode(bundle.forensic_table_b64.trim().as_bytes())
            .map_err(|_| {
                CartridgeDockError::pam_entitlement_required("malformed forensic_table_b64")
            })?;
        let mint_pk = hex::decode(bundle.mint_public_key_hex.trim()).map_err(|_| {
            CartridgeDockError::pam_entitlement_required("malformed mint_public_key_hex")
        })?;
        if !trusted_issuer_public_keys_hex.iter().any(|k| {
            k.trim()
                .eq_ignore_ascii_case(bundle.mint_public_key_hex.trim())
        }) {
            return Err(CartridgeDockError::pam_entitlement_required(
                "bundle mint_public_key_hex is not pinned in trusted issuer keys",
            ));
        }

        let kem = identity.kem_keypair();
        let cartridge = WasmtimePamCartridge::from_encrypted_cart(
            bundle.cartridge_id.clone(),
            encrypted_blob,
            &bundle.wrapped_mck,
            &kem,
            &mint_pk,
            &identity.node_did,
            &verified_token.authority.licence_id,
            &forensic_bytes,
            limits,
        )?;

        let mut guard = dock.lock().map_err(|_| {
            CartridgeDockError::pam_entitlement_required("cartridge dock mutex poisoned")
        })?;
        for pk in trusted_issuer_public_keys_hex {
            guard.add_trusted_issuer(pk.clone());
        }
        guard.set_pam_sku(bundle.cartridge_id.clone());
        if let Some(snapshot) = crl {
            guard.apply_revocation_snapshot(snapshot);
        }
        guard.mount_pam_vending_v2(
            bundle.biscuit_lease.clone(),
            verified_token,
            Box::new(cartridge),
        );
        let _ = guard.verify_pam_entitlement(now_unix)?;
        Ok(())
    }

    fn next_x402_nonce(&self, now_unix: i64) -> String {
        let seq = self
            .nonce_counter
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let digest = sha2::Sha256::digest(
            format!(
                "aep29-auto-renew:{}:{}:{}:{}",
                self.identity.node_did, self.config.sku_id, now_unix, seq
            )
            .as_bytes(),
        );
        format!("0x{}", hex::encode(digest))
    }

    /// Executes one bounded CRL poll + lease expiry check + optional renewal cycle.
    pub async fn tick_once(&self, now_unix: i64) -> Result<RenewalTickReport, CartridgeDockError> {
        let local_crl = self.vault.load_revocations()?;
        let min_epoch = local_crl.as_ref().map(|c| c.revocation_epoch).unwrap_or(0);

        // 1. Poll signed CRL from GET /v1/revocations (when not OfflineOnly).
        let active_crl = if matches!(self.config.auth_mode, RenewalAuthMode::OfflineOnly) {
            local_crl
        } else {
            match self
                .client
                .fetch_signed_revocations(&self.config.trusted_issuer_public_keys_hex, min_epoch)
                .await
            {
                Ok(fresh) => {
                    self.vault
                        .save_revocations(&fresh, &self.config.trusted_issuer_public_keys_hex)?;
                    Some(fresh)
                }
                Err(_) => local_crl,
            }
        };

        let crl_epoch = active_crl.as_ref().map(|c| c.revocation_epoch).unwrap_or(0);
        if let Some(ref snapshot) = active_crl {
            if let Ok(mut guard) = self.dock.lock() {
                guard.apply_revocation_snapshot(snapshot);
            }
        }

        // 2. Inspect stored bundle and check revocation / TTL.
        let stored_bundle = self.vault.load_bundle(&self.config.sku_id)?;
        if let Some(ref bundle) = stored_bundle {
            if let Some(ref crl) = active_crl {
                if crl.is_revoked(&bundle.licence_id, &self.identity.node_did, None) {
                    if let Ok(mut guard) = self.dock.lock() {
                        guard.revoke_mounted_pam_lease();
                    }
                    return Err(CartridgeDockError::pam_entitlement_required(format!(
                        "licence '{}' or node '{}' revoked in signed CRL epoch {crl_epoch}",
                        bundle.licence_id, self.identity.node_did
                    )));
                }
            }
        }

        let needs_refresh = match stored_bundle {
            None => true,
            Some(ref b) => {
                b.lease_expires_at.saturating_sub(now_unix) <= self.config.renew_before_expiry_secs
            }
        };

        if !needs_refresh {
            if let Some(ref bundle) = stored_bundle {
                // Ensure mounted if dock was empty on startup
                let already_mounted = self
                    .dock
                    .lock()
                    .map(|g| g.verify_pam_entitlement(now_unix).is_ok())
                    .unwrap_or(false);
                if !already_mounted {
                    if let Some(blob) = self.vault.load_encrypted_blob(&bundle.cartridge_id)? {
                        Self::mount_bundle_into_dock(
                            &self.dock,
                            &self.identity,
                            bundle,
                            &blob,
                            &self.config.trusted_issuer_public_keys_hex,
                            active_crl.as_ref(),
                            self.config.wasm_limits,
                            now_unix,
                        )?;
                    }
                }
                return Ok(RenewalTickReport {
                    sku_id: self.config.sku_id.clone(),
                    now_unix,
                    crl_epoch,
                    action: String::from("healthy_no_renewal_needed"),
                    entitled: true,
                    licence_id: Some(bundle.licence_id.clone()),
                    lease_expires_at: Some(bundle.lease_expires_at),
                    error_code: None,
                    detail: None,
                });
            }
        }

        // 3. Perform renewal via Stripe activation code or spend-firewall-gated x402 USDC.
        let (new_bundle, encrypted_blob, action_label) = match &self.config.auth_mode {
            RenewalAuthMode::StripeActivationCode(code) => {
                let (bundle, blob) = self
                    .client
                    .unlock_download_and_persist_stripe(
                        &self.vault,
                        &self.identity,
                        code.as_str(),
                        &self.config.sku_id,
                        &self.config.trusted_issuer_public_keys_hex,
                        now_unix,
                    )
                    .await
                    .map_err(|e| self.handle_renewal_failure(e, now_unix))?;
                (bundle, blob, "renewed_via_stripe")
            }
            RenewalAuthMode::X402BuyerAutoRenew {
                agent_id,
                session_id,
                executor,
                customer_email,
            } => {
                let existing_licence_id = stored_bundle.as_ref().map(|b| b.licence_id.clone());
                let xreq = X402BuyerUnlockRequest {
                    agent_id: agent_id.clone(),
                    session_id: session_id.clone(),
                    cartridge_id: self.config.sku_id.clone(),
                    existing_licence_id,
                    auth_nonce: self.next_x402_nonce(now_unix),
                    customer_email: customer_email.clone(),
                };
                let outcome = self
                    .client
                    .unlock_or_renew_x402(&xreq, &self.identity, Arc::clone(executor), now_unix)
                    .await
                    .map_err(|e| self.handle_renewal_failure(e, now_unix))?;
                let unlock = outcome.response.unlock;
                verify_vending_biscuit_v2_offline(
                    &unlock.biscuit_lease,
                    &self.config.trusted_issuer_public_keys_hex,
                    &self.identity.node_did,
                    &self.config.sku_id,
                    now_unix,
                    active_crl.as_ref(),
                    PAM_ENTITLEMENT_REQUIRED_CODE,
                )?;
                let blob = self
                    .client
                    .download_encrypted_cartridge(
                        &unlock.r2_download_url,
                        &unlock.ciphertext_sha256,
                    )
                    .await
                    .map_err(|e| self.handle_renewal_failure(e, now_unix))?;
                let bundle = unlock.into_stored_bundle("x402", now_unix);
                self.vault
                    .save_encrypted_blob(&bundle.cartridge_id, &blob)?;
                self.vault.save_bundle(&bundle)?;
                (
                    bundle,
                    blob,
                    if outcome.response.renewed_in_place {
                        "renewed_in_place_via_x402"
                    } else {
                        "unlocked_via_x402"
                    },
                )
            }
            RenewalAuthMode::OfflineOnly => {
                if let Ok(mut guard) = self.dock.lock() {
                    if guard.verify_pam_entitlement(now_unix).is_err() {
                        guard.revoke_mounted_pam_lease();
                    }
                }
                return Err(CartridgeDockError::pam_entitlement_required(
                    "offline lease missing or expiring with renewal disabled",
                ));
            }
        };

        Self::mount_bundle_into_dock(
            &self.dock,
            &self.identity,
            &new_bundle,
            &encrypted_blob,
            &self.config.trusted_issuer_public_keys_hex,
            active_crl.as_ref(),
            self.config.wasm_limits,
            now_unix,
        )?;

        Ok(RenewalTickReport {
            sku_id: self.config.sku_id.clone(),
            now_unix,
            crl_epoch,
            action: String::from(action_label),
            entitled: true,
            licence_id: Some(new_bundle.licence_id),
            lease_expires_at: Some(new_bundle.lease_expires_at),
            error_code: None,
            detail: None,
        })
    }

    fn handle_renewal_failure(
        &self,
        err: CartridgeClientError,
        now_unix: i64,
    ) -> CartridgeDockError {
        // If mounted lease is already expired or server refused entitlement, revoke mounted slot.
        if let Ok(mut guard) = self.dock.lock() {
            if matches!(err, CartridgeClientError::EntitlementDenied { .. })
                || guard.verify_pam_entitlement(now_unix).is_err()
            {
                guard.revoke_mounted_pam_lease();
            }
        }
        CartridgeDockError::pam_entitlement_required(err.to_string())
    }

    /// Spawns a bounded background Tokio refresh loop that exits cleanly when `shutdown_rx` signals `true`.
    pub fn spawn_background(
        self: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let interval_dur = self.config.poll_interval.max(Duration::from_secs(1));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval_dur);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let now_unix = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0);
                        let _ = self.tick_once(now_unix).await;
                    }
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        })
    }
}
