//! Atomic nonce lock store trait and thread-safe in-memory store for `aep-x402-airlock`.

use crate::AirlockError;
use aep_economics::{MicroUsd, ROLLING_24H_WINDOW_SECS};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Mutex;

/// Nonce lock lifecycle states matching the Base Node STRICT SQLite schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NonceLockState {
    Locked,
    SignedRetrying,
    Settled,
    ReleasedDenied,
    UncertainReconcile,
    RefundClaim,
}

impl NonceLockState {
    pub const fn as_sql_str(self) -> &'static str {
        match self {
            Self::Locked => "locked",
            Self::SignedRetrying => "signed_retrying",
            Self::Settled => "settled",
            Self::ReleasedDenied => "released_denied",
            Self::UncertainReconcile => "uncertain_reconcile",
            Self::RefundClaim => "refund_claim",
        }
    }
}

/// Parameters persisted atomically into `x402_nonce_locks` and `x402_buyer_spend_rolling`
/// strictly BEFORE calling `IsolatedPaymentSigner::sign_payment`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonceLockRecord {
    pub chain_id: String,
    pub auth_nonce: String,
    pub agent_id: String,
    pub session_id: String,
    pub host: String,
    pub capsule_digest: String,
    pub payer_wallet: String,
    pub pay_to: String,
    pub amount_atomic: String,
    pub reserved_micro_usd: MicroUsd,
    pub valid_before_unix: i64,
    pub admit_event_id: i64,
    pub now_unix: i64,
}

/// Outcome of an atomic `BEGIN IMMEDIATE` buyer nonce lock acquisition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NonceLockAcquisition {
    Acquired {
        spend_event_id: i64,
    },
    AlreadyLocked {
        existing_state: NonceLockState,
        tx_hash: Option<String>,
    },
    RollingCapExceeded {
        projected_micro_usd: MicroUsd,
        cap_micro_usd: MicroUsd,
    },
}

/// Durable or in-memory atomic nonce lock store boundary.
pub trait NonceLockStore: Send + Sync {
    fn rolling_24h_spent_micro_usd(
        &self,
        agent_id: &str,
        now_unix: i64,
    ) -> Result<MicroUsd, AirlockError>;

    fn acquire_buyer_lock(
        &self,
        record: &NonceLockRecord,
        rolling_24h_cap: MicroUsd,
    ) -> Result<NonceLockAcquisition, AirlockError>;

    fn mark_signed_retrying(
        &self,
        chain_id: &str,
        auth_nonce: &str,
        payer_wallet: &str,
        now_unix: i64,
    ) -> Result<(), AirlockError>;

    fn mark_settled(
        &self,
        chain_id: &str,
        auth_nonce: &str,
        tx_hash: Option<&str>,
        settled_micro_usd: MicroUsd,
        evidence_verif_id: Option<&str>,
        now_unix: i64,
    ) -> Result<(), AirlockError>;

    fn mark_released_denied(
        &self,
        chain_id: &str,
        auth_nonce: &str,
        now_unix: i64,
    ) -> Result<(), AirlockError>;

    fn mark_uncertain_reconcile(
        &self,
        chain_id: &str,
        auth_nonce: &str,
        now_unix: i64,
    ) -> Result<(), AirlockError>;

    /// Atomically acquire a seller-side `(chain_id, auth_nonce)` lock (`direction = 'seller'`).
    fn acquire_seller_lock(
        &self,
        _record: &NonceLockRecord,
    ) -> Result<NonceLockAcquisition, AirlockError> {
        Err(AirlockError::NonceLockDenied(String::from(
            "seller nonce locking is unsupported by this store (DENY on miss)",
        )))
    }

    /// Transition an acquired seller lock to `settled` with settlement `tx_hash`.
    fn mark_seller_settled(
        &self,
        _chain_id: &str,
        _auth_nonce: &str,
        _tx_hash: Option<&str>,
        _now_unix: i64,
    ) -> Result<(), AirlockError> {
        Err(AirlockError::NonceLockDenied(String::from(
            "seller settlement transition is unsupported by this store",
        )))
    }

    /// Transition a settled lock to `refund_claim` storing its signed recovery `voucher_id`.
    fn mark_refund_claim(
        &self,
        _chain_id: &str,
        _auth_nonce: &str,
        _voucher_id: &str,
        _now_unix: i64,
    ) -> Result<(), AirlockError> {
        Err(AirlockError::NonceLockDenied(String::from(
            "refund_claim transition is unsupported by this store",
        )))
    }

    /// Transition a denied seller verification attempt to `released_denied`.
    fn mark_seller_released_denied(
        &self,
        _chain_id: &str,
        _auth_nonce: &str,
        _now_unix: i64,
    ) -> Result<(), AirlockError> {
        Err(AirlockError::NonceLockDenied(String::from(
            "seller release transition is unsupported by this store",
        )))
    }

    /// Return any persisted `voucher_id` associated with `(chain_id, auth_nonce)`.
    fn lookup_voucher_id(
        &self,
        _chain_id: &str,
        _auth_nonce: &str,
    ) -> Result<Option<String>, AirlockError> {
        Ok(None)
    }
}

/// Thread-safe in-memory [`NonceLockStore`] for deterministic unit tests and embedded contexts.
#[derive(Debug, Default)]
pub struct InMemoryNonceLockStore {
    inner: Mutex<InMemoryStoreState>,
}

#[derive(Debug, Default)]
struct InMemoryStoreState {
    next_event_id: i64,
    locks: BTreeMap<(String, String), (NonceLockState, Option<String>)>,
    vouchers: BTreeMap<(String, String), String>,
    spend: Vec<(String, i64, MicroUsd, bool)>,
}

impl InMemoryNonceLockStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl NonceLockStore for InMemoryNonceLockStore {
    fn rolling_24h_spent_micro_usd(
        &self,
        agent_id: &str,
        now_unix: i64,
    ) -> Result<MicroUsd, AirlockError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| AirlockError::NonceLockDenied(String::from("mutex poisoned")))?;
        let cutoff = now_unix.saturating_sub(ROLLING_24H_WINDOW_SECS);
        let mut total = MicroUsd::ZERO;
        for (ag, ts, amt, active) in &guard.spend {
            if *active && ag == agent_id && *ts >= cutoff && *ts <= now_unix {
                total = total.saturating_add(*amt);
            }
        }
        Ok(total)
    }

    fn acquire_buyer_lock(
        &self,
        record: &NonceLockRecord,
        rolling_24h_cap: MicroUsd,
    ) -> Result<NonceLockAcquisition, AirlockError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AirlockError::NonceLockDenied(String::from("mutex poisoned")))?;
        let key = (
            record.chain_id.to_ascii_lowercase(),
            record.auth_nonce.to_ascii_lowercase(),
        );
        if let Some((state, tx)) = guard.locks.get(&key) {
            return Ok(NonceLockAcquisition::AlreadyLocked {
                existing_state: *state,
                tx_hash: tx.clone(),
            });
        }
        let cutoff = record.now_unix.saturating_sub(ROLLING_24H_WINDOW_SECS);
        let mut current = MicroUsd::ZERO;
        for (ag, ts, amt, active) in &guard.spend {
            if *active && ag == &record.agent_id && *ts >= cutoff && *ts <= record.now_unix {
                current = current.saturating_add(*amt);
            }
        }
        let projected = current.saturating_add(record.reserved_micro_usd);
        if projected > rolling_24h_cap {
            return Ok(NonceLockAcquisition::RollingCapExceeded {
                projected_micro_usd: projected,
                cap_micro_usd: rolling_24h_cap,
            });
        }
        guard.next_event_id = guard.next_event_id.saturating_add(1);
        let eid = guard.next_event_id;
        guard.locks.insert(key, (NonceLockState::Locked, None));
        guard.spend.push((
            record.agent_id.clone(),
            record.now_unix,
            record.reserved_micro_usd,
            true,
        ));
        Ok(NonceLockAcquisition::Acquired {
            spend_event_id: eid,
        })
    }

    fn mark_signed_retrying(
        &self,
        chain_id: &str,
        auth_nonce: &str,
        _payer_wallet: &str,
        _now_unix: i64,
    ) -> Result<(), AirlockError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AirlockError::NonceLockDenied(String::from("mutex poisoned")))?;
        let key = (
            chain_id.to_ascii_lowercase(),
            auth_nonce.to_ascii_lowercase(),
        );
        if let Some(entry) = guard.locks.get_mut(&key) {
            entry.0 = NonceLockState::SignedRetrying;
        }
        Ok(())
    }

    fn mark_settled(
        &self,
        chain_id: &str,
        auth_nonce: &str,
        tx_hash: Option<&str>,
        _settled_micro_usd: MicroUsd,
        _evidence_verif_id: Option<&str>,
        _now_unix: i64,
    ) -> Result<(), AirlockError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AirlockError::NonceLockDenied(String::from("mutex poisoned")))?;
        let key = (
            chain_id.to_ascii_lowercase(),
            auth_nonce.to_ascii_lowercase(),
        );
        if let Some(entry) = guard.locks.get_mut(&key) {
            entry.0 = NonceLockState::Settled;
            entry.1 = tx_hash.map(str::to_string);
        }
        Ok(())
    }

    fn mark_released_denied(
        &self,
        chain_id: &str,
        auth_nonce: &str,
        _now_unix: i64,
    ) -> Result<(), AirlockError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AirlockError::NonceLockDenied(String::from("mutex poisoned")))?;
        let key = (
            chain_id.to_ascii_lowercase(),
            auth_nonce.to_ascii_lowercase(),
        );
        if let Some(entry) = guard.locks.get_mut(&key) {
            entry.0 = NonceLockState::ReleasedDenied;
        }
        if let Some(last) = guard.spend.last_mut() {
            last.3 = false;
        }
        Ok(())
    }

    fn mark_uncertain_reconcile(
        &self,
        chain_id: &str,
        auth_nonce: &str,
        _now_unix: i64,
    ) -> Result<(), AirlockError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AirlockError::NonceLockDenied(String::from("mutex poisoned")))?;
        let key = (
            chain_id.to_ascii_lowercase(),
            auth_nonce.to_ascii_lowercase(),
        );
        if let Some(entry) = guard.locks.get_mut(&key) {
            entry.0 = NonceLockState::UncertainReconcile;
        }
        Ok(())
    }

    fn acquire_seller_lock(
        &self,
        record: &NonceLockRecord,
    ) -> Result<NonceLockAcquisition, AirlockError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AirlockError::NonceLockDenied(String::from("mutex poisoned")))?;
        let key = (
            record.chain_id.to_ascii_lowercase(),
            record.auth_nonce.to_ascii_lowercase(),
        );
        if let Some((state, tx)) = guard.locks.get(&key) {
            return Ok(NonceLockAcquisition::AlreadyLocked {
                existing_state: *state,
                tx_hash: tx.clone(),
            });
        }
        guard.next_event_id = guard.next_event_id.saturating_add(1);
        let eid = guard.next_event_id;
        guard.locks.insert(key, (NonceLockState::Locked, None));
        Ok(NonceLockAcquisition::Acquired {
            spend_event_id: eid,
        })
    }

    fn mark_seller_settled(
        &self,
        chain_id: &str,
        auth_nonce: &str,
        tx_hash: Option<&str>,
        _now_unix: i64,
    ) -> Result<(), AirlockError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AirlockError::NonceLockDenied(String::from("mutex poisoned")))?;
        let key = (
            chain_id.to_ascii_lowercase(),
            auth_nonce.to_ascii_lowercase(),
        );
        if let Some(entry) = guard.locks.get_mut(&key) {
            entry.0 = NonceLockState::Settled;
            entry.1 = tx_hash.map(str::to_string);
        }
        Ok(())
    }

    fn mark_refund_claim(
        &self,
        chain_id: &str,
        auth_nonce: &str,
        voucher_id: &str,
        _now_unix: i64,
    ) -> Result<(), AirlockError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AirlockError::NonceLockDenied(String::from("mutex poisoned")))?;
        let key = (
            chain_id.to_ascii_lowercase(),
            auth_nonce.to_ascii_lowercase(),
        );
        if let Some(entry) = guard.locks.get_mut(&key) {
            entry.0 = NonceLockState::RefundClaim;
        }
        guard.vouchers.insert(key, voucher_id.to_string());
        Ok(())
    }

    fn mark_seller_released_denied(
        &self,
        chain_id: &str,
        auth_nonce: &str,
        _now_unix: i64,
    ) -> Result<(), AirlockError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AirlockError::NonceLockDenied(String::from("mutex poisoned")))?;
        let key = (
            chain_id.to_ascii_lowercase(),
            auth_nonce.to_ascii_lowercase(),
        );
        if let Some(entry) = guard.locks.get_mut(&key) {
            entry.0 = NonceLockState::ReleasedDenied;
        }
        Ok(())
    }

    fn lookup_voucher_id(
        &self,
        chain_id: &str,
        auth_nonce: &str,
    ) -> Result<Option<String>, AirlockError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| AirlockError::NonceLockDenied(String::from("mutex poisoned")))?;
        let key = (
            chain_id.to_ascii_lowercase(),
            auth_nonce.to_ascii_lowercase(),
        );
        Ok(guard.vouchers.get(&key).cloned())
    }
}
