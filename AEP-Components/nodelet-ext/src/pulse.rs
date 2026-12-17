//! Fixed 1000 ms pulse admission, deterministic Element ID binding, subordinate
//! Biscuit v2 parent-Base-Node lease verification and anti-loop state-hash
//! progression plus packet turn-TTL guards (`aep:nodelet-ext/pulse-admit`).

use crate::host::{BiscuitLeaseClaims, HostBiscuit, HostCrypto};
use crate::sha256::Sha256Hex;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

/// Fixed kernel pulse duration in milliseconds (1000 ms).
pub const DEFAULT_PULSE_MS: u64 = 1000;

/// Default maximum calls per caller per 1000 ms pulse slot.
pub const DEFAULT_MAX_CALLS_PER_PULSE: u32 = 16;

/// Default maximum turn TTL allowed on any packet.
pub const DEFAULT_MAX_TURN_TTL: u32 = 32;

/// Maximum tracked `(caller_did, pulse_slot)` counters retained concurrently.
pub const MAX_CALLER_PULSE_ENTRIES: usize = 4_096;

/// Maximum `(caller, verb, args_hash, state_hash)` anti-loop entries retained concurrently.
pub const MAX_SEEN_STATE_CALLS: usize = 8_192;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PulseError {
    InvalidField {
        field: &'static str,
        reason: &'static str,
    },
    LeaseDenied(String),
    LeaseParentMismatch {
        expected: String,
        actual: String,
    },
    LeaseGapRootMismatch {
        expected: String,
        actual: String,
    },
    PulseQuotaExceeded {
        caller: String,
        slot: u64,
        limit: u32,
    },
    TurnTtlExhausted,
    TurnTtlExceeded {
        ttl: u32,
        max_ttl: u32,
    },
    IdenticalStateLoop {
        canonical_verb: String,
        state_hash: String,
    },
}

impl fmt::Display for PulseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField { field, reason } => {
                write!(f, "invalid pulse field '{field}': {reason} (DENY on miss)")
            }
            Self::LeaseDenied(detail) => write!(f, "subordinate Biscuit v2 lease denied: {detail}"),
            Self::LeaseParentMismatch { expected, actual } => write!(
                f,
                "parent Base Node mismatch: expected '{expected}', got '{actual}' (DENY on miss)"
            ),
            Self::LeaseGapRootMismatch { expected, actual } => write!(
                f,
                "GAP policy Merkle root mismatch: expected '{expected}', got '{actual}' (DENY on miss)"
            ),
            Self::PulseQuotaExceeded {
                caller,
                slot,
                limit,
            } => write!(
                f,
                "caller '{caller}' exceeded {limit} calls in pulse slot {slot} (DENY on miss)"
            ),
            Self::TurnTtlExhausted => {
                f.write_str("packet turn TTL exhausted (0 remaining) (DENY on miss)")
            }
            Self::TurnTtlExceeded { ttl, max_ttl } => write!(
                f,
                "packet turn TTL {ttl} exceeds ceiling {max_ttl} (DENY on miss)"
            ),
            Self::IdenticalStateLoop {
                canonical_verb,
                state_hash,
            } => write!(
                f,
                "anti-loop progression lock refused repeated call '{canonical_verb}' on unchanged state hash '{state_hash}' (DENY on miss)"
            ),
        }
    }
}

impl std::error::Error for PulseError {}

/// Proposal submitted to `PulseAdmitter::admit_proposal`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PulseProposal<'a> {
    pub caller_did: &'a str,
    pub canonical_verb: &'a str,
    pub canonical_args_sha256_hex: &'a str,
    pub state_hash_hex: &'a str,
    pub turn_ttl: u32,
    pub idempotency_key: &'a str,
    pub timestamp_ms: u64,
}

/// Verified admission record returned on success.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PulseAdmission {
    pub pulse_slot: u64,
    pub pulse_ms: u64,
    pub element_id: String,
    pub element_binding_sha256_hex: String,
    pub state_hash_hex: String,
    pub turn_remaining: u32,
    pub caller_pulse_count: u32,
}

/// Deterministic Element ID minting (`el-<16 hex>`) backed by `HostCrypto`.
#[must_use]
pub fn mint_element_id(
    caller_did: &str,
    canonical_verb: &str,
    canonical_args_sha256_hex: &str,
    idempotency_key: &str,
    pulse_slot: u64,
    crypto: &dyn HostCrypto,
) -> (String, String) {
    let payload = format!(
        "aep-nodelet-ext.el.v1|{caller_did}|{canonical_verb}|{canonical_args_sha256_hex}|{idempotency_key}|{pulse_slot}"
    );
    let binding = crypto.sha256_hex(payload.as_bytes());
    let element_id = format!("el-{}", &binding[..16]);
    (element_id, binding)
}

/// Stateful 1000 ms pulse admitter enforcing quota, anti-loop progression lock and turn TTL.
#[derive(Clone, Debug)]
pub struct PulseAdmitter {
    pulse_ms: u64,
    default_max_calls_per_pulse: u32,
    max_turn_ttl: u32,
    expected_parent_base_node_id: Option<String>,
    expected_gap_policy_root_hex: Option<String>,
    caller_pulse_counts: BTreeMap<(String, u64), u32>,
    seen_state_calls: BTreeSet<String>,
    seen_state_order: VecDeque<String>,
}

impl Default for PulseAdmitter {
    fn default() -> Self {
        Self::new(
            DEFAULT_PULSE_MS,
            DEFAULT_MAX_CALLS_PER_PULSE,
            DEFAULT_MAX_TURN_TTL,
        )
    }
}

impl PulseAdmitter {
    #[must_use]
    pub fn new(pulse_ms: u64, default_max_calls_per_pulse: u32, max_turn_ttl: u32) -> Self {
        Self {
            pulse_ms: pulse_ms.max(1),
            default_max_calls_per_pulse: default_max_calls_per_pulse.max(1),
            max_turn_ttl: max_turn_ttl.max(1),
            expected_parent_base_node_id: None,
            expected_gap_policy_root_hex: None,
            caller_pulse_counts: BTreeMap::new(),
            seen_state_calls: BTreeSet::new(),
            seen_state_order: VecDeque::new(),
        }
    }

    #[must_use]
    pub fn caller_pulse_entry_count(&self) -> usize {
        self.caller_pulse_counts.len()
    }

    #[must_use]
    pub fn seen_state_call_count(&self) -> usize {
        self.seen_state_calls.len()
    }

    pub fn bind_parent_base_node(
        &mut self,
        parent_base_node_id: impl Into<String>,
        gap_policy_merkle_root_hex: impl Into<String>,
    ) {
        self.expected_parent_base_node_id = Some(parent_base_node_id.into());
        self.expected_gap_policy_root_hex = Some(gap_policy_merkle_root_hex.into());
    }

    #[must_use]
    pub fn pulse_slot(&self, timestamp_ms: u64) -> u64 {
        timestamp_ms / self.pulse_ms
    }

    /// Verify a subordinate Biscuit v2 parent-Base-Node lease via `HostBiscuit`.
    pub fn verify_parent_lease(
        &self,
        biscuit_token: &[u8],
        parent_root_pubkey: &[u8],
        requested_verb: &str,
        now_unix_secs: u64,
        biscuit: &dyn HostBiscuit,
        crypto: &dyn HostCrypto,
    ) -> Result<BiscuitLeaseClaims, PulseError> {
        let claims = biscuit
            .verify_subordinate_lease(
                biscuit_token,
                parent_root_pubkey,
                requested_verb,
                now_unix_secs,
            )
            .map_err(PulseError::LeaseDenied)?;
        if let Some(ref expected_parent) = self.expected_parent_base_node_id {
            if &claims.parent_base_node_id != expected_parent {
                return Err(PulseError::LeaseParentMismatch {
                    expected: expected_parent.clone(),
                    actual: claims.parent_base_node_id,
                });
            }
        }
        if let Some(ref expected_root) = self.expected_gap_policy_root_hex {
            if !crypto.constant_time_eq(
                claims.gap_policy_merkle_root_hex.as_bytes(),
                expected_root.as_bytes(),
            ) {
                return Err(PulseError::LeaseGapRootMismatch {
                    expected: expected_root.clone(),
                    actual: claims.gap_policy_merkle_root_hex,
                });
            }
        }
        Ok(claims)
    }

    /// Admit a proposal across pulse slot, Element ID binding, state-hash progression and turn TTL.
    pub fn admit_proposal(
        &mut self,
        proposal: &PulseProposal<'_>,
        override_pulse_limit: Option<u32>,
        crypto: &dyn HostCrypto,
    ) -> Result<PulseAdmission, PulseError> {
        if proposal.caller_did.trim().is_empty() {
            return Err(PulseError::InvalidField {
                field: "caller_did",
                reason: "caller DID is empty",
            });
        }
        if proposal.canonical_verb.trim().is_empty() {
            return Err(PulseError::InvalidField {
                field: "canonical_verb",
                reason: "canonical verb is empty",
            });
        }
        if proposal.idempotency_key.trim().is_empty() {
            return Err(PulseError::InvalidField {
                field: "idempotency_key",
                reason: "idempotency key is empty",
            });
        }
        Sha256Hex::parse(proposal.canonical_args_sha256_hex).map_err(|reason| {
            PulseError::InvalidField {
                field: "canonical_args_sha256_hex",
                reason,
            }
        })?;
        Sha256Hex::parse(proposal.state_hash_hex).map_err(|reason| PulseError::InvalidField {
            field: "state_hash_hex",
            reason,
        })?;

        if proposal.turn_ttl == 0 {
            return Err(PulseError::TurnTtlExhausted);
        }
        if proposal.turn_ttl > self.max_turn_ttl {
            return Err(PulseError::TurnTtlExceeded {
                ttl: proposal.turn_ttl,
                max_ttl: self.max_turn_ttl,
            });
        }

        // Anti-loop state-hash progression lock: identical (caller, verb, args_hash, state_hash)
        // cannot repeat without an intervening state transition producing a new state_hash_hex.
        let loop_key = format!(
            "{}|{}|{}|{}",
            proposal.caller_did,
            proposal.canonical_verb,
            proposal.canonical_args_sha256_hex,
            proposal.state_hash_hex
        );
        if self.seen_state_calls.contains(&loop_key) {
            return Err(PulseError::IdenticalStateLoop {
                canonical_verb: proposal.canonical_verb.to_string(),
                state_hash: proposal.state_hash_hex.to_string(),
            });
        }

        let slot = self.pulse_slot(proposal.timestamp_ms);
        self.caller_pulse_counts.retain(|(_, s), _| *s >= slot);
        let limit = override_pulse_limit
            .unwrap_or(self.default_max_calls_per_pulse)
            .max(1);
        let count_key = (proposal.caller_did.to_string(), slot);
        if !self.caller_pulse_counts.contains_key(&count_key) {
            while self.caller_pulse_counts.len() >= MAX_CALLER_PULSE_ENTRIES {
                let _ = self.caller_pulse_counts.pop_first();
            }
        }
        let count_entry = self.caller_pulse_counts.entry(count_key).or_insert(0);
        if *count_entry >= limit {
            return Err(PulseError::PulseQuotaExceeded {
                caller: proposal.caller_did.to_string(),
                slot,
                limit,
            });
        }

        *count_entry = count_entry.saturating_add(1);
        let caller_pulse_count = *count_entry;
        if !self.seen_state_calls.contains(&loop_key) {
            while self.seen_state_calls.len() >= MAX_SEEN_STATE_CALLS {
                if let Some(oldest) = self.seen_state_order.pop_front() {
                    self.seen_state_calls.remove(&oldest);
                } else {
                    break;
                }
            }
            self.seen_state_order.push_back(loop_key.clone());
            self.seen_state_calls.insert(loop_key);
        }

        let (element_id, element_binding_sha256_hex) = mint_element_id(
            proposal.caller_did,
            proposal.canonical_verb,
            proposal.canonical_args_sha256_hex,
            proposal.idempotency_key,
            slot,
            crypto,
        );

        Ok(PulseAdmission {
            pulse_slot: slot,
            pulse_ms: self.pulse_ms,
            element_id,
            element_binding_sha256_hex,
            state_hash_hex: proposal.state_hash_hex.to_string(),
            turn_remaining: proposal.turn_ttl.saturating_sub(1),
            caller_pulse_count,
        })
    }
}
