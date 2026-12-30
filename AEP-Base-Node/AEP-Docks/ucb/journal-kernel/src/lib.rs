#![forbid(unsafe_code)]

//! Pure zero-unsafe UCB Airlock hash-chained journal kernel.
//!
//! Designed as a clean-room Layer 0 primitive with zero external normal
//! dependencies, zero `serde_json::Value` coupling and zero silent
//! `unwrap_or_default()` digest fallbacks. Callers pass pre-canonicalized
//! `payload_bytes: Vec<u8>` and supply a deterministic [`JournalMac`]
//! implementation (such as keyed RFC 2104 HMAC-SHA256).
//!
//! Extracted to Lean 4 under `AEP-Components/lean/Aep29/UcbSheaf/` to prove
//! tail-only rollback state restoration, non-tail refusal and truncated-prefix
//! crash recovery atomicity matching `UcbAirlock.tla.md` invariant S2.

use std::fmt;

/// Initial chain anchor when a journal segment starts from genesis.
pub const GENESIS_DIGEST: &str = "genesis";

/// Canonical domain-separation prefix for keyed UCB journal MAC records.
pub const KEYED_MAC_DOMAIN_PREFIX: &[u8] = b"aep.ucb.journal.hmac.v1\0";

/// Single hash-chained UCB diff record carrying pre-canonicalized payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByteChainedRecord {
    pub diff_id: String,
    pub prev_digest: String,
    pub record_digest: String,
    pub operation: String,
    pub payload_bytes: Vec<u8>,
}

/// Unchained input record waiting to be appended to a UCB journal chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRecord {
    pub diff_id: String,
    pub operation: String,
    pub payload_bytes: Vec<u8>,
}

impl PendingRecord {
    /// Construct a pending journal record from pre-canonicalized payload bytes.
    #[must_use]
    pub fn new(
        diff_id: impl Into<String>,
        operation: impl Into<String>,
        payload_bytes: Vec<u8>,
    ) -> Self {
        Self {
            diff_id: diff_id.into(),
            operation: operation.into(),
            payload_bytes,
        }
    }
}

/// Deterministic error enum returned by pure journal kernel transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelJournalError {
    /// Chain link or MAC digest mismatch at the named diff identifier.
    ChainBreak(String),
    /// Rollback target is not the sole tail record of the active chain.
    NotTail,
    /// Rollback target does not exist because the active chain is empty.
    UnknownId(String),
    /// Record diff identifier was empty.
    EmptyDiffId,
    /// Record operation label was empty.
    EmptyOperation,
    /// Supplied MAC implementation returned an empty digest string.
    EmptyDigest,
}

impl fmt::Display for KernelJournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ChainBreak(id) => write!(f, "chain break at {id}"),
            Self::NotTail => write!(f, "rollback id is not the tail"),
            Self::UnknownId(id) => write!(f, "unknown diff id {id}"),
            Self::EmptyDiffId => write!(f, "diff id must not be empty"),
            Self::EmptyOperation => write!(f, "operation must not be empty"),
            Self::EmptyDigest => write!(f, "journal mac produced an empty digest"),
        }
    }
}

impl std::error::Error for KernelJournalError {}

/// Abstract deterministic MAC or digest oracle used by the pure journal kernel.
pub trait JournalMac {
    /// Compute the deterministic digest string binding record metadata and
    /// pre-canonicalized `payload_bytes`.
    fn compute_digest(
        &self,
        diff_id: &str,
        prev_digest: &str,
        operation: &str,
        payload_bytes: &[u8],
    ) -> String;

    /// Compare two digest strings in constant time across equal lengths.
    fn digest_eq(&self, lhs: &str, rhs: &str) -> bool {
        let a = lhs.as_bytes();
        let b = rhs.as_bytes();
        a.len() == b.len()
            && a.iter()
                .zip(b.iter())
                .fold(0u8, |acc, (&x, &y)| acc | (x ^ y))
                == 0
    }
}

/// Adapter wrapping any deterministic closure as a [`JournalMac`].
pub struct FnMac<F>(pub F);

impl<F> JournalMac for FnMac<F>
where
    F: Fn(&str, &str, &str, &[u8]) -> String,
{
    fn compute_digest(
        &self,
        diff_id: &str,
        prev_digest: &str,
        operation: &str,
        payload_bytes: &[u8],
    ) -> String {
        (self.0)(diff_id, prev_digest, operation, payload_bytes)
    }
}

/// Build the domain-separated canonical message frame fed into keyed HMAC-SHA256.
#[must_use]
pub fn keyed_mac_message(
    diff_id: &str,
    prev_digest: &str,
    operation: &str,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let cap = KEYED_MAC_DOMAIN_PREFIX
        .len()
        .saturating_add(diff_id.len())
        .saturating_add(prev_digest.len())
        .saturating_add(operation.len())
        .saturating_add(payload_bytes.len())
        .saturating_add(3);
    let mut msg = Vec::with_capacity(cap);
    msg.extend_from_slice(KEYED_MAC_DOMAIN_PREFIX);
    msg.extend_from_slice(diff_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(prev_digest.as_bytes());
    msg.push(0);
    msg.extend_from_slice(operation.as_bytes());
    msg.push(0);
    msg.extend_from_slice(payload_bytes);
    msg
}

/// Return the current tail digest of `chain`, falling back to `anchor` or [`GENESIS_DIGEST`].
#[must_use]
pub fn tail_digest<'a>(anchor: Option<&'a str>, chain: &'a [ByteChainedRecord]) -> &'a str {
    if let Some(last) = chain.last() {
        last.record_digest.as_str()
    } else {
        anchor.unwrap_or(GENESIS_DIGEST)
    }
}

/// Build a single chained record from pre-canonicalized `payload_bytes`.
pub fn chain_append_bytes<M: JournalMac>(
    mac: &M,
    prev: Option<&str>,
    diff_id: &str,
    operation: &str,
    payload_bytes: Vec<u8>,
) -> Result<ByteChainedRecord, KernelJournalError> {
    if diff_id.is_empty() {
        return Err(KernelJournalError::EmptyDiffId);
    }
    if operation.is_empty() {
        return Err(KernelJournalError::EmptyOperation);
    }
    let prev_digest = prev.unwrap_or(GENESIS_DIGEST).to_string();
    let record_digest = mac.compute_digest(diff_id, &prev_digest, operation, &payload_bytes);
    if record_digest.is_empty() {
        return Err(KernelJournalError::EmptyDigest);
    }
    Ok(ByteChainedRecord {
        diff_id: diff_id.to_string(),
        prev_digest,
        record_digest,
        operation: operation.to_string(),
        payload_bytes,
    })
}

/// Append a [`PendingRecord`] onto an existing chain, returning the extended chain.
pub fn append_record<M: JournalMac>(
    mac: &M,
    anchor: Option<&str>,
    chain: &[ByteChainedRecord],
    pending: PendingRecord,
) -> Result<Vec<ByteChainedRecord>, KernelJournalError> {
    let prev = tail_digest(anchor, chain);
    let rec = chain_append_bytes(
        mac,
        Some(prev),
        &pending.diff_id,
        &pending.operation,
        pending.payload_bytes,
    )?;
    let mut next = chain.to_vec();
    next.push(rec);
    Ok(next)
}

/// Verify an entire byte-payload chain anchored at `expected_initial_prev` (or genesis).
pub fn verify_chain_bytes<M: JournalMac>(
    mac: &M,
    expected_initial_prev: Option<&str>,
    records: &[ByteChainedRecord],
) -> Result<(), KernelJournalError> {
    let mut expect_prev = expected_initial_prev.unwrap_or(GENESIS_DIGEST);
    for rec in records {
        if rec.prev_digest != expect_prev {
            return Err(KernelJournalError::ChainBreak(rec.diff_id.clone()));
        }
        let got = mac.compute_digest(
            &rec.diff_id,
            &rec.prev_digest,
            &rec.operation,
            &rec.payload_bytes,
        );
        if !mac.digest_eq(&got, &rec.record_digest) {
            return Err(KernelJournalError::ChainBreak(rec.diff_id.clone()));
        }
        expect_prev = rec.record_digest.as_str();
    }
    Ok(())
}

/// Strictly tail-only named rollback matching the Lean 4 `rollbackNamed` contract.
///
/// Refuses multi-id batches, empty chains and any non-tail diff identifier.
pub fn rollback_named_bytes(
    records: &[ByteChainedRecord],
    ids: &[String],
) -> Result<Vec<ByteChainedRecord>, KernelJournalError> {
    let [want] = ids else {
        return Err(KernelJournalError::NotTail);
    };
    rollback_tail_bytes(records, want)
}

/// Roll back strictly the tail record when its `diff_id` matches `target_diff_id`.
pub fn rollback_tail_bytes(
    records: &[ByteChainedRecord],
    target_diff_id: &str,
) -> Result<Vec<ByteChainedRecord>, KernelJournalError> {
    let Some((last, prefix)) = records.split_last() else {
        return Err(KernelJournalError::UnknownId(target_diff_id.to_string()));
    };
    if last.diff_id != target_diff_id {
        return Err(KernelJournalError::NotTail);
    }
    Ok(prefix.to_vec())
}

/// Recover the maximal contiguous verified prefix of a journal chain after a crash.
///
/// Stops at the first record with an invalid `prev_digest` or MAC digest so
/// partial or corrupted crash tails never enter active state, matching
/// `UcbAirlock.tla.md` invariant S2 (`journalLen <= MaxJournal`).
#[must_use]
pub fn recover_verified_prefix<M: JournalMac>(
    mac: &M,
    expected_initial_prev: Option<&str>,
    records: &[ByteChainedRecord],
) -> Vec<ByteChainedRecord> {
    let mut expect_prev = expected_initial_prev.unwrap_or(GENESIS_DIGEST);
    let mut valid = Vec::new();
    for rec in records {
        if rec.prev_digest != expect_prev {
            break;
        }
        let got = mac.compute_digest(
            &rec.diff_id,
            &rec.prev_digest,
            &rec.operation,
            &rec.payload_bytes,
        );
        if !mac.digest_eq(&got, &rec.record_digest) {
            break;
        }
        valid.push(rec.clone());
        expect_prev = rec.record_digest.as_str();
    }
    valid
}

/// Split raw newline-delimited journal bytes into complete line frames and
/// report whether a truncated trailing crash fragment was discarded.
#[must_use]
pub fn split_complete_frames(raw_bytes: &[u8]) -> (Vec<&[u8]>, bool) {
    let mut frames = Vec::new();
    let mut start = 0usize;
    for (idx, &byte) in raw_bytes.iter().enumerate() {
        if byte == b'\n' {
            let mut slice = &raw_bytes[start..idx];
            if slice.last() == Some(&b'\r') {
                slice = &slice[..slice.len().saturating_sub(1)];
            }
            if !slice.is_empty() {
                frames.push(slice);
            }
            start = idx.saturating_add(1);
        }
    }
    let truncated_tail = start < raw_bytes.len();
    (frames, truncated_tail)
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    fn test_mac() -> impl JournalMac {
        FnMac(|diff_id: &str, prev: &str, op: &str, payload: &[u8]| {
            let frame = keyed_mac_message(diff_id, prev, op, payload);
            let mut acc: u64 = 0xcbf2_9ce4_8422_2325;
            for b in frame {
                acc ^= u64::from(b);
                acc = acc.wrapping_mul(0x0100_0000_01b3);
            }
            format!("{acc:016x}")
        })
    }

    #[test]
    fn append_then_rollback_restores_exact_prefix() -> Result<(), KernelJournalError> {
        let mac = test_mac();
        let c0 = Vec::new();
        let c1 = append_record(
            &mac,
            None,
            &c0,
            PendingRecord::new("d1", "ingest", b"p1".to_vec()),
        )?;
        let c2 = append_record(
            &mac,
            None,
            &c1,
            PendingRecord::new("d2", "ingest", b"p2".to_vec()),
        )?;
        verify_chain_bytes(&mac, None, &c2)?;
        assert_eq!(
            rollback_tail_bytes(&c2, "d1"),
            Err(KernelJournalError::NotTail)
        );
        assert_eq!(rollback_tail_bytes(&c2, "d2")?, c1);
        assert_eq!(rollback_tail_bytes(&c1, "d1")?, c0);
        assert_eq!(
            rollback_tail_bytes(&c0, "d1"),
            Err(KernelJournalError::UnknownId(String::from("d1")))
        );
        Ok(())
    }

    #[test]
    fn split_complete_frames_drops_partial_crash_tail() {
        let raw = b"{\"a\":1}\n{\"b\":2}\n{\"partial\":";
        let (frames, truncated) = split_complete_frames(raw);
        assert!(truncated);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0], b"{\"a\":1}");
        assert_eq!(frames[1], b"{\"b\":2}");
    }
}
