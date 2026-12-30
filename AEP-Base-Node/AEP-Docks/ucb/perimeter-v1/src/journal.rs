use aep_ucb_journal_kernel::{
    chain_append_bytes, keyed_mac_message, rollback_named_bytes, verify_chain_bytes,
    ByteChainedRecord, JournalMac, KernelJournalError,
};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainedDiffRecord {
    pub diff_id: String,
    pub prev_digest: String,
    pub record_digest: String,
    pub operation: String,
    pub payload: serde_json::Value,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum JournalError {
    #[error("chain break at {0}")]
    ChainBreak(String),
    #[error("rollback id is not the tail")]
    NotTail,
    #[error("unknown diff id {0}")]
    UnknownId(String),
    #[error("payload serialization failed: {0}")]
    PayloadSerialization(String),
    #[error("invalid journal field: {0}")]
    InvalidField(String),
}

impl From<KernelJournalError> for JournalError {
    fn from(err: KernelJournalError) -> Self {
        match err {
            KernelJournalError::ChainBreak(id) => Self::ChainBreak(id),
            KernelJournalError::NotTail => Self::NotTail,
            KernelJournalError::UnknownId(id) => Self::UnknownId(id),
            KernelJournalError::EmptyDiffId => Self::InvalidField(String::from("empty diff_id")),
            KernelJournalError::EmptyOperation => {
                Self::InvalidField(String::from("empty operation"))
            }
            KernelJournalError::EmptyDigest => Self::InvalidField(String::from("empty digest")),
        }
    }
}

struct UnkeyedSha256Mac;

impl JournalMac for UnkeyedSha256Mac {
    fn compute_digest(
        &self,
        diff_id: &str,
        prev_digest: &str,
        operation: &str,
        payload_bytes: &[u8],
    ) -> String {
        let mut h = Sha256::new();
        h.update(diff_id.as_bytes());
        h.update(prev_digest.as_bytes());
        h.update(operation.as_bytes());
        h.update(payload_bytes);
        hex::encode(h.finalize())
    }
}

struct KeyedHmacSha256Mac<'a> {
    key: &'a [u8],
}

impl JournalMac for KeyedHmacSha256Mac<'_> {
    fn compute_digest(
        &self,
        diff_id: &str,
        prev_digest: &str,
        operation: &str,
        payload_bytes: &[u8],
    ) -> String {
        let msg = keyed_mac_message(diff_id, prev_digest, operation, payload_bytes);
        hex::encode(hmac_sha256(self.key, &msg))
    }

    fn digest_eq(&self, lhs: &str, rhs: &str) -> bool {
        crate::auth::ct_eq(lhs.as_bytes(), rhs.as_bytes())
    }
}

fn canonical_payload_bytes(payload: &serde_json::Value) -> Result<Vec<u8>, JournalError> {
    serde_json::to_vec(payload).map_err(|e| JournalError::PayloadSerialization(e.to_string()))
}

fn to_byte_records(records: &[ChainedDiffRecord]) -> Result<Vec<ByteChainedRecord>, JournalError> {
    let mut out = Vec::with_capacity(records.len());
    for rec in records {
        let payload_bytes = canonical_payload_bytes(&rec.payload)?;
        out.push(ByteChainedRecord {
            diff_id: rec.diff_id.clone(),
            prev_digest: rec.prev_digest.clone(),
            record_digest: rec.record_digest.clone(),
            operation: rec.operation.clone(),
            payload_bytes,
        });
    }
    Ok(out)
}

pub fn chain_append(
    prev: Option<&str>,
    diff_id: &str,
    operation: &str,
    payload: serde_json::Value,
) -> Result<ChainedDiffRecord, JournalError> {
    let payload_bytes = canonical_payload_bytes(&payload)?;
    let rec = chain_append_bytes(&UnkeyedSha256Mac, prev, diff_id, operation, payload_bytes)?;
    Ok(ChainedDiffRecord {
        diff_id: rec.diff_id,
        prev_digest: rec.prev_digest,
        record_digest: rec.record_digest,
        operation: rec.operation,
        payload,
    })
}

pub fn verify_chain(records: &[ChainedDiffRecord]) -> Result<(), JournalError> {
    let byte_records = to_byte_records(records)?;
    verify_chain_bytes(&UnkeyedSha256Mac, None, &byte_records)?;
    Ok(())
}

pub fn rollback_named(
    records: &[ChainedDiffRecord],
    ids: &[String],
) -> Result<Vec<ChainedDiffRecord>, JournalError> {
    let byte_records = to_byte_records(records)?;
    let kept = rollback_named_bytes(&byte_records, ids)?;
    Ok(records[..kept.len()].to_vec())
}

/// Pure RFC 2104 HMAC-SHA256 for node-keyed tamper-evident journal chaining.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut inner_mask = [0x36u8; BLOCK];
    let mut outer_mask = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        inner_mask[i] ^= k_block[i];
        outer_mask[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(inner_mask);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(outer_mask);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    bytes
}

/// Append a node-keyed HMAC-SHA256 chained diff record via `aep-ucb-journal-kernel`.
pub fn chain_append_keyed(
    key: &[u8],
    prev: Option<&str>,
    diff_id: &str,
    operation: &str,
    payload: serde_json::Value,
) -> Result<ChainedDiffRecord, JournalError> {
    let payload_bytes = canonical_payload_bytes(&payload)?;
    let mac = KeyedHmacSha256Mac { key };
    let rec = chain_append_bytes(&mac, prev, diff_id, operation, payload_bytes)?;
    Ok(ChainedDiffRecord {
        diff_id: rec.diff_id,
        prev_digest: rec.prev_digest,
        record_digest: rec.record_digest,
        operation: rec.operation,
        payload,
    })
}

/// Verify a node-keyed HMAC-SHA256 diff chain, optionally anchored at a prior
/// rotated segment's tail digest (`expected_initial_prev`).
pub fn verify_chain_keyed(
    key: &[u8],
    expected_initial_prev: Option<&str>,
    records: &[ChainedDiffRecord],
) -> Result<(), JournalError> {
    let byte_records = to_byte_records(records)?;
    let mac = KeyedHmacSha256Mac { key };
    verify_chain_bytes(&mac, expected_initial_prev, &byte_records)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn digest_includes_snapshot_so_verify_matches_append() -> Result<(), JournalError> {
        let a = chain_append(None, "d1", "ingest", json!({"n": 1}))?;
        let b = chain_append(None, "d1", "ingest", json!({"n": 2}))?;
        assert_ne!(a.record_digest, b.record_digest);
        verify_chain(std::slice::from_ref(&a))?;
        let mut broken = a;
        broken.payload = json!({"n": 2});
        assert!(verify_chain(&[broken]).is_err());
        Ok(())
    }

    #[test]
    fn rollback_named_refuses_non_tail() -> Result<(), JournalError> {
        let a = chain_append(None, "d1", "ingest", json!({"n": 1}))?;
        let b = chain_append(Some(&a.record_digest), "d2", "ingest", json!({"n": 2}))?;
        let c = chain_append(Some(&b.record_digest), "d3", "ingest", json!({"n": 3}))?;
        verify_chain(&[a.clone(), b.clone(), c.clone()])?;
        assert_eq!(
            rollback_named(&[a.clone(), b.clone(), c.clone()], &["d2".into()]),
            Err(JournalError::NotTail)
        );
        let kept = rollback_named(&[a, b, c], &["d3".into()])?;
        assert_eq!(kept.len(), 2);
        Ok(())
    }

    #[test]
    fn keyed_hmac_chain_matches_rfc4231_and_detects_wrong_key() -> Result<(), JournalError> {
        // RFC 4231 test case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hex::encode(hmac_sha256(b"Jefe", b"what do ya want for nothing?"));
        assert_eq!(
            mac,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        let key = b"node-secret-journal-key-32-bytes";
        let wrong = b"other-secret-journal-key-32-byte";
        let a = chain_append_keyed(key, None, "d1", "ingest", json!({"n": 1}))?;
        let b = chain_append_keyed(key, Some(&a.record_digest), "d2", "ingest", json!({"n": 2}))?;
        verify_chain_keyed(key, None, &[a.clone(), b.clone()])?;
        assert!(verify_chain_keyed(wrong, None, &[a.clone(), b.clone()]).is_err());
        // Cross-segment verification anchored at segment 1 tail digest.
        let c = chain_append_keyed(key, Some(&b.record_digest), "d3", "ingest", json!({"n": 3}))?;
        verify_chain_keyed(key, Some(&b.record_digest), &[c])?;
        Ok(())
    }
}
