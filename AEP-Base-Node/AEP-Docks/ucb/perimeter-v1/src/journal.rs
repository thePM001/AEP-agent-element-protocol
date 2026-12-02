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
}

pub fn chain_append(
    prev: Option<&str>,
    diff_id: &str,
    operation: &str,
    payload: serde_json::Value,
) -> Result<ChainedDiffRecord, JournalError> {
    let prev_digest = prev.unwrap_or("genesis").to_string();
    let record_digest = digest_record(diff_id, &prev_digest, operation, &payload);
    Ok(ChainedDiffRecord {
        diff_id: diff_id.into(),
        prev_digest,
        record_digest,
        operation: operation.into(),
        payload,
    })
}

pub fn verify_chain(records: &[ChainedDiffRecord]) -> Result<(), JournalError> {
    let mut expect_prev = "genesis".to_string();
    for rec in records {
        if rec.prev_digest != expect_prev {
            return Err(JournalError::ChainBreak(rec.diff_id.clone()));
        }
        let got = digest_record(&rec.diff_id, &rec.prev_digest, &rec.operation, &rec.payload);
        if got != rec.record_digest {
            return Err(JournalError::ChainBreak(rec.diff_id.clone()));
        }
        expect_prev = rec.record_digest.clone();
    }
    Ok(())
}

pub fn rollback_named(
    records: &[ChainedDiffRecord],
    ids: &[String],
) -> Result<Vec<ChainedDiffRecord>, JournalError> {
    if ids.len() != 1 {
        return Err(JournalError::NotTail);
    }
    let want = &ids[0];
    let Some(last) = records.last() else {
        return Err(JournalError::UnknownId(want.clone()));
    };
    if &last.diff_id != want {
        return Err(JournalError::NotTail);
    }
    Ok(records[..records.len() - 1].to_vec())
}

/// Pure RFC 2104 HMAC-SHA256 for node-keyed tamper-evident journal chaining (AEP29-UCB-005).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    bytes
}

/// Append a node-keyed HMAC-SHA256 chained diff record (AEP29-UCB-005).
pub fn chain_append_keyed(
    key: &[u8],
    prev: Option<&str>,
    diff_id: &str,
    operation: &str,
    payload: serde_json::Value,
) -> Result<ChainedDiffRecord, JournalError> {
    let prev_digest = prev.unwrap_or("genesis").to_string();
    let record_digest = digest_record_keyed(key, diff_id, &prev_digest, operation, &payload);
    Ok(ChainedDiffRecord {
        diff_id: diff_id.into(),
        prev_digest,
        record_digest,
        operation: operation.into(),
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
    let mut expect_prev = expected_initial_prev.unwrap_or("genesis").to_string();
    for rec in records {
        if rec.prev_digest != expect_prev {
            return Err(JournalError::ChainBreak(rec.diff_id.clone()));
        }
        let got = digest_record_keyed(
            key,
            &rec.diff_id,
            &rec.prev_digest,
            &rec.operation,
            &rec.payload,
        );
        if !crate::auth::ct_eq(got.as_bytes(), rec.record_digest.as_bytes()) {
            return Err(JournalError::ChainBreak(rec.diff_id.clone()));
        }
        expect_prev = rec.record_digest.clone();
    }
    Ok(())
}

fn digest_record_keyed(
    key: &[u8],
    diff_id: &str,
    prev: &str,
    operation: &str,
    payload: &serde_json::Value,
) -> String {
    let payload_bytes = serde_json::to_vec(payload).unwrap_or_default();
    let mut msg =
        Vec::with_capacity(32 + diff_id.len() + prev.len() + operation.len() + payload_bytes.len());
    msg.extend_from_slice(b"aep.ucb.journal.hmac.v1\0");
    msg.extend_from_slice(diff_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(prev.as_bytes());
    msg.push(0);
    msg.extend_from_slice(operation.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&payload_bytes);
    hex::encode(hmac_sha256(key, &msg))
}

fn digest_record(
    diff_id: &str,
    prev: &str,
    operation: &str,
    payload: &serde_json::Value,
) -> String {
    let mut h = Sha256::new();
    h.update(diff_id.as_bytes());
    h.update(prev.as_bytes());
    h.update(operation.as_bytes());
    h.update(serde_json::to_vec(payload).unwrap_or_default());
    hex::encode(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn digest_includes_snapshot_so_verify_matches_append() {
        let a = chain_append(None, "d1", "ingest", json!({"n": 1})).unwrap();
        let b = chain_append(None, "d1", "ingest", json!({"n": 2})).unwrap();
        assert_ne!(a.record_digest, b.record_digest);
        verify_chain(std::slice::from_ref(&a)).unwrap();
        let mut broken = a.clone();
        broken.payload = json!({"n": 2});
        assert!(verify_chain(&[broken]).is_err());
    }

    #[test]
    fn rollback_named_refuses_non_tail() {
        let a = chain_append(None, "d1", "ingest", json!({"n": 1})).unwrap();
        let b = chain_append(Some(&a.record_digest), "d2", "ingest", json!({"n": 2})).unwrap();
        let c = chain_append(Some(&b.record_digest), "d3", "ingest", json!({"n": 3})).unwrap();
        verify_chain(&[a.clone(), b.clone(), c.clone()]).unwrap();
        assert_eq!(
            rollback_named(&[a.clone(), b.clone(), c.clone()], &["d2".into()]),
            Err(JournalError::NotTail)
        );
        let kept = rollback_named(&[a, b, c], &["d3".into()]).unwrap();
        assert_eq!(kept.len(), 2);
    }

    #[test]
    fn keyed_hmac_chain_matches_rfc4231_and_detects_wrong_key() {
        // RFC 4231 test case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hex::encode(hmac_sha256(b"Jefe", b"what do ya want for nothing?"));
        assert_eq!(
            mac,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        let key = b"node-secret-journal-key-32-bytes";
        let wrong = b"other-secret-journal-key-32-byte";
        let a = chain_append_keyed(key, None, "d1", "ingest", json!({"n": 1})).unwrap();
        let b = chain_append_keyed(key, Some(&a.record_digest), "d2", "ingest", json!({"n": 2}))
            .unwrap();
        verify_chain_keyed(key, None, &[a.clone(), b.clone()]).unwrap();
        assert!(verify_chain_keyed(wrong, None, &[a.clone(), b.clone()]).is_err());
        // Cross-segment verification anchored at segment 1 tail digest.
        let c = chain_append_keyed(key, Some(&b.record_digest), "d3", "ingest", json!({"n": 3}))
            .unwrap();
        verify_chain_keyed(key, Some(&b.record_digest), &[c]).unwrap();
    }
}
