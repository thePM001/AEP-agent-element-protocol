//! Pure kernel bridge wiring `aep-ucb` directly to `aep-ucb-journal-kernel`.

use crate::journal::DiffRecord;
use aep_ucb_journal_kernel::{
    chain_append_bytes, keyed_mac_message, recover_verified_prefix, rollback_named_bytes,
    split_complete_frames, verify_chain_bytes, ByteChainedRecord, JournalMac, KernelJournalError,
    GENESIS_DIGEST,
};
use aep_ucb_perimeter_v1::{ct_eq, hmac_sha256};
use serde_json::Value;
use std::fs;
use std::path::Path;

pub(crate) struct NodeHmacMac<'a>(pub(crate) &'a [u8; 32]);

impl JournalMac for NodeHmacMac<'_> {
    fn compute_digest(
        &self,
        diff_id: &str,
        prev_digest: &str,
        operation: &str,
        payload_bytes: &[u8],
    ) -> String {
        let msg = keyed_mac_message(diff_id, prev_digest, operation, payload_bytes);
        hex::encode(hmac_sha256(self.0.as_slice(), &msg))
    }

    fn digest_eq(&self, lhs: &str, rhs: &str) -> bool {
        ct_eq(lhs.as_bytes(), rhs.as_bytes())
    }
}

pub(crate) fn encode_snapshot_bytes(rec: &DiffRecord) -> Result<Vec<u8>, String> {
    let val = rec.snapshot.as_ref().unwrap_or(&Value::Null);
    serde_json::to_vec(val).map_err(|e| format!("snapshot encode failed for {}: {e}", rec.diff_id))
}

pub(crate) fn records_to_byte_chained(
    entries: &[DiffRecord],
) -> Result<Vec<ByteChainedRecord>, String> {
    let mut out = Vec::with_capacity(entries.len());
    for rec in entries {
        out.push(ByteChainedRecord {
            diff_id: rec.diff_id.clone(),
            prev_digest: if rec.prev_digest.is_empty() {
                String::from(GENESIS_DIGEST)
            } else {
                rec.prev_digest.clone()
            },
            record_digest: rec.record_digest.clone(),
            operation: rec.operation.clone(),
            payload_bytes: encode_snapshot_bytes(rec)?,
        });
    }
    Ok(out)
}

pub(crate) fn append_keyed_record(
    key: &[u8; 32],
    prev: Option<&str>,
    diff_id: &str,
    operation: &str,
    payload: &Value,
) -> std::io::Result<ByteChainedRecord> {
    let payload_bytes = serde_json::to_vec(payload)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    chain_append_bytes(&NodeHmacMac(key), prev, diff_id, operation, payload_bytes)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
}

pub(crate) fn verify_keyed_entries(
    key: &[u8; 32],
    expected_initial_prev: Option<&str>,
    entries: &[DiffRecord],
) -> Result<(), String> {
    let chained = records_to_byte_chained(entries)?;
    verify_chain_bytes(&NodeHmacMac(key), expected_initial_prev, &chained)
        .map_err(|e| e.to_string())
}

pub(crate) fn check_named_tail_rollback(
    entries: &[DiffRecord],
    ids: &[String],
) -> Result<(), String> {
    let chained = records_to_byte_chained(entries)?;
    rollback_named_bytes(&chained, ids)
        .map(|_| ())
        .map_err(|err| match err {
            KernelJournalError::NotTail => String::from("rollback id is not the tail"),
            other => other.to_string(),
        })
}

pub(crate) fn recover_verified_prefix_from_file(
    path: &Path,
    key: &[u8; 32],
) -> Result<Vec<DiffRecord>, String> {
    let raw = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("diff journal read failed: {e}")),
    };
    let (frames, _truncated_tail) = split_complete_frames(&raw);
    let mut parsed = Vec::with_capacity(frames.len());
    for frame in frames {
        let Ok(rec) = serde_json::from_slice::<DiffRecord>(frame) else {
            break;
        };
        parsed.push(rec);
    }
    let anchor = parsed
        .first()
        .and_then(|r| r.prev_segment_digest.as_deref());
    let byte_records = records_to_byte_chained(&parsed)?;
    let valid = recover_verified_prefix(&NodeHmacMac(key), anchor, &byte_records);
    Ok(parsed.into_iter().take(valid.len()).collect())
}
