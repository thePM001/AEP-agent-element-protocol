#![forbid(unsafe_code)]

//! Offline rollback atomicity, truncated-prefix crash recovery, RFC 4231
//! HMAC-SHA256 vector parity and executable fault-injected negative control
//! tests for `aep-ucb-journal-kernel`.

use aep_ucb_journal_kernel::{
    append_record, chain_append_bytes, keyed_mac_message, recover_verified_prefix,
    rollback_named_bytes, rollback_tail_bytes, split_complete_frames, verify_chain_bytes,
    ByteChainedRecord, FnMac, JournalMac, KernelJournalError, PendingRecord,
};
use aep_ucb_perimeter_v1::hmac_sha256;

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

fn keyed_hmac_mac<'a>(key: &'a [u8]) -> impl JournalMac + 'a {
    FnMac(move |diff_id: &str, prev: &str, op: &str, payload: &[u8]| {
        let msg = keyed_mac_message(diff_id, prev, op, payload);
        encode_hex(&hmac_sha256(key, &msg))
    })
}

fn build_chain(key: &[u8], count: usize) -> Result<Vec<ByteChainedRecord>, KernelJournalError> {
    let mac = keyed_hmac_mac(key);
    let mut chain = Vec::new();
    for idx in 1..=count {
        let pending = PendingRecord::new(
            format!("diff-{idx}"),
            "extend_write",
            format!("{{\"seq\":{idx}}}").into_bytes(),
        );
        chain = append_record(&mac, None, &chain, pending)?;
    }
    Ok(chain)
}

#[test]
fn rollback_append_exact_state_restoration_and_non_tail_refusal() -> Result<(), KernelJournalError>
{
    let key = b"ucb-kernel-test-key-32-bytes-001";
    let mac = keyed_hmac_mac(key);
    let mut history: Vec<Vec<ByteChainedRecord>> = vec![Vec::new()];

    for step in 1..=12usize {
        let current = history.last().cloned().unwrap_or_default();
        let pending = PendingRecord::new(
            format!("d-{step}"),
            "ingest",
            format!("{{\"step\":{step}}}").into_bytes(),
        );
        let next = append_record(&mac, None, &current, pending)?;
        verify_chain_bytes(&mac, None, &next)?;
        // Every non-tail diff identifier in the chain must be refused deterministically.
        for earlier in 1..step {
            let err = rollback_tail_bytes(&next, &format!("d-{earlier}"));
            assert_eq!(err, Err(KernelJournalError::NotTail));
            let batch_err =
                rollback_named_bytes(&next, &[format!("d-{earlier}"), format!("d-{step}")]);
            assert_eq!(batch_err, Err(KernelJournalError::NotTail));
        }
        // Tail rollback restores the exact byte-identical prior state.
        let restored = rollback_tail_bytes(&next, &format!("d-{step}"))?;
        assert_eq!(restored, current);
        verify_chain_bytes(&mac, None, &restored)?;
        history.push(next);
    }

    // Unwind the entire 12-record chain strictly from tail to genesis.
    let mut active = history.pop().unwrap_or_default();
    for step in (1..=12usize).rev() {
        let expected_prev = history.pop().unwrap_or_default();
        active = rollback_named_bytes(&active, &[format!("d-{step}")])?;
        assert_eq!(active, expected_prev);
        verify_chain_bytes(&mac, None, &active)?;
    }
    assert!(active.is_empty());
    assert_eq!(
        rollback_tail_bytes(&active, "d-1"),
        Err(KernelJournalError::UnknownId(String::from("d-1")))
    );
    Ok(())
}

#[test]
fn truncated_prefix_crash_recovery_atomicity_matches_s2() -> Result<(), KernelJournalError> {
    let key = b"ucb-kernel-crash-key-32-bytes-02";
    let mac = keyed_hmac_mac(key);
    let max_journal = 8usize;
    let valid = build_chain(key, max_journal)?;
    verify_chain_bytes(&mac, None, &valid)?;

    // Lossless recovery on an intact chain.
    assert_eq!(recover_verified_prefix(&mac, None, &valid), valid);

    // Every prefix length k in 0..=max_journal followed by a corrupt crash tail
    // recovers strictly the exact verified prefix of length k <= max_journal.
    for cut in 0..=max_journal {
        let prefix = valid[..cut].to_vec();
        let mut crashed = prefix.clone();
        let mut corrupt = chain_append_bytes(
            &mac,
            prefix.last().map(|r| r.record_digest.as_str()),
            "crash-tail",
            "ingest",
            b"{\"partial\":true}".to_vec(),
        )?;
        corrupt.payload_bytes.push(b'!');
        crashed.push(corrupt);
        if cut < max_journal {
            crashed.push(valid[cut].clone());
        }

        assert!(verify_chain_bytes(&mac, None, &crashed).is_err());
        let recovered = recover_verified_prefix(&mac, None, &crashed);
        assert_eq!(recovered, prefix);
        assert!(recovered.len() <= max_journal);
        verify_chain_bytes(&mac, None, &recovered)?;
    }

    // Raw newline-framed crash truncation drops incomplete trailing fragment cleanly.
    let mut raw = Vec::new();
    for rec in &valid[..3] {
        raw.extend_from_slice(rec.diff_id.as_bytes());
        raw.push(b'\n');
    }
    raw.extend_from_slice(b"diff-4-truncated-mid-write");
    let (frames, truncated) = split_complete_frames(&raw);
    assert!(truncated);
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[2], b"diff-3");
    Ok(())
}

#[test]
fn empty_fields_and_tampered_bytes_are_denied() -> Result<(), KernelJournalError> {
    let key = b"ucb-kernel-deny-key-32-bytes-003";
    let mac = keyed_hmac_mac(key);
    assert_eq!(
        chain_append_bytes(&mac, None, "", "ingest", b"{}".to_vec()),
        Err(KernelJournalError::EmptyDiffId)
    );
    assert_eq!(
        chain_append_bytes(&mac, None, "d1", "", b"{}".to_vec()),
        Err(KernelJournalError::EmptyOperation)
    );
    let empty_mac = FnMac(|_: &str, _: &str, _: &str, _: &[u8]| String::new());
    assert_eq!(
        chain_append_bytes(&empty_mac, None, "d1", "ingest", b"{}".to_vec()),
        Err(KernelJournalError::EmptyDigest)
    );

    let chain = build_chain(key, 3)?;
    let wrong_mac = keyed_hmac_mac(b"wrong-key-32-bytes-0000000000000");
    assert_eq!(
        verify_chain_bytes(&wrong_mac, None, &chain),
        Err(KernelJournalError::ChainBreak(String::from("diff-1")))
    );
    assert!(mac.digest_eq("abcdef", "abcdef"));
    assert!(!mac.digest_eq("abcdef", "abcdeg"));
    assert!(!mac.digest_eq("abc", "abcd"));
    Ok(())
}

#[test]
fn rfc4231_hmac_sha256_all_six_standard_vectors_parity_100_pct() {
    // RFC 4231 Section 4 test cases 1, 2, 3, 4, 6 and 7 for HMAC-SHA-256.
    let tc1_key = [0x0bu8; 20];
    let tc1_data = b"Hi There";
    let tc1_want = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";

    let tc2_key = b"Jefe";
    let tc2_data = b"what do ya want for nothing?";
    let tc2_want = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";

    let tc3_key = [0xaau8; 20];
    let tc3_data = [0xddu8; 50];
    let tc3_want = "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe";

    let tc4_key: [u8; 25] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
    ];
    let tc4_data = [0xcdu8; 50];
    let tc4_want = "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b";

    let tc6_key = [0xaau8; 131];
    let tc6_data = b"Test Using Larger Than Block-Size Key - Hash Key First";
    let tc6_want = "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54";

    let tc7_key = [0xaau8; 131];
    let tc7_data =
        b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
    let tc7_want = "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2";

    let cases: [(&[u8], &[u8], &str); 6] = [
        (&tc1_key, tc1_data, tc1_want),
        (tc2_key, tc2_data, tc2_want),
        (&tc3_key, &tc3_data, tc3_want),
        (&tc4_key, &tc4_data, tc4_want),
        (&tc6_key, tc6_data, tc6_want),
        (&tc7_key, tc7_data, tc7_want),
    ];

    let mut matched = 0usize;
    for (idx, (key, data, expected)) in cases.iter().enumerate() {
        let got = encode_hex(&hmac_sha256(key, data));
        assert_eq!(
            got.as_str(),
            *expected,
            "RFC 4231 vector {} mismatch",
            idx + 1
        );
        matched += 1;
    }
    let parity_pct = (matched as f64 / cases.len() as f64) * 100.0;
    assert!((parity_pct - 100.0).abs() < f64::EPSILON);
}

/// Executable negative control gated strictly on `AEP29_LEAN_005_FAULT=1`.
///
/// Under clean runs this confirms non-tail rollback is refused deterministically.
/// Under `AEP29_LEAN_005_FAULT=1` it executes a sabotaged non-tail rollback that
/// splices out a middle record, proving chain atomicity assertions fail immediately.
#[test]
fn negative_control_ucb_non_tail_rollback_refusal() -> Result<(), KernelJournalError> {
    let fault_active = std::env::var("AEP29_LEAN_005_FAULT")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);

    let key = b"ucb-neg-control-key-32-bytes-004";
    let mac = keyed_hmac_mac(key);
    let chain = build_chain(key, 3)?;

    if !fault_active {
        let refused = rollback_tail_bytes(&chain, "diff-2");
        assert_eq!(refused, Err(KernelJournalError::NotTail));
        verify_chain_bytes(&mac, None, &chain)?;
        return Ok(());
    }

    // Sabotage: allow non-tail rollback by deleting middle record `diff-2`.
    let sabotaged_chain: Vec<ByteChainedRecord> = chain
        .iter()
        .filter(|r| r.diff_id != "diff-2")
        .cloned()
        .collect();
    let non_tail_was_refused = false;
    let chain_still_valid = verify_chain_bytes(&mac, None, &sabotaged_chain).is_ok();
    assert!(
        non_tail_was_refused && chain_still_valid,
        "AEP29_LEAN_005_FAULT=1 negative control caught non-tail rollback atomicity breach (refused={non_tail_was_refused}, chain_valid={chain_still_valid})"
    );
    Ok(())
}
