use aep_nodelet_ext::{
    assemble_and_verify_receipt, rfc6962_leaf_hash_hex, rfc6962_node_hash_hex, verify_checkpoint,
    verify_checkpoint_chain, EvidenceLedger, HostCrypto, ProofStep, ReferenceHost,
    DEFAULT_MAX_CHECKPOINTS, DEFAULT_MAX_WINDOW_LEAVES, GENESIS_CHAIN_HASH, MAX_FRONTIER_PEAKS,
};

fn largest_pow2_lt(n: usize) -> usize {
    let mut p = 1usize;
    while (p << 1) < n {
        p <<= 1;
    }
    p
}

fn ref_merkle_root(leaves: &[String], crypto: &dyn HostCrypto) -> String {
    match leaves.len() {
        0 => GENESIS_CHAIN_HASH.to_string(),
        1 => leaves[0].clone(),
        n => {
            let split = largest_pow2_lt(n);
            let left = ref_merkle_root(&leaves[..split], crypto);
            let right = ref_merkle_root(&leaves[split..], crypto);
            rfc6962_node_hash_hex(&left, &right, crypto).expect("ref node hash")
        }
    }
}

fn ref_merkle_proof(
    leaves: &[String],
    index: usize,
    crypto: &dyn HostCrypto,
    out: &mut Vec<ProofStep>,
) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let split = largest_pow2_lt(n);
    if index < split {
        ref_merkle_proof(&leaves[..split], index, crypto, out);
        out.push(ProofStep {
            sibling_hex: ref_merkle_root(&leaves[split..], crypto),
            sibling_is_right: true,
        });
    } else {
        ref_merkle_proof(&leaves[split..], index - split, crypto, out);
        out.push(ProofStep {
            sibling_hex: ref_merkle_root(&leaves[..split], crypto),
            sibling_is_right: false,
        });
    }
}

#[test]
fn defaults_and_bounds_clamping_hold() {
    let def = EvidenceLedger::default();
    assert_eq!(def.max_window_leaves(), DEFAULT_MAX_WINDOW_LEAVES);
    assert_eq!(def.max_checkpoints(), DEFAULT_MAX_CHECKPOINTS);
    assert_eq!(def.last_chain_hash_hex(), GENESIS_CHAIN_HASH);
    assert_eq!(def.last_checkpoint_hash_hex(), GENESIS_CHAIN_HASH);
    assert!(def.is_empty());

    let clamped = EvidenceLedger::with_bounds(0, 0);
    assert_eq!(clamped.max_window_leaves(), 1);
    assert_eq!(clamped.max_checkpoints(), 1);
}

#[test]
fn frontier_matches_recursive_rfc6962_bit_for_bit_across_200_leaves() {
    let host = ReferenceHost::default();
    let mut ledger = EvidenceLedger::with_bounds(7, 5);
    let mut all_leaves = Vec::new();
    let mut prev_chain = GENESIS_CHAIN_HASH.to_string();

    for i in 0..200usize {
        let payload = format!("nodelet-event-{i:04}");
        let leaf_hex = rfc6962_leaf_hash_hex(payload.as_bytes(), &host);
        all_leaves.push(leaf_hex.clone());

        let rec = ledger.append(
            &format!("el-{i:04x}"),
            10 + i as u64,
            payload.as_bytes(),
            &host,
        );
        assert_eq!(rec.leaf_index, i as u64);
        assert_eq!(rec.tree_size, (i + 1) as u64);
        assert_eq!(rec.leaf_hex, leaf_hex);
        assert_eq!(rec.prev_chain_hash_hex, prev_chain);
        assert!(assemble_and_verify_receipt(&rec, &host));
        prev_chain = rec.chain_hash_hex.clone();

        let expected_root = ref_merkle_root(&all_leaves, &host);
        let mut expected_proof = Vec::new();
        ref_merkle_proof(&all_leaves, i, &host, &mut expected_proof);
        assert_eq!(rec.merkle_root_hex, expected_root, "root mismatch at {i}");
        assert_eq!(rec.inclusion_path, expected_proof, "proof mismatch at {i}");
        assert_eq!(ledger.merkle_root_hex(&host), expected_root);
        assert!(ledger.frontier_len() <= MAX_FRONTIER_PEAKS);
        assert!(ledger.retained_leaves() < ledger.max_window_leaves());
        assert!(ledger.checkpoints().len() <= ledger.max_checkpoints());
    }

    assert_eq!(ledger.total_leaves(), 200);
    assert_eq!(ledger.evicted_leaves(), 196); // 28 full epochs of 7
    assert_eq!(ledger.retained_leaves(), 4);
    assert_eq!(ledger.checkpoints().len(), 5);
    assert_eq!(ledger.evicted_checkpoints(), 23);

    let cps: Vec<_> = ledger.checkpoints().iter().cloned().collect();
    assert!(verify_checkpoint_chain(&cps, None, &host));
    assert_eq!(cps[0].epoch, 23);
    assert_eq!(cps[4].epoch, 27);
    assert_eq!(cps[4].end_leaf_index, 196);
}

#[test]
fn checkpoint_chain_and_tamper_rejection_work() {
    let host = ReferenceHost::default();
    let mut ledger = EvidenceLedger::with_bounds(4, 10);
    for i in 0..10u64 {
        let _ = ledger.append(&format!("e-{i}"), i, format!("p-{i}").as_bytes(), &host);
    }
    assert_eq!(ledger.checkpoints().len(), 2);
    assert_eq!(ledger.retained_leaves(), 2);
    let partial = ledger.seal_checkpoint(&host).expect("seal partial epoch");
    assert_eq!(partial.epoch, 2);
    assert_eq!(partial.start_leaf_index, 8);
    assert_eq!(partial.end_leaf_index, 10);
    assert_eq!(partial.leaf_count, 2);
    assert_eq!(ledger.retained_leaves(), 0);
    assert!(ledger.seal_checkpoint(&host).is_none());

    let cps: Vec<_> = ledger.checkpoints().iter().cloned().collect();
    assert!(verify_checkpoint_chain(
        &cps,
        Some(GENESIS_CHAIN_HASH),
        &host
    ));

    // Tampered root or digest fails verification.
    let mut bad = cps[1].clone();
    bad.merkle_root_hex = GENESIS_CHAIN_HASH.to_string();
    assert!(!verify_checkpoint(&bad, &host));

    let mut broken_chain = cps.clone();
    broken_chain[2].prev_checkpoint_hash_hex = GENESIS_CHAIN_HASH.to_string();
    assert!(!verify_checkpoint_chain(
        &broken_chain,
        Some(GENESIS_CHAIN_HASH),
        &host
    ));

    let json = partial.to_json().to_canonical_string();
    assert!(json.contains("\"epoch\":2"));
    assert!(json.contains("\"leaf_count\":2"));

    if std::env::var("AEP_NDLT022_FAULT").as_deref() == Ok("1") {
        assert!(
            verify_checkpoint(&bad, &host),
            "fault injected: tampered checkpoint must fail verification"
        );
    }
}

#[test]
fn window_of_one_seals_every_append_and_chains_epochs() {
    let host = ReferenceHost::default();
    let mut ledger = EvidenceLedger::with_bounds(1, 3);
    for i in 0..8u64 {
        let rec = ledger.append("single", i, format!("v-{i}").as_bytes(), &host);
        assert!(assemble_and_verify_receipt(&rec, &host));
        assert_eq!(ledger.retained_leaves(), 0);
        assert!(ledger.checkpoints().len() <= 3);
    }
    assert_eq!(ledger.total_leaves(), 8);
    assert_eq!(ledger.evicted_leaves(), 8);
    assert_eq!(ledger.checkpoints().len(), 3);
    assert_eq!(ledger.evicted_checkpoints(), 5);
    let cps: Vec<_> = ledger.checkpoints().iter().cloned().collect();
    assert!(verify_checkpoint_chain(&cps, None, &host));
    assert_eq!(cps[0].epoch, 5);
    assert_eq!(cps[2].epoch, 7);

    if std::env::var("AEP_NDLT022_FAULT").as_deref() == Ok("1") {
        assert!(
            !verify_checkpoint_chain(&cps, None, &host),
            "fault injected: inverted valid chain assertion"
        );
    }
}

#[test]
fn remains_strictly_bounded_over_20000_appends() {
    let host = ReferenceHost::default();
    let mut ledger = EvidenceLedger::with_bounds(64, 16);
    let mut last_rec = None;
    for i in 0..20_000u64 {
        last_rec = Some(ledger.append("bulk", i, b"x", &host));
    }
    let rec = last_rec.expect("last receipt");
    assert!(assemble_and_verify_receipt(&rec, &host));
    assert_eq!(ledger.total_leaves(), 20_000);
    assert!(ledger.retained_leaves() < 64);
    assert_eq!(ledger.checkpoints().len(), 16);
    assert_eq!(ledger.frontier_len(), 20_000u64.count_ones() as usize);
    assert!(ledger.frontier_len() <= MAX_FRONTIER_PEAKS);
    assert_eq!(
        ledger.evicted_leaves() + ledger.retained_leaves() as u64,
        ledger.total_leaves()
    );
}
