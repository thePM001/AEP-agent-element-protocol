//! Property-based (`proptest`) algebraic, metric and index equivalence proofs for
//! `aep-lattice-memory-core`.

use aep_lattice_memory_core::fca::{Bitset256, FormalContext};
use aep_lattice_memory_core::merkle::{merkle_leaf_hash, merkle_node_hash, MemoryInclusionProof};
use aep_lattice_memory_core::{
    Attractor, DomainIndex, Fingerprint, FingerprintKind, MemoKey, MemoPolicyScope,
    ShardedExactMemo, SimHash, WallRow,
};
use proptest::prelude::*;

fn arb_simhash() -> impl Strategy<Value = SimHash> {
    (any::<u64>(), any::<u64>(), any::<u64>(), any::<u64>())
        .prop_map(|(w0, w1, w2, w3)| SimHash([w0, w1, w2, w3]))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn simhash_hamming_metric_satisfies_symmetry_identity_and_triangle_inequality(
        a in arb_simhash(),
        b in arb_simhash(),
        c in arb_simhash(),
    ) {
        prop_assert_eq!(a.distance(&a), 0);
        prop_assert_eq!(a.score(&a), 256);
        prop_assert_eq!(a.distance(&b), b.distance(&a));
        prop_assert!(a.distance(&c) <= a.distance(&b) + b.distance(&c));
    }

    #[test]
    fn fca_galois_adjunction_and_closure_axioms_hold(
        rows in prop::collection::vec(prop::collection::vec(0usize..8, 0..5), 1..12),
        subset_indices in prop::collection::vec(0usize..8, 0..5),
        extra_indices in prop::collection::vec(0usize..8, 0..5),
    ) {
        let obs: Vec<(String, u64, Vec<String>)> = rows
            .iter()
            .enumerate()
            .map(|(idx, attrs)| {
                let names = attrs.iter().map(|a| format!("attr-{a}")).collect();
                (format!("obj-{idx}"), 1u64, names)
            })
            .collect();
        let ctx = FormalContext::from_observations(&obs);
        let mut x = Bitset256::EMPTY;
        for &i in &subset_indices {
            if i < ctx.attr_count() {
                x.insert(i);
            }
        }
        let mut y = x;
        for &i in &extra_indices {
            if i < ctx.attr_count() {
                y.insert(i);
            }
        }
        let cx = ctx.closure(&x);
        let cy = ctx.closure(&y);
        // Extensivity: X subseteq closure(X)
        prop_assert!(x.is_subset_of(&cx));
        // Monotonicity: X subseteq Y => closure(X) subseteq closure(Y)
        prop_assert!(cx.is_subset_of(&cy));
        // Idempotence: closure(closure(X)) == closure(X)
        prop_assert_eq!(ctx.closure(&cx), cx);
        // Galois adjunction on extent E = intent_to_extent(X): X subseteq extent_to_intent(E)
        let ext = ctx.intent_to_extent(&x);
        prop_assert!(x.is_subset_of(&ctx.extent_to_intent(&ext)));
    }

    #[test]
    fn rfc6962_merkle_inclusion_verifies_every_leaf_and_rejects_index_swap(
        raw_leaves in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..64), 2..20),
    ) {
        let leaves: Vec<Vec<u8>> = raw_leaves
            .into_iter()
            .enumerate()
            .map(|(i, mut body)| {
                let mut rec = Vec::with_capacity(4 + body.len());
                rec.extend_from_slice(&(i as u32).to_le_bytes());
                rec.append(&mut body);
                rec
            })
            .collect();
        let h0 = merkle_leaf_hash(&leaves[0]);
        prop_assert_ne!(
            h0,
            merkle_node_hash(&h0, &h0)
        );
        let slices: Vec<&[u8]> = leaves.iter().map(Vec::as_slice).collect();
        for idx in 0..slices.len() {
            let proof = MemoryInclusionProof::prove(&slices, idx).expect("proof");
            prop_assert!(proof.verify());
            let mut tampered = proof.clone();
            tampered.leaf_hash[0] ^= 1;
            prop_assert!(!tampered.verify());
            let mut swapped = proof.clone();
            swapped.leaf_index = ((idx + 1) % slices.len()) as u64;
            prop_assert!(!swapped.verify());
        }
    }

    #[test]
    fn sharded_memo_isolates_policy_scopes_and_bounds_memory(
        inputs in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..48), 1..40),
        byte_a in any::<u8>(),
    ) {
        let byte_b = byte_a.wrapping_add(1);
        let scope_a = MemoPolicyScope::from_walls([byte_a; 32], &[String::from("w1")]);
        let scope_b = MemoPolicyScope::from_walls([byte_b; 32], &[String::from("w1")]);
        let memo = ShardedExactMemo::new(16, 4096);
        memo.set_policy_scope(scope_a);
        for item in &inputs {
            let key = MemoKey::of_scoped("writing", &scope_a.gap_policy_digest, &scope_a.wall_set_digest, item);
            memo.insert(key, vec![WallRow {
                id: String::from("w1"),
                family: String::from("writing"),
                closed: false,
                reason: String::new(),
            }]);
        }
        prop_assert!(memo.len() <= 16);
        prop_assert!(memo.bytes() <= 4096);
        memo.set_policy_scope(scope_b);
        prop_assert_eq!(memo.len(), 0);
    }
}

#[test]
fn sublinear_band_table_nearest_matches_exact_scan_under_eviction_and_reinforce() {
    let mut index = DomainIndex::new(FingerprintKind::SimHash);
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    let mut next_u64 = || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        state
    };
    let bases: Vec<SimHash> = (0..16)
        .map(|_| SimHash([next_u64(), next_u64(), next_u64(), next_u64()]))
        .collect();

    for key in 1..=2300i64 {
        let mut h = bases[(key as usize) % bases.len()];
        let flips = (next_u64() % 40) as usize;
        for _ in 0..flips {
            let bit = (next_u64() % 256) as usize;
            h.0[bit / 64] ^= 1u64 << (bit % 64);
        }
        let mut digest = [0u8; 32];
        digest[..8].copy_from_slice(&key.to_le_bytes());
        index
            .insert(Attractor {
                key,
                fingerprint: Fingerprint::SimHash(h),
                shape_digest: digest,
                support: 1 + (key as u64 % 3),
                formed_at_unix: 1_000 + key,
                last_seen_unix: 1_000 + key,
            })
            .unwrap();
    }
    assert!(index.has_chunk_table());

    for step in 0..40i64 {
        let evict = index.eviction_candidate().expect("candidate");
        let expected_min = index
            .attractors()
            .into_iter()
            .min_by_key(|a| (a.support, a.last_seen_unix, a.key))
            .unwrap()
            .key;
        assert_eq!(evict, expected_min);

        let new_key = 5_000 + step;
        let mut h = bases[(step as usize) % bases.len()];
        h.0[0] ^= next_u64() & 0xFFFF;
        let mut digest = [0u8; 32];
        digest[..8].copy_from_slice(&new_key.to_le_bytes());
        index
            .replace(
                evict,
                Attractor {
                    key: new_key,
                    fingerprint: Fingerprint::SimHash(h),
                    shape_digest: digest,
                    support: 2,
                    formed_at_unix: 9_000 + step,
                    last_seen_unix: 9_000 + step,
                },
            )
            .unwrap();
        let _ = index.reinforce(new_key, 9_500 + step);
    }

    for q_idx in 0..60usize {
        let mut q = bases[q_idx % bases.len()];
        for _ in 0..(q_idx % 34) {
            let bit = (next_u64() % 256) as usize;
            q.0[bit / 64] ^= 1u64 << (bit % 64);
        }
        let fp = Fingerprint::SimHash(q);
        for min_score in [256, 244, 230, 220, 200] {
            assert_eq!(
                index.nearest(&fp, min_score),
                index.scan(&fp, 1, min_score).first().copied()
            );
        }
    }
}
