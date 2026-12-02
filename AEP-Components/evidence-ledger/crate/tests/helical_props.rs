//! Algebraic and invariant property proofs for AEP 2.9 Component 09 (Evidence Ledger).

use aep_evidence_ledger::{
    generate_consistency_proof, generate_inclusion_proof, rfc6962_compute_root,
    verify_consistency_proof, verify_inclusion_proof, EntryAppendInput, HelicalLedger,
    HelixVerifyOptions, TokenUsage, VerificationKind, VerificationRungInput,
};
use proptest::prelude::*;
use serde_json::json;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Every leaf in an RFC 6962 tree has a valid inclusion proof, and any mutated leaf fails.
    #[test]
    fn prop_rfc6962_inclusion_sound_and_complete(
        leaves in prop::collection::vec("[a-z0-9_-]{1,24}", 1..=20)
    ) {
        let root = rfc6962_compute_root(&leaves);
        for (idx, leaf) in leaves.iter().enumerate() {
            let proof = generate_inclusion_proof(&leaves, idx);
            prop_assert!(proof.is_some());
            if let Some(p) = proof {
                prop_assert!(verify_inclusion_proof(leaf, &p, &root));
                let mutated = format!("{leaf}-mutated");
                prop_assert!(!verify_inclusion_proof(&mutated, &p, &root));
            }
        }
    }

    /// Odd-length RFC 6962 trees never collide with tail-duplicated trees (closes CVE-2012-2459 class).
    #[test]
    fn prop_rfc6962_rejects_odd_tail_duplication(
        leaves in prop::collection::vec("[a-z0-9]{1,16}", 1..=15)
            .prop_filter("odd length", |v| v.len() % 2 == 1)
    ) {
        let root_odd = rfc6962_compute_root(&leaves);
        let mut duplicated = leaves.clone();
        if let Some(last) = leaves.last().cloned() {
            duplicated.push(last);
        }
        let root_dup = rfc6962_compute_root(&duplicated);
        prop_assert_ne!(root_odd, root_dup);
    }

    /// RFC 6962 append-only consistency proofs hold for every prefix 0 <= m <= n and reject mutated prefixes.
    #[test]
    fn prop_rfc6962_consistency_holds_for_all_prefixes(
        leaves in prop::collection::vec("[a-z0-9]{1,16}", 1..=18),
        split_raw in 0usize..18usize
    ) {
        let n = leaves.len();
        let m = split_raw % (n + 1);
        let old_root = rfc6962_compute_root(&leaves[..m]);
        let new_root = rfc6962_compute_root(&leaves);
        let proof = generate_consistency_proof(&leaves, m);
        prop_assert!(proof.is_some());
        if let Some(p) = proof {
            prop_assert!(verify_consistency_proof(&old_root, m, &new_root, n, &p));
            if m > 0 && m < n {
                // Mutating one byte of old_root must invalidate consistency.
                let mut forged = old_root.clone();
                let replacement = if forged.starts_with('0') { '1' } else { '0' };
                forged.replace_range(0..1, &replacement.to_string());
                prop_assert!(!verify_consistency_proof(&forged, m, &new_root, n, &p));
            }
        }
    }

    /// Coupled Double-Helix Dual-DAG remains strictly acyclic, monotonic in product-poset coordinates,
    /// obeys bounded pitch and detects any metadata mutation across randomized multi-actor traces.
    #[test]
    fn prop_helical_dag_invariants_and_tamper_detection(
        steps in prop::collection::vec((0u8..3u8, any::<bool>()), 2..=14),
        max_pitch in 2usize..=5usize
    ) {
        let actors = ["agent-alpha", "agent-beta", "agent-gamma"];
        let ledger_res = HelicalLedger::new("prop-helix", Some(max_pitch));
        prop_assert!(ledger_res.is_ok());
        let Ok(mut ledger) = ledger_res else { return Ok(()); };

        for (i, (actor_idx, seal_after)) in steps.iter().enumerate() {
            if ledger.unverified_pitch() >= max_pitch {
                let sealed = ledger.seal_verification_rung(VerificationRungInput {
                    ts: format!("2026-12-02T08:{:02}:00.000Z", i % 60),
                    kind: VerificationKind::MerkleCheckpoint,
                    witness_id: "prop-witness".into(),
                    entry_frontier: None,
                    verif_parents: None,
                    metadata: json!({"auto": true, "step": i}),
                    signatures: Vec::new(),
                });
                prop_assert!(sealed.is_ok());
            }

            let actor = actors[(*actor_idx as usize) % actors.len()];
            let added = ledger.append_entry(EntryAppendInput {
                ts: format!("2026-12-02T08:{:02}:30.000Z", i % 60),
                actor_id: actor.into(),
                entry_type: "action:evaluate".into(),
                parents: None,
                anchor_verif_id: None,
                compensates_vertex_id: None,
                data: json!({"step": i, "decision": "allow"}),
                state_ref: None,
                tokens: Some(TokenUsage {
                    input: (i as u64) + 1,
                    output: 2,
                    total: (i as u64) + 3,
                }),
                cost: None,
                policy_scope_hash: None,
            });
            prop_assert!(added.is_ok());
            prop_assert!(ledger.unverified_pitch() <= max_pitch);

            if *seal_after {
                let sealed = ledger.seal_verification_rung(VerificationRungInput {
                    ts: format!("2026-12-02T08:{:02}:45.000Z", i % 60),
                    kind: VerificationKind::MerkleCheckpoint,
                    witness_id: "prop-witness".into(),
                    entry_frontier: None,
                    verif_parents: None,
                    metadata: json!({"step": i}),
                    signatures: Vec::new(),
                });
                prop_assert!(sealed.is_ok());
            }
        }

        let report = ledger.verify_helix(&HelixVerifyOptions {
            max_unverified_pitch: Some(max_pitch),
            min_quorum: 0,
            ..HelixVerifyOptions::default()
        });
        prop_assert!(report.valid, "errors: {:?}", report.errors);
        prop_assert!(report.acyclic_union);
        prop_assert!(report.unverified_pitch <= max_pitch);

        // Tampering timestamp on the first entry must invalidate the helix.
        let mut tampered = ledger.clone();
        tampered.entries[0].ts = "2099-01-01T00:00:00.000Z".into();
        let bad_report = tampered.verify_helix(&HelixVerifyOptions::default());
        prop_assert!(!bad_report.valid);
    }
}
