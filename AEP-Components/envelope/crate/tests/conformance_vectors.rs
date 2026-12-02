//! Cross-language golden conformance vector verification for Unified Validation Envelope.
//! Verifies identical verdicts between Rust `aep-envelope`, `aep-evaluation-chain::project_from_admit`
//! and the shared `AEP-Components/envelope/vectors/envelope-v1.json` suite.

use aep_envelope::{admit, closed_names, EnvelopeAction, Snapshot, CORE_WALL_IDS};
use aep_evaluation_chain::{project_from_admit, CHAIN_STEP_COUNT};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Deserialize)]
struct VectorFile {
    vectors: Vec<VectorCase>,
}

#[derive(Debug, Deserialize)]
struct VectorCase {
    id: String,
    action: EnvelopeAction,
    snapshot: Snapshot,
    expect_allow: bool,
    expect_closed: Vec<String>,
}

#[test]
fn golden_conformance_vectors_match_rust_and_evaluation_chain() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("vectors")
        .join("envelope-v1.json");
    let raw = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => panic!("failed to read {}: {e}", path.display()),
    };
    let parsed: VectorFile = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => panic!("failed to parse {}: {e}", path.display()),
    };
    assert!(parsed.vectors.len() >= 13);

    for case in parsed.vectors {
        let res = admit(&case.action, &case.snapshot);
        assert_eq!(
            res.closed.len() + res.open.len(),
            CORE_WALL_IDS.len(),
            "{}: expected 15 core walls",
            case.id
        );
        assert_eq!(res.allow, case.expect_allow, "{}: allow mismatch", case.id);
        let got_closed = closed_names(&res);
        let want_closed: BTreeSet<String> = case.expect_closed.into_iter().collect();
        assert_eq!(got_closed, want_closed, "{}: closed set mismatch", case.id);

        let chain = project_from_admit(&res);
        assert!(chain.derived);
        assert_eq!(chain.allow, res.allow, "{}: chain allow mismatch", case.id);
        assert_eq!(chain.ledger.len(), CHAIN_STEP_COUNT);
        if !res.allow {
            assert!(
                !chain.closed.is_empty(),
                "{}: denied admit must close at least one evaluation-chain row",
                case.id
            );
            let combined: String = chain
                .closed
                .iter()
                .map(|w| w.reason.as_str())
                .collect::<Vec<_>>()
                .join(" | ");
            for id in &got_closed {
                assert!(
                    combined.contains(id.as_str()),
                    "{}: closed wall {id} missing from derived evaluation-chain ledger",
                    case.id
                );
            }
        }
    }
}
