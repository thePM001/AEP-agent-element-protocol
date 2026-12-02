use aep_scanners::ScannerPipeline;
use serde::Deserialize;

const CORPUS_JSON: &str = include_str!("../../tests/corpus/differential-corpus.json");

#[derive(Deserialize)]
struct CorpusCase {
    id: String,
    parts: Vec<String>,
    expect_hard_blocked: bool,
    expect_class: Option<String>,
    must_not_contain_raw: Option<String>,
    must_redact_secret_index: Option<usize>,
}

#[test]
fn rust_matches_shared_differential_corpus_and_redacts_sensitive_hits() {
    let cases: Vec<CorpusCase> = match serde_json::from_str(CORPUS_JSON) {
        Ok(c) => c,
        Err(e) => panic!("failed to parse differential corpus: {e}"),
    };
    assert!(cases.len() >= 30);

    let pipeline = ScannerPipeline::default_envelope();
    for case in &cases {
        let input = case.parts.concat();
        let res = pipeline.scan(&input);
        assert_eq!(
            res.hard_blocked, case.expect_hard_blocked,
            "case {} hard_blocked mismatch (findings: {:?})",
            case.id, res.findings
        );
        if let Some(cls) = &case.expect_class {
            assert!(
                res.findings.iter().any(|f| f.scanner == *cls),
                "case {} expected scanner class {cls}, got {:?}",
                case.id,
                res.findings
            );
        }
        if let Some(raw) = &case.must_not_contain_raw {
            for f in &res.findings {
                assert!(
                    !f.matched.contains(raw.as_str()),
                    "case {} leaked raw value into finding match: {}",
                    case.id,
                    f.matched
                );
            }
        }
        if let Some(idx) = case.must_redact_secret_index {
            let secret = case.parts[idx..].concat();
            for f in &res.findings {
                assert!(
                    !f.matched.contains(secret.as_str()),
                    "case {} leaked secret into finding match: {}",
                    case.id,
                    f.matched
                );
            }
        }
    }
}
