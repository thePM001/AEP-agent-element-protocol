//! Cross-language golden conformance test for `aep-admit` against
//! `AEP-Components/admit/vectors/admit-golden.json`.

use aep_admit::{admit_collect_all, admit_collect_all_strict, compile_writing_walls, AdmitWall};
use serde_json::Value;

#[test]
fn rust_admit_matches_golden_conformance_vectors() {
    let raw = include_str!("../../vectors/admit-golden.json");
    let doc: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(e) => panic!("invalid golden JSON: {e}"),
    };

    let writing_cases = match doc["writing_cases"].as_array() {
        Some(arr) => arr,
        None => panic!("missing writing_cases"),
    };
    assert!(writing_cases.len() >= 15);
    for case in writing_cases {
        let name = case["name"].as_str().unwrap_or("unnamed");
        let text = case["text"].as_str().unwrap_or("");
        let expected: Vec<String> = case["expected_closed"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let walls = compile_writing_walls(text);
        assert_eq!(walls.len(), 11, "{name}: must emit all 11 writing walls");
        let actual: Vec<String> = walls
            .iter()
            .filter(|w| w.closed)
            .map(|w| w.id.trim_start_matches("writing:").to_string())
            .collect();
        assert_eq!(actual, expected, "writing case {name} diverged");
    }

    let collect_cases = match doc["collect_all_cases"].as_array() {
        Some(arr) => arr,
        None => panic!("missing collect_all_cases"),
    };
    for case in collect_cases {
        let name = case["name"].as_str().unwrap_or("unnamed");
        let strict = case["strict"].as_bool().unwrap_or(false);
        let walls: Vec<AdmitWall> = case["walls"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|w| {
                        let id = w["id"].as_str().unwrap_or("");
                        let closed = w["closed"].as_bool().unwrap_or(true);
                        let reason = w["reason"].as_str().unwrap_or("");
                        if closed {
                            AdmitWall::close(id, reason)
                        } else {
                            AdmitWall::open(id)
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let res = if strict {
            admit_collect_all_strict(&walls)
        } else {
            admit_collect_all(&walls)
        };
        let mut rev = walls.clone();
        rev.reverse();
        let res_rev = if strict {
            admit_collect_all_strict(&rev)
        } else {
            admit_collect_all(&rev)
        };
        assert_eq!(res.allow, res_rev.allow, "{name}: order independence");
        assert_eq!(
            res.closed_set_key(),
            res_rev.closed_set_key(),
            "{name}: closed set key"
        );
        let expected_allow = case["expected_allow"].as_bool().unwrap_or(false);
        let expected_ids: Vec<String> = case["expected_closed_ids"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(res.allow, expected_allow, "{name}: allow verdict");
        assert_eq!(res.closed_ids(), expected_ids, "{name}: closed ids");
    }
}
