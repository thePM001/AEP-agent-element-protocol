//! Cross-language golden conformance vector test for `agentmesh-identity.json`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use aep_agentmesh::did::{canonical_did_signing_payload, DidDocument};
use aep_agentmesh::revocation::RevocationStore;
use aep_agentmesh::tls::expected_spiffe_uri;
use serde::Deserialize;
use serde_json::Value;
use std::path::PathBuf;

#[derive(Deserialize)]
struct VectorFile {
    cases: Vec<VectorCase>,
}

#[derive(Deserialize)]
struct VectorCase {
    id: String,
    input: Value,
    expect: Value,
}

fn parse_spiffe(uri: &str) -> Option<(String, String, String)> {
    let rest = uri.strip_prefix("spiffe://")?;
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() != 3 {
        return None;
    }
    let (td, kind, name) = (parts[0], parts[1], parts[2]);
    if td.is_empty() || name.is_empty() || (kind != "agent" && kind != "dock") {
        return None;
    }
    let valid = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    if !valid(td) || !valid(name) {
        return None;
    }
    Some((td.to_string(), kind.to_string(), name.to_string()))
}

#[test]
fn agentmesh_identity_golden_vectors_match_rust() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/vectors/v1/agentmesh-identity.json");
    let raw = std::fs::read_to_string(&path).expect("read agentmesh-identity.json");
    let vectors: VectorFile = serde_json::from_str(&raw).expect("parse vectors");
    assert!(!vectors.cases.is_empty());

    for case in &vectors.cases {
        match case.input["kind"].as_str().expect("kind") {
            "spiffe" => {
                let uri = case.input["uri"].as_str().expect("uri");
                let parsed = parse_spiffe(uri);
                let expect_valid = case.expect["valid"].as_bool().expect("valid");
                assert_eq!(parsed.is_some(), expect_valid, "case {}", case.id);
                if let Some((td, kind, name)) = parsed {
                    assert_eq!(Some(td.as_str()), case.expect["trust_domain"].as_str());
                    assert_eq!(Some(kind.as_str()), case.expect["kind"].as_str());
                    assert_eq!(Some(name.as_str()), case.expect["name"].as_str());
                    assert_eq!(expected_spiffe_uri(&td, &name, kind == "dock"), uri);
                }
            }
            "did_canonical" => {
                let doc: DidDocument =
                    serde_json::from_value(case.input["document"].clone()).expect("did doc");
                let canon = canonical_did_signing_payload(&doc).expect("canonicalize");
                assert_eq!(
                    canon,
                    case.expect["canonical_json"]
                        .as_str()
                        .expect("canonical_json"),
                    "case {}",
                    case.id
                );
            }
            "revocation_serial" => {
                let raw_serial = case.input["raw_serial"].as_str().expect("raw_serial");
                assert_eq!(
                    RevocationStore::normalize_hex(raw_serial),
                    case.expect["normalized"].as_str().expect("normalized"),
                    "case {}",
                    case.id
                );
            }
            other => panic!("unexpected vector kind {other}"),
        }
    }
}
