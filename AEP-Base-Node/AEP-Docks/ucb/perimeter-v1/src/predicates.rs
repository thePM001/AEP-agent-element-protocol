use crate::error::PredicateError;
use crate::profile::PredicateProfile;
use crate::scanner::{ScannerId, ScannerPack};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Domain prefix for signed UCB ingest provenance (AEP29-UCB-003).
pub const PROVENANCE_SIGNATURE_CONTEXT: &str = "aep-ucb-provenance-v1";
/// Maximum allowed clock skew (+/- 30 s) on signed provenance timestamps.
pub const PROVENANCE_FRESHNESS_MS: u64 = 30_000;
/// Maximum allowed JSON nesting depth for untrusted ingest payloads (AEP29-UCB-004).
pub const MAX_JSON_DEPTH: usize = 32;
/// Maximum allowed JSON object keys across an ingest document (AEP29-UCB-004).
pub const MAX_JSON_KEYS: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Provenance {
    pub source: String,
    pub protocol: String,
    pub session_id: String,
    pub digest: Option<String>,
    pub signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

impl Provenance {
    pub fn bound(source: &str, protocol: &str, session_id: &str) -> Self {
        let digest = canonical_digest(source, protocol, session_id);
        Self {
            source: source.into(),
            protocol: protocol.into(),
            session_id: session_id.into(),
            digest: Some(digest),
            signature: None,
            timestamp_ms: None,
            nonce: None,
        }
    }
}

/// Canonical byte message signed for strict cryptographic provenance verification
/// (AEP29-UCB-003): `aep-ucb-provenance-v1|source|protocol|session_id|payload_sha256|timestamp_ms|nonce`.
pub fn provenance_signing_message(
    source: &str,
    protocol: &str,
    session_id: &str,
    payload: &serde_json::Value,
    timestamp_ms: u64,
    nonce: &str,
) -> Vec<u8> {
    let payload_sha256 = {
        let mut h = Sha256::new();
        h.update(payload.to_string().as_bytes());
        hex::encode(h.finalize())
    };
    format!(
        "{PROVENANCE_SIGNATURE_CONTEXT}|{source}|{protocol}|{session_id}|{payload_sha256}|{timestamp_ms}|{nonce}"
    )
    .into_bytes()
}

/// Verify strict provenance freshness, nonce and ML-DSA-65 detached signature over
/// [`provenance_signing_message`].
pub fn verify_provenance_mldsa65(
    p: &Provenance,
    payload: &serde_json::Value,
    signer_public: Option<&[u8]>,
    now_ms: u64,
) -> Result<(), String> {
    if p.source.is_empty() || p.protocol.is_empty() || p.session_id.is_empty() {
        return Err(String::from("provenance fields missing"));
    }
    let expect = canonical_digest(&p.source, &p.protocol, &p.session_id);
    if p.digest.as_deref() != Some(expect.as_str()) {
        return Err(String::from("provenance digest mismatch"));
    }
    let Some(sig_hex) = p
        .signature
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(String::from("provenance signature required in strict mode"));
    };
    let Some(ts) = p.timestamp_ms else {
        return Err(String::from(
            "provenance timestamp_ms required in strict mode",
        ));
    };
    let skew = ts.abs_diff(now_ms);
    if skew > PROVENANCE_FRESHNESS_MS {
        return Err(format!(
            "provenance timestamp_ms outside +/- {PROVENANCE_FRESHNESS_MS} ms window (skew {skew} ms)"
        ));
    }
    let Some(nonce) = p.nonce.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(String::from("provenance nonce required in strict mode"));
    };
    let Some(signer) = signer_public.filter(|k| !k.is_empty()) else {
        return Err(String::from(
            "no provenance signer key registered for agent",
        ));
    };
    let sig_bytes =
        hex::decode(sig_hex).map_err(|_| String::from("provenance signature is not valid hex"))?;
    let msg = provenance_signing_message(&p.source, &p.protocol, &p.session_id, payload, ts, nonce);
    aep_lattice_crypto::mldsa65_verify_detached(&msg, &sig_bytes, signer)
        .map_err(|_| String::from("provenance signature verification failed"))
}

pub struct IngestView<'a> {
    pub provenance: Option<&'a Provenance>,
    pub payload: &'a serde_json::Value,
    pub content_type: Option<&'a str>,
    pub body_len: usize,
    pub prior_fingerprints: &'a [String],
}

/// Single closed perimeter predicate or scanner finding collected during ingest
/// validation (AEP29-UCB-004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PredicateFailure {
    pub predicate: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanner_id: Option<ScannerId>,
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PredicateVerdict {
    pub ok: bool,
    pub predicate: Option<&'static str>,
    pub scanner_id: Option<ScannerId>,
    pub error: Option<String>,
    pub failures: Vec<PredicateFailure>,
}

/// True when `content_type` names `application/json` (optionally with `charset=utf-8`).
pub fn is_json_content_type(content_type: Option<&str>) -> bool {
    let Some(raw) = content_type else {
        return false;
    };
    let lower = raw.trim().to_ascii_lowercase();
    if lower == "application/json" {
        return true;
    }
    if let Some(rest) = lower.strip_prefix("application/json;") {
        let param = rest.trim().replace(' ', "");
        return param == "charset=utf-8" || param == "charset=\"utf-8\"";
    }
    false
}

/// Iterative O(N) lexical scan of raw JSON bytes enforcing maximum nesting depth
/// and maximum total object keys BEFORE `serde_json` parses into a value tree.
pub fn check_raw_json_bounds(raw: &[u8], max_depth: usize, max_keys: usize) -> Result<(), String> {
    let mut in_string = false;
    let mut escaped = false;
    let mut stack: Vec<u8> = Vec::new();
    let mut key_count: usize = 0;

    for &b in raw {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                stack.push(b);
                if stack.len() > max_depth {
                    return Err(format!("JSON nesting depth exceeds maximum of {max_depth}"));
                }
            }
            b'}' | b']' => {
                let _ = stack.pop();
            }
            b':' if stack.last() == Some(&b'{') => {
                key_count += 1;
                if key_count > max_keys {
                    return Err(format!(
                        "JSON object key count exceeds maximum of {max_keys}"
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Iterative stack walk over a parsed `serde_json::Value` enforcing maximum nesting
/// depth and maximum total object keys without recursion.
pub fn check_value_bounds(
    value: &serde_json::Value,
    max_depth: usize,
    max_keys: usize,
) -> Result<(), String> {
    let mut stack: Vec<(&serde_json::Value, usize)> = vec![(value, 0)];
    let mut key_count: usize = 0;
    while let Some((node, depth)) = stack.pop() {
        match node {
            serde_json::Value::Object(map) => {
                let next_depth = depth + 1;
                if next_depth > max_depth {
                    return Err(format!("JSON nesting depth exceeds maximum of {max_depth}"));
                }
                key_count = key_count.saturating_add(map.len());
                if key_count > max_keys {
                    return Err(format!(
                        "JSON object key count exceeds maximum of {max_keys}"
                    ));
                }
                for child in map.values() {
                    stack.push((child, next_depth));
                }
            }
            serde_json::Value::Array(arr) => {
                let next_depth = depth + 1;
                if next_depth > max_depth {
                    return Err(format!("JSON nesting depth exceeds maximum of {max_depth}"));
                }
                for child in arr {
                    stack.push((child, next_depth));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Evaluate all four perimeter predicates (`P_P`, `P_S`, `P_C` via `scan_all`, `P_R`)
/// in collect-all mode without short-circuiting.
pub fn validate_ingest(
    profile: PredicateProfile,
    view: &IngestView<'_>,
    pack: &impl ScannerPack,
) -> PredicateVerdict {
    validate_ingest_with_metadata(profile, view, &[], pack)
}

/// Evaluate all four perimeter predicates in collect-all mode, also scanning
/// `extra_texts` (envelope metadata fields such as `action_path`, `target_id` and
/// provenance strings) under `P_C`.
pub fn validate_ingest_with_metadata(
    profile: PredicateProfile,
    view: &IngestView<'_>,
    extra_texts: &[String],
    pack: &impl ScannerPack,
) -> PredicateVerdict {
    let mut failures = Vec::new();
    check_pp(view, &mut failures);
    check_ps(view, &mut failures);
    check_pc_all(view, extra_texts, pack, &mut failures);
    check_pr(view, &mut failures);
    if profile == PredicateProfile::Paper005Vsa {
        if let Err(reason) = crate::vsa::check_paper005_vsa_diagnostic(view.payload) {
            failures.push(PredicateFailure {
                predicate: String::from("P_VSA"),
                scanner_id: None,
                error: reason,
            });
        }
    }
    verdict_from_failures(failures)
}

fn intern_predicate_str(pred: &str) -> &'static str {
    match pred {
        "P_P" => "P_P",
        "P_S" => "P_S",
        "P_C" => "P_C",
        "P_R" => "P_R",
        "P_VSA" => "P_VSA",
        "profile" => "profile",
        _ => "unknown",
    }
}

fn verdict_from_failures(failures: Vec<PredicateFailure>) -> PredicateVerdict {
    if failures.is_empty() {
        return PredicateVerdict {
            ok: true,
            predicate: None,
            scanner_id: None,
            error: None,
            failures,
        };
    }
    let first = &failures[0];
    let predicate = Some(intern_predicate_str(&first.predicate));
    let scanner_id = first.scanner_id;
    let error = Some(first.error.clone());
    PredicateVerdict {
        ok: false,
        predicate,
        scanner_id,
        error,
        failures,
    }
}

fn check_pp(view: &IngestView<'_>, failures: &mut Vec<PredicateFailure>) {
    let Some(p) = view.provenance else {
        failures.push(PredicateFailure {
            predicate: String::from("P_P"),
            scanner_id: None,
            error: PredicateError::Provenance.to_string(),
        });
        return;
    };
    if p.source.is_empty() || p.protocol.is_empty() || p.session_id.is_empty() {
        failures.push(PredicateFailure {
            predicate: String::from("P_P"),
            scanner_id: None,
            error: PredicateError::Provenance.to_string(),
        });
        return;
    }
    let expect = canonical_digest(&p.source, &p.protocol, &p.session_id);
    if p.digest.as_deref() != Some(expect.as_str()) {
        failures.push(PredicateFailure {
            predicate: String::from("P_P"),
            scanner_id: None,
            error: PredicateError::Provenance.to_string(),
        });
    }
}

fn check_ps(view: &IngestView<'_>, failures: &mut Vec<PredicateFailure>) {
    if !is_json_content_type(view.content_type) {
        failures.push(PredicateFailure {
            predicate: String::from("P_S"),
            scanner_id: None,
            error: format!(
                "{} (content-type {:?})",
                PredicateError::Structural,
                view.content_type
            ),
        });
    }
    if view
        .payload
        .as_object()
        .map(|o| o.is_empty())
        .unwrap_or(true)
        && !view.payload.is_array()
    {
        failures.push(PredicateFailure {
            predicate: String::from("P_S"),
            scanner_id: None,
            error: PredicateError::Structural.to_string(),
        });
    }
    if let Err(reason) = check_value_bounds(view.payload, MAX_JSON_DEPTH, MAX_JSON_KEYS) {
        failures.push(PredicateFailure {
            predicate: String::from("P_S"),
            scanner_id: None,
            error: format!("{}: {reason}", PredicateError::Structural),
        });
    }
}

fn check_pc_all(
    view: &IngestView<'_>,
    extra_texts: &[String],
    pack: &impl ScannerPack,
    failures: &mut Vec<PredicateFailure>,
) {
    let mut seen: Vec<ScannerId> = Vec::new();
    let payload_text = view.payload.to_string();
    let mut corpus: Vec<&str> = vec![payload_text.as_str()];
    if let Some(p) = view.provenance {
        corpus.push(p.source.as_str());
        corpus.push(p.protocol.as_str());
        corpus.push(p.session_id.as_str());
    }
    for extra in extra_texts {
        if !extra.is_empty() {
            corpus.push(extra.as_str());
        }
    }
    for segment in corpus {
        for finding in pack.scan_all(segment) {
            if !seen.contains(&finding.scanner_id) {
                seen.push(finding.scanner_id);
                failures.push(PredicateFailure {
                    predicate: String::from("P_C"),
                    scanner_id: Some(finding.scanner_id),
                    error: PredicateError::Scanner(finding.scanner_id).to_string(),
                });
            }
        }
    }
}

fn check_pr(view: &IngestView<'_>, failures: &mut Vec<PredicateFailure>) {
    if view.prior_fingerprints.is_empty() {
        return;
    }
    // One earlier copy of the payload inside the window is a replay.
    let fp = binding_fingerprint(view.payload);
    if view.prior_fingerprints.contains(&fp) {
        failures.push(PredicateFailure {
            predicate: String::from("P_R"),
            scanner_id: None,
            error: PredicateError::Replay.to_string(),
        });
    }
}

/// SHA-256 replay fingerprint of a canonical JSON payload (AEP-SEC-010 WP2: replaces
/// 32-bit rolling polynomial hash).
pub fn binding_fingerprint(payload: &serde_json::Value) -> String {
    let mut h = Sha256::new();
    h.update(b"aep.ucb.perimeter.replay.v1\n");
    h.update(payload.to_string().as_bytes());
    hex::encode(h.finalize())
}

fn canonical_digest(source: &str, protocol: &str, session_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(source.as_bytes());
    h.update(b"|");
    h.update(protocol.as_bytes());
    h.update(b"|");
    h.update(session_id.as_bytes());
    hex::encode(h.finalize())
}
