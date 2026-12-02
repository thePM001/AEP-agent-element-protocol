use crate::error::PredicateError;
use crate::profile::PredicateProfile;
use crate::scanner::{ScannerId, ScannerPack};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Domain prefix for signed UCB ingest provenance (AEP29-UCB-003).
pub const PROVENANCE_SIGNATURE_CONTEXT: &str = "aep-ucb-provenance-v1";
/// Maximum allowed clock skew (+/- 30 s) on signed provenance timestamps.
pub const PROVENANCE_FRESHNESS_MS: u64 = 30_000;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PredicateVerdict {
    pub ok: bool,
    pub predicate: Option<&'static str>,
    pub scanner_id: Option<ScannerId>,
    pub error: Option<String>,
}

pub fn validate_ingest(
    _profile: PredicateProfile,
    view: &IngestView<'_>,
    pack: &impl ScannerPack,
) -> PredicateVerdict {
    match check_pp(view)
        .and_then(|_| check_ps(view))
        .and_then(|_| check_pc(view, pack))
        .and_then(|_| check_pr(view))
    {
        Ok(()) => PredicateVerdict {
            ok: true,
            predicate: None,
            scanner_id: None,
            error: None,
        },
        Err((pred, scan, msg)) => fail(pred, scan, msg),
    }
}

fn check_pp(view: &IngestView<'_>) -> Result<(), (&'static str, Option<ScannerId>, String)> {
    let Some(p) = view.provenance else {
        return Err(("P_P", None, PredicateError::Provenance.to_string()));
    };
    if p.source.is_empty() || p.protocol.is_empty() || p.session_id.is_empty() {
        return Err(("P_P", None, PredicateError::Provenance.to_string()));
    }
    let expect = canonical_digest(&p.source, &p.protocol, &p.session_id);
    if p.digest.as_deref() != Some(expect.as_str()) {
        return Err(("P_P", None, PredicateError::Provenance.to_string()));
    }
    Ok(())
}

fn check_ps(view: &IngestView<'_>) -> Result<(), (&'static str, Option<ScannerId>, String)> {
    let ct = view.content_type.unwrap_or("");
    if ct != "application/json" && ct != "application/json; charset=utf-8" {
        return Err(("P_S", None, PredicateError::Structural.to_string()));
    }
    if view
        .payload
        .as_object()
        .map(|o| o.is_empty())
        .unwrap_or(true)
        && !view.payload.is_array()
    {
        return Err(("P_S", None, PredicateError::Structural.to_string()));
    }
    Ok(())
}

fn check_pc(
    view: &IngestView<'_>,
    pack: &impl ScannerPack,
) -> Result<(), (&'static str, Option<ScannerId>, String)> {
    let text = view.payload.to_string();
    pack.scan(&text).map_err(|f| {
        (
            "P_C",
            Some(f.scanner_id),
            PredicateError::Scanner(f.scanner_id).to_string(),
        )
    })
}

fn check_pr(view: &IngestView<'_>) -> Result<(), (&'static str, Option<ScannerId>, String)> {
    if view.prior_fingerprints.is_empty() {
        return Ok(());
    }
    // One earlier copy of the payload inside the window is a replay.
    let fp = binding_fingerprint(view.payload);
    if view.prior_fingerprints.contains(&fp) {
        return Err(("P_R", None, PredicateError::Replay.to_string()));
    }
    Ok(())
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

fn fail(pred: &'static str, scan: Option<ScannerId>, msg: String) -> PredicateVerdict {
    PredicateVerdict {
        ok: false,
        predicate: Some(pred),
        scanner_id: scan,
        error: Some(msg),
    }
}
