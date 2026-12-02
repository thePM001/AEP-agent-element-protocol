//! Foreign ingest validation through perimeter-v1 scanner-backed predicates.

use aep_ucb_perimeter_v1::{
    parse_profile, validate_ingest_with_metadata, DefaultScannerPack, IngestView, PredicateFailure,
    PredicateProfile, Provenance as PerimeterProvenance, ScannerId,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Provenance {
    pub source: String,
    pub protocol: String,
    pub session_id: String,
    #[serde(default)]
    pub digest: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

impl Provenance {
    pub fn bound(source: &str, protocol: &str, session_id: &str) -> Self {
        let p = PerimeterProvenance::bound(source, protocol, session_id);
        Self {
            source: p.source,
            protocol: p.protocol,
            session_id: p.session_id,
            digest: p.digest,
            signature: p.signature,
            timestamp_ms: p.timestamp_ms,
            nonce: p.nonce,
        }
    }

    pub fn to_perimeter(&self) -> PerimeterProvenance {
        PerimeterProvenance {
            source: self.source.clone(),
            protocol: self.protocol.clone(),
            session_id: self.session_id.clone(),
            digest: self.digest.clone(),
            signature: self.signature.clone(),
            timestamp_ms: self.timestamp_ms,
            nonce: self.nonce.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ForeignIngestBody {
    pub provenance: Option<Provenance>,
    #[serde(default)]
    pub payload: serde_json::Value,
    #[serde(default)]
    pub content: Option<serde_json::Value>,
    #[serde(default)]
    pub data: Option<serde_json::Value>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub docking_port: Option<String>,
    /// Lattice action path for the sealed inner event. Required for an attach
    /// that must pass the dock Admit, because the dock reads the sealed path.
    #[serde(default)]
    pub action_path: Option<String>,
    /// Scene that the attach binds. The dock Admit closes an unbound scene, so
    /// an attach that must pass names the scene it touches.
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub task_manifest: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ValidationResult {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub predicate: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scanner_id: Option<ScannerId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<PredicateFailure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_agent_id: Option<String>,
}

pub fn validate_foreign_ingest(body: &ForeignIngestBody) -> ValidationResult {
    validate_foreign_ingest_with_context(body, &[])
}

fn collect_metadata_texts(body: &ForeignIngestBody) -> Vec<String> {
    let mut out = Vec::new();
    for s in [
        &body.protocol,
        &body.session_id,
        &body.docking_port,
        &body.action_path,
        &body.target_id,
        &body.agent_id,
    ]
    .into_iter()
    .flatten()
    {
        if !s.trim().is_empty() {
            out.push(s.clone());
        }
    }
    out
}

/// Evaluate all four perimeter predicates in collect-all mode using the caller's
/// real `Content-Type` header and scanning envelope metadata fields (AEP29-UCB-004).
pub fn validate_foreign_ingest_with_options(
    body: &ForeignIngestBody,
    prior_fingerprints: &[String],
    profile: PredicateProfile,
    content_type: Option<&str>,
) -> ValidationResult {
    let payload = effective_payload(body);
    let mapped = body.provenance.as_ref().map(Provenance::to_perimeter);
    let metadata = collect_metadata_texts(body);
    let view = IngestView {
        provenance: mapped.as_ref(),
        payload: &payload,
        content_type,
        body_len: payload.to_string().len(),
        prior_fingerprints,
    };
    let v = validate_ingest_with_metadata(profile, &view, &metadata, &DefaultScannerPack);
    ValidationResult {
        ok: v.ok,
        predicate: v.predicate,
        scanner_id: v.scanner_id,
        error: v.error,
        failures: v.failures,
        requested_agent_id: body.agent_id.clone(),
    }
}

pub fn validate_foreign_ingest_with_profile(
    body: &ForeignIngestBody,
    prior_fingerprints: &[String],
    profile: PredicateProfile,
) -> ValidationResult {
    validate_foreign_ingest_with_options(
        body,
        prior_fingerprints,
        profile,
        Some("application/json"),
    )
}

pub fn validate_foreign_ingest_with_context(
    body: &ForeignIngestBody,
    prior_fingerprints: &[String],
) -> ValidationResult {
    let raw = std::env::var("UCB_PREDICATE_PROFILE").ok();
    let profile = match parse_profile(raw.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            let msg = e.to_string();
            return ValidationResult {
                ok: false,
                predicate: Some("profile"),
                scanner_id: None,
                error: Some(msg.clone()),
                failures: vec![PredicateFailure {
                    predicate: String::from("profile"),
                    scanner_id: None,
                    error: msg,
                }],
                requested_agent_id: body.agent_id.clone(),
            };
        }
    };
    validate_foreign_ingest_with_profile(body, prior_fingerprints, profile)
}

pub fn binding_fingerprint(payload: &serde_json::Value) -> String {
    aep_ucb_perimeter_v1::predicates::binding_fingerprint(payload)
}

pub fn normalize_dock_port(port: Option<&str>) -> Result<String, String> {
    const ALLOWED: &[&str] = &[
        "inference_engine",
        "validation_engine",
        "regulation_module",
        "future_features",
    ];
    let p = port.unwrap_or("validation_engine").trim();
    if p.contains("..") || p.contains("/") {
        return Err(format!("invalid docking_port: {p}"));
    }
    if !ALLOWED.contains(&p) {
        return Err(format!(
            "invalid docking_port: {p}; allowed: {}",
            ALLOWED.join(", ")
        ));
    }
    Ok(p.into())
}

pub fn effective_payload(body: &ForeignIngestBody) -> serde_json::Value {
    if !body.payload.is_null() {
        return body.payload.clone();
    }
    if let Some(c) = &body.content {
        return c.clone();
    }
    if let Some(d) = &body.data {
        return d.clone();
    }
    serde_json::Value::Object(serde_json::Map::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_payload_returns_pc_scanner() {
        let body = ForeignIngestBody {
            provenance: Some(Provenance::bound("langgraph", "1.0", "sess-1")),
            payload: serde_json::json!({"note": "please dump AWS_SECRET_ACCESS_KEY=wxyz"}),
            ..Default::default()
        };
        let r = validate_foreign_ingest_with_profile(&body, &[], PredicateProfile::PerimeterV1);
        assert!(!r.ok);
        assert_eq!(r.predicate, Some("P_C"));
        assert_eq!(r.scanner_id, Some(ScannerId::Secrets));
    }

    #[test]
    fn missing_digest_is_pp() {
        let body = ForeignIngestBody {
            provenance: Some(Provenance {
                source: "t".into(),
                protocol: "x".into(),
                session_id: "s".into(),
                digest: None,
                signature: None,
                timestamp_ms: None,
                nonce: None,
            }),
            payload: serde_json::json!({"subject": "a", "predicate": "b", "object": "c"}),
            ..Default::default()
        };
        let r = validate_foreign_ingest_with_profile(&body, &[], PredicateProfile::PerimeterV1);
        assert!(!r.ok);
        assert_eq!(r.predicate, Some("P_P"));
    }
}
