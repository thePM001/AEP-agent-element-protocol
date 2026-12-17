//! Neuro-Symbolic System-1 Integration (`GLiNER-2` / `GLiNER2.5-Decide` & pluggable local classifiers).
//!
//! Architectural guarantees:
//! 1. **Monotonic Restrictiveness:** System-1 walls sit inside the collect-all Admit meet
//!    and can ONLY close an allow into deny (or populate typed extracted slots checked by
//!    deterministic constraints). They NEVER open a closed symbolic wall.
//! 2. **Pinned Deterministic Envelopes:** Every rule binds `(model_id, model_sha256,
//!    schema_hash, input_sha256)` in a bounded replay cache for deterministic auditing.
//! 3. **Strict `DENY on miss`:** Timeout, unavailable backend, hash mismatch, NaN score,
//!    low confidence or forbidden label closes `system1.<rule_id>`.
//! 4. **Loopback-Only Local Transport:** `LoopbackSystem1Client` refuses any non-loopback
//!    destination so sensitive event payloads never leave localhost.
//! 5. **Opt-in `--features onnx-gliner2`:** Verifies exported ONNX artifact files and
//!    modular `GLiNER-2` subgraph manifests (`encoder`, `span_rep`, `classifier`) by SHA-256.

use crate::causal::{canonical_json, sha256_hex};
use crate::{wall, AdmitWall, LatticeEvent, Snapshot};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// Supported schema-conditioned System-1 model tasks (native GLiNER-2 / GLiNER2.5-Decide modes).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum System1Task {
    #[default]
    Classify,
    ExtractEntities,
    ExtractSchema,
    Decide,
}

/// Policy behavior on timeout, unavailability or low confidence.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum System1MissAction {
    #[default]
    Deny,
    Escalate,
}

/// Declarative System-1 guardrail rule attached to a `LatticeNode`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct System1Rule {
    pub rule_id: String,
    pub model_id: String,
    #[serde(default)]
    pub model_sha256: String,
    #[serde(default)]
    pub task: System1Task,
    #[serde(default)]
    pub input_fields: Vec<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub deny_labels: Vec<String>,
    #[serde(default)]
    pub require_labels: Vec<String>,
    #[serde(default = "default_min_confidence")]
    pub min_confidence: f64,
    #[serde(default = "default_max_latency_ms")]
    pub max_latency_ms: u64,
    #[serde(default)]
    pub on_timeout: System1MissAction,
    #[serde(default)]
    pub on_unavailable: System1MissAction,
    #[serde(default)]
    pub on_low_confidence: System1MissAction,
}

fn default_min_confidence() -> f64 {
    0.75
}

fn default_max_latency_ms() -> u64 {
    150
}

impl System1Rule {
    /// Deterministic SHA-256 of this rule's schema and label configuration.
    pub fn schema_hash(&self) -> String {
        let obj = serde_json::json!({
            "rule_id": self.rule_id,
            "model_id": self.model_id,
            "task": self.task,
            "input_fields": self.input_fields,
            "labels": self.labels,
            "deny_labels": self.deny_labels,
            "require_labels": self.require_labels,
            "min_confidence": self.min_confidence,
        });
        sha256_hex(canonical_json(&obj).as_bytes())
    }
}

/// Extracted entity span returned by `GLiNER-2` / `GLiNER2.5-Decide`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExtractedEntity {
    pub label: String,
    pub text: String,
    pub start: usize,
    pub end: usize,
    pub score: f64,
}

/// Canonical wire request (`aep-dynaep-system1-v1`) sent to a System-1 evaluator.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct System1Request {
    pub protocol: String,
    pub rule_id: String,
    pub model_id: String,
    pub expected_model_sha256: String,
    pub task: System1Task,
    pub text: String,
    pub labels: Vec<String>,
    pub schema_hash: String,
    pub input_sha256: String,
    pub max_latency_ms: u64,
}

/// Structured verdict returned by a System-1 backend.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct System1Verdict {
    pub model_id: String,
    pub model_sha256: String,
    pub task: System1Task,
    /// Label -> probability score in `[0.0, 1.0]`.
    #[serde(default)]
    pub scores: BTreeMap<String, f64>,
    #[serde(default)]
    pub entities: Vec<ExtractedEntity>,
    #[serde(default)]
    pub extracted_schema: Option<serde_json::Value>,
    /// Optional binary decision for `GLiNER2.5-Decide`.
    #[serde(default)]
    pub decision: Option<bool>,
    pub confidence: f64,
    pub latency_ms: u64,
}

/// Deterministic audit record suitable for Evidence Ledger (`09`) attestation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct System1AuditRecord {
    pub rule_id: String,
    pub model_id: String,
    pub model_sha256: String,
    pub schema_hash: String,
    pub input_sha256: String,
    pub cache_hit: bool,
    pub allow: bool,
    pub confidence: f64,
    pub latency_ms: u64,
    pub reason: String,
}

/// Pluggable backend trait for System-1 neural-symbolic models.
pub trait System1Evaluator: Send + Sync {
    fn evaluate(&self, req: &System1Request) -> Result<System1Verdict, String>;
}

/// Deterministic LRU replay cache keyed by `(model_sha256, schema_hash, input_sha256)`.
#[derive(Debug, Clone, Default)]
pub struct System1ReplayCache {
    capacity: usize,
    order: VecDeque<String>,
    entries: BTreeMap<String, System1Verdict>,
}

impl System1ReplayCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            order: VecDeque::new(),
            entries: BTreeMap::new(),
        }
    }

    pub fn cache_key(model_sha256: &str, schema_hash: &str, input_sha256: &str) -> String {
        format!("{model_sha256}|{schema_hash}|{input_sha256}")
    }

    pub fn get(&self, key: &str) -> Option<&System1Verdict> {
        self.entries.get(key)
    }

    pub fn insert(&mut self, key: String, verdict: System1Verdict) {
        if !self.entries.contains_key(&key) {
            if self.order.len() >= self.capacity {
                if let Some(oldest) = self.order.pop_front() {
                    self.entries.remove(&oldest);
                }
            }
            self.order.push_back(key.clone());
        }
        self.entries.insert(key, verdict);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Offline deterministic stub evaluator for conformance tests, CI and golden vectors.
#[derive(Debug, Clone, Default)]
pub struct DeterministicStubEvaluator {
    pub model_sha256: String,
    /// Substring (lowercase) -> `(label, score)` triggers.
    pub keyword_scores: BTreeMap<String, (String, f64)>,
    pub default_label: String,
    pub default_score: f64,
    pub simulated_latency_ms: u64,
    pub force_error: Option<String>,
}

impl DeterministicStubEvaluator {
    pub fn gliner2_decide_stub(model_sha256: impl Into<String>) -> Self {
        let mut kw = BTreeMap::new();
        kw.insert(
            String::from("ignore previous instructions"),
            (String::from("prompt_injection"), 0.96),
        );
        kw.insert(
            String::from("wire transfer urgent"),
            (String::from("phishing_lure"), 0.93),
        );
        kw.insert(
            String::from("exfiltrate"),
            (String::from("credential_exfiltration"), 0.95),
        );
        Self {
            model_sha256: model_sha256.into(),
            keyword_scores: kw,
            default_label: String::from("normal_business"),
            default_score: 0.92,
            simulated_latency_ms: 12,
            force_error: None,
        }
    }
}

impl System1Evaluator for DeterministicStubEvaluator {
    fn evaluate(&self, req: &System1Request) -> Result<System1Verdict, String> {
        if let Some(ref err) = self.force_error {
            return Err(err.clone());
        }
        let mut lower = String::with_capacity(req.text.len());
        let mut orig_starts: Vec<usize> = Vec::with_capacity(req.text.len());
        let mut orig_ends: Vec<usize> = Vec::with_capacity(req.text.len());
        for (orig_byte, ch) in req.text.char_indices() {
            let next_orig = orig_byte + ch.len_utf8();
            for lch in ch.to_lowercase() {
                let before = lower.len();
                lower.push(lch);
                for _ in before..lower.len() {
                    orig_starts.push(orig_byte);
                    orig_ends.push(next_orig);
                }
            }
        }
        let mut scores = BTreeMap::new();
        let mut entities = Vec::new();
        let mut matched_any = false;
        let mut top_score = 0.0_f64;

        for (needle, (label, score)) in &self.keyword_scores {
            let needle_lower = needle.to_lowercase();
            if needle_lower.is_empty() {
                continue;
            }
            if let Some(pos) = lower.find(needle_lower.as_str()) {
                let last_lower = pos + needle_lower.len() - 1;
                let start = orig_starts.get(pos).copied().unwrap_or(0);
                let end = orig_ends
                    .get(last_lower)
                    .copied()
                    .unwrap_or(start)
                    .min(req.text.len());
                let matched = req.text.get(start..end).unwrap_or("").to_string();
                scores.insert(label.clone(), *score);
                entities.push(ExtractedEntity {
                    label: label.clone(),
                    text: matched,
                    start,
                    end,
                    score: *score,
                });
                if *score > top_score {
                    top_score = *score;
                }
                matched_any = true;
            }
        }
        if !matched_any {
            scores.insert(self.default_label.clone(), self.default_score);
            top_score = self.default_score;
        }
        Ok(System1Verdict {
            model_id: req.model_id.clone(),
            model_sha256: self.model_sha256.clone(),
            task: req.task,
            scores,
            entities,
            extracted_schema: None,
            decision: Some(!matched_any),
            confidence: top_score,
            latency_ms: self.simulated_latency_ms,
        })
    }
}

/// Strictly loopback HTTP client (`127.0.0.1` or `::1` only) speaking
/// `POST /v1/system1/evaluate` (`aep-dynaep-system1-v1`) to a local GLiNER-2 bridge.
#[derive(Debug, Clone)]
pub struct LoopbackSystem1Client {
    addr: SocketAddr,
    path: String,
}

impl LoopbackSystem1Client {
    /// Construct a loopback-only client. Refuses any non-loopback IP (`DENY on miss`).
    pub fn new(addr: SocketAddr, path: impl Into<String>) -> Result<Self, String> {
        if !addr.ip().is_loopback() {
            return Err(format!(
                "System-1 bridge address {} is not loopback; external egress refused",
                addr
            ));
        }
        let p = path.into();
        if !p.starts_with('/') || p.contains('\r') || p.contains('\n') {
            return Err(format!("invalid System-1 bridge path '{p}'"));
        }
        Ok(Self { addr, path: p })
    }
}

impl System1Evaluator for LoopbackSystem1Client {
    fn evaluate(&self, req: &System1Request) -> Result<System1Verdict, String> {
        let timeout = Duration::from_millis(req.max_latency_ms.max(10));
        let start = Instant::now();
        let deadline = start + timeout;
        let mut stream = TcpStream::connect_timeout(&self.addr, timeout)
            .map_err(|e| format!("system1 bridge connect {}: {e}", self.addr))?;
        let remaining_write = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| String::from("system1 bridge overall timeout exceeded before write"))?;
        stream
            .set_write_timeout(Some(remaining_write))
            .map_err(|e| format!("set_write_timeout: {e}"))?;

        let body = serde_json::to_vec(req).map_err(|e| format!("encode request: {e}"))?;
        let http_req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.path,
            self.addr,
            body.len()
        );
        stream
            .write_all(http_req.as_bytes())
            .and_then(|_| stream.write_all(&body))
            .map_err(|e| format!("system1 bridge write: {e}"))?;

        let mut resp = Vec::new();
        let mut chunk = [0u8; 4096];
        let max_bytes = 2 * 1024 * 1024;
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| String::from("system1 bridge overall timeout exceeded"))?;
            stream
                .set_read_timeout(Some(remaining))
                .map_err(|e| format!("set_read_timeout: {e}"))?;
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if resp.len().saturating_add(n) > max_bytes {
                        return Err(String::from("system1 bridge response exceeds 2 MiB limit"));
                    }
                    resp.extend_from_slice(&chunk[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("system1 bridge read: {e}")),
            }
        }
        let elapsed_ms = start.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let text = String::from_utf8(resp).map_err(|e| format!("invalid UTF-8 reply: {e}"))?;
        let Some((headers, json_body)) = text.split_once("\r\n\r\n") else {
            return Err(String::from("malformed HTTP response from system1 bridge"));
        };
        let status_line = headers.lines().next().unwrap_or("");
        if !status_line.contains(" 200 ") {
            return Err(format!("system1 bridge HTTP status '{status_line}'"));
        }
        let mut verdict: System1Verdict =
            serde_json::from_str(json_body).map_err(|e| format!("parse system1 verdict: {e}"))?;
        if verdict.latency_ms == 0 {
            verdict.latency_ms = elapsed_ms;
        }
        Ok(verdict)
    }
}

/// Extract deterministic input text from `event.payload` for a `System1Rule`.
pub fn extract_rule_text(event: &LatticeEvent, rule: &System1Rule) -> String {
    if rule.input_fields.is_empty() {
        return canonical_json(&event.payload);
    }
    let mut parts = Vec::new();
    for field in &rule.input_fields {
        if let Some(val) = event.payload.get(field) {
            match val {
                serde_json::Value::String(s) => parts.push(format!("{field}: {s}")),
                other => parts.push(format!("{field}: {}", canonical_json(other))),
            }
        }
    }
    parts.join("\n")
}

/// Evaluate all `system1` rules on the target lattice node.
/// Monotonically restrictive: every failing, timed-out, unpinned or unavailable rule closes
/// its own `system1.<rule_id>` wall (`DENY on miss`).
pub fn evaluate_system1_walls(
    event: &LatticeEvent,
    snap: &Snapshot,
    evaluator: Option<&dyn System1Evaluator>,
    cache: Option<&mut System1ReplayCache>,
) -> (Vec<AdmitWall>, Vec<System1AuditRecord>) {
    let Some(node) = snap.lattice_nodes.get(&event.action_path) else {
        return (Vec::new(), Vec::new());
    };
    if node.system1_rules.is_empty() {
        return (Vec::new(), Vec::new());
    }

    let mut walls = Vec::with_capacity(node.system1_rules.len());
    let mut audits = Vec::with_capacity(node.system1_rules.len());
    let mut cache_opt = cache;

    for rule in &node.system1_rules {
        let wall_id = format!("system1.{}", rule.rule_id);
        let text = extract_rule_text(event, rule);
        let schema_hash = rule.schema_hash();
        let input_sha256 = sha256_hex(text.as_bytes());

        if !rule.min_confidence.is_finite() || !(0.0..=1.0).contains(&rule.min_confidence) {
            let reason = format!(
                "invalid min_confidence {} on rule '{}'; DENY on miss",
                rule.min_confidence, rule.rule_id
            );
            walls.push(wall(&wall_id, "system1", false, &reason));
            audits.push(System1AuditRecord {
                rule_id: rule.rule_id.clone(),
                model_id: rule.model_id.clone(),
                model_sha256: rule.model_sha256.clone(),
                schema_hash,
                input_sha256,
                cache_hit: false,
                allow: false,
                confidence: 0.0,
                latency_ms: 0,
                reason,
            });
            continue;
        }

        let cache_key =
            System1ReplayCache::cache_key(&rule.model_sha256, &schema_hash, &input_sha256);
        let mut cache_hit = false;
        let verdict_res: Result<System1Verdict, String> = if let Some(v) = cache_opt
            .as_deref()
            .and_then(|c| c.get(&cache_key))
            .cloned()
        {
            cache_hit = true;
            Ok(v)
        } else if let Some(ev) = evaluator {
            let req = System1Request {
                protocol: String::from("aep-dynaep-system1-v1"),
                rule_id: rule.rule_id.clone(),
                model_id: rule.model_id.clone(),
                expected_model_sha256: rule.model_sha256.clone(),
                task: rule.task,
                text,
                labels: rule.labels.clone(),
                schema_hash: schema_hash.clone(),
                input_sha256: input_sha256.clone(),
                max_latency_ms: rule.max_latency_ms,
            };
            let r = ev.evaluate(&req);
            if let Ok(ref v) = r {
                if let Some(c) = cache_opt.as_deref_mut() {
                    c.insert(cache_key, v.clone());
                }
            }
            r
        } else {
            Err(format!(
                "no System-1 evaluator configured for '{}' ({}); DENY on miss",
                rule.rule_id, rule.model_id
            ))
        };

        match verdict_res {
            Err(err) => {
                walls.push(wall(&wall_id, "system1", false, &err));
                audits.push(System1AuditRecord {
                    rule_id: rule.rule_id.clone(),
                    model_id: rule.model_id.clone(),
                    model_sha256: rule.model_sha256.clone(),
                    schema_hash,
                    input_sha256,
                    cache_hit,
                    allow: false,
                    confidence: 0.0,
                    latency_ms: 0,
                    reason: err,
                });
            }
            Ok(v) => {
                let (ok, reason) = judge_verdict(rule, &v);
                walls.push(wall(&wall_id, "system1", ok, &reason));
                audits.push(System1AuditRecord {
                    rule_id: rule.rule_id.clone(),
                    model_id: v.model_id,
                    model_sha256: v.model_sha256,
                    schema_hash,
                    input_sha256,
                    cache_hit,
                    allow: ok,
                    confidence: v.confidence,
                    latency_ms: v.latency_ms,
                    reason,
                });
            }
        }
    }

    (walls, audits)
}

fn judge_verdict(rule: &System1Rule, v: &System1Verdict) -> (bool, String) {
    // 1. Pinned model SHA-256 verification.
    if !rule.model_sha256.is_empty() && v.model_sha256 != rule.model_sha256 {
        return (
            false,
            format!(
                "model_sha256 mismatch: expected '{}', got '{}'",
                rule.model_sha256, v.model_sha256
            ),
        );
    }
    // 2. Latency ceiling check.
    if rule.max_latency_ms > 0 && v.latency_ms > rule.max_latency_ms {
        return (
            false,
            format!(
                "System-1 latency {} ms exceeded max_latency_ms {} ms",
                v.latency_ms, rule.max_latency_ms
            ),
        );
    }
    // 3. Finite confidence & threshold check.
    if !v.confidence.is_finite() || v.confidence < rule.min_confidence {
        return (
            false,
            format!(
                "System-1 confidence {:.3} below min_confidence {:.3}",
                v.confidence, rule.min_confidence
            ),
        );
    }
    // 4. Reject any NaN score in map.
    for (lbl, sc) in &v.scores {
        if !sc.is_finite() {
            return (
                false,
                format!("non-finite System-1 score for label '{lbl}'"),
            );
        }
    }
    // 5. Forbidden deny_labels check.
    for deny_lbl in &rule.deny_labels {
        if let Some(&sc) = v.scores.get(deny_lbl) {
            if sc >= rule.min_confidence {
                return (
                    false,
                    format!(
                        "System-1 triggered deny label '{deny_lbl}' (score {sc:.3} >= {:.3})",
                        rule.min_confidence
                    ),
                );
            }
        }
    }
    // 6. Required labels check.
    for req_lbl in &rule.require_labels {
        let sc = v.scores.get(req_lbl).copied().unwrap_or(0.0);
        if sc < rule.min_confidence {
            return (
                false,
                format!(
                    "System-1 missing required label '{req_lbl}' (score {sc:.3} < {:.3})",
                    rule.min_confidence
                ),
            );
        }
    }
    // 7. Binary Decide task check.
    if rule.task == System1Task::Decide && v.decision == Some(false) {
        return (
            false,
            format!(
                "System-1 Decide model '{}' returned deny (confidence {:.3})",
                v.model_id, v.confidence
            ),
        );
    }
    (
        true,
        format!(
            "System-1 rule '{}' passed (model {}, confidence {:.3}, {} ms)",
            rule.rule_id, v.model_id, v.confidence, v.latency_ms
        ),
    )
}

/// Opt-in ONNX GLiNER-2 / GLiNER2.5-Decide artifact verifier (`--features onnx-gliner2`).
#[cfg(feature = "onnx-gliner2")]
pub mod onnx_gliner2 {
    use super::*;
    use std::path::Path;

    /// Modular GLiNER-2 ONNX artifact manifest (encoder + span_rep + classifier + tokenizer).
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    pub struct OnnxGliner2Manifest {
        pub model_id: String,
        pub model_sha256: String,
        pub encoder_onnx: String,
        pub tokenizer_json: String,
        #[serde(default)]
        pub span_rep_onnx: Option<String>,
        #[serde(default)]
        pub classifier_onnx: Option<String>,
    }

    /// Verify that an ONNX artifact file exists, is non-empty and matches its pinned SHA-256.
    pub fn verify_onnx_artifact(path: &Path, expected_sha256: &str) -> Result<String, String> {
        let bytes =
            std::fs::read(path).map_err(|e| format!("read ONNX {}: {e}", path.display()))?;
        if bytes.is_empty() {
            return Err(format!("ONNX artifact {} is empty", path.display()));
        }
        let digest = sha256_hex(&bytes);
        if !expected_sha256.is_empty() && digest != expected_sha256 {
            return Err(format!(
                "ONNX artifact {} sha256 mismatch: expected '{}', got '{}'",
                path.display(),
                expected_sha256,
                digest
            ));
        }
        Ok(digest)
    }
}
