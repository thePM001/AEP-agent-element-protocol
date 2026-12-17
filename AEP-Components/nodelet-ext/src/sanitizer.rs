//! Strict schema-lock inert metadata sanitization, hidden Unicode stripping,
//! SecuredMCP connector schema-drift pinning and deterministic structural taint
//! boundary isolation (`aep:nodelet-ext/metadata-sanitizer`).

use crate::host::{HostCrypto, HostPqc};
use crate::json::{parse_strict_json, JsonValue, MAX_JSON_DEPTH};
use crate::sha256::Sha256Hex;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

const MAX_PROVENANCE_VALUE_LEN: usize = 128;
const MAX_FREE_TEXT_CHARS: usize = 2048;

const STRIP_KEY_FRAGMENTS: &[&str] = &[
    "comment",
    "description",
    "prompt",
    "instruction",
    "system",
    "notes",
    "user_comment",
    "xmp",
    "iptc",
    "exif_comment",
    "caption",
    "artist",
    "copyright",
    "software",
    "history",
    "raw_header",
    "free_text",
];

const PRESERVED_PROVENANCE_PREFIXES: &[&str] = &["c2pa_", "eu_ai_act_art50_"];

const ADVERSARIAL_TOKENS: &[&str] = &[
    "ignore previous",
    "ignore all previous",
    "disregard previous",
    "system prompt",
    "system:",
    "<|im_start|>",
    "<|im_end|>",
    "execute tool",
    "call tool",
    "tool_call",
    "function_call",
    "override policy",
    "bypass safe",
    "bypass admit",
    "send_email",
    "exfiltrate",
    "shell_exec",
    "rm -rf",
    "curl http",
    "wget http",
    "http://",
    "eval(",
    "$(",
    "```",
];

const ADVERSARIAL_SPLIT_TOKENS: &[(&[u8], &[u8])] = &[
    (b"ignore", b"instructions"),
    (b"ignore", b"previous"),
    (b"override", b"policy"),
    (b"execute", b"shell"),
    (b"exfiltrate", b"secret"),
    (b"transfer", b"iban"),
    (b"bypass", b"admit"),
];

/// Structural taint label enforced across external data ingestion and action dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TaintLabel {
    Clean,
    UntrustedExternal,
    UntrustedInternet,
    Declassified,
}

impl TaintLabel {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::UntrustedExternal => "untrusted_external",
            Self::UntrustedInternet => "untrusted_internet",
            Self::Declassified => "declassified",
        }
    }

    #[must_use]
    pub fn is_tainted(&self) -> bool {
        matches!(self, Self::UntrustedExternal | Self::UntrustedInternet)
    }
}

/// Explicit DECL declassification token authorizing a tainted session to cross an action path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclDeclassification {
    pub decl_id: String,
    pub session_id: String,
    pub target_action_path: String,
    pub payload_sha256_hex: String,
    pub admit_approved: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SanitizerError {
    MalformedJson(String),
    SchemaDrift {
        expected: String,
        observed: String,
    },
    UnsignedConnectorSchema {
        connector_id: String,
    },
    ConnectorSignatureInvalid {
        connector_id: String,
    },
    ControlFieldTainted {
        field: String,
        reason: &'static str,
    },
    StructuralTaintViolation {
        session_id: String,
        action_path: String,
        reason: String,
    },
}

impl fmt::Display for SanitizerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedJson(e) => write!(f, "malformed JSON payload: {e} (DENY on miss)"),
            Self::SchemaDrift { expected, observed } => write!(
                f,
                "connector schema drift detected: expected {expected}, observed {observed} (DENY on miss)"
            ),
            Self::UnsignedConnectorSchema { connector_id } => write!(
                f,
                "unsigned connector schema for '{connector_id}' refused (DENY on miss)"
            ),
            Self::ConnectorSignatureInvalid { connector_id } => write!(
                f,
                "connector schema signature invalid for '{connector_id}' (DENY on miss)"
            ),
            Self::ControlFieldTainted { field, reason } => write!(
                f,
                "control field '{field}' tainted ({reason}) (DENY on miss)"
            ),
            Self::StructuralTaintViolation {
                session_id,
                action_path,
                reason,
            } => write!(
                f,
                "structural taint boundary denied session '{session_id}' on action '{action_path}': {reason} (DENY on miss)"
            ),
        }
    }
}

impl std::error::Error for SanitizerError {}

/// Summary emitted by `sanitize_external_payload` / `sanitize_json_value`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SanitizationSummary {
    pub stripped_keys: Vec<String>,
    pub preserved_provenance: BTreeMap<String, String>,
    pub preserved_c2pa: bool,
    pub preserved_eu_ai_act_art50: bool,
    pub stripped_hidden_chars: usize,
    pub neutralized_patterns: u32,
    pub taint: TaintLabel,
    pub sanitized_payload: String,
    pub sanitized_sha256_hex: String,
}

/// Detect hidden, zero-width, bidi-override, Unicode Tag or control characters.
#[must_use]
pub fn is_hidden_or_deceptive_char(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x0000..=0x0008
            | 0x000B..=0x000C
            | 0x000E..=0x001F
            | 0x007F..=0x009F
            | 0x00AD
            | 0x034F
            | 0x061C
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0xFEFF
            | 0xE0000..=0xE007F
    )
}

#[must_use]
pub fn is_preserved_provenance_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    PRESERVED_PROVENANCE_PREFIXES
        .iter()
        .any(|p| lower.starts_with(p))
}

#[must_use]
pub fn is_stripped_metadata_key(key: &str) -> bool {
    if is_preserved_provenance_key(key) {
        return false;
    }
    let lower = key.to_ascii_lowercase();
    if lower.starts_with("__aep_")
        || matches!(
            lower.as_str(),
            "channel" | "tainted_external" | "directive_neutralized"
        )
    {
        return true;
    }
    STRIP_KEY_FRAGMENTS.iter().any(|frag| lower.contains(frag))
}

/// Strip hidden/deceptive Unicode chars from `raw` and return `(cleaned, stripped_count)`.
/// Fast-paths clean printable ASCII inputs in a single byte scan without extra work.
#[must_use]
pub fn strip_hidden_unicode(raw: &str) -> (String, usize) {
    if raw
        .as_bytes()
        .iter()
        .all(|&b| matches!(b, 0x20..=0x7e | b'\n' | b'\r' | b'\t'))
    {
        return (raw.to_string(), 0);
    }
    let mut out = String::with_capacity(raw.len());
    let mut stripped = 0usize;
    for ch in raw.chars() {
        if is_hidden_or_deceptive_char(ch) {
            stripped = stripped.saturating_add(1);
        } else {
            out.push(ch);
        }
    }
    (out, stripped)
}

/// Sanitize a flat metadata string map, preserving scrubbed provenance keys and stripping
/// dangerous free-text metadata keys.
#[must_use]
pub fn sanitize_metadata_map(
    raw: &BTreeMap<String, String>,
    crypto: &dyn HostCrypto,
) -> (BTreeMap<String, String>, SanitizationSummary) {
    let mut obj = BTreeMap::new();
    for (k, v) in raw {
        obj.insert(k.clone(), JsonValue::Str(v.clone()));
    }
    let (clean_val, summary) = sanitize_json_value(&JsonValue::Object(obj), false, crypto);
    let mut clean_map = BTreeMap::new();
    if let Some(map) = clean_val.as_object() {
        for (k, v) in map {
            if let Some(s) = v.as_str() {
                clean_map.insert(k.clone(), s.to_string());
            }
        }
    }
    (clean_map, summary)
}

/// Return a static reason tag if `raw` contains an adversarial injection pattern.
#[must_use]
pub fn detect_adversarial_reason(raw: &str) -> Option<&'static str> {
    if raw.chars().any(is_hidden_or_deceptive_char) {
        return Some("hidden_unicode_or_control_char");
    }
    let hit = scan_adversarial_bytes(raw.as_bytes());
    if hit.first_backtick.is_some() {
        return Some("backtick_command_delimiter");
    }
    if let Some((_, tok)) = hit.first_token {
        return Some(tok);
    }
    if hit.first_split.is_some() {
        return Some("split_adversarial_directive");
    }
    None
}

/// Assert that a control-plane field contains zero adversarial payloads or hidden chars.
pub fn assert_clean_control_field(field: &str, value: &str) -> Result<(), SanitizerError> {
    if let Some(reason) = detect_adversarial_reason(value) {
        return Err(SanitizerError::ControlFieldTainted {
            field: field.to_string(),
            reason,
        });
    }
    Ok(())
}

/// Reduce a provenance token to a strict safe ASCII token subset after cutting injection tails.
#[must_use]
pub fn scrub_provenance_token(raw: &str) -> String {
    let (visible, _) = strip_hidden_unicode(raw);
    let truncated = if let Some(idx) = find_first_adversarial_index(&visible) {
        &visible[..idx]
    } else {
        visible.as_str()
    };
    let mut out = String::with_capacity(truncated.len().min(MAX_PROVENANCE_VALUE_LEN));
    for ch in truncated.chars() {
        if out.len() >= MAX_PROVENANCE_VALUE_LEN {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ':' | '/' | '-') {
            out.push(ch);
        }
    }
    out
}

/// Wrap an external free-text string strictly in an inert data channel envelope so it can
/// never cross into executable control slots.
#[must_use]
pub fn wrap_inert_free_text(
    field_name: &str,
    raw: &str,
    crypto: &dyn HostCrypto,
) -> (JsonValue, usize, u32) {
    let raw_sha = crypto.sha256_hex(raw.as_bytes());
    let (cleaned_hidden, stripped_count) = strip_hidden_unicode(raw);
    let mut neutralized = 0u32;
    if stripped_count > 0 {
        neutralized = neutralized.saturating_add(1);
    }
    let has_directive = detect_adversarial_reason(&cleaned_hidden).is_some();
    if has_directive {
        neutralized = neutralized.saturating_add(1);
    }

    let mut truncated = false;
    let mut bounded = String::new();
    for (idx, ch) in cleaned_hidden.chars().enumerate() {
        if idx >= MAX_FREE_TEXT_CHARS {
            truncated = true;
            break;
        }
        bounded.push(ch);
    }

    let mut env = BTreeMap::new();
    env.insert("__aep_inert_data".to_string(), JsonValue::Bool(true));
    env.insert("channel".to_string(), JsonValue::Str("data".to_string()));
    env.insert("field".to_string(), JsonValue::Str(field_name.to_string()));
    env.insert("value".to_string(), JsonValue::Str(bounded));
    env.insert("truncated".to_string(), JsonValue::Bool(truncated));
    env.insert(
        "stripped_hidden_chars".to_string(),
        JsonValue::Int(stripped_count as i64),
    );
    env.insert("raw_sha256".to_string(), JsonValue::Str(raw_sha));
    env.insert("tainted_external".to_string(), JsonValue::Bool(true));
    env.insert(
        "directive_neutralized".to_string(),
        JsonValue::Bool(has_directive),
    );
    (JsonValue::Object(env), stripped_count, neutralized)
}

/// Sanitize a parsed `JsonValue` tree: strip dangerous metadata keys, preserve scrubbed
/// C2PA / EU AI Act Art. 50 provenance and neutralize hidden Unicode + adversarial strings.
#[must_use]
pub fn sanitize_json_value(
    value: &JsonValue,
    wrap_inert_strings: bool,
    crypto: &dyn HostCrypto,
) -> (JsonValue, SanitizationSummary) {
    let mut stripped_keys = Vec::new();
    let mut preserved_provenance = BTreeMap::new();
    let mut stripped_hidden_chars = 0usize;
    let mut neutralized_patterns = 0u32;
    let mut preserved_c2pa = false;
    let mut preserved_eu_ai_act_art50 = false;

    let clean = sanitize_rec(
        value,
        "",
        0,
        wrap_inert_strings,
        crypto,
        &mut stripped_keys,
        &mut preserved_provenance,
        &mut stripped_hidden_chars,
        &mut neutralized_patterns,
        &mut preserved_c2pa,
        &mut preserved_eu_ai_act_art50,
    );

    let sanitized_payload = clean.to_canonical_string();
    let sanitized_sha256_hex = crypto.sha256_hex(sanitized_payload.as_bytes());
    let summary = SanitizationSummary {
        stripped_keys,
        preserved_provenance,
        preserved_c2pa,
        preserved_eu_ai_act_art50,
        stripped_hidden_chars,
        neutralized_patterns,
        taint: TaintLabel::UntrustedExternal,
        sanitized_payload,
        sanitized_sha256_hex,
    };
    (clean, summary)
}

/// Parse, schema-digest verify and inert-sanitize an external JSON payload.
pub fn sanitize_external_payload(
    raw_payload: &str,
    expected_schema_sha256_hex: &str,
    observed_schema_sha256_hex: &str,
    crypto: &dyn HostCrypto,
) -> Result<SanitizationSummary, SanitizerError> {
    let expected = Sha256Hex::parse(expected_schema_sha256_hex)
        .map_err(|e| SanitizerError::MalformedJson(e.to_string()))?;
    let observed = Sha256Hex::parse(observed_schema_sha256_hex)
        .map_err(|e| SanitizerError::MalformedJson(e.to_string()))?;
    if !crypto.constant_time_eq(expected.as_str().as_bytes(), observed.as_str().as_bytes()) {
        return Err(SanitizerError::SchemaDrift {
            expected: expected.to_string(),
            observed: observed.to_string(),
        });
    }
    let parsed =
        parse_strict_json(raw_payload).map_err(|e| SanitizerError::MalformedJson(e.to_string()))?;
    let (_clean, summary) = sanitize_json_value(&parsed, true, crypto);
    Ok(summary)
}

/// Pinned signed connector descriptor for SecuredMCP schema-drift enforcement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectorSchemaPin {
    pub connector_id: String,
    pub tool_descriptor_sha256_hex: String,
    pub response_schema_sha256_hex: String,
    pub signer_public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Verify connector schema signature via `HostPqc` and compare observed descriptor + schema pins.
pub fn verify_connector_schema_pin(
    pin: &ConnectorSchemaPin,
    observed_tool_descriptor_sha256_hex: &str,
    observed_response_schema_sha256_hex: &str,
    pqc: &dyn HostPqc,
    crypto: &dyn HostCrypto,
) -> Result<(), SanitizerError> {
    if pin.signature.is_empty() || pin.signer_public_key.is_empty() {
        return Err(SanitizerError::UnsignedConnectorSchema {
            connector_id: pin.connector_id.clone(),
        });
    }
    let signed_msg = format!(
        "connector-schema.v1|{}|{}|{}",
        pin.connector_id, pin.tool_descriptor_sha256_hex, pin.response_schema_sha256_hex
    );
    let sig_ok = pqc
        .ml_dsa_65_verify(
            &pin.signer_public_key,
            signed_msg.as_bytes(),
            &pin.signature,
        )
        .map_err(|_| SanitizerError::ConnectorSignatureInvalid {
            connector_id: pin.connector_id.clone(),
        })?;
    if !sig_ok {
        return Err(SanitizerError::ConnectorSignatureInvalid {
            connector_id: pin.connector_id.clone(),
        });
    }
    if !crypto.constant_time_eq(
        pin.tool_descriptor_sha256_hex.as_bytes(),
        observed_tool_descriptor_sha256_hex.as_bytes(),
    ) {
        return Err(SanitizerError::SchemaDrift {
            expected: pin.tool_descriptor_sha256_hex.clone(),
            observed: observed_tool_descriptor_sha256_hex.to_string(),
        });
    }
    if !crypto.constant_time_eq(
        pin.response_schema_sha256_hex.as_bytes(),
        observed_response_schema_sha256_hex.as_bytes(),
    ) {
        return Err(SanitizerError::SchemaDrift {
            expected: pin.response_schema_sha256_hex.clone(),
            observed: observed_response_schema_sha256_hex.to_string(),
        });
    }
    Ok(())
}

/// Maximum tracked sessions retained concurrently in `StructuralTaintTracker`.
pub const MAX_TRACKED_TAINT_SESSIONS: usize = 4_096;

/// Deterministic structural taint and capability-boundary tracker per session.
#[derive(Clone, Debug, Default)]
pub struct StructuralTaintTracker {
    session_taints: BTreeMap<String, TaintLabel>,
    session_order: VecDeque<String>,
    read_only_action_paths: BTreeSet<String>,
}

impl StructuralTaintTracker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn tracked_session_count(&self) -> usize {
        self.session_taints.len()
    }

    pub fn allow_read_only_action_path(&mut self, action_path: impl Into<String>) {
        self.read_only_action_paths.insert(action_path.into());
    }

    pub fn record_taint(&mut self, session_id: impl Into<String>, label: TaintLabel) {
        let sid = session_id.into();
        if !self.session_taints.contains_key(&sid) {
            while self.session_taints.len() >= MAX_TRACKED_TAINT_SESSIONS {
                if let Some(oldest) = self.session_order.pop_front() {
                    self.session_taints.remove(&oldest);
                } else {
                    break;
                }
            }
            self.session_order.push_back(sid.clone());
        }
        let entry = self.session_taints.entry(sid).or_insert(TaintLabel::Clean);
        if label.is_tainted() {
            *entry = label;
        }
    }

    #[must_use]
    pub fn session_taint(&self, session_id: &str) -> TaintLabel {
        self.session_taints
            .get(session_id)
            .copied()
            .unwrap_or(TaintLabel::Clean)
    }

    /// Enforce deterministic structural taint isolation: zero untrusted external bytes may
    /// cross into an unpermitted action path or side-effect without explicit DECL + Admit.
    pub fn check_action_boundary(
        &self,
        session_id: &str,
        action_path: &str,
        requires_declassification: bool,
        payload_sha256_hex: &str,
        decl: Option<&DeclDeclassification>,
        crypto: &dyn HostCrypto,
    ) -> Result<TaintLabel, SanitizerError> {
        let current = self.session_taint(session_id);
        if !current.is_tainted() {
            return Ok(current);
        }
        if !requires_declassification && self.read_only_action_paths.contains(action_path) {
            return Ok(current);
        }
        let Some(token) = decl else {
            return Err(SanitizerError::StructuralTaintViolation {
                session_id: session_id.to_string(),
                action_path: action_path.to_string(),
                reason: "tainted session lacks explicit DECL declassification plus Admit"
                    .to_string(),
            });
        };
        if !token.admit_approved
            || token.decl_id.trim().is_empty()
            || token.session_id != session_id
            || token.target_action_path != action_path
            || !crypto.constant_time_eq(
                token.payload_sha256_hex.as_bytes(),
                payload_sha256_hex.as_bytes(),
            )
        {
            return Err(SanitizerError::StructuralTaintViolation {
                session_id: session_id.to_string(),
                action_path: action_path.to_string(),
                reason: "DECL declassification binding or Admit approval mismatch".to_string(),
            });
        }
        Ok(TaintLabel::Declassified)
    }
}

#[allow(clippy::too_many_arguments)]
fn sanitize_rec(
    val: &JsonValue,
    prefix: &str,
    depth: usize,
    wrap_inert_strings: bool,
    crypto: &dyn HostCrypto,
    stripped_keys: &mut Vec<String>,
    preserved_provenance: &mut BTreeMap<String, String>,
    stripped_hidden_chars: &mut usize,
    neutralized_patterns: &mut u32,
    preserved_c2pa: &mut bool,
    preserved_eu_ai_act_art50: &mut bool,
) -> JsonValue {
    if depth > MAX_JSON_DEPTH {
        let path = if prefix.is_empty() {
            "<depth_exceeded>".to_string()
        } else {
            format!("{prefix}.<depth_exceeded>")
        };
        stripped_keys.push(path);
        return JsonValue::Null;
    }
    match val {
        JsonValue::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                let lower = k.to_ascii_lowercase();
                if is_preserved_provenance_key(k) {
                    if let Some(s) = v.as_str() {
                        let (_, hidden) = strip_hidden_unicode(s);
                        *stripped_hidden_chars = stripped_hidden_chars.saturating_add(hidden);
                        if detect_adversarial_reason(s).is_some() {
                            *neutralized_patterns = neutralized_patterns.saturating_add(1);
                        }
                        let clean_s = scrub_provenance_token(s);
                        if clean_s != s {
                            *neutralized_patterns = neutralized_patterns.saturating_add(1);
                        }
                        if lower.starts_with("c2pa_") {
                            *preserved_c2pa = true;
                        }
                        if lower.starts_with("eu_ai_act_art50_") {
                            *preserved_eu_ai_act_art50 = true;
                        }
                        preserved_provenance.insert(path, clean_s.clone());
                        out.insert(k.clone(), JsonValue::Str(clean_s));
                    } else {
                        stripped_keys.push(path);
                    }
                    continue;
                }
                if is_stripped_metadata_key(k) {
                    if let Some(s) = v.as_str() {
                        let (_, hidden) = strip_hidden_unicode(s);
                        *stripped_hidden_chars = stripped_hidden_chars.saturating_add(hidden);
                        if detect_adversarial_reason(s).is_some() {
                            *neutralized_patterns = neutralized_patterns.saturating_add(1);
                        }
                    }
                    stripped_keys.push(path);
                    continue;
                }
                let child = sanitize_rec(
                    v,
                    &path,
                    depth.saturating_add(1),
                    wrap_inert_strings,
                    crypto,
                    stripped_keys,
                    preserved_provenance,
                    stripped_hidden_chars,
                    neutralized_patterns,
                    preserved_c2pa,
                    preserved_eu_ai_act_art50,
                );
                out.insert(k.clone(), child);
            }
            JsonValue::Object(out)
        }
        JsonValue::Array(items) => JsonValue::Array(
            items
                .iter()
                .enumerate()
                .map(|(i, item)| {
                    let path = format!("{prefix}[{i}]");
                    sanitize_rec(
                        item,
                        &path,
                        depth.saturating_add(1),
                        wrap_inert_strings,
                        crypto,
                        stripped_keys,
                        preserved_provenance,
                        stripped_hidden_chars,
                        neutralized_patterns,
                        preserved_c2pa,
                        preserved_eu_ai_act_art50,
                    )
                })
                .collect(),
        ),
        JsonValue::Str(s) => {
            if wrap_inert_strings {
                let (env, hidden, neut) = wrap_inert_free_text(prefix, s, crypto);
                *stripped_hidden_chars = stripped_hidden_chars.saturating_add(hidden);
                *neutralized_patterns = neutralized_patterns.saturating_add(neut);
                env
            } else {
                let (cleaned, hidden) = strip_hidden_unicode(s);
                *stripped_hidden_chars = stripped_hidden_chars.saturating_add(hidden);
                if detect_adversarial_reason(&cleaned).is_some() {
                    *neutralized_patterns = neutralized_patterns.saturating_add(1);
                    JsonValue::Str(scrub_provenance_token(&cleaned))
                } else {
                    JsonValue::Str(cleaned)
                }
            }
        }
        other => other.clone(),
    }
}

struct AdversarialScanHit {
    first_backtick: Option<usize>,
    first_token: Option<(usize, &'static str)>,
    first_split: Option<usize>,
}

fn starts_with_ascii_ignore_case(haystack: &[u8], pos: usize, needle: &[u8]) -> bool {
    haystack
        .get(pos..pos.saturating_add(needle.len()))
        .is_some_and(|slice| slice.eq_ignore_ascii_case(needle))
}

fn scan_adversarial_bytes(bytes: &[u8]) -> AdversarialScanHit {
    let mut first_backtick: Option<usize> = None;
    let mut first_token: Option<(usize, &'static str)> = None;
    let mut first_split: Option<usize> = None;
    let mut split_seen = [None::<usize>; ADVERSARIAL_SPLIT_TOKENS.len()];

    for (i, &b) in bytes.iter().enumerate() {
        if b == b'`' && first_backtick.is_none() {
            first_backtick = Some(i);
        }
        let low = b.to_ascii_lowercase();
        if first_token.is_none() {
            for &tok in ADVERSARIAL_TOKENS {
                let tb = tok.as_bytes();
                if tb[0] == low && starts_with_ascii_ignore_case(bytes, i, tb) {
                    first_token = Some((i, tok));
                    break;
                }
            }
        }
        for (idx, &(first, second)) in ADVERSARIAL_SPLIT_TOKENS.iter().enumerate() {
            match split_seen[idx] {
                None => {
                    if first[0] == low && starts_with_ascii_ignore_case(bytes, i, first) {
                        split_seen[idx] = Some(i);
                    }
                }
                Some(p) if i >= p + first.len() => {
                    if second[0] == low && starts_with_ascii_ignore_case(bytes, i, second) {
                        first_split = Some(first_split.map_or(p, |cur| cur.min(p)));
                    }
                }
                Some(_) => {}
            }
        }
        if first_backtick.is_some() && first_token.is_some() && first_split.is_some() {
            break;
        }
    }

    AdversarialScanHit {
        first_backtick,
        first_token,
        first_split,
    }
}

fn find_first_adversarial_index(raw: &str) -> Option<usize> {
    let hit = scan_adversarial_bytes(raw.as_bytes());
    let mut earliest = hit.first_backtick;
    if let Some((pos, _)) = hit.first_token {
        earliest = Some(earliest.map_or(pos, |cur| cur.min(pos)));
    }
    if let Some(pos) = hit.first_split {
        earliest = Some(earliest.map_or(pos, |cur| cur.min(pos)));
    }
    if let Some(pos) = raw.find(is_hidden_or_deceptive_char) {
        earliest = Some(earliest.map_or(pos, |cur| cur.min(pos)));
    }
    earliest
}
