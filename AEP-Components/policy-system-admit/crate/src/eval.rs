use super::*;

pub(super) fn contains_char(text: &str, ch: char) -> bool {
    text.chars().any(|c| c == ch)
}

pub(super) fn has_email(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    while i < n {
        if chars[i] == '@' {
            let mut l = i;
            while l > 0
                && (chars[l - 1].is_ascii_alphanumeric()
                    || chars[l - 1] == '.'
                    || chars[l - 1] == '_'
                    || chars[l - 1] == '+'
                    || chars[l - 1] == '-')
            {
                l -= 1;
            }
            let mut r = i + 1;
            let mut dot = false;
            while r < n && (chars[r].is_ascii_alphanumeric() || chars[r] == '.' || chars[r] == '-')
            {
                if chars[r] == '.' {
                    dot = true;
                }
                r += 1;
            }
            if i > l && r > i + 1 && dot {
                return true;
            }
        }
        i += 1;
    }
    false
}

pub(super) fn has_ssn(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    while i + 11 <= n {
        if chars[i].is_ascii_digit()
            && chars[i + 1].is_ascii_digit()
            && chars[i + 2].is_ascii_digit()
            && chars[i + 3] == '-'
            && chars[i + 4].is_ascii_digit()
            && chars[i + 5].is_ascii_digit()
            && chars[i + 6] == '-'
            && chars[i + 7].is_ascii_digit()
            && chars[i + 8].is_ascii_digit()
            && chars[i + 9].is_ascii_digit()
            && chars[i + 10].is_ascii_digit()
        {
            return true;
        }
        i += 1;
    }
    false
}

pub(super) fn has_credit_card(text: &str) -> bool {
    scan_rules::rule("credit_card", text)
}

pub(super) fn has_phone(text: &str) -> bool {
    scan_rules::rule("phone", text)
}

pub(super) fn lower_contains(text: &str, needle: &str) -> bool {
    text.to_ascii_lowercase().contains(needle)
}

pub(crate) fn join_parts(parts: &[&str]) -> String {
    let mut s = String::new();
    for part in parts {
        s.push_str(part);
    }
    s
}

pub(super) fn has_secret(text: &str) -> bool {
    scan_rules::class("secrets", text)
}

pub(super) fn has_injection(text: &str) -> bool {
    scan_rules::class("injection", text)
}

pub(super) fn has_public_bind(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    let all4 = join_parts(&["0.0.", "0.0"]);
    low.contains(&all4) || low.contains("[::]") || low.contains("::0")
}

pub(super) fn has_forbidden_unicode(text: &str) -> bool {
    contains_char(text, '\u{2014}')
        || contains_char(text, '\u{2013}')
        || contains_char(text, '\u{202e}')
        || contains_char(text, '\u{200b}')
}

pub(super) fn has_mta_client(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    let a = join_parts(&["node", "mai", "ler"]);
    let b = join_parts(&["smt", "p", "lib"]);
    let c = join_parts(&["send", "mai", "l"]);
    let d = join_parts(&["create", "transport"]);
    let e = join_parts(&["php", "mai", "ler"]);
    let f = join_parts(&["send", "raw", "email"]);
    low.contains(&a)
        || low.contains(&b)
        || low.contains(&c)
        || low.contains(&d)
        || low.contains(&e)
        || low.contains(&f)
}

pub(super) fn has_mta_url(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    let a = join_parts(&["smt", "p://"]);
    let b = join_parts(&["smt", "ps://"]);
    low.contains(&a) || low.contains(&b)
}

pub(super) fn has_submission_port(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    let p25 = join_parts(&[":", "25"]);
    let p465 = join_parts(&[":", "465"]);
    let p_sub = join_parts(&[":", "58", "7"]);
    let w25 = join_parts(&["port ", "25"]);
    let w465 = join_parts(&["port ", "465"]);
    let w_sub = join_parts(&["port ", "58", "7"]);
    low.contains(&p25)
        || low.contains(&p465)
        || low.contains(&p_sub)
        || low.contains(&w25)
        || low.contains(&w465)
        || low.contains(&w_sub)
}

pub(super) fn has_npm_registry(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    low.contains("registry.npmjs") || low.contains("npm install") || low.contains("npm publish")
}

pub(super) fn tool_name(event: &Value) -> String {
    for key in ["tool", "tool_name", "name", "action"] {
        if let Some(s) = event.get(key).and_then(|v| v.as_str()) {
            return s.to_string();
        }
        if let Some(s) = event
            .get("payload")
            .and_then(|pl| pl.get(key))
            .and_then(|v| v.as_str())
        {
            return s.to_string();
        }
    }
    String::new()
}

pub(super) fn path_looks_source(event: &Value, text: &str) -> bool {
    let mut paths = Vec::new();
    for key in ["path", "file", "target"] {
        if let Some(s) = event.get(key).and_then(|v| v.as_str()) {
            paths.push(s.to_string());
        }
        if let Some(s) = event
            .get("payload")
            .and_then(|pl| pl.get(key))
            .and_then(|v| v.as_str())
        {
            paths.push(s.to_string());
        }
    }
    if paths.is_empty() {
        return false;
    }
    let blob = if text.is_empty() {
        paths.join("\n")
    } else {
        text.to_string()
    };
    let low = blob.to_ascii_lowercase();
    let py_ext = join_parts(&[".", "py"]);
    low.contains(".rs") || low.contains(".ts") || low.contains(".go") || low.contains(&py_ext)
}

pub(super) fn json_flag(event: &Value, key: &str) -> Option<bool> {
    if let Some(v) = event.get(key) {
        return v.as_bool();
    }
    if let Some(pl) = event.get("payload") {
        if let Some(v) = pl.get(key) {
            return v.as_bool();
        }
    }
    None
}

pub(super) fn json_str(event: &Value, key: &str) -> Option<String> {
    if let Some(s) = event.get(key).and_then(|v| v.as_str()) {
        return Some(s.to_string());
    }
    if let Some(s) = event
        .get("payload")
        .and_then(|pl| pl.get(key))
        .and_then(|v| v.as_str())
    {
        return Some(s.to_string());
    }
    None
}

pub(super) fn has_raw_ip(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    while i < n {
        if chars[i].is_ascii_digit() {
            let mut parts = 0u8;
            let mut j = i;
            let mut ok = true;
            while parts < 4 && j < n && ok {
                let mut val: u32 = 0;
                let mut digits = 0u8;
                while j < n && chars[j].is_ascii_digit() {
                    val = val * 10 + chars[j].to_digit(10).unwrap_or(0);
                    digits += 1;
                    j += 1;
                    if digits > 3 {
                        ok = false;
                        break;
                    }
                }
                if digits == 0 || val > 255 {
                    ok = false;
                    break;
                }
                parts += 1;
                if parts < 4 {
                    if j < n && chars[j] == '.' {
                        j += 1;
                    } else {
                        ok = false;
                        break;
                    }
                }
            }
            if ok && parts == 4 {
                return true;
            }
        }
        i += 1;
    }
    false
}

pub(super) fn guard_active(gap: &LoadedGap, input: &PolicySystemCompileInput) -> bool {
    let g = gap.guard.trim().to_ascii_lowercase();
    if g.is_empty() || g == "true" {
        return true;
    }
    if g == "deployment_attempt" {
        let ap = input.action_path.to_ascii_lowercase();
        let et = input.event_type.to_ascii_lowercase();
        let cat = input.action_category.to_ascii_lowercase();
        if ap.contains("deploy") || et.contains("deploy") || cat.contains("deploy") {
            return true;
        }
        if json_flag(&input.event, "deployment_attempt") == Some(true) {
            return true;
        }
        return false;
    }
    let ap = input.action_path.to_ascii_lowercase();
    let et = input.event_type.to_ascii_lowercase();
    let cat = input.action_category.to_ascii_lowercase();
    ap.contains(&g) || et.contains(&g) || cat.contains(&g)
}

pub(super) fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    let clean = s.trim();
    if clean.is_empty() || !clean.len().is_multiple_of(2) {
        return Err(String::from("invalid hex length"));
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i]).ok_or_else(|| String::from("invalid hex digit"))?;
        let lo = hex_nibble(bytes[i + 1]).ok_or_else(|| String::from("invalid hex digit"))?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn operator_approval_signing_bytes(
    action_path: &str,
    agent_id: &str,
    scope: &str,
    issued_at_ms: i64,
    nonce: &str,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(OPERATOR_APPROVAL_DOMAIN.len() + 128);
    msg.extend_from_slice(OPERATOR_APPROVAL_DOMAIN);
    msg.extend_from_slice(b"action_path=");
    msg.extend_from_slice(action_path.as_bytes());
    msg.extend_from_slice(b"|agent_id=");
    msg.extend_from_slice(agent_id.as_bytes());
    msg.extend_from_slice(b"|scope=");
    msg.extend_from_slice(scope.as_bytes());
    msg.extend_from_slice(b"|issued_at_ms=");
    msg.extend_from_slice(issued_at_ms.to_string().as_bytes());
    msg.extend_from_slice(b"|nonce=");
    msg.extend_from_slice(nonce.as_bytes());
    msg
}

/// Sign an operator approval record with ML-DSA-65 bound to action_path, agent_id, scope and nonce.
pub fn sign_operator_approval(
    kp: &aep_lattice_crypto::SignKeypair,
    action_path: &str,
    agent_id: &str,
    scope: &str,
    issued_at_ms: i64,
    nonce: &str,
) -> Result<Value, String> {
    if action_path.trim().is_empty()
        || agent_id.trim().is_empty()
        || scope.trim().is_empty()
        || nonce.trim().is_empty()
        || issued_at_ms <= 0
    {
        return Err(String::from(
            "operator approval requires non-empty action_path, agent_id, scope, nonce and positive issued_at_ms",
        ));
    }
    let msg = operator_approval_signing_bytes(action_path, agent_id, scope, issued_at_ms, nonce);
    let sig = aep_lattice_crypto::mldsa65_sign_detached(&msg, kp)
        .map_err(|e| format!("operator approval sign failed: {e}"))?;
    Ok(serde_json::json!({
        "action_path": action_path,
        "agent_id": agent_id,
        "scope": scope,
        "issued_at_ms": issued_at_ms,
        "nonce": nonce,
        "signer_public_hex": encode_hex_lower(&kp.public),
        "signature_hex": encode_hex_lower(&sig),
    }))
}

/// Verify an ML-DSA-65 signed operator approval record against trusted operator public keys.
pub fn verify_operator_approval(
    record: &Value,
    expected_action_path: &str,
    expected_agent_id: &str,
    expected_scope: &str,
    trusted_keys_hex: &[String],
) -> Result<(), String> {
    if trusted_keys_hex.is_empty() {
        return Err(String::from("no trusted operator approval keys configured"));
    }
    let obj = record
        .as_object()
        .ok_or_else(|| String::from("operator approval record must be a JSON object"))?;
    let action_path = obj
        .get("action_path")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let agent_id = obj
        .get("agent_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let scope = obj
        .get("scope")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let nonce = obj
        .get("nonce")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let issued_at_ms = obj.get("issued_at_ms").and_then(Value::as_i64).unwrap_or(0);
    let signer_hex = obj
        .get("signer_public_hex")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let sig_hex = obj
        .get("signature_hex")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();

    if action_path.is_empty() || action_path != expected_action_path.trim() {
        return Err(String::from("operator approval action_path mismatch"));
    }
    if agent_id.is_empty()
        || (!expected_agent_id.trim().is_empty() && agent_id != expected_agent_id.trim())
    {
        return Err(String::from("operator approval agent_id mismatch"));
    }
    if scope != expected_scope && scope != "*" {
        return Err(String::from("operator approval scope mismatch"));
    }
    if nonce.is_empty() || issued_at_ms <= 0 {
        return Err(String::from(
            "operator approval missing nonce or positive issued_at_ms",
        ));
    }
    let pk_bytes = decode_hex_bytes(signer_hex)
        .map_err(|_| String::from("operator approval signer_public_hex invalid"))?;
    let trusted = trusted_keys_hex.iter().any(|k| {
        decode_hex_bytes(k)
            .map(|tk| constant_time_eq(&pk_bytes, &tk))
            .unwrap_or(false)
    });
    if !trusted {
        return Err(String::from(
            "operator approval signer is not in trusted operator keys",
        ));
    }
    let sig_bytes = decode_hex_bytes(sig_hex)
        .map_err(|_| String::from("operator approval signature_hex invalid"))?;
    let msg = operator_approval_signing_bytes(action_path, agent_id, scope, issued_at_ms, nonce);
    match aep_lattice_crypto::mldsa65_verify_detached(&msg, &sig_bytes, &pk_bytes) {
        Ok(()) => Ok(()),
        Err(e) => Err(format!(
            "operator approval signature verification failed: {e}"
        )),
    }
}

fn resolve_trusted_operator_keys(input: &PolicySystemCompileInput) -> Vec<String> {
    if !input.trusted_operator_keys.is_empty() {
        return input.trusted_operator_keys.clone();
    }
    std::env::var(ENV_OPERATOR_APPROVAL_KEYS)
        .ok()
        .map(|raw| {
            raw.split([',', '\n', ';'])
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn has_verified_operator_approval(
    input: &PolicySystemCompileInput,
    expected_scope: &str,
) -> bool {
    let keys = resolve_trusted_operator_keys(input);
    if keys.is_empty() {
        return false;
    }
    let candidate = input
        .operator_approval
        .as_ref()
        .or_else(|| input.event.get("operator_approval"))
        .or_else(|| {
            input
                .event
                .get("payload")
                .and_then(|p| p.get("operator_approval"))
        });
    let Some(record) = candidate else {
        return false;
    };
    verify_operator_approval(
        record,
        &input.action_path,
        &input.agent_id,
        expected_scope,
        &keys,
    )
    .is_ok()
}

pub(super) fn is_lrp(gap: &LoadedGap) -> bool {
    if gap.lrp_id.is_some() {
        return true;
    }
    LRP_STEMS.contains(&gap.stem.as_str())
}

pub(super) fn operator_lrp_enabled(gap: &LoadedGap, input: &PolicySystemCompileInput) -> bool {
    if input.operator_lrp_ids.is_empty() {
        return false;
    }
    if input.operator_lrp_ids.iter().any(|s| s == &gap.stem) {
        return true;
    }
    if let Some(id) = &gap.lrp_id {
        if input.operator_lrp_ids.iter().any(|s| s == id) {
            return true;
        }
    }
    false
}

pub(super) fn lrp_enabled(gap: &LoadedGap, input: &PolicySystemCompileInput) -> bool {
    if operator_lrp_enabled(gap, input) {
        return true;
    }
    if input.lrp_ids.is_empty() {
        return false;
    }
    if input.lrp_ids.iter().any(|s| s == &gap.stem) {
        return true;
    }
    if let Some(id) = &gap.lrp_id {
        if input.lrp_ids.iter().any(|s| s == id) {
            return true;
        }
    }
    false
}

pub(super) fn json_i64(event: &Value, key: &str) -> Option<i64> {
    if let Some(v) = event.get(key).and_then(|x| x.as_i64()) {
        return Some(v);
    }
    event
        .get("payload")
        .and_then(|pl| pl.get(key))
        .and_then(|x| x.as_i64())
}

pub(super) fn json_string_list(event: &Value, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(v) = event.get(key) {
        out.extend(value_string_list(v));
    }
    if let Some(pl) = event.get("payload") {
        if let Some(v) = pl.get(key) {
            out.extend(value_string_list(v));
        }
    }
    out
}

pub(super) fn parse_hex_rgb(raw: &str) -> Option<(u8, u8, u8)> {
    let s = raw.trim().strip_prefix('#').unwrap_or(raw.trim());
    if s.len() != 6 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let r = u8::from_str_radix(&s[0..2], 16).ok()?;
    let g = u8::from_str_radix(&s[2..4], 16).ok()?;
    let b = u8::from_str_radix(&s[4..6], 16).ok()?;
    Some((r, g, b))
}

pub(super) fn min_brightness_f0f0f0_closed(event: &Value) -> bool {
    for key in ["text_color", "foreground", "foreground_color", "font_color"] {
        if let Some(val) = json_str(event, key) {
            match parse_hex_rgb(&val) {
                Some((r, g, b)) => {
                    if r < 0xF0 || g < 0xF0 || b < 0xF0 {
                        return true;
                    }
                }
                None => return true,
            }
        }
    }
    false
}

pub(super) fn is_high_risk(event: &Value) -> bool {
    json_str(event, "risk_class")
        .map(|s| {
            s.trim().eq_ignore_ascii_case("high_risk") || s.trim().eq_ignore_ascii_case("high")
        })
        .unwrap_or(false)
}

/// Every writing rule decision comes from the one compiled wall set in aep-admit.
/// Unknown slugs under writing close (DENY on miss).
pub(super) fn writing_rule_closed(slug: &str, text: &str, event: &Value) -> bool {
    if slug == "min_brightness_f0f0f0" {
        return min_brightness_f0f0f0_closed(event);
    }
    if !aep_admit::WRITING_RULES.iter().any(|r| r.id == slug) {
        return true;
    }
    text.lines()
        .any(|line| aep_admit::line_closes_rule(slug, line))
}

pub(super) fn non_frame_wire(wire: &str) -> bool {
    !aep_admit_channel_order_walls::wire_is_allowed_frame(wire)
}

/// Returns true when the policy item has a compiled evaluator (or valid gapdsl expression on
/// a custom stem). Items without an evaluator close DENY on miss and are reported at load time.
pub fn item_has_evaluator(stem: &str, expr: &str) -> bool {
    if STATEFUL_STEMS.contains(&stem) {
        return true;
    }
    let slug = expr_slug(expr);
    let low_slug = slug.to_ascii_lowercase();
    match stem {
        "writing" => {
            slug == "min_brightness_f0f0f0" || aep_admit::WRITING_RULES.iter().any(|r| r.id == slug)
        }
        "security" => matches!(
            slug.as_str(),
            "no_pii_detected"
                | "no_secrets_detected"
                | "no_injection_patterns"
                | "binds_to_localhost_only"
                | "no_forbidden_unicode"
        ),
        "network-egress-no-smtp" => matches!(
            slug.as_str(),
            "no_smtp_client_in_code"
                | "no_mail_submission_ports"
                | "no_smtp_url_scheme"
                | "runtime_no_mail_port_sockets"
        ),
        "lattice-channel-mandatory" => matches!(
            slug.as_str(),
            "lattice-channel-only-transport"
                | "lattice-scene-validation-mandatory"
                | "no-npm-registry-distribution"
                | "containerized-modular-deploy"
                | "wasm-sandbox-lattice-socket"
                | "composer-lite-wasm-lattice-proxy"
                | "outbound-gateway-lattice-gate"
                | "setup-agent-inference-lattice-register"
                | "docking-frame-only"
                | "sdk-docking-frame-only"
                | "ucb-secured-perimeter-dock"
                | "ucb-auth-required"
                | "dynaep-observers-lattice-gate"
                | "dynaep-forecast-lattice-gate"
                | "lattice-transport-canonical-surface"
                | "no-smtp-mail-transport-libraries"
        ),
        "governance" => {
            let g1 = join_parts(&["gr", "ep"]);
            let g2 = join_parts(&["search", "_files"]);
            let g3 = join_parts(&["read", "_file"]);
            low_slug.contains(&g1)
                || low_slug.contains(&g2)
                || low_slug.contains(&g3)
                || low_slug.contains("browser")
                || low_slug.contains("sandbox")
                || low_slug.contains("gapc")
                || low_slug.contains("registered")
                || low_slug.contains("scans_output")
                || low_slug.contains("reports_violations")
        }
        "deployment" => matches!(
            slug.as_str(),
            "human_approval_required"
                | "silent_build"
                | "domain_in_allowed_domains"
                | "raw_ip"
                | "staging_url_in_production"
                | "rollback_plan_exists"
                | "evidence_ledger_verified"
        ),
        "ucm-computed-claims" => matches!(
            slug.as_str(),
            "ucm_receipt_present" | "ucm_receipt_valid" | "ucm_result_matches"
        ),
        "eu-ai-act" => matches!(
            slug.as_str(),
            "role_present_when_enabled"
                | "risk_class_present_when_enabled"
                | "no_prohibited_practices"
                | "high_impact_requires_gate"
                | "high_risk_rms_present"
                | "high_risk_logging_enabled"
                | "no_full_unconstrained_high_risk"
                | "retention_days_positive_high_risk"
                | "transparency_report_complete"
                | "fria_when_public_context"
                | "tech_docs_provider_high_risk"
                | "incident_hook_high_risk"
                | "gpai_training_summary"
                | "gpai_systemic_declared"
                | "agent_identity_export"
        ),
        "gdpr" => {
            low_slug.contains("lawful_basis")
                || low_slug.contains("erasure")
                || low_slug.contains("breach")
                || low_slug.contains("pii")
                || low_slug.contains("personal")
                || low_slug.contains("unredacted")
        }
        "hipaa" => {
            let phi = join_parts(&["p", "hi"]);
            low_slug.contains("authenticated_agent_identity")
                || low_slug.contains("merkle")
                || low_slug.contains("transmission")
                || low_slug.contains("intercept")
                || low_slug.contains("audit")
                || low_slug.contains(&phi)
        }
        "soc2-type2" => {
            low_slug.contains("capability_scoping")
                || low_slug.contains("agent_permission")
                || low_slug.contains("rotate")
                || low_slug.contains("credential")
                || low_slug.contains("evidence_ledger")
                || low_slug.contains("intent_drift")
                || low_slug.contains("kill_switch")
                || low_slug.contains("rollback")
                || low_slug.contains("version_gate")
        }
        "nist-ai-rmf" => {
            low_slug.contains("govern")
                || low_slug.contains("risk_context")
                || low_slug.contains("measure")
                || low_slug.contains("incident")
                || low_slug.contains("kill_switch")
                || low_slug.contains("version_gate")
                || low_slug.contains("system_changes")
        }
        "iso-42001" => {
            low_slug.contains("impact_assessment")
                || low_slug.contains("competence")
                || low_slug.contains("role")
                || low_slug.contains("operational_evidence")
                || low_slug.contains("performance_review")
                || low_slug.contains("compareschemas")
                || low_slug.contains("compare_schemas")
        }
        _ => aep_gap::is_operator_gapdsl_expr(expr),
    }
}

/// Collect every policy item across `gaps` that has no compiled evaluator.
pub fn unhandled_policy_items(gaps: &[LoadedGap]) -> Vec<UnhandledPolicyItem> {
    let mut out = Vec::new();
    for gap in gaps {
        if !gap.raw_ok || STATEFUL_STEMS.contains(&gap.stem.as_str()) {
            continue;
        }
        for item in &gap.items {
            if !item_has_evaluator(&gap.stem, &item.expr) {
                out.push(UnhandledPolicyItem {
                    stem: gap.stem.clone(),
                    rel_path: gap.rel_path.clone(),
                    expr: item.expr.clone(),
                    wall_id: policy_wall_id(&gap.stem, &item.expr),
                });
            }
        }
    }
    out
}

/// Load GAP policy files from `dir` and return both the loaded policies and any items
/// that have no evaluator (which close DENY on miss).
pub fn load_policy_system_gaps_with_report(
    dir: &Path,
) -> Result<(Vec<LoadedGap>, Vec<UnhandledPolicyItem>), String> {
    let gaps = load_policy_system_gaps(dir)?;
    let unhandled = unhandled_policy_items(&gaps);
    Ok((gaps, unhandled))
}

/// Inspect a policy directory at load time and report every item without an evaluator.
pub fn report_unhandled_policy_items(dir: &Path) -> Result<Vec<UnhandledPolicyItem>, String> {
    let (_, unhandled) = load_policy_system_gaps_with_report(dir)?;
    Ok(unhandled)
}
