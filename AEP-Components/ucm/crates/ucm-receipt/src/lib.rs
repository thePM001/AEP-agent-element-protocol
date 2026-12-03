//! Signed UCM receipts. A receipt is a JSON object that validates against
//! AEP-Base-Node/AEP-Registry/schemas/ucm-receipt-v1.json. It carries the program, the
//! inputs, the result and an ML-DSA-65 signature over the JCS bytes of every other field,
//! so anyone holding the receipt can check the signature and replay the calculation.

#![forbid(unsafe_code)]

use aep_lattice_crypto::{
    generate_sign_keypair, mldsa65_public_from_secret, mldsa65_sign_detached,
    mldsa65_verify_detached, SignKeypair,
};
use aep_ucm_core::{
    canon, evaluate, input_digest, program_hash, Library, Limits, Outcome, Program,
};
use serde_json::{json, Map, Value as J};
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;
use thiserror::Error;

pub const RECEIPT_SCHEMA: &str = "ucm-receipt-v1";
pub const KEY_SCHEMA: &str = "ucm-node-key-v1";

#[derive(Debug, Error)]
pub enum ReceiptError {
    #[error("receipt form: {0}")]
    Form(String),
    #[error("receipt id does not match its body")]
    IdMismatch,
    #[error("signature invalid")]
    BadSignature,
    #[error("signer key is not trusted")]
    Untrusted,
    #[error("replay gave a different result digest")]
    ResultMismatch,
    #[error("replay failed: {0}")]
    Replay(String),
    #[error("key store: {0}")]
    Key(String),
    #[error(transparent)]
    Ucm(#[from] aep_ucm_core::UcmError),
}

impl ReceiptError {
    /// Stable code, used by Admit deny kinds and the HTTP API.
    pub fn code(&self) -> &'static str {
        match self {
            ReceiptError::Form(_) => "receipt_form",
            ReceiptError::IdMismatch => "receipt_id_mismatch",
            ReceiptError::BadSignature => "receipt_bad_signature",
            ReceiptError::Untrusted => "receipt_untrusted_signer",
            ReceiptError::ResultMismatch => "result_mismatch",
            ReceiptError::Replay(_) => "replay_failed",
            ReceiptError::Key(_) => "key_store",
            ReceiptError::Ucm(e) => e.code(),
        }
    }
}

pub type Result<T> = std::result::Result<T, ReceiptError>;

/// The signing key of one UCM node.
#[derive(Clone)]
pub struct NodeKey {
    keypair: SignKeypair,
    pub node_id: String,
    pub public_hex: String,
}

impl std::fmt::Debug for NodeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeKey")
            .field("node_id", &self.node_id)
            .finish_non_exhaustive()
    }
}

pub fn node_id_for(public_hex: &str) -> String {
    format!("ucm-node-{}", &canon::sha3_hex(public_hex.as_bytes())[..16])
}

impl NodeKey {
    pub fn generate() -> NodeKey {
        Self::from_keypair(generate_sign_keypair())
    }

    fn from_keypair(keypair: SignKeypair) -> NodeKey {
        let public_hex = hex::encode(&keypair.public);
        NodeKey {
            node_id: node_id_for(&public_hex),
            public_hex,
            keypair,
        }
    }

    pub fn from_secret_hex(secret_hex: &str) -> Result<NodeKey> {
        let secret = hex::decode(secret_hex.trim())
            .map_err(|_| ReceiptError::Key("secret is not hex".into()))?;
        let public =
            mldsa65_public_from_secret(&secret).map_err(|e| ReceiptError::Key(e.to_string()))?;
        Ok(Self::from_keypair(SignKeypair { public, secret }))
    }

    /// Load the key file. Create it with mode 0600 when it does not exist.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_or_create(path: &Path) -> Result<NodeKey> {
        if path.exists() {
            let raw = std::fs::read_to_string(path)
                .map_err(|e| ReceiptError::Key(format!("{}: {e}", path.display())))?;
            let v: J = serde_json::from_str(&raw)
                .map_err(|e| ReceiptError::Key(format!("key file is not JSON: {e}")))?;
            if v.get("ucm").and_then(|x| x.as_str()) != Some(KEY_SCHEMA) {
                return Err(ReceiptError::Key(format!(
                    "key file field ucm must be {KEY_SCHEMA}"
                )));
            }
            let secret = v
                .get("secret")
                .and_then(|x| x.as_str())
                .ok_or_else(|| ReceiptError::Key("key file has no secret".into()))?;
            return Self::from_secret_hex(secret);
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .map_err(|e| ReceiptError::Key(format!("{}: {e}", dir.display())))?;
        }
        let k = Self::generate();
        let body = json!({ "ucm": KEY_SCHEMA, "node_id": k.node_id, "public": k.public_hex, "secret": hex::encode(&k.keypair.secret) });
        write_private(
            path,
            &serde_json::to_string_pretty(&body).unwrap_or_default(),
        )?;
        let pub_path = path.with_extension("pub");
        std::fs::write(&pub_path, format!("{}\n", k.public_hex))
            .map_err(|e| ReceiptError::Key(format!("{}: {e}", pub_path.display())))?;
        Ok(k)
    }

    fn sign(&self, msg: &[u8]) -> Result<String> {
        Ok(hex::encode(
            mldsa65_sign_detached(msg, &self.keypair)
                .map_err(|e| ReceiptError::Key(e.to_string()))?,
        ))
    }
}

#[cfg(all(unix, not(target_arch = "wasm32")))]
fn write_private(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| ReceiptError::Key(format!("{}: {e}", path.display())))?;
    f.write_all(text.as_bytes())
        .map_err(|e| ReceiptError::Key(e.to_string()))
}

#[cfg(all(not(unix), not(target_arch = "wasm32")))]
fn write_private(path: &Path, text: &str) -> Result<()> {
    std::fs::write(path, text).map_err(|e| ReceiptError::Key(e.to_string()))
}

/// Who wrote the program: the agent itself or a reviewed library formula it copied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgramSource {
    Agent,
    Library,
}

impl ProgramSource {
    pub fn as_str(self) -> &'static str {
        match self {
            ProgramSource::Agent => "agent",
            ProgramSource::Library => "library",
        }
    }

    pub fn parse(s: &str) -> Result<ProgramSource> {
        match s {
            "agent" => Ok(ProgramSource::Agent),
            "library" => Ok(ProgramSource::Library),
            other => Err(ReceiptError::Form(format!(
                "program_source must be agent or library, got {other}"
            ))),
        }
    }
}

fn bool_text(b: bool) -> J {
    J::String(if b { "true" } else { "false" }.into())
}

/// Fields that the receipt id and the signature cover.
fn body_of(r: &Map<String, J>) -> Map<String, J> {
    let mut b = r.clone();
    b.remove("receipt_id");
    b.remove("signature");
    b
}

/// Optional action context bound into the signed receipt body.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActionBinding {
    pub session_id: Option<String>,
    pub manifest_digest: Option<String>,
}

/// Build and sign a receipt for an evaluation that already ran.
pub fn issue(
    key: &NodeKey,
    program: &Program,
    inputs: &J,
    outcome: &Outcome,
    lib: &Library,
    source: ProgramSource,
) -> Result<J> {
    issue_bound(
        key,
        program,
        inputs,
        outcome,
        lib,
        source,
        &ActionBinding::default(),
    )
}

/// Build and sign a receipt bound to an action's session and manifest digest when provided.
pub fn issue_bound(
    key: &NodeKey,
    program: &Program,
    inputs: &J,
    outcome: &Outcome,
    lib: &Library,
    source: ProgramSource,
    binding: &ActionBinding,
) -> Result<J> {
    let issued_at = jiff::Timestamp::now()
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    issue_with_signer(
        &key.node_id,
        &key.public_hex,
        &issued_at,
        program,
        inputs,
        outcome,
        lib,
        source,
        binding,
        |msg| key.sign(msg),
    )
}

/// Build and sign a receipt using an injected signer callback and explicit timestamp.
/// Used by WebAssembly components so private keys remain strictly in the host (`aep:host/signer`).
#[allow(clippy::too_many_arguments)]
pub fn issue_with_signer<F>(
    node_id: &str,
    public_hex: &str,
    issued_at: &str,
    program: &Program,
    inputs: &J,
    outcome: &Outcome,
    lib: &Library,
    source: ProgramSource,
    binding: &ActionBinding,
    sign_fn: F,
) -> Result<J>
where
    F: FnOnce(&[u8]) -> Result<String>,
{
    let result = outcome.result_json();
    let mut body = Map::new();
    body.insert("ucm".into(), J::String(RECEIPT_SCHEMA.into()));
    body.insert("program".into(), program.to_json());
    body.insert("program_hash".into(), J::String(program_hash(program)?));
    body.insert(
        "inputs".into(),
        if inputs.is_null() {
            json!({})
        } else {
            inputs.clone()
        },
    );
    body.insert("input_digest".into(), J::String(input_digest(inputs)?));
    body.insert(
        "library_digests".into(),
        J::Array(if outcome.library_used {
            vec![J::String(lib.digest.clone())]
        } else {
            Vec::new()
        }),
    );
    body.insert(
        "engine_build".into(),
        J::String(aep_ucm_core::engine_build()),
    );
    body.insert("budget_limits".into(), outcome.limits.to_json());
    body.insert("budget_used".into(), outcome.budget_used.clone());
    body.insert("float_used".into(), bool_text(outcome.float_used));
    body.insert("program_source".into(), J::String(source.as_str().into()));
    body.insert("result".into(), result.clone());
    body.insert("result_digest".into(), J::String(canon::digest(&result)?));
    body.insert("node_id".into(), J::String(node_id.to_string()));
    body.insert("public_key".into(), J::String(public_hex.to_string()));
    body.insert("issued_at".into(), J::String(issued_at.to_string()));
    if let Some(s) = binding
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        body.insert("session_id".into(), J::String(s.to_string()));
    }
    if let Some(m) = binding
        .manifest_digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        body.insert("manifest_digest".into(), J::String(m.to_string()));
    }
    let id_digest = canon::digest(&J::Object(body.clone()))?;
    let receipt_id = format!("ucmr_{}", &id_digest[..32]);
    let mut signed = body;
    signed.insert("receipt_id".into(), J::String(receipt_id));
    let sig = sign_fn(canon::canonical(&J::Object(signed.clone()))?.as_bytes())?;
    signed.insert("signature".into(), J::String(sig));
    Ok(J::Object(signed))
}

fn field<'a>(r: &'a Map<String, J>, k: &str) -> Result<&'a str> {
    r.get(k)
        .and_then(|x| x.as_str())
        .ok_or_else(|| ReceiptError::Form(format!("field {k} must be a string")))
}

const FIELDS: [&str; 18] = [
    "ucm",
    "program",
    "program_hash",
    "inputs",
    "input_digest",
    "library_digests",
    "engine_build",
    "budget_limits",
    "budget_used",
    "float_used",
    "program_source",
    "result",
    "result_digest",
    "node_id",
    "public_key",
    "issued_at",
    "receipt_id",
    "signature",
];

const OPTIONAL_FIELDS: [&str; 2] = ["session_id", "manifest_digest"];

fn key_is_trusted(public_hex: &str, trusted_keys: &[String]) -> bool {
    trusted_keys
        .iter()
        .any(|k| k.trim().eq_ignore_ascii_case(public_hex))
}

/// What a signature check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureCheck {
    pub receipt_id: String,
    pub node_id: String,
    pub trusted: bool,
}

/// Check form, receipt id, internal digests and the ML-DSA-65 signature. `trusted_keys` holds
/// the hex public keys whose receipts count; an empty set reports trusted = false.
pub fn verify_signature(receipt: &J, trusted_keys: &[String]) -> Result<SignatureCheck> {
    let r = receipt
        .as_object()
        .ok_or_else(|| ReceiptError::Form("receipt must be an object".into()))?;
    if field(r, "ucm")? != RECEIPT_SCHEMA {
        return Err(ReceiptError::Form(format!(
            "field ucm must be {RECEIPT_SCHEMA}"
        )));
    }
    for k in r.keys() {
        if !FIELDS.contains(&k.as_str()) && !OPTIONAL_FIELDS.contains(&k.as_str()) {
            return Err(ReceiptError::Form(format!("unknown field {k}")));
        }
    }
    for opt in OPTIONAL_FIELDS {
        if let Some(v) = r.get(opt) {
            let s = v
                .as_str()
                .ok_or_else(|| ReceiptError::Form(format!("field {opt} must be a string")))?;
            if s.trim().is_empty() {
                return Err(ReceiptError::Form(format!("field {opt} must not be empty")));
            }
        }
    }
    let receipt_id = field(r, "receipt_id")?.to_string();
    let body = body_of(r);
    let id_digest = canon::digest(&J::Object(body.clone()))?;
    if receipt_id != format!("ucmr_{}", &id_digest[..32]) {
        return Err(ReceiptError::IdMismatch);
    }
    let program = Program::from_json(
        r.get("program")
            .ok_or_else(|| ReceiptError::Form("missing program".into()))?,
    )?;
    if program_hash(&program)? != field(r, "program_hash")? {
        return Err(ReceiptError::Form(
            "program_hash does not match program".into(),
        ));
    }
    if input_digest(
        r.get("inputs")
            .ok_or_else(|| ReceiptError::Form("missing inputs".into()))?,
    )? != field(r, "input_digest")?
    {
        return Err(ReceiptError::Form(
            "input_digest does not match inputs".into(),
        ));
    }
    if canon::digest(
        r.get("result")
            .ok_or_else(|| ReceiptError::Form("missing result".into()))?,
    )? != field(r, "result_digest")?
    {
        return Err(ReceiptError::Form(
            "result_digest does not match result".into(),
        ));
    }
    ProgramSource::parse(field(r, "program_source")?)?;
    let public_hex = field(r, "public_key")?;
    if node_id_for(public_hex) != field(r, "node_id")? {
        return Err(ReceiptError::Form(
            "node_id does not match public_key".into(),
        ));
    }
    let public =
        hex::decode(public_hex).map_err(|_| ReceiptError::Form("public_key is not hex".into()))?;
    let sig = hex::decode(field(r, "signature")?)
        .map_err(|_| ReceiptError::Form("signature is not hex".into()))?;
    let mut signed = body;
    signed.insert("receipt_id".into(), J::String(receipt_id.clone()));
    let msg = canon::canonical(&J::Object(signed))?;
    mldsa65_verify_detached(msg.as_bytes(), &sig, &public)
        .map_err(|_| ReceiptError::BadSignature)?;
    let trusted = key_is_trusted(public_hex, trusted_keys);
    Ok(SignatureCheck {
        receipt_id,
        node_id: field(r, "node_id")?.to_string(),
        trusted,
    })
}

fn limits_from(v: &J) -> Result<Limits> {
    let g = |k: &str| -> Result<u64> {
        v.get(k)
            .and_then(|x| x.as_str())
            .and_then(|x| x.parse().ok())
            .ok_or_else(|| ReceiptError::Form(format!("budget_limits.{k}")))
    };
    Ok(Limits {
        steps: g("steps")?,
        bits: g("bits")?,
        len: g("len")?,
        millis: g("millis")?,
    })
}

/// Check signer trust and signature, then run the program again under `Limits::CEILING` and
/// compare result digests. Untrusted signers are refused before any program parse or replay.
pub fn verify_replay(
    receipt: &J,
    trusted_keys: &[String],
    lib: &Library,
) -> Result<SignatureCheck> {
    verify_replay_with_ceiling(receipt, trusted_keys, lib, Limits::CEILING)
}

/// Like `verify_replay`, clamping every replay budget field to `ceiling` (and `Limits::CEILING`).
pub fn verify_replay_with_ceiling(
    receipt: &J,
    trusted_keys: &[String],
    lib: &Library,
    ceiling: Limits,
) -> Result<SignatureCheck> {
    let r = receipt
        .as_object()
        .ok_or_else(|| ReceiptError::Form("receipt must be an object".into()))?;
    let public_hex = field(r, "public_key")?;
    // Refuse untrusted signers before parsing the program, checking the signature or running replay.
    if !key_is_trusted(public_hex, trusted_keys) {
        return Err(ReceiptError::Untrusted);
    }
    let check = verify_signature(receipt, trusted_keys)?;
    if !check.trusted {
        return Err(ReceiptError::Untrusted);
    }
    let build = field(r, "engine_build")?;
    if build != aep_ucm_core::engine_build() {
        return Err(ReceiptError::Replay(format!(
            "receipt engine {build} differs from this engine {}",
            aep_ucm_core::engine_build()
        )));
    }
    let digests = r
        .get("library_digests")
        .and_then(|x| x.as_array())
        .ok_or_else(|| ReceiptError::Form("library_digests".into()))?;
    if digests
        .iter()
        .any(|d| d.as_str() != Some(lib.digest.as_str()))
    {
        return Err(ReceiptError::Replay(
            "receipt used a different library".into(),
        ));
    }
    let program = Program::from_json(&r["program"])?;
    // Clamp every replay limit to the operator ceiling (and engine ceiling).
    let raw = limits_from(&r["budget_limits"])?;
    let cap = Limits {
        steps: ceiling.steps.min(Limits::CEILING.steps),
        bits: ceiling.bits.min(Limits::CEILING.bits),
        len: ceiling.len.min(Limits::CEILING.len),
        millis: ceiling.millis.min(Limits::CEILING.millis),
    };
    let limits = Limits {
        steps: raw.steps.min(cap.steps),
        bits: raw.bits.min(cap.bits),
        len: raw.len.min(cap.len),
        millis: cap.millis,
    };
    let outcome = evaluate(&program, &r["inputs"], limits, lib)
        .map_err(|e| ReceiptError::Replay(e.to_string()))?;
    if canon::digest(&outcome.result_json())? != field(r, "result_digest")? {
        return Err(ReceiptError::ResultMismatch);
    }
    Ok(check)
}

/// Digest that a ledger chains: SHA3-256 over the JCS bytes of the whole signed receipt.
pub fn receipt_digest(receipt: &J) -> Result<String> {
    Ok(canon::digest(receipt)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aep_ucm_core::load_program;

    fn sample(key: &NodeKey, lib: &Library) -> J {
        let p = load_program(
            Some("input p: money[EUR];\nround(p * 1.081, 2, \"half_even\")"),
            None,
        )
        .expect("p");
        let inputs = json!({ "p": "19.90 EUR" });
        let o = evaluate(&p, &inputs, Limits::DEFAULT, lib).expect("eval");
        issue(key, &p, &inputs, &o, lib, ProgramSource::Agent).expect("issue")
    }

    #[test]
    fn issue_verify_replay() {
        let lib = Library::builtin().expect("lib");
        let key = NodeKey::generate();
        let r = sample(&key, &lib);
        let trusted = vec![key.public_hex.clone()];
        let c = verify_signature(&r, &trusted).expect("sig");
        assert!(c.trusted);
        assert!(!verify_signature(&r, &[]).expect("sig").trusted);
        verify_replay(&r, &trusted, &lib).expect("replay");
        assert_eq!(r["result"]["decimal"], "21.51");
    }

    #[test]
    fn tampering_is_refused() {
        let lib = Library::builtin().expect("lib");
        let key = NodeKey::generate();
        let r = sample(&key, &lib);
        let trusted = vec![key.public_hex.clone()];

        let mut a = r.clone();
        a["result"]["value"] = J::String("2200/100".into());
        assert!(verify_signature(&a, &trusted).is_err());

        let mut b = r.clone();
        b["inputs"]["p"] = J::String("1.00 EUR".into());
        assert!(verify_signature(&b, &trusted).is_err());

        // A forger who recomputes every digest and the id still cannot sign.
        let mut c = r.clone();
        c["result"] = json!({"type": "money", "currency": "EUR", "value": "22", "decimal": "22"});
        c["result_digest"] = J::String(canon::digest(&c["result"]).expect("d"));
        let id = canon::digest(&J::Object(body_of(c.as_object().expect("o")))).expect("d");
        c["receipt_id"] = J::String(format!("ucmr_{}", &id[..32]));
        assert!(matches!(
            verify_signature(&c, &trusted),
            Err(ReceiptError::BadSignature)
        ));

        // A receipt from another key verifies as a signature but is not trusted.
        let other = NodeKey::generate();
        let d = sample(&other, &lib);
        assert!(!verify_signature(&d, &trusted).expect("sig").trusted);
    }

    #[test]
    fn key_file_round_trip() {
        let dir = std::env::temp_dir().join(format!("ucm-key-test-{}", std::process::id()));
        let path = dir.join("ucm-sign.key");
        let _ = std::fs::remove_dir_all(&dir);
        let a = NodeKey::load_or_create(&path).expect("create");
        let b = NodeKey::load_or_create(&path).expect("load");
        assert_eq!(a.public_hex, b.public_hex);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn receipt_timestamp_format_and_pre_swap_signature_verification() {
        let lib = Library::builtin().expect("lib");
        let key = NodeKey::generate();
        let p = load_program(Some("input d: date;\nadd_days(d, 30)"), None).expect("p");
        let inputs = json!({ "d": "2026-11-07" });
        let o = evaluate(&p, &inputs, Limits::DEFAULT, &lib).expect("eval");
        let r = issue(&key, &p, &inputs, &o, &lib, ProgramSource::Agent).expect("issue");
        let issued_at = r["issued_at"].as_str().expect("issued_at");
        // Exact RFC 3339 UTC second precision: YYYY-MM-DDTHH:MM:SSZ (20 ASCII bytes).
        assert_eq!(issued_at.len(), 20, "unexpected issued_at: {issued_at}");
        let b = issued_at.as_bytes();
        assert_eq!(b[4], b'-');
        assert_eq!(b[7], b'-');
        assert_eq!(b[10], b'T');
        assert_eq!(b[13], b':');
        assert_eq!(b[16], b':');
        assert_eq!(b[19], b'Z');
        for idx in [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18] {
            assert!(b[idx].is_ascii_digit(), "non-digit at {idx} in {issued_at}");
        }
        assert_eq!(
            r["result"],
            json!({ "type": "date", "value": "2026-12-07" })
        );
        let trusted = vec![key.public_hex.clone()];
        verify_replay(&r, &trusted, &lib).expect("replay");

        // Pre-swap receipt (signed with a chrono-era engine_build and fixed issued_at) verifies cleanly.
        let mut legacy_body = body_of(r.as_object().expect("obj"));
        legacy_body.insert(
            "engine_build".into(),
            J::String("aep-ucm/0.1.0/ucm-rules-1/tzdb-2025b".into()),
        );
        legacy_body.insert("issued_at".into(), J::String("2026-11-17T12:34:56Z".into()));
        let id_digest = canon::digest(&J::Object(legacy_body.clone())).expect("id");
        let receipt_id = format!("ucmr_{}", &id_digest[..32]);
        let mut legacy_signed = legacy_body;
        legacy_signed.insert("receipt_id".into(), J::String(receipt_id));
        let sig = key
            .sign(
                canon::canonical(&J::Object(legacy_signed.clone()))
                    .expect("canon")
                    .as_bytes(),
            )
            .expect("sign");
        legacy_signed.insert("signature".into(), J::String(sig));
        let legacy_receipt = J::Object(legacy_signed);
        let check = verify_signature(&legacy_receipt, &trusted).expect("pre-swap sig verifies");
        assert!(check.trusted);
    }

    #[test]
    fn verif02_untrusted_replay_refused_before_evaluation_and_limits_clamped() {
        let lib = Library::builtin().expect("lib");
        let trusted_key = NodeKey::generate();
        let attacker = NodeKey::generate();
        let trusted = vec![trusted_key.public_hex.clone()];

        // Build a self-signed receipt with a huge budget_limits and an expensive program.
        let p = load_program(Some("input n: int;\nsum(range(0, n))"), None).expect("p");
        let small_inputs = json!({ "n": "5" });
        let o = evaluate(&p, &small_inputs, Limits::DEFAULT, &lib).expect("run");
        let mut forged =
            issue(&attacker, &p, &small_inputs, &o, &lib, ProgramSource::Agent).expect("issue");
        // Resign as attacker with huge limits and huge input n = 10_000_000.
        let mut body = body_of(forged.as_object().expect("obj"));
        body.insert("inputs".into(), json!({ "n": "10000000" }));
        body.insert(
            "input_digest".into(),
            J::String(input_digest(&json!({ "n": "10000000" })).expect("id")),
        );
        body.insert(
            "budget_limits".into(),
            json!({
                "steps": "999999999999",
                "bits": "999999999",
                "len": "999999999",
                "millis": "999999999"
            }),
        );
        let id_digest = canon::digest(&J::Object(body.clone())).expect("id");
        body.insert(
            "receipt_id".into(),
            J::String(format!("ucmr_{}", &id_digest[..32])),
        );
        let sig = attacker
            .sign(
                canon::canonical(&J::Object(body.clone()))
                    .expect("c")
                    .as_bytes(),
            )
            .expect("sign");
        body.insert("signature".into(), J::String(sig));
        forged = J::Object(body);

        let started = std::time::Instant::now();
        let err = verify_replay(&forged, &trusted, &lib).expect_err("untrusted must fail");
        assert!(
            matches!(err, ReceiptError::Untrusted),
            "expected Untrusted, got {err:?}"
        );
        assert!(
            started.elapsed().as_millis() < 500,
            "untrusted receipt took too long: {:?}",
            started.elapsed()
        );

        // A trusted receipt with limits above the operator ceiling is clamped to the ceiling.
        let p_ok = load_program(Some("input n: int;\nsum(range(0, n))"), None).expect("p");
        let inputs_50 = json!({ "n": "50" });
        let o50 = evaluate(&p_ok, &inputs_50, Limits::DEFAULT, &lib).expect("run");
        let r50 = issue(
            &trusted_key,
            &p_ok,
            &inputs_50,
            &o50,
            &lib,
            ProgramSource::Agent,
        )
        .expect("issue");
        let tight = Limits {
            steps: 5,
            bits: 65_536,
            len: 10,
            millis: 2_000,
        };
        let clamped_err = verify_replay_with_ceiling(&r50, &trusted, &lib, tight)
            .expect_err("tight operator ceiling must clamp replay");
        assert!(
            matches!(clamped_err, ReceiptError::Replay(_)),
            "expected replay budget failure under tight ceiling, got {clamped_err:?}"
        );
    }

    #[test]
    fn verif04_bound_receipt_signs_session_and_manifest_digest() {
        let lib = Library::builtin().expect("lib");
        let key = NodeKey::generate();
        let trusted = vec![key.public_hex.clone()];
        let p = load_program(
            Some("input p: money[EUR];\nround(p * 3, 2, \"half_even\")"),
            None,
        )
        .expect("p");
        let inputs = json!({ "p": "21.50 EUR" });
        let o = evaluate(&p, &inputs, Limits::DEFAULT, &lib).expect("run");
        let binding = ActionBinding {
            session_id: Some("sess-crv090-01".into()),
            manifest_digest: Some("aa".repeat(32)),
        };
        let r = issue_bound(&key, &p, &inputs, &o, &lib, ProgramSource::Agent, &binding)
            .expect("issue_bound");
        assert_eq!(r["session_id"], "sess-crv090-01");
        assert_eq!(r["manifest_digest"], "aa".repeat(32));
        assert_eq!(r["result"]["decimal"], "64.50");
        assert!(verify_signature(&r, &trusted).expect("sig").trusted);
        verify_replay(&r, &trusted, &lib).expect("replay");

        let mut tampered = r.clone();
        tampered["session_id"] = J::String("sess-other".into());
        assert!(verify_signature(&tampered, &trusted).is_err());
    }
}
