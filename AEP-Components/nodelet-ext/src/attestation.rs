//! Guest attestation and zero-neural-weights WebAssembly binary verification
//! (`aep:nodelet-ext/attestation`), enforcing the `< 250 KiB` leaf kernel size ceiling.

use crate::host::HostCrypto;
use crate::json::JsonValue;
use crate::pulse::DEFAULT_PULSE_MS;
use std::collections::BTreeMap;
use std::fmt;

/// Canonical WIT contract embedded at compile time.
pub const CANONICAL_WIT_CONTRACT: &str = include_str!("../wit/aep-nodelet-ext.wit");

/// Canonical external-safe nodelet identifier.
pub const NODELET_ID: &str = "aep.nodelet-ext.v1";

/// Canonical WASI Preview 2 target triple.
pub const NODELET_TARGET_TRIPLE: &str = "wasm32-wasip2";

/// Strict Track 1 external leaf kernel ceiling (250 KiB).
pub const MAX_EXTERNAL_NODELET_WASM_BYTES: usize = 250 * 1024;

const PROHIBITED_WEIGHT_MAGICS: &[(&str, &[u8])] = &[
    ("gguf", b"GGUF"),
    ("onnx-ir", b"ir_version\x12"),
    ("pytorch-zip", b"archive/data.pkl"),
    ("safetensors-header", b"\"__metadata__\":"),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttestationError {
    InvalidWasmMagic,
    BinaryTooLarge {
        actual_bytes: usize,
        max_bytes: usize,
    },
    NeuralWeightDetected {
        signature: &'static str,
    },
    HashMismatch {
        expected: String,
        actual: String,
    },
    EmptyChallenge,
}

impl fmt::Display for AttestationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWasmMagic => f.write_str("invalid WebAssembly binary header (DENY on miss)"),
            Self::BinaryTooLarge {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "WASM binary size {actual_bytes} bytes exceeds {max_bytes} bytes ceiling (DENY on miss)"
            ),
            Self::NeuralWeightDetected { signature } => write!(
                f,
                "prohibited neural weight signature '{signature}' detected (DENY on miss)"
            ),
            Self::HashMismatch { expected, actual } => write!(
                f,
                "attestation SHA-256 mismatch: expected {expected}, actual {actual} (DENY on miss)"
            ),
            Self::EmptyChallenge => f.write_str("empty attestation challenge nonce (DENY on miss)"),
        }
    }
}

impl std::error::Error for AttestationError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmBinaryInspection {
    pub wasm_sha256_hex: String,
    pub size_bytes: usize,
    pub is_wasi_p2_component: bool,
    pub zero_neural_weights: bool,
    pub target_triple: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationReport {
    pub nodelet_id: String,
    pub target_triple: String,
    pub wasm_sha256_hex: String,
    pub wit_contract_sha256_hex: String,
    pub parent_gap_root_hex: String,
    pub zero_neural_weights: bool,
    pub pulse_ms: u64,
    pub challenge_nonce: String,
    pub handshake_digest_sha256: String,
    pub verified: bool,
}

impl AttestationReport {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert(
            "nodelet_id".to_string(),
            JsonValue::Str(self.nodelet_id.clone()),
        );
        obj.insert(
            "target_triple".to_string(),
            JsonValue::Str(self.target_triple.clone()),
        );
        obj.insert(
            "wasm_sha256_hex".to_string(),
            JsonValue::Str(self.wasm_sha256_hex.clone()),
        );
        obj.insert(
            "wit_contract_sha256_hex".to_string(),
            JsonValue::Str(self.wit_contract_sha256_hex.clone()),
        );
        obj.insert(
            "parent_gap_root_hex".to_string(),
            JsonValue::Str(self.parent_gap_root_hex.clone()),
        );
        obj.insert(
            "zero_neural_weights".to_string(),
            JsonValue::Bool(self.zero_neural_weights),
        );
        obj.insert("pulse_ms".to_string(), JsonValue::Int(self.pulse_ms as i64));
        obj.insert(
            "challenge_nonce".to_string(),
            JsonValue::Str(self.challenge_nonce.clone()),
        );
        obj.insert(
            "handshake_digest_sha256".to_string(),
            JsonValue::Str(self.handshake_digest_sha256.clone()),
        );
        obj.insert("verified".to_string(), JsonValue::Bool(self.verified));
        JsonValue::Object(obj)
    }
}

/// Inspect raw WebAssembly bytes enforcing magic header, `< max_bytes` ceiling and zero weights.
pub fn inspect_wasm_bytes(
    bytes: &[u8],
    max_bytes: usize,
    crypto: &dyn HostCrypto,
) -> Result<WasmBinaryInspection, AttestationError> {
    if bytes.len() < 8 || &bytes[0..4] != b"\0asm" {
        return Err(AttestationError::InvalidWasmMagic);
    }
    if bytes.len() > max_bytes {
        return Err(AttestationError::BinaryTooLarge {
            actual_bytes: bytes.len(),
            max_bytes,
        });
    }
    for &(name, magic) in PROHIBITED_WEIGHT_MAGICS {
        if contains_subslice(bytes, magic) {
            return Err(AttestationError::NeuralWeightDetected { signature: name });
        }
    }
    let is_component = bytes[4] == 0x0d && bytes[5] == 0x00;
    Ok(WasmBinaryInspection {
        wasm_sha256_hex: crypto.sha256_hex(bytes),
        size_bytes: bytes.len(),
        is_wasi_p2_component: is_component,
        zero_neural_weights: true,
        target_triple: NODELET_TARGET_TRIPLE.to_string(),
    })
}

/// Build and verify an attestation handshake report using delegated `HostCrypto`.
pub fn verify_handshake(
    wasm_bytes: Option<&[u8]>,
    expected_wasm_sha256_hex: Option<&str>,
    parent_gap_root_hex: &str,
    challenge_nonce: &str,
    crypto: &dyn HostCrypto,
) -> Result<AttestationReport, AttestationError> {
    if challenge_nonce.trim().is_empty() {
        return Err(AttestationError::EmptyChallenge);
    }
    let wit_contract_sha256_hex = crypto.sha256_hex(CANONICAL_WIT_CONTRACT.as_bytes());
    let wasm_sha256_hex = match wasm_bytes {
        Some(raw) => {
            inspect_wasm_bytes(raw, MAX_EXTERNAL_NODELET_WASM_BYTES, crypto)?.wasm_sha256_hex
        }
        None => crypto.sha256_hex(format!("{NODELET_ID}|{wit_contract_sha256_hex}").as_bytes()),
    };
    if let Some(expected) = expected_wasm_sha256_hex {
        let exp_low = expected.to_ascii_lowercase();
        if !crypto.constant_time_eq(wasm_sha256_hex.as_bytes(), exp_low.as_bytes()) {
            return Err(AttestationError::HashMismatch {
                expected: exp_low,
                actual: wasm_sha256_hex,
            });
        }
    }
    let handshake_input = format!(
        "{NODELET_ID}|{wasm_sha256_hex}|{wit_contract_sha256_hex}|{parent_gap_root_hex}|{challenge_nonce}"
    );
    let handshake_digest_sha256 = crypto.sha256_hex(handshake_input.as_bytes());
    Ok(AttestationReport {
        nodelet_id: NODELET_ID.to_string(),
        target_triple: NODELET_TARGET_TRIPLE.to_string(),
        wasm_sha256_hex,
        wit_contract_sha256_hex,
        parent_gap_root_hex: parent_gap_root_hex.to_string(),
        zero_neural_weights: true,
        pulse_ms: DEFAULT_PULSE_MS,
        challenge_nonce: challenge_nonce.to_string(),
        handshake_digest_sha256,
        verified: true,
    })
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Verify that the embedded `wit/aep-nodelet-ext.wit` contract declares the required
/// Track 1 package, balanced braces, all six host imports and all seven guest exports.
pub fn validate_wit_contract_surface(wit_source: &str) -> Result<(), &'static str> {
    let open = wit_source.bytes().filter(|&b| b == b'{').count();
    let close = wit_source.bytes().filter(|&b| b == b'}').count();
    if open == 0 || open != close {
        return Err("WIT contract braces are unbalanced (DENY on miss)");
    }
    for required in [
        "package aep:nodelet-ext@0.1.0;",
        "world aep-nodelet-ext",
        "import host-tls;",
        "import host-pqc;",
        "import host-biscuit;",
        "import host-crypto;",
        "import host-seccomp;",
        "import host-base-node;",
        "export attestation;",
        "export namespace-validator;",
        "export pulse-admit;",
        "export capability-projection;",
        "export metadata-sanitizer;",
        "export evidence-ledger;",
        "export sideways-airlock;",
    ] {
        if !wit_source.contains(required) {
            return Err("WIT contract missing mandatory Track 1 host import or guest export");
        }
    }
    Ok(())
}
