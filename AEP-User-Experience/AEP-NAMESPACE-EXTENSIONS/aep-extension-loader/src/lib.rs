//! Unified signed `wasm_extension` manifest validator and wall loader for
//! `AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/` across AEP 2.9 Base Node and AEP 3.0 AX Runspaces.
//!
//! Enforces strict GAPLUNE manifest validation, FIPS 204 ML-DSA-65 signature
//! verification, SHA-256 binary pinning and bounded memory and fuel sandboxing
//! via `aep-wasm-sandbox` (`AEP-Components/wasm/crate`). Carries zero proprietary
//! Runspace runtime internals and zero external runtime dependencies.

use aep_lattice_crypto::{mldsa65_sign_detached, mldsa65_verify_detached, SignKeypair};
use aep_wasm_sandbox::{SandboxError, SandboxLimits, SandboxResult, WasmSandbox};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

pub mod namespace;

pub use namespace::{
    canonical_external_verb, reserved_prefix_match, validate_extension_verb,
    validate_third_party_namespace, MountedExtensionRegistry, MAX_NAMESPACE_LEN, MAX_VERB_LEN,
    RESERVED_AGENCY_PREFIX, RESERVED_CORE_PREFIX,
};

/// Canonical manifest schema identifier.
pub const EXTENSION_MANIFEST_SCHEMA_ID: &str = "gaplune.aep.extension.manifest.v1";
/// Required extension kind for signed WASM validation walls.
pub const EXTENSION_KIND_WASM: &str = "wasm_extension";
/// Extension kind for signed reverse-domain 3rd-party Base Nodelet WASM tool packs.
pub const EXTENSION_KIND_NODELET: &str = "nodelet_extension";
/// Required post-quantum signature algorithm.
pub const SIGNATURE_ALGORITHM_MLDSA65: &str = "ML-DSA-65";
/// Domain separator prefix for canonical ML-DSA-65 extension signing.
pub const EXTENSION_SIGN_DOMAIN: &str = "aep-extension-sign-v1";

/// Hard upper and lower sandbox bounds enforced on every extension manifest.
pub const MIN_MEMORY_PAGES: u32 = 1;
pub const MAX_MEMORY_PAGES: u32 = 64;
pub const MIN_FUEL_BUDGET: u64 = 1_000;
pub const MAX_FUEL_BUDGET: u64 = 1_000_000;
pub const MIN_TIMEOUT_MS: u64 = 10;
pub const MAX_TIMEOUT_MS: u64 = 2_000;

/// Strict GAPLUNE manifest describing a signed `wasm_extension`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionManifest {
    pub schema_id: String,
    pub extension_id: String,
    pub version: String,
    pub kind: String,
    pub entrypoint: String,
    pub wasm_sha256: String,
    pub signature_algorithm: String,
    pub signer_id: String,
    pub signer_public_key_hex: String,
    pub signature_hex: String,
    pub max_memory_pages: u32,
    pub max_fuel: u64,
    pub timeout_ms: u64,
    pub ucb_domain: String,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub verbs: Vec<String>,
}

/// Deterministic DENY-on-miss errors for extension loading and execution.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ExtensionError {
    #[error("aep.extension.invalid_manifest: {0}")]
    InvalidManifest(String),
    #[error("aep.extension.unsigned: {0}")]
    UnsignedExtension(String),
    #[error("aep.extension.untrusted_signer: {0}")]
    UntrustedSigner(String),
    #[error("aep.extension.hash_mismatch: expected {expected}, got {actual}")]
    HashMismatch { expected: String, actual: String },
    #[error("aep.extension.invalid_signature: {0}")]
    InvalidSignature(String),
    #[error("aep.extension.fuel_exhausted: budget {budget}")]
    FuelExhausted { budget: u64 },
    #[error("aep.extension.timeout: {timeout_ms}ms")]
    Timeout { timeout_ms: u64 },
    #[error("aep.extension.sandbox_violation: {0}")]
    SandboxViolation(String),
}

impl ExtensionError {
    /// Returns the stable machine-readable DENY code for audit receipts.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidManifest(_) => "aep.extension.invalid_manifest",
            Self::UnsignedExtension(_) => "aep.extension.unsigned",
            Self::UntrustedSigner(_) => "aep.extension.untrusted_signer",
            Self::HashMismatch { .. } => "aep.extension.hash_mismatch",
            Self::InvalidSignature(_) => "aep.extension.invalid_signature",
            Self::FuelExhausted { .. } => "aep.extension.fuel_exhausted",
            Self::Timeout { .. } => "aep.extension.timeout",
            Self::SandboxViolation(_) => "aep.extension.sandbox_violation",
        }
    }
}

/// Computes the canonical lowercase hex SHA-256 digest of raw WASM bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

impl ExtensionManifest {
    /// Parses an `extension.gaplune` manifest strictly without JSON fallback.
    pub fn parse_gaplune(input: &str) -> Result<Self, ExtensionError> {
        let mut fields: BTreeMap<String, String> = BTreeMap::new();
        for raw_line in input.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
                continue;
            }
            let Some((key, value)) = line.split_once(':') else {
                return Err(ExtensionError::InvalidManifest(format!(
                    "malformed GAPLUNE line: {line}"
                )));
            };
            let cleaned = value.trim().trim_matches('"').to_string();
            let k = key.trim().to_string();
            if fields.insert(k.clone(), cleaned).is_some() {
                return Err(ExtensionError::InvalidManifest(format!(
                    "duplicate manifest key: {k}"
                )));
            }
        }

        let req = |k: &str| -> Result<String, ExtensionError> {
            fields
                .get(k)
                .cloned()
                .ok_or_else(|| ExtensionError::InvalidManifest(format!("missing key: {k}")))
        };

        let parse_u32 = |k: &str| -> Result<u32, ExtensionError> {
            req(k)?
                .parse::<u32>()
                .map_err(|_| ExtensionError::InvalidManifest(format!("invalid u32 for key: {k}")))
        };

        let parse_u64 = |k: &str| -> Result<u64, ExtensionError> {
            req(k)?
                .parse::<u64>()
                .map_err(|_| ExtensionError::InvalidManifest(format!("invalid u64 for key: {k}")))
        };

        let namespace = fields
            .get("namespace")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let verbs: Vec<String> = fields
            .get("verbs")
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();

        let manifest = Self {
            schema_id: req("schema_id")?,
            extension_id: req("extension_id")?,
            version: req("version")?,
            kind: req("kind")?,
            entrypoint: req("entrypoint")?,
            wasm_sha256: req("wasm_sha256")?,
            signature_algorithm: req("signature_algorithm")?,
            signer_id: req("signer_id")?,
            signer_public_key_hex: req("signer_public_key_hex")?,
            signature_hex: req("signature_hex")?,
            max_memory_pages: parse_u32("max_memory_pages")?,
            max_fuel: parse_u64("max_fuel")?,
            timeout_ms: parse_u64("timeout_ms")?,
            ucb_domain: req("ucb_domain")?,
            namespace,
            verbs,
        };
        manifest.validate_structure()?;
        Ok(manifest)
    }

    /// Serialize this manifest into canonical `extension.gaplune` format.
    pub fn to_gaplune(&self) -> String {
        let mut out = format!(
            "@PAD: aep-extension-manifest-{}-v1\n@GCDE: gaplune.policy.v1\nschema_id: {}\nextension_id: {}\nversion: {}\nkind: {}\n",
            self.extension_id, self.schema_id, self.extension_id, self.version, self.kind
        );
        if let Some(ref ns) = self.namespace {
            out.push_str(&format!("namespace: {ns}\n"));
        }
        if !self.verbs.is_empty() {
            out.push_str(&format!("verbs: {}\n", self.verbs.join(",")));
        }
        out.push_str(&format!(
            "entrypoint: {}\nwasm_sha256: {}\nsignature_algorithm: {}\nsigner_id: {}\nsigner_public_key_hex: \"{}\"\nsignature_hex: \"{}\"\nmax_memory_pages: {}\nmax_fuel: {}\ntimeout_ms: {}\nucb_domain: {}\n",
            self.entrypoint,
            self.wasm_sha256,
            self.signature_algorithm,
            self.signer_id,
            self.signer_public_key_hex,
            self.signature_hex,
            self.max_memory_pages,
            self.max_fuel,
            self.timeout_ms,
            self.ucb_domain,
        ));
        out
    }

    /// Validates every structural and resource bound constraint (excluding signature check).
    pub fn validate_structure(&self) -> Result<(), ExtensionError> {
        if self.schema_id != EXTENSION_MANIFEST_SCHEMA_ID {
            return Err(ExtensionError::InvalidManifest(format!(
                "unsupported schema_id: {}",
                self.schema_id
            )));
        }
        if self.extension_id.len() < 3
            || self.extension_id.len() > 64
            || !self
                .extension_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(ExtensionError::InvalidManifest(format!(
                "invalid extension_id: {}",
                self.extension_id
            )));
        }
        let semver_parts: Vec<&str> = self.version.split('.').collect();
        if semver_parts.len() != 3
            || !semver_parts
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(ExtensionError::InvalidManifest(format!(
                "invalid semver version: {}",
                self.version
            )));
        }
        if self.kind != EXTENSION_KIND_WASM && self.kind != EXTENSION_KIND_NODELET {
            return Err(ExtensionError::InvalidManifest(format!(
                "kind must be {EXTENSION_KIND_WASM} or {EXTENSION_KIND_NODELET}, got {}",
                self.kind
            )));
        }
        if let Some(ref ns) = self.namespace {
            validate_third_party_namespace(ns)?;
        } else if self.kind == EXTENSION_KIND_NODELET {
            return Err(ExtensionError::InvalidManifest(
                "aep.extension.invalid_namespace: nodelet_extension requires namespace".into(),
            ));
        }
        for verb in &self.verbs {
            validate_extension_verb(verb)?;
        }
        if self.entrypoint.is_empty()
            || self.entrypoint.starts_with('/')
            || self.entrypoint.contains("..")
            || self.entrypoint.contains('\\')
            || !self.entrypoint.ends_with(".wasm")
        {
            return Err(ExtensionError::InvalidManifest(format!(
                "invalid relative wasm entrypoint: {}",
                self.entrypoint
            )));
        }
        if self.wasm_sha256.len() != 64
            || !self
                .wasm_sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(ExtensionError::InvalidManifest(
                "wasm_sha256 must be 64 lowercase hex characters".into(),
            ));
        }
        if self.signature_algorithm != SIGNATURE_ALGORITHM_MLDSA65 {
            return Err(ExtensionError::InvalidManifest(format!(
                "signature_algorithm must be {SIGNATURE_ALGORITHM_MLDSA65}"
            )));
        }
        if self.signer_id.trim().is_empty() {
            return Err(ExtensionError::InvalidManifest("signer_id is empty".into()));
        }
        if !(MIN_MEMORY_PAGES..=MAX_MEMORY_PAGES).contains(&self.max_memory_pages) {
            return Err(ExtensionError::InvalidManifest(format!(
                "max_memory_pages {} outside {}..={}",
                self.max_memory_pages, MIN_MEMORY_PAGES, MAX_MEMORY_PAGES
            )));
        }
        if !(MIN_FUEL_BUDGET..=MAX_FUEL_BUDGET).contains(&self.max_fuel) {
            return Err(ExtensionError::InvalidManifest(format!(
                "max_fuel {} outside {}..={}",
                self.max_fuel, MIN_FUEL_BUDGET, MAX_FUEL_BUDGET
            )));
        }
        if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Err(ExtensionError::InvalidManifest(format!(
                "timeout_ms {} outside {}..={}",
                self.timeout_ms, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS
            )));
        }
        if self.ucb_domain.trim().is_empty() {
            return Err(ExtensionError::InvalidManifest(
                "ucb_domain is empty".into(),
            ));
        }
        Ok(())
    }

    /// Produces the deterministic canonical byte transcript signed with ML-DSA-65.
    pub fn canonical_signing_transcript(&self) -> Vec<u8> {
        namespace::build_canonical_transcript(self)
    }
}

/// Validates that a public `community-extension-template.json` schema aligns with
/// the unified `AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/` contract.
pub fn validate_community_template_alignment(template_json: &str) -> Result<(), ExtensionError> {
    let val: serde_json::Value = serde_json::from_str(template_json)
        .map_err(|e| ExtensionError::InvalidManifest(format!("template JSON parse: {e}")))?;
    let path = val
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ExtensionError::InvalidManifest("template missing path".into()))?;
    if path != "AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/" {
        return Err(ExtensionError::InvalidManifest(format!(
            "template path must be AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/, got {path}"
        )));
    }
    let ext_contract = val.get("extension_contract").ok_or_else(|| {
        ExtensionError::InvalidManifest("template missing extension_contract".into())
    })?;
    let kind = ext_contract
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if kind != EXTENSION_KIND_WASM {
        return Err(ExtensionError::InvalidManifest(format!(
            "template extension_contract.kind must be {EXTENSION_KIND_WASM}"
        )));
    }
    let alg = ext_contract
        .get("signature_algorithm")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if alg != SIGNATURE_ALGORITHM_MLDSA65 {
        return Err(ExtensionError::InvalidManifest(format!(
            "template extension_contract.signature_algorithm must be {SIGNATURE_ALGORITHM_MLDSA65}"
        )));
    }
    Ok(())
}

/// Signs an `ExtensionManifest` and raw `.wasm` binary using FIPS 204 ML-DSA-65.
pub fn sign_extension_manifest(
    manifest: &mut ExtensionManifest,
    wasm_bytes: &[u8],
    signer: &SignKeypair,
) -> Result<(), ExtensionError> {
    manifest.wasm_sha256 = sha256_hex(wasm_bytes);
    manifest.signature_algorithm = SIGNATURE_ALGORITHM_MLDSA65.into();
    manifest.signer_public_key_hex = hex::encode(&signer.public);
    manifest.validate_structure()?;
    let transcript = manifest.canonical_signing_transcript();
    let sig = mldsa65_sign_detached(&transcript, signer)
        .map_err(|e| ExtensionError::InvalidSignature(e.to_string()))?;
    manifest.signature_hex = hex::encode(sig);
    Ok(())
}

/// Registry of trusted FIPS 204 ML-DSA-65 extension publisher public keys.
#[derive(Debug, Default, Clone)]
pub struct TrustedSignerRegistry {
    pubkeys_by_signer_id: BTreeMap<String, Vec<u8>>,
}

impl TrustedSignerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_signer(&mut self, signer_id: impl Into<String>, public_key: Vec<u8>) {
        self.pubkeys_by_signer_id
            .insert(signer_id.into(), public_key);
    }

    pub fn public_key_for(&self, signer_id: &str) -> Option<&[u8]> {
        self.pubkeys_by_signer_id.get(signer_id).map(Vec::as_slice)
    }
}

/// Verified, immutable signed WASM extension bound to a sandboxed `WasmSandbox`.
pub struct VerifiedWasmExtension {
    manifest: ExtensionManifest,
    wasm_bytes: Vec<u8>,
    sandbox: WasmSandbox,
}

impl VerifiedWasmExtension {
    pub fn manifest(&self) -> &ExtensionManifest {
        &self.manifest
    }

    /// Executes the scalar `evaluate(verb_code) -> i32` wall inside sandbox bounds.
    pub fn evaluate_verb(&self, verb_code: i32) -> Result<SandboxResult, ExtensionError> {
        self.sandbox
            .evaluate_wasm_bytes(&self.wasm_bytes, verb_code, Some(self.manifest.max_fuel))
            .map_err(map_sandbox_error)
    }

    /// Executes the UCB envelope validator wall (`reset_envelope` + `push_envelope_byte`
    /// + `validate_envelope`) inside sandbox bounds.
    pub fn evaluate_ucb_envelope(&self, payload: &[u8]) -> Result<SandboxResult, ExtensionError> {
        self.sandbox
            .evaluate_ucb_envelope(&self.wasm_bytes, payload, Some(self.manifest.max_fuel))
            .map_err(map_sandbox_error)
    }
}

fn map_sandbox_error(err: SandboxError) -> ExtensionError {
    match err {
        SandboxError::FuelExhausted { budget } => ExtensionError::FuelExhausted { budget },
        SandboxError::Timeout(timeout_ms) => ExtensionError::Timeout { timeout_ms },
        SandboxError::Violation(msg) => ExtensionError::SandboxViolation(msg),
    }
}

/// Strict DENY-on-miss loader for signed `AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/` `wasm_extension` walls.
pub struct WasmExtensionLoader {
    signers: TrustedSignerRegistry,
}

impl WasmExtensionLoader {
    pub fn new(signers: TrustedSignerRegistry) -> Self {
        Self { signers }
    }

    /// Verifies manifest structure, signature presence, trusted signer binding,
    /// SHA-256 binary digest pin and ML-DSA-65 signature before constructing a sandbox.
    pub fn load_and_verify(
        &self,
        manifest: &ExtensionManifest,
        wasm_bytes: &[u8],
    ) -> Result<VerifiedWasmExtension, ExtensionError> {
        manifest.validate_structure()?;

        if manifest.signature_hex.trim().is_empty()
            || manifest.signer_public_key_hex.trim().is_empty()
        {
            return Err(ExtensionError::UnsignedExtension(format!(
                "extension {} carries no ML-DSA-65 signature",
                manifest.extension_id
            )));
        }

        let declared_pk = hex::decode(&manifest.signer_public_key_hex).map_err(|_| {
            ExtensionError::InvalidSignature("signer_public_key_hex is not valid hex".into())
        })?;
        let Some(trusted_pk) = self.signers.public_key_for(&manifest.signer_id) else {
            return Err(ExtensionError::UntrustedSigner(format!(
                "signer {} is not registered",
                manifest.signer_id
            )));
        };
        if trusted_pk != declared_pk.as_slice() {
            return Err(ExtensionError::UntrustedSigner(format!(
                "signer {} public key does not match trusted registry",
                manifest.signer_id
            )));
        }

        let actual_sha = sha256_hex(wasm_bytes);
        if actual_sha != manifest.wasm_sha256 {
            return Err(ExtensionError::HashMismatch {
                expected: manifest.wasm_sha256.clone(),
                actual: actual_sha,
            });
        }

        let sig_bytes = hex::decode(&manifest.signature_hex).map_err(|_| {
            ExtensionError::InvalidSignature("signature_hex is not valid hex".into())
        })?;
        let transcript = manifest.canonical_signing_transcript();
        mldsa65_verify_detached(&transcript, &sig_bytes, trusted_pk).map_err(|_| {
            ExtensionError::InvalidSignature("ML-DSA-65 verification failed".into())
        })?;

        let sandbox = WasmSandbox::new(SandboxLimits {
            max_memory_pages: manifest.max_memory_pages,
            timeout_ms: manifest.timeout_ms,
        })
        .map_err(map_sandbox_error)?;

        Ok(VerifiedWasmExtension {
            manifest: manifest.clone(),
            wasm_bytes: wasm_bytes.to_vec(),
            sandbox,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aep_lattice_crypto::generate_sign_keypair;
    use std::path::PathBuf;
    use std::process::Command;

    fn build_reference_ucb_validator_wasm() -> Vec<u8> {
        let crate_dir =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../examples/ucb-schema-validator");
        let target_dir =
            std::env::temp_dir().join(format!("aep-ext-ref-wasm-{}", std::process::id()));
        let status = Command::new("cargo")
            .args([
                "build",
                "--offline",
                "--target",
                "wasm32-unknown-unknown",
                "--release",
                "--manifest-path",
            ])
            .arg(crate_dir.join("Cargo.toml"))
            .env("CARGO_TARGET_DIR", &target_dir)
            .status();
        let Ok(exit) = status else {
            panic!("failed to invoke cargo for reference wasm_extension");
        };
        assert!(
            exit.success(),
            "reference wasm_extension build must succeed"
        );
        let wasm_path = target_dir.join("wasm32-unknown-unknown/release/ucb_schema_validator.wasm");
        let Ok(bytes) = std::fs::read(&wasm_path) else {
            panic!("compiled reference wasm binary must exist");
        };
        let _ = std::fs::remove_dir_all(&target_dir);
        bytes
    }

    fn base_manifest() -> ExtensionManifest {
        let raw = include_str!("../../examples/ucb-schema-validator/extension.gaplune");
        let Ok(manifest) = ExtensionManifest::parse_gaplune(raw) else {
            panic!("reference extension.gaplune must parse cleanly");
        };
        manifest
    }

    #[test]
    fn signed_reference_extension_executes_and_denies_tampered_or_unsigned() {
        let wasm_bytes = build_reference_ucb_validator_wasm();
        let signer = generate_sign_keypair();

        let mut registry = TrustedSignerRegistry::new();
        registry.register_signer("aep-community-reference-signer", signer.public.clone());
        let loader = WasmExtensionLoader::new(registry);

        // 1. Unsigned manifest hits deterministic DENY on miss.
        let unsigned = base_manifest();
        let err_unsigned = loader.load_and_verify(&unsigned, &wasm_bytes);
        assert!(matches!(
            err_unsigned,
            Err(ExtensionError::UnsignedExtension(_))
        ));

        // 2. Properly signed reference extension executes cleanly inside sandbox limits.
        let mut signed = unsigned;
        let Ok(()) = sign_extension_manifest(&mut signed, &wasm_bytes, &signer) else {
            panic!("ML-DSA-65 signing must succeed");
        };
        let Ok(ext) = loader.load_and_verify(&signed, &wasm_bytes) else {
            panic!("signed reference extension must load cleanly");
        };

        let allow_verb = match ext.evaluate_verb(100) {
            Ok(v) => v,
            Err(e) => panic!("evaluate_verb(100) must succeed: {e}"),
        };
        assert!(allow_verb.ok);
        assert_eq!(allow_verb.output, 1);
        assert!(allow_verb.fuel_consumed > 0);

        let Ok(deny_verb) = ext.evaluate_verb(999) else {
            panic!("evaluate_verb(999) must succeed");
        };
        assert_eq!(deny_verb.output, 0);

        let Ok(allow_env) =
            ext.evaluate_ucb_envelope(b"ucb:v1;verb=http_get_scoped;scope=docs.public")
        else {
            panic!("valid UCB envelope must execute");
        };
        assert_eq!(allow_env.output, 1);

        let Ok(deny_env) = ext.evaluate_ucb_envelope(b"ucb:v1;verb=shell:rm;scope=root") else {
            panic!("hostile UCB envelope must execute and return DENY");
        };
        assert_eq!(deny_env.output, 0);

        // 3. Tampered WASM binary hits deterministic HashMismatch DENY.
        let mut tampered = wasm_bytes.clone();
        tampered[0] ^= 0xff;
        let err_tampered = loader.load_and_verify(&signed, &tampered);
        assert!(matches!(
            err_tampered,
            Err(ExtensionError::HashMismatch { .. })
        ));

        // 4. Corrupted ML-DSA-65 signature hits deterministic InvalidSignature DENY.
        let mut forged = signed.clone();
        forged.signature_hex = "00".repeat(3309);
        let err_forged = loader.load_and_verify(&forged, &wasm_bytes);
        assert!(matches!(
            err_forged,
            Err(ExtensionError::InvalidSignature(_))
        ));

        // 5. Untrusted signer hits deterministic UntrustedSigner DENY.
        let rogue_signer = generate_sign_keypair();
        let mut rogue = base_manifest();
        rogue.signer_id = "untrusted-third-party".into();
        let Ok(()) = sign_extension_manifest(&mut rogue, &wasm_bytes, &rogue_signer) else {
            panic!("rogue signing must succeed for negative test");
        };
        let err_untrusted = loader.load_and_verify(&rogue, &wasm_bytes);
        assert!(matches!(
            err_untrusted,
            Err(ExtensionError::UntrustedSigner(_))
        ));
    }

    #[test]
    fn fuel_exhausting_signed_extension_hits_deterministic_deny() {
        let loop_wat = r#"
        (module
          (func (export "evaluate") (param $x i32) (result i32)
            (loop $l
              br $l)
            i32.const 0)
        )
        "#;
        let Ok(wasm_bytes) = wat::parse_str(loop_wat) else {
            panic!("loop wat must compile");
        };
        let signer = generate_sign_keypair();
        let mut registry = TrustedSignerRegistry::new();
        registry.register_signer("aep-community-reference-signer", signer.public.clone());
        let loader = WasmExtensionLoader::new(registry);

        let mut manifest = base_manifest();
        manifest.extension_id = "fuel-burn-probe".into();
        manifest.max_fuel = 2_000;
        let Ok(()) = sign_extension_manifest(&mut manifest, &wasm_bytes, &signer) else {
            panic!("signing must succeed");
        };
        let Ok(ext) = loader.load_and_verify(&manifest, &wasm_bytes) else {
            panic!("signed probe must load before execution");
        };
        let err = ext.evaluate_verb(1);
        assert!(matches!(
            err,
            Err(ExtensionError::FuelExhausted { budget: 2_000 })
        ));
    }

    #[test]
    fn validates_community_template_json_alignment() {
        let aligned = r#"{
            "manifest_version": "1",
            "id": "community-extension-template",
            "path": "AEP-User-Experience/AEP-NAMESPACE-EXTENSIONS/",
            "extension_contract": {
                "kind": "wasm_extension",
                "signature_algorithm": "ML-DSA-65"
            }
        }"#;
        assert!(validate_community_template_alignment(aligned).is_ok());

        let misaligned = r#"{"path": "AEP-Base-Node/AEP-Registry/components/"}"#;
        assert!(matches!(
            validate_community_template_alignment(misaligned),
            Err(ExtensionError::InvalidManifest(_))
        ));
    }

    struct StarterBuildGuard {
        target_dir: PathBuf,
        locks_to_remove: Vec<PathBuf>,
    }

    impl Drop for StarterBuildGuard {
        fn drop(&mut self) {
            for lock in &self.locks_to_remove {
                let _ = std::fs::remove_file(lock);
            }
            let _ = std::fs::remove_dir_all(&self.target_dir);
        }
    }

    #[test]
    fn all_six_signed_starter_packs_compile_load_and_evaluate_within_bounds() {
        let starters = [
            ("com-aep-starter-hubspot", "com_aep_starter_hubspot", 401),
            ("com-aep-starter-odoo", "com_aep_starter_odoo", 411),
            ("com-aep-starter-slack", "com_aep_starter_slack", 421),
            ("com-aep-starter-github", "com_aep_starter_github", 431),
            ("com-aep-starter-stripe", "com_aep_starter_stripe", 441),
            ("com-aep-starter-postgres", "com_aep_starter_postgres", 451),
        ];
        let starters_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../starters");
        let target_dir =
            std::env::temp_dir().join(format!("aep-ext-starters-wasm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&target_dir);
        let mut guard = StarterBuildGuard {
            target_dir: target_dir.clone(),
            locks_to_remove: Vec::new(),
        };
        let sdk_lock = starters_root.join("aep-starter-sdk/Cargo.lock");
        if !sdk_lock.exists() {
            guard.locks_to_remove.push(sdk_lock);
        }

        for (dir_name, wasm_stem, declared_code) in starters {
            let crate_dir = starters_root.join(dir_name);
            let lock_path = crate_dir.join("Cargo.lock");
            if !lock_path.exists() {
                guard.locks_to_remove.push(lock_path);
            }
            let status = Command::new("cargo")
                .args([
                    "build",
                    "--offline",
                    "--target",
                    "wasm32-unknown-unknown",
                    "--release",
                    "--manifest-path",
                ])
                .arg(crate_dir.join("Cargo.toml"))
                .env("CARGO_TARGET_DIR", &target_dir)
                .status();
            let Ok(exit) = status else {
                panic!("failed to invoke cargo for starter {dir_name}");
            };
            assert!(exit.success(), "starter {dir_name} wasm build must succeed");

            let wasm_path = target_dir
                .join("wasm32-unknown-unknown/release")
                .join(format!("{wasm_stem}.wasm"));
            let Ok(wasm_bytes) = std::fs::read(&wasm_path) else {
                panic!("compiled starter wasm missing at {}", wasm_path.display());
            };
            assert!(
                wasm_bytes.len() < 4 * 1024 * 1024,
                "starter {dir_name} wasm exceeded 4 MiB"
            );

            let Ok(raw_manifest) = std::fs::read_to_string(crate_dir.join("extension.gaplune"))
            else {
                panic!("starter {dir_name} extension.gaplune must be readable");
            };
            let Ok(unsigned) = ExtensionManifest::parse_gaplune(&raw_manifest) else {
                panic!("starter {dir_name} extension.gaplune must parse cleanly");
            };
            assert_eq!(unsigned.kind, EXTENSION_KIND_NODELET);

            let signer = generate_sign_keypair();
            let mut registry = TrustedSignerRegistry::new();
            registry.register_signer(&unsigned.signer_id, signer.public.clone());
            let loader = WasmExtensionLoader::new(registry);

            assert!(matches!(
                loader.load_and_verify(&unsigned, &wasm_bytes),
                Err(ExtensionError::UnsignedExtension(_))
            ));

            let mut signed = unsigned;
            let Ok(()) = sign_extension_manifest(&mut signed, &wasm_bytes, &signer) else {
                panic!("ML-DSA-65 signing failed for starter {dir_name}");
            };
            let Ok(ext) = loader.load_and_verify(&signed, &wasm_bytes) else {
                panic!("signed starter {dir_name} failed to load");
            };

            let Ok(allow_res) = ext.evaluate_verb(declared_code) else {
                panic!("evaluate_verb({declared_code}) failed for starter {dir_name}");
            };
            assert!(allow_res.ok, "starter {dir_name} evaluate must succeed");
            assert_eq!(allow_res.output, 1, "starter {dir_name} declared code");
            assert!(allow_res.fuel_consumed > 0);

            let Ok(len_probe) = ext.evaluate_verb(13) else {
                panic!("evaluate_verb(13) failed for starter {dir_name}");
            };
            assert_eq!(len_probe.output, 1, "starter {dir_name} verb-length probe");

            let Ok(deny_res) = ext.evaluate_verb(999) else {
                panic!("evaluate_verb(999) failed for starter {dir_name}");
            };
            assert_eq!(deny_res.output, 0, "starter {dir_name} unknown code");

            let mut tampered = wasm_bytes.clone();
            if let Some(first) = tampered.first_mut() {
                *first ^= 0xff;
            }
            assert!(matches!(
                loader.load_and_verify(&signed, &tampered),
                Err(ExtensionError::HashMismatch { .. })
            ));
        }
    }

    #[test]
    fn aep_sec_060_duplicate_key_and_transcript_binding() {
        let fault = std::env::var("AEP_SEC060_FAULT").ok().as_deref() == Some("1");
        let raw = include_str!("../../examples/ucb-schema-validator/extension.gaplune");
        let dup_raw = format!("{raw}\nsigner_id: duplicate-override\n");
        let dup_rejected = matches!(
            ExtensionManifest::parse_gaplune(&dup_raw),
            Err(ExtensionError::InvalidManifest(ref msg)) if msg.contains("duplicate")
        );

        let wasm_bytes = wat::parse_str("(module)").expect("minimal wat");
        let signer = generate_sign_keypair();
        let mut manifest = base_manifest();
        manifest.signer_id = String::from("signer-a");
        sign_extension_manifest(&mut manifest, &wasm_bytes, &signer).expect("sign manifest");

        let transcript =
            String::from_utf8(manifest.canonical_signing_transcript()).expect("utf8 transcript");
        let binds_schema_and_signer = transcript
            .contains("schema_id=gaplune.aep.extension.manifest.v1\n")
            && transcript.contains("signer_id=signer-a\n");

        let mut registry = TrustedSignerRegistry::new();
        registry.register_signer("signer-a", signer.public.clone());
        registry.register_signer("signer-b", signer.public.clone());
        let loader = WasmExtensionLoader::new(registry);
        let orig_ok = loader.load_and_verify(&manifest, &wasm_bytes).is_ok();

        let mut swapped = manifest;
        swapped.signer_id = String::from("signer-b");
        let swap_rejected = matches!(
            loader.load_and_verify(&swapped, &wasm_bytes),
            Err(ExtensionError::InvalidSignature(_))
        );

        let all_ok = dup_rejected && binds_schema_and_signer && orig_ok && swap_rejected;
        assert!(if fault { !all_ok } else { all_ok });
    }
}
