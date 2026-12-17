//! Canonical reverse-domain 3rd-party namespace validation, signing transcript builder
//! and collision-free `ext:<reverse-domain>:<verb>` mounting for signed
//! `AEP-NAMESPACE-EXTENSIONS` WASM packs.

use crate::{
    ExtensionError, ExtensionManifest, VerifiedWasmExtension, WasmExtensionLoader,
    EXTENSION_SIGN_DOMAIN,
};
use aep_wasm_sandbox::SandboxResult;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Reserved core namespace prefix prohibited for 3rd-party extensions.
pub const RESERVED_CORE_PREFIX: &str = "aep.core";
/// Reserved agency namespace prefix prohibited for 3rd-party extensions.
pub const RESERVED_AGENCY_PREFIX: &str = "agency.newlisbon";
/// Maximum byte length of a reverse-domain namespace identifier.
pub const MAX_NAMESPACE_LEN: usize = 128;
/// Maximum byte length of an extension verb identifier.
pub const MAX_VERB_LEN: usize = 64;

/// Structured reverse-domain namespace and verb isolation errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NamespaceViolation {
    #[error("aep.extension.reserved_namespace_squat: prefix {prefix} blocked for {namespace}")]
    ReservedPrefixSquat { prefix: String, namespace: String },
    #[error("aep.extension.invalid_namespace: {0}")]
    MalformedNamespace(String),
    #[error("aep.extension.verb_collision: duplicate canonical verb {canonical_verb}")]
    VerbCollision { canonical_verb: String },
}

impl NamespaceViolation {
    /// Stable machine-readable DENY code for audit receipts.
    pub fn code(&self) -> &'static str {
        match self {
            Self::ReservedPrefixSquat { .. } => "aep.extension.reserved_namespace_squat",
            Self::MalformedNamespace(_) => "aep.extension.invalid_namespace",
            Self::VerbCollision { .. } => "aep.extension.verb_collision",
        }
    }
}

/// Return the matched reserved prefix if `namespace` attempts to squat on core or agency space.
pub fn reserved_prefix_match(namespace: &str) -> Option<&'static str> {
    if namespace == RESERVED_CORE_PREFIX
        || namespace.starts_with("aep.core.")
        || namespace.starts_with("aep.core:")
    {
        return Some(RESERVED_CORE_PREFIX);
    }
    if namespace == RESERVED_AGENCY_PREFIX
        || namespace.starts_with("agency.newlisbon.")
        || namespace.starts_with("agency.newlisbon:")
    {
        return Some(RESERVED_AGENCY_PREFIX);
    }
    None
}

/// Validate a 3rd-party reverse-domain namespace (e.g. `com.acme.texttools`)
/// and deterministically deny reserved prefixes (`aep.core.*`, `agency.newlisbon.*`).
pub fn validate_third_party_namespace(namespace: &str) -> Result<(), ExtensionError> {
    let bytes = namespace.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_NAMESPACE_LEN {
        return Err(ExtensionError::InvalidManifest(format!(
            "aep.extension.invalid_namespace: length {} outside 1..={MAX_NAMESPACE_LEN}",
            bytes.len()
        )));
    }
    if bytes[0] == b'.' || bytes[bytes.len() - 1] == b'.' {
        return Err(ExtensionError::InvalidManifest(
            "aep.extension.invalid_namespace: leading or trailing dot prohibited".into(),
        ));
    }
    let mut prev_dot = false;
    let mut segments = 1usize;
    for &b in bytes {
        if b == b'.' {
            if prev_dot {
                return Err(ExtensionError::InvalidManifest(
                    "aep.extension.invalid_namespace: consecutive dots prohibited".into(),
                ));
            }
            prev_dot = true;
            segments += 1;
            continue;
        }
        prev_dot = false;
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
            return Err(ExtensionError::InvalidManifest(format!(
                "aep.extension.invalid_namespace: invalid byte 0x{b:02x}"
            )));
        }
    }
    if segments < 2 {
        return Err(ExtensionError::InvalidManifest(format!(
            "aep.extension.invalid_namespace: reverse-domain '{namespace}' needs >= 2 segments"
        )));
    }
    if let Some(prefix) = reserved_prefix_match(namespace) {
        return Err(ExtensionError::SandboxViolation(format!(
            "aep.extension.reserved_namespace_squat: prefix {prefix} blocked for {namespace}"
        )));
    }
    Ok(())
}

/// Validate a single extension verb identifier (`a..=z` followed by `a..=z0-9-_`).
pub fn validate_extension_verb(verb: &str) -> Result<(), ExtensionError> {
    let bytes = verb.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_VERB_LEN {
        return Err(ExtensionError::InvalidManifest(format!(
            "aep.extension.invalid_namespace: verb length {} outside 1..={MAX_VERB_LEN}",
            bytes.len()
        )));
    }
    if !bytes[0].is_ascii_lowercase() {
        return Err(ExtensionError::InvalidManifest(format!(
            "aep.extension.invalid_namespace: verb '{verb}' must start with lowercase ASCII"
        )));
    }
    if !bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(ExtensionError::InvalidManifest(format!(
            "aep.extension.invalid_namespace: verb '{verb}' has disallowed characters"
        )));
    }
    Ok(())
}

/// Format a validated canonical 3rd-party verb `ext:<reverse-domain>:<verb>`.
pub fn canonical_external_verb(namespace: &str, verb: &str) -> Result<String, ExtensionError> {
    validate_third_party_namespace(namespace)?;
    validate_extension_verb(verb)?;
    Ok(format!("ext:{namespace}:{verb}"))
}

/// Build the canonical ML-DSA-65 signing transcript for `wasm_extension` and `nodelet_extension`.
pub fn build_canonical_transcript(m: &ExtensionManifest) -> Vec<u8> {
    let mut lines: Vec<String> = vec![
        EXTENSION_SIGN_DOMAIN.to_string(),
        format!("schema_id={}", m.schema_id),
        format!("extension_id={}", m.extension_id),
        format!("version={}", m.version),
        format!("kind={}", m.kind),
        format!("entrypoint={}", m.entrypoint),
        format!("wasm_sha256={}", m.wasm_sha256),
        format!("signer_id={}", m.signer_id),
        format!("max_memory_pages={}", m.max_memory_pages),
        format!("max_fuel={}", m.max_fuel),
        format!("timeout_ms={}", m.timeout_ms),
        format!("ucb_domain={}", m.ucb_domain),
    ];
    if let Some(ref ns) = m.namespace {
        lines.push(format!("namespace={ns}"));
    }
    if !m.verbs.is_empty() {
        lines.push(format!("verbs={}", m.verbs.join(",")));
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out.into_bytes()
}

/// Collision-free registry mounting verified signed 3rd-party WASM extensions
/// under canonical `ext:<reverse-domain>:<verb>` identifiers.
pub struct MountedExtensionRegistry {
    loader: WasmExtensionLoader,
    extensions: BTreeMap<String, VerifiedWasmExtension>,
    verb_to_extension: BTreeMap<String, (String, String)>,
}

impl MountedExtensionRegistry {
    pub fn new(loader: WasmExtensionLoader) -> Self {
        Self {
            loader,
            extensions: BTreeMap::new(),
            verb_to_extension: BTreeMap::new(),
        }
    }

    /// Verify signature, SHA-256 pin, resource bounds, reverse-domain namespace and verb
    /// uniqueness before mounting a 3rd-party WASM extension.
    pub fn mount(
        &mut self,
        manifest: &ExtensionManifest,
        wasm_bytes: &[u8],
    ) -> Result<Vec<String>, ExtensionError> {
        let Some(ref ns) = manifest.namespace else {
            return Err(ExtensionError::InvalidManifest(format!(
                "aep.extension.invalid_namespace: {} missing namespace",
                manifest.extension_id
            )));
        };
        validate_third_party_namespace(ns)?;
        if manifest.verbs.is_empty() {
            return Err(ExtensionError::InvalidManifest(format!(
                "extension {} must declare at least one verb to mount",
                manifest.extension_id
            )));
        }

        let mut canonical_verbs = Vec::with_capacity(manifest.verbs.len());
        let mut local_seen = BTreeSet::new();
        for verb in &manifest.verbs {
            let canonical = canonical_external_verb(ns, verb)?;
            if !local_seen.insert(canonical.clone())
                || self.verb_to_extension.contains_key(&canonical)
            {
                return Err(ExtensionError::SandboxViolation(format!(
                    "aep.extension.verb_collision: duplicate canonical verb {canonical}"
                )));
            }
            canonical_verbs.push((canonical, verb.clone()));
        }

        let verified = self.loader.load_and_verify(manifest, wasm_bytes)?;
        let ext_id = manifest.extension_id.clone();
        self.extensions.insert(ext_id.clone(), verified);

        let mut mounted = Vec::with_capacity(canonical_verbs.len());
        for (canonical, short_verb) in canonical_verbs {
            self.verb_to_extension
                .insert(canonical.clone(), (ext_id.clone(), short_verb));
            mounted.push(canonical);
        }
        Ok(mounted)
    }

    /// Return all mounted canonical `ext:<reverse-domain>:<verb>` identifiers.
    pub fn mounted_verbs(&self) -> Vec<String> {
        self.verb_to_extension.keys().cloned().collect()
    }

    /// Invoke a mounted 3rd-party extension verb's UCB envelope wall inside `aep-wasm-sandbox`.
    pub fn evaluate_mounted_envelope(
        &self,
        canonical_verb: &str,
        payload: &[u8],
    ) -> Result<SandboxResult, ExtensionError> {
        let Some((ext_id, _)) = self.verb_to_extension.get(canonical_verb) else {
            return Err(ExtensionError::InvalidManifest(format!(
                "unmounted canonical verb: {canonical_verb}"
            )));
        };
        let Some(ext) = self.extensions.get(ext_id) else {
            return Err(ExtensionError::SandboxViolation(format!(
                "extension {ext_id} missing from registry"
            )));
        };
        ext.evaluate_ucb_envelope(payload)
    }

    /// Invoke a mounted 3rd-party extension verb's scalar `evaluate(code)` wall inside `aep-wasm-sandbox`.
    pub fn evaluate_mounted_code(
        &self,
        canonical_verb: &str,
        code: i32,
    ) -> Result<SandboxResult, ExtensionError> {
        let Some((ext_id, _)) = self.verb_to_extension.get(canonical_verb) else {
            return Err(ExtensionError::InvalidManifest(format!(
                "unmounted canonical verb: {canonical_verb}"
            )));
        };
        let Some(ext) = self.extensions.get(ext_id) else {
            return Err(ExtensionError::SandboxViolation(format!(
                "extension {ext_id} missing from registry"
            )));
        };
        ext.evaluate_verb(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{sign_extension_manifest, TrustedSignerRegistry};
    use aep_lattice_crypto::generate_sign_keypair;
    use std::path::PathBuf;
    use std::process::Command;

    fn build_com_acme_text_tools_wasm() -> Vec<u8> {
        let crate_dir =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../examples/com-acme-text-tools");
        let target_dir = std::env::temp_dir().join(format!(
            "aep-ext-texttools-wasm-{}-{}",
            std::process::id(),
            "ndlt003"
        ));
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
            panic!("failed to compile com-acme-text-tools wasm");
        };
        assert!(
            exit.success(),
            "com-acme-text-tools wasm build must succeed"
        );
        let wasm_path = target_dir.join("wasm32-unknown-unknown/release/com_acme_text_tools.wasm");
        let Ok(bytes) = std::fs::read(&wasm_path) else {
            panic!("compiled com_acme_text_tools.wasm must exist");
        };
        let _ = std::fs::remove_dir_all(&target_dir);
        bytes
    }

    #[test]
    fn mounts_signed_reverse_domain_pack_and_denies_squat_collision_and_unsigned() {
        let wasm_bytes = build_com_acme_text_tools_wasm();
        let raw_manifest = include_str!("../../examples/com-acme-text-tools/extension.gaplune");
        let Ok(base) = ExtensionManifest::parse_gaplune(raw_manifest) else {
            panic!("com-acme-text-tools extension.gaplune must parse");
        };

        let signer = generate_sign_keypair();
        let mut signers = TrustedSignerRegistry::new();
        signers.register_signer("com-acme-publisher-key", signer.public.clone());
        let mut registry = MountedExtensionRegistry::new(WasmExtensionLoader::new(signers));

        // 1. Unsigned 3rd-party extension MUST hit DENY.
        assert!(matches!(
            registry.mount(&base, &wasm_bytes),
            Err(ExtensionError::UnsignedExtension(_))
        ));

        // 2. Reserved namespace squat (`aep.core.*` and `agency.newlisbon.*`) MUST hit DENY.
        let mut squat_core = base.clone();
        squat_core.namespace = Some("aep.core.kernel".to_string());
        assert!(registry.mount(&squat_core, &wasm_bytes).is_err());

        let mut squat_agency = base.clone();
        squat_agency.namespace = Some("agency.newlisbon.internal".to_string());
        assert!(registry.mount(&squat_agency, &wasm_bytes).is_err());

        // 3. Valid signed 3rd-party extension mounts and executes cleanly within 4 MiB / 1M fuel.
        let mut signed = base.clone();
        assert!(sign_extension_manifest(&mut signed, &wasm_bytes, &signer).is_ok());

        // Round-trip GAPLUNE serialization stays valid and verifiable.
        let serialized = signed.to_gaplune();
        let Ok(reparsed) = ExtensionManifest::parse_gaplune(&serialized) else {
            panic!("serialized extension.gaplune must reparse");
        };
        assert_eq!(reparsed, signed);

        let Ok(mounted) = registry.mount(&reparsed, &wasm_bytes) else {
            panic!("signed reverse-domain nodelet_extension must mount");
        };
        assert_eq!(
            mounted,
            vec![
                "ext:com.acme.texttools:count_words".to_string(),
                "ext:com.acme.texttools:normalize_text".to_string(),
            ]
        );

        let Ok(allow_code) =
            registry.evaluate_mounted_code("ext:com.acme.texttools:count_words", 200)
        else {
            panic!("evaluate_mounted_code must succeed");
        };
        assert_eq!(allow_code.output, 1);

        let Ok(allow_env) = registry.evaluate_mounted_envelope(
            "ext:com.acme.texttools:count_words",
            b"nodelet:v1|verb=ext:com.acme.texttools:count_words|scope=tenant.acme|text=hello governed world",
        ) else {
            panic!("evaluate_mounted_envelope must succeed");
        };
        assert_eq!(allow_env.output, 1);

        // 4. Colliding verb mount from a second extension MUST hit deterministic DENY.
        let mut colliding = signed.clone();
        colliding.extension_id = "com-acme-text-tools-dup".to_string();
        assert!(sign_extension_manifest(&mut colliding, &wasm_bytes, &signer).is_ok());
        assert!(registry.mount(&colliding, &wasm_bytes).is_err());
    }
}
