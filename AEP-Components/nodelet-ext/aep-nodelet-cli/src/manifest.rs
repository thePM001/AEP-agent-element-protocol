//! Track 1 external-safe `gaplune.aep.extension.manifest.v1` parser, serializer,
//! FIPS 204 ML-DSA-65 signer/verifier and bounded Wasmtime 4 MiB / 1M fuel runner.

use aep_nodelet_ext::namespace::{
    format_external_verb, validate_third_party_namespace, validate_verb,
};
use ml_dsa::{
    Generate as DsaGenerate, KeyExport as DsaKeyExport, KeyInit as DsaKeyInit, Keypair, MlDsa65,
    Signature, Signer, SigningKey, Verifier, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use wasmtime::{Engine, Instance, Module, ResourceLimiter, Store};
use zeroize::Zeroize;

pub const MANIFEST_SCHEMA_ID: &str = "gaplune.aep.extension.manifest.v1";
pub const KIND_WASM_EXTENSION: &str = "wasm_extension";
pub const KIND_NODELET_EXTENSION: &str = "nodelet_extension";
pub const ALG_MLDSA65: &str = "ML-DSA-65";
pub const SIGN_DOMAIN: &str = "aep-extension-sign-v1";

pub const MAX_PAGES_4MIB: u32 = 64;
pub const MAX_FUEL_1M: u64 = 1_000_000;
pub const MAX_TIMEOUT_2S: u64 = 2_000;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PackError {
    #[error("aep.extension.invalid_manifest: {0}")]
    InvalidManifest(String),
    #[error("aep.extension.unsigned: {0}")]
    Unsigned(String),
    #[error("aep.extension.untrusted_signer: {0}")]
    UntrustedSigner(String),
    #[error("aep.extension.hash_mismatch: expected {expected}, got {actual}")]
    HashMismatch { expected: String, actual: String },
    #[error("aep.extension.invalid_signature: {0}")]
    InvalidSignature(String),
    #[error("aep.extension.fuel_exhausted: budget {budget}")]
    FuelExhausted { budget: u64 },
    #[error("aep.extension.sandbox_violation: {0}")]
    SandboxViolation(String),
    #[error("aep.extension.verb_collision: {0}")]
    VerbCollision(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackManifest {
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

pub fn sha256_lower_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

impl PackManifest {
    pub fn parse_gaplune(input: &str) -> Result<Self, PackError> {
        let mut kv: BTreeMap<String, String> = BTreeMap::new();
        for raw in input.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
                continue;
            }
            let Some((k, v)) = line.split_once(':') else {
                return Err(PackError::InvalidManifest(format!(
                    "malformed line: {line}"
                )));
            };
            kv.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
        }
        let req = |k: &str| -> Result<String, PackError> {
            kv.get(k)
                .cloned()
                .ok_or_else(|| PackError::InvalidManifest(format!("missing key: {k}")))
        };
        let u32_req = |k: &str| -> Result<u32, PackError> {
            req(k)?
                .parse::<u32>()
                .map_err(|_| PackError::InvalidManifest(format!("invalid u32: {k}")))
        };
        let u64_req = |k: &str| -> Result<u64, PackError> {
            req(k)?
                .parse::<u64>()
                .map_err(|_| PackError::InvalidManifest(format!("invalid u64: {k}")))
        };

        let namespace = kv
            .get("namespace")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let verbs: Vec<String> = kv
            .get("verbs")
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();

        let m = Self {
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
            max_memory_pages: u32_req("max_memory_pages")?,
            max_fuel: u64_req("max_fuel")?,
            timeout_ms: u64_req("timeout_ms")?,
            ucb_domain: req("ucb_domain")?,
            namespace,
            verbs,
        };
        m.validate_structure()?;
        Ok(m)
    }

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

    pub fn validate_structure(&self) -> Result<(), PackError> {
        if self.schema_id != MANIFEST_SCHEMA_ID {
            return Err(PackError::InvalidManifest(format!(
                "unsupported schema_id: {}",
                self.schema_id
            )));
        }
        if self.kind != KIND_WASM_EXTENSION && self.kind != KIND_NODELET_EXTENSION {
            return Err(PackError::InvalidManifest(format!(
                "unsupported kind: {}",
                self.kind
            )));
        }
        if let Some(ref ns) = self.namespace {
            validate_third_party_namespace(ns)
                .map_err(|e| PackError::InvalidManifest(e.to_string()))?;
        } else if self.kind == KIND_NODELET_EXTENSION {
            return Err(PackError::InvalidManifest(
                "nodelet_extension requires reverse-domain namespace".into(),
            ));
        }
        for v in &self.verbs {
            validate_verb(v).map_err(|e| PackError::InvalidManifest(e.to_string()))?;
        }
        if self.wasm_sha256.len() != 64
            || !self
                .wasm_sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(PackError::InvalidManifest(
                "wasm_sha256 must be 64 lowercase hex chars".into(),
            ));
        }
        if self.signature_algorithm != ALG_MLDSA65 {
            return Err(PackError::InvalidManifest(format!(
                "signature_algorithm must be {ALG_MLDSA65}"
            )));
        }
        if self.max_memory_pages == 0 || self.max_memory_pages > MAX_PAGES_4MIB {
            return Err(PackError::InvalidManifest(format!(
                "max_memory_pages {} outside 1..={MAX_PAGES_4MIB}",
                self.max_memory_pages
            )));
        }
        if self.max_fuel < 1_000 || self.max_fuel > MAX_FUEL_1M {
            return Err(PackError::InvalidManifest(format!(
                "max_fuel {} outside 1000..={MAX_FUEL_1M}",
                self.max_fuel
            )));
        }
        if self.timeout_ms < 10 || self.timeout_ms > MAX_TIMEOUT_2S {
            return Err(PackError::InvalidManifest(format!(
                "timeout_ms {} outside 10..={MAX_TIMEOUT_2S}",
                self.timeout_ms
            )));
        }
        Ok(())
    }

    pub fn canonical_transcript(&self) -> Vec<u8> {
        let mut lines = vec![
            SIGN_DOMAIN.to_string(),
            format!("extension_id={}", self.extension_id),
            format!("version={}", self.version),
            format!("kind={}", self.kind),
            format!("entrypoint={}", self.entrypoint),
            format!("wasm_sha256={}", self.wasm_sha256),
            format!("max_memory_pages={}", self.max_memory_pages),
            format!("max_fuel={}", self.max_fuel),
            format!("timeout_ms={}", self.timeout_ms),
            format!("ucb_domain={}", self.ucb_domain),
        ];
        if let Some(ref ns) = self.namespace {
            lines.push(format!("namespace={ns}"));
        }
        if !self.verbs.is_empty() {
            lines.push(format!("verbs={}", self.verbs.join(",")));
        }
        let mut text = lines.join("\n");
        text.push('\n');
        text.into_bytes()
    }
}

/// Ephemeral FIPS 204 ML-DSA-65 signer keypair with automatic zeroize on drop.
pub struct EphemeralMldsaKeypair {
    pub public_bytes: Vec<u8>,
    seed_bytes: Vec<u8>,
}

impl Drop for EphemeralMldsaKeypair {
    fn drop(&mut self) {
        self.seed_bytes.zeroize();
    }
}

pub fn generate_mldsa65_keypair() -> EphemeralMldsaKeypair {
    let sk = SigningKey::<MlDsa65>::generate();
    let vk = sk.verifying_key();
    let public_bytes = DsaKeyExport::to_bytes(&vk).as_slice().to_vec();
    let seed_bytes = DsaKeyExport::to_bytes(&sk).as_slice().to_vec();
    EphemeralMldsaKeypair {
        public_bytes,
        seed_bytes,
    }
}

pub fn sign_pack_manifest(
    manifest: &mut PackManifest,
    wasm_bytes: &[u8],
    keypair: &EphemeralMldsaKeypair,
) -> Result<(), PackError> {
    manifest.wasm_sha256 = sha256_lower_hex(wasm_bytes);
    manifest.signature_algorithm = ALG_MLDSA65.to_string();
    manifest.signer_public_key_hex = hex::encode(&keypair.public_bytes);
    manifest.validate_structure()?;

    let mut seed_arr = ml_dsa::Seed::try_from(keypair.seed_bytes.as_slice())
        .map_err(|_| PackError::InvalidSignature("invalid ML-DSA-65 seed length".into()))?;
    let sk: SigningKey<MlDsa65> = DsaKeyInit::new(&seed_arr);
    seed_arr.as_mut_slice().zeroize();
    let transcript = manifest.canonical_transcript();
    let sig = sk
        .try_sign(&transcript)
        .map_err(|e| PackError::InvalidSignature(e.to_string()))?;
    manifest.signature_hex = hex::encode(sig.encode().as_slice());
    Ok(())
}

/// Produce a detached FIPS 204 ML-DSA-65 signature over a `wasm32-wasip2` guest binary.
pub fn sign_wasip2_guest_bytes(
    wasm_bytes: &[u8],
    keypair: &EphemeralMldsaKeypair,
) -> Result<Vec<u8>, PackError> {
    let mut seed_arr = ml_dsa::Seed::try_from(keypair.seed_bytes.as_slice())
        .map_err(|_| PackError::InvalidSignature("invalid ML-DSA-65 seed length".into()))?;
    let sk: SigningKey<MlDsa65> = DsaKeyInit::new(&seed_arr);
    seed_arr.as_mut_slice().zeroize();
    let digest = Sha256::digest(wasm_bytes);
    let mut msg = Vec::with_capacity(crate::wasm_runtime::WASIP2_SIGNATURE_DOMAIN.len() + 32);
    msg.extend_from_slice(crate::wasm_runtime::WASIP2_SIGNATURE_DOMAIN);
    msg.extend_from_slice(&digest);
    let sig = sk
        .try_sign(&msg)
        .map_err(|e| PackError::InvalidSignature(e.to_string()))?;
    Ok(sig.encode().as_slice().to_vec())
}

struct BoundedMemLimiter {
    max_bytes: usize,
}

impl ResourceLimiter for BoundedMemLimiter {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> Result<bool, wasmtime::Error> {
        Ok(desired <= self.max_bytes)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool, wasmtime::Error> {
        let cap = maximum.unwrap_or(10_000);
        Ok(desired <= cap)
    }
}

/// Verified reverse-domain 3rd-party WASM pack bound to Wasmtime fuel, epoch & 4 MiB memory caps.
pub struct VerifiedPack {
    pub manifest: PackManifest,
    engine: Engine,
    module: Module,
}

impl VerifiedPack {
    pub fn evaluate_code(&self, code: i32) -> Result<i32, PackError> {
        let max_bytes = (self.manifest.max_memory_pages as usize).saturating_mul(65_536);
        let mut store = Store::new(&self.engine, BoundedMemLimiter { max_bytes });
        store.limiter(|lim| lim);
        store
            .set_fuel(self.manifest.max_fuel)
            .map_err(|e| PackError::SandboxViolation(e.to_string()))?;
        let ticks = self
            .manifest
            .timeout_ms
            .clamp(10, MAX_TIMEOUT_2S)
            .div_ceil(10);
        store.set_epoch_deadline(ticks);
        let instance = Instance::new(&mut store, &self.module, &[])
            .map_err(|e| PackError::SandboxViolation(e.to_string()))?;
        let func = instance
            .get_typed_func::<i32, i32>(&mut store, "evaluate")
            .map_err(|e| PackError::SandboxViolation(e.to_string()))?;
        match func.call(&mut store, code) {
            Ok(v) => Ok(v),
            Err(err) => {
                if let Some(trap) = err.downcast_ref::<wasmtime::Trap>() {
                    if *trap == wasmtime::Trap::OutOfFuel {
                        return Err(PackError::FuelExhausted {
                            budget: self.manifest.max_fuel,
                        });
                    }
                }
                Err(PackError::SandboxViolation(err.to_string()))
            }
        }
    }
}

/// Collision-free verified 3rd-party WASM pack registry used by `aep-nodelet`.
#[derive(Default)]
pub struct PackRegistry {
    trusted_signers: BTreeMap<String, Vec<u8>>,
    packs: BTreeMap<String, VerifiedPack>,
    verb_map: BTreeMap<String, String>,
}

impl PackRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn trust_signer(&mut self, signer_id: impl Into<String>, public_key: Vec<u8>) {
        self.trusted_signers.insert(signer_id.into(), public_key);
    }

    pub fn verify_pack(
        &self,
        manifest: &PackManifest,
        wasm_bytes: &[u8],
    ) -> Result<VerifiedPack, PackError> {
        manifest.validate_structure()?;
        if manifest.signature_hex.trim().is_empty()
            || manifest.signer_public_key_hex.trim().is_empty()
        {
            return Err(PackError::Unsigned(format!(
                "{} carries no ML-DSA-65 signature",
                manifest.extension_id
            )));
        }
        let declared_pk = hex::decode(&manifest.signer_public_key_hex)
            .map_err(|_| PackError::InvalidSignature("invalid signer_public_key_hex".into()))?;
        let Some(trusted_pk) = self.trusted_signers.get(&manifest.signer_id) else {
            return Err(PackError::UntrustedSigner(manifest.signer_id.clone()));
        };
        if trusted_pk.as_slice() != declared_pk.as_slice() {
            return Err(PackError::UntrustedSigner(manifest.signer_id.clone()));
        }
        let actual_sha = sha256_lower_hex(wasm_bytes);
        if actual_sha != manifest.wasm_sha256 {
            return Err(PackError::HashMismatch {
                expected: manifest.wasm_sha256.clone(),
                actual: actual_sha,
            });
        }
        let sig_bytes = hex::decode(&manifest.signature_hex)
            .map_err(|_| PackError::InvalidSignature("invalid signature_hex".into()))?;
        let sig = Signature::<MlDsa65>::try_from(sig_bytes.as_slice())
            .map_err(|_| PackError::InvalidSignature("malformed ML-DSA-65 signature".into()))?;
        let vk_enc = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(trusted_pk.as_slice())
            .map_err(|_| PackError::InvalidSignature("malformed ML-DSA-65 verifying key".into()))?;
        let vk: VerifyingKey<MlDsa65> = DsaKeyInit::new(&vk_enc);
        let transcript = manifest.canonical_transcript();
        vk.verify(&transcript, &sig)
            .map_err(|_| PackError::InvalidSignature("ML-DSA-65 verification failed".into()))?;

        let engine =
            crate::wasm_runtime::shared_core_engine().map_err(PackError::SandboxViolation)?;
        let module = Module::from_binary(&engine, wasm_bytes)
            .map_err(|e| PackError::SandboxViolation(e.to_string()))?;

        Ok(VerifiedPack {
            manifest: manifest.clone(),
            engine,
            module,
        })
    }

    pub fn mount(
        &mut self,
        manifest: &PackManifest,
        wasm_bytes: &[u8],
    ) -> Result<Vec<String>, PackError> {
        let Some(ref ns) = manifest.namespace else {
            return Err(PackError::InvalidManifest("missing namespace".into()));
        };
        validate_third_party_namespace(ns)
            .map_err(|e| PackError::InvalidManifest(e.to_string()))?;
        if manifest.verbs.is_empty() {
            return Err(PackError::InvalidManifest("verbs list is empty".into()));
        }
        let mut canonicals = Vec::with_capacity(manifest.verbs.len());
        let mut local_seen = BTreeSet::new();
        for v in &manifest.verbs {
            let c = format_external_verb(ns, v)
                .map_err(|e| PackError::InvalidManifest(e.to_string()))?
                .as_str()
                .to_string();
            if !local_seen.insert(c.clone()) || self.verb_map.contains_key(&c) {
                return Err(PackError::VerbCollision(c));
            }
            canonicals.push(c);
        }

        let verified = self.verify_pack(manifest, wasm_bytes)?;
        let id = manifest.extension_id.clone();
        self.packs.insert(id.clone(), verified);
        for c in &canonicals {
            self.verb_map.insert(c.clone(), id.clone());
        }
        Ok(canonicals)
    }

    pub fn evaluate_mounted_code(&self, canonical_verb: &str, code: i32) -> Result<i32, PackError> {
        let Some(id) = self.verb_map.get(canonical_verb) else {
            return Err(PackError::InvalidManifest(format!(
                "unmounted verb: {canonical_verb}"
            )));
        };
        let Some(pack) = self.packs.get(id) else {
            return Err(PackError::SandboxViolation(format!("missing pack {id}")));
        };
        pack.evaluate_code(code)
    }
}
