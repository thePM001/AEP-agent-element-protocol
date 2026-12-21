#![forbid(unsafe_code)]

//! The `.nlab` bundle of NLA Baseplate.
//!
//! A bundle is a tar archive with exactly three entries:
//! `manifest.toml`, `app.wasm` (a WebAssembly component of the world `aep:baseplate/app`)
//! and `signature.bin` (ML-DSA-65 over the bundle message).
//!
//! The bundle message is the domain line followed by the SHA-256 of the manifest bytes and the
//! SHA-256 of the component bytes, so neither part can change without breaking the signature.

use std::io::{Cursor, Read};

use ml_dsa::signature::{SignatureEncoding, Signer, Verifier};
use ml_dsa::{
    EncodedVerifyingKey, Generate, KeyExport, Keypair, MlDsa65, Seed, Signature, SigningKey,
    VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Domain line of every signed bundle message.
pub const SIGNATURE_DOMAIN: &[u8] = b"aep-baseplate-bundle-v1\n";
/// Public AEP 2.9 domain line accepted alongside [`SIGNATURE_DOMAIN`].
pub const PUBLIC_SIGNATURE_DOMAIN: &[u8] = b"aep-baseplate-bundle-v1\n";
/// Schema value of a version one manifest.
pub const MANIFEST_SCHEMA: &str = "nlab.v1";

const MANIFEST_ENTRY: &str = "manifest.toml";
const COMPONENT_ENTRY: &str = "app.wasm";
const SIGNATURE_ENTRY: &str = "signature.bin";
const MAX_MANIFEST: u64 = 64 * 1024;
const MAX_COMPONENT: u64 = 256 * 1024 * 1024;
const MAX_SIGNATURE: u64 = 16 * 1024;

/// Why a bundle is refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BundleError {
    #[error("the file is no NLA app bundle: {0}")]
    Format(String),
    #[error("the bundle carries no signature")]
    Unsigned,
    #[error("the publisher key {0} is not trusted on this computer")]
    UnknownPublisher(String),
    #[error("the signature does not match the bundle, so the bundle was changed after signing")]
    BadSignature,
    #[error("the manifest is not valid: {0}")]
    InvalidManifest(String),
    #[error("the key file is not valid: {0}")]
    InvalidKey(String),
}

/// Access that an app asks for. Every item must be granted before the app is added.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    /// Named folders the app reads and writes. Each one lives inside the data of the app.
    #[serde(default)]
    pub folders: Vec<String>,
    /// The local port on which the app answers HTTP.
    #[serde(default)]
    pub port: Option<u16>,
    /// Outbound HTTPS hostnames the app or Base Nodelet may contact (strict SSRF DENY on miss).
    #[serde(default)]
    pub egress: Vec<String>,
}

/// Transport mode exposed by an external Base Nodelet bundle.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpTransport {
    #[default]
    Stdio,
    StreamableHttp,
}

impl McpTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            McpTransport::Stdio => "stdio",
            McpTransport::StreamableHttp => "streamable_http",
        }
    }
}

/// Optional additive metadata turning a signed `.nlab` bundle into an external AEP Base Nodelet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeletMetadata {
    /// Canonical reverse-domain namespace (e.g. `com.aep.starter.hubspot`).
    pub namespace: String,
    /// Declared canonical tool verbs projected by the Base Nodelet.
    #[serde(default)]
    pub verbs: Vec<String>,
    /// Required outbound HTTPS egress hostnames declared by the Base Nodelet.
    #[serde(default)]
    pub egress_hosts: Vec<String>,
    /// MCP transport mode (`stdio` or `streamable_http`).
    #[serde(default)]
    pub mcp_transport: McpTransport,
}

/// The manifest of a bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: String,
    pub name: String,
    pub version: String,
    pub publisher: String,
    /// Key id of the publisher key that signed the bundle.
    pub key_id: String,
    #[serde(default)]
    pub access: Access,
    /// Optional additive Base Nodelet metadata (`aep:nodelet-ext@0.1.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nodelet: Option<NodeletMetadata>,
}

impl Manifest {
    /// Parse and check a manifest.
    pub fn parse(bytes: &[u8]) -> Result<Self, BundleError> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| BundleError::InvalidManifest("it is not UTF-8 text".into()))?;
        let manifest: Manifest =
            toml::from_str(text).map_err(|e| BundleError::InvalidManifest(e.to_string()))?;
        manifest.check()?;
        Ok(manifest)
    }

    /// Check every field against the rules of schema `nlab.v1`.
    pub fn check(&self) -> Result<(), BundleError> {
        if self.schema != MANIFEST_SCHEMA {
            return Err(BundleError::InvalidManifest(format!(
                "schema {} is unknown, expected {MANIFEST_SCHEMA}",
                self.schema
            )));
        }
        check_name("name", &self.name)?;
        if self.version.is_empty() || self.version.len() > 64 {
            return Err(BundleError::InvalidManifest(
                "version must have 1 to 64 characters".into(),
            ));
        }
        if self.publisher.trim().is_empty() || self.publisher.len() > 128 {
            return Err(BundleError::InvalidManifest(
                "publisher must have 1 to 128 characters".into(),
            ));
        }
        if self.key_id.len() != 16 || !self.key_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BundleError::InvalidManifest(
                "key_id must be 16 hex characters".into(),
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for folder in &self.access.folders {
            check_name("folder", folder)?;
            if !seen.insert(folder) {
                return Err(BundleError::InvalidManifest(format!(
                    "folder {folder} is listed twice"
                )));
            }
        }
        if let Some(port) = self.access.port {
            if port < 1024 {
                return Err(BundleError::InvalidManifest(format!(
                    "port {port} is below 1024"
                )));
            }
        }
        let mut seen_egress = std::collections::BTreeSet::new();
        for host in &self.access.egress {
            let canon = validate_egress_host(host)?;
            if !seen_egress.insert(canon.clone()) {
                return Err(BundleError::InvalidManifest(format!(
                    "egress host {canon} is listed twice"
                )));
            }
        }
        if let Some(nodelet) = &self.nodelet {
            validate_nodelet_namespace(&nodelet.namespace)?;
            if nodelet.verbs.is_empty() {
                return Err(BundleError::InvalidManifest(
                    "nodelet.verbs must declare at least one verb".into(),
                ));
            }
            let mut seen_verbs = std::collections::BTreeSet::new();
            for verb in &nodelet.verbs {
                validate_nodelet_verb(verb)?;
                if !seen_verbs.insert(verb.as_str()) {
                    return Err(BundleError::InvalidManifest(format!(
                        "nodelet verb {verb} is listed twice"
                    )));
                }
            }
            let mut seen_nodelet_hosts = std::collections::BTreeSet::new();
            for host in &nodelet.egress_hosts {
                let canon = validate_egress_host(host)?;
                if !seen_nodelet_hosts.insert(canon.clone()) {
                    return Err(BundleError::InvalidManifest(format!(
                        "nodelet egress host {canon} is listed twice"
                    )));
                }
                if !seen_egress.contains(&canon) {
                    return Err(BundleError::InvalidManifest(format!(
                        "nodelet egress host {canon} must also be declared in access.egress"
                    )));
                }
            }
        }
        Ok(())
    }

    /// The manifest as TOML text.
    pub fn to_toml(&self) -> String {
        toml::to_string(self).expect("a manifest always serializes")
    }
}

/// App and folder names: 1 to 48 characters of lowercase ASCII letters, digits and hyphens,
/// starting with a letter.
fn check_name(what: &str, name: &str) -> Result<(), BundleError> {
    let ok = !name.is_empty()
        && name.len() <= 48
        && name.as_bytes()[0].is_ascii_lowercase()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(BundleError::InvalidManifest(format!(
            "{what} {name:?} must be 1 to 48 lowercase letters, digits or hyphens and start with a letter"
        )))
    }
}

/// Validate a reverse-domain Base Nodelet namespace, refusing reserved AEP/NLA prefixes.
pub fn validate_nodelet_namespace(namespace: &str) -> Result<(), BundleError> {
    let trimmed = namespace.trim();
    if trimmed != namespace || trimmed.is_empty() || trimmed.len() > 128 {
        return Err(BundleError::InvalidManifest(format!(
            "nodelet namespace {namespace:?} must be 1 to 128 non-padded characters"
        )));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower != trimmed {
        return Err(BundleError::InvalidManifest(format!(
            "nodelet namespace {namespace:?} must be lowercase ASCII"
        )));
    }
    if lower == "aep.core"
        || lower.starts_with("aep.core.")
        || lower == "agency.newlisbon"
        || lower.starts_with("agency.newlisbon.")
    {
        return Err(BundleError::InvalidManifest(format!(
            "nodelet namespace {namespace:?} uses a reserved core prefix"
        )));
    }
    let segments: Vec<&str> = trimmed.split('.').collect();
    if segments.len() < 3 {
        return Err(BundleError::InvalidManifest(format!(
            "nodelet namespace {namespace:?} must be reverse-domain with at least 3 segments"
        )));
    }
    for seg in segments {
        let valid = !seg.is_empty()
            && seg.len() <= 48
            && seg.as_bytes()[0].is_ascii_lowercase()
            && seg
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !seg.ends_with('-');
        if !valid {
            return Err(BundleError::InvalidManifest(format!(
                "nodelet namespace {namespace:?} contains invalid segment {seg:?}"
            )));
        }
    }
    Ok(())
}

/// Validate a canonical Base Nodelet tool verb identifier.
pub fn validate_nodelet_verb(verb: &str) -> Result<(), BundleError> {
    let ok = !verb.is_empty()
        && verb.len() <= 64
        && verb.as_bytes()[0].is_ascii_lowercase()
        && verb
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(BundleError::InvalidManifest(format!(
            "nodelet verb {verb:?} must be 1 to 64 lowercase letters, digits or underscores starting with a letter"
        )))
    }
}

/// Validate an outbound HTTPS egress hostname with strict SSRF DENY on miss.
///
/// Refuses wildcards, schemes, paths, ports, userinfo, raw IPv4/IPv6 literals,
/// IPv6-mapped IPv4 literals, loopback hosts, RFC 1918 private networks, CGNAT,
/// link-local metadata endpoints and single-label local hostnames.
pub fn validate_egress_host(raw: &str) -> Result<String, BundleError> {
    if raw.is_empty() || raw.len() > 253 {
        return Err(BundleError::InvalidManifest(
            "egress host must be 1 to 253 characters".into(),
        ));
    }
    if raw.trim() != raw {
        return Err(BundleError::InvalidManifest(format!(
            "egress host {raw:?} must not contain leading or trailing whitespace"
        )));
    }
    if raw.contains('*')
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains(':')
        || raw.contains('@')
        || raw.contains('?')
        || raw.contains('#')
        || raw.contains('[')
        || raw.contains(']')
        || raw.contains('%')
    {
        return Err(BundleError::InvalidManifest(format!(
            "egress host {raw:?} contains disallowed wildcard, scheme, IPv6, port or path characters"
        )));
    }
    let lower = raw.to_ascii_lowercase();
    let trimmed = lower.trim_end_matches('.');
    if trimmed != lower {
        return Err(BundleError::InvalidManifest(format!(
            "egress host {raw:?} must not end with a trailing dot"
        )));
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return Err(BundleError::InvalidManifest(format!(
            "egress host {raw:?} is a raw IP literal, which is refused for SSRF defence"
        )));
    }
    // Reject numeric-only / octal / hex IPv4 representations such as 0x7f000001 or 2130706433.
    if is_numeric_ip_shorthand(trimmed) {
        return Err(BundleError::InvalidManifest(format!(
            "egress host {raw:?} is a numeric IP literal, which is refused for SSRF defence"
        )));
    }
    if trimmed == "localhost"
        || trimmed.ends_with(".localhost")
        || trimmed.ends_with(".local")
        || trimmed.ends_with(".internal")
        || trimmed.ends_with(".localdomain")
        || trimmed == "metadata.google.internal"
    {
        return Err(BundleError::InvalidManifest(format!(
            "egress host {raw:?} targets loopback or private local metadata, which is refused"
        )));
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() < 2 {
        return Err(BundleError::InvalidManifest(format!(
            "egress host {raw:?} must be a fully qualified public DNS hostname"
        )));
    }
    for label in &labels {
        let valid = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !valid {
            return Err(BundleError::InvalidManifest(format!(
                "egress host {raw:?} contains invalid DNS label {label:?}"
            )));
        }
    }
    if let Some(tld) = labels.last() {
        if tld.bytes().all(|b| b.is_ascii_digit()) {
            return Err(BundleError::InvalidManifest(format!(
                "egress host {raw:?} must end with an alphabetic DNS TLD"
            )));
        }
    }
    Ok(trimmed.to_string())
}

fn is_numeric_ip_shorthand(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    parts.iter().all(|part| {
        if part.is_empty() {
            return false;
        }
        if let Some(hex) = part.strip_prefix("0x") {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            part.bytes().all(|b| b.is_ascii_digit())
        }
    })
}

/// Returns true when an IP address is private, loopback, link-local, metadata, CGNAT,
/// unspecified, multicast or IPv6-mapped private IPv4.
pub fn is_ssrf_blocked_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_ssrf_blocked_v4(v4),
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_ssrf_blocked_v4(mapped);
            }
            if let Some(compat) = v6.to_ipv4() {
                return is_ssrf_blocked_v4(compat);
            }
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

fn is_ssrf_blocked_v4(v4: std::net::Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || (a == 100 && (64..=127).contains(&b)) // RFC 6598 CGNAT
        || a == 0
}

/// A publisher key pair. The secret part is the 32 byte ML-DSA seed, zeroized on drop.
pub struct PublisherKey {
    seed: Seed,
}

impl Drop for PublisherKey {
    fn drop(&mut self) {
        self.seed.as_mut_slice().zeroize();
    }
}

impl ZeroizeOnDrop for PublisherKey {}

impl PublisherKey {
    /// A fresh key from the random source of the operating system.
    pub fn generate() -> Self {
        let key = SigningKey::<MlDsa65>::generate();
        Self {
            seed: key.to_bytes(),
        }
    }

    /// A key from its 32 byte seed.
    pub fn from_seed(bytes: &[u8]) -> Result<Self, BundleError> {
        let seed = Seed::try_from(bytes).map_err(|_| {
            BundleError::InvalidKey(format!(
                "a secret key has 32 bytes, this one has {}",
                bytes.len()
            ))
        })?;
        Ok(Self { seed })
    }

    /// The 32 byte seed. Keep it secret.
    pub fn seed(&self) -> &[u8] {
        self.seed.as_slice()
    }

    fn signing_key(&self) -> SigningKey<MlDsa65> {
        SigningKey::<MlDsa65>::from_seed(&self.seed)
    }

    /// The public key that a computer trusts.
    pub fn public(&self) -> TrustedKey {
        TrustedKey {
            key: self.signing_key().verifying_key(),
        }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature: Signature<MlDsa65> = self.signing_key().sign(message);
        signature.to_bytes().to_vec()
    }
}

/// A trusted publisher key.
#[derive(Clone)]
pub struct TrustedKey {
    key: VerifyingKey<MlDsa65>,
}

impl TrustedKey {
    /// A public key from its encoded bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BundleError> {
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(bytes).map_err(|_| {
            BundleError::InvalidKey(format!(
                "an ML-DSA-65 public key has 1952 bytes, this one has {}",
                bytes.len()
            ))
        })?;
        Ok(Self {
            key: VerifyingKey::<MlDsa65>::decode(&encoded),
        })
    }

    /// The encoded public key.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.key.encode().to_vec()
    }

    /// The first 16 hex characters of the SHA-256 of the encoded public key.
    pub fn key_id(&self) -> String {
        hex::encode(Sha256::digest(self.to_bytes()))[..16].to_string()
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        match Signature::<MlDsa65>::try_from(signature) {
            Ok(signature) => self.key.verify(message, &signature).is_ok(),
            Err(_) => false,
        }
    }
}

/// The message that a publisher signs with an explicit domain line.
pub fn bundle_message_with_domain(domain: &[u8], manifest: &[u8], component: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(domain.len() + 64);
    message.extend_from_slice(domain);
    message.extend_from_slice(&Sha256::digest(manifest));
    message.extend_from_slice(&Sha256::digest(component));
    message
}

/// The message that a publisher signs.
pub fn bundle_message(manifest: &[u8], component: &[u8]) -> Vec<u8> {
    bundle_message_with_domain(SIGNATURE_DOMAIN, manifest, component)
}

/// A bundle read from its bytes. It is not trusted until [`Bundle::verify`] passed.
#[derive(Debug, Clone)]
pub struct Bundle {
    pub manifest_bytes: Vec<u8>,
    pub manifest: Manifest,
    pub component: Vec<u8>,
    pub signature: Option<Vec<u8>>,
}

impl Bundle {
    /// Read a bundle. The manifest is checked; the signature is not.
    pub fn read(bytes: &[u8]) -> Result<Self, BundleError> {
        let mut archive = tar::Archive::new(Cursor::new(bytes));
        let mut manifest_bytes = None;
        let mut component = None;
        let mut signature = None;
        let entries = archive
            .entries()
            .map_err(|e| BundleError::Format(e.to_string()))?;
        for entry in entries {
            let mut entry = entry.map_err(|e| BundleError::Format(e.to_string()))?;
            if !entry.header().entry_type().is_file() {
                return Err(BundleError::Format(
                    "it holds an entry that is not a plain file".into(),
                ));
            }
            let path = entry
                .path()
                .map_err(|e| BundleError::Format(e.to_string()))?;
            let name = path.to_string_lossy().to_string();
            let (slot, limit) = match name.as_str() {
                MANIFEST_ENTRY => (&mut manifest_bytes, MAX_MANIFEST),
                COMPONENT_ENTRY => (&mut component, MAX_COMPONENT),
                SIGNATURE_ENTRY => (&mut signature, MAX_SIGNATURE),
                other => {
                    return Err(BundleError::Format(format!(
                        "it holds the unknown entry {other}"
                    )))
                }
            };
            if slot.is_some() {
                return Err(BundleError::Format(format!("it holds {name} twice")));
            }
            let size = entry
                .header()
                .size()
                .map_err(|e| BundleError::Format(e.to_string()))?;
            if size > limit {
                return Err(BundleError::Format(format!(
                    "{name} is larger than {limit} bytes"
                )));
            }
            let mut data = Vec::with_capacity(size as usize);
            entry
                .by_ref()
                .take(limit + 1)
                .read_to_end(&mut data)
                .map_err(|e| BundleError::Format(e.to_string()))?;
            *slot = Some(data);
        }
        let manifest_bytes =
            manifest_bytes.ok_or_else(|| BundleError::Format("manifest.toml is missing".into()))?;
        let component =
            component.ok_or_else(|| BundleError::Format("app.wasm is missing".into()))?;
        let manifest = Manifest::parse(&manifest_bytes)?;
        Ok(Self {
            manifest_bytes,
            manifest,
            component,
            signature,
        })
    }

    /// Check the signature against the trusted keys. Deny on any miss.
    pub fn verify(&self, trusted: &[TrustedKey]) -> Result<(), BundleError> {
        let signature = self.signature.as_deref().ok_or(BundleError::Unsigned)?;
        let key = trusted
            .iter()
            .find(|k| k.key_id() == self.manifest.key_id)
            .ok_or_else(|| BundleError::UnknownPublisher(self.manifest.key_id.clone()))?;
        let valid = key.verify(
            &bundle_message_with_domain(SIGNATURE_DOMAIN, &self.manifest_bytes, &self.component),
            signature,
        ) || key.verify(
            &bundle_message_with_domain(
                PUBLIC_SIGNATURE_DOMAIN,
                &self.manifest_bytes,
                &self.component,
            ),
            signature,
        );
        if valid {
            Ok(())
        } else {
            Err(BundleError::BadSignature)
        }
    }

    /// SHA-256 of the component in hex.
    pub fn component_digest(&self) -> String {
        hex::encode(Sha256::digest(&self.component))
    }
}

/// Build a signed bundle. The key id of the manifest is set from the key.
pub fn pack(
    manifest: &Manifest,
    component: &[u8],
    key: &PublisherKey,
) -> Result<Vec<u8>, BundleError> {
    let mut manifest = manifest.clone();
    manifest.key_id = key.public().key_id();
    manifest.check()?;
    let manifest_bytes = manifest.to_toml().into_bytes();
    let signature = key.sign(&bundle_message(&manifest_bytes, component));
    write_archive(&manifest_bytes, component, Some(&signature))
}

/// Write the archive of a bundle. With `None` the bundle carries no signature, which every
/// computer refuses; tests use it to prove that refusal.
pub fn write_archive(
    manifest: &[u8],
    component: &[u8],
    signature: Option<&[u8]>,
) -> Result<Vec<u8>, BundleError> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut add = |name: &str, data: &[u8]| -> Result<(), BundleError> {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_cksum();
        builder
            .append_data(&mut header, name, data)
            .map_err(|e| BundleError::Format(e.to_string()))
    };
    add(MANIFEST_ENTRY, manifest)?;
    add(COMPONENT_ENTRY, component)?;
    if let Some(signature) = signature {
        add(SIGNATURE_ENTRY, signature)?;
    }
    builder
        .into_inner()
        .map_err(|e| BundleError::Format(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> Manifest {
        Manifest {
            schema: MANIFEST_SCHEMA.into(),
            name: "hello".into(),
            version: "1.0.0".into(),
            publisher: "New Lisbon Agency".into(),
            key_id: "0000000000000000".into(),
            access: Access {
                folders: vec!["data".into()],
                port: Some(8410),
                egress: Vec::new(),
            },
            nodelet: None,
        }
    }

    #[test]
    fn signed_bundle_verifies() {
        let key = PublisherKey::generate();
        let bytes = pack(&manifest(), b"component", &key).unwrap();
        let bundle = Bundle::read(&bytes).unwrap();
        assert_eq!(bundle.manifest.key_id, key.public().key_id());
        bundle.verify(&[key.public()]).unwrap();
    }

    #[test]
    fn changed_component_is_refused() {
        let key = PublisherKey::generate();
        let bundle = Bundle::read(&pack(&manifest(), b"component", &key).unwrap()).unwrap();
        let tampered = write_archive(
            &bundle.manifest_bytes,
            b"COMPONENT",
            bundle.signature.as_deref(),
        )
        .unwrap();
        let tampered = Bundle::read(&tampered).unwrap();
        assert_eq!(
            tampered.verify(&[key.public()]),
            Err(BundleError::BadSignature)
        );
    }

    #[test]
    fn changed_manifest_is_refused() {
        let key = PublisherKey::generate();
        let bundle = Bundle::read(&pack(&manifest(), b"component", &key).unwrap()).unwrap();
        let mut wider = bundle.manifest.clone();
        wider.access.folders.push("secrets".into());
        let tampered = write_archive(
            wider.to_toml().as_bytes(),
            &bundle.component,
            bundle.signature.as_deref(),
        )
        .unwrap();
        let tampered = Bundle::read(&tampered).unwrap();
        assert_eq!(
            tampered.verify(&[key.public()]),
            Err(BundleError::BadSignature)
        );
    }

    #[test]
    fn unsigned_and_unknown_publisher_are_refused() {
        let key = PublisherKey::generate();
        let mut m = manifest();
        m.key_id = key.public().key_id();
        let unsigned =
            Bundle::read(&write_archive(m.to_toml().as_bytes(), b"c", None).unwrap()).unwrap();
        assert_eq!(unsigned.verify(&[key.public()]), Err(BundleError::Unsigned));
        let signed = Bundle::read(&pack(&manifest(), b"c", &key).unwrap()).unwrap();
        let other = PublisherKey::generate();
        assert!(matches!(
            signed.verify(&[other.public()]),
            Err(BundleError::UnknownPublisher(_))
        ));
    }

    #[test]
    fn keys_round_trip() {
        let key = PublisherKey::generate();
        let again = PublisherKey::from_seed(key.seed()).unwrap();
        assert_eq!(again.public().key_id(), key.public().key_id());
        let public = TrustedKey::from_bytes(&key.public().to_bytes()).unwrap();
        assert_eq!(public.key_id(), key.public().key_id());
    }

    #[test]
    fn bad_manifests_are_refused() {
        let mut m = manifest();
        m.name = "Hello".into();
        assert!(matches!(m.check(), Err(BundleError::InvalidManifest(_))));
        let mut m = manifest();
        m.access.folders = vec!["data".into(), "data".into()];
        assert!(matches!(m.check(), Err(BundleError::InvalidManifest(_))));
        let mut m = manifest();
        m.access.port = Some(80);
        assert!(matches!(m.check(), Err(BundleError::InvalidManifest(_))));
        assert!(matches!(
            Bundle::read(b"not a tar"),
            Err(BundleError::Format(_))
        ));
    }

    #[test]
    fn nodelet_manifest_and_ssrf_validation() {
        let key = PublisherKey::generate();
        let m = Manifest {
            schema: MANIFEST_SCHEMA.into(),
            name: "hubspot-starter".into(),
            version: "0.1.0".into(),
            publisher: "AEP Starter Publisher".into(),
            key_id: "0000000000000000".into(),
            access: Access {
                folders: Vec::new(),
                port: Some(8420),
                egress: vec!["api.hubapi.com".into()],
            },
            nodelet: Some(NodeletMetadata {
                namespace: "com.aep.starter.hubspot".into(),
                verbs: vec!["list_contacts".into(), "get_deal".into()],
                egress_hosts: vec!["api.hubapi.com".into()],
                mcp_transport: McpTransport::StreamableHttp,
            }),
        };
        let bytes = pack(&m, b"\0asm\x01\0\0\0", &key).unwrap();
        let parsed = Bundle::read(&bytes).unwrap();
        parsed.verify(&[key.public()]).unwrap();
        assert_eq!(
            parsed.manifest.nodelet.as_ref().unwrap().namespace,
            "com.aep.starter.hubspot"
        );
        assert_eq!(
            parsed.manifest.access.egress,
            vec!["api.hubapi.com".to_string()]
        );

        // Reserved namespace squats must be refused.
        for bad_ns in [
            "aep.core",
            "aep.core.kernel",
            "agency.newlisbon",
            "agency.newlisbon.ops",
            "single",
        ] {
            assert!(validate_nodelet_namespace(bad_ns).is_err(), "{bad_ns}");
        }

        // SSRF / wildcard / IP literal egress hosts must be refused.
        for bad_host in [
            "*.hubapi.com",
            "localhost",
            "sub.localhost",
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.10",
            "169.254.169.254",
            "::1",
            "[::ffff:127.0.0.1]",
            "::ffff:127.0.0.1",
            "0x7f000001",
            "2130706433",
            "metadata.google.internal",
            "https://api.hubapi.com",
            "api.hubapi.com:443",
            "user@api.hubapi.com",
            "api.hubapi.com.",
        ] {
            assert!(
                validate_egress_host(bad_host).is_err(),
                "must deny {bad_host}"
            );
        }

        // Backward compatibility: legacy nlab.v1 TOML without egress or [nodelet] still parses.
        let legacy = r#"
schema = "nlab.v1"
name = "hello"
version = "1.0.0"
publisher = "New Lisbon Agency"
key_id = "0123456789abcdef"

[access]
folders = ["data"]
port = 8410
"#;
        let legacy_m = Manifest::parse(legacy.as_bytes()).unwrap();
        assert!(legacy_m.nodelet.is_none());
        assert!(legacy_m.access.egress.is_empty());

        assert!(is_ssrf_blocked_ip("100.64.0.1".parse().unwrap()));
        assert!(is_ssrf_blocked_ip("fc00::1".parse().unwrap()));
        assert!(is_ssrf_blocked_ip("fe80::1".parse().unwrap()));
        assert!(is_ssrf_blocked_ip(
            "::ffff:169.254.169.254".parse().unwrap()
        ));
        assert!(!is_ssrf_blocked_ip("104.16.132.229".parse().unwrap()));
        assert_eq!(
            validate_egress_host("API.HubApi.Com").unwrap(),
            "api.hubapi.com"
        );
    }

    #[test]
    fn verify_accepts_public_aep_domain_and_rejects_unknown_domain() {
        let key = PublisherKey::generate();
        let mut m = manifest();
        m.key_id = key.public().key_id();
        let manifest_bytes = m.to_toml().into_bytes();
        let component = b"\0asm\x01\0\0\0";

        let public_msg =
            bundle_message_with_domain(PUBLIC_SIGNATURE_DOMAIN, &manifest_bytes, component);
        let public_sig = key.sign(&public_msg);
        let public_tar = write_archive(&manifest_bytes, component, Some(&public_sig)).unwrap();
        let public_bundle = Bundle::read(&public_tar).unwrap();
        public_bundle.verify(&[key.public()]).unwrap();

        let bad_msg =
            bundle_message_with_domain(b"unknown-domain-v1\n", &manifest_bytes, component);
        let bad_sig = key.sign(&bad_msg);
        let bad_tar = write_archive(&manifest_bytes, component, Some(&bad_sig)).unwrap();
        let bad_bundle = Bundle::read(&bad_tar).unwrap();
        assert_eq!(
            bad_bundle.verify(&[key.public()]),
            Err(BundleError::BadSignature)
        );
    }

    #[test]
    fn publisher_key_implements_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<PublisherKey>();
        let key = PublisherKey::generate();
        assert_eq!(key.seed().len(), 32);
        drop(key);
    }
}
