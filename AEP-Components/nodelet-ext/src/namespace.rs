//! Canonical reverse-domain 3rd-party namespace validator (`1..=64` ASCII bytes,
//! minimum three dot-separated segments, lowercase `a-z0-9._-`, zero leading/trailing
//! or consecutive dots, strict reserved `aep.core.*` and `agency.newlisbon.*` squat
//! refusal and canonical `ext:<reverse-domain>:<verb>` formatting).

use std::collections::BTreeMap;
use std::fmt;

pub const MAX_NAMESPACE_LEN: usize = 64;
pub const MAX_VERB_LEN: usize = 64;
pub const MIN_SEGMENTS: usize = 3;
pub const RESERVED_CORE_PREFIX: &str = "aep.core";
pub const RESERVED_AGENCY_PREFIX: &str = "agency.newlisbon";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NamespaceError {
    Empty,
    TooLong { len: usize },
    InvalidChar { byte: u8 },
    MalformedDots { reason: &'static str },
    TooFewSegments { segments: usize },
    ReservedPrefixSquat { prefix: &'static str },
    InvalidVerb { reason: &'static str },
    InvalidCanonicalExternalVerb { reason: &'static str },
    DuplicateExternalVerb { canonical: String },
}

impl fmt::Display for NamespaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("namespace is empty (DENY on miss)"),
            Self::TooLong { len } => {
                write!(
                    f,
                    "namespace length {len} exceeds 64 ASCII bytes (DENY on miss)"
                )
            }
            Self::InvalidChar { byte } => write!(
                f,
                "namespace contains invalid byte 0x{byte:02x} (DENY on miss)"
            ),
            Self::MalformedDots { reason } => {
                write!(f, "malformed namespace: {reason} (DENY on miss)")
            }
            Self::TooFewSegments { segments } => write!(
                f,
                "namespace has {segments} segments; minimum 3 required (DENY on miss)"
            ),
            Self::ReservedPrefixSquat { prefix } => write!(
                f,
                "3rd-party namespace cannot squat reserved prefix '{prefix}.*' (DENY on miss)"
            ),
            Self::InvalidVerb { reason } => write!(f, "invalid verb: {reason} (DENY on miss)"),
            Self::InvalidCanonicalExternalVerb { reason } => {
                write!(
                    f,
                    "invalid canonical external verb: {reason} (DENY on miss)"
                )
            }
            Self::DuplicateExternalVerb { canonical } => {
                write!(f, "duplicate external verb '{canonical}' (DENY on miss)")
            }
        }
    }
}

impl std::error::Error for NamespaceError {}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ThirdPartyNamespace(String);

impl ThirdPartyNamespace {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalExternalVerb {
    pub namespace: ThirdPartyNamespace,
    pub verb: String,
    pub canonical: String,
}

impl CanonicalExternalVerb {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.canonical
    }
}

/// Check whether `ns` squats on reserved prefixes `aep.core.*` or `agency.newlisbon.*`.
#[must_use]
pub fn is_reserved_prefix(ns: &str) -> Option<&'static str> {
    if ns == RESERVED_CORE_PREFIX || ns.starts_with("aep.core.") {
        return Some(RESERVED_CORE_PREFIX);
    }
    if ns == RESERVED_AGENCY_PREFIX || ns.starts_with("agency.newlisbon.") {
        return Some(RESERVED_AGENCY_PREFIX);
    }
    None
}

/// Validate reverse-domain namespace syntax.
pub fn validate_syntax(ns: &str) -> Result<(), NamespaceError> {
    let bytes = ns.as_bytes();
    if bytes.is_empty() {
        return Err(NamespaceError::Empty);
    }
    if bytes.len() > MAX_NAMESPACE_LEN {
        return Err(NamespaceError::TooLong { len: bytes.len() });
    }
    if bytes[0] == b'.' || bytes[bytes.len() - 1] == b'.' {
        return Err(NamespaceError::MalformedDots {
            reason: "leading or trailing dot prohibited",
        });
    }
    let mut prev_dot = false;
    let mut segments = 1usize;
    for &b in bytes {
        if b == b'.' {
            if prev_dot {
                return Err(NamespaceError::MalformedDots {
                    reason: "consecutive dots prohibited",
                });
            }
            prev_dot = true;
            segments += 1;
            continue;
        }
        prev_dot = false;
        let allowed = b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_';
        if !allowed {
            return Err(NamespaceError::InvalidChar { byte: b });
        }
    }
    if segments < MIN_SEGMENTS {
        return Err(NamespaceError::TooFewSegments { segments });
    }
    Ok(())
}

/// Validate a 3rd-party reverse-domain namespace, denying reserved prefixes.
pub fn validate_third_party_namespace(ns: &str) -> Result<ThirdPartyNamespace, NamespaceError> {
    validate_syntax(ns)?;
    if let Some(prefix) = is_reserved_prefix(ns) {
        return Err(NamespaceError::ReservedPrefixSquat { prefix });
    }
    Ok(ThirdPartyNamespace(ns.to_string()))
}

/// Validate a verb identifier (`1..=64` ASCII bytes, leading `a..=z`, body `a..=z0-9-_`).
pub fn validate_verb(verb: &str) -> Result<(), NamespaceError> {
    let bytes = verb.as_bytes();
    if bytes.is_empty() {
        return Err(NamespaceError::InvalidVerb {
            reason: "verb is empty",
        });
    }
    if bytes.len() > MAX_VERB_LEN {
        return Err(NamespaceError::InvalidVerb {
            reason: "verb exceeds 64 ASCII bytes",
        });
    }
    if !bytes[0].is_ascii_lowercase() {
        return Err(NamespaceError::InvalidVerb {
            reason: "verb must start with an ASCII lowercase letter",
        });
    }
    for &b in &bytes[1..] {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
            return Err(NamespaceError::InvalidVerb {
                reason:
                    "verb may contain only lowercase ASCII letters, digits, hyphen or underscore",
            });
        }
    }
    Ok(())
}

/// Format a validated 3rd-party namespace and verb as `ext:<reverse-domain>:<verb>`.
pub fn format_external_verb(
    namespace: &str,
    verb: &str,
) -> Result<CanonicalExternalVerb, NamespaceError> {
    let validated_ns = validate_third_party_namespace(namespace)?;
    validate_verb(verb)?;
    let mut canonical = String::with_capacity(5 + validated_ns.as_str().len() + verb.len());
    canonical.push_str("ext:");
    canonical.push_str(validated_ns.as_str());
    canonical.push(':');
    canonical.push_str(verb);
    Ok(CanonicalExternalVerb {
        namespace: validated_ns,
        verb: verb.to_string(),
        canonical,
    })
}

/// Parse and validate `ext:<reverse-domain>:<verb>`.
pub fn parse_external_verb(raw: &str) -> Result<CanonicalExternalVerb, NamespaceError> {
    let rest = raw
        .strip_prefix("ext:")
        .ok_or(NamespaceError::InvalidCanonicalExternalVerb {
            reason: "canonical external verb must start with 'ext:'",
        })?;
    let (ns, verb) = rest
        .split_once(':')
        .ok_or(NamespaceError::InvalidCanonicalExternalVerb {
            reason: "canonical external verb must contain 'ext:<reverse-domain>:<verb>'",
        })?;
    if verb.contains(':') {
        return Err(NamespaceError::InvalidCanonicalExternalVerb {
            reason: "canonical external verb must contain exactly two colons",
        });
    }
    format_external_verb(ns, verb)
}

/// Collision-free catalog for mounted 3rd-party `ext:<reverse-domain>:<verb>` identifiers.
#[derive(Clone, Debug, Default)]
pub struct ExternalVerbCatalog {
    entries: BTreeMap<String, CanonicalExternalVerb>,
}

impl ExternalVerbCatalog {
    pub fn mount_verb(
        &mut self,
        namespace: &str,
        verb: &str,
    ) -> Result<CanonicalExternalVerb, NamespaceError> {
        let canonical = format_external_verb(namespace, verb)?;
        let key = canonical.as_str().to_string();
        if self.entries.contains_key(&key) {
            return Err(NamespaceError::DuplicateExternalVerb { canonical: key });
        }
        self.entries.insert(key, canonical.clone());
        Ok(canonical)
    }

    #[must_use]
    pub fn lookup(&self, canonical: &str) -> Option<&CanonicalExternalVerb> {
        let parsed = parse_external_verb(canonical).ok()?;
        self.entries.get(parsed.as_str())
    }
}
