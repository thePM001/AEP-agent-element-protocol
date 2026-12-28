//! Typed Visual GAP token descriptors for `gap.aep.vgraph.v1` pins, taints, authorities and nodes.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

fn lookup_vgraph_token_entry<T: Copy>(table: &[(&'static str, T)], raw: &str) -> Option<T> {
    let trimmed = raw.trim();
    for &(label, value) in table {
        if label.eq_ignore_ascii_case(trimmed) {
            return Some(value);
        }
    }
    None
}

macro_rules! impl_vgraph_token_wire {
    ($ty:ty, $name:literal) => {
        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.wire_label())
            }
        }
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(deserializer)?;
                Self::from_gap_token(&raw)
                    .ok_or_else(|| serde::de::Error::custom(format!("unknown {} '{raw}'", $name)))
            }
        }
    };
}

/// Typed semantic domain carried by a visual topology pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PinDataType {
    code: u8,
    token: &'static str,
}

impl PinDataType {
    pub const BYTES: Self = Self {
        code: 1,
        token: "bytes",
    };
    pub const TEXT: Self = Self {
        code: 2,
        token: "text",
    };
    pub const INTEGER: Self = Self {
        code: 3,
        token: "integer",
    };
    pub const BOOLEAN: Self = Self {
        code: 4,
        token: "boolean",
    };
    pub const STRUCTURED: Self = Self {
        code: 5,
        token: "structured",
    };
    pub const CAPABILITY: Self = Self {
        code: 6,
        token: "capability",
    };
    pub const RECEIPT: Self = Self {
        code: 7,
        token: "receipt",
    };

    const TABLE: &'static [(&'static str, Self)] = &[
        ("bytes", Self::BYTES),
        ("text", Self::TEXT),
        ("integer", Self::INTEGER),
        ("boolean", Self::BOOLEAN),
        ("structured", Self::STRUCTURED),
        ("capability", Self::CAPABILITY),
        ("receipt", Self::RECEIPT),
    ];

    pub fn from_gap_token(raw: &str) -> Option<Self> {
        lookup_vgraph_token_entry(Self::TABLE, raw)
    }

    pub const fn wire_label(self) -> &'static str {
        self.token
    }

    pub const fn type_ordinal(self) -> u8 {
        self.code
    }
}
impl_vgraph_token_wire!(PinDataType, "PinDataType");

/// Bipartite firing mode governing token arrival on a pin (`stream` versus `barrier`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PinMode {
    synchronized_latch: bool,
    deadlock_sensitive: bool,
    token: &'static str,
}

impl PinMode {
    pub const STREAM: Self = Self {
        synchronized_latch: false,
        deadlock_sensitive: false,
        token: "stream",
    };
    pub const BARRIER: Self = Self {
        synchronized_latch: true,
        deadlock_sensitive: true,
        token: "barrier",
    };

    const TABLE: &'static [(&'static str, Self)] =
        &[("stream", Self::STREAM), ("barrier", Self::BARRIER)];

    pub fn from_gap_token(raw: &str) -> Option<Self> {
        lookup_vgraph_token_entry(Self::TABLE, raw)
    }

    pub const fn wire_label(self) -> &'static str {
        self.token
    }

    pub const fn requires_synchronized_latch(self) -> bool {
        self.synchronized_latch && self.deadlock_sensitive
    }
}
impl_vgraph_token_wire!(PinMode, "PinMode");

/// Information-flow taint label attached to a pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaintLevel {
    rank: u8,
    untrusted_origin: bool,
    token: &'static str,
}

impl Default for TaintLevel {
    fn default() -> Self {
        Self::PUBLIC
    }
}

impl TaintLevel {
    pub const PUBLIC: Self = Self {
        rank: 0,
        untrusted_origin: false,
        token: "public",
    };
    pub const INTERNAL: Self = Self {
        rank: 10,
        untrusted_origin: false,
        token: "internal",
    };
    pub const CONFIDENTIAL: Self = Self {
        rank: 20,
        untrusted_origin: false,
        token: "confidential",
    };
    pub const UNTRUSTED_EXTERNAL: Self = Self {
        rank: 30,
        untrusted_origin: true,
        token: "untrusted_external",
    };

    const TABLE: &'static [(&'static str, Self)] = &[
        ("public", Self::PUBLIC),
        ("internal", Self::INTERNAL),
        ("confidential", Self::CONFIDENTIAL),
        ("untrusted_external", Self::UNTRUSTED_EXTERNAL),
    ];

    pub fn from_gap_token(raw: &str) -> Option<Self> {
        lookup_vgraph_token_entry(Self::TABLE, raw)
    }

    pub const fn wire_label(self) -> &'static str {
        self.token
    }

    pub const fn requires_declassifier_before(self, target: Self) -> bool {
        (self.untrusted_origin && !target.untrusted_origin)
            || (self.rank == Self::CONFIDENTIAL.rank && target.rank == Self::PUBLIC.rank)
    }

    pub const fn is_untrusted_origin(self) -> bool {
        self.untrusted_origin
    }

    pub const fn is_confidential(self) -> bool {
        self.rank == Self::CONFIDENTIAL.rank
    }

    pub const fn is_public(self) -> bool {
        self.rank == Self::PUBLIC.rank
    }

    pub const fn clearance_rank(self) -> u8 {
        self.rank
    }
}
impl_vgraph_token_wire!(TaintLevel, "TaintLevel");

/// Explicit object-capability authority class for zero-ambient-authority boundary proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AuthorityKind {
    bit_mask: u8,
    privileged_host_effect: bool,
    token: &'static str,
}

impl Default for AuthorityKind {
    fn default() -> Self {
        Self::NONE
    }
}

impl AuthorityKind {
    pub const NONE: Self = Self {
        bit_mask: 0,
        privileged_host_effect: false,
        token: "none",
    };
    pub const NETWORK: Self = Self {
        bit_mask: 1,
        privileged_host_effect: true,
        token: "network",
    };
    pub const FILESYSTEM: Self = Self {
        bit_mask: 2,
        privileged_host_effect: true,
        token: "filesystem",
    };
    pub const SPEND: Self = Self {
        bit_mask: 4,
        privileged_host_effect: true,
        token: "spend",
    };
    pub const SECRET: Self = Self {
        bit_mask: 8,
        privileged_host_effect: true,
        token: "secret",
    };
    pub const PROCESS: Self = Self {
        bit_mask: 16,
        privileged_host_effect: true,
        token: "process",
    };

    const TABLE: &'static [(&'static str, Self)] = &[
        ("none", Self::NONE),
        ("network", Self::NETWORK),
        ("filesystem", Self::FILESYSTEM),
        ("spend", Self::SPEND),
        ("secret", Self::SECRET),
        ("process", Self::PROCESS),
    ];

    pub fn from_gap_token(raw: &str) -> Option<Self> {
        lookup_vgraph_token_entry(Self::TABLE, raw)
    }

    pub const fn wire_label(self) -> &'static str {
        self.token
    }

    pub const fn authority_bit(self) -> u8 {
        self.bit_mask
    }

    pub const fn is_privileged(self) -> bool {
        self.privileged_host_effect
    }
}
impl_vgraph_token_wire!(AuthorityKind, "AuthorityKind");

/// Structural role of a node inside a visual capability topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VGraphNodeKind {
    tier: u8,
    can_mint_boundary: bool,
    can_declassify: bool,
    token: &'static str,
}

impl VGraphNodeKind {
    pub const LEAF_NODELET: Self = Self {
        tier: 1,
        can_mint_boundary: false,
        can_declassify: false,
        token: "leaf_nodelet",
    };
    pub const BOUNDARY_SOURCE: Self = Self {
        tier: 2,
        can_mint_boundary: true,
        can_declassify: false,
        token: "boundary_source",
    };
    pub const BOUNDARY_SINK: Self = Self {
        tier: 2,
        can_mint_boundary: false,
        can_declassify: false,
        token: "boundary_sink",
    };
    pub const DECLASSIFIER: Self = Self {
        tier: 2,
        can_mint_boundary: false,
        can_declassify: true,
        token: "declassifier",
    };
    pub const MACRO_INSTANCE: Self = Self {
        tier: 2,
        can_mint_boundary: false,
        can_declassify: false,
        token: "macro_instance",
    };

    const TABLE: &'static [(&'static str, Self)] = &[
        ("leaf_nodelet", Self::LEAF_NODELET),
        ("boundary_source", Self::BOUNDARY_SOURCE),
        ("boundary_sink", Self::BOUNDARY_SINK),
        ("declassifier", Self::DECLASSIFIER),
        ("macro_instance", Self::MACRO_INSTANCE),
    ];

    pub fn from_gap_token(raw: &str) -> Option<Self> {
        lookup_vgraph_token_entry(Self::TABLE, raw)
    }

    pub const fn wire_label(self) -> &'static str {
        self.token
    }

    pub const fn allows_declassification(self) -> bool {
        self.can_declassify
    }

    pub const fn originates_boundary(self) -> bool {
        self.can_mint_boundary
    }

    pub const fn architecture_tier(self) -> u8 {
        self.tier
    }
}
impl_vgraph_token_wire!(VGraphNodeKind, "VGraphNodeKind");
