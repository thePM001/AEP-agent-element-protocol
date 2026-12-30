#![forbid(unsafe_code)]

//! Pure zero-unsafe GAP canonical AST serializer, decoder, meet-semilattice policy
//! composer and Visual GAP canonical topology helper.
//!
//! Contains zero external normal dependencies, zero `serde_json`, zero `jsonschema`,
//! zero `yaml_rust2` and zero `HashMap` so the exact Rust kernel extracts cleanly to
//! Lean 4 (`Aep29.GapCanon.Extracted`) via Charon and Aeneas.

pub mod vgraph;

pub use vgraph::{
    canonical_vgraph_digest_hex, canonicalize_vgraph_topology, decode_vgraph_canonical,
    encode_vgraph_canonical, encode_vgraph_canonical_lines, is_visual_gap_header,
    sanitize_vgraph_identifier, sha256_bytes, sha256_hex, VGraphBoundarySummary,
    VGraphCanonicalTopology, VGraphEdgeSummary, VGraphNodeSummary,
};

use std::cmp::Ordering;
use std::fmt;

/// Crate version tracked in `gap-versions.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Four-byte magic prefix for canonical GAP policy byte encodings.
pub const CANONICAL_MAGIC: [u8; 4] = *b"GAPC";

/// Four-byte magic prefix for canonical Visual GAP topology byte encodings.
pub const VGRAPH_CANONICAL_MAGIC: [u8; 4] = *b"GPVG";

/// Wire format version byte for canonical encodings.
pub const CANONICAL_FORMAT_VERSION: u8 = 1;

/// Maximum fixed-point weight in micro-units representing `1.0`.
pub const MAX_WEIGHT_MICROS: u32 = 1_000_000;

/// Typed GAP instruction action classification matching GAP meta-schema v1.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ActionKind {
    Template = 0,
    Structured = 1,
    Code = 2,
    Reference = 3,
    Pipeline = 4,
}

impl ActionKind {
    /// Convert to canonical wire tag byte.
    #[must_use]
    pub const fn as_tag(self) -> u8 {
        self as u8
    }

    /// Decode from canonical wire tag byte.
    pub const fn from_tag(tag: u8) -> Result<Self, CodecError> {
        match tag {
            0 => Ok(Self::Template),
            1 => Ok(Self::Structured),
            2 => Ok(Self::Code),
            3 => Ok(Self::Reference),
            4 => Ok(Self::Pipeline),
            _ => Err(CodecError::InvalidEnumTag),
        }
    }

    /// Parse from schema string label.
    pub fn from_label(label: &str) -> Result<Self, CodecError> {
        match label {
            "template" => Ok(Self::Template),
            "structured" => Ok(Self::Structured),
            "code" => Ok(Self::Code),
            "reference" => Ok(Self::Reference),
            "pipeline" => Ok(Self::Pipeline),
            _ => Err(CodecError::InvalidEnumTag),
        }
    }

    /// Return canonical schema string label.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Template => "template",
            Self::Structured => "structured",
            Self::Code => "code",
            Self::Reference => "reference",
            Self::Pipeline => "pipeline",
        }
    }

    /// Total-order meet operator matching Lean 4 `minActionKind`.
    #[must_use]
    pub const fn meet(self, other: Self) -> Self {
        if self.as_tag() <= other.as_tag() {
            self
        } else {
            other
        }
    }
}

/// Typed GAP composition classification matching GAP meta-schema v1.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CompositionKind {
    Atomic = 0,
    Sequence = 1,
    Conditional = 2,
    Loop = 3,
    Parallel = 4,
    Abstraction = 5,
}

impl CompositionKind {
    /// Convert to canonical wire tag byte.
    #[must_use]
    pub const fn as_tag(self) -> u8 {
        self as u8
    }

    /// Decode from canonical wire tag byte.
    pub const fn from_tag(tag: u8) -> Result<Self, CodecError> {
        match tag {
            0 => Ok(Self::Atomic),
            1 => Ok(Self::Sequence),
            2 => Ok(Self::Conditional),
            3 => Ok(Self::Loop),
            4 => Ok(Self::Parallel),
            5 => Ok(Self::Abstraction),
            _ => Err(CodecError::InvalidEnumTag),
        }
    }

    /// Parse from schema string label.
    pub fn from_label(label: &str) -> Result<Self, CodecError> {
        match label {
            "atomic" => Ok(Self::Atomic),
            "sequence" => Ok(Self::Sequence),
            "conditional" => Ok(Self::Conditional),
            "loop" => Ok(Self::Loop),
            "parallel" => Ok(Self::Parallel),
            "abstraction" => Ok(Self::Abstraction),
            _ => Err(CodecError::InvalidEnumTag),
        }
    }

    /// Return canonical schema string label.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Atomic => "atomic",
            Self::Sequence => "sequence",
            Self::Conditional => "conditional",
            Self::Loop => "loop",
            Self::Parallel => "parallel",
            Self::Abstraction => "abstraction",
        }
    }

    /// Total-order meet operator matching Lean 4 `minCompositionKind`.
    #[must_use]
    pub const fn meet(self, other: Self) -> Self {
        if self.as_tag() <= other.as_tag() {
            self
        } else {
            other
        }
    }
}

/// Typed GAP stability level matching GAP meta-schema v1.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stability {
    Experimental = 0,
    Beta = 1,
    Stable = 2,
    Deprecated = 3,
}

impl Stability {
    /// Convert to canonical wire tag byte.
    #[must_use]
    pub const fn as_tag(self) -> u8 {
        self as u8
    }

    /// Decode from canonical wire tag byte.
    pub const fn from_tag(tag: u8) -> Result<Self, CodecError> {
        match tag {
            0 => Ok(Self::Experimental),
            1 => Ok(Self::Beta),
            2 => Ok(Self::Stable),
            3 => Ok(Self::Deprecated),
            _ => Err(CodecError::InvalidEnumTag),
        }
    }

    /// Parse from schema string label.
    pub fn from_label(label: &str) -> Result<Self, CodecError> {
        match label {
            "experimental" => Ok(Self::Experimental),
            "beta" => Ok(Self::Beta),
            "stable" => Ok(Self::Stable),
            "deprecated" => Ok(Self::Deprecated),
            _ => Err(CodecError::InvalidEnumTag),
        }
    }

    /// Return canonical schema string label.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Experimental => "experimental",
            Self::Beta => "beta",
            Self::Stable => "stable",
            Self::Deprecated => "deprecated",
        }
    }

    /// Total-order meet operator matching Lean 4 `minStability`.
    #[must_use]
    pub const fn meet(self, other: Self) -> Self {
        if self.as_tag() <= other.as_tag() {
            self
        } else {
            other
        }
    }
}

/// One agent permission grant matching `metadata.agent_permission` entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentPermission {
    pub agent_id: String,
    pub action: String,
}

/// One deterministic dotted-key attribute pair lowered from a validated GAP document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyAttr {
    pub key: String,
    pub value: String,
}

/// Typed pure-Rust GAP Policy AST lowered from validated YAML or JSON GAP sources.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GapPolicyAst {
    pub schema_version: u16,
    pub address_domains: Vec<String>,
    pub address_ids: Vec<String>,
    pub guards: Vec<String>,
    pub action_kind: ActionKind,
    pub composition_kind: CompositionKind,
    pub weight_micros: u32,
    pub enabled: bool,
    pub stability: Stability,
    pub required_wraps: Vec<String>,
    pub allowed_permissions: Vec<AgentPermission>,
    pub hard_invariants: Vec<String>,
    pub denied_actions: Vec<String>,
    pub attributes: Vec<PolicyAttr>,
}

/// Authorization request evaluated against a `GapPolicyAst` by `policy_allows`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyRequest {
    pub agent_id: String,
    pub action: String,
    pub wraps: Vec<String>,
    pub satisfied_invariants: Vec<String>,
}

/// Deterministic error codes returned by `decode_canonical` and `decode_vgraph_canonical`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecError {
    InvalidMagic,
    UnsupportedFormatVersion,
    TruncatedInput,
    InvalidVarNat,
    NonCanonicalVarNat,
    IntegerOverflow,
    InvalidUtf8,
    InvalidEnumTag,
    InvalidBoolTag,
    TrailingBytes,
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => f.write_str("invalid canonical magic prefix"),
            Self::UnsupportedFormatVersion => f.write_str("unsupported canonical format version"),
            Self::TruncatedInput => f.write_str("truncated canonical byte stream"),
            Self::InvalidVarNat => f.write_str("invalid canonical base-16 varint byte"),
            Self::NonCanonicalVarNat => f.write_str("non-canonical trailing zero varint"),
            Self::IntegerOverflow => f.write_str("canonical integer exceeds target width"),
            Self::InvalidUtf8 => f.write_str("canonical string contains invalid UTF-8"),
            Self::InvalidEnumTag => f.write_str("invalid canonical enum discriminant"),
            Self::InvalidBoolTag => f.write_str("invalid canonical boolean byte"),
            Self::TrailingBytes => f.write_str("unexpected trailing bytes after canonical payload"),
        }
    }
}

/// Exact unsigned byte-wise lexicographical comparison matching Lean 4 `cmpByteStr`.
#[must_use]
pub fn cmp_utf8_bytes(a: &str, b: &str) -> Ordering {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let min_len = if ab.len() < bb.len() {
        ab.len()
    } else {
        bb.len()
    };
    let mut i = 0usize;
    while i < min_len {
        if ab[i] < bb[i] {
            return Ordering::Less;
        }
        if bb[i] < ab[i] {
            return Ordering::Greater;
        }
        i += 1;
    }
    if ab.len() < bb.len() {
        Ordering::Less
    } else if bb.len() < ab.len() {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

/// Total-order comparator on `AgentPermission` ordered by `(agent_id, action)`.
#[must_use]
pub fn cmp_agent_permission(a: &AgentPermission, b: &AgentPermission) -> Ordering {
    match cmp_utf8_bytes(&a.agent_id, &b.agent_id) {
        Ordering::Equal => cmp_utf8_bytes(&a.action, &b.action),
        ord => ord,
    }
}

/// Total-order comparator on `PolicyAttr` ordered by `(key, value)`.
#[must_use]
pub fn cmp_policy_attr(a: &PolicyAttr, b: &PolicyAttr) -> Ordering {
    match cmp_utf8_bytes(&a.key, &b.key) {
        Ordering::Equal => cmp_utf8_bytes(&a.value, &b.value),
        ord => ord,
    }
}

/// Insert one item into a strictly ascending list while removing duplicates.
pub fn insert_sorted_dedup_by<T, F>(list: &mut Vec<T>, item: T, cmp: F)
where
    F: Fn(&T, &T) -> Ordering,
{
    let mut idx = 0usize;
    while idx < list.len() {
        match cmp(&item, &list[idx]) {
            Ordering::Less => {
                list.insert(idx, item);
                return;
            }
            Ordering::Equal => return,
            Ordering::Greater => idx += 1,
        }
    }
    list.push(item);
}

/// Return a canonically sorted and deduplicated copy of `items`.
#[must_use]
pub fn sort_dedup_by<T: Clone, F>(items: &[T], cmp: F) -> Vec<T>
where
    F: Fn(&T, &T) -> Ordering,
{
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        insert_sorted_dedup_by(&mut out, item.clone(), &cmp);
    }
    out
}

/// Return the canonically sorted deduplicated set union of `a` and `b`.
#[must_use]
pub fn union_sorted_by<T: Clone, F>(a: &[T], b: &[T], cmp: F) -> Vec<T>
where
    F: Fn(&T, &T) -> Ordering,
{
    let mut out = sort_dedup_by(a, &cmp);
    for item in b {
        insert_sorted_dedup_by(&mut out, item.clone(), &cmp);
    }
    out
}

/// Return the canonically sorted deduplicated set intersection of `a` and `b`.
#[must_use]
pub fn intersect_sorted_by<T: Clone, F>(a: &[T], b: &[T], cmp: F) -> Vec<T>
where
    F: Fn(&T, &T) -> Ordering,
{
    let left = sort_dedup_by(a, &cmp);
    let right = sort_dedup_by(b, &cmp);
    let mut out = Vec::new();
    for item in &left {
        let mut found = false;
        for cand in &right {
            if cmp(item, cand) == Ordering::Equal {
                found = true;
                break;
            }
        }
        if found {
            insert_sorted_dedup_by(&mut out, item.clone(), &cmp);
        }
    }
    out
}

/// Return true when `a` and `b` are equivalent up to list ordering and duplicates.
#[must_use]
pub fn ast_equiv(a: &GapPolicyAst, b: &GapPolicyAst) -> bool {
    canonicalize_ast(a) == canonicalize_ast(b)
}

/// Deterministic total-order canonicalizer sorting and deduplicating every AST collection.
#[must_use]
pub fn canonicalize_ast(ast: &GapPolicyAst) -> GapPolicyAst {
    GapPolicyAst {
        schema_version: ast.schema_version,
        address_domains: sort_dedup_by(&ast.address_domains, |x, y| cmp_utf8_bytes(x, y)),
        address_ids: sort_dedup_by(&ast.address_ids, |x, y| cmp_utf8_bytes(x, y)),
        guards: sort_dedup_by(&ast.guards, |x, y| cmp_utf8_bytes(x, y)),
        action_kind: ast.action_kind,
        composition_kind: ast.composition_kind,
        weight_micros: ast.weight_micros,
        enabled: ast.enabled,
        stability: ast.stability,
        required_wraps: sort_dedup_by(&ast.required_wraps, |x, y| cmp_utf8_bytes(x, y)),
        allowed_permissions: sort_dedup_by(&ast.allowed_permissions, cmp_agent_permission),
        hard_invariants: sort_dedup_by(&ast.hard_invariants, |x, y| cmp_utf8_bytes(x, y)),
        denied_actions: sort_dedup_by(&ast.denied_actions, |x, y| cmp_utf8_bytes(x, y)),
        attributes: sort_dedup_by(&ast.attributes, cmp_policy_attr),
    }
}

/// Encode a nonnegative integer in canonical base-16 continuation varint format.
///
/// Values `0..=15` emit a single byte `0x00..=0x0F`. Larger values emit
/// `(n % 16) | 0x10` followed recursively by `encode_var_nat(n / 16)`.
pub fn encode_var_nat(mut n: u64, out: &mut Vec<u8>) {
    loop {
        if n < 16 {
            out.push(n as u8);
            return;
        }
        let nibble = (n & 0x0F) as u8;
        out.push(nibble | 0x10);
        n >>= 4;
    }
}

/// Decode a canonical base-16 continuation varint, rejecting trailing zero continuations.
pub fn decode_var_nat(input: &[u8]) -> Result<(u64, &[u8]), CodecError> {
    let mut rest = input;
    let mut acc = 0u64;
    let mut shift = 0u32;
    let mut had_continuation = false;

    loop {
        let Some((&byte, tail)) = rest.split_first() else {
            return Err(CodecError::TruncatedInput);
        };
        rest = tail;
        let (is_cont, nibble) = if byte < 16 {
            (false, u64::from(byte))
        } else if byte < 32 {
            (true, u64::from(byte - 16))
        } else {
            return Err(CodecError::InvalidVarNat);
        };
        if !is_cont && had_continuation && nibble == 0 {
            return Err(CodecError::NonCanonicalVarNat);
        }
        if shift >= 64 {
            return Err(CodecError::IntegerOverflow);
        }
        let shifted = nibble
            .checked_shl(shift)
            .ok_or(CodecError::IntegerOverflow)?;
        if (shifted >> shift) != nibble {
            return Err(CodecError::IntegerOverflow);
        }
        acc = acc
            .checked_add(shifted)
            .ok_or(CodecError::IntegerOverflow)?;
        if !is_cont {
            return Ok((acc, rest));
        }
        had_continuation = true;
        shift = shift.checked_add(4).ok_or(CodecError::IntegerOverflow)?;
    }
}

pub(crate) fn encode_str(s: &str, out: &mut Vec<u8>) {
    let bytes = s.as_bytes();
    encode_var_nat(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

pub(crate) fn decode_str(input: &[u8]) -> Result<(String, &[u8]), CodecError> {
    let (len_u64, rest) = decode_var_nat(input)?;
    let len = usize::try_from(len_u64).map_err(|_| CodecError::IntegerOverflow)?;
    if rest.len() < len {
        return Err(CodecError::TruncatedInput);
    }
    let (raw, tail) = rest.split_at(len);
    let s = std::str::from_utf8(raw)
        .map_err(|_| CodecError::InvalidUtf8)?
        .to_string();
    Ok((s, tail))
}

pub(crate) fn encode_str_list(items: &[String], out: &mut Vec<u8>) {
    encode_var_nat(items.len() as u64, out);
    for item in items {
        encode_str(item, out);
    }
}

pub(crate) fn decode_str_list(input: &[u8]) -> Result<(Vec<String>, &[u8]), CodecError> {
    let (count_u64, mut rest) = decode_var_nat(input)?;
    let count = usize::try_from(count_u64).map_err(|_| CodecError::IntegerOverflow)?;
    let mut out = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let (s, next) = decode_str(rest)?;
        out.push(s);
        rest = next;
    }
    Ok((out, rest))
}

fn encode_perm_list(items: &[AgentPermission], out: &mut Vec<u8>) {
    encode_var_nat(items.len() as u64, out);
    for p in items {
        encode_str(&p.agent_id, out);
        encode_str(&p.action, out);
    }
}

fn decode_perm_list(input: &[u8]) -> Result<(Vec<AgentPermission>, &[u8]), CodecError> {
    let (count_u64, mut rest) = decode_var_nat(input)?;
    let count = usize::try_from(count_u64).map_err(|_| CodecError::IntegerOverflow)?;
    let mut out = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let (agent_id, next1) = decode_str(rest)?;
        let (action, next2) = decode_str(next1)?;
        out.push(AgentPermission { agent_id, action });
        rest = next2;
    }
    Ok((out, rest))
}

fn encode_attr_list(items: &[PolicyAttr], out: &mut Vec<u8>) {
    encode_var_nat(items.len() as u64, out);
    for a in items {
        encode_str(&a.key, out);
        encode_str(&a.value, out);
    }
}

fn decode_attr_list(input: &[u8]) -> Result<(Vec<PolicyAttr>, &[u8]), CodecError> {
    let (count_u64, mut rest) = decode_var_nat(input)?;
    let count = usize::try_from(count_u64).map_err(|_| CodecError::IntegerOverflow)?;
    let mut out = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let (key, next1) = decode_str(rest)?;
        let (value, next2) = decode_str(next1)?;
        out.push(PolicyAttr { key, value });
        rest = next2;
    }
    Ok((out, rest))
}

/// Encode a `GapPolicyAst` into a deterministic self-delimiting byte vector.
#[must_use]
pub fn encode_canonical(ast: &GapPolicyAst) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&CANONICAL_MAGIC);
    out.push(CANONICAL_FORMAT_VERSION);
    encode_var_nat(u64::from(ast.schema_version), &mut out);
    out.push(ast.action_kind.as_tag());
    out.push(ast.composition_kind.as_tag());
    encode_var_nat(u64::from(ast.weight_micros), &mut out);
    out.push(u8::from(ast.enabled));
    out.push(ast.stability.as_tag());
    encode_str_list(&ast.address_domains, &mut out);
    encode_str_list(&ast.address_ids, &mut out);
    encode_str_list(&ast.guards, &mut out);
    encode_str_list(&ast.required_wraps, &mut out);
    encode_perm_list(&ast.allowed_permissions, &mut out);
    encode_str_list(&ast.hard_invariants, &mut out);
    encode_str_list(&ast.denied_actions, &mut out);
    encode_attr_list(&ast.attributes, &mut out);
    out
}

/// Decode a `GapPolicyAst` from bytes produced by `encode_canonical`.
pub fn decode_canonical(bytes: &[u8]) -> Result<GapPolicyAst, CodecError> {
    if bytes.len() < 5 {
        return Err(CodecError::TruncatedInput);
    }
    if bytes[0..4] != CANONICAL_MAGIC {
        return Err(CodecError::InvalidMagic);
    }
    if bytes[4] != CANONICAL_FORMAT_VERSION {
        return Err(CodecError::UnsupportedFormatVersion);
    }
    let (schema_v_u64, rest) = decode_var_nat(&bytes[5..])?;
    let schema_version = u16::try_from(schema_v_u64).map_err(|_| CodecError::IntegerOverflow)?;
    let (&ak_byte, rest) = rest.split_first().ok_or(CodecError::TruncatedInput)?;
    let action_kind = ActionKind::from_tag(ak_byte)?;
    let (&ck_byte, rest) = rest.split_first().ok_or(CodecError::TruncatedInput)?;
    let composition_kind = CompositionKind::from_tag(ck_byte)?;
    let (weight_u64, rest) = decode_var_nat(rest)?;
    let weight_micros = u32::try_from(weight_u64).map_err(|_| CodecError::IntegerOverflow)?;
    let (&en_byte, rest) = rest.split_first().ok_or(CodecError::TruncatedInput)?;
    let enabled = match en_byte {
        0 => false,
        1 => true,
        _ => return Err(CodecError::InvalidBoolTag),
    };
    let (&st_byte, rest) = rest.split_first().ok_or(CodecError::TruncatedInput)?;
    let stability = Stability::from_tag(st_byte)?;

    let (address_domains, rest) = decode_str_list(rest)?;
    let (address_ids, rest) = decode_str_list(rest)?;
    let (guards, rest) = decode_str_list(rest)?;
    let (required_wraps, rest) = decode_str_list(rest)?;
    let (allowed_permissions, rest) = decode_perm_list(rest)?;
    let (hard_invariants, rest) = decode_str_list(rest)?;
    let (denied_actions, rest) = decode_str_list(rest)?;
    let (attributes, rest) = decode_attr_list(rest)?;

    if !rest.is_empty() {
        return Err(CodecError::TrailingBytes);
    }

    Ok(GapPolicyAst {
        schema_version,
        address_domains,
        address_ids,
        guards,
        action_kind,
        composition_kind,
        weight_micros,
        enabled,
        stability,
        required_wraps,
        allowed_permissions,
        hard_invariants,
        denied_actions,
        attributes,
    })
}

/// Explicit meet-semilattice policy composer combining two GAP policies.
///
/// Intersects `allowed_permissions`, unions `denied_actions`, `hard_invariants`,
/// `required_wraps`, `guards`, `address_domains`, `address_ids` and `attributes`,
/// takes the minimum of `schema_version`, `action_kind`, `composition_kind`,
/// `weight_micros` and `stability` and conjoins `enabled`.
///
/// Guaranteed associative, commutative, idempotent and strictly monotonic under
/// `policy_allows`.
#[must_use]
pub fn compose_policies(p1: &GapPolicyAst, p2: &GapPolicyAst) -> GapPolicyAst {
    GapPolicyAst {
        schema_version: p1.schema_version.min(p2.schema_version),
        address_domains: union_sorted_by(&p1.address_domains, &p2.address_domains, |x, y| {
            cmp_utf8_bytes(x, y)
        }),
        address_ids: union_sorted_by(&p1.address_ids, &p2.address_ids, |x, y| {
            cmp_utf8_bytes(x, y)
        }),
        guards: union_sorted_by(&p1.guards, &p2.guards, |x, y| cmp_utf8_bytes(x, y)),
        action_kind: p1.action_kind.meet(p2.action_kind),
        composition_kind: p1.composition_kind.meet(p2.composition_kind),
        weight_micros: p1.weight_micros.min(p2.weight_micros),
        enabled: p1.enabled && p2.enabled,
        stability: p1.stability.meet(p2.stability),
        required_wraps: union_sorted_by(&p1.required_wraps, &p2.required_wraps, |x, y| {
            cmp_utf8_bytes(x, y)
        }),
        allowed_permissions: intersect_sorted_by(
            &p1.allowed_permissions,
            &p2.allowed_permissions,
            cmp_agent_permission,
        ),
        hard_invariants: union_sorted_by(&p1.hard_invariants, &p2.hard_invariants, |x, y| {
            cmp_utf8_bytes(x, y)
        }),
        denied_actions: union_sorted_by(&p1.denied_actions, &p2.denied_actions, |x, y| {
            cmp_utf8_bytes(x, y)
        }),
        attributes: union_sorted_by(&p1.attributes, &p2.attributes, cmp_policy_attr),
    }
}

fn contains_str(list: &[String], needle: &str) -> bool {
    for item in list {
        if cmp_utf8_bytes(item, needle) == Ordering::Equal {
            return true;
        }
    }
    false
}

fn contains_perm(list: &[AgentPermission], agent_id: &str, action: &str) -> bool {
    for perm in list {
        if cmp_utf8_bytes(&perm.agent_id, agent_id) == Ordering::Equal
            && cmp_utf8_bytes(&perm.action, action) == Ordering::Equal
        {
            return true;
        }
    }
    false
}

fn all_contained_str(required: &[String], provided: &[String]) -> bool {
    for req in required {
        if !contains_str(provided, req) {
            return false;
        }
    }
    true
}

/// Compute the deterministic lowercase SHA-256 hex digest of a canonicalized `GapPolicyAst`.
#[must_use]
pub fn canonical_policy_digest_hex(ast: &GapPolicyAst) -> String {
    let bytes = encode_canonical(&canonicalize_ast(ast));
    sha256_hex(&bytes)
}

/// Pure authorization predicate evaluating a `PolicyRequest` against a `GapPolicyAst`.
///
/// Follows DENY on miss: returns `true` iff `(req.agent_id, req.action)` appears in
/// `policy.allowed_permissions`, `req.action` is absent from `policy.denied_actions`,
/// every wrap in `policy.required_wraps` is present in `req.wraps` and every invariant
/// in `policy.hard_invariants` is present in `req.satisfied_invariants`.
#[must_use]
pub fn policy_allows(policy: &GapPolicyAst, req: &PolicyRequest) -> bool {
    contains_perm(&policy.allowed_permissions, &req.agent_id, &req.action)
        && !contains_str(&policy.denied_actions, &req.action)
        && all_contained_str(&policy.required_wraps, &req.wraps)
        && all_contained_str(&policy.hard_invariants, &req.satisfied_invariants)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_policy() -> GapPolicyAst {
        GapPolicyAst {
            schema_version: 13,
            address_domains: vec![String::from("com.example.finance")],
            address_ids: vec![String::from("pay.v1")],
            guards: vec![String::from("true")],
            action_kind: ActionKind::Template,
            composition_kind: CompositionKind::Atomic,
            weight_micros: MAX_WEIGHT_MICROS,
            enabled: true,
            stability: Stability::Stable,
            required_wraps: vec![String::from("finance")],
            allowed_permissions: vec![
                AgentPermission {
                    agent_id: String::from("agent-b"),
                    action: String::from("finance.audit"),
                },
                AgentPermission {
                    agent_id: String::from("agent-a"),
                    action: String::from("finance.pay"),
                },
            ],
            hard_invariants: vec![String::from("no_pii"), String::from("approved")],
            denied_actions: vec![String::from("finance.delete")],
            attributes: vec![
                PolicyAttr {
                    key: String::from("metadata.version"),
                    value: String::from("1.0.0"),
                },
                PolicyAttr {
                    key: String::from("metadata.provenance"),
                    value: String::from("system.seed"),
                },
            ],
        }
    }

    #[test]
    fn var_nat_roundtrips_across_boundaries() {
        for val in [
            0u64,
            1,
            15,
            16,
            17,
            255,
            256,
            4095,
            4096,
            65_535,
            1_000_000,
            u64::from(u32::MAX),
            u64::MAX,
        ] {
            let mut buf = Vec::new();
            encode_var_nat(val, &mut buf);
            let decoded = decode_var_nat(&buf);
            assert_eq!(decoded, Ok((val, [].as_slice())));
        }
        assert_eq!(
            decode_var_nat(&[0x10, 0x00]),
            Err(CodecError::NonCanonicalVarNat)
        );
        assert_eq!(decode_var_nat(&[0x20]), Err(CodecError::InvalidVarNat));
        assert_eq!(decode_var_nat(&[]), Err(CodecError::TruncatedInput));
    }

    #[test]
    fn canonical_encode_decode_roundtrip_and_idempotence() {
        let p = sample_policy();
        let c1 = canonicalize_ast(&p);
        let c2 = canonicalize_ast(&c1);
        assert_eq!(c1, c2);
        let bytes = encode_canonical(&c1);
        assert_eq!(decode_canonical(&bytes), Ok(c1));
    }

    #[test]
    fn sha256_matches_fips_180_4_empty_and_abc() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
