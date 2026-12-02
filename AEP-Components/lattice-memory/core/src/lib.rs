//! Lattice Memory core of AEP 2.9.
//!
//! This crate is the part of Lattice Memory that computes. It reads no file, opens no
//! socket and holds no clock. It has no C and no C++ dependency and builds for
//! `wasm32-wasip2` and `wasm32-unknown-unknown`. Scores are integers, so every target
//! gives the same score for the same input.
//!
//! - `shape`: the canonical shape of a proposal, its SHA-256 digest and dynAEP 2.0 causal stamps
//! - `fingerprint`: the 256 bit SimHash and operator embeddings quantized to bytes
//! - `index`: exact Compact Entropy-Balanced Multi-Index Hashing, 8-pivot discrete metric shells
//!   and contiguous min-heap eviction
//! - `fca`: Bounded Bitset Formal Concept Analysis (Galois Lattice) for concept attractors and
//!   denial wall co-closure implications
//! - `attractor`: support counts, eviction and the route hint
//! - `memo`: policy-scoped 16-shard exact-match memo for pure deterministic checks
//! - `chain`: the hash chain of the record log
//! - `time`: timestamps as unix seconds
//!
//! A stored shape is evidence for a later reader. It is never a permission. Similarity and
//! concept closures never skip a wall.

pub mod attractor;
pub mod chain;
pub mod error;
pub mod fca;
pub mod fingerprint;
pub mod index;
pub mod memo;
pub mod merkle;
pub mod shape;
pub mod time;

pub use attractor::{
    check_domain, CoreConfig, MemoryCore, Observation, Plan, RouteHint,
    DEFAULT_CAPACITY_PER_DOMAIN, DEFAULT_EMBEDDING_MIN_SCORE, DEFAULT_LOOKUP_TABLE_DOMAINS,
    DEFAULT_SIMHASH_MIN_SCORE, MAX_DOMAIN_LEN,
};
pub use chain::{
    canonical_labels, check_id, entry_hash, genesis_hash, parse_labels, LogEntry, Outcome,
    MAX_BODY_BYTES, MAX_ENTRY_BYTES,
};
pub use error::CoreError;
pub use fca::{
    extract_structural_attrs, Bitset256, ConceptImplication, FormalConcept, FormalContext,
    DEFAULT_MAX_CONCEPTS, MAX_FCA_ATTRS, MAX_FCA_OBJECTS,
};
pub use fingerprint::{
    Fingerprint, FingerprintKind, QuantizedEmbedding, SimHash, EMBEDDING_MAX_SCORE,
    MAX_EMBEDDING_DIM, SIMHASH_BITS, SIMHASH_MAX_SCORE,
};
pub use index::{Attractor, DomainIndex, Hit};
pub use memo::{
    ExactMemo, MemoKey, MemoPolicyScope, ShardedExactMemo, WallRow, DEFAULT_MEMO_BYTES,
    DEFAULT_MEMO_CAPACITY, MEMO_SHARDS,
};
pub use merkle::{
    compute_concept_closure, compute_shape_digest, compute_simhash, decode_hex, decode_hex32,
    encode_hex, merkle_empty_root, merkle_leaf_hash, merkle_node_hash, merkle_root,
    merkle_root_from_leaf_hashes, scoped_memo_key, score_simhashes, verify_entry_frame,
    verify_merkle_receipt, verify_positional_audit_path, MemoryInclusionProof,
};
pub use shape::{
    canonical_json, hmac_sha256, sha256, CausalStamp, FrameContext, ProposalShape,
    MAX_SHAPE_TOKENS, SHAPE_EVENT_FIELDS, SHAPE_FRAME_FIELDS, SHAPE_LEFT_OUT,
};
pub use time::{format_unix_iso, parse_timestamp_unix};
