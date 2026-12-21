//! AEP 2.9 Component 09 (Evidence Ledger) - Pure-Rust Coupled Double-Helix Dual-DAG Engine.
//!
//! 100 % public clean-room discrete mathematics with zero `unsafe_code`:
//! - Strand A (`EntryDAG`, G_E): content-addressed multi-parent causal evidence vertices.
//! - Strand B (`VerificationDAG`, G_V): independent attestation vertices with RFC 6962
//!   Merkle roots, append-only consistency proofs and native ML-DSA-65 / Ed25519 signatures.
//! - 5-axis finite product-poset coordinates (`causal_depth`, `helical_turn`, `verif_quorum`,
//!   `actor_vector` and `policy_scope_hash`).
//! - Read-only Base Node SQLite `lattice_log` anchor bridge, durable rollback journal,
//!   persistent offline branch merge and verified TSA witness sealing.
//!
//! With `--no-default-features`, only pure RFC 6962 `merkle` and `canonical` modules compile
//! cleanly for `wasm32-wasip2` browser and component verifiers.

#[cfg(feature = "native")]
pub mod bridge;
pub mod canonical;
#[cfg(feature = "native")]
pub mod crypto;
#[cfg(feature = "native")]
pub mod helix;
pub mod merkle;
#[cfg(feature = "native")]
pub mod offline;
#[cfg(feature = "native")]
pub mod rollback;
#[cfg(feature = "native")]
pub mod store;
#[cfg(feature = "native")]
pub mod tsa;

#[cfg(feature = "native")]
pub use bridge::{
    anchor_ledger_to_base_node, read_base_node_rows, BaseNodeAnchorOptions, BaseNodeAnchorSummary,
};
pub use canonical::{canonical_json_string, deep_canonicalize, sha256_hex, sha256_prefixed};
#[cfg(feature = "native")]
pub use crypto::{
    verify_witness_signature, verify_witness_signature_pinned, Ed25519WitnessKey, MlDsaWitnessKey,
    WitnessSignature, ALG_ED25519, ALG_ML_DSA_65,
};
#[cfg(feature = "native")]
pub use helix::{
    compute_entry_vertex_id, compute_verif_vertex_id, to_compact_header_witness,
    to_compact_header_witness_signed, validate_session_id, verify_compact_header_witness,
    CompactHeaderWitness, CostRecord, EntryAppendInput, EntryVertex, HelicalLedger, HelixCoords,
    HelixError, HelixVerifyOptions, HelixVerifyReport, TokenUsage, VerificationKind,
    VerificationRungInput, VerificationVertex, COMPACT_WITNESS_VERSION_V1,
    DEFAULT_POLICY_SCOPE_HASH, ENTRY_SCHEMA_V1, MAX_COMPACT_HEADER_WITNESS_JSON_BYTES,
    VERIF_SCHEMA_V1,
};
pub use merkle::{
    compute_root as rfc6962_compute_root, generate_consistency_proof, generate_inclusion_proof,
    verify_consistency_proof, verify_inclusion_proof,
};
#[cfg(feature = "native")]
pub use offline::{OfflineBranchEntry, OfflineMergeReport, PersistentOfflineBranch};
#[cfg(feature = "native")]
pub use rollback::{
    CompensationPlan, DurableRollbackJournal, RollbackExecutionOptions, RollbackReceipt,
};
#[cfg(feature = "native")]
pub use store::{resolve_contained_path, HelicalLedgerStore, HelixRecord, StoreError};
#[cfg(feature = "native")]
pub use tsa::{seal_tsa_witness, verify_tsa_receipt, SignedTsaReceipt};
