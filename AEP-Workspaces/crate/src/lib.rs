//! AEP Workspaces: default generic workspace orchestration for AEP 2.9.
//!
//! Organizes repositories, lanes, policies, wrap coverage and verification
//! commands into declarative GAP manifests while composing `aep-ede`, `aep-caw`
//! and `aep-base-node` strictly across their existing trust boundaries.

pub mod check;
pub mod control;
pub mod graph_export;
pub mod ident;
pub mod init;
pub mod ledger;
pub mod machine;
pub mod manifest;
pub mod orchestrator;

use thiserror::Error;

/// Unified error type for AEP Workspaces operations (DENY on miss).
#[derive(Debug, Error)]
pub enum WorkspaceError {
    /// File system I/O error.
    #[error("io error at {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    /// Manifest parsing or schema validation error.
    #[error("manifest error in {path}: {detail}")]
    Manifest { path: String, detail: String },
    /// Invalid identifier, path or variable name.
    #[error("invalid {kind}: {value}")]
    InvalidIdent { kind: &'static str, value: String },
    /// Requested workspace, lane, repository or work session was not found.
    #[error("not found ({kind}): {value}")]
    NotFound { kind: &'static str, value: String },
    /// Policy, quota or boundary check denied the requested operation.
    #[error("policy denied: {0}")]
    PolicyDenied(String),
    /// Verification commands inside the paired CAW failed or are stale.
    #[error("verification failed: {0}")]
    VerifyFailed(String),
    /// External AEP tool (`aep-ede` or `aep-caw`) returned an error.
    #[error("tool {tool} failed (exit {code}): {detail}")]
    ToolFailed {
        tool: String,
        code: i32,
        detail: String,
    },
    /// Tampered or malformed workspace ledger.
    #[error("ledger integrity error: {0}")]
    LedgerCorrupt(String),
    /// JSON serialization or deserialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Convenience result alias for AEP Workspaces.
pub type Result<T> = std::result::Result<T, WorkspaceError>;
