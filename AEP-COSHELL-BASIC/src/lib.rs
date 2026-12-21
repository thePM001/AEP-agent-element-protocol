//! COSHELL Basic for AEP 2.9 (`aep-coshell`).
//!
//! A clean, bounded session cell runner built over the open-source AEP 2.9 stack:
//! - Rust and gVisor CAWs (`aep-caw-policy`, `aep-caw-egress`, `aep-caw-runtime`, `aep-caw-dock`)
//! - AEP Base Node kernel dock admission (`root:ping`, `DENY on miss`) and `aep-scanners`
//! - Embedded `aep-dynaep` 2.0 (Action Lattice parent closure, BridgeClock, CausalOrderingEngine)
//! - `aep-workspaces` identifier and clean workspace boundary pairing
//! - SHA-256 hash-chained local session audit logs.

pub mod audit;
pub mod caw;
pub mod cell;
pub mod dynaep;
pub mod hibernate;
pub mod pam_hook;
pub mod workspace;
#[cfg(feature = "x402-firewall")]
pub mod x402_proxy;

pub use hibernate::{BranchedCellReceipt, CoshellHibernator, HibernationReceipt};

use thiserror::Error;

/// Unified error type for COSHELL Basic (`DENY on miss`).
#[derive(Debug, Error)]
pub enum CoshellError {
    /// Filesystem I/O failure.
    #[error("io error at {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    /// Invalid CLI option or identifier.
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// Requested cell does not exist.
    #[error("cell not found: {0}")]
    CellNotFound(String),
    /// Workspace boundary check refused `.git`, private keys, symlinks or path escape.
    #[error("workspace boundary violation: {0}")]
    WorkspaceViolation(String),
    /// Embedded dynAEP 2.0, content scanner or egress policy denied the action.
    #[error("policy denied: {0}")]
    PolicyDenied(String),
    /// Rust and gVisor CAW or Base Node kernel dock refused execution.
    #[error("caw runtime error: {0}")]
    CawRuntime(String),
    /// Tampered or malformed SHA-256 session audit log.
    #[error("audit chain corrupt: {0}")]
    AuditCorrupt(String),
    /// JSON serialization or parsing error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Convenience result alias for COSHELL Basic.
pub type Result<T> = std::result::Result<T, CoshellError>;
