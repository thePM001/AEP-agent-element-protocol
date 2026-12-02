use thiserror::Error;

/// Typed errors emitted by the Intent Ledger core, geometry engine and CLI.
#[derive(Debug, Error)]
pub enum IntentLedgerError {
    #[error(
        "invalid identifier '{value}' for {label}: must match [A-Za-z0-9._-]+ without traversal"
    )]
    InvalidIdentifier { label: &'static str, value: String },

    #[error("path containment DENY on miss for '{path}': {reason}")]
    PathContainmentDenied { path: String, reason: String },

    #[error("intent snapshot not found for '{intent_id}'")]
    IntentNotFound { intent_id: String },

    #[error("envelope breach detected for '{intent_id}': breached={breached:?}, morpho_distance={distance:?}")]
    EnvelopeBreach {
        intent_id: String,
        breached: Vec<String>,
        distance: Option<u32>,
    },

    #[error("chain integrity failure at index {index}: {reason}")]
    ChainIntegrityFailed { index: usize, reason: String },

    #[error("signature verification failed: {0}")]
    SignatureInvalid(String),

    #[error("git capture error: {0}")]
    Git(String),

    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
