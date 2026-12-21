//! Desktop integration, background services, per-app shortcuts, `.nlab` file association
//! and ML-DSA-65 signed self-updates for NLA Baseplate across Windows, macOS and Linux.

pub mod assoc;
pub mod installer;
pub mod service;
pub mod shortcuts;
pub mod update;

/// Errors returned by service, shortcut, association or self-update operations.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error("invalid identifier {0:?}: expected 1 to 48 lowercase letters, digits or hyphens")]
    InvalidId(String),
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("{0}")]
    Io(String),
}

impl From<std::io::Error> for ServiceError {
    fn from(err: std::io::Error) -> Self {
        ServiceError::Io(err.to_string())
    }
}

pub(crate) fn validate_id(id: &str) -> Result<(), ServiceError> {
    let ok = !id.is_empty()
        && id.len() <= 48
        && id.as_bytes()[0].is_ascii_lowercase()
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(ServiceError::InvalidId(id.to_string()))
    }
}
