use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Ingest,
    Delegate,
    Egress,
    Rollback,
    ReadDiff,
    ReadManifest,
}

#[derive(Debug, Clone)]
pub struct AgentKey {
    pub agent_id: String,
    pub key_id: String,
    pub key_hash: String,
    pub scopes: Vec<Scope>,
    /// Optional unix timestamp (seconds) after which this key is refused.
    pub expires_at_unix: Option<u64>,
    /// Explicit revocation flag. Revoked keys are always refused.
    pub revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthIdentity {
    Operator,
    Agent { agent_id: String, key_id: String },
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AuthError {
    #[error("token refused")]
    Refused,
    #[error("scope {0:?} refused")]
    Scope(Scope),
    #[error("token expired")]
    Expired,
    #[error("token revoked")]
    Revoked,
}

/// Constant-time byte slice equality over fixed-length digest strings (AEP29-UCB-003).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct AuthRegistry {
    operator_hash: String,
    agents: Vec<AgentKey>,
}

impl AuthRegistry {
    pub fn with_operator_key(operator_secret: &str) -> Self {
        Self {
            operator_hash: Self::hash_key(operator_secret),
            agents: Vec::new(),
        }
    }

    pub fn from_operator_hash(operator_hash: &str) -> Self {
        Self {
            operator_hash: operator_hash.to_string(),
            agents: Vec::new(),
        }
    }

    pub fn insert(&mut self, key: AgentKey) {
        self.agents.push(key);
    }

    pub fn hash_key(key: &str) -> String {
        let mut h = Sha256::new();
        h.update(key.as_bytes());
        hex::encode(h.finalize())
    }

    pub fn authorize(
        &self,
        token: &str,
        needed: Scope,
        dual_control: bool,
    ) -> Result<AuthIdentity, AuthError> {
        self.authorize_at(token, needed, dual_control, now_unix_secs())
    }

    pub fn authorize_at(
        &self,
        token: &str,
        needed: Scope,
        dual_control: bool,
        now_unix: u64,
    ) -> Result<AuthIdentity, AuthError> {
        if token.is_empty() {
            return Err(AuthError::Refused);
        }
        let hashed = Self::hash_key(token);
        let is_operator = ct_eq(hashed.as_bytes(), self.operator_hash.as_bytes());
        // Scan every agent key in constant time regardless of match position.
        let mut matched: Option<&AgentKey> = None;
        for agent in &self.agents {
            if ct_eq(agent.key_hash.as_bytes(), hashed.as_bytes()) {
                matched = Some(agent);
            }
        }
        if is_operator {
            return Ok(AuthIdentity::Operator);
        }
        let Some(agent) = matched else {
            return Err(AuthError::Refused);
        };
        if agent.revoked {
            return Err(AuthError::Revoked);
        }
        if let Some(exp) = agent.expires_at_unix {
            if now_unix >= exp {
                return Err(AuthError::Expired);
            }
        }
        if needed == Scope::Rollback && !dual_control && !agent.scopes.contains(&Scope::Rollback) {
            return Err(AuthError::Scope(Scope::Rollback));
        }
        if !agent.scopes.contains(&needed) {
            return Err(AuthError::Scope(needed));
        }
        Ok(AuthIdentity::Agent {
            agent_id: agent.agent_id.clone(),
            key_id: agent.key_id.clone(),
        })
    }
}
