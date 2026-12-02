//! Policy-scoped deterministic exact-match canonical SHA-256 response-cost cache.
//!
//! Closes the dead `SemanticCacheConfig` / `from_cache: false` gap cleanly with
//! zero external vector DB dependency: keys bind `(policy_scope_hash, scope_id,
//! provider, model, canonical_request_sha256)`, enforcing bounded LRU eviction
//! and explicit `now_ms` TTL expiration.

use crate::types::{CostEstimate, ExactCacheConfig};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedResponse {
    pub response_text: String,
    pub response_sha256: String,
    pub stored_at_ms: i64,
    pub expires_at_ms: i64,
    pub saved_estimate: CostEstimate,
}

#[derive(Debug, Clone)]
pub struct ExactResponseCache {
    config: ExactCacheConfig,
    entries: BTreeMap<String, CachedResponse>,
    order: VecDeque<String>,
    hits: u64,
    misses: u64,
}

impl ExactResponseCache {
    pub fn new(config: ExactCacheConfig) -> Self {
        Self {
            config,
            entries: BTreeMap::new(),
            order: VecDeque::new(),
            hits: 0,
            misses: 0,
        }
    }

    pub fn compute_key(
        policy_scope_hash: &str,
        scope_id: &str,
        provider: &str,
        model: &str,
        canonical_request: &str,
    ) -> String {
        let mut h = Sha256::new();
        h.update(b"aep-economics-cache-v1|");
        h.update(policy_scope_hash.as_bytes());
        h.update(b"|");
        h.update(scope_id.as_bytes());
        h.update(b"|");
        h.update(provider.as_bytes());
        h.update(b"|");
        h.update(model.as_bytes());
        h.update(b"|");
        h.update(canonical_request.as_bytes());
        hex::encode(h.finalize())
    }

    pub fn get(&mut self, key: &str, now_ms: i64) -> Option<CachedResponse> {
        if !self.config.enabled {
            self.misses = self.misses.saturating_add(1);
            return None;
        }
        let expired = self
            .entries
            .get(key)
            .map(|e| now_ms > e.expires_at_ms)
            .unwrap_or(false);
        if expired {
            self.entries.remove(key);
            self.order.retain(|k| k != key);
            self.misses = self.misses.saturating_add(1);
            return None;
        }
        if let Some(found) = self.entries.get(key).cloned() {
            self.order.retain(|k| k != key);
            self.order.push_back(key.to_string());
            self.hits = self.hits.saturating_add(1);
            return Some(found);
        }
        self.misses = self.misses.saturating_add(1);
        None
    }

    pub fn put(
        &mut self,
        key: String,
        response_text: String,
        provider: &str,
        model: &str,
        now_ms: i64,
    ) {
        if !self.config.enabled || self.config.max_entries == 0 {
            return;
        }
        let mut h = Sha256::new();
        h.update(response_text.as_bytes());
        let response_sha256 = hex::encode(h.finalize());
        let entry = CachedResponse {
            response_text,
            response_sha256,
            stored_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(self.config.ttl_ms as i64),
            saved_estimate: CostEstimate::zero_cache_hit(provider, model),
        };
        if self.entries.contains_key(&key) {
            self.order.retain(|k| k != &key);
        } else {
            while self.entries.len() >= self.config.max_entries {
                if let Some(oldest) = self.order.pop_front() {
                    self.entries.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, entry);
    }

    pub fn hits(&self) -> u64 {
        self.hits
    }

    pub fn misses(&self) -> u64 {
        self.misses
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
