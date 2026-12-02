//! Recursive sorted-key JSON canonicalizer and SHA-256 helpers matching TypeScript byte-for-byte.

use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Recursively sort all JSON object keys lexicographically for deterministic hashing.
pub fn deep_canonicalize(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(deep_canonicalize).collect()),
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut ordered = Map::with_capacity(map.len());
            for key in keys {
                if let Some(v) = map.get(key) {
                    ordered.insert(key.clone(), deep_canonicalize(v));
                }
            }
            Value::Object(ordered)
        }
        other => other.clone(),
    }
}

/// Serialize a JSON value in canonical sorted-key form with zero extraneous whitespace.
pub fn canonical_json_string(value: &Value) -> Result<String, serde_json::Error> {
    serde_json::to_string(&deep_canonicalize(value))
}

/// Serialize any `Serialize` value into canonical sorted-key JSON.
pub fn canonical_serialize<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let raw = serde_json::to_value(value)?;
    canonical_json_string(&raw)
}

/// Raw lowercase hex SHA-256 digest of bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Prefixed `"sha256:<64-hex>"` digest of bytes.
pub fn sha256_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

/// Prefixed canonical SHA-256 digest of a JSON value.
pub fn canonical_sha256_prefixed(value: &Value) -> Result<String, serde_json::Error> {
    let canon = canonical_json_string(value)?;
    Ok(sha256_prefixed(canon.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonicalizes_nested_keys_identically() {
        let a = json!({"b": 1, "a": {"y": 2, "x": [{"q": 1, "p": 2}]}});
        let b = json!({"a": {"x": [{"p": 2, "q": 1}], "y": 2}, "b": 1});
        assert_eq!(
            canonical_json_string(&a).ok(),
            canonical_json_string(&b).ok()
        );
        assert_eq!(
            canonical_json_string(&a).ok().as_deref(),
            Some(r#"{"a":{"x":[{"p":2,"q":1}],"y":2},"b":1}"#)
        );
    }
}
