//! Draft 2020-12 `extensions.bazaar` schema validator backed by `aep-gap::validate_draft202012_bounded`.

use crate::codec::{BazaarExtension, X402V2Resource};
use crate::uri::canonicalize_request_path;
use crate::AirlockError;
use aep_gap::validate_draft202012_bounded;
use serde_json::Value;

/// Maximum JSON Schema and instance container nesting depth permitted for Bazaar extensions.
pub const MAX_SCHEMA_DEPTH: usize = 32;

/// Maximum serialized byte size for Bazaar schema or info documents (16 KiB).
pub const MAX_BAZAAR_BYTES: usize = 16_384;

/// Maximum number of resource discovery tags accepted on `X402V2Resource`.
pub const MAX_RESOURCE_TAGS: usize = 8;

/// Maximum length of a single printable-ASCII resource discovery tag.
pub const MAX_RESOURCE_TAG_LEN: usize = 32;

/// Validator for x402 v2 `extensions.bazaar` metadata and resource tags.
#[derive(Debug, Clone)]
pub struct BazaarValidator {
    pub max_bytes: usize,
    pub max_depth: usize,
    pub require_http_input_type: bool,
}

impl Default for BazaarValidator {
    fn default() -> Self {
        Self {
            max_bytes: MAX_BAZAAR_BYTES,
            max_depth: MAX_SCHEMA_DEPTH,
            require_http_input_type: true,
        }
    }
}

impl BazaarValidator {
    pub fn new(max_bytes: usize, max_depth: usize) -> Self {
        Self {
            max_bytes: max_bytes.min(MAX_BAZAAR_BYTES),
            max_depth: max_depth.min(MAX_SCHEMA_DEPTH),
            require_http_input_type: true,
        }
    }

    /// Validate `X402V2Resource` printable-ASCII tags (`<= 8` tags, `<= 32` chars each).
    pub fn validate_resource(&self, resource: &X402V2Resource) -> Result<(), AirlockError> {
        if resource.tags.len() > MAX_RESOURCE_TAGS {
            return Err(AirlockError::InvalidBazaar(format!(
                "resource.tags count {} exceeds cap {MAX_RESOURCE_TAGS}",
                resource.tags.len()
            )));
        }
        for (idx, tag) in resource.tags.iter().enumerate() {
            if tag.is_empty()
                || tag.len() > MAX_RESOURCE_TAG_LEN
                || !tag.bytes().all(|b| (0x21..=0x7e).contains(&b))
            {
                return Err(AirlockError::InvalidBazaar(format!(
                    "resource.tags[{idx}] must be 1..={MAX_RESOURCE_TAG_LEN} printable ASCII characters"
                )));
            }
        }
        Ok(())
    }

    /// Validate a `BazaarExtension` (`routeTemplate`, `info.input.type == "http"` and Draft 2020-12
    /// schema compliance of `info` against `schema` via `aep-gap::validate_draft202012_bounded`).
    pub fn validate_extension(&self, bazaar: &BazaarExtension) -> Result<(), AirlockError> {
        let route = bazaar.route_template.trim();
        let canonical = canonicalize_request_path(route).map_err(|e| {
            AirlockError::InvalidBazaar(format!("invalid bazaar.routeTemplate '{route}': {e}"))
        })?;
        for seg in canonical.split('/').skip(1) {
            if let Some(param) = seg.strip_prefix(':') {
                if param.is_empty()
                    || !param
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    return Err(AirlockError::InvalidBazaar(format!(
                        "invalid routeTemplate parameter ':{param}'"
                    )));
                }
            }
        }

        if self.require_http_input_type {
            let input_type = bazaar
                .info
                .get("input")
                .and_then(|i| i.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if input_type != "http" {
                return Err(AirlockError::InvalidBazaar(format!(
                    "bazaar.info.input.type must be 'http', got '{input_type}'"
                )));
            }
        }

        validate_draft202012_bounded(&bazaar.schema, &bazaar.info, self.max_bytes, self.max_depth)
            .map_err(|errs| AirlockError::InvalidBazaar(errs.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validates_draft202012_bazaar_and_rejects_mismatch_or_non_http() {
        let validator = BazaarValidator::default();
        let good = BazaarExtension {
            route_template: String::from("/v1/cartridge/:skuId/purchase"),
            info: json!({
                "input": {
                    "type": "http",
                    "method": "POST",
                    "bodyType": "json",
                    "body": { "sku": "aep-starter-addon-v1" }
                },
                "output": { "type": "json" }
            }),
            schema: json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": false,
                "required": ["input", "output"],
                "properties": {
                    "input": {
                        "type": "object",
                        "required": ["type", "method"],
                        "properties": {
                            "type": { "const": "http" },
                            "method": { "const": "POST" }
                        }
                    },
                    "output": {
                        "type": "object",
                        "required": ["type"],
                        "properties": { "type": { "const": "json" } }
                    }
                }
            }),
        };
        assert!(validator.validate_extension(&good).is_ok());

        let mut bad_type = good.clone();
        bad_type.info = json!({
            "input": { "type": "mcp", "method": "POST" },
            "output": { "type": "json" }
        });
        assert!(validator.validate_extension(&bad_type).is_err());

        let mut bad_route = good;
        bad_route.route_template = String::from("/v1/%252f/bad");
        assert!(validator.validate_extension(&bad_route).is_err());
    }
}
