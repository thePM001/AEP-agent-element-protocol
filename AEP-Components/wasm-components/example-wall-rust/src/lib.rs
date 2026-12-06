//! Example Rust custom Admit wall implementing `aep:extension-wall@2.9.0`.
//!
//! Closes `ext.rust.restricted_payload` when an envelope targets `admin:drop_database`
//! or carries `payload.classification == "restricted_secret"` without
//! `payload.clearance == "approved"`. Opens otherwise.

#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

use serde_json::Value;

pub const WALL_ID: &str = "ext.rust.restricted_payload";

/// Pure evaluation helper shared by unit tests and the WIT component export.
pub fn evaluate_envelope(envelope_json: &str) -> (String, bool, String) {
    let Ok(doc) = serde_json::from_str::<Value>(envelope_json) else {
        return (
            WALL_ID.to_string(),
            true,
            "extension wall received invalid JSON envelope".to_string(),
        );
    };

    let action = doc.get("action").unwrap_or(&doc);
    let action_path = action
        .get("action_path")
        .and_then(Value::as_str)
        .unwrap_or("");
    if action_path == "admin:drop_database" {
        return (
            WALL_ID.to_string(),
            true,
            "action_path admin:drop_database is blocked by custom Rust extension wall".to_string(),
        );
    }

    if let Some(payload) = action.get("payload").and_then(Value::as_object) {
        let classification = payload
            .get("classification")
            .and_then(Value::as_str)
            .unwrap_or("");
        let clearance = payload
            .get("clearance")
            .and_then(Value::as_str)
            .unwrap_or("");
        if classification == "restricted_secret" && clearance != "approved" {
            return (
                WALL_ID.to_string(),
                true,
                "restricted_secret payload requires clearance = approved".to_string(),
            );
        }
    }

    (WALL_ID.to_string(), false, String::new())
}

#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code, clippy::undocumented_unsafe_blocks, clippy::all)]
mod component {
    use super::*;

    // SAFETY: Generated strictly by `wit-bindgen` for the WebAssembly Component Model ABI.
    // No hand-written `unsafe` code exists anywhere in this crate.
    mod bindings {
        wit_bindgen::generate!({
            world: "extension-wall",
            path: "../../wit/extension-wall",
        });
    }

    use bindings::exports::aep::extension_wall::wall::{Guest, WallVerdict};

    struct ExampleRustWall;

    impl Guest for ExampleRustWall {
        fn evaluate(envelope_json: String) -> WallVerdict {
            let (id, closed, reason) = evaluate_envelope(&envelope_json);
            WallVerdict { id, closed, reason }
        }
    }

    bindings::export!(ExampleRustWall with_types_in bindings);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_clean_envelope_and_closes_restricted_or_drop_database() {
        let (_, closed, _) = evaluate_envelope(
            r#"{"action":{"action_path":"action:write","payload":{"note":"ok"}}}"#,
        );
        assert!(!closed);

        let (id, closed, reason) = evaluate_envelope(
            r#"{"action":{"action_path":"action:write","payload":{"classification":"restricted_secret"}}}"#,
        );
        assert_eq!(id, WALL_ID);
        assert!(closed);
        assert!(reason.contains("restricted_secret"));

        let (_, closed, _) = evaluate_envelope(
            r#"{"action":{"action_path":"action:write","payload":{"classification":"restricted_secret","clearance":"approved"}}}"#,
        );
        assert!(!closed);

        let (_, closed, reason) =
            evaluate_envelope(r#"{"action":{"action_path":"admin:drop_database","payload":{}}}"#);
        assert!(closed);
        assert!(reason.contains("admin:drop_database"));
    }
}
