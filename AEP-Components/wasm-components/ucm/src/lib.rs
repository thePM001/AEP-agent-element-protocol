//! Thin WebAssembly component (`aep:ucm@2.9.0`) delegating directly to `aep-ucm-core`,
//! `aep-ucm-receipt` and `aep-ucm-lookup`. Private keys never enter this component;
//! receipt signing is delegated to the host via `aep:host/signer`.

#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code, unused_imports))]

use aep_ucm_core::{
    canon, evaluate, explain as ucm_explain, input_digest, load_program, program_hash, Library,
    Limits,
};
use aep_ucm_lookup::Index;
use aep_ucm_receipt::{
    issue_with_signer, receipt_digest, verify_replay, verify_signature, ActionBinding,
    ProgramSource, ReceiptError,
};
use serde::Deserialize;
use serde_json::{json, Value as J};

fn err_json(code: &str, message: impl Into<String>) -> String {
    json!({
        "code": code,
        "message": message.into(),
    })
    .to_string()
}

#[derive(Debug, Deserialize)]
struct LimitsOverride {
    steps: Option<u64>,
    bits: Option<u64>,
    len: Option<u64>,
    millis: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct EvalRequest {
    program: Option<String>,
    program_json: Option<J>,
    #[serde(default)]
    inputs: J,
    limits: Option<LimitsOverride>,
    program_source: Option<String>,
    session_id: Option<String>,
    manifest_digest: Option<String>,
    #[serde(default)]
    sign: bool,
}

#[derive(Debug, Deserialize)]
struct VerifyRequest {
    receipt: J,
    #[serde(default)]
    trusted_keys: Vec<String>,
    #[serde(default)]
    replay: bool,
}

#[derive(Debug, Deserialize)]
struct ExplainRequest {
    program: Option<String>,
    program_json: Option<J>,
}

#[derive(Debug, Deserialize)]
struct LookupRequest {
    query: String,
    #[serde(default = "default_k")]
    k: usize,
}

fn default_k() -> usize {
    5
}

fn resolve_limits(over: Option<&LimitsOverride>) -> Limits {
    let mut l = Limits::DEFAULT;
    if let Some(o) = over {
        if let Some(v) = o.steps {
            l.steps = v.min(Limits::CEILING.steps);
        }
        if let Some(v) = o.bits {
            l.bits = v.min(Limits::CEILING.bits);
        }
        if let Some(v) = o.len {
            l.len = v.min(Limits::CEILING.len);
        }
        if let Some(v) = o.millis {
            l.millis = v.min(Limits::CEILING.millis);
        }
    }
    l
}

fn cached_builtin_library() -> Result<&'static Library, String> {
    static LIB: std::sync::OnceLock<Result<Library, String>> = std::sync::OnceLock::new();
    LIB.get_or_init(|| Library::builtin().map_err(|e| err_json(e.code(), e.to_string())))
        .as_ref()
        .map_err(Clone::clone)
}

fn cached_builtin_index() -> Result<&'static Index, String> {
    static IX: std::sync::OnceLock<Result<Index, String>> = std::sync::OnceLock::new();
    IX.get_or_init(|| cached_builtin_library().map(Index::build))
        .as_ref()
        .map_err(Clone::clone)
}

/// Pure `explain` request handler shared by native tests and the `wasm32-wasip2` export.
pub fn handle_explain_request(request_json: &str) -> Result<String, String> {
    let req: ExplainRequest = serde_json::from_str(request_json)
        .map_err(|e| err_json("form", format!("invalid explain request JSON: {e}")))?;
    let lib = cached_builtin_library()?;
    let program = load_program(req.program.as_deref(), req.program_json.as_ref())
        .map_err(|e| err_json(e.code(), e.to_string()))?;
    let doc = ucm_explain(&program, lib).map_err(|e| err_json(e.code(), e.to_string()))?;
    serde_json::to_string(&doc)
        .map_err(|e| err_json("internal", format!("serialize explain response: {e}")))
}

/// Pure `lookup` request handler shared by native tests and the `wasm32-wasip2` export.
pub fn handle_lookup_request(request_json: &str) -> Result<String, String> {
    let req: LookupRequest = serde_json::from_str(request_json)
        .map_err(|e| err_json("form", format!("invalid lookup request JSON: {e}")))?;
    let ix = cached_builtin_index()?;
    let k = req.k.clamp(1, 50);
    let ranked = ix.search(&req.query, k);
    let reply = ix.reply(&req.query, "tier1", &ranked);
    serde_json::to_string(&reply)
        .map_err(|e| err_json("internal", format!("serialize lookup response: {e}")))
}

#[cfg(target_arch = "wasm32")]
mod component {
    use super::*;

    // SAFETY: Generated strictly by `wit-bindgen` for the WebAssembly Component Model ABI.
    // No hand-written `unsafe` code exists anywhere in this crate.
    #[allow(unsafe_code, clippy::undocumented_unsafe_blocks, clippy::all)]
    mod bindings {
        wit_bindgen::generate!({
            world: "ucm",
            path: "../../wit/ucm",
            generate_all,
        });
    }

    use bindings::aep::host::{signer, tzdb};
    use bindings::exports::aep::ucm::engine::Guest;

    fn init_host_tzdb() {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            aep_ucm_core::time::set_host_tzdb(tzdb::version(), tzdb::get_tzif);
        });
    }

    fn handle_eval_request(request_json: String) -> Result<String, String> {
        init_host_tzdb();
        let req: EvalRequest = serde_json::from_str(&request_json)
            .map_err(|e| err_json("form", format!("invalid eval request JSON: {e}")))?;
        let lib = cached_builtin_library()?;
        let program = load_program(req.program.as_deref(), req.program_json.as_ref())
            .map_err(|e| err_json(e.code(), e.to_string()))?;
        let limits = resolve_limits(req.limits.as_ref());
        let outcome = evaluate(&program, &req.inputs, limits, lib)
            .map_err(|e| err_json(e.code(), e.to_string()))?;
        let result = outcome.result_json();
        let res_digest = canon::digest(&result).map_err(|e| err_json(e.code(), e.to_string()))?;
        let prog_hash = program_hash(&program).map_err(|e| err_json(e.code(), e.to_string()))?;
        let in_digest = input_digest(&req.inputs).map_err(|e| err_json(e.code(), e.to_string()))?;

        let mut resp = json!({
            "result": result,
            "result_digest": res_digest,
            "program_hash": prog_hash,
            "input_digest": in_digest,
        });

        if req.sign {
            let source = match req.program_source.as_deref() {
                Some(s) => {
                    ProgramSource::parse(s).map_err(|e| err_json(e.code(), e.to_string()))?
                }
                None => ProgramSource::Agent,
            };
            let binding = ActionBinding {
                session_id: req.session_id,
                manifest_digest: req.manifest_digest,
            };
            let ident = signer::identity()
                .map_err(|e| err_json("key_store", format!("host signer identity failed: {e}")))?;
            let receipt = issue_with_signer(
                &ident.node_id,
                &ident.public_key_hex,
                &ident.issued_at,
                &program,
                &req.inputs,
                &outcome,
                &lib,
                source,
                &binding,
                |msg| {
                    signer::sign_receipt(msg)
                        .map_err(|e| ReceiptError::Key(format!("host signer failed: {e}")))
                },
            )
            .map_err(|e| err_json(e.code(), e.to_string()))?;
            let digest = receipt_digest(&receipt).map_err(|e| err_json(e.code(), e.to_string()))?;
            if let Some(obj) = resp.as_object_mut() {
                obj.insert("receipt".into(), receipt);
                obj.insert("receipt_digest".into(), J::String(digest));
            }
        }

        serde_json::to_string(&resp)
            .map_err(|e| err_json("internal", format!("serialize eval response: {e}")))
    }

    macro_rules! bind_wit_request_handler {
        ($wit_method:ident => $handler:ident) => {
            fn $wit_method(request_json: String) -> Result<String, String> {
                $handler(request_json)
            }
        };
    }

    struct UcmComponent;

    impl Guest for UcmComponent {
        bind_wit_request_handler!(eval => handle_eval_request);

        fn verify(request_json: String) -> Result<String, String> {
            init_host_tzdb();
            let req: VerifyRequest = serde_json::from_str(&request_json).map_err(|e| {
                err_json("receipt_form", format!("invalid verify request JSON: {e}"))
            })?;
            let check = if req.replay {
                let lib = cached_builtin_library()?;
                verify_replay(&req.receipt, &req.trusted_keys, lib)
                    .map_err(|e| err_json(e.code(), e.to_string()))?
            } else {
                verify_signature(&req.receipt, &req.trusted_keys)
                    .map_err(|e| err_json(e.code(), e.to_string()))?
            };
            let digest =
                receipt_digest(&req.receipt).map_err(|e| err_json(e.code(), e.to_string()))?;
            let resp = json!({
                "receipt_id": check.receipt_id,
                "node_id": check.node_id,
                "trusted": check.trusted,
                "receipt_digest": digest,
            });
            serde_json::to_string(&resp)
                .map_err(|e| err_json("internal", format!("serialize verify response: {e}")))
        }

        fn explain(request_json: String) -> Result<String, String> {
            handle_explain_request(&request_json)
        }

        fn lookup(request_json: String) -> Result<String, String> {
            handle_lookup_request(&request_json)
        }
    }

    #[allow(unsafe_code, clippy::undocumented_unsafe_blocks, clippy::all)]
    mod export_impl {
        use super::{bindings, UcmComponent};
        bindings::export!(UcmComponent with_types_in bindings);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_and_explain_handlers_work_natively() {
        let explained = handle_explain_request(r#"{"program":"1 + 2"}"#).expect("explain");
        assert!(explained.contains("program_hash"));
        let looked = handle_lookup_request(r#"{"query":"speed of light","k":3}"#).expect("lookup");
        assert!(looked.contains("const.c"));
    }
}
