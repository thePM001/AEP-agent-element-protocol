//! Lattice-gated LLM delegation (inference_engine dock audit + outbound HTTP).

use crate::bridge::{deny_to_value, ingest_foreign_payload, UcbRuntime};
use crate::inference::{resolve_api_key, resolve_inference_config, InferenceConfig};
use crate::ingress::ForeignIngestBody;
use crate::lattice::ACTION_DELEGATE;
use crate::manifest;
use crate::translator::{normalize_protocol, LatticeEvent};
use aep_ucb_perimeter_v1::{DefaultScannerPack, ScannerPack};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;

#[derive(Debug, Default, Deserialize)]
pub struct DelegateBody {
    pub protocol: Option<String>,
    pub session_id: Option<String>,
    pub agent_id: Option<String>,
    pub prompt: Option<String>,
    pub message: Option<String>,
    pub schema: Option<Value>,
    pub response_schema: Option<Value>,
    #[serde(default)]
    pub ingest_result: bool,
    pub capability_scope: Option<String>,
    pub scope: Option<String>,
}

pub async fn delegate_to_foreign_model(rt: &Arc<UcbRuntime>, body: DelegateBody) -> Value {
    let protocol = normalize_protocol(body.protocol.as_deref());
    let session_id = body
        .session_id
        .clone()
        .unwrap_or_else(|| format!("ucb-delegate-{}", now_ms()));
    let agent_id = body
        .agent_id
        .clone()
        .unwrap_or_else(|| "ucb-delegate".into());
    let prompt = body
        .prompt
        .or(body.message)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let Some(prompt) = prompt else {
        return json!({ "ok": false, "error": "prompt or message required for delegation" });
    };

    if let Err(finding) = DefaultScannerPack.scan(&prompt) {
        return json!({
            "ok": false,
            "error": format!("delegate prompt refused by scanner ({}): {}", finding.reason, format!("{:?}", finding.scanner_id)),
            "scanner_id": finding.scanner_id,
        });
    }

    let (task_manifest, _) = match manifest::resolve_or_provided(
        &rt.manifests,
        &rt.signers,
        manifest::strict_mode(rt.config.manifest_strict),
        &agent_id,
        &session_id,
        None,
    ) {
        Ok(pair) => pair,
        Err(report) => return deny_to_value(report),
    };
    if let Err(report) = manifest::bind_session(&task_manifest, &session_id) {
        return deny_to_value(report);
    }

    let inference = match resolve_inference_config(&rt.config.data_dir) {
        Ok(c) => c,
        Err(e) => return json!({ "ok": false, "error": e }),
    };
    let api_key = resolve_api_key(&inference, &rt.config.data_dir);
    let schema = body.schema.or(body.response_schema);
    let capability_scope = body
        .capability_scope
        .or(body.scope)
        .unwrap_or_else(|| "read-only-delegation".into());

    if let Err(e) = lattice_gate_delegate(
        rt,
        &inference,
        &protocol,
        &agent_id,
        &session_id,
        &prompt,
        &capability_scope,
    )
    .await
    {
        return json!({
            "ok": false,
            "error": e,
            "inference": inference_json(&inference),
        });
    }

    let model_output = match call_openai_compatible(
        &inference,
        api_key.as_deref(),
        &prompt,
        schema.as_ref(),
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            return json!({
                "ok": false,
                "error": e,
                "inference": inference_json(&inference),
            });
        }
    };

    let mut ingest_value = Value::Null;
    if body.ingest_result {
        let ingest_body = ForeignIngestBody {
            protocol: Some(protocol.clone()),
            session_id: Some(session_id.clone()),
            agent_id: Some(agent_id.clone()),
            provenance: Some(crate::ingress::Provenance::bound(
                &protocol,
                "ucb/1.0",
                &session_id,
            )),
            payload: if model_output.is_object() {
                model_output.clone()
            } else {
                json!({ "content": model_output })
            },
            ..Default::default()
        };
        ingest_value = ingest_foreign_payload(rt, ingest_body).await;
        if ingest_value.get("ok") != Some(&json!(true)) {
            return json!({
                "ok": false,
                "status": "delegate_ingest_failed",
                "session_id": session_id,
                "protocol": protocol,
                "inference": inference_json(&inference),
                "ingest": ingest_value,
                "error": ingest_value.get("error").cloned().unwrap_or(json!("delegate result ingest rejected")),
            });
        }
    }

    json!({
        "ok": true,
        "status": "delegated",
        "session_id": session_id,
        "protocol": protocol,
        "capability_scope": capability_scope,
        "inference": inference_json(&inference),
        "result": model_output,
        "ingest": if body.ingest_result { ingest_value } else { Value::Null },
    })
}

async fn lattice_gate_delegate(
    rt: &Arc<UcbRuntime>,
    inference: &InferenceConfig,
    protocol: &str,
    agent_id: &str,
    session_id: &str,
    prompt: &str,
    capability_scope: &str,
) -> Result<(), String> {
    let event = LatticeEvent {
        agent_id: agent_id.to_string(),
        channel_id: format!("ch-ucb-delegate-{protocol}"),
        contract_id: "lattice-channel-default".into(),
        event_type: "UCB_DELEGATE".into(),
        session_id: session_id.to_string(),
        docking_port: "inference_engine".into(),
        action_path: ACTION_DELEGATE.into(),
        payload: json!({
            "gateway": inference.provider,
            "model": inference.model,
            "protocol": protocol,
            "capability_scope": capability_scope,
            "prompt": prompt,
            "prompt_sha256": hex::encode(Sha256::digest(prompt.as_bytes())),
        }),
    };
    let built = rt.lattice.build_frame(&event).await?;
    let socket = rt.lattice.dock_path("inference_engine")?;
    rt.lattice
        .send_frame(&socket, built.frame, built.signer_public_hex.as_deref())
        .await?;
    Ok(())
}

async fn call_openai_compatible(
    inference: &InferenceConfig,
    api_key: Option<&str>,
    prompt: &str,
    schema: Option<&Value>,
) -> Result<Value, String> {
    let url = format!(
        "{}/chat/completions",
        inference.base_url.trim_end_matches('/')
    );
    let mut body = json!({
        "model": inference.model,
        "messages": [{ "role": "user", "content": prompt }],
    });
    if let Some(s) = schema {
        body["response_format"] = json!({
            "type": "json_schema",
            "json_schema": {
                "name": "ucb_delegate_response",
                "strict": true,
                "schema": s,
            }
        });
    }
    // The egress gate of UCB: the host is resolved once, every address is checked, the
    // connection is pinned to them, redirects are not followed and the reply is capped.
    let (client, url) = crate::egress::pinned_client(&url)
        .await
        .map_err(|e| format!("inference base_url rejected by SSRF gate: {e}"))?;
    let mut req = client
        .post(&url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json");
    if let Some(key) = api_key {
        req = req.header("Authorization", format!("Bearer {key}"));
    }
    let res = req.json(&body).send().await.map_err(|e| e.to_string())?;
    let status = res.status();
    let cap = aep_ucb_perimeter_v1::WireLimits::default().egress_default_bytes;
    let raw = crate::egress::read_capped(res, cap).await?;
    if !status.is_success() {
        let text = String::from_utf8_lossy(&raw);
        return Err(format!(
            "delegate LLM HTTP {status}: {}",
            text.chars().take(400).collect::<String>()
        ));
    }
    let data: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    let content = data
        .pointer("/choices/0/message/content")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if schema.is_some() {
        let parsed: Value = serde_json::from_str(content)
            .map_err(|_| "delegate LLM returned non-JSON content for schema request".to_string())?;
        return Ok(parsed);
    }
    Ok(json!({ "content": content, "raw": data }))
}

fn inference_json(inference: &InferenceConfig) -> Value {
    json!({
        "provider": inference.provider,
        "model": inference.model,
        "base_url": inference.base_url,
    })
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::UcbConfig;
    use aep_ucb_perimeter_v1::{PredicateProfile, WireLimits};

    /// UCB 04: the delegate gate frame names the action path ucb:delegate and passes the dock.
    #[tokio::test]
    async fn delegate_gate_names_its_action_path() {
        let dir = tempfile::tempdir().unwrap();
        let dock = crate::test_support::allowing_dock(&dir.path().join("sockets/inference"));
        let mut rt = UcbRuntime::new(UcbConfig {
            listen_host: String::from("127.0.0.1"),
            listen_port: 8412,
            data_dir: dir.path().to_path_buf(),
            manifest_dir: dir.path().join("manifests"),
            api_key: Some(String::from("k")),
            strict_egress: true,
            socket_base: dir.path().join("sockets"),
            predicate_profile: PredicateProfile::PerimeterV1,
            wire_limits: WireLimits::default(),
            manifest_strict: true,
        })
        .unwrap();
        rt.lattice.socket_base = dir.path().join("sockets");
        rt.lattice.lattice_log_bin = crate::test_support::recording_lattice_log(dir.path());
        let rt = Arc::new(rt);
        let inference = InferenceConfig {
            provider: String::from("llama_cpp"),
            model: String::from("fixture"),
            base_url: String::from("http://127.0.0.1:1"),
            api_key_env: None,
        };
        let gate = lattice_gate_delegate(
            &rt,
            &inference,
            "fixture",
            "agent-a",
            "sess-1",
            "summarize",
            "read-only-delegation",
        )
        .await;
        dock.abort();
        let inputs = crate::test_support::lattice_inputs(dir.path());
        assert_eq!(inputs.len(), 1, "{inputs:?}");
        assert_eq!(inputs[0]["action_path"], "ucb:delegate");
        assert_eq!(gate, Ok(()));
    }

    #[tokio::test]
    async fn delegate_enforces_scanner_and_manifest_and_audits_full_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let mut rt = UcbRuntime::new(UcbConfig {
            listen_host: String::from("127.0.0.1"),
            listen_port: 8412,
            data_dir: dir.path().to_path_buf(),
            manifest_dir: dir.path().join("manifests"),
            api_key: Some(String::from("k")),
            strict_egress: true,
            socket_base: dir.path().join("sockets"),
            predicate_profile: PredicateProfile::PerimeterV1,
            wire_limits: WireLimits::default(),
            manifest_strict: true,
        })
        .unwrap();
        rt.lattice.socket_base = dir.path().join("sockets");
        rt.lattice.lattice_log_bin = crate::test_support::recording_lattice_log(dir.path());
        let rt = Arc::new(rt);

        // Prompt with secret hidden after char 120 must be refused before any network call.
        let long_secret = format!("{} AWS_SECRET_ACCESS_KEY=xyz", "a".repeat(140));
        let denied_scan = delegate_to_foreign_model(
            &rt,
            DelegateBody {
                agent_id: Some("agent-a".into()),
                session_id: Some("sess-1".into()),
                prompt: Some(long_secret),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(denied_scan["ok"], Value::Bool(false));
        assert!(denied_scan["error"]
            .as_str()
            .unwrap_or("")
            .contains("scanner"));

        // Clean prompt without a task manifest must be refused with ManifestMissing.
        let denied_manifest = delegate_to_foreign_model(
            &rt,
            DelegateBody {
                agent_id: Some("agent-a".into()),
                session_id: Some("sess-1".into()),
                prompt: Some("clean summary request".into()),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(denied_manifest["error"], json!("ManifestMissing"));

        // Full prompt > 120 chars is audited without truncation in lattice_gate_delegate.
        let dock = crate::test_support::allowing_dock(&dir.path().join("sockets/inference"));
        let inference = InferenceConfig {
            provider: String::from("llama_cpp"),
            model: String::from("fixture"),
            base_url: String::from("http://127.0.0.1:1"),
            api_key_env: None,
        };
        let long_clean = format!("{} tail-token-untruncated", "x".repeat(150));
        lattice_gate_delegate(
            &rt,
            &inference,
            "fixture",
            "agent-a",
            "sess-1",
            &long_clean,
            "read-only-delegation",
        )
        .await
        .expect("gate");
        dock.abort();
        let inputs = crate::test_support::lattice_inputs(dir.path());
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0]["payload"]["prompt"], json!(long_clean));
        assert!(inputs[0]["payload"]["prompt_sha256"]
            .as_str()
            .is_some_and(|s| s.len() == 64));
    }
}
