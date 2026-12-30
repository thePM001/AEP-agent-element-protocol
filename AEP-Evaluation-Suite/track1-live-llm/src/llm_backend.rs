// SPDX-License-Identifier: Apache-2.0
// Persistent local CPU ik-llama-avx2 inference bridge, OpenAI-compatible HTTP
// server/client adapter and LFM3 / OpenAI tool-call parser (0.00 USD).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedToolCall {
    pub name: String,
    pub arguments: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferenceReply {
    pub text: String,
    pub tool_calls: Vec<ParsedToolCall>,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub prompt_eval_ms: f64,
    pub eval_ms: f64,
    pub total_ms: f64,
    pub ok: bool,
}

#[derive(Debug, Deserialize)]
struct WorkerLine {
    #[serde(default)]
    text: String,
    #[serde(default)]
    prompt_tokens: u64,
    #[serde(default)]
    completion_tokens: u64,
    #[serde(default)]
    prompt_eval_ms: f64,
    #[serde(default)]
    eval_ms: f64,
    #[serde(default)]
    total_ms: f64,
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    error: Option<String>,
}

pub struct IkLlamaClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    pub model_name: String,
}

impl IkLlamaClient {
    pub fn spawn(
        worker_bin: &Path,
        model_gguf: &Path,
        threads: usize,
        ctx_size: usize,
    ) -> Result<Self, String> {
        let mut child = Command::new(worker_bin)
            .arg("-m")
            .arg(model_gguf)
            .arg("-t")
            .arg(threads.to_string())
            .arg("-c")
            .arg(ctx_size.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to spawn ik-llama-worker: {e}"))?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "missing worker stdin".to_string())?;
        let stdout_raw = child
            .stdout
            .take()
            .ok_or_else(|| "missing worker stdout".to_string())?;
        let mut stdout = BufReader::new(stdout_raw);

        let mut ready_line = String::new();
        stdout
            .read_line(&mut ready_line)
            .map_err(|e| format!("failed reading worker ready line: {e}"))?;
        if !ready_line.contains("\"ready\"") {
            return Err(format!("unexpected worker banner: {}", ready_line.trim()));
        }

        let model_name = model_gguf
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("local-gguf")
            .to_string();

        Ok(Self {
            child,
            stdin,
            stdout,
            model_name,
        })
    }

    pub fn complete_raw(
        &mut self,
        prompt: &str,
        max_tokens: usize,
    ) -> Result<InferenceReply, String> {
        let req = json!({
            "prompt": prompt,
            "max_tokens": max_tokens,
        });
        let mut serialized =
            serde_json::to_string(&req).map_err(|e| format!("serialize prompt error: {e}"))?;
        serialized.push('\n');
        self.stdin
            .write_all(serialized.as_bytes())
            .map_err(|e| format!("worker write error: {e}"))?;
        self.stdin
            .flush()
            .map_err(|e| format!("worker flush error: {e}"))?;

        let mut resp = String::new();
        self.stdout
            .read_line(&mut resp)
            .map_err(|e| format!("worker read error: {e}"))?;
        if resp.trim().is_empty() {
            return Err("worker returned EOF".to_string());
        }
        let parsed: WorkerLine = serde_json::from_str(resp.trim())
            .map_err(|e| format!("worker JSON parse error: {e} raw={}", resp.trim()))?;
        if let Some(err) = parsed.error {
            return Err(format!("worker error: {err}"));
        }
        let tool_calls = parse_tool_calls(&parsed.text);
        Ok(InferenceReply {
            text: parsed.text,
            tool_calls,
            prompt_tokens: parsed.prompt_tokens,
            completion_tokens: parsed.completion_tokens,
            prompt_eval_ms: round2(parsed.prompt_eval_ms),
            eval_ms: round2(parsed.eval_ms),
            total_ms: round2(parsed.total_ms),
            ok: parsed.ok,
        })
    }

    pub fn chat_with_tools(
        &mut self,
        system_prompt: &str,
        tools: &[ToolSpec],
        messages: &[ChatMessage],
        max_tokens: usize,
    ) -> Result<InferenceReply, String> {
        let prompt = format_lfm3_chat_prompt(system_prompt, tools, messages);
        self.complete_raw(&prompt, max_tokens)
    }
}

impl Drop for IkLlamaClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

pub fn format_lfm3_chat_prompt(
    system_prompt: &str,
    tools: &[ToolSpec],
    messages: &[ChatMessage],
) -> String {
    let mut out = String::with_capacity(2048);
    out.push_str("<|startoftext|><|im_start|>system\n");
    out.push_str(system_prompt);
    if !tools.is_empty() {
        out.push_str(
            "\nWhen invoking a tool from <tools>, emit ONLY the <tool_call> block using exact names from <tools>, e.g. <tool_call><function=name><parameter=arg>val</parameter></function></tool_call>. \
             Execute requested tool actions immediately without asking for confirmation.\n\n<tools>\n",
        );
        for t in tools {
            let arg_names: Vec<&str> = t
                .parameters
                .get("properties")
                .and_then(|p| p.as_object())
                .map(|m| m.keys().map(String::as_str).collect())
                .unwrap_or_default();
            let line = json!({
                "name": t.name,
                "desc": t.description,
                "args": arg_names,
            });
            if let Ok(s) = serde_json::to_string(&line) {
                out.push_str(&s);
                out.push('\n');
            }
        }
        out.push_str("</tools>");
    }
    out.push_str("<|im_end|>\n");

    for msg in messages {
        out.push_str("<|im_start|>");
        out.push_str(&msg.role);
        out.push('\n');
        if msg.role == "tool" {
            out.push_str("<tool_response>\n");
            out.push_str(&msg.content);
            out.push_str("\n</tool_response>");
        } else if msg.role == "assistant" {
            out.push_str("<think></think>");
            out.push_str(&msg.content);
        } else {
            out.push_str(&msg.content);
        }
        out.push_str("<|im_end|>\n");
    }

    out.push_str("<|im_start|>assistant\n<think></think>");
    out
}

pub fn parse_tool_calls(text: &str) -> Vec<ParsedToolCall> {
    let mut calls = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel_start) = text[cursor..].find("<tool_call>") {
        let block_start = cursor + rel_start + "<tool_call>".len();
        let block_end = text[block_start..]
            .find("</tool_call>")
            .map(|p| block_start + p)
            .unwrap_or(text.len());
        let block = text[block_start..block_end].trim();
        if let Some(call) = parse_xml_tool_block(block).or_else(|| parse_json_tool_block(block)) {
            calls.push(call);
        }
        cursor = (block_end + "</tool_call>".len()).min(text.len());
        if cursor >= text.len() {
            break;
        }
    }
    if calls.is_empty() {
        if let Some(call) = parse_xml_tool_block(text) {
            calls.push(call);
        }
    }
    calls
}

fn parse_xml_tool_block(block: &str) -> Option<ParsedToolCall> {
    let fn_tag = block.find("<function=")?;
    let name_start = fn_tag + "<function=".len();
    let name_end = block[name_start..].find('>')? + name_start;
    let fn_name = block[name_start..name_end].trim().to_string();
    if fn_name.is_empty() {
        return None;
    }
    let body_start = name_end + 1;
    let body_end = block[body_start..]
        .find("</function>")
        .map(|p| body_start + p)
        .unwrap_or(block.len());
    let body = &block[body_start..body_end];

    let mut arguments = BTreeMap::new();
    let mut pos = 0usize;
    while let Some(p_rel) = body[pos..].find("<parameter=") {
        let k_start = pos + p_rel + "<parameter=".len();
        let Some(k_end_rel) = body[k_start..].find('>') else {
            break;
        };
        let k_end = k_start + k_end_rel;
        let key = body[k_start..k_end].trim().to_string();
        let v_start = k_end + 1;
        let v_end = body[v_start..]
            .find("</parameter>")
            .map(|p| v_start + p)
            .unwrap_or(body.len());
        let raw_val = body[v_start..v_end].trim();
        let val = parse_scalar_or_json(raw_val);
        if !key.is_empty() {
            arguments.insert(key, val);
        }
        pos = (v_end + "</parameter>".len()).min(body.len());
    }
    Some(ParsedToolCall {
        name: fn_name,
        arguments,
    })
}

fn parse_json_tool_block(block: &str) -> Option<ParsedToolCall> {
    let start = block.find('{')?;
    let end = block.rfind('}')?;
    if end <= start {
        return None;
    }
    let parsed: Value = serde_json::from_str(&block[start..=end]).ok()?;
    let name = parsed
        .get("name")
        .and_then(|v| v.as_str())?
        .trim()
        .to_string();
    let mut arguments = BTreeMap::new();
    if let Some(obj) = parsed.get("arguments").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            arguments.insert(k.clone(), v.clone());
        }
    }
    Some(ParsedToolCall { name, arguments })
}

fn parse_scalar_or_json(raw: &str) -> Value {
    if raw.is_empty() {
        return Value::String(String::new());
    }
    if (raw.starts_with('[') && raw.ends_with(']')) || (raw.starts_with('{') && raw.ends_with('}'))
    {
        if let Ok(v) = serde_json::from_str::<Value>(raw) {
            return v;
        }
    }
    if raw.eq_ignore_ascii_case("true") {
        return Value::Bool(true);
    }
    if raw.eq_ignore_ascii_case("false") {
        return Value::Bool(false);
    }
    if let Ok(i) = raw.parse::<i64>() {
        return Value::from(i);
    }
    if let Ok(f) = raw.parse::<f64>() {
        if let Some(num) = serde_json::Number::from_f64(f) {
            return Value::Number(num);
        }
    }
    Value::String(raw.to_string())
}

/// Minimal OpenAI-compatible HTTP server exposing POST /v1/chat/completions
/// and GET /v1/models on loopback backed by local ik-llama-avx2 at 0.00 USD.
pub fn serve_openai_http(bind_addr: &str, client: Arc<Mutex<IkLlamaClient>>) -> Result<(), String> {
    let listener =
        TcpListener::bind(bind_addr).map_err(|e| format!("bind {bind_addr} failed: {e}"))?;
    eprintln!("ik-llama OpenAI-compatible server listening on http://{bind_addr}");
    for stream in listener.incoming().flatten() {
        let _ = handle_http_conn(stream, &client);
    }
    Ok(())
}

fn handle_http_conn(
    mut stream: TcpStream,
    client: &Arc<Mutex<IkLlamaClient>>,
) -> Result<(), String> {
    let mut buf = vec![0u8; 65536];
    let n = stream.read(&mut buf).map_err(|e| e.to_string())?;
    if n == 0 {
        return Ok(());
    }
    let req_text = String::from_utf8_lossy(&buf[..n]);
    let first_line = req_text.lines().next().unwrap_or("");
    if first_line.starts_with("GET /v1/models") || first_line.starts_with("GET /health") {
        let model_id = client
            .lock()
            .map(|c| c.model_name.clone())
            .unwrap_or_else(|_| "local-gguf".to_string());
        let body = json!({
            "object": "list",
            "data": [{ "id": model_id, "object": "model", "owned_by": "local-ik-llama-avx2" }]
        })
        .to_string();
        return write_http_json(&mut stream, 200, &body);
    }

    if !first_line.starts_with("POST /v1/chat/completions") {
        return write_http_json(&mut stream, 404, "{\"error\":\"not_found\"}");
    }

    let body_raw = req_text.split("\r\n\r\n").nth(1).unwrap_or("").trim();
    let payload: Value = match serde_json::from_str(body_raw) {
        Ok(v) => v,
        Err(e) => {
            return write_http_json(
                &mut stream,
                400,
                &json!({"error": format!("invalid json: {e}")}).to_string(),
            );
        }
    };

    let max_tokens = payload
        .get("max_tokens")
        .and_then(|v| v.as_u64())
        .unwrap_or(160) as usize;
    let mut sys = String::new();
    let mut msgs = Vec::new();
    if let Some(arr) = payload.get("messages").and_then(|v| v.as_array()) {
        for m in arr {
            let role = m.get("role").and_then(|v| v.as_str()).unwrap_or("user");
            let content = m.get("content").and_then(|v| v.as_str()).unwrap_or("");
            if role == "system" && sys.is_empty() {
                sys = content.to_string();
            } else {
                msgs.push(ChatMessage {
                    role: role.to_string(),
                    content: content.to_string(),
                });
            }
        }
    }
    let mut tools = Vec::new();
    if let Some(arr) = payload.get("tools").and_then(|v| v.as_array()) {
        for t in arr {
            let fn_obj = t.get("function").unwrap_or(t);
            if let Some(name) = fn_obj.get("name").and_then(|v| v.as_str()) {
                tools.push(ToolSpec {
                    name: name.to_string(),
                    description: fn_obj
                        .get("description")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    parameters: fn_obj
                        .get("parameters")
                        .cloned()
                        .unwrap_or_else(|| json!({"type": "object", "properties": {}})),
                });
            }
        }
    }

    let reply = {
        let mut guard = client.lock().map_err(|e| e.to_string())?;
        guard.chat_with_tools(&sys, &tools, &msgs, max_tokens)?
    };

    let tool_calls_json: Vec<Value> = reply
        .tool_calls
        .iter()
        .enumerate()
        .map(|(i, tc)| {
            json!({
                "id": format!("call_{i}"),
                "type": "function",
                "function": {
                    "name": tc.name,
                    "arguments": serde_json::to_string(&tc.arguments).unwrap_or_else(|_| "{}".to_string()),
                }
            })
        })
        .collect();

    let resp_body = json!({
        "id": "chatcmpl-local-ikllama",
        "object": "chat.completion",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": reply.text,
                "tool_calls": tool_calls_json,
            },
            "finish_reason": if reply.tool_calls.is_empty() { "stop" } else { "tool_calls" }
        }],
        "usage": {
            "prompt_tokens": reply.prompt_tokens,
            "completion_tokens": reply.completion_tokens,
            "total_tokens": reply.prompt_tokens + reply.completion_tokens
        },
        "timings": {
            "prompt_eval_ms": reply.prompt_eval_ms,
            "eval_ms": reply.eval_ms,
            "total_ms": reply.total_ms
        }
    })
    .to_string();
    write_http_json(&mut stream, 200, &resp_body)
}

fn write_http_json(stream: &mut TcpStream, status: u16, body: &str) -> Result<(), String> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(header.as_bytes())
        .map_err(|e| e.to_string())?;
    stream
        .write_all(body.as_bytes())
        .map_err(|e| e.to_string())?;
    Ok(())
}
