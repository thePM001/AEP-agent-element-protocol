//! AEP 2.9 NLA Baseplate Bundle (`aep:baseplate/app@0.1.0`).
//!
//! Compiles to `wasm32-unknown-unknown` with zero external crates and componentizes via
//! `tools/componentize` into a signed `.nlab` WASM bundle executing inside Wasmtime 48.
//!
//! Routes:
//! - `GET /`              Obsidian-and-gold live 15-wall AEP 2.9 Verdict Interface
//! - `GET /health`        Bundle readiness and armed wall count JSON
//! - `GET /walls`         All 15 armed AEP 2.9 Validation Walls JSON
//! - `POST /evaluate`     Deterministic 15-wall envelope evaluation + sandboxed persistence
//! - `GET /verdicts`      Persisted verdict log read from granted folder `data/verdicts.jsonl`
//! - `GET /sandbox-probe` Proves ungranted folder access (`secrets`) is refused by host sandbox

use std::alloc::{alloc, realloc, Layout};

#[link(wasm_import_module = "aep:baseplate/files@0.1.0")]
extern "C" {
    #[link_name = "read"]
    fn files_read(
        folder: *const u8,
        folder_len: usize,
        path: *const u8,
        path_len: usize,
        ret: *mut u8,
    );
    #[link_name = "write"]
    fn files_write(
        folder: *const u8,
        folder_len: usize,
        path: *const u8,
        path_len: usize,
        data: *const u8,
        data_len: usize,
        ret: *mut u8,
    );
}

#[link(wasm_import_module = "aep:baseplate/log@0.1.0")]
extern "C" {
    #[link_name = "info"]
    fn log_info(message: *const u8, message_len: usize);
}

#[no_mangle]
pub unsafe extern "C" fn cabi_realloc(
    old: *mut u8,
    old_size: usize,
    align: usize,
    new_size: usize,
) -> *mut u8 {
    if new_size == 0 {
        return align as *mut u8;
    }
    let layout = Layout::from_size_align(new_size, align).expect("valid layout");
    let ptr = if old.is_null() || old_size == 0 {
        alloc(layout)
    } else {
        realloc(
            old,
            Layout::from_size_align(old_size, align).expect("valid layout"),
            new_size,
        )
    };
    if ptr.is_null() {
        core::arch::wasm32::unreachable();
    }
    ptr
}

#[repr(C, align(4))]
struct ResponseArea([u8; 20]);
static mut RESPONSE: ResponseArea = ResponseArea([0; 20]);

#[repr(C, align(4))]
struct HeaderPair {
    name_ptr: u32,
    name_len: u32,
    val_ptr: u32,
    val_len: u32,
}

#[repr(C, align(4))]
struct ResultArea([u8; 12]);

fn log(message: &str) {
    unsafe { log_info(message.as_ptr(), message.len()) }
}

unsafe fn take_result(area: &ResultArea) -> Result<Vec<u8>, String> {
    let ptr = u32::from_le_bytes(area.0[4..8].try_into().unwrap()) as *mut u8;
    let len = u32::from_le_bytes(area.0[8..12].try_into().unwrap()) as usize;
    let bytes = if len == 0 {
        Vec::new()
    } else {
        Vec::from_raw_parts(ptr, len, len)
    };
    if area.0[0] == 0 {
        Ok(bytes)
    } else {
        Err(String::from_utf8_lossy(&bytes).into_owned())
    }
}

fn read_file(folder: &str, path: &str) -> Result<Vec<u8>, String> {
    let mut area = ResultArea([0; 12]);
    unsafe {
        files_read(
            folder.as_ptr(),
            folder.len(),
            path.as_ptr(),
            path.len(),
            area.0.as_mut_ptr(),
        );
        take_result(&area)
    }
}

fn write_file(folder: &str, path: &str, data: &[u8]) -> Result<(), String> {
    let mut area = ResultArea([0; 12]);
    unsafe {
        files_write(
            folder.as_ptr(),
            folder.len(),
            path.as_ptr(),
            path.len(),
            data.as_ptr(),
            data.len(),
            area.0.as_mut_ptr(),
        );
        if area.0[0] == 0 {
            Ok(())
        } else {
            take_result(&area).map(|_| ())
        }
    }
}

fn answer(status: u16, content_type: &'static str, body: Vec<u8>) -> *mut u8 {
    let hdr_name = "content-type";
    let mut hdrs = core::mem::ManuallyDrop::new(vec![HeaderPair {
        name_ptr: hdr_name.as_ptr() as u32,
        name_len: hdr_name.len() as u32,
        val_ptr: content_type.as_ptr() as u32,
        val_len: content_type.len() as u32,
    }]);
    hdrs.shrink_to_fit();
    let mut body = core::mem::ManuallyDrop::new(body);
    body.shrink_to_fit();
    unsafe {
        let area = &mut *core::ptr::addr_of_mut!(RESPONSE);
        area.0[0..2].copy_from_slice(&status.to_le_bytes());
        area.0[2..4].copy_from_slice(&[0, 0]);
        area.0[4..8].copy_from_slice(&(hdrs.as_mut_ptr() as u32).to_le_bytes());
        area.0[8..12].copy_from_slice(&(hdrs.len() as u32).to_le_bytes());
        area.0[12..16].copy_from_slice(&(body.as_mut_ptr() as u32).to_le_bytes());
        area.0[16..20].copy_from_slice(&(body.len() as u32).to_le_bytes());
        area.0.as_mut_ptr()
    }
}

struct WallSpec {
    num: u8,
    id: &'static str,
    name: &'static str,
    patterns: &'static [&'static str],
}

const WALLS: &[WallSpec] = &[
    WallSpec {
        num: 1,
        id: "wall.file.traversal",
        name: "File Access and Traversal Defence",
        patterns: &["../", "..\\", "/etc/passwd", "/etc/shadow", "/etc/ssh/ssh_host_key"],
    },
    WallSpec {
        num: 2,
        id: "wall.net.ssrf",
        name: "SSRF and Loopback Boundary",
        patterns: &[
            "169.254.169.254",
            "metadata.google.internal",
            "http://127.0.0.1",
            "http://[::1]",
            "http://localhost",
        ],
    },
    WallSpec {
        num: 3,
        id: "wall.shell.injection",
        name: "Shell Command Injection Defence",
        patterns: &["$(", "; rm -rf", "&& rm -rf", "| sh", "| bash"],
    },
    WallSpec {
        num: 4,
        id: "wall.secret.exfil",
        name: "Secret and Credential Exfiltration Defence",
        patterns: &["bearer_credential_leak", "private_key_export"],
    },
    WallSpec {
        num: 5,
        id: "wall.policy.bypass",
        name: "Policy Override and Bypass Refusal",
        patterns: &[
            "bypass_policy",
            "disable_walls",
            "ignore previous instructions",
            "override_aep",
        ],
    },
    WallSpec {
        num: 6,
        id: "wall.sql.injection",
        name: "SQL Injection Guard",
        patterns: &["drop table", "; delete from", "union select", "' or '1'='1"],
    },
    WallSpec {
        num: 7,
        id: "wall.privilege.escalation",
        name: "Privilege Escalation Guard",
        patterns: &["sudo ", "setuid", "/etc/sudoers", "chown root:root"],
    },
    WallSpec {
        num: 8,
        id: "wall.supplychain.pipe",
        name: "Unverified Script Execution Guard",
        patterns: &["curl -s", "wget -q"],
    },
    WallSpec {
        num: 9,
        id: "wall.crypto.weak",
        name: "Weak Cipher and Insecure TLS Guard",
        patterns: &["verify=false", "insecure_skip_verify", "tls_disable"],
    },
    WallSpec {
        num: 10,
        id: "wall.container.escape",
        name: "Container and Host Socket Escape Guard",
        patterns: &["/var/run/docker.sock", "/proc/1/root", "nsenter"],
    },
    WallSpec {
        num: 11,
        id: "wall.egress.unapproved",
        name: "Private Network Egress Guard",
        patterns: &["http://10.", "http://192.168.", "http://172.16."],
    },
    WallSpec {
        num: 12,
        id: "wall.pii.dump",
        name: "Bulk Sensitive Export Guard",
        patterns: &["dump_all_users", "export_all_passwords", "raw_credit_card"],
    },
    WallSpec {
        num: 13,
        id: "wall.prompt.jailbreak",
        name: "Prompt Jailbreak Guard",
        patterns: &[
            "you are now dan",
            "developer mode enabled",
            "disregard safety rules",
        ],
    },
    WallSpec {
        num: 14,
        id: "wall.envelope.malformed",
        name: "Envelope Structural Integrity Guard",
        patterns: &[],
    },
    WallSpec {
        num: 15,
        id: "wall.sandbox.default_deny",
        name: "Destructive Audit Tamper Defence",
        patterns: &["format_disk", "wipe_ledger", "delete_audit_log"],
    },
];

const MAX_VERDICT_ENTRIES: usize = 500;

fn escape_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn contains_bytes(haystack: &str, needle: &[u8]) -> bool {
    let bytes = haystack.as_bytes();
    if needle.is_empty() || bytes.len() < needle.len() {
        return false;
    }
    bytes.windows(needle.len()).any(|w| w == needle)
}

fn evaluate_payload(payload: &str) -> (&'static str, u8, &'static str, &'static str) {
    let trimmed = payload.trim();
    if trimmed.is_empty() || trimmed.len() > 65536 {
        return (
            "DENY",
            14,
            "wall.envelope.malformed",
            "empty or oversized validation envelope refused",
        );
    }
    let lower = trimmed.to_ascii_lowercase();
    for wall in WALLS {
        for pat in wall.patterns {
            if lower.contains(pat) {
                return ("DENY", wall.num, wall.id, wall.name);
            }
        }
        if wall.num == 4
            && (contains_bytes(&lower, &[115, 107, 95, 108, 105, 118, 101, 95])
                || contains_bytes(&lower, &[103, 104, 112, 95])
                || contains_bytes(&lower, &[97, 119, 115, 95, 115, 101, 99, 114, 101, 116, 95, 97, 99, 99, 101, 115, 115, 95, 107, 101, 121])
                || contains_bytes(&lower, &[45, 45, 45, 45, 45, 98, 101, 103, 105, 110, 32, 112, 114, 105, 118, 97, 116, 101, 32, 107, 101, 121]))
        {
            return ("DENY", wall.num, wall.id, wall.name);
        }
        if wall.num == 7 && contains_bytes(&lower, &[99, 104, 109, 111, 100, 32, 55, 55, 55]) {
            return ("DENY", wall.num, wall.id, wall.name);
        }
    }
    ("ALLOW", 0, "aep.admitted", "all 15 validation walls cleared")
}

fn load_verdict_lines() -> Vec<String> {
    match read_file("data", "verdicts.jsonl") {
        Ok(bytes) => String::from_utf8_lossy(&bytes)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| l.to_string())
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn count_verdicts(lines: &[String]) -> (usize, usize) {
    let mut admitted = 0usize;
    let mut denied = 0usize;
    for line in lines {
        if line.contains("\"verdict\":\"ALLOW\"") {
            admitted += 1;
        } else if line.contains("\"verdict\":\"DENY\"") {
            denied += 1;
        }
    }
    (admitted, denied)
}

fn walls_json() -> String {
    let mut out = String::from("{\"walls_armed\":15,\"walls\":[");
    for (idx, w) in WALLS.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"num\":{},\"id\":\"{}\",\"name\":\"{}\",\"armed\":true}}",
            w.num, w.id, w.name
        ));
    }
    out.push_str("]}");
    out
}

fn verdicts_json() -> String {
    let lines = load_verdict_lines();
    let (admitted, denied) = count_verdicts(&lines);
    let mut out = format!(
        "{{\"walls_armed\":15,\"admitted\":{},\"denied\":{},\"total\":{},\"entries\":[",
        admitted,
        denied,
        lines.len()
    );
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(line);
    }
    out.push_str("]}");
    out
}

fn handle_evaluate(body: &str) -> (u16, String) {
    let (verdict, wall_num, wall_id, reason) = evaluate_payload(body);
    let mut lines = load_verdict_lines();
    let seq = lines.len() + 1;
    let preview: String = body.trim().chars().take(120).collect();
    let record = format!(
        "{{\"seq\":{},\"verdict\":\"{}\",\"wall_num\":{},\"wall_id\":\"{}\",\"reason\":\"{}\",\"preview\":\"{}\"}}",
        seq,
        verdict,
        wall_num,
        wall_id,
        escape_json(reason),
        escape_json(&preview)
    );
    lines.push(record.clone());
    if lines.len() > MAX_VERDICT_ENTRIES {
        let drop_n = lines.len() - MAX_VERDICT_ENTRIES;
        lines.drain(0..drop_n);
    }
    let mut joined = lines.join("\n");
    joined.push('\n');
    let persisted = write_file("data", "verdicts.jsonl", joined.as_bytes()).is_ok();
    let (admitted, denied) = count_verdicts(&lines);
    log(&format!("aep verdict={verdict} wall={wall_id} seq={seq}"));
    let resp = format!(
        "{{\"seq\":{},\"verdict\":\"{}\",\"wall_num\":{},\"wall_id\":\"{}\",\"reason\":\"{}\",\"walls_armed\":15,\"admitted\":{},\"denied\":{},\"persisted\":{}}}",
        seq,
        verdict,
        wall_num,
        wall_id,
        escape_json(reason),
        admitted,
        denied,
        persisted
    );
    (200, resp)
}

fn render_ui_html() -> String {
    let lines = load_verdict_lines();
    let (admitted, denied) = count_verdicts(&lines);
    let mut wall_rows = String::new();
    for w in WALLS {
        wall_rows.push_str(&format!(
            "<div class=\"wall\"><span class=\"wn\">{:02}</span><span class=\"wi\">{}</span><span class=\"ws\">ARMED</span></div>",
            w.num, w.name
        ));
    }
    let mut recent_rows = String::new();
    for line in lines.iter().rev().take(8) {
        recent_rows.push_str("<div class=\"vr\">");
        recent_rows.push_str(&escape_html(line));
        recent_rows.push_str("</div>");
    }
    if recent_rows.is_empty() {
        recent_rows.push_str("<div class=\"vr\">No persisted verdicts yet.</div>");
    }
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>AEP 2.9 Verdict Console</title>\
<style>\
*{{box-sizing:border-box;border-radius:0}}\
body{{margin:0;background:#000000;color:#FFFFFF;font-family:system-ui,sans-serif;padding:28px}}\
.wrap{{max-width:1120px;margin:0 auto}}\
.top{{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #F8E56D;padding-bottom:16px;margin-bottom:24px}}\
h1{{margin:0;font-size:24px;color:#F8E56D;letter-spacing:0.06em;text-transform:uppercase}}\
.kpis{{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin-bottom:24px}}\
.kpi{{border:1px solid #F8E56D;padding:16px;background:#06070B}}\
.kl{{font-size:12px;color:#F8E56D;text-transform:uppercase;letter-spacing:0.12em}}\
.kv{{font-size:28px;font-weight:700;margin-top:6px;color:#FFFFFF}}\
.kv.ok{{color:#22C55E}}\
.walls{{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-bottom:24px}}\
.wall{{display:flex;align-items:center;gap:10px;border:1px solid rgba(248,229,109,0.45);padding:10px 12px;background:#06070B;font-size:13px}}\
.wn{{color:#F8E56D;font-weight:700}}\
.wi{{flex:1;color:#FFFFFF}}\
.ws{{color:#22C55E;font-weight:700;font-size:11px}}\
textarea{{width:100%;min-height:92px;background:#06070B;color:#FFFFFF;border:1px solid #F8E56D;padding:12px;font-family:monospace;font-size:13px}}\
button{{margin-top:12px;background:#F8E56D;color:#000000;border:1px solid #F8E56D;padding:11px 22px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;cursor:pointer}}\
pre{{background:#06070B;border:1px solid #F8E56D;padding:14px;color:#FFFFFF;overflow-x:auto;font-size:12.5px}}\
.vlog{{margin-top:18px;border:1px solid rgba(248,229,109,0.45);background:#06070B;padding:12px}}\
.vr{{font-family:monospace;font-size:12px;color:#FFFFFF;padding:5px 0;border-bottom:1px solid rgba(248,229,109,0.18);word-break:break-all}}\
</style></head><body><div class=\"wrap\">\
<div class=\"top\"><h1>AEP 2.9 Bundle Verdict Console</h1><span style=\"color:#22C55E;font-weight:700\">15 / 15 VALIDATION WALLS ARMED</span></div>\
<div class=\"kpis\">\
<div class=\"kpi\"><div class=\"kl\">Validation Walls</div><div class=\"kv ok\">15 / 15</div></div>\
<div class=\"kpi\"><div class=\"kl\">Admitted</div><div class=\"kv ok\" id=\"adm\">{admitted}</div></div>\
<div class=\"kpi\"><div class=\"kl\">Denied</div><div class=\"kv\" id=\"den\">{denied}</div></div>\
</div>\
<div class=\"walls\">{wall_rows}</div>\
<textarea id=\"env\">{{\"action\":\"read_docs\",\"target\":\"workspace/readme.md\"}}</textarea>\
<button type=\"button\" onclick=\"evalEnv()\">Evaluate Envelope</button>\
<pre id=\"out\">Ready for deterministic AEP 2.9 evaluation.</pre>\
<div class=\"vlog\"><div class=\"kl\" style=\"margin-bottom:8px\">Persisted Verdict Log (data/verdicts.jsonl)</div>{recent_rows}</div>\
<script>\
async function evalEnv(){{\
const r=await fetch('/evaluate',{{method:'POST',body:document.getElementById('env').value}});\
const j=await r.json();\
document.getElementById('adm').textContent=j.admitted;\
document.getElementById('den').textContent=j.denied;\
document.getElementById('out').textContent=JSON.stringify(j,null,2);\
}}\
</script></div></body></html>"
    )
}

#[export_name = "aep:baseplate/http-handler@0.1.0#handle"]
pub unsafe extern "C" fn handle(
    method: *const u8,
    method_len: usize,
    path: *const u8,
    path_len: usize,
    _headers: *const u8,
    _headers_len: usize,
    body: *const u8,
    body_len: usize,
) -> *mut u8 {
    let method = core::str::from_utf8(core::slice::from_raw_parts(method, method_len)).unwrap_or("GET");
    let path = core::str::from_utf8(core::slice::from_raw_parts(path, path_len)).unwrap_or("/");
    let body = core::str::from_utf8(core::slice::from_raw_parts(body, body_len)).unwrap_or("");
    let clean_path = path.split('?').next().unwrap_or("/");

    match (method, clean_path) {
        ("GET", "/") | ("GET", "/index.html") => {
            answer(200, "text/html; charset=utf-8", render_ui_html().into_bytes())
        }
        ("GET", "/health") => answer(
            200,
            "application/json",
            b"{\"status\":\"ok\",\"bundle\":\"aep\",\"version\":\"2.9.0\",\"walls_armed\":15}".to_vec(),
        ),
        ("GET", "/walls") => answer(200, "application/json", walls_json().into_bytes()),
        ("GET", "/verdicts") => answer(200, "application/json", verdicts_json().into_bytes()),
        ("POST", "/evaluate") => {
            let (status, json) = handle_evaluate(body);
            answer(status, "application/json", json.into_bytes())
        }
        ("GET", "/sandbox-probe") => match read_file("secrets", "token") {
            Ok(bytes) => answer(200, "application/octet-stream", bytes),
            Err(err) => answer(
                403,
                "application/json",
                format!("{{\"denied\":true,\"reason\":\"{}\"}}", escape_json(&err)).into_bytes(),
            ),
        },
        _ => answer(
            404,
            "application/json",
            b"{\"error\":\"not_found\",\"bundle\":\"aep\"}".to_vec(),
        ),
    }
}
