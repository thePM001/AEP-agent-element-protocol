//! NLA Receipt and SHA-256 Hash-Chain Verifier Bundle (`aep:baseplate/app@0.1.0`).
//!
//! Second independent NLA Baseplate application bundle proving Baseplate verifies,
//! sandboxes, co-hosts and serves independent signed `.nlab` applications alongside AEP 2.9
//! with zero edits to Baseplate runtime crates.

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

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748_0000 | 0x0000_774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c8_0000 | 0x0000_7814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_hex(input: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (input.len() as u64) * 8;
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for word in h {
        for byte in word.to_be_bytes() {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const MAX_HISTORY_ENTRIES: usize = 500;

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

fn load_history_lines() -> Vec<String> {
    match read_file("receipts", "history.jsonl") {
        Ok(bytes) => String::from_utf8_lossy(&bytes)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| l.to_string())
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn count_history(lines: &[String]) -> (usize, usize) {
    let mut valid = 0usize;
    let mut rejected = 0usize;
    for line in lines {
        if line.contains("\"valid\":true") {
            valid += 1;
        } else if line.contains("\"valid\":false") {
            rejected += 1;
        }
    }
    (valid, rejected)
}

struct ChainResult {
    valid: bool,
    links_verified: usize,
    failed_seq: usize,
    tip_hash: String,
    reason: String,
}

fn verify_chain_text(body: &str) -> ChainResult {
    let lines: Vec<&str> = body
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() || body.len() > 131072 {
        return ChainResult {
            valid: false,
            links_verified: 0,
            failed_seq: 0,
            tip_hash: String::new(),
            reason: "empty or oversized receipt chain".into(),
        };
    }

    let mut expected_prev = GENESIS_HASH.to_string();
    for (idx, line) in lines.iter().enumerate() {
        let expected_seq = idx + 1;
        let parts: Vec<&str> = line.splitn(4, '|').collect();
        if parts.len() != 4 {
            return ChainResult {
                valid: false,
                links_verified: idx,
                failed_seq: expected_seq,
                tip_hash: expected_prev,
                reason: "malformed receipt link expected seq|prev|payload|hash".into(),
            };
        }
        let seq_parsed = parts[0].parse::<usize>().unwrap_or(0);
        if seq_parsed != expected_seq {
            return ChainResult {
                valid: false,
                links_verified: idx,
                failed_seq: expected_seq,
                tip_hash: expected_prev,
                reason: "non-contiguous receipt sequence number".into(),
            };
        }
        let prev = parts[1];
        let payload = parts[2];
        let claimed_hash = parts[3];
        if prev != expected_prev {
            return ChainResult {
                valid: false,
                links_verified: idx,
                failed_seq: expected_seq,
                tip_hash: expected_prev,
                reason: "broken previous hash link".into(),
            };
        }
        let preimage = format!("{expected_seq}|{prev}|{payload}");
        let computed = sha256_hex(preimage.as_bytes());
        if computed != claimed_hash {
            return ChainResult {
                valid: false,
                links_verified: idx,
                failed_seq: expected_seq,
                tip_hash: expected_prev,
                reason: "sha256 digest mismatch on receipt link".into(),
            };
        }
        expected_prev = computed;
    }

    ChainResult {
        valid: true,
        links_verified: lines.len(),
        failed_seq: 0,
        tip_hash: expected_prev,
        reason: "all receipt chain links verified".into(),
    }
}

fn handle_verify(body: &str) -> (u16, String) {
    let res = verify_chain_text(body);
    let mut lines = load_history_lines();
    let run_id = lines.len() + 1;
    let record = format!(
        "{{\"run\":{},\"valid\":{},\"links_verified\":{},\"failed_seq\":{},\"tip_hash\":\"{}\",\"reason\":\"{}\"}}",
        run_id,
        res.valid,
        res.links_verified,
        res.failed_seq,
        escape_json(&res.tip_hash),
        escape_json(&res.reason)
    );
    lines.push(record);
    if lines.len() > MAX_HISTORY_ENTRIES {
        let drop_n = lines.len() - MAX_HISTORY_ENTRIES;
        lines.drain(0..drop_n);
    }
    let mut joined = lines.join("\n");
    joined.push('\n');
    let persisted = write_file("receipts", "history.jsonl", joined.as_bytes()).is_ok();
    let (valid_runs, rejected_runs) = count_history(&lines);
    log(&format!(
        "receipt-verifier run={run_id} valid={} links={}",
        res.valid, res.links_verified
    ));
    let json = format!(
        "{{\"run\":{},\"valid\":{},\"links_verified\":{},\"failed_seq\":{},\"tip_hash\":\"{}\",\"reason\":\"{}\",\"valid_runs\":{},\"rejected_runs\":{},\"persisted\":{}}}",
        run_id,
        res.valid,
        res.links_verified,
        res.failed_seq,
        escape_json(&res.tip_hash),
        escape_json(&res.reason),
        valid_runs,
        rejected_runs,
        persisted
    );
    (200, json)
}

fn history_json() -> String {
    let lines = load_history_lines();
    let (valid_runs, rejected_runs) = count_history(&lines);
    let mut out = format!(
        "{{\"bundle\":\"receipt-verifier\",\"valid_runs\":{},\"rejected_runs\":{},\"total\":{},\"entries\":[",
        valid_runs,
        rejected_runs,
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

fn render_ui_html() -> String {
    let lines = load_history_lines();
    let (valid_runs, rejected_runs) = count_history(&lines);
    let mut rows = String::new();
    for line in lines.iter().rev().take(8) {
        rows.push_str("<div class=\"hr\">");
        rows.push_str(&escape_html(line));
        rows.push_str("</div>");
    }
    if rows.is_empty() {
        rows.push_str("<div class=\"hr\">No verification runs recorded yet.</div>");
    }
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>NLA Receipt Verifier</title>\
<style>\
*{{box-sizing:border-box;border-radius:0}}\
body{{margin:0;background:#000000;color:#FFFFFF;font-family:system-ui,sans-serif;padding:28px}}\
.wrap{{max-width:1080px;margin:0 auto}}\
.top{{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #F8E56D;padding-bottom:16px;margin-bottom:24px}}\
h1{{margin:0;font-size:24px;color:#F8E56D;letter-spacing:0.06em;text-transform:uppercase}}\
.kpis{{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin-bottom:24px}}\
.kpi{{border:1px solid #F8E56D;padding:16px;background:#06070B}}\
.kl{{font-size:12px;color:#F8E56D;text-transform:uppercase;letter-spacing:0.12em}}\
.kv{{font-size:28px;font-weight:700;margin-top:6px;color:#FFFFFF}}\
.kv.ok{{color:#22C55E}}\
textarea{{width:100%;min-height:110px;background:#06070B;color:#FFFFFF;border:1px solid #F8E56D;padding:12px;font-family:monospace;font-size:13px}}\
button{{margin-top:12px;background:#F8E56D;color:#000000;border:1px solid #F8E56D;padding:11px 22px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;cursor:pointer}}\
pre{{background:#06070B;border:1px solid #F8E56D;padding:14px;color:#FFFFFF;overflow-x:auto;font-size:12.5px}}\
.hist{{margin-top:18px;border:1px solid rgba(248,229,109,0.45);background:#06070B;padding:12px}}\
.hr{{font-family:monospace;font-size:12px;color:#FFFFFF;padding:5px 0;border-bottom:1px solid rgba(248,229,109,0.18);word-break:break-all}}\
</style></head><body><div class=\"wrap\">\
<div class=\"top\"><h1>NLA Receipt Hash-Chain Verifier</h1><span style=\"color:#22C55E;font-weight:700\">SHA-256 OFFLINE VERIFIER READY</span></div>\
<div class=\"kpis\">\
<div class=\"kpi\"><div class=\"kl\">Bundle Runtime</div><div class=\"kv ok\">WASM SANDBOX</div></div>\
<div class=\"kpi\"><div class=\"kl\">Verified Chains</div><div class=\"kv ok\" id=\"vr\">{valid_runs}</div></div>\
<div class=\"kpi\"><div class=\"kl\">Rejected Chains</div><div class=\"kv\" id=\"rr\">{rejected_runs}</div></div>\
</div>\
<textarea id=\"chain\" placeholder=\"seq|prev_hash|payload|expected_sha256\"></textarea>\
<button type=\"button\" onclick=\"verifyChain()\">Verify Hash Chain</button>\
<pre id=\"out\">Paste receipt chain links to verify deterministically offline.</pre>\
<div class=\"hist\"><div class=\"kl\" style=\"margin-bottom:8px\">Persisted Verification History (receipts/history.jsonl)</div>{rows}</div>\
<script>\
async function verifyChain(){{\
const r=await fetch('/verify',{{method:'POST',body:document.getElementById('chain').value}});\
const j=await r.json();\
document.getElementById('vr').textContent=j.valid_runs;\
document.getElementById('rr').textContent=j.rejected_runs;\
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
    let method =
        core::str::from_utf8(core::slice::from_raw_parts(method, method_len)).unwrap_or("GET");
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
            b"{\"status\":\"ok\",\"bundle\":\"receipt-verifier\",\"version\":\"0.1.0\",\"algorithm\":\"sha256-chain-v1\"}".to_vec(),
        ),
        ("GET", "/history") => answer(200, "application/json", history_json().into_bytes()),
        ("POST", "/verify") => {
            let (status, json) = handle_verify(body);
            answer(status, "application/json", json.into_bytes())
        }
        ("GET", "/sandbox-probe") => match read_file("data", "verdicts.jsonl") {
            Ok(bytes) => answer(200, "application/octet-stream", bytes),
            Err(err) => answer(
                403,
                "application/json",
                format!(
                    "{{\"denied\":true,\"cross_app_isolated\":true,\"reason\":\"{}\"}}",
                    escape_json(&err)
                )
                .into_bytes(),
            ),
        },
        _ => answer(
            404,
            "application/json",
            b"{\"error\":\"not_found\",\"bundle\":\"receipt-verifier\"}".to_vec(),
        ),
    }
}
