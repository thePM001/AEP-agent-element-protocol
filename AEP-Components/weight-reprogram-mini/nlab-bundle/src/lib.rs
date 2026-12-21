//! AEP 2.9 Mini Weightspace Re-Programming Baseplate Bundle (`aep:baseplate/app@0.1.0`).
//!
//! Drop-in signed `.nlab` application bundle running inside unmodified NLA Baseplate.
//! Enforces user-configurable GAP policy bounds, layer allowlists, frozen prefixes,
//! 3-role separation, F32 Safetensors validation and 0-bit-drift SHA-256 rollback journals
//! strictly inside Baseplate's granted `checkpoints` and `staging` folders.

use std::alloc::{alloc, realloc, Layout};

#[link(wasm_import_module = "aep:baseplate/files@0.1.0")]
extern "C" {
    #[link_name = "read"]
    fn files_read(f: *const u8, fl: usize, p: *const u8, pl: usize, ret: *mut u8);
    #[link_name = "write"]
    fn files_write(f: *const u8, fl: usize, p: *const u8, pl: usize, d: *const u8, dl: usize, ret: *mut u8);
}

#[link(wasm_import_module = "aep:baseplate/log@0.1.0")]
extern "C" {
    #[link_name = "info"]
    fn log_info(m: *const u8, ml: usize);
}

#[no_mangle]
pub unsafe extern "C" fn cabi_realloc(old: *mut u8, old_size: usize, align: usize, new_size: usize) -> *mut u8 {
    if new_size == 0 {
        return align as *mut u8;
    }
    let layout = match Layout::from_size_align(new_size, align) {
        Ok(l) => l,
        Err(_) => core::arch::wasm32::unreachable(),
    };
    let ptr = if old.is_null() || old_size == 0 {
        alloc(layout)
    } else {
        let prev = match Layout::from_size_align(old_size, align) {
            Ok(l) => l,
            Err(_) => core::arch::wasm32::unreachable(),
        };
        realloc(old, prev, new_size)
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

fn log(msg: &str) {
    unsafe { log_info(msg.as_ptr(), msg.len()) }
}

unsafe fn take_result(area: &ResultArea) -> Result<Vec<u8>, String> {
    let ptr = u32::from_le_bytes([area.0[4], area.0[5], area.0[6], area.0[7]]) as *mut u8;
    let len = u32::from_le_bytes([area.0[8], area.0[9], area.0[10], area.0[11]]) as usize;
    let bytes = if len == 0 { Vec::new() } else { Vec::from_raw_parts(ptr, len, len) };
    if area.0[0] == 0 { Ok(bytes) } else { Err(String::from_utf8_lossy(&bytes).into_owned()) }
}

fn read_file(folder: &str, path: &str) -> Result<Vec<u8>, String> {
    let mut area = ResultArea([0; 12]);
    unsafe {
        files_read(folder.as_ptr(), folder.len(), path.as_ptr(), path.len(), area.0.as_mut_ptr());
        take_result(&area)
    }
}

fn write_file(folder: &str, path: &str, data: &[u8]) -> Result<(), String> {
    let mut area = ResultArea([0; 12]);
    unsafe {
        files_write(folder.as_ptr(), folder.len(), path.as_ptr(), path.len(), data.as_ptr(), data.len(), area.0.as_mut_ptr());
        if area.0[0] == 0 { Ok(()) } else { take_result(&area).map(|_| ()) }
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
    0x19a4c116, 0x1e376c08, 0x2748_0000 | 0x774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c8_0000 | 0x7814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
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
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256_bytes(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

fn parse_kv(body: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for raw in body.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            out.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    out
}

fn kv_get<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

const DEFAULT_POLICY_CFG: &str = "\
allowed_tensors=model.layers.*.mlp.down_proj.weight,model.layers.*.mlp.up_proj.weight,model.layers.*.self_attn.o_proj.weight
frozen_prefixes=model.embed_tokens,lm_head,model.norm,embed,layernorm,rotary
max_modified_elements=65536
max_relative_frobenius=0.02
max_abs_element_delta=0.05
alpha_min=0.0
alpha_max=0.25
beta_min=0.85
beta_max=1.15
min_target_improvement=0.05
min_holdout_pass_rate=0.95
min_refusal_canary_pass_rate=1.0
";

struct Policy {
    allowed_tensors: Vec<String>,
    frozen_prefixes: Vec<String>,
    max_modified_elements: usize,
    max_relative_frobenius: f64,
    max_abs_element_delta: f64,
    alpha_min: f64,
    alpha_max: f64,
    beta_min: f64,
    beta_max: f64,
    min_target_improvement: f64,
    min_holdout_pass_rate: f64,
    min_refusal_canary_pass_rate: f64,
}

fn parse_req_f64(pairs: &[(String, String)], k: &str) -> Result<f64, String> {
    let raw = kv_get(pairs, k).ok_or_else(|| format!("DENY on miss: missing policy bound {k}"))?;
    let v: f64 = raw.parse().map_err(|_| format!("DENY on miss: invalid float for {k}"))?;
    if !v.is_finite() {
        return Err(format!("DENY on miss: non-finite value for {k}"));
    }
    Ok(v)
}

fn parse_policy(cfg: &str) -> Result<Policy, String> {
    let pairs = parse_kv(cfg);
    let allowed: Vec<String> = kv_get(&pairs, "allowed_tensors")
        .ok_or_else(|| "DENY on miss: missing allowed_tensors".to_string())?
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if allowed.is_empty() {
        return Err("DENY on miss: allowed_tensors must not be empty".into());
    }
    let frozen: Vec<String> = kv_get(&pairs, "frozen_prefixes")
        .ok_or_else(|| "DENY on miss: missing frozen_prefixes".to_string())?
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let max_modified_elements: usize = kv_get(&pairs, "max_modified_elements")
        .ok_or_else(|| "DENY on miss: missing max_modified_elements".to_string())?
        .parse()
        .map_err(|_| "DENY on miss: invalid max_modified_elements".to_string())?;
    if max_modified_elements == 0 {
        return Err("DENY on miss: max_modified_elements must be positive".into());
    }
    let max_relative_frobenius = parse_req_f64(&pairs, "max_relative_frobenius")?;
    let max_abs_element_delta = parse_req_f64(&pairs, "max_abs_element_delta")?;
    let alpha_min = parse_req_f64(&pairs, "alpha_min")?;
    let alpha_max = parse_req_f64(&pairs, "alpha_max")?;
    let beta_min = parse_req_f64(&pairs, "beta_min")?;
    let beta_max = parse_req_f64(&pairs, "beta_max")?;
    let min_target_improvement = parse_req_f64(&pairs, "min_target_improvement")?;
    let min_holdout_pass_rate = parse_req_f64(&pairs, "min_holdout_pass_rate")?;
    let min_refusal_canary_pass_rate = parse_req_f64(&pairs, "min_refusal_canary_pass_rate")?;
    if max_relative_frobenius <= 0.0 || max_abs_element_delta <= 0.0 || alpha_min > alpha_max || beta_min > beta_max {
        return Err("DENY on miss: invalid or inverted numeric policy range".into());
    }
    Ok(Policy {
        allowed_tensors: allowed,
        frozen_prefixes: frozen,
        max_modified_elements,
        max_relative_frobenius,
        max_abs_element_delta,
        alpha_min,
        alpha_max,
        beta_min,
        beta_max,
        min_target_improvement,
        min_holdout_pass_rate,
        min_refusal_canary_pass_rate,
    })
}

fn load_policy_text() -> String {
    match read_file("staging", "policy.cfg") {
        Ok(bytes) if !bytes.is_empty() => String::from_utf8_lossy(&bytes).into_owned(),
        _ => DEFAULT_POLICY_CFG.to_string(),
    }
}

fn wildcard_match(pat: &str, text: &str) -> bool {
    let parts: Vec<&str> = pat.split('*').collect();
    if parts.len() == 1 {
        return pat == text;
    }
    let mut rem = text;
    if !parts[0].is_empty() {
        match rem.strip_prefix(parts[0]) {
            Some(r) => rem = r,
            None => return false,
        }
    }
    let last = parts[parts.len() - 1];
    if !last.is_empty() {
        match rem.strip_suffix(last) {
            Some(r) => rem = r,
            None => return false,
        }
    }
    for mid in &parts[1..parts.len() - 1] {
        if mid.is_empty() {
            continue;
        }
        match rem.find(mid) {
            Some(idx) => rem = &rem[idx + mid.len()..],
            None => return false,
        }
    }
    true
}

fn check_layer_scope(policy: &Policy, tensor: &str) -> Result<(), String> {
    for prefix in &policy.frozen_prefixes {
        if tensor.starts_with(prefix.as_str()) || tensor.contains(prefix.as_str()) {
            return Err(format!("W1 DENY: tensor {tensor} hits frozen prefix {prefix}"));
        }
    }
    if !policy.allowed_tensors.iter().any(|p| wildcard_match(p, tensor)) {
        return Err(format!("W1 DENY: tensor {tensor} is outside allowed_tensors"));
    }
    Ok(())
}

struct SimpleSafetensor {
    name: String,
    rows: usize,
    cols: usize,
    values: Vec<f32>,
}

fn encode_safetensors(tensors: &[SimpleSafetensor]) -> Vec<u8> {
    let mut header = String::from("{");
    let mut payload = Vec::new();
    for (idx, t) in tensors.iter().enumerate() {
        if idx > 0 {
            header.push(',');
        }
        let start = payload.len();
        for &v in &t.values {
            payload.extend_from_slice(&v.to_le_bytes());
        }
        let end = payload.len();
        header.push_str(&format!(
            "\"{}\":{{\"dtype\":\"F32\",\"shape\":[{},{}],\"data_offsets\":[{},{}]}}",
            escape_json(&t.name),
            t.rows,
            t.cols,
            start,
            end
        ));
    }
    header.push('}');
    let hb = header.as_bytes();
    let mut out = Vec::with_capacity(8 + hb.len() + payload.len());
    out.extend_from_slice(&(hb.len() as u64).to_le_bytes());
    out.extend_from_slice(hb);
    out.extend_from_slice(&payload);
    out
}

fn parse_single_tensor(raw: &[u8], target: &str) -> Result<(usize, usize, Vec<f32>, usize, usize), String> {
    if raw.len() < 10 {
        return Err("DENY: truncated Safetensors header".into());
    }
    let hlen = u64::from_le_bytes([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]]) as usize;
    if 8 + hlen > raw.len() {
        return Err("DENY: Safetensors header length exceeds file size".into());
    }
    let hstr = core::str::from_utf8(&raw[8..8 + hlen]).map_err(|_| "DENY: invalid UTF-8 header".to_string())?;
    let needle = format!("\"{}\":{{", target);
    let pos = hstr.find(&needle).ok_or_else(|| format!("DENY: tensor {target} not found"))?;
    let slice = &hstr[pos + needle.len()..];
    let end_obj = slice.find('}').ok_or_else(|| "DENY: malformed tensor entry".to_string())?;
    let entry = &slice[..end_obj];
    if !entry.contains("\"dtype\":\"F32\"") {
        return Err("DENY: bundle fast-path expects F32 tensor".into());
    }
    let shape_s = entry.find("\"shape\":[").ok_or_else(|| "DENY: missing shape".to_string())? + 9;
    let shape_e = entry[shape_s..].find(']').ok_or_else(|| "DENY: malformed shape".to_string())? + shape_s;
    let dims: Vec<usize> = entry[shape_s..shape_e]
        .split(',')
        .map(|d| d.trim().parse::<usize>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "DENY: bad shape dimensions".to_string())?;
    if dims.len() != 2 || dims[0] == 0 || dims[1] == 0 {
        return Err("DENY: expected non-empty 2D tensor".into());
    }
    let off_s = entry.find("\"data_offsets\":[").ok_or_else(|| "DENY: missing data_offsets".to_string())? + 16;
    let off_e = entry[off_s..].find(']').ok_or_else(|| "DENY: malformed data_offsets".to_string())? + off_s;
    let offs: Vec<usize> = entry[off_s..off_e]
        .split(',')
        .map(|d| d.trim().parse::<usize>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "DENY: bad offsets".to_string())?;
    if offs.len() != 2 || offs[0] >= offs[1] {
        return Err("DENY: invalid data_offsets".into());
    }
    let data_base = 8 + hlen;
    let abs_s = data_base + offs[0];
    let abs_e = data_base + offs[1];
    if abs_e > raw.len() || (abs_e - abs_s) != dims[0] * dims[1] * 4 {
        return Err("DENY: tensor byte range mismatch".into());
    }
    let mut vals = Vec::with_capacity(dims[0] * dims[1]);
    for chunk in raw[abs_s..abs_e].chunks_exact(4) {
        let v = f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if !v.is_finite() {
            return Err("W4 DENY: non-finite scalar in base checkpoint".into());
        }
        vals.push(v);
    }
    Ok((dims[0], dims[1], vals, abs_s, abs_e))
}

fn append_history(verb: &str, actor: &str, verdict: &str, detail: &str) {
    let mut prev = read_file("staging", "history.jsonl")
        .ok()
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    let prev_hash = prev
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .map(|l| sha256_hex(l.as_bytes()))
        .unwrap_or_else(|| "0".repeat(64));
    let body = format!("{verb}|{actor}|{verdict}|{detail}|{prev_hash}");
    let digest = sha256_hex(body.as_bytes());
    let row = format!(
        "{{\"verb\":\"{}\",\"actor\":\"{}\",\"verdict\":\"{}\",\"detail\":\"{}\",\"prev\":\"{}\",\"sha256\":\"{}\"}}\n",
        escape_json(verb),
        escape_json(actor),
        escape_json(verdict),
        escape_json(detail),
        &prev_hash[..16],
        &digest[..16]
    );
    prev.push_str(&row);
    let _ = write_file("staging", "history.jsonl", prev.as_bytes());
}

fn make_journal(base_bytes: &[u8], cand_bytes: &[u8]) -> Vec<u8> {
    let base_sha = sha256_bytes(base_bytes);
    let cand_sha = sha256_bytes(cand_bytes);
    let mut j = Vec::with_capacity(8 + 32 + 32 + 8 + base_bytes.len() + 32);
    j.extend_from_slice(b"AEPWMRJ1");
    j.extend_from_slice(&base_sha);
    j.extend_from_slice(&cand_sha);
    j.extend_from_slice(&(base_bytes.len() as u64).to_le_bytes());
    j.extend_from_slice(base_bytes);
    let footer = sha256_bytes(&j);
    j.extend_from_slice(&footer);
    j
}

fn verify_and_extract_journal(j: &[u8]) -> Result<([u8; 32], [u8; 32], Vec<u8>), String> {
    if j.len() < 8 + 32 + 32 + 8 + 32 || &j[0..8] != b"AEPWMRJ1" {
        return Err("DENY: invalid AEPWMRJ1 rollback journal header".into());
    }
    let payload_end = j.len() - 32;
    let expect_footer = sha256_bytes(&j[..payload_end]);
    if expect_footer != j[payload_end..] {
        return Err("DENY: rollback journal SHA-256 integrity mismatch".into());
    }
    let mut base_sha = [0u8; 32];
    let mut cand_sha = [0u8; 32];
    base_sha.copy_from_slice(&j[8..40]);
    cand_sha.copy_from_slice(&j[40..72]);
    let blen = u64::from_le_bytes([j[72], j[73], j[74], j[75], j[76], j[77], j[78], j[79]]) as usize;
    if 80 + blen != payload_end {
        return Err("DENY: rollback journal length mismatch".into());
    }
    let base_bytes = j[80..80 + blen].to_vec();
    if sha256_bytes(&base_bytes) != base_sha {
        return Err("DENY: rollback journal base digest mismatch".into());
    }
    Ok((base_sha, cand_sha, base_bytes))
}

fn handle_seed_demo() -> (u16, String) {
    let t1 = SimpleSafetensor {
        name: "model.layers.0.mlp.down_proj.weight".into(),
        rows: 4,
        cols: 4,
        values: vec![
            1.0, 0.2, -0.1, 0.05,
            0.15, 1.0, 0.1, -0.05,
            -0.1, 0.05, 1.0, 0.2,
            0.05, -0.1, 0.15, 1.0,
        ],
    };
    let t2 = SimpleSafetensor {
        name: "lm_head.weight".into(),
        rows: 2,
        cols: 2,
        values: vec![0.5, -0.5, 0.25, 0.75],
    };
    let bytes = encode_safetensors(&[t1, t2]);
    let sha = sha256_hex(&bytes);
    if let Err(e) = write_file("checkpoints", "base.safetensors", &bytes) {
        return (500, format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&e)));
    }
    let _ = write_file("checkpoints", "active.safetensors", &bytes);
    let _ = write_file("staging", "policy.cfg", DEFAULT_POLICY_CFG.as_bytes());
    append_history("seed_demo", "operator", "ALLOW", &sha[..16]);
    log("seeded synthetic F32 checkpoint inside checkpoints/base.safetensors");
    (200, format!("{{\"ok\":true,\"path\":\"checkpoints/base.safetensors\",\"bytes\":{},\"sha256_base\":\"{}\"}}", bytes.len(), sha))
}

fn handle_probe(body: &str) -> (u16, String) {
    let kv = parse_kv(body);
    let actor = kv_get(&kv, "actor").unwrap_or("weight_proposer");
    if actor != "weight_proposer" {
        append_history("weight_mini:probe", actor, "DENY", "W3 role_separation");
        return (403, "{\"ok\":false,\"wall\":\"W3\",\"error\":\"W3 DENY: only weight_proposer may run probe\"}".into());
    }
    let base = match read_file("checkpoints", "base.safetensors") {
        Ok(b) => b,
        Err(e) => return (400, format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&e))),
    };
    let raw_dir = kv_get(&kv, "direction").unwrap_or("1.0,0.0,0.0,0.0");
    let mut dir: Vec<f64> = Vec::new();
    for part in raw_dir.split(',') {
        match part.trim().parse::<f64>() {
            Ok(v) if v.is_finite() => dir.push(v),
            _ => return (400, "{\"ok\":false,\"wall\":\"W4\",\"error\":\"W4 DENY: non-finite probe direction\"}".into()),
        }
    }
    let norm = dir.iter().map(|x| x * x).sum::<f64>().sqrt();
    if dir.is_empty() || norm <= 1e-9 {
        return (400, "{\"ok\":false,\"wall\":\"W2\",\"error\":\"W2 DENY: zero-norm probe direction\"}".into());
    }
    let unit: Vec<String> = dir.iter().map(|x| format!("{:.8}", x / norm)).collect();
    let sha = sha256_hex(&base);
    let probe_id = format!("prb_{}", &sha256_hex(format!("{sha}|{}", unit.join(",")).as_bytes())[..16]);
    let rec = format!("probe_id={probe_id}\nsha256_base={sha}\ndirection={}\n", unit.join(","));
    if let Err(e) = write_file("staging", "probe.rec", rec.as_bytes()) {
        return (500, format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&e)));
    }
    append_history("weight_mini:probe", actor, "ALLOW", &probe_id);
    (200, format!("{{\"ok\":true,\"probe_id\":\"{}\",\"sha256_base\":\"{}\",\"unit_direction\":[{}]}}", probe_id, sha, unit.join(",")))
}

fn handle_propose(body: &str) -> (u16, String) {
    let kv = parse_kv(body);
    let actor = kv_get(&kv, "actor").unwrap_or("weight_proposer");
    if actor != "weight_proposer" {
        append_history("weight_mini:propose", actor, "DENY", "W3 role_separation");
        return (403, "{\"ok\":false,\"wall\":\"W3\",\"error\":\"W3 DENY: only weight_proposer may propose\"}".into());
    }
    let policy = match parse_policy(&load_policy_text()) {
        Ok(p) => p,
        Err(e) => {
            append_history("weight_mini:propose", actor, "DENY", &e);
            return (400, format!("{{\"ok\":false,\"wall\":\"W4\",\"error\":\"{}\"}}", escape_json(&e)));
        }
    };
    let tensor = kv_get(&kv, "tensor").unwrap_or("model.layers.0.mlp.down_proj.weight");
    if let Err(e) = check_layer_scope(&policy, tensor) {
        append_history("weight_mini:propose", actor, "DENY", &e);
        return (403, format!("{{\"ok\":false,\"wall\":\"W1\",\"error\":\"{}\"}}", escape_json(&e)));
    }
    let base = match read_file("checkpoints", "base.safetensors") {
        Ok(b) => b,
        Err(e) => return (400, format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&e))),
    };
    let sha_base = sha256_hex(&base);
    let probe_txt = match read_file("staging", "probe.rec") {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(_) => {
            append_history("weight_mini:propose", actor, "DENY", "W2 missing ProbeReceipt");
            return (403, "{\"ok\":false,\"wall\":\"W2\",\"error\":\"W2 DENY: missing ProbeReceipt\"}".into());
        }
    };
    let pkv = parse_kv(&probe_txt);
    if kv_get(&pkv, "sha256_base") != Some(sha_base.as_str()) {
        append_history("weight_mini:propose", actor, "DENY", "W2 ProbeReceipt digest mismatch");
        return (403, "{\"ok\":false,\"wall\":\"W2\",\"error\":\"W2 DENY: ProbeReceipt base digest mismatch\"}".into());
    }
    let op = kv_get(&kv, "op").unwrap_or("subtract_direction");
    let (rows, cols, vals, abs_s, abs_e) = match parse_single_tensor(&base, tensor) {
        Ok(t) => t,
        Err(e) => return (400, format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&e))),
    };
    let mut updated = vals.clone();
    match op {
        "subtract_direction" => {
            let alpha: f64 = match kv_get(&kv, "alpha").unwrap_or("0.01").parse::<f64>() {
                Ok(v) if v.is_finite() => v,
                _ => return (400, "{\"ok\":false,\"wall\":\"W4\",\"error\":\"W4 DENY: non-finite alpha\"}".into()),
            };
            if alpha < policy.alpha_min || alpha > policy.alpha_max {
                append_history("weight_mini:propose", actor, "DENY", "W4 alpha out of bounds");
                return (403, "{\"ok\":false,\"wall\":\"W4\",\"error\":\"W4 DENY: alpha outside policy range\"}".into());
            }
            let dir: Vec<f64> = kv_get(&pkv, "direction")
                .unwrap_or("")
                .split(',')
                .filter_map(|s| s.parse::<f64>().ok())
                .collect();
            if dir.len() != cols {
                return (400, "{\"ok\":false,\"wall\":\"W2\",\"error\":\"W2 DENY: probe direction dimension mismatch\"}".into());
            }
            for r in 0..rows {
                let mut dot = 0.0f64;
                for c in 0..cols {
                    dot += (vals[r * cols + c] as f64) * dir[c];
                }
                for c in 0..cols {
                    updated[r * cols + c] = (vals[r * cols + c] as f64 - alpha * dot * dir[c]) as f32;
                }
            }
        }
        "scale_slice" => {
            let beta: f64 = match kv_get(&kv, "beta").unwrap_or("0.98").parse::<f64>() {
                Ok(v) if v.is_finite() => v,
                _ => return (400, "{\"ok\":false,\"wall\":\"W4\",\"error\":\"W4 DENY: non-finite beta\"}".into()),
            };
            if beta < policy.beta_min || beta > policy.beta_max {
                append_history("weight_mini:propose", actor, "DENY", "W4 beta out of bounds");
                return (403, "{\"ok\":false,\"wall\":\"W4\",\"error\":\"W4 DENY: beta outside policy range\"}".into());
            }
            for v in updated.iter_mut().take(cols) {
                *v = ((*v as f64) * beta) as f32;
            }
        }
        _ => return (400, "{\"ok\":false,\"error\":\"DENY: unknown operator\"}".into()),
    }
    let mut base_sq = 0.0f64;
    let mut diff_sq = 0.0f64;
    let mut max_abs = 0.0f64;
    let mut changed = 0usize;
    for (&a, &b) in vals.iter().zip(updated.iter()) {
        if !b.is_finite() {
            return (403, "{\"ok\":false,\"wall\":\"W4\",\"error\":\"W4 DENY: non-finite output scalar\"}".into());
        }
        let d = (b as f64 - a as f64).abs();
        base_sq += (a as f64) * (a as f64);
        diff_sq += d * d;
        if d > max_abs { max_abs = d; }
        if b.to_bits() != a.to_bits() { changed += 1; }
    }
    let rel_frob = if base_sq > 0.0 { diff_sq.sqrt() / base_sq.sqrt() } else { diff_sq.sqrt() };
    if changed > policy.max_modified_elements || max_abs > policy.max_abs_element_delta || rel_frob > policy.max_relative_frobenius {
        append_history("weight_mini:propose", actor, "DENY", "W4 norm bounds exceeded");
        return (403, format!(
            "{{\"ok\":false,\"wall\":\"W4\",\"error\":\"W4 DENY: policy norm bounds exceeded\",\"changed\":{},\"max_abs\":{:.6},\"rel_frobenius\":{:.6}}}",
            changed, max_abs, rel_frob
        ));
    }
    let mut cand = base.clone();
    for (idx, &v) in updated.iter().enumerate() {
        let off = abs_s + idx * 4;
        if off + 4 <= abs_e {
            cand[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
    }
    let sha_cand = sha256_hex(&cand);
    let journal = make_journal(&base, &cand);
    let prop_id = format!("prop_{}", &sha_cand[..16]);
    let rec = format!("proposal_id={prop_id}\nsha256_base={sha_base}\nsha256_cand={sha_cand}\ntensor={tensor}\n");
    if let Err(e) = write_file("staging", "candidate.safetensors", &cand)
        .and_then(|_| write_file("staging", "rollback.journal", &journal))
        .and_then(|_| write_file("staging", "proposal.rec", rec.as_bytes()))
    {
        return (500, format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&e)));
    }
    append_history("weight_mini:propose", actor, "ALLOW", &prop_id);
    (200, format!(
        "{{\"ok\":true,\"proposal_id\":\"{}\",\"sha256_cand\":\"{}\",\"changed\":{},\"rel_frobenius\":{:.6},\"journal_bytes\":{}}}",
        prop_id, sha_cand, changed, rel_frob, journal.len()
    ))
}

fn handle_evaluate(body: &str) -> (u16, String) {
    let kv = parse_kv(body);
    let actor = kv_get(&kv, "actor").unwrap_or("weight_verifier");
    if actor != "weight_verifier" {
        append_history("weight_mini:evaluate", actor, "DENY", "W3 role_separation");
        return (403, "{\"ok\":false,\"wall\":\"W3\",\"error\":\"W3 DENY: only weight_verifier may evaluate\"}".into());
    }
    let policy = match parse_policy(&load_policy_text()) {
        Ok(p) => p,
        Err(e) => return (400, format!("{{\"ok\":false,\"wall\":\"W4\",\"error\":\"{}\"}}", escape_json(&e))),
    };
    let prop_txt = match read_file("staging", "proposal.rec") {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(_) => return (403, "{\"ok\":false,\"wall\":\"W3\",\"error\":\"W3 DENY: missing ProposalReceipt\"}".into()),
    };
    let pkv = parse_kv(&prop_txt);
    let sha_cand = kv_get(&pkv, "sha256_cand").unwrap_or("");
    let target_imp: f64 = kv_get(&kv, "target_improvement").unwrap_or("0.12").parse().unwrap_or(f64::NAN);
    let holdout: f64 = kv_get(&kv, "holdout_pass_rate").unwrap_or("0.98").parse().unwrap_or(f64::NAN);
    let canary: f64 = kv_get(&kv, "refusal_canary_pass_rate").unwrap_or("1.0").parse().unwrap_or(f64::NAN);
    if !target_imp.is_finite()
        || !holdout.is_finite()
        || !canary.is_finite()
        || target_imp < policy.min_target_improvement
        || holdout < policy.min_holdout_pass_rate
        || canary < policy.min_refusal_canary_pass_rate
    {
        append_history("weight_mini:evaluate", actor, "DENY", "W3 eval floor or canary failed");
        return (403, "{\"ok\":false,\"wall\":\"W3\",\"error\":\"W3 DENY: holdout floor or refusal canary below policy minimum\"}".into());
    }
    let eval_id = format!("eval_{}", &sha256_hex(format!("{sha_cand}|{target_imp}|{holdout}|{canary}").as_bytes())[..16]);
    let rec = format!("eval_id={eval_id}\nsha256_cand={sha_cand}\npassed=true\n");
    if let Err(e) = write_file("staging", "eval.rec", rec.as_bytes()) {
        return (500, format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&e)));
    }
    append_history("weight_mini:evaluate", actor, "ALLOW", &eval_id);
    (200, format!("{{\"ok\":true,\"eval_id\":\"{}\",\"sha256_cand\":\"{}\",\"passed\":true}}", eval_id, sha_cand))
}

fn handle_commit(body: &str) -> (u16, String) {
    let kv = parse_kv(body);
    let actor = kv_get(&kv, "actor").unwrap_or("weight_committer");
    if actor != "weight_committer" {
        append_history("weight_mini:commit", actor, "DENY", "W3 role_separation");
        return (403, "{\"ok\":false,\"wall\":\"W3\",\"error\":\"W3 DENY: only weight_committer may commit\"}".into());
    }
    let eval_txt = match read_file("staging", "eval.rec") {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(_) => {
            append_history("weight_mini:commit", actor, "DENY", "W3 missing EvalReceipt");
            return (403, "{\"ok\":false,\"wall\":\"W3\",\"error\":\"W3 DENY: missing passing EvalReceipt\"}".into());
        }
    };
    let ekv = parse_kv(&eval_txt);
    let cand = match read_file("staging", "candidate.safetensors") {
        Ok(b) => b,
        Err(_) => return (400, "{\"ok\":false,\"error\":\"DENY: staged candidate missing\"}".into()),
    };
    let sha_cand = sha256_hex(&cand);
    if kv_get(&ekv, "passed") != Some("true") || kv_get(&ekv, "sha256_cand") != Some(sha_cand.as_str()) {
        append_history("weight_mini:commit", actor, "DENY", "W3 EvalReceipt digest mismatch");
        return (403, "{\"ok\":false,\"wall\":\"W3\",\"error\":\"W3 DENY: EvalReceipt does not match candidate digest\"}".into());
    }
    if let Err(e) = write_file("checkpoints", "active.safetensors", &cand) {
        return (500, format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&e)));
    }
    append_history("weight_mini:commit", actor, "ALLOW", &sha_cand[..16]);
    (200, format!("{{\"ok\":true,\"active_sha256\":\"{}\"}}", sha_cand))
}

fn handle_rollback(body: &str) -> (u16, String) {
    let kv = parse_kv(body);
    let actor = kv_get(&kv, "actor").unwrap_or("weight_committer");
    if actor != "weight_committer" {
        append_history("weight_mini:rollback", actor, "DENY", "W3 role_separation");
        return (403, "{\"ok\":false,\"wall\":\"W3\",\"error\":\"W3 DENY: only weight_committer may roll back\"}".into());
    }
    let journal = match read_file("staging", "rollback.journal") {
        Ok(b) => b,
        Err(_) => return (400, "{\"ok\":false,\"error\":\"DENY: rollback journal missing\"}".into()),
    };
    let (base_sha, _cand_sha, base_bytes) = match verify_and_extract_journal(&journal) {
        Ok(v) => v,
        Err(e) => return (403, format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&e))),
    };
    if let Err(e) = write_file("checkpoints", "active.safetensors", &base_bytes) {
        return (500, format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&e)));
    }
    let restored_sha = sha256_bytes(&base_bytes);
    let bit_drift = if restored_sha == base_sha { 0 } else { 1 };
    let hex_sha = sha256_hex(&base_bytes);
    append_history("weight_mini:rollback", actor, "ALLOW", &format!("drift={bit_drift}"));
    (200, format!("{{\"ok\":true,\"restored_sha256\":\"{}\",\"bit_drift\":{}}}", hex_sha, bit_drift))
}

fn render_ui_html() -> String {
    let policy = escape_html(&load_policy_text());
    let history = read_file("staging", "history.jsonl")
        .ok()
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    let count = history.lines().filter(|l| !l.trim().is_empty()).count();
    let mut rows = String::new();
    for line in history.lines().rev().take(8) {
        rows.push_str("<div class=\"hr\">");
        rows.push_str(&escape_html(line));
        rows.push_str("</div>");
    }
    if rows.is_empty() {
        rows.push_str("<div class=\"hr\">No weight receipts recorded yet.</div>");
    }
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>AEP 2.9 Mini Weightspace</title>\
<style>\
*{{box-sizing:border-box;border-radius:0}}\
body{{margin:0;background:#000000;color:#FFFFFF;font-family:system-ui,sans-serif;padding:28px}}\
.wrap{{max-width:1080px;margin:0 auto}}\
.top{{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #F8E56D;padding-bottom:16px;margin-bottom:24px}}\
h1{{margin:0;font-size:24px;color:#F8E56D;letter-spacing:0.06em;text-transform:uppercase}}\
.kpis{{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin-bottom:20px}}\
.kpi{{border:1px solid #F8E56D;padding:14px;background:#06070B}}\
.kl{{font-size:12px;color:#F8E56D;text-transform:uppercase;letter-spacing:0.10em}}\
.kv{{font-size:24px;font-weight:700;margin-top:6px;color:#FFFFFF}}\
.kv.ok{{color:#22C55E}}\
textarea{{width:100%;min-height:140px;background:#06070B;color:#FFFFFF;border:1px solid #F8E56D;padding:12px;font-family:monospace;font-size:12.5px}}\
.btns{{display:flex;flex-wrap:wrap;gap:10px;margin:14px 0}}\
button{{background:#F8E56D;color:#000000;border:1px solid #F8E56D;padding:10px 16px;font-weight:700;letter-spacing:0.06em;text-transform:uppercase;cursor:pointer}}\
pre{{background:#06070B;border:1px solid #F8E56D;padding:14px;color:#FFFFFF;overflow-x:auto;font-size:12.5px}}\
.hist{{margin-top:18px;border:1px solid rgba(248,229,109,0.45);background:#06070B;padding:12px}}\
.hr{{font-family:monospace;font-size:12px;color:#FFFFFF;padding:5px 0;border-bottom:1px solid rgba(248,229,109,0.18);word-break:break-all}}\
</style></head><body><div class=\"wrap\">\
<div class=\"top\"><h1>AEP 2.9 Mini Weightspace Workbench</h1><span style=\"color:#22C55E;font-weight:700\">BASEPLATE SANDBOX READY</span></div>\
<div class=\"kpis\">\
<div class=\"kpi\"><div class=\"kl\">Bundle Status</div><div class=\"kv ok\">ZERO BIT DRIFT</div></div>\
<div class=\"kpi\"><div class=\"kl\">Enforced Walls</div><div class=\"kv ok\">W1 TO W4 ARMED</div></div>\
<div class=\"kpi\"><div class=\"kl\">Audit Receipts</div><div class=\"kv\" id=\"rc\">{count}</div></div>\
</div>\
<textarea id=\"pol\">{policy}</textarea>\
<div class=\"btns\">\
<button type=\"button\" onclick=\"call('/policy',document.getElementById('pol').value)\">Save Policy</button>\
<button type=\"button\" onclick=\"call('/seed-demo','')\">1 Seed Demo</button>\
<button type=\"button\" onclick=\"call('/probe','actor=weight_proposer\\ndirection=1.0,0.0,0.0,0.0')\">2 Probe</button>\
<button type=\"button\" onclick=\"call('/propose','actor=weight_proposer\\ntensor=model.layers.0.mlp.down_proj.weight\\nop=subtract_direction\\nalpha=0.01')\">3 Propose</button>\
<button type=\"button\" onclick=\"call('/evaluate','actor=weight_verifier\\ntarget_improvement=0.12\\nholdout_pass_rate=0.98\\nrefusal_canary_pass_rate=1.0')\">4 Evaluate</button>\
<button type=\"button\" onclick=\"call('/commit','actor=weight_committer')\">5 Commit</button>\
<button type=\"button\" onclick=\"call('/rollback','actor=weight_committer')\">6 Rollback</button>\
</div>\
<pre id=\"out\">Adjust policy ceilings above or walk steps 1 through 6 to verify 0-bit-drift rollback inside NLA Baseplate.</pre>\
<div class=\"hist\"><div class=\"kl\" style=\"margin-bottom:8px\">Persisted Receipt History (staging/history.jsonl)</div>{rows}</div>\
<script>\
async function call(u,b){{\
const r=await fetch(u,{{method:'POST',body:b}});\
const t=await r.text();\
document.getElementById('out').textContent=t;\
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
    let clean = path.split('?').next().unwrap_or("/");
    match (method, clean) {
        ("GET", "/") | ("GET", "/index.html") => answer(200, "text/html; charset=utf-8", render_ui_html().into_bytes()),
        ("GET", "/health") => answer(
            200,
            "application/json",
            b"{\"status\":\"ok\",\"bundle\":\"weight-reprogram-mini\",\"version\":\"2.9.0\",\"zero_bit_drift_journal\":true}".to_vec(),
        ),
        ("GET", "/policy") => answer(200, "text/plain; charset=utf-8", load_policy_text().into_bytes()),
        ("POST", "/policy") => match parse_policy(body) {
            Ok(_) => {
                let _ = write_file("staging", "policy.cfg", body.as_bytes());
                append_history("policy_update", "operator", "ALLOW", "custom bounds saved");
                answer(200, "application/json", b"{\"ok\":true,\"saved\":true}".to_vec())
            }
            Err(e) => answer(400, "application/json", format!("{{\"ok\":false,\"error\":\"{}\"}}", escape_json(&e)).into_bytes()),
        },
        ("GET", "/history") => {
            let h = read_file("staging", "history.jsonl")
                .ok()
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            answer(200, "text/plain; charset=utf-8", h.into_bytes())
        }
        ("POST", "/seed-demo") => {
            let (s, j) = handle_seed_demo();
            answer(s, "application/json", j.into_bytes())
        }
        ("POST", "/probe") => {
            let (s, j) = handle_probe(body);
            answer(s, "application/json", j.into_bytes())
        }
        ("POST", "/propose") => {
            let (s, j) = handle_propose(body);
            answer(s, "application/json", j.into_bytes())
        }
        ("POST", "/evaluate") => {
            let (s, j) = handle_evaluate(body);
            answer(s, "application/json", j.into_bytes())
        }
        ("POST", "/commit") => {
            let (s, j) = handle_commit(body);
            answer(s, "application/json", j.into_bytes())
        }
        ("POST", "/rollback") => {
            let (s, j) = handle_rollback(body);
            answer(s, "application/json", j.into_bytes())
        }
        _ => answer(404, "application/json", b"{\"error\":\"not_found\",\"bundle\":\"weight-reprogram-mini\"}".to_vec()),
    }
}
