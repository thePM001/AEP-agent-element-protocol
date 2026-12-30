//! Pure-Rust zero-unsafe FIPS 180-4 SHA-256 digest and Visual GAP canonical
//! topology encoding helpers matching `packages/gap-vgraph/src/digest.rs`.

use crate::{
    cmp_utf8_bytes, decode_str, decode_str_list, decode_var_nat, encode_str, encode_str_list,
    encode_var_nat, insert_sorted_dedup_by, sort_dedup_by, CodecError, CANONICAL_FORMAT_VERSION,
    VGRAPH_CANONICAL_MAGIC,
};
use std::cmp::Ordering;

/// Pure-Rust zero-unsafe FIPS 180-4 SHA-256 digest returning 32 raw bytes.
///
/// Matches `gap-vgraph/src/digest.rs` `vgraph_sha256_bytes` bit-for-bit.
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K50: u32 = 0x2740_0000 + 0x0008_0000 + 0x774c;
    #[rustfmt::skip]
    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
        0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
        0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
        0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
        0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
        0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
        0x19a4_c116, 0x1e37_6c08, K50,         0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
        0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut offset = 0usize;
    while offset + 64 <= padded.len() {
        let mut w = [0u32; 64];
        let mut i = 0usize;
        while i < 16 {
            let b0 = padded[offset + i * 4];
            let b1 = padded[offset + i * 4 + 1];
            let b2 = padded[offset + i * 4 + 2];
            let b3 = padded[offset + i * 4 + 3];
            w[i] = u32::from_be_bytes([b0, b1, b2, b3]);
            i += 1;
        }
        while i < 64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
            i += 1;
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        let mut r = 0usize;
        while r < 64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[r])
                .wrapping_add(w[r]);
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
            r += 1;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
        offset += 64;
    }

    let mut out = [0u8; 32];
    let mut j = 0usize;
    while j < 8 {
        let bytes = h[j].to_be_bytes();
        out[j * 4] = bytes[0];
        out[j * 4 + 1] = bytes[1];
        out[j * 4 + 2] = bytes[2];
        out[j * 4 + 3] = bytes[3];
        j += 1;
    }
    out
}

/// Pure-Rust lowercase hexadecimal SHA-256 digest string.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    let digest = sha256_bytes(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0F) as usize] as char);
    }
    out
}

/// Extractable Visual GAP boundary summary matching `gap-vgraph/src/digest.rs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VGraphBoundarySummary {
    pub source_node: String,
    pub authority: String,
    pub scope: String,
    pub max_spend_micro_usd: Option<u64>,
    pub allowed_consumers: Vec<String>,
}

/// Extractable Visual GAP node summary matching `gap-vgraph/src/digest.rs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VGraphNodeSummary {
    pub id: String,
    pub kind: String,
    pub component_ref: Option<String>,
    pub fuel_limit: Option<u64>,
    pub max_iterations: Option<u64>,
    pub spend_cap_micro_usd: Option<u64>,
    pub capability_binding: Option<String>,
    pub wit_imports: Vec<String>,
    pub input_pins: Vec<String>,
    pub output_pins: Vec<String>,
    pub required_authorities: Vec<String>,
}

/// Extractable Visual GAP edge summary matching `gap-vgraph/src/digest.rs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VGraphEdgeSummary {
    pub id: String,
    pub source_node: String,
    pub source_pin: String,
    pub target_node: String,
    pub target_pin: String,
    pub linear_capability: bool,
    pub capability_lease_id: Option<String>,
    pub policy_label: Option<String>,
}

/// Extractable Visual GAP canonical topology record matching `gap-vgraph/src/digest.rs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VGraphCanonicalTopology {
    pub schema_id: String,
    pub kind: String,
    pub topology_id: String,
    pub version: String,
    pub boundaries: Vec<VGraphBoundarySummary>,
    pub nodes: Vec<VGraphNodeSummary>,
    pub edges: Vec<VGraphEdgeSummary>,
}

fn cmp_vgraph_boundary(a: &VGraphBoundarySummary, b: &VGraphBoundarySummary) -> Ordering {
    match cmp_utf8_bytes(&a.source_node, &b.source_node) {
        Ordering::Equal => match cmp_utf8_bytes(&a.authority, &b.authority) {
            Ordering::Equal => cmp_utf8_bytes(&a.scope, &b.scope),
            ord => ord,
        },
        ord => ord,
    }
}

fn cmp_vgraph_node(a: &VGraphNodeSummary, b: &VGraphNodeSummary) -> Ordering {
    cmp_utf8_bytes(&a.id, &b.id)
}

fn cmp_vgraph_edge(a: &VGraphEdgeSummary, b: &VGraphEdgeSummary) -> Ordering {
    cmp_utf8_bytes(&a.id, &b.id)
}

/// Canonicalize a `VGraphCanonicalTopology` into declaration-order-invariant sorted form
/// matching `packages/gap-vgraph/src/digest.rs`.
#[must_use]
pub fn canonicalize_vgraph_topology(topo: &VGraphCanonicalTopology) -> VGraphCanonicalTopology {
    let mut boundaries = Vec::with_capacity(topo.boundaries.len());
    for b in &topo.boundaries {
        let mut norm = b.clone();
        norm.allowed_consumers = sort_dedup_by(&b.allowed_consumers, |x, y| cmp_utf8_bytes(x, y));
        insert_sorted_dedup_by(&mut boundaries, norm, cmp_vgraph_boundary);
    }

    let mut nodes = Vec::with_capacity(topo.nodes.len());
    for n in &topo.nodes {
        let norm = VGraphNodeSummary {
            id: n.id.clone(),
            kind: n.kind.clone(),
            component_ref: n.component_ref.clone(),
            fuel_limit: n.fuel_limit,
            max_iterations: n.max_iterations,
            spend_cap_micro_usd: n.spend_cap_micro_usd,
            capability_binding: n.capability_binding.clone(),
            wit_imports: sort_dedup_by(&n.wit_imports, |x, y| cmp_utf8_bytes(x, y)),
            input_pins: sort_dedup_by(&n.input_pins, |x, y| cmp_utf8_bytes(x, y)),
            output_pins: sort_dedup_by(&n.output_pins, |x, y| cmp_utf8_bytes(x, y)),
            required_authorities: sort_dedup_by(&n.required_authorities, |x, y| {
                cmp_utf8_bytes(x, y)
            }),
        };
        insert_sorted_dedup_by(&mut nodes, norm, cmp_vgraph_node);
    }

    let edges = sort_dedup_by(&topo.edges, cmp_vgraph_edge);

    VGraphCanonicalTopology {
        schema_id: topo.schema_id.clone(),
        kind: topo.kind.clone(),
        topology_id: topo.topology_id.clone(),
        version: topo.version.clone(),
        boundaries,
        nodes,
        edges,
    }
}

/// Emit canonical line-oriented topology bytes matching the header, `B:`, `N:` and `E:`
/// preimage format hashed in `packages/gap-vgraph/src/digest.rs`.
#[must_use]
pub fn encode_vgraph_canonical_lines(topo: &VGraphCanonicalTopology) -> Vec<u8> {
    let canon = canonicalize_vgraph_topology(topo);
    let mut buf = String::new();
    buf.push_str(&canon.schema_id);
    buf.push('|');
    buf.push_str(&canon.kind);
    buf.push('|');
    buf.push_str(&canon.topology_id);
    buf.push('|');
    buf.push_str(&canon.version);
    buf.push('\n');

    for b in &canon.boundaries {
        buf.push_str("B:");
        buf.push_str(&b.source_node);
        buf.push(':');
        buf.push_str(&b.authority);
        buf.push(':');
        buf.push_str(&b.scope);
        if let Some(cap) = b.max_spend_micro_usd {
            buf.push(':');
            buf.push_str(&cap.to_string());
        }
        for consumer in &b.allowed_consumers {
            buf.push_str("|allow:");
            buf.push_str(consumer);
        }
        buf.push('\n');
    }

    for n in &canon.nodes {
        buf.push_str("N:");
        buf.push_str(&n.id);
        buf.push(':');
        buf.push_str(&n.kind);
        if let Some(ref c) = n.component_ref {
            buf.push_str(":comp=");
            buf.push_str(c);
        }
        if let Some(fuel) = n.fuel_limit {
            buf.push_str(":fuel=");
            buf.push_str(&fuel.to_string());
        }
        if let Some(iter) = n.max_iterations {
            buf.push_str(":iter=");
            buf.push_str(&iter.to_string());
        }
        if let Some(spend) = n.spend_cap_micro_usd {
            buf.push_str(":spend=");
            buf.push_str(&spend.to_string());
        }
        if let Some(ref bind) = n.capability_binding {
            buf.push_str(":bind=");
            buf.push_str(bind);
        }
        for wit in &n.wit_imports {
            buf.push_str("|wit:");
            buf.push_str(wit);
        }
        for pin in &n.input_pins {
            buf.push_str("|in:");
            buf.push_str(pin);
        }
        for pin in &n.output_pins {
            buf.push_str("|out:");
            buf.push_str(pin);
        }
        for req in &n.required_authorities {
            buf.push_str("|req:");
            buf.push_str(req);
        }
        buf.push('\n');
    }

    for e in &canon.edges {
        buf.push_str("E:");
        buf.push_str(&e.id);
        buf.push(':');
        buf.push_str(&e.source_node);
        buf.push('.');
        buf.push_str(&e.source_pin);
        buf.push_str("->");
        buf.push_str(&e.target_node);
        buf.push('.');
        buf.push_str(&e.target_pin);
        if e.linear_capability {
            buf.push_str(":linear");
        }
        if let Some(ref lease) = e.capability_lease_id {
            buf.push_str(":lease=");
            buf.push_str(lease);
        }
        if let Some(ref label) = e.policy_label {
            buf.push_str(":pol=");
            buf.push_str(label);
        }
        buf.push('\n');
    }

    buf.into_bytes()
}

/// Deterministically sanitize a raw string into a lowercase Visual GAP topology identifier.
#[must_use]
pub fn sanitize_vgraph_identifier(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        String::from("unit")
    } else {
        trimmed.to_string()
    }
}

/// Return true when a `.gap` source text declares the Visual GAP schema header
/// (`schema_id: <expected_schema_id>`) within its first 16 lines.
#[must_use]
pub fn is_visual_gap_header(source: &str, expected_schema_id: &str) -> bool {
    let trimmed = source.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return false;
    }
    for line in trimmed.lines().take(16) {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("schema_id:") {
            if rest.trim() == expected_schema_id {
                return true;
            }
        }
    }
    false
}

fn encode_opt_str(val: Option<&str>, out: &mut Vec<u8>) {
    match val {
        None => out.push(0),
        Some(s) => {
            out.push(1);
            encode_str(s, out);
        }
    }
}

fn decode_opt_str(input: &[u8]) -> Result<(Option<String>, &[u8]), CodecError> {
    let (&tag, rest) = input.split_first().ok_or(CodecError::TruncatedInput)?;
    match tag {
        0 => Ok((None, rest)),
        1 => {
            let (s, tail) = decode_str(rest)?;
            Ok((Some(s), tail))
        }
        _ => Err(CodecError::InvalidBoolTag),
    }
}

fn encode_opt_u64(val: Option<u64>, out: &mut Vec<u8>) {
    match val {
        None => out.push(0),
        Some(n) => {
            out.push(1);
            encode_var_nat(n, out);
        }
    }
}

fn decode_opt_u64(input: &[u8]) -> Result<(Option<u64>, &[u8]), CodecError> {
    let (&tag, rest) = input.split_first().ok_or(CodecError::TruncatedInput)?;
    match tag {
        0 => Ok((None, rest)),
        1 => {
            let (n, tail) = decode_var_nat(rest)?;
            Ok((Some(n), tail))
        }
        _ => Err(CodecError::InvalidBoolTag),
    }
}

/// Encode a `VGraphCanonicalTopology` into a deterministic self-delimiting binary payload.
#[must_use]
pub fn encode_vgraph_canonical(topo: &VGraphCanonicalTopology) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&VGRAPH_CANONICAL_MAGIC);
    out.push(CANONICAL_FORMAT_VERSION);
    encode_str(&topo.schema_id, &mut out);
    encode_str(&topo.kind, &mut out);
    encode_str(&topo.topology_id, &mut out);
    encode_str(&topo.version, &mut out);

    encode_var_nat(topo.boundaries.len() as u64, &mut out);
    for b in &topo.boundaries {
        encode_str(&b.source_node, &mut out);
        encode_str(&b.authority, &mut out);
        encode_str(&b.scope, &mut out);
        encode_opt_u64(b.max_spend_micro_usd, &mut out);
        encode_str_list(&b.allowed_consumers, &mut out);
    }

    encode_var_nat(topo.nodes.len() as u64, &mut out);
    for n in &topo.nodes {
        encode_str(&n.id, &mut out);
        encode_str(&n.kind, &mut out);
        encode_opt_str(n.component_ref.as_deref(), &mut out);
        encode_opt_u64(n.fuel_limit, &mut out);
        encode_opt_u64(n.max_iterations, &mut out);
        encode_opt_u64(n.spend_cap_micro_usd, &mut out);
        encode_opt_str(n.capability_binding.as_deref(), &mut out);
        encode_str_list(&n.wit_imports, &mut out);
        encode_str_list(&n.input_pins, &mut out);
        encode_str_list(&n.output_pins, &mut out);
        encode_str_list(&n.required_authorities, &mut out);
    }

    encode_var_nat(topo.edges.len() as u64, &mut out);
    for e in &topo.edges {
        encode_str(&e.id, &mut out);
        encode_str(&e.source_node, &mut out);
        encode_str(&e.source_pin, &mut out);
        encode_str(&e.target_node, &mut out);
        encode_str(&e.target_pin, &mut out);
        out.push(u8::from(e.linear_capability));
        encode_opt_str(e.capability_lease_id.as_deref(), &mut out);
        encode_opt_str(e.policy_label.as_deref(), &mut out);
    }

    out
}

/// Decode a `VGraphCanonicalTopology` from bytes produced by `encode_vgraph_canonical`.
pub fn decode_vgraph_canonical(bytes: &[u8]) -> Result<VGraphCanonicalTopology, CodecError> {
    if bytes.len() < 5 {
        return Err(CodecError::TruncatedInput);
    }
    if bytes[0..4] != VGRAPH_CANONICAL_MAGIC {
        return Err(CodecError::InvalidMagic);
    }
    if bytes[4] != CANONICAL_FORMAT_VERSION {
        return Err(CodecError::UnsupportedFormatVersion);
    }
    let (schema_id, rest) = decode_str(&bytes[5..])?;
    let (kind, rest) = decode_str(rest)?;
    let (topology_id, rest) = decode_str(rest)?;
    let (version, rest) = decode_str(rest)?;

    let (b_cnt_u64, mut rest) = decode_var_nat(rest)?;
    let b_cnt = usize::try_from(b_cnt_u64).map_err(|_| CodecError::IntegerOverflow)?;
    let mut boundaries = Vec::with_capacity(b_cnt.min(512));
    for _ in 0..b_cnt {
        let (source_node, r) = decode_str(rest)?;
        let (authority, r) = decode_str(r)?;
        let (scope, r) = decode_str(r)?;
        let (max_spend_micro_usd, r) = decode_opt_u64(r)?;
        let (allowed_consumers, r) = decode_str_list(r)?;
        boundaries.push(VGraphBoundarySummary {
            source_node,
            authority,
            scope,
            max_spend_micro_usd,
            allowed_consumers,
        });
        rest = r;
    }

    let (n_cnt_u64, mut rest) = decode_var_nat(rest)?;
    let n_cnt = usize::try_from(n_cnt_u64).map_err(|_| CodecError::IntegerOverflow)?;
    let mut nodes = Vec::with_capacity(n_cnt.min(512));
    for _ in 0..n_cnt {
        let (id, r) = decode_str(rest)?;
        let (kind_s, r) = decode_str(r)?;
        let (component_ref, r) = decode_opt_str(r)?;
        let (fuel_limit, r) = decode_opt_u64(r)?;
        let (max_iterations, r) = decode_opt_u64(r)?;
        let (spend_cap_micro_usd, r) = decode_opt_u64(r)?;
        let (capability_binding, r) = decode_opt_str(r)?;
        let (wit_imports, r) = decode_str_list(r)?;
        let (input_pins, r) = decode_str_list(r)?;
        let (output_pins, r) = decode_str_list(r)?;
        let (required_authorities, r) = decode_str_list(r)?;
        nodes.push(VGraphNodeSummary {
            id,
            kind: kind_s,
            component_ref,
            fuel_limit,
            max_iterations,
            spend_cap_micro_usd,
            capability_binding,
            wit_imports,
            input_pins,
            output_pins,
            required_authorities,
        });
        rest = r;
    }

    let (e_cnt_u64, mut rest) = decode_var_nat(rest)?;
    let e_cnt = usize::try_from(e_cnt_u64).map_err(|_| CodecError::IntegerOverflow)?;
    let mut edges = Vec::with_capacity(e_cnt.min(512));
    for _ in 0..e_cnt {
        let (id, r) = decode_str(rest)?;
        let (source_node, r) = decode_str(r)?;
        let (source_pin, r) = decode_str(r)?;
        let (target_node, r) = decode_str(r)?;
        let (target_pin, r) = decode_str(r)?;
        let (&lin_byte, r) = r.split_first().ok_or(CodecError::TruncatedInput)?;
        let linear_capability = match lin_byte {
            0 => false,
            1 => true,
            _ => return Err(CodecError::InvalidBoolTag),
        };
        let (capability_lease_id, r) = decode_opt_str(r)?;
        let (policy_label, r) = decode_opt_str(r)?;
        edges.push(VGraphEdgeSummary {
            id,
            source_node,
            source_pin,
            target_node,
            target_pin,
            linear_capability,
            capability_lease_id,
            policy_label,
        });
        rest = r;
    }

    if !rest.is_empty() {
        return Err(CodecError::TrailingBytes);
    }

    Ok(VGraphCanonicalTopology {
        schema_id,
        kind,
        topology_id,
        version,
        boundaries,
        nodes,
        edges,
    })
}

/// Compute lowercase SHA-256 hex digest over canonical Visual GAP topology lines.
#[must_use]
pub fn canonical_vgraph_digest_hex(topo: &VGraphCanonicalTopology) -> String {
    let lines = encode_vgraph_canonical_lines(topo);
    sha256_hex(&lines)
}
