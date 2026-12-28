//! Pure-Rust FIPS 180-4 SHA-256 canonical topology digest and clean-room identifier checks.

use crate::schema::{VGraphError, VisualTopology, FORBIDDEN_RAW_WASI_PREFIXES};

/// Return true if a token matches a canonical 8-4-4-4-12 hexadecimal UUID pattern.
pub fn is_opaque_uuid_token(token: &str) -> bool {
    let bytes = token.trim().as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        let is_dash = matches!(idx, 8 | 13 | 18 | 23);
        if is_dash {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

const PROHIBITED_UNIT_SCOPE: &str = concat!("@_u", "nit");
const PROHIBITED_UNIT_REPO: &str = concat!("samuelm", "timbo/unit");
const PROHIBITED_UNIT_DOMAIN_A: &str = concat!("unit", ".land");
const PROHIBITED_UNIT_DOMAIN_B: &str = concat!("unit", ".software");
const PROHIBITED_BUNDLE_TOKEN: &str = concat!("bundle", "spec");
const PROHIBITED_START_TOKEN: &str = concat!("start", "unit");

/// Validate a clean-room topology identifier or reference token.
pub fn validate_cleanroom_identifier(token: &str, line: usize) -> Result<(), VGraphError> {
    let trimmed = token.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with('@')
        || lower.contains(PROHIBITED_UNIT_SCOPE)
        || lower.contains(PROHIBITED_UNIT_REPO)
        || lower.contains(PROHIBITED_UNIT_DOMAIN_A)
        || lower.contains(PROHIBITED_UNIT_DOMAIN_B)
    {
        return Err(VGraphError::CleanRoomViolation {
            line,
            token: trimmed.to_string(),
            reason: "external scoped package references are forbidden in clean-room AEP topologies",
        });
    }
    if lower.ends_with(".unit")
        || lower.contains(".unit.")
        || lower.contains(PROHIBITED_BUNDLE_TOKEN)
        || lower.contains(PROHIBITED_START_TOKEN)
    {
        return Err(VGraphError::CleanRoomViolation {
            line,
            token: trimmed.to_string(),
            reason: "external visual bundle schema or runtime mutator token is forbidden",
        });
    }
    for part in trimmed.split(|c: char| !c.is_ascii_alphanumeric() && c != '-') {
        if is_opaque_uuid_token(part) {
            return Err(VGraphError::CleanRoomViolation {
                line,
                token: part.to_string(),
                reason:
                    "opaque primitive UUID identifiers are forbidden in clean-room AEP topologies",
            });
        }
    }
    Ok(())
}

/// Scan raw Visual GAP source text against the clean-room identifier firewall.
pub fn scan_cleanroom_source(input: &str) -> Result<(), VGraphError> {
    for (idx, line) in input.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains(PROHIBITED_BUNDLE_TOKEN)
            || lower.contains(PROHIBITED_START_TOKEN)
            || lower.contains(PROHIBITED_UNIT_SCOPE)
            || lower.contains(PROHIBITED_UNIT_REPO)
            || lower.contains(PROHIBITED_UNIT_DOMAIN_A)
            || lower.contains(PROHIBITED_UNIT_DOMAIN_B)
        {
            return Err(VGraphError::CleanRoomViolation {
                line: line_no,
                token: trimmed.chars().take(64).collect(),
                reason: "prohibited external visual graph token detected",
            });
        }
        for tok in trimmed.split(|c: char| c.is_whitespace() || c == '|' || c == '=' || c == ',') {
            if !tok.is_empty() && is_opaque_uuid_token(tok) {
                return Err(VGraphError::CleanRoomViolation {
                    line: line_no,
                    token: tok.to_string(),
                    reason: "opaque primitive UUID token detected in topology source",
                });
            }
        }
    }
    Ok(())
}

/// Enforce prohibited raw host WASI interface prefix rules on a nodelet WIT import list.
pub fn check_node_wasi_sandbox_imports(
    node_id: &str,
    wit_imports: &[String],
) -> Result<(), VGraphError> {
    for raw_iface in wit_imports {
        let normalized = raw_iface.trim().to_ascii_lowercase();
        for &banned_prefix in FORBIDDEN_RAW_WASI_PREFIXES {
            if normalized.starts_with(banned_prefix) {
                return Err(VGraphError::ForbiddenWasiImport {
                    node_id: node_id.to_string(),
                    interface: raw_iface.clone(),
                });
            }
        }
    }
    Ok(())
}

/// Pure-Rust zero-unsafe FIPS 180-4 SHA-256 digest returning 32 raw bytes.
pub fn vgraph_sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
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
                .wrapping_add(K[i])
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

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        let bytes = word.to_be_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&bytes);
    }
    out
}

/// Compute a deterministic, declaration-order-invariant 32-byte SHA-256 digest over a topology.
pub fn canonical_topology_digest_bytes(topology: &VisualTopology) -> [u8; 32] {
    use std::fmt::Write as _;

    let estimated = 256 + topology.nodes.len() * 192 + topology.edges.len() * 96;
    let mut buf = String::with_capacity(estimated);
    let _ = writeln!(
        buf,
        "{}|{}|{}|{}",
        topology.header.schema_id,
        topology.header.kind,
        topology.header.topology_id,
        topology.header.version
    );

    let mut boundary_order: Vec<usize> = (0..topology.boundaries.len()).collect();
    boundary_order.sort_unstable_by(|&a, &b| {
        let ba = &topology.boundaries[a];
        let bb = &topology.boundaries[b];
        (&ba.source_node, ba.authority, &ba.scope).cmp(&(&bb.source_node, bb.authority, &bb.scope))
    });
    for idx in boundary_order {
        let b = &topology.boundaries[idx];
        let _ = write!(
            buf,
            "B:{}:{}:{}",
            b.source_node,
            b.authority.wire_label(),
            b.scope
        );
        if let Some(cap) = b.max_spend_micro_usd {
            let _ = write!(buf, ":{cap}");
        }
        if !b.allowed_consumers.is_empty() {
            for consumer in &b.allowed_consumers {
                let _ = write!(buf, "|allow:{consumer}");
            }
        }
        buf.push('\n');
    }

    for (m_name, def) in &topology.macros {
        let _ = writeln!(buf, "M:{m_name}:depth={}", def.max_expansion_depth);
        let mut exp_in: Vec<usize> = (0..def.exposed_inputs.len()).collect();
        exp_in
            .sort_unstable_by(|&a, &b| def.exposed_inputs[a].name.cmp(&def.exposed_inputs[b].name));
        for p_idx in exp_in {
            let p = &def.exposed_inputs[p_idx];
            let _ = writeln!(
                buf,
                "MI:{m_name}:{}:{}:{}:{}:{}",
                p.name,
                p.data_type.wire_label(),
                p.mode.wire_label(),
                p.taint.wire_label(),
                p.authority.wire_label()
            );
        }
        let mut exp_out: Vec<usize> = (0..def.exposed_outputs.len()).collect();
        exp_out.sort_unstable_by(|&a, &b| {
            def.exposed_outputs[a]
                .name
                .cmp(&def.exposed_outputs[b].name)
        });
        for p_idx in exp_out {
            let p = &def.exposed_outputs[p_idx];
            let _ = writeln!(
                buf,
                "MO:{m_name}:{}:{}:{}:{}:{}",
                p.name,
                p.data_type.wire_label(),
                p.mode.wire_label(),
                p.taint.wire_label(),
                p.authority.wire_label()
            );
        }
        let mut mn_order: Vec<usize> = (0..def.nodes.len()).collect();
        mn_order.sort_unstable_by(|&a, &b| def.nodes[a].id.cmp(&def.nodes[b].id));
        for n_idx in mn_order {
            let n = &def.nodes[n_idx];
            let _ = write!(buf, "MN:{m_name}:{}:{}", n.id, n.kind.wire_label());
            if let Some(ref c) = n.component_ref {
                let _ = write!(buf, ":comp={c}");
            }
            if let Some(ref m) = n.macro_name {
                let _ = write!(buf, ":macro={m}");
            }
            if let Some(fuel) = n.budget.fuel_limit {
                let _ = write!(buf, ":fuel={fuel}");
            }
            if let Some(iter) = n.budget.max_iterations {
                let _ = write!(buf, ":iter={iter}");
            }
            if let Some(spend) = n.budget.spend_cap_micro_usd {
                let _ = write!(buf, ":spend={spend}");
            }
            if let Some(ref bind) = n.capability_binding {
                let _ = write!(buf, ":bind={bind}");
            }
            if !n.interface.wit_imports.is_empty() {
                let mut sorted_wit: Vec<&str> =
                    n.interface.wit_imports.iter().map(String::as_str).collect();
                sorted_wit.sort_unstable();
                for wit in sorted_wit {
                    let _ = write!(buf, "|wit:{wit}");
                }
            }
            let mut in_order: Vec<usize> = (0..n.interface.inputs.len()).collect();
            in_order.sort_unstable_by(|&a, &b| {
                n.interface.inputs[a].name.cmp(&n.interface.inputs[b].name)
            });
            for p_idx in in_order {
                let p = &n.interface.inputs[p_idx];
                let _ = write!(
                    buf,
                    "|in:{}:{}:{}:{}:{}",
                    p.name,
                    p.data_type.wire_label(),
                    p.mode.wire_label(),
                    p.taint.wire_label(),
                    p.authority.wire_label()
                );
            }
            let mut out_order: Vec<usize> = (0..n.interface.outputs.len()).collect();
            out_order.sort_unstable_by(|&a, &b| {
                n.interface.outputs[a]
                    .name
                    .cmp(&n.interface.outputs[b].name)
            });
            for p_idx in out_order {
                let p = &n.interface.outputs[p_idx];
                let _ = write!(
                    buf,
                    "|out:{}:{}:{}:{}:{}",
                    p.name,
                    p.data_type.wire_label(),
                    p.mode.wire_label(),
                    p.taint.wire_label(),
                    p.authority.wire_label()
                );
            }
            let mut req_order: Vec<usize> = (0..n.interface.required_authorities.len()).collect();
            req_order.sort_unstable_by(|&a, &b| {
                n.interface.required_authorities[a].cmp(&n.interface.required_authorities[b])
            });
            for r_idx in req_order {
                let _ = write!(
                    buf,
                    "|req:{}",
                    n.interface.required_authorities[r_idx].wire_label()
                );
            }
            buf.push('\n');
        }
        let mut me_order: Vec<usize> = (0..def.edges.len()).collect();
        me_order.sort_unstable_by(|&a, &b| def.edges[a].id.cmp(&def.edges[b].id));
        for e_idx in me_order {
            let e = &def.edges[e_idx];
            let _ = write!(
                buf,
                "ME:{m_name}:{}:{}.{}->{}.{}",
                e.id, e.source.node, e.source.pin, e.target.node, e.target.pin
            );
            if e.meta.linear_capability {
                buf.push_str(":linear");
            }
            if let Some(ref lease) = e.meta.capability_lease_id {
                let _ = write!(buf, ":lease={lease}");
            }
            if let Some(ref label) = e.meta.policy_label {
                let _ = write!(buf, ":pol={label}");
            }
            if e.meta.raw_http {
                buf.push_str(":raw_http");
            }
            buf.push('\n');
        }
    }

    let mut node_order: Vec<usize> = (0..topology.nodes.len()).collect();
    node_order.sort_unstable_by(|&a, &b| topology.nodes[a].id.cmp(&topology.nodes[b].id));
    for idx in node_order {
        let n = &topology.nodes[idx];
        let _ = write!(buf, "N:{}:{}", n.id, n.kind.wire_label());
        if let Some(ref c) = n.component_ref {
            let _ = write!(buf, ":comp={c}");
        }
        if let Some(fuel) = n.budget.fuel_limit {
            let _ = write!(buf, ":fuel={fuel}");
        }
        if let Some(iter) = n.budget.max_iterations {
            let _ = write!(buf, ":iter={iter}");
        }
        if let Some(spend) = n.budget.spend_cap_micro_usd {
            let _ = write!(buf, ":spend={spend}");
        }
        if let Some(ref bind) = n.capability_binding {
            let _ = write!(buf, ":bind={bind}");
        }
        if !n.interface.wit_imports.is_empty() {
            let mut sorted_wit: Vec<&str> =
                n.interface.wit_imports.iter().map(String::as_str).collect();
            sorted_wit.sort_unstable();
            for wit in sorted_wit {
                let _ = write!(buf, "|wit:{wit}");
            }
        }
        let mut in_order: Vec<usize> = (0..n.interface.inputs.len()).collect();
        in_order
            .sort_unstable_by(|&a, &b| n.interface.inputs[a].name.cmp(&n.interface.inputs[b].name));
        for p_idx in in_order {
            let p = &n.interface.inputs[p_idx];
            let _ = write!(
                buf,
                "|in:{}:{}:{}:{}:{}",
                p.name,
                p.data_type.wire_label(),
                p.mode.wire_label(),
                p.taint.wire_label(),
                p.authority.wire_label()
            );
        }
        let mut out_order: Vec<usize> = (0..n.interface.outputs.len()).collect();
        out_order.sort_unstable_by(|&a, &b| {
            n.interface.outputs[a]
                .name
                .cmp(&n.interface.outputs[b].name)
        });
        for p_idx in out_order {
            let p = &n.interface.outputs[p_idx];
            let _ = write!(
                buf,
                "|out:{}:{}:{}:{}:{}",
                p.name,
                p.data_type.wire_label(),
                p.mode.wire_label(),
                p.taint.wire_label(),
                p.authority.wire_label()
            );
        }
        let mut req_order: Vec<usize> = (0..n.interface.required_authorities.len()).collect();
        req_order.sort_unstable_by(|&a, &b| {
            n.interface.required_authorities[a].cmp(&n.interface.required_authorities[b])
        });
        for r_idx in req_order {
            let _ = write!(
                buf,
                "|req:{}",
                n.interface.required_authorities[r_idx].wire_label()
            );
        }
        buf.push('\n');
    }

    let mut edge_order: Vec<usize> = (0..topology.edges.len()).collect();
    edge_order.sort_unstable_by(|&a, &b| topology.edges[a].id.cmp(&topology.edges[b].id));
    for idx in edge_order {
        let e = &topology.edges[idx];
        let _ = write!(
            buf,
            "E:{}:{}.{}->{}.{}",
            e.id, e.source.node, e.source.pin, e.target.node, e.target.pin
        );
        if e.meta.linear_capability {
            buf.push_str(":linear");
        }
        if let Some(ref lease) = e.meta.capability_lease_id {
            let _ = write!(buf, ":lease={lease}");
        }
        if let Some(ref label) = e.meta.policy_label {
            let _ = write!(buf, ":pol={label}");
        }
        buf.push('\n');
    }

    vgraph_sha256_bytes(buf.as_bytes())
}

/// Compute a deterministic, declaration-order-invariant lowercase SHA-256 hex digest over a topology.
pub fn canonical_topology_digest(topology: &VisualTopology) -> String {
    let raw = canonical_topology_digest_bytes(topology);
    let mut out = String::with_capacity(64);
    for byte in raw {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
