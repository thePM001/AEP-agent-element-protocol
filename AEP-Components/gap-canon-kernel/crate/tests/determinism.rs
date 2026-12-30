#![forbid(unsafe_code)]

//! Cross-format YAML-versus-JSON determinism tests, property-based canonical
//! round-trip tests, meet-semilattice composition law tests, Visual GAP canonical
//! topology tests and executable negative control under `AEP29_LEAN_004_FAULT=1`.

use gap_canon_kernel::{
    ast_equiv, canonical_policy_digest_hex, canonical_vgraph_digest_hex, canonicalize_ast,
    canonicalize_vgraph_topology, compose_policies, decode_canonical, decode_vgraph_canonical,
    encode_canonical, encode_vgraph_canonical, policy_allows, sha256_hex, ActionKind,
    AgentPermission, CodecError, CompositionKind, GapPolicyAst, PolicyAttr, PolicyRequest,
    Stability, VGraphBoundarySummary, VGraphCanonicalTopology, VGraphEdgeSummary,
    VGraphNodeSummary, MAX_WEIGHT_MICROS,
};

/// Minimal deterministic PRNG (SplitMix64) for zero-dependency property tests.
struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() % (upper as u64)) as usize
    }

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        if slice.len() <= 1 {
            return;
        }
        let mut i = slice.len() - 1;
        while i > 0 {
            let j = self.next_usize(i + 1);
            slice.swap(i, j);
            i -= 1;
        }
    }
}

/// Self-contained deterministic flat YAML policy fixture parser (zero external deps).
fn parse_fixture_yaml(src: &str) -> Result<GapPolicyAst, String> {
    let mut ast = empty_policy();
    for raw in src.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(format!("yaml fixture line missing colon: {line}"));
        };
        apply_fixture_kv(&mut ast, k.trim(), trim_quotes(v.trim()))?;
    }
    Ok(ast)
}

/// Self-contained deterministic flat JSON policy fixture parser (zero external deps).
fn parse_fixture_json(src: &str) -> Result<GapPolicyAst, String> {
    let trimmed = src.trim();
    let inner = trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or_else(|| String::from("json fixture must be object"))?;
    let mut ast = empty_policy();
    for entry in inner.split(',') {
        let pair = entry.trim();
        if pair.is_empty() {
            continue;
        }
        let Some((k, v)) = pair.split_once(':') else {
            return Err(format!("json fixture pair missing colon: {pair}"));
        };
        apply_fixture_kv(&mut ast, trim_quotes(k.trim()), trim_quotes(v.trim()))?;
    }
    Ok(ast)
}

fn trim_quotes(raw: &str) -> &str {
    raw.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(raw)
}

fn empty_policy() -> GapPolicyAst {
    GapPolicyAst {
        schema_version: 13,
        address_domains: Vec::new(),
        address_ids: Vec::new(),
        guards: Vec::new(),
        action_kind: ActionKind::Template,
        composition_kind: CompositionKind::Atomic,
        weight_micros: MAX_WEIGHT_MICROS,
        enabled: true,
        stability: Stability::Stable,
        required_wraps: Vec::new(),
        allowed_permissions: Vec::new(),
        hard_invariants: Vec::new(),
        denied_actions: Vec::new(),
        attributes: Vec::new(),
    }
}

fn apply_fixture_kv(ast: &mut GapPolicyAst, key: &str, val: &str) -> Result<(), String> {
    match key {
        "schema_version" => {
            ast.schema_version = val
                .parse::<u16>()
                .map_err(|_| format!("bad schema_version: {val}"))?;
        }
        "domain" => ast.address_domains.push(val.to_string()),
        "id" => ast.address_ids.push(val.to_string()),
        "guard" => ast.guards.push(val.to_string()),
        "action_kind" => {
            ast.action_kind = ActionKind::from_label(val).map_err(|e| e.to_string())?;
        }
        "composition_kind" => {
            ast.composition_kind = CompositionKind::from_label(val).map_err(|e| e.to_string())?;
        }
        "weight_micros" => {
            ast.weight_micros = val
                .parse::<u32>()
                .map_err(|_| format!("bad weight_micros: {val}"))?;
        }
        "enabled" => {
            ast.enabled = val == "true";
        }
        "stability" => {
            ast.stability = Stability::from_label(val).map_err(|e| e.to_string())?;
        }
        "wraps" => {
            for item in val.split(';').filter(|s| !s.is_empty()) {
                ast.required_wraps.push(item.to_string());
            }
        }
        "permissions" => {
            for item in val.split(';').filter(|s| !s.is_empty()) {
                let Some((agent, act)) = item.split_once('/') else {
                    return Err(format!("bad permission entry: {item}"));
                };
                ast.allowed_permissions.push(AgentPermission {
                    agent_id: agent.to_string(),
                    action: act.to_string(),
                });
            }
        }
        "invariants" => {
            for item in val.split(';').filter(|s| !s.is_empty()) {
                ast.hard_invariants.push(item.to_string());
            }
        }
        "denied" => {
            for item in val.split(';').filter(|s| !s.is_empty()) {
                ast.denied_actions.push(item.to_string());
            }
        }
        other => {
            ast.attributes.push(PolicyAttr {
                key: other.to_string(),
                value: val.to_string(),
            });
        }
    }
    Ok(())
}

fn random_policy(rng: &mut SplitMix64) -> GapPolicyAst {
    const DOMAINS: [&str; 4] = [
        "com.example.finance",
        "com.example.ops",
        "aep.reference.security",
        "aep.reference.governance",
    ];
    const IDS: [&str; 4] = ["pay.v1", "audit.v2", "deploy.v1", "scan.v3"];
    const GUARDS: [&str; 3] = ["true", "wrap == \"finance\"", "risk_score < 50"];
    const WRAPS: [&str; 4] = ["finance", "governance", "security", "deploy"];
    const AGENTS: [&str; 3] = ["agent-a", "agent-b", "agent-c"];
    const ACTIONS: [&str; 4] = [
        "finance.pay",
        "finance.refund",
        "ops.deploy",
        "security.scan",
    ];
    const INVS: [&str; 4] = [
        "no_pii",
        "human_approved",
        "rollback_ready",
        "evidence_verified",
    ];
    const KEYS: [&str; 5] = [
        "metadata.provenance",
        "metadata.version",
        "metadata.aep_version",
        "action.content",
        "extensions.aep.lrp_id",
    ];
    const VALS: [&str; 4] = ["2.9.0", "1.0.0", "system.seed", "enforce"];

    let domain_count = 1 + rng.next_usize(3);
    let mut address_domains = Vec::with_capacity(domain_count);
    for _ in 0..domain_count {
        address_domains.push(DOMAINS[rng.next_usize(DOMAINS.len())].to_string());
    }

    let id_count = 1 + rng.next_usize(3);
    let mut address_ids = Vec::with_capacity(id_count);
    for _ in 0..id_count {
        address_ids.push(IDS[rng.next_usize(IDS.len())].to_string());
    }

    let guard_count = rng.next_usize(3);
    let mut guards = Vec::with_capacity(guard_count);
    for _ in 0..guard_count {
        guards.push(GUARDS[rng.next_usize(GUARDS.len())].to_string());
    }

    let wrap_count = rng.next_usize(3);
    let mut required_wraps = Vec::with_capacity(wrap_count);
    for _ in 0..wrap_count {
        required_wraps.push(WRAPS[rng.next_usize(WRAPS.len())].to_string());
    }

    let perm_count = rng.next_usize(6);
    let mut allowed_permissions = Vec::with_capacity(perm_count);
    for _ in 0..perm_count {
        allowed_permissions.push(AgentPermission {
            agent_id: AGENTS[rng.next_usize(AGENTS.len())].to_string(),
            action: ACTIONS[rng.next_usize(ACTIONS.len())].to_string(),
        });
    }

    let inv_count = rng.next_usize(4);
    let mut hard_invariants = Vec::with_capacity(inv_count);
    for _ in 0..inv_count {
        hard_invariants.push(INVS[rng.next_usize(INVS.len())].to_string());
    }

    let deny_count = rng.next_usize(3);
    let mut denied_actions = Vec::with_capacity(deny_count);
    for _ in 0..deny_count {
        denied_actions.push(ACTIONS[rng.next_usize(ACTIONS.len())].to_string());
    }

    let attr_count = rng.next_usize(5);
    let mut attributes = Vec::with_capacity(attr_count);
    for _ in 0..attr_count {
        attributes.push(PolicyAttr {
            key: KEYS[rng.next_usize(KEYS.len())].to_string(),
            value: VALS[rng.next_usize(VALS.len())].to_string(),
        });
    }

    let action_kind = match rng.next_usize(5) {
        0 => ActionKind::Template,
        1 => ActionKind::Structured,
        2 => ActionKind::Code,
        3 => ActionKind::Reference,
        _ => ActionKind::Pipeline,
    };
    let composition_kind = match rng.next_usize(6) {
        0 => CompositionKind::Atomic,
        1 => CompositionKind::Sequence,
        2 => CompositionKind::Conditional,
        3 => CompositionKind::Loop,
        4 => CompositionKind::Parallel,
        _ => CompositionKind::Abstraction,
    };
    let stability = match rng.next_usize(4) {
        0 => Stability::Experimental,
        1 => Stability::Beta,
        2 => Stability::Stable,
        _ => Stability::Deprecated,
    };

    GapPolicyAst {
        schema_version: 13,
        address_domains,
        address_ids,
        guards,
        action_kind,
        composition_kind,
        weight_micros: (rng.next_u64() % (u64::from(MAX_WEIGHT_MICROS) + 1)) as u32,
        enabled: (rng.next_u64() & 1) == 1,
        stability,
        required_wraps,
        allowed_permissions,
        hard_invariants,
        denied_actions,
        attributes,
    }
}

fn shuffle_ast(ast: &GapPolicyAst, rng: &mut SplitMix64) -> GapPolicyAst {
    let mut out = ast.clone();
    rng.shuffle(&mut out.address_domains);
    rng.shuffle(&mut out.address_ids);
    rng.shuffle(&mut out.guards);
    rng.shuffle(&mut out.required_wraps);
    rng.shuffle(&mut out.allowed_permissions);
    rng.shuffle(&mut out.hard_invariants);
    rng.shuffle(&mut out.denied_actions);
    rng.shuffle(&mut out.attributes);
    out
}

#[test]
fn cross_format_yaml_versus_json_produces_bit_identical_canonical_bytes() -> Result<(), String> {
    let yaml_src = "\
schema_version: 13
domain: com.example.finance
id: pay.v1
guard: \"true\"
action_kind: template
composition_kind: atomic
weight_micros: 1000000
enabled: true
stability: stable
wraps: finance;audit;finance
permissions: agent-b/finance.audit;agent-a/finance.pay;agent-a/finance.pay
invariants: rollback_ready;no_pii;no_pii
denied: finance.delete;finance.purge
metadata.version: 1.2.0
metadata.provenance: system.seed
extensions.aep.lrp_id: gdpr
";

    let json_src = r#"{
      "extensions.aep.lrp_id": "gdpr",
      "metadata.provenance": "system.seed",
      "metadata.version": "1.2.0",
      "denied": "finance.purge;finance.delete",
      "invariants": "no_pii;rollback_ready",
      "permissions": "agent-a/finance.pay;agent-b/finance.audit",
      "wraps": "audit;finance",
      "stability": "stable",
      "enabled": "true",
      "weight_micros": "1000000",
      "composition_kind": "atomic",
      "action_kind": "template",
      "guard": "true",
      "id": "pay.v1",
      "domain": "com.example.finance",
      "schema_version": "13"
    }"#;

    let yaml_ast = parse_fixture_yaml(yaml_src)?;
    let json_ast = parse_fixture_json(json_src)?;

    assert!(ast_equiv(&yaml_ast, &json_ast));
    let yaml_canon = canonicalize_ast(&yaml_ast);
    let json_canon = canonicalize_ast(&json_ast);
    assert_eq!(yaml_canon, json_canon);

    let yaml_bytes = encode_canonical(&yaml_canon);
    let json_bytes = encode_canonical(&json_canon);
    assert_eq!(yaml_bytes, json_bytes);
    assert_eq!(sha256_hex(&yaml_bytes), sha256_hex(&json_bytes));
    assert_eq!(decode_canonical(&yaml_bytes), Ok(yaml_canon));
    Ok(())
}

#[test]
fn property_based_determinism_and_roundtrip_injectivity_across_512_asts() {
    let mut rng = SplitMix64::new(0xA392_4004_1337_0001);
    for _ in 0..512 {
        let ast = random_policy(&mut rng);
        let shuffled = shuffle_ast(&ast, &mut rng);

        assert!(ast_equiv(&ast, &shuffled));
        let c_a = canonicalize_ast(&ast);
        let c_b = canonicalize_ast(&shuffled);
        assert_eq!(c_a, c_b);

        let bytes_a = encode_canonical(&c_a);
        let bytes_b = encode_canonical(&c_b);
        assert_eq!(bytes_a, bytes_b);

        // Round-trip injectivity holds on both canonicalized and uncanonicalized ASTs.
        assert_eq!(decode_canonical(&bytes_a), Ok(c_a.clone()));
        let raw_bytes = encode_canonical(&ast);
        assert_eq!(decode_canonical(&raw_bytes), Ok(ast));

        // Truncated or corrupted payloads are refused deterministically.
        if let Some(truncated) = bytes_a.get(..bytes_a.len().saturating_sub(1)) {
            assert!(decode_canonical(truncated).is_err());
        }
        let mut with_trailer = bytes_a.clone();
        with_trailer.push(0x00);
        assert_eq!(
            decode_canonical(&with_trailer),
            Err(CodecError::TrailingBytes)
        );
    }
}

#[test]
fn meet_semilattice_compose_policies_is_monotonic_assoc_comm_and_idempotent() {
    let mut rng = SplitMix64::new(0xA392_4004_9988_7766);
    let agents = ["agent-a", "agent-b", "agent-c"];
    let actions = [
        "finance.pay",
        "finance.refund",
        "ops.deploy",
        "security.scan",
    ];

    for _ in 0..160 {
        let p1 = random_policy(&mut rng);
        let p2 = random_policy(&mut rng);
        let p3 = random_policy(&mut rng);

        // Associativity.
        let left_assoc = compose_policies(&compose_policies(&p1, &p2), &p3);
        let right_assoc = compose_policies(&p1, &compose_policies(&p2, &p3));
        assert_eq!(left_assoc, right_assoc);
        assert_eq!(
            encode_canonical(&left_assoc),
            encode_canonical(&right_assoc)
        );

        // Canonical commutativity.
        let c12 = compose_policies(&p1, &p2);
        let c21 = compose_policies(&p2, &p1);
        assert_eq!(c12, c21);
        assert_eq!(encode_canonical(&c12), encode_canonical(&c21));

        // Idempotence.
        let c11 = compose_policies(&p1, &p1);
        assert_eq!(c11, canonicalize_ast(&p1));
        assert_eq!(compose_policies(&c11, &c11), c11);

        // Monotonicity and exact conjunction across requests.
        for agent in agents {
            for action in actions {
                let req = PolicyRequest {
                    agent_id: agent.to_string(),
                    action: action.to_string(),
                    wraps: vec![String::from("finance"), String::from("security")],
                    satisfied_invariants: vec![
                        String::from("no_pii"),
                        String::from("human_approved"),
                    ],
                };
                let allows_comp = policy_allows(&c12, &req);
                let allows_1 = policy_allows(&p1, &req);
                let allows_2 = policy_allows(&p2, &req);
                assert_eq!(allows_comp, allows_1 && allows_2);
                if allows_comp {
                    assert!(allows_1);
                    assert!(allows_2);
                }
            }
        }
    }
}

#[test]
fn vgraph_canonical_topology_encoding_is_declaration_order_invariant() {
    let topo_a = VGraphCanonicalTopology {
        schema_id: String::from("gap.aep.vgraph.v1"),
        kind: String::from("aep.visual.topology"),
        topology_id: String::from("demo-topo"),
        version: String::from("1.0.0"),
        boundaries: vec![
            VGraphBoundarySummary {
                source_node: String::from("n2"),
                authority: String::from("net_egress"),
                scope: String::from("https://api.example"),
                max_spend_micro_usd: Some(500),
                allowed_consumers: vec![String::from("c2"), String::from("c1")],
            },
            VGraphBoundarySummary {
                source_node: String::from("n1"),
                authority: String::from("fs_read"),
                scope: String::from("/data"),
                max_spend_micro_usd: None,
                allowed_consumers: vec![],
            },
        ],
        nodes: vec![
            VGraphNodeSummary {
                id: String::from("n2"),
                kind: String::from("boundary_sink"),
                component_ref: None,
                fuel_limit: Some(100_000),
                max_iterations: None,
                spend_cap_micro_usd: None,
                capability_binding: None,
                wit_imports: vec![String::from("aep:log"), String::from("aep:admit")],
                input_pins: vec![String::from("in_b"), String::from("in_a")],
                output_pins: vec![],
                required_authorities: vec![String::from("net_egress")],
            },
            VGraphNodeSummary {
                id: String::from("n1"),
                kind: String::from("leaf_nodelet"),
                component_ref: Some(String::from("gap:step")),
                fuel_limit: Some(250_000),
                max_iterations: None,
                spend_cap_micro_usd: None,
                capability_binding: None,
                wit_imports: vec![],
                input_pins: vec![],
                output_pins: vec![String::from("out")],
                required_authorities: vec![],
            },
        ],
        edges: vec![
            VGraphEdgeSummary {
                id: String::from("e2"),
                source_node: String::from("n1"),
                source_pin: String::from("out"),
                target_node: String::from("n2"),
                target_pin: String::from("in_b"),
                linear_capability: true,
                capability_lease_id: None,
                policy_label: Some(String::from("strict")),
            },
            VGraphEdgeSummary {
                id: String::from("e1"),
                source_node: String::from("n1"),
                source_pin: String::from("out"),
                target_node: String::from("n2"),
                target_pin: String::from("in_a"),
                linear_capability: false,
                capability_lease_id: None,
                policy_label: None,
            },
        ],
    };

    let mut topo_b = topo_a.clone();
    topo_b.boundaries.reverse();
    topo_b.boundaries[1].allowed_consumers.reverse();
    topo_b.nodes.reverse();
    topo_b.nodes[1].wit_imports.reverse();
    topo_b.nodes[1].input_pins.reverse();
    topo_b.edges.reverse();

    assert_eq!(
        canonical_vgraph_digest_hex(&topo_a),
        canonical_vgraph_digest_hex(&topo_b)
    );
    let canon_a = canonicalize_vgraph_topology(&topo_a);
    let canon_b = canonicalize_vgraph_topology(&topo_b);
    let bin_a = encode_vgraph_canonical(&canon_a);
    let bin_b = encode_vgraph_canonical(&canon_b);
    assert_eq!(bin_a, bin_b);
    assert_eq!(decode_vgraph_canonical(&bin_a), Ok(canon_a));
    assert!(decode_vgraph_canonical(&bin_a[..bin_a.len() - 1]).is_err());
}

#[test]
fn canonical_policy_digest_is_permutation_and_commutativity_invariant() {
    let mut rng = SplitMix64::new(0xC0DE_4004_1234_5678);
    for _ in 0..64 {
        let p1 = random_policy(&mut rng);
        let p1_shuf = shuffle_ast(&p1, &mut rng);
        let p2 = random_policy(&mut rng);
        assert_eq!(
            canonical_policy_digest_hex(&p1),
            canonical_policy_digest_hex(&p1_shuf)
        );
        assert_eq!(
            canonical_policy_digest_hex(&compose_policies(&p1, &p2)),
            canonical_policy_digest_hex(&compose_policies(&p2, &p1))
        );
    }
}

/// Executable negative control gated strictly on `AEP29_LEAN_004_FAULT=1`.
///
/// Under clean runs this confirms canonical sorting produces bit-identical bytes
/// across shuffled YAML/JSON ASTs and meet composition enforces strict intersection.
/// Under `AEP29_LEAN_004_FAULT=1` it disables canonical sorting in the serialization
/// step and flips policy composition to union semantics, proving both determinism
/// and monotonicity assertions fail deterministically.
#[test]
fn negative_control_gap_canon_determinism_and_monotonicity() {
    let fault_active = std::env::var("AEP29_LEAN_004_FAULT")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);

    let mut ast_a = empty_policy();
    ast_a.address_domains.push(String::from("com.example.ops"));
    ast_a.address_ids.push(String::from("gate.v1"));
    ast_a.attributes.push(PolicyAttr {
        key: String::from("zeta"),
        value: String::from("2"),
    });
    ast_a.attributes.push(PolicyAttr {
        key: String::from("alpha"),
        value: String::from("1"),
    });
    ast_a.allowed_permissions.push(AgentPermission {
        agent_id: String::from("agent-a"),
        action: String::from("ops.read"),
    });

    let mut ast_b = ast_a.clone();
    ast_b.attributes.reverse();

    let mut policy_2 = empty_policy();
    policy_2
        .address_domains
        .push(String::from("com.example.ops"));
    policy_2.address_ids.push(String::from("gate.v2"));
    policy_2.allowed_permissions.push(AgentPermission {
        agent_id: String::from("agent-b"),
        action: String::from("ops.write"),
    });

    let req_only_a = PolicyRequest {
        agent_id: String::from("agent-a"),
        action: String::from("ops.read"),
        wraps: vec![],
        satisfied_invariants: vec![],
    };

    if !fault_active {
        let bytes_a = encode_canonical(&canonicalize_ast(&ast_a));
        let bytes_b = encode_canonical(&canonicalize_ast(&ast_b));
        assert_eq!(
            bytes_a, bytes_b,
            "canonical sorting must yield identical bytes"
        );

        let composed = compose_policies(&ast_a, &policy_2);
        assert!(
            !policy_allows(&composed, &req_only_a),
            "meet composition must deny request not allowed by policy_2"
        );
        return;
    }

    // Sabotage 1: bypass canonicalize_ast sorting before encode_canonical.
    let unsort_a = encode_canonical(&ast_a);
    let unsort_b = encode_canonical(&ast_b);

    // Sabotage 2: flip compose_policies permission intersection into union semantics.
    let mut union_composed = compose_policies(&ast_a, &policy_2);
    union_composed.allowed_permissions = ast_a
        .allowed_permissions
        .iter()
        .chain(policy_2.allowed_permissions.iter())
        .cloned()
        .collect();
    let union_allows_ungranted = policy_allows(&union_composed, &req_only_a)
        && !(policy_allows(&ast_a, &req_only_a) && policy_allows(&policy_2, &req_only_a));

    assert!(
        unsort_a == unsort_b && !union_allows_ungranted,
        "AEP29_LEAN_004_FAULT=1 negative control caught sorting bypass (bytes_equal={}) and union monotonicity breach (breach={})",
        unsort_a == unsort_b,
        union_allows_ungranted
    );
}
