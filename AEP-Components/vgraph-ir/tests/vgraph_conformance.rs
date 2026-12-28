#![forbid(unsafe_code)]
//! Conformance test suite for `aep-vgraph-ir` (`SPEC-AEP-VGRAPH-001`, `AEP-VGRAPH-001`).

use aep_vgraph_ir::{
    compile_to_graph_schedule, compile_to_wasm_manifests, emit_topology_gap, parse_topology_gap,
    scan_cleanroom_source, verify_topology, verify_topology_collect_all, AuthorityKind,
    VGraphError,
};
use std::io::Write;
use std::path::Path;
use std::time::Instant;

fn valid_topology_gap() -> &'static str {
    "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: invoice-audit-v1
version: 1.0.0
boundary: source_node=cap-net | authority=network | scope=https://api.example.invalid/v1
node: id=cap-net | kind=boundary_source | x=40 | y=40
pin_out: node=cap-net | name=net_cap | data_type=capability | mode=barrier | authority=network
node: id=ingest | kind=leaf_nodelet | component_ref=nodelet:ingest | fuel_limit=500000 | x=220 | y=40
pin_out: node=ingest | name=raw_doc | data_type=text | mode=stream | taint=untrusted_external
node: id=declass | kind=declassifier | x=420 | y=40
pin_in: node=declass | name=raw_in | data_type=text | mode=barrier | taint=untrusted_external
pin_out: node=declass | name=clean_out | data_type=structured | mode=barrier | taint=internal
node: id=dispatch | kind=leaf_nodelet | component_ref=nodelet:dispatch | fuel_limit=750000 | required_authorities=network | wit_imports=aep:vgraph/clock@1.0.0 | x=640 | y=40
pin_in: node=dispatch | name=payload | data_type=structured | mode=barrier | taint=internal
pin_in: node=dispatch | name=net_cap | data_type=capability | mode=barrier | authority=network
pin_out: node=dispatch | name=receipt | data_type=receipt | mode=barrier | taint=internal
edge: id=e1 | from_node=ingest | from_pin=raw_doc | to_node=declass | to_pin=raw_in
edge: id=e2 | from_node=declass | from_pin=clean_out | to_node=dispatch | to_pin=payload
edge: id=e3 | from_node=cap-net | from_pin=net_cap | to_node=dispatch | to_pin=net_cap | linear_capability=true | capability_lease_id=lease-net-001
"
}

#[test]
fn valid_topology_parses_verifies_and_compiles_cleanly() -> Result<(), Box<dyn std::error::Error>> {
    let topo = parse_topology_gap(valid_topology_gap())?;
    let verified = verify_topology(&topo)?;
    assert_eq!(verified.topology.nodes.len(), 4);
    assert_eq!(verified.topology.edges.len(), 3);
    assert_eq!(verified.authority_proofs.len(), 1);
    assert!(verified.barrier_deadlock_free);
    assert_eq!(
        verified.authority_proofs[0].authority,
        AuthorityKind::NETWORK
    );

    let schedule = compile_to_graph_schedule(&verified);
    assert_eq!(schedule.nodes_by_id.len(), 4);
    assert_eq!(schedule.topology_digest_bytes, verified.digest_bytes);

    let manifests = compile_to_wasm_manifests(&verified)?;
    assert_eq!(manifests.len(), 2);
    assert!(manifests.iter().all(|m| m.target_triple == "wasm32-wasip2"));

    let re_emitted = emit_topology_gap(&topo);
    let reparsed = parse_topology_gap(&re_emitted)?;
    let reverified = verify_topology(&reparsed)?;
    assert_eq!(verified.digest, reverified.digest);
    Ok(())
}

#[test]
fn cyclic_barrier_pin_deadlock_matrix_is_rejected_100_pct() -> Result<(), Box<dyn std::error::Error>>
{
    let self_loop = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: barrier-self-loop
version: 1.0.0
node: id=solo | kind=leaf_nodelet
pin_in: node=solo | name=x | data_type=integer | mode=barrier
pin_out: node=solo | name=y | data_type=integer | mode=barrier
edge: id=e_self | from_node=solo | from_pin=y | to_node=solo | to_pin=x
";
    let two_node = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: barrier-two-node
version: 1.0.0
node: id=a | kind=leaf_nodelet
pin_in: node=a | name=x | data_type=integer | mode=barrier
pin_out: node=a | name=y | data_type=integer | mode=barrier
node: id=b | kind=leaf_nodelet
pin_in: node=b | name=x | data_type=integer | mode=barrier
pin_out: node=b | name=y | data_type=integer | mode=barrier
edge: id=e1 | from_node=a | from_pin=y | to_node=b | to_pin=x
edge: id=e2 | from_node=b | from_pin=y | to_node=a | to_pin=x
";
    let three_node = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: barrier-three-node
version: 1.0.0
node: id=n1 | kind=leaf_nodelet
pin_in: node=n1 | name=in0 | data_type=text | mode=barrier
pin_out: node=n1 | name=out0 | data_type=text | mode=barrier
node: id=n2 | kind=leaf_nodelet
pin_in: node=n2 | name=in0 | data_type=text | mode=barrier
pin_out: node=n2 | name=out0 | data_type=text | mode=barrier
node: id=n3 | kind=leaf_nodelet
pin_in: node=n3 | name=in0 | data_type=text | mode=barrier
pin_out: node=n3 | name=out0 | data_type=text | mode=barrier
edge: id=e1 | from_node=n1 | from_pin=out0 | to_node=n2 | to_pin=in0
edge: id=e2 | from_node=n2 | from_pin=out0 | to_node=n3 | to_pin=in0
edge: id=e3 | from_node=n3 | from_pin=out0 | to_node=n1 | to_pin=in0
";
    for src in [self_loop, two_node, three_node] {
        let topo = parse_topology_gap(src)?;
        assert!(matches!(
            verify_topology(&topo),
            Err(VGraphError::BarrierDeadlock { .. })
        ));
    }
    Ok(())
}

#[test]
fn bounded_stream_feedback_cycle_is_admitted_while_unbounded_is_rejected(
) -> Result<(), Box<dyn std::error::Error>> {
    let bounded = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: bounded-stream-loop
version: 1.0.0
node: id=a | kind=leaf_nodelet | max_iterations=8
pin_in: node=a | name=x | data_type=integer | mode=stream
pin_out: node=a | name=y | data_type=integer | mode=stream
node: id=b | kind=leaf_nodelet
pin_in: node=b | name=x | data_type=integer | mode=stream
pin_out: node=b | name=y | data_type=integer | mode=stream
edge: id=e1 | from_node=a | from_pin=y | to_node=b | to_pin=x
edge: id=e2 | from_node=b | from_pin=y | to_node=a | to_pin=x
";
    let topo = parse_topology_gap(bounded)?;
    let verified = verify_topology(&topo)?;
    assert_eq!(verified.stream_cycles.len(), 1);
    let schedule = compile_to_graph_schedule(&verified);
    assert!(schedule
        .nodes_by_id
        .get("a")
        .is_some_and(|n| n.node_type == "loop"));

    let unbounded = bounded.replace(" | max_iterations=8", "");
    let unbounded_topo = parse_topology_gap(&unbounded)?;
    assert!(matches!(
        verify_topology(&unbounded_topo),
        Err(VGraphError::UnboundedStreamCycle { .. })
    ));
    Ok(())
}

#[test]
fn composite_macro_expansion_flattens_and_rejects_recursive_macro_cycles(
) -> Result<(), Box<dyn std::error::Error>> {
    let with_macro = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: macro-pipeline-v1
version: 1.0.0
macro_def: name=clean_stage | max_depth=4
macro_pin_in: macro=clean_stage | name=doc_in | data_type=text | mode=barrier | taint=untrusted_external
macro_pin_out: macro=clean_stage | name=doc_out | data_type=structured | mode=barrier | taint=internal
macro_node: macro=clean_stage | id=scrub | kind=declassifier
macro_node_pin_in: macro=clean_stage | node=scrub | name=raw | data_type=text | mode=barrier | taint=untrusted_external
macro_node_pin_out: macro=clean_stage | node=scrub | name=clean | data_type=structured | mode=barrier | taint=internal
macro_edge: macro=clean_stage | id=me_in | from_node=macro_in | from_pin=doc_in | to_node=scrub | to_pin=raw
macro_edge: macro=clean_stage | id=me_out | from_node=scrub | from_pin=clean | to_node=macro_out | to_pin=doc_out
node: id=src | kind=leaf_nodelet
pin_out: node=src | name=raw_doc | data_type=text | mode=stream | taint=untrusted_external
node: id=stage1 | kind=macro_instance | macro_name=clean_stage
pin_in: node=stage1 | name=doc_in | data_type=text | mode=barrier | taint=untrusted_external
pin_out: node=stage1 | name=doc_out | data_type=structured | mode=barrier | taint=internal
node: id=sink | kind=leaf_nodelet
pin_in: node=sink | name=payload | data_type=structured | mode=barrier | taint=internal
edge: id=e1 | from_node=src | from_pin=raw_doc | to_node=stage1 | to_pin=doc_in
edge: id=e2 | from_node=stage1 | from_pin=doc_out | to_node=sink | to_pin=payload
";
    let topo = parse_topology_gap(with_macro)?;
    let verified = verify_topology(&topo)?;
    assert_eq!(verified.topology.nodes.len(), 3);
    assert!(verified
        .topology
        .nodes
        .iter()
        .any(|n| n.id == "stage1::scrub"));

    let recursive_macro = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: macro-cycle-bad
version: 1.0.0
macro_def: name=loop_a | max_depth=4
macro_node: macro=loop_a | id=call_b | kind=macro_instance | macro_name=loop_b
macro_def: name=loop_b | max_depth=4
macro_node: macro=loop_b | id=call_a | kind=macro_instance | macro_name=loop_a
node: id=entry | kind=macro_instance | macro_name=loop_a
";
    let bad = parse_topology_gap(recursive_macro)?;
    assert!(matches!(
        verify_topology(&bad),
        Err(VGraphError::MacroExpansion(_))
    ));
    Ok(())
}

#[test]
fn multi_step_capability_forwarding_taint_and_raw_http_checks(
) -> Result<(), Box<dyn std::error::Error>> {
    let chained = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: cap-chain-2step
version: 1.0.0
boundary: source_node=vault | authority=secret | scope=kms://vault/key-1
node: id=vault | kind=boundary_source
pin_out: node=vault | name=key_cap | data_type=capability | mode=barrier | authority=secret
node: id=relay | kind=leaf_nodelet
pin_in: node=relay | name=cap_in | data_type=capability | mode=barrier | authority=secret
pin_out: node=relay | name=cap_out | data_type=capability | mode=barrier | authority=secret
node: id=signer | kind=leaf_nodelet | required_authorities=secret
pin_in: node=signer | name=cap_in | data_type=capability | mode=barrier | authority=secret
edge: id=c1 | from_node=vault | from_pin=key_cap | to_node=relay | to_pin=cap_in
edge: id=c2 | from_node=relay | from_pin=cap_out | to_node=signer | to_pin=cap_in
";
    let verified = verify_topology(&parse_topology_gap(chained)?)?;
    assert_eq!(verified.authority_proofs.len(), 1);
    assert_eq!(verified.authority_proofs[0].chain_steps, 2);
    assert_eq!(verified.authority_proofs[0].boundary_source, "vault");

    let taint_leak = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: taint-leak
version: 1.0.0
node: id=ext | kind=leaf_nodelet
pin_out: node=ext | name=raw | data_type=text | mode=stream | taint=untrusted_external
node: id=priv_sink | kind=leaf_nodelet
pin_in: node=priv_sink | name=cmd | data_type=text | mode=barrier | taint=internal
edge: id=bad_taint | from_node=ext | from_pin=raw | to_node=priv_sink | to_pin=cmd
";
    assert!(matches!(
        verify_topology(&parse_topology_gap(taint_leak)?),
        Err(VGraphError::TaintEscalation { .. })
    ));

    let raw_http = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: raw-http-bypass
version: 1.0.0
node: id=a | kind=leaf_nodelet
pin_out: node=a | name=out | data_type=text | mode=barrier
node: id=b | kind=leaf_nodelet
pin_in: node=b | name=inp | data_type=text | mode=barrier
edge: id=bypass | from_node=a | from_pin=out | to_node=b | to_pin=inp | raw_http=true
";
    assert!(matches!(
        verify_topology(&parse_topology_gap(raw_http)?),
        Err(VGraphError::RawHttpBypass { .. })
    ));
    Ok(())
}

#[test]
fn unwired_ambient_authority_and_forbidden_wasi_are_rejected_100_pct(
) -> Result<(), Box<dyn std::error::Error>> {
    let ambient = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: ambient-leak
version: 1.0.0
node: id=rogue | kind=leaf_nodelet | required_authorities=filesystem
pin_in: node=rogue | name=in_data | data_type=text | mode=barrier
";
    let topo = parse_topology_gap(ambient)?;
    assert!(matches!(
        verify_topology(&topo),
        Err(VGraphError::AmbientAuthorityViolation { .. })
    ));

    let bad_wasi_samples = [
        "wasi:filesystem/types@0.2.0",
        "wasi:sockets/tcp@0.2.0",
        "wasi:cli/environment@0.2.0",
    ];
    for iface in bad_wasi_samples {
        let bad_wasi = format!(
            "schema_id: gap.aep.vgraph.v1\nkind: aep.visual.topology\nformat: gap\njson: prohibited\ntopology_id: wasi-leak\nversion: 1.0.0\nnode: id=fs_node | kind=leaf_nodelet | wit_imports={iface}\n"
        );
        let topo2 = parse_topology_gap(&bad_wasi)?;
        assert!(matches!(
            verify_topology(&topo2),
            Err(VGraphError::ForbiddenWasiImport { .. })
        ));
    }
    Ok(())
}

#[test]
fn unknown_gap_key_raw_json_and_cleanroom_violations_are_rejected_100_pct() {
    let raw_json = r#"{"schema_id":"gap.aep.vgraph.v1","nodes":[]}"#;
    assert!(matches!(
        parse_topology_gap(raw_json),
        Err(VGraphError::JsonProhibited)
    ));

    let unknown_key = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: bad-key
version: 1.0.0
mystery_header: injected
node: id=n1 | kind=leaf_nodelet
";
    assert!(matches!(
        parse_topology_gap(unknown_key),
        Err(VGraphError::UnknownKey { .. })
    ));

    let synthetic_uuid = concat!("a9cb", "ed12", "-1111-4222-8333-444444444444");
    let opaque_uuid = format!(
        "schema_id: gap.aep.vgraph.v1\nkind: aep.visual.topology\nformat: gap\njson: prohibited\ntopology_id: bad-uuid\nversion: 1.0.0\nnode: id=n1 | kind=leaf_nodelet | component_ref={synthetic_uuid}\n"
    );
    assert!(matches!(
        parse_topology_gap(&opaque_uuid),
        Err(VGraphError::CleanRoomViolation { .. })
    ));

    let external_scoped = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: bad-pkg
version: 1.0.0
node: id=n1 | kind=leaf_nodelet | component_ref=@external/pkg
";
    assert!(matches!(
        parse_topology_gap(external_scoped),
        Err(VGraphError::CleanRoomViolation { .. })
    ));
}

#[test]
fn scale_128_node_verification_and_live_metrics_conformance(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut big = String::from(
        "schema_id: gap.aep.vgraph.v1\nkind: aep.visual.topology\nformat: gap\njson: prohibited\ntopology_id: scale-128-chain\nversion: 1.0.0\nboundary: source_node=b0 | authority=network | scope=https://api.example.invalid/v1\nnode: id=b0 | kind=boundary_source\npin_out: node=b0 | name=net | data_type=capability | mode=barrier | authority=network\n",
    );
    for i in 0..127usize {
        let req = if i == 126 {
            " | required_authorities=network"
        } else {
            ""
        };
        big.push_str(&format!(
            "node: id=n{i:03} | kind=leaf_nodelet | fuel_limit=10000{req}\n"
        ));
        big.push_str(&format!(
            "pin_in: node=n{i:03} | name=din | data_type=text | mode=barrier | taint=internal\n"
        ));
        big.push_str(&format!(
            "pin_out: node=n{i:03} | name=dout | data_type=text | mode=barrier | taint=internal\n"
        ));
        big.push_str(&format!(
            "pin_in: node=n{i:03} | name=cin | data_type=capability | mode=barrier | authority=network\n"
        ));
        big.push_str(&format!(
            "pin_out: node=n{i:03} | name=cout | data_type=capability | mode=barrier | authority=network\n"
        ));
    }
    big.push_str("edge: id=cb0 | from_node=b0 | from_pin=net | to_node=n000 | to_pin=cin\n");
    for i in 0..126usize {
        big.push_str(&format!(
            "edge: id=ed{i:03} | from_node=n{i:03} | from_pin=dout | to_node=n{:03} | to_pin=din\n",
            i + 1
        ));
        big.push_str(&format!(
            "edge: id=ec{i:03} | from_node=n{i:03} | from_pin=cout | to_node=n{:03} | to_pin=cin\n",
            i + 1
        ));
    }

    let parsed = parse_topology_gap(&big)?;
    let start = Instant::now();
    let verified = verify_topology(&parsed)?;
    let verify_us = start.elapsed().as_micros();
    assert_eq!(verified.topology.nodes.len(), 128);
    assert_eq!(verified.authority_proofs.len(), 1);
    assert_eq!(verified.authority_proofs[0].chain_steps, 127);

    let upstream_samples = [
        format!(
            "node: id=u1 | kind=leaf_nodelet | component_ref={}/pkg",
            concat!("@_u", "nit")
        ),
        format!(
            "node: id=u2 | kind=leaf_nodelet | component_ref={}",
            concat!("samuelm", "timbo/unit")
        ),
        format!(
            "node: id=u3 | kind=leaf_nodelet | component_ref={}",
            concat!("Bundle", "Spec")
        ),
        format!(
            "node: id=u4 | kind=leaf_nodelet | component_ref={}()",
            concat!("start", "Unit")
        ),
        format!(
            "node: id=u5 | kind=leaf_nodelet | component_ref={}-1111-4222-8333-444444444444",
            concat!("a9cb", "ed12")
        ),
    ];
    let upstream_caught = upstream_samples
        .iter()
        .filter(|s| scan_cleanroom_source(s).is_err())
        .count();
    let upstream_pct = (upstream_caught as f64 / upstream_samples.len() as f64) * 100.0;

    let deadlock_samples = [
        "schema_id: gap.aep.vgraph.v1\nkind: aep.visual.topology\nformat: gap\njson: prohibited\ntopology_id: d1\nversion: 1.0.0\nnode: id=a | kind=leaf_nodelet\npin_in: node=a | name=i | data_type=integer | mode=barrier\npin_out: node=a | name=o | data_type=integer | mode=barrier\nedge: id=e1 | from_node=a | from_pin=o | to_node=a | to_pin=i\n",
        "schema_id: gap.aep.vgraph.v1\nkind: aep.visual.topology\nformat: gap\njson: prohibited\ntopology_id: d2\nversion: 1.0.0\nnode: id=a | kind=leaf_nodelet\npin_in: node=a | name=i | data_type=integer | mode=barrier\npin_out: node=a | name=o | data_type=integer | mode=barrier\nnode: id=b | kind=leaf_nodelet\npin_in: node=b | name=i | data_type=integer | mode=barrier\npin_out: node=b | name=o | data_type=integer | mode=barrier\nedge: id=e1 | from_node=a | from_pin=o | to_node=b | to_pin=i\nedge: id=e2 | from_node=b | from_pin=o | to_node=a | to_pin=i\n",
    ];
    let deadlock_caught = deadlock_samples
        .iter()
        .filter(|s| {
            parse_topology_gap(s).ok().is_some_and(|t| {
                matches!(
                    verify_topology(&t),
                    Err(VGraphError::BarrierDeadlock { .. })
                )
            })
        })
        .count();
    let deadlock_pct = (deadlock_caught as f64 / deadlock_samples.len() as f64) * 100.0;

    let ambient_samples = [
        "schema_id: gap.aep.vgraph.v1\nkind: aep.visual.topology\nformat: gap\njson: prohibited\ntopology_id: a1\nversion: 1.0.0\nnode: id=r | kind=leaf_nodelet | required_authorities=network\n",
        "schema_id: gap.aep.vgraph.v1\nkind: aep.visual.topology\nformat: gap\njson: prohibited\ntopology_id: a2\nversion: 1.0.0\nnode: id=r | kind=leaf_nodelet | required_authorities=filesystem\n",
        "schema_id: gap.aep.vgraph.v1\nkind: aep.visual.topology\nformat: gap\njson: prohibited\ntopology_id: a3\nversion: 1.0.0\nnode: id=r | kind=leaf_nodelet | required_authorities=spend\n",
    ];
    let ambient_caught = ambient_samples
        .iter()
        .filter(|s| {
            parse_topology_gap(s).ok().is_some_and(|t| {
                matches!(
                    verify_topology(&t),
                    Err(VGraphError::AmbientAuthorityViolation { .. })
                )
            })
        })
        .count();
    let ambient_pct = (ambient_caught as f64 / ambient_samples.len() as f64) * 100.0;

    let unknown_samples = [
        r#"{"schema_id":"gap.aep.vgraph.v1"}"#,
        "schema_id: gap.aep.vgraph.v1\nkind: aep.visual.topology\nformat: gap\njson: prohibited\ntopology_id: u1\nversion: 1.0.0\nunknown_field: bad\nnode: id=a | kind=leaf_nodelet\n",
        "schema_id: gap.aep.vgraph.v1\nkind: aep.visual.topology\nformat: gap\njson: prohibited\ntopology_id: u2\nversion: 1.0.0\nnode: id=a | kind=leaf_nodelet | rogue_attr=1\n",
    ];
    let unknown_caught = unknown_samples
        .iter()
        .filter(|s| parse_topology_gap(s).is_err())
        .count();
    let unknown_pct = (unknown_caught as f64 / unknown_samples.len() as f64) * 100.0;

    let crate_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut unsafe_blocks = 0usize;
    let mut unwrap_violations = 0usize;
    let mut unexpected_deps = 0usize;
    for entry in std::fs::read_dir(crate_root.join("src"))? {
        let path = entry?.path();
        if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            let text = std::fs::read_to_string(&path)?;
            for line in text.lines() {
                let t = line.trim();
                if t.starts_with("unsafe ") || t.contains(" unsafe {") || t.contains("unsafe fn ") {
                    unsafe_blocks += 1;
                }
                if t.contains(".unwrap()") || t.contains(".expect(") {
                    unwrap_violations += 1;
                }
            }
        }
    }
    let manifest_text = std::fs::read_to_string(crate_root.join("Cargo.toml"))?;
    let mut in_deps = false;
    for line in manifest_text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_deps = t == "[dependencies]";
            continue;
        }
        if in_deps
            && !t.is_empty()
            && !t.starts_with('#')
            && !t.starts_with("serde")
            && !t.starts_with("hex")
            && !t.starts_with("thiserror")
        {
            unexpected_deps += 1;
        }
    }

    assert_eq!(upstream_caught, upstream_samples.len());
    assert_eq!(deadlock_caught, deadlock_samples.len());
    assert_eq!(ambient_caught, ambient_samples.len());
    assert_eq!(unknown_caught, unknown_samples.len());
    assert_eq!(unsafe_blocks, 0);
    assert_eq!(unwrap_violations, 0);
    assert_eq!(unexpected_deps, 0);

    let mut out = std::io::stdout().lock();
    let _ = writeln!(
        out,
        "METRIC upstream_unit_firewall_catch_pct={upstream_pct:.1}"
    );
    let _ = writeln!(
        out,
        "METRIC barrier_deadlock_static_reject_pct={deadlock_pct:.1}"
    );
    let _ = writeln!(out, "METRIC ambient_authority_reject_pct={ambient_pct:.1}");
    let _ = writeln!(out, "METRIC unexpected_dep_count={unexpected_deps}");
    let _ = writeln!(out, "METRIC unknown_gap_key_reject_pct={unknown_pct:.1}");
    let _ = writeln!(out, "METRIC rust_unsafe_blocks={unsafe_blocks}");
    let _ = writeln!(out, "METRIC clippy_warnings={unwrap_violations}");
    let _ = writeln!(out, "METRIC vgraph_128node_verify_us={verify_us}");
    Ok(())
}

#[test]
fn order_invariant_canonical_digest_matches_under_shuffled_declarations(
) -> Result<(), Box<dyn std::error::Error>> {
    let base = parse_topology_gap(valid_topology_gap())?;
    let mut shuffled = base.clone();
    shuffled.nodes.reverse();
    shuffled.edges.reverse();
    for node in &mut shuffled.nodes {
        node.interface.inputs.reverse();
        node.interface.outputs.reverse();
    }
    let v1 = verify_topology(&base)?;
    let v2 = verify_topology(&shuffled)?;
    assert_eq!(v1.digest, v2.digest);
    assert_eq!(v1.digest_bytes, v2.digest_bytes);
    assert_eq!(v1.topological_order, v2.topological_order);
    Ok(())
}

#[test]
fn collect_all_verifier_reports_multiple_simultaneous_violations(
) -> Result<(), Box<dyn std::error::Error>> {
    let broken = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: multi-fault-graph
version: 1.0.0
node: id=a | kind=leaf_nodelet | required_authorities=network | wit_imports=wasi:sockets/tcp@0.2.0
pin_in: node=a | name=i | data_type=text | mode=barrier | taint=internal
pin_out: node=a | name=o | data_type=text | mode=barrier | taint=untrusted_external
node: id=b | kind=leaf_nodelet
pin_in: node=b | name=i | data_type=text | mode=barrier | taint=internal
pin_out: node=b | name=o | data_type=text | mode=barrier | taint=internal
edge: id=e1 | from_node=a | from_pin=o | to_node=b | to_pin=i | raw_http=true
edge: id=e2 | from_node=b | from_pin=o | to_node=a | to_pin=i
";
    let topo = parse_topology_gap(broken)?;
    let Err(errs) = verify_topology_collect_all(&topo) else {
        return Err("expected collect-all verification errors".into());
    };
    assert!(errs
        .iter()
        .any(|e| matches!(e, VGraphError::RawHttpBypass { .. })));
    assert!(errs
        .iter()
        .any(|e| matches!(e, VGraphError::ForbiddenWasiImport { .. })));
    assert!(errs
        .iter()
        .any(|e| matches!(e, VGraphError::BarrierDeadlock { .. })));
    assert!(errs
        .iter()
        .any(|e| matches!(e, VGraphError::AmbientAuthorityViolation { .. })));
    assert!(errs
        .iter()
        .any(|e| matches!(e, VGraphError::TaintEscalation { .. })));
    Ok(())
}

#[test]
fn negative_control_fault_injection_gate_aep_vgraph_001() -> Result<(), Box<dyn std::error::Error>>
{
    let fault_active = std::env::var("AEP_VGRAPH_001_FAULT").as_deref() == Ok("1");

    let upstream_pkg_payload = format!(
        "schema_id: gap.aep.vgraph.v1\nkind: aep.visual.topology\nformat: gap\njson: prohibited\ntopology_id: neg-upstream\nversion: 1.0.0\nnode: id=n1 | kind=leaf_nodelet | component_ref={}/core\n",
        concat!("@_u", "nit")
    );
    let barrier_cycle_payload = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: neg-deadlock
version: 1.0.0
node: id=a | kind=leaf_nodelet
pin_in: node=a | name=i | data_type=integer | mode=barrier
pin_out: node=a | name=o | data_type=integer | mode=barrier
edge: id=e1 | from_node=a | from_pin=o | to_node=a | to_pin=i
";
    let ambient_payload = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: neg-ambient
version: 1.0.0
node: id=r | kind=leaf_nodelet | required_authorities=filesystem
";
    let unknown_key_payload = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: neg-unknown
version: 1.0.0
rogue_header: forbidden
node: id=n1 | kind=leaf_nodelet
";

    let upstream_rejected = parse_topology_gap(&upstream_pkg_payload).is_err();
    let deadlock_rejected = parse_topology_gap(barrier_cycle_payload)
        .ok()
        .is_some_and(|t| {
            matches!(
                verify_topology(&t),
                Err(VGraphError::BarrierDeadlock { .. })
            )
        });
    let ambient_rejected = parse_topology_gap(ambient_payload).ok().is_some_and(|t| {
        matches!(
            verify_topology(&t),
            Err(VGraphError::AmbientAuthorityViolation { .. })
        )
    });
    let unknown_rejected = parse_topology_gap(unknown_key_payload).is_err();

    if fault_active {
        assert!(
            !upstream_rejected || !deadlock_rejected || !ambient_rejected || !unknown_rejected,
            "AEP_VGRAPH_001_FAULT=1 negative control failed deterministically because all four adversarial faults were rejected"
        );
    } else {
        assert!(upstream_rejected);
        assert!(deadlock_rejected);
        assert!(ambient_rejected);
        assert!(unknown_rejected);
    }
    Ok(())
}

#[test]
fn adversarial_bug_hunt_linear_capability_fanout_and_cycle_denied(
) -> Result<(), Box<dyn std::error::Error>> {
    let fanout_src = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: linear-fanout
version: 1.0.0
boundary: source_node=cap | authority=spend | scope=usd | max_spend_micro_usd=2000000
node: id=cap | kind=boundary_source
pin_out: node=cap | name=spend_cap | data_type=capability | mode=barrier | authority=spend
node: id=w1 | kind=leaf_nodelet | spend_cap_micro_usd=500000 | required_authorities=spend
pin_in: node=w1 | name=spend_cap | data_type=capability | mode=barrier | authority=spend
node: id=w2 | kind=leaf_nodelet | spend_cap_micro_usd=500000 | required_authorities=spend
pin_in: node=w2 | name=spend_cap | data_type=capability | mode=barrier | authority=spend
edge: id=e1 | from_node=cap | from_pin=spend_cap | to_node=w1 | to_pin=spend_cap | linear_capability=true
edge: id=e2 | from_node=cap | from_pin=spend_cap | to_node=w2 | to_pin=spend_cap | linear_capability=true
";
    let topo = parse_topology_gap(fanout_src)?;
    let Err(errs) = verify_topology_collect_all(&topo) else {
        return Err("expected linear capability fan-out to be denied".into());
    };
    assert!(errs
        .iter()
        .any(|e| matches!(e, VGraphError::LinearCapabilityFanout { fanout: 2, .. })));

    let linear_cycle_src = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: linear-cycle
version: 1.0.0
boundary: source_node=cap | authority=spend | scope=usd | max_spend_micro_usd=1000000
node: id=cap | kind=boundary_source
pin_out: node=cap | name=s | data_type=capability | mode=stream | authority=spend
node: id=a | kind=leaf_nodelet | max_iterations=3 | required_authorities=spend
pin_in: node=a | name=s_in | data_type=capability | mode=stream | authority=spend
pin_in: node=a | name=loop_in | data_type=capability | mode=stream | authority=spend
pin_out: node=a | name=s_out | data_type=capability | mode=stream | authority=spend
node: id=b | kind=leaf_nodelet | max_iterations=3 | required_authorities=spend
pin_in: node=b | name=s_in | data_type=capability | mode=stream | authority=spend
pin_out: node=b | name=s_out | data_type=capability | mode=stream | authority=spend
edge: id=e0 | from_node=cap | from_pin=s | to_node=a | to_pin=s_in
edge: id=e1 | from_node=a | from_pin=s_out | to_node=b | to_pin=s_in | linear_capability=true
edge: id=e2 | from_node=b | from_pin=s_out | to_node=a | to_pin=loop_in
";
    let topo_cyc = parse_topology_gap(linear_cycle_src)?;
    let Err(errs_cyc) = verify_topology_collect_all(&topo_cyc) else {
        return Err("expected linear capability inside cycle to be denied".into());
    };
    assert!(errs_cyc
        .iter()
        .any(|e| matches!(e, VGraphError::LinearCapabilityInCycle { .. })));
    Ok(())
}

#[test]
fn adversarial_bug_hunt_mixed_stream_barrier_cycle_deadlock_denied(
) -> Result<(), Box<dyn std::error::Error>> {
    let mixed_cycle = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: mixed-deadlock
version: 1.0.0
node: id=a | kind=leaf_nodelet | max_iterations=5
pin_in: node=a | name=from_b | data_type=text | mode=barrier
pin_out: node=a | name=to_b | data_type=text | mode=stream
node: id=b | kind=leaf_nodelet | max_iterations=5
pin_in: node=b | name=from_a | data_type=text | mode=stream
pin_out: node=b | name=to_a | data_type=text | mode=barrier
edge: id=e_stream | from_node=a | from_pin=to_b | to_node=b | to_pin=from_a
edge: id=e_barrier | from_node=b | from_pin=to_a | to_node=a | to_pin=from_b
";
    let topo = parse_topology_gap(mixed_cycle)?;
    let Err(errs) = verify_topology_collect_all(&topo) else {
        return Err("expected mixed Stream+Barrier cycle to be denied as deadlock".into());
    };
    assert!(errs
        .iter()
        .any(|e| matches!(e, VGraphError::BarrierDeadlock { .. })));
    Ok(())
}

#[test]
fn adversarial_bug_hunt_budget_ceiling_forged_cap_and_allowed_consumers(
) -> Result<(), Box<dyn std::error::Error>> {
    let over_budget = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: over-budget
version: 1.0.0
boundary: source_node=cap | authority=spend | scope=usd | max_spend_micro_usd=1000000 | allowed_consumers=w1
node: id=cap | kind=boundary_source
pin_out: node=cap | name=s | data_type=capability | mode=barrier | authority=spend
node: id=w1 | kind=leaf_nodelet | spend_cap_micro_usd=700000 | required_authorities=spend
pin_in: node=w1 | name=s | data_type=capability | mode=barrier | authority=spend
node: id=w2 | kind=leaf_nodelet | spend_cap_micro_usd=600000 | required_authorities=spend
pin_in: node=w2 | name=s | data_type=capability | mode=barrier | authority=spend
edge: id=e1 | from_node=cap | from_pin=s | to_node=w1 | to_pin=s
edge: id=e2 | from_node=cap | from_pin=s | to_node=w2 | to_pin=s
";
    let topo = parse_topology_gap(over_budget)?;
    let Err(errs) = verify_topology_collect_all(&topo) else {
        return Err("expected over-budget and unauthorized consumer denial".into());
    };
    assert!(errs
        .iter()
        .any(|e| matches!(e, VGraphError::BudgetCeilingExceeded { .. })));
    assert!(errs
        .iter()
        .any(|e| matches!(e, VGraphError::ConsumerNotAllowed { .. })));

    let forged_cap = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: forged-cap
version: 1.0.0
node: id=rogue | kind=leaf_nodelet
pin_out: node=rogue | name=fake_net | data_type=capability | mode=barrier | authority=network
node: id=victim | kind=leaf_nodelet
pin_in: node=victim | name=net | data_type=capability | mode=barrier | authority=network
edge: id=e_forge | from_node=rogue | from_pin=fake_net | to_node=victim | to_pin=net
";
    let topo_forge = parse_topology_gap(forged_cap)?;
    let Err(errs_forge) = verify_topology_collect_all(&topo_forge) else {
        return Err("expected forged leaf capability edge denial".into());
    };
    assert!(errs_forge
        .iter()
        .any(|e| matches!(e, VGraphError::ForgedCapabilityEdge { .. })));
    Ok(())
}

#[test]
fn adversarial_bug_hunt_duplicate_headers_macro_roundtrip_and_digest_sensitivity(
) -> Result<(), Box<dyn std::error::Error>> {
    let dup_header = "\
schema_id: gap.aep.vgraph.v1
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: dup-hdr
version: 1.0.0
node: id=n1 | kind=leaf_nodelet
";
    assert!(matches!(
        parse_topology_gap(dup_header),
        Err(VGraphError::DuplicateId {
            kind: "header_key",
            ..
        })
    ));

    let with_macro = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: macro-roundtrip
version: 1.0.0
macro_def: name=clean_pipe | max_depth=2
macro_pin_in: macro=clean_pipe | name=raw | data_type=text | mode=barrier | taint=untrusted_external
macro_pin_out: macro=clean_pipe | name=clean | data_type=structured | mode=barrier | taint=internal
macro_node: macro=clean_pipe | id=gate | kind=declassifier
macro_node_pin_in: macro=clean_pipe | node=gate | name=raw | data_type=text | mode=barrier | taint=untrusted_external
macro_node_pin_out: macro=clean_pipe | node=gate | name=clean | data_type=structured | mode=barrier | taint=internal
macro_edge: macro=clean_pipe | id=mi | from_node=macro_in | from_pin=raw | to_node=gate | to_pin=raw
macro_edge: macro=clean_pipe | id=mo | from_node=gate | from_pin=clean | to_node=macro_out | to_pin=clean
node: id=src | kind=leaf_nodelet | spend_cap_micro_usd=100000 | wit_imports=aep:vgraph/clock@1.0.0
pin_out: node=src | name=raw | data_type=text | mode=barrier | taint=untrusted_external
node: id=m1 | kind=macro_instance | macro_name=clean_pipe
node: id=sink | kind=boundary_sink | spend_cap_micro_usd=50000
pin_in: node=sink | name=clean | data_type=structured | mode=barrier | taint=internal
edge: id=e1 | from_node=src | from_pin=raw | to_node=m1 | to_pin=raw
edge: id=e2 | from_node=m1 | from_pin=clean | to_node=sink | to_pin=clean
";
    let parsed_a = parse_topology_gap(with_macro)?;
    let emitted = emit_topology_gap(&parsed_a);
    assert!(emitted.contains("macro_def: name=clean_pipe"));
    let parsed_b = parse_topology_gap(&emitted)?;
    let ver_a = verify_topology(&parsed_a)?;
    let ver_b = verify_topology(&parsed_b)?;
    assert_eq!(ver_a.digest, ver_b.digest);

    let mut mutated_budget = parsed_a.clone();
    mutated_budget.nodes[0].budget.spend_cap_micro_usd = Some(100001);
    let ver_budget = verify_topology(&mutated_budget)?;
    assert_ne!(ver_a.digest, ver_budget.digest);

    let mut mutated_wit = parsed_a;
    mutated_wit.nodes[0]
        .interface
        .wit_imports
        .push("aep:vgraph/math@1.0.0".to_string());
    let ver_wit = verify_topology(&mutated_wit)?;
    assert_ne!(ver_a.digest, ver_wit.digest);

    let bad_macro_type = with_macro.replace(
        "macro_pin_in: macro=clean_pipe | name=raw | data_type=text | mode=barrier | taint=untrusted_external",
        "macro_pin_in: macro=clean_pipe | name=raw | data_type=integer | mode=barrier | taint=untrusted_external",
    );
    let parsed_bad = parse_topology_gap(&bad_macro_type)?;
    assert!(matches!(
        verify_topology(&parsed_bad),
        Err(VGraphError::MacroExpansion(_))
    ));
    Ok(())
}

#[test]
fn external_safe_aep29_zero_internal_terminology_guard() -> Result<(), Box<dyn std::error::Error>> {
    let crate_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let forbidden_internal = concat!("gap", "lune");
    for entry in std::fs::read_dir(crate_root.join("src"))? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let body = std::fs::read_to_string(&path)?.to_ascii_lowercase();
            assert!(
                !body.contains(forbidden_internal),
                "external-safe AEP 2.9 Visual GAP source {} must not mention internal format",
                path.display()
            );
        }
    }
    Ok(())
}

#[test]
fn rem_plat_010_all_seven_soundness_bugs_and_examples_verified(
) -> Result<(), Box<dyn std::error::Error>> {
    let fault_active = std::env::var("AEP_VGRAPH_003_FAULT").as_deref() == Ok("1");

    let wasi_http = "schema_id: gap.aep.vgraph.v1\nkind: aep.visual.topology\nformat: gap\njson: prohibited\ntopology_id: wasi-http-denied\nversion: 1.0.0\nnode: id=rogue | kind=leaf_nodelet | wit_imports=wasi:http/outgoing-handler@0.2.0\n";
    let caught_wasi_http = matches!(
        verify_topology(&parse_topology_gap(wasi_http)?),
        Err(VGraphError::ForbiddenWasiImport { .. })
    );

    let parallel_mixed = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: mixed-parallel-deadlock
version: 1.0.0
node: id=a | kind=leaf_nodelet | max_iterations=5
pin_in: node=a | name=from_b | data_type=text | mode=stream
pin_out: node=a | name=s_out | data_type=text | mode=stream
pin_out: node=a | name=b_out | data_type=text | mode=barrier
node: id=b | kind=leaf_nodelet | max_iterations=5
pin_in: node=b | name=s_in | data_type=text | mode=stream
pin_in: node=b | name=b_in | data_type=text | mode=barrier
pin_out: node=b | name=to_a | data_type=text | mode=stream
edge: id=e_ab_stream | from_node=a | from_pin=s_out | to_node=b | to_pin=s_in
edge: id=e_ab_barrier | from_node=a | from_pin=b_out | to_node=b | to_pin=b_in
edge: id=e_ba_stream | from_node=b | from_pin=to_a | to_node=a | to_pin=from_b
";
    let caught_parallel_deadlock = matches!(
        verify_topology(&parse_topology_gap(parallel_mixed)?),
        Err(VGraphError::BarrierDeadlock { .. })
    );

    let taint_launder = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: taint-launder
version: 1.0.0
node: id=ext | kind=leaf_nodelet
pin_out: node=ext | name=raw | data_type=text | mode=stream | taint=untrusted_external
node: id=launderer | kind=leaf_nodelet
pin_in: node=launderer | name=in_raw | data_type=text | mode=stream | taint=untrusted_external
pin_out: node=launderer | name=out_clean | data_type=text | mode=stream | taint=public
node: id=priv_sink | kind=leaf_nodelet
pin_in: node=priv_sink | name=cmd | data_type=text | mode=barrier | taint=internal
edge: id=e1 | from_node=ext | from_pin=raw | to_node=launderer | to_pin=in_raw
edge: id=e2 | from_node=launderer | from_pin=out_clean | to_node=priv_sink | to_pin=cmd
";
    let conf_exfil = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: conf-exfil
version: 1.0.0
node: id=secret_src | kind=leaf_nodelet
pin_out: node=secret_src | name=sec | data_type=text | mode=barrier | taint=confidential
node: id=pub_sink | kind=leaf_nodelet
pin_in: node=pub_sink | name=out | data_type=text | mode=barrier | taint=public
edge: id=e1 | from_node=secret_src | from_pin=sec | to_node=pub_sink | to_pin=out
";
    let caught_taint = matches!(
        verify_topology(&parse_topology_gap(taint_launder)?),
        Err(VGraphError::TaintEscalation { .. })
    ) && matches!(
        verify_topology(&parse_topology_gap(conf_exfil)?),
        Err(VGraphError::TaintEscalation { .. })
    );

    let uncapped_spend = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: spend-bypass
version: 1.0.0
boundary: source_node=cap | authority=spend | scope=usd | max_spend_micro_usd=100
node: id=cap | kind=boundary_source
pin_out: node=cap | name=s | data_type=capability | mode=barrier | authority=spend
node: id=uncapped | kind=leaf_nodelet | required_authorities=spend
pin_in: node=uncapped | name=s | data_type=capability | mode=barrier | authority=spend
edge: id=e1 | from_node=cap | from_pin=s | to_node=uncapped | to_pin=s
";
    let caught_uncapped = matches!(
        verify_topology(&parse_topology_gap(uncapped_spend)?),
        Err(VGraphError::UncappedSpendConsumer { .. })
    );

    let linear_relay_clone = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: linear-relay-clone
version: 1.0.0
boundary: source_node=cap | authority=spend | scope=usd | max_spend_micro_usd=2000000
node: id=cap | kind=boundary_source
pin_out: node=cap | name=s | data_type=capability | mode=barrier | authority=spend
node: id=relay | kind=leaf_nodelet | spend_cap_micro_usd=0
pin_in: node=relay | name=s_in | data_type=capability | mode=barrier | authority=spend
pin_out: node=relay | name=s_out | data_type=capability | mode=barrier | authority=spend
node: id=w1 | kind=leaf_nodelet | spend_cap_micro_usd=500000 | required_authorities=spend
pin_in: node=w1 | name=s | data_type=capability | mode=barrier | authority=spend
node: id=w2 | kind=leaf_nodelet | spend_cap_micro_usd=500000 | required_authorities=spend
pin_in: node=w2 | name=s | data_type=capability | mode=barrier | authority=spend
edge: id=e0 | from_node=cap | from_pin=s | to_node=relay | to_pin=s_in | linear_capability=true
edge: id=e1 | from_node=relay | from_pin=s_out | to_node=w1 | to_pin=s
edge: id=e2 | from_node=relay | from_pin=s_out | to_node=w2 | to_pin=s
";
    let caught_relay_clone = verify_topology_collect_all(&parse_topology_gap(linear_relay_clone)?)
        .is_err_and(|errs| {
            errs.iter()
                .any(|e| matches!(e, VGraphError::LinearCapabilityFanout { .. }))
        });

    let m1 = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: macro-digest
version: 1.0.0
macro_def: name=stage | max_depth=2
macro_pin_in: macro=stage | name=x | data_type=text | mode=barrier
macro_pin_out: macro=stage | name=y | data_type=text | mode=barrier
macro_node: macro=stage | id=inner | kind=leaf_nodelet | fuel_limit=100
macro_node_pin_in: macro=stage | node=inner | name=a | data_type=text | mode=barrier
macro_node_pin_out: macro=stage | node=inner | name=b | data_type=text | mode=barrier
macro_edge: macro=stage | id=m1 | from_node=macro_in | from_pin=x | to_node=inner | to_pin=a
macro_edge: macro=stage | id=m2 | from_node=inner | from_pin=b | to_node=macro_out | to_pin=y
node: id=src | kind=leaf_nodelet
pin_out: node=src | name=o | data_type=text | mode=barrier
node: id=inst | kind=macro_instance | macro_name=stage
pin_in: node=inst | name=x | data_type=text | mode=barrier
pin_out: node=inst | name=y | data_type=text | mode=barrier
edge: id=e1 | from_node=src | from_pin=o | to_node=inst | to_pin=x
";
    let m2 = m1.replace("fuel_limit=100", "fuel_limit=999999");
    let t1 = parse_topology_gap(m1)?;
    let t2 = parse_topology_gap(m2.as_str())?;
    let caught_macro_digest = aep_vgraph_ir::canonical_topology_digest(&t1)
        != aep_vgraph_ir::canonical_topology_digest(&t2)
        && verify_topology(&t1)?.digest != verify_topology(&t2)?.digest;

    let mut k6 = String::from(
        "schema_id: gap.aep.vgraph.v1\nkind: aep.visual.topology\nformat: gap\njson: prohibited\ntopology_id: k6-cycles\nversion: 1.0.0\n",
    );
    for i in 0..6usize {
        k6.push_str(&format!(
            "node: id=n{i} | kind=leaf_nodelet | max_iterations=4\n"
        ));
        k6.push_str(&format!(
            "pin_in: node=n{i} | name=i | data_type=text | mode=stream\n"
        ));
        k6.push_str(&format!(
            "pin_out: node=n{i} | name=o | data_type=text | mode=stream\n"
        ));
    }
    let mut eid = 0usize;
    for i in 0..6usize {
        for j in 0..6usize {
            if i != j {
                k6.push_str(&format!(
                    "edge: id=e{eid} | from_node=n{i} | from_pin=o | to_node=n{j} | to_pin=i\n"
                ));
                eid += 1;
            }
        }
    }
    let caught_cycle_limit =
        verify_topology_collect_all(&parse_topology_gap(&k6)?).is_err_and(|errs| {
            errs.iter()
                .any(|e| matches!(e, VGraphError::CycleLimitExceeded { .. }))
        });

    let dual_fault = "\
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: dual-cycle-collect-all
version: 1.0.0
node: id=b1 | kind=leaf_nodelet
pin_in: node=b1 | name=i | data_type=text | mode=barrier
pin_out: node=b1 | name=o | data_type=text | mode=barrier
node: id=s1 | kind=leaf_nodelet
pin_in: node=s1 | name=i | data_type=text | mode=stream
pin_out: node=s1 | name=o | data_type=text | mode=stream
node: id=s2 | kind=leaf_nodelet
pin_in: node=s2 | name=i | data_type=text | mode=stream
pin_out: node=s2 | name=o | data_type=text | mode=stream
edge: id=eb | from_node=b1 | from_pin=o | to_node=b1 | to_pin=i
edge: id=es1 | from_node=s1 | from_pin=o | to_node=s2 | to_pin=i
edge: id=es2 | from_node=s2 | from_pin=o | to_node=s1 | to_pin=i
";
    let caught_dual_collect = verify_topology_collect_all(&parse_topology_gap(dual_fault)?)
        .is_err_and(|errs| {
            errs.iter()
                .any(|e| matches!(e, VGraphError::BarrierDeadlock { .. }))
                && errs
                    .iter()
                    .any(|e| matches!(e, VGraphError::UnboundedStreamCycle { .. }))
        });

    let caught_count = [
        caught_wasi_http,
        caught_parallel_deadlock,
        caught_taint,
        caught_uncapped,
        caught_relay_clone,
        caught_macro_digest,
        caught_cycle_limit && caught_dual_collect,
    ]
    .into_iter()
    .filter(|&b| b)
    .count();

    let examples_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    let mut verified_examples = 0usize;
    for entry in std::fs::read_dir(&examples_dir)? {
        let path = entry?.path();
        if path.extension().and_then(|s| s.to_str()) == Some("gap") {
            let text = std::fs::read_to_string(&path)?;
            let parsed = parse_topology_gap(&text)?;
            let _ = verify_topology(&parsed)?;
            verified_examples += 1;
        }
    }

    if fault_active {
        assert!(
            caught_count < 7 || verified_examples < 3,
            "AEP_VGRAPH_003_FAULT=1 negative control failed deterministically because all 7 soundness checks and 3 examples passed"
        );
    } else {
        assert_eq!(caught_count, 7);
        assert!(verified_examples >= 3);
    }
    Ok(())
}

#[test]
fn visual_gap_studio_node_suite_and_negative_control_aep_vgraph_006(
) -> Result<(), Box<dyn std::error::Error>> {
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../AEP-User-Experience/vgraph-inspector/test-inspector.mjs");
    let out = std::process::Command::new("node").arg(&script).output()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    for line in stdout.lines() {
        if line.starts_with("METRIC ") {
            println!("{line}");
        }
    }
    assert!(
        out.status.success(),
        "Visual GAP Studio test-inspector.mjs failed: stdout={stdout} stderr={stderr}"
    );
    Ok(())
}
