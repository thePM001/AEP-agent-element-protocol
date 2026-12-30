#![forbid(unsafe_code)]

//! Cross-format YAML-versus-JSON canonical determinism, monotonic policy
//! composition and automated SHA-256 cross-repo byte-pin parity tests for
//! `aep-gap` backed by byte-pinned `gap-canon-kernel`.

use aep_gap::{
    compile_canonical_source, compose_gap_sources, decode_canonical, policy_allows, sha256_bytes,
    sha256_hex, GapChecker, PolicyRequest,
};
use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    match manifest
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
    {
        Some(root) => root.to_path_buf(),
        None => manifest,
    }
}

/// RFC 4648 lowercase base32 without padding matching `check-gap-pin.mjs`.
fn base32_lower(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::new();
    let mut bits = 0u32;
    let mut value = 0u32;
    for &b in bytes {
        value = (value << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            let idx = ((value >> (bits - 5)) & 31) as usize;
            out.push(ALPHABET[idx] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        let idx = ((value << (5 - bits)) & 31) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

#[test]
fn yaml_and_json_gap_v13_compile_to_bit_identical_canonical_bytes() -> Result<(), String> {
    let checker = GapChecker::new()?;
    let yaml_doc = "\
address:
  domain: com.example.finance
  id: pay.v1
pattern:
  guard: \"true\"
  constraints:
    - rollback_ready
    - no_pii
action:
  type: template
  content: authorize payment
weight: 1.0
composition:
  type: atomic
metadata:
  provenance: system.seed
  version: 1.0.0
  stability: stable
  wrap: finance
  agent_permission:
    - agent_id: agent-b
      action: finance.audit
    - agent_id: agent-a
      action: finance.pay
";

    let json_doc = r#"{
      "metadata": {
        "agent_permission": [
          { "action": "finance.pay", "agent_id": "agent-a" },
          { "action": "finance.audit", "agent_id": "agent-b" }
        ],
        "wrap": "finance",
        "stability": "stable",
        "version": "1.0.0",
        "provenance": "system.seed"
      },
      "composition": { "type": "atomic" },
      "weight": 1.0,
      "action": { "content": "authorize payment", "type": "template" },
      "pattern": {
        "constraints": ["no_pii", "rollback_ready"],
        "guard": "true"
      },
      "address": { "id": "pay.v1", "domain": "com.example.finance" }
    }"#;

    let from_yaml = compile_canonical_source(&checker, yaml_doc)
        .map_err(|probs| format!("yaml compile failed: {probs:?}"))?;
    let from_json = compile_canonical_source(&checker, json_doc)
        .map_err(|probs| format!("json compile failed: {probs:?}"))?;

    assert_eq!(from_yaml.len(), 1);
    assert_eq!(from_yaml, from_json);
    assert_eq!(sha256_hex(&from_yaml[0]), sha256_hex(&from_json[0]));

    let decoded = decode_canonical(&from_yaml[0]).map_err(|e| format!("decode failed: {e}"))?;
    assert_eq!(
        decoded.address_domains,
        vec![String::from("com.example.finance")]
    );
    assert_eq!(decoded.address_ids, vec![String::from("pay.v1")]);
    assert_eq!(decoded.required_wraps, vec![String::from("finance")]);
    Ok(())
}

#[test]
fn compose_gap_sources_enforces_monotonic_meet_semantics() -> Result<(), String> {
    let checker = GapChecker::new()?;
    let policy_a = "\
address:
  domain: com.example.ops
  id: policy-a.v1
pattern:
  guard: \"true\"
  constraints:
    - no_pii
action:
  type: template
  content: policy a
weight: 0.9
composition:
  type: atomic
metadata:
  provenance: system.seed
  version: 1.0.0
  stability: stable
  wrap: finance
  agent_permission:
    - agent_id: agent-a
      action: ops.read
    - agent_id: agent-a
      action: ops.write
";

    let policy_b = "\
address:
  domain: com.example.ops
  id: policy-b.v1
pattern:
  guard: \"true\"
  constraints:
    - human_approved
action:
  type: template
  content: policy b
weight: 0.7
composition:
  type: atomic
metadata:
  provenance: system.seed
  version: 1.0.0
  stability: stable
  wrap: audit
  agent_permission:
    - agent_id: agent-a
      action: ops.read
    - agent_id: agent-b
      action: ops.deploy
";

    let composed_ab = compose_gap_sources(&checker, policy_a, policy_b)
        .map_err(|probs| format!("compose a+b failed: {probs:?}"))?;
    let composed_ba = compose_gap_sources(&checker, policy_b, policy_a)
        .map_err(|probs| format!("compose b+a failed: {probs:?}"))?;
    assert_eq!(composed_ab, composed_ba);
    assert_eq!(composed_ab.weight_micros, 700_000);

    let allowed_req = PolicyRequest {
        agent_id: String::from("agent-a"),
        action: String::from("ops.read"),
        wraps: vec![String::from("finance"), String::from("audit")],
        satisfied_invariants: vec![String::from("no_pii"), String::from("human_approved")],
    };
    assert!(policy_allows(&composed_ab, &allowed_req));

    let missing_perm_req = PolicyRequest {
        agent_id: String::from("agent-a"),
        action: String::from("ops.write"),
        wraps: vec![String::from("finance"), String::from("audit")],
        satisfied_invariants: vec![String::from("no_pii"), String::from("human_approved")],
    };
    assert!(!policy_allows(&composed_ab, &missing_perm_req));

    let missing_inv_req = PolicyRequest {
        agent_id: String::from("agent-a"),
        action: String::from("ops.read"),
        wraps: vec![String::from("finance"), String::from("audit")],
        satisfied_invariants: vec![String::from("no_pii")],
    };
    assert!(!policy_allows(&composed_ab, &missing_inv_req));
    Ok(())
}

#[test]
fn cross_repo_gap_canon_kernel_byte_pin_sha256_parity_is_100_pct() -> Result<(), String> {
    let root = repo_root();
    let pin_path = root.join("AEP-Components/gap/gap-pin.txt");
    let pin_text =
        fs::read_to_string(&pin_path).map_err(|e| format!("read {}: {e}", pin_path.display()))?;

    let required_pins = [
        (
            "packages/gap-canon-kernel/Cargo.toml",
            "AEP-Components/gap-canon-kernel/crate/Cargo.toml",
        ),
        (
            "packages/gap-canon-kernel/src/lib.rs",
            "AEP-Components/gap-canon-kernel/crate/src/lib.rs",
        ),
        (
            "packages/gap-canon-kernel/src/vgraph.rs",
            "AEP-Components/gap-canon-kernel/crate/src/vgraph.rs",
        ),
        (
            "packages/gap-canon-kernel/tests/determinism.rs",
            "AEP-Components/gap-canon-kernel/crate/tests/determinism.rs",
        ),
        ("gap-versions.toml", "AEP-Components/gap/gap-versions.toml"),
    ];

    let mut total_checks = 0usize;
    let mut matched_checks = 0usize;

    for (gap_rel, aep_rel) in required_pins {
        total_checks += 1;
        let expected_b32 = pin_text
            .lines()
            .filter_map(|line| {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() == 4
                    && parts[0] == "file"
                    && parts[2] == gap_rel
                    && parts[3] == aep_rel
                {
                    Some(parts[1].to_string())
                } else {
                    None
                }
            })
            .next()
            .ok_or_else(|| {
                format!("gap-pin.txt missing byte-pin entry for {gap_rel} -> {aep_rel}")
            })?;

        let raw =
            fs::read(root.join(aep_rel)).map_err(|e| format!("read pinned file {aep_rel}: {e}"))?;
        let actual_b32 = base32_lower(&sha256_bytes(&raw));
        if actual_b32 == expected_b32 {
            matched_checks += 1;
        }
        assert_eq!(
            actual_b32, expected_b32,
            "byte-pin SHA-256 base32 mismatch for {aep_rel}"
        );
    }

    // Also verify Lean extraction-manifest.toml rust_source_sha256 matches the pinned lib.rs.
    total_checks += 1;
    let manifest_path = root.join("AEP-Components/lean/extraction-manifest.toml");
    let manifest_text = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
    let lib_bytes = fs::read(root.join("AEP-Components/gap-canon-kernel/crate/src/lib.rs"))
        .map_err(|e| format!("read lib.rs: {e}"))?;
    let lib_hex = sha256_hex(&lib_bytes);
    let expected_line = format!("rust_source_sha256 = \"{lib_hex}\"");
    if manifest_text.contains(&expected_line) {
        matched_checks += 1;
    }
    assert!(
        manifest_text.contains(&expected_line),
        "extraction-manifest.toml missing matching gap-canon-kernel rust_source_sha256 {lib_hex}"
    );

    let parity_pct = (matched_checks as f64 / total_checks as f64) * 100.0;
    println!("METRIC cross_repo_pin_parity_pct={parity_pct:.1}");
    assert!((parity_pct - 100.0).abs() < f64::EPSILON);
    Ok(())
}

#[test]
fn shipped_aep_gap_policies_compile_canonically_and_roundtrip() -> Result<(), String> {
    let root = repo_root();
    let checker = GapChecker::new()?;
    let policies_dir = root.join("AEP-Components/gap/policies/reference");
    let entries = fs::read_dir(&policies_dir)
        .map_err(|e| format!("read_dir {}: {e}", policies_dir.display()))?;
    let mut compiled_docs = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("gap") {
            continue;
        }
        let text =
            fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let report = checker.check_source(&text);
        if !report.ok() {
            continue;
        }
        let payloads = compile_canonical_source(&checker, &text)
            .map_err(|p| format!("compile {}: {p:?}", path.display()))?;
        for bytes in payloads {
            let decoded =
                decode_canonical(&bytes).map_err(|e| format!("decode {}: {e}", path.display()))?;
            assert_eq!(aep_gap::canonicalize_ast(&decoded), decoded);
            assert_eq!(aep_gap::encode_canonical(&decoded), bytes);
            let digest = aep_gap::canonical_policy_digest_hex(&decoded);
            assert_eq!(digest.len(), 64);
            compiled_docs += 1;
        }
    }
    assert!(
        compiled_docs >= 1,
        "expected at least one shipped policy in AEP-Components/gap/policies/reference to compile canonically"
    );
    Ok(())
}
