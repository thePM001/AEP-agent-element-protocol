{
  "address": {
    "domain": "aep.reference.latticememory",
    "id": "lattice-memory.v1"
  },
  "pattern": {
    "guard": "true",
    "constraints": [
      "hard: memory.body_on_judged_domain == false",
      "hard: memory.verdict_bypass_allowed == false",
      "hard: memory.memo_policy_scoped == true",
      "hard: memory.capacity_per_domain >= 1",
      "hard: memory.capacity_per_domain <= 1000000",
      "hard: memory.simhash_min_score >= 0",
      "hard: memory.simhash_min_score <= 256",
      "hard: memory.max_segment_records >= 1000",
      "hard: memory.retain_sealed_segments >= 1"
    ]
  },
  "action": {
    "type": "template",
    "content": "Enforce non-hyperbolic discrete Lattice Memory bounds, proposal-body prohibition on judged domains, policy-scoped 16-shard exact memo isolation, online segmented epoch retention, symlink containment and Coupled Double-Helix Evidence Ledger attestation without skipping any Admit Gate wall."
  },
  "weight": 1.0,
  "composition": {
    "type": "atomic"
  },
  "metadata": {
    "provenance": "aep.reference.latticememory",
    "version": "1.0.0",
    "stability": "stable",
    "aep_version": "2.9.0"
  },
  "extensions": {
    "aep": {
      "lattice_memory": {
        "enabled": true,
        "durable_fsync": false,
        "body_prohibited_on_judged_domains": true,
        "verdict_bypass_allowed": false,
        "memo_policy_scoped": true,
        "capacity_per_domain": 100000,
        "simhash_min_score": 230,
        "lookup_table_domains": 16,
        "memo_capacity": 8192,
        "memo_max_bytes": 16777216,
        "retention": {
          "max_segment_records": 50000,
          "retain_sealed_segments": 4,
          "require_helix_anchor_before_prune": true
        },
        "domain_allowlist": [
          "admit",
          "admit.inference_engine",
          "admit.validation_engine",
          "admit.future_features",
          "admit.regulation_module",
          "intent",
          "graph",
          "dynaep"
        ]
      }
    }
  }
}
