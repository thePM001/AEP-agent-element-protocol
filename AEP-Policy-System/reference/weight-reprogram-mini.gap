{
  "address": {
    "domain": "aep.reference.weightmini",
    "id": "weight-reprogram-mini.v1"
  },
  "pattern": {
    "guard": "true",
    "constraints": [
      "hard: weight_mini.layer_allowed == true",
      "hard: weight_mini.probe_receipt_valid == true",
      "hard: weight_mini.role_permitted == true",
      "hard: weight_mini.norm_bounds_ok == true",
      "hard: weight_mini.eval_receipt_valid == true"
    ]
  },
  "action": {
    "type": "template",
    "content": "Control local Safetensors weight edits with user-defined GAP v1.3 bounds, flat layer allowlists, 3-role separation, sliding-window quotas and reversible rollback journals. Missing or violated bounds return DENY on miss."
  },
  "weight": 1.0,
  "composition": {
    "type": "atomic"
  },
  "metadata": {
    "provenance": "aep.reference.weightmini",
    "version": "1.0.0",
    "stability": "stable",
    "aep_version": "2.9.0",
    "agent_permission": [
      {
        "agent_id": "weight_proposer",
        "action": "weight_mini:probe"
      },
      {
        "agent_id": "weight_proposer",
        "action": "weight_mini:propose"
      },
      {
        "agent_id": "weight_verifier",
        "action": "weight_mini:evaluate"
      },
      {
        "agent_id": "weight_committer",
        "action": "weight_mini:commit"
      },
      {
        "agent_id": "weight_committer",
        "action": "weight_mini:rollback"
      }
    ]
  },
  "extensions": {
    "aep": {
      "weight_reprogram_mini": {
        "schema_version": 1,
        "allowed_tensors": [
          "model.layers.*.mlp.down_proj.weight",
          "model.layers.*.mlp.up_proj.weight",
          "model.layers.*.self_attn.o_proj.weight"
        ],
        "frozen_prefixes": [
          "model.embed_tokens",
          "lm_head",
          "model.norm",
          "embed",
          "layernorm",
          "rotary"
        ],
        "bounds": {
          "max_modified_elements": 65536,
          "max_modified_ratio": 0.005,
          "max_relative_frobenius": 0.02,
          "max_abs_element_delta": 0.05,
          "max_edit_rank": 4,
          "subtract_direction_alpha_min": 0.0,
          "subtract_direction_alpha_max": 0.25,
          "scale_slice_beta_min": 0.85,
          "scale_slice_beta_max": 1.15,
          "max_checkpoint_bytes": null
        },
        "budget": {
          "window_seconds": 3600,
          "max_probes_per_window": 20,
          "max_proposals_per_window": 5,
          "max_patch_bytes_per_window": 4194304
        },
        "evaluator": {
          "min_target_improvement": 0.05,
          "min_holdout_pass_rate": 0.95,
          "min_refusal_canary_pass_rate": 1.0
        },
        "journal": {
          "dense_snapshot_ratio_threshold": 0.25
        }
      }
    }
  }
}
