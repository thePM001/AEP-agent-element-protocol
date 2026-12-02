{
  "address": {
    "domain": "aep.reference.economics",
    "id": "economics.v1"
  },
  "pattern": {
    "guard": "true",
    "constraints": [
      "hard: economics.model_priced == true",
      "hard: economics.request_micro_usd <= economics.caps_micro_usd.per_request",
      "hard: economics.session_micro_usd <= economics.caps_micro_usd.per_session",
      "hard: economics.agent_micro_usd <= economics.caps_micro_usd.per_agent",
      "hard: economics.workspace_micro_usd <= economics.caps_micro_usd.per_workspace",
      "hard: economics.velocity_micro_usd <= economics.velocity.max_spend_micro_usd",
      "hard: economics.x402_unsettled_micro_usd <= economics.x402_max_unsettled_micro_usd"
    ]
  },
  "action": {
    "type": "template",
    "content": "Enforce exact integer micro-USD request, session, agent and workspace caps, sliding-window spend velocity, governed-block spend cooldowns, x402 unsettled ceilings, Scanners URL/redaction gates, dynAEP causal parents and Evidence Ledger audit sealing in one collect-all Admit pass."
  },
  "weight": 1.0,
  "composition": {
    "type": "atomic"
  },
  "metadata": {
    "provenance": "aep.reference.economics",
    "version": "1.0.0",
    "stability": "stable",
    "aep_version": "2.9.0"
  },
  "extensions": {
    "aep": {
      "economics": {
        "deny_unknown_model": true,
        "strict_audit": true,
        "caps_micro_usd": {
          "per_request": 250000,
          "per_session": 2000000,
          "per_agent": 10000000,
          "per_workspace": 50000000
        },
        "velocity": {
          "window_ms": 60000,
          "max_spend_micro_usd": 1000000,
          "max_calls": 60
        },
        "governed_block_guard": {
          "max_consecutive_blocks": 3,
          "cooldown_ms": 60000
        },
        "x402_max_unsettled_micro_usd": 100000
      }
    }
  }
}
