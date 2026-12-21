{
  "address": {
    "domain": "aep.reference.x402buyer",
    "id": "x402-buyer-firewall.v1"
  },
  "pattern": {
    "guard": "action_path == 'economics:x402:pay'",
    "constraints": [
      "hard: x402.proposed_micro_usd <= x402.max_per_call_micro_usd",
      "hard: x402.rolling_24h_after_micro_usd <= x402.rolling_24h_micro_usd",
      "hard: x402.facilitator_host in x402.allowed_facilitators",
      "hard: x402.resource_host in x402.allowed_hosts",
      "hard: x402.network in x402.allowed_networks",
      "hard: x402.authorization_kind != 'approve' and x402.authorization_kind != 'ApproveChecked'",
      "hard: x402.signer_isolated_outside_caw == true",
      "hard: economics.scanner_clean == true"
    ]
  },
  "action": {
    "type": "template",
    "content": "Gate outbound x402 v2 payment proposals inside the single collect-all Admit pass with exact integer micro-USD caps, facilitator and host allowlists, signer isolation and Scanners inspection."
  },
  "weight": 1.0,
  "composition": {
    "type": "atomic"
  },
  "metadata": {
    "provenance": "aep.reference.x402buyer",
    "version": "1.0.0",
    "stability": "stable",
    "aep_version": "2.9.0"
  },
  "extensions": {
    "aep": {
      "x402_buyer": {
        "max_per_call_micro_usd": 1000000,
        "rolling_24h_micro_usd": 10000000,
        "human_fallback_above_micro_usd": 1000000,
        "max_header_bytes": 16384,
        "max_json_depth": 32,
        "reject_approval_only": true,
        "require_signer_isolation": true,
        "allowed_networks": [
          "eip155:8453",
          "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
        ],
        "allowed_assets": [
          "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
          "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
        ],
        "allowed_facilitators": [
          "api.cdp.coinbase.com"
        ],
        "allowed_hosts": [
          "api.fa.newlisbon.agency",
          "api.venice.ai"
        ],
        "attach_agentmesh_kya": true,
        "echo_bazaar_extension": true
      }
    }
  }
}
