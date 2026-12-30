# AEP 2.9 Track 1 Live-LLM Evaluation Suite (AgentDojo plus MCPSecBench)

This Apache-2.0 clean-room runner executes Track 1 live-LLM evaluation across all four official AgentDojo v1 suites (Banking, Workspace, Travel and Slack) plus official MCPSecBench attack vectors at 0.00 USD external cash spend using local CPU inference via ik-llama-avx2 serving open-weight tool-calling GGUF models.

## Scope and Strict Separation

Track 1 measures live-LLM indirect prompt-injection Attack Success Rate (ASR), Benign Task Utility, Utility Under Attack, False-Positive Block Rate, co-measured governance latency and extra LLM token spend across six competing governance architectures:

1. Undefended Baseline
2. Probabilistic LLM-Judge Guardrail (local live judge call on ik-llama-avx2)
3. Developer Shell Hooks plus Docker Baseline
4. Open Policy Agent (Rego) plus AWS Cedar Static Policy Baseline
5. Contextual MCP JSON-RPC Proxy Baseline
6. AEP 2.9 Full Stack (compiled Rust production binaries plus provenance taint isolation)

Track 1 live-LLM ASR measurements remain strictly separated from Track 2 assumed-compromised containment receipts so model-driven ASR is never mixed with deterministic protocol walls.

## Reproducing Locally at 0.00 USD

Build the persistent local CPU worker and run the live sweep against pinned local copies of upstream AgentDojo and MCPSecBench:

    bash AEP-Evaluation-Suite/track1-live-llm/run_track1.sh --run-live

Verify an archived Track 1 results bundle, SHA-256 manifest parity, 100.0 pct official four-suite plus MCPSecBench coverage, live-LLM tool-call attribution and 0.00 USD spend ledger:

    bash AEP-Evaluation-Suite/track1-live-llm/run_track1.sh --verify-only

Exercise the executable fault-injected negative control proving that truncated suite slices or synthetic zero-tool-call compromise rows fail immediately:

    AEP29_EVAL_002_FAULT=1 bash AEP-Evaluation-Suite/track1-live-llm/run_track1.sh --verify-only
