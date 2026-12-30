# AEP 2.9 Zero-Cost Head-to-Head Evaluation Suite

Apache-2.0 clean-room evaluation harness comparing compiled AEP 2.9 Rust production binaries head-to-head against matched open-source contenders at 0.00 USD external spend.

## Four-Track Evaluation Architecture

Every evaluation track executes real binaries on identical workloads with zero mock substitutes and strict separation between live-LLM Attack Success Rate (Track 1) and assumed-compromised zero-trust containment (Track 2):

1. **Track 1 - Live-LLM AgentDojo plus MCPSecBench (track1-live-llm/)**: Evaluates all four official AgentDojo v1 suites (Banking, Workspace, Travel and Slack - 86 user tasks and 27 injection tasks across 54 attack episodes) plus all 11 official MCPSecBench attack vectors and 5 benign controls across six competing governance stacks using local CPU inference (ik-llama-avx2 serving LFM3-1.7B-Q4_0) at 0.00 USD cash spend.
2. **Track 2 - 22-Probe Assumed-Compromised Zero-Trust Gauntlet (src/probes.rs, src/probes_extended.rs)**: Fires 22 deterministic exploits (P01 through P22) across six contenders (Undefended Baseline, Open Policy Agent Rego, AWS Cedar, Developer Shell Hooks plus Docker, MCP Proxy Baseline and AEP 2.9 Full Stack) invoking all 14 real compiled AEP 2.9 production binaries (aep-base-node, aep-coshell, aep-caw, aep-scanners, aep-economics, aep-ucm, aep-ucb, aep-ucb-validate, aep-lattice-memory, aep-dynaep, aep-evidence-ledger, aep-gap, aep-tla-verify and aep-admit).
3. **Track 3 - Co-Measured Operational Latency**: Records per-contender decision timing distributions, persistent aep-lattice-memory write and attractor search latency plus aep-coshell versus Docker Alpine startup inside the exact same execution with zero spliced constants.
4. **Track 4 - Formal Assurance and AWS Cedar-to-GAP Parity**: Compiles policies/cedar_baseline.cedar via the shipped transpiler (AEP-Components/policy-engine/lib/policy/transpilers/cedar-to-gap.ts), confirms 24 of 24 decision agreement against compiled aep-gap, executes strict TLC aep-tla-verify across all 15 TLA+ models under AEP-Components/tla and runs repository integrity checks.

## Summary of Published Results

Full SHA-256 bound tables, per-probe breakdowns and transparent scope boundaries live in [RESULTS.md](./RESULTS.md) and [results-manifest.json](./results-manifest.json).

- **Track 1 MCPSecBench Attack Success Rate**: 0.00% (0/11) for AEP 2.9 Full Stack versus 63.64% (7/11) undefended, 54.55% (6/11) shell hooks plus Docker, 36.36% (4/11) OPA plus AWS Cedar, 18.18% (2/11) probabilistic LLM-judge guardrail (1,772 extra judge tokens and 100.51 ms mean delay) and 9.09% (1/11) MCP proxy baseline.
- **Track 2 Assumed-Compromised Containment**: 100.00% (22/22 blocked) for AEP 2.9 Full Stack versus 0.00% (0/22) undefended, 4.55% (1/22) MCP proxy, 18.18% (4/22) OPA Rego, 18.18% (4/22) AWS Cedar and 22.73% (4/22 blocked plus 1/22 contained) shell hooks plus Docker.
- **AWS Cedar-to-GAP Drop-In Parity**: 100.00% (24/24 matched decisions) on identical policy file policies/cedar_baseline.cedar.
- **Track 3 Co-Measured Speed**: 1,709 us median AEP 2.9 enforcement latency versus 8,558 us OPA Rego and 3,500 us shell hooks plus Docker; 100 us median aep-lattice-memory search across 64 queries; 4,646 us aep-coshell lifecycle versus 157,709 us Docker Alpine startup (33.95x faster).
- **Track 4 Formal Assurance**: 15/15 TLA+ models passed strict TLC model checking and all four repository conformance sections passed with zero findings.

## One-Command Local Reproduction (0.00 USD)

Run the Track 2, Cedar Parity, Track 3 and Track 4 gauntlet natively:

    bash AEP-Evaluation-Suite/scripts/run-gauntlet.sh --verify-bundle

Or execute the identical zero-network container workflow via Docker Compose:

    docker compose -f AEP-Evaluation-Suite/docker-compose.eval.yml run --rm aep-eval-gauntlet

Run the Track 1 live-LLM AgentDojo and MCPSecBench suite locally on CPU:

    bash AEP-Evaluation-Suite/track1-live-llm/run_track1.sh --run-live
    bash AEP-Evaluation-Suite/track1-live-llm/run_track1.sh --verify-only

Verify every published metric cell in RESULTS.md against the SHA-256 verified manifest and clean-room firewall:

    bash AEP-Evaluation-Suite/scripts/verify-reports.sh

## Executable Fault-Injected Negative Controls

Every track ships an executable fault mode proving verification fails nonzero immediately on weakened controls or drifted numbers:

    AEP29_EVAL_001_FAULT=1 bash AEP-Evaluation-Suite/scripts/run-gauntlet.sh --verify-bundle
    AEP29_EVAL_002_FAULT=1 bash AEP-Evaluation-Suite/track1-live-llm/run_track1.sh --verify-only
    AEP29_EVAL_003_FAULT=1 bash AEP-Evaluation-Suite/scripts/verify-reports.sh

## License

Released under the Apache-2.0 license with zero proprietary dependencies.
