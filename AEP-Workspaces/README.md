# AEP Workspaces

Status: active (experimental). Default generic workspace system for AEP 2.9 in harmony with `aep-ede`, `aep-caw` and `aep-base-node`.

## What it is

AEP Workspaces gives any team adopting AEP 2.9 a declarative structure for organizing multiple repositories, isolation lanes, GAP policies, wrap coverage and per-lane verification commands without writing custom glue scripts.

Every control lives in operator-owned GAP manifests (`aep-workspaces.gap` and per-workspace `workspace.gap`). The `aep-workspace` CLI composes AEP 2.9's existing security boundaries directly:

- `aep-ede` (`AEP-Components/ede`) owns git drafting, scanning and promotion **outside** the sandbox.
- `aep-caw` (`AEP-CAWs-RustGvisor`) executes every agent tool command and declared `verify_commands` **inside** a rootless gVisor sandbox mounted strictly on `aep-ede path <draft>`.
- `aep-base-node` (`AEP-Base-Node`) owns the kernel dock and admission walls.
- `aep-workspace` binds each `(workspace, lane, repo, branch, agent)` session to its `(ede_draft_id, caw_session_id)` pair in a SHA-256 hash-chained ledger (`workspace-ledger.jsonl`) and enforces **DENY on miss** for unknown keys, foreign repositories, missing CAW profiles, unverified trees and tampered ledgers.

## Layout

| Path | Role |
| --- | --- |
| `crate/` | Rust library (`aep-workspaces`) and CLI binary (`aep-workspace`) |
| `templates/default-workspace/` | Single-workspace starter template ready to copy or scaffold |
| `examples/default-topology/` | Generic 3-workspace reference setup (`app`, `shared-libs`, `ops-release`) |
| `proof/workspace-e2e.sh` | End-to-end harmony proof covering happy path, rollback, stale digest guard and ledger verification |

The canonical GAP reference schema and sample definitions live in [workspace-default.gap](../AEP-Components/gap/policies/reference/workspace-default.gap) and are validated by `validateWorkspaceTopologyDoc` and `validateWorkspaceDefinitionDoc` in `AEP-Components/gap/lib/gap-compile.mjs`.

## Quickstart

Build the CLI from the repository root:

```bash
cargo build -p aep-workspaces --bin aep-workspace
```

Scaffold a new default or multi-workspace topology and verify it:

```bash
aep-workspace init ./my-workspaces --template multi-workspace
aep-workspace --root ./my-workspaces check
aep-workspace --root ./my-workspaces list
```

Run a full paired EDE + CAW lifecycle with in-sandbox verification:

```bash
aep-workspace --root ./my-workspaces open app owner/product-app main --lane review --agent coding-agent
aep-workspace --root ./my-workspaces exec <work_id> cargo test --offline
aep-workspace --root ./my-workspaces scan <work_id>
aep-workspace --root ./my-workspaces verify <work_id>
aep-workspace --root ./my-workspaces promote <work_id> -m "feat: add verified feature"
aep-workspace --root ./my-workspaces ledger-check
```

## Security Guarantees

1. **Zero `.git` or key exposure in CAW:** `aep-workspace open` verifies that the draft working tree returned by `aep-ede path` contains no `.git` directory before mounting it into `aep-caw session create`. The `.git` folder beside the draft tree, EDE record root, EDE seal key and agent ML-DSA-65 signing key remain outside every gVisor mount.
2. **Atomic draft rollback on CAW failure:** If `aep-caw session create` fails after `aep-ede seed`, `aep-workspace open` automatically calls `aep-ede expire` and appends a `rolled_back` entry to the ledger so zero orphaned drafts leak.
3. **Manifest-only variables:** `aep-caw session create --var` values come strictly from `lanes.<lane>.toolset_vars` in `workspace.gap` and never from caller environment variables.
4. **Verified-tree digest binding:** `aep-workspace verify <work_id>` hashes the working tree, runs every declared `verify_commands` entry inside the paired CAW sandbox and binds the green tree digest into the pairing record and hash-chained ledger. Editing any file after `verify` invalidates `promote` until `verify` passes again.
5. **DENY on miss parsing:** Both topology and workspace manifests enforce `deny_unknown_fields`, strict slug/repo/branch grammars, non-overlapping mutable repository ownership across workspaces and SHA-256 chain integrity across `workspace-ledger.jsonl`.

## Optimum Usage Patterns

- **Isolate by blast radius:** Use `--template multi-workspace` (`app`, `shared-libs`, `ops-release`) whenever a team owns more than one repository. Keep mutable ownership of every `owner/repo` exclusive to one workspace so `aep-workspace check` guarantees zero cross-workspace collisions.
- **Separate iteration from landing across lanes:** Keep `ede.promote` out of the `dev` lane (`caw_profile: ede-draft`) so coding agents can iterate and run `verify` freely without landing directly; require `review` (`require_clean_scan: true` and `require_green_verify: true`) for branch/PR promotion and `release` (`caw_profile: restricted`) for host staging.
- **Keep `verify_commands` offline and deterministic:** Declare fast offline build, lint and test commands per lane in `workspace.gap` (or invoke a versioned check script inside the repo for multi-step checks).
- **Bound agent consumption:** Set conservative `quotas.max_active_drafts`, `quotas.draft_quota_bytes` and `time_limit_secs` per lane and run `aep-workspace ledger-check` plus `aep-ede sweep` regularly.

## Host Deployment

For full production deployment (OS user separation between `aep` and `aep-ede`, pinned gVisor installation, Base Node dock grants, GAP profile compilation, `aep-caw doctor`, `aep-workspace check --live` and daily agent harness operation), follow the complete operator guide in [`AEP-User-Experience/docs/AEP-WORKSPACES-DEPLOYMENT-GUIDE.md`](../AEP-User-Experience/docs/AEP-WORKSPACES-DEPLOYMENT-GUIDE.md).

## Limits

- `aep-workspace` is an orchestrator over `aep-ede`, `aep-caw` and `aep-base-node`; host privilege separation still depends on running `aep-ede` under the dedicated EDE user and running agent commands through `aep-caw` as a non-root user.
- `verify_commands` splits quoted command arguments without invoking a host shell; compound pipelines belong inside a tracked script inside the repository or CAW toolset.
- Multi-host scheduling and autonomous daemon orchestration remain out of scope for AEP 2.9.

## Test and Proof

```bash
cargo test -p aep-workspaces
aep-workspace --root AEP-Workspaces/examples/default-topology check
bash AEP-Workspaces/proof/workspace-e2e.sh
```
