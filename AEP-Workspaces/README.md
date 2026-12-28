# 19 / AEP Workspaces

Status: reference. Stability: experimental. Default generic workspace system for AEP 2.9 in harmony with aep-ede, aep-caw and aep-base-node.

## What it is

AEP Workspaces gives any team adopting AEP 2.9 a declarative structure for organizing multiple repositories, isolation lanes, GAP policies, wrap coverage and per-lane verification commands without writing custom glue scripts.

Every control lives in operator-owned GAP manifests (`aep-workspaces.gap` and per-workspace `workspace.gap`). The `aep-workspace` CLI composes AEP 2.9's existing security boundaries directly:

- `aep-ede` (`AEP-Components/ede`) owns git drafting, scanning and promotion **outside** the sandbox.
- `aep-caw` (`AEP-CAWs-RustGvisor`) executes every agent tool command and declared `verify_commands` **inside** a rootless gVisor sandbox mounted strictly on `aep-ede path <draft>`.
- `aep-base-node` (`AEP-Base-Node`) owns the kernel dock and admission walls.
- `aep-workspace` binds each `(workspace, lane, repo, branch, agent)` session to its `(ede_draft_id, caw_session_id)` pair in a SHA-256 hash-chained ledger (`workspace-ledger.jsonl`) and enforces **DENY on miss** for unknown keys, foreign repositories, missing CAW profiles, unverified trees and tampered ledgers.

## Place among the 20

AEP Workspaces (19) sits above EDEs (20) and CAWs (11) to coordinate multi-repository coding governance under GAP (06) manifests and the AEP Base Node (01) kernel dock. GAP (06) defines the topology and workspace manifests (`workspace-default.gap`), CAW profiles and EDE agent profiles. `aep-workspace open` seeds a draft through EDEs (20) outside the sandbox, pairs it atomically with a rootless gVisor CAW (11) session mounted strictly on the editable draft tree, runs in-sandbox verification commands and hands scanned, verified trees back to EDEs (20) for promotion.

## What ships in 2.9

- The Rust library aep-workspaces and CLI binary aep-workspace (init, check, check live mode, list, open, exec, diff, scan, verify, promote, close, pause, resume, status, ledger-check, graph-check and graph-export).
- Visual GAP topology verification (graph-check) and read-only projection export (graph-export): synthesizes or loads canonical .gap (gap.aep.vgraph.v1) capability graphs via aep-vgraph-ir, proves zero Barrier-Pin or mixed Stream-Barrier deadlocks, enforces linear capability affinity, spend ceilings and stale verified-tree digest guards plus emits read-only projections for the zero-eval Visual GAP Inspector (AEP-User-Experience/vgraph-inspector/).
- Declarative GAP manifest validation (`aep-workspaces.gap` and per-workspace `workspace.gap`) with strict `deny_unknown_fields`, exclusive mutable repository ownership across workspaces and `gap-compile.mjs` validators (`validateWorkspaceTopologyDoc` and `validateWorkspaceDefinitionDoc`).
- Atomic draft rollback on CAW failure: if `aep-caw session create` fails after `aep-ede seed`, `aep-workspace open` calls `aep-ede expire` and appends a `rolled_back` entry to `workspace-ledger.jsonl`.
- Zero `.git` or key exposure in CAW: `aep-workspace open` verifies that the draft tree returned by `aep-ede path` holds no `.git` folder before mounting it into `aep-caw session create`.
- Manifest-only toolset variables: `aep-caw session create --var` values come strictly from `lanes.<lane>.toolset_vars` in `workspace.gap` and never from caller environment variables.
- Verified-tree digest binding: `aep-workspace verify <work_id>` hashes the working tree, runs every declared `verify_commands` entry inside the paired CAW sandbox and binds the green tree digest into the pairing record and SHA-256 hash-chained ledger, invalidating `promote` on any later edit.
- Single-workspace starter template (`templates/default-workspace/`), 3-workspace reference topology (`examples/default-topology/`) and end-to-end proof script (`proof/workspace-e2e.sh`).

## Layout

| Path | Role |
|------|------|
| `crate/` | Rust library (`aep-workspaces`) and CLI binary (`aep-workspace`) |
| `templates/default-workspace/` | Single-workspace starter template ready to copy or scaffold |
| `examples/default-topology/` | Generic 3-workspace reference setup (`app`, `shared-libs`, `ops-release`) |
| `proof/workspace-e2e.sh` | End-to-end harmony proof covering happy path, rollback, stale digest guard and ledger verification |

The canonical GAP reference schema and sample definitions live in [workspace-default.gap](../AEP-Components/gap/policies/reference/workspace-default.gap) and are validated by `validateWorkspaceTopologyDoc` and `validateWorkspaceDefinitionDoc` in `AEP-Components/gap/lib/gap-compile.mjs`.

## Interfaces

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
aep-workspace --root ./my-workspaces diff <work_id>
aep-workspace --root ./my-workspaces scan <work_id>
aep-workspace --root ./my-workspaces verify <work_id>
aep-workspace --root ./my-workspaces promote <work_id> -m "feat: add verified feature"
aep-workspace --root ./my-workspaces close <work_id>
aep-workspace --root ./my-workspaces pause --reason "maintenance" --actor operator
aep-workspace --root ./my-workspaces resume --reason "ready" --actor operator
aep-workspace --root ./my-workspaces status
aep-workspace --root ./my-workspaces ledger-check
aep-workspace --root ./my-workspaces graph-check
aep-workspace --root ./my-workspaces graph-export --out topology-projection.json
```

### Optimum usage patterns

- **Isolate by blast radius:** Use `--template multi-workspace` (`app`, `shared-libs`, `ops-release`) whenever a team owns more than one repository. Keep mutable ownership of every `owner/repo` exclusive to one workspace so `aep-workspace check` guarantees zero cross-workspace collisions.
- **Separate iteration from landing across lanes:** Keep `ede.promote` out of the `dev` lane (`caw_profile: ede-draft`) so coding agents can iterate and run `verify` freely without landing directly; require `review` (`require_clean_scan: true` and `require_green_verify: true`) for branch/PR promotion and `release` (`caw_profile: restricted`) for host staging.
- **Keep `verify_commands` offline and deterministic:** Declare fast offline build, lint and test commands per lane in `workspace.gap` (or invoke a versioned check script inside the repo for multi-step checks).
- **Bound agent consumption:** Set conservative quotas.max_active_drafts, quotas.draft_quota_bytes and time_limit_secs per lane and run aep-workspace ledger-check plus aep-ede sweep regularly.

## Limits

- aep-workspace is an orchestrator over aep-ede, aep-caw and aep-base-node; host privilege separation depends on running aep-ede under the dedicated EDE user and running agent commands through aep-caw as a non-root user.
- `verify_commands` splits quoted command arguments without invoking a host shell; compound pipelines belong inside a tracked script inside the repository or CAW toolset.
- Multi-host scheduling and autonomous daemon orchestration remain out of scope for AEP 2.9.

## Run and test

```bash
cargo test -p aep-workspaces
aep-workspace --root AEP-Workspaces/examples/default-topology check
bash AEP-Workspaces/proof/workspace-e2e.sh
```

## Related documents

- [AEP-Components/vgraph-ir/README.md](../AEP-Components/vgraph-ir/README.md) for Visual GAP MIMO-FSM capability topology verification (gap.aep.vgraph.v1)
- [AEP-User-Experience/vgraph-inspector/README.md](../AEP-User-Experience/vgraph-inspector/README.md) for the zero-eval 2D Visual GAP browser inspector
- [`AEP-User-Experience/docs/AEP-WORKSPACES-DEPLOYMENT-GUIDE.md`](../AEP-User-Experience/docs/AEP-WORKSPACES-DEPLOYMENT-GUIDE.md) for host deployment, OS user separation, Base Node dock grants and daily agent harness operation
- [`AEP-Components/ede/README.md`](../AEP-Components/ede/README.md) for EDEs (20)
- [`AEP-CAWs-RustGvisor/README.md`](../AEP-CAWs-RustGvisor/README.md) for CAWs (11)
- [`AEP-Components/gap/README.md`](../AEP-Components/gap/README.md) for GAP (06) policies and `workspace-default.gap`
