# AEP Workspaces Deployment and Usage Guide

**Audience:** operators and engineering teams deploying AEP 2.9 across one or more repositories with coding agents under `aep-ede`, `aep-caw` and `aep-base-node`.

## 1. What AEP Workspaces Is

AEP Workspaces (`AEP-Workspaces/`) is the default generic workspace organization layer of AEP 2.9. It solves the day-one operational problem that every multi-repository AEP team hits: how to organize repositories, teams, GAP policies, wrap coverage, quotas and paired `aep-ede` + `aep-caw` workflows into one declarative, auditable structure.

AEP Workspaces composes AEP 2.9's existing security boundaries directly without introducing a second kernel:

- **`aep-base-node` (Component 01)** remains the local governance kernel, owning docks, identity, pulse and admission walls.
- **`aep-ede` (`AEP-Components/ede`)** owns repository clones, prose/writing scans, branch/PR promotion and provisional host staging **outside** the sandbox.
- **`aep-caw` (Component 11, `AEP-CAWs-RustGvisor`)** executes every agent command and verification command **inside** a rootless gVisor sandbox mounted strictly on the draft working tree (`aep-ede path <draft>`).
- **`aep-workspace` (`AEP-Workspaces/crate`)** binds everything together through declarative GAP manifests (`aep-workspaces.gap` and per-workspace `workspace.gap`), atomic EDE + CAW pairing, per-lane `verify_commands` inside gVisor and a SHA-256 hash-chained workspace ledger (`workspace-ledger.jsonl`).

```mermaid
flowchart TB
  OP[Operator] --> TOPO[aep-workspaces.gap]
  TOPO --> APP[Workspace: app]
  TOPO --> LIB[Workspace: shared-libs]
  TOPO --> OPS[Workspace: ops-release]
  APP --> LANES[Lanes: dev / review / release]
  LANES --> CLI[aep-workspace CLI]
  CLI -->|Outside sandbox| EDE[aep-ede seed / scan / promote / expire]
  EDE -->|Working tree only| TREE[Draft working tree]
  CLI -->|Mount tree only| CAW[aep-caw session create / exec / verify]
  CAW -->|Sealed root:ping| DOCK[Base Node Kernel Dock]
  CLI -->|SHA-256 hash chain| LED[workspace-ledger.jsonl]
```

## 2. Optimum Architecture and Usage Patterns

### 2.1 Choose the Right Topology Template

- **Single repository or small team (`--template default`):** Starts with one workspace (`default`) owning one repository and three lanes (`dev`, `review`, `release`). Grow later by adding another `workspaces/<name>/workspace.gap` entry to `aep-workspaces.gap`.
- **Multi-repository or multi-team organization (`--template multi-workspace`):** Separates repositories by blast radius from day one:
  - `app`: customer-facing applications and services (`ede-draft` in `dev`, `coding-agent` in `review`, `restricted` in `release`).
  - `shared-libs`: core libraries and protocol crates with strict offline test suites in `verify_commands`.
  - `ops-release`: deployment manifests, infrastructure definitions and release configuration under tighter quotas and `restricted` CAW profiles.
- **Exclusive repository ownership:** Never assign mutable ownership of the same `owner/repo` to two workspaces. `aep-workspace check` refuses duplicate ownership so two workspaces cannot race on the same branch or apply conflicting policies.

### 2.2 Design Lanes for Least Privilege

Every workspace defines named lanes in `workspace.gap`. Use three lanes in sequence:

1. **`dev` lane (fast iteration, zero promote):**
   - `caw_profile: ede-draft` (offline gVisor sandbox, read-only toolchain mounts, zero egress).
   - `allowed_ede_verbs: [ede.seed, ede.refresh, ede.scan, ede.expire]` (deliberately omits `ede.promote`).
   - Agents iterate, compile and run `aep-workspace verify` freely while remaining unable to land changes directly.
2. **`review` lane (verified promotion to PR or branch):**
   - `caw_profile: coding-agent` or `ede-draft`.
   - `allowed_ede_verbs: [ede.seed, ede.refresh, ede.scan, ede.promote, ede.expire]`.
   - `require_clean_scan: true` and `require_green_verify: true`.
   - `aep-workspace promote` succeeds only after BOTH `aep-workspace scan` and `aep-workspace verify` pass on the exact current working tree digest.
3. **`release` lane (restricted promotion and provisional host staging):**
   - `caw_profile: restricted`.
   - `allowed_ede_verbs: [ede.scan, ede.promote, ede.stage, ede.expire]`.
   - `require_clean_scan: true` is enforced as a hard invariant (disabling it fails manifest validation).

### 2.3 Write Fast, Deterministic `verify_commands`

Each lane carries a `verify_commands` list that `aep-workspace verify <work_id>` executes inside the paired gVisor sandbox:

- Keep commands offline and deterministic (for example `cargo test --offline`, `npm test` against a mounted offline cache or a repository test script).
- `aep-workspace verify` hashes the draft working tree before and after execution. If a verification command mutates source files or fails with a non-zero exit code, verification fails and clears any prior green digest.
- If an agent edits even one byte after `verify`, `aep-workspace promote` detects the tree digest mismatch and refuses until `aep-workspace verify` passes again.
- Remember that `verify_commands` splits quoted tokens directly without invoking an unguarded host shell. Put multi-step pipelines inside a versioned script in the repository and call that script from `verify_commands`.

### 2.4 Lock Down `toolset_vars`, Quotas and `does_not`

- **Explicit `toolset_vars` only:** Declare every CAW template variable (such as `RUST_TOOLCHAIN: "/usr/local/rust"`) directly in `lanes.<lane>.toolset_vars`. Caller environment variables never reach `aep-caw session create`.
- **Tight `quotas`:** Set `max_active_drafts` per workspace (for example `2` to `4`) and `draft_quota_bytes` matching host disk capacity so stalled agent runs never exhaust disk space.
- **Explicit `does_not` boundaries:** Document what each workspace refuses (for example never mounting `.git` or agent signing keys inside CAW and never holding production credentials).

## 3. Step-by-Step Host Deployment

Follow these seven steps on a Linux amd64 host (Ubuntu 22.04 or 24.04 recommended for the reference `rust-draft-tools` toolset paths).

### Step 1 - Create Separate OS Users

Preserve strict privilege separation between the EDE boundary and the agent/sandbox boundary:

- `aep`: non-root user running `aep-base-node` and `aep-caw` (owns `/var/lib/aep`).
- `aep-ede`: dedicated user owning `/etc/aep-ede`, `/var/lib/aep-ede/drafts` and `/var/lib/aep-ede/records`.

Never run `aep-caw` sandboxes as `root` and never run agent processes as `aep-ede`.

### Step 2 - Install Pinned gVisor and Build AEP 2.9 Binaries

Install the pinned `runsc` binary (and AppArmor profile on Ubuntu 23.10+ hosts) once as root, then compile the workspace binaries:

```bash
sudo bash AEP-CAWs-RustGvisor/proof/install-runsc.sh
cargo build --release -p aep-base-node --bins -p aep-ede -p aep-caw -p aep-caw-init -p aep-workspaces
```

Install the built binaries to `/usr/local/bin` (setting the setuid bit on `aep-ede` owned by `aep-ede` as documented in [`AEP-Components/ede/README.md`](../../AEP-Components/ede/README.md)).

### Step 3 - Boot Base Node and Compile GAP CAW Profiles

Start `aep-base-node` as user `aep` with the `caw-kernel-dock` grant for `root:ping` (see [`AEP-CAWs-RustGvisor/README.md`](../../AEP-CAWs-RustGvisor/README.md)), compile the reference GAP CAW profiles into `/var/lib/aep/caw-framework/profiles/`, write `/var/lib/aep/caw-framework/caw.toml` listing the allowed profiles (`ede-draft`, `coding-agent`, `restricted`) and verify host readiness:

```bash
node AEP-Components/gap/lib/gap-compile.mjs --materialize /var/lib/aep
aep-caw doctor --data /var/lib/aep
```

Every `aep-caw doctor` line must pass before opening workspace sessions.

### Step 4 - Configure `aep-ede` Operator Folder and Agent Keys

As operator, configure `/etc/aep-ede/operator.conf`, register each agent's ML-DSA-65 public key and initialize its GAP `agent_permission` profile listing the exact repositories owned by its workspace:

```bash
aep-ede agent keygen /home/agent/.aep-ede.seed
aep-ede agent register coding-agent <public-hex>
aep-ede profile init coding-agent owner/product-app
```

Reference agent profile: [`AEP-Components/gap/policies/reference/ede-coding-agent.gap`](../../AEP-Components/gap/policies/reference/ede-coding-agent.gap).

### Step 5 - Initialize and Validate AEP Workspaces

Create the operator-owned workspace topology directory (for example `/srv/aep-workspaces`), customize `repositories`, `toolset_vars`, `verify_commands` and `quotas` in each `workspace.gap`, then run a live topology check:

```bash
aep-workspace init /srv/aep-workspaces --template multi-workspace
aep-workspace --root /srv/aep-workspaces check --live
aep-workspace --root /srv/aep-workspaces list
```

`check --live` verifies manifest schemas (DENY on miss), repository ownership uniqueness, `wrap-coverage.yaml` validity, `caw.toml` allowed profiles, compiled profile JSON files, `/etc/aep-ede/operator.conf`, Base Node `dock_socket`, `aep-caw doctor` and `workspace-ledger.jsonl` chain integrity.

### Step 6 - Run the Daily Agent Workflow

Outside the sandbox (in the agent harness holding `AEP_AGENT_ID` and `AEP_AGENT_KEY`), run every coding task through the paired lifecycle:

```bash
aep-workspace --root /srv/aep-workspaces open app owner/product-app main --lane review --agent coding-agent
aep-workspace --root /srv/aep-workspaces exec <work_id> cargo test --offline
aep-workspace --root /srv/aep-workspaces diff <work_id>
aep-workspace --root /srv/aep-workspaces scan <work_id>
aep-workspace --root /srv/aep-workspaces verify <work_id>
aep-workspace --root /srv/aep-workspaces promote <work_id> -m "feat: add verified change"
```

If an abandoned task should never land, expire the draft and close the pairing cleanly:

```bash
aep-workspace --root /srv/aep-workspaces close <work_id>
```

### Step 7 - Ongoing Operational Hygiene

- Run `aep-workspace --root /srv/aep-workspaces ledger-check` on a schedule and before releases to verify the SHA-256 hash chain across all workspace events.
- Run `aep-ede sweep` periodically as operator to expire stale drafts past `draft_max_age_secs` and revert unconfirmed provisional host stages past `stage_max_age_secs`.
- Keep `/srv/aep-workspaces` under version control and review changes to `aep-workspaces.gap`, `workspace.gap` and `wrap-coverage.yaml` with the same rigor as GAP policies.

## 4. Related Documents

- [`AEP-Workspaces/README.md`](../../AEP-Workspaces/README.md) - CLI reference, crate layout and security guarantees
- [`AEP-User-Experience/docs/AEP-2.9-SECURE-DEPLOYMENT-GUIDE.md`](AEP-2.9-SECURE-DEPLOYMENT-GUIDE.md) - Full AEP 2.9 Base Node and CAW secure deployment guide
- [`AEP-Components/ede/README.md`](../../AEP-Components/ede/README.md) - EDE operator setup, identifiers and host staging
- [`AEP-CAWs-RustGvisor/README.md`](../../AEP-CAWs-RustGvisor/README.md) - Rust gVisor CAW setup, profiles and limits
- [`AEP-Components/gap/policies/reference/workspace-default.gap`](../../AEP-Components/gap/policies/reference/workspace-default.gap) - Canonical GAP workspace schema reference
