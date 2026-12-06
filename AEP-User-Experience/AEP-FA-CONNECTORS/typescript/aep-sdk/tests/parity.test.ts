import { describe, expect, it } from "vitest";
import {
  AxHttpTransport,
  CartridgeDockTransport,
  computeIdempotencyKey,
  computeMerkleRoot,
  createInMemoryAxExchange,
  type DockedLeaseInfo,
  ENTITLEMENT_REQUIRED_CODE,
  hashLeaf,
  hashNode,
  openRunspace,
  REQUIRED_FORENSIC_TABLE_BYTES,
  RUNSPACES_CARTRIDGE_SKU,
  RunspaceSdkError,
  type RunspaceTransport,
  SimulatedDockedCartridge,
  validateUcbVerbArgs,
  verifyReceiptBundle,
} from "../src/index.js";

interface WorkflowSnapshot {
  projectedVerbs: string[];
  dryRunAllowed: boolean;
  batchLen: number;
  invokeStepSeq: number;
  merkleRoot: string;
  sealed: boolean;
}

async function runProductWorkflow(transport: RunspaceTransport): Promise<WorkflowSnapshot> {
  const handle = await openRunspace(transport, {
    session_id: "sess-parity-01",
    actor_id: "product-agent",
    initial_state: "ready",
    manifest_gaplune: "edition: unified",
    allowed_verbs_override: [
      "http_get_scoped",
      "schema_validate",
      "dry_run_diff",
      "kv_session_state",
    ],
    tenant_cap_usd_cents: 50,
  });

  const projection = await handle.projectCapabilities();

  const dryArgs = { url: "https://example.org/spec" };
  validateUcbVerbArgs("http_get_scoped", dryArgs);
  const dry = await handle.dryRun({
    verb_id: "http_get_scoped",
    args: dryArgs,
    idempotency_key: computeIdempotencyKey(handle.session.session_id, 1, "http_get_scoped", dryArgs),
    estimated_cost_usd_cents: 1,
    dry_run_only: true,
  });

  const step1Args = { schema: "ucb.v1" };
  const step2Args = { target: "plan.md" };
  validateUcbVerbArgs("schema_validate", step1Args);
  validateUcbVerbArgs("dry_run_diff", step2Args);
  const batch = await handle.proposeBatch({
    steps: [
      {
        verb_id: "schema_validate",
        args: step1Args,
        idempotency_key: computeIdempotencyKey(
          handle.session.session_id,
          1,
          "schema_validate",
          step1Args,
        ),
        estimated_cost_usd_cents: 1,
      },
      {
        verb_id: "dry_run_diff",
        args: step2Args,
        idempotency_key: computeIdempotencyKey(
          handle.session.session_id,
          2,
          "dry_run_diff",
          step2Args,
        ),
        estimated_cost_usd_cents: 1,
      },
    ],
  });

  const step3Args = { key: "cursor", value: "done" };
  validateUcbVerbArgs("kv_session_state", step3Args);
  const invoked = await handle.invokeVerb({
    verb_id: "kv_session_state",
    args: step3Args,
    idempotency_key: computeIdempotencyKey(
      handle.session.session_id,
      3,
      "kv_session_state",
      step3Args,
    ),
    next_state: "complete",
    estimated_cost_usd_cents: 1,
  });

  const teardown = await handle.teardown();
  handle.verifyReceipt(teardown.receipts);

  return {
    projectedVerbs: projection.projected_verbs.map((v) => v.verb_id),
    dryRunAllowed: dry.preview.allowed,
    batchLen: batch.results.length,
    invokeStepSeq: invoked.step_seq,
    merkleRoot: teardown.receipts.merkle_root,
    sealed: teardown.receipts.sealed,
  };
}

function validLease(nowUnix: number): DockedLeaseInfo {
  return {
    sku_id: RUNSPACES_CARTRIDGE_SKU,
    licence_id: "lic-parity-01",
    node_did: "did:aep:node-parity-1",
    seat_slot: 1,
    max_active_nodes: 4,
    not_before_unix: nowUnix - 60,
    not_after_unix: nowUnix + 30 * 24 * 60 * 60,
    revoked: false,
    biscuit_seal_sha256: "a".repeat(64),
    forensic_table_bytes: REQUIRED_FORENSIC_TABLE_BYTES,
  };
}

describe("@aep/sdk dual-backend parity and entitlement enforcement", () => {
  it("produces identical typed responses and Merkle roots across AX REST, AX MCP and docked AEP 2.9", async () => {
    const nowUnix = 1_796_500_000;

    const restTransport = new AxHttpTransport(
      "http://127.0.0.1:8090",
      "rest-http",
      createInMemoryAxExchange(),
    );
    const mcpTransport = new AxHttpTransport(
      "http://127.0.0.1:8090",
      "streamable-http-mcp",
      createInMemoryAxExchange(),
    );
    const dockTransport = new CartridgeDockTransport("did:aep:node-parity-1", nowUnix);
    dockTransport.mount(validLease(nowUnix), new SimulatedDockedCartridge());

    const restSnap = await runProductWorkflow(restTransport);
    const mcpSnap = await runProductWorkflow(mcpTransport);
    const dockSnap = await runProductWorkflow(dockTransport);

    expect(restSnap).toEqual(mcpSnap);
    expect(restSnap).toEqual(dockSnap);
    expect(restSnap.sealed).toBe(true);
    expect(restSnap.batchLen).toBe(2);
    expect(restSnap.invokeStepSeq).toBe(3);
    expect(restSnap.merkleRoot).toHaveLength(64);
  });

  it("surfaces deterministic aep.runspace.entitlement_required on unlicensed, expired and revoked AEP 2.9 nodes", async () => {
    const nowUnix = 1_796_500_000;
    const req = {
      session_id: "sess-unlicensed",
      actor_id: "agent-1",
      initial_state: "ready",
      manifest_gaplune: "edition: aep29",
    };

    const unlicensed = new CartridgeDockTransport("did:aep:node-1", nowUnix);
    await expect(openRunspace(unlicensed, req)).rejects.toMatchObject({
      name: "RunspaceSdkError",
      code: ENTITLEMENT_REQUIRED_CODE,
    });

    const expired = new CartridgeDockTransport("did:aep:node-parity-1", nowUnix + 31 * 24 * 60 * 60);
    expired.mount(validLease(nowUnix), new SimulatedDockedCartridge());
    await expect(openRunspace(expired, req)).rejects.toMatchObject({
      name: "RunspaceSdkError",
      code: ENTITLEMENT_REQUIRED_CODE,
    });

    const revoked = new CartridgeDockTransport("did:aep:node-parity-1", nowUnix);
    revoked.mount({ ...validLease(nowUnix), revoked: true }, new SimulatedDockedCartridge());
    await expect(openRunspace(revoked, req)).rejects.toMatchObject({
      name: "RunspaceSdkError",
      code: ENTITLEMENT_REQUIRED_CODE,
    });
  });

  it("matches RFC 6962 SHA-256 Merkle vector and rejects tampered receipts", () => {
    const a = Buffer.from("leaf-a", "utf8");
    const b = Buffer.from("leaf-b", "utf8");
    const c = Buffer.from("leaf-c", "utf8");
    const root = computeMerkleRoot([a, b, c]);
    const expected = hashNode(hashNode(hashLeaf(a), hashLeaf(b)), hashLeaf(c)).toString("hex");
    expect(root).toBe(expected);

    expect(() =>
      verifyReceiptBundle({
        session_id: "sess-tampered",
        merkle_root: root,
        sealed: true,
        entries: [
          {
            step_seq: 1,
            leaf_id: "bad-leaf",
            prev_leaf_id: "genesis",
            actor_id: "agent-1",
            verb_id: "schema_validate",
            admitted: true,
            cost_micro_usd: 10_000,
            payload_sha256: "b".repeat(64),
          },
        ],
      }),
    ).toThrow(RunspaceSdkError);

    expect(() => validateUcbVerbArgs("http_get_scoped", {})).toThrow(RunspaceSdkError);
  });
});
