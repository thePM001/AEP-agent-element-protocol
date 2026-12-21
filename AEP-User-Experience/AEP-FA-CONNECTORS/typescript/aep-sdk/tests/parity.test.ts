import { createHash, generateKeyPairSync, type KeyObject } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  AxHttpTransport,
  CartridgeDockTransport,
  checkJsonDepth,
  computeIdempotencyKey,
  computeLeaseSealSha256,
  computeMerkleRoot,
  createInMemoryAxExchange,
  type DockedLeaseInfo,
  encodePaymentRequiredHeader,
  encodePaymentResponseHeader,
  ENTITLEMENT_REQUIRED_CODE,
  getHeaderCaseInsensitive,
  hashLeaf,
  hashNode,
  HEADER_PAYMENT_REQUIRED,
  HEADER_PAYMENT_RESPONSE,
  MAX_AEP_KYA_REQUEST_JSON_BYTES,
  MAX_AEP_WITNESS_RESPONSE_JSON_BYTES,
  MAX_PAYMENT_RESPONSE_HEADER_B64_BYTES,
  openRunspace,
  parseAepExtension,
  parsePaymentRequiredHeader,
  parsePaymentResponseHeader,
  REQUIRED_FORENSIC_TABLE_BYTES,
  RUNSPACES_CARTRIDGE_SKU,
  RunspaceSdkError,
  type RunspaceTransport,
  signLeaseEd25519,
  SimulatedDockedCartridge,
  validateUcbVerbArgs,
  verifyDetachedWitnessSha256,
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

function makeIssuer(): { privateKey: KeyObject; pubHex: string } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pubHex = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  return { privateKey, pubHex };
}

function validLease(nowUnix: number, privateKey: KeyObject): DockedLeaseInfo {
  return signLeaseEd25519(
    {
      sku_id: RUNSPACES_CARTRIDGE_SKU,
      licence_id: "lic-parity-01",
      node_did: "did:aep:node-parity-1",
      seat_slot: 1,
      max_active_nodes: 4,
      not_before_unix: nowUnix - 60,
      not_after_unix: nowUnix + 30 * 24 * 60 * 60,
      revoked: false,
      forensic_table_bytes: REQUIRED_FORENSIC_TABLE_BYTES,
    },
    privateKey,
  );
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
    const issuer = makeIssuer();
    const dockTransport = new CartridgeDockTransport("did:aep:node-parity-1", {
      clock: () => nowUnix,
      trustedIssuerPublicKeysHex: [issuer.pubHex],
    });
    dockTransport.mount(validLease(nowUnix, issuer.privateKey), new SimulatedDockedCartridge());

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

    const issuer = makeIssuer();
    const unlicensed = new CartridgeDockTransport("did:aep:node-1", {
      clock: () => nowUnix,
      trustedIssuerPublicKeysHex: [issuer.pubHex],
    });
    await expect(openRunspace(unlicensed, req)).rejects.toMatchObject({
      name: "RunspaceSdkError",
      code: ENTITLEMENT_REQUIRED_CODE,
    });

    const expired = new CartridgeDockTransport("did:aep:node-parity-1", {
      clock: () => nowUnix + 31 * 24 * 60 * 60,
      trustedIssuerPublicKeysHex: [issuer.pubHex],
    });
    expired.mount(validLease(nowUnix, issuer.privateKey), new SimulatedDockedCartridge());
    await expect(openRunspace(expired, req)).rejects.toMatchObject({
      name: "RunspaceSdkError",
      code: ENTITLEMENT_REQUIRED_CODE,
    });

    const revoked = new CartridgeDockTransport("did:aep:node-parity-1", {
      clock: () => nowUnix,
      trustedIssuerPublicKeysHex: [issuer.pubHex],
    });
    revoked.mount(
      { ...validLease(nowUnix, issuer.privateKey), revoked: true },
      new SimulatedDockedCartridge(),
    );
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

  it("AEP-SEC-040 denies dummy 64-hex seal, advancing clock expiry and traversal session_id", async () => {
    const fault = process.env["AEP_SEC040_FAULT"] === "1";
    let clockNow = 1_796_500_000;
    const issuer = makeIssuer();
    const dock = new CartridgeDockTransport("did:aep:node-parity-1", {
      clock: () => clockNow,
      trustedIssuerPublicKeysHex: [issuer.pubHex],
    });
    const signed = validLease(clockNow, issuer.privateKey);
    dock.mount(
      { ...signed, biscuit_seal_sha256: "a".repeat(64), biscuit_signature_hex: "b".repeat(128) },
      new SimulatedDockedCartridge(),
    );
    const req = {
      session_id: "sess-sec-040",
      actor_id: "agent-1",
      initial_state: "ready",
      manifest_gaplune: "edition: aep29",
    };
    let dummyAllowed: boolean;
    try {
      await openRunspace(dock, req);
      dummyAllowed = true;
    } catch {
      dummyAllowed = false;
    }
    expect(dummyAllowed).toBe(fault);

    dock.mount(signed, new SimulatedDockedCartridge());
    await expect(
      openRunspace(dock, { ...req, session_id: "../other" }),
    ).rejects.toMatchObject({ code: "aep.runspace.invalid_request" });
    const handle = await openRunspace(dock, req);
    clockNow += 31 * 24 * 60 * 60;
    await expect(handle.projectCapabilities()).rejects.toMatchObject({
      code: ENTITLEMENT_REQUIRED_CODE,
    });
  });

  it("matches canonical lease SHA-256 vector shared with Rust SDK and Cartridge Dock", () => {
    const digest = computeLeaseSealSha256({
      sku_id: RUNSPACES_CARTRIDGE_SKU,
      licence_id: "lic-vec-01",
      node_did: "did:aep:node-vec-1",
      seat_slot: 1,
      max_active_nodes: 4,
      not_before_unix: 1_796_500_000,
      not_after_unix: 1_799_092_000,
      revoked: false,
      forensic_table_bytes: REQUIRED_FORENSIC_TABLE_BYTES,
    });
    expect(digest).toBe("b3bf38fc533202a0014b9f520bf5a33ad6b76fff968ec796c52f667ba6a4ef51");
  });

  it("matches Rust aep-runspace-sdk on x402 v2 headers, compact extensions.aep and HTTP header round-trips", () => {
    const reqEnv = {
      x402Version: 2 as const,
      error: "payment required",
      resource: {
        url: "https://api.fa.newlisbon.agency/v1/probe/paid",
        description: "Paid probe",
        mimeType: "application/json",
        serviceName: "NLA Fa",
        tags: ["aep", "probe"],
      },
      accepts: [
        {
          scheme: "exact",
          network: "eip155:8453",
          amount: "1000",
          asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
          payTo: "0x111122223333444455556666777788889999aabb",
          maxTimeoutSeconds: 300,
          extra: {},
        },
      ],
      extensions: {},
    };
    const reqB64 = encodePaymentRequiredHeader(reqEnv);
    const parsedReq = parsePaymentRequiredHeader(reqB64);
    expect(parsedReq).toEqual(reqEnv);

    // Case-insensitive HTTP header extraction.
    const hdrs = { "payment-required": reqB64, "X-Trace-Id": "tr-001" };
    expect(getHeaderCaseInsensitive(hdrs, HEADER_PAYMENT_REQUIRED)).toBe(reqB64);
    expect(getHeaderCaseInsensitive(hdrs, "x-trace-id")).toBe("tr-001");

    // Compact extensions.aep KYA request parity (<= 512 bytes JSON) and PEM refusal.
    const kya = {
      version: "1",
      identity_mode: "local-issuance",
      spiffe_id: "spiffe://aep.local/workload/coding-agent-01",
      cert_sha256: "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
      did: "did:aep:example-node-001",
      capsule_hash: "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
    };
    expect(Buffer.byteLength(JSON.stringify(kya), "utf8")).toBeLessThanOrEqual(
      MAX_AEP_KYA_REQUEST_JSON_BYTES,
    );
    const parsedKya = parseAepExtension(kya);
    expect(parsedKya.kind).toBe("kya_request");
    if (parsedKya.kind === "kya_request") {
      expect(parsedKya.value.identity_mode).toBe("local-issuance");
      expect(parsedKya.value.did).toBe("did:aep:example-node-001");
    }

    // Optional did omitted cleanly.
    const kyaNoDid = {
      version: "1",
      identity_mode: "local-issuance",
      spiffe_id: "spiffe://aep.local/workload/coding-agent-01",
      cert_sha256: "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
      capsule_hash: "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
    };
    expect(parseAepExtension(kyaNoDid).kind).toBe("kya_request");

    // Raw PEM inside extensions.aep MUST throw.
    expect(() =>
      parseAepExtension({
        ...kyaNoDid,
        cert_pem: "-----BEGIN CERTIFICATE-----\nMIIBIjAN\n-----END CERTIFICATE-----",
      }),
    ).toThrow(RunspaceSdkError);

    // Compact PAYMENT-RESPONSE header <= 2,048 bytes + detached witness SHA-256 verification.
    const detachedBody = Buffer.from(
      '{"schema":"aep.evidence.helix.verif.v1","verif_id":"verif-20261221-0001"}',
      "utf8",
    );
    const witnessSha = createHash("sha256").update(detachedBody).digest("hex");
    const sigB64u = Buffer.alloc(64, 0x5a).toString("base64url");
    const witnessExt = {
      version: "1",
      verif_id: "verif-20261221-0001",
      helical_turn: 42,
      merkle_root: "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7000001",
      witness_sha256: witnessSha,
      key_id: "fa-witness-ed25519-01",
      ed25519_sig_b64u: sigB64u,
      witness_uri: "https://api.fa.newlisbon.agency/v1/witnesses/verif-20261221-0001",
    };
    expect(Buffer.byteLength(JSON.stringify(witnessExt), "utf8")).toBeLessThan(
      MAX_AEP_WITNESS_RESPONSE_JSON_BYTES,
    );
    const respEnv = {
      success: true,
      transaction: "0xabc123000000000000000000000000000000000000000000000000000000def4",
      network: "eip155:8453",
      payer: "0x222233334444555566667777888899990000ccdd",
      extensions: { aep: witnessExt },
    };
    const respB64 = encodePaymentResponseHeader(respEnv);
    expect(respB64.length).toBeLessThanOrEqual(MAX_PAYMENT_RESPONSE_HEADER_B64_BYTES);
    expect(getHeaderCaseInsensitive({ "payment-response": respB64 }, HEADER_PAYMENT_RESPONSE)).toBe(
      respB64,
    );
    const parsedResp = parsePaymentResponseHeader(respB64);
    expect(parsedResp).toEqual(respEnv);

    const parsedExt = parseAepExtension(parsedResp.extensions["aep"]);
    expect(parsedExt.kind).toBe("witness_response");
    if (parsedExt.kind === "witness_response") {
      expect(() => verifyDetachedWitnessSha256(parsedExt.value, detachedBody)).not.toThrow();
      const flipped = Buffer.from(detachedBody);
      flipped[0] = (flipped[0] ?? 0) ^ 0x01;
      expect(() => verifyDetachedWitnessSha256(parsedExt.value, flipped)).toThrow(RunspaceSdkError);
    }

    // Traversal verif_id and depth-33 JSON MUST be refused.
    expect(() =>
      parseAepExtension({
        ...witnessExt,
        verif_id: "../escape",
        witness_uri: "https://api.fa.newlisbon.agency/v1/witnesses/../escape",
      }),
    ).toThrow(RunspaceSdkError);
    const depth33 = Buffer.from(`${'{"a":'.repeat(33)}1${"}".repeat(33)}`, "utf8");
    expect(() => checkJsonDepth(depth33, 32)).toThrow(RunspaceSdkError);
  });
});
