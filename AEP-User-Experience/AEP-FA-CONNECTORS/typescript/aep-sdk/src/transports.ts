import { assertValidSessionId, verifyLeaseSignature } from "./lease.js";
import { canonicalLeafBytes, computeMerkleRoot, hashLeaf, sha256Hex } from "./merkle.js";
import {
  type DockedLeaseInfo,
  type DryRunResponse,
  type InvokeVerbRequest,
  type InvokeVerbResponse,
  type JsonObject,
  type OpenRunspaceRequest,
  type OpenRunspaceResponse,
  type ProjectCapabilitiesResponse,
  type ProposeBatchRequest,
  type ProposeBatchResponse,
  REQUIRED_FORENSIC_TABLE_BYTES,
  RUNSPACES_CARTRIDGE_SKU,
  type RunspaceEdition,
  RunspaceSdkError,
  type RunspaceTransport,
  type StepReceiptEntry,
  type TeardownResponse,
} from "./types.js";

export type AxTransportMode = "rest-http" | "streamable-http-mcp";

export interface HttpExchangeRequest {
  readonly method: "GET" | "POST";
  readonly url: string;
  readonly path: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: unknown;
}

export interface HttpExchangeResponse {
  readonly status: number;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body: unknown;
}

export type HttpExchange = (req: HttpExchangeRequest) => Promise<HttpExchangeResponse>;

interface McpEnvelope {
  readonly result?: unknown;
  readonly error?: { readonly message?: string };
}

export class AxHttpTransport implements RunspaceTransport {
  private readonly baseUrl: string;
  private readonly mode: AxTransportMode;
  private readonly exchange: HttpExchange;

  public constructor(baseUrl: string, mode: AxTransportMode, exchange: HttpExchange) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.mode = mode;
    this.exchange = exchange;
  }

  private async dispatch<T>(method: "GET" | "POST", path: string, body?: unknown): Promise<T> {
    const req: HttpExchangeRequest =
      body === undefined
        ? { method, url: `${this.baseUrl}${path}`, path }
        : { method, url: `${this.baseUrl}${path}`, path, body };
    const resp = await this.exchange(req);
    if (resp.status >= 400) {
      const detail =
        typeof resp.body === "object" &&
        resp.body !== null &&
        "error" in resp.body &&
        typeof (resp.body as { error?: unknown }).error === "string"
          ? (resp.body as { error: string }).error
          : "request denied";
      throw new RunspaceSdkError("aep.runspace.transport_error", detail, resp.status);
    }
    return resp.body as T;
  }

  private async dispatchMcp<T>(method: string, params: unknown): Promise<T> {
    const envelope = await this.dispatch<McpEnvelope>("POST", "/mcp", {
      jsonrpc: "2.0",
      id: 1,
      method,
      params,
    });
    if (envelope.error) {
      throw new RunspaceSdkError(
        "aep.runspace.mcp_error",
        envelope.error.message ?? "MCP error",
        403,
      );
    }
    if (envelope.result === undefined) {
      throw new RunspaceSdkError("aep.runspace.transport_error", "missing MCP result", 500);
    }
    return envelope.result as T;
  }

  public async openRunspace(req: OpenRunspaceRequest): Promise<OpenRunspaceResponse> {
    assertValidSessionId(req.session_id);
    if (this.mode === "streamable-http-mcp") {
      return this.dispatchMcp<OpenRunspaceResponse>("runspaces/open", req);
    }
    return this.dispatch<OpenRunspaceResponse>("POST", "/v1/runspaces/open", req);
  }

  public async projectCapabilities(sessionId: string): Promise<ProjectCapabilitiesResponse> {
    assertValidSessionId(sessionId);
    if (this.mode === "streamable-http-mcp") {
      return this.dispatchMcp<ProjectCapabilitiesResponse>("tools/list", {
        session_id: sessionId,
      });
    }
    return this.dispatch<ProjectCapabilitiesResponse>(
      "GET",
      `/v1/runspaces/${encodeURIComponent(sessionId)}/project`,
    );
  }

  public async dryRun(sessionId: string, req: InvokeVerbRequest): Promise<DryRunResponse> {
    assertValidSessionId(sessionId);
    const dryReq: InvokeVerbRequest = { ...req, dry_run_only: true };
    if (this.mode === "streamable-http-mcp") {
      return this.dispatchMcp<DryRunResponse>("tools/dry_run", {
        session_id: sessionId,
        request: dryReq,
      });
    }
    return this.dispatch<DryRunResponse>(
      "POST",
      `/v1/runspaces/${encodeURIComponent(sessionId)}/dry_run`,
      dryReq,
    );
  }

  public async proposeBatch(
    sessionId: string,
    req: ProposeBatchRequest,
  ): Promise<ProposeBatchResponse> {
    assertValidSessionId(sessionId);
    const results: InvokeVerbResponse[] = [];
    let lastRoot = "";
    for (const step of req.steps) {
      const res = await this.invokeVerb(sessionId, step);
      lastRoot = res.merkle_root;
      results.push(res);
    }
    return {
      session_id: sessionId,
      results,
      merkle_root: lastRoot,
    };
  }

  public async invokeVerb(sessionId: string, req: InvokeVerbRequest): Promise<InvokeVerbResponse> {
    assertValidSessionId(sessionId);
    if (this.mode === "streamable-http-mcp") {
      return this.dispatchMcp<InvokeVerbResponse>("tools/call", {
        session_id: sessionId,
        request: req,
      });
    }
    return this.dispatch<InvokeVerbResponse>(
      "POST",
      `/v1/runspaces/${encodeURIComponent(sessionId)}/execute`,
      req,
    );
  }

  public async teardown(sessionId: string): Promise<TeardownResponse> {
    assertValidSessionId(sessionId);
    if (this.mode === "streamable-http-mcp") {
      return this.dispatchMcp<TeardownResponse>("runspaces/teardown", { session_id: sessionId });
    }
    return this.dispatch<TeardownResponse>(
      "POST",
      `/v1/runspaces/${encodeURIComponent(sessionId)}/teardown`,
      {},
    );
  }
}

export interface DockedCartridgeHandler {
  openRunspace(req: OpenRunspaceRequest): Promise<OpenRunspaceResponse>;
  projectCapabilities(sessionId: string): Promise<ProjectCapabilitiesResponse>;
  dryRun(sessionId: string, req: InvokeVerbRequest): Promise<DryRunResponse>;
  invokeVerb(sessionId: string, req: InvokeVerbRequest): Promise<InvokeVerbResponse>;
  teardown(sessionId: string): Promise<TeardownResponse>;
}

export interface CartridgeDockTransportOptions {
  readonly clock?: () => number;
  readonly trustedIssuerPublicKeysHex?: readonly string[];
}

export class CartridgeDockTransport implements RunspaceTransport {
  private readonly localNodeDid: string;
  private readonly clock: () => number;
  private readonly trustedIssuerPublicKeysHex: string[];
  private lease: DockedLeaseInfo | undefined;
  private handler: DockedCartridgeHandler | undefined;

  public constructor(localNodeDid: string, options?: CartridgeDockTransportOptions) {
    this.localNodeDid = localNodeDid;
    this.clock = options?.clock ?? (() => Math.floor(Date.now() / 1000));
    this.trustedIssuerPublicKeysHex = options?.trustedIssuerPublicKeysHex
      ? [...options.trustedIssuerPublicKeysHex]
      : [];
  }

  public addTrustedIssuer(publicKeyHex: string): void {
    this.trustedIssuerPublicKeysHex.push(publicKeyHex);
  }

  public mount(lease: DockedLeaseInfo, handler: DockedCartridgeHandler): void {
    this.lease = lease;
    this.handler = handler;
  }

  private assertEntitled(): DockedCartridgeHandler {
    const lease = this.lease;
    if (!lease) {
      throw RunspaceSdkError.entitlementRequired(
        "no commercial Runspaces cartridge lease mounted",
      );
    }
    if (lease.sku_id !== RUNSPACES_CARTRIDGE_SKU) {
      throw RunspaceSdkError.entitlementRequired(`invalid cartridge SKU: ${lease.sku_id}`);
    }
    if (lease.revoked) {
      throw RunspaceSdkError.entitlementRequired("mounted Biscuit lease has been revoked");
    }
    if (lease.node_did !== this.localNodeDid) {
      throw RunspaceSdkError.entitlementRequired(
        "mounted Biscuit lease is bound to a different Base Node DID",
      );
    }
    if (lease.seat_slot <= 0 || lease.seat_slot > lease.max_active_nodes) {
      throw RunspaceSdkError.entitlementRequired("seat slot exceeds licensed active node cap");
    }
    const nowUnix = this.clock();
    if (nowUnix < lease.not_before_unix || nowUnix > lease.not_after_unix) {
      throw RunspaceSdkError.entitlementRequired(
        "mounted 30-day offline Biscuit lease is expired or not yet active",
      );
    }
    verifyLeaseSignature(lease, this.trustedIssuerPublicKeysHex);
    if (lease.forensic_table_bytes !== REQUIRED_FORENSIC_TABLE_BYTES) {
      throw RunspaceSdkError.entitlementRequired("missing 4 KiB forensic attribution table");
    }
    if (!this.handler) {
      throw RunspaceSdkError.entitlementRequired("no decrypted cartridge runtime mounted");
    }
    return this.handler;
  }

  public async openRunspace(req: OpenRunspaceRequest): Promise<OpenRunspaceResponse> {
    return this.assertEntitled().openRunspace(req);
  }

  public async projectCapabilities(sessionId: string): Promise<ProjectCapabilitiesResponse> {
    return this.assertEntitled().projectCapabilities(sessionId);
  }

  public async dryRun(sessionId: string, req: InvokeVerbRequest): Promise<DryRunResponse> {
    return this.assertEntitled().dryRun(sessionId, req);
  }

  public async proposeBatch(
    sessionId: string,
    req: ProposeBatchRequest,
  ): Promise<ProposeBatchResponse> {
    const handler = this.assertEntitled();
    const results: InvokeVerbResponse[] = [];
    let lastRoot = "";
    for (const step of req.steps) {
      const res = await handler.invokeVerb(sessionId, step);
      lastRoot = res.merkle_root;
      results.push(res);
    }
    return {
      session_id: sessionId,
      results,
      merkle_root: lastRoot,
    };
  }

  public async invokeVerb(sessionId: string, req: InvokeVerbRequest): Promise<InvokeVerbResponse> {
    return this.assertEntitled().invokeVerb(sessionId, req);
  }

  public async teardown(sessionId: string): Promise<TeardownResponse> {
    return this.assertEntitled().teardown(sessionId);
  }
}

interface MockSession {
  actorId: string;
  currentState: string;
  projectedVerbs: string[];
  entries: StepReceiptEntry[];
  rawLeaves: Uint8Array[];
  totalCostMicroUsd: number;
}

class ParityBackendCore {
  private readonly edition: RunspaceEdition;
  private readonly sessions = new Map<string, MockSession>();

  public constructor(edition: RunspaceEdition) {
    this.edition = edition;
  }

  public open(req: OpenRunspaceRequest): OpenRunspaceResponse {
    const verbs = req.allowed_verbs_override
      ? [...req.allowed_verbs_override]
      : ["http_get_scoped", "schema_validate", "dry_run_diff", "kv_session_state"];
    this.sessions.set(req.session_id, {
      actorId: req.actor_id,
      currentState: req.initial_state,
      projectedVerbs: verbs,
      entries: [],
      rawLeaves: [],
      totalCostMicroUsd: 0,
    });
    return {
      session_id: req.session_id,
      edition: this.edition,
      current_state: req.initial_state,
      projected_verbs: verbs,
    };
  }

  public project(sessionId: string): ProjectCapabilitiesResponse {
    const sess = this.sessions.get(sessionId);
    if (!sess) {
      throw new RunspaceSdkError("aep.runspace.session_not_found", sessionId, 404);
    }
    return {
      session_id: sessionId,
      current_state: sess.currentState,
      projected_verbs: sess.projectedVerbs.map((v) => ({
        verb_id: v,
        ucb_target: `ucb://${v}`,
        mutating: v === "kv_session_state",
        require_dry_run: v === "kv_session_state",
        rollback_verb: null,
      })),
    };
  }

  public dryRun(sessionId: string, req: InvokeVerbRequest): DryRunResponse {
    const sess = this.sessions.get(sessionId);
    if (!sess) {
      throw new RunspaceSdkError("aep.runspace.session_not_found", sessionId, 404);
    }
    const allowed = sess.projectedVerbs.includes(req.verb_id);
    return {
      session_id: sessionId,
      preview: {
        verb_id: req.verb_id,
        allowed,
        estimated_cost_usd_cents: req.estimated_cost_usd_cents ?? 0,
        summary: allowed ? `dry_run ok for ${req.verb_id}` : `verb ${req.verb_id} not projected`,
      },
    };
  }

  public invoke(sessionId: string, req: InvokeVerbRequest): InvokeVerbResponse {
    const sess = this.sessions.get(sessionId);
    if (!sess) {
      throw new RunspaceSdkError("aep.runspace.session_not_found", sessionId, 404);
    }
    if (!sess.projectedVerbs.includes(req.verb_id)) {
      throw new RunspaceSdkError("aep.runspace.verb_not_projected", req.verb_id, 403);
    }
    if (req.next_state !== undefined) {
      sess.currentState = req.next_state;
    }
    const stepSeq = sess.entries.length + 1;
    const prevEntry = sess.entries[sess.entries.length - 1];
    const prevLeafId = prevEntry ? prevEntry.leaf_id : "genesis";
    const payloadSha256 = sha256Hex(JSON.stringify(req.args));
    const costMicroUsd = (req.estimated_cost_usd_cents ?? 0) * 10_000;
    sess.totalCostMicroUsd += costMicroUsd;

    const draftEntry: StepReceiptEntry = {
      step_seq: stepSeq,
      leaf_id: "",
      prev_leaf_id: prevLeafId,
      actor_id: sess.actorId,
      verb_id: req.verb_id,
      admitted: true,
      cost_micro_usd: costMicroUsd,
      payload_sha256: payloadSha256,
    };
    const leafBytes = canonicalLeafBytes(draftEntry);
    const entry: StepReceiptEntry = {
      ...draftEntry,
      leaf_id: hashLeaf(leafBytes).toString("hex"),
    };
    sess.entries.push(entry);
    sess.rawLeaves.push(leafBytes);
    const merkleRoot = computeMerkleRoot(sess.rawLeaves);

    const output: JsonObject = {
      ok: true,
      verb_id: req.verb_id,
      step_seq: stepSeq,
    };
    return {
      session_id: sessionId,
      step_seq: stepSeq,
      verb_id: req.verb_id,
      admitted: true,
      idempotency_key: req.idempotency_key,
      output,
      current_state: sess.currentState,
      projected_verbs: [...sess.projectedVerbs],
      receipt: entry,
      merkle_root: merkleRoot,
    };
  }

  public teardown(sessionId: string): TeardownResponse {
    const sess = this.sessions.get(sessionId);
    if (!sess) {
      throw new RunspaceSdkError("aep.runspace.session_not_found", sessionId, 404);
    }
    this.sessions.delete(sessionId);
    const merkleRoot = computeMerkleRoot(sess.rawLeaves);
    const admittedSteps = sess.entries.filter((e) => e.admitted).length;
    return {
      session_id: sessionId,
      total_steps: sess.entries.length,
      admitted_steps: admittedSteps,
      denied_steps: sess.entries.length - admittedSteps,
      total_cost_micro_usd: sess.totalCostMicroUsd,
      receipts: {
        session_id: sessionId,
        merkle_root: merkleRoot,
        sealed: true,
        entries: sess.entries,
      },
    };
  }
}

function readSessionId(params: Record<string, unknown>): string {
  const val = params["session_id"];
  return typeof val === "string" ? val : "";
}

export function createInMemoryAxExchange(): HttpExchange {
  const core = new ParityBackendCore("Aep30AxNative");
  return (req: HttpExchangeRequest): Promise<HttpExchangeResponse> => {
    try {
      if (req.path === "/mcp") {
        const body = req.body as { method?: string; params?: Record<string, unknown> };
        const method = body.method ?? "";
        const params = body.params ?? {};
        if (method === "runspaces/open") {
          return Promise.resolve({
            status: 200,
            body: {
              jsonrpc: "2.0",
              id: 1,
              result: core.open(params as unknown as OpenRunspaceRequest),
            },
          });
        }
        if (method === "tools/list") {
          return Promise.resolve({
            status: 200,
            body: {
              jsonrpc: "2.0",
              id: 1,
              result: core.project(readSessionId(params)),
            },
          });
        }
        if (method === "tools/dry_run") {
          return Promise.resolve({
            status: 200,
            body: {
              jsonrpc: "2.0",
              id: 1,
              result: core.dryRun(
                readSessionId(params),
                params["request"] as InvokeVerbRequest,
              ),
            },
          });
        }
        if (method === "tools/call") {
          return Promise.resolve({
            status: 200,
            body: {
              jsonrpc: "2.0",
              id: 1,
              result: core.invoke(
                readSessionId(params),
                params["request"] as InvokeVerbRequest,
              ),
            },
          });
        }
        if (method === "runspaces/teardown") {
          return Promise.resolve({
            status: 200,
            body: {
              jsonrpc: "2.0",
              id: 1,
              result: core.teardown(readSessionId(params)),
            },
          });
        }
        return Promise.resolve({
          status: 200,
          body: { jsonrpc: "2.0", id: 1, error: { code: -32601, message: `unknown ${method}` } },
        });
      }

      if (req.path === "/v1/runspaces/open") {
        return Promise.resolve({
          status: 200,
          body: core.open(req.body as OpenRunspaceRequest),
        });
      }

      if (req.path.startsWith("/v1/runspaces/")) {
        const rest = req.path.slice("/v1/runspaces/".length);
        if (rest.endsWith("/project")) {
          return Promise.resolve({
            status: 200,
            body: core.project(rest.slice(0, -"/project".length)),
          });
        }
        if (rest.endsWith("/dry_run")) {
          return Promise.resolve({
            status: 200,
            body: core.dryRun(
              rest.slice(0, -"/dry_run".length),
              req.body as InvokeVerbRequest,
            ),
          });
        }
        if (rest.endsWith("/execute")) {
          return Promise.resolve({
            status: 200,
            body: core.invoke(
              rest.slice(0, -"/execute".length),
              req.body as InvokeVerbRequest,
            ),
          });
        }
        if (rest.endsWith("/teardown")) {
          return Promise.resolve({
            status: 200,
            body: core.teardown(rest.slice(0, -"/teardown".length)),
          });
        }
      }

      return Promise.resolve({ status: 404, body: { error: `unknown route ${req.path}` } });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return Promise.resolve({ status: 403, body: { error: msg } });
    }
  };
}

export class SimulatedDockedCartridge implements DockedCartridgeHandler {
  private readonly core = new ParityBackendCore("Aep29DockedCartridge");

  public openRunspace(req: OpenRunspaceRequest): Promise<OpenRunspaceResponse> {
    return Promise.resolve(this.core.open(req));
  }

  public projectCapabilities(sessionId: string): Promise<ProjectCapabilitiesResponse> {
    return Promise.resolve(this.core.project(sessionId));
  }

  public dryRun(sessionId: string, req: InvokeVerbRequest): Promise<DryRunResponse> {
    return Promise.resolve(this.core.dryRun(sessionId, req));
  }

  public invokeVerb(sessionId: string, req: InvokeVerbRequest): Promise<InvokeVerbResponse> {
    return Promise.resolve(this.core.invoke(sessionId, req));
  }

  public teardown(sessionId: string): Promise<TeardownResponse> {
    return Promise.resolve(this.core.teardown(sessionId));
  }
}
