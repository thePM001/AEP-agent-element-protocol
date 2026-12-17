import { assertValidSessionId } from "./lease.js";
import { verifyReceiptBundle } from "./merkle.js";
import {
  type DryRunResponse,
  type InvokeVerbRequest,
  type InvokeVerbResponse,
  type MerkleReceiptBundle,
  type OpenRunspaceRequest,
  type OpenRunspaceResponse,
  type ProjectCapabilitiesResponse,
  type ProposeBatchRequest,
  type ProposeBatchResponse,
  RunspaceSdkError,
  type RunspaceTransport,
  type TeardownResponse,
} from "./types.js";

function assertNonEmpty(value: string, label: string): void {
  if (value.trim().length === 0) {
    throw new RunspaceSdkError("aep.runspace.invalid_request", `${label} must not be empty`);
  }
}

export class RunspaceClient {
  private readonly transport: RunspaceTransport;

  public constructor(transport: RunspaceTransport) {
    this.transport = transport;
  }

  public async openRunspace(req: OpenRunspaceRequest): Promise<OpenRunspaceResponse> {
    assertValidSessionId(req.session_id);
    assertNonEmpty(req.actor_id, "actor_id");
    assertNonEmpty(req.initial_state, "initial_state");
    assertNonEmpty(req.manifest_gaplune, "manifest_gaplune");
    return this.transport.openRunspace(req);
  }

  public async projectCapabilities(sessionId: string): Promise<ProjectCapabilitiesResponse> {
    assertValidSessionId(sessionId);
    return this.transport.projectCapabilities(sessionId);
  }

  public async dryRun(sessionId: string, req: InvokeVerbRequest): Promise<DryRunResponse> {
    assertValidSessionId(sessionId);
    assertNonEmpty(req.verb_id, "verb_id");
    assertNonEmpty(req.idempotency_key, "idempotency_key");
    return this.transport.dryRun(sessionId, req);
  }

  public async proposeBatch(
    sessionId: string,
    req: ProposeBatchRequest,
  ): Promise<ProposeBatchResponse> {
    assertValidSessionId(sessionId);
    if (req.steps.length === 0) {
      throw new RunspaceSdkError(
        "aep.runspace.invalid_request",
        "proposeBatch requires at least one step",
      );
    }
    for (const step of req.steps) {
      assertNonEmpty(step.verb_id, "verb_id");
      assertNonEmpty(step.idempotency_key, "idempotency_key");
    }
    return this.transport.proposeBatch(sessionId, req);
  }

  public async invokeVerb(sessionId: string, req: InvokeVerbRequest): Promise<InvokeVerbResponse> {
    assertValidSessionId(sessionId);
    assertNonEmpty(req.verb_id, "verb_id");
    assertNonEmpty(req.idempotency_key, "idempotency_key");
    return this.transport.invokeVerb(sessionId, req);
  }

  public verifyReceipt(bundle: MerkleReceiptBundle): void {
    verifyReceiptBundle(bundle);
  }

  public async teardown(sessionId: string): Promise<TeardownResponse> {
    assertValidSessionId(sessionId);
    return this.transport.teardown(sessionId);
  }
}

export interface RunspaceHandle {
  readonly session: OpenRunspaceResponse;
  projectCapabilities(): Promise<ProjectCapabilitiesResponse>;
  dryRun(req: InvokeVerbRequest): Promise<DryRunResponse>;
  proposeBatch(req: ProposeBatchRequest): Promise<ProposeBatchResponse>;
  invokeVerb(req: InvokeVerbRequest): Promise<InvokeVerbResponse>;
  verifyReceipt(bundle: MerkleReceiptBundle): void;
  teardown(): Promise<TeardownResponse>;
}

/**
 * Unified top-level `openRunspace` entry point shared across native AEP 3.0 AX
 * and paid docked AEP 2.9 cartridges.
 */
export async function openRunspace(
  transport: RunspaceTransport,
  req: OpenRunspaceRequest,
): Promise<RunspaceHandle> {
  const client = new RunspaceClient(transport);
  const session = await client.openRunspace(req);
  return {
    session,
    projectCapabilities: () => client.projectCapabilities(session.session_id),
    dryRun: (dryReq) => client.dryRun(session.session_id, dryReq),
    proposeBatch: (batchReq) => client.proposeBatch(session.session_id, batchReq),
    invokeVerb: (invokeReq) => client.invokeVerb(session.session_id, invokeReq),
    verifyReceipt: (bundle) => client.verifyReceipt(bundle),
    teardown: () => client.teardown(session.session_id),
  };
}
