export const ENTITLEMENT_REQUIRED_CODE = "aep.runspace.entitlement_required" as const;
export const RUNSPACES_CARTRIDGE_SKU = "aep-runspaces-addon-v1.aep-cart" as const;
export const REQUIRED_FORENSIC_TABLE_BYTES = 4096 as const;

export type RunspaceEdition = "Aep30AxNative" | "Aep29DockedCartridge";

export type RunspaceSdkErrorCode =
  | typeof ENTITLEMENT_REQUIRED_CODE
  | "aep.runspace.verb_not_projected"
  | "aep.runspace.session_not_found"
  | "aep.runspace.invalid_request"
  | "aep.runspace.receipt_invalid"
  | "aep.runspace.transport_error"
  | "aep.runspace.mcp_error"
  | "aep.runspace.policy_denied";

export class RunspaceSdkError extends Error {
  public readonly code: RunspaceSdkErrorCode;
  public readonly status: number | undefined;

  public constructor(code: RunspaceSdkErrorCode, message: string, status?: number) {
    super(`${code}: ${message}`);
    this.name = "RunspaceSdkError";
    this.code = code;
    this.status = status;
  }

  public static entitlementRequired(detail: string): RunspaceSdkError {
    return new RunspaceSdkError(ENTITLEMENT_REQUIRED_CODE, detail, 403);
  }
}

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonObject | JsonValue[];
export interface JsonObject {
  readonly [key: string]: JsonValue;
}

export interface OpenRunspaceRequest {
  readonly session_id: string;
  readonly actor_id: string;
  readonly initial_state: string;
  readonly manifest_gaplune: string;
  readonly allowed_verbs_override?: readonly string[];
  readonly tenant_cap_usd_cents?: number;
}

export interface OpenRunspaceResponse {
  readonly session_id: string;
  readonly edition: RunspaceEdition;
  readonly current_state: string;
  readonly projected_verbs: readonly string[];
}

export interface ProjectedVerbDescriptor {
  readonly verb_id: string;
  readonly ucb_target: string;
  readonly mutating: boolean;
  readonly require_dry_run: boolean;
  readonly rollback_verb: string | null;
}

export interface ProjectCapabilitiesResponse {
  readonly session_id: string;
  readonly current_state: string;
  readonly projected_verbs: readonly ProjectedVerbDescriptor[];
}

export interface InvokeVerbRequest {
  readonly verb_id: string;
  readonly args: JsonObject;
  readonly idempotency_key: string;
  readonly next_state?: string;
  readonly estimated_cost_usd_cents?: number;
  readonly dry_run_only?: boolean;
}

export interface DryRunPreview {
  readonly verb_id: string;
  readonly allowed: boolean;
  readonly estimated_cost_usd_cents: number;
  readonly summary: string;
}

export interface DryRunResponse {
  readonly session_id: string;
  readonly preview: DryRunPreview;
}

export interface ProposeBatchRequest {
  readonly steps: readonly InvokeVerbRequest[];
}

export interface StepReceiptEntry {
  readonly step_seq: number;
  readonly leaf_id: string;
  readonly prev_leaf_id: string;
  readonly actor_id: string;
  readonly verb_id: string;
  readonly admitted: boolean;
  readonly cost_micro_usd: number;
  readonly payload_sha256: string;
}

export interface InvokeVerbResponse {
  readonly session_id: string;
  readonly step_seq: number;
  readonly verb_id: string;
  readonly admitted: boolean;
  readonly idempotency_key: string;
  readonly output: JsonObject;
  readonly current_state: string;
  readonly projected_verbs: readonly string[];
  readonly receipt: StepReceiptEntry;
  readonly merkle_root: string;
}

export interface ProposeBatchResponse {
  readonly session_id: string;
  readonly results: readonly InvokeVerbResponse[];
  readonly merkle_root: string;
}

export interface MerkleReceiptBundle {
  readonly session_id: string;
  readonly merkle_root: string;
  readonly sealed: boolean;
  readonly entries: readonly StepReceiptEntry[];
}

export interface TeardownResponse {
  readonly session_id: string;
  readonly total_steps: number;
  readonly admitted_steps: number;
  readonly denied_steps: number;
  readonly total_cost_micro_usd: number;
  readonly receipts: MerkleReceiptBundle;
}

export interface DockedLeaseInfo {
  readonly sku_id: string;
  readonly licence_id: string;
  readonly node_did: string;
  readonly seat_slot: number;
  readonly max_active_nodes: number;
  readonly not_before_unix: number;
  readonly not_after_unix: number;
  readonly revoked: boolean;
  readonly biscuit_seal_sha256: string;
  readonly biscuit_signature_hex?: string;
  readonly forensic_table_bytes: number;
}

export interface UcbVerbSchema {
  readonly verb_id: string;
  readonly required_arg_keys: readonly string[];
  readonly mutating: boolean;
  readonly require_dry_run: boolean;
}

export interface RunspaceTransport {
  openRunspace(req: OpenRunspaceRequest): Promise<OpenRunspaceResponse>;
  projectCapabilities(sessionId: string): Promise<ProjectCapabilitiesResponse>;
  dryRun(sessionId: string, req: InvokeVerbRequest): Promise<DryRunResponse>;
  proposeBatch(sessionId: string, req: ProposeBatchRequest): Promise<ProposeBatchResponse>;
  invokeVerb(sessionId: string, req: InvokeVerbRequest): Promise<InvokeVerbResponse>;
  teardown(sessionId: string): Promise<TeardownResponse>;
}
