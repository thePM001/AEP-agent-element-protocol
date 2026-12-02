// AEP 2.9 - OpenTelemetry Exporter
// Exports Evidence Ledger entries and Strand B Verification DAG rungs as OTLP-compatible
// spans with SHA-256 128-bit trace IDs, SHA-256 64-bit span IDs and SSRF-checked OTLP HTTP export.

import { createHash } from "node:crypto";
import { checkUrl, egressPolicyFromEnv } from "../../egress-address/lib/egress-address.mjs";
import type { LedgerEntry } from "../../evidence-ledger/lib/ledger/types.js";
import type { VerificationVertex } from "../../evidence-ledger/lib/ledger/helix.js";

export interface OTELSpan {
  traceId: string;
  spanId: string;
  parentSpanId: string | null;
  name: string;
  kind: "INTERNAL" | "CLIENT" | "SERVER";
  startTimeUnixNano: string;
  endTimeUnixNano: string;
  attributes: Record<string, string | number | boolean>;
  events: OTELEvent[];
  status: { code: "OK" | "ERROR"; message?: string };
}

export interface OTELEvent {
  name: string;
  timeUnixNano: string;
  attributes: Record<string, string | number | boolean>;
}

export type OtlpFetch = (url: string, init: RequestInit) => Promise<Response>;

export interface OTELExporterOptions {
  endpoint: string;
  serviceName: string;
  enabled?: boolean;
  /** When true, exports every `LedgerEntryType` variant instead of the core span subset. */
  exportAllTypes?: boolean;
  /** When `"otlp-http"`, `flush()` validates `endpoint` against SSRF policy and POSTs OTLP JSON. */
  transport?: "memory" | "otlp-http";
  /** Optional custom HTTP headers (for example collector auth token). */
  headers?: Record<string, string>;
  /** Injectable fetch implementation for OTLP HTTP export tests. */
  fetchImpl?: OtlpFetch;
  /** HTTP timeout in milliseconds for OTLP POST (defaults to 10000 ms). */
  timeoutMs?: number;
}

/** Deterministic 128-bit (32 lowercase hex chars) OTLP trace ID via SHA-256. */
function traceIdFromSession(sessionId: string): string {
  return createHash("sha256")
    .update(`aep-trace-v1:${sessionId}`)
    .digest("hex")
    .slice(0, 32);
}

/** Deterministic 64-bit (16 lowercase hex chars) OTLP span ID via SHA-256. */
function spanIdFromSeq(seq: number, salt: string): string {
  return createHash("sha256")
    .update(`aep-span-v1:${seq}:${salt}`)
    .digest("hex")
    .slice(0, 16);
}

function isoToNano(iso: string): string {
  const ms = new Date(iso).getTime();
  return (BigInt(ms) * 1_000_000n).toString();
}

type OtlpAnyValue =
  | { stringValue: string }
  | { intValue: number }
  | { doubleValue: number }
  | { boolValue: boolean };

function toOtlpAttributes(
  attributes: Record<string, string | number | boolean>,
): Array<{ key: string; value: OtlpAnyValue }> {
  return Object.entries(attributes).map(([key, v]) => {
    let value: OtlpAnyValue;
    if (typeof v === "string") value = { stringValue: v };
    else if (typeof v === "number") value = Number.isInteger(v) ? { intValue: v } : { doubleValue: v };
    else value = { boolValue: v };
    return { key, value };
  });
}

export class AEPTelemetryExporter {
  private options: OTELExporterOptions;
  private spans: OTELSpan[] = [];
  private sessionTraces: Map<string, string> = new Map();
  private sessionRoots: Map<string, string> = new Map();
  private lastSessionId: string | null = null;

  constructor(options: OTELExporterOptions) {
    this.options = {
      enabled: true,
      exportAllTypes: false,
      transport: "memory",
      ...options,
    };
  }

  get enabled(): boolean {
    return this.options.enabled !== false;
  }

  private resolveSession(entry: LedgerEntry): { sessionId: string; traceId: string; rootSpanId: string | null } {
    const raw = (entry.data as Record<string, unknown>).sessionId;
    const sessionId =
      typeof raw === "string" && raw.trim().length > 0
        ? raw
        : (this.lastSessionId ?? "unknown");
    this.lastSessionId = sessionId;
    let traceId = this.sessionTraces.get(sessionId);
    if (!traceId) {
      traceId = traceIdFromSession(sessionId);
      this.sessionTraces.set(sessionId, traceId);
    }
    const rootSpanId = this.sessionRoots.get(sessionId) ?? null;
    return { sessionId, traceId, rootSpanId };
  }

  /** Export a Strand B Verification DAG rung vertex as an OTLP governance span. */
  exportVerificationRung(verif: VerificationVertex): void {
    if (!this.enabled) return;
    const sessionId = verif.session_id;
    let traceId = this.sessionTraces.get(sessionId);
    if (!traceId) {
      traceId = traceIdFromSession(sessionId);
      this.sessionTraces.set(sessionId, traceId);
    }
    const rootSpanId = this.sessionRoots.get(sessionId) ?? null;
    const spanId = spanIdFromSeq(verif.rung_seq, `helix:${sessionId}:${verif.verif_id}`);
    this.spans.push({
      traceId,
      spanId,
      parentSpanId: rootSpanId,
      name: `aep.helix.rung.${verif.kind}`,
      kind: "INTERNAL",
      startTimeUnixNano: isoToNano(verif.ts),
      endTimeUnixNano: isoToNano(verif.ts),
      attributes: {
        "aep.helix.verif_id": verif.verif_id,
        "aep.helix.kind": verif.kind,
        "aep.helix.rung_seq": verif.rung_seq,
        "aep.helix.turn": verif.helical_turn,
        "aep.helix.covered_count": verif.covered_count,
        "aep.helix.merkle_root": verif.merkle_root,
        "aep.helix.witness_id": verif.witness_id,
        "aep.helix.signature_count": verif.signatures.length,
      },
      events: [],
      status: { code: "OK" },
    });
  }

  /** Export a single ledger entry as an OTEL span or span event. */
  exportEntry(entry: LedgerEntry): void {
    if (!this.enabled) return;

    const { sessionId, traceId, rootSpanId } = this.resolveSession(entry);

    switch (entry.type) {
      case "session:start": {
        const newRootId = spanIdFromSeq(entry.seq, `${sessionId}:${entry.hash}`);
        this.sessionRoots.set(sessionId, newRootId);
        this.spans.push({
          traceId,
          spanId: newRootId,
          parentSpanId: null,
          name: "aep.session",
          kind: "INTERNAL",
          startTimeUnixNano: isoToNano(entry.ts),
          endTimeUnixNano: isoToNano(entry.ts),
          attributes: {
            "aep.service_name": this.options.serviceName,
            "aep.session_id": sessionId,
            ...((entry.data as Record<string, unknown>).policyName
              ? { "aep.policy_name": String((entry.data as Record<string, unknown>).policyName) }
              : {}),
          },
          events: [],
          status: { code: "OK" },
        });
        break;
      }

      case "session:terminate": {
        const root = rootSpanId
          ? this.spans.find((s) => s.spanId === rootSpanId && s.traceId === traceId)
          : undefined;
        if (root) {
          root.endTimeUnixNano = isoToNano(entry.ts);
          const reason = (entry.data as Record<string, unknown>).reason as string ?? "";
          if (reason === "kill" || reason === "error") {
            root.status = { code: "ERROR", message: reason };
          }
        }
        break;
      }

      case "action:evaluate": {
        const data = entry.data as Record<string, unknown>;
        const spanId = spanIdFromSeq(entry.seq, `${sessionId}:${entry.hash}`);
        const decision = data.decision as string ?? "";
        const attrs: Record<string, string | number | boolean> = {
          "aep.action_id": data.actionId as string ?? "",
          "aep.tool": data.tool as string ?? "",
          "aep.decision": decision,
          "aep.trust_change": 0,
        };
        if (data.steps_total !== undefined) {
          attrs["aep.chain.steps_total"] = data.steps_total as number;
          attrs["aep.chain.steps_evaluated"] = data.steps_evaluated as number ?? 0;
          attrs["aep.chain.steps_short_circuited"] = data.steps_short_circuited as number ?? 0;
          attrs["aep.chain.steps_aborted"] = data.steps_aborted as number ?? 0;
          attrs["aep.chain.force_all_preconditions"] = data.force_all_preconditions as boolean ?? false;
        }
        this.spans.push({
          traceId,
          spanId,
          parentSpanId: rootSpanId,
          name: `aep.action.${data.tool as string ?? "unknown"}`,
          kind: "INTERNAL",
          startTimeUnixNano: isoToNano(entry.ts),
          endTimeUnixNano: isoToNano(entry.ts),
          attributes: attrs,
          events: [],
          status: {
            code: decision === "deny" ? "ERROR" : "OK",
            ...(decision === "deny" ? { message: ((data.reasons as string[]) ?? []).join("; ") } : {}),
          },
        });
        break;
      }

      case "chain:evaluate": {
        const data = entry.data as Record<string, unknown>;
        const spanId = spanIdFromSeq(entry.seq, `${sessionId}:${entry.hash}`);
        this.spans.push({
          traceId,
          spanId,
          parentSpanId: rootSpanId,
          name: `aep.chain.${data.tool as string ?? "unknown"}`,
          kind: "INTERNAL",
          startTimeUnixNano: isoToNano(entry.ts),
          endTimeUnixNano: isoToNano(entry.ts),
          attributes: {
            "aep.tool": data.tool as string ?? "",
            "aep.chain.steps_total": data.steps_total as number ?? 15,
            "aep.chain.steps_evaluated": data.steps_evaluated as number ?? 0,
            "aep.chain.steps_short_circuited": data.steps_short_circuited as number ?? 0,
            "aep.chain.steps_aborted": data.steps_aborted as number ?? 0,
            "aep.chain.force_all_preconditions": data.force_all_preconditions as boolean ?? false,
          },
          events: [],
          status: { code: "OK" },
        });
        break;
      }

      case "action:gate": {
        const data = entry.data as Record<string, unknown>;
        const spanId = spanIdFromSeq(entry.seq, `${sessionId}:${entry.hash}`);
        const approved = data.approved as boolean ?? false;
        this.spans.push({
          traceId,
          spanId,
          parentSpanId: rootSpanId,
          name: `aep.gate.${data.tool as string ?? "unknown"}`,
          kind: "INTERNAL",
          startTimeUnixNano: isoToNano(entry.ts),
          endTimeUnixNano: isoToNano(entry.ts),
          attributes: {
            "aep.action_id": data.actionId as string ?? "",
            "aep.tool": data.tool as string ?? "",
            "aep.approved": approved,
          },
          events: [],
          status: { code: approved ? "OK" : "ERROR" },
        });
        break;
      }

      case "recovery:attempt": {
        const data = entry.data as Record<string, unknown>;
        const spanId = spanIdFromSeq(entry.seq, `${sessionId}:${entry.hash}`);
        this.spans.push({
          traceId,
          spanId,
          parentSpanId: rootSpanId,
          name: "aep.recovery.attempt",
          kind: "INTERNAL",
          startTimeUnixNano: isoToNano(entry.ts),
          endTimeUnixNano: isoToNano(entry.ts),
          attributes: {
            "aep.attempt_number": data.attemptNumber as number ?? 0,
            "aep.result": data.result as string ?? "",
          },
          events: [],
          status: { code: data.result === "recovered" ? "OK" : "ERROR" },
        });
        break;
      }

      case "scanner:finding": {
        const data = entry.data as Record<string, unknown>;
        const root = rootSpanId
          ? this.spans.find((s) => s.spanId === rootSpanId && s.traceId === traceId)
          : undefined;
        root?.events.push({
          name: `scanner.${data.scanner as string ?? "unknown"}`,
          timeUnixNano: isoToNano(entry.ts),
          attributes: {
            "aep.scanner": data.scanner as string ?? "",
            "aep.severity": data.severity as string ?? "",
            "aep.category": data.category as string ?? "",
          },
        });
        break;
      }

      case "workflow:phase_enter": {
        const data = entry.data as Record<string, unknown>;
        const spanId = spanIdFromSeq(entry.seq, `${sessionId}:${entry.hash}`);
        this.spans.push({
          traceId,
          spanId,
          parentSpanId: rootSpanId,
          name: `aep.workflow.phase.${data.phase as string ?? "unknown"}`,
          kind: "INTERNAL",
          startTimeUnixNano: isoToNano(entry.ts),
          endTimeUnixNano: isoToNano(entry.ts),
          attributes: {
            "aep.workflow": data.workflow as string ?? "",
            "aep.phase": data.phase as string ?? "",
            "aep.role": data.role as string ?? "",
          },
          events: [],
          status: { code: "OK" },
        });
        break;
      }

      case "model:call": {
        const data = entry.data as Record<string, unknown>;
        const spanId = spanIdFromSeq(entry.seq, `${sessionId}:${entry.hash}`);
        this.spans.push({
          traceId,
          spanId,
          parentSpanId: rootSpanId,
          name: `aep.model.${data.provider as string ?? "unknown"}.${data.model as string ?? "unknown"}`,
          kind: "CLIENT",
          startTimeUnixNano: isoToNano(entry.ts),
          endTimeUnixNano: isoToNano(entry.ts),
          attributes: {
            "aep.provider": data.provider as string ?? "",
            "aep.model": data.model as string ?? "",
            "aep.decision": data.decision as string ?? "",
            "aep.latency_ms": data.latencyMs as number ?? 0,
            "aep.scan_passed": data.scanPassed as boolean ?? true,
            "aep.recovery_attempted": data.recoveryAttempted as boolean ?? false,
            "aep.prompt_optimised": data.promptOptimised as boolean ?? false,
          },
          events: [],
          status: {
            code: data.decision === "deny" || data.decision === "error" ? "ERROR" : "OK",
            ...(data.decision === "deny" ? { message: data.reason as string ?? "" } : {}),
          },
        });
        break;
      }

      default: {
        if (!this.options.exportAllTypes) break;
        const spanId = spanIdFromSeq(entry.seq, `${sessionId}:${entry.hash}`);
        const isError =
          entry.type.endsWith(":fail") ||
          entry.type.endsWith(":reject") ||
          entry.type.endsWith(":abort") ||
          entry.type.endsWith(":error") ||
          entry.type.endsWith(":exhausted") ||
          entry.type.endsWith(":kill");
        this.spans.push({
          traceId,
          spanId,
          parentSpanId: rootSpanId,
          name: `aep.event.${entry.type.replace(/:/g, ".")}`,
          kind: "INTERNAL",
          startTimeUnixNano: isoToNano(entry.ts),
          endTimeUnixNano: isoToNano(entry.ts),
          attributes: {
            "aep.entry_type": entry.type,
            "aep.entry_seq": entry.seq,
            "aep.entry_hash": entry.hash,
          },
          events: [],
          status: { code: isError ? "ERROR" : "OK" },
        });
        break;
      }
    }
  }

  /**
   * Flush all collected spans and produce the OTLP JSON payload.
   * When `transport === "otlp-http"`, validates `endpoint` against SSRF policy via
   * `egress-address` and POSTs the payload before returning.
   */
  async flush(): Promise<{ spans: OTELSpan[]; payload: string; httpStatus?: number }> {
    const payload = JSON.stringify({
      resourceSpans: [
        {
          resource: {
            attributes: [
              { key: "service.name", value: { stringValue: this.options.serviceName } },
            ],
          },
          scopeSpans: [
            {
              scope: { name: "aep-governance" },
              spans: this.spans.map((s) => ({
                traceId: s.traceId,
                spanId: s.spanId,
                parentSpanId: s.parentSpanId ?? undefined,
                name: s.name,
                kind: s.kind === "INTERNAL" ? 1 : s.kind === "CLIENT" ? 3 : 2,
                startTimeUnixNano: s.startTimeUnixNano,
                endTimeUnixNano: s.endTimeUnixNano,
                attributes: toOtlpAttributes(s.attributes),
                events: s.events.map((e) => ({
                  name: e.name,
                  timeUnixNano: e.timeUnixNano,
                  attributes: toOtlpAttributes(e.attributes),
                })),
                status: { code: s.status.code === "OK" ? 1 : 2, message: s.status.message },
              })),
            },
          ],
        },
      ],
    });

    const collected = [...this.spans];
    let httpStatus: number | undefined;

    if (this.options.transport === "otlp-http" && collected.length > 0) {
      checkUrl(this.options.endpoint, egressPolicyFromEnv());
      const fetchFn = this.options.fetchImpl ?? ((url, init) => fetch(url, init));
      const res = await fetchFn(this.options.endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(this.options.headers ?? {}),
        },
        body: payload,
        redirect: "error",
        signal: AbortSignal.timeout(this.options.timeoutMs ?? 10_000),
      });
      if (!res.ok) {
        throw new Error(`OTLP HTTP export failed: HTTP ${res.status}`);
      }
      httpStatus = res.status;
    }

    this.spans = [];
    return {
      spans: collected,
      payload,
      ...(httpStatus !== undefined ? { httpStatus } : {}),
    };
  }

  getSpans(): readonly OTELSpan[] {
    return this.spans;
  }
}
