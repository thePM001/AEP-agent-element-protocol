// AEP 2.9 - OpenTelemetry Exporter
// Exports evidence ledger entries as OpenTelemetry spans.
// Uses a lightweight built-in implementation that does not require
// @opentelemetry/api at runtime. Produces OTLP-compatible JSON.

import type { LedgerEntry } from "../../evidence-ledger/lib/ledger/types.js";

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

export interface OTELExporterOptions {
  endpoint: string;
  serviceName: string;
  enabled?: boolean;
}

/**
 * Generates a 32-hex-char trace ID from a session ID.
 */
function traceIdFromSession(sessionId: string): string {
  // L-26: 128-bit hex via dual FNV-style hashes (lower collision than 32-bit djb2)
  let h1 = 0x811c9dc5 >>> 0;
  let h2 = 0x01000193 >>> 0;
  for (let i = 0; i < sessionId.length; i++) {
    const c = sessionId.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 16777619) >>> 0;
    h2 = Math.imul(h2 ^ (c + i), 2166136261) >>> 0;
  }
  return (
    h1.toString(16).padStart(8, "0") +
    h2.toString(16).padStart(8, "0") +
    // XOR and Math.imul yield signed 32-bit ints; >>> 0 keeps them unsigned so
    // the id never carries a "-" sign and is valid OTLP hex.
    ((h1 ^ h2) >>> 0).toString(16).padStart(8, "0") +
    (Math.imul(h1 || 1, h2 || 1) >>> 0).toString(16).padStart(8, "0")
  ).slice(0, 32);
}

/**
 * Generates a 16-hex-char span ID from a sequence number.
 */
function spanIdFromSeq(seq: number, salt: string): string {
  let hash = seq;
  for (let i = 0; i < salt.length; i++) {
    hash = ((hash << 5) - hash + salt.charCodeAt(i)) | 0;
  }
  return Math.abs(hash).toString(16).padStart(16, "0").slice(0, 16);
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

/**
 * Encode span or event attributes as OTLP key/value pairs. OTLP intValue must be
 * an integer, so fractional numbers (for example a latency of 12.5 ms) are sent
 * as doubleValue.
 */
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

  /**
   * Export a single ledger entry as an OTEL span or span event.
   */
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
          endTimeUnixNano: isoToNano(entry.ts), // Updated on session:terminate
          attributes: {
            "aep.service_name": this.options.serviceName,
            "aep.session_id": sessionId,
            "aep.policy_name": (entry.data as Record<string, unknown>).policyName as string ?? "",
          },
          events: [],
          status: { code: "OK" },
        });
        break;
      }

      case "session:terminate": {
        // Update this session's root span end time
        const root = rootSpanId ? this.spans.find((s) => s.spanId === rootSpanId && s.traceId === traceId) : undefined;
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

        // Build attributes, including chain stats if present
        const attrs: Record<string, string | number | boolean> = {
          "aep.action_id": data.actionId as string ?? "",
          "aep.tool": data.tool as string ?? "",
          "aep.decision": data.decision as string ?? "",
          "aep.trust_change": 0,
        };

        // Short-circuit chain attributes (added by v2.75 chain runner)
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
            code: data.decision === "deny" ? "ERROR" : "OK",
            ...(data.decision === "deny" ? { message: ((data.reasons as string[]) ?? []).join("; ") } : {}),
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
        // Add as an event on this session's root span
        const data = entry.data as Record<string, unknown>;
        const root = rootSpanId ? this.spans.find((s) => s.spanId === rootSpanId && s.traceId === traceId) : undefined;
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

      default:
        // Other entry types are not exported as spans
        break;
    }
  }

  /**
   * Flush all collected spans. Returns the OTLP JSON payload.
   * In a production integration this would POST to the endpoint.
   */
  async flush(): Promise<{ spans: OTELSpan[]; payload: string }> {
    const payload = JSON.stringify({
      resourceSpans: [{
        resource: {
          attributes: [
            { key: "service.name", value: { stringValue: this.options.serviceName } },
          ],
        },
        scopeSpans: [{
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
        }],
      }],
    });

    const result = { spans: [...this.spans], payload };
    this.spans = [];
    return result;
  }

  /**
   * Get collected spans without flushing.
   */
  getSpans(): readonly OTELSpan[] {
    return this.spans;
  }
}
