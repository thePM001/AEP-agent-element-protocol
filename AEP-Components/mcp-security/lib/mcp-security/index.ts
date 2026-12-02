/**
 * MCP security scanners and tool-policy helpers (AEP 2.9).
 * DENY on miss defaults: unknown tools deny; empty policy denies all tools;
 * tool arguments and tool outputs are scanned through ScannerPipeline.
 */

import type { ScannerPipeline } from "../../../scanners/lib/pipeline.js";
import type { Finding } from "../../../scanners/lib/types.js";

export type McpToolPolicy = {
  allow?: string[];
  deny?: string[];
  /** When true (default), tools not in allow are denied. */
  defaultDeny?: boolean;
};

export type McpSecurityScanResult = {
  allowed: boolean;
  reason: string;
  tool: string;
  findings?: Finding[];
};

function serializePayload(payload: unknown): string {
  if (typeof payload === "string") return payload;
  if (payload === undefined || payload === null) return "";
  try {
    return JSON.stringify(payload);
  } catch {
    return String(payload);
  }
}

export function scanToolCall(
  toolName: string,
  policy: McpToolPolicy = {},
  args?: unknown,
  scanner?: ScannerPipeline,
): McpSecurityScanResult {
  const name = String(toolName || "").trim();
  if (!name) {
    return { allowed: false, reason: "empty tool name", tool: name };
  }
  const deny = new Set((policy.deny ?? []).map((s) => s.toLowerCase()));
  const allow = new Set((policy.allow ?? []).map((s) => s.toLowerCase()));
  const key = name.toLowerCase();
  if (deny.has(key)) {
    return { allowed: false, reason: "tool on deny list", tool: name };
  }
  let policyReason: string;
  if (allow.size > 0) {
    if (allow.has("*")) {
      policyReason = "allow list wildcard";
    } else if (!allow.has(key)) {
      return { allowed: false, reason: "tool not on allow list", tool: name };
    } else {
      policyReason = "allow list match";
    }
  } else {
    return {
      allowed: false,
      reason: "default deny (no allow list configured)",
      tool: name,
    };
  }

  if (scanner && args !== undefined) {
    const serialized = serializePayload(args);
    if (serialized.length > 0) {
      const scan = scanner.scan(serialized);
      const hard = scan.hardFindings ?? scan.findings.filter((f) => f.severity === "hard");
      if (hard.length > 0) {
        const categories = [...new Set(hard.map((f) => f.category))].join(", ");
        return {
          allowed: false,
          reason: `tool arguments blocked by scanner: ${categories}`,
          tool: name,
          findings: hard,
        };
      }
    }
  }

  return { allowed: true, reason: policyReason, tool: name };
}

export function scanToolOutput(
  toolName: string,
  output: unknown,
  scanner?: ScannerPipeline,
): McpSecurityScanResult {
  const name = String(toolName || "").trim();
  if (!scanner) {
    return {
      allowed: false,
      reason: "scanner dependency missing for MCP tool output scan (DENY on miss)",
      tool: name,
    };
  }
  const serialized = serializePayload(output);
  if (serialized.length === 0) {
    return { allowed: true, reason: "empty tool output", tool: name };
  }
  const scan = scanner.scan(serialized);
  const hard = scan.hardFindings ?? scan.findings.filter((f) => f.severity === "hard");
  if (hard.length > 0) {
    const categories = [...new Set(hard.map((f) => f.category))].join(", ");
    return {
      allowed: false,
      reason: `tool output blocked by scanner: ${categories}`,
      tool: name,
      findings: hard,
    };
  }
  return { allowed: true, reason: "clean tool output", tool: name };
}

export function createStrictMcpGuard(options: {
  policy: McpToolPolicy;
  scanner?: ScannerPipeline;
}) {
  return {
    checkCall(toolName: string, args?: unknown): McpSecurityScanResult {
      if (!options.scanner) {
        return {
          allowed: false,
          reason: "strict MCP guard requires scanner dependency (DENY on miss)",
          tool: String(toolName || "").trim(),
        };
      }
      return scanToolCall(toolName, options.policy, args, options.scanner);
    },
    checkOutput(toolName: string, output: unknown): McpSecurityScanResult {
      return scanToolOutput(toolName, output, options.scanner);
    },
  };
}

export function assertToolAllowed(
  toolName: string,
  policy?: McpToolPolicy,
  args?: unknown,
  scanner?: ScannerPipeline,
): void {
  const r = scanToolCall(toolName, policy, args, scanner);
  if (!r.allowed) {
    throw new Error(`mcp-security denied tool ${toolName}: ${r.reason}`);
  }
}
