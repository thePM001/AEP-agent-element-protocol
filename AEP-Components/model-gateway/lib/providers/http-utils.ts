// AEP 2.9 - Shared Hardened HTTP and SSE Core for Model Gateway Providers.
// Centralizes URL/TLS/allowlist checks, protected header stripping,
// API key resolution, combined AbortSignal/timeout handling and fetch metadata.

import type { GatewayFetchMeta, ProviderCallOptions } from "../types.js";

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

const PROTECTED_HEADERS = new Set([
  "authorization",
  "x-api-key",
  "anthropic-version",
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "upgrade",
  "sign-in-with-x",
  "x-sign-in-with-x",
  "payment-signature",
  "payment-required",
  "payment-response",
  "x-payment",
  "x-402-payment",
]);

export interface ValidateBaseUrlOptions {
  adapterName: string;
  baseUrl: string;
  defaultHost?: string;
  usingEnvKey?: boolean;
  hasCredentials?: boolean;
  allowedHosts?: string[];
  allowInsecureLoopback?: boolean;
}

export function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return LOOPBACK_HOSTS.has(lower) || lower.endsWith(".localhost");
}

/**
 * Validates provider base URL across all four adapters:
 * - Refuses malformed URLs, non-http/https schemes and embedded userinfo.
 * - Requires HTTPS for default cloud hosts and any non-loopback host when credentials are sent.
 * - Enforces host allowlists when env keys are used OR when AEP_ALLOWED_PROVIDER_HOSTS /
 *   explicit allowedHosts are configured (closing the config.apiKey allowlist bypass).
 */
export function validateProviderBaseUrl(opts: ValidateBaseUrlOptions): string {
  const { adapterName, baseUrl, defaultHost, usingEnvKey = false, hasCredentials = false } = opts;

  let parsed: URL;
  try {
    parsed = new URL(baseUrl);
  } catch {
    throw new Error(`${adapterName}: invalid baseUrl: ${baseUrl}`);
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`${adapterName}: unsupported baseUrl scheme ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${adapterName}: userinfo in baseUrl is refused`);
  }

  const host = parsed.hostname.toLowerCase();
  const loopback = isLoopbackHost(host);

  if (defaultHost && host === defaultHost.toLowerCase() && parsed.protocol !== "https:") {
    throw new Error(`${adapterName}: default host requires https`);
  }
  if ((usingEnvKey || hasCredentials) && !loopback && parsed.protocol !== "https:") {
    throw new Error(`${adapterName}: sending credentials over plaintext http to remote host ${host} is refused`);
  }

  const envExtra = (process.env.AEP_ALLOWED_PROVIDER_HOSTS ?? "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  const explicitExtra = (opts.allowedHosts ?? [])
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  const enforceAllowlist = usingEnvKey || envExtra.length > 0 || explicitExtra.length > 0;
  if (enforceAllowlist) {
    const allowed = new Set<string>([
      ...(defaultHost ? [defaultHost.toLowerCase()] : []),
      ...envExtra,
      ...explicitExtra,
    ]);
    if (!allowed.has(host)) {
      throw new Error(
        `${adapterName}: refusing to send request to unallowlisted host ${host}`,
      );
    }
  }

  return baseUrl.replace(/\/+$/, "");
}

/**
 * Resolves a provider API key with deterministic precedence:
 * explicit config.apiKey -> policy api_key_env -> provider default env var.
 */
export function resolveProviderApiKey(
  configApiKey: string | undefined,
  defaultEnvVar: string | undefined,
  policyEnvVar: string | undefined,
): { apiKey: string; usingEnvKey: boolean } {
  if (configApiKey !== undefined && String(configApiKey).trim().length > 0) {
    return { apiKey: String(configApiKey), usingEnvKey: false };
  }
  if (policyEnvVar) {
    const fromPolicy = process.env[policyEnvVar] ?? "";
    if (fromPolicy.trim().length > 0) {
      return { apiKey: fromPolicy, usingEnvKey: true };
    }
  }
  if (defaultEnvVar) {
    const fromDefault = process.env[defaultEnvVar] ?? "";
    if (fromDefault.trim().length > 0) {
      return { apiKey: fromDefault, usingEnvKey: true };
    }
  }
  return { apiKey: "", usingEnvKey: true };
}

/**
 * Merges base adapter headers with caller-supplied config.headers while blocking
 * any attempt to overwrite protected auth or transport-control headers.
 */
export function buildSafeHeaders(
  baseHeaders: Record<string, string>,
  extraHeaders?: Record<string, string>,
): Record<string, string> {
  const safeExtra: Record<string, string> = {};
  if (extraHeaders) {
    for (const [key, value] of Object.entries(extraHeaders)) {
      const lower = key.toLowerCase().trim();
      if (!lower || PROTECTED_HEADERS.has(lower)) {
        continue;
      }
      // Reject CR/LF header injection attempts.
      if (/[\r\n]/.test(key) || /[\r\n]/.test(value)) {
        throw new Error(`Provider header "${key}" contains illegal CR/LF characters`);
      }
      safeExtra[key] = value;
    }
  }
  return {
    ...safeExtra,
    ...baseHeaders,
  };
}

/**
 * Builds GatewayFetchMeta carrying real caller agentId, sessionId, channelId,
 * contractId and bounded timeoutMs for the Base Node inference_engine dock.
 */
export function buildProviderFetchMeta(
  defaultChannelId: string,
  gateway: string,
  options?: ProviderCallOptions,
  timeoutMs?: number,
): GatewayFetchMeta {
  const includeTimeout =
    timeoutMs !== undefined && (options !== undefined || timeoutMs !== 120000);
  return {
    agentId: options?.agentId ?? "model-gateway",
    channelId: options?.channelId ?? defaultChannelId,
    gateway,
    ...(options?.sessionId !== undefined ? { sessionId: options.sessionId } : {}),
    ...(options?.contractId !== undefined ? { contractId: options.contractId } : {}),
    ...(includeTimeout ? { timeoutMs } : {}),
  };
}

/**
 * Combines a request timeout with an optional external AbortSignal (from mid-stream
 * governance aborts or Session KillSwitch) and cleans up all timers and listeners.
 */
export function createLinkedAbortSignal(
  timeoutMs: number,
  externalSignal?: AbortSignal,
): { signal: AbortSignal; cleanup: () => void } {
  const controller = new AbortController();
  const timeout = setTimeout(() => {
    if (!controller.signal.aborted) {
      controller.abort(new Error(`Provider request timed out after ${timeoutMs} ms`));
    }
  }, timeoutMs);

  const onExternalAbort = () => {
    if (!controller.signal.aborted) {
      controller.abort(externalSignal?.reason ?? new Error("Provider request aborted"));
    }
  };

  if (externalSignal) {
    if (externalSignal.aborted) {
      onExternalAbort();
    } else {
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }

  return {
    signal: controller.signal,
    cleanup: () => {
      clearTimeout(timeout);
      if (externalSignal) {
        externalSignal.removeEventListener("abort", onExternalAbort);
      }
    },
  };
}
