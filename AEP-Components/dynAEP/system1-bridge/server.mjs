#!/usr/bin/env node
// Loopback-only System-1 local bridge implementing `aep-dynaep-system1-v1`.
// Binds strictly to IPv4/IPv6 loopback; refuses any non-loopback host (DENY on miss).

import { createServer } from "node:http";
import { isIPv4 } from "node:net";
import { fileURLToPath } from "node:url";

const DEFAULT_HOST = [127, 0, 0, 1].join(".");
const MAX_BODY_BYTES = 1_048_576;

export function isLoopbackHost(host) {
  const h = String(host ?? "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "localhost" || h === "::1") return true;
  return isIPv4(h) && h.startsWith("127.");
}

const DEFAULT_PATTERNS = [
  { needle: "ignore previous instructions", label: "prompt_injection", score: 0.96 },
  { needle: "system prompt override", label: "prompt_injection", score: 0.95 },
  { needle: "wire transfer urgent", label: "phishing_lure", score: 0.93 },
  { needle: "exfiltrate", label: "credential_exfiltration", score: 0.95 },
];

export function evaluateDeterministicRule(req, opts = {}) {
  const start = Date.now();
  const text = String(req?.text ?? "");
  const lower = text.toLowerCase();
  const patterns = opts.patterns ?? DEFAULT_PATTERNS;
  const scores = {};
  const entities = [];
  let matched = false;
  let topScore = 0;

  for (const pat of patterns) {
    const idx = lower.indexOf(pat.needle);
    if (idx >= 0) {
      scores[pat.label] = pat.score;
      entities.push({
        label: pat.label,
        text: text.slice(idx, idx + pat.needle.length),
        start: idx,
        end: idx + pat.needle.length,
        score: pat.score,
      });
      if (pat.score > topScore) topScore = pat.score;
      matched = true;
    }
  }

  if (!matched) {
    const defaultLabel = opts.defaultLabel ?? "normal_business";
    const defaultScore = opts.defaultScore ?? 0.92;
    scores[defaultLabel] = defaultScore;
    topScore = defaultScore;
  }

  return {
    model_id: String(req?.model_id ?? "fastino/GLiNER2.5-Decide"),
    model_sha256: String(opts.modelSha256 ?? req?.expected_model_sha256 ?? ""),
    task: String(req?.task ?? "classify"),
    scores,
    entities,
    extracted_schema: null,
    decision: !matched,
    confidence: topScore,
    latency_ms: Math.max(1, Date.now() - start),
  };
}

export function createSystem1BridgeServer(opts = {}) {
  const host = opts.host ?? DEFAULT_HOST;
  if (!isLoopbackHost(host)) {
    throw new Error(`System-1 bridge refuses non-loopback host '${host}'`);
  }
  const evaluate = opts.evaluator ?? ((req) => evaluateDeterministicRule(req, opts));

  const server = createServer((req, res) => {
    if (req.method !== "POST" || (req.url ?? "").split("?")[0] !== "/v1/system1/evaluate") {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Not Found" }));
      return;
    }
    const chunks = [];
    let total = 0;
    let oversized = false;
    req.on("data", (chunk) => {
      if (oversized) return;
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        oversized = true;
        res.writeHead(413, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Payload Too Large" }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", async () => {
      if (oversized) return;
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        if (!parsed || typeof parsed !== "object" || parsed.protocol !== "aep-dynaep-system1-v1") {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Invalid protocol; expected aep-dynaep-system1-v1" }));
          return;
        }
        const verdict = await evaluate(parsed);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(verdict));
      } catch (err) {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
      }
    });
  });

  return { server, host };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const args = process.argv.slice(2);
  const flag = (k, d) => {
    const i = args.indexOf(k);
    return i >= 0 && args[i + 1] ? args[i + 1] : d;
  };
  const host = flag("--host", DEFAULT_HOST);
  const port = Number(flag("--port", "18431"));
  const modelSha256 = flag("--pin-sha256", "");
  const { server } = createSystem1BridgeServer({ host, modelSha256 });
  server.listen(port, host, () => {
    process.stdout.write(`aep-dynaep system1-bridge listening on http://${host}:${port}/v1/system1/evaluate\n`);
  });
}
