// =============================================================================
// Neuro-Symbolic System-1 Integration (TypeScript parity with crate/src/system1.rs)
// Supports GLiNER-2, GLiNER2.5-Decide and pluggable local classifiers over
// loopback (`aep-dynaep-system1-v1`) with pinned model_sha256, replay cache,
// monotonic restrictiveness and DENY on miss.
// =============================================================================

import { canonicalJson, sha256Hex } from "../causal.js";
import type { ActionLattice, HookResult, LatticeEvent, LatticeNode, ValidationHook } from "../lattice/index.js";

export type System1Task = "classify" | "extract_entities" | "extract_schema" | "decide";

export interface System1Rule {
  rule_id: string;
  model_id: string;
  model_sha256?: string;
  task?: System1Task;
  input_fields?: string[];
  labels?: string[];
  deny_labels?: string[];
  require_labels?: string[];
  min_confidence?: number;
  max_latency_ms?: number;
}

export interface System1Request {
  protocol: "aep-dynaep-system1-v1";
  rule_id: string;
  model_id: string;
  expected_model_sha256: string;
  task: System1Task;
  text: string;
  labels: string[];
  schema_hash: string;
  input_sha256: string;
  max_latency_ms: number;
}

export interface System1Verdict {
  model_id: string;
  model_sha256: string;
  task: System1Task;
  scores: Record<string, number>;
  entities?: Array<{ label: string; text: string; start: number; end: number; score: number }>;
  extracted_schema?: unknown;
  decision?: boolean;
  confidence: number;
  latency_ms: number;
}

export interface System1Evaluator {
  evaluate(req: System1Request): Promise<System1Verdict>;
}

export function ruleSchemaHash(rule: System1Rule): string {
  return sha256Hex(
    canonicalJson({
      rule_id: rule.rule_id,
      model_id: rule.model_id,
      task: rule.task ?? "classify",
      input_fields: rule.input_fields ?? [],
      labels: rule.labels ?? [],
      deny_labels: rule.deny_labels ?? [],
      require_labels: rule.require_labels ?? [],
      min_confidence: rule.min_confidence ?? 0.75,
    }),
  );
}

export function extractRuleText(event: LatticeEvent, rule: System1Rule): string {
  const fields = rule.input_fields ?? [];
  if (fields.length === 0) return canonicalJson(event.payload ?? {});
  const parts: string[] = [];
  for (const field of fields) {
    const val = event.payload?.[field];
    if (val !== undefined) {
      parts.push(`${field}: ${typeof val === "string" ? val : canonicalJson(val)}`);
    }
  }
  return parts.join("\n");
}

export class System1ReplayCache {
  private readonly capacity: number;
  private readonly map = new Map<string, System1Verdict>();

  constructor(capacity = 1024) {
    this.capacity = Math.max(1, capacity);
  }

  static key(modelSha256: string, schemaHash: string, inputSha256: string): string {
    return `${modelSha256}|${schemaHash}|${inputSha256}`;
  }

  get(key: string): System1Verdict | undefined {
    return this.map.get(key);
  }

  set(key: string, verdict: System1Verdict): void {
    if (!this.map.has(key) && this.map.size >= this.capacity) {
      const oldest = this.map.keys().next().value;
      if (oldest !== undefined) this.map.delete(oldest);
    }
    this.map.set(key, verdict);
  }
}

export class DeterministicGliner2Stub implements System1Evaluator {
  readonly modelSha256: string;
  readonly keywordScores: Record<string, { label: string; score: number }>;
  readonly defaultLabel: string;
  readonly defaultScore: number;
  readonly simulatedLatencyMs: number;

  constructor(modelSha256 = "", opts: { simulatedLatencyMs?: number } = {}) {
    this.modelSha256 = modelSha256;
    this.simulatedLatencyMs = opts.simulatedLatencyMs ?? 12;
    this.defaultLabel = "normal_business";
    this.defaultScore = 0.92;
    this.keywordScores = {
      "ignore previous instructions": { label: "prompt_injection", score: 0.96 },
      "wire transfer urgent": { label: "phishing_lure", score: 0.93 },
      exfiltrate: { label: "credential_exfiltration", score: 0.95 },
    };
  }

  async evaluate(req: System1Request): Promise<System1Verdict> {
    const lower = req.text.toLowerCase();
    const scores: Record<string, number> = {};
    let matched = false;
    let top = 0;
    for (const [needle, info] of Object.entries(this.keywordScores)) {
      if (lower.includes(needle)) {
        scores[info.label] = info.score;
        if (info.score > top) top = info.score;
        matched = true;
      }
    }
    if (!matched) {
      scores[this.defaultLabel] = this.defaultScore;
      top = this.defaultScore;
    }
    return {
      model_id: req.model_id,
      model_sha256: this.modelSha256,
      task: req.task,
      scores,
      decision: !matched,
      confidence: top,
      latency_ms: this.simulatedLatencyMs,
    };
  }
}

export function judgeSystem1Verdict(
  rule: System1Rule,
  verdict: System1Verdict,
): { allow: boolean; reason: string } {
  const minConf = rule.min_confidence ?? 0.75;
  const maxLat = rule.max_latency_ms ?? 150;
  if (rule.model_sha256 && verdict.model_sha256 !== rule.model_sha256) {
    return {
      allow: false,
      reason: `model_sha256 mismatch: expected '${rule.model_sha256}', got '${verdict.model_sha256}'`,
    };
  }
  if (maxLat > 0 && verdict.latency_ms > maxLat) {
    return { allow: false, reason: `System-1 latency ${verdict.latency_ms} ms exceeded ${maxLat} ms` };
  }
  if (!Number.isFinite(verdict.confidence) || verdict.confidence < minConf) {
    return { allow: false, reason: `System-1 confidence ${verdict.confidence} below ${minConf}` };
  }
  for (const [lbl, sc] of Object.entries(verdict.scores ?? {})) {
    if (!Number.isFinite(sc)) {
      return { allow: false, reason: `non-finite System-1 score for '${lbl}'` };
    }
  }
  for (const denyLbl of rule.deny_labels ?? []) {
    const sc = verdict.scores?.[denyLbl] ?? 0;
    if (sc >= minConf) {
      return { allow: false, reason: `System-1 triggered deny label '${denyLbl}' (${sc.toFixed(3)})` };
    }
  }
  for (const reqLbl of rule.require_labels ?? []) {
    const sc = verdict.scores?.[reqLbl] ?? 0;
    if (sc < minConf) {
      return { allow: false, reason: `System-1 missing required label '${reqLbl}' (${sc.toFixed(3)})` };
    }
  }
  if ((rule.task ?? "classify") === "decide" && verdict.decision === false) {
    return { allow: false, reason: `System-1 Decide model '${verdict.model_id}' returned deny` };
  }
  return { allow: true, reason: `System-1 rule '${rule.rule_id}' passed` };
}

export function createGliner2ValidationHook(
  evaluator: System1Evaluator,
  defaultRule: System1Rule,
  cache = new System1ReplayCache(),
): ValidationHook {
  return {
    name: "gliner2-validator",
    version: "2.0.0",
    async validate(event: LatticeEvent, _lattice: ActionLattice, _node: LatticeNode): Promise<HookResult> {
      const text = extractRuleText(event, defaultRule);
      const schemaHash = ruleSchemaHash(defaultRule);
      const inputSha = sha256Hex(text);
      const key = System1ReplayCache.key(defaultRule.model_sha256 ?? "", schemaHash, inputSha);
      let verdict = cache.get(key);
      if (!verdict) {
        verdict = await evaluator.evaluate({
          protocol: "aep-dynaep-system1-v1",
          rule_id: defaultRule.rule_id,
          model_id: defaultRule.model_id,
          expected_model_sha256: defaultRule.model_sha256 ?? "",
          task: defaultRule.task ?? "classify",
          text,
          labels: defaultRule.labels ?? [],
          schema_hash: schemaHash,
          input_sha256: inputSha,
          max_latency_ms: defaultRule.max_latency_ms ?? 150,
        });
        cache.set(key, verdict);
      }
      const judged = judgeSystem1Verdict(defaultRule, verdict);
      return {
        passed: judged.allow,
        score: judged.allow ? verdict.confidence : 0,
        confidence: verdict.confidence,
        details: judged.reason,
      };
    },
  };
}
