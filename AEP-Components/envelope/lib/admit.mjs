// AEP 2.9 Unified Validation Envelope Admit (JavaScript / Node).
// Mirrors the 15-wall Rust aep-envelope crate with full DENY-on-miss parity.
// Writing walls read the single compiled rule table via admit/lib/writing-rules.mjs (zero subprocesses).

import { compileWritingWalls } from "../../admit/lib/writing-rules.mjs";

export const CORE_WALL_IDS = Object.freeze([
  "causal.sequence",
  "channel.dock",
  "covenant.tools",
  "dag.membership",
  "dag.parents",
  "forecast.anomaly",
  "gap.agent_permission",
  "gap.writing",
  "rate.session",
  "rego.forbidden_seq",
  "rego.output_ceiling",
  "rego.restricted",
  "scanner.bundle",
  "scene.membership",
  "time.authority",
]);

const DEFAULT_CRITICAL = new Set(["market:trade:execute", "agent:email:send"]);
const DEFAULT_OUTPUTS = new Set([
  "output:notify",
  "output:ui_mutation",
  "output:speech",
  "output:haptic",
]);
const DEFAULT_FORBIDDEN = [
  ["system:shutdown", "agent:register"],
  ["system:shutdown", "agent:ready"],
  ["system:shutdown", "agent:propose_action"],
  ["agent:deregister", "agent:propose_action"],
  ["agent:deregister", "agent:interest:register"],
  ["market:trade:execute", "market:price:update"],
  ["agent:email:send", "email:incoming"],
];

const ZERO_WIDTH_CODE_POINTS = new Set([0x200b, 0x200c, 0x200d, 0x2060, 0xfeff, 0x00ad]);

function makeWall(id, family, open, reason) {
  const cleanId = String(id);
  const cleanFamily = String(family || "");
  const isOpen = Boolean(open);
  const cleanReason = String(reason || "");
  return {
    id: cleanId,
    name: cleanId,
    family: cleanFamily,
    closed: !isOpen,
    open: isOpen,
    reason: cleanReason,
  };
}

export function agentPartitionId(agentId) {
  return agentId ? String(agentId) : "unbound";
}

export function isSystemCategory(category) {
  return category === "system_event" || category === "external_event";
}

export function isSystemPath(snap, actionPath) {
  const nodes = snap?.lattice_nodes || {};
  if (!Object.hasOwn(nodes, actionPath)) return false;
  return isSystemCategory(nodes[actionPath]?.category || "");
}

export function systemRecordKey(sessionId, actionPath) {
  return sessionId ? `ses|${sessionId}|${actionPath}` : String(actionPath);
}

export function agentRecordKey(sessionId, agentId, actionPath) {
  const agt = agentPartitionId(agentId);
  return sessionId ? `ses|${sessionId}|agt|${agt}|${actionPath}` : `agt|${agt}|${actionPath}`;
}

export function sessionRateKey(sessionId, agentId) {
  const agt = agentPartitionId(agentId);
  return sessionId ? `ses|${sessionId}|agt|${agt}` : `agt|${agt}`;
}

export function causalSeqKey(sessionId, agentId) {
  return sessionRateKey(sessionId, agentId);
}

export function satisfiedRecordKey(snap, actionPath, agentId) {
  const sid = snap?.session_id || "";
  if (isSystemPath(snap, actionPath)) {
    return systemRecordKey(sid, actionPath);
  }
  return agentRecordKey(sid, agentId, actionPath);
}

export function recordSatisfied(snap, actionPath, agentId) {
  if (!Array.isArray(snap.satisfied_actions)) {
    snap.satisfied_actions = Array.from(snap.satisfied_actions || []);
  }
  const key = satisfiedRecordKey(snap, actionPath, agentId);
  if (!snap.satisfied_actions.includes(key)) {
    snap.satisfied_actions.push(key);
  }
}

export function parentIsSatisfied(snap, parent, agentId) {
  const satisfied = new Set(snap?.satisfied_actions || []);
  const sid = snap?.session_id || "";
  if (isSystemPath(snap, parent)) {
    const k = systemRecordKey(sid, parent);
    if (satisfied.has(k)) return true;
    return satisfied.has(parent);
  }
  const k = agentRecordKey(sid, agentId, parent);
  return satisfied.has(k);
}

export function actionIsSatisfied(snap, actionPath, agentId) {
  return parentIsSatisfied(snap, actionPath, agentId);
}

export function isOutputAction(snap, actionPath) {
  if (DEFAULT_OUTPUTS.has(actionPath)) return true;
  const extra = snap?.extra_output_actions;
  if (Array.isArray(extra) && extra.includes(actionPath)) return true;
  if (extra instanceof Set && extra.has(actionPath)) return true;
  const nodes = snap?.lattice_nodes || {};
  if (Object.hasOwn(nodes, actionPath) && nodes[actionPath]?.category === "output_action") {
    return true;
  }
  return false;
}

export function destDockFromOpenedFrame(eventDestDock, dockingPort) {
  if (eventDestDock && String(eventDestDock).length > 0) {
    return String(eventDestDock);
  }
  return String(dockingPort || "");
}

function stripTrustedReceipts(payload, trusted) {
  if (!trusted || !payload || typeof payload !== "object") return payload;
  const clone = structuredClone(payload);
  if (clone.ucm && typeof clone.ucm === "object" && Object.hasOwn(clone.ucm, "receipts")) {
    clone.ucm.receipts = null;
  }
  if (
    clone.raw &&
    typeof clone.raw === "object" &&
    clone.raw.ucm &&
    typeof clone.raw.ucm === "object" &&
    Object.hasOwn(clone.raw.ucm, "receipts")
  ) {
    clone.raw.ucm.receipts = null;
  }
  return clone;
}

function collectStrings(v, out) {
  if (typeof v === "string") {
    out.push(v);
    return;
  }
  if (Array.isArray(v)) {
    for (const x of v) collectStrings(x, out);
    return;
  }
  if (v && typeof v === "object") {
    for (const [k, x] of Object.entries(v)) {
      out.push(k);
      collectStrings(x, out);
    }
  }
}

function normalizeScanText(input) {
  let out = "";
  for (const ch of String(input ?? "")) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && !ZERO_WIDTH_CODE_POINTS.has(cp)) {
      out += ch;
    }
  }
  return out.toLowerCase();
}

function lastSequenceFor(action, snap) {
  const map = snap?.last_seq_by_agent || {};
  const sid = snap?.session_id || "";
  const agt = action?.agent_id || "";
  const partKey = causalSeqKey(sid, agt);
  const hasPart = Object.hasOwn(map, partKey) && typeof map[partKey] === "number";
  const hasLegacy = !sid && agt && Object.hasOwn(map, agt) && typeof map[agt] === "number";
  if (hasPart && hasLegacy) return Math.max(map[partKey], map[agt]);
  if (hasPart) return map[partKey];
  if (hasLegacy) return map[agt];
  return undefined;
}

function evaluateCoreWalls(action, snap) {
  const a = action || {};
  const s = snap || {};
  const nodes = s.lattice_nodes && typeof s.lattice_nodes === "object" ? s.lattice_nodes : {};
  const nodeKeys = Object.keys(nodes);
  const actionPath = typeof a.action_path === "string" ? a.action_path : "";
  const agentId = typeof a.agent_id === "string" ? a.agent_id : "";
  const hasNode = actionPath.length > 0 && Object.hasOwn(nodes, actionPath);
  const node = hasNode ? nodes[actionPath] : undefined;
  const walls = [];

  // 1. dag.membership
  if (!nodeKeys.length) {
    walls.push(makeWall("dag.membership", "dag", false, "empty lattice closes membership"));
  } else if (node) {
    walls.push(makeWall("dag.membership", "dag", true, "node exists"));
  } else {
    walls.push(makeWall("dag.membership", "dag", false, `unknown action_path ${actionPath}`));
  }

  // 2. dag.parents
  if (!node) {
    walls.push(makeWall("dag.parents", "dag", true, "membership wall covers miss"));
  } else {
    const missing = (node.parents || []).filter((p) => !parentIsSatisfied(s, p, agentId));
    if (missing.length) {
      walls.push(makeWall("dag.parents", "dag", false, `missing parents ${missing.join(",")}`));
    } else {
      walls.push(makeWall("dag.parents", "dag", true, "parents satisfied"));
    }
  }

  // 3. gap.agent_permission (emitted exactly once)
  if (!nodeKeys.length) {
    walls.push(
      makeWall("gap.agent_permission", "gap", false, "empty lattice closes agent_permission"),
    );
  } else if (!node) {
    walls.push(makeWall("gap.agent_permission", "gap", true, "membership wall covers miss"));
  } else if (!(node.agent_permission || []).length) {
    walls.push(
      makeWall(
        "gap.agent_permission",
        "gap",
        false,
        "this agent does not have permission for this action",
      ),
    );
  } else {
    const listed = (node.agent_permission || []).some((item) => {
      if (item === "*") return agentId.length > 0;
      if (item === "unbound") return agentId.length === 0;
      return item === agentId;
    });
    if (listed) {
      walls.push(makeWall("gap.agent_permission", "gap", true, "agent permission listed"));
    } else {
      walls.push(
        makeWall(
          "gap.agent_permission",
          "gap",
          false,
          "this agent does not have permission for this action",
        ),
      );
    }
  }

  // 4. gap.writing (defaults active; scans keys and values; collect-all)
  if (s.gap_scan_payload === false) {
    walls.push(makeWall("gap.writing", "gap", true, "gap scan off"));
  } else {
    const texts = [];
    const view = stripTrustedReceipts(a.payload, s.trusted_ucm_receipts === true);
    collectStrings(view, texts);
    texts.push(actionPath);
    const closedSet = new Set();
    for (const t of texts) {
      for (const w of compileWritingWalls(t)) {
        if (w.closed) closedSet.add(w.id);
      }
    }
    if (closedSet.size > 0) {
      const sortedIds = Array.from(closedSet).sort();
      walls.push(
        makeWall("gap.writing", "gap", false, `writing wall closed in payload: ${sortedIds.join(",")}`),
      );
    } else {
      walls.push(makeWall("gap.writing", "gap", true, "writing ok"));
    }
  }

  // 5. scene.membership (DENY on miss)
  const sceneId = typeof a.scene_id === "string" ? a.scene_id : "";
  const scenes = new Set(s.proven_scene_ids || []);
  if (!sceneId) {
    walls.push(makeWall("scene.membership", "scene", false, "no scene bound"));
  } else if (!scenes.size) {
    walls.push(
      makeWall("scene.membership", "scene", false, "empty proven scene set closes membership"),
    );
  } else if (scenes.has(sceneId)) {
    walls.push(makeWall("scene.membership", "scene", true, "scene proven"));
  } else {
    walls.push(makeWall("scene.membership", "scene", false, `scene ${sceneId} not proven`));
  }

  // 6. time.authority (DENY on miss; collect-all violations)
  const agentTs = a.agent_ts_ms;
  const bridgeTs = s.bridge_ts_ms;
  const maxDrift = s.max_drift_ms ?? 50;
  const maxAge = s.max_age_ms ?? 5000;
  const maxFuture = s.max_future_ms ?? 500;
  if (
    typeof agentTs !== "number" ||
    typeof bridgeTs !== "number" ||
    !Number.isFinite(agentTs) ||
    !Number.isFinite(bridgeTs) ||
    agentTs === 0 ||
    bridgeTs === 0
  ) {
    walls.push(makeWall("time.authority", "time", false, "no timestamps"));
  } else if (agentTs < 0 || bridgeTs < 0) {
    walls.push(makeWall("time.authority", "time", false, "negative timestamps"));
  } else if (
    !Number.isFinite(maxDrift) ||
    !Number.isFinite(maxAge) ||
    !Number.isFinite(maxFuture) ||
    maxDrift < 0 ||
    maxAge < 0 ||
    maxFuture < 0
  ) {
    walls.push(makeWall("time.authority", "time", false, "negative temporal bound"));
  } else {
    const reasons = [];
    const drift = Math.abs(agentTs - bridgeTs);
    if (drift > maxDrift) reasons.push(`drift ${drift} exceeds ${maxDrift}`);
    const age = bridgeTs - agentTs;
    if (age > maxAge) reasons.push("stale event");
    if (agentTs > bridgeTs + maxFuture) reasons.push("future stamp");
    if (reasons.length > 0) {
      walls.push(makeWall("time.authority", "time", false, reasons.join("; ")));
    } else {
      walls.push(makeWall("time.authority", "time", true, "time ok"));
    }
  }

  // 7. channel.dock (DENY on miss)
  const destDock = typeof a.dest_dock === "string" ? a.dest_dock : "";
  const docks = new Set(s.allowed_docks || []);
  if (!destDock) {
    walls.push(makeWall("channel.dock", "channel", false, "no dock bound"));
  } else if (!docks.size) {
    walls.push(makeWall("channel.dock", "channel", false, "empty allowed docks closes channel"));
  } else if (docks.has(destDock)) {
    walls.push(makeWall("channel.dock", "channel", true, "dock allowed"));
  } else {
    walls.push(makeWall("channel.dock", "channel", false, `dock ${destDock} denied`));
  }

  // 8. rate.session (sliding-window per session and agent)
  const winMs = s.session_rate_window_ms ?? 60_000;
  const maxRate = s.session_rate_max ?? 200;
  if (
    typeof winMs !== "number" ||
    typeof maxRate !== "number" ||
    !Number.isFinite(winMs) ||
    !Number.isFinite(maxRate) ||
    winMs <= 0 ||
    maxRate <= 0
  ) {
    walls.push(makeWall("rate.session", "rate", false, "invalid session rate configuration"));
  } else {
    const key = sessionRateKey(s.session_id || "", agentId);
    const tsMap = s.session_rate_timestamps || {};
    const list = Object.hasOwn(tsMap, key) && Array.isArray(tsMap[key]) ? tsMap[key] : [];
    const now = typeof bridgeTs === "number" && Number.isFinite(bridgeTs) ? bridgeTs : 0;
    const active =
      now > 0
        ? list.filter((ts) => typeof ts === "number" && ts >= now - winMs && ts <= now).length
        : list.length;
    if (active >= maxRate) {
      walls.push(
        makeWall(
          "rate.session",
          "rate",
          false,
          `session rate ${active} reached cap ${maxRate} in ${winMs} ms`,
        ),
      );
    } else {
      walls.push(makeWall("rate.session", "rate", true, "session rate open"));
    }
  }

  // 9. scanner.bundle (collect-all normalized needles + typed findings)
  const needles = Array.isArray(s.scanner_needles) ? s.scanner_needles : [];
  const findings = Array.isArray(s.scanner_findings) ? s.scanner_findings : [];
  if (s.require_scanner_bundle === true && !needles.length && !findings.length) {
    walls.push(makeWall("scanner.bundle", "scanner", false, "scanner bundle unconfigured"));
  } else {
    const hits = new Set();
    for (const f of findings) {
      const trimmed = String(f ?? "").trim();
      if (trimmed) hits.add(`finding:${trimmed}`);
    }
    if (needles.length) {
      const blob = normalizeScanText(JSON.stringify(a.payload ?? null));
      for (const n of needles) {
        const norm = normalizeScanText(n);
        if (norm && blob.includes(norm)) hits.add(`needle ${n}`);
      }
    }
    if (hits.size > 0) {
      const sortedHits = Array.from(hits).sort();
      walls.push(makeWall("scanner.bundle", "scanner", false, sortedHits.join("; ")));
    } else if (!needles.length && !findings.length) {
      walls.push(makeWall("scanner.bundle", "scanner", true, "no needles"));
    } else {
      walls.push(makeWall("scanner.bundle", "scanner", true, "clean"));
    }
  }

  // 10. rego.restricted (DENY on empty lattice)
  const extraCritical = new Set(s.extra_critical_actions || []);
  const eventRateMax = s.event_rate_max ?? 200;
  if (!nodeKeys.length) {
    walls.push(makeWall("rego.restricted", "rego", false, "empty lattice closes restricted rego"));
  } else if (!node) {
    walls.push(makeWall("rego.restricted", "rego", false, "path not in lattice"));
  } else if (
    (DEFAULT_CRITICAL.has(actionPath) || extraCritical.has(actionPath)) &&
    !(node.agent_permission || []).some(
      (item) => (item === "*" && agentId.length > 0) || item === agentId,
    )
  ) {
    walls.push(
      makeWall(
        "rego.restricted",
        "rego",
        false,
        "this agent does not have permission for this action",
      ),
    );
  } else if (
    eventRateMax <= 0 ||
    agentEventRate(s, agentId) >= eventRateMax
  ) {
    walls.push(makeWall("rego.restricted", "rego", false, "event rate closed"));
  } else {
    walls.push(makeWall("rego.restricted", "rego", true, "restricted fragment open"));
  }

  // 11. rego.forbidden_seq (collect-all partitioned)
  const extraForbidden = Array.isArray(s.extra_forbidden_pairs) ? s.extra_forbidden_pairs : [];
  const seqHits = new Set();
  for (const [parent, child] of [...DEFAULT_FORBIDDEN, ...extraForbidden]) {
    if (actionPath === child && parentIsSatisfied(s, parent, agentId)) {
      seqHits.add(`${parent} then ${child}`);
    }
  }
  if (seqHits.size > 0) {
    walls.push(makeWall("rego.forbidden_seq", "rego", false, Array.from(seqHits).sort().join("; ")));
  } else {
    walls.push(makeWall("rego.forbidden_seq", "rego", true, "no forbidden sequence"));
  }

  // 12. rego.output_ceiling (configurable >= ceiling)
  const maxOutputs = s.max_simultaneous_outputs ?? 3;
  const curOutputs = s.simultaneous_outputs || 0;
  if (isOutputAction(s, actionPath) && (maxOutputs <= 0 || curOutputs >= maxOutputs)) {
    walls.push(
      makeWall(
        "rego.output_ceiling",
        "rego",
        false,
        `simultaneous outputs ${curOutputs} reached ceiling ${maxOutputs}`,
      ),
    );
  } else {
    walls.push(makeWall("rego.output_ceiling", "rego", true, "ceiling open"));
  }

  // 13. covenant.tools (closes empty tool whenever permit_tools is non-empty)
  const tool = typeof a.tool === "string" ? a.tool : "";
  const forbid = new Set(s.forbid_tools || []);
  const permit = new Set(s.permit_tools || []);
  if (!tool && !forbid.size && !permit.size) {
    walls.push(makeWall("covenant.tools", "covenant", true, "no tool bound"));
  } else if (tool && forbid.has(tool)) {
    walls.push(makeWall("covenant.tools", "covenant", false, "tool forbidden"));
  } else if (permit.size && (!tool || !permit.has(tool))) {
    walls.push(makeWall("covenant.tools", "covenant", false, "tool not permitted"));
  } else {
    walls.push(makeWall("covenant.tools", "covenant", true, "covenant open"));
  }

  // 14. causal.sequence (strict monotonic, DENY on 0 / negative / non-integer / <= last)
  const seq = a.sequence_number;
  if (typeof seq !== "number" || !Number.isSafeInteger(seq) || seq === 0) {
    walls.push(makeWall("causal.sequence", "causal", false, "no sequence bound"));
  } else if (seq < 0) {
    walls.push(makeWall("causal.sequence", "causal", false, "negative sequence number"));
  } else {
    const last = lastSequenceFor(a, s);
    if (last !== undefined && seq <= last) {
      walls.push(makeWall("causal.sequence", "causal", false, "agent clock regression or replay"));
    } else {
      walls.push(makeWall("causal.sequence", "causal", true, "causal open"));
    }
  }

  // 15. forecast.anomaly (live score only; DENY on non-finite or negative)
  const score = a.anomaly_score ?? 0.0;
  const threshold = s.forecast_anomaly_threshold ?? 3.0;
  if (typeof score !== "number" || !Number.isFinite(score) || score < 0) {
    walls.push(
      makeWall("forecast.anomaly", "forecast", false, "non-finite or negative anomaly score"),
    );
  } else if (typeof threshold !== "number" || !Number.isFinite(threshold) || threshold <= 0) {
    walls.push(makeWall("forecast.anomaly", "forecast", false, "invalid anomaly threshold"));
  } else if (!s.forecast_require_approval) {
    walls.push(makeWall("forecast.anomaly", "forecast", true, "approval not required"));
  } else if (score >= threshold && score > 0) {
    walls.push(makeWall("forecast.anomaly", "forecast", false, "anomaly requires approval"));
  } else {
    walls.push(makeWall("forecast.anomaly", "forecast", true, "forecast open"));
  }

  return walls;
}

export function admitWithExtra(action, snap, extra = []) {
  const byId = new Map();
  for (const w of evaluateCoreWalls(action, snap)) {
    byId.set(w.id, w);
  }
  for (const raw of extra || []) {
    if (!raw) continue;
    const id = String(raw.id ?? raw.name ?? "");
    if (!id) continue;
    const family = String(raw.family || "dock");
    const isClosed = typeof raw.closed === "boolean" ? raw.closed : raw.open === false;
    const reason = String(raw.reason || "");
    const existing = byId.get(id);
    if (!existing) {
      byId.set(id, makeWall(id, family, !isClosed, reason));
    } else if (isClosed) {
      if (existing.closed) {
        if (reason && !existing.reason.includes(reason)) {
          existing.reason = existing.reason ? `${existing.reason}; ${reason}` : reason;
        }
      } else {
        existing.closed = true;
        existing.open = false;
        existing.reason = reason;
      }
    }
  }
  const walls = Array.from(byId.values()).sort((a, b) =>
    a.id < b.id ? -1 : a.id > b.id ? 1 : a.reason < b.reason ? -1 : a.reason > b.reason ? 1 : 0,
  );
  const closed = walls.filter((w) => w.closed);
  const open = walls.filter((w) => !w.closed);
  return {
    allow: closed.length === 0,
    closed,
    open,
    closed_walls: closed,
    open_walls: open,
  };
}

export function admit(action, snap) {
  return admitWithExtra(action, snap, []);
}

export function planApply(result, _snap) {
  if (result && result.allow) {
    return { increment_rate: true, ledger_allow: true };
  }
  return {
    increment_rate: false,
    ledger_allow: false,
  };
}

export function agentEventRate(snap, agentId) {
  const byAgent = snap && snap.event_rate_by_agent;
  if (!byAgent || typeof byAgent !== "object" || Object.keys(byAgent).length === 0) {
    return (snap && snap.event_rate) || 0;
  }
  const key = sessionRateKey((snap && snap.session_id) || "", agentId || "");
  return byAgent[key] || 0;
}

export function applySnapshot(snap, plan) {
  if (plan && plan.increment_rate) {
    snap.event_rate = (snap.event_rate || 0) + 1;
  }
}

export function applyAdmit(snap, action, plan) {
  applySnapshot(snap, plan);
  if (plan && plan.increment_rate) {
    const a = action || {};
    const agentId = typeof a.agent_id === "string" ? a.agent_id : "";
    if (!snap.event_rate_by_agent || typeof snap.event_rate_by_agent !== "object") {
      snap.event_rate_by_agent = {};
    }
    const rateKey = sessionRateKey(snap.session_id || "", agentId);
    snap.event_rate_by_agent[rateKey] = (snap.event_rate_by_agent[rateKey] || 0) + 1;
  }
  if (plan && plan.ledger_allow) {
    const a = action || {};
    const actionPath = typeof a.action_path === "string" ? a.action_path : "";
    const agentId = typeof a.agent_id === "string" ? a.agent_id : "";
    recordSatisfied(snap, actionPath, agentId);
    if (typeof a.sequence_number === "number" && Number.isSafeInteger(a.sequence_number) && a.sequence_number > 0) {
      if (!snap.last_seq_by_agent || typeof snap.last_seq_by_agent !== "object") {
        snap.last_seq_by_agent = {};
      }
      const seqKey = causalSeqKey(snap.session_id || "", agentId);
      const prev = snap.last_seq_by_agent[seqKey] || 0;
      if (a.sequence_number > prev) {
        snap.last_seq_by_agent[seqKey] = a.sequence_number;
      }
    }
    const winMs = snap.session_rate_window_ms ?? 60_000;
    if (typeof winMs === "number" && winMs > 0) {
      if (!snap.session_rate_timestamps || typeof snap.session_rate_timestamps !== "object") {
        snap.session_rate_timestamps = {};
      }
      const rateKey = sessionRateKey(snap.session_id || "", agentId);
      const now = typeof snap.bridge_ts_ms === "number" && Number.isFinite(snap.bridge_ts_ms) ? snap.bridge_ts_ms : 0;
      const existing = Array.isArray(snap.session_rate_timestamps[rateKey])
        ? snap.session_rate_timestamps[rateKey]
        : [];
      const pruned = now > 0 ? existing.filter((ts) => ts >= now - winMs && ts <= now) : existing.slice();
      pruned.push(now);
      snap.session_rate_timestamps[rateKey] = pruned;
    }
    if (isOutputAction(snap, actionPath)) {
      snap.simultaneous_outputs = (snap.simultaneous_outputs || 0) + 1;
    }
  }
}

export function pulseBeatReset(snap, nowMs) {
  snap.event_rate = 0;
  snap.event_rate_by_agent = {};
  snap.simultaneous_outputs = 0;
  const winMs = snap.session_rate_window_ms ?? 60_000;
  if (
    typeof winMs === "number" &&
    winMs > 0 &&
    typeof nowMs === "number" &&
    Number.isFinite(nowMs) &&
    nowMs > 0 &&
    snap.session_rate_timestamps &&
    typeof snap.session_rate_timestamps === "object"
  ) {
    const cutoff = nowMs - winMs;
    for (const key of Object.keys(snap.session_rate_timestamps)) {
      const kept = (snap.session_rate_timestamps[key] || []).filter(
        (ts) => typeof ts === "number" && ts >= cutoff && ts <= nowMs,
      );
      if (kept.length > 0) snap.session_rate_timestamps[key] = kept;
      else delete snap.session_rate_timestamps[key];
    }
  }
}
