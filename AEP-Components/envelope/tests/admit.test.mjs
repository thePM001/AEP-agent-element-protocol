import { describe, it, expect } from "vitest";
import {
  CORE_WALL_IDS,
  admit,
  admitWithExtra,
  planApply,
  applySnapshot,
  applyAdmit,
  pulseBeatReset,
  destDockFromOpenedFrame,
  actionIsSatisfied,
  causalSeqKey,
  sessionRateKey,
} from "../lib/admit.mjs";

const ALL_WALLS = [...CORE_WALL_IDS];

function lattice(extra = {}) {
  return {
    "root:ping": { category: "system_event", parents: [], agent_permission: ["*"] },
    "agent:propose_action": { category: "agent_action", parents: [], agent_permission: ["agent-a"] },
    "agent:register": { category: "agent_action", parents: [], agent_permission: ["*"] },
    "agent:ready": { category: "agent_action", parents: ["agent:register"], agent_permission: ["*"] },
    "system:shutdown": { category: "system_event", parents: [], agent_permission: ["*"] },
    "action:prepare": {
      category: "agent_action",
      parents: ["root:ping"],
      agent_permission: ["agent-a", "agent-b"],
    },
    "action:commit": {
      category: "agent_action",
      parents: ["action:prepare"],
      agent_permission: ["agent-a", "agent-b"],
    },
    "market:trade:execute": { category: "agent_action", parents: [], agent_permission: ["trader"] },
    "output:notify": { category: "agent_action", parents: [], agent_permission: ["*"] },
    "public:ping": { category: "system_event", parents: [], agent_permission: ["unbound"] },
    ...extra,
  };
}

function snap(over = {}) {
  return {
    gap_scan_payload: false,
    lattice_nodes: lattice(),
    satisfied_actions: ["root:ping"],
    proven_scene_ids: ["scene-a"],
    allowed_docks: ["inference_engine"],
    bridge_ts_ms: 1000,
    ...over,
  };
}

function act(over = {}) {
  return {
    action_path: "agent:propose_action",
    agent_id: "agent-a",
    payload: { note: "hello" },
    scene_id: "scene-a",
    dest_dock: "inference_engine",
    agent_ts_ms: 1000,
    sequence_number: 1,
    anomaly_score: 0.0,
    ...over,
  };
}

function closedNames(result) {
  return result.closed_walls.map((w) => w.name);
}

function wall(result, name) {
  return [...result.closed_walls, ...result.open_walls].find((w) => w.name === name);
}

describe("envelope admit: happy path", () => {
  it("allows a listed agent on a known node and reports every wall once, sorted", () => {
    const r = admit(act(), snap());
    expect(r.allow).toBe(true);
    expect(r.closed_walls).toEqual([]);
    const names = r.open_walls.map((w) => w.name);
    expect(names).toEqual(ALL_WALLS);
    expect(wall(r, "gap.writing").reason).toBe("gap scan off");
    expect(wall(r, "dag.membership").reason).toBe("node exists");
    expect(wall(r, "gap.agent_permission").reason).toBe("agent permission listed");
    for (const w of r.open_walls) {
      expect(w.open).toBe(true);
      expect(w.id).toBe(w.name);
      expect(typeof w.family).toBe("string");
      expect(w.name.startsWith(`${w.family}.`)).toBe(true);
    }
  });

  it("treats a missing snapshot as an empty lattice", () => {
    const r = admit({ action_path: "x", agent_id: "a" }, undefined);
    expect(r.allow).toBe(false);
    expect(closedNames(r)).toContain("dag.membership");
    expect(closedNames(r)).toContain("gap.agent_permission");
    expect(closedNames(r)).toContain("rego.restricted");
  });
});

describe("dag walls", () => {
  it("closes membership and permission on an empty lattice and leaves rego open", () => {
    const r = admit(act(), snap({ lattice_nodes: {} }));
    expect(r.allow).toBe(false);
    expect(wall(r, "dag.membership").reason).toBe("empty lattice closes membership");
    const perm = r.closed_walls.filter((w) => w.name === "gap.agent_permission");
    expect(perm.length).toBe(1);
    expect(wall(r, "rego.restricted").closed).toBe(true);
    expect(wall(r, "rego.restricted").reason).toBe("empty lattice closes restricted rego");
  });

  it("closes membership for an unknown action path and the restricted rego fragment too", () => {
    const r = admit(act({ action_path: "nope:nothing" }), snap());
    expect(r.allow).toBe(false);
    expect(wall(r, "dag.membership").reason).toBe("unknown action_path nope:nothing");
    expect(wall(r, "dag.parents").open).toBe(true);
    expect(wall(r, "gap.agent_permission").open).toBe(true);
    expect(wall(r, "rego.restricted").reason).toBe("path not in lattice");
    expect(closedNames(r).sort()).toEqual(["dag.membership", "rego.restricted"]);
  });

  it("closes parents when a parent action is not satisfied and opens when it is", () => {
    const closed = admit(act({ action_path: "agent:ready" }), snap());
    expect(closedNames(closed)).toEqual(["dag.parents"]);
    expect(wall(closed, "dag.parents").reason).toBe("missing parents agent:register");

    const open = admit(
      act({ action_path: "agent:ready" }),
      snap({ satisfied_actions: ["agt|agent-a|agent:register"] }),
    );
    expect(open.allow).toBe(true);
    expect(wall(open, "dag.parents").reason).toBe("parents satisfied");
  });
});

describe("gap.agent_permission wall", () => {
  it("denies an agent that is not listed", () => {
    const r = admit(act({ agent_id: "agent-b" }), snap());
    expect(r.allow).toBe(false);
    expect(closedNames(r)).toEqual(["gap.agent_permission"]);
    expect(wall(r, "gap.agent_permission").reason).toBe(
      "this agent does not have permission for this action",
    );
  });

  it("denies when the node lists no permission at all", () => {
    const r = admit(act({ action_path: "x:y" }), snap({ lattice_nodes: lattice({ "x:y": { parents: [] } }) }));
    expect(r.allow).toBe(false);
    expect(closedNames(r)).toEqual(["gap.agent_permission"]);
  });

  it("star needs a bound agent id", () => {
    expect(admit(act({ action_path: "agent:register", agent_id: "anyone" }), snap()).allow).toBe(true);
    const unbound = admit(act({ action_path: "agent:register", agent_id: "" }), snap());
    expect(unbound.allow).toBe(false);
    expect(closedNames(unbound)).toEqual(["gap.agent_permission"]);
  });

  it("unbound only admits an action without an agent id", () => {
    expect(admit(act({ action_path: "public:ping", agent_id: "" }), snap()).allow).toBe(true);
    const bound = admit(act({ action_path: "public:ping", agent_id: "agent-a" }), snap());
    expect(bound.allow).toBe(false);
    expect(closedNames(bound)).toEqual(["gap.agent_permission"]);
  });
});

describe("scene, time, dock, rate and scanner walls", () => {
  it("scene membership opens without bound scenes, closes on an unproven scene", () => {
    expect(wall(admit(act({ scene_id: "" }), snap()), "scene.membership").open).toBe(false);
    expect(wall(admit(act({ scene_id: "" }), snap()), "scene.membership").reason).toBe("no scene bound");
    const proven = admit(act({ scene_id: "s1" }), snap({ proven_scene_ids: ["s1"] }));
    expect(proven.allow).toBe(true);
    const denied = admit(act({ scene_id: "s2" }), snap({ proven_scene_ids: ["s1"] }));
    expect(denied.allow).toBe(false);
    expect(closedNames(denied)).toEqual(["scene.membership"]);
  });

  it("time authority checks drift, age and future stamps", () => {
    expect(wall(admit(act({ agent_ts_ms: 0 }), snap()), "time.authority").open).toBe(false);
    expect(wall(admit(act({ agent_ts_ms: 0 }), snap()), "time.authority").reason).toBe("no timestamps");
    const ok = admit(act({ agent_ts_ms: 1000 }), snap({ bridge_ts_ms: 1020 }));
    expect(ok.allow).toBe(true);
    const drift = admit(act({ agent_ts_ms: 1000 }), snap({ bridge_ts_ms: 1100 }));
    expect(drift.allow).toBe(false);
    expect(wall(drift, "time.authority").reason).toContain("drift");
    const stale = admit(
      act({ agent_ts_ms: 1000 }),
      snap({ bridge_ts_ms: 8000, max_drift_ms: 10000, max_age_ms: 5000 }),
    );
    expect(stale.allow).toBe(false);
    expect(wall(stale, "time.authority").reason).toContain("stale event");
    const future = admit(
      act({ agent_ts_ms: 2000 }),
      snap({ bridge_ts_ms: 1000, max_drift_ms: 5000, max_future_ms: 500 }),
    );
    expect(future.allow).toBe(false);
    expect(wall(future, "time.authority").reason).toContain("future stamp");
  });

  it("channel dock opens when unbound or allowed and closes when denied", () => {
    expect(wall(admit(act({ dest_dock: "" }), snap()), "channel.dock").open).toBe(false);
    expect(wall(admit(act({ dest_dock: "" }), snap()), "channel.dock").reason).toBe("no dock bound");
    expect(wall(admit(act({ dest_dock: "d1" }), snap({ allowed_docks: ["d1"] })), "channel.dock").reason).toBe(
      "dock allowed",
    );
    const denied = admit(act({ dest_dock: "d2" }), snap({ allowed_docks: ["d1"] }));
    expect(denied.allow).toBe(false);
    expect(closedNames(denied)).toEqual(["channel.dock"]);
  });

  it("session rate closes at the ceiling, default 200", () => {
    const key = sessionRateKey("", "agent-a");
    const under = Array.from({ length: 199 }, () => 1000);
    expect(admit(act(), snap({ session_rate_timestamps: { [key]: under } })).allow).toBe(true);
    const full = Array.from({ length: 200 }, () => 1000);
    const at = admit(act(), snap({ session_rate_timestamps: { [key]: full } }));
    expect(at.allow).toBe(false);
    expect(closedNames(at)).toEqual(["rate.session"]);
    const custom = admit(
      act(),
      snap({ session_rate_max: 3, session_rate_timestamps: { [key]: [900, 950, 990] } }),
    );
    expect(custom.allow).toBe(false);
    expect(closedNames(custom)).toEqual(["rate.session"]);
  });

  it("scanner bundle matches needles case insensitively in the payload", () => {
    const clean = admit(act(), snap({ scanner_needles: ["secret"] }));
    expect(clean.allow).toBe(true);
    expect(wall(clean, "scanner.bundle").reason).toBe("clean");
    const hit = admit(act({ payload: { body: "the SECRET word" } }), snap({ scanner_needles: ["Secret"] }));
    expect(hit.allow).toBe(false);
    expect(closedNames(hit)).toEqual(["scanner.bundle"]);
  });
});

describe("rego walls", () => {
  it("critical paths need an explicit or star permission for a bound agent", () => {
    const trader = admit(act({ action_path: "market:trade:execute", agent_id: "trader" }), snap());
    expect(trader.allow).toBe(true);
    const other = admit(act({ action_path: "market:trade:execute", agent_id: "intruder" }), snap());
    expect(other.allow).toBe(false);
    expect(closedNames(other)).toContain("rego.restricted");
  });

  it("event rate closes the restricted fragment", () => {
    const r = admit(act(), snap({ event_rate: 200 }));
    expect(r.allow).toBe(false);
    expect(closedNames(r)).toEqual(["rego.restricted"]);
    expect(admit(act(), snap({ event_rate: 5, event_rate_max: 10 })).allow).toBe(true);
  });

  it("forbidden sequences close after the parent action", () => {
    const r = admit(act(), snap({ satisfied_actions: ["system:shutdown"] }));
    expect(r.allow).toBe(false);
    expect(closedNames(r)).toEqual(["rego.forbidden_seq"]);
    const fine = admit(act(), snap({ satisfied_actions: ["agt|agent-a|agent:register"] }));
    expect(fine.allow).toBe(true);
  });

  it("output ceiling closes above three simultaneous outputs on output paths only", () => {
    const two = admit(act({ action_path: "output:notify" }), snap({ simultaneous_outputs: 2 }));
    expect(two.allow).toBe(true);
    const three = admit(act({ action_path: "output:notify" }), snap({ simultaneous_outputs: 3 }));
    expect(three.allow).toBe(false);
    expect(closedNames(three)).toEqual(["rego.output_ceiling"]);
    const four = admit(act({ action_path: "output:notify" }), snap({ simultaneous_outputs: 4 }));
    expect(four.allow).toBe(false);
    expect(closedNames(four)).toEqual(["rego.output_ceiling"]);
    const nonOutput = admit(act(), snap({ simultaneous_outputs: 9 }));
    expect(nonOutput.allow).toBe(true);
  });
});

describe("covenant.tools wall", () => {
  it("opens with no tool and no forbid list", () => {
    expect(wall(admit(act(), snap()), "covenant.tools").reason).toBe("no tool bound");
  });

  it("closes a forbidden tool", () => {
    const r = admit(act({ tool: "shell" }), snap({ forbid_tools: ["shell"] }));
    expect(r.allow).toBe(false);
    expect(closedNames(r)).toEqual(["covenant.tools"]);
  });

  it("closes a tool outside the permit list and opens one inside it", () => {
    const r = admit(act({ tool: "net" }), snap({ permit_tools: ["read"] }));
    expect(r.allow).toBe(false);
    expect(wall(r, "covenant.tools").reason).toBe("tool not permitted");
    const emptyTool = admit(act({ tool: "" }), snap({ permit_tools: ["read"] }));
    expect(emptyTool.allow).toBe(false);
    const ok = admit(act({ tool: "read" }), snap({ permit_tools: ["read"] }));
    expect(wall(ok, "covenant.tools").reason).toBe("covenant open");
  });

  it("opens when a forbid list exists but the action binds no tool", () => {
    const r = admit(act(), snap({ forbid_tools: ["shell"] }));
    expect(wall(r, "covenant.tools").reason).toBe("covenant open");
  });
});

describe("collect-all", () => {
  it("reports every closed wall at once instead of stopping at the first", () => {
    const key = sessionRateKey("", "agent-b");
    const r = admit(
      act({ agent_id: "agent-b", dest_dock: "d2", tool: "shell" }),
      snap({
        allowed_docks: ["d1"],
        forbid_tools: ["shell"],
        session_rate_max: 2,
        session_rate_timestamps: { [key]: [900, 950] },
      }),
    );
    expect(r.allow).toBe(false);
    expect(closedNames(r)).toEqual(["channel.dock", "covenant.tools", "gap.agent_permission", "rate.session"]);
    expect(r.closed_walls.length + r.open_walls.length).toBe(ALL_WALLS.length);
  });
});

describe("planApply and applySnapshot", () => {
  it("increments the rate counters only on allow", () => {
    const s = snap({ event_rate: 1 });
    const result = admit(act(), s);
    const plan = planApply(result, s);
    expect(result.allow).toBe(true);
    expect(plan).toEqual({ increment_rate: true, ledger_allow: true });
    applySnapshot(s, plan);
    expect(s.event_rate).toBe(2);
  });

  it("leaves the snapshot untouched on deny", () => {
    const s = snap({ event_rate: 4 });
    const result = admit(act({ agent_id: "agent-b" }), s);
    const plan = planApply(result, s);
    expect(result.allow).toBe(false);
    expect(plan).toEqual({ increment_rate: false, ledger_allow: false });
    applySnapshot(s, plan);
    expect(s.event_rate).toBe(4);
  });

  it("starts missing counters at zero", () => {
    const s = {};
    applySnapshot(s, { increment_rate: true, ledger_allow: true });
    expect(s).toEqual({ event_rate: 1 });
  });
});

describe("Unified Validation Envelope WP4 parity and hardening", () => {
  it("partitions satisfied_actions by session and agent so parents never leak across agents", () => {
    const s = snap({ session_id: "sess-1", satisfied_actions: ["ses|sess-1|root:ping"] });
    const prepA = act({ action_path: "action:prepare", agent_id: "agent-a", sequence_number: 1 });
    const r1 = admit(prepA, s);
    expect(r1.allow).toBe(true);
    applyAdmit(s, prepA, planApply(r1, s));
    expect(actionIsSatisfied(s, "action:prepare", "agent-a")).toBe(true);
    expect(actionIsSatisfied(s, "action:prepare", "agent-b")).toBe(false);

    const commitB = act({ action_path: "action:commit", agent_id: "agent-b", sequence_number: 1 });
    expect(closedNames(admit(commitB, s))).toContain("dag.parents");

    const commitA = act({ action_path: "action:commit", agent_id: "agent-a", sequence_number: 2 });
    expect(admit(commitA, s).allow).toBe(true);
  });

  it("scans writing keys and values without subprocesses and requires trusted_ucm_receipts", () => {
    const rKeyVal = admit(
      act({ payload: { "bad\u2014key": "foo, and bar" } }),
      snap({ gap_scan_payload: true }),
    );
    expect(rKeyVal.allow).toBe(false);
    const w = wall(rKeyVal, "gap.writing");
    expect(w.reason).toContain("writing:no_em_dashes");
    expect(w.reason).toContain("writing:no_oxford_comma");

    const receiptPayload = {
      total: "64.54",
      raw: { ucm: { receipts: { "/forged": "Low RAM\u2014use cloud" } } },
    };
    expect(closedNames(admit(act({ payload: receiptPayload }), snap({ gap_scan_payload: true })))).toContain(
      "gap.writing",
    );
    expect(
      closedNames(
        admit(act({ payload: receiptPayload }), snap({ gap_scan_payload: true, trusted_ucm_receipts: true })),
      ),
    ).not.toContain("gap.writing");
  });

  it("collects all scanner hits with zero-width normalization and typed findings", () => {
    const r = admit(
      act({ payload: { msg: "sec\u200Bret_one and SECRET\uFEFF_TWO" } }),
      snap({ scanner_needles: ["secret_one", "secret_two"], scanner_findings: ["pii.ssn"] }),
    );
    expect(r.allow).toBe(false);
    const sw = wall(r, "scanner.bundle");
    expect(sw.reason).toContain("finding:pii.ssn");
    expect(sw.reason).toContain("needle secret_one");
    expect(sw.reason).toContain("needle secret_two");
  });

  it("rejects exact causal sequence replay and closes forecast.anomaly on NaN/Infinity/negative", () => {
    const key = causalSeqKey("sess-x", "agent-a");
    const s = snap({ session_id: "sess-x", last_seq_by_agent: { [key]: 5 } });
    expect(closedNames(admit(act({ sequence_number: 5 }), s))).toContain("causal.sequence");
    expect(closedNames(admit(act({ sequence_number: -1 }), s))).toContain("causal.sequence");
    expect(admit(act({ sequence_number: 6 }), s).allow).toBe(true);

    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, -0.5]) {
      const r = admit(act({ anomaly_score: bad }), snap({ forecast_require_approval: false }));
      expect(r.allow).toBe(false);
      expect(closedNames(r)).toContain("forecast.anomaly");
    }
    const high = admit(
      act({ anomaly_score: 3.5 }),
      snap({ forecast_require_approval: true, forecast_anomaly_threshold: 3.0 }),
    );
    expect(high.allow).toBe(false);
    expect(closedNames(high)).toContain("forecast.anomaly");
  });

  it("enforces sliding-window rate.session and output ceiling with pulseBeatReset recovery", () => {
    const s = snap({
      session_rate_max: 2,
      session_rate_window_ms: 60_000,
      max_simultaneous_outputs: 2,
      bridge_ts_ms: 10_000,
    });
    for (let seq = 1; seq <= 2; seq += 1) {
      const a = act({ action_path: "output:notify", agent_ts_ms: 10_000, sequence_number: seq });
      const r = admit(a, s);
      expect(r.allow).toBe(true);
      applyAdmit(s, a, planApply(r, s));
    }
    const burst = admit(act({ action_path: "output:notify", agent_ts_ms: 10_000, sequence_number: 3 }), s);
    expect(burst.allow).toBe(false);
    expect(closedNames(burst)).toContain("rate.session");
    expect(closedNames(burst)).toContain("rego.output_ceiling");

    s.bridge_ts_ms = 70_001;
    pulseBeatReset(s, s.bridge_ts_ms);
    expect(s.simultaneous_outputs).toBe(0);
    expect(
      admit(act({ action_path: "output:notify", agent_ts_ms: 70_001, sequence_number: 3 }), s).allow,
    ).toBe(true);
    expect(destDockFromOpenedFrame("", "inference_engine")).toBe("inference_engine");
  });

  it("admitWithExtra preserves extra wall family and merges colliding IDs with DENY-on-miss", () => {
    const r = admitWithExtra(act(), snap(), [
      { id: "budget.window", family: "budget", closed: true, reason: "cap hit" },
      { id: "dag.membership", family: "dock", closed: true, reason: "forced deny" },
    ]);
    expect(r.allow).toBe(false);
    expect(wall(r, "budget.window").family).toBe("budget");
    expect(closedNames(r)).toContain("dag.membership");
  });
});
