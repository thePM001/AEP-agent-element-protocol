import { afterEach, describe, it, expect } from "vitest";
import { rmSync } from "node:fs";
import { createServer } from "node:net";
import { join } from "node:path";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import {
  GovernedModelGateway,
  ProviderRegistry,
  createBaseNodeModelAdmitGate,
  createGovernedModelGateway,
  createModelAllowlistWall,
} from "../lib/index.js";
import { ScannerPipeline } from "../../scanners/lib/pipeline.js";
import { Session } from "../../session/lib/session.js";
import { SessionManager } from "../../session/lib/session-manager.js";
import { KillSwitch } from "../../session/lib/kill-switch.js";
import { AEPTelemetryExporter } from "../../telemetry/lib/otel-exporter.js";
import type { CovenantSpec } from "../../covenant/lib/types.js";
import {
  KeywordScanner,
  ScriptedAdapter,
  collect,
  makeConfig,
  makeLedger,
  makePolicy,
  makeRequest,
} from "./fakes.js";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("WP1: Pre-call Policy, Admit, Covenant, Session and Schema Guards", () => {
  it("rejects invalid ModelRequest payloads via ModelRequestSchema", async () => {
    const registry = new ProviderRegistry();
    registry.register(new ScriptedAdapter(["ok"]));
    const gw = new GovernedModelGateway(
      { sessionId: "s-schema", config: makeConfig(), scanInput: false, scanOutput: false, optimisePrompts: false },
      { policy: makePolicy(), registry },
    );
    await expect(
      gw.call({ messages: [] } as unknown as ReturnType<typeof makeRequest>),
    ).rejects.toThrow();
  });

  it("refuses calls when policy.model_gateway.enabled is explicitly false", async () => {
    const adapter = new ScriptedAdapter(["never"]);
    const registry = new ProviderRegistry();
    registry.register(adapter);
    const made = makeLedger();
    dirs.push(made.dir);
    const gw = new GovernedModelGateway(
      { sessionId: "s-disabled", config: makeConfig(), scanInput: false, scanOutput: false, optimisePrompts: false },
      {
        policy: makePolicy({ model_gateway: { enabled: false } }),
        registry,
        ledger: made.ledger,
      },
    );
    await expect(gw.call(makeRequest())).rejects.toThrow(/model_gateway\.enabled is false/);
    expect(adapter.completeCalls).toHaveLength(0);
    expect(made.ledger.entries()[0]?.data.decision).toBe("deny");
  });

  it("enforces policy.model_gateway.providers[p].models allowlist", async () => {
    const adapter = new ScriptedAdapter(["ok"]);
    const registry = new ProviderRegistry();
    registry.register(adapter);
    const policy = makePolicy({
      model_gateway: {
        enabled: true,
        scan_input: false,
        scan_output: false,
        providers: {
          custom: { models: ["approved-model"] },
        },
      },
    });
    const gw = new GovernedModelGateway(
      { sessionId: "s-allowlist", config: makeConfig({ model: "unlisted-model" }), scanInput: false, scanOutput: false, optimisePrompts: false },
      { policy, registry },
    );
    await expect(gw.call(makeRequest())).rejects.toThrow(/not allowlisted/);
    expect(adapter.completeCalls).toHaveLength(0);

    const allowed = await gw.call(makeRequest({ model: "approved-model" }));
    expect(allowed.content).toBe("ok");
  });

  it("ensures policy scan_input and scan_output dominate caller options", async () => {
    const registry = new ProviderRegistry();
    registry.register(new ScriptedAdapter(["ok"]));
    const policy = makePolicy({
      model_gateway: {
        enabled: true,
        scan_input: true,
        scan_output: true,
      },
    });
    const gw = new GovernedModelGateway(
      {
        sessionId: "s-dom",
        config: makeConfig(),
        // Caller attempts to weaken scanning; policy dominates -> DENY on missing scanner.
        scanInput: false,
        scanOutput: false,
        optimisePrompts: false,
      },
      { policy, registry },
    );
    await expect(gw.call(makeRequest())).rejects.toThrow(/scanInput enabled but scanner dependency is missing/);
  });

  it("enforces PolicyEvaluator capabilities and approval gates with DENY on miss", async () => {
    const adapter = new ScriptedAdapter(["ok"]);
    const registry = new ProviderRegistry();
    registry.register(adapter);

    const denyPolicy = makePolicy({
      capabilities: [{ tool: "file:read", scope: {} }],
    });
    const gwDenied = new GovernedModelGateway(
      { sessionId: "s-cap", config: makeConfig(), scanInput: false, scanOutput: false, optimisePrompts: false },
      { policy: denyPolicy, registry },
    );
    await expect(gwDenied.call(makeRequest())).rejects.toThrow(/denied by policy/i);
    expect(adapter.completeCalls).toHaveLength(0);

    const gatePolicy = makePolicy({
      capabilities: [{ tool: "model:*", scope: {} }],
      gates: [{ action: "model:custom", approval: "human", risk_level: "high" }],
    });
    const gwNoApproval = new GovernedModelGateway(
      { sessionId: "s-gate-miss", config: makeConfig(), scanInput: false, scanOutput: false, optimisePrompts: false },
      { policy: gatePolicy, registry },
    );
    await expect(gwNoApproval.call(makeRequest())).rejects.toThrow(/Approval gate required/);

    const gwApproved = new GovernedModelGateway(
      { sessionId: "s-gate-ok", config: makeConfig(), scanInput: false, scanOutput: false, optimisePrompts: false },
      {
        policy: gatePolicy,
        registry,
        approvalGate: async () => true,
      },
    );
    const res = await gwApproved.call(makeRequest());
    expect(res.content).toBe("ok");
  });

  it("enforces CovenantSpec pre-call forbid rules", async () => {
    const adapter = new ScriptedAdapter(["ok"]);
    const registry = new ProviderRegistry();
    registry.register(adapter);
    const covenant: CovenantSpec = {
      name: "no-custom-llm",
      rules: [{ type: "forbid", action: "model:custom", conditions: [] }],
    };
    const gw = new GovernedModelGateway(
      { sessionId: "s-cov", config: makeConfig(), scanInput: false, scanOutput: false, optimisePrompts: false },
      { policy: makePolicy(), registry, covenant },
    );
    await expect(gw.call(makeRequest())).rejects.toThrow(/Forbidden by covenant/);
    expect(adapter.completeCalls).toHaveLength(0);
  });

  it("enforces collect-all Base Node Admit gate and DENY on miss when dock is unreachable", async () => {
    const adapter = new ScriptedAdapter(["ok"]);
    const registry = new ProviderRegistry();
    registry.register(adapter);

    const unconfiguredAdmit = createBaseNodeModelAdmitGate();
    const gwUnconf = new GovernedModelGateway(
      { sessionId: "s-admit-unconf", config: makeConfig(), scanInput: false, scanOutput: false, optimisePrompts: false },
      { policy: makePolicy(), registry, admitGate: unconfiguredAdmit },
    );
    await expect(gwUnconf.call(makeRequest())).rejects.toThrow(/admit:unconfigured/);

    const missingSockAdmit = createBaseNodeModelAdmitGate({
      socketPath: "/tmp/nonexistent-aep-validation-dock-mg.sock",
      walls: [
        createModelAllowlistWall(
          makePolicy({ model_gateway: { providers: { custom: { models: ["only-a"] } } } }),
        ),
      ],
    });
    const gwClosed = new GovernedModelGateway(
      { sessionId: "s-admit-closed", config: makeConfig({ model: "other" }), scanInput: false, scanOutput: false, optimisePrompts: false },
      { policy: makePolicy(), registry, admitGate: missingSockAdmit },
    );
    await expect(gwClosed.call(makeRequest())).rejects.toThrow(/dock:unreachable/);

    // Live mock Unix validation dock returning ok: true allows the call.
    const sockDir = mkdtempSync(join(tmpdir(), "aep-mg-sock-"));
    dirs.push(sockDir);
    const sockPath = join(sockDir, "validation");
    const server = createServer((conn) => {
      conn.once("data", () => {
        conn.write(`${JSON.stringify({ ok: true, pong: true })}\n`);
      });
    });
    await new Promise<void>((resolve) => server.listen(sockPath, resolve));
    try {
      const liveAdmit = createBaseNodeModelAdmitGate({ socketPath: sockPath });
      const gwLive = new GovernedModelGateway(
        { sessionId: "s-admit-ok", config: makeConfig(), scanInput: false, scanOutput: false, optimisePrompts: false },
        { policy: makePolicy(), registry, admitGate: liveAdmit },
      );
      const res = await gwLive.call(makeRequest());
      expect(res.content).toBe("ok");
      expect(res.governance.admitAllowed).toBe(true);
    } finally {
      server.close();
    }
  });

  it("blocks obfuscated zero-width and NFKC forbidden patterns", async () => {
    const adapter = new ScriptedAdapter(["ok"]);
    const registry = new ProviderRegistry();
    registry.register(adapter);
    const policy = makePolicy({
      forbidden: [{ pattern: "launch_code", reason: "restricted_code", severity: "hard" }],
    });
    const gw = new GovernedModelGateway(
      { sessionId: "s-norm", config: makeConfig(), scanInput: false, scanOutput: false, optimisePrompts: false },
      { policy, registry },
    );
    await expect(
      gw.call(makeRequest({ messages: [{ role: "user", content: "la\u200Bunch\u200C_code" }] })),
    ).rejects.toThrow(/restricted_code/);
  });

  it("refuses calls and streams once KillSwitch terminates the session", async () => {
    const policy = makePolicy();
    const mgr = new SessionManager();
    const session: Session = mgr.createSessionFromPolicy(policy);
    session.activate();
    const killSwitch = new KillSwitch(mgr);
    const adapter = new ScriptedAdapter(["ok"], ["a", "b"]);
    const registry = new ProviderRegistry();
    registry.register(adapter);
    const telemetry = new AEPTelemetryExporter({ endpoint: "http://localhost:4318", serviceName: "mg-test" });

    const gw = createGovernedModelGateway({
      gateway: { sessionId: session.id, config: makeConfig(), optimisePrompts: false },
      deps: {
        policy,
        registry,
        session,
        sessionManager: mgr,
        scanner: new ScannerPipeline([new KeywordScanner("nevermatch", "hard", "test")]),
        telemetry,
      },
    });

    const beforeKill = await gw.call(makeRequest());
    expect(beforeKill.content).toBe("ok");

    killSwitch.killSession(session.id, "operator stop");
    await expect(gw.call(makeRequest())).rejects.toThrow(/terminated/);

    const streamChunks = await collect(gw.stream(makeRequest()));
    expect(streamChunks).toHaveLength(1);
    expect(streamChunks[0]?.governance?.aborted).toBe(true);
    expect(streamChunks[0]?.governance?.reason).toMatch(/terminated/);
  });
});
