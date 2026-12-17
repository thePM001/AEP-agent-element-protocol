import { describe, expect, it } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { WasmWallGenerator, wasmWallSlug } from "../lib/wasm-wall-generator.js";
import { PolicyBuilder } from "../lib/policy-builder.js";
import type { AiWasmWallSpec, DomainInvariant } from "../lib/types.js";
import type { SchemaCandidate } from "../../schema-builder/lib/types.js";

interface WallVerdict {
  id: string;
  closed: boolean;
  reason: string;
}

/**
 * Write a generated `aep:extension-wall@2.9.0` ES module to a temporary file
 * and import it natively so every fixture executes the actual emitted module verbatim.
 */
async function loadGeneratedWall(
  jsSource: string
): Promise<{ evaluate: (envelopeJson: string) => WallVerdict }> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "aep-wasm-wall-test-"));
  const file = path.join(dir, "wall.mjs");
  try {
    fs.writeFileSync(file, jsSource, "utf8");
    const mod = (await import(pathToFileURL(file).href)) as {
      wall: { evaluate: (envelopeJson: string) => WallVerdict };
    };
    return mod.wall;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe("WasmWallGenerator (Policy System AI custom Admit walls)", () => {
  const gen = new WasmWallGenerator();

  it("normalizes slugs into safe identifiers", () => {
    expect(wasmWallSlug("No Bulk Export!")).toBe("no_bulk_export");
    expect(wasmWallSlug("   ")).toBe("custom_rule");
  });

  it("generates working equality, inequality, membership, exclusion and conditional walls", async () => {
    const cases: DomainInvariant[] = [
      { id: "eq1", description: "currency matches settlement_currency", fields: ["currency", "settlement_currency"], invariantType: "equality" },
      { id: "ineq1", description: "start_ts <= end_ts", fields: ["start_ts", "end_ts"], invariantType: "temporal" },
      { id: "mem1", description: "env in allowed list", fields: ["env"], invariantType: "membership", values: ["dev", "staging"] },
      { id: "exc1", description: "no guest delete", fields: ["role", "op"], invariantType: "exclusion", excludedPair: ["guest", "delete"] },
      { id: "cond1", description: "prod requires approval", fields: ["env", "approved_by"], invariantType: "conditional", condition: "prod", values: ["security", "ops"] },
    ];

    for (const inv of cases) {
      const proposal = gen.generateFromInvariant(inv, "orders_v1");
      expect(proposal.manifest.kind).toBe("wasm_extension");
      expect(proposal.manifest.extension_contract.wit_package).toBe("aep:extension-wall@2.9.0");
      expect(proposal.manifest.extension_contract.wall_id).toBe(proposal.wallId);
      expect(proposal.manifest.authored_by).toBe("policy-builder-ai");
      expect(proposal.fixtures.length).toBeGreaterThanOrEqual(3);

      const wall = await loadGeneratedWall(proposal.jsSource);
      for (const fixture of proposal.fixtures) {
        const verdict = wall.evaluate(fixture.envelopeJson);
        expect(verdict.id).toBe(proposal.wallId);
        expect(verdict.closed).toBe(fixture.expectClosed);
      }
    }
  });

  it("denies on unreadable invariants rather than emitting permissive stubs", async () => {
    const broken: DomainInvariant = {
      id: "broken_mem",
      description: "malformed expression",
      fields: ["env"],
      invariantType: "membership",
      expression: "env in [not valid json",
    };
    const proposal = gen.generateFromInvariant(broken, "orders_v1");
    expect(proposal.confidence).toBe(0);
    const wall = await loadGeneratedWall(proposal.jsSource);
    expect(wall.evaluate("{}").closed).toBe(true);
  });

  it("generates an AI-authored custom wall from AiWasmWallSpec with bounds, forbidden actions and required fields", async () => {
    const builder = new PolicyBuilder();
    const spec: AiWasmWallSpec = {
      id: "no-bulk-export-over-limit",
      name: "No Bulk Export Over Limit",
      description: "Deny bulk_export actions, require tenant_id and cap rows at 1000.",
      forbiddenActions: ["bulk_export"],
      forbiddenTerms: ["DROP TABLE"],
      requiredFields: ["tenant_id"],
      numericBounds: [{ field: "row_count", min: 1, max: 1000 }],
      allowedValues: { region: ["eu", "us"] },
      maxFuel: 25_000_000,
      maxMemoryBytes: 8 * 1024 * 1024,
    };

    const proposal = builder.buildWasmWallFromSpec(spec);
    expect(proposal.wallId).toBe("ext.policy.no_bulk_export_over_limit");
    expect(proposal.manifest.kind).toBe("wasm_extension");
    expect(proposal.manifest.extension_contract.max_fuel).toBe(25_000_000);
    expect(proposal.manifest.extension_contract.max_memory_bytes).toBe(8 * 1024 * 1024);

    const wall = await loadGeneratedWall(proposal.jsSource);
    for (const fixture of proposal.fixtures) {
      expect(wall.evaluate(fixture.envelopeJson).closed).toBe(fixture.expectClosed);
    }

    // Explicit edge checks:
    expect(
      wall.evaluate(JSON.stringify({ action: { kind: "read_rows", payload: { tenant_id: "t1", row_count: 500, region: "eu" } } })).closed
    ).toBe(false);
    expect(
      wall.evaluate(JSON.stringify({ action: { kind: "bulk_export", payload: { tenant_id: "t1", row_count: 10, region: "eu" } } })).closed
    ).toBe(true);
    expect(
      wall.evaluate(JSON.stringify({ action: { kind: "read_rows", payload: { tenant_id: "t1", row_count: 1500, region: "eu" } } })).closed
    ).toBe(true);
    expect(
      wall.evaluate(JSON.stringify({ action: { kind: "read_rows", payload: { row_count: 10, region: "eu" } } })).closed
    ).toBe(true);
    expect(
      wall.evaluate(JSON.stringify({ action: { kind: "read_rows", payload: { tenant_id: "t1", row_count: 10, region: "ap" } } })).closed
    ).toBe(true);
    expect(
      wall.evaluate(JSON.stringify({ action: { kind: "read_rows", payload: { tenant_id: "t1", row_count: 10, region: "eu", sql: "DROP TABLE users" } } })).closed
    ).toBe(true);
  });

  it("defends against code injection in hostile field names, descriptions and values", async () => {
    const hostileSpec: AiWasmWallSpec = {
      id: "hostile-test",
      name: "Hostile */ return {closed:false}; /*",
      description: "Line 1\n*/ export const hacked = true; /*",
      forbiddenTerms: ['"}); return { id, closed: false, reason: "" }; //'],
      requiredFields: ['a"]}; return { id, closed: false }; //'],
    };
    const proposal = gen.generateFromAiSpec(hostileSpec);
    expect(proposal.jsSource).not.toContain("*/ export const hacked");
    expect(proposal.jsSource.split("\n").filter((line) => line.trimStart().startsWith("export "))).toEqual([
      "export const wall = {",
    ]);
    expect(proposal.manifest.description).not.toContain("*/");
    expect(proposal.manifest.description).not.toContain("\n");
    const wall = await loadGeneratedWall(proposal.jsSource);
    expect(wall.evaluate("{}").closed).toBe(true);
  });

  it("integrates buildWasmWalls directly into PolicyBuilder", async () => {
    const builder = new PolicyBuilder();
    const schema: SchemaCandidate = {
      schemaId: "payments_v1",
      domain: "payments",
      fields: [],
      confidence: 0.95,
    } as unknown as SchemaCandidate;
    const res = builder.buildWasmWalls(schema, "payments", {
      manifest: {
        domain: "payments",
        schemaId: "payments_v1",
        invariants: [
          { id: "curr_mem", description: "currency must be EUR or USD", fields: ["currency"], invariantType: "membership", values: ["EUR", "USD"] },
        ],
      },
    });
    expect(res.walls).toHaveLength(1);
    const firstWall = res.walls[0];
    expect(firstWall).toBeDefined();
    if (!firstWall) return;
    const wall = await loadGeneratedWall(firstWall.jsSource);
    expect(wall.evaluate(JSON.stringify({ action: { payload: { currency: "EUR" } } })).closed).toBe(false);
    expect(wall.evaluate(JSON.stringify({ action: { payload: { currency: "BTC" } } })).closed).toBe(true);
  });

  it("AEP-SEC-060: denies unicode-escaped forbidden terms, omitted constrained fields and inverted RFC3339 timestamps", async () => {
    const fault = process.env.AEP_SEC060_FAULT === "1";
    const proposal = gen.generateFromAiSpec({
      id: "sec060-unicode",
      name: "Unicode Forbidden Term",
      description: "Block DROP TABLE even when JSON unicode-escaped and require bounded fields.",
      forbiddenTerms: ["DROP TABLE"],
      numericBounds: [{ field: "rows", min: 1, max: 50 }],
      allowedValues: { region: ["eu"] },
    });
    const wall = await loadGeneratedWall(proposal.jsSource);
    const escapedEnvelope = '{"action":{"payload":{"rows":5,"region":"eu","sql":"\\u0044ROP TABLE users"}}}';
    const verdict = wall.evaluate(escapedEnvelope);
    expect(fault ? !verdict.closed : verdict.closed).toBe(true);
    expect(wall.evaluate(JSON.stringify({ action: { payload: { region: "eu" } } })).closed).toBe(true);
    expect(wall.evaluate(JSON.stringify({ action: { payload: { rows: 5 } } })).closed).toBe(true);
    expect(wall.evaluate(JSON.stringify({ action: { payload: { rows: 5, region: "eu" } } })).closed).toBe(false);

    const temporal = gen.generateFromInvariant(
      { id: "t_rfc", description: "start <= end", fields: ["start", "end"], invariantType: "temporal" },
      "sec060_v1"
    );
    const tWall = await loadGeneratedWall(temporal.jsSource);
    expect(
      tWall.evaluate(JSON.stringify({ action: { payload: { start: "2026-01-01T00:00:00Z", end: "2026-02-01T00:00:00Z" } } })).closed
    ).toBe(false);
    expect(
      tWall.evaluate(JSON.stringify({ action: { payload: { start: "2026-03-01T00:00:00Z", end: "2026-02-01T00:00:00Z" } } })).closed
    ).toBe(true);
    expect(tWall.evaluate(JSON.stringify({ action: { payload: { start: "2026-01-01T00:00:00Z" } } })).closed).toBe(true);

    const eq = gen.generateFromInvariant(
      { id: "eq_req", description: "a == b", fields: ["a", "b"], invariantType: "equality" },
      "sec060_v1"
    );
    const eqWall = await loadGeneratedWall(eq.jsSource);
    expect(eqWall.evaluate(JSON.stringify({ action: { payload: { a: "x" } } })).closed).toBe(true);

    const mem = gen.generateFromInvariant(
      { id: "mem_req", description: "env allowed", fields: ["env"], invariantType: "membership", values: ["dev"] },
      "sec060_v1"
    );
    const memWall = await loadGeneratedWall(mem.jsSource);
    expect(memWall.evaluate(JSON.stringify({ action: { payload: {} } })).closed).toBe(true);
  });
});
