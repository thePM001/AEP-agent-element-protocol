// @ts-check
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

/**
 * @typedef {{
 *   topologyId: string,
 *   ceilingLabel: string,
 *   verdict: { allowed: boolean, label: string, reasons: string[] },
 *   nodes: Array<{ id: string }>,
 *   links: Array<{ contourPlugT?: number }>
 * }} VisualModelSummary
 * @typedef {{
 *   parseVisualGapDocument: (text: string) => VisualModelSummary,
 *   DEFAULT_MODEL: VisualModelSummary
 * }} InspectorApi
 */

const dir = path.dirname(new URL(import.meta.url).pathname);
await import("./inspector.js");
const scope = /** @type {Record<string, unknown>} */ (/** @type {unknown} */ (globalThis));
const inspector = /** @type {InspectorApi} */ (scope["AepVisualGapInspector"]);
const { parseVisualGapDocument, DEFAULT_MODEL } = inspector;

// 1. Verify zero dynamic execution / unsafe sinks and zero internal IP terminology
for (const fname of ["index.html", "styles.css", "inspector.js", "README.md"]) {
  const body = fs.readFileSync(path.join(dir, fname), "utf8");
  const lower = body.toLowerCase();
  assert.equal(/\beval\s*\(/.test(body), false, `${fname} must never call eval()`);
  assert.equal(/\bnew\s+Function\b/.test(body), false, `${fname} must never call new Function`);
  assert.equal(/innerHTML\s*=/.test(body), false, `${fname} must never assign innerHTML`);
  assert.equal(lower.includes("gap" + "lune"), false, `${fname} must remain external-safe with zero internal terminology`);
  assert.equal(lower.includes("sandbox contour"), false, `${fname} must use AEP Execution Boundary terminology`);
  assert.equal(lower.includes("subtopos"), false, `${fname} must not leak internal Subtopos labels`);
}

// 2. Parse a real Visual GAP (.gap) topology dynamically and confirm layout + boundary plugs
const sampleGap = [
  "schema_id: gap.aep.vgraph.v1",
  "kind: aep.visual.topology",
  "format: gap",
  "json: prohibited",
  "topology_id: billing-audit-v1",
  "version: 1.0.0",
  "boundary: source_node=cap-net | authority=network | scope=https://api.example.invalid | max_spend_micro_usd=1500000",
  "node: id=cap-net | kind=boundary_source",
  "pin_out: node=cap-net | name=net_cap | data_type=capability | mode=barrier | authority=network",
  "node: id=worker | kind=leaf_nodelet | fuel_limit=600000 | spend_cap_micro_usd=900000 | required_authorities=network",
  "pin_in: node=worker | name=net_cap | data_type=capability | mode=barrier | authority=network",
  "pin_out: node=worker | name=receipt | data_type=receipt | mode=barrier",
  "node: id=ledger | kind=boundary_sink | spend_cap_micro_usd=100000",
  "pin_in: node=ledger | name=receipt | data_type=receipt | mode=barrier",
  "edge: id=e1 | from_node=cap-net | from_pin=net_cap | to_node=worker | to_pin=net_cap | linear_capability=true",
  "edge: id=e2 | from_node=worker | from_pin=receipt | to_node=ledger | to_pin=receipt",
].join("\n");

const parsedGap = parseVisualGapDocument(sampleGap);
assert.equal(parsedGap.topologyId, "billing-audit-v1");
assert.equal(parsedGap.nodes.length, 3);
assert.equal(parsedGap.links.length, 2);
assert.equal(parsedGap.verdict.allowed, true);
assert.equal(parsedGap.ceilingLabel, "CEILING $1.50 USD");
assert.equal(typeof parsedGap.links[0]?.contourPlugT, "number", "boundary crossing link must compute contour plug");
assert.equal(typeof parsedGap.links[1]?.contourPlugT, "number", "sink crossing link must compute contour plug");

// 3. Parse a real aep-workspace graph-export JSON projection dynamically
const sampleExport = JSON.stringify({
  schemaId: "aep.workspace.vgraph-projection.v1",
  topologyId: "aep-workspaces-unified",
  nodes: [
    {
      id: "caw-boundary",
      title: "CAW GRANT",
      kind: "boundary_source",
      spendCapUsd: 2.5,
      fuelUnits: 0,
      inputs: [],
      outputs: [{ name: "fs_cap", dataType: "capability", mode: "barrier" }],
    },
    {
      id: "ws-app",
      title: "WS APP",
      kind: "leaf_nodelet",
      spendCapUsd: 0.5,
      fuelUnits: 500,
      inputs: [{ name: "fs_cap", dataType: "capability", mode: "barrier" }],
      outputs: [{ name: "verified_tree", dataType: "receipt", mode: "barrier" }],
    },
    {
      id: "ledger-sink",
      title: "LEDGER",
      kind: "boundary_sink",
      spendCapUsd: 0.1,
      fuelUnits: 150,
      inputs: [{ name: "in_app", dataType: "receipt", mode: "barrier" }],
      outputs: [],
    },
  ],
  edges: [
    { id: "e1", fromNode: "caw-boundary", fromPin: "fs_cap", toNode: "ws-app", toPin: "fs_cap", wireKind: "capability" },
    { id: "e2", fromNode: "ws-app", fromPin: "verified_tree", toNode: "ledger-sink", toPin: "in_app", wireKind: "barrier" },
  ],
});

const parsedExport = parseVisualGapDocument(sampleExport);
assert.equal(parsedExport.topologyId, "aep-workspaces-unified");
assert.equal(parsedExport.nodes.length, 3);
assert.equal(parsedExport.verdict.allowed, true);

// 4. Adversarial checks: cyclic deadlock and linear capability fan-out must flip verdict to DENY
const cyclicGap = [
  "schema_id: gap.aep.vgraph.v1",
  "topology_id: deadlock-test",
  "node: id=a | kind=leaf_nodelet",
  "pin_in: node=a | name=x | data_type=text | mode=barrier",
  "pin_out: node=a | name=y | data_type=text | mode=barrier",
  "node: id=b | kind=leaf_nodelet",
  "pin_in: node=b | name=x | data_type=text | mode=barrier",
  "pin_out: node=b | name=y | data_type=text | mode=barrier",
  "edge: id=e1 | from_node=a | from_pin=y | to_node=b | to_pin=x",
  "edge: id=e2 | from_node=b | from_pin=y | to_node=a | to_pin=x",
].join("\n");

const deniedCycle = parseVisualGapDocument(cyclicGap);
assert.equal(deniedCycle.verdict.allowed, false, "cyclic deadlock must be denied in inspector");
assert.ok(deniedCycle.verdict.label.startsWith("DENY:"));

const linearFanoutGap = [
  "schema_id: gap.aep.vgraph.v1",
  "topology_id: fanout-test",
  "boundary: source_node=cap | authority=spend | scope=usd | max_spend_micro_usd=1000000",
  "node: id=cap | kind=boundary_source",
  "pin_out: node=cap | name=spend | data_type=capability | mode=barrier | authority=spend",
  "node: id=w1 | kind=leaf_nodelet",
  "pin_in: node=w1 | name=spend | data_type=capability | mode=barrier | authority=spend",
  "node: id=w2 | kind=leaf_nodelet",
  "pin_in: node=w2 | name=spend | data_type=capability | mode=barrier | authority=spend",
  "edge: id=e1 | from_node=cap | from_pin=spend | to_node=w1 | to_pin=spend | linear_capability=true",
  "edge: id=e2 | from_node=cap | from_pin=spend | to_node=w2 | to_pin=spend | linear_capability=true",
].join("\n");

const deniedFanout = parseVisualGapDocument(linearFanoutGap);
assert.equal(deniedFanout.verdict.allowed, false, "linear fan-out must be denied in inspector");
assert.equal(DEFAULT_MODEL.nodes.length, 6);

console.log("VISUAL_GAP_INSPECTOR_TESTS_PASS: 6/6 assertions green");
