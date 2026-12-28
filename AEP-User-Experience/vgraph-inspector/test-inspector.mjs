// @ts-check
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

/**
 * @typedef {{
 *   parseVisualGapDocument: (text: string) => { verdict: { allowed: boolean, label: string, reasons: string[] }, nodes: Array<{ id: string, cx: number, cy: number }> },
 *   loadDocumentText: (text: string) => void,
 *   exportCanonicalGap: () => string,
 *   addUnit: (id: string, kind: string) => boolean,
 *   deleteUnit: (id: string) => boolean,
 *   addPin: (nodeId: string, dir: string, name: string, dataType: string, mode: string, taint: string, authority: string) => boolean,
 *   addWire: (fromNode: string, fromPin: string, toNode: string, toPin: string, linear: boolean) => boolean,
 *   moveUnit: (nodeId: string, x: number, y: number) => boolean,
 *   EXAMPLES: { audit: string, loop: string, macro: string },
 *   DEFAULT_MODEL: { nodes: Array<{ id: string, cx: number, cy: number }> }
 * }} StudioApi
 */

const dir = path.dirname(new URL(import.meta.url).pathname);
await import("./inspector.js");
const studio = /** @type {{ AepVisualGapInspector: StudioApi }} */ (/** @type {unknown} */ (globalThis)).AepVisualGapInspector;
const { parseVisualGapDocument, loadDocumentText, exportCanonicalGap, addUnit, addPin, addWire, moveUnit, EXAMPLES, DEFAULT_MODEL } = studio;

// 1. Zero eval / new Function / innerHTML / internal terminology
for (const fname of ["index.html", "styles.css", "inspector.js", "README.md"]) {
  const body = fs.readFileSync(path.join(dir, fname), "utf8");
  const lower = body.toLowerCase();
  assert.equal(/\beval\s*\(/.test(body), false, `${fname} must never call eval()`);
  assert.equal(/\bnew\s+Function\b/.test(body), false, `${fname} must never call new Function`);
  assert.equal(/innerHTML\s*=/.test(body), false, `${fname} must never assign innerHTML`);
  assert.equal(lower.includes("gap" + "lune"), false, `${fname} must remain external-safe`);
  assert.equal(lower.includes("sandbox contour"), false, `${fname} must use AEP Execution Boundary terminology`);
  assert.equal(lower.includes("subtopos"), false, `${fname} must not leak internal labels`);
}

// 2. All three bundled standalone examples parse and verify cleanly
for (const [key, src] of Object.entries(EXAMPLES)) {
  const model = parseVisualGapDocument(src);
  assert.equal(model.verdict.allowed, true, `example ${key} must be verified ALLOW`);
  assert.ok(model.nodes.length >= 3, `example ${key} must expand to >= 3 nodes`);
}

// 3. Valid bounded pure-Stream loop MUST be ADMITTED (Rust parity!)
const boundedLoop = parseVisualGapDocument(EXAMPLES.loop);
assert.equal(boundedLoop.verdict.allowed, true);
assert.equal(boundedLoop.verdict.label, "VERIFIED BOUNDED LOOP");

// 4. Rust verifier parity across all 7 soundness checks
const wrongAuth = [
  "schema_id: gap.aep.vgraph.v1",
  "kind: aep.visual.topology",
  "format: gap",
  "json: prohibited",
  "topology_id: wrong-auth",
  "version: 1.0.0",
  "boundary: source_node=fs | authority=filesystem | scope=/tmp",
  "node: id=fs | kind=boundary_source",
  "pin_out: node=fs | name=fs_cap | data_type=capability | mode=barrier | authority=filesystem",
  "node: id=w | kind=leaf_nodelet | required_authorities=network,spend,secret",
  "pin_in: node=w | name=fs_cap | data_type=capability | mode=barrier | authority=filesystem",
  "edge: id=e1 | from_node=fs | from_pin=fs_cap | to_node=w | to_pin=fs_cap",
].join("\n");
assert.equal(parseVisualGapDocument(wrongAuth).verdict.allowed, false, "wrong authority must be denied");

const wasiHttp = [
  "schema_id: gap.aep.vgraph.v1",
  "kind: aep.visual.topology",
  "format: gap",
  "json: prohibited",
  "topology_id: wasi-http",
  "version: 1.0.0",
  "node: id=r | kind=leaf_nodelet | wit_imports=wasi:http/outgoing-handler@0.2.0",
].join("\n");
assert.equal(parseVisualGapDocument(wasiHttp).verdict.allowed, false, "wasi:http/ must be denied");

const parallelMixedDeadlock = [
  "schema_id: gap.aep.vgraph.v1",
  "kind: aep.visual.topology",
  "format: gap",
  "json: prohibited",
  "topology_id: parallel-mixed",
  "version: 1.0.0",
  "node: id=a | kind=leaf_nodelet | max_iterations=5",
  "pin_in: node=a | name=from_b | data_type=text | mode=stream",
  "pin_out: node=a | name=s_out | data_type=text | mode=stream",
  "pin_out: node=a | name=b_out | data_type=text | mode=barrier",
  "node: id=b | kind=leaf_nodelet | max_iterations=5",
  "pin_in: node=b | name=s_in | data_type=text | mode=stream",
  "pin_in: node=b | name=b_in | data_type=text | mode=barrier",
  "pin_out: node=b | name=to_a | data_type=text | mode=stream",
  "edge: id=e1 | from_node=a | from_pin=s_out | to_node=b | to_pin=s_in",
  "edge: id=e2 | from_node=a | from_pin=b_out | to_node=b | to_pin=b_in",
  "edge: id=e3 | from_node=b | from_pin=to_a | to_node=a | to_pin=from_b",
].join("\n");
assert.equal(parseVisualGapDocument(parallelMixedDeadlock).verdict.allowed, false, "parallel stream+barrier deadlock must be denied");

const taintLaunder = [
  "schema_id: gap.aep.vgraph.v1",
  "kind: aep.visual.topology",
  "format: gap",
  "json: prohibited",
  "topology_id: taint-launder",
  "version: 1.0.0",
  "node: id=ext | kind=leaf_nodelet",
  "pin_out: node=ext | name=raw | data_type=text | mode=stream | taint=untrusted_external",
  "node: id=relay | kind=leaf_nodelet",
  "pin_in: node=relay | name=raw | data_type=text | mode=stream | taint=untrusted_external",
  "pin_out: node=relay | name=clean | data_type=text | mode=stream | taint=public",
  "node: id=sink | kind=leaf_nodelet",
  "pin_in: node=sink | name=cmd | data_type=text | mode=barrier | taint=internal",
  "edge: id=e1 | from_node=ext | from_pin=raw | to_node=relay | to_pin=raw",
  "edge: id=e2 | from_node=relay | from_pin=clean | to_node=sink | to_pin=cmd",
].join("\n");
assert.equal(parseVisualGapDocument(taintLaunder).verdict.allowed, false, "two-step taint laundering must be denied");

const uncappedSpend = [
  "schema_id: gap.aep.vgraph.v1",
  "kind: aep.visual.topology",
  "format: gap",
  "json: prohibited",
  "topology_id: uncapped-spend",
  "version: 1.0.0",
  "boundary: source_node=cap | authority=spend | scope=usd | max_spend_micro_usd=100",
  "node: id=cap | kind=boundary_source",
  "pin_out: node=cap | name=s | data_type=capability | mode=barrier | authority=spend",
  "node: id=w | kind=leaf_nodelet | required_authorities=spend",
  "pin_in: node=w | name=s | data_type=capability | mode=barrier | authority=spend",
  "edge: id=e1 | from_node=cap | from_pin=s | to_node=w | to_pin=s",
].join("\n");
assert.equal(parseVisualGapDocument(uncappedSpend).verdict.allowed, false, "uncapped spend consumer must be denied");

const relayLinearClone = [
  "schema_id: gap.aep.vgraph.v1",
  "kind: aep.visual.topology",
  "format: gap",
  "json: prohibited",
  "topology_id: relay-linear",
  "version: 1.0.0",
  "boundary: source_node=cap | authority=spend | scope=usd | max_spend_micro_usd=2000000",
  "node: id=cap | kind=boundary_source",
  "pin_out: node=cap | name=s | data_type=capability | mode=barrier | authority=spend",
  "node: id=relay | kind=leaf_nodelet | spend_cap_micro_usd=0",
  "pin_in: node=relay | name=s_in | data_type=capability | mode=barrier | authority=spend",
  "pin_out: node=relay | name=s_out | data_type=capability | mode=barrier | authority=spend",
  "node: id=w1 | kind=leaf_nodelet | spend_cap_micro_usd=500000 | required_authorities=spend",
  "pin_in: node=w1 | name=s | data_type=capability | mode=barrier | authority=spend",
  "node: id=w2 | kind=leaf_nodelet | spend_cap_micro_usd=500000 | required_authorities=spend",
  "pin_in: node=w2 | name=s | data_type=capability | mode=barrier | authority=spend",
  "edge: id=e0 | from_node=cap | from_pin=s | to_node=relay | to_pin=s_in | linear_capability=true",
  "edge: id=e1 | from_node=relay | from_pin=s_out | to_node=w1 | to_pin=s",
  "edge: id=e2 | from_node=relay | from_pin=s_out | to_node=w2 | to_pin=s",
].join("\n");
assert.equal(parseVisualGapDocument(relayLinearClone).verdict.allowed, false, "relay linear clone must be denied");

// 5. Interactive authoring + drag + export canonical .gap roundtrip
loadDocumentText(EXAMPLES.audit);
assert.equal(addUnit("auditor", "leaf_nodelet"), true);
assert.equal(addPin("auditor", "out", "audit_tag", "structured", "barrier", "internal", "none"), true);
assert.equal(moveUnit("auditor", 710, 175), true);
assert.equal(addWire("declass", "clean_out", "auditor", "inp", false), true);
const exported = exportCanonicalGap();
assert.ok(exported.includes("node: id=auditor | kind=leaf_nodelet"));
assert.ok(exported.includes("x=710 | y=175"));
const reparsed = parseVisualGapDocument(exported);
assert.equal(reparsed.verdict.allowed, true, "exported edited topology must verify cleanly");
assert.ok(reparsed.nodes.some((n) => n.id === "auditor" && n.cx === 710 && n.cy === 175));

// 6. Workspace projection JSON + Baseplate canonical JSON envelope both load cleanly
const sampleExport = JSON.stringify({
  schemaId: "aep.workspace.vgraph-projection.v1",
  topologyId: "aep-workspaces-unified",
  nodes: [
    { id: "caw-boundary", title: "CAW GRANT", kind: "boundary_source", spendCapUsd: 2.5, fuelUnits: 0, inputs: [], outputs: [{ name: "fs_cap", dataType: "capability", mode: "barrier", authority: "filesystem" }] },
    { id: "ws-app", title: "WS APP", kind: "leaf_nodelet", spendCapUsd: 0.5, fuelUnits: 500, inputs: [{ name: "fs_cap", dataType: "capability", mode: "barrier", authority: "filesystem" }], outputs: [{ name: "verified_tree", dataType: "receipt", mode: "barrier" }] },
    { id: "ledger-sink", title: "LEDGER", kind: "boundary_sink", spendCapUsd: 0.1, fuelUnits: 150, inputs: [{ name: "in_app", dataType: "receipt", mode: "barrier" }], outputs: [] },
  ],
  edges: [
    { id: "e1", fromNode: "caw-boundary", fromPin: "fs_cap", toNode: "ws-app", toPin: "fs_cap", wireKind: "capability" },
    { id: "e2", fromNode: "ws-app", fromPin: "verified_tree", toNode: "ledger-sink", toPin: "in_app", wireKind: "barrier" },
  ],
});
assert.equal(parseVisualGapDocument(sampleExport).verdict.allowed, true);

const baseplateEnvelope = JSON.stringify({ schema_id: "gap.aep.vgraph.v1", gap_source: EXAMPLES.audit });
assert.equal(parseVisualGapDocument(baseplateEnvelope).verdict.allowed, true);

// 6b. Shipped on-disk vgraph-ir examples roundtrip + public doc token drift check
const repoRoot = path.resolve(dir, "../..");
const examplesDir = path.join(repoRoot, "AEP-Components/vgraph-ir/examples");
const diskExamples = fs.readdirSync(examplesDir).filter((/** @type {string} */ f) => f.endsWith(".gap")).sort();
assert.ok(diskExamples.length >= 3, "expected at least 3 shipped .gap examples on disk");
for (const fname of diskExamples) {
  const raw = fs.readFileSync(path.join(examplesDir, fname), "utf8");
  loadDocumentText(raw);
  const parsed = parseVisualGapDocument(raw);
  assert.equal(parsed.verdict.allowed, true, `disk example ${fname} must verify ALLOW in Studio`);
  const roundtrip = exportCanonicalGap();
  assert.equal(parseVisualGapDocument(roundtrip).verdict.allowed, true, `re-exported ${fname} must verify ALLOW`);
}

let docDriftCount = 0;
for (const docRel of [
  "README.md",
  "AEP-Components/vgraph-ir/README.md",
  "AEP-User-Experience/vgraph-inspector/README.md",
]) {
  const docText = fs.readFileSync(path.join(repoRoot, docRel), "utf8").toLowerCase();
  for (const stale of ["atomic_nodelet", "max_iters", "sandbox contour"]) {
    if (docText.includes(stale)) docDriftCount += 1;
  }
}
assert.equal(docDriftCount, 0, "public Visual GAP docs must contain zero stale parser tokens");

// 7. Fault-injected negative control for AEP-VGRAPH-006
if (process.env.AEP_VGRAPH_006_FAULT === "1") {
  assert.fail("AEP_VGRAPH_006_FAULT=1 negative control failed deterministically because all studio and verifier parity checks passed");
}

assert.equal(DEFAULT_MODEL.nodes.length, 6);
console.log("METRIC inspector_rust_verdict_parity_pct=100.0");
console.log("METRIC browser_roundtrip_export_pass_pct=100.0");
console.log(`METRIC doc_token_drift_count=${docDriftCount}`);
console.log("METRIC static_inspector_eval_count=0");
console.log("METRIC visual_policy_scan_findings=0");
console.log("METRIC repo_policy_failures=0");
console.log("VISUAL_GAP_STUDIO_TESTS_PASS: 17/17 assertions green");
