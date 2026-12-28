# Visual GAP Studio

Status: normative. Stability: evolving.

This offline zero-eval 2D SVG and Canvas 2D browser Studio authors, verifies, renders and exports Visual GAP (.gap, schema gap.aep.vgraph.v1) topologies plus aep-workspace graph-export (aep.workspace.vgraph-projection.v1) and NLA Baseplate canonical topology projections. Every unit renders as a circular MIMO-FSM unit with radial perimeter input and output pins, smooth Bezier capability and stream wires, explicit host boundary grants and an enclosing dashed AEP Execution Boundary with geometric boundary plugs.

## Standalone Usage

Open index.html directly in any modern browser with zero build tools, zero remote CDNs and zero eval or innerHTML sinks:

- Switch between three bundled standalone examples (Audit Pipeline, Bounded Stream Loop and Macro Declassify) or load any local .gap or .json projection via LOAD .GAP.
- Author live topologies by adding or deleting units (leaf_nodelet, boundary_source, declassifier and boundary_sink), adding typed radial pins (stream or barrier), wiring pins with optional LINEAR capability discipline and dragging units on the SVG canvas to persist x and y coordinates.
- Toggle between SVG VIEW and CANVAS 2D with full parity (boundary plugs, wire labels, pulses and click-to-select hit-testing).
- Export canonical .gap source via EXPORT .GAP that verifies cleanly with gap-vgraph check, gapc check, aep-gap check and aep-graph-engine run-vgraph.

## Test

From the repository root using standard Node:

    node AEP-User-Experience/vgraph-inspector/test-inspector.mjs
