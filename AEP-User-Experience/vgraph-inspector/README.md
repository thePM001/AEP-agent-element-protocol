# Visual GAP Capability Inspector

Status: normative. Stability: evolving.

This static zero-eval 2D SVG and Canvas2D browser inspector renders Visual GAP (.gap, schema gap.aep.vgraph.v1) topologies and read-only projections emitted by aep-workspace graph-export (aep.workspace.vgraph-projection.v1). Every unit renders as a circular MIMO-FSM execution unit with radial perimeter output and input pin sockets, smooth capability and stream wires, explicit host boundary grants and an enclosing dashed AEP Execution Boundary governed by Validation Walls with boundary plugs.

## Usage

Open index.html directly in a browser or invoke aep-workspace graph-export to produce a topology projection and select LOAD .GAP to inspect either a canonical .gap topology file or an exported workspace projection. Local static checks highlight cyclic deadlocks, linear capability fan-out violations, raw HTTP bypass edges or unwired authority declarations in DENY mode while keeping every repository edit bound to the immutable open, scan, verify and promote lifecycle in AEP Workspaces (19).

## Test

Execute node on AEP-User-Experience/vgraph-inspector/test-inspector.mjs from the repository root to verify dynamic parsing, projection loading, adversarial cycle plus linear fan-out denials, zero eval calls and zero internal terminology.
