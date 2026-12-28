# Example 2: Bounded pure-Stream iterative refinement loop (max_iterations=8).
# Run with: gap-vgraph check examples/bounded-stream-loop.gap
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: example-bounded-stream-loop-v1
version: 1.0.0
node: id=seed | kind=leaf_nodelet | component_ref=nodelet:seed | fuel_limit=120000 | x=180 | y=300
pin_out: node=seed | name=init | data_type=structured | mode=stream | taint=internal
node: id=planner | kind=leaf_nodelet | component_ref=nodelet:planner | fuel_limit=300000 | max_iterations=8 | x=540 | y=220
pin_in: node=planner | name=seed_in | data_type=structured | mode=stream | taint=internal
pin_in: node=planner | name=feedback | data_type=structured | mode=stream | taint=internal
pin_out: node=planner | name=draft | data_type=structured | mode=stream | taint=internal
node: id=critic | kind=leaf_nodelet | component_ref=nodelet:critic | fuel_limit=260000 | x=880 | y=360
pin_in: node=critic | name=draft | data_type=structured | mode=stream | taint=internal
pin_out: node=critic | name=feedback | data_type=structured | mode=stream | taint=internal
pin_out: node=critic | name=approved | data_type=receipt | mode=barrier | taint=internal
node: id=ledger | kind=boundary_sink | component_ref=sink:ledger | fuel_limit=100000 | x=1220 | y=360
pin_in: node=ledger | name=approved | data_type=receipt | mode=barrier | taint=internal
edge: id=e_init | from_node=seed | from_pin=init | to_node=planner | to_pin=seed_in
edge: id=e_draft | from_node=planner | from_pin=draft | to_node=critic | to_pin=draft
edge: id=e_feedback | from_node=critic | from_pin=feedback | to_node=planner | to_pin=feedback
edge: id=e_commit | from_node=critic | from_pin=approved | to_node=ledger | to_pin=approved
