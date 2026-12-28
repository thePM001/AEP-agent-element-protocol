# Example 1: Linear-capability audit pipeline with explicit declassification gate.
# Run with: gap-vgraph check examples/audit-pipeline.gap
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: example-audit-pipeline-v1
version: 1.0.0
boundary: source_node=cap-net | authority=network | scope=https://api.example.invalid/v1 | max_spend_micro_usd=1500000 | allowed_consumers=dispatch
boundary: source_node=cap-spend | authority=spend | scope=usd-budget | max_spend_micro_usd=1000000 | allowed_consumers=dispatch
node: id=cap-net | kind=boundary_source | x=120 | y=180
pin_out: node=cap-net | name=net_cap | data_type=capability | mode=barrier | authority=network
node: id=cap-spend | kind=boundary_source | x=120 | y=360
pin_out: node=cap-spend | name=spend_cap | data_type=capability | mode=barrier | authority=spend
node: id=ingest | kind=leaf_nodelet | component_ref=nodelet:ingest | fuel_limit=450000 | spend_cap_micro_usd=200000 | x=420 | y=440
pin_out: node=ingest | name=raw_doc | data_type=text | mode=stream | taint=untrusted_external
node: id=declass | kind=declassifier | component_ref=gate:declassifier | fuel_limit=200000 | spend_cap_micro_usd=100000 | x=680 | y=440
pin_in: node=declass | name=raw_in | data_type=text | mode=barrier | taint=untrusted_external
pin_out: node=declass | name=clean_out | data_type=structured | mode=barrier | taint=internal
node: id=dispatch | kind=leaf_nodelet | component_ref=nodelet:dispatch | fuel_limit=720000 | spend_cap_micro_usd=900000 | required_authorities=network,spend | wit_imports=aep:vgraph/clock@1.0.0 | x=920 | y=280
pin_in: node=dispatch | name=net_cap | data_type=capability | mode=barrier | authority=network
pin_in: node=dispatch | name=spend_cap | data_type=capability | mode=barrier | authority=spend
pin_in: node=dispatch | name=payload | data_type=structured | mode=barrier | taint=internal
pin_out: node=dispatch | name=receipt | data_type=receipt | mode=barrier | taint=internal
node: id=admit-sink | kind=boundary_sink | component_ref=sink:evidence-ledger | fuel_limit=140000 | spend_cap_micro_usd=100000 | x=1220 | y=280
pin_in: node=admit-sink | name=receipt | data_type=receipt | mode=barrier | taint=internal
edge: id=e_raw | from_node=ingest | from_pin=raw_doc | to_node=declass | to_pin=raw_in
edge: id=e_clean | from_node=declass | from_pin=clean_out | to_node=dispatch | to_pin=payload
edge: id=e_net | from_node=cap-net | from_pin=net_cap | to_node=dispatch | to_pin=net_cap | linear_capability=true | capability_lease_id=lease-net-001
edge: id=e_spend | from_node=cap-spend | from_pin=spend_cap | to_node=dispatch | to_pin=spend_cap | linear_capability=true | capability_lease_id=lease-spend-001
edge: id=e_receipt | from_node=dispatch | from_pin=receipt | to_node=admit-sink | to_pin=receipt
