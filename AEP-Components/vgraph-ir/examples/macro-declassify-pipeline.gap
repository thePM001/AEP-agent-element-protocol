# Example 3: Reusable composite macro pipeline (abstraction composition).
# Run with: gap-vgraph check examples/macro-declassify-pipeline.gap
schema_id: gap.aep.vgraph.v1
kind: aep.visual.topology
format: gap
json: prohibited
topology_id: example-macro-declassify-v1
version: 1.0.0
macro_def: name=sanitize_stage | max_depth=3
macro_pin_in: macro=sanitize_stage | name=raw_doc | data_type=text | mode=barrier | taint=untrusted_external
macro_pin_out: macro=sanitize_stage | name=clean_doc | data_type=structured | mode=barrier | taint=internal
macro_node: macro=sanitize_stage | id=scrub | kind=declassifier | fuel_limit=180000 | x=40 | y=0
macro_node_pin_in: macro=sanitize_stage | node=scrub | name=raw | data_type=text | mode=barrier | taint=untrusted_external
macro_node_pin_out: macro=sanitize_stage | node=scrub | name=clean | data_type=structured | mode=barrier | taint=internal
macro_edge: macro=sanitize_stage | id=m_in | from_node=macro_in | from_pin=raw_doc | to_node=scrub | to_pin=raw
macro_edge: macro=sanitize_stage | id=m_out | from_node=scrub | from_pin=clean | to_node=macro_out | to_pin=clean_doc
node: id=intake | kind=leaf_nodelet | component_ref=nodelet:intake | fuel_limit=220000 | x=260 | y=300
pin_out: node=intake | name=raw_doc | data_type=text | mode=stream | taint=untrusted_external
node: id=stage1 | kind=macro_instance | macro_name=sanitize_stage | x=660 | y=300
pin_in: node=stage1 | name=raw_doc | data_type=text | mode=barrier | taint=untrusted_external
pin_out: node=stage1 | name=clean_doc | data_type=structured | mode=barrier | taint=internal
node: id=archive | kind=boundary_sink | component_ref=sink:archive | fuel_limit=140000 | x=1120 | y=300
pin_in: node=archive | name=clean_doc | data_type=structured | mode=barrier | taint=internal
edge: id=e1 | from_node=intake | from_pin=raw_doc | to_node=stage1 | to_pin=raw_doc
edge: id=e2 | from_node=stage1 | from_pin=clean_doc | to_node=archive | to_pin=clean_doc
