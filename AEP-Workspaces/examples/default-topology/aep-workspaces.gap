# Default multi-workspace AEP Workspaces topology example.
kind: aep.workspace.topology
schema_id: aep.workspace.topology.v1
base_node_data: /var/lib/aep
dock_socket: /var/lib/aep/sockets/validation
ede_operator_conf: /etc/aep-ede/operator.conf
caw_config: /var/lib/aep/caw-framework/caw.toml
ledger_dir: /var/lib/aep/workspaces
workspaces:
  - workspaces/app/workspace.gap
  - workspaces/shared-libs/workspace.gap
  - workspaces/ops-release/workspace.gap
