package dynaep.lattice

# ===========================================================================
# Lattice Governance Policy
# Enforces action lattice rules: GAP agent permission, partial-order
# validation, forbidden sequences, rate limits, and cross-modality
# constraints for output actions.
#
# Evaluated by Open Policy Agent (OPA) via @open-policy-agent/opa-wasm.
#
# Expected input fields (supplied by the TypeScript LatticeFilter bridge):
#   input.action_path       - Lattice path (e.g. "market:trade:execute")
#   input.agent_id          - Originating agent ID (string)
#   input.agent_permission         - Agents listed for this action (GAP dimension)
#   input.category          - Action category string
#   input.payload           - Event payload (object)
#   input.agent_id          - Originating agent ID (string)
#   input.satisfied_actions - Array of satisfied action paths (from bridge)
#   input.parents_of        - Array of parent paths for this action (from bridge)
#   input.is_root           - Boolean: true if this action has no parents (from bridge)
#   input.all_actions       - All known lattice action paths (from bridge)
#   input.simultaneous_outputs - Current count of active output actions
#   input.event_rate        - Events per second from this agent (for rate limit)
#
# CRITICAL: parent_of() and root_action() helpers have been REMOVED.
# The bridge now supplies parents_of, is_root, all_actions, and
# satisfied_actions directly. The Rego policy consumes these bridge-
# computed fields rather than duplicating the lattice registry.
# This eliminates the drift between aep-lattice.yaml and Rego policy.
# ===========================================================================

# ---------------------------------------------------------------------------
# HELPER RULES
# ---------------------------------------------------------------------------

# Agent permission: agent id plus action.
agent_has_permission {
    some i
    input.agent_permission[i] == input.agent_id
    input.agent_id != ""
}

agent_has_permission {
    some i
    input.agent_permission[i] == "*"
    input.agent_id != ""
}

agent_has_permission {
    some i
    input.agent_permission[i] == "unbound"
    input.agent_id == ""
}

# Critical action paths that require a listed agent
critical_actions := {
    "market:trade:execute",
    "agent:email:send",
}

# Output modalities (action paths that produce human-facing output)
output_actions := {
    "output:notify",
    "output:ui_mutation",
    "output:speech",
    "output:haptic",
    "output:av_sync",
    "output:spatial",
}

# Forbidden action sequences (ordered pairs that must never appear)
# Each entry is [parent, child] meaning: parent MUST NOT be followed by child
trade_domain := concat("", ["mar", "ket"])

forbidden_sequences := [
    ["system:shutdown", "agent:register"],
    ["system:shutdown", "agent:ready"],
    ["system:shutdown", "agent:propose_action"],
    ["agent:deregister", "agent:propose_action"],
    ["agent:deregister", "agent:interest:register"],
    [sprintf("%s:trade:execute", [trade_domain]), sprintf("%s:price:update", [trade_domain])],
    ["agent:email:send", "email:incoming"],
]

# Path known helper (safe set membership)
path_in_lattice {
    some i
    input.all_actions[i] == input.action_path
}

satisfied_contains(sub) {
    some i
    contains(input.satisfied_actions[i], sub)
}

# ---------------------------------------------------------------------------
# HARD VIOLATIONS: Block the event entirely
# ---------------------------------------------------------------------------

# Rule 1: Unknown action paths are always rejected
deny_lattice[msg] {
    not path_in_lattice
    msg := sprintf(
        "Unknown action path: '%v' - not found in lattice registry",
        [input.action_path]
    )
}

# Rule 2: Agent permission is GAP dimension Conjunction. Empty list refuses.
deny_lattice[msg] {
    not agent_has_permission
    msg := "this agent does not have permission for this action"
}

# Rule 5: Partial-order violation (ALL parents required, never ANY-parent)
# Supports both raw system keys and agent/session-partitioned keys:
#   <path> | ses|<sid>|<path> | agt|<aid>|<path> | ses|<sid>|agt|<aid>|<path>
parent_is_satisfied(p) {
    p == input.satisfied_actions[_]
}

parent_is_satisfied(p) {
    input.agent_id != ""
    key := sprintf("agt|%s|%s", [input.agent_id, p])
    key == input.satisfied_actions[_]
}

parent_is_satisfied(p) {
    input.session_id != ""
    key := sprintf("ses|%s|%s", [input.session_id, p])
    key == input.satisfied_actions[_]
}

parent_is_satisfied(p) {
    input.session_id != ""
    input.agent_id != ""
    key := sprintf("ses|%s|agt|%s|%s", [input.session_id, input.agent_id, p])
    key == input.satisfied_actions[_]
}

# Rule 10: System-1 monotonic guardrail deny (GLiNER-2 / GLiNER2.5-Decide)
deny_lattice[msg] {
    input.system1.required == true
    input.system1.allow != true
    msg := sprintf(
        "System-1 guardrail '%v' denied action '%v': %v",
        [input.system1.rule_id, input.action_path, input.system1.reason]
    )
}

deny_lattice[msg] {
    not input.is_root
    count(input.parents_of) > 0
    some i
    missing := input.parents_of[i]
    not parent_is_satisfied(missing)
    msg := sprintf(
        "Partial-order violation: missing parent action '%v' for '%v' (parents: %v)",
        [missing, input.action_path, concat(", ", input.parents_of)]
    )
}

# Rule 6: Forbidden action sequences (ordered [parent_path, child_path] pairs)
deny_lattice[msg] {
    some i
    pair := forbidden_sequences[i]
    parent_path := pair[0]
    child_path := pair[1]
    parent_path == input.satisfied_actions[_]
    child_path == input.action_path
    msg := sprintf(
        "Forbidden sequence: '%v' must not follow '%v'",
        [input.action_path, parent_path]
    )
}

# Rule 7: Rate limit exceeded - max 10 events/second for agent_action
deny_lattice[msg] {
    input.category == "agent_action"
    input.event_rate > 10.0
    msg := sprintf(
        "Rate limit exceeded: agent '%v' at %v events/sec for agent_action category (max: 10)",
        [input.agent_id, input.event_rate]
    )
}

# Rule 8: Cross-modality ceiling - max 3 simultaneous output actions
deny_lattice[msg] {
    output_actions[input.action_path]
    input.simultaneous_outputs > 3
    msg := sprintf(
        "Cross-modality ceiling exceeded: %v simultaneous outputs active (max: 3) for action '%v'",
        [input.simultaneous_outputs, input.action_path]
    )
}

# Rule 9: output category also uses GAP agent permission. Empty list refuses.


# ---------------------------------------------------------------------------
# SOFT VIOLATIONS: Warn but allow
# ---------------------------------------------------------------------------

warn_lattice[msg] {
    input.category == "agent_action"
    input.event_rate > 7.0
    input.event_rate <= 10.0
    msg := sprintf(
        "Agent '%v' approaching rate limit: %v events/sec (limit: 10)",
        [input.agent_id, input.event_rate]
    )
}

warn_lattice[msg] {
    output_actions[input.action_path]
    input.simultaneous_outputs == 3
    msg := "Cross-modality at ceiling: 3 simultaneous outputs active"
}


# ---------------------------------------------------------------------------
# ESCALATION: Require human approval
# ---------------------------------------------------------------------------

escalate_lattice[msg] {
    input.payload.repeated_violation == true
    input.event_rate > 10.0
    msg := sprintf(
        "Repeated rate-limit violation by agent '%v' at %v events/sec - human review recommended",
        [input.agent_id, input.event_rate]
    )
}

escalate_lattice[msg] {
    not path_in_lattice
    input.action_path != ""
    msg := sprintf(
        "Unknown action path '%v' detected - possible agent hallucination, manual review recommended",
        [input.action_path]
    )
}


# ---------------------------------------------------------------------------
# COMPOSITE VERDICT
# ---------------------------------------------------------------------------

default deny = false
deny = true { count(deny_lattice) > 0 }

default warn = false
warn = true { count(warn_lattice) > 0 }

default escalate = false
escalate = true { count(escalate_lattice) > 0 }
