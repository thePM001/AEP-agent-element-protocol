address:
  domain: aep.policy.writing
  id: anti-shitline.v1
pattern:
  guard: "true"
  constraints:
    - "hard: aep28-anti-shitline-situation"
    - "hard: aep28-anti-shitline-no-overloaded-dump"
    - "hard: aep28-anti-shitline-heuristic"
    - "hard: aep28-anti-shitline-corpus"
    - "hard: aep28-anti-shitline-impl-spray"
    - "hard: aep28-anti-shitline-not-telegram"
    - "hard: aep28-anti-shitline-gate"
  invariants:
    - expr: "aep28_anti_shitline_situation"
      lang: gapdsl
      severity: hard
      description: "A person who was not in the session MUST be able to say what happened and what to do next after one read. Identifier dumps are Deny."
    - expr: "aep28_anti_shitline_no_overloaded_dump"
      lang: gapdsl
      severity: hard
      description: "One overloaded sentence that stacks product verdicts, snake_case test names, hyphen crate names, gate names and tooling results is Deny."
    - expr: "aep28_anti_shitline_heuristic"
      lang: gapdsl
      severity: hard
      description: "Match by exact normalized seed, by identifier-set Jaccard against the example corpus and by an independent fingerprint."
    - expr: "aep28_anti_shitline_corpus"
      lang: gapdsl
      severity: hard
      description: "Additional examples are added gradually to the reference corpus. Seed specimens remain in the corpus and in scanner tests."
    - expr: "aep28_anti_shitline_impl_spray"
      lang: gapdsl
      severity: hard
      description: "Repeating the same internal name, dumping source file paths or reciting a spec in operator-facing prose is Deny."
    - expr: "aep28_anti_shitline_not_telegram"
      lang: gapdsl
      severity: hard
      description: "Stacked tiny verdict sentences remain under public-plain-english. This rule catches the opposite failure: one overloaded dump."
    - expr: "aep28_anti_shitline_gate"
      lang: gapdsl
      severity: hard
      description: "Enforcement is the policy scan deliver plus gate aep-anti-shitline. Write DENY on miss."
action:
  type: template
  content: "Enforce AEP 2.9 anti-shitline prose governance on operator-facing replies."
weight: 1.0
composition:
  type: atomic
metadata:
  provenance: "aep.policy-system"
  version: "1.0.0"
  stability: stable
  aep_version: "2.9.0"
  wrap: writing
  agent_permission:
    - "*"
extensions:
  aep:
    severity: critical
    gate: aep-anti-shitline
    description: "Operator-facing AEP prose must state the situation in ordinary connected English a person can act on. An overloaded run-on that dumps test names, crate names, gate names and verdicts is Deny."
