address:
  domain: aep.policy.writing
  id: public-plain-english.v1
pattern:
  guard: "true"
  constraints:
    - "hard: aep28-public-plain-english-reader"
    - "hard: aep28-public-no-ticket-dump"
    - "hard: aep28-public-no-slogan-cut"
    - "hard: aep28-public-define-or-drop"
    - "hard: aep28-public-no-telegram-cadence"
    - "hard: aep28-public-gate"
  invariants:
    - expr: "aep28_public_plain_english_reader"
      lang: gapdsl
      severity: hard
      description: "Public AEP copy MUST make sense to a builder or user who does not know the kernel. First sentences say what changed in ordinary English."
    - expr: "aep28_public_no_ticket_dump"
      lang: gapdsl
      severity: hard
      description: "Public AEP copy MUST NOT lead with ticket ids, test names, crate spray lists or file paths. Those belong in tickets and code review."
    - expr: "aep28_public_no_slogan_cut"
      lang: gapdsl
      severity: hard
      description: "Forbidden public slogans include crate spray, collect-all AND and unexplained wrapenv. Say the real event in words a stranger can follow."
    - expr: "aep28_public_define_or_drop"
      lang: gapdsl
      severity: hard
      description: "If a technical word is required, define it in the same sentence. If you cannot define it, drop it from the public post."
    - expr: "aep28_public_no_telegram_cadence"
      lang: gapdsl
      severity: hard
      description: "Public AEP copy MUST read like a person talking to a person. Do not stack tiny verdict sentences. Connect the thought."
    - expr: "aep28_public_gate"
      lang: gapdsl
      severity: hard
      description: "Enforcement is the policy scan deliver plus gate aep-public-plain-english. A public post that fails is Deny."
action:
  type: template
  content: "Enforce AEP 2.9 plain English readability on all public-facing copy."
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
    gate: aep-public-plain-english
    description: "Public AEP copy (X posts, README hero, public changelog intro, press) must be readable by a person who has never opened the repository and must read like a person talking to a person."
