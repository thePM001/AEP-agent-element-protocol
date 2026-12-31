# AEP 2.9 Governance Map for Mobile Frontends

This reference maps concrete AEP 2.9 protocol components plus schemas plus OPA
walls and validation harnesses directly onto mobile frontend architecture. Every
rule below corresponds to a real AEP 2.9 mechanism in AEP-agent-element-protocol.

---

## 1. Three-Pillar Build-Time Structural Governance

AEP 2.9 prevents UI hallucination and stylistic drift by anchoring every
rendered pixel to three version-locked files (aep_version: "2.9.0"):

| Artifact | Role | Mobile Enforcement Contract |
| :--- | :--- | :--- |
| aep-registry.yaml | Element Registry | Every visible mobile element carries a canonical xid:v1:030:... ID plus component_file plus parent plus skin_binding plus touch_target_min_dp and exhaustive states (default / loading / empty / error / offline). |
| aep-scene.json | Scene Graph | Declares spatial hierarchy plus z-index band placement plus safe-area layout anchors and explicit phone vs tablet device profiles. |
| aep-theme.yaml | Theme Contract | Owns every colour token plus tonal surface ladder plus typography scale plus motion and haptic perception bounds plus component_styles skin bindings and banned_terms list. |

### Mandatory Cross-Reference Rules (aep-policy.rego + aep-validate.js)

1. **Version Parity**: aep_version matches across registry plus scene and theme.
2. **Bijective Registration**: Every data-aep-id in component source exists in
   both aep-registry.yaml and aep-scene.json. Every scene element appears in
   the registry (or matches a declared instance_prefix).
3. **Tree Integrity**: Every non-root element references an existing parent;
   every declared child and every layout anchor target resolves in the scene.
4. **Skin Resolution**: Every skin_binding in the registry resolves to a
   component_styles entry in aep-theme.yaml.
5. **Zero Unregistered Styling**: Hardcoded hex colours outside colours and
   hardcoded fontFamily strings outside typography trigger violations.

### Deterministic Mobile z-Index Bands (aep-policy.rego)

Eliminate z-index conflicts across bottom tab bars plus floating buttons plus
scrims plus bottom sheets and undo toasts by enforcing strict prefix bands:

| Prefix | z Band | Mobile Role | Ordering Invariant |
| :--- | :--- | :--- | :--- |
| SH | 0..9 | Root mobile shell and atmospheric layer | Base container |
| PN / NV | 10..19 | Compact top bar and persistent bottom tab bar | Above shell; below cards when needed |
| CP / FM / IC | 20..29 | Form controls plus chips and interactive cards | Standard interactive layer |
| CZ / CN | 30..39 | Primary scrollable feed and data zones | Content viewport |
| TB | 40..49 | Floating thumb CTA (FAB) and sticky submit bars | Above content; below overlays |
| WD | 50..59 | Persistent mini-players and docked widgets | Above floating actions |
| OV | 60..69 | Sheet scrims and focus dimmers | Separates page from modal surface |
| MD / DD | 70..79 | Snap-point bottom sheets plus modals and pickers | Strictly above CZ and OV |
| TT | 80..89 | Undo toasts plus live alerts and tooltips | Strictly above MD |

---

## 2. Adjudication Lattice and Centroid Coherence

Drawn from AEP Research Paper 001 (Deterministic Adjudication Lattices) plus
Component 03 (Unified Validation Envelope) and Component 04 (Admit Gate):

- **Collect-All Verification (DENY on miss)**: Never abort validation on the
  first failure. Evaluate every orthogonal wall (structural / ergonomic /
  perceptual / temporal / performance / accessibility / anti-stub) in one pass
  and return every closed wall with file plus line and concrete remediation.
- **Centroid Absorber Discipline**: Multi-screen mobile apps drift visually
  when agents invent ad hoc spacing plus radii or contrast ratios on each new
  route. Anchor every component to the canonical aep-theme.yaml tokens and
  aep-scene.json primitives so sequential edits keep bounded O(1) stylistic
  coherence.
- **Freshness Predicate for Live Mobile State**: Mobile clients wake from
  background sleep with stale caches. Never render stale local state as live
  authoritative truth. Attach authoritative server or bridge timestamps to
  cached views. Display a subtle freshness indicator when offline or aging and
  block stale destructive mutations until state reconciles.

---

## 3. dynAEP-TA and dynAEP-TA-P Perceptual and Temporal Walls

Component 07 (dynAEP) and Component 10 (Base Node Pulse) govern runtime UI
mutations (AEP_MUTATE_STRUCTURE / AEP_MUTATE_BEHAVIOUR / AEP_MUTATE_SKIN) and
enforce research-backed human perceptual limits from
AEP-Components/dynAEP/policies/perception-policy.rego and
AEP-User-Experience/harness/harness/aep-temporal-validate.js.

### Hard and Comfortable Perceptual Bounds Table

| Modality | Parameter | Hard Wall (DENY) | Comfortable Band | Mobile UX Impact |
| :--- | :--- | :--- | :--- | :--- |
| ui_visual | flash_hz | > 3.0 Hz | <= 1.5 Hz | Prevents photosensitive seizures (WCAG 2.2 SC 2.3.1); governs shimmer and alert pulses |
| ui_visual | target_shift_cooldown_ms | < 300 ms | >= 500 ms | Prevents mis-taps and clickjacking when banners or async cards load |
| ui_visual | user_input_idle_ms (non-urgent shift) | < 500 ms | >= 1000 ms | Forbids shifting layout while the user is actively scrolling or tapping or typing |
| haptic | tap_duration_ms | < 10 or > 500 ms | 30..200 ms (micro-tick 12..30 ms) | Ensures tactile feedback is perceptible without feeling sluggish or harsh |
| haptic | pattern_interval_ms | < 50 or > 2000 ms | 100..500 ms | Intervals below 100 ms blur into continuous buzz; keep pulses distinct |
| haptic | vibration_frequency_hz | < 20 or > 500 Hz | 50..300 Hz | Remains inside human Pacinian/Meissner mechanoreceptor comfort |
| haptic | intensity | < 0.0 or > 1.0 | 0.2..0.8 | Avoids motor rattle and battery drain |
| notification | min_interval_ms | < 1000 ms | >= 5000 ms | Blocks toast and alert spam |
| notification | burst_max_count (per min) | > 10 | <= 3 | Prevents denial-of-attention and notification fatigue |
| notification | display_duration_ms | < 1000 or > 30000 ms | 3000..8000 ms | Readable undo windows (5000 ms default) without lingering clutter |
| av_sync | av_sync_offset_ms | < -150 or > +250 ms | -45..+125 ms | ITU-R BT.1359 lip-sync and media cue comfort |
| spatial | fov_degrees | < 30 or > 120 deg | 55..90 deg | Safe 3D / AR / camera preview projection |
| sensor | polling_interval_ms | < 16 or > 60000 ms | 100..2000 ms | Matches human response latency without draining mobile battery |
| speech | syllable_rate | < 1.0 or > 8.0 /s | 3.0..5.5 /s | Natural voice assistant pacing |
| speech | turn_gap_ms | < 150 ms | 200..800 ms | Prevents abrupt voice barge-in |

### Temporal Authority (dynAEP-TA)

- Authoritative state ordering alongside approval expiry countdowns (such as
  120 s QR pairing) and conflict resolution read bridge or server timestamps
  rather than raw client Date.now() or new Date().
- Purely local visual timers (such as debounce or spring interpolation) annotate
  the line with // temporal:fallback so aep-validate.js distinguishes
  intentional local clocks from ungoverned temporal logic.

---

## 4. AEP 2.9 Anti-Stub Protocol (ASV) for Frontend Code

Adapted from AEP-User-Experience/harness/protocols/AEP-2.6-Anti-Stub-Protocol.md:

- **Zero Empty Interactive Handlers**: No empty onClick or onPress arrows or
  placeholder alerts on shipped buttons or tabs.
- **Zero Fake Async Loaders**: Never simulate progress with setTimeout masks
  over broken or unwired mutations.
- **Zero Dead Navigation Routes**: Every bottom tab plus card link and sheet
  action must lead to a real implemented route or state transition.
- **Complete State Coverage**: Every data-driven mobile surface implements
  genuine loading plus empty plus error (with retry) and offline views.

---

## 5. Reversible Actions, Privacy and Zero-Relay Mobile Companion Rules

When building mobile companions or approval UIs connected to AEP 2.9:

1. **Deterministic Checkpoint Undo (aep-recovery / /v1/rollback/:seq)**:
   Expose destructive operations with reversible undo snackbars (5000 ms
   minimum window) or clear diff previews plus one-tap rollback.
2. **Zero-Relay Local QR Pairing (ux-mobile-companion-pair.gap)**:
   - Pair over direct Potomitan or Tailscale transport with zero third-party
     cloud relays.
   - Enforce single-use 120 s QR challenge expiry with a live authoritative
     countdown ring.
   - Scope mobile credentials strictly to explicit approval actions (Allow /
     Deny / Keep / Reject / Pause) with prominent one-tap device revoke
     (DELETE /v1/pair/mobile/:id).
3. **Zero Secret Leakage (AEP-Components/scanners + ux-local-mount-secrets.gap)**:
   - Never persist raw credentials or API keys in localStorage or URL query
     strings or DOM data-* attributes.
   - Use OS Keychain or Keystore plus HttpOnly secure session cookies or opaque
     AEP capability handles.
4. **Skill Quarantine Review UI (ux-skill-quarantine.gap)**:
   - When presenting agent-proposed changes for mobile operator approval,
     display exact scope plus clean human-readable diff and SHA-256 verification
     status with unambiguous Keep and Reject thumb targets separated by at least
     16 px so accidental taps cannot happen.
