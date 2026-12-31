---
name: aep-mobile-frontend
description: >-
  Build, govern, audit and hyper-optimize maximum-UX mobile frontends grounded
  in AEP 2.9 structural governance (registry, scene graph, theme), dynAEP-TA-P
  perceptual and temporal walls, Adjudication Lattice collect-all verification,
  ASV anti-stub discipline and native-grade touch ergonomics. Use when designing,
  building, refactoring or auditing mobile web apps, PWAs, responsive mobile
  views, React Native or Capacitor interfaces or AEP mobile companion clients.
---

# AEP 2.9 Mobile Frontend Design and Engineering

Build mobile interfaces that feel instantaneous and effortless under one-thumb
use while remaining structurally immune to visual drift, layout jitter, dead
taps and perceptual overload.

This skill fuses **AEP 2.9 deterministic output governance** with
**native-grade mobile interaction engineering**. Every screen is authored for
the mobile modality first. It is backed by an explicit structural contract and
checked through a single-pass collect-all Adjudication Lattice (DENY on miss).

---

## Core Design Philosophy

1. **Independent Mobile Modality**: Author phone (320 to 440 px portrait) and
   tablet (768 to 1024 px) layouts from touch-first ergonomics rather than
   compressing desktop grids at a breakpoint. Gate interaction paths by
   capability using (hover: hover) and (pointer: fine) versus (pointer: coarse).
2. **AEP 2.9 Three-Pillar Structural Contract**: Every rendered mobile element
   belongs to a verified triad:
   - **Element Registry** (aep-registry.yaml) assigns every pixel-rendering
     element an xid:v1:030:... identifier with a parent, skin_binding, touch
     target contract and complete state machine (default / loading / empty /
     error / offline).
   - **Scene Graph** (aep-scene.json) locks spatial hierarchy plus safe-area
     anchors alongside strict z-index bands so bottom sheets, modals, overlays
     and toasts never collide.
   - **Theme Contract** (aep-theme.yaml) defines every colour token plus tonal
     elevation surface alongside typography scale, motion curve and banned
     internal terms.
3. **Perceptual and Temporal Walls (dynAEP-TA-P)**: Human perception sets hard
   floors and ceilings on motion, haptics, layout stability and alerts:
   - Flash rate <= 3.0 Hz (WCAG 2.2 SC 2.3.1 seizure wall).
   - Interactive target-shift cooldown >= 300 ms (anti-mis-tap wall).
   - Zero non-urgent layout shifts within 500 ms of active user input.
   - Haptic pulses 10 to 500 ms hard (30 to 200 ms comfortable) with >= 100 ms
     inter-pulse spacing for distinct patterns.
   - Notification spacing >= 1000 ms hard (<= 3 per minute comfortable).
4. **Collect-All Verification and Zero Stubs (ASV)**: Validate every structural
   plus ergonomic plus performance plus accessibility plus perceptual gate in
   one pass. Ship zero dead buttons with zero no-op handlers and zero
   placeholder copy.
5. **Centroid Coherence**: Anchor every new screen and component to the shared
   token ladder and scene geometry so multi-screen flows maintain constant
   visual identity across iterations.

---

## When to Use This Skill

- Designing or building a new mobile web app, PWA, Next.js mobile experience,
  hybrid app or AEP 2.9 zero-relay mobile companion interface.
- Remediating an existing desktop-first web app whose mobile views suffer from
  cramped targets, clipped viewports, janky scroll or z-index collisions.
- Auditing mobile UX plus accessibility plus Core Web Vitals (INP / LCP / CLS)
  and AEP 2.9 compliance prior to release.
- Running multi-pass mobile polish loops until every deterministic gate passes.

---

## End-to-End Mobile Workflow

### Step 1: Establish the AEP 2.9 Mobile Contract

Before writing UI components, scaffold the three AEP 2.9 contract files from
the starter templates in resources/:

- [aep-mobile-registry.template.yaml](./resources/aep-mobile-registry.template.yaml)
- [aep-mobile-scene.template.json](./resources/aep-mobile-scene.template.json)
- [aep-mobile-theme.template.yaml](./resources/aep-mobile-theme.template.yaml)

Define for every screen:
1. Primary thumb-zone action (one unmistakable goal per viewport).
2. Navigation model (persistent bottom tab bar with 3 to 5 labeled destinations;
   zero hidden hamburger menus for primary routes).
3. Complete element states (default / loading / empty / error / offline).
4. Safe-area inset and dynamic viewport rules (viewport-fit=cover; 100dvh;
   env(safe-area-inset-*)).

Read [AEP-2.9-GOVERNANCE-MAP.md](./references/AEP-2.9-GOVERNANCE-MAP.md) for
exact z-bands plus dynAEP mutation rules plus dynAEP-TA-P bounds and zero-relay
mobile companion security rules.

### Step 2: Author Touch-First Ergonomics and Interaction Architecture

Follow [ERGONOMICS-AND-INTERACTION.md](./references/ERGONOMICS-AND-INTERACTION.md)
while implementing screens and components:

- **Touch targets**: Minimum 48 x 48 CSS px (44 x 44 pt floor) with >= 8 px
  spacing between adjacent controls. Expand hit areas via pseudo-elements when
  visual icons are compact.
- **Reachability**: Place primary CTAs alongside bottom tab bars and sheet
  controls in the lower third of the viewport. Keep top bars compact (44 to 56
  px) and collapsible on scroll.
- **Bottom sheets over modals**: Present detail views plus pickers plus filters
  and confirmations in gesture-driven snap-point bottom sheets (40% / 75% / 92%
  detents) with a grabber handle plus velocity-aware swipe dismiss and locked
  background scroll.
- **Instant tactile response**: Acknowledge every tap within 50 ms via crisp
  :active scale or tint feedback (80 to 120 ms) paired with governed haptic
  ticks where supported. Set touch-action: manipulation to remove tap delay.
- **Keyboard and form mastery**: Keep all text inputs >= 16 px to prevent iOS
  auto-zoom. Assign exact inputMode plus enterKeyHint and autocomplete
  attributes. Keep submit controls docked above the software keyboard via
  visualViewport or interactive-widget=resizes-content.
- **Reversible actions (aep-recovery pattern)**: Pair destructive swipe or
  delete actions with an immediate 5 to 8 s undo snackbar rather than blocking
  confirmation modals unless the action is irreversible.

### Step 3: Engineer 60/120 fps Performance and Visual Craft

Follow [PERFORMANCE-AND-VISUAL-CRAFT.md](./references/PERFORMANCE-AND-VISUAL-CRAFT.md):

- **Rendering budgets**: Target < 16.6 ms per frame (< 8.3 ms on 120 Hz
  displays). Enforce INP <= 200 ms (aim < 100 ms) with LCP <= 2.0 s on mid-tier
  4G and CLS = 0.00.
- **GPU-only motion**: Animate exclusively transform plus opacity and
  clip-path. Reserve explicit aspect-ratio dimensions on every media box and
  match loading skeleton geometry 1:1.
- **OLED tonal hierarchy**: Layer depth through calibrated surface steps
  (surface_dim through surface_container_highest) plus crisp hairline dividers
  rather than heavy blur stacks or muddy drop shadows.
- **Typography and scannability**: Body 16 to 17 px at 1.45 to 1.55 line-height
  with tabular-nums for metrics and timers. Apply text-wrap: balance on display
  headlines with >= 4.5:1 contrast (outdoor daylight readable).
- **Hardware and network adaptation**: Scale blur alongside motion richness and
  media bitrate automatically using prefers-reduced-motion plus
  prefers-contrast plus navigator.hardwareConcurrency plus
  navigator.deviceMemory and navigator.connection.saveData.
- **Public copy clarity**: Present plain user-facing language with zero
  internal jargon (banned_terms) and zero unsolicited technical spec ribbons
  below titles or cards.

### Step 4: Execute the Collect-All Mobile Adjudication Lattice

Execute the deterministic Node.js auditor bundled with this skill on every
target project:

    node AEP-User-Experience/skills/aep-mobile-frontend/scripts/aep-mobile-audit.mjs \
      --src=./src \
      --config=.

Inside an AEP 2.9 repository, execute the official AEP 2.9 harness validator
alongside it:

    node AEP-User-Experience/aep-validate.js --src=./src --config=.

Exit code 0 means zero CRITICAL and zero HIGH violations. Any CRITICAL or HIGH
finding blocks release (DENY on miss) and reports every closed wall in one pass.

### Step 5: Verify on Real Mobile Viewports and Execute Polish Passes

Use [AUDIT-RUBRIC.md](./references/AUDIT-RUBRIC.md) to verify across the full
mobile matrix (320 x 568; 375 x 812; 390 x 844; 430 x 932; 768 x 1024;
landscape 844 x 390; 200% text zoom; dark/light themes; reduced motion;
throttled 4G + 4x CPU slowdown).

Execute three focused optimization rounds after functional completion:
1. **Round 1 (Ergonomics and Structure)**: Eliminate overflow and verify 48 px
   targets. Audit thumb reach and validate aep-scene.json z-bands plus safe
   areas.
2. **Round 2 (Perceptual Velocity and Stability)**: Drive CLS to 0.00 and
   eliminate layout-triggering animations. Prefetch primary tab routes on
   pointer-down and tune skeletons plus optimistic transitions.
3. **Round 3 (Visual Craft, Accessibility and Edge States)**: Verify VoiceOver
   and TalkBack focus order plus >= 4.5:1 contrast. Exercise offline / empty /
   error recovery plus haptic cadence bounds and confirm zero ASV stubs.

---

## Quick Reference Card

| Dimension | Hard Floor / Ceiling (AEP 2.9 + Mobile UX) |
| :--- | :--- |
| Touch target | >= 48 x 48 px target (>= 44 pt floor); >= 8 px gap |
| Input font size | >= 16 px (1rem) on all input / textarea / select controls |
| Viewport height | 100dvh / svh with viewport-fit=cover + env(safe-area-inset-*) |
| Bottom navigation | 3 to 5 labeled tabs docked above bottom safe-area inset |
| Flash ceiling | <= 3.0 Hz (dynAEP-TA-P ui_visual.flash_hz) |
| Target-shift cooldown | >= 300 ms (dynAEP-TA-P ui_visual.target_shift_cooldown_ms) |
| Input-idle layout wall | >= 500 ms before non-urgent layout shifts (ui_visual) |
| Haptic tap duration | 10 to 500 ms hard (30 to 200 ms comfortable); >= 100 ms gap |
| Toast / alert cadence | >= 1000 ms spacing; <= 3 per min comfortable; 3 to 8 s duration |
| Frame and input latency | <= 16.6 ms frame (8.3 ms 120 Hz); < 50 ms press feedback; INP <= 200 ms |
| Layout stability | CLS = 0.00; explicit aspect-ratio on all media |
| Text contrast | >= 4.5:1 body text; >= 3:1 large text and UI graphics |
| Scene z-bands | SH 0..9; NV 10..19; CP 20..29; CZ 30..39; TB 40..49; WD 50..59; OV 60..69; MD 70..79; TT 80..89 |

---

## Reference Library

- **AEP 2.9 Protocol Mapping**: [references/AEP-2.9-GOVERNANCE-MAP.md](./references/AEP-2.9-GOVERNANCE-MAP.md)
- **Touch Ergonomics and Interactions**: [references/ERGONOMICS-AND-INTERACTION.md](./references/ERGONOMICS-AND-INTERACTION.md)
- **Performance, Visual Craft and A11y**: [references/PERFORMANCE-AND-VISUAL-CRAFT.md](./references/PERFORMANCE-AND-VISUAL-CRAFT.md)
- **10-Gate Audit Rubric and Verification**: [references/AUDIT-RUBRIC.md](./references/AUDIT-RUBRIC.md)
- **Starter Contract Templates**: resources/aep-mobile-registry.template.yaml; resources/aep-mobile-scene.template.json; resources/aep-mobile-theme.template.yaml
- **Deterministic Auditor CLI**: scripts/aep-mobile-audit.mjs
