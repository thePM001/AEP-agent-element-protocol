# 10-Gate Mobile Adjudication Lattice and Verification Playbook

Evaluate every mobile frontend through all 10 orthogonal gates in a single
collect-all pass (DENY on miss). Any CRITICAL or HIGH failure blocks release
until fixed and re-verified.

---

## 1. Ten-Gate Collect-All Rubric

| Gate | Domain | Pass Criteria | Blocking Severity |
| :--- | :--- | :--- | :--- |
| **G1** | AEP 2.9 Structural Triad | aep_version matches across registry plus scene and theme; zero unregistered data-aep-id; zero orphan elements; all skin_binding values resolve; z-bands obey SH < NV < CP < CZ < TB < WD < OV < MD < TT. | CRITICAL / HIGH |
| **G2** | Viewport and Safe Areas | viewport-fit=cover set; zero user-scalable=no or maximum-scale=1; dynamic 100dvh or svh replaces bare 100vh; fixed top and bottom bars honor env(safe-area-inset-*); zero horizontal overflow across 320..440 px. | CRITICAL / HIGH |
| **G3** | Thumb Ergonomics and Targets | Every interactive control meets >= 44 pt (>= 48 px target) with >= 8 px gap; primary navigation sits in bottom tab bar (3..5 labeled tabs); primary CTA sits in lower thumb zone. | HIGH |
| **G4** | Interaction and Keyboard UX | Zero hover-only interactions ((hover: hover) gated); instant < 50 ms :active feedback; all inputs >= 16 px font size with proper inputMode / enterKeyHint; sticky controls clear software keyboard. | HIGH |
| **G5** | dynAEP-TA-P Perception and Time | Zero flashes > 3.0 Hz; interactive target-shift cooldown >= 300 ms; zero non-urgent layout shifts during 500 ms active input window; haptic durations 10..500 ms (>= 100 ms gap); toasts >= 1000 ms apart; governed timestamps avoid raw Date.now(). | CRITICAL / HIGH |
| **G6** | Rendering and Core Web Vitals | CLS = 0.00; INP <= 200 ms; LCP <= 2.5 s on throttled 4G; zero layout-triggering animations (transition: all or animating top / left / width / height); all media declares aspect-ratio or width/height; blur <= 16 px on static navigation bars. | HIGH / MEDIUM |
| **G7** | Visual Craft and Copy Hygiene | Zero hardcoded hex colours or fonts outside aep-theme.yaml; zero banned_terms or internal jargon; zero unsolicited spec-line ribbons; tonal elevation ladder consistent across screens; zero em/en dashes in governed copy. | HIGH / MEDIUM |
| **G8** | Accessibility (WCAG 2.2) | >= 4.5:1 body contrast and >= 3:1 UI contrast; semantic HTML regions and aria-label on icon buttons; focus trap and restoration on sheets and modals; clean reflow at 200% font scale; prefers-reduced-motion honored. | CRITICAL / HIGH |
| **G9** | ASV Anti-Stub and State Completeness | Zero empty onClick or onPress handlers; zero TODO or not-implemented UI stubs; zero dead routes; every async screen implements real loading plus empty plus error (with retry) and offline states. | CRITICAL / HIGH |
| **G10** | Mobile Security and Privacy | Zero secrets or tokens in localStorage or DOM attributes; destructive actions offer reversible undo or diff confirmation; zero third-party relays on AEP companion pairing (120 s expiry + instant revoke). | CRITICAL |

---

## 2. Automated Verification Commands

### Step A: Execute the Bundled Deterministic Mobile Auditor

    node AEP-User-Experience/skills/aep-mobile-frontend/scripts/aep-mobile-audit.mjs \
      --src=./src \
      --config=.

Optional JSON report output for CI pipelines:

    node AEP-User-Experience/skills/aep-mobile-frontend/scripts/aep-mobile-audit.mjs \
      --src=./src \
      --config=. \
      --json

### Step B: Execute the Official AEP 2.9 Structural and Temporal Harness

    node AEP-User-Experience/aep-validate.js --src=./src --config=.

### Step C: Automated Real-Viewport Check Matrix (Playwright / Headless Browser)

Verify every primary route across this exact mobile test matrix:

| Profile | Viewport | DPR | Pointer / Conditions | Must Pass |
| :--- | :--- | :--- | :--- | :--- |
| Compact Phone | 320 x 568 | 2 | hasTouch: true; coarse pointer | Zero horizontal scroll (scrollWidth <= innerWidth); zero clipped text |
| Standard iPhone | 375 x 812 | 3 | hasTouch: true; dark and light mode | Bottom bar above safe inset; sheet drag and dismiss clean |
| Modern Phone | 390 x 844 | 3 | hasTouch: true; 4x CPU + Fast 4G | CLS === 0; INP <= 200 ms; 1:1 skeletons |
| Large Phone | 430 x 932 | 3 | hasTouch: true; 200% text zoom | No overlapping labels; buttons scale cleanly |
| Phone Landscape | 844 x 390 | 3 | hasTouch: true; short height | Scrollable content usable; inputs clear keyboard |
| Tablet | 768 x 1024 | 2 | Touch + keyboard/pointer check | Independent tablet rail/grid layout (never stretched phone) |
| Accessibility | 390 x 844 | 3 | reducedMotion: reduce; offline: true | Reduced animations; calm offline state and retry |

### Quick Browser Console / Playwright Assertion Snippet

    // Assert zero horizontal overflow plus >= 44px touch targets and >= 16px inputs
    const report = await page.evaluate(() => {
      const overflowX = document.documentElement.scrollWidth > window.innerWidth;
      const smallTargets = [];
      for (const el of document.querySelectorAll('button, a, [role="button"], input, select, textarea')) {
        const r = el.getBoundingClientRect();
        if (r.width === 0 || r.height === 0) continue;
        if (r.width < 44 || r.height < 44) {
          smallTargets.push({ tag: el.tagName, text: (el.textContent || "").trim().slice(0, 30), w: Math.round(r.width), h: Math.round(r.height) });
        }
      }
      const smallInputs = [];
      for (const el of document.querySelectorAll('input, textarea, select')) {
        const fs = parseFloat(getComputedStyle(el).fontSize);
        if (fs < 16) smallInputs.push({ tag: el.tagName, name: el.getAttribute("name"), fontSize: fs });
      }
      return { overflowX, smallTargets, smallInputs };
    });

---

## 3. Three-Round Mobile Optimization Loop

Execute three measured Code - Test - Evaluate - Optimize rounds after core
functionality works:

1. **Round 1 - Ergonomics and Structural Contract**:
   - Wire aep-registry.yaml alongside aep-scene.json and aep-theme.yaml.
   - Fix every horizontal overflow alongside undersized touch targets (< 48 px)
     plus bare 100vh plus missing safe-area insets and < 16 px inputs.
   - Re-run aep-mobile-audit.mjs until G1..G4 reach zero blocking findings.
2. **Round 2 - Perceptual Speed and dynAEP-TA-P Stability**:
   - Replace layout animations with GPU transform and opacity.
   - Reserve aspect-ratio on every media element and align skeleton heights to
     reach CLS = 0.00.
   - Add pointer-down route prefetch plus optimistic state updates plus governed
     haptic ticks and virtualized long lists.
   - Re-run throttled 4G + 4x CPU trace and confirm INP <= 100 to 200 ms.
3. **Round 3 - Visual Craft, Edge States and Accessibility Polish**:
   - Refine OLED tonal contrast (>= 4.5:1) alongside concentric radii plus
     tabular numbers and card signal density.
   - Exercise empty / error / offline / 200% text zoom / keyboard focus traps
     and reduced motion across all routes.
   - Confirm zero ASV stubs and exit code 0 from aep-mobile-audit.mjs.
