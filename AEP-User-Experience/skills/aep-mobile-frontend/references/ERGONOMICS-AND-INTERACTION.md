# Mobile Ergonomics and Interaction Architecture

Maximum mobile UX starts from human hand anatomy plus capacitive touch physics
plus safe-area hardware geometry and software keyboard behaviour. Build separate
interaction contracts for touch vs fine pointer rather than forcing mobile users
through compressed desktop patterns.

---

## 1. Capability Detection and Independent Device Contracts

Detect input capability rather than guessing from viewport width alone:

    /* Fine pointer (mouse or trackpad, including iPad with Magic Keyboard) */
    @media (hover: hover) and (pointer: fine) {
      .action-card:hover {
        background: var(--surface-container-high);
      }
    }

    /* Coarse touch pointer (phones and handheld tablets) */
    @media (pointer: coarse) {
      .action-card:active {
        transform: scale(0.98);
        background: var(--surface-container-high);
      }
    }

### Device Layout Contracts

| Viewport Class | Width | Navigation | Detail Pattern | Column Rhythm |
| :--- | :--- | :--- | :--- | :--- |
| Phone Portrait | 320..440 px | Bottom tab bar (3..5 items) | Snap-point bottom sheet | Single column; 16 px outer gutter |
| Phone Landscape | 568..932 px short | Compact bottom bar or left rail | Full-height sheet / inline pane | Adaptive 2-col where height allows |
| Tablet Portrait / Split | 768..1024 px | Compact left navigation rail | Split view or anchored side sheet | 2-col master-detail or structured grid |

Never collapse a wide desktop table or multi-sidebar layout into horizontal
scroll on a 375 px phone. Convert tables into prioritized scannable cards with
key metric first and secondary details behind a single tap into a bottom sheet.

---

## 2. Thumb-Zone Biomechanics and Reachability

Over 75% of mobile sessions occur one-handed. Map UI controls to natural thumb
zones:

- **Natural Zone (Lower Third)**: Primary navigation tabs plus primary screen
  CTA plus search bar trigger plus composer input plus bottom sheet action
  buttons and undo toasts.
- **Stretch Zone (Middle Band)**: Scrollable content cards plus feed items plus
  media and inline toggles.
- **Hard-Reach Zone (Top Corners)**: Non-urgent route titles plus passive status
  indicators and infrequent overflow settings. Never place a frequent back or
  close or primary submit button solely in the top-left corner without a
  swipe-back or swipe-down gesture alternative.

### Touch Target Mathematics

- **Optimal target**: >= 48 x 48 CSS px (Material 3 and WCAG 2.2 AAA target).
- **Absolute floor**: >= 44 x 44 pt (Apple HIG minimum).
- **Dead-zone spacing**: >= 8 px (12 to 16 px between destructive and
  constructive actions such as Reject and Keep).
- **Hit-Slop Expansion**: Keep sleek 20 to 24 px icons crisp visually while
  expanding the touch hit box to 48 x 48 px via an invisible ::after
  pseudo-element:

    .icon-button {
      position: relative;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-width: 48px;
      min-height: 48px;
      touch-action: manipulation;
      -webkit-tap-highlight-color: transparent;
    }

    .compact-trigger {
      position: relative;
    }
    .compact-trigger::after {
      content: "";
      position: absolute;
      inset: -12px;
    }

---

## 3. Navigation Patterns That Feel Native

### Persistent Bottom Tab Bar
- Limit to **3 to 5** top-level destinations.
- Always pair icon + concise 1-word label (>= 12 px; font-weight: 600); never
  force users to guess unlabeled icons.
- Preserve independent scroll position per tab.
- Tapping the already-active tab smoothly scrolls that feed back to top (or
  pops to the tab root).
- Hide the bottom tab bar smoothly when the software keyboard opens so it never
  floats awkwardly over form inputs.

### Compact Collapsible Top App Bar
- Height 44 to 56 px plus env(safe-area-inset-top).
- Keep at most 1 title and 1 to 2 high-utility controls.
- Collapse smoothly on downward reading scroll and reveal immediately on slight
  upward scroll (translateY transform only).

### System Edge-Gesture Harmony
- iOS and Android reserve the leftmost and rightmost 20 to 24 px strips for OS
  swipe-back navigation.
- Inset horizontal carousels plus swipeable rows and range sliders at least 16
  to 24 px from screen edges (or provide explicit arrow or chip controls) so
  app gestures never fight system back-swipe.

---

## 4. Snap-Point Bottom Sheets (Preferred Over Center Modals)

Replace desktop hover tooltips plus dropdown menus and cramped center modals
with gesture-driven bottom sheets:

- **Detents**: Define explicit snap points (40% peek; 75% working height; 92%
  expanded reading).
- **Anatomy**:
  1. Top grabber pill (36 x 4 px; centered; 12 px vertical touch zone).
  2. Sticky header with clear title and accessible close button (48 x 48 px).
  3. Scrollable body with clean scroll-handoff (dragging down only dismisses
     when scrollTop === 0).
  4. Sticky bottom CTA anchored above env(safe-area-inset-bottom).
- **Velocity and Dismissal**: Dismiss cleanly on quick downward flick
  (velocity > 0.5 px/ms) OR dragging past 35% of sheet height OR tapping the
  scrim OR pressing Escape.
- **Background Lock**: Lock body scroll while open (overscroll-behavior:
  contain on sheet content). Trap keyboard and screen-reader focus inside the
  sheet and restore focus to the invoking trigger on close.

---

## 5. Safe Areas, Dynamic Viewports and Software Keyboard Resilience

### Viewport Meta Contract

    <meta
      name="viewport"
      content="width=device-width, initial-scale=1, viewport-fit=cover, interactive-widget=resizes-content"
    />

Never include user-scalable=no or maximum-scale=1 (violates WCAG 2.2
pinch-to-zoom accessibility).

### Dynamic Viewport Units and Safe Insets
- Use min-height: 100dvh (with 100svh for stable initial heroes so collapsing
  address bars do not cause vertical jumps). Avoid bare 100vh because mobile
  browser address bars clip fixed footers.
- Apply env(safe-area-inset-top) plus env(safe-area-inset-bottom) plus
  env(safe-area-inset-left) and env(safe-area-inset-right) to fixed bars plus
  full-bleed headers and landscape layouts (notch + Dynamic Island + rounded
  corners + home indicator).
- Set overscroll-behavior-y: contain on the scroll shell to prevent accidental
  pull-to-refresh or rubber-band scroll bleed behind sheets.

### Software Keyboard Resilience
- Listen to window.visualViewport resize and scroll events to keep sticky
  composer bars and active form CTAs positioned cleanly above the on-screen
  keyboard with zero occlusion.
- Keep active inputs scrolled into the upper half of the remaining visual
  viewport on focus.

---

## 6. Instant Tactile Feedback and Governed Haptics

Every touch interaction must visibly acknowledge contact within 50 ms:

    .pressable {
      touch-action: manipulation;
      user-select: none;
      -webkit-tap-highlight-color: transparent;
      transition: transform 90ms cubic-bezier(0.2, 0, 0, 1), opacity 90ms ease;
    }

    .pressable:active {
      transform: scale(0.97);
    }

### AEP 2.9 dynAEP-TA-P Governed Haptics Helper
Respect hard floors (>= 10 ms) plus hard ceilings (<= 500 ms) plus minimum
pulse separation (>= 100 ms comfortable) and prefers-reduced-motion:

    let lastHapticAt = 0; // temporal:fallback

    export function triggerGovernedHaptic(kind: "light" | "confirm" | "error") {
      if (typeof navigator === "undefined" || !("vibrate" in navigator)) return;
      if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;

      const now = performance.now(); // temporal:fallback
      if (now - lastHapticAt < 100) return; // dynAEP-TA-P pattern_interval_ms floor
      lastHapticAt = now;

      if (kind === "light") navigator.vibrate(18);
      else if (kind === "confirm") navigator.vibrate(45);
      else navigator.vibrate([40, 110, 40]);
    }

---

## 7. Mobile Forms, Virtual Keyboards and Frictionless Flows

1. **Zero iOS Auto-Zoom**: Set font-size: 1rem (>= 16 px) on every input plus
   textarea and select control.
2. **Exact Soft Keyboards**:
   - Numbers / PIN / OTP: inputMode="numeric" + autocomplete="one-time-code"
   - Currency / decimals: inputMode="decimal"
   - Email: type="email" + inputMode="email" + autocapitalize="none" + spellcheck="false"
   - Phone: type="tel" + inputMode="tel"
   - Search: type="search" + enterKeyHint="search"
   - Multi-field forms: enterKeyHint="next" advancing focus cleanly; conclude
     with enterKeyHint="done" or "send".
3. **Authentication and Filling**: Prioritize Passkeys (WebAuthn) alongside
   autofill tokens and single-tap biometric confirmation over typing long
   passwords on glass.
4. **Kind Validation**: Validate on blur or submit rather than scolding the
   user mid-word; clear error text the instant the input becomes valid. Show a
   clear inline message directly below the field paired with an icon (never
   rely on red border colour alone).
5. **Reversible Destructive Actions (aep-recovery)**: For swipe-to-delete or
   archive actions, apply optimistically and surface an accessible undo toast
   for 5000 to 8000 ms above the bottom bar (TT z-band 80..89).

---

## 8. Offline-First and Flaky Cellular Resilience

Mobile networks drop in elevators plus trains and tunnels. Design resilience
into every flow:

- **Optimistic Mutations**: Update UI immediately for low-risk edits (likes /
  saved items / toggles / queue adds) with crisp pending or synced states and
  clean rollback on server rejection.
- **Stale-While-Revalidate**: Render cached feed data immediately on cold
  launch. Refresh quietly in the background without abrupt scroll jumps
  (respecting the dynAEP-TA-P 500 ms active-input grace wall before inserting
  new items at the top; show a subtle "New updates" pill instead of yanking the
  user's scroll position).
- **Idempotent Retry Queue**: Preserve unsent actions and form drafts cleanly
  across transient offline drops and replay once connectivity returns.
- **Explicit Calm Status**: Show a compact non-blocking offline pill in the
  shell when disconnected rather than a blocking error modal.
