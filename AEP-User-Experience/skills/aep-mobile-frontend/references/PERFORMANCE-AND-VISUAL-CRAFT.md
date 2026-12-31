# Mobile Performance, Visual Craft and Accessibility

Perceived speed and visual calm separate memorable mobile products from sluggish
web wrappers. A mobile phone runs on thermal and battery budgets far tighter
than a workstation. Users view it outdoors in direct sunlight or indoors at
night.

---

## 1. Hard Performance and Rendering Budgets

| Metric | Target | Hard Ceiling | Engineering Lever |
| :--- | :--- | :--- | :--- |
| Frame time (60 Hz / 120 Hz) | <= 12 ms / <= 7 ms | 16.6 ms / 8.3 ms | GPU-only transforms; virtualized lists |
| Touch acknowledgement | < 32 ms | 50 ms | Pure CSS :active + lightweight tap handler |
| INP (Interaction to Next Paint) | <= 100 ms | 200 ms | Break long JS tasks (scheduler.yield); defer non-critical work |
| LCP (Largest Contentful Paint) | <= 1.8 s | 2.5 s (mid-tier 4G) | SSR/SSG shell; fetchpriority="high"; preloaded hero image |
| CLS (Cumulative Layout Shift) | 0.00 | 0.05 | Explicit aspect-ratio; 1:1 skeletons; metric-matched font fallback |
| Initial JS payload (gzipped) | <= 120 KB | 170 KB | Route-level code splitting; tree-shaking; zero bloated animation libs |

---

## 2. GPU Compositor Discipline

### Composited-Only Animations
Animate exclusively properties handled by the GPU compositor thread:
- transform (translate3d / scale / rotate)
- opacity
- clip-path (simple inset or circle polygons)

Avoid animating width / height / top / left / margin / padding / border-radius
or transition: all. Every layout-triggering animation forces main-thread reflow
plus paint on every frame and causes immediate scroll stutter on mid-tier
Android and older iOS GPUs.

### Blur and Layer Budget
- Cap backdrop-filter: blur(...) at <= 12 to 16 px and apply it only on compact
  static overlays (top bar / bottom tab bar). Never apply heavy blur across
  full-screen scrolling containers.
- Apply will-change: transform only immediately prior to a gesture or sheet
  drag and remove it once settled so mobile VRAM remains lean.

### Scroll and List Virtualization
- Virtualize feeds exceeding ~40 items (or variable-height feeds > 25 complex
  cards) so DOM node count remains below 1200 nodes per view.
- Apply content-visibility: auto plus contain-intrinsic-size on off-screen
  sections of long pages to skip layout and paint until approached.
- Attach scroll and touchmove listeners with { passive: true } unless
  explicitly hijacking a drag gesture inside a bounded sheet handle.

---

## 3. Perceived Velocity Techniques

Perceived speed matters as much as raw milliseconds:

1. **Press-Start Prefetch**: Begin prefetching route chunks and next-screen
   data on onPointerDown or onTouchStart (80 to 120 ms head start before finger
   lift completes the tap).
2. **1:1 Geometry Skeletons**: Match loading skeleton card height plus image
   ratio and text line heights identically to loaded content so replacement
   incurs CLS = 0.00. Keep shimmer frequency <= 0.8 Hz (well inside the
   dynAEP-TA-P 3.0 Hz ceiling).
3. **150 ms Spinner Threshold**: Never flash a loading spinner for operations
   completing under 150 ms; brief spinner flashes make fast apps feel slower.
4. **Top-Insertion Stability**: When live updates arrive while the user is
   reading mid-feed, preserve scroll position and present a floating "New items"
   pill instead of pushing content downward under the user's thumb.

---

## 4. Media, Fonts and Adaptive Hardware Tiers

### Responsive Media
- Serve AVIF with WebP fallback through picture elements or framework image
  loaders with exact srcset widths (360w / 640w / 960w / 1280w) and accurate
  sizes attributes.
- Always declare width + height or CSS aspect-ratio on every image and video
  container.
- Add fetchpriority="high" and eager loading strictly to the single
  above-the-fold LCP hero asset; apply loading="lazy" and decoding="async" to
  all media below the fold.

### Font Performance
- Restrict mobile bundles to at most 2 families (1 UI sans + 1 mono for tabular
  metrics). Prefer 1 variable WOFF2 font subsetted to required glyphs.
- Configure font-display: swap paired with size-adjust and ascent-override
  metric fallbacks (such as next/font) so font swap causes zero reflow.

### Hardware, Battery and Network Adaptation
Read live capability signals and degrade gracefully without breaking layout:

    export function getMobileQualityTier() {
      const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      const nav = navigator as unknown as Record<string, unknown>;
      const conn = nav.connection as Record<string, unknown> | undefined;
      const saveData = Boolean(conn && conn.saveData === true);
      const cores = Number(navigator.hardwareConcurrency || 4);
      const memoryGb = Number(nav.deviceMemory || 4);

      if (reducedMotion || saveData || cores <= 2 || memoryGb <= 2) return "low";
      if (cores <= 4 || memoryGb <= 4) return "balanced";
      return "high";
    }

- **Low tier**: Solid opaque bars instead of backdrop-filter; cross-fade
  transitions (100 ms); compressed stills instead of autoplay loops; longer
  sensor and telemetry polling intervals (>= 1000 ms).
- **Background pause**: Listen to document.visibilityState === "hidden" to
  pause canvas loops plus timers and live polling immediately to protect
  battery.

---

## 5. Visual Craft and OLED Tonal Hierarchy

World-class mobile UI looks effortless because every visual decision serves
clarity and hierarchy:

1. **Tonal Surface Ladder**: Establish depth through calibrated brightness
   steps (surface_dim -> surface_container_low -> surface_container ->
   surface_container_high -> surface_container_highest) rather than heavy
   blurry shadows.
2. **Concentric Geometry**: Match inner and outer corner radii mathematically
   (outer_radius = inner_radius + inset; e.g. 16 px card with 8 px inset wraps
   an 8 px inner thumbnail).
3. **Hairline Precision**: Use subtle 1 px borders at low contrast (15 to 20%
   alpha) to crisp up edges on OLED displays without creating noisy boxes.
4. **Typographic Discipline**:
   - Body copy 16 to 17 px; line-height 1.45 to 1.55; measure 45 to 65 chars.
   - Display headlines use text-wrap: balance; paragraphs use text-wrap: pretty.
   - Live counters plus balances plus timestamps and percentages always use
     font-variant-numeric: tabular-nums so digits never jitter horizontally.
5. **High Signal Density with Low Visual Noise**:
   - Limit each feed card to 1 visual anchor plus 1 clear headline and at most
     2 to 3 scannable metadata items.
   - Keep public surfaces in plain human English: zero internal architecture
     names plus zero cryptic telemetry strips and zero unsolicited technical
     spec lines below titles or cards.
6. **Daylight and Night Contrast**:
   - Body text >= 4.5:1 (>= 7:1 ideal for outdoor glare).
   - Icons plus focus rings plus input outlines and active states >= 3.0:1.
   - Desaturate primary accents slightly in dark mode so neon edges do not
     halate on OLED subpixels.

---

## 6. Inclusive Mobile Accessibility (WCAG 2.2 AA/AAA)

- **VoiceOver (iOS) and TalkBack (Android)**:
  - Use semantic HTML (header / main / nav / button / a / dialog) over
    clickable div tags.
  - Every icon-only button carries a descriptive aria-label describing the
    action ("Close filter sheet" or "Retry sync").
  - Announce dynamic toasts and inline errors via aria-live="polite" (reserve
    aria-live="assertive" strictly for critical security or payment blocks).
- **Dynamic Type / 200% Text Scaling**:
  - Express font sizes plus line heights and button heights in rem or
    min-height rather than fixed height: 40px boxes so scaling text to 200%
    wraps cleanly without clipping or overlapping.
  - Allow compact two-item horizontal bars to wrap into stacked rows cleanly at
    high font scales.
- **Colour Independence**:
  - Always pair semantic colour (green / amber / red) with a distinct icon AND
    plain text status word ("Synced" / "Pending" / "Failed").
- **Motion Safety**:
  - Honor prefers-reduced-motion: reduce by replacing springs plus slides and
    parallax with subtle 100 ms opacity fades.
  - Enforce the dynAEP-TA-P <= 3.0 Hz flash ceiling across all states.
