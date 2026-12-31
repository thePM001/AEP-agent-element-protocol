#!/usr/bin/env node
// @ts-check
/**
 * AEP 2.9 Mobile Frontend Deterministic Auditor (Collect-All Adjudication Lattice)
 *
 * Zero-dependency Node.js (>= 20) validator checking:
 *   G1: AEP 2.9 Structural Triad (aep-registry.yaml, aep-scene.json, aep-theme.yaml, z-bands)
 *   G2: Viewport & Safe-Area Contracts (viewport-fit=cover, 100dvh, safe-area-inset-bottom)
 *   G3: Thumb Ergonomics & Touch Targets (>= 44/48 px floor)
 *   G4: Mobile Forms & Keyboard UX (>= 16 px input font floor)
 *   G5: dynAEP-TA & dynAEP-TA-P Perceptual/Temporal Walls (<= 3 Hz flash, haptics, clock)
 *   G6: Mobile Rendering & CLS Stability (transition-all, heavy blur, img aspect ratio)
 *   G7: Visual Token & Copy Hygiene (palette hex, banned_terms, typographic dashes)
 *   G8: Accessibility Motion Safety (prefers-reduced-motion)
 *   G9: AEP 2.9 ASV Anti-Stub Checks (empty handlers, throw stubs)
 *   G10: Mobile Secret Storage Hygiene (localStorage token/secret leak)
 *
 * Exit codes:
 *   0 = zero CRITICAL or HIGH violations (ALLOW)
 *   1 = one or more CRITICAL or HIGH violations (DENY on miss)
 *   2 = invalid CLI usage
 */

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const CODE_EXTENSIONS = ['.tsx', '.jsx', '.ts', '.js', '.mjs', '.vue', '.svelte', '.html', '.css', '.scss'];
const SKIP_DIRS = new Set(['node_modules', '.next', 'dist', 'build', '.git', 'target', 'coverage', '.turbo']);

/** @type {Readonly<Record<string, { readonly min: number, readonly max: number }>>} */
const Z_BANDS = {
  SH: { min: 0, max: 9 },
  PN: { min: 10, max: 19 },
  NV: { min: 10, max: 19 },
  CP: { min: 20, max: 29 },
  FM: { min: 20, max: 29 },
  IC: { min: 20, max: 29 },
  CZ: { min: 30, max: 39 },
  CN: { min: 30, max: 39 },
  TB: { min: 40, max: 49 },
  WD: { min: 50, max: 59 },
  OV: { min: 60, max: 69 },
  MD: { min: 70, max: 79 },
  DD: { min: 70, max: 79 },
  TT: { min: 80, max: 89 },
};

/** @typedef {'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'} Severity */
/** @typedef {{ gate: string, severity: Severity, file: string, line: number, rule: string, message: string }} Finding */
/** @typedef {Record<string, unknown>} JsonRecord */

/**
 * @typedef {{
 *   aepVersion: string | null,
 *   xids: Set<string>,
 *   registryBindings: Array<{ xid: string, binding: string, line: number }>,
 *   paletteColors: Set<string>,
 *   componentStyles: Set<string>,
 *   bannedTerms: string[]
 * }} ParsedAepYaml
 */

/**
 * @typedef {{ ok: true, value: JsonRecord } | { ok: false, error: string }} SceneLoadResult
 */

/**
 * @param {unknown} v
 * @returns {v is JsonRecord}
 */
function isRecord(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/**
 * @param {string} content
 * @param {number} index
 * @returns {number}
 */
function lineOf(content, index) {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

/**
 * @param {string} line
 * @returns {boolean}
 */
function isCommentLine(line) {
  const t = line.trim();
  return t.startsWith('//') || t.startsWith('*') || t.startsWith('/*') || t.startsWith('<!--') || t.startsWith('#');
}

/**
 * @param {string} s
 * @returns {string}
 */
function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Recursively collect candidate frontend source files without following symlinks.
 * @param {string} root
 * @returns {string[]}
 */
function walkFiles(root) {
  /** @type {string[]} */
  const out = [];
  if (!fs.existsSync(root)) return out;
  const stat = fs.lstatSync(root);
  if (stat.isFile()) {
    if (CODE_EXTENSIONS.some((ext) => root.endsWith(ext))) out.push(root);
    return out;
  }
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      out.push(...walkFiles(path.join(root, entry.name)));
    } else if (entry.isFile() && CODE_EXTENSIONS.some((ext) => entry.name.endsWith(ext))) {
      out.push(path.join(root, entry.name));
    }
  }
  return out;
}

/**
 * Lightweight zero-dependency YAML reader for AEP 2.9 registry and theme files.
 * @param {string} filepath
 * @returns {ParsedAepYaml | null}
 */
function parseSimpleAepYaml(filepath) {
  if (!fs.existsSync(filepath)) return null;
  const raw = fs.readFileSync(filepath, 'utf8');
  const lines = raw.split(/\r?\n/);

  /** @type {string | null} */
  let aepVersion = null;
  /** @type {Set<string>} */
  const xids = new Set();
  /** @type {Array<{ xid: string, binding: string, line: number }>} */
  const registryBindings = [];
  /** @type {Set<string>} */
  const paletteColors = new Set();
  /** @type {Set<string>} */
  const componentStyles = new Set();
  /** @type {string[]} */
  const bannedTerms = [];

  let currentSection = '';
  let currentXid = '';

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i] ?? '';
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const indent = rawLine.length - rawLine.trimStart().length;

    if (indent === 0) {
      const verMatch = trimmed.match(/^aep_version:\s*["']?([^"'\s#]+)["']?/);
      if (verMatch && verMatch[1]) {
        aepVersion = verMatch[1];
        continue;
      }
      if (trimmed.startsWith('xid:')) {
        const key = trimmed.replace(/:\s*$/, '').trim();
        xids.add(key);
        currentXid = key;
        currentSection = 'xid';
        continue;
      }
      const secMatch = trimmed.match(/^([a-zA-Z0-9_]+):\s*(?:\[\])?\s*$/);
      if (secMatch && secMatch[1]) {
        currentSection = secMatch[1];
        currentXid = '';
        continue;
      }
      currentSection = '';
      currentXid = '';
      continue;
    }

    if (currentSection === 'xid' && currentXid) {
      const bindMatch = trimmed.match(/^skin_binding:\s*["']?([a-zA-Z0-9_-]+)["']?/);
      if (bindMatch && bindMatch[1]) {
        registryBindings.push({ xid: currentXid, binding: bindMatch[1], line: i + 1 });
      }
    } else if (currentSection === 'colours' || currentSection === 'colors') {
      const hexMatch = trimmed.match(/#[0-9a-fA-F]{6}\b/);
      if (hexMatch) paletteColors.add(hexMatch[0].toLowerCase());
    } else if (currentSection === 'component_styles' && indent === 2) {
      const styleMatch = trimmed.match(/^([a-zA-Z0-9_-]+):\s*$/);
      if (styleMatch && styleMatch[1]) componentStyles.add(styleMatch[1]);
    } else if (currentSection === 'banned_terms') {
      const itemMatch = trimmed.match(/^-\s*["']?([^"'\n#]+?)["']?\s*$/);
      const val = itemMatch?.[1]?.trim() ?? '';
      if (val.length > 0) bannedTerms.push(val);
    }
  }

  return { aepVersion, xids, registryBindings, paletteColors, componentStyles, bannedTerms };
}

/**
 * @param {string} filepath
 * @returns {SceneLoadResult | null}
 */
function loadSceneJson(filepath) {
  if (!fs.existsSync(filepath)) return null;
  try {
    /** @type {unknown} */
    const parsed = JSON.parse(fs.readFileSync(filepath, 'utf8'));
    if (!isRecord(parsed)) {
      return { ok: false, error: 'Root value of aep-scene.json must be a JSON object' };
    }
    return { ok: true, value: parsed };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export class MobileAepAuditor {
  /**
   * @param {string} srcDir
   * @param {string} configDir
   * @param {{ strictClock?: boolean }} [options]
   */
  constructor(srcDir, configDir, options = {}) {
    this.srcDir = srcDir;
    this.configDir = configDir;
    this.strictClock = Boolean(options.strictClock);
    /** @type {Finding[]} */
    this.findings = [];

    this.scenePath = path.join(configDir, 'aep-scene.json');
    this.registryPath = path.join(configDir, 'aep-registry.yaml');
    this.themePath = path.join(configDir, 'aep-theme.yaml');

    this.sceneResult = loadSceneJson(this.scenePath);
    /** @type {JsonRecord | null} */
    this.scene = this.sceneResult && this.sceneResult.ok ? this.sceneResult.value : null;
    this.registry = parseSimpleAepYaml(this.registryPath);
    this.theme = parseSimpleAepYaml(this.themePath);

    /** @type {Set<string>} */
    this.sceneXids = new Set();
    const rawElements = this.scene ? this.scene.elements : undefined;
    if (Array.isArray(rawElements)) {
      for (const el of rawElements) {
        if (isRecord(el) && typeof el.id === 'string') {
          this.sceneXids.add(el.id);
        }
      }
    }
  }

  /**
   * @param {string} gate
   * @param {Severity} severity
   * @param {string} file
   * @param {number} line
   * @param {string} rule
   * @param {string} message
   */
  add(gate, severity, file, line, rule, message) {
    this.findings.push({ gate, severity, file, line, rule, message });
  }

  checkAepTriad() {
    if (this.sceneResult && !this.sceneResult.ok) {
      this.add('G1', 'CRITICAL', 'aep-scene.json', 1, 'SCENE_PARSE_ERROR',
        `Invalid JSON in aep-scene.json: ${this.sceneResult.error}`);
      return;
    }

    const sceneVer = this.scene && typeof this.scene.aep_version === 'string' ? this.scene.aep_version : null;
    const regVer = this.registry?.aepVersion ?? null;
    const themeVer = this.theme?.aepVersion ?? null;

    if (sceneVer && regVer && sceneVer !== regVer) {
      this.add('G1', 'HIGH', 'aep-registry.yaml', 1, 'AEP_VERSION_MISMATCH',
        `Version mismatch: aep-scene.json is ${sceneVer} while aep-registry.yaml is ${regVer}`);
    }
    if (sceneVer && themeVer && sceneVer !== themeVer) {
      this.add('G1', 'HIGH', 'aep-theme.yaml', 1, 'AEP_VERSION_MISMATCH',
        `Version mismatch: aep-scene.json is ${sceneVer} while aep-theme.yaml is ${themeVer}`);
    }

    const elements = this.scene && Array.isArray(this.scene.elements) ? this.scene.elements : null;
    if (this.registry && elements) {
      for (const xid of this.registry.xids) {
        if (!this.sceneXids.has(xid)) {
          this.add('G1', 'HIGH', 'aep-registry.yaml', 1, 'REGISTRY_NOT_IN_SCENE',
            `${xid} exists in aep-registry.yaml without a matching node in aep-scene.json`);
        }
      }
      for (const xid of this.sceneXids) {
        if (!this.registry.xids.has(xid)) {
          this.add('G1', 'HIGH', 'aep-scene.json', 1, 'SCENE_NOT_IN_REGISTRY',
            `${xid} exists in aep-scene.json without a matching entry in aep-registry.yaml`);
        }
      }
    }

    if (this.registry && this.theme && this.theme.componentStyles.size > 0) {
      for (const { xid, binding, line } of this.registry.registryBindings) {
        if (!this.theme.componentStyles.has(binding)) {
          this.add('G1', 'HIGH', 'aep-registry.yaml', line, 'SKIN_BINDING_MISSING',
            `${xid} references skin_binding "${binding}" missing from aep-theme.yaml component_styles`);
        }
      }
    }

    if (elements) {
      let maxContentZ = -Infinity;
      let minModalZ = Infinity;
      let maxModalZ = -Infinity;
      let minToastZ = Infinity;

      for (const el of elements) {
        if (!isRecord(el)) continue;
        const id = typeof el.id === 'string' ? el.id : 'unknown';
        if (typeof el.parent === 'string' && !this.sceneXids.has(el.parent)) {
          this.add('G1', 'CRITICAL', 'aep-scene.json', 1, 'ORPHAN_ELEMENT',
            `Scene element ${id} references missing parent ${el.parent}`);
        }
        const prefix = typeof el.scene_prefix === 'string'
          ? el.scene_prefix.toUpperCase()
          : (typeof el.id === 'string' && /^[A-Z]{2}/.test(el.id) ? el.id.slice(0, 2) : '');
        const z = typeof el.z === 'number' ? el.z : null;

        const band = prefix && Object.prototype.hasOwnProperty.call(Z_BANDS, prefix) ? Z_BANDS[prefix] : undefined;
        if (band && z !== null) {
          if (z < band.min || z > band.max) {
            this.add('G1', 'HIGH', 'aep-scene.json', 1, 'Z_BAND_VIOLATION',
              `${id} (${prefix}) has z=${String(z)}, outside AEP band [${String(band.min)}..${String(band.max)}]`);
          }
          if (prefix === 'CZ' || prefix === 'CN') maxContentZ = Math.max(maxContentZ, z);
          if (prefix === 'MD' || prefix === 'DD') {
            minModalZ = Math.min(minModalZ, z);
            maxModalZ = Math.max(maxModalZ, z);
          }
          if (prefix === 'TT') minToastZ = Math.min(minToastZ, z);
        }
      }

      if (minModalZ <= maxContentZ) {
        this.add('G1', 'CRITICAL', 'aep-scene.json', 1, 'Z_ORDER_MODAL_BELOW_CONTENT',
          `Bottom sheet/modal z (${String(minModalZ)}) must render above content z (${String(maxContentZ)})`);
      }
      if (minToastZ <= maxModalZ) {
        this.add('G1', 'CRITICAL', 'aep-scene.json', 1, 'Z_ORDER_TOAST_BELOW_MODAL',
          `Toast/tooltip z (${String(minToastZ)}) must render above modal z (${String(maxModalZ)})`);
      }
    }
  }

  /**
   * @param {string} relPath
   * @param {string} content
   */
  checkSourceFile(relPath, content) {
    const lines = content.split(/\r?\n/);
    const ext = path.extname(relPath).toLowerCase();
    const isCss = ext === '.css' || ext === '.scss';
    const isTest = /\.(test|spec)\.[jt]sx?$/.test(relPath);

    // G1: data-aep-id cross-check
    if (this.registry || this.scene) {
      const aepIdRe = /data-aep-id\s*=\s*["'{]+([^"'}]+)["'}]/g;
      let m;
      while ((m = aepIdRe.exec(content)) !== null) {
        const xid = (m[1] ?? '').trim();
        const ln = lineOf(content, m.index);
        if (this.registry && this.registry.xids.size > 0 && !this.registry.xids.has(xid)) {
          this.add('G1', 'CRITICAL', relPath, ln, 'ELEMENT_NOT_REGISTERED',
            `data-aep-id="${xid}" missing from aep-registry.yaml`);
        }
        if (this.sceneXids.size > 0 && !this.sceneXids.has(xid)) {
          this.add('G1', 'HIGH', relPath, ln, 'ELEMENT_NOT_IN_SCENE',
            `data-aep-id="${xid}" missing from aep-scene.json`);
        }
      }
    }

    // G2: Viewport zoom block & viewport-fit=cover
    const metaViewportRe = /<meta[^>]*name=["']viewport["'][^>]*>/gi;
    let mv;
    while ((mv = metaViewportRe.exec(content)) !== null) {
      const tag = mv[0];
      const ln = lineOf(content, mv.index);
      if (/user-scalable\s*=\s*(no|0)/i.test(tag) || /maximum-scale\s*=\s*1(\.0+)?\b/i.test(tag)) {
        this.add('G2', 'CRITICAL', relPath, ln, 'VIEWPORT_ZOOM_BLOCKED',
          'Viewport meta blocks pinch-to-zoom (user-scalable=no or maximum-scale=1); remove to satisfy WCAG 2.2');
      }
      if (!/viewport-fit\s*=\s*cover/i.test(tag)) {
        this.add('G2', 'MEDIUM', relPath, ln, 'VIEWPORT_MISSING_COVER',
          'Viewport meta omits viewport-fit=cover needed for edge-to-edge safe-area insets');
      }
    }

    // G2: Bare 100vh / h-screen without dvh/svh fallback
    const hasDynamicVh = /100[ds]vh|h-\[100[ds]vh\]|min-h-\[100[ds]vh\]|h-dvh|min-h-dvh|h-svh|min-h-svh/.test(content);
    if (!hasDynamicVh) {
      const vhRe = /\b(?:min-h-screen|h-screen|100vh)\b/g;
      let vm;
      while ((vm = vhRe.exec(content)) !== null) {
        const ln = lineOf(content, vm.index);
        if (isCommentLine(lines[ln - 1] ?? '')) continue;
        this.add('G2', 'HIGH', relPath, ln, 'BARE_100VH',
          `Found "${vm[0]}" without dynamic viewport fallback (100dvh / h-dvh / 100svh); mobile browser bars clip fixed content`);
      }
    }

    // G2: Fixed bottom elements without safe-area-inset-bottom
    const hasSafeBottom = /safe-area-inset-bottom|pb-safe/.test(content);
    if (!hasSafeBottom) {
      const fixedBottomRe = /(?:fixed[^"'`\n]{0,80}\bbottom-0\b|position:\s*fixed[^;{}]{0,80}bottom:\s*0\b)/g;
      let fb;
      while ((fb = fixedBottomRe.exec(content)) !== null) {
        const ln = lineOf(content, fb.index);
        if (isCommentLine(lines[ln - 1] ?? '')) continue;
        this.add('G2', 'HIGH', relPath, ln, 'FIXED_BOTTOM_NO_SAFE_AREA',
          'Fixed bottom element omits env(safe-area-inset-bottom); overlaps iOS/Android home indicator');
      }
    }

    // G3: Undersized touch targets on interactive elements
    const interactiveTagRe = /<(?:button|a)\b[^>]*>|role=["']button["'][^>]*>/gi;
    let it;
    while ((it = interactiveTagRe.exec(content)) !== null) {
      const snippet = it[0];
      const ln = lineOf(content, it.index);
      const lineText = lines[ln - 1] ?? '';
      if (lineText.includes('aep-hit-slop') || snippet.includes('after:-inset')) continue;
      if (/\bmin-(?:w|h)-(?:11|12|\[4[4-9]px\]|\[[5-9]\dpx\])/.test(snippet)) continue;
      const smallTw = snippet.match(/\b(?:w|h)-(?:5|6|7|8|9)\b/);
      const smallPx = snippet.match(/(?:width|height)\s*:\s*['"]?(1[6-9]|2\d|3\d)px/);
      const foundSize = smallTw?.[0] ?? smallPx?.[0];
      if (foundSize) {
        this.add('G3', 'HIGH', relPath, ln, 'UNDERSIZED_TOUCH_TARGET',
          `Interactive control uses small size (${foundSize}) without >= 44/48 px touch target floor or hit-slop`);
      }
    }

    // G4: Form inputs with font-size < 16px (causes iOS Safari auto-zoom)
    const inputTagRe = /<(?:input|textarea|select)\b[^>]*>/gi;
    let inp;
    while ((inp = inputTagRe.exec(content)) !== null) {
      const snippet = inp[0];
      if (/type=["'](?:hidden|checkbox|radio|range|color|file)["']/i.test(snippet)) continue;
      const ln = lineOf(content, inp.index);
      const smallFont = snippet.match(/\b(?:text-xs|text-sm|text-\[(?:1[0-5]|[89])px\])\b/)
        ?? snippet.match(/font-?size\s*[:=]\s*['"]?(?:1[0-5]|[89])px/i);
      if (smallFont) {
        this.add('G4', 'HIGH', relPath, ln, 'INPUT_AUTOZOOM_FONT',
          `Form control uses ${smallFont[0]} (< 16 px), triggering unwanted iOS Safari auto-zoom on focus`);
      }
    }

    // G5: dynAEP-TA-P seizure flash ceiling (> 3.0 Hz => repeating period < 333 ms)
    const infiniteAnimRe = /animation\s*:[^;\n]*\b(\d+(?:\.\d+)?)(ms|s)\b[^;\n]*\binfinite\b/gi;
    let fa;
    while ((fa = infiniteAnimRe.exec(content)) !== null) {
      const val = parseFloat(fa[1] ?? '0');
      const unit = (fa[2] ?? 'ms').toLowerCase();
      const ms = unit === 's' ? val * 1000 : val;
      if (ms > 0 && ms < 333) {
        const hz = (1000 / ms).toFixed(1);
        this.add('G5', 'CRITICAL', relPath, lineOf(content, fa.index), 'SEIZURE_FLASH_RATE',
          `Infinite animation period ${String(ms)} ms (${hz} Hz) exceeds dynAEP-TA-P & WCAG 2.2 ceiling of 3.0 Hz`);
      }
    }

    // G5: dynAEP-TA-P haptic duration & interval walls
    const vibRe = /navigator\.vibrate\(\s*(\[[^\]]+\]|\d+)\s*\)/g;
    let vb;
    while ((vb = vibRe.exec(content)) !== null) {
      const ln = lineOf(content, vb.index);
      const rawArg = (vb[1] ?? '').trim();
      const nums = rawArg.startsWith('[')
        ? rawArg.slice(1, -1).split(',').map((s) => Number(s.trim())).filter((n) => Number.isFinite(n))
        : [Number(rawArg)].filter((n) => Number.isFinite(n));
      for (let idx = 0; idx < nums.length; idx++) {
        const n = nums[idx];
        if (n === undefined) continue;
        const isPulse = idx % 2 === 0;
        if (isPulse && (n < 10 || n > 500)) {
          this.add('G5', 'HIGH', relPath, ln, 'HAPTIC_DURATION_OUT_OF_BOUNDS',
            `Haptic pulse ${String(n)} ms violates dynAEP-TA-P hard range [10..500 ms]`);
        } else if (!isPulse && n < 50) {
          this.add('G5', 'HIGH', relPath, ln, 'HAPTIC_INTERVAL_TOO_SHORT',
            `Haptic pause ${String(n)} ms violates dynAEP-TA-P hard floor >= 50 ms (>= 100 ms recommended)`);
        }
      }
    }

    // G5: Raw local clock usage in governed code
    if (!isTest && !isCss && (this.strictClock || this.scene)) {
      const clockRe = /\b(?:Date\.now\(\)|new\s+Date\(\s*\))/g;
      let cm;
      while ((cm = clockRe.exec(content)) !== null) {
        const ln = lineOf(content, cm.index);
        const lineText = lines[ln - 1] ?? '';
        if (isCommentLine(lineText) || lineText.includes('temporal:fallback')) continue;
        this.add('G5', 'MEDIUM', relPath, ln, 'LOCAL_CLOCK_USAGE',
          `${cm[0]} in governed code; use authoritative bridge/server time or annotate // temporal:fallback`);
      }
    }

    // G6: Non-composited transition: all
    const transAllRe = /\btransition-all\b|transition\s*:\s*all\b/g;
    let ta;
    while ((ta = transAllRe.exec(content)) !== null) {
      const ln = lineOf(content, ta.index);
      if (isCommentLine(lines[ln - 1] ?? '')) continue;
      this.add('G6', 'MEDIUM', relPath, ln, 'TRANSITION_ALL_HAZARD',
        `Found "${ta[0]}"; animate only GPU-composited transform and opacity on mobile`);
    }

    // G6: Excessive backdrop-filter blur (> 20px)
    const heavyBlurRe = /backdrop-filter\s*:\s*blur\((\d+)px\)|\bbackdrop-blur-(2xl|3xl)\b/g;
    let hb;
    while ((hb = heavyBlurRe.exec(content)) !== null) {
      const px = hb[1] ? parseInt(hb[1], 10) : 40;
      if (px > 20) {
        this.add('G6', 'MEDIUM', relPath, lineOf(content, hb.index), 'HEAVY_BACKDROP_BLUR',
          `Backdrop blur (${hb[0]}) exceeds mobile GPU comfort ceiling (<= 16 px)`);
      }
    }

    // G6: <img> without explicit dimensions or aspect-ratio (CLS hazard)
    const imgRe = /<img\b[^>]*>/gi;
    let im;
    while ((im = imgRe.exec(content)) !== null) {
      const tag = im[0];
      const hasDims = (/\bwidth\s*=/.test(tag) && /\bheight\s*=/.test(tag))
        || /\baspect-/.test(tag)
        || /aspectRatio|aspect-ratio/.test(tag)
        || /\bfill\b/.test(tag);
      if (!hasDims) {
        this.add('G6', 'MEDIUM', relPath, lineOf(content, im.index), 'IMG_MISSING_DIMENSIONS',
          '<img> omits width/height or aspect-ratio reservation, risking Cumulative Layout Shift (CLS)');
      }
    }

    // G7: Hardcoded hex colours outside AEP theme palette
    if (this.theme && this.theme.paletteColors.size > 0 && !relPath.includes('aep-theme')) {
      const hexRe = /#[0-9a-fA-F]{6}\b/g;
      let hx;
      while ((hx = hexRe.exec(content)) !== null) {
        const hex = hx[0].toLowerCase();
        const ln = lineOf(content, hx.index);
        const lineText = lines[ln - 1] ?? '';
        if (isCommentLine(lineText) || /palette|PALETTE|theme/i.test(lineText)) continue;
        if (!this.theme.paletteColors.has(hex)) {
          this.add('G7', 'MEDIUM', relPath, ln, 'HARDCODED_COLOR',
            `Colour ${hex} is absent from aep-theme.yaml colours; bind a semantic theme token`);
        }
      }
    }

    // G7: Banned terms in UI strings
    if (this.theme && this.theme.bannedTerms.length > 0 && !isTest) {
      for (const term of this.theme.bannedTerms) {
        const termRe = new RegExp(`['"]([^'"]*(?<!\\w)${escapeRegExp(term)}(?!\\w)[^'"]*)['"]`, 'gi');
        let tm;
        while ((tm = termRe.exec(content)) !== null) {
          const ln = lineOf(content, tm.index);
          const lineText = lines[ln - 1] ?? '';
          if (isCommentLine(lineText) || lineText.includes('data-aep-id')) continue;
          this.add('G7', 'HIGH', relPath, ln, 'BANNED_TERM_IN_UI',
            `Banned term "${term}" appears in user-facing string literal`);
        }
      }
    }

    // G7: Typographic dashes (U+2014 em-dash, U+2013 en-dash)
    /** @type {ReadonlyArray<readonly [number, string]>} */
    const badDashes = [[0x2014, 'EM_DASH'], [0x2013, 'EN_DASH']];
    for (const [cp, code] of badDashes) {
      const ch = String.fromCodePoint(cp);
      let idx = content.indexOf(ch);
      while (idx !== -1) {
        this.add('G7', 'LOW', relPath, lineOf(content, idx), code,
          `Forbidden typographic dash U+${cp.toString(16).toUpperCase()} found; use ASCII hyphen -`);
        idx = content.indexOf(ch, idx + 1);
      }
    }

    // G8: CSS @keyframes without prefers-reduced-motion
    if (isCss && /@keyframes\b/.test(content) && !/prefers-reduced-motion/.test(content)) {
      const kfIdx = content.indexOf('@keyframes');
      this.add('G8', 'MEDIUM', relPath, lineOf(content, kfIdx), 'ANIMATION_NO_REDUCED_MOTION',
        'Stylesheet defines @keyframes without a prefers-reduced-motion guard');
    }

    // G9: AEP 2.9 ASV anti-stub checks
    if (!isTest && !isCss) {
      const emptyHandlerRe = /\bon(?:Click|Press|Submit|Change|Tap)\s*=\s*\{\s*\([^)]*\)\s*=>\s*\{\s*(?:\/\/[^\n]*)?\s*\}\s*\}/g;
      let eh;
      while ((eh = emptyHandlerRe.exec(content)) !== null) {
        this.add('G9', 'HIGH', relPath, lineOf(content, eh.index), 'ASV_EMPTY_HANDLER_STUB',
          'Empty no-op interactive handler violates AEP 2.9 Anti-Stub Protocol');
      }

      const throwStubRe = /throw\s+new\s+Error\(\s*['"][^'"]*(?:not implemented|TODO|stub|NYI)[^'"]*['"]\s*\)/gi;
      let ts;
      while ((ts = throwStubRe.exec(content)) !== null) {
        this.add('G9', 'CRITICAL', relPath, lineOf(content, ts.index), 'ASV_THROW_STUB',
          'Unimplemented throw stub found in frontend source (AEP 2.9 ASV hard violation)');
      }
    }

    // G10: Secret or auth token written to localStorage
    if (!isTest && !isCss) {
      const secretStorageRe = /localStorage\.setItem\(\s*['"][^'"]*(?:token|secret|password|api_?key|private_?key|jwt|session_?key)[^'"]*['"]/gi;
      let ss;
      while ((ss = secretStorageRe.exec(content)) !== null) {
        this.add('G10', 'CRITICAL', relPath, lineOf(content, ss.index), 'SECRET_IN_LOCALSTORAGE',
          'Sensitive credential stored in localStorage; use HttpOnly cookies, OS Keychain/Keystore or opaque capability handles');
      }
    }
  }

  run() {
    this.checkAepTriad();
    const files = walkFiles(this.srcDir);
    for (const fullPath of files) {
      const relPath = path.relative(process.cwd(), fullPath);
      const content = fs.readFileSync(fullPath, 'utf8');
      this.checkSourceFile(relPath, content);
    }
    return {
      filesScanned: files.length,
      aepTriadLoaded: {
        registry: Boolean(this.registry),
        scene: Boolean(this.scene),
        theme: Boolean(this.theme),
      },
      findings: this.findings,
    };
  }
}

/**
 * @param {string[]} args
 * @param {string} name
 * @returns {string | undefined}
 */
function readArg(args, name) {
  const prefix = `--${name}=`;
  const hit = args.find((a) => a.startsWith(prefix));
  return hit ? hit.slice(prefix.length) : undefined;
}

/**
 * @param {string[]} args
 * @returns {number}
 */
export function main(args) {
  if (args.includes('--help') || args.includes('-h')) {
    console.log('Usage: node aep-mobile-audit.mjs [--src=PATH] [--config=PATH] [--strict-clock] [--json]');
    return 0;
  }

  const srcDir = path.resolve(readArg(args, 'src') ?? '.');
  const configDir = path.resolve(readArg(args, 'config') ?? '.');
  const strictClock = args.includes('--strict-clock');
  const asJson = args.includes('--json');

  if (!fs.existsSync(srcDir)) {
    console.error(`Error: source path does not exist: ${srcDir}`);
    return 2;
  }

  const auditor = new MobileAepAuditor(srcDir, configDir, { strictClock });
  const result = auditor.run();

  const critical = result.findings.filter((f) => f.severity === 'CRITICAL').length;
  const high = result.findings.filter((f) => f.severity === 'HIGH').length;
  const medium = result.findings.filter((f) => f.severity === 'MEDIUM').length;
  const low = result.findings.filter((f) => f.severity === 'LOW').length;
  const verdict = critical > 0 || high > 0 ? 'DENY' : 'ALLOW';

  if (asJson) {
    console.log(JSON.stringify({
      verdict,
      summary: { filesScanned: result.filesScanned, critical, high, medium, low },
      aepTriadLoaded: result.aepTriadLoaded,
      findings: result.findings,
    }, null, 2));
    return verdict === 'ALLOW' ? 0 : 1;
  }

  console.log('AEP 2.9 Mobile Frontend Audit (Collect-All Adjudication Lattice)');
  console.log(`  Source:   ${srcDir}`);
  console.log(`  Config:   ${configDir}`);
  console.log(`  Files:    ${String(result.filesScanned)}`);
  console.log(`  Triad:    registry=${String(result.aepTriadLoaded.registry)} scene=${String(result.aepTriadLoaded.scene)} theme=${String(result.aepTriadLoaded.theme)}`);
  console.log('');

  if (result.findings.length === 0) {
    console.log('VERDICT: ALLOW (0 findings across Gates G1..G10)');
    return 0;
  }

  /** @type {ReadonlyArray<Severity>} */
  const severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
  for (const sev of severities) {
    const group = result.findings.filter((f) => f.severity === sev);
    if (group.length === 0) continue;
    console.log(`  ${sev} (${String(group.length)}):`);
    for (const f of group) {
      console.log(`    [${f.gate}:${f.rule}] ${f.file}:${String(f.line)} - ${f.message}`);
    }
    console.log('');
  }

  console.log(`VERDICT: ${verdict} (${String(critical)} CRITICAL, ${String(high)} HIGH, ${String(medium)} MEDIUM, ${String(low)} LOW)`);
  return verdict === 'ALLOW' ? 0 : 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
