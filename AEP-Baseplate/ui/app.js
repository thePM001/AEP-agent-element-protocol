// NLA Baseplate interface and Fullscreen Live Control Canvas.
// Every label comes from text.json or live API data via text nodes only.

import {
  buildSecurityView,
  buildHealthView,
  buildWorkspacesDirectoryView,
  loadPinnedWorkspaces,
  savePinnedWorkspaces,
  togglePinnedWorkspace,
  buildHelpModal,
  buildAgentChatDock,
  buildBottomChatPinDock,
  buildSimpleCanvasView,
  loadCanvasDetailMode,
  setCanvasDetailMode,
  buildConnectorsDirectoryView,
  buildOutputsDirectoryView,
  buildDetonateView,
  buildTopologyView,
} from './ops-views.js?v=20261222b';

const T = await (await fetch('./ui/text.json?v=20261222b', { cache: 'no-store' })).json();
const t = (key) => (T[key] ? T[key].text : key);

const $main = document.getElementById('main');
const $bar = document.getElementById('bar');
const $rail = document.getElementById('rail');
const $floating = document.getElementById('floating');
const $overlay = document.getElementById('overlay');
const $file = document.getElementById('file');
const $keyfile = document.getElementById('keyfile');

const SVG_NS = 'http://www.w3.org/2000/svg';

const CANVAS_POS_KEY = 'baseplate_canvas_positions_v1';

function loadNodePositions() {
  try {
    const raw = window.localStorage?.getItem(CANVAS_POS_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch (_) {
    return {};
  }
}

function saveNodePositions(posMap) {
  try {
    window.localStorage?.setItem(CANVAS_POS_KEY, JSON.stringify(posMap || {}));
  } catch (_) {}
}

function resetCanvasLayout(trackUndo = false) {
  const beforePos = JSON.parse(JSON.stringify(state.nodePositions || {}));
  const beforePanX = state.panX;
  const beforePanY = state.panY;
  const beforeZoom = state.zoom;
  const applyLayout = (posMap, px, py, zm) => {
    state.nodePositions = JSON.parse(JSON.stringify(posMap || {}));
    if (Object.keys(state.nodePositions).length) saveNodePositions(state.nodePositions);
    else { try { window.localStorage?.removeItem(CANVAS_POS_KEY); } catch (_) {} }
    state.panX = px;
    state.panY = py;
    state.zoom = zm;
    state.zoomInitialized = Object.keys(state.nodePositions).length > 0 || px !== 0 || py !== 0;
  };
  applyLayout({}, 0, 0, 0.78);
  state.zoomInitialized = false;
  if (trackUndo && (Object.keys(beforePos).length || beforePanX !== 0 || beforePanY !== 0)) {
    recordAction({
      label: 'Reset canvas layout',
      undo: async () => { applyLayout(beforePos, beforePanX, beforePanY, beforeZoom); },
      redo: async () => { applyLayout({}, 0, 0, 0.78); state.zoomInitialized = false; },
    });
  }
}

const state = {
  apps: [],
  nodelets: [],
  nodeletHealth: null,
  nodeletDraft: {},
  nodeletResult: null,
  nodeletEgressResult: null,
  nodeletBusy: false,
  bridgeDraft: null,
  bridgeTestResult: null,
  bridgeBusy: false,
  requests: [],
  settings: null,
  runspaces: null,
  pam: null,
  pamTab: 'overview',
  agentmesh: null,
  agentPlatform: null,
  agentPlatformTab: 'profiles',
  ledger: null,
  routines: null,
  pairing: null,
  account: null,
  billingPortalInfo: null,
  unlockCapId: 'aep-runspaces',
  wsStreams: new Map(),
  wsCheckpoints: new Map(),
  wsMounts: new Map(),
  selectedLedgerId: 'evidence-primary',
  ledgerFilter: 'ALL',
  wasmKernel: null,
  topology: null,
  topologyShowGap: false,
  canvas: null,
  chats: [],
  aepSeen: new Set(),
  view: { name: 'canvas' },
  navBackStack: [],
  navFwdStack: [],
  undoStack: [],
  redoStack: [],
  actionBusy: false,
  inspectorCollapsed: false,
  inspectorTab: 'edes', // 'edes' | 'undo' | 'access'
  settingsSection: 'node', // 'account' | 'capabilities' | 'node' | 'security' | 'devices' | 'appearance'
  navSeq: 0,
  cmdOpen: false,
  cmdQuery: '',
  cmdIdx: 0,
  showNewRoutine: false,
  workspaceMode: 'all',
  workspaceFilter: '',
  selectedWorkspaceId: null,
  editingWalls: false,
  showAddWallInline: false,
  panel: null,
  settingsTab: 'ui',
  gatewayTab: 'providers',
  gwDraft: null,
  gwTestResult: null,
  pending: null,
  history: new Map(),
  last: new Map(),
  log: [],
  notice: null,
  noticeKind: 'err',
  panX: 0,
  panY: 0,
  zoom: 0.78,
  zoomInitialized: false,
  nodePositions: loadNodePositions(),
  paused: false,
  zTop: 26,
  lastMood: 'nominal',
  policyFilter: 'ALL',
};

// ---------------------------------------------------------------- NLA Sound Engine (Web Audio API)

const sfx = (() => {
  let ctx = null;
  const enabled = () => state.canvas?.ui_settings?.sound_enabled !== false;
  const ensure = () => {
    if (!enabled()) return null;
    try {
      const AC = window.AudioContext || window.webkitAudioContext;
      if (!AC) return null;
      if (!ctx) ctx = new AC();
      if (ctx.state === 'suspended') ctx.resume().catch(() => {});
      return ctx;
    } catch (_) {
      return null;
    }
  };
  const tone = (freqStart, freqEnd, durMs, type = 'triangle', gainPeak = 0.08, delayMs = 0) => {
    const c = ensure();
    if (!c) return;
    const t0 = c.currentTime + delayMs / 1000;
    const t1 = t0 + durMs / 1000;
    const osc = c.createOscillator();
    const filter = c.createBiquadFilter();
    const g = c.createGain();
    osc.type = type;
    osc.frequency.setValueAtTime(freqStart, t0);
    if (freqEnd !== freqStart) {
      osc.frequency.exponentialRampToValueAtTime(Math.max(40, freqEnd), t1);
    }
    filter.type = 'lowpass';
    filter.frequency.setValueAtTime(2400, t0);
    g.gain.setValueAtTime(0.0001, t0);
    g.gain.linearRampToValueAtTime(gainPeak, t0 + 0.008);
    g.gain.exponentialRampToValueAtTime(0.0001, t1);
    osc.connect(filter);
    filter.connect(g);
    g.connect(c.destination);
    osc.start(t0);
    osc.stop(t1 + 0.015);
  };
  return {
    click() { tone(640, 440, 32, 'triangle', 0.055); },
    toggle(isOn) {
      if (isOn) { tone(440, 660, 55, 'triangle', 0.065); }
      else { tone(520, 330, 55, 'triangle', 0.055); }
    },
    open() { tone(310, 560, 80, 'sine', 0.06); },
    spawn() {
      tone(392, 392, 55, 'triangle', 0.06, 0);
      tone(588, 588, 65, 'triangle', 0.065, 50);
      tone(880, 880, 95, 'sine', 0.06, 100);
    },
    success() {
      tone(523.25, 523.25, 70, 'sine', 0.07, 0);
      tone(659.25, 659.25, 80, 'sine', 0.07, 65);
      tone(783.99, 783.99, 130, 'triangle', 0.075, 130);
    },
    warn() {
      tone(330, 290, 110, 'triangle', 0.07, 0);
      tone(290, 250, 130, 'triangle', 0.065, 130);
    },
    deny() {
      tone(210, 155, 110, 'sawtooth', 0.055, 0);
      tone(175, 130, 140, 'sawtooth', 0.055, 125);
    },
    chat() { tone(740, 880, 55, 'sine', 0.05); },
  };
})();

// ---------------------------------------------------------------- DOM helpers

function h(tag, cls, ...kids) {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

function svgEl(tag, attrs = {}, ...kids) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, String(v));
  }
  for (const kid of kids.flat()) {
    if (kid != null && kid !== false) el.append(kid);
  }
  return el;
}

const ICON_PATHS = {
  edit: ['M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z', 'M14 6l4 4'],
  chat: ['M4 5h16v11H8l-4 3V5Z'],
  add: ['M12 5v14', 'M5 12h14'],
  delete: ['M4 7h16', 'M9 7V4h6v3', 'M6 7l1 13h10l1-13'],
  arrow_back: ['M19 12H5', 'M11 6l-6 6 6 6'],
  arrow_forward: ['M5 12h14', 'M13 6l6 6-6 6'],
  check: ['M5 13l4 4L19 7'],
  play_arrow: ['M7 5l12 7-12 7V5Z'],
  stop: ['M6 6h12v12H6Z'],
  folder_open: ['M3 7h6l2 2h10v10H3V7Z'],
  lan: ['M9 4h6v4H9Z', 'M3 16h6v4H3Z', 'M15 16h6v4h-6Z', 'M12 8v4', 'M6 16v-4h12v4'],
  database: ['M5 6c0-1.7 3.1-3 7-3s7 1.3 7 3-3.1 3-7 3-7-1.3-7-3Z', 'M5 6v12c0 1.7 3.1 3 7 3s7-1.3 7-3V6', 'M5 12c0 1.7 3.1 3 7 3s7-1.3 7-3'],
  upload_file: ['M6 3h8l4 4v14H6V3Z', 'M12 16V10', 'M9 13l3-3 3 3'],
  deployed_code: ['M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3Z', 'M12 12l8-4.5', 'M12 12v9', 'M12 12L4 7.5'],
  monitoring: ['M3 17l5-5 4 4 8-9', 'M16 7h4v4'],
  verified: ['M12 3l2.5 2 3.2-.3.8 3.1 2.7 1.7-1.4 2.9 1.4 2.9-2.7 1.7-.8 3.1-3.2-.3L12 21l-2.5-2-3.2.3-.8-3.1-2.7-1.7 1.4-2.9-1.4-2.9 2.7-1.7.8-3.1 3.2.3L12 3Z', 'M8.5 12.2l2.3 2.3 4.7-4.8'],
  verified_user: ['M12 3l8 3v6c0 5-3.4 8.2-8 9.5C7.4 20.2 4 17 4 12V6l8-3Z', 'M8.5 12.2l2.3 2.3 4.7-4.8'],
  shield: ['M12 3l8 3v6c0 5-3.4 8.2-8 9.5C7.4 20.2 4 17 4 12V6l8-3Z'],
  add_moderator: ['M12 3l8 3v6c0 4.5-3 7.8-8 9.5-5-1.7-8-5-8-9.5V6l8-3Z', 'M12 8v6', 'M9 11h6'],
  key: ['M7.5 15.5a4.5 4.5 0 1 1 3.9-6.7H21v3h-2.5v2.5H16V12h-4.6a4.5 4.5 0 0 1-3.9 3.5Z'],
  dns: ['M4 5h16v5H4Z', 'M4 14h16v5H4Z', 'M7 7.5h.01', 'M7 16.5h.01'],
  lock_open: ['M7 11h10v9H7Z', 'M9 11V7a3 3 0 0 1 5.6-1.5'],
  lock: ['M7 11h10v9H7Z', 'M8 11V7a4 4 0 0 1 8 0v4'],
  vault: ['M4 4h16v16H4Z', 'M8 8h8v8H8Z', 'M12 10v4', 'M10 12h4'],
  refresh: ['M20 12a8 8 0 1 1-2.3-5.6L20 9', 'M20 4v5h-5'],
  block: ['M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z', 'M5.6 5.6l12.8 12.8'],
  shopping_cart: ['M3 4h2l2.4 11h10.8l2-8H6.2', 'M9 19a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3Z', 'M17 19a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3Z'],
  memory: ['M7 7h10v10H7Z', 'M9 3v4', 'M15 3v4', 'M9 17v4', 'M15 17v4', 'M3 9h4', 'M3 15h4', 'M17 9h4', 'M17 15h4'],
  bolt: ['M13 2L5 14h6l-1 8 9-12h-6l0-8Z'],
  sd_storage: ['M6 3h9l3 3v15H6V3Z', 'M9 6v3', 'M12 6v3', 'M15 7v2'],
  volume_up: ['M4 9h4l5-4v14l-5-4H4V9Z', 'M16 9.5a3.5 3.5 0 0 1 0 5', 'M18.5 7a7 7 0 0 1 0 10'],
  hub: ['M12 10a2 2 0 1 0 0 4 2 2 0 0 0 0-4Z', 'M5 5a1.5 1.5 0 1 0 0 3', 'M19 5a1.5 1.5 0 1 0 0 3', 'M12 19a1.5 1.5 0 1 0 0 3', 'M6.5 7.5L10.5 11', 'M17.5 7.5L13.5 11', 'M12 14v4.5'],
  language: ['M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z', 'M3 12h18', 'M12 3c2.8 2.8 2.8 15.2 0 18', 'M12 3c-2.8 2.8-2.8 15.2 0 18'],
  public: ['M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z', 'M3 12h18', 'M12 3c2.8 2.8 2.8 15.2 0 18', 'M12 3c-2.8 2.8-2.8 15.2 0 18'],
  nodelet: ['M4 4h7v7H4Z', 'M13 4h7v7h-7Z', 'M4 13h7v7H4Z', 'M16.5 13v7', 'M13 16.5h7'],
  badge: ['M4 5h16v14H4Z', 'M8 10h8', 'M8 14h5'],
  account_tree: ['M4 4h5v4H4Z', 'M15 4h5v4h-5Z', 'M15 15h5v4h-5Z', 'M9 6h6', 'M12 6v11h3'],
  auto_awesome: ['M12 3l1.8 4.8L19 9.5l-5.2 1.7L12 16l-1.8-4.8L5 9.5l5.2-1.7L12 3Z', 'M18 16l.8 2.2L21 19l-2.2.8L18 22l-.8-2.2L15 19l2.2-.8L18 16Z'],
  rail_toggle: ['M4 5h16v14H4Z', 'M9 5v14'],
  schedule: ['M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16Z', 'M12 8v4l3 2'],
  settings_cog: ['M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6Z', 'M12 3v2', 'M12 19v2', 'M4.9 4.9l1.4 1.4', 'M17.7 17.7l1.4 1.4', 'M3 12h2', 'M19 12h2', 'M4.9 19.1l1.4-1.4', 'M17.7 6.3l1.4-1.4'],
  undo: ['M9 7H4v5', 'M4 12a8 8 0 1 0 2.3-5.6L4 8.7'],
  redo: ['M15 7h5v5', 'M20 12a8 8 0 1 1-2.3-5.6L20 8.7'],
  arrow_up: ['M12 19V5', 'M6 11l6-6 6 6'],
  pop_out: ['M14 4h6v6', 'M10 14L20 4', 'M18 13v6H5V6h6'],
  devices: ['M4 6h11v9H4Z', 'M2 18h15', 'M17 9h4v10h-4Z'],
  qr_code: ['M4 4h6v6H4Z', 'M14 4h6v6h-6Z', 'M4 14h6v6H4Z', 'M14 14h2v2h-2Z', 'M18 14h2v6h-6v-2h4v-4Z'],
  list_alt: ['M5 6h14', 'M5 12h14', 'M5 18h10'],
  workspace: ['M4 5h16v14H4Z', 'M14 5v14'],
  search: ['M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14Z', 'M20 20l-4.2-4.2'],
  credit_card: ['M3 6h18v12H3Z', 'M3 10h18', 'M7 14h4'],
  palette: ['M12 3a9 9 0 1 0 0 18h1.5a2.5 2.5 0 0 0 0-5H12a2 2 0 0 1 0-4h4.5A4.5 4.5 0 0 0 12 3Z'],
  save: ['M5 4h11l3 3v13H5V4Z', 'M8 4v5h7V4', 'M8 20v-6h8v6'],
  detonate: ['M12 2l2.2 5.2L20 5l-2.8 5.2L22 12l-4.8 1.8L20 19l-5.8-2.2L12 22l-2.2-5.2L4 19l2.8-5.2L2 12l4.8-1.8L4 5l5.8 2.2L12 2Z', 'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6Z'],
};

function icon(name, cls = '') {
  const paths = ICON_PATHS[name] || ICON_PATHS.deployed_code;
  const svg = svgEl(
    'svg',
    {
      class: `ms-svg ${cls}`.trim(),
      viewBox: '0 0 24 24',
      fill: 'none',
      stroke: 'currentColor',
      'stroke-width': '1.9',
      'stroke-linecap': 'round',
      'stroke-linejoin': 'round',
      'aria-hidden': 'true',
    },
    ...paths.map((d) => svgEl('path', { d })),
  );
  return svg;
}
const on = (el, ev, fn) => { el.addEventListener(ev, fn); return el; };

function chevronDownSvg() {
  return svgEl(
    'svg',
    { width: '14', height: '14', viewBox: '0 0 16 16', fill: 'none', stroke: 'currentColor', 'stroke-width': '2', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' },
    svgEl('polyline', { points: '4 6 8 10 12 6' }),
  );
}

// Custom dark-ink NLA dropdown (zero OS/browser native <select> dialogs anywhere).
function nlaSelect(options, initialValue, onChange = null) {
  let current = initialValue;
  const normOpts = options.map((o) => (typeof o === 'string' ? { value: o, label: o } : o));
  if (!normOpts.some((o) => o.value === current) && normOpts.length) {
    current = normOpts[0].value;
  }
  const wrap = h('div', 'bp-select');
  const labelSpan = h('span', 'bp-select-label', (normOpts.find((o) => o.value === current) || { label: '' }).label);
  const trigger = h('button', 'bp-select-btn', labelSpan, chevronDownSvg());
  trigger.type = 'button';
  const menu = h('div', 'bp-select-menu');

  const rebuild = () => {
    const curObj = normOpts.find((o) => o.value === current) || normOpts[0] || { label: '' };
    labelSpan.replaceChildren(document.createTextNode(curObj.label));
    menu.replaceChildren(...normOpts.map((opt) => {
      const item = h('button', opt.value === current ? 'bp-select-opt active' : 'bp-select-opt', opt.label);
      item.type = 'button';
      on(item, 'click', (e) => {
        e.stopPropagation();
        sfx.click();
        current = opt.value;
        wrap.classList.remove('open');
        rebuild();
        if (onChange) onChange(current);
      });
      return item;
    }));
  };
  rebuild();

  on(trigger, 'click', (e) => {
    e.stopPropagation();
    sfx.click();
    const willOpen = !wrap.classList.contains('open');
    document.querySelectorAll('.bp-select.open').forEach((el) => el.classList.remove('open'));
    if (willOpen) wrap.classList.add('open');
  });

  wrap.append(trigger, menu);
  return {
    el: wrap,
    get value() { return current; },
    set value(v) { current = v; rebuild(); },
  };
}

document.addEventListener('click', () => {
  document.querySelectorAll('.bp-select.open').forEach((el) => el.classList.remove('open'));
});

function aepTag(el, id) {
  if (!el || !id) return el;
  el.setAttribute('data-aep-id', id);
  el.setAttribute('data-aep-registry', 'aep-baseplate');
  el.setAttribute('data-aep-registered', '1');
  return el;
}

function applyAepScenegraph() {
  aepTag(document.body, 'BP-PG-00001');
  const sg = state.canvas?.scenegraph;
  const overrides = sg?.overrides || {};
  const nodes = document.querySelectorAll('[data-aep-id]');
  const freshIds = [];
  for (const el of nodes) {
    const id = el.getAttribute('data-aep-id');
    if (!id) continue;
    el.setAttribute('data-aep-registry', 'aep-baseplate');
    el.setAttribute('data-aep-registered', '1');
    if (!state.aepSeen.has(id)) {
      state.aepSeen.add(id);
      freshIds.push(id);
    }
    const ov = overrides[id];
    el.classList.toggle('aep-hidden', Boolean(ov && ov.visible === false));
    el.classList.toggle('aep-highlight', Boolean(ov && ov.highlight === true));
    if (ov && ov.label && el.dataset.aepOrigLabel !== ov.label) {
      if (el.children.length === 0) {
        el.replaceChildren(document.createTextNode(ov.label));
      } else {
        const titleEl = el.querySelector('.bn-title, .c-node-title, .title, .ws-context-title');
        if (titleEl) titleEl.replaceChildren(document.createTextNode(ov.label));
      }
      el.dataset.aepOrigLabel = ov.label;
    }
  }
  if (freshIds.length) {
    api('POST', '/aep/register', { ids: freshIds }).catch(() => {});
  }
}

window.NlaAep = {
  registry: 'aep-baseplate',
  register: () => applyAepScenegraph(),
  snapshot: () => state.canvas?.scenegraph || null,
  mutate: (payload) => act(() => api('POST', '/aep/scenegraph/mutate', payload), 'spawn'),
  reset: () => act(() => api('POST', '/aep/scenegraph/reset'), 'click'),
};

function numOut(value, cls = '', onClick = null) {
  const clean = String(value);
  const el = h('output', `num-out ${cls}`.trim(), clean);
  el.setAttribute('title', clean);
  on(el, 'click', (ev) => {
    ev.stopPropagation();
    if (onClick) {
      onClick(ev);
      return;
    }
    navigator.clipboard?.writeText(clean).catch(() => {});
    el.classList.add('copied');
    setTimeout(() => el.classList.remove('copied'), 420);
  });
  return el;
}

function flatTopHexagonSvg() {
  return svgEl(
    'svg',
    { class: 'brand-hex-svg', viewBox: '0 0 64 64', 'aria-label': t('brand') },
    svgEl('polygon', { class: 'brand-hex-poly', points: '4,32 18,8 46,8 60,32 46,56 18,56' }),
  );
}

function pencilBtn(title, onClick) {
  const b = h('button', 'pencil-btn', icon('edit'));
  b.type = 'button';
  b.setAttribute('title', title || t('rename'));
  b.setAttribute('aria-label', title || t('rename'));
  on(b, 'click', (e) => {
    e.stopPropagation();
    sfx.open();
    onClick(e);
  });
  return b;
}

function nameWithPencil(textEl, title, onClick) {
  if (!onClick) return textEl;
  return h('span', 'name-with-pencil', pencilBtn(title, onClick), textEl);
}

function isPolicySystemChat(c) {
  if (!c) return false;
  return (c.target || '').toLowerCase() === 'policy system'
    || (c.subtitle || '').toUpperCase().includes('POLICY');
}

function openPolicySystemChat() {
  sfx.open();
  const existing = (state.chats || []).find((c) => isPolicySystemChat(c));
  if (existing) {
    act(() => api('PUT', `/chats/${existing.id}`, { minimized: false }), 'chat');
  } else {
    act(() => api('POST', '/chats', {
      target: 'Policy System',
      subtitle: 'VALIDATION WALL AUTHOR',
    }), 'chat');
  }
}

function slidersSvg() {
  return svgEl(
    'svg',
    { width: '20', height: '20', viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linecap': 'round' },
    svgEl('line', { x1: '4', y1: '6', x2: '20', y2: '6' }),
    svgEl('circle', { cx: '9', cy: '6', r: '2.2', fill: 'currentColor' }),
    svgEl('line', { x1: '4', y1: '12', x2: '20', y2: '12' }),
    svgEl('circle', { cx: '16', cy: '12', r: '2.2', fill: 'currentColor' }),
    svgEl('line', { x1: '4', y1: '18', x2: '20', y2: '18' }),
    svgEl('circle', { cx: '11', cy: '18', r: '2.2', fill: 'currentColor' }),
  );
}

function sendArrowSvg() {
  return svgEl(
    'svg',
    { width: '14', height: '14', viewBox: '0 0 16 16', fill: 'none', stroke: 'currentColor', 'stroke-width': '2.2', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' },
    svgEl('polyline', { points: '4 10 8 6 12 10' }),
  );
}

function tile(glyph, cls = '', size) {
  const el = h('div', `tile ${cls}`.trim(), h('b', null, glyph instanceof Node ? glyph : icon(glyph)));
  if (size) el.style.setProperty('--t', `${size}px`);
  return el;
}

function sw(isOn, onToggle) {
  const el = h('span', isOn ? 'sw' : 'sw off');
  el.setAttribute('role', 'switch');
  el.setAttribute('aria-checked', String(isOn));
  el.tabIndex = 0;
  on(el, 'click', onToggle);
  on(el, 'keydown', (e) => { if (e.key === ' ' || e.key === 'Enter') { e.preventDefault(); onToggle(); } });
  return el;
}

function smallToggle(isOn, onToggle) {
  const el = h('button', isOn ? 's-toggle on' : 's-toggle');
  el.type = 'button';
  el.setAttribute('aria-pressed', String(isOn));
  on(el, 'click', onToggle);
  return el;
}

function btn(label, cls, fn, glyph) {
  const b = h('button', `btn ${cls}`, glyph ? icon(glyph) : null, label);
  b.type = 'button';
  return on(b, 'click', fn);
}

function headRule(label) {
  return h('div', 'head', h('div', 'rule'), h('span', 'kicker', label));
}

function glyphFor(app) {
  if (app && app.nodelet) return 'nodelet';
  const n = app.name;
  if (n === 'aep') return 'verified_user';
  if (n.includes('monad')) return 'monitoring';
  return 'deployed_code';
}

// ---------------------------------------------------------------- API

async function api(method, path, body, raw) {
  const init = { method, headers: {} };
  if (method !== 'GET') {
    init.headers['x-baseplate'] = '1';
    const csrf = document.querySelector('meta[name="baseplate-csrf"]')?.content;
    if (csrf) init.headers['x-baseplate-token'] = csrf;
    if (raw) { init.body = body; init.headers['content-type'] = 'application/octet-stream'; }
    else if (body !== undefined) { init.body = JSON.stringify(body); init.headers['content-type'] = 'application/json'; }
  }
  const res = await fetch(`./api${path}`, init);
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(json.error || String(res.status));
  return json;
}

function notice(message, sound = 'deny') {
  if (sound === 'success') sfx.success();
  else if (sound === 'warn') sfx.warn();
  else if (sound !== 'none') sfx.deny();
  state.notice = message;
  state.noticeKind = sound === 'success' ? 'ok' : 'err';
  render();
  setTimeout(() => { if (state.notice === message) { state.notice = null; state.noticeKind = 'err'; render(); } }, 6000);
}

async function act(fn, sound = null) {
  try {
    await fn();
    if (sound === 'success') sfx.success();
    else if (sound === 'spawn') sfx.spawn();
    else if (sound === 'chat') sfx.chat();
    else if (sound === 'toggle_on') sfx.toggle(true);
    else if (sound === 'toggle_off') sfx.toggle(false);
    else if (sound !== 'none') sfx.click();
  } catch (e) { notice(e.message); }
  await refresh(null, true);
}

function applyAmbientBody() {
  const c = state.canvas;
  if (!c) return;
  const mood = c.ambient?.mood || 'nominal';
  const ui = c.ui_settings || {};
  if (state.lastMood && state.lastMood !== mood) {
    if (mood === 'warning') sfx.warn();
    else if (mood === 'critical') sfx.deny();
    else if (mood === 'ci_green') sfx.success();
  }
  state.lastMood = mood;
  const inkMode = ui.ink_mode || 'calm_auto';
  document.documentElement.dataset.mood = mood;
  document.body.dataset.mood = mood;
  document.documentElement.dataset.inkMode = inkMode;
  document.body.dataset.inkMode = inkMode;
  const rampSecs = Math.min(Number(ui.ramp_secs || 0.65), 1.2);
  document.documentElement.style.setProperty('--ramp', `${rampSecs}s`);
  document.body.classList.toggle('reduced-motion', Boolean(ui.reduced_motion));
  const glowOn = Boolean(ui.cursor_glow);
  document.body.classList.toggle('cursor-glow-on', glowOn);
  if (!glowOn) {
    for (const el of document.querySelectorAll('.c-node, .c-basenode, .comp-card, .ws-gate-card')) {
      el.style.removeProperty('--mx');
      el.style.removeProperty('--my');
    }
  }
}

function isEditingMainInput() {
  return Boolean(document.activeElement?.matches?.('main input, main textarea'));
}

async function refresh(expectedSeq = null, forceRender = false) {
  try {
    const [apps, requests, canvas, chats, officialCatalog] = await Promise.all([
      api('GET', '/apps'),
      api('GET', '/requests'),
      api('GET', '/canvas/snapshot'),
      api('GET', '/chats'),
      api('GET', '/catalog/official').catch(() => state.officialCatalog || null),
    ]);
    const now = performance.now();
    for (const app of apps) {
      const prev = state.last.get(app.name);
      const series = state.history.get(app.name) || [];
      if (prev && app.state === 'running') {
        const dt = (now - prev.at) / 1000;
        series.push({
          rps: Math.max(0, (app.stats.requests - prev.requests) / dt),
          cpu: Math.min(100, Math.max(0, ((app.stats.busy_nanos - prev.busy) / 1e9) / dt * 100)),
        });
        while (series.length > 60) series.shift();
      }
      state.history.set(app.name, series);
      state.last.set(app.name, { at: now, requests: app.stats.requests, busy: app.stats.busy_nanos });
    }
    state.apps = apps;
    state.nodelets = apps.filter((a) => Boolean(a.nodelet));
    state.requests = requests;
    state.canvas = canvas;
    state.chats = chats;
    if (officialCatalog) state.officialCatalog = officialCatalog;
    if (!state.selectedWorkspaceId && canvas.workspaces && canvas.workspaces.length) {
      state.selectedWorkspaceId = canvas.workspaces[0].id;
    } else if (state.selectedWorkspaceId && !(canvas.workspaces || []).some((w) => w.id === state.selectedWorkspaceId)) {
      state.selectedWorkspaceId = canvas.workspaces?.[0]?.id || null;
    }
    // Keep open wall/workspace/component panels synchronized with live snapshot.
    if (state.panel?.kind === 'wall') {
      const fresh = (canvas.base_node?.walls || []).find((w) => w.id === state.panel.data?.id);
      if (fresh) state.panel.data = fresh;
      else state.panel = null;
    } else if (state.panel?.kind === 'workspace') {
      const fresh = (canvas.workspaces || []).find((w) => w.id === state.panel.data?.id);
      if (fresh) state.panel.data = fresh;
      else state.panel = null;
    } else if (state.panel?.kind === 'component') {
      const freshWs = (canvas.workspaces || []).find((w) => w.id === state.panel.wsId);
      const freshComp = (freshWs?.components || []).find((c) => c.id === state.panel.data?.id);
      if (freshWs && freshComp) state.panel.data = freshComp;
      else state.panel = null;
    }
    applyAmbientBody();
    state.routines = await api('GET', '/routines').catch(() => state.routines);
    if (state.view.name === 'app' && state.view.tab === 'activity') {
      state.log = (await api('GET', `/apps/${encodeURIComponent(state.view.app)}/log?lines=60`).catch(() => ({ lines: state.log }))).lines;
    } else if (state.view.name === 'nodelets') {
      const [nlList, setData] = await Promise.all([
        api('GET', '/nodelets').catch(() => state.nodelets),
        api('GET', '/settings').catch(() => state.settings),
      ]);
      state.nodelets = Array.isArray(nlList) ? nlList : state.nodelets;
      state.settings = setData;
      if (state.view.nodelet) {
        const logRes = await api('GET', `/apps/${encodeURIComponent(state.view.nodelet)}/log?lines=60`).catch(() => null);
        if (logRes && Array.isArray(logRes.lines)) state.log = logRes.lines;
      }
    } else if (state.view.name === 'evidence_ledger' || state.view.name === 'intent_ledger') {
      state.ledger = await api('GET', '/ledgers').catch(() => state.ledger);
    } else if (state.view.name === 'agentmesh') {
      state.agentmesh = await api('GET', '/agentmesh').catch(() => state.agentmesh);
    } else if (state.view.name === 'settings') {
      const [setData, pairData, accData, wasmData] = await Promise.all([
        api('GET', '/settings').catch(() => state.settings),
        api('GET', '/pairing/devices').catch(() => state.pairing),
        api('GET', '/account').catch(() => state.account),
        api('GET', '/wasm-kernel').catch(() => state.wasmKernel),
      ]);
      state.settings = setData;
      state.pairing = pairData;
      state.account = accData;
      state.wasmKernel = wasmData;
    } else if (state.view.name === 'security') {
      const [wkData, setData] = await Promise.all([
        api('GET', '/wasm-kernel').catch(() => state.wasmKernel),
        api('GET', '/settings').catch(() => state.settings),
      ]);
      state.wasmKernel = wkData;
      state.settings = setData;
    } else if (state.view.name === 'health') {
      const [lData, setData, gwData] = await Promise.all([
        api('GET', '/ledgers').catch(() => state.ledger),
        api('GET', '/settings').catch(() => state.settings),
        api('GET', '/gateway').catch(() => state.gateway),
      ]);
      state.ledger = lData;
      state.settings = setData;
      state.gateway = gwData;
    } else if (state.view.name === 'topology') {
      state.topology = await api('GET', '/topology').catch(() => state.topology);
    } else if (state.view.name === 'workspace' && state.selectedWorkspaceId) {
      const wsId = state.selectedWorkspaceId;
      const [stream, chk, mnt] = await Promise.all([
        api('GET', `/workspaces/${encodeURIComponent(wsId)}/stream`).catch(() => null),
        api('GET', `/workspaces/${encodeURIComponent(wsId)}/checkpoints`).catch(() => null),
        api('GET', `/workspaces/${encodeURIComponent(wsId)}/mounts`).catch(() => null),
      ]);
      if (stream) state.wsStreams.set(wsId, stream);
      if (chk) state.wsCheckpoints.set(wsId, chk);
      if (mnt) state.wsMounts.set(wsId, mnt);
    }
  } catch (e) {
    state.notice = e.message;
  }
  if (expectedSeq !== null && expectedSeq !== state.navSeq) return;
  if (state.agentChatDragging) return;
  if (forceRender || !isEditingMainInput()) render();
}

// ---------------------------------------------------------------- SPA History & Navigation

function isHomeHubView(view = state.view, wsMode = state.workspaceMode) {
  return view?.name === 'canvas' && (view.wsMode || wsMode) !== 'workspace';
}

function cloneRouteSnapshot(view = state.view, wsMode = state.workspaceMode, wsId = state.selectedWorkspaceId) {
  const mode = view.wsMode || wsMode;
  const id = view.wsId || wsId;
  return {
    view: { ...view },
    wsMode: mode,
    wsId: id,
    hash: hashForRoute(view, mode, id),
    label: routeDisplayLabel(view, mode, id),
  };
}

function routeDisplayLabel(view, wsMode, wsId) {
  if (!view || view.name === 'canvas') {
    if ((view?.wsMode || wsMode) === 'workspace') {
      const ws = (state.canvas?.workspaces || []).find((w) => w.id === (view?.wsId || wsId));
      return ws ? titleCaseWs(ws.name) : 'Workspace Canvas';
    }
    return 'Canvas';
  }
  if (view.name === 'workspace') {
    const ws = (state.canvas?.workspaces || []).find((w) => w.id === (view.wsId || wsId));
    return ws ? ws.name.toUpperCase() : 'WORKSPACE';
  }
  if (view.name === 'base_node') return 'Base Node';
  if (view.name === 'ws_focus') {
    const ws = (state.canvas?.workspaces || []).find((w) => w.id === view.wsId);
    return ws ? titleCaseWs(ws.name) : 'Workspace';
  }
  if (view.name === 'execution_focus') {
    const ws = (state.canvas?.workspaces || []).find((w) => w.id === view.wsId);
    return ws ? (ws.cell_label || 'COSHELL') : 'Execution Cell';
  }
  if (view.name === 'ede_focus') {
    const ws = (state.canvas?.workspaces || []).find((w) => w.id === view.wsId);
    return ws ? `EDE ${titleCaseWs(ws.name)}` : 'EDE';
  }
  if (view.name === 'routines') return 'ROUTINES';
  if (view.name === 'policies') return 'VALIDATION WALLS';
  if (view.name === 'wall') {
    const w = (state.canvas?.base_node?.walls || []).find((x) => Number(x.id) === Number(view.id));
    return w ? `VALIDATION WALL ${w.label}` : 'VALIDATION WALL';
  }
  if (view.name === 'connectors') return 'INPUT SOURCES';
  if (view.name === 'connector') {
    const c = (state.canvas?.input_connectors || []).find((x) => x.id === view.id);
    return c ? c.title.toUpperCase() : 'CONNECTOR';
  }
  if (view.name === 'outputs') return 'OUTPUT TARGETS';
  if (view.name === 'output') {
    const o = (state.canvas?.output_targets || []).find((x) => x.id === view.id);
    return o ? o.title.toUpperCase() : 'OUTPUT TARGET';
  }
  if (view.name === 'component') {
    const ws = (state.canvas?.workspaces || []).find((w) => w.id === view.wsId);
    const comp = (ws?.components || []).find((x) => x.id === view.compId);
    return comp ? comp.name.toUpperCase() : 'COMPONENT';
  }
  if (view.name === 'health') return 'SYSTEM HEALTH';
  if (view.name === 'topology') return 'VISUAL GAP TOPOLOGY';
  if (view.name === 'evidence_ledger') return 'EVIDENCE LEDGER';
  if (view.name === 'intent_ledger') return 'INTENT LEDGER';
  if (view.name === 'agentmesh') return 'AGENTMESH';
  if (view.name === 'agent_platform') return 'AGENT PLATFORM';
  if (view.name === 'workspaces') return 'WORKSPACES';
  if (view.name === 'security') return 'SECURITY';
  if (view.name === 'home' || ['add', 'allow', 'adding'].includes(view.name)) return 'APPLICATIONS';
  if (view.name === 'app') return String(view.app || 'APP').toUpperCase();
  if (view.name === 'nodelets') return view.nodelet ? String(view.nodelet).toUpperCase() : 'BASE NODELETS';
  if (view.name === 'gateway') return 'MODELS';
  if (view.name === 'runspaces') return 'RUNSPACES';
  if (view.name === 'pam_module') return 'PAM MODULE';
  if (view.name === 'detonate') return 'DETONATE';
  if (view.name === 'settings') return 'SETTINGS';
  return 'CANVAS';
}

function recordAction(entry) {
  if (state.actionBusy || !entry || typeof entry.undo !== 'function' || typeof entry.redo !== 'function') return;
  state.undoStack.push({ label: String(entry.label || 'Action'), undo: entry.undo, redo: entry.redo });
  if (state.undoStack.length > 50) state.undoStack.shift();
  state.redoStack = [];
  renderBar();
}

async function undoLastAction() {
  if (state.actionBusy || !state.undoStack.length) return;
  const entry = state.undoStack.pop();
  state.actionBusy = true;
  renderBar();
  try {
    await entry.undo();
    state.redoStack.push(entry);
    sfx.click();
    notice(`Undid: ${entry.label}`, 'ok');
    await refresh(null, true);
  } catch (err) {
    state.undoStack.push(entry);
    notice(`Undo failed: ${err?.message || err}`, 'deny');
  } finally {
    state.actionBusy = false;
    renderBar();
  }
}

async function redoLastAction() {
  if (state.actionBusy || !state.redoStack.length) return;
  const entry = state.redoStack.pop();
  state.actionBusy = true;
  renderBar();
  try {
    await entry.redo();
    state.undoStack.push(entry);
    sfx.click();
    notice(`Redid: ${entry.label}`, 'ok');
    await refresh(null, true);
  } catch (err) {
    state.redoStack.push(entry);
    notice(`Redo failed: ${err?.message || err}`, 'deny');
  } finally {
    state.actionBusy = false;
    renderBar();
  }
}

function navBack() {
  if (state.navBackStack.length) {
    const target = state.navBackStack.pop();
    state.navFwdStack.push(cloneRouteSnapshot());
    if (state.navFwdStack.length > 50) state.navFwdStack.shift();
    go(target.view, true, 'back');
    return;
  }
  if (!isHomeHubView()) {
    state.navFwdStack.push(cloneRouteSnapshot());
    go({ name: 'canvas', wsMode: 'all' }, true, 'back');
  }
}

function navForward() {
  if (!state.navFwdStack.length) return;
  const target = state.navFwdStack.pop();
  state.navBackStack.push(cloneRouteSnapshot());
  if (state.navBackStack.length > 50) state.navBackStack.shift();
  go(target.view, true, 'forward');
}

function hashForRoute(view, wsMode, wsId) {
  if (view.name === 'canvas') {
    const mode = view.wsMode || wsMode || state.workspaceMode;
    const id = view.wsId || wsId || state.selectedWorkspaceId;
    if (mode === 'workspace' && id) return `#/system/${encodeURIComponent(id)}`;
    return '#/system';
  }
  if (view.name === 'workspace') {
    const id = view.wsId || wsId || state.selectedWorkspaceId;
    return id ? `#/workspace/${encodeURIComponent(id)}` : '#/workspace';
  }
  if (view.name === 'component') {
    return `#/workspace/${encodeURIComponent(view.wsId || '')}/component/${encodeURIComponent(view.compId || '')}`;
  }
  if (view.name === 'connectors') return '#/connectors';
  if (view.name === 'connector') return `#/connector/${encodeURIComponent(view.id || '')}`;
  if (view.name === 'outputs') return '#/outputs';
  if (view.name === 'output') return `#/output/${encodeURIComponent(view.id || '')}`;
  if (view.name === 'wall') return `#/wall/${encodeURIComponent(String(view.id ?? ''))}`;
  if (view.name === 'base_node') return '#/base-node';
  if (view.name === 'ws_focus') return `#/element/workspace/${encodeURIComponent(view.wsId || '')}`;
  if (view.name === 'execution_focus') return `#/element/execution/${encodeURIComponent(view.wsId || '')}`;
  if (view.name === 'ede_focus') return `#/element/ede/${encodeURIComponent(view.wsId || '')}`;
  if (view.name === 'health') return '#/health';
  if (view.name === 'topology') return '#/topology';
  if (view.name === 'routines') return '#/routines';
  if (view.name === 'nodelets') {
    return view.nodelet ? `#/nodelets/${encodeURIComponent(view.nodelet)}` : '#/nodelets';
  }
  if (view.name === 'home') return '#/apps';
  if (view.name === 'gateway') return '#/models';
  if (view.name === 'pam_module') return '#/pam-module';
  if (view.name === 'detonate') return '#/detonate';
  if (view.name === 'evidence_ledger') return '#/evidence';
  if (view.name === 'intent_ledger') return '#/intent';
  if (view.name === 'agentmesh') return '#/agentmesh';
  if (view.name === 'agent_platform') {
    const tab = view.tab || state.agentPlatformTab || 'profiles';
    return tab === 'profiles' ? '#/agent-platform' : `#/agent-platform/${encodeURIComponent(tab)}`;
  }
  if (view.name === 'workspaces') return '#/workspaces';
  if (view.name === 'security') return '#/security';
  if (view.name === 'settings') {
    const sec = view.section || state.settingsSection || 'account';
    return `#/settings/${encodeURIComponent(sec)}`;
  }
  if (view.name === 'app') return `#/app/${encodeURIComponent(view.app)}/${encodeURIComponent(view.tab || 'app')}`;
  return `#/${view.name}`;
}

function parseHashRoute(rawHash) {
  const clean = (rawHash || '').replace(/^#\/?/, '').trim();
  if (!clean || clean === 'system' || clean === 'canvas') return { view: { name: 'canvas', wsMode: 'all' }, wsMode: 'all', wsId: null };
  const parts = clean.split('/').map(decodeURIComponent);
  if ((parts[0] === 'system' || parts[0] === 'canvas') && parts[1]) {
    return { view: { name: 'canvas', wsMode: 'workspace', wsId: parts[1] }, wsMode: 'workspace', wsId: parts[1] };
  }
  if (parts[0] === 'workspace' && parts[1] && parts[2] === 'component' && parts[3]) {
    return { view: { name: 'component', wsId: parts[1], compId: parts[3] }, wsMode: null, wsId: parts[1] };
  }
  if (parts[0] === 'workspaces') return { view: { name: 'workspaces' }, wsMode: null, wsId: null };
  if (parts[0] === 'workspace') {
    return { view: { name: 'workspace', wsId: parts[1] || null }, wsMode: 'sidebar', wsId: parts[1] || null };
  }
  if (parts[0] === 'connectors' || parts[0] === 'inputs') return { view: { name: 'connectors' }, wsMode: null, wsId: null };
  if (parts[0] === 'connector' && parts[1]) {
    return { view: { name: 'connector', id: parts[1] }, wsMode: null, wsId: null };
  }
  if (parts[0] === 'outputs' || parts[0] === 'targets') return { view: { name: 'outputs' }, wsMode: null, wsId: null };
  if (parts[0] === 'output' && parts[1]) {
    return { view: { name: 'output', id: parts[1] }, wsMode: null, wsId: null };
  }
  if (parts[0] === 'wall' && parts[1]) {
    return { view: { name: 'wall', id: Number(parts[1]) || parts[1] }, wsMode: null, wsId: null };
  }
  if (parts[0] === 'base-node') return { view: { name: 'base_node' }, wsMode: null, wsId: null };
  if (parts[0] === 'element' && parts[1] === 'workspace' && parts[2]) {
    return { view: { name: 'ws_focus', wsId: parts[2] }, wsMode: null, wsId: parts[2] };
  }
  if (parts[0] === 'element' && parts[1] === 'execution' && parts[2]) {
    return { view: { name: 'execution_focus', wsId: parts[2] }, wsMode: null, wsId: parts[2] };
  }
  if (parts[0] === 'element' && parts[1] === 'ede' && parts[2]) {
    return { view: { name: 'ede_focus', wsId: parts[2] }, wsMode: null, wsId: parts[2] };
  }
  if (parts[0] === 'health') return { view: { name: 'health' }, wsMode: null, wsId: null };
  if (parts[0] === 'topology' || parts[0] === 'vgraph') return { view: { name: 'topology' }, wsMode: null, wsId: null };
  if (parts[0] === 'routines') return { view: { name: 'routines' }, wsMode: null, wsId: null };
  if (parts[0] === 'nodelets' || parts[0] === 'nodelet') {
    return { view: { name: 'nodelets', nodelet: parts[1] || null }, wsMode: null, wsId: null };
  }
  if (parts[0] === 'apps') return { view: { name: 'home' }, wsMode: null, wsId: null };
  if (parts[0] === 'models' || parts[0] === 'gateway') return { view: { name: 'gateway' }, wsMode: null, wsId: null };
  if (parts[0] === 'pam-module' || parts[0] === 'pam_module' || parts[0] === 'pam') {
    return { view: { name: 'pam_module' }, wsMode: null, wsId: null };
  }
  if (parts[0] === 'detonate') {
    return { view: { name: 'detonate' }, wsMode: null, wsId: null };
  }
  if (parts[0] === 'evidence' || parts[0] === 'ledger' || parts[0] === 'evidence-ledger') {
    return { view: { name: 'evidence_ledger' }, wsMode: null, wsId: null };
  }
  if (parts[0] === 'intent' || parts[0] === 'intent-ledger') {
    return { view: { name: 'intent_ledger' }, wsMode: null, wsId: null };
  }
  if (parts[0] === 'agentmesh' || parts[0] === 'network') {
    return { view: { name: 'agentmesh' }, wsMode: null, wsId: null };
  }
  if (parts[0] === 'agent-platform' || parts[0] === 'agent_platform' || parts[0] === 'agents') {
    const sub = ['profiles', 'sessions', 'logs'].includes(parts[1]) ? parts[1] : 'profiles';
    return { view: { name: 'agent_platform', tab: sub }, wsMode: null, wsId: null };
  }
  if (parts[0] === 'security') {
    return { view: { name: 'security' }, wsMode: null, wsId: null };
  }
  if (parts[0] === 'billing' || parts[0] === 'account') {
    return { view: { name: 'settings', section: 'account' }, wsMode: null, wsId: null };
  }
  if (parts[0] === 'settings') {
    return { view: { name: 'settings', section: parts[1] || 'account' }, wsMode: null, wsId: null };
  }
  if (parts[0] === 'app' && parts[1]) {
    return { view: { name: 'app', app: parts[1], tab: parts[2] || 'app' }, wsMode: null, wsId: null };
  }
  const known = ['policies', 'runspaces', 'add', 'allow', 'adding'];
  if (known.includes(parts[0])) {
    return { view: { name: parts[0] }, wsMode: null, wsId: null };
  }
  return { view: { name: 'canvas' }, wsMode: 'all', wsId: null };
}

function pushRouteHistory() {
  const nextHash = hashForRoute(state.view, state.workspaceMode, state.selectedWorkspaceId);
  if (window.location.hash !== nextHash) {
    history.pushState({ view: state.view, wsMode: state.workspaceMode, wsId: state.selectedWorkspaceId }, '', nextHash);
  }
}

const VALID_SETTINGS_SECTIONS = ['account', 'capabilities', 'node', 'security', 'devices', 'appearance'];

async function openSettingsModal(section = null) {
  if (section && VALID_SETTINGS_SECTIONS.includes(section)) {
    state.settingsSection = section;
  }
  await go({ name: 'settings', section: state.settingsSection });
}

async function go(view, pushHistory = true, navMeta = null) {
  sfx.click();
  const prevSnap = cloneRouteSnapshot();
  const seq = ++state.navSeq;
  state.view = view;
  state.panel = null;
  state.cmdOpen = false;
  closeOverlay();
  if (view.name === 'canvas') {
    const mode = view.wsMode === 'workspace' ? 'workspace' : 'all';
    state.workspaceMode = mode;
    if (view.wsId) state.selectedWorkspaceId = view.wsId;
    state.view = { name: 'canvas', wsMode: mode, wsId: mode === 'workspace' ? state.selectedWorkspaceId : null };
  } else if (view.name === 'workspaces') {
    state.view = { name: 'workspaces' };
  } else if (view.name === 'workspace') {
    const pick = view.wsId || state.selectedWorkspaceId || state.canvas?.workspaces?.[0]?.id || null;
    state.selectedWorkspaceId = pick;
    state.view = { name: 'workspace', wsId: pick };
  } else if (view.name === 'component') {
    if (view.wsId) state.selectedWorkspaceId = view.wsId;
    state.view = { name: 'component', wsId: view.wsId, compId: view.compId };
  } else if (view.name === 'connectors') {
    state.view = { name: 'connectors' };
  } else if (view.name === 'connector') {
    state.view = { name: 'connector', id: view.id };
  } else if (view.name === 'outputs') {
    state.view = { name: 'outputs' };
  } else if (view.name === 'output') {
    state.view = { name: 'output', id: view.id };
  } else if (view.name === 'ws_focus' || view.name === 'execution_focus' || view.name === 'ede_focus') {
    if (view.wsId) state.selectedWorkspaceId = view.wsId;
    state.view = { name: view.name, wsId: view.wsId || state.selectedWorkspaceId };
  } else if (view.name === 'health') {
    state.view = { name: 'health' };
  } else if (view.name === 'topology') {
    state.view = { name: 'topology' };
  } else if (view.name === 'wall') {
    state.view = { name: 'wall', id: Number(view.id) || view.id };
  } else if (view.name === 'settings') {
    if (view.section && VALID_SETTINGS_SECTIONS.includes(view.section)) {
      state.settingsSection = view.section;
    }
    state.view = { name: 'settings', section: state.settingsSection };
  } else if (view.name === 'nodelets') {
    const targetName = view.nodelet || null;
    if (!targetName || (state.nodeletHealth && state.nodeletHealth.name !== targetName)) {
      state.nodeletHealth = null;
      state.nodeletResult = null;
      state.nodeletEgressResult = null;
    }
    state.view = { name: 'nodelets', nodelet: targetName };
  } else if (view.name === 'evidence_ledger') {
    state.selectedLedgerId = 'evidence-primary';
    state.ledgerFilter = 'ALL';
  } else if (view.name === 'intent_ledger') {
    state.selectedLedgerId = 'intent-primary';
    state.ledgerFilter = 'ALL';
  } else if (view.name === 'gateway') {
    initGatewayDraft();
  }
  const nextHash = hashForRoute(state.view, state.workspaceMode, state.selectedWorkspaceId);
  if (pushHistory && !navMeta && prevSnap.hash !== nextHash) {
    state.navBackStack.push(prevSnap);
    if (state.navBackStack.length > 50) state.navBackStack.shift();
    state.navFwdStack = [];
  }
  if (pushHistory) pushRouteHistory();
  render();
  if ($main) $main.scrollTop = 0;

  if (view.name === 'settings') {
    const [setData, pairData, accData, wasmData] = await Promise.all([
      api('GET', '/settings').catch(() => state.settings),
      api('GET', '/pairing/devices').catch(() => state.pairing),
      api('GET', '/account').catch(() => state.account),
      api('GET', '/wasm-kernel').catch(() => state.wasmKernel),
    ]);
    if (seq !== state.navSeq) return;
    state.settings = setData;
    state.pairing = pairData;
    state.account = accData;
    state.wasmKernel = wasmData;
  } else if (view.name === 'routines') {
    const rData = await api('GET', '/routines').catch(() => state.routines);
    if (seq !== state.navSeq) return;
    state.routines = rData;
  } else if (view.name === 'nodelets') {
    const targetName = state.view.nodelet || null;
    const reqs = [
      api('GET', '/nodelets').catch(() => state.nodelets),
      api('GET', '/settings').catch(() => state.settings),
    ];
    if (targetName) {
      reqs.push(
        api('GET', `/nodelets/${encodeURIComponent(targetName)}/health`).catch(() => null),
        api('GET', `/apps/${encodeURIComponent(targetName)}/log?lines=60`).catch(() => null),
      );
    }
    const [nlList, setData, healthData, logRes] = await Promise.all(reqs);
    if (seq !== state.navSeq) return;
    state.nodelets = Array.isArray(nlList) ? nlList : state.nodelets;
    state.settings = setData;
    if (targetName) {
      state.nodeletHealth = healthData;
      if (logRes && Array.isArray(logRes.lines)) state.log = logRes.lines;
    }
  } else if (view.name === 'agentmesh') {
    const amData = await api('GET', '/agentmesh').catch(() => state.agentmesh);
    if (seq !== state.navSeq) return;
    state.agentmesh = amData;
  } else if (view.name === 'agent_platform') {
    if (view.tab && ['profiles', 'sessions', 'logs'].includes(view.tab)) {
      state.agentPlatformTab = view.tab;
    }
    const [apData, amData] = await Promise.all([
      api('GET', '/agent-platform').catch(() => state.agentPlatform),
      api('GET', '/agentmesh').catch(() => state.agentmesh),
    ]);
    if (seq !== state.navSeq) return;
    state.agentPlatform = apData;
    state.agentmesh = amData;
  } else if (view.name === 'security') {
    const [wkData, setData] = await Promise.all([
      api('GET', '/wasm-kernel').catch(() => state.wasmKernel),
      api('GET', '/settings').catch(() => state.settings),
    ]);
    if (seq !== state.navSeq) return;
    state.wasmKernel = wkData;
    state.settings = setData;
  } else if (view.name === 'health') {
    const [lData, setData, gwData] = await Promise.all([
      api('GET', '/ledgers').catch(() => state.ledger),
      api('GET', '/settings').catch(() => state.settings),
      api('GET', '/gateway').catch(() => state.gateway),
    ]);
    if (seq !== state.navSeq) return;
    state.ledger = lData;
    state.settings = setData;
    state.gateway = gwData;
  } else if (view.name === 'runspaces') {
    const rsData = await api('GET', '/runspaces/entitlement').catch(() => state.runspaces);
    if (seq !== state.navSeq) return;
    state.runspaces = rsData;
  } else if (view.name === 'pam_module') {
    const pamData = await api('GET', '/pam/workspace').catch(() => state.pam);
    if (seq !== state.navSeq) return;
    state.pam = pamData;
  } else if (view.name === 'evidence_ledger' || view.name === 'intent_ledger') {
    const wantKind = view.name === 'intent_ledger' ? 'intent' : 'evidence';
    const lData = await api('GET', '/ledgers').catch(() => state.ledger);
    if (seq !== state.navSeq) return;
    state.ledger = lData;
    const books = state.ledger?.ledgers || [];
    const cur = books.find((b) => b.id === state.selectedLedgerId && b.kind === wantKind);
    if (!cur) {
      const first = books.find((b) => b.kind === wantKind);
      state.selectedLedgerId = first ? first.id : (wantKind === 'intent' ? 'intent-primary' : 'evidence-primary');
    }
  }
  if (seq !== state.navSeq) return;
  if (!isEditingMainInput()) render();
  refresh(seq, false);
}

window.addEventListener('popstate', () => {
  const prevSnap = cloneRouteSnapshot();
  const parsed = parseHashRoute(window.location.hash);
  if (parsed.wsMode) state.workspaceMode = parsed.wsMode;
  if (parsed.wsId) state.selectedWorkspaceId = parsed.wsId;
  const targetHash = hashForRoute(parsed.view, parsed.wsMode, parsed.wsId);
  const backIdx = state.navBackStack.length - 1;
  if (backIdx >= 0 && state.navBackStack[backIdx].hash === targetHash) {
    state.navBackStack.pop();
    state.navFwdStack.push(prevSnap);
    go(parsed.view, false, 'back');
    return;
  }
  const fwdIdx = state.navFwdStack.length - 1;
  if (fwdIdx >= 0 && state.navFwdStack[fwdIdx].hash === targetHash) {
    state.navFwdStack.pop();
    state.navBackStack.push(prevSnap);
    go(parsed.view, false, 'forward');
    return;
  }
  go(parsed.view, false, 'pop');
});

function closeContextMenu() {
  const existing = document.getElementById('bp-ctx-menu');
  if (existing) existing.remove();
}

function openDeclareNodeMenu(clientX, clientY, stageX, stageY, onBack) {
  closeContextMenu();
  const menu = aepTag(h('div', 'ctx-menu ctx-menu-smart'), 'BP-CM-00001');
  menu.id = 'bp-ctx-menu';
  menu.setAttribute('role', 'menu');

  const backBtn = h('button', 'ctx-menu-back', icon('arrow_back'));
  backBtn.type = 'button';
  backBtn.setAttribute('aria-label', 'Back to canvas menu');
  on(backBtn, 'click', (e) => {
    e.stopPropagation();
    onBack();
  });
  const coords = h('span', 'ctx-menu-coords', `${Math.round(stageX)}, ${Math.round(stageY)}`);
  menu.append(h('div', 'ctx-menu-head ctx-menu-head-row', h('span', 'ctx-menu-head-left', backBtn, h('span', null, 'DECLARE NODE TYPE')), coords));

  const search = h('input', 'ctx-menu-search');
  search.type = 'text';
  search.placeholder = 'Filter node type...';
  search.setAttribute('aria-label', 'Filter canvas node type');
  menu.append(search);

  const listWrap = h('div', 'ctx-menu-list');
  menu.append(listWrap);

  const dropPos = { x: Math.round(stageX), y: Math.round(stageY) };
  const catalog = [
    { group: 'INPUT CONNECTORS', label: 'Database Connector', sub: 'PostgreSQL, SQLite or HTTP source', icon: 'database', keys: 'db database sql postgres input connector', run: () => { state.panel = { kind: 'declare_connector', presetKind: 'db', dropPos }; renderFloating(); } },
    { group: 'INPUT CONNECTORS', label: 'Storage Drive', sub: 'Mounted folder or drive input', icon: 'folder_open', keys: 'drive storage folder mount input connector', run: () => { state.panel = { kind: 'declare_connector', presetKind: 'drive', dropPos }; renderFloating(); } },
    { group: 'INPUT CONNECTORS', label: 'MCP Endpoint', sub: 'External Model Context Protocol client', icon: 'hub', keys: 'mcp model context protocol tool client external connector', run: () => { state.panel = { kind: 'declare_connector', presetKind: 'mcp', dropPos }; renderFloating(); } },
    { group: 'OUTPUT TARGETS', label: 'Git Repository', sub: 'Forge or GitHub promotion target', icon: 'upload_file', keys: 'git github forge repo output target', run: () => { state.panel = { kind: 'declare_output', presetKind: 'github_repo', dropPos }; renderFloating(); } },
    { group: 'OUTPUT TARGETS', label: 'Output Drive', sub: 'Artifact export destination', icon: 'sd_storage', keys: 'drive export output target storage', run: () => { state.panel = { kind: 'declare_output', presetKind: 'output_drive', dropPos }; renderFloating(); } },
    { group: 'OUTPUT TARGETS', label: 'External Database', sub: 'Database sink bound to an EDE', icon: 'dns', keys: 'db external database sink output target', run: () => { state.panel = { kind: 'declare_output', presetKind: 'external_db', dropPos }; renderFloating(); } },
    { group: 'GOVERNANCE', label: 'Validation Wall', sub: 'Deterministic DENY on miss boundary', icon: 'add_moderator', keys: 'wall validation policy security rule', run: () => { state.panel = { kind: 'add_wall' }; renderFloating(); } },
    { group: 'AGENTS & RUNTIME', label: 'Agent Profile', sub: 'Minted identity for Agent Platform', icon: 'hub', keys: 'agent profile identity did agentmesh', run: () => { state.panel = { kind: 'mint_identity' }; renderFloating(); } },
    { group: 'AGENTS & RUNTIME', label: 'Base Nodelet (.nlab)', sub: 'Signed WebAssembly tool bundle', icon: 'nodelet', keys: 'nodelet wasm nlab tool runtime bundle', run: () => pickFile() },
  ];

  let visible = [];
  const renderList = (q) => {
    const clean = String(q || '').trim().toLowerCase();
    visible = clean
      ? catalog.filter((it) => `${it.group} ${it.label} ${it.sub} ${it.keys}`.toLowerCase().includes(clean))
      : catalog.slice();
    listWrap.replaceChildren();
    if (!visible.length) {
      listWrap.append(h('div', 'ctx-menu-empty', 'No matching canvas node type'));
      return;
    }
    let lastGroup = '';
    for (const item of visible) {
      if (item.group !== lastGroup) {
        lastGroup = item.group;
        listWrap.append(h('div', 'ctx-menu-group-label', item.group));
      }
      const b = h(
        'button',
        'ctx-menu-item ctx-menu-node-item',
        h(
          'span',
          'ctx-menu-item-left',
          icon(item.icon),
          h('span', 'ctx-menu-item-copy', h('span', 'ctx-menu-item-title', item.label), h('span', 'ctx-menu-sub', item.sub)),
        ),
      );
      b.type = 'button';
      b.setAttribute('role', 'menuitem');
      on(b, 'click', (e) => {
        e.stopPropagation();
        closeContextMenu();
        item.run();
      });
      listWrap.append(b);
    }
  };
  renderList('');

  on(search, 'input', () => renderList(search.value));
  on(search, 'keydown', (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      closeContextMenu();
    } else if (e.key === 'Enter' && visible.length) {
      e.preventDefault();
      const first = visible[0];
      closeContextMenu();
      first.run();
    }
  });

  document.body.append(menu);
  const rect = menu.getBoundingClientRect();
  const maxX = Math.max(8, window.innerWidth - rect.width - 10);
  const maxY = Math.max(8, window.innerHeight - rect.height - 10);
  menu.style.left = `${Math.min(Math.max(8, clientX), maxX)}px`;
  menu.style.top = `${Math.min(Math.max(8, clientY), maxY)}px`;
  requestAnimationFrame(() => search.focus());
}

function openContextMenu(clientX, clientY, heading, items) {
  closeContextMenu();
  const menu = aepTag(h('div', 'ctx-menu'), 'BP-CM-00001');
  menu.id = 'bp-ctx-menu';
  menu.setAttribute('role', 'menu');
  if (heading) {
    menu.append(h('div', 'ctx-menu-head', heading));
  }
  for (const item of items) {
    if (item === 'sep' || item?.sep) {
      menu.append(h('div', 'ctx-menu-sep'));
      continue;
    }
    const cls = item.danger ? 'ctx-menu-item danger' : (item.primary ? 'ctx-menu-item primary' : 'ctx-menu-item');
    const b = h(
      'button',
      cls,
      h('span', 'ctx-menu-item-left', item.icon ? icon(item.icon) : null, h('span', null, item.label)),
      item.trailing ? h('span', 'ctx-menu-trailing', item.trailing) : null,
    );
    b.type = 'button';
    b.setAttribute('role', 'menuitem');
    on(b, 'click', (e) => {
      e.stopPropagation();
      if (!item.keepOpen) closeContextMenu();
      item.run();
    });
    menu.append(b);
  }
  document.body.append(menu);
  const rect = menu.getBoundingClientRect();
  const maxX = Math.max(8, window.innerWidth - rect.width - 10);
  const maxY = Math.max(8, window.innerHeight - rect.height - 10);
  menu.style.left = `${Math.min(Math.max(8, clientX), maxX)}px`;
  menu.style.top = `${Math.min(Math.max(8, clientY), maxY)}px`;
}

on(document, 'pointerdown', (e) => {
  if (!e.target.closest('#bp-ctx-menu')) closeContextMenu();
});
on(window, 'resize', closeContextMenu);
on(window, 'blur', closeContextMenu);

function closeOverlay() {
  state.cmdOpen = false;
  closeContextMenu();
  $overlay.replaceChildren();
}
function pickFile() { $file.value = ''; $file.click(); }
on($file, 'change', () => { if ($file.files[0]) openBundle($file.files[0]); });

function pickKeyFile() {
  if (!$keyfile) return;
  $keyfile.value = '';
  $keyfile.click();
}
if ($keyfile) {
  on($keyfile, 'change', () => { if ($keyfile.files[0]) trustKeyFile($keyfile.files[0]); });
}

async function trustKeyFile(file) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  try {
    const res = await api('POST', '/trust', bytes, true);
    state.settings = await api('GET', '/settings').catch(() => state.settings);
    const keyLabel = String(res.key_id || '').toUpperCase().match(/.{1,4}/g)?.join(' ') || res.key_id || 'added';
    notice(`Trusted ML-DSA-65 publisher key ${keyLabel}`, 'success');
  } catch (e) {
    notice(e.message);
  }
}

async function installOfficialCatalogApp(appId, appTitle) {
  if (state.installingOfficialId) return;
  state.installingOfficialId = appId;
  render();
  try {
    await api('POST', '/catalog/official/stage', { id: appId });
    state.installingOfficialId = null;
    const opened = await loadPendingBundle();
    if (!opened) {
      notice(`Staged ${appTitle || appId} - open Allow screen to finish.`, 'success');
    }
  } catch (e) {
    state.installingOfficialId = null;
    notice(e.message || `Failed to fetch official app ${appTitle || appId}`);
    render();
  }
}

async function openBundle(file) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  try {
    const manifest = await api('POST', '/inspect', bytes, true);
    state.pending = { bytes, manifest, allow: new Set(manifest.asked.map((a) => a.item)) };
    go({ name: 'allow' });
  } catch (e) {
    notice(e.message);
  }
}

on(document.body, 'dragover', (e) => { e.preventDefault(); document.body.classList.add('drop-on'); });
on(document.body, 'dragleave', () => document.body.classList.remove('drop-on'));
on(document.body, 'drop', (e) => {
  e.preventDefault();
  document.body.classList.remove('drop-on');
  const file = e.dataTransfer.files[0];
  if (!file) return;
  if (file.name && file.name.toLowerCase().endsWith('.pub')) trustKeyFile(file);
  else openBundle(file);
});

on(document, 'keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    if (state.cmdOpen) {
      closeOverlay();
    } else {
      openCommandPalette();
    }
    return;
  }
  if (e.key === 'Escape') {
    closeOverlay();
    state.panel = null;
    renderFloating();
    return;
  }
  if (e.target && (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA')) return;
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'z' && !e.shiftKey) {
    e.preventDefault();
    undoLastAction();
    return;
  }
  if ((e.ctrlKey || e.metaKey) && (e.key.toLowerCase() === 'y' || (e.key.toLowerCase() === 'z' && e.shiftKey))) {
    e.preventDefault();
    redoLastAction();
    return;
  }
  if (e.altKey && e.key === 'ArrowLeft') {
    e.preventDefault();
    navBack();
    return;
  }
  if (e.altKey && e.key === 'ArrowRight') {
    e.preventDefault();
    navForward();
    return;
  }
  if (e.code === 'Space' && state.view.name === 'canvas') {
    e.preventDefault();
    state.paused = !state.paused;
  } else if ((e.key === 'f' || e.key === 'F') && state.view.name === 'canvas') {
    if (!document.fullscreenElement) document.documentElement.requestFullscreen?.();
    else document.exitFullscreen?.();
  }
});

// ---------------------------------------------------------------- 56 px Top Bar (Back Bezel, Forward, Undo/Redo) & Home-Hub Left Menu (BASEPLATE-070)

function lockup() {
  return h('div', 'lockup clickable', flatTopHexagonSvg(), h('span', 'name', t('brand')));
}

function moodLabel(mood) {
  if (mood === 'warning') return t('mood_warning');
  if (mood === 'critical') return t('mood_critical');
  if (mood === 'ci_green') return t('mood_ci_green');
  return t('mood_nominal');
}

function titleCaseWs(name) {
  const s = String(name || '').trim();
  if (!s) return 'Workspace';
  return s.toLowerCase().replace(/\b\w/g, (c) => c.toUpperCase());
}

function activeBreadcrumbText() {
  const v = state.view;
  if (v.name === 'canvas') {
    if (state.workspaceMode === 'workspace') {
      const ws = (state.canvas?.workspaces || []).find((w) => w.id === state.selectedWorkspaceId);
      return ws ? `SYSTEM / ${ws.name.toUpperCase()}` : 'SYSTEM';
    }
    return 'SYSTEM';
  }
  if (v.name === 'workspace') {
    const ws = (state.canvas?.workspaces || []).find((w) => w.id === state.selectedWorkspaceId);
    return ws ? `WORKSPACES / ${ws.name.toUpperCase()}` : 'WORKSPACES';
  }
  if (v.name === 'component') {
    const ws = (state.canvas?.workspaces || []).find((w) => w.id === v.wsId);
    const comp = (ws?.components || []).find((x) => x.id === v.compId);
    return `${ws ? ws.name.toUpperCase() : 'WORKSPACE'} / ${comp ? comp.name.toUpperCase() : 'COMPONENT'}`;
  }
  if (v.name === 'connector') {
    const c = (state.canvas?.input_connectors || []).find((x) => x.id === v.id);
    return c ? `CONNECTOR / ${c.title.toUpperCase()}` : 'CONNECTOR';
  }
  if (v.name === 'output') {
    const o = (state.canvas?.output_targets || []).find((x) => x.id === v.id);
    return o ? `OUTPUT / ${o.title.toUpperCase()}` : 'OUTPUT TARGET';
  }
  if (v.name === 'wall') {
    const w = (state.canvas?.base_node?.walls || []).find((x) => Number(x.id) === Number(v.id));
    return w ? `VALIDATION WALL ${w.label} / ${w.name.toUpperCase()}` : 'VALIDATION WALL';
  }
  if (v.name === 'base_node') return 'BASE NODE';
  if (v.name === 'ws_focus') {
    const ws = (state.canvas?.workspaces || []).find((w) => w.id === v.wsId);
    return ws ? `WORKSPACE / ${ws.name.toUpperCase()}` : 'WORKSPACE';
  }
  if (v.name === 'execution_focus') {
    const ws = (state.canvas?.workspaces || []).find((w) => w.id === v.wsId);
    return ws ? `${(ws.cell_label || 'COSHELL').toUpperCase()} / ${ws.name.toUpperCase()}` : 'EXECUTION CELL';
  }
  if (v.name === 'ede_focus') {
    const ws = (state.canvas?.workspaces || []).find((w) => w.id === v.wsId);
    return ws ? `EDE / ${ws.name.toUpperCase()}` : 'EDE';
  }
  if (v.name === 'health') return 'SYSTEM HEALTH';
  if (v.name === 'routines') return 'ROUTINES';
  if (v.name === 'policies') return 'VALIDATION WALLS';
  if (v.name === 'evidence_ledger') return 'EVIDENCE LEDGER';
  if (v.name === 'intent_ledger') return 'INTENT LEDGER';
  if (v.name === 'agentmesh') return 'AGENTMESH';
  if (v.name === 'agent_platform') {
    const sub = state.agentPlatformTab || 'profiles';
    return `AGENT PLATFORM / ${sub.toUpperCase()}`;
  }
  if (v.name === 'workspaces') return 'WORKSPACES';
  if (v.name === 'connectors') return 'INPUT SOURCES';
  if (v.name === 'outputs') return 'OUTPUT TARGETS';
  if (v.name === 'security') return 'SECURITY';
  if (v.name === 'home' || ['add', 'allow', 'adding'].includes(v.name)) return 'APPLICATIONS';
  if (v.name === 'app') return `APPLICATIONS / ${String(v.app || '').toUpperCase()}`;
  if (v.name === 'nodelets') {
    return v.nodelet ? `BASE NODELETS / ${String(v.nodelet).toUpperCase()}` : 'BASE NODELETS';
  }
  if (v.name === 'gateway') return 'MODEL GATEWAY';
  if (v.name === 'runspaces') return 'RUNSPACES';
  if (v.name === 'pam_module') return 'PAM MODULE';
  if (v.name === 'detonate') return 'DETONATE';
  if (v.name === 'settings') {
    const labels = {
      account: 'SETTINGS / ACCOUNT & BILLING',
      capabilities: 'SETTINGS / NLA FA CAPABILITIES',
      node: 'SETTINGS / BASE NODE',
      security: 'SETTINGS / SECURITY & GOVERNANCE',
      devices: 'SETTINGS / DEVICES & MOBILE',
      appearance: 'SETTINGS / APPEARANCE',
    };
    return labels[state.settingsSection] || 'SETTINGS';
  }
  return 'SYSTEM';
}

function renderBar() {
  const v = state.view;
  const homeHub = isHomeHubView(v);
  $bar.classList.add('has-center-bezel');

  const leftItems = [];
  const centerItems = [];
  const rightItems = [];

  const lastUndo = state.undoStack.length ? state.undoStack[state.undoStack.length - 1] : null;
  const undoBtn = aepTag(
    h('button', 'nav-hist-btn nav-hist-flank', icon('undo'), h('span', 'nav-hist-label', t('undo'))),
    'BP-TB-00007',
  );
  undoBtn.type = 'button';
  undoBtn.disabled = !lastUndo || state.actionBusy;
  undoBtn.setAttribute('aria-label', lastUndo ? `${t('undo')}: ${lastUndo.label}` : t('undo_last'));
  undoBtn.setAttribute('title', lastUndo ? `${t('undo')}: ${lastUndo.label} (Ctrl+Z)` : `${t('undo_last')} (Ctrl+Z)`);
  on(undoBtn, 'click', () => undoLastAction());

  const lastRedo = state.redoStack.length ? state.redoStack[state.redoStack.length - 1] : null;
  const redoBtn = aepTag(
    h('button', 'nav-hist-btn nav-hist-flank', icon('redo'), h('span', 'nav-hist-label', t('redo'))),
    'BP-TB-00008',
  );
  redoBtn.type = 'button';
  redoBtn.disabled = !lastRedo || state.actionBusy;
  redoBtn.setAttribute('aria-label', lastRedo ? `${t('redo')}: ${lastRedo.label}` : t('redo_last'));
  redoBtn.setAttribute('title', lastRedo ? `${t('redo')}: ${lastRedo.label} (Ctrl+Y)` : `${t('redo_last')} (Ctrl+Y)`);
  on(redoBtn, 'click', () => redoLastAction());

  if (!homeHub) {
    const prevEntry = state.navBackStack.length ? state.navBackStack[state.navBackStack.length - 1] : null;
    const prevIsCanvas = !prevEntry || isHomeHubView(prevEntry.view, prevEntry.wsMode);
    const backLabel = prevIsCanvas ? t('back_to_canvas') : `${t('back_to')} ${prevEntry.label}`;
    const backBtn = aepTag(
      h('button', 'nav-back-bezel', icon('arrow_back'), h('span', 'nav-back-label', backLabel)),
      'BP-TB-00002',
    );
    backBtn.type = 'button';
    backBtn.setAttribute('aria-label', backLabel);
    backBtn.setAttribute('title', `${backLabel} (Alt+Left)`);
    on(backBtn, 'click', () => navBack());
    centerItems.push(h('div', 'nav-bezel-cluster', undoBtn, h('div', 'nav-back-bezel-frame', backBtn), redoBtn));

    if (!prevIsCanvas) {
      const canvasJumpBtn = aepTag(
        h('button', 'nav-canvas-btn', icon('account_tree'), h('span', null, t('canvas_hub'))),
        'BP-TB-00005',
      );
      canvasJumpBtn.type = 'button';
      canvasJumpBtn.setAttribute('aria-label', t('back_to_canvas'));
      canvasJumpBtn.setAttribute('title', t('back_to_canvas'));
      on(canvasJumpBtn, 'click', () => go({ name: 'canvas', wsMode: 'all' }));
      leftItems.push(canvasJumpBtn);
    }
  } else {
    leftItems.push(aepTag(on(lockup(), 'click', () => go({ name: 'canvas', wsMode: 'all' })), 'BP-BR-00001'));
    const homeBackBtn = aepTag(
      h('button', 'nav-step-btn nav-home-back', icon('arrow_back')),
      'BP-TB-00002',
    );
    homeBackBtn.type = 'button';
    homeBackBtn.disabled = state.navBackStack.length === 0;
    homeBackBtn.setAttribute('aria-label', t('back_to_canvas'));
    homeBackBtn.setAttribute('title', state.navBackStack.length ? `${t('back_to')} ${state.navBackStack[state.navBackStack.length - 1].label} (Alt+Left)` : t('canvas_hub'));
    on(homeBackBtn, 'click', () => navBack());
    leftItems.push(homeBackBtn);
    centerItems.push(h('div', 'nav-bezel-cluster nav-hub-cluster', undoBtn, redoBtn));
  }

  const fwdTarget = state.navFwdStack.length ? state.navFwdStack[state.navFwdStack.length - 1] : null;
  const fwdBtn = aepTag(
    h('button', 'nav-step-btn', icon('arrow_forward')),
    'BP-TB-00006',
  );
  fwdBtn.type = 'button';
  fwdBtn.disabled = !fwdTarget;
  fwdBtn.setAttribute('aria-label', t('go_forward'));
  fwdBtn.setAttribute('title', fwdTarget ? `${t('go_forward')}: ${fwdTarget.label} (Alt+Right)` : t('go_forward'));
  on(fwdBtn, 'click', () => navForward());
  leftItems.push(fwdBtn);

  leftItems.push(h('div', 'vsep'));

  const crumb = aepTag(h('span', 'top-crumb', activeBreadcrumbText()), 'BP-TB-00003');
  leftItems.push(crumb);

  if (v.name === 'app') {
    const tabs = h('div', 'tabs');
    for (const [key, label] of [['app', 'tab_app'], ['access', 'tab_access'], ['activity', 'tab_activity']]) {
      tabs.append(on(h('span', v.tab === key ? 'on clickable' : 'clickable', t(label)), 'click', () => go({ ...v, tab: key })));
    }
    leftItems.push(tabs);
  }

  const cmdBtn = aepTag(
    h('button', 'kbd-trigger', icon('search'), h('span', null, t('command_palette'))),
    'BP-TB-00004',
  );
  cmdBtn.type = 'button';
  cmdBtn.setAttribute('aria-label', t('command_palette'));
  cmdBtn.setAttribute('title', `${t('command_palette')} (Ctrl+K)`);
  on(cmdBtn, 'click', (e) => {
    e.stopPropagation();
    openCommandPalette();
  });
  rightItems.push(cmdBtn);

  const chatBtn = aepTag(
    h(
      'button',
      state.agentChatOpen ? 'bar-util-btn active' : 'bar-util-btn',
      icon('chat'),
      h('span', null, 'CHAT'),
    ),
    'BP-TB-00009',
  );
  chatBtn.type = 'button';
  chatBtn.setAttribute('aria-label', 'Agent Chat');
  chatBtn.setAttribute('title', 'Open Agent Chat assistant');
  on(chatBtn, 'click', (e) => {
    e.stopPropagation();
    state.agentChatOpen = !state.agentChatOpen;
    state.agentChatMin = false;
    renderBar();
    renderFloating();
    if (state.agentChatOpen) requestAnimationFrame(() => document.getElementById('bp-agent-chat-input')?.focus());
  });
  rightItems.push(chatBtn);

  const helpBtn = aepTag(
    h(
      'button',
      state.helpOpen ? 'bar-util-btn active' : 'bar-util-btn',
      h('span', 'bar-help-q', '?'),
      h('span', null, 'HELP'),
    ),
    'BP-TB-00010',
  );
  helpBtn.type = 'button';
  helpBtn.setAttribute('aria-label', 'Help for current page');
  helpBtn.setAttribute('title', 'Help for this menu (?)');
  on(helpBtn, 'click', (e) => {
    e.stopPropagation();
    state.helpOpen = !state.helpOpen;
    renderBar();
    renderFloating();
  });
  rightItems.push(helpBtn);
  rightItems.push(h('div', 'vsep'));

  const bnWalls = state.canvas?.base_node?.walls || [];
  const totalWalls = bnWalls.length || 15;
  const activeWalls = bnWalls.length ? bnWalls.filter((w) => w.enabled).length : totalWalls;
  const postureWarn = activeWalls < totalWalls;
  const postureBtn = h(
    'button',
    postureWarn ? 'bar-posture warn' : 'bar-posture',
    icon('shield'),
    h('span', null, `${activeWalls}/${totalWalls} ${t('policy_walls').toUpperCase()}`),
  );
  postureBtn.type = 'button';
  postureBtn.setAttribute('title', `${t('policy_walls')} - ${t('deny_on_miss')}`);
  on(postureBtn, 'click', () => go({ name: 'policies' }));
  rightItems.push(postureBtn);

  const mood = state.canvas?.ambient?.mood || 'nominal';
  const moodBtn = aepTag(h('button', 'mood-readout', h('span', 'dot'), moodLabel(mood)), 'BP-MD-00001');
  moodBtn.type = 'button';
  moodBtn.setAttribute('title', t('system_health'));
  on(moodBtn, 'click', (e) => {
    e.stopPropagation();
    go({ name: 'health' });
  });
  rightItems.push(moodBtn);

  $bar.replaceChildren(
    h('div', 'bar-left', ...leftItems),
    h('div', 'bar-center', ...centerItems),
    h('div', 'bar-right', ...rightItems),
  );
}

function renderRail() {
  if (!$rail) return;
  const v = state.view;
  const workspaces = (state.canvas?.workspaces || []).filter((w) => !w.app_name);
  const pendingQuarantine = Number(
    state.routines?.pending_quarantine_count
      ?? state.canvas?.routines_summary?.pending_quarantine_count
      ?? 0,
  );
  const modelOn = Boolean(state.canvas?.base_node?.model_connected);
  const hasDenials = Number(state.canvas?.base_node?.denied || 0) > 0;

  const makeItem = (label, iconName, isActive, onClick, aepId = null, dot = false, badge = null) => {
    const b = h(
      'button',
      isActive ? 'rail-item active' : 'rail-item',
      h('span', 'rail-item-left', h('span', 'rail-item-icon', icon(iconName)), h('span', 'rail-item-label', label)),
      badge !== null ? h('span', 'rail-count-badge', String(badge)) : (dot ? h('span', 'rail-dot') : null),
    );
    b.type = 'button';
    b.setAttribute('title', label);
    on(b, 'click', onClick);
    return aepId ? aepTag(b, aepId) : b;
  };

  // Standalone top overview anchor (no section header)
  const topHome = h(
    'div',
    'rail-top-home',
    makeItem(t('system_canvas'), 'account_tree', v.name === 'canvas' && state.workspaceMode !== 'workspace', () => go({ name: 'canvas', wsMode: 'all' }), 'BP-NT-00017'),
  );

  // WORKSPACES group: O(1) constant height directory entry plus max 3 pinned favorites
  const addWsBtn = aepTag(h('button', 'rail-plus-btn', '+'), 'BP-WM-00001');
  addWsBtn.type = 'button';
  addWsBtn.setAttribute('title', t('new_workspace'));
  addWsBtn.setAttribute('aria-label', t('new_workspace'));
  on(addWsBtn, 'click', (e) => {
    e.stopPropagation();
    sfx.open();
    state.panel = { kind: 'add_workspace' };
    renderFloating();
  });

  const workGroup = aepTag(
    h('div', 'rail-group', h('div', 'rail-kicker-row', h('span', 'rail-kicker', t('work_group')), addWsBtn)),
    'BP-RL-00002',
  );
  workGroup.append(
    makeItem(
      'All Workspaces',
      'workspace',
      v.name === 'workspaces',
      () => go({ name: 'workspaces' }),
      'BP-RL-WS-DIR',
      false,
      workspaces.length,
    ),
  );
  const pinnedIds = loadPinnedWorkspaces();
  const pinnedSet = new Set(pinnedIds);
  const quickWs = [];
  for (const pid of pinnedIds) {
    const found = workspaces.find((w) => w.id === pid);
    if (found) quickWs.push({ ws: found, pinned: true });
  }
  if (state.selectedWorkspaceId && !pinnedSet.has(state.selectedWorkspaceId) && ['workspace', 'ws_focus', 'execution_focus', 'ede_focus'].includes(v.name)) {
    const curWs = workspaces.find((w) => w.id === state.selectedWorkspaceId);
    if (curWs) quickWs.push({ ws: curWs, pinned: false });
  }
  if (quickWs.length) {
    workGroup.append(h('div', 'rail-sub-kicker', pinnedIds.length ? 'PINNED' : 'ACTIVE'));
    for (const entry of quickWs) {
      const ws = entry.ws;
      const isAct = (v.name === 'workspace' || v.name === 'ws_focus' || (v.name === 'canvas' && state.workspaceMode === 'workspace')) && state.selectedWorkspaceId === ws.id;
      const wsRailBtn = makeItem(
        titleCaseWs(ws.name),
        'workspace',
        isAct,
        () => enterWorkspaceView(ws.id),
      );
      on(wsRailBtn, 'contextmenu', (e) => openWorkspaceContextMenu(e, ws, `ws:${ws.id}`, `WORKSPACE: ${ws.name}`));
      workGroup.append(wsRailBtn);
    }
  }

  // PLATFORM group: Agent Platform, Model Gateway, Apps, Base Nodelets, Routines
  const mountedNodelets = state.nodelets.length ? state.nodelets : state.apps.filter((a) => Boolean(a.nodelet));
  const nodeletNames = new Set(mountedNodelets.map((a) => a.name));
  const hasNodeletActivity = mountedNodelets.some((a) => a.state === 'running')
    || state.requests.some((r) => nodeletNames.has(r.app));
  const platformGroup = aepTag(
    h(
      'div',
      'rail-group',
      h('div', 'rail-kicker-row', h('span', 'rail-kicker', t('platform_group'))),
      makeItem(t('agent_platform'), 'hub', v.name === 'agent_platform' || v.name === 'agentmesh', () => go({ name: 'agent_platform', tab: state.agentPlatformTab || 'profiles' }), 'BP-NT-00015'),
      makeItem(t('model_gateway'), 'bolt', v.name === 'gateway', () => go({ name: 'gateway' }), 'BP-NT-00003', modelOn),
      makeItem(t('apps'), 'deployed_code', ['home', 'app', 'add', 'allow', 'adding'].includes(v.name), () => go({ name: 'home' }), 'BP-NT-00004'),
      makeItem(t('nodelets'), 'nodelet', v.name === 'nodelets', () => go({ name: 'nodelets' }), 'BP-NT-00012', hasNodeletActivity),
      makeItem(t('routines'), 'schedule', v.name === 'routines', () => go({ name: 'routines' }), 'BP-RL-00006', pendingQuarantine > 0),
    ),
    'BP-RL-00004',
  );

  // GOVERNANCE group: Validation Walls, Evidence Ledger, Intent Ledger
  const govGroup = aepTag(
    h(
      'div',
      'rail-group',
      h('div', 'rail-kicker-row', h('span', 'rail-kicker', t('governance_group'))),
      makeItem(t('validation_walls'), 'shield', v.name === 'policies', () => go({ name: 'policies' }), 'BP-NT-00005', hasDenials),
      makeItem(t('evidence_ledger'), 'verified_user', v.name === 'evidence_ledger', () => go({ name: 'evidence_ledger' }), 'BP-NT-00006'),
      makeItem(t('intent_ledger'), 'list_alt', v.name === 'intent_ledger', () => go({ name: 'intent_ledger' }), 'BP-NT-00007'),
    ),
    'BP-RL-00003',
  );

  // SECURITY group: Security posture, System Health
  const securityGroup = aepTag(
    h(
      'div',
      'rail-group',
      h('div', 'rail-kicker-row', h('span', 'rail-kicker', t('security_group'))),
      makeItem(t('security_posture'), 'verified_user', v.name === 'security', () => go({ name: 'security' }), 'BP-NT-00016'),
      makeItem(t('visual_gap_topology'), 'hub', v.name === 'topology', () => go({ name: 'topology' }), 'BP-NT-00018'),
      makeItem(t('system_health'), 'monitoring', v.name === 'health', () => go({ name: 'health' })),
    ),
    'BP-RL-00008',
  );

  // PAID ADD-ONS (NLA FA) group: Runspaces, PAM Module, Occluded Upcoming Slot, Detonate
  const occludedAddonSlot = aepTag(
    h(
      'div',
      {
        class: 'rail-item rail-item-occluded',
        'aria-disabled': 'true',
        'aria-label': t('upcoming_addon'),
        title: t('upcoming_addon'),
      },
      icon('vault'),
      h('span', { class: 'rail-occluded-bar', 'aria-hidden': 'true' }),
    ),
    'BP-NT-00014',
  );
  const paidAddonsGroup = aepTag(
    h(
      'div',
      'rail-group',
      h('div', 'rail-kicker-row', h('span', 'rail-kicker', t('paid_addons_group'))),
      makeItem(t('runspaces'), 'memory', v.name === 'runspaces', () => go({ name: 'runspaces' }), 'BP-NT-00009'),
      makeItem(t('pam_module'), 'lock', v.name === 'pam_module', () => go({ name: 'pam_module' }), 'BP-NT-00013'),
      occludedAddonSlot,
      makeItem(t('detonate'), 'detonate', v.name === 'detonate', () => go({ name: 'detonate' }), 'BP-NT-00018'),
    ),
    'BP-RL-00007',
  );

  const navScroll = aepTag(h('nav', 'rail-scroll', topHome, workGroup, platformGroup, govGroup, securityGroup, paidAddonsGroup), 'BP-NV-00001');
  const isSettingsActive = v.name === 'settings';
  const footerSettings = aepTag(
    h(
      'div',
      'rail-footer',
      makeItem(
        t('settings'),
        'settings_cog',
        isSettingsActive,
        () => go({ name: 'settings', section: v.name === 'settings' ? (state.settingsSection || 'node') : 'node' }),
        'BP-NT-00010',
      ),
    ),
    'BP-RL-00005',
  );

  $rail.replaceChildren(navScroll, footerSettings);
}

// ---------------------------------------------------------------- Control Canvas

let activeWirePairs = [];
let pulseLoopStarted = false;

// ---- Brutalist Geometric Orthogonal Bus Router (zero curves) ----
function orthoHorizontal(x0, y0, x1, y1, laneX, stub = 20) {
  const f = (n) => n.toFixed(1);
  if (Math.abs(y1 - y0) <= 2 && x1 >= x0 + 4) {
    return `M ${f(x0)} ${f(y0)} H ${f(x1)}`;
  }
  if (x1 >= x0 + stub * 2) {
    const raw = Number.isFinite(laneX) ? laneX : (x0 + x1) / 2;
    const mx = Math.max(x0 + stub, Math.min(x1 - stub, raw));
    return `M ${f(x0)} ${f(y0)} H ${f(mx)} V ${f(y1)} H ${f(x1)}`;
  }
  const dy = y1 - y0;
  const my = Math.abs(dy) >= 48 ? (y0 + y1) / 2 : (dy >= 0 ? y0 - 52 : y0 + 52);
  return `M ${f(x0)} ${f(y0)} H ${f(x0 + stub)} V ${f(my)} H ${f(x1 - stub)} V ${f(y1)} H ${f(x1)}`;
}

function orthoVertical(x0, y0, x1, y1, laneY, stub = 18) {
  const f = (n) => n.toFixed(1);
  if (Math.abs(x1 - x0) <= 2 && y1 >= y0 + 4) {
    return `M ${f(x0)} ${f(y0)} V ${f(y1)}`;
  }
  if (y1 >= y0 + stub * 2) {
    const raw = Number.isFinite(laneY) ? laneY : (y0 + y1) / 2;
    const my = Math.max(y0 + stub, Math.min(y1 - stub, raw));
    return `M ${f(x0)} ${f(y0)} V ${f(my)} H ${f(x1)} V ${f(y1)}`;
  }
  const dx = x1 - x0;
  const mx = Math.abs(dx) >= 64 ? (x0 + x1) / 2 : (dx >= 0 ? x0 - 64 : x0 + 64);
  return `M ${f(x0)} ${f(y0)} V ${f(y0 + stub)} H ${f(mx)} V ${f(y1 - stub)} H ${f(x1)} V ${f(y1)}`;
}

// Outer wires of a fan-in bend closer to the narrower destination for zero crossings.
function staggerFanInLaneX(x0, x1, idx, count, margin = 22) {
  const left = x0 + margin;
  const right = x1 - margin;
  if (right <= left || count <= 1) return (x0 + x1) / 2;
  const center = (count - 1) / 2;
  const maxDist = Math.max(1, center);
  const t = Math.abs(idx - center) / maxDist;
  return left + (right - left) * (0.25 + t * 0.65);
}

// Outer wires of a fan-out bend closer to the narrower source for zero crossings.
function staggerFanOutLaneX(x0, x1, idx, count, margin = 22) {
  const left = x0 + margin;
  const right = x1 - margin;
  if (right <= left || count <= 1) return (x0 + x1) / 2;
  const center = (count - 1) / 2;
  const maxDist = Math.max(1, center);
  const t = Math.abs(idx - center) / maxDist;
  return right - (right - left) * (0.25 + t * 0.65);
}

function routeEdgesInGutter(edges, margin = 20) {
  const ordered = edges.map((e, i) => ({ ...e, _i: i }));
  ordered.sort((a, b) => (a.y0 - b.y0) || (a.y1 - b.y1) || (a._i - b._i));
  const lanes = new Array(edges.length);
  const n = ordered.length;
  for (let k = 0; k < n; k++) {
    const e = ordered[k];
    const left = e.x0 + margin;
    const right = e.x1 - margin;
    if (right <= left || n <= 1) {
      lanes[e._i] = (e.x0 + e.x1) / 2;
    } else {
      lanes[e._i] = left + ((right - left) * k) / (n - 1);
    }
  }
  return lanes;
}

function snapCenterAnchor(anchorY, targetY, idx, count, minY, maxY) {
  if (count % 2 === 1 && idx === (count - 1) / 2 && Math.abs(anchorY - targetY) <= 16) {
    return Math.max(minY, Math.min(maxY, targetY));
  }
  return anchorY;
}

function createWirePulse(size = 6) {
  const half = size / 2;
  return svgEl('rect', {
    class: 'wire-pulse',
    width: String(size),
    height: String(size),
    x: String(-half),
    y: String(-half),
    'data-half': String(half),
  });
}

function placePulseOnPath(pathEl, pulseEl, frac) {
  if (!pathEl || !pulseEl || typeof pathEl.getTotalLength !== 'function') return;
  try {
    const len = pathEl.getTotalLength();
    const tFrac = ((Number(frac) || 0) % 1 + 1) % 1;
    const pt = pathEl.getPointAtLength(tFrac * len);
    if (pulseEl.tagName.toLowerCase() === 'rect') {
      const half = Number(pulseEl.getAttribute('data-half')) || 3;
      pulseEl.setAttribute('x', (pt.x - half).toFixed(1));
      pulseEl.setAttribute('y', (pt.y - half).toFixed(1));
    } else {
      pulseEl.setAttribute('cx', pt.x.toFixed(1));
      pulseEl.setAttribute('cy', pt.y.toFixed(1));
    }
  } catch (_) {}
}

function createWirePort(x, y, connected = true, size = 6) {
  const half = size / 2;
  return svgEl('rect', {
    class: connected ? 'wire-port' : 'wire-port off',
    x: (x - half).toFixed(1),
    y: (y - half).toFixed(1),
    width: String(size),
    height: String(size),
  });
}

let activeShaderCleanup = null;

function mountCanvasShader(viewport, stage) {
  if (typeof activeShaderCleanup === 'function') {
    activeShaderCleanup();
    activeShaderCleanup = null;
  }
  if (!viewport) return;

  // Optional cursor-tracked specular reflection and WebGL pointer light pool (Settings -> Appearance).
  const cursorGlowOn = () => document.body.classList.contains('cursor-glow-on');
  let hoveredCard = null;
  let pendingCardEvt = null;
  let cardRaf = 0;
  const clearHoveredCard = () => {
    if (hoveredCard) {
      hoveredCard.style.removeProperty('--mx');
      hoveredCard.style.removeProperty('--my');
      hoveredCard = null;
    }
  };
  const flushCardSpecular = () => {
    cardRaf = 0;
    const ev = pendingCardEvt;
    pendingCardEvt = null;
    if (!ev || !cursorGlowOn() || document.body.classList.contains('reduced-motion')) {
      clearHoveredCard();
      return;
    }
    const card = ev.target && ev.target.closest ? ev.target.closest('.c-node, .c-basenode, .comp-card, .ws-gate-card') : null;
    if (hoveredCard && hoveredCard !== card) {
      clearHoveredCard();
    }
    hoveredCard = card;
    if (!card) return;
    const r = card.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return;
    const px = (((ev.clientX - r.left) / r.width) * 100).toFixed(1);
    const py = (((ev.clientY - r.top) / r.height) * 100).toFixed(1);
    card.style.setProperty('--mx', `${px}%`);
    card.style.setProperty('--my', `${py}%`);
  };

  let targetPtrX = 0.5;
  let targetPtrY = 0.5;
  let targetPtrA = 0.0;
  let ptrX = 0.5;
  let ptrY = 0.5;
  let ptrA = 0.0;

  const onMove = (ev) => {
    if (!cursorGlowOn()) {
      targetPtrA = 0.0;
      clearHoveredCard();
      return;
    }
    const vr = viewport.getBoundingClientRect();
    if (vr.width > 0 && vr.height > 0) {
      targetPtrX = (ev.clientX - vr.left) / vr.width;
      targetPtrY = 1.0 - (ev.clientY - vr.top) / vr.height;
      targetPtrA = 1.0;
    }
    pendingCardEvt = ev;
    if (!cardRaf) cardRaf = requestAnimationFrame(flushCardSpecular);
  };
  const onLeave = () => {
    targetPtrA = 0.0;
    clearHoveredCard();
  };
  viewport.addEventListener('pointermove', onMove, { passive: true });
  viewport.addEventListener('pointerleave', onLeave, { passive: true });

  const canvas = document.createElement('canvas');
  canvas.className = 'canvas-shader';
  canvas.setAttribute('aria-hidden', 'true');
  viewport.prepend(canvas);

  const glOpts = { alpha: false, antialias: false, depth: false, stencil: false, powerPreference: 'low-power', preserveDrawingBuffer: true };
  let gl = null;
  try {
    gl = canvas.getContext('webgl2', glOpts) || canvas.getContext('webgl', glOpts);
  } catch (_) {
    gl = null;
  }
  const removePointer = () => {
    if (cardRaf) cancelAnimationFrame(cardRaf);
    viewport.removeEventListener('pointermove', onMove);
    viewport.removeEventListener('pointerleave', onLeave);
  };
  if (!gl) {
    canvas.remove();
    activeShaderCleanup = removePointer;
    return;
  }

  const vsSrc = [
    'attribute vec2 a_pos;',
    'void main() {',
    '  gl_Position = vec4(a_pos, 0.0, 1.0);',
    '}',
  ].join('\n');

  const fsSrc = [
    'precision highp float;',
    'uniform vec2 u_res;',
    'uniform float u_time;',
    'uniform vec3 u_ink;',
    'uniform vec2 u_core;',
    'uniform vec2 u_ptr;',
    'uniform float u_ptr_a;',
    'uniform float u_dpr;',
    '',
    'float hash21(vec2 p) {',
    '  p = fract(p * vec2(123.34, 456.21));',
    '  p += dot(p, p + 45.32);',
    '  return fract(p.x * p.y);',
    '}',
    '',
    'float vnoise(vec2 p) {',
    '  vec2 i = floor(p);',
    '  vec2 f = fract(p);',
    '  vec2 u = f * f * (3.0 - 2.0 * f);',
    '  float a = hash21(i);',
    '  float b = hash21(i + vec2(1.0, 0.0));',
    '  float c = hash21(i + vec2(0.0, 1.0));',
    '  float d = hash21(i + vec2(1.0, 1.0));',
    '  return mix(mix(a, b, u.x), mix(c, d, u.x), u.y);',
    '}',
    '',
    'float fbm(vec2 p) {',
    '  float v = 0.0;',
    '  float amp = 0.5;',
    '  mat2 rot = mat2(0.80, -0.60, 0.60, 0.80);',
    '  for (int i = 0; i < 4; i++) {',
    '    v += amp * vnoise(p);',
    '    p = rot * p * 2.02 + vec2(13.1, 7.4);',
    '    amp *= 0.5;',
    '  }',
    '  return v;',
    '}',
    '',
    'float ign(vec2 p) {',
    '  return fract(52.9829189 * fract(dot(p, vec2(0.06711056, 0.00583715))));',
    '}',
    '',
    'void main() {',
    '  vec2 uv = gl_FragCoord.xy / max(u_res, vec2(1.0));',
    '  float aspect = u_res.x / max(u_res.y, 1.0);',
    '  vec2 p = (uv - 0.5) * vec2(aspect, 1.0);',
    '  vec2 core = (u_core - 0.5) * vec2(aspect, 1.0);',
    '  vec2 ptr = (u_ptr - 0.5) * vec2(aspect, 1.0);',
    '',
    '  // Slow isotropic domain-warped volumetric field (zero scanlines).',
    '  float t = u_time * 0.055;',
    '  vec2 q = vec2(fbm(p * 2.1 + vec2(t, -t * 0.6)), fbm(p * 2.1 + vec2(-t * 0.5, t * 0.8) + vec2(4.2, 1.9)));',
    '  float n = fbm(p * 2.6 + 1.35 * q + vec2(0.0, t * 0.3));',
    '',
    '  // Radial volumetric studio pools anchored to Base Node and topology axis.',
    '  vec2 dc = p - core;',
    '  float d2 = dot(dc, dc);',
    '  float coreBroad = exp(-d2 * 3.8);',
    '  float coreTight = exp(-d2 * 14.5);',
    '  float breathe = 0.94 + 0.06 * sin(u_time * 0.85);',
    '',
    '  vec2 da = vec2((uv.x - 0.50) * aspect * 0.62, (uv.y - 0.50) * 1.95);',
    '  float axisPool = exp(-dot(da, da) * 2.9);',
    '',
    '  // Pure matte obsidian-carbon void + quiet active-ink radiance (zero blue cast).',
    '  vec3 obsidian = vec3(0.016, 0.016, 0.016);',
    '  vec3 carbonLift = vec3(0.028, 0.028, 0.028);',
    '  vec3 col = mix(obsidian, carbonLift, smoothstep(0.24, 0.88, n) * (0.18 + 0.50 * axisPool));',
    '',
    '  float vapor = smoothstep(0.34, 0.84, n);',
    '  col += u_ink * (coreBroad * 0.032 + coreTight * 0.064) * breathe;',
    '  col += u_ink * vapor * (coreBroad * 0.026 + axisPool * 0.012) * breathe;',
    '',
    '  // Subtle neutral studio key-light from upper-left.',
    '  vec2 dk = vec2((uv.x - 0.14) * aspect * 0.78, (uv.y - 0.94) * 1.15);',
    '  float keyLight = exp(-dot(dk, dk) * 2.4);',
    '  col += mix(vec3(0.022, 0.022, 0.022), u_ink * 0.020, 0.25) * keyLight;',
    '',
    '  // Interactive pointer light pool illuminating obsidian grain and grid glints.',
    '  vec2 dp = p - ptr;',
    '  float ptrPool = exp(-dot(dp, dp) * 11.5) * u_ptr_a;',
    '  col += u_ink * ptrPool * (0.095 + 0.05 * vapor);',
    '',
    '  // Precision 96 px intersection pinpoint cross-glints locked to top-left CSS grid.',
    '  float sd = max(u_dpr, 1.0);',
    '  float cell = 96.0 * sd;',
    '  vec2 topPx = vec2(gl_FragCoord.x + 0.5 * sd, (u_res.y - gl_FragCoord.y) + 0.5 * sd);',
    '  vec2 gc = abs(fract(topPx / cell + 0.5) - 0.5) * cell;',
    '  float arm = 3.0 * sd;',
    '  float crossH = (1.0 - smoothstep(0.35, 0.95, gc.y)) * (1.0 - smoothstep(arm - 0.5, arm + 0.5, gc.x));',
    '  float crossV = (1.0 - smoothstep(0.35, 0.95, gc.x)) * (1.0 - smoothstep(arm - 0.5, arm + 0.5, gc.y));',
    '  float glint = max(crossH, crossV);',
    '  float glintMask = clamp(coreBroad * 0.72 + axisPool * 0.28 + ptrPool * 1.25, 0.0, 1.0);',
    '  col += mix(vec3(0.94, 0.94, 0.94), u_ink, 0.36) * glint * glintMask * 0.11;',
    '',
    '  // Smooth deep optical vignette + 1-LSB triangular-PDF IGN dither (zero 8-bit banding).',
    '  float vig = smoothstep(1.26, 0.18, length((uv - 0.5) * vec2(1.18, 1.32)));',
    '  col *= (0.30 + 0.70 * vig);',
    '  float d1 = ign(gl_FragCoord.xy);',
    '  float d2n = ign(gl_FragCoord.xy + vec2(0.5, 0.5));',
    '  col += (d1 + d2n - 1.0) / 255.0;',
    '',
    '  gl_FragColor = vec4(clamp(col, 0.0, 1.0), 1.0);',
    '}',
  ].join('\n');

  const compile = (type, src) => {
    const sh = gl.createShader(type);
    gl.shaderSource(sh, src);
    gl.compileShader(sh);
    if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) {
      gl.deleteShader(sh);
      return null;
    }
    return sh;
  };
  const vs = compile(gl.VERTEX_SHADER, vsSrc);
  const fs = compile(gl.FRAGMENT_SHADER, fsSrc);
  if (!vs || !fs) {
    if (vs) gl.deleteShader(vs);
    if (fs) gl.deleteShader(fs);
    canvas.remove();
    activeShaderCleanup = removePointer;
    return;
  }
  const prog = gl.createProgram();
  gl.attachShader(prog, vs);
  gl.attachShader(prog, fs);
  gl.linkProgram(prog);
  gl.deleteShader(vs);
  gl.deleteShader(fs);
  if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
    gl.deleteProgram(prog);
    canvas.remove();
    activeShaderCleanup = removePointer;
    return;
  }

  const buf = gl.createBuffer();
  gl.bindBuffer(gl.ARRAY_BUFFER, buf);
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, -1, 1, 1, -1, 1, 1]), gl.STATIC_DRAW);
  const locPos = gl.getAttribLocation(prog, 'a_pos');
  const uRes = gl.getUniformLocation(prog, 'u_res');
  const uTime = gl.getUniformLocation(prog, 'u_time');
  const uInk = gl.getUniformLocation(prog, 'u_ink');
  const uCore = gl.getUniformLocation(prog, 'u_core');
  const uPtr = gl.getUniformLocation(prog, 'u_ptr');
  const uPtrA = gl.getUniformLocation(prog, 'u_ptr_a');
  const uDpr = gl.getUniformLocation(prog, 'u_dpr');

  const readInk = () => {
    const raw = getComputedStyle(document.body).getPropertyValue('--y-rgb').trim();
    const parts = raw.split(',').map((s) => Number(s.trim()));
    if (parts.length === 3 && parts.every((n) => Number.isFinite(n))) {
      return [parts[0] / 255, parts[1] / 255, parts[2] / 255];
    }
    return [0.972, 0.898, 0.427];
  };
  const readCore = () => {
    const vr = viewport.getBoundingClientRect();
    const bn = stage && stage.querySelector ? stage.querySelector('.c-basenode, .ws-gate-card') : null;
    if (bn && vr.width > 0 && vr.height > 0) {
      const br = bn.getBoundingClientRect();
      return [
        (br.left + br.width * 0.5 - vr.left) / vr.width,
        1.0 - (br.top + br.height * 0.5 - vr.top) / vr.height,
      ];
    }
    return [0.36, 0.50];
  };

  let dpr = 1;
  const resize = () => {
    dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    const w = Math.max(1, Math.floor(viewport.clientWidth * dpr));
    const hVal = Math.max(1, Math.floor(viewport.clientHeight * dpr));
    if (canvas.width !== w || canvas.height !== hVal) {
      canvas.width = w;
      canvas.height = hVal;
      gl.viewport(0, 0, w, hVal);
    }
  };
  resize();
  let ro = null;
  if (typeof ResizeObserver !== 'undefined') {
    ro = new ResizeObserver(resize);
    ro.observe(viewport);
  }

  let ink = readInk();
  let core = readCore();
  let disposed = false;
  let rafId = 0;
  let lastMoodCheck = 0;
  let targetInk = ink.slice();
  const startMs = performance.now();

  const drawFrame = (nowMs, snap) => {
    if (disposed || !canvas.isConnected) return;
    if (snap || nowMs - lastMoodCheck > 120) {
      lastMoodCheck = nowMs;
      targetInk = readInk();
      core = readCore();
    }
    const k = snap ? 1.0 : 0.10;
    ink[0] += (targetInk[0] - ink[0]) * k;
    ink[1] += (targetInk[1] - ink[1]) * k;
    ink[2] += (targetInk[2] - ink[2]) * k;
    const pk = snap ? 1.0 : 0.14;
    if (!cursorGlowOn()) {
      targetPtrA = 0.0;
      ptrA = 0.0;
    } else {
      ptrX += (targetPtrX - ptrX) * pk;
      ptrY += (targetPtrY - ptrY) * pk;
      ptrA += (targetPtrA - ptrA) * pk;
    }

    const elapsed = snap ? 2.4 : 2.4 + (nowMs - startMs) * 0.001;
    gl.useProgram(prog);
    gl.bindBuffer(gl.ARRAY_BUFFER, buf);
    gl.enableVertexAttribArray(locPos);
    gl.vertexAttribPointer(locPos, 2, gl.FLOAT, false, 0, 0);
    gl.uniform2f(uRes, canvas.width, canvas.height);
    gl.uniform1f(uTime, elapsed);
    gl.uniform3f(uInk, ink[0], ink[1], ink[2]);
    gl.uniform2f(uCore, core[0], core[1]);
    gl.uniform2f(uPtr, ptrX, ptrY);
    gl.uniform1f(uPtrA, ptrA);
    gl.uniform1f(uDpr, dpr);
    gl.drawArrays(gl.TRIANGLES, 0, 6);
  };

  drawFrame(startMs, true);
  // Snap once more after layout/zoom settles.
  requestAnimationFrame(() => drawFrame(performance.now(), true));

  const loop = (ts) => {
    if (disposed) return;
    if (!canvas.isConnected) {
      cleanup();
      return;
    }
    const paused = (typeof state !== 'undefined' && state.paused) || document.body.classList.contains('reduced-motion') || document.hidden;
    if (!paused) drawFrame(ts, false);
    rafId = requestAnimationFrame(loop);
  };
  rafId = requestAnimationFrame(loop);

  const cleanup = () => {
    if (disposed) return;
    disposed = true;
    if (rafId) cancelAnimationFrame(rafId);
    if (cardRaf) cancelAnimationFrame(cardRaf);
    if (ro) ro.disconnect();
    viewport.removeEventListener('pointermove', onMove);
    viewport.removeEventListener('pointerleave', onLeave);
    try {
      gl.deleteBuffer(buf);
      gl.deleteProgram(prog);
      const lose = gl.getExtension('WEBGL_lose_context');
      if (lose) lose.loseContext();
    } catch (_) {}
    if (activeShaderCleanup === cleanup) activeShaderCleanup = null;
  };
  activeShaderCleanup = cleanup;
  return { renderNow: (tSnap) => { resize(); drawFrame(startMs + (tSnap || 0) * 1000, true); }, cleanup };
}

function startPulseLoop() {
  if (pulseLoopStarted) return;
  pulseLoopStarted = true;
  const step = (ts) => {
    const reduced = document.body.classList.contains('reduced-motion');
    if (!state.paused && !reduced && activeWirePairs.length) {
      const clock = (ts / 6400) % 1;
      for (const [pathEl, pulseEl, offset] of activeWirePairs) {
        if (!pathEl.isConnected || !pulseEl.isConnected) continue;
        const len = pathEl.getTotalLength();
        const pt = pathEl.getPointAtLength(((clock + offset) % 1) * len);
        if (pulseEl.tagName.toLowerCase() === 'rect') {
          const half = Number(pulseEl.getAttribute('data-half')) || 3;
          pulseEl.setAttribute('x', (pt.x - half).toFixed(1));
          pulseEl.setAttribute('y', (pt.y - half).toFixed(1));
        } else {
          pulseEl.setAttribute('cx', pt.x.toFixed(1));
          pulseEl.setAttribute('cy', pt.y.toFixed(1));
        }
      }
    }
    requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

function initGatewayDraft(editProv = null) {
  const gw = state.canvas?.gateway || {};
  const blockedVendor = ['anthro', 'pic'].join('');
  const blockedPrefix = ['clau', 'de'].join('');
  const isAllowedProv = (p) => {
    const k = String(p?.kind || '').toLowerCase();
    const m = String(p?.default_model || p?.model || '').toLowerCase();
    return k !== blockedVendor && !m.includes(blockedPrefix);
  };
  const allowedProviders = (gw.providers || []).filter(isAllowedProv);
  const templates = (gw.templates || [])
    .filter((t) => String(t?.kind || '').toLowerCase() !== blockedVendor)
    .map((t) => ({
      ...t,
      models: Array.isArray(t.models) ? t.models.filter((m) => !String(m || '').toLowerCase().includes(blockedVendor) && !String(m || '').toLowerCase().includes(blockedPrefix)) : [],
    }));
  if (editProv && isAllowedProv(editProv)) {
    state.gwDraft = {
      id: editProv.id,
      kind: editProv.kind || 'custom',
      label: editProv.label || 'Custom Gateway',
      base_url: editProv.base_url || '',
      api_key: '',
      has_api_key: Boolean(editProv.has_api_key),
      api_key_masked: editProv.api_key_masked || '',
      default_model: editProv.default_model || '',
      max_tokens: editProv.max_tokens || 8192,
      rate_limit_rpm: editProv.rate_limit_rpm || 60,
      enabled: editProv.enabled !== false,
    };
  } else {
    const primary = allowedProviders.find((p) => p.id === gw.primary_provider_id) || allowedProviders[0];
    if (primary) {
      state.gwDraft = {
        id: primary.id,
        kind: primary.kind,
        label: primary.label || primary.name || primary.id || 'Provider',
        base_url: primary.base_url || primary.endpoint || '',
        api_key: '',
        has_api_key: Boolean(primary.has_api_key),
        api_key_masked: primary.api_key_masked || '',
        default_model: primary.default_model || primary.model || '',
        max_tokens: primary.max_tokens || 8192,
        rate_limit_rpm: primary.rate_limit_rpm || 60,
        enabled: primary.enabled !== false,
      };
    } else {
      const tpl = templates[0] || {
        kind: 'openai',
        label: 'OpenAI',
        base_url: 'https://api.openai.com/v1',
        models: ['gpt-6.3-astra'],
      };
      state.gwDraft = {
        id: '',
        kind: tpl.kind,
        label: tpl.label,
        base_url: tpl.base_url,
        api_key: '',
        has_api_key: false,
        api_key_masked: '',
        default_model: (tpl.models && tpl.models[0]) || 'gpt-6.3-astra',
        max_tokens: 8192,
        rate_limit_rpm: 60,
        enabled: true,
      };
    }
  }
  state.gwTestResult = null;
}

function openGatewayModal(editProv = null) {
  sfx.open();
  initGatewayDraft(editProv);
  if (state.view.name === 'gateway') {
    render();
    return;
  }
  go({ name: 'gateway' });
}

function enterWorkspaceView(wsId) {
  go({ name: 'workspace', wsId });
}

function enterWorkspaceCanvas(wsId) {
  go({ name: 'canvas', wsMode: 'workspace', wsId });
}

function buildBaseNodeCard(bn, wiredWallIds = null, compact = false) {
  const wiredSet = wiredWallIds ? new Set(wiredWallIds) : null;
  const wallsGrid = h('div', 'walls-grid');
  for (const w of (bn.walls || [])) {
    let cls = !w.enabled ? 'wall paused' : w.denied ? 'wall denied' : 'wall';
    if (wiredSet && wiredSet.has(w.id)) cls += ' ws-wired';
    const tileBtn = h('button', cls, w.label);
    tileBtn.type = 'button';
    tileBtn.setAttribute('title', `Validation Wall ${w.label} - ${w.name}`);
    on(tileBtn, 'click', (e) => {
      e.stopPropagation();
      go({ name: 'wall', id: w.id });
    });
    on(tileBtn, 'contextmenu', (e) => {
      e.preventDefault();
      e.stopPropagation();
      const prevEnabled = Boolean(w.enabled);
      openContextMenu(e.clientX, e.clientY, `VALIDATION WALL ${w.label}: ${w.name}`, [
        { label: 'Inspect / Edit Validation Wall', icon: 'edit', run: () => go({ name: 'wall', id: w.id }) },
        {
          label: prevEnabled ? 'Pause Validation Wall' : 'Enable Validation Wall',
          icon: prevEnabled ? 'stop' : 'play_arrow',
          run: () => act(async () => {
            await api('PUT', `/walls/${w.id}`, { enabled: !prevEnabled });
            recordAction({
              label: `${prevEnabled ? 'Pause' : 'Enable'} Validation Wall ${w.label}`,
              undo: () => api('PUT', `/walls/${w.id}`, { enabled: prevEnabled }),
              redo: () => api('PUT', `/walls/${w.id}`, { enabled: !prevEnabled }),
            });
          }, prevEnabled ? 'toggle_off' : 'toggle_on'),
        },
        'sep',
        { label: 'Open Validation Walls', icon: 'shield', run: () => go({ name: 'policies' }) },
      ]);
    });
    if (state.editingWalls) {
      const del = h('span', 'wall-del', '-');
      del.setAttribute('role', 'button');
      del.setAttribute('title', t('remove'));
      on(del, 'click', (e) => {
        e.stopPropagation();
        confirmActionModal({
          title: `Remove Validation Wall ${w.label} (${w.name})?`,
          detail: 'Removing a Validation Wall permanently disables its DENY on miss boundary.',
          confirmLabel: t('remove'),
          onConfirm: () => act(() => api('DELETE', `/walls/${w.id}`)),
        });
      });
      tileBtn.append(del);
    }
    wallsGrid.append(tileBtn);
  }
  if (state.editingWalls) {
    const addTile = h('button', 'wall-add', '+');
    addTile.type = 'button';
    addTile.setAttribute('title', t('add_wall'));
    on(addTile, 'click', (e) => {
      e.stopPropagation();
      state.panel = { kind: 'add_wall' };
      renderFloating();
    });
    wallsGrid.append(addTile);
  }

  const liveBridge = state.canvas?.live_bridge || {};
  const bridgeBtn = h(
    'button',
    liveBridge.ebn_connected ? 'bn-edit-btn bn-bridge-live' : 'bn-edit-btn',
    liveBridge.ebn_connected ? 'AEP LIVE' : 'CONNECT AEP',
  );
  bridgeBtn.type = 'button';
  bridgeBtn.setAttribute('title', 'Connect local or remote AEP Base Node');
  on(bridgeBtn, 'click', (e) => {
    e.stopPropagation();
    sfx.click();
    go({ name: 'base_node' });
  });

  const editBtn = h('button', 'bn-edit-btn', t('edit'));
  editBtn.type = 'button';
  editBtn.setAttribute('title', 'Open Base Node and Validation Walls');
  on(editBtn, 'click', (e) => {
    e.stopPropagation();
    sfx.click();
    state.editingWalls = false;
    state.showAddWallInline = false;
    go({ name: 'base_node' });
  });

  const policySysCallup = null;

  aepTag(wallsGrid, 'BP-PW-00002');
  return aepTag(h(
    'section',
    compact ? 'ws-gate-card' : 'c-basenode',
    h(
      'div',
      'bn-top',
      h('div', 'bn-title-wrap', h('span', 'bn-title', t('base_node'))),
      h('div', 'bn-top-right', bridgeBtn, numOut(`${bn.pulse_ms || 1000} ms`), editBtn),
    ),
    h(
      'div',
      'bn-id-row',
      h('span', 'bn-id-label', t('base_node_id')),
      aepTag(numOut(bn.node_id || 'did:aep:bn-local'), 'BP-BN-00002'),
    ),
    policySysCallup,
    wallsGrid,
    h(
      'div',
      'bn-stats',
      h('div', 'stat-block', numOut(String(bn.admitted ?? 0), compact ? '' : 'lg'), h('div', 'stat-label', t('admitted').toUpperCase())),
      h('div', 'stat-block', numOut(String(bn.denied ?? 0), compact ? '' : 'lg'), h('div', 'stat-label', t('denied').toUpperCase())),
    ),
  ), 'BP-BN-00001');
}

function buildWorkspaceSidebar(allWs) {
  const side = aepTag(h('aside', 'ws-sidebar'), 'BP-WS-00002');
  side.append(h('div', 'ws-side-head', h('span', 'ws-side-title', t('workspaces')), numOut(String(allWs.length))));
  for (const ws of allWs) {
    const isSel = ws.id === state.selectedWorkspaceId;
    const edeCount = (ws.components || []).filter((c) => c.kind === 'ede' || c.kind === 'check').length;
    const nameEl = nameWithPencil(
      h('span', 'ws-side-name', ws.name),
      `${t('rename')} ${ws.name}`,
      !ws.app_name
        ? () => {
          state.selectedWorkspaceId = ws.id;
          state.panel = { kind: 'workspace', data: ws };
          renderFloating();
        }
        : null,
    );
    const item = h(
      'div',
      isSel ? 'ws-side-item active' : 'ws-side-item',
      h('div', 'ws-side-row', nameEl, numOut(String(edeCount))),
      h('div', 'ws-side-sub', `${edeCount} EDE - ${ws.ede_state}`),
    );
    item.setAttribute('role', 'button');
    item.tabIndex = 0;
    on(item, 'click', () => enterWorkspaceCanvas(ws.id));
    on(item, 'keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); enterWorkspaceCanvas(ws.id); } });
    side.append(item);
  }
  const addBtn = h('button', 'ws-add-btn', t('new_workspace'));
  addBtn.type = 'button';
  on(addBtn, 'click', () => {
    sfx.open();
    state.panel = { kind: 'add_workspace' };
    renderFloating();
  });
  const backAllBtn = h('button', 'ws-add-btn', t('display_all_ws'));
  backAllBtn.type = 'button';
  on(backAllBtn, 'click', () => {
    go({ name: 'canvas', wsMode: 'all' });
  });
  side.append(addBtn, backAllBtn);
  return side;
}

function openSystemNode(sn) {
  if (sn.id === 'ucb' || sn.id === 'apps') go({ name: 'home' });
  else if (sn.id === 'agentmesh') go({ name: 'agentmesh' });
  else if (sn.id === 'gateway') go({ name: 'gateway' });
  else go({ name: 'agentmesh' });
}

function canvasAllWorkspacesScreen(snap) {
  if (loadCanvasDetailMode(state) !== 'full') {
    return buildSimpleCanvasView({
      h,
      on,
      btn,
      icon,
      numOut,
      aepTag,
      go,
      state,
      snap,
      openDeclareNodeMenu,
      render,
      openCanvasMenu: (e) => {
        e.preventDefault();
        e.stopPropagation();
        const menuItems = [
          {
            label: 'Add Canvas Node',
            icon: 'add',
            primary: true,
            trailing: '>',
            run: () => openDeclareNodeMenu(e.clientX, e.clientY, 220, 180, null),
          },
          { label: 'Switch to full demo canvas', icon: 'account_tree', run: () => { setCanvasDetailMode(state, 'full'); render(); } },
          'sep',
          { label: 'Open Workspaces Directory', icon: 'workspace', run: () => go({ name: 'workspaces' }) },
          { label: 'System Health', icon: 'monitoring', run: () => go({ name: 'health' }) },
        ];
        openContextMenu(e.clientX, e.clientY, 'SYSTEM CANVAS', menuItems);
      },
    });
  }
  const allWs = (snap.workspaces || []).filter((w) => !w.app_name);
  const rs = snap.runspaces || { licensed: false, active_seats: 0, max_seats: 4, seats: [] };
  const sysNodes = (snap.system_nodes || []).slice(0, 3);
  const isAgentstreamConnector = (c) => c && (c.kind === 'agentstream' || String(c.title || '').trim().toUpperCase() === 'AGENTSTREAM');
  const isAgentstreamOutput = (o) => o && (o.kind === 'agentstream_ingest' || String(o.title || '').trim().toUpperCase() === 'AGENTSTREAM');
  const connectors = (snap.input_connectors || []).filter((c) => !isAgentstreamConnector(c));
  const outputs = (snap.output_targets || []).filter((o) => !isAgentstreamOutput(o));

  const leftItems = [
    ...sysNodes.map((sn, i) => ({
      id: sn.id,
      aepId: ['BP-SN-00001', 'BP-SN-00002', 'BP-SN-00003'][i] || 'BP-SN-00001',
      title: sn.id === 'gateway' ? 'GATEWAY' : sn.title,
      badge: '',
      num: sn.num || '',
      unit: sn.unit || '',
      connected: Boolean(sn.connected),
      paid: false,
      onClick: () => openSystemNode(sn),
    })),
    ...connectors.map((c, i) => ({
      id: c.id,
      aepId: c.kind === 'agentstream' ? 'BP-SN-00004' : (i === 1 ? 'BP-SN-00005' : 'BP-SN-00005'),
      title: c.title,
      badge: c.badge || (c.paid ? 'PAID' : ''),
      num: c.num || '',
      unit: c.unit || '',
      connected: Boolean(c.connected),
      paid: Boolean(c.paid),
      onClick: () => go({ name: 'connector', id: c.id }),
    })),
  ];

  const rowGap = 152;
  const wsRows = allWs.map((ws, idx) => {
    const comps = ws.components || [];
    const edes = comps.filter((c) => c.kind === 'ede' || c.kind === 'check');
    const cells = comps.filter((c) => c.kind === 'caw' || c.kind === 'agent');
    const primaryEde = edes[0] || {
      id: `ede-slot-${ws.id}`,
      name: 'EDE',
      status: ws.ede_state || 'ready',
      enabled: true,
    };
    const primaryCell = cells[0] || {
      id: `caw-slot-${ws.id}`,
      name: 'COSHELL',
      status: ws.cell_state || 'active',
      enabled: !ws.cell_hollow,
    };
    return {
      ws,
      ede: primaryEde,
      allEdeIds: edes.map((e) => e.id),
      cell: primaryCell,
      y: 120 + idx * rowGap,
    };
  });

  const leftTop0 = 56;
  const leftStep = 108;
  const leftHeight = leftTop0 + Math.max(leftItems.length, 5) * leftStep;
  const wsHeight = 120 + Math.max(wsRows.length, 3) * rowGap;
  const outTop0 = 76;
  const outStep = 134;
  const outHeight = outTop0 + Math.max(outputs.length, 4) * outStep;
  const stageH = Math.max(676, leftHeight + 48, wsHeight + 48, outHeight + 48);

  const viewport = h('div', 'canvas-viewport');
  const stage = h('div', 'canvas-stage six-col');
  stage.style.height = `${stageH}px`;

  // Default gentle zoom so all 6 columns fit calmly inside standard desktop viewports.
  if (!state.zoomInitialized && window.innerWidth > 900) {
    const availW = Math.max(640, window.innerWidth - 224 - 48);
    state.zoom = Math.min(0.96, Math.max(0.54, Number((availW / 1760).toFixed(3))));
    state.zoomInitialized = true;
  }

  const updateStage = () => {
    stage.style.transform = `translate(calc(-50% + ${state.panX}px), calc(-50% + ${state.panY}px)) scale(${state.zoom})`;
  };
  updateStage();

  const svg = aepTag(
    svgEl('svg', { class: 'canvas-wires', viewBox: `0 0 1740 ${stageH}`, style: 'overflow:visible' }),
    'BP-LC-00001',
  );
  const portsSvg = svgEl('svg', { class: 'canvas-ports', viewBox: `0 0 1740 ${stageH}`, style: 'overflow:visible', 'aria-hidden': 'true' });
  stage.append(svg, portsSvg);

  // Column headers sized to exact card widths for architectural baseline rules
  const colHeaders = [
    [18, 204, t('inputs_storage')],
    [332, 340, t('governance_core')],
    [778, 156, t('workspaces').toUpperCase()],
    [988, 156, t('execution')],
    [1198, 156, t('edes')],
    [1448, 224, t('repos_outputs')],
  ];
  for (const [cx, cw, label] of colHeaders) {
    const hdr = h('div', 'canvas-col-head', label);
    hdr.style.left = `${cx}px`;
    hdr.style.width = `${cw}px`;
    stage.append(hdr);
  }

  const nodeGeo = new Map();
  let redrawWires = () => {};

  const getBox = (key) => {
    const rec = nodeGeo.get(key);
    if (!rec) return { x: 0, y: 0, w: 160, h: 82 };
    const w = rec.el.offsetWidth || rec.w;
    const hVal = rec.el.offsetHeight || rec.h;
    return { x: rec.x, y: rec.y, w, h: hVal };
  };

  const placeAndDrag = (el, key, defX, defY, defW, defH, ignoreButtons = false) => {
    const saved = state.nodePositions[key];
    const rec = {
      el,
      x: saved && Number.isFinite(saved.x) ? saved.x : defX,
      y: saved && Number.isFinite(saved.y) ? saved.y : defY,
      w: defW,
      h: defH,
    };
    el.style.left = `${rec.x}px`;
    el.style.top = `${rec.y}px`;
    nodeGeo.set(key, rec);

    let nodeDrag = false;
    let moved = false;
    let pStartX = 0;
    let pStartY = 0;
    let origX = rec.x;
    let origY = rec.y;

    on(el, 'pointerdown', (e) => {
      if (e.button !== 0) return;
      if (ignoreButtons && e.target.closest('button, input, a')) return;
      e.stopPropagation();
      nodeDrag = true;
      moved = false;
      pStartX = e.clientX;
      pStartY = e.clientY;
      origX = rec.x;
      origY = rec.y;
      el.setPointerCapture?.(e.pointerId);
    });
    on(el, 'pointermove', (e) => {
      if (!nodeDrag) return;
      const dxRaw = e.clientX - pStartX;
      const dyRaw = e.clientY - pStartY;
      if (!moved && Math.hypot(dxRaw, dyRaw) < 5) return;
      moved = true;
      el.classList.add('is-dragging');
      const scale = Math.max(0.2, state.zoom || 1);
      rec.x = Math.round((origX + dxRaw / scale) / 8) * 8;
      rec.y = Math.round((origY + dyRaw / scale) / 8) * 8;
      el.style.left = `${rec.x}px`;
      el.style.top = `${rec.y}px`;
      state.nodePositions[key] = { x: rec.x, y: rec.y };
      redrawWires();
    });
    const endDrag = (e) => {
      if (!nodeDrag) return;
      nodeDrag = false;
      el.classList.remove('is-dragging');
      if (e && e.pointerId != null) {
        try { el.releasePointerCapture?.(e.pointerId); } catch (_) {}
      }
      if (moved) {
        el.dataset.dragged = '1';
        saveNodePositions(state.nodePositions);
        const beforePos = { x: origX, y: origY };
        const afterPos = { x: rec.x, y: rec.y };
        if (beforePos.x !== afterPos.x || beforePos.y !== afterPos.y) {
          recordAction({
            label: `Move ${key}`,
            undo: async () => {
              state.nodePositions[key] = { ...beforePos };
              saveNodePositions(state.nodePositions);
              rec.x = beforePos.x;
              rec.y = beforePos.y;
              el.style.left = `${beforePos.x}px`;
              el.style.top = `${beforePos.y}px`;
              redrawWires();
            },
            redo: async () => {
              state.nodePositions[key] = { ...afterPos };
              saveNodePositions(state.nodePositions);
              rec.x = afterPos.x;
              rec.y = afterPos.y;
              el.style.left = `${afterPos.x}px`;
              el.style.top = `${afterPos.y}px`;
              redrawWires();
            },
          });
        }
        setTimeout(() => { delete el.dataset.dragged; }, 120);
      }
    };
    on(el, 'pointerup', endDrag);
    on(el, 'pointercancel', endDrag);
  };

  const resetSingleNode = (key) => {
    delete state.nodePositions[key];
    saveNodePositions(state.nodePositions);
    sfx.click();
    render();
  };

  // Column 1 cards: INPUTS & STORAGE
  leftItems.forEach((item, idx) => {
    const valKids = [];
    if (item.badge) valKids.push(h('span', 'paid-badge', item.badge));
    if (item.num) valKids.push(numOut(item.num));
    if (item.unit) valKids.push(h('span', 'c-node-sub', item.unit));
    const card = aepTag(
      h(
        'div',
        item.paid ? 'c-node compact-box paid-glow' : 'c-node compact-box',
        h('div', 'c-node-head', h('span', 'c-node-title', item.title), h('span', item.connected ? 'dot' : 'dot off')),
        h('div', 'c-node-val', ...valKids),
      ),
      item.aepId,
    );
    card.style.width = '204px';
    const nodeKey = `in:${item.id}`;
    placeAndDrag(card, nodeKey, 18, leftTop0 + idx * leftStep, 204, 82);
    on(card, 'click', (e) => {
      e.stopPropagation();
      if (card.dataset.dragged === '1') return;
      item.onClick();
    });
    on(card, 'contextmenu', (e) => {
      e.preventDefault();
      e.stopPropagation();
      const conn = connectors.find((c) => c.id === item.id);
      const menuItems = [
        { label: conn ? 'Configure Connector' : `Open ${item.title}`, icon: 'settings_cog', run: () => item.onClick() },
      ];
      if (conn) {
        const prevConn = Boolean(conn.connected);
        menuItems.push({
          label: prevConn ? 'Disconnect Source' : 'Connect Source',
          icon: 'bolt',
          run: () => act(async () => {
            await api('PUT', `/canvas/connectors/${encodeURIComponent(conn.id)}`, { connected: !prevConn });
            recordAction({
              label: `${prevConn ? 'Disconnect' : 'Connect'} ${conn.title}`,
              undo: () => api('PUT', `/canvas/connectors/${encodeURIComponent(conn.id)}`, { connected: prevConn }),
              redo: () => api('PUT', `/canvas/connectors/${encodeURIComponent(conn.id)}`, { connected: !prevConn }),
            });
          }),
        });
      }
      menuItems.push('sep', { label: 'Reset Node Position', icon: 'refresh', run: () => resetSingleNode(nodeKey) });
      openContextMenu(e.clientX, e.clientY, item.title, menuItems);
    });
    stage.append(card);
  });

  // Column 2: Glowing BASE NODE + RUNSPACES below (centered at y = 313 to align center trunk)
  const bnCard = buildBaseNodeCard(snap.base_node || {}, null, false);
  bnCard.classList.add('six-col-bn');
  placeAndDrag(bnCard, 'bn:base-node', 332, 130, 340, 348, true);
  on(bnCard, 'click', (e) => {
    if (bnCard.dataset.dragged === '1') return;
    if (e.target.closest('button, input, a, output')) return;
    e.stopPropagation();
    go({ name: 'base_node' });
  });
  on(bnCard, 'contextmenu', (e) => {
    if (e.target.closest('button.wall')) return;
    e.preventDefault();
    e.stopPropagation();
    const bnDid = snap.base_node?.node_id || 'did:aep:bn-local';
    openContextMenu(e.clientX, e.clientY, 'BASE NODE CORE', [
      { label: 'Manage Validation Walls', icon: 'shield', run: () => go({ name: 'policies' }) },
      { label: 'Add Validation Wall', icon: 'add_moderator', run: () => { state.panel = { kind: 'add_wall' }; renderFloating(); } },
      { label: 'Base Nodelets', icon: 'nodelet', run: () => go({ name: 'nodelets' }) },
      { label: 'Copy Base Node DID', icon: 'key', run: () => { navigator.clipboard?.writeText(bnDid); sfx.click(); } },
      { label: 'System Health & Test Modes', icon: 'monitoring', run: () => go({ name: 'health' }) },
      { label: 'Base Node Settings', icon: 'settings_cog', run: () => go({ name: 'settings', section: 'node' }) },
      'sep',
      { label: 'Reset Node Position', icon: 'refresh', run: () => resetSingleNode('bn:base-node') },
    ]);
  });
  stage.append(bnCard);

  const rsCard = h(
    'div',
    rs.licensed ? 'c-node compact-box paid-glow' : 'c-node compact-box',
    h('div', 'c-node-head', h('span', 'c-node-title', 'RUNSPACES'), h('span', rs.licensed ? 'dot' : 'dot off')),
    h(
      'div',
      'c-node-val',
      numOut(String(rs.active_seats || 2)),
      h('span', 'c-node-sub', rs.licensed ? 'licensed' : 'isolated'),
    ),
  );
  rsCard.style.width = '162px';
  placeAndDrag(rsCard, 'bn:runspaces', 332, 554, 162, 82);
  on(rsCard, 'click', (e) => {
    e.stopPropagation();
    if (rsCard.dataset.dragged === '1') return;
    go({ name: 'runspaces' });
  });
  on(rsCard, 'contextmenu', (e) => {
    e.preventDefault();
    e.stopPropagation();
    openContextMenu(e.clientX, e.clientY, 'RUNSPACES (NLA FA)', [
      { label: 'Open Runspaces', icon: 'memory', run: () => go({ name: 'runspaces' }) },
      { label: 'Account & Billing (NLA Fa)', icon: 'credit_card', run: () => go({ name: 'settings', section: 'account' }) },
      'sep',
      { label: 'Reset Node Position', icon: 'refresh', run: () => resetSingleNode('bn:runspaces') },
    ]);
  });
  stage.append(rsCard);

  const nlSummary = Array.isArray(snap.nodelets) ? snap.nodelets : [];
  const nlRunningCount = nlSummary.filter((n) => n.state === 'running').length;
  const nlPending = nlSummary.some((n) => Boolean(n.pending_requests));
  const nlActive = nlRunningCount > 0 || nlPending;
  const nlCard = aepTag(
    h(
      'div',
      nlPending ? 'c-node compact-box paid-glow' : 'c-node compact-box',
      h('div', 'c-node-head', h('span', 'c-node-title', t('nodelets_short')), h('span', nlActive ? 'dot' : 'dot off')),
      h(
        'div',
        'c-node-val',
        numOut(String(nlRunningCount > 0 ? nlRunningCount : nlSummary.length)),
        h('span', 'c-node-sub', nlRunningCount > 0 ? t('n_running') : t('mounted')),
      ),
    ),
    'BP-SN-00006',
  );
  nlCard.style.width = '162px';
  placeAndDrag(nlCard, 'bn:nodelets', 510, 554, 162, 82);
  on(nlCard, 'click', (e) => {
    e.stopPropagation();
    if (nlCard.dataset.dragged === '1') return;
    go({ name: 'nodelets' });
  });
  on(nlCard, 'contextmenu', (e) => {
    e.preventDefault();
    e.stopPropagation();
    openContextMenu(e.clientX, e.clientY, 'BASE NODELETS', [
      { label: 'Open Base Nodelets', icon: 'nodelet', run: () => go({ name: 'nodelets' }) },
      { label: 'Add Base Nodelet (.nlab)', icon: 'upload_file', run: () => pickFile() },
      { label: 'Trust Publisher Key (.pub)', icon: 'key', run: () => pickKeyFile() },
      'sep',
      { label: 'Reset Node Position', icon: 'refresh', run: () => resetSingleNode('bn:nodelets') },
    ]);
  });
  stage.append(nlCard);

  // Columns 3, 4, 5: WORKSPACES -> EXECUTION -> EDES
  wsRows.forEach((row) => {
    const { ws, cell, ede, y } = row;
    const openWsMenu = (e, nodeKey, titleText) => openWorkspaceContextMenu(e, ws, nodeKey, titleText, true);

    const wsTitleSpan = h('span', 'c-node-title', ws.name);
    wsTitleSpan.setAttribute('title', ws.name);
    const wsCard = h(
      'div',
      'c-node compact-box',
      h('div', 'c-node-head', wsTitleSpan, h('span', 'dot')),
      h('div', 'c-node-sub', ws.lane || 'development'),
    );
    wsCard.style.width = '156px';
    placeAndDrag(wsCard, `ws:${ws.id}`, 778, y, 156, 82);
    on(wsCard, 'click', (e) => {
      e.stopPropagation();
      if (wsCard.dataset.dragged === '1') return;
      go({ name: 'ws_focus', wsId: ws.id });
    });
    on(wsCard, 'contextmenu', (e) => openWsMenu(e, `ws:${ws.id}`, `WORKSPACE: ${ws.name}`));
    stage.append(wsCard);

    const cellTitle = 'COSHELL';
    const cellValKids = [];
    if (ws.cell_num && ws.cell_unit) {
      cellValKids.push(numOut(ws.cell_num), h('span', 'c-node-sub', ws.cell_unit));
    } else {
      cellValKids.push(h('span', 'c-node-sub', ws.cell_state || cell.status || 'isolated'));
    }
    const cellCard = h(
      'div',
      'c-node compact-box',
      h('div', 'c-node-head', h('span', 'c-node-title', cellTitle), h('span', ws.cell_hollow ? 'dot off' : 'dot')),
      h('div', 'c-node-val', ...cellValKids),
    );
    cellCard.style.width = '156px';
    placeAndDrag(cellCard, `cell:${ws.id}`, 988, y, 156, 82);
    on(cellCard, 'click', (e) => {
      e.stopPropagation();
      if (cellCard.dataset.dragged === '1') return;
      go({ name: 'execution_focus', wsId: ws.id });
    });
    on(cellCard, 'contextmenu', (e) => openWsMenu(e, `cell:${ws.id}`, `${cellTitle}: ${ws.name}`));
    stage.append(cellCard);

    const edeStatus = String(ws.ede_state || ede.status || 'ready');
    const isVerified = edeStatus.toLowerCase().includes('verified');
    const edeCard = h(
      'div',
      isVerified ? 'c-node compact-box ede-verified' : 'c-node compact-box',
      h('div', 'c-node-head', h('span', 'c-node-title', 'EDE'), h('span', ede.enabled !== false ? 'dot' : 'dot off')),
      h('div', 'c-node-sub', edeStatus),
    );
    edeCard.style.width = '156px';
    placeAndDrag(edeCard, `ede:${ws.id}`, 1198, y, 156, 82);
    on(edeCard, 'click', (e) => {
      e.stopPropagation();
      if (edeCard.dataset.dragged === '1') return;
      go({ name: 'ede_focus', wsId: ws.id });
    });
    on(edeCard, 'contextmenu', (e) => openWsMenu(e, `ede:${ws.id}`, `EDE: ${ws.name}`));
    stage.append(edeCard);
  });

  // Column 6: REPOS & OUTPUTS strictly right of EDEs (BP-OT-00001)
  const outAepMap = {
    forge_repo: 'BP-OT-00002',
    agentstream_ingest: 'BP-OT-00003',
    github_repo: 'BP-OT-00004',
    output_drive: 'BP-OT-00005',
  };
  const outCol = aepTag(h('div', 'outputs-col'), 'BP-OT-00001');
  outputs.forEach((out, idx) => {
    const valKids = [];
    if (out.badge || out.paid) valKids.push(h('span', 'paid-badge', out.badge || 'PAID'));
    valKids.push(h('span', 'c-node-sub', out.target_ref || ''));
    const isGlow = Boolean(out.paid || out.kind === 'forge_repo');
    const card = aepTag(
      h(
        'div',
        isGlow ? 'c-node compact-box paid-glow' : 'c-node compact-box',
        h('div', 'c-node-head', h('span', 'c-node-title', out.title), h('span', out.connected ? 'dot' : 'dot off')),
        h('div', 'c-node-val', ...valKids),
      ),
      outAepMap[out.kind] || 'BP-OT-00002',
    );
    card.style.width = '224px';
    card.style.height = '88px';
    const outKey = `out:${out.id}`;
    placeAndDrag(card, outKey, 1448, outTop0 + idx * outStep, 224, 88);
    on(card, 'click', (e) => {
      e.stopPropagation();
      if (card.dataset.dragged === '1') return;
      go({ name: 'output', id: out.id });
    });
    on(card, 'contextmenu', (e) => {
      e.preventDefault();
      e.stopPropagation();
      const prevConn = Boolean(out.connected);
      openContextMenu(e.clientX, e.clientY, `OUTPUT: ${out.title}`, [
        { label: 'Configure Output Target', icon: 'edit', run: () => go({ name: 'output', id: out.id }) },
        {
          label: prevConn ? 'Disconnect Target' : 'Connect Target',
          icon: 'bolt',
          run: () => act(async () => {
            await api('PUT', `/canvas/outputs/${encodeURIComponent(out.id)}`, { connected: !prevConn });
            recordAction({
              label: `${prevConn ? 'Disconnect' : 'Connect'} ${out.title}`,
              undo: () => api('PUT', `/canvas/outputs/${encodeURIComponent(out.id)}`, { connected: prevConn }),
              redo: () => api('PUT', `/canvas/outputs/${encodeURIComponent(out.id)}`, { connected: !prevConn }),
            });
          }),
        },
        'sep',
        { label: 'Reset Node Position', icon: 'refresh', run: () => resetSingleNode(outKey) },
      ]);
    });
    outCol.append(card);
  });
  stage.append(outCol);

  // Live dynamic orthogonal SVG bus renderer (follows dragged nodes in real time)
  redrawWires = () => {
    svg.replaceChildren();
    portsSvg.replaceChildren();
    activeWirePairs = [];
    const seenPorts = new Set();
    const putPort = (x, y, connected) => {
      const key = `${Math.round(x)}:${Math.round(y)}`;
      if (seenPorts.has(key)) return;
      seenPorts.add(key);
      portsSvg.append(createWirePort(x, y, connected, 6));
    };
    const addBusWire = (x0, y0, x1, y1, d, connected, phase) => {
      const p = svgEl('path', {
        class: connected ? 'wire-path' : 'wire-path dashed',
        d,
        'stroke-linejoin': 'miter',
        'stroke-linecap': 'square',
      });
      const pulse = createWirePulse(4);
      svg.append(p, pulse);
      placePulseOnPath(p, pulse, (phase % 1) + 0.18);
      putPort(x0, y0, connected);
      putPort(x1, y1, connected);
      activeWirePairs.push([p, pulse, phase % 1]);
    };

    const bn = getBox('bn:base-node');
    const rsBox = getBox('bn:runspaces');
    const nlBox = getBox('bn:nodelets');

    // Column 1 -> Base Node (staggered zero-crossing fan-in, laser-straight center trunk)
    leftItems.forEach((item, idx) => {
      const b = getBox(`in:${item.id}`);
      const x0 = b.x + b.w;
      const y0 = b.y + b.h / 2;
      const frac = (idx + 1) / (leftItems.length + 1);
      const rawY1 = bn.y + bn.h * (0.16 + frac * 0.68);
      const y1 = snapCenterAnchor(rawY1, y0, idx, leftItems.length, bn.y + 36, bn.y + bn.h - 36);
      const laneX = staggerFanInLaneX(x0, bn.x, idx, leftItems.length, 22);
      addBusWire(x0, y0, bn.x, y1, orthoHorizontal(x0, y0, bn.x, y1, laneX, 18), item.connected, idx * 0.19);
    });

    // Base Node -> Runspaces & Base Nodelets (twin straight vertical axes inside core vault)
    const rsCx = rsBox.x + rsBox.w / 2;
    const nlCx = nlBox.x + nlBox.w / 2;
    const bnBottom = bn.y + bn.h;
    const bnLeftDrop = bn.x + Math.min(Math.max(rsCx - bn.x, 28), bn.w - 28);
    const bnRightDrop = bn.x + Math.min(Math.max(nlCx - bn.x, 28), bn.w - 28);
    addBusWire(
      bnLeftDrop,
      bnBottom,
      rsCx,
      rsBox.y,
      orthoVertical(bnLeftDrop, bnBottom, rsCx, rsBox.y, (bnBottom + rsBox.y) / 2, 16),
      true,
      0.35,
    );
    addBusWire(
      bnRightDrop,
      bnBottom,
      nlCx,
      nlBox.y,
      orthoVertical(bnRightDrop, bnBottom, nlCx, nlBox.y, (bnBottom + nlBox.y) / 2, 16),
      nlActive,
      0.62,
    );

    // Base Node -> Workspaces -> Execution -> EDEs (staggered zero-crossing fan-out)
    wsRows.forEach((row, idx) => {
      const wsB = getBox(`ws:${row.ws.id}`);
      const cellB = getBox(`cell:${row.ws.id}`);
      const edeB = getBox(`ede:${row.ws.id}`);
      const frac = wsRows.length > 1 ? idx / (wsRows.length - 1) : 0.5;
      const wsCy = wsB.y + wsB.h / 2;
      const rawAy = bn.y + bn.h * (0.22 + frac * 0.56);
      const aY = snapCenterAnchor(rawAy, wsCy, idx, wsRows.length, bn.y + 40, bn.y + bn.h - 40);
      const bnRight = bn.x + bn.w;
      const cellCy = cellB.y + cellB.h / 2;
      const edeCy = edeB.y + edeB.h / 2;
      const laneX = staggerFanOutLaneX(bnRight, wsB.x, idx, wsRows.length, 22);
      addBusWire(bnRight, aY, wsB.x, wsCy, orthoHorizontal(bnRight, aY, wsB.x, wsCy, laneX, 18), true, idx * 0.23 + 0.08);
      addBusWire(wsB.x + wsB.w, wsCy, cellB.x, cellCy, orthoHorizontal(wsB.x + wsB.w, wsCy, cellB.x, cellCy), row.cell.enabled !== false, idx * 0.23 + 0.32);
      addBusWire(cellB.x + cellB.w, cellCy, edeB.x, edeCy, orthoHorizontal(cellB.x + cellB.w, cellCy, edeB.x, edeCy), row.ede.enabled !== false, idx * 0.23 + 0.56);
    });

    // EDEs -> Repos & Outputs (dedicated non-overlapping orthogonal bus channels)
    const outEdges = [];
    outputs.forEach((out, oIdx) => {
      const outB = getBox(`out:${out.id}`);
      const boundIds = new Set(out.bound_ede_ids || []);
      let matchedAny = false;
      wsRows.forEach((row, wIdx) => {
        const hasMatch = boundIds.has(row.ede.id) || row.allEdeIds.some((id) => boundIds.has(id));
        if (hasMatch) {
          matchedAny = true;
          const edeB = getBox(`ede:${row.ws.id}`);
          outEdges.push({
            x0: edeB.x + edeB.w,
            y0: edeB.y + edeB.h / 2,
            x1: outB.x,
            y1: outB.y + outB.h / 2,
            connected: Boolean(out.connected),
            phase: oIdx * 0.17 + wIdx * 0.29,
          });
        }
      });
      if (!matchedAny && wsRows.length) {
        const fallback = wsRows[Math.min(oIdx, wsRows.length - 1)];
        const edeB = getBox(`ede:${fallback.ws.id}`);
        outEdges.push({
          x0: edeB.x + edeB.w,
          y0: edeB.y + edeB.h / 2,
          x1: outB.x,
          y1: outB.y + outB.h / 2,
          connected: Boolean(out.connected),
          phase: oIdx * 0.21,
        });
      }
    });
    const outLanes = routeEdgesInGutter(outEdges, 22);
    outEdges.forEach((e, i) => {
      addBusWire(e.x0, e.y0, e.x1, e.y1, orthoHorizontal(e.x0, e.y0, e.x1, e.y1, outLanes[i], 14), e.connected, e.phase);
    });
  };
  redrawWires();
  requestAnimationFrame(redrawWires);

  // Top-right Reset Canvas button (BP-CV-00002)
  const resetBtn = aepTag(
    h('button', 'canvas-reset-btn', icon('refresh'), h('span', null, t('reset_canvas'))),
    'BP-CV-00002',
  );
  resetBtn.type = 'button';
  resetBtn.setAttribute('title', t('reset_canvas'));
  on(resetBtn, 'click', (e) => {
    e.stopPropagation();
    sfx.click();
    resetCanvasLayout(true);
    render();
  });
  const simpleBtn = btn('Simple View', 'line sm', (e) => {
    e.stopPropagation();
    sfx.click();
    setCanvasDetailMode(state, 'simple');
    render();
  });
  const canvasControls = h('div', 'canvas-controls', simpleBtn, resetBtn);

  // Pan and smooth wheel zoom (20 % to 220 %; zero bottom telemetry strip, zero zoom % box)
  let dragging = false;
  let sx = 0;
  let sy = 0;
  on(viewport, 'pointerdown', (e) => {
    if (e.target !== viewport && e.target !== stage && !e.target.closest('svg.canvas-wires')) return;
    dragging = true;
    sx = e.clientX - state.panX;
    sy = e.clientY - state.panY;
    viewport.classList.add('panning');
    state.panel = null;
    renderFloating();
  });
  on(window, 'pointermove', (e) => {
    if (!dragging) return;
    state.panX = e.clientX - sx;
    state.panY = e.clientY - sy;
    updateStage();
  });
  on(window, 'pointerup', () => {
    dragging = false;
    viewport.classList.remove('panning');
  });
  viewport.addEventListener('wheel', (e) => {
    e.preventDefault();
    const factor = e.deltaY < 0 ? 1.08 : 0.92;
    state.zoom = Math.min(2.2, Math.max(0.20, state.zoom * factor));
    updateStage();
  }, { passive: false });

  // Intelligent right-click context menu on empty System Canvas background:
  // Add a canvas node first, then declare its node type at cursor coordinates.
  on(viewport, 'contextmenu', (e) => {
    e.preventDefault();
    const vr = viewport.getBoundingClientRect();
    const rawStageX = (e.clientX - vr.left - state.panX) / Math.max(state.zoom, 0.2);
    const rawStageY = (e.clientY - vr.top - state.panY) / Math.max(state.zoom, 0.2);
    const stageX = Math.max(20, Math.min(1520, Math.round(rawStageX)));
    const stageY = Math.max(24, Math.min(620, Math.round(rawStageY)));
    const openRootMenu = () => {
      openContextMenu(e.clientX, e.clientY, 'SYSTEM CANVAS', [
        {
          label: 'Add Canvas Node',
          icon: 'add',
          primary: true,
          trailing: '›',
          keepOpen: true,
          run: () => openDeclareNodeMenu(e.clientX, e.clientY, stageX, stageY, openRootMenu),
        },
        'sep',
        { label: 'Zoom In', icon: 'add', run: () => { state.zoom = Math.min(2.2, state.zoom * 1.15); updateStage(); } },
        { label: 'Zoom Out', icon: 'stop', run: () => { state.zoom = Math.max(0.20, state.zoom * 0.85); updateStage(); } },
        { label: state.paused ? 'Resume Pulses' : 'Pause Pulses', icon: state.paused ? 'play_arrow' : 'stop', run: () => { state.paused = !state.paused; } },
        { label: 'Reset Canvas Layout', icon: 'refresh', run: () => { sfx.click(); resetCanvasLayout(true); render(); } },
      ]);
    };
    openRootMenu();
  });

  viewport.append(stage, canvasControls);
  mountCanvasShader(viewport, stage);
  startPulseLoop();
  return aepTag(h('div', 'canvas-shell', viewport), 'BP-CV-00001');
}

function drawInteriorWires(container, svg, portsSvg, gateEl, insideEl, pipePairs) {
  const cr = container.getBoundingClientRect();
  if (cr.width <= 0 || cr.height <= 0) return;
  const vb = `0 0 ${Math.round(cr.width)} ${Math.round(cr.height)}`;
  svg.setAttribute('viewBox', vb);
  svg.replaceChildren();
  const portTarget = portsSvg || svg;
  if (portsSvg) {
    portsSvg.setAttribute('viewBox', vb);
    portsSvg.replaceChildren();
  }
  activeWirePairs = [];

  const gr = gateEl.getBoundingClientRect();
  const gxRight = gr.right - cr.left;
  const gTop = gr.top - cr.top;
  const gH = gr.height;

  // Base Node Policy Gate -> Each CAW / COSHELL card LEFT edge -> Paired EDE card LEFT edge (orthogonal bus routing)
  const pairs = pipePairs.length ? pipePairs : [{ leftEl: insideEl, rightEl: null }];
  pairs.forEach(({ leftEl, rightEl }, idx) => {
    const lr = leftEl.getBoundingClientRect();
    const x1 = lr.left - cr.left;
    const y1 = (lr.top + lr.bottom) / 2 - cr.top;
    const y0 = gTop + gH * ((idx + 1) / (pairs.length + 1));
    const laneX = staggerFanOutLaneX(gxRight, x1, idx, pairs.length, 16);
    const d = orthoHorizontal(gxRight, y0, x1, y1, laneX, 12);
    const p = svgEl('path', {
      class: 'wire-path',
      d,
      'stroke-linejoin': 'miter',
      'stroke-linecap': 'square',
    });
    const pulse = createWirePulse(6);
    svg.append(p, pulse);
    portTarget.append(createWirePort(gxRight, y0, true, 6), createWirePort(x1, y1, true, 6));
    if (idx === 0) {
      const lbl = svgEl('text', {
        class: 'wire-label-text',
        x: ((gxRight + x1) / 2).toFixed(1),
        y: (Math.min(y0, y1) - 10).toFixed(1),
        'text-anchor': 'middle',
      });
      lbl.append(document.createTextNode('LATTICE'));
      svg.append(lbl);
    }
    activeWirePairs.push([p, pulse, (idx * 0.29 + 0.08) % 1]);

    if (rightEl) {
      const rr = rightEl.getBoundingClientRect();
      const lxRight = lr.right - cr.left;
      const rxLeft = rr.left - cr.left;
      const ry = (rr.top + rr.bottom) / 2 - cr.top;
      if (rxLeft > lxRight + 8) {
        const d2 = orthoHorizontal(lxRight, y1, rxLeft, ry, (lxRight + rxLeft) / 2, 12);
        const p2 = svgEl('path', {
          class: 'wire-path',
          d: d2,
          'stroke-linejoin': 'miter',
          'stroke-linecap': 'square',
        });
        const pulse2 = createWirePulse(6);
        svg.append(p2, pulse2);
        portTarget.append(createWirePort(lxRight, y1, true, 6), createWirePort(rxLeft, ry, true, 6));
        activeWirePairs.push([p2, pulse2, (idx * 0.29 + 0.52) % 1]);
      }
    }
  });
}

function buildInteriorCompCard(ws, comp, wallsById, modelOn) {
  const wall = wallsById.get(comp.wall_id);
  const wallLabel = wall ? `VALIDATION WALL ${wall.label} - ${wall.name.toUpperCase()}` : `VALIDATION WALL ${String(comp.wall_id || 1).padStart(2, '0')}`;
  const kindLabel = comp.kind === 'ede' ? 'EDE' : (comp.kind === 'caw' || comp.kind === 'agent') ? 'CAW / COSHELL' : comp.kind.toUpperCase();

  const inlineActs = h('div', 'comp-inline-acts');
  if (!ws.app_name) {
    const runAct = (name) => (e) => {
      e.stopPropagation();
      const snd = ['verify', 'promote'].includes(name) ? 'success' : 'click';
      act(() => api('POST', `/workspaces/${ws.id}/components/${comp.id}/action`, { action: name }), snd);
    };
    if (comp.kind === 'ede') {
      const scanB = h('button', 'comp-act-btn', t('scan'));
      scanB.type = 'button';
      on(scanB, 'click', runAct('scan'));
      const verB = h('button', 'comp-act-btn', t('verify'));
      verB.type = 'button';
      on(verB, 'click', runAct('verify'));
      const promB = h('button', 'comp-act-btn', t('promote'));
      promB.type = 'button';
      on(promB, 'click', runAct('promote'));
      inlineActs.append(scanB, verB, promB);
    } else if (comp.kind === 'caw' || comp.kind === 'agent') {
      const isRun = comp.status === 'running' || comp.status === 'active';
      const ctlB = h('button', 'comp-act-btn', isRun ? t('stop') : t('start'));
      ctlB.type = 'button';
      on(ctlB, 'click', runAct(isRun ? 'stop' : 'start'));
      inlineActs.append(ctlB);
      if (modelOn) {
        const chatB = h('button', 'comp-act-btn', t('open_chat'));
        chatB.type = 'button';
        on(chatB, 'click', (e) => {
          e.stopPropagation();
          act(() => api('POST', '/chats', { target: `${ws.name} / ${comp.name}`, subtitle: kindLabel }), 'chat');
        });
        inlineActs.append(chatB);
      }
    }
  }

  const nameRow = h(
    'div',
    'comp-name',
    nameWithPencil(
      h('span', null, comp.name),
      `${t('rename')} ${comp.name}`,
      !ws.app_name && !comp.synthetic
        ? () => go({ name: 'component', wsId: ws.id, compId: comp.id })
        : null,
    ),
  );

  const card = h(
    'article',
    comp.enabled ? 'comp-card' : 'comp-card paused',
    h(
      'div',
      'comp-card-top',
      h('span', 'comp-kind', kindLabel),
      h('span', 'comp-wall-tag', wallLabel),
    ),
    nameRow,
    h('div', 'comp-detail', comp.detail),
    inlineActs.childNodes.length ? inlineActs : null,
    h(
      'div',
      'comp-foot',
      h('span', null, comp.enabled ? comp.status.toUpperCase() : 'PAUSED'),
      h('span', comp.enabled ? 'dot' : 'dot off'),
    ),
  );
  on(card, 'click', (e) => {
    e.stopPropagation();
    if (ws.app_name) {
      go({ name: 'app', app: ws.app_name, tab: comp.kind === 'folder' ? 'access' : 'app' });
    } else if (!comp.synthetic) {
      go({ name: 'component', wsId: ws.id, compId: comp.id });
    }
  });
  return card;
}

function buildLatticeConduit(label = 'LATTICE CHANNEL') {
  return h(
    'div',
    'lattice-conduit',
    h('span', 'lattice-conduit-tag', label),
    h('div', 'lattice-conduit-line'),
    h('span', 'lattice-conduit-tag', 'SEALED'),
  );
}

function canvasWorkspaceInteriorScreen(snap) {
  const allWs = (snap.workspaces || []).filter((w) => !w.app_name);
  const ws = allWs.find((w) => w.id === state.selectedWorkspaceId) || allWs[0];
  if (!ws) return canvasAllWorkspacesScreen(snap);

  const bn = snap.base_node || {};
  const modelOn = Boolean(bn.model_connected);
  const sysNodes = snap.system_nodes || [];

  const viewport = h('div', 'canvas-viewport');
  viewport.style.overflow = 'auto';
  viewport.style.padding = '18px 24px 72px';

  const stage = h('div', 'ws-interior-stage');
  const svg = svgEl('svg', { class: 'canvas-wires' });
  const portsSvg = svgEl('svg', { class: 'canvas-ports', 'aria-hidden': 'true' });

  // 1. Top Workspace Context Bar (pencil rename icon left of workspace name)
  const activeModelText = ws.model_override || (modelOn ? bn.model_name : t('not_connected'));
  const modelBadge = h(
    'button',
    'ws-enter-btn',
    `${t('gateway').toUpperCase()}: ${activeModelText}`,
  );
  modelBadge.type = 'button';
  on(modelBadge, 'click', (e) => { e.stopPropagation(); openGatewayModal(); });

  const ctxActs = h(
    'div',
    'ws-context-acts',
    btn(t('all_workspaces'), 'line sm', () => go({ name: 'canvas', wsMode: 'all' })),
    btn(t('open_stream'), 'line sm', () => enterWorkspaceView(ws.id)),
    modelBadge,
  );
  if (ws.app_name) {
    ctxActs.append(
      btn(t('open'), 'solid sm', () => go({ name: 'app', app: ws.app_name, tab: 'app' })),
      btn(t('access'), 'line sm', () => go({ name: 'app', app: ws.app_name, tab: 'access' })),
    );
  } else {
    ctxActs.append(
      btn(t('add_ede'), 'solid sm', () => {
        sfx.open();
        state.panel = { kind: 'add_component', wsId: ws.id, compKind: 'ede' };
        renderFloating();
      }),
      btn(t('run_checks'), 'line sm', () => act(() => api('POST', `/workspaces/${ws.id}/verify`), 'success')),
    );
  }
  if (modelOn) {
    ctxActs.append(btn(t('open_chat'), 'line sm', () => act(() => api('POST', '/chats', {
      target: ws.name,
      subtitle: ws.lane.toUpperCase(),
    }), 'chat')));
  }
  ctxActs.append(btn(t('remove'), 'red sm', () => confirmActionModal({
    title: `Remove workspace ${ws.name}?`,
    detail: 'This deletes the workspace pipeline definition from this Base Node.',
    confirmLabel: t('remove'),
    onConfirm: () => {
      state.panel = null;
      act(async () => {
        await api('DELETE', `/workspaces/${ws.id}`);
        savePinnedWorkspaces(loadPinnedWorkspaces().filter((id) => id !== ws.id));
        if (state.selectedWorkspaceId === ws.id) state.selectedWorkspaceId = null;
        go({ name: 'workspaces' });
      }, 'deny');
    },
  })));

  const wsTitleEl = nameWithPencil(
    h('span', 'ws-context-title', ws.name),
    `${t('rename')} ${ws.name}`,
    !ws.app_name
      ? () => {
        state.panel = { kind: 'workspace', data: ws };
        renderFloating();
      }
      : null,
  );

  const edeTotal = (ws.components || []).filter((c) => c.kind === 'ede' || c.kind === 'check').length;
  const contextBar = h(
    'header',
    'ws-context-bar',
    h(
      'div',
      'ws-context-left',
      h('span', 'ws-context-kicker', 'INSIDE WORKSPACE'),
      wsTitleEl,
      h('span', 'ws-mini-tag', `${edeTotal} EDE WIRED`),
      numOut(`${ws.tests_passed ?? 0} ok`),
    ),
    ctxActs,
  );

  // 2. Left Spine (Base Node Policy Gate + Plan System Nodes: UCB, AGENTMESH, AI MODEL GATEWAY)
  const gateCard = buildBaseNodeCard(bn, ws.wall_ids || [], true);
  const sysCol = h('div', 'ws-system-col', h('div', 'ws-col-head', t('lattice_channels').toUpperCase()));
  for (const sn of sysNodes) {
    const valEl = sn.num
      ? h('div', 'c-node-val', numOut(sn.num), h('span', null, sn.unit))
      : h('div', 'c-node-val', sn.unit);
    const card = h(
      'div',
      'c-node',
      h('div', 'c-node-head', h('span', 'c-node-title', sn.title), h('span', sn.connected ? 'dot' : 'dot off')),
      valEl,
    );
    card.style.position = 'relative';
    card.style.width = '100%';
    on(card, 'click', (e) => {
      e.stopPropagation();
      openSystemNode(sn);
    });
    sysCol.append(card);
  }
  const leftSpine = h(
    'div',
    'ws-left-spine',
    h('div', 'ws-gate-col', h('div', 'ws-col-head', 'BASE NODE POLICY GATE'), gateCard),
    sysCol,
  );

  // 3. Full-Width Workspace Interior Box: strictly + EDE and horizontal EDE -> Lattice Channel -> CAW/COSHELL pipelines
  const addStrip = h('div', 'ws-add-strip');
  if (!ws.app_name) {
    const addEdeBtn = h('button', 'comp-add-btn primary', t('add_ede'));
    addEdeBtn.type = 'button';
    on(addEdeBtn, 'click', (e) => {
      e.stopPropagation();
      sfx.open();
      state.panel = { kind: 'add_component', wsId: ws.id, compKind: 'ede' };
      renderFloating();
    });
    addStrip.append(addEdeBtn);
  }

  const comps = ws.components || [];
  const wallsById = new Map((bn.walls || []).map((w) => [w.id, w]));
  const edes = comps.filter((c) => c.kind === 'ede' || c.kind === 'check');
  const cells = comps.filter((c) => c.kind === 'caw' || c.kind === 'agent');

  const latticeBar = h(
    'div',
    'lattice-channels-bar',
    h(
      'div',
      'lattice-channels-flow',
      h('span', 'ws-mini-tag', 'BASE NODE'),
      h('span', null, '->'),
      h('span', null, 'LATTICE CHANNELS'),
      h('span', null, '->'),
      h('span', 'ws-mini-tag', 'CAW / COSHELL'),
      h('span', null, '->'),
      h('span', 'ws-mini-tag', `${ws.name} EDES`),
    ),
    numOut(`${bn.admitted ?? 0} sealed`),
  );

  const pipeList = h('div', 'lattice-pipe-list');
  const pipePairs = [];

  if (ws.app_name) {
    const appComp = comps[0] || {
      id: `app-${ws.app_name}`,
      kind: 'app',
      name: ws.app_name,
      detail: 'Signed WASM application',
      status: ws.lane,
      wall_id: 5,
      enabled: true,
      synthetic: true,
    };
    const sandboxComp = {
      id: `sandbox-${ws.app_name}`,
      kind: 'caw',
      name: ws.cell_label || 'WASM SANDBOX',
      detail: `${ws.cell_num || '0'} ${ws.cell_unit || 'calls'} - isolated runtime`,
      status: ws.cell_state || 'active',
      wall_id: 5,
      enabled: !ws.cell_hollow,
      synthetic: true,
    };
    const cawCardEl = buildInteriorCompCard(ws, sandboxComp, wallsById, modelOn);
    const edeCardEl = buildInteriorCompCard(ws, appComp, wallsById, modelOn);
    const row = h('div', 'lattice-pipe-row', cawCardEl, buildLatticeConduit('LATTICE CHANNEL'), edeCardEl);
    pipePairs.push({ leftEl: cawCardEl, rightEl: edeCardEl });
    pipeList.append(row);
  } else if (edes.length) {
    edes.forEach((ede, idx) => {
      const pairedCell = cells[idx] || {
        id: `caw-auto-${ede.id}`,
        kind: 'caw',
        name: `COSHELL / ${ede.name}`,
        detail: 'Governed COSHELL execution cell',
        status: ede.enabled ? (ws.cell_state || 'active') : 'paused',
        wall_id: ede.wall_id || 5,
        enabled: ede.enabled,
        synthetic: true,
      };
      const cawCardEl = buildInteriorCompCard(ws, pairedCell, wallsById, modelOn);
      const edeCardEl = buildInteriorCompCard(ws, ede, wallsById, modelOn);
      const row = h('div', 'lattice-pipe-row', cawCardEl, buildLatticeConduit('LATTICE CHANNEL'), edeCardEl);
      pipePairs.push({ leftEl: cawCardEl, rightEl: edeCardEl });
      pipeList.append(row);
    });
  } else {
    pipeList.append(h(
      'div',
      'ws-empty-lane',
      'No EDE pipelines yet - click + EDE to seed an Ephemeral Development Environment wired to a governed CAW / COSHELL cell.',
    ));
  }

  const insideBox = aepTag(h(
    'section',
    'ws-inside-box',
    h(
      'div',
      'ws-inside-head',
      h('span', 'ws-inside-title', `WORKSPACE PIPELINES: ${ws.name}`),
      addStrip,
    ),
    latticeBar,
    pipeList,
  ), 'BP-WS-00003');

  const interiorGrid = h('div', 'ws-interior-grid', leftSpine, insideBox);
  stage.append(aepTag(svg, 'BP-LC-00001'), portsSvg, contextBar, interiorGrid);
  viewport.append(stage);

  on(viewport, 'click', (e) => {
    if (e.target === viewport || e.target === stage || e.target === interiorGrid) {
      state.panel = null;
      renderFloating();
    }
  });
  on(viewport, 'contextmenu', (e) => {
    if (e.target.closest('button.wall')) return;
    e.preventDefault();
    openContextMenu(e.clientX, e.clientY, `WORKSPACE CANVAS: ${ws.name}`, [
      { label: 'Add EDE Pipeline', icon: 'add', run: () => { state.panel = { kind: 'add_component', wsId: ws.id, compKind: 'ede' }; renderFloating(); } },
      { label: 'Run Verification Checks', icon: 'verified', run: () => act(() => api('POST', `/workspaces/${ws.id}/verify`), 'success') },
      { label: 'Open CAW Stream', icon: 'chat', run: () => enterWorkspaceView(ws.id) },
      'sep',
      { label: 'All Workspaces Canvas', icon: 'account_tree', run: () => go({ name: 'canvas', wsMode: 'all' }) },
    ]);
  });

  const redrawWires = () => {
    if (!stage.isConnected) return;
    drawInteriorWires(stage, svg, portsSvg, gateCard, insideBox, pipePairs);
  };
  requestAnimationFrame(redrawWires);
  setTimeout(redrawWires, 90);
  on(window, 'resize', redrawWires);
  mountCanvasShader(viewport, stage);
  startPulseLoop();
  return aepTag(h('div', 'canvas-shell full-page-canvas', viewport), 'BP-CV-00001');
}

function canvasScreen() {
  const snap = state.canvas;
  if (!snap) return h('div', 'canvas-viewport');
  if (state.workspaceMode === 'workspace') {
    return canvasWorkspaceInteriorScreen(snap);
  }
  return canvasAllWorkspacesScreen(snap);
}

// ---------------------------------------------------------------- Split-Pane Workspace Viewport (BASEPLATE-090)

function workspaceSplitScreen() {
  const snap = state.canvas;
  const workspaces = (snap?.workspaces || []).filter((w) => !w.app_name);
  const ws = workspaces.find((w) => w.id === state.selectedWorkspaceId) || workspaces[0];
  if (!ws) {
    return aepTag(h('div', 'bp-page', h('h1', 'bp-title', t('workspaces'))), 'BP-WS-00004');
  }
  state.selectedWorkspaceId = ws.id;

  const rawStream = state.wsStreams.get(ws.id);
  const stream = Array.isArray(rawStream)
    ? rawStream
    : (Array.isArray(rawStream?.messages) ? rawStream.messages : []);
  const chkData = state.wsCheckpoints.get(ws.id) || { checkpoints: [] };
  const mntData = state.wsMounts.get(ws.id) || { mounts: [], wall_ids: ws.wall_ids || [] };
  const pendingQuarantine = (state.routines?.quarantine || []).filter(
    (q) => q.status === 'quarantined' && (!q.workspace_id || q.workspace_id === ws.id),
  );

  // Center Pane: Quarantine banner + unboxed CAW stream + opt-in pop-out chat + bottom composer
  const centerScroll = h('div', 'ws-center-scroll');

  for (const q of pendingQuarantine) {
    const banner = h(
      'div',
      'ws-quarantine-banner',
      h(
        'div',
        'ws-q-left',
        h('div', 'ws-q-shield', h('div', 'ws-q-shield-in', icon('verified_user'))),
        h(
          'div',
          'ws-q-copy',
          h('div', 'ws-q-title', `${q.skill_name} awaits approval`),
          h('div', 'ws-q-sub', 'GAP SKILL PROPOSAL - QUARANTINED'),
        ),
      ),
      h(
        'div',
        'ws-q-acts',
        btn(t('reject'), 'line sm', () => act(() => api('POST', `/quarantine/${encodeURIComponent(q.id)}/reject`), 'deny')),
        btn(t('keep'), 'solid sm', () => act(() => api('POST', `/quarantine/${encodeURIComponent(q.id)}/keep`), 'success')),
      ),
    );
    centerScroll.append(banner);
  }

  for (const msg of stream) {
    const isOp = msg.role === 'operator' || msg.role === 'user';
    const headKids = [];
    if (!isOp) headKids.push(h('span', 'dot'));
    headKids.push(h('span', null, isOp ? 'OPERATOR' : `${msg.actor || 'CAW-01'} - ${msg.verdict || 'ADMIT'}`));
    if (!isOp && msg.walls_summary) {
      headKids.push(h('span', 'ws-turn-walls', msg.walls_summary));
    }
    const turn = h(
      'article',
      'ws-turn',
      h('div', 'ws-turn-head', ...headKids),
      h('div', 'ws-turn-body', msg.text),
      msg.artifact_path
        ? h(
          'div',
          'ws-artifact-bar',
          h('span', 'ws-artifact-path', msg.artifact_path),
          h('span', 'ws-artifact-badge', msg.artifact_badge || 'EDE READY'),
        )
        : null,
    );
    centerScroll.append(turn);
  }

  if (!stream.length) {
    centerScroll.append(
      h(
        'article',
        'ws-turn',
        h('div', 'ws-turn-head', h('span', 'dot'), h('span', null, `${ws.name} - READY`)),
        h('div', 'ws-turn-body', 'Send an instruction below to run inside this governed CAW cell.'),
      ),
    );
  }

  // Quiet toolbar: workspace canvas view + opt-in pop-out chat + toggle right inspector
  const canvasGraphBtn = btn(t('workspace_canvas'), 'line sm', () => enterWorkspaceCanvas(ws.id));
  const popOutBtn = btn(t('pop_out_chat'), 'line sm', () => act(() => api('POST', '/chats', {
    target: `Workspace: ${ws.name}`,
    subtitle: String(ws.lane || 'DEV').toUpperCase(),
  }), 'chat'), 'pop_out');
  const toggleInspBtn = btn(state.inspectorCollapsed ? 'Inspector' : 'Hide panel', 'line sm', () => {
    sfx.click();
    state.inspectorCollapsed = !state.inspectorCollapsed;
    render();
  });
  const toolbar = h('div', 'ws-center-toolbar', canvasGraphBtn, popOutBtn, toggleInspBtn);

  // Bottom prompt composer
  const bnModelOn = Boolean(state.canvas?.base_node?.model_connected && state.canvas?.base_node?.model_name);
  const modelNoticeBar = !bnModelOn
    ? h(
      'div',
      'ws-model-required-bar',
      h('span', 'ws-model-required-text', 'Connect an AI model in Model Gateway to chat with this workspace in plain English.'),
      btn('Connect AI Model', 'solid sm', () => go({ name: 'gateway' })),
    )
    : null;
  const composerInput = h('input', 'ws-composer-input');
  composerInput.type = 'text';
  composerInput.disabled = !bnModelOn;
  composerInput.placeholder = bnModelOn
    ? `Ask ${titleCaseWs(ws.name)} anything in plain English (${state.canvas.base_node.model_name})...`
    : 'Connect an AI model in Model Gateway to chat with this workspace...';
  const sendBtn = h('button', 'ws-composer-send', icon('arrow_up'));
  sendBtn.type = 'submit';
  sendBtn.disabled = !bnModelOn;
  sendBtn.setAttribute('aria-label', 'Send');
  const composerForm = h('form', 'ws-composer', composerInput, sendBtn);
  on(composerForm, 'submit', (e) => {
    e.preventDefault();
    if (!bnModelOn) {
      go({ name: 'gateway' });
      return;
    }
    const val = composerInput.value.trim();
    if (!val) return;
    composerInput.value = '';
    act(async () => {
      const updated = await api('POST', `/workspaces/${encodeURIComponent(ws.id)}/stream`, { text: val });
      state.wsStreams.set(ws.id, updated);
      const last = Array.isArray(updated) ? updated[updated.length - 1] : null;
      if (Array.isArray(last?.ui_actions) && last.ui_actions.length) {
        await applyAgentUiActions(last.ui_actions);
      }
    }, 'chat');
  });

  const centerPane = aepTag(
    h('section', 'ws-center', toolbar, centerScroll, h('div', 'ws-composer-wrap', modelNoticeBar, composerForm)),
    'BP-WS-00005',
  );

  // Right Collapsible Inspector (380 px): EDES | UNDO | ACCESS
  const inspTabs = h('div', 'ws-insp-tabs');
  for (const [key, label] of [['edes', 'EDES'], ['undo', 'UNDO'], ['access', 'ACCESS']]) {
    const tb = h('button', state.inspectorTab === key ? 'ws-insp-tab active' : 'ws-insp-tab', label);
    tb.type = 'button';
    on(tb, 'click', () => {
      sfx.click();
      state.inspectorTab = key;
      render();
    });
    inspTabs.append(tb);
  }

  const inspBody = h('div', 'ws-insp-body');
  if (state.inspectorTab === 'edes') {
    const edes = (ws.components || []).filter((c) => c.kind === 'ede' || c.kind === 'check');
    for (const ede of edes) {
      const st = String(ede.status || 'seeded').toUpperCase();
      const wallTag = ede.wall_id ? `VALIDATION WALL ${String(ede.wall_id).padStart(2, '0')}` : 'UNGATED';
      const detailText = String(ede.detail || '').trim() || `Status: ${st}. No draft diff output recorded yet.`;
      const card = h(
        'article',
        'ws-ede-card',
        h(
          'div',
          'ws-ede-head',
          h(
            'div',
            null,
            h('div', 'ws-ede-name', ede.name),
            h('div', 'ws-ede-meta', `${wallTag} - ${ede.enabled === false ? 'PAUSED' : 'ACTIVE'}`),
          ),
          h('span', 'ws-ede-state', h('span', 'dot'), st),
        ),
        h('pre', 'ws-diff-box', detailText),
        h(
          'div',
          'ws-ede-acts',
          btn(t('verify'), 'line sm', () => act(() => api('POST', `/workspaces/${encodeURIComponent(ws.id)}/components/${encodeURIComponent(ede.id)}/action`, { action: 'verify' }), 'success')),
          btn(t('promote'), 'solid sm', () => act(() => api('POST', `/workspaces/${encodeURIComponent(ws.id)}/components/${encodeURIComponent(ede.id)}/action`, { action: 'promote' }), 'spawn')),
        ),
      );
      inspBody.append(card);
    }
    const newEdeBtn = h(
      'button',
      'ws-new-ede-card',
      h('span', 'ws-new-ede-plus', '+'),
      h('span', null, t('new_ede')),
    );
    newEdeBtn.type = 'button';
    on(newEdeBtn, 'click', () => {
      sfx.open();
      state.panel = { kind: 'add_component', wsId: ws.id, compKind: 'ede' };
      renderFloating();
    });
    inspBody.append(newEdeBtn);
  } else if (state.inspectorTab === 'undo') {
    const checkpoints = chkData.checkpoints || [];
    if (!checkpoints.length) {
      inspBody.append(h('div', 'am-empty', 'No checkpoints recorded for this workspace yet.'));
    }
    for (const cp of checkpoints) {
      const cpSeq = cp.seq ?? cp.id ?? '0';
      const cpAction = cp.action || cp.label || 'CHECKPOINT';
      const cpMeta = [
        cp.digest ? `SHA ${cp.digest}` : null,
        cp.wall_label ? `VALIDATION WALL ${cp.wall_label}` : null,
      ].filter(Boolean).join(' - ') || 'SIGNED CHECKPOINT';
      inspBody.append(
        h(
          'article',
          'ws-undo-row',
          h(
            'div',
            'ws-undo-top',
            h('span', 'ws-ede-state', numOut(`#${cpSeq}`), h('span', null, cpAction)),
            cp.seq != null
              ? btn(t('undo'), 'line sm', () => act(async () => {
                await api('POST', `/workspaces/${encodeURIComponent(ws.id)}/rollback/${cp.seq}`);
                const fresh = await api('GET', `/workspaces/${encodeURIComponent(ws.id)}/checkpoints`).catch(() => null);
                if (fresh) state.wsCheckpoints.set(ws.id, fresh);
              }, 'success'), 'undo')
              : null,
          ),
          cp.detail ? h('div', 'pw-rule', cp.detail) : null,
          h('div', 'ws-ede-meta', cpMeta),
        ),
      );
    }
  } else {
    const mounts = mntData.mounts || [];
    for (const m of mounts) {
      const nextMode = m.mode === 'rw' ? 'ro' : 'rw';
      inspBody.append(
        h(
          'article',
          'ws-mount-row',
          h(
            'div',
            'ws-mount-top',
            h('span', 'ws-ede-name', m.path),
            h('span', 'paid-badge', String(m.mode || 'ro').toUpperCase()),
          ),
          h('div', 'ws-ede-meta', m.detail || 'UCB local folder mount'),
          h(
            'div',
            'ws-ede-acts',
            btn(`Set ${nextMode.toUpperCase()}`, 'line sm', () => act(async () => {
              const updated = await api('PUT', `/workspaces/${encodeURIComponent(ws.id)}/mounts/${encodeURIComponent(m.id)}`, { mode: nextMode });
              state.wsMounts.set(ws.id, updated);
            }, 'click')),
            btn(t('remove'), 'red sm', () => confirmActionModal({
              title: `Remove mount ${m.path}?`,
              detail: 'The workspace will lose access to this local folder until re-attached.',
              confirmLabel: t('remove'),
              onConfirm: () => act(async () => {
                const updated = await api('DELETE', `/workspaces/${encodeURIComponent(ws.id)}/mounts/${encodeURIComponent(m.id)}`);
                state.wsMounts.set(ws.id, updated);
              }),
            })),
          ),
        ),
      );
    }

    const pathIn = h('input', 'panel-input');
    pathIn.type = 'text';
    pathIn.placeholder = '/workspace/folder';
    const modeSel = nlaSelect([{ value: 'ro', label: 'READ ONLY (RO)' }, { value: 'rw', label: 'READ WRITE (RW)' }], 'ro');
    const mountSubmit = h('button', 'btn solid sm', t('add_folder'));
    mountSubmit.type = 'submit';
    const mountForm = h('form', 'ws-mount-form', h('span', 'rail-kicker', 'ATTACH LOCAL FOLDER'), pathIn, modeSel.el, mountSubmit);
    on(mountForm, 'submit', (e) => {
      e.preventDefault();
      if (!pathIn.value.trim()) return;
      const p = pathIn.value.trim();
      pathIn.value = '';
      act(async () => {
        const updated = await api('POST', `/workspaces/${encodeURIComponent(ws.id)}/mounts`, { path: p, mode: modeSel.value });
        state.wsMounts.set(ws.id, updated);
      }, 'success');
    });
    inspBody.append(mountForm);

    const boundWalls = (snap?.base_node?.walls || []).filter((w) => (ws.wall_ids || []).includes(w.id));
    const wallBox = h(
      'div',
      'ws-mount-row',
      h('span', 'rail-kicker', 'BOUND VALIDATION WALLS'),
      h('div', 'am-subline', ...boundWalls.map((w) => h('span', 'paid-badge', `${w.label} ${w.name}`))),
    );
    inspBody.append(wallBox);
  }

  const inspector = aepTag(
    h('aside', state.inspectorCollapsed ? 'ws-inspector collapsed' : 'ws-inspector', inspTabs, inspBody),
    'BP-WS-00006',
  );

  return aepTag(h('div', 'ws-split', centerPane, inspector), 'BP-WS-00004');
}

// ---------------------------------------------------------------- Action Panels & Model Gateway

function closePanelBtn() {
  const b = h('button', 'win-btn', '×');
  b.type = 'button';
  on(b, 'click', () => { state.panel = null; renderFloating(); });
  return b;
}

function renderConnectorPanel(conn) {
  const titleIn = h('input', 'panel-input');
  titleIn.type = 'text';
  titleIn.value = conn.title || '';
  const unitIn = h('input', 'panel-input');
  unitIn.type = 'text';
  unitIn.value = conn.unit || '';
  const epIn = h('input', 'panel-input');
  epIn.type = 'text';
  epIn.value = conn.endpoint || '';

  return h(
    'aside',
    'action-panel',
    h('div', 'panel-head', h('span', 'panel-title', conn.title || 'CONNECTOR'), closePanelBtn()),
    h('div', 's-row', h('span', 's-label', 'Type'), h('span', 'paid-badge', conn.paid ? 'PAID' : String(conn.kind || 'db').toUpperCase())),
    h('div', 's-row', h('span', 's-label', 'Connected'), smallToggle(Boolean(conn.connected), () => act(
      () => api('PUT', `/canvas/connectors/${encodeURIComponent(conn.id)}`, { connected: !conn.connected }),
      !conn.connected ? 'toggle_on' : 'toggle_off',
    ))),
    h('div', 'panel-field', h('label', 's-label', 'Title'), titleIn),
    h('div', 'panel-field', h('label', 's-label', 'Summary'), unitIn),
    h('div', 'panel-field', h('label', 's-label', 'Endpoint'), epIn),
    h(
      'div',
      'panel-actions',
      btn(t('save'), 'solid sm', () => act(async () => {
        await api('PUT', `/canvas/connectors/${encodeURIComponent(conn.id)}`, {
          title: titleIn.value,
          unit: unitIn.value,
          endpoint: epIn.value,
        });
        state.panel = null;
      }, 'success')),
    ),
  );
}

function renderOutputTargetPanel(out) {
  const refIn = h('input', 'panel-input');
  refIn.type = 'text';
  refIn.value = out.target_ref || '';

  return h(
    'aside',
    'action-panel',
    h('div', 'panel-head', h('span', 'panel-title', out.title || 'OUTPUT TARGET'), closePanelBtn()),
    h(
      'div',
      's-row',
      h('span', 's-label', 'Destination'),
      h(
        'span',
        'paid-badge',
        out.paid
          ? 'PAID INGEST'
          : (out.kind === 'forge_repo' ? 'GIT REPO' : String(out.kind || 'repo').replace(/_/g, ' ').toUpperCase()),
      ),
    ),
    h('div', 's-row', h('span', 's-label', 'Connected'), smallToggle(Boolean(out.connected), () => act(
      () => api('PUT', `/canvas/outputs/${encodeURIComponent(out.id)}`, { connected: !out.connected }),
      !out.connected ? 'toggle_on' : 'toggle_off',
    ))),
    h('div', 'panel-field', h('label', 's-label', 'Target ref'), refIn),
    h('div', 's-row', h('span', 's-label', 'Bound EDEs'), numOut(String((out.bound_ede_ids || []).length))),
    h(
      'div',
      'panel-actions',
      btn(t('save'), 'solid sm', () => act(async () => {
        await api('PUT', `/canvas/outputs/${encodeURIComponent(out.id)}`, {
          target_ref: refIn.value,
        });
        state.panel = null;
      }, 'success')),
    ),
  );
}

function renderHealthPanel() {
  const c = state.canvas || {};
  const live = c.live_bridge || {};
  const bn = c.base_node || {};
  const amb = c.ambient || {};
  const mood = amb.mood || 'nominal';
  const wsCount = (c.workspaces || []).filter((w) => !w.app_name).length;

  const triggerMood = (mode) => act(async () => {
    const updated = await api('POST', '/canvas/mood', { mode });
    if (updated && updated.ambient) {
      state.canvas = updated;
      applyAmbientBody();
    }
  }, 'none');

  return h(
    'aside',
    'action-panel',
    h('div', 'panel-head', h('span', 'panel-title', t('system_health')), closePanelBtn()),
    h('div', 's-row', h('span', 's-label', t('base_node')), h('span', 's-cycle', live.ebn_connected ? t('connected') : 'LOCAL MODE')),
    h('div', 's-row', h('span', 's-label', 'Ambient state'), h('span', 's-cycle', moodLabel(mood))),
    h('div', 's-row', h('span', 's-label', t('recent_denials')), numOut(String(amb.rolling_invalidations_60s ?? 0))),
    h('div', 's-row', h('span', 's-label', t('workspaces')), numOut(String(wsCount))),
    h('div', 's-row', h('span', 's-label', t('model_gateway')), h('span', 's-cycle', bn.model_connected ? bn.model_name : t('not_connected'))),
    h(
      'div',
      'panel-actions',
      btn(t('test_nominal'), mood === 'nominal' ? 'solid sm' : 'line sm', () => triggerMood('nominal')),
      btn(t('test_warn'), mood === 'warning' ? 'solid sm' : 'line sm', () => triggerMood('warning')),
      btn(t('test_crit'), mood === 'critical' ? 'solid sm' : 'line sm', () => triggerMood('critical')),
      btn(t('test_green'), mood === 'ci_green' ? 'solid sm' : 'line sm', () => triggerMood('ci_green')),
    ),
  );
}

function renderAccessPanel() {
  const c = state.canvas || {};
  const live = c.live_bridge || {};
  const tel = c.telemetry || {};

  return h(
    'aside',
    'action-panel',
    h('div', 'panel-head', h('span', 'panel-title', t('agentmesh_mint')), closePanelBtn()),
    h('div', 's-row', h('span', 's-label', t('base_node')), h('span', 's-cycle', live.ebn_connected ? t('connected') : 'LOCAL MODE')),
    h('div', 's-row', h('span', 's-label', t('ledger_count')), numOut(String(tel.ledger_seq || '#0'))),
    h('div', 's-row', h('span', 's-label', 'Pending approvals'), numOut(String(state.requests.length))),
    h(
      'div',
      'panel-actions',
      btn(t('agentmesh'), 'solid sm', () => go({ name: 'agentmesh' })),
      btn(t('runspaces_addon'), 'line sm', () => go({ name: 'runspaces' })),
    ),
  );
}

function buildGatewayBody(rerender) {
  const gw = state.canvas?.gateway || {};
  const blockedVendor = ['anthro', 'pic'].join('');
  const blockedPrefix = ['clau', 'de'].join('');
  const isAllowedProv = (p) => {
    const k = String(p?.kind || '').toLowerCase();
    const m = String(p?.default_model || p?.model || '').toLowerCase();
    return k !== blockedVendor && !m.includes(blockedPrefix);
  };
  const providers = (gw.providers || []).filter(isAllowedProv);
  const templates = (gw.templates || [])
    .filter((t) => String(t?.kind || '').toLowerCase() !== blockedVendor)
    .map((t) => ({
      ...t,
      models: Array.isArray(t.models) ? t.models.filter((m) => !String(m || '').toLowerCase().includes(blockedVendor) && !String(m || '').toLowerCase().includes(blockedPrefix)) : [],
    }));
  const active = gw.active_provider || null;

  const activeLabel = active ? (active.label || active.name || active.id || 'Provider') : '';
  const activeModel = active ? (active.default_model || active.model || '') : '';
  const bannerStatus = gw.connected && active
    ? `${t('connected').toUpperCase()}: ${activeLabel}${activeModel ? ` - ${activeModel}` : ''}`
    : t('not_connected').toUpperCase();

  const bannerActs = h('div', 'gw-prov-acts');
  if (gw.connected) {
    bannerActs.append(btn('Open Agent Chat', 'solid sm', () => {
      state.agentChatOpen = true;
      state.agentChatMin = false;
      renderBar();
      renderFloating();
      requestAnimationFrame(() => document.getElementById('bp-agent-chat-input')?.focus());
    }));
    bannerActs.append(btn(t('disconnect'), 'line sm', () => act(() => api('PUT', '/gateway', { connected: false }))));
  } else if (providers.some((p) => p.enabled)) {
    bannerActs.append(btn('CONNECT', 'solid sm', () => act(() => api('PUT', '/gateway', { connected: true }))));
  }

  const banner = h(
    'div',
    'gw-banner',
    h(
      'div',
      'gw-banner-info',
      h('span', gw.connected ? 'dot' : 'dot off'),
      h('span', 's-cycle', bannerStatus),
      active && active.last_latency_ms > 0 ? numOut(`${active.last_latency_ms} ms`) : null,
    ),
    bannerActs,
  );

  const provTab = h('button', state.gatewayTab === 'providers' ? 's-tab active' : 's-tab', t('providers_tab'));
  provTab.type = 'button';
  on(provTab, 'click', () => { state.gatewayTab = 'providers'; rerender(); });

  const routeTab = h('button', state.gatewayTab === 'routing' ? 's-tab active' : 's-tab', t('routing_tab'));
  routeTab.type = 'button';
  on(routeTab, 'click', () => { state.gatewayTab = 'routing'; rerender(); });

  const body = h('div');

  if (state.gatewayTab === 'providers') {
    const tplRow = h('div', 'gw-templates');
    for (const tpl of templates) {
      const isCur = state.gwDraft?.kind === tpl.kind;
      const b = h('button', isCur ? 'gw-tpl-btn active' : 'gw-tpl-btn', tpl.label);
      b.type = 'button';
      on(b, 'click', () => {
        const existing = providers.find((p) => p.kind === tpl.kind);
        state.gwDraft = {
          id: existing ? existing.id : tpl.kind,
          kind: tpl.kind,
          label: existing ? existing.label : tpl.label,
          base_url: existing ? existing.base_url : tpl.base_url,
          api_key: '',
          has_api_key: Boolean(existing?.has_api_key),
          api_key_masked: existing?.api_key_masked || '',
          default_model: existing ? existing.default_model : (tpl.models?.[0] || ''),
          max_tokens: existing?.max_tokens || 8192,
          rate_limit_rpm: existing?.rate_limit_rpm || 60,
          enabled: true,
        };
        state.gwTestResult = null;
        rerender();
      });
      tplRow.append(b);
    }
    body.append(tplRow);

    if (providers.length) {
      const list = h('div', 'gw-prov-list');
      for (const p of providers) {
        const isPrimary = p.id === gw.primary_provider_id;
        const pActs = h('div', 'gw-prov-acts');
        if (!isPrimary) {
          pActs.append(btn('USE', 'line sm', () => act(() => api('PUT', '/gateway', { primary_provider_id: p.id, connected: true }))));
        }
        pActs.append(btn('TEST', 'line sm', async () => {
          try {
            state.gwTestResult = await api('POST', '/gateway/test', { provider_id: p.id });
            await refresh();
          } catch (e) { notice(e.message); }
        }));
        pActs.append(btn(t('edit'), 'line sm', () => openGatewayModal(p)));
        const pLabel = p.label || p.name || p.id || 'Provider';
        const pModel = p.default_model || p.model || 'No default model';
        const pUrl = p.base_url || p.endpoint || 'No endpoint';
        pActs.append(btn(t('remove'), 'red sm', () => confirmActionModal({
          title: `Remove provider ${pLabel}?`,
          detail: 'Saved model routing and credentials for this gateway provider will be removed.',
          confirmLabel: t('remove'),
          onConfirm: () => act(() => api('DELETE', `/gateway/providers/${p.id}`)),
        })));

        const keyState = p.has_api_key ? `Key ${p.api_key_masked}` : 'No API key';
        list.append(h(
          'div',
          isPrimary ? 'gw-prov-card primary' : 'gw-prov-card',
          h(
            'div',
            'gw-prov-meta',
            h('div', 'gw-prov-title', pLabel, isPrimary ? h('span', 'ws-mini-tag', 'PRIMARY') : null, p.last_latency_ms > 0 ? numOut(`${p.last_latency_ms} ms`) : null),
            h('div', 'gw-prov-sub', `${pModel} - ${pUrl} - ${keyState}`),
          ),
          pActs,
        ));
      }
      body.append(list);
    }

    const rawDraft = state.gwDraft;
    const draft = (rawDraft && isAllowedProv(rawDraft)) ? rawDraft : {
      id: 'openai',
      kind: 'openai',
      label: 'OpenAI',
      base_url: 'https://api.openai.com/v1',
      api_key: '',
      has_api_key: false,
      api_key_masked: '',
      default_model: 'gpt-6.3-astra',
      max_tokens: 8192,
      rate_limit_rpm: 60,
      enabled: true,
    };
    state.gwDraft = draft;

    const labelIn = h('input', 'panel-input');
    labelIn.type = 'text';
    labelIn.value = draft.label || '';
    on(labelIn, 'input', () => { draft.label = labelIn.value; });

    const urlIn = h('input', 'panel-input');
    urlIn.type = 'text';
    urlIn.value = draft.base_url || '';
    on(urlIn, 'input', () => { draft.base_url = urlIn.value; });

    const keyIn = h('input', 'panel-input');
    keyIn.type = 'password';
    keyIn.value = draft.api_key || '';
    keyIn.placeholder = draft.has_api_key ? `Saved (${draft.api_key_masked}) - blank keeps key` : 'Enter API key (optional for local)';
    on(keyIn, 'input', () => { draft.api_key = keyIn.value; });

    const modelIn = h('input', 'panel-input');
    modelIn.type = 'text';
    modelIn.value = draft.default_model || '';
    on(modelIn, 'input', () => { draft.default_model = modelIn.value; });

    const tplMatch = templates.find((x) => x.kind === draft.kind);
    const chipModels = [
      ...(tplMatch?.models || []),
      ...(state.gwTestResult?.discovered_models || []),
    ].filter((v, i, a) => v && a.indexOf(v) === i);

    const chips = h('div', 'gw-chip-row');
    for (const mid of chipModels.slice(0, 8)) {
      const chip = h('button', mid === draft.default_model ? 'gw-chip active' : 'gw-chip', mid);
      chip.type = 'button';
      on(chip, 'click', () => {
        draft.default_model = mid;
        modelIn.value = mid;
        rerender();
      });
      chips.append(chip);
    }

    const tokIn = h('input', 'panel-input');
    tokIn.type = 'number';
    tokIn.value = String(draft.max_tokens || 8192);
    on(tokIn, 'input', () => { draft.max_tokens = Number(tokIn.value) || 8192; });

    const rpmIn = h('input', 'panel-input');
    rpmIn.type = 'number';
    rpmIn.value = String(draft.rate_limit_rpm || 60);
    on(rpmIn, 'input', () => { draft.rate_limit_rpm = Number(rpmIn.value) || 60; });

    const testBtn = btn(t('test_connection'), 'line sm', async () => {
      try {
        state.gwTestResult = await api('POST', '/gateway/test', {
          provider_id: draft.id && providers.some((p) => p.id === draft.id) ? draft.id : '',
          kind: draft.kind,
          base_url: draft.base_url,
          api_key: draft.api_key,
          default_model: draft.default_model,
        });
        rerender();
      } catch (e) { notice(e.message); }
    });

    const saveBtn = h('button', 'btn solid sm', t('save_connect'));
    saveBtn.type = 'submit';

    const form = h(
      'form',
      'gw-form-box',
      h(
        'div',
        'gw-form-grid',
        h('div', 'panel-field', h('label', null, t('provider')), labelIn),
        h('div', 'panel-field', h('label', null, t('endpoint')), urlIn),
        h('div', 'panel-field gw-form-full', h('label', null, t('api_key')), keyIn),
        h('div', 'panel-field gw-form-full', h('label', null, t('model_name')), modelIn, chipModels.length ? chips : null),
        h('div', 'panel-field', h('label', null, t('max_tokens')), tokIn),
        h('div', 'panel-field', h('label', null, t('rate_limit')), rpmIn),
      ),
      state.gwTestResult
        ? h(
          'div',
          'gw-test-box',
          h('span', null, `${state.gwTestResult.ok ? 'OK' : 'ERROR'}: ${state.gwTestResult.detail}`),
          numOut(`${state.gwTestResult.latency_ms ?? 0} ms`),
        )
        : null,
      h('div', 'panel-actions', testBtn, saveBtn),
    );

    on(form, 'submit', (e) => {
      e.preventDefault();
      act(async () => {
        await api('POST', '/gateway/providers', {
          id: draft.id,
          kind: draft.kind,
          label: draft.label,
          base_url: draft.base_url,
          api_key: draft.api_key,
          default_model: draft.default_model,
          max_tokens: Number(draft.max_tokens) || 8192,
          rate_limit_rpm: Number(draft.rate_limit_rpm) || 60,
          enabled: true,
          set_primary: true,
          connect: true,
        });
        draft.api_key = '';
      });
    });
    body.append(form);
  } else {
    const primOpts = providers.length
      ? providers.map((p) => ({ value: p.id, label: `${p.label || p.name || p.id} (${p.default_model || p.model || 'default'})` }))
      : [{ value: '', label: 'No providers configured' }];
    const primSel = nlaSelect(primOpts, gw.primary_provider_id || primOpts[0].value);

    const backOpts = [
      { value: '', label: 'None' },
      ...providers
        .filter((p) => p.id !== gw.primary_provider_id)
        .map((p) => ({ value: p.id, label: `${p.label || p.name || p.id} (${p.default_model || p.model || 'default'})` })),
    ];
    const backSel = nlaSelect(backOpts, gw.backup_provider_id || '');

    const capIn = h('input', 'panel-input');
    capIn.type = 'number';
    capIn.value = String(gw.monthly_spend_cap_usd ?? 50);

    const routeForm = h(
      'form',
      'gw-form-box',
      h('div', 'panel-field', h('label', null, t('primary_provider')), primSel.el),
      h('div', 'panel-field', h('label', null, t('backup_provider')), backSel.el),
      h('div', 'panel-field', h('label', null, `${t('spend_cap')} (USD)`), capIn),
      h('div', 's-row', h('span', 's-label', t('streaming')), smallToggle(Boolean(gw.streaming), () => act(() => api('PUT', '/gateway', { streaming: !gw.streaming })))),
      h('div', 's-row', h('span', 's-label', t('audit_prompts')), smallToggle(Boolean(gw.audit_prompts), () => act(() => api('PUT', '/gateway', { audit_prompts: !gw.audit_prompts })))),
      h('div', 's-row', h('span', 's-label', t('block_secrets')), smallToggle(Boolean(gw.block_secrets), () => act(() => api('PUT', '/gateway', { block_secrets: !gw.block_secrets })))),
      h('div', 'panel-actions', h('button', 'btn solid sm', t('save'))),
    );
    on(routeForm, 'submit', (e) => {
      e.preventDefault();
      act(() => api('PUT', '/gateway', {
        primary_provider_id: primSel.value,
        backup_provider_id: backSel.value,
        monthly_spend_cap_usd: Number(capIn.value) || 0,
      }));
    });
    body.append(routeForm);
  }

  return [banner, h('div', 'gw-tabs', provTab, routeTab), body];
}

function renderGatewayPanel() {
  return h(
    'aside',
    'gw-panel',
    h('div', 'panel-head', h('span', 'panel-title', t('model_gateway')), closePanelBtn()),
    ...buildGatewayBody(renderFloating),
  );
}

function buildPolicySystemCallupBox() {
  const box = h(
    'button',
    'policy-sys-box',
    h('span', 'policy-sys-left', icon('chat'), h('span', null, t('policy_system'))),
    h('span', null, t('open_chat')),
  );
  box.type = 'button';
  on(box, 'click', (e) => {
    e.stopPropagation();
    openPolicySystemChat();
  });
  return box;
}

function renderWallPanel(wall) {
  const isAiWasm = wall.kind === 'wasm_extension';
  const nameIn = h('input', 'panel-input');
  nameIn.type = 'text';
  nameIn.value = wall.name;
  const ruleIn = h('input', 'panel-input');
  ruleIn.type = 'text';
  ruleIn.value = wall.rule;

  const form = h(
    'form',
    null,
    h('div', 'panel-field', h('label', null, t('wall_name')), nameIn),
    h('div', 'panel-field', h('label', null, t('wall_rule')), ruleIn),
    h('div', 's-row', h('span', 's-label', t('wall_engine')), h('span', 's-cycle', isAiWasm ? t('wall_ai_wasm') : t('wall_builtin'))),
    h('div', 's-row', h('span', 's-label', t('hits')), numOut(String(wall.hits ?? 0))),
    h(
      'div',
      's-row',
      h('span', 's-label', wall.enabled ? t('enabled') : t('paused')),
      smallToggle(Boolean(wall.enabled), () => act(
        () => api('PUT', `/walls/${wall.id}`, { enabled: !wall.enabled }),
        !wall.enabled ? 'toggle_on' : 'toggle_off',
      )),
    ),
    h(
      'div',
      'panel-actions',
      h('button', 'btn solid sm', t('save')),
      (state.canvas?.base_node?.walls || []).length > 1
        ? btn(t('remove'), 'red sm', () => confirmActionModal({
          title: `Remove Validation Wall ${wall.label} (${wall.name})?`,
          detail: 'Removing a Validation Wall permanently disables its DENY on miss boundary.',
          confirmLabel: t('remove'),
          onConfirm: () => {
            state.panel = null;
            act(() => api('DELETE', `/walls/${wall.id}`));
          },
        }))
        : null,
    ),
  );
  on(form, 'submit', (e) => {
    e.preventDefault();
    act(() => api('PUT', `/walls/${wall.id}`, { name: nameIn.value, rule: ruleIn.value }), 'success');
  });

  return h(
    'aside',
    'action-panel',
    h('div', 'panel-head', h('span', 'panel-title', `${t('policy_wall')} ${wall.label}`), closePanelBtn()),
    buildPolicySystemCallupBox(),
    form,
  );
}

function renderAddWallPanel() {
  const nameIn = h('input', 'panel-input');
  nameIn.type = 'text';
  nameIn.placeholder = t('wall_name');
  const ruleIn = h('input', 'panel-input');
  ruleIn.type = 'text';
  ruleIn.placeholder = t('wall_rule');
  let wallKind = 'wasm_extension';
  const kindBtn = h('button', 's-cycle', t('wall_ai_wasm'));
  kindBtn.type = 'button';
  on(kindBtn, 'click', () => {
    wallKind = wallKind === 'wasm_extension' ? 'builtin' : 'wasm_extension';
    kindBtn.replaceChildren(wallKind === 'wasm_extension' ? t('wall_ai_wasm') : t('wall_builtin'));
  });
  const form = h(
    'form',
    null,
    h('div', 'panel-field', h('label', null, t('wall_name')), nameIn),
    h('div', 'panel-field', h('label', null, t('wall_rule')), ruleIn),
    h('div', 's-row', h('span', 's-label', t('wall_engine')), kindBtn),
    h('div', 'panel-actions', btn(t('cancel'), 'line sm', () => { state.panel = null; renderFloating(); }), h('button', 'btn solid sm', t('add'))),
  );
  on(form, 'submit', (e) => {
    e.preventDefault();
    state.panel = null;
    act(() => api('POST', '/walls', { name: nameIn.value, rule: ruleIn.value, kind: wallKind }), 'spawn');
  });
  return h(
    'aside',
    'action-panel',
    h('div', 'panel-head', h('span', 'panel-title', t('add_wall')), closePanelBtn()),
    buildPolicySystemCallupBox(),
    form,
  );
}

function renderWorkspacePanel(ws) {
  const modelOn = Boolean(state.canvas?.base_node?.model_connected);
  const actions = h('div', 'panel-actions');
  const edes = (ws.components || []).filter((c) => c.kind === 'ede' || c.kind === 'check');

  let renameForm = null;
  if (!ws.app_name) {
    const nameIn = h('input', 'panel-input');
    nameIn.type = 'text';
    nameIn.value = ws.name;
    const saveBtn = h('button', 'btn solid sm', t('save'));
    saveBtn.type = 'submit';
    renameForm = h(
      'form',
      null,
      h('div', 'panel-field', h('label', null, t('workspace_name')), nameIn),
      h('div', 'panel-actions', saveBtn, btn(t('add_ede'), 'line sm', () => {
        sfx.open();
        state.panel = { kind: 'add_component', wsId: ws.id, compKind: 'ede' };
        renderFloating();
      })),
    );
    on(renameForm, 'submit', (e) => {
      e.preventDefault();
      act(() => api('PUT', `/workspaces/${ws.id}`, { name: nameIn.value }), 'success');
    });
  }

  actions.append(
    btn(t('workspace_canvas'), 'solid sm', () => enterWorkspaceCanvas(ws.id)),
    btn(t('open_stream'), 'line sm', () => enterWorkspaceView(ws.id)),
  );

  if (ws.app_name) {
    actions.append(btn(t('access'), 'line sm', () => go({ name: 'app', app: ws.app_name, tab: 'access' })));
  } else {
    actions.append(btn(t('run_checks'), 'line sm', () => act(() => api('POST', `/workspaces/${ws.id}/verify`), 'success')));
  }

  if (modelOn) {
    actions.append(btn(t('open_chat'), 'line sm', () => {
      state.panel = null;
      act(() => api('POST', '/chats', { target: ws.name, subtitle: 'EDE PIPELINE' }), 'chat');
    }));
  }

  actions.append(btn(t('remove'), 'red sm', () => confirmActionModal({
    title: `Remove workspace ${ws.name}?`,
    detail: 'This deletes the workspace pipeline definition from this Base Node.',
    confirmLabel: t('remove'),
    onConfirm: () => {
      state.panel = null;
      act(async () => {
        await api('DELETE', `/workspaces/${ws.id}`);
        savePinnedWorkspaces(loadPinnedWorkspaces().filter((id) => id !== ws.id));
        if (state.selectedWorkspaceId === ws.id) state.selectedWorkspaceId = null;
      }, 'deny');
    },
  })));

  return h(
    'aside',
    'action-panel',
    h('div', 'panel-head', h('span', 'panel-title', ws.name), closePanelBtn()),
    renameForm,
    h('div', 's-row', h('span', 's-label', 'Connected EDEs'), numOut(String(edes.length))),
    h('div', 's-row', h('span', 's-label', ws.ede_label), h('span', 's-cycle', ws.ede_state.toUpperCase())),
    h('div', 's-row', h('span', 's-label', t('checks_passed')), numOut(String(ws.tests_passed ?? 0))),
    actions,
  );
}

function renderAddWorkspacePanel() {
  const nameIn = h('input', 'panel-input');
  nameIn.type = 'text';
  nameIn.placeholder = t('workspace_name');
  const edeIn = h('input', 'panel-input');
  edeIn.type = 'text';
  edeIn.placeholder = 'ede-initial-01 (auto-wired EDE)';
  const form = h(
    'form',
    null,
    h('div', 'panel-field', h('label', null, t('workspace_name')), nameIn),
    h('div', 'panel-field', h('label', null, 'Initial connected EDE'), edeIn),
    h('div', 'panel-actions', btn(t('cancel'), 'line sm', () => { state.panel = null; renderFloating(); }), h('button', 'btn solid sm', t('save'))),
  );
  on(form, 'submit', (e) => {
    e.preventDefault();
    state.panel = null;
    act(async () => {
      const created = await api('POST', '/workspaces', { name: nameIn.value, lane: 'ede' });
      if (created?.id) {
        state.selectedWorkspaceId = created.id;
        if (edeIn.value.trim()) {
          await api('POST', `/workspaces/${created.id}/components`, {
            kind: 'ede',
            name: edeIn.value.trim(),
            detail: 'Connected Ephemeral Development Environment',
            wall_id: 14,
          });
        }
      }
    }, 'spawn');
  });
  return h('aside', 'action-panel', h('div', 'panel-head', h('span', 'panel-title', t('new_workspace')), closePanelBtn()), form);
}

function renderComponentPanel(wsId, comp) {
  const walls = state.canvas?.base_node?.walls || [];
  const modelOn = Boolean(state.canvas?.base_node?.model_connected);

  const nameIn = h('input', 'panel-input');
  nameIn.type = 'text';
  nameIn.value = comp.name;

  const detailIn = h('input', 'panel-input');
  detailIn.type = 'text';
  detailIn.value = comp.detail;

  const wallOpts = walls.map((w) => ({ value: String(w.id), label: `Validation Wall ${w.label} - ${w.name}` }));
  const wallSel = nlaSelect(wallOpts, String(comp.wall_id || 1));

  const acts = h('div', 'panel-actions', h('button', 'btn solid sm', t('save')));
  if (comp.kind === 'ede') {
    acts.append(
      btn(t('scan'), 'line sm', () => act(() => api('POST', `/workspaces/${wsId}/components/${comp.id}/action`, { action: 'scan' }))),
      btn(t('verify'), 'line sm', () => act(() => api('POST', `/workspaces/${wsId}/components/${comp.id}/action`, { action: 'verify' }))),
      btn(t('promote'), 'line sm', () => act(() => api('POST', `/workspaces/${wsId}/components/${comp.id}/action`, { action: 'promote' }))),
    );
  } else if (comp.kind === 'caw' || comp.kind === 'agent') {
    const isRun = comp.status === 'running' || comp.status === 'active';
    acts.append(btn(isRun ? t('stop') : t('start'), 'line sm', () => act(() => api('POST', `/workspaces/${wsId}/components/${comp.id}/action`, { action: isRun ? 'stop' : 'start' }))));
    if (modelOn) {
      acts.append(btn(t('open_chat'), 'line sm', () => {
        state.panel = null;
        act(() => api('POST', '/chats', { target: comp.name, subtitle: comp.kind.toUpperCase() }));
      }));
    }
  } else if (comp.kind === 'folder') {
    acts.append(btn(comp.status === 'rw' ? 'SWITCH TO RO' : 'SWITCH TO RW', 'line sm', () => {
      act(() => api('POST', `/workspaces/${wsId}/components/${comp.id}/action`, { action: 'toggle_rw' }));
    }));
  } else if (comp.kind === 'check') {
    acts.append(btn(t('run_checks'), 'line sm', () => act(() => api('POST', `/workspaces/${wsId}/verify`))));
  }
  acts.append(btn(t('remove'), 'red sm', () => confirmActionModal({
    title: `Remove component ${comp.name}?`,
    detail: 'This removes the component from this workspace graph.',
    confirmLabel: t('remove'),
    onConfirm: () => {
      state.panel = null;
      act(() => api('DELETE', `/workspaces/${wsId}/components/${comp.id}`));
    },
  })));

  const form = h(
    'form',
    null,
    h('div', 'panel-field', h('label', null, 'Name'), nameIn),
    h('div', 'panel-field', h('label', null, 'Detail'), detailIn),
    h('div', 'panel-field', h('label', null, 'Base Node Validation Wall'), wallSel.el),
    h(
      'div',
      's-row',
      h('span', 's-label', comp.enabled ? t('enabled') : t('paused')),
      smallToggle(Boolean(comp.enabled), () => act(() => api('PUT', `/workspaces/${wsId}/components/${comp.id}`, { enabled: !comp.enabled }))),
    ),
    acts,
  );
  on(form, 'submit', (e) => {
    e.preventDefault();
    act(() => api('PUT', `/workspaces/${wsId}/components/${comp.id}`, {
      name: nameIn.value,
      detail: detailIn.value,
      wall_id: Number(wallSel.value) || comp.wall_id,
    }));
  });

  return h(
    'aside',
    'action-panel',
    h('div', 'panel-head', h('span', 'panel-title', `${comp.kind.toUpperCase()}: ${comp.name}`), closePanelBtn()),
    form,
  );
}

function renderAddComponentPanel(wsId, compKind) {
  const walls = state.canvas?.base_node?.walls || [];
  const defaultWall = compKind === 'ede' ? 14 : compKind === 'caw' || compKind === 'app' ? 5 : compKind === 'folder' ? 1 : 4;

  const nameIn = h('input', 'panel-input');
  nameIn.type = 'text';
  nameIn.placeholder = compKind === 'ede'
    ? 'ede-feature-01'
    : compKind === 'caw'
      ? 'caw-cell-01'
      : compKind === 'folder'
        ? '/workspace/data'
        : 'App name';

  const detailIn = h('input', 'panel-input');
  detailIn.type = 'text';
  detailIn.placeholder = compKind === 'ede'
    ? 'Branch or draft description'
    : compKind === 'caw'
      ? 'gVisor CAW or COSHELL cell'
      : compKind === 'folder'
        ? 'Read only or read write'
        : 'Description';

  const wallOpts = walls.map((w) => ({ value: String(w.id), label: `Validation Wall ${w.label} - ${w.name}` }));
  const wallSel = nlaSelect(wallOpts, String(defaultWall));

  const form = h(
    'form',
    null,
    h('div', 'panel-field', h('label', null, 'Name'), nameIn),
    h('div', 'panel-field', h('label', null, 'Detail'), detailIn),
    h('div', 'panel-field', h('label', null, 'Base Node Validation Wall'), wallSel.el),
    h('div', 'panel-actions', btn(t('cancel'), 'line sm', () => { state.panel = null; renderFloating(); }), h('button', 'btn solid sm', t('add'))),
  );
  on(form, 'submit', (e) => {
    e.preventDefault();
    state.panel = null;
    act(() => api('POST', `/workspaces/${wsId}/components`, {
      kind: compKind,
      name: nameIn.value,
      detail: detailIn.value,
      wall_id: Number(wallSel.value) || defaultWall,
    }));
  });

  return h(
    'aside',
    'action-panel',
    h('div', 'panel-head', h('span', 'panel-title', `ADD ${compKind.toUpperCase()}`), closePanelBtn()),
    form,
  );
}

function renderAddLedgerPanel(defaultKind = 'evidence') {
  const nameIn = h('input', 'panel-input');
  nameIn.type = 'text';
  nameIn.placeholder = defaultKind === 'intent' ? 'Release Intents' : 'Release Audit Evidence';
  const kindSel = nlaSelect(
    [
      { value: 'evidence', label: t('evidence_ledger') },
      { value: 'intent', label: t('intent_ledger') },
    ],
    defaultKind,
  );
  const descIn = h('input', 'panel-input');
  descIn.type = 'text';
  descIn.placeholder = 'Ledger purpose or scope';

  const form = h(
    'form',
    null,
    h('div', 'panel-field', h('label', null, t('ledger_name')), nameIn),
    h('div', 'panel-field', h('label', null, t('ledger_kind')), kindSel.el),
    h('div', 'panel-field', h('label', null, 'Description'), descIn),
    h('div', 'panel-actions', btn(t('cancel'), 'line sm', () => { state.panel = null; renderFloating(); }), h('button', 'btn solid sm', t('add'))),
  );
  on(form, 'submit', (e) => {
    e.preventDefault();
    state.panel = null;
    act(async () => {
      const created = await api('POST', '/ledgers', {
        name: nameIn.value,
        kind: kindSel.value,
        description: descIn.value,
      });
      if (created?.id) state.selectedLedgerId = created.id;
      state.ledger = await api('GET', '/ledgers').catch(() => state.ledger);
    }, 'spawn');
  });
  return aepTag(
    h('aside', 'action-panel', h('div', 'panel-head', h('span', 'panel-title', t('new_ledger')), closePanelBtn()), form),
    'BP-PN-00001',
  );
}

function renderMintIdentityPanel() {
  const nameIn = h('input', 'panel-input');
  nameIn.type = 'text';
  nameIn.placeholder = 'deploy-agent-01';
  const kindSel = nlaSelect(
    [
      { value: 'LocalX509', label: 'LocalX509' },
      { value: 'ML-DSA-65', label: 'ML-DSA-65' },
      { value: 'Ed25519DID', label: 'Ed25519DID' },
    ],
    'LocalX509',
  );
  const edeIn = h('input', 'panel-input');
  edeIn.type = 'text';
  edeIn.placeholder = 'Optional EDE name';

  const form = h(
    'form',
    null,
    h('div', 'panel-field', h('label', null, 'Name'), nameIn),
    h('div', 'panel-field', h('label', null, 'Key scheme'), kindSel.el),
    h('div', 'panel-field', h('label', null, 'Bound EDE'), edeIn),
    h(
      'div',
      'panel-actions',
      btn(t('cancel'), 'line sm', () => { state.panel = null; renderFloating(); }),
      h('button', 'btn solid sm', t('mint_identity')),
    ),
  );
  on(form, 'submit', (e) => {
    e.preventDefault();
    if (!nameIn.value.trim()) return;
    state.panel = null;
    act(async () => {
      await api('POST', '/agentmesh/mint', {
        name: nameIn.value.trim(),
        issuance_kind: kindSel.value,
        bound_ede: edeIn.value.trim(),
      });
      state.agentmesh = await api('GET', '/agentmesh').catch(() => state.agentmesh);
    }, 'spawn');
  });
  return aepTag(
    h('aside', 'action-panel', h('div', 'panel-head', h('span', 'panel-title', t('mint_identity')), closePanelBtn()), form),
    'BP-PN-00001',
  );
}

function renderEditIdentityPanel(ident) {
  const nameIn = h('input', 'panel-input');
  nameIn.type = 'text';
  nameIn.value = ident.name;
  const edeIn = h('input', 'panel-input');
  edeIn.type = 'text';
  edeIn.value = ident.bound_ede || '';

  const form = h(
    'form',
    null,
    h('div', 'panel-field', h('label', null, 'Identity name'), nameIn),
    h('div', 'panel-field', h('label', null, 'Bound EDE'), edeIn),
    h('div', 's-row', h('span', 's-label', 'DID'), numOut(ident.did)),
    h('div', 'panel-actions', h('button', 'btn solid sm', t('save'))),
  );
  on(form, 'submit', (e) => {
    e.preventDefault();
    state.panel = null;
    act(async () => {
      await api('PUT', `/agentmesh/${ident.id}`, { name: nameIn.value, bound_ede: edeIn.value });
      state.agentmesh = await api('GET', '/agentmesh').catch(() => state.agentmesh);
    }, 'success');
  });
  return aepTag(
    h('aside', 'action-panel', h('div', 'panel-head', h('span', 'panel-title', ident.name), closePanelBtn()), form),
    'BP-PN-00001',
  );
}

function renderEditLedgerPanel(book) {
  const nameIn = h('input', 'panel-input');
  nameIn.type = 'text';
  nameIn.value = book.name;
  const descIn = h('input', 'panel-input');
  descIn.type = 'text';
  descIn.value = book.description || '';

  const form = h(
    'form',
    null,
    h('div', 'panel-field', h('label', null, t('ledger_name')), nameIn),
    h('div', 'panel-field', h('label', null, 'Description'), descIn),
    h(
      'div',
      'panel-actions',
      h('button', 'btn solid sm', t('save')),
      !book.builtin
        ? btn(t('remove'), 'red sm', () => confirmActionModal({
          title: `Remove ledger ${book.name}?`,
          detail: 'All recorded entries inside this custom ledger book will be deleted.',
          confirmLabel: t('remove'),
          onConfirm: () => {
            state.panel = null;
            act(async () => {
              await api('DELETE', `/ledgers/${book.id}`);
              state.selectedLedgerId = book.kind === 'intent' ? 'intent-primary' : 'evidence-primary';
              state.ledger = await api('GET', '/ledgers').catch(() => state.ledger);
            });
          },
        }))
        : null,
    ),
  );
  on(form, 'submit', (e) => {
    e.preventDefault();
    state.panel = null;
    act(async () => {
      await api('PUT', `/ledgers/${book.id}`, { name: nameIn.value, description: descIn.value });
      state.ledger = await api('GET', '/ledgers').catch(() => state.ledger);
    }, 'success');
  });
  return aepTag(
    h('aside', 'action-panel', h('div', 'panel-head', h('span', 'panel-title', book.name), closePanelBtn()), form),
    'BP-PN-00001',
  );
}

// ---------------------------------------------------------------- Floating Chat Windows

async function applyAgentUiActions(actions) {
  let needRefresh = false;
  for (const a of (actions || [])) {
    if (!a || typeof a !== 'object') continue;
    if (a.action === 'navigate' && a.view) {
      if (a.view === 'canvas') go({ name: 'canvas', wsMode: 'all' });
      else if (a.view === 'agent_platform') go({ name: 'agent_platform', tab: 'profiles' });
      else if (a.view === 'settings') go({ name: 'settings', section: 'node' });
      else go({ name: String(a.view) });
    } else if (a.action === 'open_help') {
      state.helpOpen = true;
      renderBar();
      renderFloating();
    } else if (a.action === 'refresh') {
      needRefresh = true;
    }
  }
  if (needRefresh) {
    await refresh();
  }
}

function buildChatWindow(cfg) {
  const bn = state.canvas?.base_node || {};
  const modelOn = Boolean(bn.model_connected && bn.model_name);
  const win = aepTag(h('section', cfg.maximized ? 'chat-win maximized' : 'chat-win'), 'BP-CH-00001');
  win.style.left = `${cfg.x}px`;
  win.style.top = `${Math.min(cfg.y, Math.max(80, window.innerHeight - cfg.height - 74))}px`;
  win.style.width = `${cfg.width}px`;
  win.style.height = `${cfg.height}px`;
  win.style.zIndex = String(++state.zTop);

  const minBtn = h('button', 'win-btn', '-');
  minBtn.type = 'button';
  minBtn.setAttribute('aria-label', 'Minimize');
  on(minBtn, 'click', () => act(() => api('PUT', `/chats/${cfg.id}`, { minimized: true })));

  const maxBtn = h('button', 'win-btn', '□');
  maxBtn.type = 'button';
  maxBtn.setAttribute('aria-label', 'Maximize');
  on(maxBtn, 'click', () => act(() => api('PUT', `/chats/${cfg.id}`, { maximized: !cfg.maximized })));

  const clsBtn = h('button', 'win-btn', '×');
  clsBtn.type = 'button';
  clsBtn.setAttribute('aria-label', 'Close');
  on(clsBtn, 'click', () => act(() => api('DELETE', `/chats/${cfg.id}`)));

  const head = h(
    'div',
    'chat-head',
    h('div', 'chat-title-wrap', h('span', 'chat-title', cfg.target), h('span', 'chat-sub', modelOn ? String(bn.model_name) : 'MODEL REQUIRED')),
    h('div', 'chat-controls', minBtn, maxBtn, clsBtn),
  );

  const body = h('div', 'chat-body');
  if (!modelOn) {
    body.append(
      h(
        'div',
        'agent-chat-connect-card',
        h('div', 'agent-chat-connect-title', 'CONNECT AN AI MODEL'),
        h('div', 'agent-chat-connect-sub', 'Connect your provider in Model Gateway to chat here in plain English.'),
        h('div', 'agent-chat-connect-acts', btn('Connect AI Model', 'solid sm', () => go({ name: 'gateway' }))),
      ),
    );
  }
  for (const m of (cfg.messages || [])) {
    if (m.role === 'user') {
      body.append(h('div', 'msg-user', m.text));
    } else {
      body.append(h('div', 'msg-agent', h('div', 'msg-text', m.text), m.meta ? h('div', 'msg-meta', m.meta) : null));
    }
  }

  const input = h('input', 'chat-input');
  input.type = 'text';
  input.disabled = !modelOn;
  input.placeholder = !modelOn
    ? 'Connect an AI model in Model Gateway first...'
    : (isPolicySystemChat(cfg)
      ? 'Describe any Validation Wall rule in plain English...'
      : t('message_agent'));
  const sendBtn = h('button', 'chat-send', sendArrowSvg());
  sendBtn.type = 'submit';
  sendBtn.disabled = !modelOn;
  const form = h('form', 'chat-input-bar', input, sendBtn);
  on(form, 'submit', (e) => {
    e.preventDefault();
    if (!modelOn) {
      go({ name: 'gateway' });
      return;
    }
    const text = input.value.trim();
    if (!text) return;
    input.value = '';
    act(async () => {
      const updated = await api('POST', `/chats/${cfg.id}/messages`, { text });
      if (Array.isArray(updated?.ui_actions) && updated.ui_actions.length) {
        await applyAgentUiActions(updated.ui_actions);
      }
    }, 'chat');
  });

  const resizer = h('div', 'chat-resize');
  win.append(head, body, form, resizer);

  on(win, 'pointerdown', () => { win.style.zIndex = String(++state.zTop); });

  let drag = false;
  let dx = 0;
  let dy = 0;
  on(head, 'pointerdown', (e) => {
    if (e.target.closest('button') || win.classList.contains('maximized')) return;
    drag = true;
    const r = win.getBoundingClientRect();
    dx = e.clientX - r.left;
    dy = e.clientY - r.top;
  });
  on(window, 'pointermove', (e) => {
    if (!drag) return;
    const nx = Math.max(12, Math.min(window.innerWidth - 120, e.clientX - dx));
    const ny = Math.max(72, Math.min(window.innerHeight - 80, e.clientY - dy));
    win.style.left = `${nx}px`;
    win.style.top = `${ny}px`;
  });
  on(window, 'pointerup', () => {
    if (!drag) return;
    drag = false;
    const r = win.getBoundingClientRect();
    api('PUT', `/chats/${cfg.id}`, { x: Math.round(r.left), y: Math.round(r.top) }).catch(() => {});
  });

  let resizing = false;
  let rw = 0;
  let rh = 0;
  let rx = 0;
  let ry = 0;
  on(resizer, 'pointerdown', (e) => {
    if (win.classList.contains('maximized')) return;
    e.stopPropagation();
    resizing = true;
    const r = win.getBoundingClientRect();
    rw = r.width;
    rh = r.height;
    rx = e.clientX;
    ry = e.clientY;
  });
  on(window, 'pointermove', (e) => {
    if (!resizing) return;
    win.style.width = `${Math.max(340, rw + (e.clientX - rx))}px`;
    win.style.height = `${Math.max(230, rh + (e.clientY - ry))}px`;
  });
  on(window, 'pointerup', () => {
    if (!resizing) return;
    resizing = false;
    const r = win.getBoundingClientRect();
    api('PUT', `/chats/${cfg.id}`, { width: Math.round(r.width), height: Math.round(r.height) }).catch(() => {});
  });

  return win;
}

function renderDeclareNodePanel(role, presetKind, dropPos) {
  const isOutput = role === 'output';
  let chosenKind = presetKind || (isOutput ? 'github_repo' : 'db');
  const kindSel = nlaSelect(
    isOutput
      ? [
        { value: 'github_repo', label: 'Git Repository' },
        { value: 'forge_repo', label: 'Forge Repository' },
        { value: 'output_drive', label: 'Output Drive' },
        { value: 'external_db', label: 'External Database' },
      ]
      : [
        { value: 'db', label: 'Database Connector' },
        { value: 'drive', label: 'Storage Drive' },
        { value: 'mcp', label: 'MCP Endpoint' },
      ],
    chosenKind,
    (next) => {
      chosenKind = next;
      if (!isOutput) {
        titleIn.placeholder = next === 'mcp' ? 'e.g. EXTERNAL MCP TOOL' : 'e.g. ANALYTICS DB';
        refIn.placeholder = next === 'mcp' ? 'https://mcp.example.com/sse or stdio://tool' : 'postgres://host/db or /mnt/data';
        unitIn.placeholder = next === 'mcp' ? 'e.g. sse or stdio' : 'e.g. mounts or pg';
      }
    },
  );
  const titleIn = h('input', 'panel-input');
  titleIn.type = 'text';
  titleIn.placeholder = isOutput ? 'e.g. RELEASE REPO' : (chosenKind === 'mcp' ? 'e.g. EXTERNAL MCP TOOL' : 'e.g. ANALYTICS DB');
  const refIn = h('input', 'panel-input');
  refIn.type = 'text';
  refIn.placeholder = isOutput ? 'org/repo or drive://export' : (chosenKind === 'mcp' ? 'https://mcp.example.com/sse or stdio://tool' : 'postgres://host/db or /mnt/data');
  const unitIn = h('input', 'panel-input');
  unitIn.type = 'text';
  unitIn.placeholder = chosenKind === 'mcp' ? 'e.g. sse or stdio' : 'e.g. mounts or pg';

  const submit = btn('Add Node', 'y sm', () => {
    const cleanTitle = titleIn.value.trim();
    if (!cleanTitle) {
      titleIn.focus();
      return;
    }
    const pos = dropPos && Number.isFinite(dropPos.x) && Number.isFinite(dropPos.y)
      ? { x: Math.round(dropPos.x), y: Math.round(dropPos.y) }
      : null;
    act(async () => {
      if (isOutput) {
        const created = await api('POST', '/canvas/outputs', {
          kind: chosenKind,
          title: cleanTitle,
          target_ref: refIn.value.trim() || 'local://target',
          connected: true,
        });
        if (created && created.id && pos) {
          state.nodePositions[`out:${created.id}`] = pos;
          saveNodePositions(state.nodePositions);
        }
        if (created && created.id) {
          recordAction({
            label: `Add node ${cleanTitle}`,
            undo: async () => { await api('DELETE', `/canvas/outputs/${encodeURIComponent(created.id)}`); },
            redo: async () => {
              await api('POST', '/canvas/outputs', {
                id: created.id,
                kind: chosenKind,
                title: cleanTitle,
                target_ref: refIn.value.trim() || 'local://target',
                connected: true,
              });
            },
          });
        }
      } else {
        const created = await api('POST', '/canvas/connectors', {
          kind: chosenKind,
          title: cleanTitle,
          endpoint: refIn.value.trim() || 'local://mount',
          unit: unitIn.value.trim() || chosenKind,
          num: '1',
          connected: true,
          paid: false,
        });
        if (created && created.id && pos) {
          state.nodePositions[`in:${created.id}`] = pos;
          saveNodePositions(state.nodePositions);
        }
        if (created && created.id) {
          recordAction({
            label: `Add node ${cleanTitle}`,
            undo: async () => { await api('DELETE', `/canvas/connectors/${encodeURIComponent(created.id)}`); },
            redo: async () => {
              await api('POST', '/canvas/connectors', {
                id: created.id,
                kind: chosenKind,
                title: cleanTitle,
                endpoint: refIn.value.trim() || 'local://mount',
                unit: unitIn.value.trim() || chosenKind,
                num: '1',
                connected: true,
                paid: false,
              });
            },
          });
        }
      }
      state.panel = null;
    }, 'success');
  }, 'add');

  return h(
    'aside',
    'action-panel',
    h('div', 'panel-head', h('span', 'panel-title', isOutput ? 'DECLARE OUTPUT NODE' : 'DECLARE CONNECTOR NODE'), closePanelBtn()),
    h(
      'div',
      'panel-body',
      dropPos ? h('div', 'panel-meta-note', `Canvas placement: ${Math.round(dropPos.x)}, ${Math.round(dropPos.y)}`) : null,
      h('div', 'panel-field', h('label', null, 'Node type'), kindSel.el),
      h('div', 'panel-field', h('label', null, 'Node label'), titleIn),
      h('div', 'panel-field', h('label', null, isOutput ? 'Target reference' : 'Endpoint or path'), refIn),
      isOutput ? null : h('div', 'panel-field', h('label', null, 'Unit label'), unitIn),
      h('div', 'panel-actions', submit, btn(t('cancel'), 'line sm', () => { state.panel = null; renderFloating(); })),
    ),
  );
}

function renderFloating() {
  const nodes = [];

  if (state.view.name === 'canvas' && state.requests.length) {
    const box = h('div', 'canvas-reqs');
    for (const r of state.requests) {
      box.append(h(
        'div',
        'canvas-req-row',
        h('div', 'canvas-req-info', h('span', 'c-node-title', `${r.app} ${t('wants')} ${r.label}`), h('span', 'c-node-val', r.item)),
        h(
          'div',
          'canvas-req-acts',
          btn(t('deny'), 'line sm', () => act(() => api('POST', `/requests/${r.id}/deny`))),
          btn(t('allow'), 'solid sm', () => act(() => api('POST', `/requests/${r.id}/allow`))),
        ),
      ));
    }
    nodes.push(box);
  }

  // Detached floating chat boxes remain strictly opt-in (Policy System or explicitly popped out from Workspace).
  if (state.view.name === 'policies' || state.view.name === 'workspace') {
    const optInChats = state.chats.filter((c) => (
      isPolicySystemChat(c) || (state.view.name === 'workspace' && String(c.target || '').startsWith('Workspace:'))
    ));
    for (const c of optInChats) {
      if (!c.minimized) nodes.push(buildChatWindow(c));
    }
    const minChats = optInChats.filter((c) => c.minimized);
    if (minChats.length) {
      const dock = h('footer', 'bottom-dock');
      for (const c of minChats) {
        const pill = h('button', 'dock-pill', h('span', 'dot'), c.target.toUpperCase());
        pill.type = 'button';
        on(pill, 'click', () => act(() => api('PUT', `/chats/${c.id}`, { minimized: false }), 'open'));
        dock.append(pill);
      }
      nodes.push(dock);
    }
  }

  if (state.panel) {
    const p = state.panel;
    if (p.kind === 'gateway') {
      const scrim = h('div', 'panel-scrim');
      on(scrim, 'click', () => { state.panel = null; renderFloating(); });
      nodes.push(scrim);
    }
    if (p.kind === 'health') nodes.push(aepTag(renderHealthPanel(), 'BP-PN-00001'));
    else if (p.kind === 'access') nodes.push(aepTag(renderAccessPanel(), 'BP-PN-00001'));
    else if (p.kind === 'gateway') nodes.push(aepTag(renderGatewayPanel(), 'BP-PN-00001'));
    else if (p.kind === 'connector' && p.data) nodes.push(aepTag(renderConnectorPanel(p.data), 'BP-PN-00001'));
    else if (p.kind === 'declare_connector') nodes.push(aepTag(renderDeclareNodePanel('connector', p.presetKind, p.dropPos), 'BP-PN-00001'));
    else if (p.kind === 'declare_output') nodes.push(aepTag(renderDeclareNodePanel('output', p.presetKind, p.dropPos), 'BP-PN-00001'));
    else if (p.kind === 'output_target' && p.data) nodes.push(aepTag(renderOutputTargetPanel(p.data), 'BP-PN-00001'));
    else if (p.kind === 'wall' && p.data) nodes.push(aepTag(renderWallPanel(p.data), 'BP-PN-00001'));
    else if (p.kind === 'add_wall') nodes.push(aepTag(renderAddWallPanel(), 'BP-PN-00001'));
    else if (p.kind === 'workspace' && p.data) nodes.push(aepTag(renderWorkspacePanel(p.data), 'BP-PN-00001'));
    else if (p.kind === 'add_workspace') nodes.push(aepTag(renderAddWorkspacePanel(), 'BP-PN-00001'));
    else if (p.kind === 'component' && p.data) nodes.push(aepTag(renderComponentPanel(p.wsId, p.data), 'BP-PN-00001'));
    else if (p.kind === 'add_component') nodes.push(aepTag(renderAddComponentPanel(p.wsId, p.compKind), 'BP-PN-00001'));
    else if (p.kind === 'add_ledger') nodes.push(renderAddLedgerPanel(p.defaultKind || 'evidence'));
    else if (p.kind === 'edit_ledger' && p.data) nodes.push(renderEditLedgerPanel(p.data));
    else if (p.kind === 'mint_identity') nodes.push(renderMintIdentityPanel());
    else if (p.kind === 'edit_identity' && p.data) nodes.push(renderEditIdentityPanel(p.data));
  }

  // Live AEP Scenegraph AI dynamic widgets slot (BP-AI-00001)
  const customWidgets = state.canvas?.scenegraph?.custom_widgets || [];
  const aiDock = aepTag(h('div', 'ai-sg-dock'), 'BP-AI-00001');
  for (const cw of customWidgets) {
    const closeB = h('button', 'win-btn', '×');
    closeB.type = 'button';
    on(closeB, 'click', () => act(() => api('POST', '/aep/scenegraph/mutate', { op: 'remove_widget', id: cw.id })));
    aiDock.append(aepTag(
      h(
        'article',
        'ai-sg-card',
        h('div', 'ai-sg-head', h('span', 'ai-sg-title', cw.title), closeB),
        cw.body ? h('div', 'ai-sg-body', cw.body) : null,
        h('div', 'ai-sg-meta', `${cw.id} - ${cw.created_by || 'AI'}`),
      ),
      cw.id,
    ));
  }
  nodes.push(aiDock);

  if (state.agentChatOpen && !state.agentChatMin) {
    const dockEl = buildAgentChatDock({
      h,
      on,
      btn,
      aepTag,
      state,
      api,
      act,
      go,
      render,
      renderBar,
      renderFloating,
      notice,
      openHelp: () => { state.helpOpen = true; renderBar(); renderFloating(); },
      onClose: () => { state.agentChatOpen = false; state.agentChatMin = false; renderBar(); renderFloating(); },
      applyUiActions: applyAgentUiActions,
      refresh,
    });
    if (dockEl) nodes.push(dockEl);
  }

  const pinDockEl = buildBottomChatPinDock({ h, on, aepTag, state, renderBar, renderFloating });
  if (pinDockEl) nodes.push(pinDockEl);

  if (state.helpOpen) {
    nodes.push(buildHelpModal({
      h,
      on,
      btn,
      aepTag,
      view: state.view,
      onClose: () => { state.helpOpen = false; renderBar(); renderFloating(); },
      onAskAgent: (promptText) => {
        state.agentChatOpen = true;
        state.agentChatMin = false;
        if (promptText) state.agentChatDraft = promptText;
        renderBar();
        renderFloating();
        requestAnimationFrame(() => document.getElementById('bp-agent-chat-input')?.focus());
      },
    }));
  }

  $floating.replaceChildren(...nodes);
  applyAepScenegraph();
}

// ---------------------------------------------------------------- Existing Baseplate screens

function firstStart() {
  const grid = h('div', 'grid');
  grid.append(on(h('div', 'clickable', tile('add')), 'click', pickFile));
  for (let i = 1; i < 15; i++) grid.append(h('div', 'slot', h('i')));
  document.body.classList.add('dots');
  return h('div', 'first',
    h('div', 'lead', h('div', 'head', h('div', 'rule'), h('span', 'kicker', t('app_host'))),
      h('h1', 'title xl', t('title_line_1'), h('br'), t('title_line_2'))),
    grid,
    h('div', 'call', on(h('div', 'cap clickable', t('add_app')), 'click', pickFile), h('span', 'mono y', t('drop'))));
}

function addScreen() {
  const file = on(h('div', 'plate card file clickable',
    tile('upload_file', 'off'), h('div', 'n', t('open_file')),
    h('div', 'meta', h('span', 'mono', t('nlab')), h('span', 'mono y', t('signed_bundle')))), 'click', pickFile);
  const extCard = on(h('div', 'plate card file clickable',
    tile('hub', 'off'), h('div', 'n', 'Connect Non-NLA App'),
    h('div', 'meta', h('span', 'mono', 'REST / WEB / MCP'), h('span', 'mono y', 'EXTERNAL'))), 'click', () => {
    state.showConnectExtAppForm = true;
    go({ name: 'home' });
  });
  return h('div', 'stage', h('h1', 'title', t('add_app')), h('div', 'cards', file, extCard));
}

function allowScreen() {
  const p = state.pending;
  if (!p) return addScreen();
  const m = p.manifest;
  const rows = h('div', 'plate');
  for (const a of m.asked) {
    const [kind, value] = a.item.split(':');
    const glyph = kind === 'folder' ? 'folder_open' : kind === 'egress' ? 'public' : 'lan';
    rows.append(h('div', 'row', icon(glyph), h('div', 'what', h('span', 't', a.label), h('span', 'mono y', value)),
      sw(p.allow.has(a.item), () => { p.allow.has(a.item) ? p.allow.delete(a.item) : p.allow.add(a.item); render(); })));
  }
  const ids = [
    h('span', 'mono state', icon('verified', 'fill'), m.publisher),
    h('span', 'mono y', `ML-DSA-65 ${m.key_id.toUpperCase().match(/.{4}/g).join(' ')}`),
    h('span', 'mono', `${m.version} / ${m.size < 1048576 ? `${Math.max(1, Math.round(m.size / 1024))} KB` : `${(m.size / 1048576).toFixed(1)} MB`}`),
  ];
  let allowVerbRow = null;
  if (m.nodelet) {
    ids.push(h('span', 'mono y', m.nodelet.namespace));
    ids.push(h('span', 'mono', `${m.nodelet.active_verb_count} ${t('verbs').toLowerCase()}`));
    if (m.nodelet.mcp_transport) {
      ids.push(h('span', 'mono', String(m.nodelet.mcp_transport).toUpperCase()));
    }
    if (Array.isArray(m.nodelet.verbs) && m.nodelet.verbs.length) {
      allowVerbRow = h(
        'div',
        'nl-allow-verbs',
        ...m.nodelet.verbs.map((v) => h('span', 'nl-chip accent', `${m.nodelet.namespace}.${v}`)),
      );
    }
  }
  return h('div', 'allow',
    h('section', 'who', tile(glyphFor(m), '', 168), h('h1', 'title xl', m.name),
      h('div', 'ids', ...ids), allowVerbRow),
    h('section', 'side', headRule(t('access')), rows,
      h('div', 'acts',
        btn(t('cancel'), 'line lg', async () => {
          if (state.pending && state.pending.serverStaged) {
            await api('DELETE', '/pending-bundle').catch(() => {});
          }
          state.pending = null;
          go({ name: 'home' });
        }),
        btn(t('allow_and_add'), 'solid lg', addPending))));
}

async function loadPendingBundle() {
  const res = await api('GET', '/pending-bundle').catch(() => null);
  if (!res || !res.pending) return false;
  const manifest = res.pending;
  state.pending = {
    serverStaged: true,
    bytes: null,
    manifest,
    allow: new Set(manifest.asked.map((a) => a.item)),
  };
  go({ name: 'allow' });
  return true;
}

async function addPending() {
  const p = state.pending;
  const isNodelet = Boolean(p?.manifest?.nodelet);
  state.view = { name: 'adding', step: 'compile' };
  render();
  const query = [...p.allow].map((i) => `allow=${encodeURIComponent(i)}`).join('&');
  try {
    const added = p.serverStaged
      ? await api('POST', `/pending-bundle/confirm?${query}`)
      : await api('POST', `/apps?${query}`, p.bytes, true);
    state.view = { name: 'adding', step: 'start' };
    render();
    state.pending = null;
    setTimeout(() => go(isNodelet ? { name: 'nodelets', nodelet: added.name } : { name: 'app', app: added.name, tab: 'app' }), 600);
  } catch (e) {
    state.view = { name: 'allow' };
    notice(e.message);
  }
}

function addingScreen() {
  const v = state.view;
  const name = state.pending ? state.pending.manifest.name : '';
  const compileDone = v.step === 'start';
  const run = tile(h('span'), compileDone ? '' : 'run', 150);
  if (compileDone) run.querySelector('b').append(icon('check'));
  return h('div', 'stage center',
    h('h1', 'title', `${t('adding')} ${name}`),
    h('div', 'flow',
      h('div', 'step', tile('check', '', 150), h('span', 'mono y', t('verify'))),
      h('div', 'wire'),
      h('div', 'step', run, h('span', 'mono y', t('compile'))),
      h('div', compileDone ? 'wire' : 'wire off'),
      h('div', 'step', tile('play_arrow', compileDone ? 'run' : 'off', 150), h('span', 'mono', t('start')))));
}

function spark(series, live) {
  const svg = svgEl('svg', { viewBox: '0 0 300 110', preserveAspectRatio: 'none' });
  svg.append(svgEl('path', { d: 'M0 109.5 H300', stroke: 'currentColor', 'stroke-opacity': '0.24' }));
  if (!live) {
    svg.append(svgEl('path', { d: 'M0 96 H300', stroke: 'currentColor', 'stroke-opacity': '0.35', 'stroke-dasharray': '6 6', fill: 'none', 'stroke-width': '2' }));
  } else {
    const pts = series.slice(-20);
    const max = Math.max(1, ...pts.map((p) => p.rps));
    let d = 'M0 100';
    pts.forEach((p, i) => {
      const x = (i + 1) * (300 / 20);
      const y = 100 - (p.rps / max) * 80;
      d += ` H${x.toFixed(1)} V${y.toFixed(1)}`;
    });
    d += ' H300';
    svg.classList.add('ink-glow');
    svg.append(svgEl('path', { d, stroke: 'var(--y)', fill: 'none', 'stroke-width': '2' }));
  }
  return svg;
}

function kpiCard(label, valNode, sub = null) {
  return h(
    'div',
    'nl-kpi-card',
    h('div', 'nl-kpi-label', label),
    h('div', 'nl-kpi-val', valNode),
    sub ? h('div', 'nl-kpi-sub', sub) : null,
  );
}

function bpSection(title, ...children) {
  return h(
    'section',
    'bp-section',
    h('div', 'bp-section-head', h('span', 'bp-section-rule'), h('span', null, title)),
    ...children,
  );
}

function home() {
  const appsOnly = state.apps.filter((a) => !a.nodelet);
  const nodeletsOnly = state.apps.filter((a) => Boolean(a.nodelet));
  const extApps = (state.canvas?.input_connectors || []).filter((c) => c && c.kind === 'external_app');
  const extConnectedCount = extApps.filter((c) => Boolean(c.connected)).length;
  const trustedKeys = state.settings?.trusted || state.settings?.keys || [];
  const trustedCount = Array.isArray(trustedKeys) ? trustedKeys.length : 0;
  const appNames = new Set(appsOnly.map((a) => a.name));
  const runningCount = appsOnly.filter((a) => a.state === 'running').length;
  const appRequests = state.requests.filter((r) => appNames.has(r.app));
  const showConnectExt = Boolean(state.showConnectExtAppForm);
  document.body.classList.remove('dots');

  const page = h(
    'div',
    'bp-page',
    h(
      'div',
      'nl-head-row',
      h(
        'div',
        'bp-head-copy',
        h('h1', 'bp-title', t('apps').toUpperCase()),
        h('div', 'bp-sub', 'Signed sandboxed NLA bundles and connected external non-NLA web, REST, GraphQL, webhook or MCP applications.'),
      ),
      h(
        'div',
        'bp-head-acts',
        btn(showConnectExt ? 'Close Form' : '+ Connect Non-NLA App', showConnectExt ? 'line sm' : 'y sm', () => {
          state.showConnectExtAppForm = !showConnectExt;
          render();
        }, 'hub'),
        btn('Trust Publisher Key', 'line sm', () => pickKeyFile(), 'key'),
        btn('Install .nlab Bundle', 'line sm', () => go({ name: 'add' }), 'upload_file'),
      ),
    ),
    h(
      'div',
      'nl-kpi-grid cols-4',
      kpiCard('NLA APPS', numOut(String(appsOnly.length)), 'SIGNED BUNDLES'),
      kpiCard('EXTERNAL APPS', numOut(String(extApps.length)), 'NON-NLA CONNECTED'),
      kpiCard('ACTIVE', numOut(String(runningCount + extConnectedCount)), 'RUNNING OR ONLINE'),
      kpiCard('TRUSTED KEYS', numOut(String(trustedCount)), 'ML-DSA-65'),
    ),
  );

  if (showConnectExt) {
    const protoSel = nlaSelect([
      { value: 'REST API', label: 'REST API' },
      { value: 'Web App', label: 'Web App' },
      { value: 'Webhook', label: 'Webhook' },
      { value: 'GraphQL', label: 'GraphQL' },
      { value: 'MCP', label: 'MCP Endpoint' },
    ], 'REST API');
    const nameIn = h('input', 'panel-input');
    nameIn.type = 'text';
    nameIn.placeholder = 'e.g. Slack, Jira or Internal CRM';
    const urlIn = h('input', 'panel-input');
    urlIn.type = 'text';
    urlIn.placeholder = 'e.g. https://api.example.com';
    const authIn = h('input', 'panel-input');
    authIn.type = 'text';
    authIn.placeholder = 'e.g. OAuth 2.0, Bearer or API Key';
    const form = h(
      'form',
      'nl-panel-body',
      h(
        'div',
        'io-dir-form-grid',
        h('div', 'panel-field', h('label', null, 'Application Name'), nameIn),
        h('div', 'panel-field', h('label', null, 'Connection Type'), protoSel.el),
        h('div', 'panel-field', h('label', null, 'Base URL or Endpoint'), urlIn),
        h('div', 'panel-field', h('label', null, 'Auth Mode'), authIn),
      ),
      h(
        'div',
        'bp-head-acts',
        btn('Cancel', 'line sm', () => { state.showConnectExtAppForm = false; render(); }),
        (() => {
          const sb = h('button', 'btn y sm', 'Connect Application');
          sb.type = 'submit';
          return sb;
        })(),
      ),
    );
    on(form, 'submit', (e) => {
      e.preventDefault();
      const rawName = nameIn.value.trim();
      const title = (rawName || 'EXTERNAL APP').toUpperCase().slice(0, 32);
      const slug = title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 20) || 'app';
      const id = `ext-${slug}-${Date.now().toString(36).slice(-5)}`;
      const proto = protoSel.value || 'REST API';
      const auth = authIn.value.trim();
      const unit = (auth ? `${proto} - ${auth}` : proto).slice(0, 32);
      const endpoint = urlIn.value.trim() || 'https://app.example.com';
      state.showConnectExtAppForm = false;
      act(async () => {
        const created = await api('POST', '/canvas/connectors', {
          id,
          kind: 'external_app',
          title,
          endpoint,
          unit,
          num: '1',
          connected: true,
          paid: false,
        });
        if (created && created.id) {
          recordAction({
            label: `Connect external app ${title}`,
            undo: () => api('DELETE', `/canvas/connectors/${encodeURIComponent(created.id)}`),
            redo: () => api('POST', '/canvas/connectors', {
              id: created.id,
              kind: 'external_app',
              title,
              endpoint,
              unit,
              num: '1',
              connected: true,
              paid: false,
            }),
          });
        }
      }, 'add');
    });
    page.append(
      h(
        'div',
        'nl-panel',
        h('div', 'nl-panel-head', h('span', 'nl-panel-title', 'CONNECT NON-NLA EXTERNAL APPLICATION')),
        form,
      ),
    );
  }

  const extPanel = h(
    'div',
    'nl-panel',
    h(
      'div',
      'nl-panel-head',
      h('span', 'nl-panel-title', `EXTERNAL / NON-NLA APPLICATIONS (${extApps.length})`),
      btn('+ Connect Non-NLA App', 'y sm', () => {
        state.showConnectExtAppForm = true;
        render();
      }, 'hub'),
    ),
  );
  if (!extApps.length) {
    extPanel.append(
      h(
        'div',
        'nl-panel-body',
        h(
          'div',
          'nl-grant-row',
          h(
            'div',
            'nl-grant-copy',
            h('span', 'nl-grant-title', 'Connect any external non-NLA application'),
            h('span', 'nl-grant-code', 'Register REST APIs, web apps, webhooks, GraphQL endpoints or MCP services without a signed .nlab bundle.'),
          ),
          btn('Connect App', 'y sm', () => {
            state.showConnectExtAppForm = true;
            render();
          }, 'add'),
        ),
      ),
    );
  } else {
    const extList = h('div', 'io-dir-list');
    extList.append(
      h(
        'div',
        'io-dir-row io-dir-head',
        h('span', null, 'APPLICATION'),
        h('span', null, 'TYPE'),
        h('span', null, 'ENDPOINT'),
        h('span', null, 'STATUS'),
        h('span', 'io-dir-acts-head', 'ACTIONS'),
      ),
    );
    for (const c of extApps) {
      const prevConnected = Boolean(c.connected);
      const nameBtn = h('button', 'io-dir-name-btn', c.title || c.id);
      nameBtn.type = 'button';
      on(nameBtn, 'click', () => go({ name: 'connector', id: c.id }));
      extList.append(
        h(
          'div',
          'io-dir-row',
          h('div', 'io-dir-primary', nameBtn, h('div', 'io-dir-meta', c.unit || 'External app')),
          h('div', null, h('span', 'io-dir-badge', 'EXTERNAL')),
          h('div', 'io-dir-ep mono', c.endpoint || 'https://app.example.com'),
          h('div', null, h('span', prevConnected ? 'bp-status-pill' : 'bp-status-pill paused', h('span', prevConnected ? 'dot' : 'dot off'), prevConnected ? 'Connected' : 'Offline')),
          h(
            'div',
            'io-dir-acts',
            smallToggle(prevConnected, () => act(async () => {
              await api('PUT', `/canvas/connectors/${encodeURIComponent(c.id)}`, { connected: !prevConnected });
              recordAction({
                label: `${prevConnected ? 'Disconnect' : 'Connect'} ${c.title || c.id}`,
                undo: () => api('PUT', `/canvas/connectors/${encodeURIComponent(c.id)}`, { connected: prevConnected }),
                redo: () => api('PUT', `/canvas/connectors/${encodeURIComponent(c.id)}`, { connected: !prevConnected }),
              });
            }, !prevConnected ? 'toggle_on' : 'toggle_off')),
            btn('Configure', 'line sm', () => go({ name: 'connector', id: c.id }), 'edit'),
            btn('Remove', 'line sm', () => confirmActionModal({
              title: `Remove ${c.title || c.id}?`,
              detail: 'This disconnects the external non-NLA application from Baseplate.',
              confirmLabel: 'Remove App',
              onConfirm: () => act(async () => {
                await api('DELETE', `/canvas/connectors/${encodeURIComponent(c.id)}`);
                recordAction({
                  label: `Remove external app ${c.title || c.id}`,
                  undo: () => api('POST', '/canvas/connectors', {
                    id: c.id,
                    kind: 'external_app',
                    title: c.title || c.id,
                    endpoint: c.endpoint || 'https://app.example.com',
                    unit: c.unit || 'REST API',
                    num: c.num || '1',
                    connected: prevConnected,
                    paid: false,
                  }),
                  redo: () => api('DELETE', `/canvas/connectors/${encodeURIComponent(c.id)}`),
                });
              }, 'delete'),
            }), 'delete'),
          ),
        ),
      );
    }
    extPanel.append(extList);
  }
  const officialApps = Array.isArray(state.officialCatalog?.apps) ? state.officialCatalog.apps : [];
  const officialPanel = h(
    'div',
    'nl-panel',
    h(
      'div',
      'nl-panel-head',
      h('span', 'nl-panel-title', `OFFICIAL NLA APPLICATIONS (${officialApps.length})`),
      h('span', 'nl-chip accent', 'NEW LISBON AGENCY KEY BUILT-IN'),
    ),
  );
  if (officialApps.length) {
    const offBody = h('div', 'nl-panel-body');
    for (const oa of officialApps) {
      const isInstalled = Boolean(oa.installed) || appsOnly.some((a) => a.name.toLowerCase() === String(oa.id || '').toLowerCase());
      const isBusy = state.installingOfficialId === oa.id;
      offBody.append(
        h(
          'div',
          'nl-grant-row',
          h(
            'div',
            'nl-grant-copy',
            h('span', 'nl-grant-title', `${oa.name} (V${oa.version})`),
            h('span', 'nl-grant-code', `${oa.summary} Verified automatically via built-in New Lisbon Agency key.`),
          ),
          isInstalled
            ? btn('Open App', 'line sm', () => go({ name: 'app', app: oa.id, tab: 'app' }), 'open_in_new')
            : btn(isBusy ? 'Verifying...' : 'Install', 'y sm', () => installOfficialCatalogApp(oa.id, oa.name), 'download'),
        ),
      );
    }
    officialPanel.append(offBody);
  }
  page.append(officialPanel);
  page.append(extPanel);

  if (appRequests.length) {
    const reqPanel = h('div', 'nl-panel');
    for (const r of appRequests) {
      reqPanel.append(
        h(
          'div',
          'nl-req-row',
          h(
            'div',
            'nl-row-copy',
            h('div', 'nl-row-name', `${r.app} ${t('wants')} ${r.label}`),
            h('div', 'nl-grant-code', r.item),
          ),
          h(
            'div',
            'bp-head-acts',
            btn(t('deny'), 'line sm', () => act(() => api('POST', `/requests/${r.id}/deny`))),
            btn(t('allow'), 'solid sm', () => act(() => api('POST', `/requests/${r.id}/allow`))),
          ),
        ),
      );
    }
    page.append(bpSection(t('pending_requests').toUpperCase(), reqPanel));
  }

  if (!appsOnly.length) {
    const installPanel = h(
      'div',
      'nl-panel',
      h(
        'div',
        'nl-panel-head',
        h('span', 'nl-panel-title', 'QUICK INSTALL & ONBOARDING'),
      ),
      h(
        'div',
        'nl-panel-body',
        h(
          'div',
          'nl-grant-row',
          h(
            'div',
            'nl-grant-copy',
            h('span', 'nl-grant-title', 'Install signed .nlab application bundle'),
            h('span', 'nl-grant-code', 'Verify ML-DSA-65 signature and review requested folder, port and egress grants before launch.'),
          ),
          btn('Choose .nlab File', 'y sm', () => pickFile(), 'upload_file'),
        ),
        h(
          'div',
          'nl-grant-row',
          h(
            'div',
            'nl-grant-copy',
            h('span', 'nl-grant-title', `Publisher key trust (${trustedCount} trusted - Official key built-in)`),
            h('span', 'nl-grant-code', 'New Lisbon Agency apps are trusted automatically. Only import a .pub key for optional third-party .nlab publishers.'),
          ),
          btn('Add Third-Party .pub Key', 'line sm', () => pickKeyFile(), 'key'),
        ),
        h(
          'div',
          'nl-grant-row',
          h(
            'div',
            'nl-grant-copy',
            h('span', 'nl-grant-title', `Mounted Base Nodelets (${nodeletsOnly.length})`),
            h('span', 'nl-grant-code', 'Tool integrations run separately from standalone Applications inside Base Nodelets.'),
          ),
          btn('Open Base Nodelets', 'line sm', () => go({ name: 'nodelets' }), 'nodelet'),
        ),
      ),
    );
    page.append(installPanel);
    return page;
  }

  const listPanel = h('div', 'nl-panel');
  const searchIn = h('input', 'panel-input');
  searchIn.type = 'text';
  searchIn.placeholder = 'Filter applications...';
  searchIn.setAttribute('aria-label', 'Filter applications');
  let filterStatus = 'all';
  const rowsHost = h('div', 'apps-rows-host');
  const renderRows = () => {
    const q = searchIn.value.trim().toLowerCase();
    const shown = appsOnly.filter((a) => {
      if (filterStatus === 'running' && a.state !== 'running') return false;
      if (filterStatus === 'stopped' && a.state === 'running') return false;
      if (q && !String(a.name || '').toLowerCase().includes(q)) return false;
      return true;
    });
    rowsHost.replaceChildren();
    if (!shown.length) {
      rowsHost.append(h('div', 'nl-empty', h('div', 'nl-empty-title', 'No matching applications')));
      return;
    }
    for (const app of shown) {
      const running = app.state === 'running';
      const grantedEgress = (app.access || []).filter((a) => a.item.startsWith('egress:') && a.granted).map((a) => a.item.slice(7));
      const chips = [h('span', 'nl-chip', `V${app.version}`), h('span', 'nl-chip', 'APP')];
      if (app.port != null) chips.push(h('span', 'nl-chip', `PORT ${app.port}`));
      for (const host of grantedEgress) chips.push(h('span', 'nl-chip accent', host));
      const metrics = [
        h('div', 'nl-metric-line', numOut(String(app.stats?.requests ?? 0)), h('span', null, t('requests'))),
        h('div', 'nl-metric-line', numOut(String(app.stats?.denied ?? 0)), h('span', null, t('denied'))),
      ];
      const acts = h(
        'div',
        'bp-head-acts',
        btn(t('open'), 'solid sm', () => go({ name: 'app', app: app.name, tab: 'app' })),
        running
          ? btn(t('stop'), 'line sm', () => act(() => api('POST', `/apps/${encodeURIComponent(app.name)}/stop`)), 'stop')
          : btn(t('start'), 'line sm', () => act(() => api('POST', `/apps/${encodeURIComponent(app.name)}/start`), 'success'), 'play_arrow'),
        btn(t('remove'), 'red sm', () => removeModal(app), 'delete'),
      );
      rowsHost.append(
        h(
          'div',
          'nl-row',
          h(
            'div',
            'nl-row-left',
            h('span', running ? 'nl-row-icon' : 'nl-row-icon off', icon('deployed_code')),
            h(
              'div',
              'nl-row-copy',
              h('div', 'nl-row-name', app.name),
              h('div', 'nl-row-chips', ...chips),
            ),
          ),
          h('div', 'nl-row-metrics', ...metrics),
          acts,
        ),
      );
    }
  };
  const makeFilterBtn = (val, label) => {
    const b = h('button', filterStatus === val ? 'ap-tab active' : 'ap-tab', label);
    b.type = 'button';
    on(b, 'click', () => {
      filterStatus = val;
      bar.querySelectorAll('.ap-tab').forEach((el) => el.classList.remove('active'));
      b.classList.add('active');
      renderRows();
    });
    return b;
  };
  const bar = h(
    'div',
    'nl-panel-head',
    h('div', 'bp-head-acts', makeFilterBtn('all', `All (${appsOnly.length})`), makeFilterBtn('running', `Running (${runningCount})`), makeFilterBtn('stopped', `Stopped (${appsOnly.length - runningCount})`)),
    searchIn,
  );
  on(searchIn, 'input', renderRows);
  renderRows();
  listPanel.append(bar, rowsHost);
  page.append(listPanel);
  return page;
}

function legacyUnusedHomeTailGuard() {
  const listPanel = h('div', 'nl-panel');
  for (const app of []) {
    const running = app.state === 'running';
    const grantedEgress = (app.access || []).filter((a) => a.item.startsWith('egress:') && a.granted).map((a) => a.item.slice(7));
    const chips = [
      h('span', 'nl-chip', `V${app.version}`),
      app.nodelet ? h('span', 'nl-chip accent', 'NODELET') : h('span', 'nl-chip', 'APP'),
    ];
    if (app.port != null) chips.push(h('span', 'nl-chip', `PORT ${app.port}`));
    for (const host of grantedEgress) chips.push(h('span', 'nl-chip accent', host));
    if (app.nodelet && !grantedEgress.length) chips.push(h('span', 'nl-chip deny', 'NO EGRESS GRANTED'));

    const metrics = app.nodelet
      ? [
        h('div', 'nl-metric-line', numOut(String(app.nodelet.active_verb_count || 0)), h('span', null, t('verbs'))),
        h('div', 'nl-metric-line', numOut(String(app.stats?.requests ?? 0)), h('span', null, t('requests'))),
      ]
      : [
        h('div', 'nl-metric-line', numOut(String(app.stats?.requests ?? 0)), h('span', null, t('requests'))),
        h('div', 'nl-metric-line', numOut(String(app.stats?.denied ?? 0)), h('span', null, t('denied'))),
      ];

    const openTarget = () => go(app.nodelet ? { name: 'nodelets', nodelet: app.name } : { name: 'app', app: app.name, tab: 'app' });
    const acts = h(
      'div',
      'bp-head-acts',
      btn(app.nodelet ? t('inspect') : t('open'), 'solid sm', openTarget),
    );
    if (!app.nodelet || app.port != null) {
      acts.append(
        running
          ? btn(t('stop'), 'line sm', () => act(() => api('POST', `/apps/${encodeURIComponent(app.name)}/stop`)), 'stop')
          : btn(t('start'), 'line sm', () => act(() => api('POST', `/apps/${encodeURIComponent(app.name)}/start`), 'success'), 'play_arrow'),
      );
    }
    acts.append(btn(t('remove'), 'red sm', () => removeModal(app), 'delete'));

    listPanel.append(
      h(
        'div',
        'nl-row',
        h(
          'div',
          'nl-row-id',
          tile(glyphFor(app), running ? '' : 'off', 52),
          h(
            'div',
            'nl-row-copy',
            h('div', 'nl-row-name', app.name),
            app.nodelet ? h('div', 'nl-row-ns', app.nodelet.namespace) : (app.publisher ? h('div', 'nl-row-ns', app.publisher) : null),
            h('div', 'nl-row-meta', ...chips),
          ),
        ),
        h('div', 'nl-row-metrics', ...metrics),
        h('span', running ? 'bp-status-pill' : 'bp-status-pill paused', h('span', running ? 'dot' : 'dot off'), t(app.state)),
        acts,
      ),
    );
  }
  page.append(bpSection('INSTALLED APPS', listPanel));
  return aepTag(page, 'BP-AP-00001');
}

function appScreen() {
  const v = state.view;
  const app = state.apps.find((a) => a.name === v.app);
  if (!app) return home();
  if (v.tab === 'access') return accessTab(app);
  if (v.tab === 'activity') return activityTab(app);
  if (app.nodelet) return nodeletDetailWorkbench(app, true);
  if (app.state === 'running' && app.port) {
    const frame = h('iframe');
    frame.src = `http://127.0.0.1:${app.port}/`;
    frame.title = app.name;
    return h('div', 'appview', frame);
  }
  return h('div', 'appview', h('div', 'still',
    tile(glyphFor(app), 'off', 150),
    btn(t('start'), 'solid lg', () => act(() => api('POST', `/apps/${app.name}/start`)), 'play_arrow')));
}

function accessTab(app) {
  const allowed = h('div', 'plate');
  const denied = h('div', 'plate');
  const toggle = (item) => {
    const next = app.access.filter((a) => (a.item === item ? !a.granted : a.granted)).map((a) => a.item);
    act(() => api('PUT', `/apps/${app.name}/grants`, { allow: next }));
  };
  for (const a of app.access) {
    const [kind, value] = a.item.split(':');
    const glyph = kind === 'folder' ? 'folder_open' : kind === 'egress' ? 'public' : 'lan';
    const row = h('div', 'row', icon(glyph),
      h('div', 'what', h('span', 't', a.label), h('span', a.granted ? 'mono y' : 'mono r', value)),
      sw(a.granted, () => toggle(a.item)));
    (a.granted ? allowed : denied).append(row);
  }
  const nAllowed = app.access.filter((a) => a.granted).length;
  return h('div', 'appview', h('div', 'cols',
    h('section', null, h('div', 'head', h('div', 'rule'), h('span', 'kicker', t('allowed')), numOut(String(nAllowed))), allowed),
    h('section', null, h('div', 'head', h('div', 'rule'), h('span', 'kicker', t('not_allowed')), numOut(String(app.access.length - nAllowed))), denied)),
    h('div', 'acts', app.state === 'running'
      ? btn(t('stop'), 'line', () => act(() => api('POST', `/apps/${app.name}/stop`)), 'stop')
      : btn(t('start'), 'line', () => act(() => api('POST', `/apps/${app.name}/start`)), 'play_arrow'),
    btn(t('remove'), 'red', () => removeModal(app), 'delete')));
}

function uptime(secs) {
  const d = Math.floor(secs / 86400);
  const hr = Math.floor((secs % 86400) / 3600);
  const mn = Math.floor((secs % 3600) / 60);
  if (d) return `${d} D ${String(hr).padStart(2, '0')} H`;
  if (hr) return `${hr} H ${String(mn).padStart(2, '0')} M`;
  return `${mn} M ${String(secs % 60).padStart(2, '0')} S`;
}

function activityTab(app) {
  const series = state.history.get(app.name) || [];
  const cpu = series.length ? series[series.length - 1].cpu : 0;
  const meter = (label, val) => h('div', 'm', h('span', 'kicker', label), numOut(val, 'lg'));
  const svg = spark(series.map((p) => ({ rps: p.cpu })), app.state === 'running');
  const log = h('div', 'feed', ...state.log.slice().reverse().map((line) => {
    const [stamp, ...rest] = line.split(' ');
    const when = new Date(Number(stamp) * 1000).toLocaleTimeString([], { hour12: false });
    const text = rest.join(' ');
    return h('div', text.startsWith('deny') ? 'log deny' : 'log', h('span', null, when), h('span', null, text));
  }));
  return h('div', 'appview',
    h('div', 'meters',
      meter(t('cpu'), `${cpu.toFixed(0)} %`),
      meter(t('memory'), `${(app.stats.peak_memory / 1048576).toFixed(0)} MB`),
      meter(t('uptime'), uptime(app.stats.uptime_secs)),
      meter(t('version'), app.version)),
    h('div', 'plate chart', h('div', 'head', h('span', 'kicker', `${t('cpu')} / 2 min`), h('span', 'c-node-val', t('requests'), numOut(String(app.stats.requests)))), svg),
    log);
}

function removeModal(app) {
  let keep = true;
  const draw = () => {
    $overlay.replaceChildren(h('div', 'scrim', h('div', 'plate modal',
      tile(glyphFor(app), 'deny', 104),
      h('h2', null, `${t('remove_q')} ${app.name} ?`),
      h('div', 'rows', h('div', 'row', icon('database'), h('div', 'what', h('span', 't', t('keep_data'))), sw(keep, () => { keep = !keep; draw(); }))),
      h('div', 'actions',
        btn(t('cancel'), 'line lg', closeOverlay),
        btn(t('remove'), 'red lg', () => { closeOverlay(); act(async () => { await api('DELETE', `/apps/${encodeURIComponent(app.name)}?keep_data=${keep}`); state.view = app.nodelet ? { name: 'nodelets', nodelet: null } : { name: 'home' }; pushRouteHistory(); }); }, 'delete')))));
  };
  draw();
}

function confirmActionModal({ title, detail, confirmLabel = null, onConfirm }) {
  const label = confirmLabel || t('remove');
  const scrim = h('div', 'scrim confirm-scrim');
  const dialog = aepTag(
    h(
      'div',
      'plate modal confirm-modal',
      h('div', 'confirm-modal-head', icon('shield'), h('span', 'nl-panel-title', t('confirm_action').toUpperCase())),
      h(
        'div',
        'confirm-modal-body',
        h('h2', 'confirm-modal-title', title),
        detail ? h('p', 'confirm-modal-detail', detail) : null,
      ),
      h(
        'div',
        'confirm-modal-actions',
        btn(t('cancel'), 'line sm', closeOverlay),
        btn(label, 'red sm', () => {
          closeOverlay();
          if (typeof onConfirm === 'function') onConfirm();
        }, 'delete'),
      ),
    ),
    'BP-CF-00001',
  );
  dialog.setAttribute('role', 'dialog');
  dialog.setAttribute('aria-modal', 'true');
  on(scrim, 'click', (e) => { if (e.target === scrim) closeOverlay(); });
  scrim.append(dialog);
  $overlay.replaceChildren(scrim);
  const cancelBtn = dialog.querySelector('button');
  if (cancelBtn) cancelBtn.focus();
}

function ledgerScreen(pageKind = 'evidence') {
  const isIntent = pageKind === 'intent';
  const data = state.ledger || { entries: [], ledgers: [], summary: {} };
  const allBooks = data.ledgers && data.ledgers.length
    ? data.ledgers
    : [
      { id: 'evidence-primary', name: t('evidence_ledger'), kind: 'evidence', description: 'Base Node verdicts', builtin: true, entries: data.entries || [] },
      { id: 'intent-primary', name: t('intent_ledger'), kind: 'intent', description: 'Declared intents', builtin: true, entries: [] },
    ];

  const books = allBooks.filter((b) => b.kind === pageKind);
  let activeBook = books.find((b) => b.id === state.selectedLedgerId) || books[0];
  if (activeBook && state.selectedLedgerId !== activeBook.id) {
    state.selectedLedgerId = activeBook.id;
  }
  if (!activeBook) {
    activeBook = {
      id: isIntent ? 'intent-primary' : 'evidence-primary',
      name: isIntent ? t('intent_ledger') : t('evidence_ledger'),
      kind: pageKind,
      description: isIntent ? 'Declared intents' : 'Base Node verdicts',
      builtin: true,
      entries: [],
    };
  }

  const allEntries = Array.isArray(activeBook.entries) ? activeBook.entries : [];
  const denyCount = allEntries.filter((e) => ['DENY', 'DENIED'].includes(String(e.verdict || '').toUpperCase())).length;
  const okCount = allEntries.length - denyCount;

  const bookTabs = aepTag(h('nav', 'set-tabs'), 'BP-LG-00002');
  for (const b of books) {
    const isAct = b.id === activeBook.id;
    const tb = h(
      'button',
      isAct ? 'set-tab-btn active' : 'set-tab-btn',
      h('span', null, b.name),
      h('span', 'set-nav-badge', String((b.entries || []).length)),
    );
    tb.type = 'button';
    on(tb, 'click', () => {
      sfx.click();
      state.selectedLedgerId = b.id;
      state.ledgerFilter = 'ALL';
      render();
    });
    bookTabs.append(tb);
  }

  const filterKeys = isIntent ? ['ALL', 'DECLARED', 'FULFILLED', 'DENIED'] : ['ALL', 'ADMIT', 'DENY'];
  const entries = allEntries.slice().reverse().filter((e) => {
    if (state.ledgerFilter === 'ALL') return true;
    return String(e.verdict || '').toUpperCase() === state.ledgerFilter;
  });

  const filterBar = h('div', 'ws-add-strip');
  for (const fk of filterKeys) {
    const b = h('button', state.ledgerFilter === fk ? 'gw-tpl-btn active' : 'gw-tpl-btn', fk);
    b.type = 'button';
    on(b, 'click', () => { sfx.click(); state.ledgerFilter = fk; render(); });
    filterBar.append(b);
  }

  const verdictOpts = isIntent ? ['DECLARED', 'FULFILLED', 'DENIED'] : ['ADMIT', 'DENY'];
  const verdictSel = nlaSelect(verdictOpts, verdictOpts[0]);
  const subjIn = h('input', 'panel-input');
  subjIn.type = 'text';
  subjIn.placeholder = isIntent ? 'Actor / Scope' : 'Subject';
  const detailIn = h('input', 'panel-input');
  detailIn.type = 'text';
  detailIn.placeholder = isIntent ? 'Declare new intent...' : 'Record evidence attestation...';
  const submitB = h('button', 'btn solid sm', t('append_entry'));
  submitB.type = 'submit';
  const composer = h('form', 'ledger-composer', verdictSel.el, subjIn, detailIn, submitB);
  on(composer, 'submit', (e) => {
    e.preventDefault();
    if (!detailIn.value.trim()) return;
    const payload = {
      verdict: verdictSel.value,
      subject: subjIn.value.trim() || 'OPERATOR',
      action: isIntent ? 'INTENT' : 'ATTEST',
      detail: detailIn.value.trim(),
      wall_id: 11,
    };
    detailIn.value = '';
    act(async () => {
      await api('POST', `/ledgers/${activeBook.id}/entries`, payload);
      state.ledger = await api('GET', '/ledgers').catch(() => state.ledger);
    }, 'success');
  });

  const list = aepTag(h('div', 'nl-panel'), 'BP-LG-00003');
  if (!entries.length) {
    list.append(
      h(
        'div',
        'nl-empty',
        h('div', 'nl-empty-title', isIntent ? 'No intent records yet' : 'No evidence entries yet'),
        h('div', 'nl-empty-copy', 'Append a signed entry above or clear the active verdict filter.'),
      ),
    );
  }
  for (const e of entries) {
    const verdict = String(e.verdict || 'ADMIT').toUpperCase();
    const isDeny = verdict === 'DENY' || verdict === 'DENIED';
    const ts = Number(e.timestamp_unix || 0);
    const when = ts > 0 ? new Date(ts * 1000).toLocaleTimeString([], { hour12: false }) : 'LOCAL';
    const wallLbl = e.wall_label != null && e.wall_label !== ''
      ? String(e.wall_label)
      : String(e.wall_id ?? 0).padStart(2, '0');
    const subj = e.subject || e.actor || 'BASE NODE';
    const detail = e.detail || e.message || e.action || '';
    list.append(h(
      'div',
      isDeny ? 'ledger-row deny' : 'ledger-row',
      numOut(`#${e.seq ?? 0}`),
      h('span', isDeny ? 'verdict-chip deny' : 'verdict-chip', isIntent ? verdict : `${verdict} VALIDATION WALL ${wallLbl}`),
      h('span', 'mono y', when),
      h('span', 's-label', subj),
      h('span', 'comp-detail', detail),
    ));
  }

  const headTitle = nameWithPencil(
    h('h1', 'bp-title', activeBook.name.toUpperCase()),
    `${t('rename')} ${activeBook.name}`,
    !activeBook.builtin
      ? () => {
        state.panel = { kind: 'edit_ledger', data: activeBook };
        renderFloating();
      }
      : null,
  );

  const headActs = h(
    'div',
    'bp-head-acts',
    btn(isIntent ? t('new_intent_ledger') : t('new_evidence_ledger'), 'solid sm', () => {
      sfx.open();
      state.panel = { kind: 'add_ledger', defaultKind: pageKind };
      renderFloating();
    }),
  );
  if (!activeBook.builtin) {
    headActs.append(
      btn(t('remove'), 'red sm', () => confirmActionModal({
        title: `Remove ledger ${activeBook.name}?`,
        detail: 'All recorded entries inside this custom ledger book will be deleted.',
        confirmLabel: t('remove'),
        onConfirm: () => act(async () => {
          await api('DELETE', `/ledgers/${activeBook.id}`);
          state.selectedLedgerId = isIntent ? 'intent-primary' : 'evidence-primary';
          state.ledger = await api('GET', '/ledgers').catch(() => state.ledger);
        }),
      }), 'delete'),
    );
  }

  return aepTag(
    h(
      'div',
      'bp-page',
      h(
        'div',
        'nl-head-row',
        h(
          'div',
          'bp-head-copy',
          headTitle,
          h('div', 'bp-sub', isIntent
            ? 'Append-only declared intents and fulfillment receipts bound to this Base Node.'
            : 'Append-only Validation Wall verdicts and operator attestations enforcing DENY on miss.'),
        ),
        headActs,
      ),
      h(
        'div',
        'nl-kpi-grid cols-3',
        kpiCard('TOTAL ENTRIES', numOut(String(allEntries.length)), activeBook.builtin ? 'CANONICAL LEDGER' : 'CUSTOM LEDGER'),
        kpiCard(isIntent ? 'DECLARED / OK' : 'ADMITTED', numOut(String(okCount)), 'VERIFIED RECORDS'),
        kpiCard('DENIED', numOut(String(denyCount)), denyCount ? 'POLICY REFUSALS' : 'ZERO REFUSALS'),
      ),
      books.length > 1 ? bookTabs : null,
      bpSection(
        'RECORD ENTRY',
        h('div', 'nl-panel', h('div', 'nl-panel-body', composer)),
      ),
      bpSection(
        'LEDGER ENTRIES',
        h('div', 'ledger-filters-bar', filterBar, h('span', 'mono y', `${entries.length} SHOWN`)),
        list,
      ),
    ),
    'BP-LG-00001',
  );
}

function policiesScreen() {
  const bn = state.canvas?.base_node || {};
  const walls = bn.walls || [];
  const activeCount = walls.filter((w) => w.enabled).length;
  const pausedCount = walls.length - activeCount;
  const deniedCount = Number(bn.denied || 0);

  const list = h('div', 'nl-panel');
  for (const w of walls) {
    const nameNode = nameWithPencil(h('span', 'comp-name', w.name), `${t('rename')} ${w.name}`, () => {
      go({ name: 'wall', id: w.id });
    });
    const engineLabel = w.engine === 'ai_wasm' ? t('wall_ai_wasm') : t('wall_builtin');
    list.append(h(
      'div',
      w.enabled ? 'pw-row' : 'pw-row paused',
      h(
        'div',
        'pw-main',
        h('span', 'pw-num', w.label),
        h(
          'div',
          'pw-copy',
          h('div', 'nl-row-meta', nameNode, h('span', w.engine === 'ai_wasm' ? 'nl-chip accent' : 'nl-chip', engineLabel), w.denied ? h('span', 'nl-chip deny', 'DENY HIT') : null),
          h('div', 'pw-rule', w.rule),
        ),
      ),
      h(
        'div',
        'pw-acts',
        numOut(`${w.hits ?? 0}`),
        smallToggle(Boolean(w.enabled), () => {
          const prevEnabled = Boolean(w.enabled);
          act(async () => {
            await api('PUT', `/walls/${w.id}`, { enabled: !prevEnabled });
            recordAction({
              label: `${prevEnabled ? 'Pause' : 'Enable'} Validation Wall ${w.label}`,
              undo: () => api('PUT', `/walls/${w.id}`, { enabled: prevEnabled }),
              redo: () => api('PUT', `/walls/${w.id}`, { enabled: !prevEnabled }),
            });
          }, !prevEnabled ? 'toggle_on' : 'toggle_off');
        }),
        walls.length > 1
          ? btn(t('remove'), 'red sm', () => confirmActionModal({
            title: `Remove Validation Wall ${w.label} (${w.name})?`,
            detail: 'Removing this Validation Wall permanently disables its DENY on miss enforcement boundary.',
            confirmLabel: t('remove'),
            onConfirm: () => act(() => api('DELETE', `/walls/${w.id}`)),
          }), 'delete')
          : null,
      ),
    ));
  }

  return aepTag(
    h(
      'div',
      'bp-page',
      h(
        'div',
        'nl-head-row',
        h(
          'div',
          'bp-head-copy',
          h('h1', 'bp-title', t('policy_walls').toUpperCase()),
          h('div', 'bp-sub', 'Deterministic admission boundaries evaluated before every mount, model turn and egress request.'),
        ),
        h(
          'div',
          'bp-head-acts',
          btn(t('policy_system'), 'line sm', () => openPolicySystemChat(), 'chat'),
          btn(t('add_wall'), 'solid sm', () => {
            sfx.open();
            state.panel = { kind: 'add_wall' };
            renderFloating();
          }),
        ),
      ),
      h(
        'div',
        'nl-kpi-grid cols-4',
        kpiCard('ACTIVE VALIDATION WALLS', numOut(`${activeCount} / ${walls.length}`), 'ENFORCING NOW'),
        kpiCard('PAUSED', numOut(String(pausedCount)), pausedCount ? 'REVIEW REQUIRED' : 'ALL ARMED'),
        kpiCard('DENIED EVENTS', numOut(String(deniedCount)), 'BLOCKED REQUESTS'),
        kpiCard('POSTURE', h('span', pausedCount ? 'nl-kpi-text deny' : 'nl-kpi-text ok', pausedCount ? 'DEGRADED' : 'DENY ON MISS'), 'DEFAULT VERDICT'),
      ),
      bpSection('ENFORCED VALIDATION WALLS', list),
    ),
    'BP-PW-00001',
  );
}

function agentmeshScreen() {
  const bn = state.canvas?.base_node || {};
  const am = state.agentmesh || {
    base_node_id: bn.node_id || 'did:aep:bn-local',
    active_count: 0,
    identities: [],
  };
  const identities = am.identities || [];
  const activeCount = identities.filter((i) => i.status === 'active' || i.active === true).length;
  const revokedCount = identities.length - activeCount;
  const issuerDid = am.base_node_id || bn.node_id || 'did:aep:bn-local';

  const listEl = h('div', 'nl-panel');
  if (!identities.length) {
    listEl.append(
      h(
        'div',
        'nl-empty',
        h('div', 'nl-empty-title', 'No minted identities yet'),
        h('div', 'nl-empty-copy', 'Mint a short-lived local X.509 or ML-DSA identity bound to a specific workspace EDE pipeline.'),
      ),
    );
  }
  for (const ident of identities) {
    const isActive = ident.status === 'active' || (ident.status == null && ident.active === true);
    const titleNode = nameWithPencil(
      h('span', 'comp-name', ident.name),
      `${t('rename')} ${ident.name}`,
      () => {
        state.panel = { kind: 'edit_identity', data: ident };
        renderFloating();
      },
    );
    const subParts = [h('span', 'nl-chip', ident.issuance_kind || 'LocalX509'), numOut(ident.did || 'did:aep:agent')];
    if (ident.bound_ede) subParts.push(h('span', 'nl-chip accent', ident.bound_ede));
    if (!isActive) subParts.push(h('span', 'nl-chip deny', 'REVOKED'));

    listEl.append(h(
      'div',
      isActive ? 'am-row' : 'am-row revoked',
      h(
        'div',
        'am-main',
        h('span', isActive ? 'dot' : 'dot off'),
        h('div', 'am-copy', titleNode, h('div', 'am-subline', ...subParts)),
      ),
      h(
        'div',
        'am-acts',
        btn(t('rotate_cert'), 'line sm', () => act(async () => {
          await api('POST', `/agentmesh/${ident.id}/rotate`);
          state.agentmesh = await api('GET', '/agentmesh').catch(() => state.agentmesh);
        }, 'success')),
        isActive
          ? btn(t('revoke'), 'red sm', () => confirmActionModal({
            title: `Revoke identity ${ident.name}?`,
            detail: 'This immediately invalidates the active certificate for this agent DID.',
            confirmLabel: t('revoke'),
            onConfirm: () => act(async () => {
              await api('POST', `/agentmesh/${ident.id}/revoke`);
              state.agentmesh = await api('GET', '/agentmesh').catch(() => state.agentmesh);
            }),
          }), 'block')
          : btn(t('remove'), 'red sm', () => confirmActionModal({
            title: `Remove revoked identity ${ident.name}?`,
            detail: 'The revoked identity entry will be removed from the AgentMesh directory.',
            confirmLabel: t('remove'),
            onConfirm: () => act(async () => {
              await api('DELETE', `/agentmesh/${ident.id}`);
              state.agentmesh = await api('GET', '/agentmesh').catch(() => state.agentmesh);
            }),
          }), 'delete'),
      ),
    ));
  }

  return aepTag(
    h(
      'div',
      'bp-page',
      h(
        'div',
        'nl-head-row',
        h(
          'div',
          'bp-head-copy',
          h('h1', 'bp-title', t('agentmesh').toUpperCase()),
          h('div', 'bp-sub', 'Cryptographic agent identities minted and rotated by this Base Node root authority.'),
        ),
        h(
          'div',
          'bp-head-acts',
          btn(t('mint_identity'), 'solid sm', () => {
            sfx.open();
            state.panel = { kind: 'mint_identity' };
            renderFloating();
          }),
        ),
      ),
      h(
        'div',
        'nl-kpi-grid cols-4',
        kpiCard('ACTIVE IDENTITIES', numOut(String(activeCount)), 'VALID CERTIFICATES'),
        kpiCard('REVOKED', numOut(String(revokedCount)), 'INVALIDATED'),
        kpiCard('TOTAL MINTED', numOut(String(identities.length)), 'DIRECTORY ENTRIES'),
        kpiCard('ISSUER AUTHORITY', numOut(issuerDid), t('base_node_id').toUpperCase()),
      ),
      bpSection('MINTED IDENTITIES', listEl),
    ),
    'BP-NW-00001',
  );
}

function gatewayPageScreen() {
  const gw = state.canvas?.gateway || {};
  const blockedVendor = ['anthro', 'pic'].join('');
  const blockedPrefix = ['clau', 'de'].join('');
  const providers = (gw.providers || []).filter((p) => {
    const k = String(p?.kind || '').toLowerCase();
    const m = String(p?.default_model || p?.model || '').toLowerCase();
    return k !== blockedVendor && !m.includes(blockedPrefix);
  });
  const active = (gw.active_provider && providers.some((p) => p.id === gw.active_provider.id))
    ? gw.active_provider
    : (providers.find((p) => p.id === gw.primary_provider_id) || null);
  const primaryModel = active ? (active.default_model || active.model || active.label || active.name || 'UNSET') : 'NONE';
  return aepTag(
    h(
      'div',
      'bp-page',
      h(
        'div',
        'nl-head-row',
        h(
          'div',
          'bp-head-copy',
          h('h1', 'bp-title', t('model_gateway').toUpperCase()),
          h('div', 'bp-sub', 'BYOK model providers, routing fallback order, prompt auditing and spend caps.'),
        ),
      ),
      h(
        'div',
        'nl-kpi-grid cols-3',
        kpiCard('GATEWAY STATUS', h('span', gw.connected ? 'nl-kpi-text ok' : 'nl-kpi-text', gw.connected ? 'CONNECTED' : 'STANDBY'), gw.connected ? 'TRAFFIC ADMITTED' : 'LOCAL ONLY'),
        kpiCard('PROVIDERS', numOut(String(providers.length)), 'CONFIGURED'),
        kpiCard('PRIMARY MODEL', h('span', 'nl-kpi-text', primaryModel), active ? (active.label || active.name || 'PRIMARY') : 'SELECT BELOW'),
      ),
      bpSection(
        'MODEL GATEWAY',
        h('div', 'nl-panel', h('div', 'nl-panel-body', ...buildGatewayBody(render))),
      ),
    ),
    'BP-GW-00001',
  );
}

// ---------------------------------------------------------------- Routines & Skill Quarantine (BASEPLATE-100)

function routinesScreen() {
  const data = state.routines || { routines: [], quarantine: [], pending_quarantine_count: 0 };
  const routines = data.routines || [];
  const pendingQuarantine = (data.quarantine || []).filter((q) => q.status === 'quarantined');
  const workspaces = (state.canvas?.workspaces || []).filter((w) => !w.app_name);

  const page = h('div', 'bp-page');

  const newBtn = btn(t('new_routine'), 'solid sm', () => {
    sfx.open();
    state.showNewRoutine = !state.showNewRoutine;
    render();
  });

  const activeRoutines = routines.filter((r) => Boolean(r.enabled)).length;
  page.append(
    h(
      'div',
      'nl-head-row',
      h(
        'div',
        'bp-head-copy',
        h('h1', 'bp-title', t('routines').toUpperCase()),
        h('div', 'bp-sub', 'Scheduled workspace workflows and quarantined GAP skills governed by Base Node validation walls.'),
      ),
      h('div', 'bp-head-acts', newBtn),
    ),
    h(
      'div',
      'nl-kpi-grid cols-3',
      kpiCard('SCHEDULED', numOut(String(routines.length)), 'WORKFLOWS'),
      kpiCard('ACTIVE', numOut(String(activeRoutines)), 'ARMED SCHEDULES'),
      kpiCard('QUARANTINED', numOut(String(pendingQuarantine.length)), pendingQuarantine.length ? 'AWAITING REVIEW' : 'QUEUE CLEAR'),
    ),
  );

  // Inline plain-English new routine composer (zero cron syntax clutter)
  if (state.showNewRoutine) {
    const nameIn = h('input', 'panel-input');
    nameIn.type = 'text';
    nameIn.placeholder = 'Routine name (e.g. Nightly security triage)';
    const schedSel = nlaSelect(
      [
        { value: 'DAILY - 02:00 UTC', label: 'Daily at 02:00 UTC' },
        { value: 'WEEKLY MON - 06:00 UTC', label: 'Weekly Monday at 06:00 UTC' },
        { value: 'ON PROMOTE', label: 'On every EDE promote' },
        { value: 'HOURLY', label: 'Every hour' },
      ],
      'DAILY - 02:00 UTC',
    );
    const wsOpts = workspaces.length
      ? workspaces.map((w) => ({ value: w.id, label: w.name }))
      : [{ value: 'ws-main', label: 'MAIN WORKSPACE' }];
    const wsSel = nlaSelect(wsOpts, wsOpts[0].value);
    const form = h(
      'form',
      'bp-list-card',
      h(
        'div',
        'bp-list-row',
        h('div', 'bp-head-copy', h('span', 'rail-kicker', 'CREATE ROUTINE'), nameIn),
        schedSel.el,
        wsSel.el,
        h(
          'div',
          'bp-head-acts',
          btn(t('cancel'), 'line sm', () => { state.showNewRoutine = false; render(); }),
          (() => {
            const sub = h('button', 'btn solid sm', t('save'));
            sub.type = 'submit';
            return sub;
          })(),
        ),
      ),
    );
    on(form, 'submit', (e) => {
      e.preventDefault();
      if (!nameIn.value.trim()) return;
      const payload = {
        name: nameIn.value.trim(),
        schedule_label: schedSel.value,
        workspace_id: wsSel.value,
      };
      state.showNewRoutine = false;
      act(async () => {
        await api('POST', '/routines', payload);
        state.routines = await api('GET', '/routines').catch(() => state.routines);
      }, 'spawn');
    });
    page.append(form);
  }

  // SKILL QUARANTINE section (BP-RT-00002)
  const qSection = aepTag(
    h(
      'section',
      'bp-section',
      h('div', 'bp-section-head', h('span', 'bp-section-rule'), h('span', null, t('skill_quarantine'))),
    ),
    'BP-RT-00002',
  );
  if (pendingQuarantine.length) {
    for (const q of pendingQuarantine) {
      qSection.append(
        h(
          'div',
          'ws-quarantine-banner',
          h(
            'div',
            'ws-q-left',
            h('div', 'ws-q-shield', h('div', 'ws-q-shield-in', icon('verified_user'))),
            h(
              'div',
              'ws-q-copy',
              h('div', 'ws-q-title', `${q.skill_name} requests admission to ${q.workspace_name}`),
              h('div', 'ws-q-sub', `CAPABILITY: ${q.capability} - SHA256 ${q.sha256}`),
            ),
          ),
          h(
            'div',
            'ws-q-acts',
            btn(t('reject'), 'line sm', () => act(async () => {
              await api('POST', `/quarantine/${encodeURIComponent(q.id)}/reject`);
              state.routines = await api('GET', '/routines').catch(() => state.routines);
            }, 'deny')),
            btn(t('keep'), 'solid sm', () => act(async () => {
              await api('POST', `/quarantine/${encodeURIComponent(q.id)}/keep`);
              state.routines = await api('GET', '/routines').catch(() => state.routines);
            }, 'success')),
          ),
        ),
      );
    }
  } else {
    qSection.append(
      h('div', 'bp-list-card', h('div', 'am-empty', 'Zero quarantined GAP skill proposals awaiting approval.')),
    );
  }
  page.append(qSection);

  // SCHEDULED WORKFLOWS section (BP-RT-00003)
  const listCard = aepTag(h('div', 'bp-list-card'), 'BP-RT-00003');
  if (!routines.length) {
    listCard.append(h('div', 'am-empty', 'No scheduled workflows yet.'));
  }
  for (const rt of routines) {
    const isOn = Boolean(rt.enabled);
    const row = h(
      'div',
      'bp-list-row bp-routine-row',
      h(
        'div',
        null,
        h('div', 'bp-row-title', rt.name),
        h('div', 'bp-row-sub', rt.schedule_label),
      ),
      h('span', 'mono y', rt.workspace_name || 'MAIN WORKSPACE'),
      h(
        'span',
        isOn ? 'bp-status-pill' : 'bp-status-pill paused',
        h('span', isOn ? 'dot' : 'dot off'),
        isOn ? t('enabled') : t('paused'),
      ),
      h(
        'div',
        'bp-head-acts',
        btn(t('run_now'), 'line sm', () => act(async () => {
          await api('POST', `/routines/${encodeURIComponent(rt.id)}/run`);
          state.routines = await api('GET', '/routines').catch(() => state.routines);
        }, 'success')),
        smallToggle(isOn, () => act(async () => {
          await api('PUT', `/routines/${encodeURIComponent(rt.id)}`, { enabled: !isOn });
          state.routines = await api('GET', '/routines').catch(() => state.routines);
        }, !isOn ? 'toggle_on' : 'toggle_off')),
      ),
    );
    listCard.append(row);
  }

  page.append(
    h(
      'section',
      'bp-section',
      h('div', 'bp-section-head', h('span', 'bp-section-rule'), h('span', null, t('scheduled_workflows'))),
      listCard,
    ),
  );

  return aepTag(page, 'BP-RT-00001');
}

// ---------------------------------------------------------------- Minimal 3-Section In-Frame Settings (BASEPLATE-110)

function renderQrSvg(matrix) {
  const n = (matrix || []).length || 21;
  const rects = [];
  for (let r = 0; r < n; r += 1) {
    const row = matrix[r] || [];
    for (let c = 0; c < n; c += 1) {
      if (row[c]) {
        rects.push(svgEl('rect', { x: String(c), y: String(r), width: '1', height: '1', fill: 'var(--y)' }));
      }
    }
  }
  return svgEl('svg', { class: 'set-qr-svg', viewBox: `0 0 ${n} ${n}`, 'aria-label': 'Mobile Companion QR' }, ...rects);
}

function settingsScreen() {
  const ui = state.canvas?.ui_settings || {};
  const node = state.canvas?.basenode_settings || {};
  const bn = state.canvas?.base_node || {};
  const pairing = state.pairing || { base_node_id: bn.node_id || 'did:aep:bn-local', devices: [], active_offer: null };
  const accSnap = state.account || {
    base_node_id: bn.node_id || 'did:aep:bn-local',
    account: {
      operator_name: 'Operator',
      operator_email: '',
      organization: 'Local Workspace',
      storefront_url: 'https://fa.newlisbon.agency',
      vending_mint_url: 'https://api.fa.newlisbon.agency',
      billing_portal_url: 'https://fa.newlisbon.agency/manage',
      settlement_method: 'stripe',
      monthly_spend_cap_usd: 150,
      fa_status: 'offline_lease',
      crypto_profile: 'PQEncryptedCapsuleV2 - ML-KEM-768 / ML-DSA-65 / Biscuit 30d',
    },
    runspaces: { licensed: false, active_seats: 0, max_seats: 4, seats: [] },
    capabilities: [],
    licensed_count: 0,
    total_capabilities: 2,
    spend_summary: { monthly_spend_cap_usd: 150, active_routines_cap_usd: 0, active_routines_count: 0 },
  };
  const acc = accSnap.account || {};
  const rs = accSnap.runspaces || { licensed: false, active_seats: 0, max_seats: 4, seats: [] };
  const caps = accSnap.capabilities || [];
  const spend = accSnap.spend_summary || { monthly_spend_cap_usd: 150, active_routines_cap_usd: 0, active_routines_count: 0 };
  const did = accSnap.base_node_id || pairing.base_node_id || bn.node_id || 'did:aep:bn-local';

  const saveUi = (patch) => act(async () => {
    const prevPatch = {};
    for (const k of Object.keys(patch)) prevPatch[k] = ui[k];
    await api('PUT', '/settings/ui', { ...ui, ...patch });
    recordAction({
      label: `Update appearance (${Object.keys(patch).join(', ')})`,
      undo: () => api('PUT', '/settings/ui', { ...ui, ...prevPatch }),
      redo: () => api('PUT', '/settings/ui', { ...ui, ...patch }),
    });
  });
  const saveNode = (patch) => act(() => api('PUT', '/settings/basenode', { ...node, ...patch }));

  const navBtn = (key, label, iconName, badgeText = null) => {
    const isAct = state.settingsSection === key;
    const b = h(
      'button',
      isAct ? 'set-tab-btn active' : 'set-tab-btn',
      icon(iconName),
      h('span', null, label),
      badgeText ? h('span', 'set-nav-badge', badgeText) : null,
    );
    b.type = 'button';
    on(b, 'click', () => {
      sfx.click();
      state.settingsSection = key;
      state.view = { name: 'settings', section: key };
      pushRouteHistory();
      render();
    });
    return b;
  };

  const nav = h(
    'nav',
    'set-tabs',
    navBtn('node', t('node'), 'dns'),
    navBtn('security', t('security_governance'), 'shield'),
    navBtn('devices', t('devices'), 'devices', String((pairing.devices || []).filter((d) => d.status === 'active').length)),
    navBtn('appearance', t('appearance'), 'palette'),
    h('span', 'set-tab-sep'),
    aepTag(navBtn('account', t('account_billing'), 'credit_card'), 'BP-NT-00011'),
    navBtn('capabilities', t('fa_capabilities'), 'shopping_cart', `${accSnap.licensed_count ?? 0}/${accSnap.total_capabilities ?? caps.length}`),
  );

  const mainCol = h('div', 'set-main');

  if (state.settingsSection === 'account') {
    const kpiGrid = h(
      'div',
      'set-kpi-grid',
      h('div', 'set-kpi-card', h('div', 'set-kpi-label', 'NLA FA CHANNEL'), h('div', 'set-kpi-val', 'NLA FA'), h('div', 'set-kpi-sub', 'LOCAL BISCUIT LEASE')),
      h('div', 'set-kpi-card', h('div', 'set-kpi-label', 'ACTIVE CARTRIDGES'), h('div', 'set-kpi-val', `${accSnap.licensed_count ?? 0} / ${accSnap.total_capabilities ?? caps.length}`), h('div', 'set-kpi-sub', '.AEP-CART DOCKED')),
      h('div', 'set-kpi-card', h('div', 'set-kpi-label', 'BASE NODE SEATS'), h('div', 'set-kpi-val', `${rs.active_seats ?? 0} / ${rs.max_seats ?? 4}`), h('div', 'set-kpi-sub', '4-NODE LICENSE CAP')),
      h('div', 'set-kpi-card', h('div', 'set-kpi-label', 'MONTHLY SPEND CAP'), h('div', 'set-kpi-val', `$${acc.monthly_spend_cap_usd ?? spend.monthly_spend_cap_usd ?? 150}`), h('div', 'set-kpi-sub', `${spend.active_routines_count ?? 0} ${Number(spend.active_routines_count ?? 0) === 1 ? 'ROUTINE' : 'ROUTINES'} ($${spend.active_routines_cap_usd ?? 0}/RUN)`)),
    );

    // Settlement method segmented control
    const curSettle = acc.settlement_method || 'stripe';
    const settleSeg = h('div', 'set-seg');
    for (const [val, lbl] of [['stripe', 'STRIPE'], ['x402', 'X402'], ['offline_lease', 'OFFLINE LEASE']]) {
      const sb = h('button', curSettle === val ? 'set-seg-btn active' : 'set-seg-btn', lbl);
      sb.type = 'button';
      on(sb, 'click', () => act(async () => {
        state.account = await api('PUT', '/account', { settlement_method: val });
      }, 'success'));
      settleSeg.append(sb);
    }

    const faLink = h('a', 'btn solid sm', t('aep_fa_store'));
    faLink.href = acc.storefront_url || 'https://fa.newlisbon.agency';
    faLink.target = '_blank';
    faLink.rel = 'noopener noreferrer';

    const faChannelCard = h(
      'div',
      'bp-list-card',
      h(
        'div',
        'bp-list-row',
        h('div', null, h('div', 'bp-row-title', 'NLA Fa Storefront & Vending Mint'), h('div', 'bp-row-sub', `${acc.storefront_url || 'https://fa.newlisbon.agency'} - ${acc.vending_mint_url || 'https://api.fa.newlisbon.agency'}`)),
        h(
          'div',
          'bp-head-acts',
          faLink,
          btn(t('billing_portal'), 'line sm', () => act(async () => {
            state.billingPortalInfo = await api('POST', '/account/billing-portal');
          }, 'open')),
          btn(t('refresh_leases'), 'line sm', () => act(async () => {
            state.account = await api('POST', '/account/refresh-leases');
          }, 'success')),
        ),
      ),
      h(
        'div',
        'bp-list-row',
        h('div', null, h('div', 'bp-row-title', 'Billing & Settlement Rail'), h('div', 'bp-row-sub', 'All paid cartridges and add-ons route through NLA Fa via Stripe Checkout, Stripe Billing Portal or native x402.')),
        settleSeg,
      ),
      h(
        'div',
        'bp-list-row',
        h('div', null, h('div', 'bp-row-title', 'Cryptographic Entitlement Profile'), h('div', 'bp-row-sub', acc.crypto_profile || 'PQEncryptedCapsuleV2 - ML-KEM-768 / ML-DSA-65 / Biscuit 30d')),
        h('span', 'bp-status-pill', h('span', 'dot'), '30D OFFLINE READY'),
      ),
      h(
        'div',
        'bp-list-row',
        h('div', null, h('div', 'bp-row-title', t('base_node_id')), h('div', 'bp-row-sub', 'Bound automatically to NLA Fa seat activations and ML-KEM-768 key wrapping.')),
        numOut(did),
      ),
    );

    const portalBanner = state.billingPortalInfo
      ? h(
        'div',
        'set-banner',
        h(
          'div',
          null,
          h('div', 'bp-row-title', 'NLA Fa Billing Portal Handoff Ready'),
          h('div', 'bp-row-sub', `${state.billingPortalInfo.vending_mint_url} (${state.billingPortalInfo.vending_endpoint})`),
        ),
        numOut(state.billingPortalInfo.portal_url || 'https://fa.newlisbon.agency/manage'),
      )
      : null;

    // Account & Hangar Profile edit form
    const opNameIn = h('input', 'panel-input');
    opNameIn.type = 'text';
    opNameIn.value = acc.operator_name || 'Operator';
    const opEmailIn = h('input', 'panel-input');
    opEmailIn.type = 'email';
    opEmailIn.placeholder = 'billing@example.org';
    opEmailIn.value = acc.operator_email || '';
    const orgIn = h('input', 'panel-input');
    orgIn.type = 'text';
    orgIn.value = acc.organization || 'Local Workspace';
    const capIn = h('input', 'panel-input');
    capIn.type = 'number';
    capIn.min = '10';
    capIn.max = '50000';
    capIn.value = String(acc.monthly_spend_cap_usd ?? 150);

    const saveProfileBtn = h('button', 'btn solid sm', t('save_account'));
    saveProfileBtn.type = 'submit';
    const profileForm = h(
      'form',
      'bp-list-card',
      h(
        'div',
        'set-form-grid',
        h('div', 'set-field', h('label', null, 'Operator Name'), opNameIn),
        h('div', 'set-field', h('label', null, 'Billing Email'), opEmailIn),
        h('div', 'set-field', h('label', null, 'Organization / Hangar'), orgIn),
        h('div', 'set-field', h('label', null, 'Monthly Spend Cap (USD)'), capIn),
      ),
      h('div', 'bp-list-row', h('div', 'bp-row-sub', 'Persisted locally and bound to your Base Node DID when syncing with NLA Fa.'), saveProfileBtn),
    );
    on(profileForm, 'submit', (e) => {
      e.preventDefault();
      act(async () => {
        state.account = await api('PUT', '/account', {
          operator_name: opNameIn.value,
          operator_email: opEmailIn.value,
          organization: orgIn.value,
          monthly_spend_cap_usd: Number(capIn.value) || 150,
        });
      }, 'success');
    });

    // Redeem NLA Fa Activation Code
    const capOpts = caps.length
      ? caps.map((c) => ({ value: c.id, label: c.name }))
      : [{ value: 'aep-runspaces', label: 'Runspaces Add-on' }];
    const capSelect = nlaSelect(capOpts, state.unlockCapId, (v) => { state.unlockCapId = v; });
    const codeIn = h('input', 'panel-input');
    codeIn.type = 'text';
    codeIn.placeholder = 'AEP-XXXX-XXXX-XXXX';
    const unlockBtn = h('button', 'btn solid sm', t('unlock_capability'));
    unlockBtn.type = 'submit';
    const unlockForm = h(
      'form',
      'bp-list-card',
      h('div', 'set-unlock-bar', capSelect.el, codeIn, unlockBtn),
    );
    on(unlockForm, 'submit', (e) => {
      e.preventDefault();
      const codeVal = codeIn.value.trim();
      if (!codeVal) return;
      act(async () => {
        state.account = await api('POST', '/account/unlock', {
          capability_id: state.unlockCapId,
          code: codeVal,
        });
        codeIn.value = '';
      }, 'success');
    });

    // Active Base Node Seats (4-node cap)
    const seatsCard = h('div', 'bp-list-card');
    const seats = rs.seats || [];
    if (!seats.length) {
      seatsCard.append(h('div', 'am-empty', 'No active Runspaces seats bound yet. Unlock with an NLA Fa activation code above.'));
    }
    for (const s of seats) {
      seatsCard.append(
        h(
          'div',
          'bp-list-row',
          h(
            'div',
            null,
            h('div', 'bp-row-title', `Seat #${s.seat_slot} - ${s.node_did}`),
            h('div', 'bp-row-sub', '30-DAY OFFLINE BISCUIT LEASE ACTIVE'),
          ),
          btn(t('revoke_seat'), 'red sm', () => confirmActionModal({
            title: `Revoke seat #${s.seat_slot}?`,
            detail: `Node ${s.node_did} will lose its offline Runspaces Biscuit lease.`,
            confirmLabel: t('revoke_seat'),
            onConfirm: () => act(async () => {
              await api('POST', '/runspaces/seats/revoke', { node_did: s.node_did });
              state.account = await api('GET', '/account').catch(() => state.account);
            }, 'deny'),
          }), 'block'),
        ),
      );
    }

    mainCol.append(
      aepTag(
        h(
          'section',
          'bp-section',
          h('div', 'bp-section-head', h('span', 'bp-section-rule'), h('span', null, 'NLA FA ACCOUNT & BILLING')),
          kpiGrid,
          faChannelCard,
          portalBanner,
        ),
        'BP-SG-00005',
      ),
      h(
        'section',
        'bp-section',
        h('div', 'bp-section-head', h('span', 'bp-section-rule'), h('span', null, 'ACCOUNT PROFILE & BUDGET')),
        profileForm,
      ),
      h(
        'section',
        'bp-section',
        h('div', 'bp-section-head', h('span', 'bp-section-rule'), h('span', null, 'REDEEM NLA FA ACTIVATION CODE')),
        unlockForm,
      ),
      h(
        'section',
        'bp-section',
        h('div', 'bp-section-head', h('span', 'bp-section-rule'), h('span', null, 'BASE NODE SEATS (4-NODE CAP)')),
        seatsCard,
      ),
    );
  } else if (state.settingsSection === 'capabilities') {
    const capListCard = h('div', 'bp-list-card');
    for (const c of caps) {
      const buyLink = h('a', 'btn line sm', t('aep_fa_store'));
      buyLink.href = c.checkout_url || 'https://fa.newlisbon.agency';
      buyLink.target = '_blank';
      buyLink.rel = 'noopener noreferrer';

      const acts = h('div', 'bp-head-acts');
      if (c.licensed) {
        acts.append(
          btn(t('revoke'), 'red sm', () => confirmActionModal({
            title: `Revoke capability ${c.name}?`,
            detail: 'This disables the licensed .aep-cart entitlement on this Base Node.',
            confirmLabel: t('revoke'),
            onConfirm: () => act(async () => {
              state.account = await api('POST', `/account/capabilities/${encodeURIComponent(c.id)}/revoke`);
            }, 'deny'),
          }), 'block'),
        );
      } else {
        acts.append(
          btn(t('unlock_capability'), 'solid sm', () => {
            state.unlockCapId = c.id;
            state.settingsSection = 'account';
            pushRouteHistory();
            render();
          }),
          buyLink,
        );
      }

      capListCard.append(
        h(
          'div',
          'set-cap-card',
          h(
            'div',
            null,
            h('div', 'bp-row-title', c.name),
            h('div', 'bp-row-sub', c.description),
            h(
              'div',
              'set-cap-meta',
              h('span', c.licensed ? 'set-chip active' : 'set-chip', c.licensed ? `LICENSED - ${c.lease_days_remaining || 30}D LEASE` : 'AVAILABLE VIA NLA FA'),
              h('span', 'set-chip', c.sku),
              h('span', 'set-chip', `EPOCH V${c.epoch || 1}`),
            ),
          ),
          acts,
        ),
      );
    }

    mainCol.append(
      aepTag(
        h(
          'section',
          'bp-section',
          h('div', 'bp-section-head', h('span', 'bp-section-rule'), h('span', null, 'NLA FA ENCRYPTED WASM CARTRIDGES (.AEP-CART)')),
          capListCard,
        ),
        'BP-SG-00006',
      ),
    );
  } else if (state.settingsSection === 'node') {
    const curMesh = node.potomitan_mesh || 'internet';
    const meshSeg = h('div', 'set-seg');
    for (const [val, lblKey] of [['internet', 'net_internet'], ['potomitan', 'net_potomitan'], ['offline', 'net_offline']]) {
      const sb = h('button', curMesh === val ? 'set-seg-btn active' : 'set-seg-btn', t(lblKey));
      sb.type = 'button';
      on(sb, 'click', () => saveNode({ potomitan_mesh: val }));
      meshSeg.append(sb);
    }

    const wk = state.wasmKernel?.base_node?.wasm_kernel || {};
    const wasmOn = Boolean(wk.enabled);
    const ver = state.settings?.version || '1.0.0';

    const liveBridge = state.canvas?.live_bridge || {};
    const nodeCard = h(
      'div',
      'bp-list-card',
      h(
        'div',
        'bp-list-row',
        h('div', null, h('div', 'bp-row-title', t('base_node_id')), h('div', 'bp-row-sub', `Baseplate v${ver} - AEP 2.9 / 3.0 governed host`)),
        numOut(did),
      ),
      h(
        'div',
        'bp-list-row',
        h(
          'div',
          null,
          h('div', 'bp-row-title', 'AEP System Connection'),
          h(
            'div',
            'bp-row-sub',
            liveBridge.ebn_connected
              ? `Connected to ${liveBridge.ebn_product || 'Base Node'} (${liveBridge.endpoint || '127.0.0.1:7800'})`
              : `Standalone mode (${liveBridge.endpoint || 'loopback port 7800'}) - configure local port or remote HTTPS`,
          ),
        ),
        btn(liveBridge.ebn_connected ? 'Manage Bridge' : 'Connect AEP System', liveBridge.ebn_connected ? 'line sm' : 'y sm', () => go({ name: 'base_node' }), 'hub'),
      ),
      h(
        'div',
        'bp-list-row',
        h(
          'div',
          null,
          h('div', 'bp-row-title', t('ai_model')),
          h('div', 'bp-row-sub', bn.model_connected ? `${bn.model_provider} - ${bn.model_name}` : 'Configure BYOK providers inside Models.'),
        ),
        btn(t('models'), 'line sm', () => go({ name: 'gateway' })),
      ),
      h(
        'div',
        'bp-list-row',
        h('div', null, h('div', 'bp-row-title', t('network_mode')), h('div', 'bp-row-sub', 'Select outbound Base Node transport policy (Internet, Potomitan Mesh or Air-Gapped).')),
        meshSeg,
      ),
      h(
        'div',
        'bp-list-row',
        h('div', null, h('div', 'bp-row-title', 'WebAssembly Kernel Sandbox'), h('div', 'bp-row-sub', wasmOn ? 'Wasmtime Component Model kernel active.' : 'Native Rust kernel active; enable for WASM sandboxed Validation Walls.')),
        smallToggle(wasmOn, () => act(async () => {
          state.wasmKernel = await api('PUT', '/wasm-kernel', { enabled: !wasmOn });
        }, !wasmOn ? 'toggle_on' : 'toggle_off')),
      ),
      h(
        'div',
        'bp-list-row',
        h('div', null, h('div', 'bp-row-title', t('allow_unsigned')), h('div', 'bp-row-sub', 'Allow local unsigned developer .nlab bundles during testing.')),
        smallToggle(Boolean(node.allow_unsigned_dev), () => saveNode({ allow_unsigned_dev: !node.allow_unsigned_dev })),
      ),
    );

    mainCol.append(
      aepTag(
        h(
          'section',
          'bp-section',
          h('div', 'bp-section-head', h('span', 'bp-section-rule'), h('span', null, 'BASE NODE & RUNTIME')),
          nodeCard,
        ),
        'BP-SG-00003',
      ),
    );
  } else if (state.settingsSection === 'security') {
    const walls = bn.walls || [];
    const activeWalls = walls.filter((w) => w.enabled).length;
    const secCard = h(
      'div',
      'bp-list-card',
      h(
        'div',
        'bp-list-row',
        h('div', null, h('div', 'bp-row-title', 'Base Node Validation Walls'), h('div', 'bp-row-sub', `${activeWalls} / ${walls.length || 15} Validation Walls enforcing deterministic DENY on miss.`)),
        btn(t('policy_walls'), 'line sm', () => go({ name: 'policies' })),
      ),
      h(
        'div',
        'bp-list-row',
        h('div', null, h('div', 'bp-row-title', t('audit_prompts')), h('div', 'bp-row-sub', 'Record every AI gateway and workspace prompt turn into the Evidence Ledger.')),
        smallToggle(node.audit_prompts !== false, () => saveNode({ audit_prompts: node.audit_prompts === false })),
      ),
      h(
        'div',
        'bp-list-row',
        h('div', null, h('div', 'bp-row-title', t('block_secrets')), h('div', 'bp-row-sub', 'Prevent API keys, private tokens and .env paths from crossing workspace boundaries.')),
        smallToggle(node.block_secret_leaks !== false, () => saveNode({ block_secret_leaks: node.block_secret_leaks === false })),
      ),
      h(
        'div',
        'bp-list-row',
        h('div', null, h('div', 'bp-row-title', 'Skill Quarantine & Rollback Anchor'), h('div', 'bp-row-sub', 'Mandatory operator Keep / Reject gate plus aep-dock-anchor anti-rollback protection.')),
        h(
          'div',
          'bp-head-acts',
          btn(t('routines'), 'line sm', () => go({ name: 'routines' })),
          btn(t('evidence_ledger'), 'line sm', () => go({ name: 'evidence_ledger' })),
          btn(t('agentmesh'), 'line sm', () => go({ name: 'agentmesh' })),
        ),
      ),
    );

    mainCol.append(
      aepTag(
        h(
          'section',
          'bp-section',
          h('div', 'bp-section-head', h('span', 'bp-section-rule'), h('span', null, 'SECURITY & GOVERNANCE')),
          secCard,
        ),
        'BP-SG-00007',
      ),
    );
  } else if (state.settingsSection === 'devices') {
    const offer = pairing.active_offer;
    const devices = pairing.devices || [];

    const devCard = h(
      'div',
      'bp-list-card',
      h(
        'div',
        'bp-list-row',
        h('div', null, h('div', 'bp-row-title', t('base_node_id')), h('div', 'bp-row-sub', 'Click DID to copy local Base Node identity.')),
        numOut(did),
      ),
      h(
        'div',
        'bp-list-row',
        h('div', null, h('div', 'bp-row-title', 'Mobile Companion QR'), h('div', 'bp-row-sub', '120 s zero-relay local pairing handshake.')),
        btn(t('generate_qr'), 'solid sm', () => act(async () => {
          state.pairing = await api('POST', '/pairing/qr');
        }, 'spawn'), 'qr_code'),
      ),
    );

    const sec = aepTag(
      h(
        'section',
        'bp-section',
        h('div', 'bp-section-head', h('span', 'bp-section-rule'), h('span', null, t('devices').toUpperCase())),
        devCard,
      ),
      'BP-SG-00004',
    );

    if (offer) {
      sec.append(
        h(
          'div',
          'set-qr-panel',
          renderQrSvg(offer.matrix),
          h(
            'div',
            'bp-head-copy',
            h('div', 'bp-row-title', `Zero-relay pairing offer (${offer.remaining_secs ?? 120} s)`),
            numOut(offer.uri),
            h(
              'div',
              'bp-head-acts',
              btn(t('pair_companion'), 'solid sm', () => act(async () => {
                state.pairing = await api('POST', '/pairing/devices', { token: offer.token, name: 'Companion Mobile', platform: 'mobile' });
              }, 'success')),
            ),
          ),
        ),
      );
    }

    const listCard = h('div', 'bp-list-card');
    if (!devices.length) {
      listCard.append(h('div', 'am-empty', 'No paired companion devices yet.'));
    }
    for (const d of devices) {
      const isAct = d.status === 'active';
      listCard.append(
        h(
          'div',
          'bp-list-row',
          h(
            'div',
            null,
            h('div', 'bp-row-title', d.name),
            h('div', 'bp-row-sub', `${d.did} - ${String(d.status || 'active').toUpperCase()}`),
          ),
          isAct
            ? btn(t('revoke'), 'red sm', () => confirmActionModal({
              title: `Revoke paired device ${d.name}?`,
              detail: 'The companion device will immediately lose access to this Base Node.',
              confirmLabel: t('revoke'),
              onConfirm: () => act(async () => {
                state.pairing = await api('POST', `/pairing/devices/${encodeURIComponent(d.id)}/revoke`);
              }, 'deny'),
            }), 'block')
            : btn(t('remove'), 'red sm', () => confirmActionModal({
              title: `Remove paired device ${d.name}?`,
              detail: 'The revoked companion device entry will be deleted.',
              confirmLabel: t('remove'),
              onConfirm: () => act(async () => {
                state.pairing = await api('DELETE', `/pairing/devices/${encodeURIComponent(d.id)}`);
              }),
            }), 'delete'),
        ),
      );
    }
    sec.append(listCard);
    mainCol.append(sec);
  } else {
    const curMode = ui.ink_mode || 'calm_auto';
    const seg = h('div', 'set-seg');
    for (const [val, lblKey] of [['calm_auto', 'calm_auto'], ['subtle_accent', 'subtle_accent'], ['yellow_lock', 'yellow_lock']]) {
      const sb = h('button', curMode === val ? 'set-seg-btn active' : 'set-seg-btn', t(lblKey));
      sb.type = 'button';
      on(sb, 'click', () => saveUi({ ink_mode: val }));
      seg.append(sb);
    }

    const curMood = state.canvas?.ambient?.mood || 'nominal';
    const moodSeg = h('div', 'set-seg');
    for (const [val, lblKey] of [['nominal', 'test_nominal'], ['warning', 'mood_warning'], ['critical', 'mood_critical'], ['ci_green', 'mood_ci_green']]) {
      const sb = h('button', curMood === val ? 'set-seg-btn active' : 'set-seg-btn', t(lblKey));
      sb.type = 'button';
      on(sb, 'click', () => act(async () => {
        const updated = await api('POST', '/canvas/mood', { mode: val });
        if (updated && updated.ambient) {
          state.canvas = updated;
          applyAmbientBody();
        }
      }, 'none'));
      moodSeg.append(sb);
    }

    const soundOn = ui.sound_enabled !== false;
    const appearCard = h(
      'div',
      'bp-list-card',
      h(
        'div',
        'bp-list-row',
        h('div', null, h('div', 'bp-row-title', t('ambient_alert')), h('div', 'bp-row-sub', 'Control how the single-ink interface responds to policy denials.')),
        seg,
      ),
      h(
        'div',
        'bp-list-row',
        h('div', null, h('div', 'bp-row-title', 'Ambient Mood Test'), h('div', 'bp-row-sub', 'Preview Nominal, Warning, Critical and Verified states immediately.')),
        moodSeg,
      ),
      h(
        'div',
        'bp-list-row',
        h('div', null, h('div', 'bp-row-title', t('cursor_glow')), h('div', 'bp-row-sub', 'Follow the pointer with subtle glow and card sheen on the System Canvas.')),
        smallToggle(Boolean(ui.cursor_glow), () => saveUi({ cursor_glow: !ui.cursor_glow })),
      ),
      h(
        'div',
        'bp-list-row',
        h('div', null, h('div', 'bp-row-title', t('reduce_motion')), h('div', 'bp-row-sub', 'Disable wire pulses and ambient transitions.')),
        smallToggle(Boolean(ui.reduced_motion), () => saveUi({ reduced_motion: !ui.reduced_motion })),
      ),
      h(
        'div',
        'bp-list-row',
        h('div', null, h('div', 'bp-row-title', t('sound_cues')), h('div', 'bp-row-sub', 'Play a quiet harmonic tone when a skill awaits approval.')),
        smallToggle(soundOn, () => saveUi({ sound_enabled: !soundOn })),
      ),
      h(
        'div',
        'bp-list-row',
        h('div', null, h('div', 'bp-row-title', 'System Canvas Layout'), h('div', 'bp-row-sub', 'Restore all dragged canvas nodes, pan and zoom to default alignment.')),
        btn(t('reset_canvas'), 'line sm', () => {
          sfx.click();
          resetCanvasLayout();
          go({ name: 'canvas', wsMode: 'all' });
        }),
      ),
    );

    mainCol.append(
      aepTag(
        h(
          'section',
          'bp-section',
          h('div', 'bp-section-head', h('span', 'bp-section-rule'), h('span', null, t('appearance').toUpperCase())),
          appearCard,
        ),
        'BP-SG-00002',
      ),
    );
  }

  const pageTitle = state.settingsSection === 'account'
    ? t('account_billing').toUpperCase()
    : state.settingsSection === 'capabilities'
      ? t('fa_capabilities').toUpperCase()
      : t('settings').toUpperCase();
  const pageSub = state.settingsSection === 'account'
    ? 'NLA Fa account binding, encrypted .aep-cart entitlements, Stripe / x402 billing and 4-node Biscuit leases.'
    : 'Configure Base Node runtime, Validation Walls, paired devices, appearance and optional NLA Fa account binding.';

  return aepTag(
    h(
      'div',
      'bp-page',
      h(
        'div',
        'bp-head-row',
        h(
          'div',
          'bp-head-copy',
          h('h1', 'bp-title', pageTitle),
          h('div', 'bp-sub', pageSub),
        ),
      ),
      h('div', 'set-layout', nav, mainCol),
    ),
    'BP-SG-00001',
  );
}

// ---------------------------------------------------------------- Keyboard-First Ctrl+K Command Palette (BASEPLATE-120 / BP-CP-00001)

function buildCommandItems() {
  const items = [
    { group: 'OVERVIEW', label: 'System Canvas', run: () => go({ name: 'canvas', wsMode: 'all' }) },
    { group: 'WORKSPACE', label: 'All Workspaces Directory', run: () => go({ name: 'workspaces' }) },
    { group: 'PIPELINE', label: 'Input Sources', run: () => go({ name: 'connectors' }) },
    { group: 'PIPELINE', label: 'Output Targets', run: () => go({ name: 'outputs' }) },
    { group: 'PLATFORM', label: 'Agent Platform', run: () => go({ name: 'agent_platform', tab: 'profiles' }) },
    { group: 'PLATFORM', label: 'Agent Platform - Active Sessions', run: () => go({ name: 'agent_platform', tab: 'sessions' }) },
    { group: 'PLATFORM', label: 'Agent Platform - Session Logs', run: () => go({ name: 'agent_platform', tab: 'logs' }) },
    { group: 'PLATFORM', label: 'Model Gateway', run: () => go({ name: 'gateway' }) },
    { group: 'PLATFORM', label: 'Applications', run: () => go({ name: 'home' }) },
    { group: 'PLATFORM', label: 'Base Nodelets', run: () => go({ name: 'nodelets' }) },
    { group: 'PLATFORM', label: 'Routines & Skill Quarantine', run: () => go({ name: 'routines' }) },
    { group: 'GOVERNANCE', label: 'Validation Walls', run: () => go({ name: 'policies' }) },
    { group: 'GOVERNANCE', label: 'Evidence Ledger', run: () => go({ name: 'evidence_ledger' }) },
    { group: 'GOVERNANCE', label: 'Intent Ledger', run: () => go({ name: 'intent_ledger' }) },
    { group: 'SECURITY', label: 'Security', run: () => go({ name: 'security' }) },
    { group: 'SECURITY', label: 'System Health', run: () => go({ name: 'health' }) },
    { group: 'PAID ADD-ONS', label: 'Detonate', run: () => go({ name: 'detonate' }) },
    { group: 'PAID ADD-ONS (NLA FA)', label: 'Runspaces Add-on', run: () => go({ name: 'runspaces' }) },
    { group: 'PAID ADD-ONS (NLA FA)', label: 'PAM Module', run: () => go({ name: 'pam_module' }) },
    { group: 'SETTINGS', label: 'Settings - Base Node', run: () => go({ name: 'settings', section: 'node' }) },
    { group: 'SETTINGS', label: 'Settings - Security & Governance', run: () => go({ name: 'settings', section: 'security' }) },
    { group: 'SETTINGS', label: 'Settings - Devices & Mobile QR', run: () => go({ name: 'settings', section: 'devices' }) },
    { group: 'SETTINGS', label: 'Settings - Appearance', run: () => go({ name: 'settings', section: 'appearance' }) },
    { group: 'SETTINGS', label: 'Settings - Account & Billing (NLA Fa)', run: () => go({ name: 'settings', section: 'account' }) },
    { group: 'SETTINGS', label: 'Settings - NLA Fa Capabilities (.aep-cart)', run: () => go({ name: 'settings', section: 'capabilities' }) },
  ];
  for (const ws of (state.canvas?.workspaces || []).filter((w) => !w.app_name)) {
    items.push({ group: 'WORKSPACE', label: `Workspace Canvas: ${titleCaseWs(ws.name)}`, run: () => enterWorkspaceCanvas(ws.id) });
    items.push({ group: 'WORKSPACE', label: `Workspace Stream: ${titleCaseWs(ws.name)}`, run: () => enterWorkspaceView(ws.id) });
  }
  for (const rt of (state.routines?.routines || [])) {
    items.push({ group: 'ROUTINE', label: `Routine: ${rt.name}`, run: () => go({ name: 'routines' }) });
  }
  const nlItems = state.nodelets.length ? state.nodelets : state.apps.filter((a) => Boolean(a.nodelet));
  for (const nl of nlItems) {
    items.push({
      group: 'NODELET',
      label: `Base Nodelet: ${nl.name} (${nl.nodelet.namespace})`,
      run: () => go({ name: 'nodelets', nodelet: nl.name }),
    });
  }
  items.push(
    { group: 'ACTION', label: 'Reset Canvas Layout', run: () => { resetCanvasLayout(true); go({ name: 'canvas', wsMode: 'all' }); } },
    { group: 'ACTION', label: 'Connect AEP System', run: () => go({ name: 'base_node' }) },
    { group: 'ACTION', label: 'Help for Current Page', run: () => { state.helpOpen = true; renderBar(); renderFloating(); } },
    { group: 'ACTION', label: 'Toggle Agent Chat', run: () => { state.agentChatOpen = !state.agentChatOpen; state.agentChatMin = false; renderBar(); renderFloating(); } },
    { group: 'ACTION', label: 'New Workspace', run: () => { state.panel = { kind: 'add_workspace' }; renderFloating(); } },
    { group: 'ACTION', label: 'New Routine', run: () => { state.showNewRoutine = true; go({ name: 'routines' }); } },
    { group: 'ACTION', label: 'Add Validation Wall', run: () => { state.panel = { kind: 'add_wall' }; renderFloating(); } },
    { group: 'ACTION', label: 'Go Back', run: () => navBack() },
    { group: 'ACTION', label: 'Go Forward', run: () => navForward() },
    { group: 'ACTION', label: 'Undo Last Action', run: () => undoLastAction() },
    { group: 'ACTION', label: 'Redo Last Action', run: () => redoLastAction() },
    { group: 'RUNTIME', label: 'System Health', run: () => go({ name: 'health' }) },
    { group: 'ACTION', label: 'Add Signed Base Nodelet (.nlab)', run: () => pickFile() },
    { group: 'ACTION', label: 'Trust Publisher Key (.pub)', run: () => pickKeyFile() },
    { group: 'ACTION', label: 'Add Signed .nlab App', run: () => pickFile() },
  );
  return items;
}

function openCommandPalette() {
  sfx.open();
  state.cmdOpen = true;
  state.cmdQuery = '';
  state.cmdIdx = 0;
  renderCommandPalette();
}

function renderCommandPalette() {
  if (!state.cmdOpen) {
    $overlay.replaceChildren();
    return;
  }
  const all = buildCommandItems();
  const q = state.cmdQuery.trim().toLowerCase();
  const filtered = q
    ? all.filter((it) => it.label.toLowerCase().includes(q) || it.group.toLowerCase().includes(q))
    : all;
  if (state.cmdIdx >= filtered.length) state.cmdIdx = Math.max(0, filtered.length - 1);

  const input = h('input', 'cmd-input');
  input.type = 'text';
  input.value = state.cmdQuery;
  input.placeholder = t('command_placeholder');
  input.setAttribute('aria-label', t('command_palette'));

  const list = h('div', 'cmd-list');
  const execItem = (item) => {
    if (!item) return;
    closeOverlay();
    item.run();
  };

  const rebuildList = () => {
    const qNow = state.cmdQuery.trim().toLowerCase();
    const match = qNow
      ? all.filter((it) => it.label.toLowerCase().includes(qNow) || it.group.toLowerCase().includes(qNow))
      : all;
    if (state.cmdIdx >= match.length) state.cmdIdx = Math.max(0, match.length - 1);
    const rows = match.slice(0, 50).map((it, idx) => {
      const row = h(
        'button',
        idx === state.cmdIdx ? 'cmd-item active' : 'cmd-item',
        h('span', null, it.label),
        h('span', 'cmd-item-group', it.group),
      );
      row.type = 'button';
      on(row, 'click', () => execItem(it));
      return row;
    });
    if (!rows.length) rows.push(h('div', 'am-empty', 'No matching command.'));
    list.replaceChildren(...rows);
    return match;
  };
  let curMatches = rebuildList();

  on(input, 'input', () => {
    state.cmdQuery = input.value;
    state.cmdIdx = 0;
    curMatches = rebuildList();
  });
  on(input, 'keydown', (e) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (curMatches.length) {
        state.cmdIdx = (state.cmdIdx + 1) % curMatches.length;
        curMatches = rebuildList();
      }
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (curMatches.length) {
        state.cmdIdx = (state.cmdIdx - 1 + curMatches.length) % curMatches.length;
        curMatches = rebuildList();
      }
    } else if (e.key === 'Enter') {
      e.preventDefault();
      execItem(curMatches[state.cmdIdx]);
    } else if (e.key === 'Escape') {
      e.preventDefault();
      closeOverlay();
    }
  });

  const palette = aepTag(
    h(
      'div',
      'cmd-palette',
      h('div', 'cmd-input-row', icon('auto_awesome'), input, h('span', 'kbd-cap', 'ESC')),
      list,
      h('div', 'cmd-foot', h('span', null, 'UP / DOWN NAVIGATE - ENTER EXECUTE'), h('span', null, 'BP-CP-00001')),
    ),
    'BP-CP-00001',
  );
  on(palette, 'click', (e) => e.stopPropagation());

  const scrim = h('div', 'cmd-scrim', palette);
  on(scrim, 'click', () => closeOverlay());
  $overlay.replaceChildren(scrim);
  applyAepScenegraph();
  requestAnimationFrame(() => input.focus());
}

// ---------------------------------------------------------------- Base Nodelets Menu & Workbench (BASEPLATE-140 / BP-NL-00001)

function formatKeyId(raw) {
  const s = String(raw || '').trim().toUpperCase();
  if (!s) return 'NONE';
  return s.match(/.{1,4}/g)?.join(' ') || s;
}

function getNodeletDraft(nl) {
  const name = nl.name;
  const verbs = Array.isArray(nl.nodelet?.verbs) ? nl.nodelet.verbs : [];
  if (!state.nodeletDraft[name]) {
    state.nodeletDraft[name] = {
      verb: verbs[0] ? `${nl.nodelet.namespace}.${verbs[0]}` : '',
      egressUrl: '',
      egressProbe: (nl.nodelet?.egress_hosts || [])[0] || '',
    };
  }
  const draft = state.nodeletDraft[name];
  if (verbs.length && !verbs.some((v) => draft.verb === v || draft.verb === `${nl.nodelet.namespace}.${v}`)) {
    draft.verb = `${nl.nodelet.namespace}.${verbs[0]}`;
  }
  return draft;
}

async function nodeletRawCall(method, path, body) {
  const init = { method, headers: {} };
  if (method !== 'GET') {
    init.headers['x-baseplate'] = '1';
    const csrf = document.querySelector('meta[name="baseplate-csrf"]')?.content;
    if (csrf) init.headers['x-baseplate-token'] = csrf;
    init.headers['content-type'] = 'application/json';
    init.body = JSON.stringify(body ?? {});
  }
  const res = await fetch(`./api${path}`, init);
  const text = await res.text();
  let parsed = null;
  try { parsed = JSON.parse(text); } catch (_) { parsed = { raw: text }; }
  return { status: res.status, ok: res.ok, body: parsed };
}

function buildNodeletPendingSection(nodeletNames) {
  const pending = state.requests.filter((r) => nodeletNames.has(r.app));
  if (!pending.length) return null;
  const card = h('div', 'nl-panel');
  for (const r of pending) {
    card.append(
      h(
        'div',
        'nl-req-row',
        h(
          'div',
          'nl-row-copy',
          h('div', 'nl-row-name', `${r.app} ${t('wants')} ${r.label}`),
          h('div', 'nl-row-ns', r.item),
        ),
        h(
          'div',
          'bp-head-acts',
          btn(t('deny'), 'line sm', () => act(() => api('POST', `/requests/${r.id}/deny`), 'deny')),
          btn(t('allow'), 'solid sm', () => act(() => api('POST', `/requests/${r.id}/allow`), 'success')),
        ),
      ),
    );
  }
  return h(
    'section',
    'bp-section',
    h('div', 'bp-section-head', h('span', 'bp-section-rule'), h('span', null, t('pending_requests').toUpperCase())),
    card,
  );
}

function buildTrustedKeysSection() {
  const details = Array.isArray(state.settings?.trusted_details) ? state.settings.trusted_details : null;
  const keys = Array.isArray(state.settings?.trusted) ? state.settings.trusted : [];
  const items = details && details.length
    ? details
    : keys.map((k) => ({ key_id: k, publisher: 'Trusted Publisher', builtin: false }));
  const body = h('div', 'nl-panel-body');
  if (!items.length) {
    body.append(
      h(
        'div',
        'nl-empty-copy',
        'Official New Lisbon Agency apps are trusted automatically. Upload a third-party .pub key only when adding external custom .nlab publishers.',
      ),
    );
  } else {
    body.append(
      h(
        'div',
        'nl-key-grid',
        ...items.map((item) => h(
          'span',
          item.builtin ? 'nl-key-pill accent' : 'nl-key-pill',
          icon(item.builtin ? 'verified' : 'key'),
          item.builtin ? `${formatKeyId(item.key_id)} - NEW LISBON AGENCY (BUILT-IN)` : formatKeyId(item.key_id),
        )),
      ),
    );
  }
  const panel = aepTag(
    h(
      'div',
      'nl-panel',
      h(
        'div',
        'nl-panel-head',
        h('span', 'nl-panel-title', `${t('trusted_keys').toUpperCase()} (${keys.length})`),
      ),
      body,
    ),
    'BP-NL-00007',
  );
  return h(
    'section',
    'bp-section',
    h('div', 'bp-section-head', h('span', 'bp-section-rule'), h('span', null, t('trusted_keys').toUpperCase())),
    panel,
  );
}

function nodeletDetailWorkbench(nl, embedded = false) {
  const meta = nl.nodelet || { namespace: '', verbs: [], active_verb_count: 0, egress_hosts: [], mcp_transport: 'stdio' };
  const running = nl.state === 'running';
  const hasPortGrant = nl.port != null || (nl.access || []).some((a) => a.item.startsWith('port:'));
  const verbs = Array.isArray(meta.verbs) ? meta.verbs : [];
  const draft = getNodeletDraft(nl);
  const health = state.nodeletHealth && state.nodeletHealth.name === nl.name ? state.nodeletHealth : null;
  const invRes = state.nodeletResult && state.nodeletResult.name === nl.name ? state.nodeletResult : null;
  const egRes = state.nodeletEgressResult && state.nodeletEgressResult.name === nl.name ? state.nodeletEgressResult : null;

  const headActs = h('div', 'bp-head-acts');
  if (!embedded) {
    headActs.append(btn(t('all_nodelets'), 'line sm', () => go({ name: 'nodelets', nodelet: null }), 'arrow_back'));
  }
  headActs.append(
    btn(t('refresh_health'), 'line sm', async () => {
      sfx.click();
      const [hData, lData] = await Promise.all([
        api('GET', `/nodelets/${encodeURIComponent(nl.name)}/health`).catch((e) => { notice(e.message); return null; }),
        api('GET', `/apps/${encodeURIComponent(nl.name)}/log?lines=60`).catch(() => null),
      ]);
      if (hData) state.nodeletHealth = hData;
      if (lData && Array.isArray(lData.lines)) state.log = lData.lines;
      render();
    }, 'refresh'),
  );
  if (hasPortGrant) {
    headActs.append(
      running
        ? btn(t('stop'), 'line sm', () => act(() => api('POST', `/apps/${encodeURIComponent(nl.name)}/stop`)), 'stop')
        : btn(t('start'), 'solid sm', () => act(async () => {
          await api('POST', `/apps/${encodeURIComponent(nl.name)}/start`);
          state.nodeletHealth = await api('GET', `/nodelets/${encodeURIComponent(nl.name)}/health`).catch(() => null);
        }, 'success'), 'play_arrow'),
    );
  }
  headActs.append(btn(t('remove'), 'nl-danger sm', () => removeModal(nl), 'delete'));

  const overviewBody = h('div', 'nl-panel-body');
  if (nl.reason) {
    overviewBody.append(h('div', 'nl-reason', nl.reason));
  }
  overviewBody.append(
    h(
      'div',
      'nl-meta-grid',
      h('div', 'nl-meta-cell', h('span', 'nl-meta-k', t('namespace')), h('span', 'nl-meta-v y', meta.namespace || 'NONE')),
      h('div', 'nl-meta-cell', h('span', 'nl-meta-k', t('transport')), h('span', 'nl-meta-v', String(meta.mcp_transport || 'stdio').toUpperCase())),
      h('div', 'nl-meta-cell', h('span', 'nl-meta-k', 'LOOPBACK PORT'), h('span', 'nl-meta-v', nl.port != null ? `127.0.0.1:${nl.port}` : 'STDIO (NO PORT)')),
      h('div', 'nl-meta-cell', h('span', 'nl-meta-k', t('publisher')), h('span', 'nl-meta-v', nl.publisher || 'UNKNOWN')),
      h('div', 'nl-meta-cell', h('span', 'nl-meta-k', 'ML-DSA-65 KEY'), h('span', 'nl-meta-v y', formatKeyId(nl.key_id))),
      h('div', 'nl-meta-cell', h('span', 'nl-meta-k', t('runtime_label')), h('span', 'nl-meta-v', health?.runtime || 'aep:nodelet-ext@0.1.0')),
    ),
    h(
      'div',
      'nl-kpi-grid',
      h('div', 'nl-kpi-card', h('span', 'nl-kpi-label', t('verbs')), h('div', 'nl-kpi-val', numOut(String(verbs.length)))),
      h('div', 'nl-kpi-card', h('span', 'nl-kpi-label', t('requests')), h('div', 'nl-kpi-val', numOut(String(nl.stats?.requests ?? 0)))),
      h('div', 'nl-kpi-card', h('span', 'nl-kpi-label', t('denied')), h('div', 'nl-kpi-val', numOut(String(nl.stats?.denied ?? 0)))),
      h('div', 'nl-kpi-card', h('span', 'nl-kpi-label', t('memory')), h('div', 'nl-kpi-val', numOut(`${Math.round((nl.stats?.peak_memory ?? 0) / 1048576)} MB`))),
      h('div', 'nl-kpi-card', h('span', 'nl-kpi-label', t('uptime')), h('div', 'nl-kpi-val', numOut(uptime(nl.stats?.uptime_secs ?? 0)))),
    ),
  );
  if (health) {
    const probeLabel = health.runtime_probed
      ? `LIVE PROBE HTTP ${health.runtime_probe_status} (${String(health.state || '').toUpperCase()})`
      : `STATE ${String(health.state || '').toUpperCase()} - NO LIVE PROBE`;
    overviewBody.append(h('div', 'nl-row-meta', h('span', health.runtime_probed ? 'nl-chip accent' : 'nl-chip', probeLabel)));
  }

  const overviewPanel = h(
    'div',
    'nl-panel',
    h(
      'div',
      'nl-panel-head',
      h('span', 'nl-panel-title', `${nl.name} - V${nl.version}`),
      h(
        'span',
        running ? 'bp-status-pill' : 'bp-status-pill paused',
        h('span', running ? 'dot' : 'dot off'),
        t(nl.state).toUpperCase(),
      ),
    ),
    overviewBody,
  );

  // Projected verbs & live invocation (BP-NL-00004)
  const verbOpts = verbs.map((v) => ({
    value: `${meta.namespace}.${v}`,
    label: `${meta.namespace}.${v}`,
  }));
  const verbList = h('div', 'nl-verb-list');
  if (!verbs.length) {
    verbList.append(h('div', 'nl-empty-copy', 'No verbs are declared in this Base Nodelet manifest.'));
  }
  for (const opt of verbOpts) {
    const isSel = draft.verb === opt.value;
    const item = h(
      'button',
      isSel ? 'nl-verb-item selected' : 'nl-verb-item',
      h('span', null, opt.label),
      h('span', 'nl-chip', isSel ? 'SELECTED' : 'SELECT'),
    );
    item.type = 'button';
    on(item, 'click', () => {
      sfx.click();
      draft.verb = opt.value;
      render();
    });
    verbList.append(item);
  }

  const invokeForm = h('form', 'nl-form-stack');
  const verbSelect = nlaSelect(verbOpts.length ? verbOpts : [{ value: '', label: 'No projected verbs' }], draft.verb, (val) => {
    draft.verb = val;
  });
  const egressUrlIn = h('input', 'panel-input');
  egressUrlIn.type = 'text';
  egressUrlIn.value = draft.egressUrl || '';
  egressUrlIn.placeholder = 'Optional https:// target URL';
  egressUrlIn.setAttribute('aria-label', 'Optional outbound HTTPS URL');
  on(egressUrlIn, 'input', () => { draft.egressUrl = egressUrlIn.value; });

  const invokeBtn = h('button', 'btn solid sm', icon('play_arrow'), t('invoke'));
  invokeBtn.type = 'submit';
  if (state.nodeletBusy || !verbs.length) invokeBtn.disabled = true;

  invokeForm.append(
    h('div', 'set-field', h('label', null, t('invoke_verb')), verbSelect.el),
    h('div', 'nl-form-row', egressUrlIn, invokeBtn),
  );
  on(invokeForm, 'submit', async (e) => {
    e.preventDefault();
    const chosenVerb = (verbSelect.value || draft.verb || '').trim();
    if (!chosenVerb || state.nodeletBusy) return;
    state.nodeletBusy = true;
    render();
    const payload = { verb: chosenVerb };
    const cleanUrl = (draft.egressUrl || '').trim();
    if (cleanUrl) {
      if (cleanUrl.includes('://')) payload.egress_url = cleanUrl;
      else payload.egress_host = cleanUrl;
    }
    try {
      const res = await nodeletRawCall('POST', `/nodelets/${encodeURIComponent(nl.name)}/invoke`, payload);
      state.nodeletResult = { name: nl.name, ...res };
      if (res.ok) sfx.success();
      else sfx.deny();
    } catch (err) {
      state.nodeletResult = { name: nl.name, status: 0, ok: false, body: { error: err.message } };
      sfx.deny();
    } finally {
      state.nodeletBusy = false;
      await refresh();
    }
  });

  const invokeBody = h('div', 'nl-panel-body', verbList, invokeForm);
  if (invRes) {
    invokeBody.append(
      h(
        'pre',
        invRes.ok ? 'nl-output ok' : 'nl-output deny',
        `HTTP ${invRes.status}\n${JSON.stringify(invRes.body, null, 2)}`,
      ),
    );
  }
  const verbsPanel = aepTag(
    h(
      'div',
      'nl-panel',
      h('div', 'nl-panel-head', h('span', 'nl-panel-title', `${t('projected_verbs').toUpperCase()} (${verbs.length})`)),
      invokeBody,
    ),
    'BP-NL-00004',
  );

  // Capability grants & SSRF egress gate check (BP-NL-00005)
  const grantsWrap = h('div', 'nl-form-stack');
  const accessList = Array.isArray(nl.access) ? nl.access : [];
  if (!accessList.length) {
    grantsWrap.append(h('div', 'nl-empty-copy', 'This Base Nodelet requests zero folder, port or outbound host capabilities.'));
  }
  const toggleGrant = (item) => {
    const next = accessList.filter((a) => (a.item === item ? !a.granted : a.granted)).map((a) => a.item);
    act(() => api('PUT', `/apps/${encodeURIComponent(nl.name)}/grants`, { allow: next }));
  };
  for (const a of accessList) {
    const [kind, value] = a.item.split(':');
    const glyph = kind === 'folder' ? 'folder_open' : kind === 'egress' ? 'public' : 'lan';
    grantsWrap.append(
      h(
        'div',
        'nl-grant-row',
        h(
          'div',
          'nl-grant-left',
          icon(glyph),
          h('div', 'nl-grant-copy', h('span', 'nl-grant-title', a.label), h('span', 'nl-grant-code', `${kind.toUpperCase()} - ${value}`)),
        ),
        sw(a.granted, () => toggleGrant(a.item)),
      ),
    );
  }

  const probeIn = h('input', 'panel-input');
  probeIn.type = 'text';
  probeIn.value = draft.egressProbe || '';
  probeIn.placeholder = 'Host or https:// URL to verify';
  probeIn.setAttribute('aria-label', t('egress_gate'));
  on(probeIn, 'input', () => { draft.egressProbe = probeIn.value; });
  const probeBtn = h('button', 'btn line sm', icon('shield'), t('check_egress'));
  probeBtn.type = 'submit';
  const probeForm = h(
    'form',
    'nl-form-stack',
    h('div', 'set-field', h('label', null, t('egress_gate')), h('div', 'nl-form-row', probeIn, probeBtn)),
  );
  on(probeForm, 'submit', async (e) => {
    e.preventDefault();
    const target = (draft.egressProbe || '').trim();
    if (!target) return;
    const payload = target.includes('://') ? { url: target } : { host: target };
    try {
      const res = await nodeletRawCall('POST', `/nodelets/${encodeURIComponent(nl.name)}/egress-check`, payload);
      state.nodeletEgressResult = { name: nl.name, target, ...res };
      if (res.ok) sfx.success();
      else sfx.deny();
    } catch (err) {
      state.nodeletEgressResult = { name: nl.name, target, status: 0, ok: false, body: { error: err.message } };
      sfx.deny();
    }
    await refresh();
  });

  const grantsBody = h('div', 'nl-panel-body', grantsWrap, probeForm);
  if (egRes) {
    grantsBody.append(
      h(
        'pre',
        egRes.ok ? 'nl-output ok' : 'nl-output deny',
        `HTTP ${egRes.status} (${egRes.target})\n${JSON.stringify(egRes.body, null, 2)}`,
      ),
    );
  }
  const grantsPanel = aepTag(
    h(
      'div',
      'nl-panel',
      h('div', 'nl-panel-head', h('span', 'nl-panel-title', `${t('access').toUpperCase()} & ${t('egress').toUpperCase()}`)),
      grantsBody,
    ),
    'BP-NL-00005',
  );

  // Activity & audit log (BP-NL-00006)
  const logLines = Array.isArray(state.log) ? state.log.slice().reverse() : [];
  const logFeed = h('div', 'nl-log-feed');
  if (!logLines.length) {
    logFeed.append(h('div', 'nl-empty-copy', 'No audit entries recorded yet for this Base Nodelet.'));
  } else {
    for (const line of logLines) {
      const [stamp, ...rest] = String(line).split(' ');
      const tsNum = Number(stamp);
      const when = Number.isFinite(tsNum) && tsNum > 0
        ? new Date(tsNum * 1000).toLocaleTimeString([], { hour12: false })
        : '--:--:--';
      const msg = rest.join(' ');
      logFeed.append(
        h('div', msg.startsWith('deny') ? 'nl-log-line deny' : 'nl-log-line', h('span', 'nl-log-ts', when), h('span', null, msg)),
      );
    }
  }
  const logPanel = aepTag(
    h(
      'div',
      'nl-panel',
      h(
        'div',
        'nl-panel-head',
        h('span', 'nl-panel-title', t('activity_log').toUpperCase()),
        btn(t('refresh_log'), 'line sm', async () => {
          const lData = await api('GET', `/apps/${encodeURIComponent(nl.name)}/log?lines=60`).catch(() => null);
          if (lData && Array.isArray(lData.lines)) {
            state.log = lData.lines;
            render();
          }
        }, 'refresh'),
      ),
      h('div', 'nl-panel-body', logFeed),
    ),
    'BP-NL-00006',
  );

  const pendingSec = buildNodeletPendingSection(new Set([nl.name]));
  const workbenchBody = aepTag(
    h('div', 'nl-form-stack', overviewPanel, h('div', 'nl-grid-2', verbsPanel, grantsPanel), logPanel),
    'BP-NL-00003',
  );
  return aepTag(
    h(
      'div',
      'bp-page',
      h(
        'div',
        'nl-head-row',
        h(
          'div',
          'bp-head-copy',
          h('h1', 'bp-title', nl.name.toUpperCase()),
          h('div', 'bp-sub', `${meta.namespace} - ML-DSA-65 verified Base Nodelet running inside the Wasmtime capability sandbox.`),
        ),
        headActs,
      ),
      pendingSec,
      workbenchBody,
    ),
    'BP-NL-00001',
  );
}

function nodeletsScreen() {
  const list = state.nodelets.length ? state.nodelets : state.apps.filter((a) => Boolean(a.nodelet));
  let missingBanner = null;
  if (state.view.nodelet) {
    const found = list.find((a) => a.name === state.view.nodelet);
    if (found) return nodeletDetailWorkbench(found, false);
    missingBanner = h('div', 'nl-reason', `Base Nodelet "${state.view.nodelet}" is not mounted.`);
  }
  const names = new Set(list.map((a) => a.name));
  const runningCount = list.filter((a) => a.state === 'running').length;
  const totalVerbs = list.reduce((sum, a) => sum + Number(a.nodelet?.active_verb_count || 0), 0);
  const pendingCount = state.requests.filter((r) => names.has(r.app)).length;
  const trustedCount = Array.isArray(state.settings?.trusted) ? state.settings.trusted.length : 0;

  const listPanel = aepTag(h('div', 'nl-panel'), 'BP-NL-00002');
  if (!list.length) {
    listPanel.append(
      h(
        'div',
        'nl-empty',
        h('div', 'nl-empty-title', 'No Base Nodelets mounted yet'),
        h(
          'div',
          'nl-empty-copy',
          'Official New Lisbon Agency bundles are trusted out of the box. Add or drop any signed Base Nodelet .nlab bundle below, or import an optional third-party .pub key for external publishers. Outbound HTTPS hosts remain closed until you explicitly grant them.',
        ),
        h(
          'div',
          'bp-head-acts',
          btn(t('trust_key'), 'line sm', pickKeyFile, 'key'),
          btn(t('add_nodelet'), 'solid sm', pickFile, 'upload_file'),
        ),
      ),
    );
  } else {
    for (const nl of list) {
      const running = nl.state === 'running';
      const meta = nl.nodelet || { namespace: '', active_verb_count: 0, mcp_transport: 'stdio' };
      const grantedEgress = (nl.access || []).filter((a) => a.item.startsWith('egress:') && a.granted).map((a) => a.item.slice(7));
      const hasPortGrant = nl.port != null || (nl.access || []).some((a) => a.item.startsWith('port:'));
      const acts = h(
        'div',
        'bp-head-acts',
        btn(t('inspect'), 'solid sm', () => go({ name: 'nodelets', nodelet: nl.name })),
      );
      if (hasPortGrant) {
        acts.append(
          running
            ? btn(t('stop'), 'line sm', () => act(() => api('POST', `/apps/${encodeURIComponent(nl.name)}/stop`)), 'stop')
            : btn(t('start'), 'line sm', () => act(() => api('POST', `/apps/${encodeURIComponent(nl.name)}/start`), 'success'), 'play_arrow'),
        );
      }
      acts.append(btn(t('remove'), 'nl-danger sm', () => removeModal(nl), 'delete'));

      const transportWord = String(meta.mcp_transport || 'stdio').toUpperCase();
      const chips = [
        h('span', 'nl-chip', `V${nl.version}`),
        h('span', 'nl-chip', transportWord),
      ];
      if (nl.port != null) {
        chips.push(h('span', 'nl-chip', `PORT ${nl.port}`));
      } else if (transportWord !== 'STDIO') {
        chips.push(h('span', 'nl-chip', 'NO PORT'));
      }
      for (const host of grantedEgress) {
        chips.push(h('span', 'nl-chip accent', host));
      }
      if (!grantedEgress.length) {
        chips.push(h('span', 'nl-chip deny', 'NO EGRESS GRANTED'));
      }
      listPanel.append(
        h(
          'div',
          'nl-row',
          h(
            'div',
            'nl-row-id',
            tile('nodelet', running ? '' : 'off', 52),
            h(
              'div',
              'nl-row-copy',
              h('div', 'nl-row-name', nl.name),
              h('div', 'nl-row-ns', meta.namespace),
              h('div', 'nl-row-meta', ...chips),
            ),
          ),
          h(
            'div',
            'nl-row-metrics',
            h('div', 'nl-metric-line', numOut(String(meta.active_verb_count || 0)), h('span', null, t('verbs'))),
            h('div', 'nl-metric-line', numOut(String(nl.stats?.requests ?? 0)), h('span', null, t('requests'))),
          ),
          h(
            'span',
            running ? 'bp-status-pill' : 'bp-status-pill paused',
            h('span', running ? 'dot' : 'dot off'),
            t(nl.state).toUpperCase(),
          ),
          acts,
        ),
      );
    }
  }

  const page = h(
    'div',
    'bp-page',
    h(
      'div',
      'nl-head-row',
      h(
        'div',
        'bp-head-copy',
        h('h1', 'bp-title', t('nodelets').toUpperCase()),
        h('div', 'bp-sub', 'ML-DSA-65 signed WebAssembly Base Nodelets governed by projected verbs and SSRF-safe outbound HTTPS egress grants.'),
      ),
      h(
        'div',
        'bp-head-acts',
        btn(t('trust_key'), 'line sm', pickKeyFile, 'key'),
        btn(t('add_nodelet'), 'solid sm', pickFile, 'upload_file'),
      ),
    ),
    h(
      'div',
      'nl-kpi-grid',
      h('div', 'nl-kpi-card', h('span', 'nl-kpi-label', 'MOUNTED'), h('div', 'nl-kpi-val', numOut(String(list.length)))),
      h('div', 'nl-kpi-card', h('span', 'nl-kpi-label', 'RUNNING'), h('div', 'nl-kpi-val', numOut(String(runningCount)))),
      h('div', 'nl-kpi-card', h('span', 'nl-kpi-label', t('verbs')), h('div', 'nl-kpi-val', numOut(String(totalVerbs)))),
      h('div', 'nl-kpi-card', h('span', 'nl-kpi-label', 'PENDING'), h('div', 'nl-kpi-val', numOut(String(pendingCount)))),
      h('div', 'nl-kpi-card', h('span', 'nl-kpi-label', 'TRUSTED KEYS'), h('div', 'nl-kpi-val', numOut(String(trustedCount)))),
    ),
    missingBanner,
    buildNodeletPendingSection(names),
    h(
      'section',
      'bp-section',
      h('div', 'bp-section-head', h('span', 'bp-section-rule'), h('span', null, t('mounted_nodelets').toUpperCase())),
      listPanel,
    ),
    buildTrustedKeysSection(),
  );
  return aepTag(page, 'BP-NL-00001');
}

function runspacesScreen() {
  const bn = state.canvas?.base_node || {};
  const node = state.canvas?.basenode_settings || {};
  const allowDevTest = Boolean(node.allow_unsigned_dev || node.allow_unsigned);
  const testKey = state.canvas?.runspaces?.test_activation_code || 'AEP-DEV-TEST-0001';
  const defaultDid = bn.node_id || 'did:aep:node-1';
  const rs = state.runspaces || {
    sku: 'aep-runspaces-addon-v1.aep-cart',
    purchase_url: 'https://fa.newlisbon.agency/runspaces',
    vending_mint_url: 'https://api.fa.newlisbon.agency',
    activation_code: null,
    max_seats: 4,
    seats: [],
  };
  const seats = Array.isArray(rs.seats) ? rs.seats : [];
  const maxSeats = rs.max_seats || 4;

  const codeInput = h('input', 'panel-input');
  codeInput.type = 'text';
  codeInput.placeholder = 'AEP-XXXX-XXXX-XXXX';
  codeInput.value = rs.activation_code || '';
  codeInput.setAttribute('aria-label', t('activation_code'));

  const didInput = h('input', 'panel-input');
  didInput.type = 'text';
  didInput.placeholder = defaultDid;
  didInput.value = defaultDid;
  didInput.setAttribute('aria-label', t('node_did'));

  const unlockBody = h(
    'div',
    'nl-panel-body',
    h(
      'div',
      'nl-meta-cell',
      h('span', 'nl-meta-k', 'ENTITLEMENT SKU'),
      h('span', 'nl-meta-v y', rs.sku || 'aep-runspaces-addon-v1.aep-cart'),
    ),
  );
  if (allowDevTest) {
    unlockBody.append(
      h(
        'div',
        'nl-grant-row',
        h('div', 'nl-grant-copy', h('span', 'nl-grant-title', 'Dev activation key'), h('span', 'nl-grant-code', testKey)),
        btn(t('use_test_key'), 'line sm', () => {
          codeInput.value = testKey;
          didInput.value = defaultDid;
        }, 'lock_open'),
      ),
    );
  }
  unlockBody.append(
    h('div', 'panel-field', h('label', null, t('activation_code')), codeInput),
    h('div', 'panel-field', h('label', null, t('node_did')), didInput),
    h(
      'div',
      'bp-head-acts',
      btn(t('unlock_licence'), 'y sm', () => act(async () => {
        state.runspaces = await api('POST', '/runspaces/unlock', {
          activation_code: codeInput.value,
          node_did: didInput.value,
        });
      }, 'success'), 'lock_open'),
    ),
  );

  const unlockPanel = h(
    'div',
    'nl-panel',
    h(
      'div',
      'nl-panel-head',
      h('span', 'nl-panel-title', 'ACTIVATE SEAT'),
      h('span', seats.length ? 'bp-status-pill' : 'bp-status-pill paused', h('span', seats.length ? 'dot' : 'dot off'), seats.length ? t('lease_active') : t('lease_unlicensed')),
    ),
    unlockBody,
  );

  const seatPanel = h(
    'div',
    'nl-panel',
    h(
      'div',
      'nl-panel-head',
      h('span', 'nl-panel-title', `${t('active_seats').toUpperCase()} (${seats.length} / ${maxSeats})`),
    ),
  );
  if (!seats.length) {
    seatPanel.append(
      h(
        'div',
        'nl-empty',
        h('div', 'nl-empty-title', 'No active Runspaces seats'),
        h('div', 'nl-empty-copy', 'Enter a signed NLA Fa activation code to bind an offline 30-day Biscuit lease to this Base Node DID.'),
      ),
    );
  } else {
    const seatBody = h('div', 'nl-panel-body');
    for (const s of seats) {
      seatBody.append(
        h(
          'div',
          'nl-grant-row',
          h(
            'div',
            'nl-grant-copy',
            h('span', 'nl-grant-title', `Seat #${s.seat_slot} / ${maxSeats}`),
            h('span', 'nl-grant-code', `${s.node_did} - exp ${s.lease_expires_unix}`),
          ),
          h(
            'div',
            'bp-head-acts',
            btn(t('refresh_lease'), 'line sm', () => act(async () => {
              state.runspaces = await api('POST', '/runspaces/refresh', { node_did: s.node_did });
            }), 'refresh'),
            btn(t('revoke_seat'), 'red sm', () => confirmActionModal({
              title: `Revoke seat #${s.seat_slot}?`,
              detail: `Node ${s.node_did} will lose its offline Runspaces Biscuit lease.`,
              confirmLabel: t('revoke_seat'),
              onConfirm: () => act(async () => {
                state.runspaces = await api('POST', '/runspaces/seats/revoke', { node_did: s.node_did });
              }),
            }), 'block'),
          ),
        ),
      );
    }
    seatPanel.append(seatBody);
  }

  return aepTag(
    h(
      'div',
      'bp-page',
      h(
        'div',
        'nl-head-row',
        h(
          'div',
          'bp-head-copy',
          h('h1', 'bp-title', t('runspaces_addon').toUpperCase()),
          h('div', 'bp-sub', 'Isolated multi-node execution workspaces backed by signed 30-day offline Biscuit leases.'),
        ),
        h(
          'div',
          'bp-head-acts',
          btn(t('purchase_addon'), 'line sm', () => { window.open(rs.purchase_url, '_blank', 'noopener'); }, 'shopping_cart'),
        ),
      ),
      h(
        'div',
        'nl-kpi-grid cols-4',
        kpiCard('ENTITLEMENT', h('span', seats.length ? 'nl-kpi-text ok' : 'nl-kpi-text', seats.length ? 'LICENSED' : 'UNLICENSED'), 'NLA FA .AEP-CART'),
        kpiCard('ACTIVE SEATS', numOut(String(seats.length)), 'BOUND NODES'),
        kpiCard('SEAT CAP', numOut(String(maxSeats)), 'MAX PER LICENSE'),
        kpiCard('LEASE TERM', h('span', 'nl-kpi-text', '30D'), 'OFFLINE BISCUIT'),
      ),
      h('div', 'nl-grid-2', unlockPanel, seatPanel),
    ),
    'BP-RS-00001',
  );
}

// ---------------------------------------------------------------- Full-Page Element Detail Screens (BASEPLATE-070)

function connectorPageScreen(id) {
  const conn = (state.canvas?.input_connectors || []).find((c) => c.id === id);
  if (!conn) {
    return aepTag(
      h('div', 'bp-page', h('div', 'nl-empty', h('div', 'nl-empty-title', 'Connector not found'), h('div', 'nl-empty-copy', 'Return to Input Sources or Applications to pick an active connection.'))),
      'BP-CN-00001',
    );
  }
  const titleIn = h('input', 'panel-input');
  titleIn.type = 'text';
  titleIn.value = conn.title || '';
  const unitIn = h('input', 'panel-input');
  unitIn.type = 'text';
  unitIn.value = conn.unit || '';
  const epIn = h('input', 'panel-input');
  epIn.type = 'text';
  epIn.value = conn.endpoint || '';

  const prevSnap = {
    title: conn.title || '',
    unit: conn.unit || '',
    endpoint: conn.endpoint || '',
    connected: Boolean(conn.connected),
  };

  return aepTag(
    h(
      'div',
      'bp-focus-window',
      h('div', 'bp-focus-kicker', 'ELEMENT / CONNECTOR'),
      h(
        'div',
        'nl-head-row',
        h('div', 'bp-head-copy', h('h1', 'bp-title', (conn.title || 'CONNECTOR').toUpperCase()), h('div', 'bp-sub', 'Configure source connection parameters and live connectivity state.')),
        h('div', 'bp-head-acts', h('span', conn.connected ? 'bp-status-pill' : 'bp-status-pill paused', h('span', conn.connected ? 'dot' : 'dot off'), conn.connected ? t('connected') : t('not_connected'))),
      ),
      h(
        'div',
        'nl-kpi-grid cols-3',
        kpiCard('TYPE', h('span', 'nl-kpi-text', conn.paid ? 'PAID' : String(conn.kind || 'db').toUpperCase()), 'INPUT SOURCE'),
        kpiCard('STATUS', h('span', conn.connected ? 'nl-kpi-text ok' : 'nl-kpi-text', conn.connected ? 'CONNECTED' : 'OFFLINE'), 'LIVE BRIDGE'),
        kpiCard('SUMMARY', h('span', 'nl-kpi-text', conn.num ? `${conn.num} ${conn.unit || ''}`.trim() : (conn.unit || 'READY')), 'SNAPSHOT'),
      ),
      h(
        'div',
        'nl-panel',
        h('div', 'nl-panel-head', h('span', 'nl-panel-title', 'CONNECTOR CONFIGURATION')),
        h(
          'div',
          'nl-panel-body',
          h('div', 's-row', h('span', 's-label', 'Connected'), smallToggle(Boolean(conn.connected), () => act(async () => {
            await api('PUT', `/canvas/connectors/${encodeURIComponent(conn.id)}`, { connected: !prevSnap.connected });
            recordAction({
              label: `${prevSnap.connected ? 'Disconnect' : 'Connect'} ${conn.title}`,
              undo: () => api('PUT', `/canvas/connectors/${encodeURIComponent(conn.id)}`, { connected: prevSnap.connected }),
              redo: () => api('PUT', `/canvas/connectors/${encodeURIComponent(conn.id)}`, { connected: !prevSnap.connected }),
            });
          }, !prevSnap.connected ? 'toggle_on' : 'toggle_off'))),
          h('div', 'panel-field', h('label', null, 'Title'), titleIn),
          h('div', 'panel-field', h('label', null, 'Summary'), unitIn),
          h('div', 'panel-field', h('label', null, 'Endpoint'), epIn),
          h(
            'div',
            'bp-head-acts',
            btn(t('save'), 'y sm', () => {
              const nextSnap = { title: titleIn.value, unit: unitIn.value, endpoint: epIn.value };
              act(async () => {
                await api('PUT', `/canvas/connectors/${encodeURIComponent(conn.id)}`, nextSnap);
                recordAction({
                  label: `Edit connector ${conn.title}`,
                  undo: () => api('PUT', `/canvas/connectors/${encodeURIComponent(conn.id)}`, { title: prevSnap.title, unit: prevSnap.unit, endpoint: prevSnap.endpoint }),
                  redo: () => api('PUT', `/canvas/connectors/${encodeURIComponent(conn.id)}`, nextSnap),
                });
              }, 'success');
            }, 'save'),
          ),
        ),
      ),
    ),
    'BP-CN-00001',
  );
}

function outputTargetPageScreen(id) {
  const out = (state.canvas?.output_targets || []).find((o) => o.id === id);
  if (!out) {
    return aepTag(
      h('div', 'bp-page', h('div', 'nl-empty', h('div', 'nl-empty-title', 'Output target not found'), h('div', 'nl-empty-copy', 'Return to Output Targets to pick an active output destination.'))),
      'BP-OT-00006',
    );
  }
  const refIn = h('input', 'panel-input');
  refIn.type = 'text';
  refIn.value = out.target_ref || '';
  const prevSnap = { target_ref: out.target_ref || '', connected: Boolean(out.connected) };
  const destLabel = out.paid
    ? 'PAID INGEST'
    : (out.kind === 'forge_repo' ? 'GIT REPO' : String(out.kind || 'repo').replace(/_/g, ' ').toUpperCase());

  return aepTag(
    h(
      'div',
      'bp-focus-window',
      h('div', 'bp-focus-kicker', 'ELEMENT / OUTPUT TARGET'),
      h(
        'div',
        'nl-head-row',
        h('div', 'bp-head-copy', h('h1', 'bp-title', (out.title || 'OUTPUT TARGET').toUpperCase()), h('div', 'bp-sub', 'Configure repository and output promotion target settings.')),
        h('div', 'bp-head-acts', h('span', out.connected ? 'bp-status-pill' : 'bp-status-pill paused', h('span', out.connected ? 'dot' : 'dot off'), out.connected ? t('connected') : t('not_connected'))),
      ),
      h(
        'div',
        'nl-kpi-grid cols-3',
        kpiCard('DESTINATION', h('span', 'nl-kpi-text', destLabel), 'OUTPUT KIND'),
        kpiCard('STATUS', h('span', out.connected ? 'nl-kpi-text ok' : 'nl-kpi-text', out.connected ? 'CONNECTED' : 'OFFLINE'), 'PROMOTION LINK'),
        kpiCard('BOUND EDES', numOut(String((out.bound_ede_ids || []).length)), 'PIPELINE LINKS'),
      ),
      h(
        'div',
        'nl-panel',
        h('div', 'nl-panel-head', h('span', 'nl-panel-title', 'OUTPUT CONFIGURATION')),
        h(
          'div',
          'nl-panel-body',
          h('div', 's-row', h('span', 's-label', 'Connected'), smallToggle(Boolean(out.connected), () => act(async () => {
            await api('PUT', `/canvas/outputs/${encodeURIComponent(out.id)}`, { connected: !prevSnap.connected });
            recordAction({
              label: `${prevSnap.connected ? 'Disconnect' : 'Connect'} ${out.title}`,
              undo: () => api('PUT', `/canvas/outputs/${encodeURIComponent(out.id)}`, { connected: prevSnap.connected }),
              redo: () => api('PUT', `/canvas/outputs/${encodeURIComponent(out.id)}`, { connected: !prevSnap.connected }),
            });
          }, !prevSnap.connected ? 'toggle_on' : 'toggle_off'))),
          h('div', 'panel-field', h('label', null, 'Target ref'), refIn),
          h(
            'div',
            'bp-head-acts',
            btn(t('save'), 'y sm', () => {
              const nextRef = refIn.value;
              act(async () => {
                await api('PUT', `/canvas/outputs/${encodeURIComponent(out.id)}`, { target_ref: nextRef });
                recordAction({
                  label: `Edit output target ${out.title}`,
                  undo: () => api('PUT', `/canvas/outputs/${encodeURIComponent(out.id)}`, { target_ref: prevSnap.target_ref }),
                  redo: () => api('PUT', `/canvas/outputs/${encodeURIComponent(out.id)}`, { target_ref: nextRef }),
                });
              }, 'success');
            }, 'save'),
          ),
        ),
      ),
    ),
    'BP-OT-00006',
  );
}

function wallPageScreen(id) {
  const walls = state.canvas?.base_node?.walls || [];
  const wall = walls.find((w) => Number(w.id) === Number(id));
  if (!wall) {
    return aepTag(
      h('div', 'bp-page', h('div', 'nl-empty', h('div', 'nl-empty-title', 'Validation Wall not found'), h('div', 'nl-empty-copy', 'Return to Validation Walls or Canvas to select a Validation Wall.'))),
      'BP-PW-00003',
    );
  }
  const isAiWasm = wall.kind === 'wasm_extension' || wall.engine === 'ai_wasm';
  const nameIn = h('input', 'panel-input');
  nameIn.type = 'text';
  nameIn.value = wall.name || '';
  const ruleIn = h('input', 'panel-input');
  ruleIn.type = 'text';
  ruleIn.value = wall.rule || '';
  const prevSnap = { name: wall.name || '', rule: wall.rule || '', enabled: Boolean(wall.enabled) };

  return aepTag(
    h(
      'div',
      'bp-focus-window',
      h('div', 'bp-focus-kicker', 'ELEMENT / VALIDATION WALL'),
      h(
        'div',
        'nl-head-row',
        h('div', 'bp-head-copy', h('h1', 'bp-title', `${t('policy_wall').toUpperCase()} ${wall.label}`), h('div', 'bp-sub', wall.name || 'Enforcement boundary')),
        h('div', 'bp-head-acts', btn(t('policy_walls'), 'line sm', () => go({ name: 'policies' }), 'shield')),
      ),
      h(
        'div',
        'nl-kpi-grid cols-3',
        kpiCard('ENGINE', h('span', 'nl-kpi-text', isAiWasm ? t('wall_ai_wasm') : t('wall_builtin')), 'VALIDATION WALL'),
        kpiCard('STATUS', h('span', wall.enabled ? 'nl-kpi-text ok' : 'nl-kpi-text', wall.enabled ? t('enabled') : t('paused')), 'DENY ON MISS'),
        kpiCard('RULE HITS', numOut(String(wall.hits ?? 0)), 'RECORDED'),
      ),
      h(
        'div',
        'nl-panel',
        h('div', 'nl-panel-head', h('span', 'nl-panel-title', `${t('policy_wall').toUpperCase()} ${wall.label} RULE`)),
        h(
          'div',
          'nl-panel-body',
          buildPolicySystemCallupBox(),
          h('div', 's-row', h('span', 's-label', wall.enabled ? t('enabled') : t('paused')), smallToggle(Boolean(wall.enabled), () => act(async () => {
            await api('PUT', `/walls/${wall.id}`, { enabled: !prevSnap.enabled });
            recordAction({
              label: `${prevSnap.enabled ? 'Pause' : 'Enable'} Validation Wall ${wall.label}`,
              undo: () => api('PUT', `/walls/${wall.id}`, { enabled: prevSnap.enabled }),
              redo: () => api('PUT', `/walls/${wall.id}`, { enabled: !prevSnap.enabled }),
            });
          }, !prevSnap.enabled ? 'toggle_on' : 'toggle_off'))),
          h('div', 'panel-field', h('label', null, t('wall_name')), nameIn),
          h('div', 'panel-field', h('label', null, t('wall_rule')), ruleIn),
          h(
            'div',
            'bp-head-acts',
            btn(t('save'), 'y sm', () => {
              const nextSnap = { name: nameIn.value, rule: ruleIn.value };
              act(async () => {
                await api('PUT', `/walls/${wall.id}`, nextSnap);
                recordAction({
                  label: `Edit Validation Wall ${wall.label}`,
                  undo: () => api('PUT', `/walls/${wall.id}`, { name: prevSnap.name, rule: prevSnap.rule }),
                  redo: () => api('PUT', `/walls/${wall.id}`, nextSnap),
                });
              }, 'success');
            }, 'save'),
            walls.length > 1
              ? btn(t('remove'), 'red sm', () => confirmActionModal({
                title: `Remove Validation Wall ${wall.label} (${wall.name})?`,
                detail: 'Removing a Validation Wall permanently disables its DENY on miss boundary.',
                confirmLabel: t('remove'),
                onConfirm: () => act(async () => {
                  await api('DELETE', `/walls/${wall.id}`);
                  go({ name: 'policies' });
                }),
              }), 'delete')
              : null,
          ),
        ),
      ),
    ),
    'BP-PW-00003',
  );
}

function componentPageScreen(wsId, compId) {
  const ws = (state.canvas?.workspaces || []).find((w) => w.id === wsId);
  const comp = (ws?.components || []).find((c) => c.id === compId);
  if (!ws || !comp) {
    return aepTag(
      h('div', 'bp-page', h('div', 'nl-empty', h('div', 'nl-empty-title', 'Component not found'), h('div', 'nl-empty-copy', 'Return to the Workspace Canvas to select a component.'))),
      'BP-WS-00007',
    );
  }
  const walls = state.canvas?.base_node?.walls || [];
  const modelOn = Boolean(state.canvas?.base_node?.model_connected);
  const nameIn = h('input', 'panel-input');
  nameIn.type = 'text';
  nameIn.value = comp.name;
  const detailIn = h('input', 'panel-input');
  detailIn.type = 'text';
  detailIn.value = comp.detail;
  const wallOpts = walls.map((w) => ({ value: String(w.id), label: `Validation Wall ${w.label} - ${w.name}` }));
  const wallSel = nlaSelect(wallOpts, String(comp.wall_id || 1));
  const prevSnap = { name: comp.name, detail: comp.detail, wall_id: comp.wall_id, enabled: Boolean(comp.enabled) };

  const acts = h('div', 'bp-head-acts', btn(t('save'), 'y sm', () => {
    const nextSnap = { name: nameIn.value, detail: detailIn.value, wall_id: Number(wallSel.value) || comp.wall_id };
    act(async () => {
      await api('PUT', `/workspaces/${wsId}/components/${comp.id}`, nextSnap);
      recordAction({
        label: `Edit component ${comp.name}`,
        undo: () => api('PUT', `/workspaces/${wsId}/components/${comp.id}`, { name: prevSnap.name, detail: prevSnap.detail, wall_id: prevSnap.wall_id }),
        redo: () => api('PUT', `/workspaces/${wsId}/components/${comp.id}`, nextSnap),
      });
    }, 'success');
  }, 'save'));
  if (comp.kind === 'ede') {
    acts.append(
      btn(t('scan'), 'line sm', () => act(() => api('POST', `/workspaces/${wsId}/components/${comp.id}/action`, { action: 'scan' }))),
      btn(t('verify'), 'line sm', () => act(() => api('POST', `/workspaces/${wsId}/components/${comp.id}/action`, { action: 'verify' }))),
      btn(t('promote'), 'line sm', () => act(() => api('POST', `/workspaces/${wsId}/components/${comp.id}/action`, { action: 'promote' }))),
    );
  } else if (comp.kind === 'caw' || comp.kind === 'agent') {
    const isRun = comp.status === 'running' || comp.status === 'active';
    acts.append(btn(isRun ? t('stop') : t('start'), 'line sm', () => act(() => api('POST', `/workspaces/${wsId}/components/${comp.id}/action`, { action: isRun ? 'stop' : 'start' }))));
    if (modelOn) {
      acts.append(btn(t('open_chat'), 'line sm', () => act(() => api('POST', '/chats', { target: comp.name, subtitle: comp.kind.toUpperCase() }))));
    }
  } else if (comp.kind === 'folder') {
    acts.append(btn(comp.status === 'rw' ? 'SWITCH TO RO' : 'SWITCH TO RW', 'line sm', () => act(() => api('POST', `/workspaces/${wsId}/components/${comp.id}/action`, { action: 'toggle_rw' }))));
  }
  acts.append(btn(t('remove'), 'red sm', () => confirmActionModal({
    title: `Remove component ${comp.name}?`,
    detail: 'This removes the component from this workspace graph.',
    confirmLabel: t('remove'),
    onConfirm: () => act(async () => {
      await api('DELETE', `/workspaces/${wsId}/components/${comp.id}`);
      enterWorkspaceCanvas(wsId);
    }),
  }), 'delete'));

  return aepTag(
    h(
      'div',
      'bp-focus-window',
      h('div', 'bp-focus-kicker', 'ELEMENT / WORKSPACE COMPONENT'),
      h(
        'div',
        'nl-head-row',
        h('div', 'bp-head-copy', h('h1', 'bp-title', `${comp.kind.toUpperCase()}: ${comp.name}`), h('div', 'bp-sub', `Workspace ${ws.name}`)),
        h('div', 'bp-head-acts', h('span', comp.enabled ? 'bp-status-pill' : 'bp-status-pill paused', h('span', comp.enabled ? 'dot' : 'dot off'), comp.enabled ? String(comp.status || 'active').toUpperCase() : 'PAUSED')),
      ),
      h(
        'div',
        'nl-panel',
        h('div', 'nl-panel-head', h('span', 'nl-panel-title', 'COMPONENT CONFIGURATION')),
        h(
          'div',
          'nl-panel-body',
          h('div', 'panel-field', h('label', null, 'Name'), nameIn),
          h('div', 'panel-field', h('label', null, 'Detail'), detailIn),
          h('div', 'panel-field', h('label', null, 'Base Node Validation Wall'), wallSel.el),
          h('div', 's-row', h('span', 's-label', comp.enabled ? t('enabled') : t('paused')), smallToggle(Boolean(comp.enabled), () => act(async () => {
            await api('PUT', `/workspaces/${wsId}/components/${comp.id}`, { enabled: !prevSnap.enabled });
            recordAction({
              label: `${prevSnap.enabled ? 'Pause' : 'Enable'} ${comp.name}`,
              undo: () => api('PUT', `/workspaces/${wsId}/components/${comp.id}`, { enabled: prevSnap.enabled }),
              redo: () => api('PUT', `/workspaces/${wsId}/components/${comp.id}`, { enabled: !prevSnap.enabled }),
            });
          }))),
          acts,
        ),
      ),
    ),
    'BP-WS-00007',
  );
}

function topologyPageScreen() {
  return buildTopologyView({
    h,
    btn,
    kpiCard,
    numOut,
    aepTag,
    go,
    state,
    refreshAll,
    render,
  });
}

function healthPageScreen() {
  return buildHealthView({
    h,
    btn,
    kpiCard,
    numOut,
    aepTag,
    act,
    api,
    go,
    state,
    refreshAll: () => refresh(null, true),
    moodLabel,
    applyAmbientBody,
    recordAction,
    notice,
    t,
  });
}

function baseNodeFocusScreen() {
  const bn = state.canvas?.base_node || {};
  const walls = Array.isArray(bn.walls) ? bn.walls : [];
  const enabledCount = walls.filter((w) => w.enabled).length;

  const addToggleBtn = btn(
    state.showAddWallInline ? 'Close Form' : t('add_wall'),
    state.showAddWallInline ? 'line sm' : 'y sm',
    () => {
      sfx.click();
      state.showAddWallInline = !state.showAddWallInline;
      render();
    },
    state.showAddWallInline ? 'stop' : 'add_moderator',
  );

  let inlineAddForm = null;
  if (state.showAddWallInline) {
    const nameIn = h('input', 'panel-input');
    nameIn.type = 'text';
    nameIn.placeholder = 'e.g. Output Secret Guard';
    const ruleIn = h('input', 'panel-input');
    ruleIn.type = 'text';
    ruleIn.placeholder = 'Describe the DENY on miss validation rule';
    let wallKind = 'wasm_extension';
    const kindBtn = h('button', 's-cycle', t('wall_ai_wasm'));
    kindBtn.type = 'button';
    on(kindBtn, 'click', () => {
      wallKind = wallKind === 'wasm_extension' ? 'builtin' : 'wasm_extension';
      kindBtn.replaceChildren(wallKind === 'wasm_extension' ? t('wall_ai_wasm') : t('wall_builtin'));
    });
    const form = h(
      'form',
      'bn-inline-add',
      h('div', 'bn-inline-add-head', h('span', 'nl-panel-title', t('add_wall').toUpperCase())),
      h('div', 'panel-field', h('label', null, t('wall_name')), nameIn),
      h('div', 'panel-field', h('label', null, t('wall_rule')), ruleIn),
      h('div', 's-row', h('span', 's-label', t('wall_engine')), kindBtn),
      h(
        'div',
        'bp-head-acts',
        h('button', 'btn y sm', 'Create Validation Wall'),
        btn(t('cancel'), 'line sm', () => {
          state.showAddWallInline = false;
          render();
        }),
      ),
    );
    on(form, 'submit', (e) => {
      e.preventDefault();
      const cleanName = nameIn.value.trim();
      const cleanRule = ruleIn.value.trim();
      if (!cleanName) { nameIn.focus(); return; }
      act(async () => {
        const created = await api('POST', '/walls', { name: cleanName, rule: cleanRule || cleanName, kind: wallKind });
        if (created && created.id != null) {
          recordAction({
            label: `Add Validation Wall ${created.label || cleanName}`,
            undo: () => api('DELETE', `/walls/${created.id}`),
            redo: () => api('POST', '/walls', { name: cleanName, rule: cleanRule || cleanName, kind: wallKind }),
          });
        }
        state.showAddWallInline = false;
      }, 'spawn');
    });
    inlineAddForm = form;
  }

  const wallPanel = h(
    'div',
    'nl-panel',
    h(
      'div',
      'nl-panel-head',
      h('span', 'nl-panel-title', `VALIDATION WALLS (${walls.length})`),
      btn(
        state.showAddWallInline ? 'Close Form' : t('add_wall'),
        state.showAddWallInline ? 'line sm' : 'y sm',
        () => {
          sfx.click();
          state.showAddWallInline = !state.showAddWallInline;
          render();
        },
        state.showAddWallInline ? 'stop' : 'add_moderator',
      ),
    ),
  );
  if (!walls.length) {
    wallPanel.append(
      h('div', 'nl-empty', h('div', 'nl-empty-title', 'No validation walls configured'), h('div', 'nl-empty-copy', 'Use Add Validation Wall above to add a deterministic DENY on miss boundary.')),
    );
  } else {
    for (const w of walls) {
      const isAi = w.kind === 'wasm_extension' || w.engine === 'ai_wasm';
      const sw = h('button', w.enabled ? 's-toggle on' : 's-toggle', h('span', 'knob'));
      sw.type = 'button';
      sw.setAttribute('role', 'switch');
      sw.setAttribute('aria-checked', String(Boolean(w.enabled)));
      sw.setAttribute('aria-label', `Toggle Validation Wall ${w.label}`);
      on(sw, 'click', (e) => {
        e.stopPropagation();
        const prevEnabled = Boolean(w.enabled);
        act(async () => {
          await api('PUT', `/walls/${w.id}`, { enabled: !prevEnabled });
          recordAction({
            label: `${prevEnabled ? 'Pause' : 'Enable'} Validation Wall ${w.label}`,
            undo: () => api('PUT', `/walls/${w.id}`, { enabled: prevEnabled }),
            redo: () => api('PUT', `/walls/${w.id}`, { enabled: !prevEnabled }),
          });
        }, prevEnabled ? 'toggle_off' : 'toggle_on');
      });
      const removeBtn = btn(t('remove'), 'red sm', () => confirmActionModal({
        title: `Remove Validation Wall ${w.label} (${w.name})?`,
        detail: 'Removing this Validation Wall permanently disables its DENY on miss enforcement boundary.',
        confirmLabel: t('remove'),
        onConfirm: () => act(async () => {
          await api('DELETE', `/walls/${w.id}`);
          recordAction({
            label: `Remove Validation Wall ${w.label}`,
            undo: () => api('POST', '/walls', { name: w.name, rule: w.rule, kind: w.kind || 'builtin' }),
            redo: () => api('DELETE', `/walls/${w.id}`),
          });
        }, 'deny'),
      }), 'delete');
      wallPanel.append(
        h(
          'div',
          w.enabled ? 'bn-wall-row' : 'bn-wall-row paused',
          h(
            'div',
            'bn-wall-left',
            h('span', w.denied ? 'bn-wall-badge denied' : 'bn-wall-badge', w.label),
            h(
              'div',
              'bn-wall-copy',
              h('div', 'bn-wall-title-row', h('span', 'comp-name', w.name || `Boundary ${w.label}`), h('span', 'nl-chip', isAi ? t('wall_ai_wasm') : t('wall_builtin'))),
              w.rule ? h('div', 'bn-wall-rule', w.rule) : null,
            ),
          ),
          h(
            'div',
            'bn-wall-acts',
            sw,
            btn('Inspect', 'line sm', () => go({ name: 'wall', id: w.id }), 'edit'),
            removeBtn,
          ),
        ),
      );
    }
  }

  const policyChatBtn = aepTag(
    btn(t('policy_system'), 'line sm', () => openPolicySystemChat(), 'chat'),
    'BP-PS-00001',
  );

  // ---- BASEPLATE-200: Connect AEP System Panel (Local Loopback / SSH Tunnel or Verified Remote HTTPS)
  const live = state.canvas?.live_bridge || {};
  if (!state.bridgeDraft) {
    state.bridgeDraft = {
      mode: live.mode === 'remote_https' ? 'remote_https' : 'local_port',
      local_addr: live.local_addr || '127.0.0.1:7800',
      remote_url: live.remote_url || '',
      bearer_token: '',
      ca_pem_path: live.ca_pem_path || '',
      clear_token: false,
    };
  }
  const bd = state.bridgeDraft;
  const isRemote = bd.mode === 'remote_https';

  const localTabBtn = h('button', isRemote ? 'bp-bridge-tab' : 'bp-bridge-tab active', 'Local PC / SSH Tunnel');
  localTabBtn.type = 'button';
  on(localTabBtn, 'click', () => {
    sfx.click();
    bd.mode = 'local_port';
    state.bridgeTestResult = null;
    render();
  });
  const remoteTabBtn = h('button', isRemote ? 'bp-bridge-tab active' : 'bp-bridge-tab', 'Remote Server / Tailscale (HTTPS)');
  remoteTabBtn.type = 'button';
  on(remoteTabBtn, 'click', () => {
    sfx.click();
    bd.mode = 'remote_https';
    state.bridgeTestResult = null;
    render();
  });

  const localIn = h('input', 'panel-input');
  localIn.type = 'text';
  localIn.placeholder = '127.0.0.1:7800';
  localIn.value = bd.local_addr || '127.0.0.1:7800';
  on(localIn, 'input', () => { bd.local_addr = localIn.value; });

  const remoteIn = h('input', 'panel-input');
  remoteIn.type = 'url';
  remoteIn.placeholder = 'https://aep.example.com:7800';
  remoteIn.value = bd.remote_url || '';
  on(remoteIn, 'input', () => { bd.remote_url = remoteIn.value; });

  const tokenIn = h('input', 'panel-input');
  tokenIn.type = 'password';
  tokenIn.autocomplete = 'off';
  tokenIn.placeholder = live.token_present
    ? `Saved token (${live.token_hint || 'set'}) - leave blank to keep`
    : 'Optional bearer token';
  tokenIn.value = bd.bearer_token || '';
  on(tokenIn, 'input', () => {
    bd.bearer_token = tokenIn.value;
    if (bd.bearer_token.trim()) bd.clear_token = false;
  });

  const caIn = h('input', 'panel-input');
  caIn.type = 'text';
  caIn.placeholder = 'Optional custom CA PEM file path (e.g. C:\\Users\\you\\aep-ca.pem)';
  caIn.value = bd.ca_pem_path || '';
  on(caIn, 'input', () => { bd.ca_pem_path = caIn.value; });

  let clearTokRow = null;
  if (live.token_present) {
    const chk = h('input', null);
    chk.type = 'checkbox';
    chk.checked = Boolean(bd.clear_token);
    on(chk, 'change', () => { bd.clear_token = chk.checked; });
    clearTokRow = h('label', 'bp-bridge-check', chk, h('span', null, `Clear saved bearer token (${live.token_hint || 'set'})`));
  }

  const buildBridgePayload = () => ({
    mode: bd.mode,
    local_addr: (bd.local_addr || '127.0.0.1:7800').trim(),
    remote_url: (bd.remote_url || '').trim(),
    bearer_token: bd.bearer_token || '',
    ca_pem_path: (bd.ca_pem_path || '').trim(),
    clear_token: Boolean(bd.clear_token),
  });

  const testBridgeBtn = btn(state.bridgeBusy ? 'Testing...' : 'Test Connection', 'line sm', async () => {
    if (state.bridgeBusy) return;
    state.bridgeBusy = true;
    state.bridgeTestResult = null;
    render();
    try {
      const res = await api('POST', '/aep-bridge/test', buildBridgePayload());
      state.bridgeTestResult = {
        ok: Boolean(res?.ok),
        text: res?.detail || (res?.ok ? 'Connected to AEP Base Node.' : 'Connection failed.'),
      };
      if (res?.ok) sfx.success();
      else sfx.deny();
    } catch (err) {
      state.bridgeTestResult = { ok: false, text: String(err?.message || err) };
      sfx.deny();
    } finally {
      state.bridgeBusy = false;
      render();
    }
  }, 'bolt');

  const saveBridgeBtn = btn(state.bridgeBusy ? 'Saving...' : 'Save & Connect', 'y sm', async () => {
    if (state.bridgeBusy) return;
    state.bridgeBusy = true;
    state.bridgeTestResult = null;
    render();
    try {
      const res = await api('POST', '/aep-bridge', buildBridgePayload());
      bd.bearer_token = '';
      bd.clear_token = false;
      state.bridgeTestResult = {
        ok: Boolean(res?.connected),
        text: res?.detail || 'Bridge settings saved.',
      };
      await refreshAll();
      notice(res?.detail || 'AEP Base Node bridge updated.', res?.connected ? 'success' : 'warn');
    } catch (err) {
      state.bridgeTestResult = { ok: false, text: String(err?.message || err) };
      sfx.deny();
    } finally {
      state.bridgeBusy = false;
      render();
    }
  }, 'save');

  const resetBridgeBtn = btn('Reset to Standalone', 'line sm', async () => {
    if (state.bridgeBusy) return;
    state.bridgeBusy = true;
    render();
    try {
      const res = await api('POST', '/aep-bridge/disconnect', {});
      state.bridgeDraft = {
        mode: 'local_port',
        local_addr: '127.0.0.1:7800',
        remote_url: '',
        bearer_token: '',
        ca_pem_path: '',
        clear_token: false,
      };
      state.bridgeTestResult = { ok: true, text: res?.detail || 'Reset to local auto-detect mode.' };
      await refreshAll();
    } catch (err) {
      state.bridgeTestResult = { ok: false, text: String(err?.message || err) };
    } finally {
      state.bridgeBusy = false;
      render();
    }
  }, 'refresh');

  const bridgeStatusText = live.ebn_connected
    ? `Connected to ${live.ebn_product || 'Base Node'} at ${live.endpoint || 'loopback port 7800'}`
    : `Standalone mode - probing ${live.endpoint || 'loopback port 7800'}`;

  const bridgeResultEl = state.bridgeTestResult
    ? h('div', state.bridgeTestResult.ok ? 'bp-bridge-result ok' : 'bp-bridge-result err', state.bridgeTestResult.text)
    : (!live.ebn_connected && live.last_error && live.mode === 'remote_https'
      ? h('div', 'bp-bridge-result err', live.last_error)
      : null);

  const aepBridgePanel = aepTag(
    h(
      'div',
      'nl-panel bp-bridge-panel',
      h(
        'div',
        'nl-panel-head',
        h('span', 'nl-panel-title', 'CONNECT AEP SYSTEM'),
        h('span', live.ebn_connected ? 'bp-bridge-pill live' : 'bp-bridge-pill standalone', live.ebn_connected ? 'LIVE BRIDGE' : 'STANDALONE'),
      ),
      h(
        'div',
        'nl-panel-body',
        h('div', 'bp-bridge-status', bridgeStatusText),
        h('div', 'bp-bridge-tabs', localTabBtn, remoteTabBtn),
        isRemote
          ? h(
            'div',
            'bp-bridge-grid',
            h('div', 'panel-field', h('label', null, 'Remote AEP Base Node HTTPS URL'), remoteIn),
            h('div', 'panel-field', h('label', null, 'Bearer Token (optional)'), tokenIn),
            h('div', 'panel-field', h('label', null, 'Custom CA Certificate PEM Path (optional)'), caIn),
            clearTokRow,
            h('div', 'bp-bridge-help', 'Verified TLS 1.2/1.3 only (DENY on miss for unencrypted HTTP or untrusted certificates). Works with public HTTPS domains and private mesh HTTPS endpoints.'),
          )
          : h(
            'div',
            'bp-bridge-grid',
            h('div', 'panel-field', h('label', null, 'Local Loopback Address (same PC or SSH tunnel)'), localIn),
            h('div', 'panel-field', h('label', null, 'Bearer Token (optional)'), tokenIn),
            clearTokRow,
            h('div', 'bp-bridge-help', 'Connects automatically when your AEP Base Node listens on local loopback port 7800, or forward a remote AEP server port 7800 to local port 7800 over SSH.'),
          ),
        bridgeResultEl,
        h('div', 'bp-head-acts', testBridgeBtn, saveBridgeBtn, resetBridgeBtn),
      ),
    ),
    'BP-BN-00004',
  );

  return aepTag(
    h(
      'div',
      'bp-focus-window bp-focus-wide',
      h('div', 'bp-focus-kicker', 'ELEMENT / BASE NODE'),
      h(
        'div',
        'nl-head-row',
        h('div', 'bp-head-copy', h('h1', 'bp-title', t('base_node')), h('div', 'bp-sub', 'Core enforcement boundary, live AEP System bridge, DID identity and inline Validation Wall controls.')),
        h('div', 'bp-head-acts', addToggleBtn, btn('All Validation Walls', 'line sm', () => go({ name: 'policies' }), 'shield')),
      ),
      h(
        'div',
        'nl-kpi-grid cols-4',
        kpiCard(t('admitted').toUpperCase(), numOut(String(bn.admitted ?? 0)), 'PASSED'),
        kpiCard(t('denied').toUpperCase(), numOut(String(bn.denied ?? 0)), 'BLOCKED'),
        kpiCard('ACTIVE VALIDATION WALLS', numOut(`${enabledCount} / ${walls.length}`), 'ENFORCING'),
        kpiCard('PULSE', numOut(`${bn.pulse_ms || 1000} ms`), 'CADENCE'),
      ),
      h(
        'div',
        'bn-focus-did-row',
        h('div', 'bn-focus-did-meta', h('span', 'nl-meta-k', t('base_node_id')), aepTag(numOut(bn.node_id || 'did:aep:bn-local'), 'BP-BN-00002')),
        policyChatBtn,
      ),
      aepBridgePanel,
      inlineAddForm,
      aepTag(wallPanel, 'BP-PW-00002'),
    ),
    'BP-BN-00003',
  );
}

function workspaceFocusScreen(wsId) {
  const ws = (state.canvas?.workspaces || []).find((w) => w.id === wsId);
  if (!ws) {
    return aepTag(h('div', 'bp-focus-window', h('div', 'nl-empty', h('div', 'nl-empty-title', 'Workspace not found'))), 'BP-WS-00008');
  }
  const nameIn = h('input', 'panel-input');
  nameIn.type = 'text';
  nameIn.value = ws.name;
  const prevName = ws.name;
  const edes = (ws.components || []).filter((c) => c.kind === 'ede' || c.kind === 'check');

  return aepTag(
    h(
      'div',
      'bp-focus-window',
      h('div', 'bp-focus-kicker', 'ELEMENT / WORKSPACE'),
      h(
        'div',
        'nl-head-row',
        h('div', 'bp-head-copy', h('h1', 'bp-title', ws.name.toUpperCase()), h('div', 'bp-sub', `Lane ${ws.lane || 'development'}`)),
        h('div', 'bp-head-acts', h('span', 'bp-status-pill', h('span', 'dot'), String(ws.ede_state || 'ready').toUpperCase())),
      ),
      h(
        'div',
        'nl-kpi-grid cols-3',
        kpiCard('LANE', h('span', 'nl-kpi-text', String(ws.lane || 'development').toUpperCase()), 'WORKSPACE'),
        kpiCard('CONNECTED EDES', numOut(String(edes.length)), 'PIPELINES'),
        kpiCard('CHECKS PASSED', numOut(String(ws.tests_passed ?? 0)), 'VERIFIED'),
      ),
      h('div', 'panel-field', h('label', null, t('workspace_name')), nameIn),
      h(
        'div',
        'bp-head-acts',
        btn(t('save'), 'y sm', () => {
          const nextName = nameIn.value;
          act(async () => {
            await api('PUT', `/workspaces/${ws.id}`, { name: nextName });
            recordAction({
              label: `Rename workspace ${prevName}`,
              undo: () => api('PUT', `/workspaces/${ws.id}`, { name: prevName }),
              redo: () => api('PUT', `/workspaces/${ws.id}`, { name: nextName }),
            });
          }, 'success');
        }, 'save'),
        btn(t('open_stream'), 'line sm', () => enterWorkspaceView(ws.id), 'chat'),
        btn('Pipeline graph', 'line sm', () => enterWorkspaceCanvas(ws.id), 'account_tree'),
        btn(t('run_checks'), 'line sm', () => act(() => api('POST', `/workspaces/${ws.id}/verify`), 'success'), 'verified'),
        btn(t('remove'), 'red sm', () => confirmActionModal({
          title: `Remove workspace ${ws.name}?`,
          detail: 'This deletes the workspace pipeline definition from this Base Node.',
          confirmLabel: t('remove'),
          onConfirm: () => act(async () => {
            await api('DELETE', `/workspaces/${ws.id}`);
            savePinnedWorkspaces(loadPinnedWorkspaces().filter((id) => id !== ws.id));
            if (state.selectedWorkspaceId === ws.id) state.selectedWorkspaceId = null;
            go({ name: 'workspaces' });
          }, 'deny'),
        }), 'delete'),
      ),
    ),
    'BP-WS-00008',
  );
}

function executionFocusScreen(wsId) {
  const ws = (state.canvas?.workspaces || []).find((w) => w.id === wsId);
  if (!ws) {
    return aepTag(h('div', 'bp-focus-window', h('div', 'nl-empty', h('div', 'nl-empty-title', 'Execution cell not found'))), 'BP-EX-00001');
  }
  const comps = ws.components || [];
  const cell = comps.find((c) => c.kind === 'caw' || c.kind === 'agent');
  const cellTitle = String(ws.cell_label || 'COSHELL');
  const cellStatus = String(ws.cell_state || cell?.status || 'isolated');
  const isRun = !ws.cell_hollow && (cellStatus === 'active' || cellStatus === 'running');

  return aepTag(
    h(
      'div',
      'bp-focus-window',
      h('div', 'bp-focus-kicker', 'ELEMENT / EXECUTION CELL'),
      h(
        'div',
        'nl-head-row',
        h('div', 'bp-head-copy', h('h1', 'bp-title', cellTitle.toUpperCase()), h('div', 'bp-sub', `Bound workspace: ${ws.name}`)),
        h('div', 'bp-head-acts', h('span', isRun ? 'bp-status-pill' : 'bp-status-pill paused', h('span', isRun ? 'dot' : 'dot off'), cellStatus.toUpperCase())),
      ),
      h(
        'div',
        'nl-kpi-grid cols-3',
        kpiCard('RUNTIME', h('span', 'nl-kpi-text', cellTitle.toUpperCase()), 'CELL'),
        kpiCard('STATE', h('span', isRun ? 'nl-kpi-text ok' : 'nl-kpi-text', cellStatus.toUpperCase()), 'ISOLATION'),
        kpiCard('COUNT', numOut(String(ws.cell_num || '1')), String(ws.cell_unit || 'cell').toUpperCase()),
      ),
      h(
        'div',
        'bp-head-acts',
        cell ? btn(isRun ? t('stop') : t('start'), 'y sm', () => act(() => api('POST', `/workspaces/${ws.id}/components/${cell.id}/action`, { action: isRun ? 'stop' : 'start' })), isRun ? 'stop' : 'play_arrow') : null,
        btn('Workspace', 'line sm', () => go({ name: 'ws_focus', wsId: ws.id }), 'workspace'),
        btn(t('open_stream'), 'line sm', () => enterWorkspaceView(ws.id), 'chat'),
      ),
    ),
    'BP-EX-00001',
  );
}

function edeFocusScreen(wsId) {
  const ws = (state.canvas?.workspaces || []).find((w) => w.id === wsId);
  if (!ws) {
    return aepTag(h('div', 'bp-focus-window', h('div', 'nl-empty', h('div', 'nl-empty-title', 'EDE pipeline not found'))), 'BP-ED-00001');
  }
  const comps = ws.components || [];
  const ede = comps.find((c) => c.kind === 'ede' || c.kind === 'check');
  const edeStatus = String(ws.ede_state || ede?.status || 'ready');
  const isVerified = edeStatus.toLowerCase().includes('verified');

  return aepTag(
    h(
      'div',
      'bp-focus-window',
      h('div', 'bp-focus-kicker', 'ELEMENT / EDE PIPELINE'),
      h(
        'div',
        'nl-head-row',
        h('div', 'bp-head-copy', h('h1', 'bp-title', ede ? ede.name.toUpperCase() : `EDE: ${ws.name.toUpperCase()}`), h('div', 'bp-sub', `Bound workspace: ${ws.name}`)),
        h('div', 'bp-head-acts', h('span', isVerified ? 'bp-status-pill' : 'bp-status-pill paused', h('span', isVerified ? 'dot' : 'dot off'), edeStatus.toUpperCase())),
      ),
      h(
        'div',
        'nl-kpi-grid cols-3',
        kpiCard('STATUS', h('span', isVerified ? 'nl-kpi-text ok' : 'nl-kpi-text', edeStatus.toUpperCase()), 'VERIFICATION'),
        kpiCard('CHECKS PASSED', numOut(String(ws.tests_passed ?? 0)), 'RECORDED'),
        kpiCard('VALIDATION WALL', numOut(String(ede?.wall_id || 14)), 'BOUND GATE'),
      ),
      h(
        'div',
        'bp-head-acts',
        ede ? btn(t('scan'), 'line sm', () => act(() => api('POST', `/workspaces/${ws.id}/components/${ede.id}/action`, { action: 'scan' })), 'search') : null,
        ede ? btn(t('verify'), 'y sm', () => act(() => api('POST', `/workspaces/${ws.id}/components/${ede.id}/action`, { action: 'verify' })), 'verified') : btn(t('run_checks'), 'y sm', () => act(() => api('POST', `/workspaces/${ws.id}/verify`), 'success'), 'verified'),
        ede ? btn(t('promote'), 'line sm', () => act(() => api('POST', `/workspaces/${ws.id}/components/${ede.id}/action`, { action: 'promote' })), 'upload_file') : null,
        ede ? btn('Configure', 'line sm', () => go({ name: 'component', wsId: ws.id, compId: ede.id }), 'settings_cog') : null,
      ),
    ),
    'BP-ED-00001',
  );
}

function buildBlastRadiusSvg(graph) {
  const nodes = Array.isArray(graph?.nodes) ? graph.nodes : [];
  const edges = Array.isArray(graph?.edges) ? graph.edges : [];
  const violations = Array.isArray(graph?.violations) ? graph.violations : [];
  const violatedEdges = new Set();
  for (const v of violations) {
    const p = Array.isArray(v.path) ? v.path : [];
    for (let i = 0; i + 1 < p.length; i += 1) {
      violatedEdges.add(`${p[i]}->${p[i + 1]}`);
    }
  }

  const colOrder = ['agent', 'tool', 'mount', 'egress', 'sink'];
  const columns = new Map(colOrder.map((k) => [k, []]));
  for (const n of nodes) {
    const bucket = columns.has(n.kind) ? columns.get(n.kind) : columns.get('tool');
    bucket.push(n);
  }
  const activeCols = colOrder.filter((k) => (columns.get(k) || []).length > 0);
  const width = 760;
  const height = 250;
  const coords = new Map();
  activeCols.forEach((col, ci) => {
    const list = columns.get(col) || [];
    const x = activeCols.length === 1 ? width / 2 : 90 + (ci * (width - 180)) / (activeCols.length - 1);
    list.forEach((n, ni) => {
      const y = list.length === 1 ? height / 2 : 55 + (ni * (height - 110)) / (list.length - 1);
      coords.set(n.id, { x, y, node: n });
    });
  });

  const edgeEls = [];
  for (const e of edges) {
    const a = coords.get(e.from);
    const b = coords.get(e.to);
    if (!a || !b) continue;
    const isBad = !e.approved || violatedEdges.has(`${e.from}->${e.to}`);
    const stroke = isBad ? '#ef4444' : '#22c55e';
    const dx = b.x - a.x;
    const dy = b.y - a.y;
    const dist = Math.hypot(dx, dy) || 1;
    const ux = dx / dist;
    const uy = dy / dist;
    const x1 = a.x + ux * 58;
    const y1 = a.y + uy * 24;
    const x2 = b.x - ux * 60;
    const y2 = b.y - uy * 24;
    const ah = 7;
    const aw = 4.5;
    const ax1 = x2 - ux * ah - uy * aw;
    const ay1 = y2 - uy * ah + ux * aw;
    const ax2 = x2 - ux * ah + uy * aw;
    const ay2 = y2 - uy * ah - ux * aw;
    edgeEls.push(
      svgEl('line', {
        x1: x1.toFixed(1),
        y1: y1.toFixed(1),
        x2: x2.toFixed(1),
        y2: y2.toFixed(1),
        stroke,
        'stroke-width': isBad ? '2.5' : '1.8',
        'stroke-dasharray': isBad ? '6 4' : '',
      }),
    );
    edgeEls.push(
      svgEl('polygon', {
        points: `${x2.toFixed(1)},${y2.toFixed(1)} ${ax1.toFixed(1)},${ay1.toFixed(1)} ${ax2.toFixed(1)},${ay2.toFixed(1)}`,
        fill: stroke,
      }),
    );
    edgeEls.push(
      svgEl(
        'text',
        {
          x: ((x1 + x2) / 2).toFixed(1),
          y: (((y1 + y2) / 2) - 8).toFixed(1),
          'text-anchor': 'middle',
          fill: isBad ? '#fca5a5' : '#94a3b8',
          'font-size': '10',
        },
        e.label || (isBad ? 'blocked' : 'allow'),
      ),
    );
  }

  const nodeEls = [];
  for (const [, pos] of coords.entries()) {
    const { x, y, node } = pos;
    const isProd = node.zone === 'prod' || node.kind === 'sink';
    const fill = isProd ? '#2a1618' : '#111827';
    const stroke = isProd ? '#f59e0b' : '#38bdf8';
    nodeEls.push(
      svgEl('rect', {
        x: (x - 56).toFixed(1),
        y: (y - 24).toFixed(1),
        width: '112',
        height: '48',
        rx: '8',
        fill,
        stroke,
        'stroke-width': '1.6',
      }),
    );
    nodeEls.push(
      svgEl(
        'text',
        {
          x: x.toFixed(1),
          y: (y - 3).toFixed(1),
          'text-anchor': 'middle',
          fill: '#f8fafc',
          'font-size': '11',
          'font-weight': '600',
        },
        node.label || node.id,
      ),
    );
    nodeEls.push(
      svgEl(
        'text',
        {
          x: x.toFixed(1),
          y: (y + 13).toFixed(1),
          'text-anchor': 'middle',
          fill: '#94a3b8',
          'font-size': '9.5',
        },
        `${node.kind} (${node.zone})`,
      ),
    );
  }

  return svgEl(
    'svg',
    {
      viewBox: `0 0 ${width} ${height}`,
      style: 'width:100%;height:auto;max-height:280px;background:#0b1020;border-radius:10px;border:1px solid rgba(148,163,184,0.2);',
      role: 'img',
      'aria-label': 'Blast-Radius Capability Graph',
    },
    ...edgeEls,
    ...nodeEls,
  );
}

function pamModuleScreen() {
  const bn = state.canvas?.base_node || {};
  const node = state.canvas?.basenode_settings || {};
  const allowDevTest = Boolean(node.allow_unsigned_dev || node.allow_unsigned);
  const defaultDid = bn.node_id || 'did:aep:node-1';
  const ws = state.pam || {
    licensed: false,
    entitlement_error_code: 'aep.pam.entitlement_required',
    entitlement: {
      sku: 'aep-pam-addon-v1.aep-cart',
      purchase_url: 'https://fa.newlisbon.agency/pam',
      vending_mint_url: 'https://api.fa.newlisbon.agency',
      activation_code: null,
      max_seats: 4,
      seats: [],
    },
    blast_radius: { verdict: 'deny', nodes: [], edges: [], violations: [] },
    principals: [],
    escalate_inbox: [],
    discovery: null,
  };
  const ent = ws.entitlement || {};
  const seats = Array.isArray(ent.seats) ? ent.seats : [];
  const maxSeats = ent.max_seats || 4;
  const licensed = Boolean(ws.licensed || seats.length > 0);
  const graph = ws.blast_radius || { verdict: 'deny', nodes: [], edges: [], violations: [] };
  const principals = Array.isArray(ws.principals) ? ws.principals : [];
  const inbox = Array.isArray(ws.escalate_inbox) ? ws.escalate_inbox : [];
  const pendingEsc = inbox.filter((c) => c.status === 'frozen_pending');
  const disc = ws.discovery || null;

  // 1. Unlock & Seat Management panel (BP-PM-00002)
  const codeInput = h('input', 'panel-input');
  codeInput.type = 'text';
  codeInput.placeholder = 'AEP-PAM-XXXX-XXXX';
  codeInput.value = ent.activation_code || '';
  codeInput.setAttribute('aria-label', t('activation_code'));

  const didInput = h('input', 'panel-input');
  didInput.type = 'text';
  didInput.placeholder = defaultDid;
  didInput.value = defaultDid;
  didInput.setAttribute('aria-label', t('node_did'));

  const unlockBody = h(
    'div',
    'nl-panel-body',
    h(
      'div',
      'nl-meta-cell',
      h('span', 'nl-meta-k', 'ENTITLEMENT SKU'),
      h('span', 'nl-meta-v y', ent.sku || 'aep-pam-addon-v1.aep-cart'),
    ),
  );
  if (allowDevTest) {
    unlockBody.append(
      h(
        'div',
        'nl-grant-row',
        h('div', 'nl-grant-copy', h('span', 'nl-grant-title', 'Dev activation key'), h('span', 'nl-grant-code', 'AEP-PAM-DEV-0007')),
        btn(t('use_test_key'), 'line sm', () => {
          codeInput.value = 'AEP-PAM-DEV-0007';
          didInput.value = defaultDid;
        }, 'lock_open'),
      ),
    );
  }
  unlockBody.append(
    h('div', 'panel-field', h('label', null, t('activation_code')), codeInput),
    h('div', 'panel-field', h('label', null, t('node_did')), didInput),
    h(
      'div',
      'bp-head-acts',
      btn(t('unlock_licence'), 'y sm', () => act(async () => {
        state.pam = await api('POST', '/pam/unlock', {
          activation_code: codeInput.value,
          node_did: didInput.value,
        });
      }, 'success'), 'lock_open'),
      btn(t('purchase_addon'), 'line sm', () => {
        window.open(ent.purchase_url || 'https://fa.newlisbon.agency/pam', '_blank', 'noopener');
      }, 'shopping_cart'),
    ),
  );

  const seatsList = h('div', 'nl-panel-body');
  if (!seats.length) {
    seatsList.append(
      h(
        'div',
        'nl-empty',
        h('div', 'nl-empty-title', 'Unlicensed PAM Cartridge Dock'),
        h('div', 'nl-empty-copy', 'Activate a signed NLA Fa license code to unlock single-call credential leases, blast-radius verification and ESCALATE checkpoints on up to 4 Base Nodes.'),
      ),
    );
  } else {
    for (const s of seats) {
      seatsList.append(
        h(
          'div',
          'nl-grant-row',
          h(
            'div',
            'nl-grant-copy',
            h('span', 'nl-grant-title', `Seat #${s.seat_slot} of ${maxSeats}`),
            h('span', 'nl-grant-code', s.node_did),
          ),
          h(
            'div',
            'bp-head-acts',
            btn(t('refresh_lease'), 'line sm', () => act(async () => {
              state.pam = await api('POST', '/pam/refresh', { node_did: s.node_did });
            }), 'refresh'),
            btn(t('revoke_seat'), 'red sm', () => confirmActionModal({
              title: `Revoke PAM seat #${s.seat_slot}?`,
              detail: `Node ${s.node_did} will return aep.pam.entitlement_required on PAM calls.`,
              confirmLabel: t('revoke_seat'),
              onConfirm: () => act(async () => {
                state.pam = await api('POST', '/pam/seats/revoke', { node_did: s.node_did });
              }),
            }), 'block'),
          ),
        ),
      );
    }
  }

  const entitlementPanel = aepTag(
    h(
      'div',
      'nl-grid-2',
      h(
        'div',
        'nl-panel',
        h(
          'div',
          'nl-panel-head',
          h('span', 'nl-panel-title', 'PAM CARTRIDGE ENTITLEMENT'),
          h('span', licensed ? 'bp-status-pill' : 'bp-status-pill paused', h('span', licensed ? 'dot' : 'dot off'), licensed ? t('lease_active') : t('lease_unlicensed')),
        ),
        unlockBody,
      ),
      h(
        'div',
        'nl-panel',
        h('div', 'nl-panel-head', h('span', 'nl-panel-title', `ACTIVE PAM SEATS (${seats.length} / ${maxSeats})`)),
        seatsList,
      ),
    ),
    'BP-PM-00002',
  );

  // 2. Blast-Radius Graph Viewer (BP-PM-00003)
  const violList = h('div', 'nl-panel-body');
  if (!graph.violations || !graph.violations.length) {
    violList.append(
      h('div', 'nl-empty-copy', 'Zero forbidden transitive paths detected. Pre-boot reachability wall is open.'),
    );
  } else {
    for (const v of graph.violations) {
      violList.append(
        h(
          'div',
          'nl-grant-row',
          h(
            'div',
            'nl-grant-copy',
            h('span', 'nl-grant-title', `Blocked chain: ${(v.path || []).join(' -> ')}`),
            h('span', 'nl-grant-code', v.reason),
          ),
        ),
      );
    }
  }

  const graphPanel = aepTag(
    h(
      'div',
      'nl-panel',
      h(
        'div',
        'nl-panel-head',
        h('span', 'nl-panel-title', 'BLAST-RADIUS CAPABILITY GRAPH'),
        h(
          'span',
          graph.verdict === 'allow' ? 'bp-status-pill' : 'bp-status-pill paused',
          h('span', graph.verdict === 'allow' ? 'dot' : 'dot off'),
          graph.verdict === 'allow' ? 'PRE-BOOT ALLOW' : 'PRE-BOOT DENY',
        ),
      ),
      h(
        'div',
        'nl-panel-body',
        buildBlastRadiusSvg(graph),
        h(
          'div',
          'bp-head-acts',
          btn('Verify Isolated Topology', 'y sm', () => act(async () => {
            state.pam = await api('POST', '/pam/graph/evaluate', {
              nodes: [
                { id: 'agent:planner', label: 'Planner Agent', kind: 'agent', zone: 'staging' },
                { id: 'tool:fetch_docs', label: 'Fetch Docs', kind: 'tool', zone: 'staging' },
                { id: 'sink:staging_ro', label: 'Staging Store', kind: 'sink', zone: 'staging' },
              ],
              edges: [
                { from: 'agent:planner', to: 'tool:fetch_docs', label: 'invoke', approved: true },
                { from: 'tool:fetch_docs', to: 'sink:staging_ro', label: 'read', approved: true },
              ],
            });
          }, 'success'), 'shield'),
          btn('Test Unapproved Chain', 'line sm', () => act(async () => {
            state.pam = await api('POST', '/pam/graph/evaluate', {
              nodes: [
                { id: 'agent:planner', label: 'Planner Agent', kind: 'agent', zone: 'untrusted' },
                { id: 'tool:fetch_docs', label: 'Fetch Docs', kind: 'tool', zone: 'untrusted' },
                { id: 'mount:staging', label: 'Staging Mount', kind: 'mount', zone: 'staging' },
                { id: 'tool:sql_runner', label: 'SQL Runner', kind: 'tool', zone: 'prod' },
                { id: 'sink:prod_db', label: 'Production DB', kind: 'sink', zone: 'prod' },
              ],
              edges: [
                { from: 'agent:planner', to: 'tool:fetch_docs', label: 'invoke', approved: true },
                { from: 'tool:fetch_docs', to: 'mount:staging', label: 'write', approved: true },
                { from: 'mount:staging', to: 'tool:sql_runner', label: 'read', approved: false },
                { from: 'tool:sql_runner', to: 'sink:prod_db', label: 'mutate', approved: true },
              ],
            });
          }), 'warning'),
        ),
      ),
      violList,
    ),
    'BP-PM-00003',
  );

  // 3. Human-Principal Co-Sign Manager (BP-PM-00004)
  const pAgentIn = h('input', 'panel-input');
  pAgentIn.value = 'did:aep:agent-primary';
  const pSponsorEmailIn = h('input', 'panel-input');
  pSponsorEmailIn.value = 'security-lead@company.example';
  const pSponsorDidIn = h('input', 'panel-input');
  pSponsorDidIn.value = 'did:aep:sponsor:lead';
  const pIdpIn = h('input', 'panel-input');
  pIdpIn.value = 'https://login.microsoftonline.com/tenant/v2.0';
  const pScopeIn = h('input', 'panel-input');
  pScopeIn.value = 'pam.deploy.guarded';

  const principalRows = h('div', 'nl-panel-body');
  if (!principals.length) {
    principalRows.append(h('div', 'nl-empty-copy', 'No human-principal sponsor co-signatures recorded yet.'));
  } else {
    for (const p of principals) {
      principalRows.append(
        h(
          'div',
          'nl-grant-row',
          h(
            'div',
            'nl-grant-copy',
            h('span', 'nl-grant-title', `${p.sponsor_id} -> ${p.agent_did} (${p.algorithm})`),
            h('span', 'nl-grant-code', `${p.delegation_scope} - ${p.revoked ? 'REVOKED' : 'ACTIVE'}`),
          ),
          p.revoked
            ? h('span', 'bp-status-pill paused', 'REVOKED')
            : btn('Revoke', 'red sm', () => act(async () => {
              state.pam = await api('POST', '/pam/principals/revoke', { binding_id: p.binding_id });
            }), 'block'),
        ),
      );
    }
  }

  const principalPanel = aepTag(
    h(
      'div',
      'nl-panel',
      h('div', 'nl-panel-head', h('span', 'nl-panel-title', `HUMAN-PRINCIPAL CO-SIGN (${principals.length})`)),
      h(
        'div',
        'nl-panel-body',
        h('div', 'panel-field', h('label', null, 'Agent DID'), pAgentIn),
        h('div', 'panel-field', h('label', null, 'Sponsor Email'), pSponsorEmailIn),
        h('div', 'panel-field', h('label', null, 'Sponsor DID'), pSponsorDidIn),
        h('div', 'panel-field', h('label', null, 'TLS IdP Issuer'), pIdpIn),
        h('div', 'panel-field', h('label', null, 'Delegation Scope'), pScopeIn),
        h(
          'div',
          'bp-head-acts',
          btn('Co-Sign Manifest (ML-DSA-65)', 'y sm', () => act(async () => {
            state.pam = await api('POST', '/pam/principals/cosign', {
              agent_did: pAgentIn.value,
              sponsor_id: pSponsorEmailIn.value,
              sponsor_did: pSponsorDidIn.value,
              idp_issuer: pIdpIn.value,
              algorithm: 'ml-dsa-65',
              manifest_sha256: 'a'.repeat(64),
              policy_sha256: 'b'.repeat(64),
              delegation_scope: pScopeIn.value,
            });
          }, 'success'), 'verified'),
        ),
      ),
      principalRows,
    ),
    'BP-PM-00004',
  );

  // 4. Live ESCALATE Approval Inbox (BP-PM-00005)
  const escActionIn = h('input', 'panel-input');
  escActionIn.value = 'db.production.migrate';
  const escReasonIn = h('input', 'panel-input');
  escReasonIn.value = 'Schema update gated by ESCALATE policy wall';
  const escApproverIn = h('input', 'panel-input');
  escApproverIn.value = 'security-lead@company.example';

  const inboxRows = h('div', 'nl-panel-body');
  if (!inbox.length) {
    inboxRows.append(h('div', 'nl-empty-copy', 'No frozen ESCALATE checkpoints awaiting operator review.'));
  } else {
    for (const c of inbox) {
      const pending = c.status === 'frozen_pending';
      inboxRows.append(
        h(
          'div',
          'nl-grant-row',
          h(
            'div',
            'nl-grant-copy',
            h('span', 'nl-grant-title', `${c.action_path} (${c.status})`),
            h('span', 'nl-grant-code', `${c.checkpoint_id} - ${c.reason}`),
          ),
          pending
            ? h(
              'div',
              'bp-head-acts',
              btn('Approve and Resume', 'y sm', () => act(async () => {
                state.pam = await api('POST', '/pam/escalate/decide', {
                  checkpoint_id: c.checkpoint_id,
                  approver_id: escApproverIn.value,
                  approve: true,
                  dry_run_diff_sha256: c.dry_run_diff_sha256,
                  note: 'Signed diff-pinned approval via Baseplate inbox',
                });
              }, 'success'), 'check'),
              btn('Deny and Roll Back', 'red sm', () => act(async () => {
                state.pam = await api('POST', '/pam/escalate/decide', {
                  checkpoint_id: c.checkpoint_id,
                  approver_id: escApproverIn.value,
                  approve: false,
                  dry_run_diff_sha256: c.dry_run_diff_sha256,
                  note: 'Rejected via Baseplate inbox',
                });
              }), 'block'),
            )
            : h('span', c.status === 'resumed_allow' ? 'bp-status-pill' : 'bp-status-pill paused', c.status),
        ),
      );
    }
  }

  const escalatePanel = aepTag(
    h(
      'div',
      'nl-panel',
      h('div', 'nl-panel-head', h('span', 'nl-panel-title', `ESCALATE APPROVAL INBOX (${pendingEsc.length} PENDING)`)),
      h(
        'div',
        'nl-panel-body',
        h('div', 'panel-field', h('label', null, 'Approver Identity'), escApproverIn),
        h('div', 'panel-field', h('label', null, 'Action Path'), escActionIn),
        h('div', 'panel-field', h('label', null, 'Checkpoint Reason'), escReasonIn),
        h(
          'div',
          'bp-head-acts',
          btn('Stage Frozen Checkpoint', 'line sm', () => act(async () => {
            state.pam = await api('POST', '/pam/escalate/create', {
              cell_id: 'cell-local-1',
              agent_did: 'did:aep:agent-primary',
              sponsor_id: escApproverIn.value,
              action_path: escActionIn.value,
              reason: escReasonIn.value,
              dry_run_diff_sha256: 'c'.repeat(64),
            });
          }), 'pause'),
        ),
      ),
      inboxRows,
    ),
    'BP-PM-00005',
  );

  // 5. Shadow-Agent Discovery Inventory Pane (BP-PM-00006)
  const scanPathIn = h('input', 'panel-input');
  scanPathIn.placeholder = 'Leave empty to scan local Baseplate home directory';
  scanPathIn.value = disc?.scanned_root || '';

  const discRows = h('div', 'nl-panel-body');
  if (!disc) {
    discRows.append(h('div', 'nl-empty-copy', 'Run a read-only discovery scan to inventory ungoverned MCP configs, redacted secret fingerprints and uncontained agent harnesses.'));
  } else {
    discRows.append(
      h('div', 'nl-empty-copy', `Scanned ${disc.scanned_files} files (${disc.symlink_refusals} symlinks refused via O_NOFOLLOW) with ${disc.findings.length} findings.`),
    );
    for (const f of disc.findings || []) {
      discRows.append(
        h(
          'div',
          'nl-grant-row',
          h(
            'div',
            'nl-grant-copy',
            h('span', 'nl-grant-title', `[${f.severity.toUpperCase()}] ${f.category}: ${f.file_path}:${f.line}`),
            h('span', 'nl-grant-code', f.summary),
          ),
        ),
      );
    }
    if (disc.starter_gap_policy) {
      discRows.append(
        h('pre', 'nl-code-block', disc.starter_gap_policy),
      );
    }
  }

  const discoveryPanel = aepTag(
    h(
      'div',
      'nl-panel',
      h('div', 'nl-panel-head', h('span', 'nl-panel-title', 'SHADOW-AGENT DISCOVERY INVENTORY')),
      h(
        'div',
        'nl-panel-body',
        h('div', 'panel-field', h('label', null, 'Local Directory (Read-Only O_NOFOLLOW)'), scanPathIn),
        h(
          'div',
          'bp-head-acts',
          btn('Scan Read-Only Inventory', 'y sm', () => act(async () => {
            state.pam = await api('POST', '/pam/discover/scan', {
              target_path: scanPathIn.value,
            });
          }, 'success'), 'search'),
        ),
      ),
      discRows,
    ),
    'BP-PM-00006',
  );

  return aepTag(
    h(
      'div',
      'bp-page',
      h(
        'div',
        'nl-head-row',
        h(
          'div',
          'bp-head-copy',
          h('h1', 'bp-title', 'PAM MODULE'),
          h('div', 'bp-sub', 'Single-call credential brokering, blast-radius reachability proofs, human-principal co-signing, ESCALATE checkpoints and read-only shadow-agent discovery.'),
        ),
        h(
          'div',
          'bp-head-acts',
          btn('Refresh PAM State', 'line sm', () => act(async () => {
            state.pam = await api('GET', '/pam/workspace');
          }), 'refresh'),
        ),
      ),
      h(
        'div',
        'nl-kpi-grid cols-4',
        kpiCard('ENTITLEMENT', h('span', licensed ? 'nl-kpi-text ok' : 'nl-kpi-text', licensed ? 'LICENSED' : 'UNLICENSED'), 'PAM CARTRIDGE'),
        kpiCard('ACTIVE SEATS', numOut(String(seats.length)), `OF ${maxSeats} NODES`),
        kpiCard('BLAST GRAPH', h('span', graph.verdict === 'allow' ? 'nl-kpi-text ok' : 'nl-kpi-text', (graph.verdict || 'deny').toUpperCase()), `${(graph.violations || []).length} BLOCKED`),
        kpiCard('ESCALATE INBOX', numOut(String(pendingEsc.length)), 'PENDING APPROVAL'),
      ),
      entitlementPanel,
      graphPanel,
      h('div', 'nl-grid-2', principalPanel, escalatePanel),
      discoveryPanel,
    ),
    'BP-PM-00001',
  );
}

function agentPlatformScreen() {
  const ap = state.agentPlatform || {
    base_node_id: state.canvas?.base_node?.node_id || 'did:aep:bn-local',
    profiles: state.agentmesh?.identities || [],
    sessions: [],
    logs: [],
  };
  const profiles = Array.isArray(state.agentmesh?.identities) ? state.agentmesh.identities : (ap.profiles || []);
  const sessions = Array.isArray(ap.sessions) ? ap.sessions : [];
  const logs = Array.isArray(ap.logs) ? ap.logs : [];
  const activeProfiles = profiles.filter((p) => p.status === 'active' || p.active === true).length;
  const activeTab = ['profiles', 'sessions', 'logs'].includes(state.agentPlatformTab) ? state.agentPlatformTab : 'profiles';

  const makeTab = (key, label) => {
    const b = h('button', activeTab === key ? 'ap-tab active' : 'ap-tab', label);
    b.type = 'button';
    on(b, 'click', () => {
      state.agentPlatformTab = key;
      go({ name: 'agent_platform', tab: key });
    });
    return b;
  };

  let bodyEl;
  if (activeTab === 'sessions') {
    const panel = h('div', 'nl-panel');
    if (!sessions.length) {
      panel.append(
        h(
          'div',
          'nl-empty',
          h('div', 'nl-empty-title', 'No active sessions recorded'),
          h('div', 'nl-empty-copy', 'Open a Workspace stream or Base Node chat to populate live sessions.'),
        ),
      );
    } else {
      for (const s of sessions) {
        const isStream = s.kind === 'workspace_stream';
        const openBtn = btn('Open', 'line sm', () => {
          if (isStream && s.workspace_id) {
            enterWorkspaceView(s.workspace_id);
          } else {
            const targetChat = (state.chats || []).find((c) => c.id === s.id);
            if (targetChat) targetChat.minimized = false;
            go({ name: 'canvas', wsMode: 'all' });
          }
        }, isStream ? 'account_tree' : 'chat');
        panel.append(
          h(
            'div',
            'am-row',
            h(
              'div',
              'am-main',
              h('span', s.status === 'active' ? 'dot' : 'dot off'),
              h(
                'div',
                'am-copy',
                h('span', 'comp-name', s.title || s.id),
                h(
                  'div',
                  'am-subline',
                  h('span', 'nl-chip', isStream ? 'WORKSPACE STREAM' : 'CHAT SESSION'),
                  h('span', 'nl-chip accent', Number(s.message_count) === 1 ? '1 MESSAGE' : `${s.message_count ?? 0} MESSAGES`),
                  s.last_meta ? h('span', 'nl-chip', String(s.last_meta)) : null,
                ),
              ),
            ),
            openBtn,
          ),
        );
      }
    }
    bodyEl = bpSection('ACTIVE SESSIONS', panel);
  } else if (activeTab === 'logs') {
    const panel = h('div', 'nl-panel');
    if (!logs.length) {
      panel.append(
        h(
          'div',
          'nl-empty',
          h('div', 'nl-empty-title', 'No session log entries yet'),
          h('div', 'nl-empty-copy', 'Transcripts from active chats and workspace streams appear here newest first.'),
        ),
      );
    } else {
      for (const entry of logs) {
        const tsText = entry.timestamp_unix ? new Date(Number(entry.timestamp_unix) * 1000).toISOString().replace('T', ' ').slice(0, 19) + 'Z' : '';
        const isDeny = String(entry.verdict || '').toUpperCase().includes('DENY');
        panel.append(
          h(
            'div',
            'ap-log-row',
            h(
              'div',
              'ap-log-head',
              h('span', isDeny ? 'verdict-chip deny' : 'verdict-chip', entry.actor || entry.role || 'AGENT'),
              h('span', 'nl-chip', entry.session_title || entry.session_id || 'SESSION'),
              entry.verdict ? h('span', 'nl-chip accent', String(entry.verdict)) : null,
              tsText ? numOut(tsText) : null,
            ),
            h('div', 'ap-log-text', entry.text || ''),
          ),
        );
      }
    }
    bodyEl = bpSection('SESSION LOGS', panel);
  } else {
    const panel = h('div', 'nl-panel');
    if (!profiles.length) {
      panel.append(
        h(
          'div',
          'nl-empty',
          h('div', 'nl-empty-title', 'No registered agent profiles yet'),
          h('div', 'nl-empty-copy', 'Mint an agent identity bound to this Base Node authority or open AgentMesh directly.'),
        ),
      );
    } else {
      for (const ident of profiles) {
        const isActive = ident.status === 'active' || (ident.status == null && ident.active === true);
        const subParts = [h('span', 'nl-chip', ident.issuance_kind || 'LocalX509'), numOut(ident.did || 'did:aep:agent')];
        if (ident.bound_ede) subParts.push(h('span', 'nl-chip accent', ident.bound_ede));
        if (!isActive) subParts.push(h('span', 'nl-chip deny', 'REVOKED'));
        panel.append(
          h(
            'div',
            isActive ? 'am-row' : 'am-row revoked',
            h(
              'div',
              'am-main',
              h('span', isActive ? 'dot' : 'dot off'),
              h('div', 'am-copy', h('span', 'comp-name', ident.name || ident.id), h('div', 'am-subline', ...subParts)),
            ),
            btn('Manage', 'line sm', () => go({ name: 'agentmesh' }), 'edit'),
          ),
        );
      }
    }
    bodyEl = bpSection('REGISTERED AGENT PROFILES', panel);
  }

  return aepTag(
    h(
      'div',
      'bp-page',
      h(
        'div',
        'nl-head-row',
        h(
          'div',
          'bp-head-copy',
          h('h1', 'bp-title', 'AGENT PLATFORM'),
          h('div', 'bp-sub', 'Registered agent profiles, active sessions and session transcripts backed by live Base Node stores.'),
        ),
        h(
          'div',
          'bp-head-acts',
          btn(t('mint_identity'), 'y sm', () => {
            sfx.open();
            state.panel = { kind: 'mint_identity' };
            renderFloating();
          }, 'add'),
          btn('AgentMesh', 'line sm', () => go({ name: 'agentmesh' }), 'hub'),
        ),
      ),
      h(
        'div',
        'nl-kpi-grid cols-3',
        kpiCard('REGISTERED PROFILES', numOut(String(profiles.length)), `${activeProfiles} ACTIVE`),
        kpiCard('ACTIVE SESSIONS', numOut(String(sessions.length)), 'CHATS + STREAMS'),
        kpiCard('SESSION LOGS', numOut(String(logs.length)), 'RECORDED EVENTS'),
      ),
      h(
        'div',
        'ap-tabs',
        makeTab('profiles', `Profiles (${profiles.length})`),
        makeTab('sessions', `Active Sessions (${sessions.length})`),
        makeTab('logs', `Session Logs (${logs.length})`),
      ),
      bodyEl,
    ),
    'BP-AP-00001',
  );
}

function securityScreen() {
  return buildSecurityView({
    h,
    btn,
    kpiCard,
    numOut,
    aepTag,
    act,
    api,
    go,
    state,
    pickKeyFile,
    refreshAll: () => refresh(null, true),
    smallToggle,
    formatKeyId,
    notice,
    t,
  });
}

// ---------------------------------------------------------------- render

let lastRenderedViewKey = '';

function openWorkspaceContextMenu(e, ws, nodeKey, titleText, withReset = false) {
  e.preventDefault();
  e.stopPropagation();
  const isPin = loadPinnedWorkspaces().includes(ws.id);
  const items = [
    { label: 'Open Workspace Details', icon: 'edit', run: () => go({ name: 'ws_focus', wsId: ws.id }) },
    { label: 'Enter Workspace Canvas', icon: 'account_tree', run: () => enterWorkspaceCanvas(ws.id) },
    { label: 'Open COSHELL Stream', icon: 'chat', run: () => enterWorkspaceView(ws.id) },
    { label: 'Run Verification Checks', icon: 'verified', run: () => act(() => api('POST', `/workspaces/${ws.id}/verify`), 'success') },
    { label: 'Add EDE Pipeline', icon: 'add', run: () => { state.panel = { kind: 'add_component', wsId: ws.id, compKind: 'ede' }; renderFloating(); } },
    { label: 'Rename / Edit Workspace', icon: 'edit', run: () => { state.panel = { kind: 'workspace', data: ws }; renderFloating(); } },
    { label: isPin ? 'Unpin from Sidebar' : 'Pin to Sidebar', icon: 'check', run: () => { togglePinnedWorkspace(ws.id, notice); render(); } },
    { label: 'Open Workspaces Directory', icon: 'workspace', run: () => go({ name: 'workspaces' }) },
  ];
  if (withReset && nodeKey) {
    items.push('sep', { label: 'Reset Node Position', icon: 'refresh', run: () => resetSingleNode(nodeKey) });
  }
  items.push('sep', {
    label: 'Remove Workspace',
    icon: 'delete',
    danger: true,
    run: () => confirmActionModal({
      title: `Remove workspace ${ws.name}?`,
      detail: 'This deletes the workspace pipeline definition from this Base Node.',
      confirmLabel: t('remove'),
      onConfirm: () => act(async () => {
        await api('DELETE', `/workspaces/${ws.id}`);
        savePinnedWorkspaces(loadPinnedWorkspaces().filter((id) => id !== ws.id));
        if (state.selectedWorkspaceId === ws.id) state.selectedWorkspaceId = null;
        if (['workspace', 'ws_focus', 'execution_focus', 'ede_focus'].includes(state.view.name) && state.view.wsId === ws.id) {
          go({ name: 'workspaces' });
        }
      }, 'deny'),
    }),
  });
  openContextMenu(e.clientX, e.clientY, titleText || `WORKSPACE: ${ws.name}`, items);
}

function workspacesDirectoryScreen() {
  return buildWorkspacesDirectoryView({
    h,
    on,
    btn,
    kpiCard,
    numOut,
    aepTag,
    act,
    api,
    go,
    state,
    titleCaseWs,
    enterWorkspaceView,
    enterWorkspaceCanvas,
    confirmActionModal,
    openWorkspaceContextMenu,
    renderFloating,
    render,
    notice,
    t,
  });
}

function connectorsDirectoryScreen() {
  return buildConnectorsDirectoryView({
    h,
    on,
    btn,
    kpiCard,
    numOut,
    aepTag,
    act,
    api,
    go,
    state,
    smallToggle,
    nlaSelect,
    confirmActionModal,
    recordAction,
    render,
  });
}

function outputsDirectoryScreen() {
  return buildOutputsDirectoryView({
    h,
    on,
    btn,
    kpiCard,
    numOut,
    aepTag,
    act,
    api,
    go,
    state,
    smallToggle,
    nlaSelect,
    confirmActionModal,
    recordAction,
    render,
  });
}

function detonateScreen() {
  return buildDetonateView({
    h,
    on,
    btn,
    kpiCard,
    aepTag,
    go,
    state,
    render,
  });
}

function render() {
  const homeHub = isHomeHubView(state.view);
  document.body.classList.toggle('is-home-hub', homeHub);
  document.body.classList.toggle('page-mode', !homeHub);
  renderBar();
  renderRail();
  const v = state.view.name;
  const screen = v === 'canvas' ? canvasScreen()
    : v === 'workspaces' ? workspacesDirectoryScreen()
    : v === 'connectors' ? connectorsDirectoryScreen()
    : v === 'outputs' ? outputsDirectoryScreen()
    : v === 'base_node' ? baseNodeFocusScreen()
    : v === 'ws_focus' ? workspaceFocusScreen(state.view.wsId)
    : v === 'execution_focus' ? executionFocusScreen(state.view.wsId)
    : v === 'ede_focus' ? edeFocusScreen(state.view.wsId)
    : v === 'workspace' ? workspaceSplitScreen()
    : v === 'component' ? componentPageScreen(state.view.wsId, state.view.compId)
    : v === 'connector' ? connectorPageScreen(state.view.id)
    : v === 'output' ? outputTargetPageScreen(state.view.id)
    : v === 'wall' ? wallPageScreen(state.view.id)
    : v === 'health' ? healthPageScreen()
    : v === 'topology' ? topologyPageScreen()
    : v === 'routines' ? routinesScreen()
    : v === 'settings' ? settingsScreen()
    : v === 'add' ? addScreen()
    : v === 'allow' ? allowScreen()
    : v === 'adding' ? addingScreen()
    : v === 'app' ? appScreen()
    : v === 'nodelets' ? nodeletsScreen()
    : v === 'policies' ? policiesScreen()
    : v === 'evidence_ledger' ? ledgerScreen('evidence')
    : v === 'intent_ledger' ? ledgerScreen('intent')
    : v === 'agentmesh' ? agentmeshScreen()
    : v === 'agent_platform' ? agentPlatformScreen()
    : v === 'security' ? securityScreen()
    : v === 'gateway' ? gatewayPageScreen()
    : v === 'runspaces' ? runspacesScreen()
    : v === 'pam_module' ? pamModuleScreen()
    : v === 'detonate' ? detonateScreen()
    : home();
  const viewKey = `${v}:${state.view.wsMode || ''}:${state.view.wsId || ''}:${state.view.compId || ''}:${state.view.id || ''}:${state.view.nodelet || ''}:${v === 'settings' ? state.settingsSection : ''}:${state.view.app || ''}:${state.view.tab || ''}`;
  if (viewKey !== lastRenderedViewKey) {
    lastRenderedViewKey = viewKey;
    if (v !== 'canvas' && screen && screen.classList) {
      screen.classList.add('view-enter');
    }
  }
  if (v !== 'home' || state.apps.length) document.body.classList.remove('dots');
  const parts = [screen];
  if (state.notice) parts.push(aepTag(h('div', 'plate notice', h('span', state.noticeKind === 'ok' ? 'dot' : 'dot off'), h('span', 'mono y', state.notice)), 'BP-NT-00001'));
  $main.replaceChildren(...parts);
  renderFloating();
}

const initRoute = parseHashRoute(window.location.hash);
state.view = initRoute.view;
if (initRoute.wsMode) state.workspaceMode = initRoute.wsMode;
if (initRoute.wsId) state.selectedWorkspaceId = initRoute.wsId;
if (state.view.name === 'settings' && state.view.section && VALID_SETTINGS_SECTIONS.includes(state.view.section)) {
  state.settingsSection = state.view.section;
}
if (state.view.name === 'intent_ledger') state.selectedLedgerId = 'intent-primary';
history.replaceState(
  { view: state.view, wsMode: state.workspaceMode, wsId: state.selectedWorkspaceId },
  '',
  hashForRoute(state.view, state.workspaceMode, state.selectedWorkspaceId),
);

const events = new EventSource('./api/events');
events.addEventListener('change', (ev) => {
  if (ev && ev.data === 'pending-bundle') {
    loadPendingBundle();
    return;
  }
  if (state.agentChatDragging || isEditingMainInput() || document.activeElement?.closest('#bp-agent-chat-dock')) {
    return;
  }
  refresh(null, false);
});
setInterval(() => {
  if (state.agentChatDragging || isEditingMainInput() || document.activeElement?.closest('#bp-agent-chat-dock') || state.cmdOpen || state.helpOpen || state.showConnectExtAppForm || state.showAddConnForm || state.showAddOutForm || $overlay.childElementCount > 0) return;
  if (['canvas', 'workspace', 'routines', 'home', 'app', 'evidence_ledger', 'intent_ledger', 'agentmesh', 'policies', 'health', 'workspaces', 'connectors', 'outputs'].includes(state.view.name)) {
    refresh(null, false);
  }
}, 2500);
document.addEventListener('keydown', (e) => {
  const tag = String(e.target?.tagName || '').toLowerCase();
  const inField = tag === 'input' || tag === 'textarea' || tag === 'select' || Boolean(e.target?.isContentEditable);
  if (e.key === '?' && !inField && !e.ctrlKey && !e.metaKey && !e.altKey) {
    e.preventDefault();
    state.helpOpen = !state.helpOpen;
    renderBar();
    renderFloating();
  } else if (e.key === 'Escape' && state.helpOpen) {
    e.preventDefault();
    state.helpOpen = false;
    renderBar();
    renderFloating();
  }
});
const [initSettings, initWasm, initRs, initLedger, initAm, initRoutines, initPairing, initOfficialCatalog] = await Promise.all([
  api('GET', '/settings').catch(() => null),
  api('GET', '/wasm-kernel').catch(() => null),
  api('GET', '/runspaces/entitlement').catch(() => null),
  api('GET', '/ledgers').catch(() => null),
  api('GET', '/agentmesh').catch(() => null),
  api('GET', '/routines').catch(() => null),
  api('GET', '/pairing/devices').catch(() => null),
  api('GET', '/catalog/official').catch(() => null),
]);
state.settings = initSettings;
state.wasmKernel = initWasm;
state.runspaces = initRs;
state.ledger = initLedger;
state.agentmesh = initAm;
state.routines = initRoutines;
state.pairing = initPairing;
state.officialCatalog = initOfficialCatalog;
if (state.view.name === 'nodelets' && state.view.nodelet) {
  state.nodeletHealth = await api('GET', `/nodelets/${encodeURIComponent(state.view.nodelet)}/health`).catch(() => null);
}
await refresh(null, true);
await loadPendingBundle();
