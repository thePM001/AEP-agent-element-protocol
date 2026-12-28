// NLA Baseplate interactive Security and System Health command views.
// Every action binds directly to live Base Node REST endpoints.

export function buildSecurityView(ctx) {
  const { h, btn, kpiCard, numOut, aepTag, act, api, go, state, pickKeyFile, refreshAll, smallToggle, formatKeyId, notice, t } = ctx;
  const bn = state.canvas?.base_node || {};
  const bnCfg = state.canvas?.basenode_settings || {};
  const walls = Array.isArray(bn.walls) ? bn.walls : [];
  const enabledWalls = walls.filter((w) => w.enabled);
  const pausedWalls = walls.filter((w) => !w.enabled);
  const wasmOn = Boolean(state.wasmKernel?.enabled ?? bnCfg.wasm_kernel_enabled);
  const allowUnsigned = Boolean(bnCfg.allow_unsigned_dev);
  const meshMode = String(bnCfg.potomitan_mesh || 'internet');
  const trusted = Array.isArray(state.settings?.trusted) ? state.settings.trusted : [];
  const requests = Array.isArray(state.requests) ? state.requests : [];

  const updateBnCfg = (patch, label) => {
    const next = {
      pulse_ms: bnCfg.pulse_ms || bn.pulse_ms || 1000,
      potomitan_mesh: bnCfg.potomitan_mesh || 'internet',
      allow_unsigned_dev: Boolean(bnCfg.allow_unsigned_dev),
      model_connected: Boolean(bnCfg.model_connected),
      model_provider: bnCfg.model_provider || '',
      model_name: bnCfg.model_name || '',
      model_endpoint: bnCfg.model_endpoint || '',
      wasm_kernel_enabled: Boolean(bnCfg.wasm_kernel_enabled),
      wasm_components_dir: bnCfg.wasm_components_dir || '',
      wasm_extensions_dir: bnCfg.wasm_extensions_dir || '',
      wasm_fuel_limit: bnCfg.wasm_fuel_limit || 1000000,
      wasm_memory_mb: bnCfg.wasm_memory_mb || 64,
      ...patch,
    };
    act(async () => {
      await api('PUT', '/settings/basenode', next);
      if (notice) notice(`${label} updated.`, 'success');
    }, 'toggle_on');
  };

  const meshModes = ['internet', 'private', 'local'];
  const nextMeshMode = () => {
    const idx = meshModes.indexOf(meshMode);
    return meshModes[(idx + 1) % meshModes.length];
  };

  const runtimePanel = aepTag(h(
    'div',
    'nl-panel',
    h('div', 'nl-panel-head', h('span', 'nl-panel-title', 'RUNTIME SECURITY CONTROLS')),
    h(
      'div',
      'nl-panel-body',
      h(
        'div',
        's-row',
        h('span', 's-label', 'WASM Kernel Sandbox'),
        smallToggle(wasmOn, () => updateBnCfg({ wasm_kernel_enabled: !wasmOn }, 'WASM Kernel')),
      ),
      h(
        'div',
        's-row',
        h('span', 's-label', 'Allow Unsigned Dev Bundles'),
        smallToggle(allowUnsigned, () => updateBnCfg({ allow_unsigned_dev: !allowUnsigned }, 'Unsigned Dev')),
      ),
      h(
        'div',
        's-row',
        h('span', 's-label', 'Network Policy'),
        btn(meshMode.toUpperCase(), 'line sm', () => updateBnCfg({ potomitan_mesh: nextMeshMode() }, 'Network Policy'), 'public'),
      ),
    ),
  ), 'BP-SC-00002');

  const keysPanel = h(
    'div',
    'nl-panel',
    h(
      'div',
      'nl-panel-head',
      h('span', 'nl-panel-title', `TRUSTED PUBLISHER KEYS (${trusted.length})`),
      btn('Import .pub Key', 'y sm', () => pickKeyFile(), 'key'),
    ),
  );
  if (!trusted.length) {
    keysPanel.append(
      h('div', 'nl-empty', h('div', 'nl-empty-title', 'No publisher keys trusted'), h('div', 'nl-empty-copy', 'Import an ML-DSA-65 .pub key so signed applications and Base Nodelets pass admission.')),
    );
  } else {
    const body = h('div', 'nl-panel-body');
    for (const k of trusted) {
      const idText = formatKeyId ? formatKeyId(k) : (typeof k === 'string' ? k : (k?.key_id || k?.id || JSON.stringify(k)));
      body.append(h('div', 'nl-grant-row', h('div', 'nl-grant-copy', h('span', 'nl-grant-title', 'ML-DSA-65 Key'), numOut(idText))));
    }
    keysPanel.append(body);
  }

  const wallActs = [
    btn('Add Validation Wall', 'y sm', () => { state.showAddWallInline = true; go({ name: 'base_node' }); }, 'add_moderator'),
    btn('Open Validation Walls', 'line sm', () => go({ name: 'policies' }), 'shield'),
  ];
  if (pausedWalls.length) {
    wallActs.unshift(btn(`Enable All Paused (${pausedWalls.length})`, 'line sm', () => act(async () => {
      for (const w of pausedWalls) {
        await api('PUT', `/walls/${w.id}`, { enabled: true });
      }
    }, 'toggle_on'), 'play_arrow'));
  }

  const wallsPanel = h(
    'div',
    'nl-panel',
    h('div', 'nl-panel-head', h('span', 'nl-panel-title', `VALIDATION WALL ENFORCEMENT (${enabledWalls.length} / ${walls.length})`), h('div', 'bp-head-acts', ...wallActs)),
    h(
      'div',
      'nl-panel-body',
      h(
        'div',
        'nl-grant-row',
        h(
          'div',
          'nl-grant-copy',
          h('span', 'nl-grant-title', pausedWalls.length ? `${pausedWalls.length} paused boundaries require review` : 'All Validation Walls actively enforcing'),
          h('span', 'nl-grant-code', `${bn.admitted ?? 0} admitted - ${bn.denied ?? 0} denied - DENY on miss active`),
        ),
        btn('Open Base Node', 'line sm', () => go({ name: 'base_node' }), 'edit'),
      ),
    ),
  );

  const reqPanel = h(
    'div',
    'nl-panel',
    h('div', 'nl-panel-head', h('span', 'nl-panel-title', `PENDING CAPABILITY REQUESTS (${requests.length})`)),
  );
  if (!requests.length) {
    reqPanel.append(h('div', 'nl-empty', h('div', 'nl-empty-title', 'Queue clear'), h('div', 'nl-empty-copy', 'No applications or Base Nodelets have pending permission requests.')));
  } else {
    for (const r of requests) {
      reqPanel.append(
        h(
          'div',
          'nl-req-row',
          h('div', 'nl-row-copy', h('div', 'nl-row-name', `${r.app} ${t('wants')} ${r.label}`), h('div', 'nl-grant-code', r.item)),
          h(
            'div',
            'bp-head-acts',
            btn(t('deny'), 'line sm', () => act(() => api('POST', `/requests/${r.id}/deny`))),
            btn(t('allow'), 'solid sm', () => act(() => api('POST', `/requests/${r.id}/allow`))),
          ),
        ),
      );
    }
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
          h('h1', 'bp-title', 'SECURITY'),
          h('div', 'bp-sub', 'Live WASM kernel controls, publisher key trust, capability request approvals and Validation Wall enforcement.'),
        ),
        h(
          'div',
          'bp-head-acts',
          btn('Refresh', 'line sm', () => refreshAll(), 'refresh'),
          btn('Agent Profiles', 'line sm', () => go({ name: 'agent_platform', tab: 'profiles' }), 'hub'),
          btn('System Health', 'line sm', () => go({ name: 'health' }), 'monitoring'),
        ),
      ),
      h(
        'div',
        'nl-kpi-grid cols-4',
        kpiCard('WASM KERNEL', h('span', wasmOn ? 'nl-kpi-text ok' : 'nl-kpi-text', wasmOn ? 'ENABLED' : 'NATIVE'), 'SANDBOX'),
        kpiCard('TRUSTED KEYS', numOut(String(trusted.length)), 'ML-DSA-65'),
        kpiCard('VALIDATION WALLS', numOut(`${enabledWalls.length} / ${walls.length || 15}`), pausedWalls.length ? `${pausedWalls.length} PAUSED` : 'ENFORCING'),
        kpiCard('PENDING GRANTS', numOut(String(requests.length)), requests.length ? 'AWAITING ACTION' : 'CLEAR'),
      ),
      runtimePanel,
      keysPanel,
      wallsPanel,
      reqPanel,
    ),
    'BP-SC-00001',
  );
}

export function buildHealthView(ctx) {
  const { h, btn, kpiCard, numOut, aepTag, act, api, go, state, refreshAll, moodLabel, applyAmbientBody, recordAction, notice, t } = ctx;
  const c = state.canvas || {};
  const live = c.live_bridge || {};
  const bn = c.base_node || {};
  const amb = c.ambient || {};
  const mood = amb.mood || 'nominal';
  const walls = Array.isArray(bn.walls) ? bn.walls : [];
  const enabledWalls = walls.filter((w) => w.enabled).length;
  const workspaces = (c.workspaces || []).filter((w) => !w.app_name);
  const appsOnly = (state.apps || []).filter((a) => !a.nodelet);
  const appsRunning = appsOnly.filter((a) => a.state === 'running').length;
  const nodeletsOnly = (state.apps || []).filter((a) => Boolean(a.nodelet));
  const nlRunning = nodeletsOnly.filter((a) => a.state === 'running').length;
  const ledgerBooks = Array.isArray(state.ledger?.ledgers) ? state.ledger.ledgers : [];
  const evBook = ledgerBooks.find((b) => b.id === 'evidence-primary') || ledgerBooks[0];
  const recentEntries = Array.isArray(evBook?.entries) ? evBook.entries.slice(-8).reverse() : [];
  const gwPrimaryId = state.gateway?.primary_provider_id || '';

  const triggerMood = (mode) => {
    const prevMood = mood;
    act(async () => {
      const updated = await api('POST', '/canvas/mood', { mode });
      if (updated && updated.ambient) { state.canvas = updated; applyAmbientBody(); }
      recordAction({
        label: `Ambient mood -> ${mode}`,
        undo: async () => { const u = await api('POST', '/canvas/mood', { mode: prevMood }); if (u && u.ambient) { state.canvas = u; applyAmbientBody(); } },
        redo: async () => { const u = await api('POST', '/canvas/mood', { mode }); if (u && u.ambient) { state.canvas = u; applyAmbientBody(); } },
      });
    }, 'none');
  };

  const subsystemPanel = aepTag(h(
    'div',
    'nl-panel',
    h(
      'div',
      'nl-panel-head',
      h('span', 'nl-panel-title', 'SUBSYSTEM DIAGNOSTICS'),
      h(
        'div',
        'bp-head-acts',
        btn('Verify All Workspaces', 'y sm', () => act(async () => {
          for (const ws of workspaces) {
            await api('POST', `/workspaces/${ws.id}/verify`);
          }
        }, 'success'), 'verified'),
        btn('Refresh All', 'line sm', () => refreshAll(), 'refresh'),
      ),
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
          h('span', 'nl-grant-title', 'Base Node Bridge'),
          h(
            'span',
            'nl-grant-code',
            live.ebn_connected
              ? `Live AEP bridge connected (${live.endpoint || '127.0.0.1:7800'})`
              : `Running in local standalone mode (${live.endpoint || 'http://127.0.0.1:7800'})`,
          ),
        ),
        btn(live.ebn_connected ? 'Manage AEP Bridge' : 'Connect AEP System', live.ebn_connected ? 'line sm' : 'y sm', () => go({ name: 'base_node' }), 'hub'),
      ),
      h(
        'div',
        'nl-grant-row',
        h('div', 'nl-grant-copy', h('span', 'nl-grant-title', 'Model Gateway'), h('span', 'nl-grant-code', bn.model_connected ? `Active model: ${bn.model_name}` : 'No primary model connected')),
        h(
          'div',
          'bp-head-acts',
          btn('Test Gateway', 'line sm', () => {
            if (!gwPrimaryId) { go({ name: 'gateway' }); return; }
            act(async () => {
              const res = await api('POST', '/gateway/test', { provider_id: gwPrimaryId });
              if (notice) notice(res?.ok ? `Gateway OK (${res.latency_ms ?? 0} ms).` : (res?.detail || 'Gateway test failed.'), res?.ok ? 'success' : 'deny');
            }, 'none');
          }, 'bolt'),
          btn('Open', 'line sm', () => go({ name: 'gateway' }), 'edit'),
        ),
      ),
      h(
        'div',
        'nl-grant-row',
        h('div', 'nl-grant-copy', h('span', 'nl-grant-title', 'Validation Walls'), h('span', 'nl-grant-code', `${enabledWalls} / ${walls.length || 15} active - ${bn.admitted ?? 0} admitted - ${bn.denied ?? 0} denied`)),
        btn('Open', 'line sm', () => go({ name: 'policies' }), 'shield'),
      ),
      h(
        'div',
        'nl-grant-row',
        h('div', 'nl-grant-copy', h('span', 'nl-grant-title', 'Applications'), h('span', 'nl-grant-code', `${appsRunning} running / ${appsOnly.length} installed standalone applications`)),
        btn('Open', 'line sm', () => go({ name: 'home' }), 'deployed_code'),
      ),
      h(
        'div',
        'nl-grant-row',
        h('div', 'nl-grant-copy', h('span', 'nl-grant-title', 'Base Nodelets'), h('span', 'nl-grant-code', `${nlRunning} running / ${nodeletsOnly.length} mounted nodelets`)),
        btn('Open', 'line sm', () => go({ name: 'nodelets' }), 'nodelet'),
      ),
    ),
  ), 'BP-HL-00003');

  for (const ws of workspaces) {
    subsystemPanel.querySelector('.nl-panel-body').append(
      h(
        'div',
        'nl-grant-row',
        h('div', 'nl-grant-copy', h('span', 'nl-grant-title', `Workspace: ${ws.name}`), h('span', 'nl-grant-code', `EDE ${String(ws.ede_state || 'ready').toUpperCase()} - ${ws.tests_passed ?? 0} checks passed`)),
        h(
          'div',
          'bp-head-acts',
          btn('Verify', 'y sm', () => act(() => api('POST', `/workspaces/${ws.id}/verify`), 'success'), 'verified'),
          btn('Open', 'line sm', () => go({ name: 'workspace', wsId: ws.id }), 'account_tree'),
        ),
      ),
    );
  }

  const moodPanel = h(
    'div',
    'nl-panel',
    h('div', 'nl-panel-head', h('span', 'nl-panel-title', 'AMBIENT ALERT & STRESS CONTROLS')),
    h(
      'div',
      'nl-panel-body',
      h(
        'div',
        'bp-head-acts',
        btn('Nominal', mood === 'nominal' ? 'y sm' : 'line sm', () => triggerMood('nominal')),
        btn('Warning', mood === 'warning' ? 'y sm' : 'line sm', () => triggerMood('warning')),
        btn('Critical', mood === 'critical' ? 'red sm' : 'line sm', () => triggerMood('critical')),
        btn('Verified Green', mood === 'ci_green' ? 'y sm' : 'line sm', () => triggerMood('ci_green')),
        btn('Record Test Denial', 'line sm', () => act(() => api('POST', '/canvas/invalidations', { count: 1 })), 'block'),
        btn('Signal CI Green', 'line sm', () => act(() => api('POST', '/canvas/ci-green', {})), 'check'),
      ),
    ),
  );

  const auditPanel = h(
    'div',
    'nl-panel',
    h(
      'div',
      'nl-panel-head',
      h('span', 'nl-panel-title', `RECENT AUDIT EVENTS (${recentEntries.length})`),
      btn('Open Evidence Ledger', 'line sm', () => go({ name: 'evidence_ledger' }), 'verified_user'),
    ),
  );
  if (!recentEntries.length) {
    auditPanel.append(h('div', 'nl-empty', h('div', 'nl-empty-title', 'No recent audit events loaded'), h('div', 'nl-empty-copy', 'Click Refresh All or open Evidence Ledger to pull the latest ledger entries.')));
  } else {
    for (const e of recentEntries) {
      const deny = String(e.verdict || '').toUpperCase().includes('DENY');
      auditPanel.append(
        h(
          'div',
          'ap-log-row',
          h(
            'div',
            'ap-log-head',
            h('span', deny ? 'verdict-chip deny' : 'verdict-chip', e.verdict || 'ADMIT'),
            h('span', 'nl-chip', e.source || 'BASE NODE'),
            e.action ? h('span', 'nl-chip accent', e.action) : null,
          ),
          h('div', 'ap-log-text', e.detail || e.message || ''),
        ),
      );
    }
  }

  const fmtUptime = (secs) => {
    const s = Math.max(0, Math.floor(Number(secs) || 0));
    const d = Math.floor(s / 86400);
    const hr = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (d > 0) return `${d}d ${hr}h ${m}m`;
    if (hr > 0) return `${hr}h ${m}m`;
    return `${m}m`;
  };

  const fmtMem = (mb) => {
    const v = Number(mb) || 0;
    return v >= 1024 ? `${(v / 1024).toFixed(1)} GB` : `${Math.round(v)} MB`;
  };

  const meterSvg = (pct) => {
    const clamped = Math.max(0, Math.min(100, Number(pct) || 0));
    const fillColor = clamped >= 90 ? '#FF4D4D' : (clamped >= 70 ? '#FFA63D' : '#F8E56D');
    const NS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', '0 0 120 8');
    svg.setAttribute('preserveAspectRatio', 'none');
    svg.setAttribute('class', 'res-bar-svg');
    svg.setAttribute('aria-hidden', 'true');
    const track = document.createElementNS(NS, 'rect');
    track.setAttribute('x', '0');
    track.setAttribute('y', '0');
    track.setAttribute('width', '120');
    track.setAttribute('height', '8');
    track.setAttribute('fill', 'rgba(248,229,109,0.14)');
    const bar = document.createElementNS(NS, 'rect');
    bar.setAttribute('x', '0');
    bar.setAttribute('y', '0');
    bar.setAttribute('width', String(((clamped / 100) * 120).toFixed(1)));
    bar.setAttribute('height', '8');
    bar.setAttribute('fill', fillColor);
    svg.append(track, bar);
    return svg;
  };

  const res = c.host_resources || null;
  const resourcesPanel = aepTag(h(
    'div',
    'nl-panel',
    h(
      'div',
      'nl-panel-head',
      h('span', 'nl-panel-title', 'LOCAL SYSTEM RESOURCES'),
      res?.hostname ? h('span', 'nl-chip', String(res.hostname).toUpperCase()) : null,
    ),
  ), 'BP-HL-00002');
  if (!res) {
    resourcesPanel.append(
      h('div', 'nl-empty', h('div', 'nl-empty-title', 'Waiting for host metrics'), h('div', 'nl-empty-copy', 'Click Refresh All to read live CPU, memory, disk and process telemetry from this host.')),
    );
  } else {
    const disks = Array.isArray(res.disks) ? res.disks : [];
    const rootDisk = disks[0] || { mount: '/', used_gb: 0, total_gb: 0, avail_gb: 0, used_pct: 0 };
    const card = (label, primaryVal, subText, pct) => h(
      'div',
      'res-card',
      h('div', 'res-card-head', h('span', 'res-label', label), numOut(`${(Number(pct) || 0).toFixed(1)}%`)),
      h('div', 'res-val', primaryVal),
      meterSvg(pct),
      h('div', 'res-sub', subText),
    );
    const swapSub = (Number(res.swap_total_mb) || 0) > 0
      ? `${fmtMem(res.swap_used_mb)} used of ${fmtMem(res.swap_total_mb)}`
      : 'No swap configured';
    const metaItems = [
      ['LOAD (1 / 5 / 15 MIN)', `${Number(res.load_1m || 0).toFixed(2)} / ${Number(res.load_5m || 0).toFixed(2)} / ${Number(res.load_15m || 0).toFixed(2)}`],
      ['CPU CORES', String(res.cpu_cores ?? 1)],
      ['HOST UPTIME', fmtUptime(res.uptime_secs)],
      ['BASEPLATE RSS', `${Number(res.proc_rss_mb || 0).toFixed(1)} MB`],
      ['PROCESS THREADS', String(res.proc_threads ?? 0)],
      ['OPEN FILE DESCRIPTORS', String(res.proc_open_fds ?? 0)],
    ];
    for (const d of disks.slice(1)) {
      metaItems.push([`DISK (${d.mount})`, `${d.used_gb} / ${d.total_gb} GB (${d.used_pct}%)`]);
    }
    resourcesPanel.append(
      h(
        'div',
        'nl-panel-body',
        h(
          'div',
          'res-grid',
          card('CPU USAGE', `${Number(res.cpu_pct || 0).toFixed(1)}%`, `${res.cpu_cores ?? 1} cores - load ${Number(res.load_1m || 0).toFixed(2)}`, res.cpu_pct),
          card('MEMORY (RAM)', `${fmtMem(res.mem_used_mb)}`, `of ${fmtMem(res.mem_total_mb)} (${fmtMem(res.mem_avail_mb)} free)`, res.mem_pct),
          card(`DISK (${rootDisk.mount})`, `${rootDisk.used_gb} GB`, `of ${rootDisk.total_gb} GB (${rootDisk.avail_gb} GB free)`, rootDisk.used_pct),
          card('SWAP', `${fmtMem(res.swap_used_mb)}`, swapSub, res.swap_pct),
        ),
        h(
          'div',
          'res-meta-grid',
          ...metaItems.map(([k, v]) => h('div', 'res-meta-item', h('span', 'res-meta-key', k), h('span', 'res-meta-val', v))),
        ),
      ),
    );
  }

  return aepTag(
    h(
      'div',
      'bp-page',
      h(
        'div',
        'nl-head-row',
        h('div', 'bp-head-copy', h('h1', 'bp-title', t('system_health').toUpperCase()), h('div', 'bp-sub', 'Live local host resources, subsystem diagnostics, workspace verification, gateway tests and recent audit events.')),
        h('div', 'bp-head-acts', btn('Refresh All', 'y sm', () => refreshAll(), 'refresh'), btn('Security', 'line sm', () => go({ name: 'security' }), 'shield')),
      ),
      resourcesPanel,
      h(
        'div',
        'nl-kpi-grid cols-4',
        kpiCard('BASE NODE', h('span', 'nl-kpi-text', live.ebn_connected ? t('connected').toUpperCase() : 'LOCAL MODE'), 'LIVE BRIDGE'),
        kpiCard('AMBIENT STATE', h('span', 'nl-kpi-text ok', moodLabel(mood)), 'ACTIVE MOOD'),
        kpiCard('RECENT DENIALS', numOut(String(amb.rolling_invalidations_60s ?? 0)), 'LAST 60 S'),
        kpiCard('WORKSPACES', numOut(String(workspaces.length)), 'TRACKED'),
      ),
      subsystemPanel,
      moodPanel,
      auditPanel,
    ),
    'BP-HL-00001',
  );
}

// NLA Baseplate scalable Workspaces directory view.
// Designed for O(1) left-rail density plus fast search, filter, sort and pagination at 100-1000+ workspaces.

const PINNED_KEY = 'baseplate_pinned_ws_v1';
const MAX_PINNED = 3;

export function loadPinnedWorkspaces() {
  try {
    const raw = window.localStorage?.getItem(PINNED_KEY);
    if (!raw) return [];
    const arr = JSON.parse(raw);
    return Array.isArray(arr) ? arr.filter((x) => typeof x === 'string').slice(0, MAX_PINNED) : [];
  } catch (_) {
    return [];
  }
}

export function savePinnedWorkspaces(ids) {
  try {
    const uniq = Array.from(new Set((ids || []).filter((x) => typeof x === 'string'))).slice(0, MAX_PINNED);
    window.localStorage?.setItem(PINNED_KEY, JSON.stringify(uniq));
    return uniq;
  } catch (_) {
    return [];
  }
}

export function togglePinnedWorkspace(id, notice) {
  const cur = loadPinnedWorkspaces();
  if (cur.includes(id)) {
    const next = cur.filter((x) => x !== id);
    savePinnedWorkspaces(next);
    if (notice) notice('Workspace unpinned from sidebar.', 'success');
    return next;
  }
  if (cur.length >= MAX_PINNED) {
    const next = [...cur.slice(1), id];
    savePinnedWorkspaces(next);
    if (notice) notice(`Pinned to sidebar (max ${MAX_PINNED}; oldest replaced).`, 'success');
    return next;
  }
  const next = [...cur, id];
  savePinnedWorkspaces(next);
  if (notice) notice('Workspace pinned to sidebar.', 'success');
  return next;
}

function normState(ws) {
  const st = String(ws.ede_state || 'ready').toLowerCase();
  if (st.includes('verified')) return 'verified';
  if (st.includes('scan') || st.includes('active') || st.includes('run')) return 'active';
  if (st.includes('hold') || st.includes('wait')) return 'hold';
  return 'ready';
}

export function buildWorkspacesDirectoryView(ctx) {
  const {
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
  } = ctx;

  const allWs = (state.canvas?.workspaces || []).filter((w) => !w.app_name);
  const pinnedIds = loadPinnedWorkspaces().filter((id) => allWs.some((w) => w.id === id));
  const pinnedSet = new Set(pinnedIds);

  if (!state.wsDir) {
    state.wsDir = {
      query: '',
      lane: 'all',
      status: 'all',
      sort: 'name_asc',
      viewMode: 'table',
      pageSize: 25,
      page: 1,
    };
  }
  const dir = state.wsDir;

  const lanes = Array.from(new Set(allWs.map((w) => String(w.lane || 'development').toLowerCase()))).sort();
  const activeCount = allWs.filter((w) => normState(w) === 'active' || normState(w) === 'verified').length;
  const verifiedCount = allWs.filter((w) => normState(w) === 'verified').length;

  const removeWs = (ws) => confirmActionModal({
    title: `Remove workspace ${ws.name}?`,
    detail: 'This deletes the workspace pipeline definition from this Base Node.',
    confirmLabel: t('remove'),
    onConfirm: () => act(async () => {
      await api('DELETE', `/workspaces/${encodeURIComponent(ws.id)}`);
      const nextPins = loadPinnedWorkspaces().filter((id) => id !== ws.id);
      savePinnedWorkspaces(nextPins);
      if (state.selectedWorkspaceId === ws.id) {
        state.selectedWorkspaceId = null;
      }
    }, 'deny'),
  });

  const filterAndSort = () => {
    const q = String(dir.query || '').trim().toLowerCase();
    const out = allWs.filter((ws) => {
      if (dir.lane !== 'all' && String(ws.lane || 'development').toLowerCase() !== dir.lane) return false;
      const ns = normState(ws);
      if (dir.status === 'pinned' && !pinnedSet.has(ws.id)) return false;
      if (dir.status !== 'all' && dir.status !== 'pinned' && ns !== dir.status) return false;
      if (!q) return true;
      return String(ws.name || '').toLowerCase().includes(q)
        || String(ws.id || '').toLowerCase().includes(q)
        || String(ws.lane || '').toLowerCase().includes(q)
        || String(ws.ede_state || '').toLowerCase().includes(q);
    });
    out.sort((a, b) => {
      if (dir.sort === 'name_desc') return String(b.name || '').localeCompare(String(a.name || ''));
      if (dir.sort === 'checks_desc') return (Number(b.tests_passed) || 0) - (Number(a.tests_passed) || 0);
      if (dir.sort === 'lane') return String(a.lane || '').localeCompare(String(b.lane || '')) || String(a.name || '').localeCompare(String(b.name || ''));
      if (dir.sort === 'status') return normState(a).localeCompare(normState(b)) || String(a.name || '').localeCompare(String(b.name || ''));
      return String(a.name || '').localeCompare(String(b.name || ''));
    });
    return out;
  };

  const listHost = h('div', 'ws-dir-results');
  const pagerTop = h('div', 'ws-dir-pager');
  const pagerBottom = h('div', 'ws-dir-pager');

  const buildPager = (total, pageCount, startIdx, endIdx) => {
    const wrap = document.createDocumentFragment();
    const rangeText = total
      ? `Showing ${startIdx + 1} - ${endIdx} of ${total} workspaces`
      : 'Showing 0 workspaces';
    const prevBtn = btn('Prev', 'line sm', () => {
      if (dir.page > 1) { dir.page -= 1; renderResults(); }
    }, 'arrow_back');
    prevBtn.disabled = dir.page <= 1;
    const nextBtn = btn('Next', 'line sm', () => {
      if (dir.page < pageCount) { dir.page += 1; renderResults(); }
    }, 'arrow_forward');
    nextBtn.disabled = dir.page >= pageCount;
    wrap.append(
      h('span', 'ws-dir-range', rangeText),
      h(
        'div',
        'ws-dir-pager-acts',
        prevBtn,
        h('span', 'ws-dir-page-ind', `Page ${total ? dir.page : 0} / ${total ? pageCount : 0}`),
        nextBtn,
      ),
    );
    return wrap;
  };

  const makeRowActions = (ws) => {
    const isPin = pinnedSet.has(ws.id);
    const pinBtn = h('button', isPin ? 'ws-pin-btn active' : 'ws-pin-btn', isPin ? 'PINNED' : 'PIN');
    pinBtn.type = 'button';
    pinBtn.setAttribute('title', isPin ? 'Unpin from left rail' : `Pin to left rail (max ${MAX_PINNED})`);
    on(pinBtn, 'click', (e) => {
      e.stopPropagation();
      togglePinnedWorkspace(ws.id, notice);
      render();
    });
    return h(
      'div',
      'ws-dir-row-acts',
      pinBtn,
      btn('Open', 'line sm', (e) => { e.stopPropagation(); go({ name: 'ws_focus', wsId: ws.id }); }),
      btn('Canvas', 'line sm', (e) => { e.stopPropagation(); enterWorkspaceCanvas(ws.id); }),
      btn('Verify', 'line sm', (e) => { e.stopPropagation(); act(() => api('POST', `/workspaces/${encodeURIComponent(ws.id)}/verify`), 'success'); }),
      btn(t('remove'), 'red sm', (e) => { e.stopPropagation(); removeWs(ws); }),
    );
  };

  const renderResults = () => {
    const filtered = filterAndSort();
    const total = filtered.length;
    const size = Math.max(10, Number(dir.pageSize) || 25);
    const pageCount = Math.max(1, Math.ceil(total / size));
    if (dir.page > pageCount) dir.page = pageCount;
    if (dir.page < 1) dir.page = 1;
    const startIdx = (dir.page - 1) * size;
    const endIdx = Math.min(total, startIdx + size);
    const pageItems = filtered.slice(startIdx, endIdx);

    pagerTop.replaceChildren(buildPager(total, pageCount, startIdx, endIdx));
    pagerBottom.replaceChildren(buildPager(total, pageCount, startIdx, endIdx));

    if (!total) {
      listHost.replaceChildren(
        h(
          'div',
          'nl-empty',
          h('div', 'nl-empty-title', 'No matching workspaces'),
          h('div', 'nl-empty-copy', 'Adjust your search query or filters or create a new workspace.'),
        ),
      );
      return;
    }

    if (dir.viewMode === 'grid') {
      const grid = h('div', 'ws-dir-grid');
      for (const ws of pageItems) {
        const ns = normState(ws);
        const card = h(
          'div',
          'ws-dir-card',
          h(
            'div',
            'ws-dir-card-head',
            h('span', 'ws-dir-name', titleCaseWs(ws.name)),
            h('span', ns === 'verified' ? 'nl-chip ok' : 'nl-chip', String(ws.ede_state || 'ready').toUpperCase()),
          ),
          h(
            'div',
            'ws-dir-card-meta',
            h('span', 'nl-chip', String(ws.lane || 'development').toUpperCase()),
            h('span', 'ws-dir-id', ws.id),
            h('span', 'ws-dir-checks', `${ws.tests_passed ?? 0} checks`),
          ),
          makeRowActions(ws),
        );
        on(card, 'click', () => go({ name: 'ws_focus', wsId: ws.id }));
        on(card, 'contextmenu', (e) => openWorkspaceContextMenu(e, ws, `ws:${ws.id}`, `WORKSPACE: ${ws.name}`));
        grid.append(card);
      }
      listHost.replaceChildren(grid);
      return;
    }

    const table = h('div', 'ws-dir-table');
    table.append(
      h(
        'div',
        'ws-dir-row ws-dir-head',
        h('span', null, 'WORKSPACE'),
        h('span', null, 'LANE'),
        h('span', null, 'EDE STATE'),
        h('span', null, 'CHECKS'),
        h('span', 'ws-dir-acts-head', 'ACTIONS'),
      ),
    );
    for (const ws of pageItems) {
      const ns = normState(ws);
      const row = h(
        'div',
        'ws-dir-row',
        h(
          'div',
          'ws-dir-cell-name',
          h('span', 'ws-dir-name', titleCaseWs(ws.name)),
          h('span', 'ws-dir-id', ws.id),
        ),
        h('span', 'nl-chip', String(ws.lane || 'development').toUpperCase()),
        h('span', ns === 'verified' ? 'nl-chip ok' : 'nl-chip', String(ws.ede_state || 'ready').toUpperCase()),
        numOut(String(ws.tests_passed ?? 0)),
        makeRowActions(ws),
      );
      on(row, 'click', () => enterWorkspaceView(ws.id));
      on(row, 'contextmenu', (e) => openWorkspaceContextMenu(e, ws, `ws:${ws.id}`, `WORKSPACE: ${ws.name}`));
      table.append(row);
    }
    listHost.replaceChildren(table);
  };

  const searchInput = h('input', 'ws-dir-search');
  searchInput.type = 'text';
  searchInput.value = dir.query || '';
  searchInput.placeholder = 'Search by name, ID, lane or state...';
  searchInput.setAttribute('aria-label', 'Search workspaces');
  on(searchInput, 'input', () => {
    dir.query = searchInput.value;
    dir.page = 1;
    renderResults();
  });

  const makeSelect = (value, opts, ariaLabel, onChange) => {
    const sel = h('select', 'ws-dir-select');
    sel.setAttribute('aria-label', ariaLabel);
    for (const [val, label] of opts) {
      const opt = h('option', null, label);
      opt.value = val;
      if (String(val) === String(value)) opt.selected = true;
      sel.append(opt);
    }
    on(sel, 'change', () => onChange(sel.value));
    return sel;
  };

  const laneSel = makeSelect(
    dir.lane,
    [['all', 'All lanes'], ...lanes.map((l) => [l, l.toUpperCase()])],
    'Filter by lane',
    (v) => { dir.lane = v; dir.page = 1; renderResults(); },
  );
  const statusSel = makeSelect(
    dir.status,
    [
      ['all', 'All states'],
      ['verified', 'Verified'],
      ['active', 'Active'],
      ['hold', 'Stage Hold'],
      ['ready', 'Ready'],
      ['pinned', `Pinned (${pinnedIds.length})`],
    ],
    'Filter by status',
    (v) => { dir.status = v; dir.page = 1; renderResults(); },
  );
  const sortSel = makeSelect(
    dir.sort,
    [
      ['name_asc', 'Sort: Name A-Z'],
      ['name_desc', 'Sort: Name Z-A'],
      ['checks_desc', 'Sort: Checks Passed'],
      ['lane', 'Sort: Lane'],
      ['status', 'Sort: Status'],
    ],
    'Sort workspaces',
    (v) => { dir.sort = v; dir.page = 1; renderResults(); },
  );
  const sizeSel = makeSelect(
    String(dir.pageSize),
    [['25', '25 / page'], ['50', '50 / page'], ['100', '100 / page']],
    'Page size',
    (v) => { dir.pageSize = Number(v) || 25; dir.page = 1; renderResults(); },
  );

  const tableBtn = btn('Table', dir.viewMode === 'table' ? 'y sm' : 'line sm', () => {
    dir.viewMode = 'table';
    render();
  });
  const gridBtn = btn('Grid', dir.viewMode === 'grid' ? 'y sm' : 'line sm', () => {
    dir.viewMode = 'grid';
    render();
  });

  renderResults();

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
          h('h1', 'bp-title', 'WORKSPACES'),
          h('div', 'bp-sub', 'Scalable directory with instant search, filters, pagination, pinning and removal across all workspaces.'),
        ),
        h(
          'div',
          'bp-head-acts',
          btn('New Workspace', 'y sm', () => { state.panel = { kind: 'add_workspace' }; renderFloating(); }),
          btn('System Canvas', 'line sm', () => go({ name: 'canvas', wsMode: 'all' }), 'account_tree'),
        ),
      ),
      h(
        'div',
        'nl-kpi-grid cols-4',
        kpiCard('TOTAL WORKSPACES', numOut(String(allWs.length)), 'REGISTERED'),
        kpiCard('ACTIVE', numOut(String(activeCount)), 'LIVE OR VERIFIED'),
        kpiCard('VERIFIED', numOut(String(verifiedCount)), 'EDE GREEN'),
        kpiCard('PINNED TO RAIL', numOut(`${pinnedIds.length} / ${MAX_PINNED}`), 'QUICK ACCESS'),
      ),
      h(
        'div',
        'nl-panel',
        h(
          'div',
          'nl-panel-body ws-dir-toolbar',
          searchInput,
          laneSel,
          statusSel,
          sortSel,
          sizeSel,
          h('div', 'ws-dir-view-toggle', tableBtn, gridBtn),
        ),
      ),
      h('div', 'nl-panel', h('div', 'nl-panel-body', pagerTop, listHost, pagerBottom)),
    ),
    'BP-WS-DIR',
  );
}

// ---------------------------------------------------------------- Contextual Help & Always-On Agent Chat

const HELP_TOPICS = {
  canvas: {
    kicker: 'HELP / SYSTEM CANVAS',
    title: 'System Canvas',
    summary: 'Overview map linking Base Node, Validation Walls, Workspaces, COSHELL execution cells and EDE targets.',
    actions: [
      'Click any card to open its focused detail page.',
      'Right-click empty canvas space to add and declare a new connector or output node.',
      'Right-click any workspace, COSHELL or EDE card to open, verify, pin or remove that workspace.',
      'Drag cards to reposition them or click Reset Canvas to restore default layout.',
    ],
    prompt: 'Explain my current System Canvas status',
  },
  workspaces: {
    kicker: 'HELP / WORKSPACES',
    title: 'Workspaces Directory',
    summary: 'Scalable paginated directory built for 100 to 1000 workspaces without crowding the left rail.',
    actions: [
      'Search live by workspace name, ID, lane or EDE state.',
      'Filter by lane or state, sort results and switch between dense Table and Grid views.',
      'Pin up to three daily workspaces into the left rail quick-access slot.',
      'Click Open, Canvas, Verify or Remove on any row, or right-click for the full context menu.',
    ],
    prompt: 'Create a new workspace called staging-check',
  },
  ws_focus: {
    kicker: 'HELP / WORKSPACE FOCUS',
    title: 'Workspace Details',
    summary: 'Focused configuration window for one workspace pipeline, its lane and attached checks.',
    actions: [
      'Rename the workspace or update its lane and model override.',
      'Jump straight into the Workspace Stream or Pipeline Graph.',
      'Run verification checks against this workspace.',
      'Remove the workspace with confirmation when no longer needed.',
    ],
    prompt: 'Verify all workspaces',
  },
  execution_focus: {
    kicker: 'HELP / EXECUTION',
    title: 'COSHELL Execution Cell',
    summary: 'Inspect the governed COSHELL execution cell bound to a workspace.',
    actions: [
      'Check live cell state and passed check counts.',
      'Return to the workspace details or open the full stream.',
    ],
    prompt: 'Check local host resources',
  },
  ede_focus: {
    kicker: 'HELP / EDE',
    title: 'Ephemeral Dev Environment',
    summary: 'Inspect draft scan status, verification checks and outputs for this workspace EDE.',
    actions: [
      'Inspect recent check results and draft state.',
      'Run verification or jump back to the workspace graph.',
    ],
    prompt: 'Show me all my Validation Walls and explain what they protect.',
  },
  workspace: {
    kicker: 'HELP / WORKSPACE STREAM',
    title: 'Workspace Stream & Split View',
    summary: 'Work inside one workspace with stream logs, checkpoints, mounts and pipeline components.',
    actions: [
      'Inspect live stream messages, checkpoints and mounts.',
      'Add EDE pipelines or inspect individual components.',
      'Open a dedicated chat window or remove the workspace.',
    ],
    prompt: 'Show my current System Health metrics and highlight any warnings.',
  },
  component: {
    kicker: 'HELP / COMPONENT',
    title: 'Pipeline Component',
    summary: 'Configure one interior component inside a workspace pipeline.',
    actions: [
      'Toggle enabled state or edit component metadata.',
      'Delete the component or open a component chat.',
    ],
    prompt: 'Summarize my workspaces and tell me which ones need verification.',
  },
  base_node: {
    kicker: 'HELP / BASE NODE',
    title: 'Base Node Focus',
    summary: 'Manage the local Base Node boundary engine and attach or remove Validation Walls.',
    actions: [
      'Click Add Validation Wall to declare a new built-in or AI WASM boundary rule.',
      'Click Remove beside any wall row to delete it (Undo and Redo supported).',
      'Inspect live admitted and denied counters.',
    ],
    prompt: 'Add a validation wall',
  },
  policies: {
    kicker: 'HELP / VALIDATION WALLS',
    title: 'Validation Walls',
    summary: 'Deterministic DENY on miss boundary rules enforced across Base Node requests.',
    actions: [
      'Inspect, toggle, add or remove individual Validation Walls.',
      'Filter walls by state and jump into rule details.',
    ],
    prompt: 'Add a validation wall',
  },
  wall: {
    kicker: 'HELP / WALL DETAIL',
    title: 'Validation Wall Detail',
    summary: 'Configure one boundary rule, its enforcement toggle and engine mode.',
    actions: [
      'Enable, pause or remove this Validation Wall.',
      'Switch between built-in and AI WASM engine settings.',
    ],
    prompt: 'Help me review my Security settings and pending approvals.',
  },
  connector: {
    kicker: 'HELP / INPUT CONNECTOR',
    title: 'Input Connector',
    summary: 'Configure a data or repository source feeding into the Base Node canvas.',
    actions: [
      'Toggle connection state and edit endpoint configuration.',
      'Remove the connector if retired.',
    ],
    prompt: 'Open input sources',
  },
  connectors: {
    kicker: 'HELP / INPUT SOURCES',
    title: 'Input Sources',
    summary: 'Manage connected databases, drives, APIs and MCP endpoints feeding your workspaces.',
    actions: [
      'Click + Add Source to create a database, drive or MCP endpoint connector.',
      'Toggle live connectivity, open any row to configure details or remove retired sources.',
    ],
    prompt: 'Add an input source',
  },
  output: {
    kicker: 'HELP / OUTPUT TARGET',
    title: 'Output Target',
    summary: 'Configure a promotion target, storage sink or external database receiving verified outputs.',
    actions: [
      'Toggle connection state and update target settings.',
      'Remove the target when no longer needed.',
    ],
    prompt: 'Open output targets',
  },
  outputs: {
    kicker: 'HELP / OUTPUT TARGETS',
    title: 'Output Targets',
    summary: 'Manage repositories, drives and external databases receiving promoted outputs.',
    actions: [
      'Click + Add Target to register a repository, drive or database sink.',
      'Toggle live connectivity, open any row to edit target references or remove unused targets.',
    ],
    prompt: 'Add an output target',
  },
  agent_platform: {
    kicker: 'HELP / AGENT PLATFORM',
    title: 'Agent Platform',
    summary: 'Central view for registered agent profiles, active sessions and session logs.',
    actions: [
      'Switch between Profiles, Active Sessions and Session Logs tabs.',
      'Inspect minted agent identities and runtime activity.',
    ],
    prompt: 'Check my Model Gateway configuration and tell me which model is active.',
  },
  detonate: {
    kicker: 'HELP / DETONATE',
    title: 'Detonate',
    summary: 'Ephemeral hermetic code detonation inside decentralized MicroVMs with RAM scratch wiping and dual-signed offline-verifiable receipts.',
    actions: [
      'Inspect the 5-stage RFC 6962 execution audit lifecycle and cryptographic controls.',
      'Review pinned runtime manifests, BlaxelBackend and BeamCloudBackend policies and locked USDC tiers.',
      'Run a structural pre-check on receipt JSON before verifying signatures offline via detonate-verify.',
    ],
    prompt: 'Explain Detonate isolation guarantees',
  },
  agentmesh: {
    kicker: 'HELP / AGENT MESH',
    title: 'Agent Mesh',
    summary: 'Inspect agent mesh links and identities attached to this Base Node.',
    actions: [
      'Refresh live mesh status and jump to Agent Platform tabs.',
    ],
    prompt: 'Open agent platform',
  },
  gateway: {
    kicker: 'HELP / MODEL GATEWAY',
    title: 'Model Gateway',
    summary: 'Connect OpenAI GPT-6, Google Gemini 4 and 3.8 Flash, xAI Grok 4.7, DeepSeek V4, local or custom gateways.',
    actions: [
      'Add a provider, select the primary model and store its API key.',
      'Click Test to verify live provider latency and connectivity.',
      'Toggle streaming, prompt auditing and secret blocking.',
    ],
    prompt: 'Check model gateway status',
  },
  home: {
    kicker: 'HELP / APPLICATIONS',
    title: 'Applications',
    summary: 'Install official verified New Lisbon Agency applications with one click, connect external apps or add signed .nlab bundles.',
    actions: [
      'Click Install on Official NLA Applications - New Lisbon Agency signing key is trusted automatically.',
      'Connect external REST, GraphQL, webhook or MCP applications without any .nlab or .pub files.',
      'Optionally import a third-party .pub key only for custom external .nlab publishers.',
    ],
    prompt: 'Open base nodelets',
  },
  nodelets: {
    kicker: 'HELP / BASE NODELETS',
    title: 'Base Nodelets',
    summary: 'Manage mounted WebAssembly tool nodelets, health probes and capability grants.',
    actions: [
      'Inspect mounted nodelet health, logs and verb counts.',
      'Grant or deny nodelet permissions and import signed .nlab nodelet bundles.',
    ],
    prompt: 'Open applications',
  },
  routines: {
    kicker: 'HELP / ROUTINES',
    title: 'Routines & Skill Quarantine',
    summary: 'Schedule recurring checks and review quarantined skills awaiting operator admission.',
    actions: [
      'Create, toggle or inspect scheduled routines.',
      'Approve or deny queued quarantine items.',
    ],
    prompt: 'Show me all my Validation Walls and explain what they protect.',
  },
  evidence_ledger: {
    kicker: 'HELP / EVIDENCE LEDGER',
    title: 'Evidence Ledger',
    summary: 'Audit admitted and denied enforcement records captured by the Base Node.',
    actions: [
      'Filter ledger entries by verdict (ADMIT or DENY).',
      'Inspect detailed audit notes and switch ledger books.',
    ],
    prompt: 'Open intent ledger',
  },
  intent_ledger: {
    kicker: 'HELP / INTENT LEDGER',
    title: 'Intent Ledger',
    summary: 'Review declared operator and agent intents recorded before execution.',
    actions: [
      'Filter recorded intent entries and inspect provenance.',
      'Switch between primary and custom ledger books.',
    ],
    prompt: 'Open evidence ledger',
  },
  security: {
    kicker: 'HELP / SECURITY',
    title: 'Security Console',
    summary: 'Control WASM kernel sandboxing, unsigned bundle policy, network isolation, publisher keys and pending grants.',
    actions: [
      'Toggle WASM Kernel Sandbox and Allow Unsigned Dev Bundles.',
      'Cycle Network Policy between INTERNET, PRIVATE and LOCAL.',
      'Verify built-in New Lisbon Agency publisher trust, optionally add third-party .pub keys and enable paused Validation Walls.',
      'Allow or deny pending capability requests.',
    ],
    prompt: 'Check local host resources',
  },
  health: {
    kicker: 'HELP / SYSTEM HEALTH',
    title: 'System Health',
    summary: 'Monitor live local CPU, RAM, disk, swap, load, uptime and Baseplate process metrics plus subsystem diagnostics.',
    actions: [
      'Inspect real-time local host resource cards and vector utilization meters.',
      'Test the primary Model Gateway and verify individual or all workspaces.',
      'Switch ambient alert modes and record test denials or green signals.',
      'Review recent Evidence Ledger events and click Refresh All anytime.',
    ],
    prompt: 'Show local host resources',
  },
  runspaces: {
    kicker: 'HELP / RUNSPACES',
    title: 'Runspaces (Paid Add-on)',
    summary: 'Manage licensed Runspaces seats under NLA Fa Paid Add-ons.',
    actions: [
      'Inspect seat entitlements and activate license codes.',
    ],
    prompt: 'Open settings',
  },
  pam_module: {
    kicker: 'HELP / PAM MODULE',
    title: 'PAM Module (Paid Add-on)',
    summary: 'Manage aep-pam-addon-v1.aep-cart seats, Blast-Radius Graphs, Human-Principal co-signs, ESCALATE checkpoints and Shadow-Agent Discovery.',
    actions: [
      'Activate PAM seats and inspect pre-boot Blast-Radius Capability Graphs.',
      'Co-sign agent manifests, resolve frozen ESCALATE checkpoints and scan read-only discovery inventories.',
    ],
    prompt: 'Help me review my Security settings and pending approvals.',
  },
  settings: {
    kicker: 'HELP / SETTINGS',
    title: 'Settings',
    summary: 'Configure Base Node defaults, security, paired devices, appearance, account and NLA Fa capabilities.',
    actions: [
      'Switch sections from the Settings tab strip.',
      'Adjust pulse interval, appearance preferences and device pairing.',
    ],
    prompt: 'Check my Model Gateway configuration and tell me which model is active.',
  },
};

export function helpTopicForView(view) {
  const key = view?.name || 'canvas';
  return HELP_TOPICS[key] || {
    kicker: 'HELP / BASEPLATE',
    title: 'NLA Baseplate Help',
    summary: 'Navigate across System Canvas, Workspaces, Platform, Governance, Security and Settings.',
    actions: [
      'Use the centered Go Back bezel flanked by Undo and Redo to move between pages.',
      'Press Ctrl+K for the Command Palette or right-click canvas nodes for quick actions.',
      'Connect an AI model in Model Gateway to talk to Agent Chat in plain English.',
    ],
    prompt: 'Explain what I can configure from this Baseplate screen.',
  };
}

export function buildHelpModal(ctx) {
  const { h, on, btn, aepTag, view, onClose, onAskAgent } = ctx;
  const topic = helpTopicForView(view);
  const scrim = h('div', 'help-scrim');
  on(scrim, 'click', (e) => {
    if (e.target === scrim) onClose();
  });
  const closeBtn = h('button', 'win-btn', '×');
  closeBtn.type = 'button';
  closeBtn.setAttribute('aria-label', 'Close help');
  on(closeBtn, 'click', onClose);

  const list = h('div', 'help-list');
  for (const line of topic.actions) {
    list.append(h('div', 'help-list-item', h('span', 'help-bullet', '▸'), h('span', null, line)));
  }

  const card = h(
    'div',
    'help-modal',
    h(
      'div',
      'help-head',
      h('div', 'help-head-copy', h('div', 'help-kicker', topic.kicker), h('h2', 'help-title', topic.title)),
      closeBtn,
    ),
    h('div', 'help-summary', topic.summary),
    h('div', 'help-sec-label', 'WHAT YOU CAN DO HERE'),
    list,
    h('div', 'help-sec-label', 'SHORTCUTS'),
    h(
      'div',
      'help-shortcuts',
      h('span', 'nl-chip', '? Help'),
      h('span', 'nl-chip', 'Ctrl+K Palette'),
      h('span', 'nl-chip', 'Alt+Left Back'),
      h('span', 'nl-chip', 'Ctrl+Z Undo'),
      h('span', 'nl-chip', 'Ctrl+Y Redo'),
      h('span', 'nl-chip', 'Right-Click Menu'),
    ),
    h(
      'div',
      'help-foot',
      btn('Ask Agent About This Page', 'y sm', () => {
        onClose();
        onAskAgent(topic.prompt || '');
      }, 'chat'),
      btn('Close', 'line sm', onClose),
    ),
  );
  card.setAttribute('role', 'dialog');
  card.setAttribute('aria-modal', 'true');
  card.setAttribute('aria-label', `${topic.title} help`);
  scrim.append(aepTag ? aepTag(card, 'BP-HM-00001') : card);
  return scrim;
}

const CHAT_GEOM_KEY = 'baseplate_agent_chat_geom_v1';
const CHAT_TABS_KEY = 'baseplate_agent_chat_tabs_v2';

function loadChatGeom(state) {
  if (state?.agentChatGeom && typeof state.agentChatGeom === 'object') {
    return state.agentChatGeom;
  }
  try {
    const raw = window.localStorage?.getItem(CHAT_GEOM_KEY);
    if (!raw) return null;
    const g = JSON.parse(raw);
    if (g && typeof g === 'object') {
      if (state) state.agentChatGeom = g;
      return g;
    }
    return null;
  } catch (_) {
    return null;
  }
}

function saveChatGeom(state, g) {
  if (state) state.agentChatGeom = g;
  try {
    window.localStorage?.setItem(CHAT_GEOM_KEY, JSON.stringify(g));
  } catch (_) {}
}

function defaultChatTab(id = 'tab-general', title = 'General', pinned = true, modelLabel = '') {
  const greeting = modelLabel
    ? `Connected to ${modelLabel}. Ask anything in plain English - create workspaces, add Validation Walls, check system health or navigate anywhere in Baseplate.`
    : 'Connect an AI model in Model Gateway to chat with Baseplate in plain English.';
  return {
    id,
    title,
    pinned,
    draft: '',
    messages: [
      {
        role: 'agent',
        text: greeting,
        meta: modelLabel || 'MODEL GATEWAY REQUIRED',
        ts: Date.now(),
      },
    ],
  };
}

export function loadAgentChatStore(state, modelLabel = '') {
  if (state.agentChatStore && Array.isArray(state.agentChatStore.tabs) && state.agentChatStore.tabs.length) {
    return state.agentChatStore;
  }
  try {
    const raw = window.localStorage?.getItem(CHAT_TABS_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed && Array.isArray(parsed.tabs) && parsed.tabs.length) {
        state.agentChatStore = parsed;
        return parsed;
      }
    }
  } catch (_) {}
  const fresh = {
    activeId: 'tab-general',
    seq: 1,
    tabs: [defaultChatTab('tab-general', 'General', true, modelLabel)],
  };
  state.agentChatStore = fresh;
  return fresh;
}

function saveAgentChatStore(store) {
  try {
    window.localStorage?.setItem(CHAT_TABS_KEY, JSON.stringify(store));
  } catch (_) {}
}

export function buildBottomChatPinDock(ctx) {
  const { h, on, aepTag, state, renderBar, renderFloating } = ctx;
  const bn = state.canvas?.base_node || {};
  const modelOn = Boolean(bn.model_connected && bn.model_name);
  const store = loadAgentChatStore(state, modelOn ? `${bn.model_name}` : '');
  const pinnedTabs = store.tabs.filter((tab) => Boolean(tab.pinned));
  const showActiveMin = state.agentChatOpen && state.agentChatMin;
  const items = [...pinnedTabs];
  if (showActiveMin && !items.some((t) => t.id === store.activeId)) {
    const cur = store.tabs.find((t) => t.id === store.activeId);
    if (cur) items.push(cur);
  }
  if (!items.length) return null;

  const bar = h('div', 'chat-pin-dock');
  bar.id = 'bp-chat-pin-dock';
  for (const tab of items) {
    const isActiveOpen = state.agentChatOpen && !state.agentChatMin && store.activeId === tab.id;
    const pill = h(
      'button',
      isActiveOpen ? 'chat-pin-pill active' : 'chat-pin-pill',
      h('span', modelOn ? 'dot' : 'dot off'),
      h('span', 'chat-pin-label', tab.title),
      tab.pinned ? h('span', 'chat-pin-tag', 'PIN') : null,
    );
    pill.type = 'button';
    pill.setAttribute('title', isActiveOpen ? `Minimize ${tab.title}` : `Open ${tab.title}`);
    on(pill, 'click', (e) => {
      e.stopPropagation();
      if (isActiveOpen) {
        state.agentChatMin = true;
      } else {
        store.activeId = tab.id;
        state.agentChatOpen = true;
        state.agentChatMin = false;
        saveAgentChatStore(store);
      }
      renderBar();
      renderFloating();
      if (!state.agentChatMin) {
        requestAnimationFrame(() => document.getElementById('bp-agent-chat-input')?.focus());
      }
    });
    bar.append(pill);
  }
  return aepTag ? aepTag(bar, 'BP-AC-00002') : bar;
}

export function buildAgentChatDock(ctx) {
  const {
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
    openHelp,
    onClose,
    applyUiActions,
    refresh,
  } = ctx;

  const bn = state.canvas?.base_node || {};
  const modelOn = Boolean(bn.model_connected && bn.model_name);
  const activeModelLabel = modelOn
    ? (bn.model_provider ? `${bn.model_name} (${bn.model_provider})` : String(bn.model_name))
    : '';
  const store = loadAgentChatStore(state, activeModelLabel);
  let activeTab = store.tabs.find((tab) => tab.id === store.activeId) || store.tabs[0];
  store.activeId = activeTab.id;
  if (!Array.isArray(activeTab.messages)) activeTab.messages = [];
  if (state.agentChatDraft) {
    activeTab.draft = state.agentChatDraft;
    state.agentChatDraft = '';
  }

  // Keep the initial greeting synchronized with live Model Gateway connection status.
  if (activeTab.messages.length === 1 && activeTab.messages[0].role === 'agent') {
    const curMeta = activeTab.messages[0].meta;
    if (modelOn && curMeta === 'MODEL GATEWAY REQUIRED') {
      activeTab.messages[0] = {
        role: 'agent',
        text: `Connected to ${activeModelLabel}. Ask anything in plain English - create workspaces, add Validation Walls, check system health or navigate anywhere in Baseplate.`,
        meta: activeModelLabel,
        ts: Date.now(),
      };
      saveAgentChatStore(store);
    }
  }

  const pushLocal = (role, text, meta = '', extra = {}) => {
    activeTab.messages.push({ role, text, meta, ts: Date.now(), ...extra });
    if (activeTab.messages.length > 60) activeTab.messages.shift();
    saveAgentChatStore(store);
  };

  const ensureChatThread = async () => {
    const threadTarget = `Baseplate Agent: ${activeTab.title}`;
    const found = (state.chats || []).find((c) => c.target === threadTarget);
    if (found) return found;
    const created = await api('POST', '/chats', {
      target: threadTarget,
      subtitle: modelOn ? String(bn.model_name) : 'MODEL GATEWAY REQUIRED',
    });
    if (created && created.id) {
      state.chats = [...(state.chats || []).filter((c) => c.id !== created.id), created];
      return created;
    }
    return null;
  };

  const sendNaturalMessage = async (raw) => {
    const text = String(raw || '').trim();
    if (!text || state.agentChatBusy) return;
    if (!modelOn) {
      pushLocal('user', text);
      pushLocal(
        'agent',
        'Connect an AI model in Model Gateway first so Agent Chat can answer and configure Baseplate in plain English.',
        'MODEL GATEWAY REQUIRED',
        { modelRequired: true },
      );
      renderFloating();
      return;
    }
    pushLocal('user', text);
    state.agentChatBusy = true;
    renderFloating();
    try {
      const thread = await ensureChatThread();
      if (thread && thread.id) {
        const updated = await api('POST', `/chats/${encodeURIComponent(thread.id)}/messages`, { text });
        if (updated && Array.isArray(updated.messages)) {
          const lastReply = [...updated.messages].reverse().find((m) => m.role !== 'user');
          if (lastReply?.text) {
            pushLocal(
              'agent',
              lastReply.text,
              lastReply.meta || activeModelLabel,
              { modelRequired: Boolean(updated.model_required) },
            );
          }
          state.chats = (state.chats || []).map((c) => (c.id === updated.id ? updated : c));
          if (Array.isArray(updated.ui_actions) && updated.ui_actions.length && typeof applyUiActions === 'function') {
            await applyUiActions(updated.ui_actions);
          } else if (typeof refresh === 'function') {
            await refresh();
          }
        }
      } else {
        pushLocal('agent', 'Could not initialize the Agent Chat thread.', 'ERROR');
      }
    } catch (e) {
      pushLocal('agent', `Model Gateway chat failed: ${e.message || e}`, 'GATEWAY ERROR');
    } finally {
      state.agentChatBusy = false;
    }
    render();
    renderFloating();
  };

  if (state.agentChatMin) {
    return null;
  }

  const closeBtn = h('button', 'win-btn', '×');
  closeBtn.type = 'button';
  closeBtn.setAttribute('aria-label', 'Close Agent Chat');
  on(closeBtn, 'click', onClose);

  const minBtn = h('button', 'win-btn', '-');
  minBtn.type = 'button';
  minBtn.setAttribute('title', 'Minimize to bottom dock');
  minBtn.setAttribute('aria-label', 'Minimize Agent Chat');
  on(minBtn, 'click', () => {
    state.agentChatMin = true;
    renderBar();
    renderFloating();
  });

  const maxBtn = h('button', 'win-btn', h('span', 'win-max-box'));
  maxBtn.type = 'button';
  maxBtn.setAttribute('title', state.agentChatMax ? 'Restore window' : 'Maximize window');
  maxBtn.setAttribute('aria-label', state.agentChatMax ? 'Restore window' : 'Maximize window');
  on(maxBtn, 'click', () => {
    state.agentChatMax = !state.agentChatMax;
    renderFloating();
  });

  const pinWinBtn = h('button', activeTab.pinned ? 'win-pin-btn active' : 'win-pin-btn', activeTab.pinned ? 'PINNED' : 'PIN');
  pinWinBtn.type = 'button';
  pinWinBtn.setAttribute('title', activeTab.pinned ? 'Unpin tab from bottom of canvas' : 'Pin tab to bottom of canvas');
  on(pinWinBtn, 'click', () => {
    activeTab.pinned = !activeTab.pinned;
    saveAgentChatStore(store);
    if (notice) notice(activeTab.pinned ? `Pinned "${activeTab.title}" to bottom dock.` : `Unpinned "${activeTab.title}".`, 'success');
    renderFloating();
  });

  const geom = loadChatGeom(state);
  const dock = h(
    'aside',
    state.agentChatMax ? 'agent-chat-dock maximized' : 'agent-chat-dock',
  );
  dock.id = 'bp-agent-chat-dock';

  if (!state.agentChatMax && geom) {
    const gw = Number.isFinite(Number(geom.width)) ? Number(geom.width) : 440;
    const gh = Number.isFinite(Number(geom.height)) ? Number(geom.height) : 500;
    const w = Math.max(320, Math.min(window.innerWidth - 16, gw));
    const ht = Math.max(260, Math.min(window.innerHeight - 64, gh));
    const gl = Number.isFinite(Number(geom.left)) ? Number(geom.left) : (window.innerWidth - w - 16);
    const gt = Number.isFinite(Number(geom.top)) ? Number(geom.top) : (window.innerHeight - ht - 52);
    const l = Math.max(8, Math.min(window.innerWidth - 120, gl));
    const tp = Math.max(48, Math.min(window.innerHeight - 60, gt));
    dock.style.width = `${w}px`;
    dock.style.height = `${ht}px`;
    dock.style.left = `${l}px`;
    dock.style.top = `${tp}px`;
    dock.style.right = 'auto';
    dock.style.bottom = 'auto';
  }

  const headEl = h(
    'div',
    'agent-chat-head',
    h(
      'div',
      'agent-chat-title-wrap',
      h('span', modelOn ? 'dot' : 'dot off'),
      h('span', 'agent-chat-title', 'AGENT CHAT'),
      h('span', 'agent-chat-mode', modelOn ? String(bn.model_name).toUpperCase() : 'MODEL REQUIRED'),
    ),
    h('div', 'agent-chat-win-acts', pinWinBtn, minBtn, maxBtn, closeBtn),
  );
  on(headEl, 'dblclick', (e) => {
    if (e.target.closest('button')) return;
    state.agentChatMax = !state.agentChatMax;
    renderFloating();
  });
  const bindDrag = (handle, mode) => {
    on(handle, 'pointerdown', (e) => {
      if (e.button !== 0 || state.agentChatMax || e.target.closest('button')) return;
      e.preventDefault();
      e.stopPropagation();
      try { handle.setPointerCapture(e.pointerId); } catch (_) {}
      const rect = dock.getBoundingClientRect();
      const startX = e.clientX;
      const startY = e.clientY;
      const startL = rect.left;
      const startT = rect.top;
      const startW = rect.width;
      const startH = rect.height;
      dock.style.left = `${startL}px`;
      dock.style.top = `${startT}px`;
      dock.style.right = 'auto';
      dock.style.bottom = 'auto';
      dock.style.width = `${startW}px`;
      dock.style.height = `${startH}px`;
      state.agentChatDragging = true;
      dock.classList.add('dragging');
      const commitGeom = () => {
        const r2 = dock.getBoundingClientRect();
        saveChatGeom(state, {
          left: Math.round(r2.left),
          top: Math.round(r2.top),
          width: Math.round(r2.width),
          height: Math.round(r2.height),
        });
      };
      const onMove = (ev) => {
        const dx = ev.clientX - startX;
        const dy = ev.clientY - startY;
        if (mode === 'move') {
          const nl = Math.max(8, Math.min(window.innerWidth - 100, startL + dx));
          const nt = Math.max(48, Math.min(window.innerHeight - 52, startT + dy));
          dock.style.left = `${nl}px`;
          dock.style.top = `${nt}px`;
        } else {
          if (mode === 'se' || mode === 'e') {
            const nw = Math.max(320, Math.min(window.innerWidth - startL - 8, startW + dx));
            dock.style.width = `${nw}px`;
          }
          if (mode === 'se' || mode === 's') {
            const nh = Math.max(260, Math.min(window.innerHeight - startT - 8, startH + dy));
            dock.style.height = `${nh}px`;
          }
        }
        commitGeom();
      };
      const onEnd = () => {
        state.agentChatDragging = false;
        dock.classList.remove('dragging');
        commitGeom();
        window.removeEventListener('pointermove', onMove);
        window.removeEventListener('pointerup', onEnd);
        window.removeEventListener('pointercancel', onEnd);
        try { handle.releasePointerCapture(e.pointerId); } catch (_) {}
      };
      window.addEventListener('pointermove', onMove);
      window.addEventListener('pointerup', onEnd);
      window.addEventListener('pointercancel', onEnd);
    });
  };
  bindDrag(headEl, 'move');

  const tabBar = aepTag ? aepTag(h('div', 'agent-chat-tabs'), 'BP-AC-00003') : h('div', 'agent-chat-tabs');
  for (const tab of store.tabs) {
    const isAct = tab.id === activeTab.id;
    const tabEl = h('div', isAct ? 'agent-chat-tab active' : 'agent-chat-tab');
    const labelBtn = h('button', 'agent-chat-tab-lbl', tab.title);
    labelBtn.type = 'button';
    labelBtn.setAttribute('title', `${tab.title} (double-click to rename)`);
    on(labelBtn, 'click', () => {
      store.activeId = tab.id;
      saveAgentChatStore(store);
      renderFloating();
    });
    on(labelBtn, 'dblclick', (e) => {
      e.stopPropagation();
      const renamed = window.prompt('Rename chat tab:', tab.title);
      if (renamed && renamed.trim()) {
        tab.title = renamed.trim().slice(0, 24);
        saveAgentChatStore(store);
        renderFloating();
      }
    });
    tabEl.append(labelBtn);
    if (tab.pinned) {
      tabEl.append(h('span', 'agent-tab-pin-dot'));
    }
    if (store.tabs.length > 1) {
      const xBtn = h('button', 'agent-chat-tab-x', '×');
      xBtn.type = 'button';
      xBtn.setAttribute('aria-label', `Close ${tab.title}`);
      on(xBtn, 'click', (e) => {
        e.stopPropagation();
        store.tabs = store.tabs.filter((x) => x.id !== tab.id);
        if (store.activeId === tab.id) store.activeId = store.tabs[0].id;
        saveAgentChatStore(store);
        renderFloating();
      });
      tabEl.append(xBtn);
    }
    tabBar.append(tabEl);
  }
  const addTabBtn = h('button', 'agent-chat-tab-add', '+');
  addTabBtn.type = 'button';
  addTabBtn.setAttribute('title', 'New chat tab');
  addTabBtn.setAttribute('aria-label', 'New chat tab');
  on(addTabBtn, 'click', () => {
    store.seq = (Number(store.seq) || store.tabs.length) + 1;
    const nt = defaultChatTab(`tab-${Date.now()}-${store.seq}`, `Tab ${store.seq}`, false, activeModelLabel);
    store.tabs.push(nt);
    store.activeId = nt.id;
    saveAgentChatStore(store);
    renderFloating();
  });
  tabBar.append(addTabBtn);

  const chips = h(
    'div',
    'agent-chat-chips',
    btn('New Workspace', 'line sm', () => { state.panel = { kind: 'add_workspace' }; renderFloating(); }),
    btn('Add Validation Wall', 'line sm', () => { state.showAddWallInline = true; go({ name: 'base_node' }); }),
    btn('System Health', 'line sm', () => go({ name: 'health' })),
    btn('Model Gateway', 'line sm', () => go({ name: 'gateway' })),
    btn('Workspaces', 'line sm', () => go({ name: 'workspaces' })),
    btn('Security', 'line sm', () => go({ name: 'security' })),
  );

  const connectBanner = !modelOn
    ? h(
      'div',
      'agent-chat-connect-card',
      h('div', 'agent-chat-connect-title', 'CONNECT AN AI MODEL TO CHAT'),
      h(
        'div',
        'agent-chat-connect-sub',
        'Agent Chat connects to your AI provider in Model Gateway (OpenAI, Google Gemini, xAI Grok, DeepSeek, OpenRouter or a Local Model) so you can ask questions and manage Baseplate in plain English.',
      ),
      h(
        'div',
        'agent-chat-connect-acts',
        btn('Connect AI Model', 'solid sm', () => {
          go({ name: 'gateway' });
          renderFloating();
        }),
      ),
    )
    : null;

  const msgs = h('div', 'agent-chat-msgs');
  for (const m of activeTab.messages) {
    const msgKids = [
      h('div', 'agent-msg-text', m.text),
      m.meta ? h('div', 'agent-msg-meta', m.meta) : null,
    ];
    if (m.modelRequired) {
      msgKids.push(
        h(
          'div',
          'agent-msg-cta',
          btn('Connect AI Model', 'solid sm', () => {
            go({ name: 'gateway' });
            renderFloating();
          }),
        ),
      );
    }
    msgs.append(
      h(
        'div',
        m.role === 'user' ? 'agent-msg user' : 'agent-msg agent',
        ...msgKids,
      ),
    );
  }
  if (state.agentChatBusy) {
    msgs.append(
      h(
        'div',
        'agent-msg agent thinking',
        h('div', 'agent-msg-text', `Thinking with ${activeModelLabel || 'Model Gateway'}...`),
        h('div', 'agent-msg-meta', 'LIVE MODEL GATEWAY'),
      ),
    );
  }

  const input = h('input', 'agent-chat-input');
  input.id = 'bp-agent-chat-input';
  input.type = 'text';
  input.value = activeTab.draft || '';
  input.disabled = !modelOn || Boolean(state.agentChatBusy);
  input.placeholder = modelOn
    ? 'Ask anything in plain English...'
    : 'Connect an AI model in Model Gateway to chat in plain English...';
  input.setAttribute('aria-label', 'Message Agent Chat');
  on(input, 'input', () => {
    activeTab.draft = input.value;
    saveAgentChatStore(store);
  });

  const sendAction = async () => {
    if (!modelOn) {
      go({ name: 'gateway' });
      renderFloating();
      return;
    }
    const val = input.value.trim();
    if (!val || state.agentChatBusy) return;
    activeTab.draft = '';
    input.value = '';
    saveAgentChatStore(store);
    await sendNaturalMessage(val);
    requestAnimationFrame(() => {
      const box = document.querySelector('#bp-agent-chat-dock .agent-chat-msgs');
      if (box) box.scrollTop = box.scrollHeight;
      document.getElementById('bp-agent-chat-input')?.focus();
    });
  };

  on(input, 'keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      sendAction();
    } else if (e.key === 'Escape') {
      e.preventDefault();
      state.agentChatMin = true;
      renderBar();
      renderFloating();
    }
  });

  const sendBtn = modelOn
    ? btn(state.agentChatBusy ? 'Sending...' : 'Send', 'y sm', () => sendAction())
    : btn('Connect Model', 'y sm', () => { go({ name: 'gateway' }); renderFloating(); });
  if (state.agentChatBusy) sendBtn.disabled = true;
  const form = h('div', 'agent-chat-form', input, sendBtn);

  const resizeHandle = aepTag ? aepTag(h('div', 'agent-chat-resize'), 'BP-AC-00004') : h('div', 'agent-chat-resize');
  resizeHandle.setAttribute('title', 'Drag corner to resize');
  bindDrag(resizeHandle, 'se');

  const resizeRight = h('div', 'agent-chat-resize-r');
  resizeRight.setAttribute('title', 'Drag edge to resize width');
  bindDrag(resizeRight, 'e');

  const resizeBottom = h('div', 'agent-chat-resize-b');
  resizeBottom.setAttribute('title', 'Drag edge to resize height');
  bindDrag(resizeBottom, 's');

  dock.append(headEl, tabBar, chips, connectBanner, msgs, form, resizeRight, resizeBottom, resizeHandle);
  requestAnimationFrame(() => {
    msgs.scrollTop = msgs.scrollHeight;
  });
  void act;
  void openHelp;
  return aepTag ? aepTag(dock, 'BP-AC-00001') : dock;
}

const CANVAS_MODE_KEY = 'baseplate_canvas_detail_mode_v1';

export function loadCanvasDetailMode(state) {
  if (state?.canvasDetailMode === 'full' || state?.canvasDetailMode === 'simple') {
    return state.canvasDetailMode;
  }
  try {
    const saved = window.localStorage?.getItem(CANVAS_MODE_KEY);
    if (saved === 'full' || saved === 'simple') {
      if (state) state.canvasDetailMode = saved;
      return saved;
    }
  } catch (_) {}
  if (state) state.canvasDetailMode = 'simple';
  return 'simple';
}

export function setCanvasDetailMode(state, mode) {
  const clean = mode === 'full' ? 'full' : 'simple';
  if (state) state.canvasDetailMode = clean;
  try {
    window.localStorage?.setItem(CANVAS_MODE_KEY, clean);
  } catch (_) {}
  return clean;
}

export function buildSimpleCanvasView(ctx) {
  const { h, on, btn, icon, numOut, aepTag, go, state, snap, openCanvasMenu, openDeclareNodeMenu, render } = ctx;
  const bn = snap?.base_node || {};
  const live = snap?.live_bridge || {};
  const walls = Array.isArray(bn.walls) ? bn.walls : [];
  const enabledWalls = walls.filter((w) => w.enabled).length;
  const totalWalls = walls.length || 15;
  const workspaces = (snap?.workspaces || []).filter((w) => !w.app_name);
  const verifiedWs = workspaces.filter((w) => String(w.ede_state || '').toLowerCase().includes('verified')).length;
  const isAgentstreamConn = (c) => c && (c.kind === 'agentstream' || c.kind === 'external_app' || String(c.title || '').trim().toUpperCase() === 'AGENTSTREAM');
  const isAgentstreamOut = (o) => o && (o.kind === 'agentstream_ingest' || String(o.title || '').trim().toUpperCase() === 'AGENTSTREAM');
  const connectors = (snap?.input_connectors || []).filter((c) => !isAgentstreamConn(c));
  const connActive = connectors.filter((c) => Boolean(c.connected)).length;
  const outputs = (snap?.output_targets || []).filter((o) => !isAgentstreamOut(o));
  const outActive = outputs.filter((o) => Boolean(o.connected)).length;
  const mcpCount = connectors.filter((c) => c.kind === 'mcp').length;

  const arrowEl = () => {
    const NS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', '0 0 48 16');
    svg.setAttribute('class', 'simple-flow-arrow');
    svg.setAttribute('aria-hidden', 'true');
    const line = document.createElementNS(NS, 'line');
    line.setAttribute('x1', '2');
    line.setAttribute('y1', '8');
    line.setAttribute('x2', '40');
    line.setAttribute('y2', '8');
    line.setAttribute('stroke', 'rgba(248,229,109,0.58)');
    line.setAttribute('stroke-width', '1.6');
    const head = document.createElementNS(NS, 'polygon');
    head.setAttribute('points', '38,3 46,8 38,13');
    head.setAttribute('fill', 'rgba(248,229,109,0.78)');
    svg.append(line, head);
    return svg;
  };

  const inputsCard = aepTag(
    h(
      'button',
      'simple-node-card',
      h('div', 'simple-node-kicker', 'INPUTS'),
      h('div', 'simple-node-title', 'Input Sources'),
      h('div', 'simple-node-val', numOut(String(connActive)), h('span', 'simple-node-unit', `of ${connectors.length} connected`)),
      h('div', 'simple-node-sub', mcpCount ? `Databases, drives and ${mcpCount} MCP endpoint` : 'Databases, drives and tools'),
    ),
    'BP-CN-00001',
  );
  inputsCard.type = 'button';
  on(inputsCard, 'click', () => go({ name: 'connectors' }));

  const bnCard = aepTag(
    h(
      'button',
      'simple-node-card hero',
      h(
        'div',
        'simple-node-head',
        h('span', 'simple-node-kicker', 'GOVERNANCE CORE'),
        h('span', 'simple-node-pill', `${enabledWalls}/${totalWalls} Walls`),
      ),
      h('div', 'simple-node-title hero', 'BASE NODE'),
      aepTag(h('div', 'simple-node-did', bn.node_id || 'did:aep:bn-local'), 'BP-BN-00002'),
      h(
        'div',
        'simple-bn-stats',
        h('div', 'simple-bn-stat', numOut(String(bn.admitted ?? 0)), h('span', 'simple-node-unit', 'ADMITTED')),
        h('div', 'simple-bn-stat', numOut(String(bn.denied ?? 0)), h('span', 'simple-node-unit', 'DENIED')),
      ),
      h(
        'div',
        'simple-node-sub',
        live.ebn_connected
          ? `AEP Connected: ${live.endpoint || '127.0.0.1:7800'}`
          : (bn.model_connected ? `Model: ${bn.model_name} - Click to connect AEP` : 'Standalone - Click to connect your AEP system'),
      ),
    ),
    'BP-BN-00001',
  );
  bnCard.type = 'button';
  on(bnCard, 'click', () => go({ name: 'base_node' }));

  const wsCard = aepTag(
    h(
      'button',
      'simple-node-card',
      h('div', 'simple-node-kicker', 'WORKSPACES'),
      h('div', 'simple-node-title', 'Pipelines'),
      h('div', 'simple-node-val', numOut(String(workspaces.length)), h('span', 'simple-node-unit', `${verifiedWs} verified`)),
      h('div', 'simple-node-sub', 'Open scalable directory'),
    ),
    'BP-WS-DIR',
  );
  wsCard.type = 'button';
  on(wsCard, 'click', () => go({ name: 'workspaces' }));

  const outCard = aepTag(
    h(
      'button',
      'simple-node-card',
      h('div', 'simple-node-kicker', 'OUTPUTS'),
      h('div', 'simple-node-title', 'Output Targets'),
      h('div', 'simple-node-val', numOut(String(outActive)), h('span', 'simple-node-unit', `of ${outputs.length} connected`)),
      h('div', 'simple-node-sub', 'Repos, drives and delivery sinks'),
    ),
    'BP-OT-00001',
  );
  outCard.type = 'button';
  on(outCard, 'click', () => go({ name: 'outputs' }));

  const connectAepBtn = btn(
    live.ebn_connected ? 'AEP Connected' : 'Connect AEP System',
    live.ebn_connected ? 'line sm bp-bridge-live-btn' : 'y sm',
    () => go({ name: 'base_node' }),
    'hub',
  );
  const addNodeBtn = btn('+ Add Node', 'line sm', (e) => {
    e.stopPropagation();
    const r = e.currentTarget.getBoundingClientRect();
    openDeclareNodeMenu(r.left - 40, r.bottom + 8, 220, 180, null);
  });
  const fullGraphBtn = btn('Switch to full demo canvas', 'line sm', () => {
    setCanvasDetailMode(state, 'full');
    render();
  }, 'account_tree');

  const view = aepTag(
    h(
      'div',
      'simple-canvas-viewport',
      h(
        'div',
        'simple-canvas-head',
        h('div', 'simple-canvas-copy', h('h1', 'simple-canvas-title', 'SYSTEM OVERVIEW')),
        h('div', 'simple-canvas-acts', connectAepBtn, addNodeBtn, fullGraphBtn),
      ),
      h(
        'div',
        'simple-flow-row',
        inputsCard,
        arrowEl(),
        bnCard,
        arrowEl(),
        wsCard,
        arrowEl(),
        outCard,
      ),
      h(
        'div',
        'simple-canvas-quick',
        btn('System Health', 'line sm', () => go({ name: 'health' }), 'monitoring'),
        btn('Security', 'line sm', () => go({ name: 'security' }), 'shield'),
        btn('Agent Platform', 'line sm', () => go({ name: 'agent_platform', tab: 'profiles' }), 'hub'),
        btn('Model Gateway', 'line sm', () => go({ name: 'gateway' }), 'bolt'),
      ),
    ),
    'BP-CV-00001',
  );
  on(view, 'contextmenu', (e) => {
    if (e.target.closest('button')) return;
    if (openCanvasMenu) openCanvasMenu(e);
  });
  void icon;
  return view;
}

function isAgentstreamConnRow(c) {
  return Boolean(c && (c.kind === 'agentstream' || c.kind === 'external_app' || String(c.title || '').trim().toUpperCase() === 'AGENTSTREAM'));
}

function isAgentstreamOutRow(o) {
  return Boolean(o && (o.kind === 'agentstream_ingest' || String(o.title || '').trim().toUpperCase() === 'AGENTSTREAM'));
}

export function buildConnectorsDirectoryView(ctx) {
  const { h, on, btn, kpiCard, numOut, aepTag, act, api, go, state, smallToggle, nlaSelect, confirmActionModal, recordAction, render } = ctx;
  const all = (state.canvas?.input_connectors || []).filter((c) => !isAgentstreamConnRow(c));
  const query = String(state.ioConnQuery || '').trim().toLowerCase();
  const filter = state.ioConnFilter || 'all';
  const showAdd = Boolean(state.showAddConnForm);

  const connectedCount = all.filter((c) => Boolean(c.connected)).length;
  const offlineCount = all.length - connectedCount;

  const filtered = all.filter((c) => {
    if (filter === 'connected' && !c.connected) return false;
    if (filter === 'offline' && c.connected) return false;
    if (query) {
      const hay = `${c.title || ''} ${c.kind || ''} ${c.endpoint || ''} ${c.unit || ''} ${c.id || ''}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });

  const searchIn = h('input', 'ws-dir-search');
  searchIn.type = 'search';
  searchIn.placeholder = 'Search input sources by name, type or endpoint...';
  searchIn.value = state.ioConnQuery || '';
  on(searchIn, 'input', () => {
    state.ioConnQuery = searchIn.value;
    const caret = searchIn.selectionStart;
    render();
    const next = document.querySelector('.io-conn-search');
    if (next) {
      next.focus();
      try { next.setSelectionRange(caret, caret); } catch (_) {}
    }
  });
  searchIn.classList.add('io-conn-search');

  const filterChip = (id, label) => {
    const el = btn(label, filter === id ? 'y sm' : 'line sm', () => {
      state.ioConnFilter = id;
      render();
    });
    return el;
  };

  let addPanel = null;
  if (showAdd) {
    const kindSel = nlaSelect([
      { value: 'db', label: 'Database or Drive (db)' },
      { value: 'mcp', label: 'MCP Endpoint (mcp)' },
    ], 'db');
    const titleIn = h('input', 'panel-input');
    titleIn.type = 'text';
    titleIn.placeholder = 'e.g. ANALYTICS DB or GITHUB MCP';
    const epIn = h('input', 'panel-input');
    epIn.type = 'text';
    epIn.placeholder = 'e.g. postgres://host/db or https://mcp.example.com';
    const unitIn = h('input', 'panel-input');
    unitIn.type = 'text';
    unitIn.placeholder = 'Short label (e.g. read-only, docs)';
    const form = h(
      'form',
      'nl-panel-body',
      h('div', 'io-dir-form-grid',
        h('div', 'panel-field', h('label', null, 'Type'), kindSel.el),
        h('div', 'panel-field', h('label', null, 'Title'), titleIn),
        h('div', 'panel-field', h('label', null, 'Endpoint'), epIn),
        h('div', 'panel-field', h('label', null, 'Summary'), unitIn),
      ),
      h(
        'div',
        'bp-head-acts',
        btn('Cancel', 'line sm', () => { state.showAddConnForm = false; render(); }),
        (() => {
          const sb = h('button', 'btn y sm', 'Add Source');
          sb.type = 'submit';
          return sb;
        })(),
      ),
    );
    on(form, 'submit', (e) => {
      e.preventDefault();
      const kind = kindSel.value || 'db';
      const title = titleIn.value.trim() || (kind === 'mcp' ? 'MCP ENDPOINT' : 'INPUT SOURCE');
      const endpoint = epIn.value.trim() || 'local://mount';
      const unit = unitIn.value.trim() || kind;
      state.showAddConnForm = false;
      act(async () => {
        const created = await api('POST', '/canvas/connectors', {
          kind,
          title,
          endpoint,
          unit,
          num: '1',
          connected: true,
          paid: false,
        });
        if (created && created.id && recordAction) {
          recordAction({
            label: `Add input source ${title}`,
            undo: () => api('DELETE', `/canvas/connectors/${encodeURIComponent(created.id)}`),
            redo: () => api('POST', '/canvas/connectors', {
              id: created.id,
              kind,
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
    addPanel = h(
      'div',
      'nl-panel',
      h('div', 'nl-panel-head', h('span', 'nl-panel-title', 'ADD INPUT SOURCE')),
      form,
    );
  }

  const listBody = h('div', 'io-dir-list');
  if (!filtered.length) {
    listBody.append(
      h(
        'div',
        'nl-empty',
        h('div', 'nl-empty-title', all.length ? 'No matching input sources' : 'No input sources configured'),
        h('div', 'nl-empty-copy', all.length ? 'Adjust search or filter pills to view configured sources.' : 'Add a database, drive or MCP endpoint to feed workspaces.'),
      ),
    );
  } else {
    listBody.append(
      h(
        'div',
        'io-dir-row io-dir-head',
        h('span', null, 'SOURCE'),
        h('span', null, 'TYPE'),
        h('span', null, 'ENDPOINT'),
        h('span', null, 'STATUS'),
        h('span', 'io-dir-acts-head', 'ACTIONS'),
      ),
    );
    for (const c of filtered) {
      const prevConnected = Boolean(c.connected);
      const titleBtn = h('button', 'io-dir-name-btn', c.title || c.id);
      titleBtn.type = 'button';
      on(titleBtn, 'click', () => go({ name: 'connector', id: c.id }));
      const toggleEl = smallToggle(prevConnected, () => act(async () => {
        await api('PUT', `/canvas/connectors/${encodeURIComponent(c.id)}`, { connected: !prevConnected });
        if (recordAction) {
          recordAction({
            label: `${prevConnected ? 'Disconnect' : 'Connect'} ${c.title || c.id}`,
            undo: () => api('PUT', `/canvas/connectors/${encodeURIComponent(c.id)}`, { connected: prevConnected }),
            redo: () => api('PUT', `/canvas/connectors/${encodeURIComponent(c.id)}`, { connected: !prevConnected }),
          });
        }
      }, !prevConnected ? 'toggle_on' : 'toggle_off'));
      const row = h(
        'div',
        'io-dir-row',
        h('div', 'io-dir-primary', titleBtn, h('div', 'io-dir-meta', c.unit || c.id)),
        h('div', null, h('span', 'io-dir-badge', String(c.kind || 'db').toUpperCase())),
        h('div', 'io-dir-ep mono', c.endpoint || 'local://mount'),
        h('div', null, h('span', prevConnected ? 'bp-status-pill' : 'bp-status-pill paused', h('span', prevConnected ? 'dot' : 'dot off'), prevConnected ? 'Connected' : 'Offline')),
        h(
          'div',
          'io-dir-acts',
          toggleEl,
          btn('Configure', 'line sm', () => go({ name: 'connector', id: c.id }), 'edit'),
          btn('Remove', 'line sm', () => confirmActionModal({
            title: `Remove ${c.title || c.id}?`,
            detail: 'This removes the input source from your canvas and pipelines.',
            confirmLabel: 'Remove Source',
            onConfirm: () => act(async () => {
              await api('DELETE', `/canvas/connectors/${encodeURIComponent(c.id)}`);
              if (recordAction) {
                recordAction({
                  label: `Remove input source ${c.title || c.id}`,
                  undo: () => api('POST', '/canvas/connectors', {
                    id: c.id,
                    kind: c.kind || 'db',
                    title: c.title || c.id,
                    endpoint: c.endpoint || 'local://mount',
                    unit: c.unit || '',
                    num: c.num || '1',
                    connected: prevConnected,
                    paid: Boolean(c.paid),
                  }),
                  redo: () => api('DELETE', `/canvas/connectors/${encodeURIComponent(c.id)}`),
                });
              }
            }, 'delete'),
          }), 'delete'),
        ),
      );
      listBody.append(row);
    }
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
          h('div', 'bp-focus-kicker', 'INPUTS'),
          h('h1', 'bp-title', 'INPUT SOURCES'),
          h('div', 'bp-sub', 'Manage databases, drives, APIs and MCP endpoints feeding your workspaces.'),
        ),
        h(
          'div',
          'bp-head-acts',
          btn(showAdd ? 'Close Form' : '+ Add Source', showAdd ? 'line sm' : 'y sm', () => {
            state.showAddConnForm = !showAdd;
            render();
          }),
        ),
      ),
      h(
        'div',
        'nl-kpi-grid cols-3',
        kpiCard('TOTAL SOURCES', numOut(String(all.length)), 'CONFIGURED'),
        kpiCard('CONNECTED', numOut(String(connectedCount)), 'ACTIVE'),
        kpiCard('OFFLINE', numOut(String(offlineCount)), 'PAUSED'),
      ),
      ...(addPanel ? [addPanel] : []),
      h(
        'div',
        'nl-panel',
        h(
          'div',
          'nl-panel-head',
          h('span', 'nl-panel-title', `CONFIGURED SOURCES (${filtered.length})`),
          h('div', 'bp-head-acts', filterChip('all', 'All'), filterChip('connected', 'Connected'), filterChip('offline', 'Offline')),
        ),
        h('div', 'nl-panel-body ws-dir-toolbar', searchIn),
        listBody,
      ),
    ),
    'BP-CN-00001',
  );
}

export function buildOutputsDirectoryView(ctx) {
  const { h, on, btn, kpiCard, numOut, aepTag, act, api, go, state, smallToggle, nlaSelect, confirmActionModal, recordAction, render } = ctx;
  const all = (state.canvas?.output_targets || []).filter((o) => !isAgentstreamOutRow(o));
  const query = String(state.ioOutQuery || '').trim().toLowerCase();
  const filter = state.ioOutFilter || 'all';
  const showAdd = Boolean(state.showAddOutForm);

  const connectedCount = all.filter((o) => Boolean(o.connected)).length;
  const offlineCount = all.length - connectedCount;

  const filtered = all.filter((o) => {
    if (filter === 'connected' && !o.connected) return false;
    if (filter === 'offline' && o.connected) return false;
    if (query) {
      const hay = `${o.title || ''} ${o.kind || ''} ${o.target_ref || ''} ${o.id || ''}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });

  const searchIn = h('input', 'ws-dir-search');
  searchIn.type = 'search';
  searchIn.placeholder = 'Search output targets by name, type or target ref...';
  searchIn.value = state.ioOutQuery || '';
  on(searchIn, 'input', () => {
    state.ioOutQuery = searchIn.value;
    const caret = searchIn.selectionStart;
    render();
    const next = document.querySelector('.io-out-search');
    if (next) {
      next.focus();
      try { next.setSelectionRange(caret, caret); } catch (_) {}
    }
  });
  searchIn.classList.add('io-out-search');

  const filterChip = (id, label) => btn(label, filter === id ? 'y sm' : 'line sm', () => {
    state.ioOutFilter = id;
    render();
  });

  let addPanel = null;
  if (showAdd) {
    const kindSel = nlaSelect([
      { value: 'forge_repo', label: 'Git Repository (forge_repo)' },
      { value: 'github_repo', label: 'GitHub Repository (github_repo)' },
      { value: 'output_drive', label: 'Output Drive (output_drive)' },
      { value: 'external_db', label: 'External Database (external_db)' },
    ], 'forge_repo');
    const titleIn = h('input', 'panel-input');
    titleIn.type = 'text';
    titleIn.placeholder = 'e.g. RELEASE REPO or ARCHIVE DRIVE';
    const refIn = h('input', 'panel-input');
    refIn.type = 'text';
    refIn.placeholder = 'e.g. org/repo or /mnt/outputs';
    const form = h(
      'form',
      'nl-panel-body',
      h('div', 'io-dir-form-grid cols-3',
        h('div', 'panel-field', h('label', null, 'Type'), kindSel.el),
        h('div', 'panel-field', h('label', null, 'Title'), titleIn),
        h('div', 'panel-field', h('label', null, 'Target Ref'), refIn),
      ),
      h(
        'div',
        'bp-head-acts',
        btn('Cancel', 'line sm', () => { state.showAddOutForm = false; render(); }),
        (() => {
          const sb = h('button', 'btn y sm', 'Add Target');
          sb.type = 'submit';
          return sb;
        })(),
      ),
    );
    on(form, 'submit', (e) => {
      e.preventDefault();
      const kind = kindSel.value || 'forge_repo';
      const title = titleIn.value.trim() || 'OUTPUT TARGET';
      const target_ref = refIn.value.trim() || 'local://target';
      state.showAddOutForm = false;
      act(async () => {
        const created = await api('POST', '/canvas/outputs', {
          kind,
          title,
          target_ref,
          connected: true,
        });
        if (created && created.id && recordAction) {
          recordAction({
            label: `Add output target ${title}`,
            undo: () => api('DELETE', `/canvas/outputs/${encodeURIComponent(created.id)}`),
            redo: () => api('POST', '/canvas/outputs', {
              id: created.id,
              kind,
              title,
              target_ref,
              connected: true,
            }),
          });
        }
      }, 'add');
    });
    addPanel = h(
      'div',
      'nl-panel',
      h('div', 'nl-panel-head', h('span', 'nl-panel-title', 'ADD OUTPUT TARGET')),
      form,
    );
  }

  const listBody = h('div', 'io-dir-list');
  if (!filtered.length) {
    listBody.append(
      h(
        'div',
        'nl-empty',
        h('div', 'nl-empty-title', all.length ? 'No matching output targets' : 'No output targets configured'),
        h('div', 'nl-empty-copy', all.length ? 'Adjust search or filter pills to view configured targets.' : 'Add a repository, drive or external database sink for promoted outputs.'),
      ),
    );
  } else {
    listBody.append(
      h(
        'div',
        'io-dir-row io-dir-head',
        h('span', null, 'TARGET'),
        h('span', null, 'TYPE'),
        h('span', null, 'TARGET REF'),
        h('span', null, 'STATUS'),
        h('span', 'io-dir-acts-head', 'ACTIONS'),
      ),
    );
    for (const o of filtered) {
      const prevConnected = Boolean(o.connected);
      const titleBtn = h('button', 'io-dir-name-btn', o.title || o.id);
      titleBtn.type = 'button';
      on(titleBtn, 'click', () => go({ name: 'output', id: o.id }));
      const toggleEl = smallToggle(prevConnected, () => act(async () => {
        await api('PUT', `/canvas/outputs/${encodeURIComponent(o.id)}`, { connected: !prevConnected });
        if (recordAction) {
          recordAction({
            label: `${prevConnected ? 'Disconnect' : 'Connect'} ${o.title || o.id}`,
            undo: () => api('PUT', `/canvas/outputs/${encodeURIComponent(o.id)}`, { connected: prevConnected }),
            redo: () => api('PUT', `/canvas/outputs/${encodeURIComponent(o.id)}`, { connected: !prevConnected }),
          });
        }
      }, !prevConnected ? 'toggle_on' : 'toggle_off'));
      const row = h(
        'div',
        'io-dir-row',
        h('div', 'io-dir-primary', titleBtn, h('div', 'io-dir-meta', o.id)),
        h('div', null, h('span', 'io-dir-badge', String(o.kind || 'forge_repo').toUpperCase())),
        h('div', 'io-dir-ep mono', o.target_ref || 'local://target'),
        h('div', null, h('span', prevConnected ? 'bp-status-pill' : 'bp-status-pill paused', h('span', prevConnected ? 'dot' : 'dot off'), prevConnected ? 'Connected' : 'Offline')),
        h(
          'div',
          'io-dir-acts',
          toggleEl,
          btn('Configure', 'line sm', () => go({ name: 'output', id: o.id }), 'edit'),
          btn('Remove', 'line sm', () => confirmActionModal({
            title: `Remove ${o.title || o.id}?`,
            detail: 'This removes the output target from your canvas and delivery routes.',
            confirmLabel: 'Remove Target',
            onConfirm: () => act(async () => {
              await api('DELETE', `/canvas/outputs/${encodeURIComponent(o.id)}`);
              if (recordAction) {
                recordAction({
                  label: `Remove output target ${o.title || o.id}`,
                  undo: () => api('POST', '/canvas/outputs', {
                    id: o.id,
                    kind: o.kind || 'forge_repo',
                    title: o.title || o.id,
                    target_ref: o.target_ref || 'local://target',
                    connected: prevConnected,
                    paid: Boolean(o.paid),
                  }),
                  redo: () => api('DELETE', `/canvas/outputs/${encodeURIComponent(o.id)}`),
                });
              }
            }, 'delete'),
          }), 'delete'),
        ),
      );
      listBody.append(row);
    }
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
          h('div', 'bp-focus-kicker', 'OUTPUTS'),
          h('h1', 'bp-title', 'OUTPUT TARGETS'),
          h('div', 'bp-sub', 'Manage repositories, drives and external databases receiving promoted outputs.'),
        ),
        h(
          'div',
          'bp-head-acts',
          btn(showAdd ? 'Close Form' : '+ Add Target', showAdd ? 'line sm' : 'y sm', () => {
            state.showAddOutForm = !showAdd;
            render();
          }),
        ),
      ),
      h(
        'div',
        'nl-kpi-grid cols-3',
        kpiCard('TOTAL TARGETS', numOut(String(all.length)), 'CONFIGURED'),
        kpiCard('CONNECTED', numOut(String(connectedCount)), 'ACTIVE'),
        kpiCard('OFFLINE', numOut(String(offlineCount)), 'PAUSED'),
      ),
      ...(addPanel ? [addPanel] : []),
      h(
        'div',
        'nl-panel',
        h(
          'div',
          'nl-panel-head',
          h('span', 'nl-panel-title', `CONFIGURED TARGETS (${filtered.length})`),
          h('div', 'bp-head-acts', filterChip('all', 'All'), filterChip('connected', 'Connected'), filterChip('offline', 'Offline')),
        ),
        h('div', 'nl-panel-body ws-dir-toolbar', searchIn),
        listBody,
      ),
    ),
    'BP-OT-00006',
  );
}

export function buildDetonateView(ctx) {
  const { h, on, btn, kpiCard, aepTag, go, state, render } = ctx;
  const activeTab = ['overview', 'runtimes', 'tiers', 'verifier'].includes(state.detonateTab) ? state.detonateTab : 'overview';

  const makeTab = (id, label) => {
    const b = h('button', activeTab === id ? 'ap-tab active' : 'ap-tab', label);
    b.type = 'button';
    on(b, 'click', () => {
      state.detonateTab = id;
      render();
    });
    return b;
  };

  const lifecycleSvg = () => {
    const NS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', '0 0 960 116');
    svg.setAttribute('class', 'det-flow-svg');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'Five-stage Detonate execution audit lifecycle');
    const stages = [
      ['01', 'DETONATE_MINTED', 'Tier & credit bound'],
      ['02', 'PAYLOAD_STAGED', 'RAM scratch only'],
      ['03', 'EXECUTION_CHECKPOINT', 'Hermetic MicroVM'],
      ['04', 'PROCESS_TERMINATED', 'PGID SIGKILL reap'],
      ['05', 'DETONATE_ZEROIZED', 'Zero-wiped on Drop'],
    ];
    stages.forEach(([num, title, sub], idx) => {
      const x = 10 + idx * 190;
      const box = document.createElementNS(NS, 'rect');
      box.setAttribute('x', String(x));
      box.setAttribute('y', '16');
      box.setAttribute('width', '168');
      box.setAttribute('height', '80');
      box.setAttribute('fill', 'rgba(248,229,109,0.06)');
      box.setAttribute('stroke', idx === 4 ? '#f8e56d' : 'rgba(248,229,109,0.45)');
      box.setAttribute('stroke-width', idx === 4 ? '1.8' : '1.2');
      svg.append(box);

      const nTxt = document.createElementNS(NS, 'text');
      nTxt.setAttribute('x', String(x + 12));
      nTxt.setAttribute('y', '37');
      nTxt.setAttribute('fill', 'rgba(248,229,109,0.68)');
      nTxt.setAttribute('font-size', '10');
      nTxt.setAttribute('font-family', 'monospace');
      nTxt.textContent = `STAGE ${num}`;
      svg.append(nTxt);

      const tTxt = document.createElementNS(NS, 'text');
      tTxt.setAttribute('x', String(x + 12));
      tTxt.setAttribute('y', '60');
      tTxt.setAttribute('fill', '#f8e56d');
      tTxt.setAttribute('font-size', '10.5');
      tTxt.setAttribute('font-weight', '700');
      tTxt.setAttribute('font-family', 'monospace');
      tTxt.textContent = title;
      svg.append(tTxt);

      const sTxt = document.createElementNS(NS, 'text');
      sTxt.setAttribute('x', String(x + 12));
      sTxt.setAttribute('y', '80');
      sTxt.setAttribute('fill', 'rgba(248,229,109,0.72)');
      sTxt.setAttribute('font-size', '10');
      sTxt.setAttribute('font-family', 'monospace');
      sTxt.textContent = sub;
      svg.append(sTxt);

      if (idx < stages.length - 1) {
        const line = document.createElementNS(NS, 'line');
        line.setAttribute('x1', String(x + 168));
        line.setAttribute('y1', '56');
        line.setAttribute('x2', String(x + 186));
        line.setAttribute('y2', '56');
        line.setAttribute('stroke', 'rgba(248,229,109,0.65)');
        line.setAttribute('stroke-width', '1.6');
        svg.append(line);

        const head = document.createElementNS(NS, 'polygon');
        head.setAttribute('points', `${x + 182},51 ${x + 190},56 ${x + 182},61`);
        head.setAttribute('fill', '#f8e56d');
        svg.append(head);
      }
    });
    return svg;
  };

  let bodyEl;
  if (activeTab === 'runtimes') {
    const runtimes = [
      ['python-3.12-hermetic', 'hermetic_none', 'readonly_rootfs', 'max_pids 64'],
      ['node-22-hermetic', 'hermetic_none', 'readonly_rootfs', 'max_pids 64'],
      ['rust-1.85-hermetic', 'hermetic_none', 'readonly_rootfs', 'max_pids 64'],
      ['raw-elf-x86_64', 'hermetic_none', 'readonly_rootfs', 'max_pids 64'],
    ];
    const rtList = h('div', 'io-dir-list');
    rtList.append(
      h(
        'div',
        'io-dir-row io-dir-head',
        h('span', null, 'RUNTIME MANIFEST'),
        h('span', null, 'NETWORK'),
        h('span', null, 'ROOTFS'),
        h('span', null, 'PROCESS CAP'),
        h('span', 'io-dir-acts-head', 'UNKNOWN RUNTIME'),
      ),
    );
    for (const [id, net, fsMode, pids] of runtimes) {
      rtList.append(
        h(
          'div',
          'io-dir-row',
          h('div', 'io-dir-ep mono', id),
          h('div', null, h('span', 'io-dir-badge', net)),
          h('div', 'io-dir-ep mono', fsMode),
          h('div', 'io-dir-ep mono', pids),
          h('div', 'io-dir-acts', h('span', 'bp-status-pill', h('span', 'dot'), 'DENY ON MISS')),
        ),
      );
    }
    const backends = h(
      'div',
      'nl-panel',
      h('div', 'nl-panel-head', h('span', 'nl-panel-title', 'PLUGGABLE DECENTRALIZED MICROVM BACKENDS')),
      h(
        'div',
        'nl-panel-body',
        h(
          'div',
          'nl-grant-row',
          h(
            'div',
            'nl-grant-copy',
            h('span', 'nl-grant-title', 'BlaxelBackend (Day 1 Default)'),
            h('span', 'nl-grant-code', 'https://api.blaxel.ai/v0 - proxy firewall with empty allowedDomains, empty runtime envs and unconditional DELETE teardown.'),
          ),
          h('span', 'bp-status-pill', h('span', 'dot'), 'DEFAULT'),
        ),
        h(
          'div',
          'nl-grant-row',
          h(
            'div',
            'nl-grant-copy',
            h('span', 'nl-grant-title', 'BeamCloudBackend (Switchable)'),
            h('span', 'nl-grant-code', 'https://api.beam.cloud/v1 - use_vm true, block_network true, keep_warm_seconds 0 and unconditional DELETE teardown.'),
          ),
          h('span', 'bp-status-pill paused', h('span', 'dot off'), 'STANDBY'),
        ),
        h(
          'div',
          'nl-grant-row',
          h(
            'div',
            'nl-grant-copy',
            h('span', 'nl-grant-title', 'Host / Local Container Execution'),
            h('span', 'nl-grant-code', 'DETONATE_BACKEND strictly refuses local, docker and direct host execution paths.'),
          ),
          h('span', 'bp-status-pill paused', h('span', 'dot off'), 'BLOCKED'),
        ),
      ),
    );
    bodyEl = h(
      'div',
      'det-tab-body',
      h(
        'div',
        'nl-panel',
        h('div', 'nl-panel-head', h('span', 'nl-panel-title', 'PINNED IMMUTABLE RUNTIME MANIFESTS (runtimes.gaplune)')),
        rtList,
      ),
      backends,
    );
  } else if (activeTab === 'tiers') {
    const tiers = [
      ['micro-5s', '5 s max execution', '$0.10 USDC', 'Per run', 'Single short snippet or check'],
      ['standard-30s', '30 s max execution', '$0.35 USDC', 'Per run', 'Standard test or script detonation'],
      ['build-120s', '120 s max execution', '$0.75 USDC', 'Per run', 'Full compile or heavy artifact test'],
      ['FA.CREDIT.VOUCHER', 'Prepaid credit pack', '$2.00 USDC', '$2.20 credit', 'Sequential voucher ledger refusing overspend'],
    ];
    const tList = h('div', 'io-dir-list');
    tList.append(
      h(
        'div',
        'io-dir-row io-dir-head',
        h('span', null, 'TIER ID'),
        h('span', null, 'PRICE'),
        h('span', null, 'ALLOWANCE'),
        h('span', null, 'MODE'),
        h('span', 'io-dir-acts-head', 'PURPOSE'),
      ),
    );
    for (const [id, allowance, price, mode, note] of tiers) {
      tList.append(
        h(
          'div',
          'io-dir-row',
          h('div', 'io-dir-ep mono', id),
          h('div', null, h('span', 'io-dir-badge', price)),
          h('div', 'io-dir-ep mono', allowance),
          h('div', 'io-dir-ep mono', mode),
          h('div', 'io-dir-acts', h('span', 'io-dir-meta', note)),
        ),
      );
    }
    bodyEl = h(
      'div',
      'det-tab-body',
      h(
        'div',
        'nl-panel',
        h('div', 'nl-panel-head', h('span', 'nl-panel-title', 'LOCKED DETONATE PRICING CATALOG')),
        tList,
      ),
      h(
        'div',
        'nl-panel',
        h('div', 'nl-panel-head', h('span', 'nl-panel-title', 'SETTLEMENT & RELEASE GATE')),
        h(
          'div',
          'nl-panel-body',
          h(
            'div',
            'nl-grant-row',
            h(
              'div',
              'nl-grant-copy',
              h('span', 'nl-grant-title', 'Dual Settlement Rails (Base plus Solana)'),
              h('span', 'nl-grant-code', 'Verified through AEP 402 edge admission with prepaid voucher overspend checks before MicroVM allocation.'),
            ),
            h('span', 'bp-status-pill paused', h('span', 'dot off'), 'STAGING HOLD'),
          ),
          h(
            'div',
            'nl-grant-row',
            h(
              'div',
              'nl-grant-copy',
              h('span', 'nl-grant-title', 'Zero Unpaid Spawns'),
              h('span', 'nl-grant-code', 'Unpaid requests and placeholder payTo claims are refused before any sandbox backend call.'),
            ),
            h('span', 'bp-status-pill', h('span', 'dot'), 'DENY ON MISS'),
          ),
        ),
      ),
    );
  } else if (activeTab === 'verifier') {
    const ta = h('textarea', 'panel-input det-verifier-ta');
    ta.rows = 8;
    ta.placeholder = 'Paste a Detonate jcs-v1 receipt JSON payload to run structural field checks...';
    ta.value = state.detonateReceiptInput || '';
    const outBox = h('div', 'det-verdict-box mono', state.detonateReceiptResult || 'Waiting for receipt JSON. Full Ed25519 plus ML-DSA-65 cryptographic verification runs offline via detonate-verify CLI.');
    const runPrecheck = () => {
      state.detonateReceiptInput = ta.value;
      const raw = ta.value.trim();
      if (!raw) {
        state.detonateReceiptResult = 'DENY: Empty receipt input.';
      } else {
        try {
          const obj = JSON.parse(raw);
          const issues = [];
          if (!obj || typeof obj !== 'object' || Array.isArray(obj)) issues.push('root must be a JSON object');
          if (!obj.receipt_id || typeof obj.receipt_id !== 'string') issues.push('missing string receipt_id');
          if (!obj.tier || typeof obj.tier !== 'string') issues.push('missing string tier');
          if (typeof obj.ts_ms !== 'number' || !Number.isInteger(obj.ts_ms) || obj.ts_ms <= 0) {
            issues.push('ts_ms must be a strictly positive integer (RFC 3339 strings refused)');
          }
          if (!obj.audit_merkle_root || typeof obj.audit_merkle_root !== 'string') {
            issues.push('missing audit_merkle_root');
          }
          const sigs = obj.signatures || {};
          if (!sigs.ed25519) issues.push('missing signatures.ed25519');
          if (!sigs.ml_dsa_65) issues.push('missing signatures.ml_dsa_65');
          const tee = String(obj.tee_type || '').toLowerCase();
          if ((tee === 'intel_tdx_dcap' || tee === 'amd_sev_snp') && !obj.attestation_quote) {
            issues.push(`tee_type ${tee} requires report_data-bound attestation_quote`);
          }
          state.detonateReceiptResult = issues.length
            ? `STRUCTURAL DENY (${issues.length}): ${issues.join('; ')}`
            : 'STRUCTURAL PRE-CHECK PASS: run detonate-verify CLI offline with pinned public keys to verify Ed25519 plus ML-DSA-65 signatures.';
        } catch (err) {
          state.detonateReceiptResult = `DENY: Invalid JSON (${String(err?.message || err)})`;
        }
      }
      outBox.textContent = state.detonateReceiptResult;
    };
    bodyEl = h(
      'div',
      'det-tab-body',
      h(
        'div',
        'nl-panel',
        h('div', 'nl-panel-head', h('span', 'nl-panel-title', 'RECEIPT STRUCTURAL PRE-CHECK (jcs-v1)')),
        h(
          'div',
          'nl-panel-body',
          h('div', 'nl-empty-copy', 'Checks required Detonate receipt fields, integer ts_ms rules and non-spoofing TEE quote rules locally in the browser. Cryptographic signature verification executes strictly offline via the detonate-verify CLI binary.'),
          ta,
          h(
            'div',
            'bp-head-acts',
            btn('Run Structural Pre-Check', 'y sm', runPrecheck, 'verified_user'),
            btn('Clear', 'line sm', () => {
              state.detonateReceiptInput = '';
              state.detonateReceiptResult = '';
              ta.value = '';
              outBox.textContent = 'Waiting for receipt JSON. Full Ed25519 plus ML-DSA-65 cryptographic verification runs offline via detonate-verify CLI.';
            }),
          ),
          outBox,
        ),
      ),
    );
  } else {
    bodyEl = h(
      'div',
      'det-tab-body',
      h(
        'div',
        'nl-panel',
        h('div', 'nl-panel-head', h('span', 'nl-panel-title', '5-STAGE RFC 6962 EXECUTION AUDIT LIFECYCLE')),
        h('div', 'nl-panel-body', lifecycleSvg()),
      ),
      h(
        'div',
        'nl-panel',
        h('div', 'nl-panel-head', h('span', 'nl-panel-title', 'ISOLATION & CRYPTOGRAPHIC CONTROLS')),
        h(
          'div',
          'nl-panel-body',
          h(
            'div',
            'nl-grant-row',
            h(
              'div',
              'nl-grant-copy',
              h('span', 'nl-grant-title', 'Hybrid Post-Quantum E2EE Envelope'),
              h('span', 'nl-grant-code', 'ml-kem-768+x25519-chacha20poly1305 with Zeroize on Drop. Payloads decrypt strictly inside RAM scratch.'),
            ),
            h('span', 'bp-status-pill', h('span', 'dot'), 'FIPS 203'),
          ),
          h(
            'div',
            'nl-grant-row',
            h(
              'div',
              'nl-grant-copy',
              h('span', 'nl-grant-title', 'RamScratchGuard Zeroization'),
              h('span', 'nl-grant-code', 'Stages payloads inside /dev/shm/detonate and overwrites every regular file with zeros before unlink on exit, timeout or panic.'),
            ),
            h('span', 'bp-status-pill', h('span', 'dot'), 'RAII DROP'),
          ),
          h(
            'div',
            'nl-grant-row',
            h(
              'div',
              'nl-grant-copy',
              h('span', 'nl-grant-title', 'Dual-Signed Witness & ERC-8004 Hash'),
              h('span', 'nl-grant-code', 'Ed25519 plus FIPS 204 ML-DSA-65 receipts with sub-1-KiB header witnesses and non-spoofing TEE attestation checks.'),
            ),
            h('span', 'bp-status-pill', h('span', 'dot'), 'FIPS 204'),
          ),
          h(
            'div',
            'bp-head-acts',
            btn('Open NLA Fa Capabilities', 'y sm', () => go({ name: 'settings', section: 'capabilities' }), 'shopping_cart'),
            btn('Verify Receipt JSON', 'line sm', () => { state.detonateTab = 'verifier'; render(); }, 'verified_user'),
            btn('Open Security', 'line sm', () => go({ name: 'security' }), 'shield'),
          ),
        ),
      ),
    );
  }

  return aepTag(
    h(
      'div',
      'bp-focus-window',
      h('div', 'bp-focus-kicker', 'PAID ADD-ON / EPHEMERAL CODE DETONATION'),
      h(
        'div',
        'nl-head-row',
        h(
          'div',
          'bp-head-copy',
          h('h1', 'bp-title', 'DETONATE'),
          h('div', 'bp-sub', 'Hermetic ephemeral code execution inside decentralized MicroVMs with RAM scratch wiping and dual-signed offline-verifiable receipts.'),
        ),
        h('div', 'bp-head-acts', h('span', 'bp-status-pill paused', h('span', 'dot off'), 'NLA FA ADD-ON')),
      ),
      h(
        'div',
        'nl-kpi-grid cols-3',
        kpiCard('ISOLATION', h('span', 'nl-kpi-text', 'MICROVM'), 'HERMETIC / ZERO EGRESS'),
        kpiCard('RECEIPT CRYPTO', h('span', 'nl-kpi-text', 'ML-DSA-65'), 'PLUS ED25519 + MERKLE'),
        kpiCard('LOCAL HOST RUN', h('span', 'nl-kpi-text ok', 'BLOCKED'), 'DECENTRALIZED ONLY'),
      ),
      h(
        'div',
        'ap-tabs',
        makeTab('overview', 'Overview & Lifecycle'),
        makeTab('runtimes', 'Runtimes & Backends'),
        makeTab('tiers', 'Tiers & Credits'),
        makeTab('verifier', 'Receipt Verifier'),
      ),
      bodyEl,
    ),
    'BP-DT-00001',
  );
}

export function buildTopologyView(ctx) {
  const { h, btn, kpiCard, numOut, aepTag, go, state, refreshAll } = ctx;
  const topo = state.topology || {};
  const units = Array.isArray(topo.units) ? topo.units : [];
  const plugs = Array.isArray(topo.boundary_plugs) ? topo.boundary_plugs : [];
  const wires = Array.isArray(topo.wires) ? topo.wires : [];
  const violations = Array.isArray(topo.violations) ? topo.violations : [];
  const verified = Boolean(topo.verified && violations.length === 0);
  const digest = String(topo.topology_digest_sha256 || 'pending');
  const gapSrc = String(topo.gap_source || '');
  const showSource = Boolean(state.topologyShowGap);

  const SVG_NS = 'http://www.w3.org/2000/svg';
  const sEl = (tag, attrs = {}, text = null) => {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
    if (text !== null) el.textContent = String(text);
    return el;
  };

  // Layout circular MIMO-FSM units in GAP blue (#4DC8E0) over #020208 obsidian.
  const W = 1120;
  const H = 560;
  const svg = sEl('svg', {
    viewBox: `0 0 ${W} ${H}`,
    class: 'vgap-svg',
    role: 'img',
    'aria-label': 'Visual GAP Capability Topology',
  });
  svg.append(sEl('rect', { x: 0, y: 0, width: W, height: H, fill: '#020208' }));

  // AEP Execution Boundary enclosing isolated .nlab bundles and units.
  const sbX = 270;
  const sbY = 64;
  const sbW = 580;
  const sbH = 432;
  svg.append(
    sEl('rect', {
      x: sbX,
      y: sbY,
      width: sbW,
      height: sbH,
      rx: 18,
      fill: '#060A14',
      stroke: '#4DC8E0',
      'stroke-width': 2,
      'stroke-dasharray': '10 6',
    }),
  );
  svg.append(
    sEl(
      'text',
      {
        x: sbX + 18,
        y: sbY + 26,
        fill: '#4DC8E0',
        'font-family': 'JetBrains Mono, monospace',
        'font-size': 12,
        'letter-spacing': 2,
      },
      'AEP EXECUTION BOUNDARY - VALIDATION WALLS ACTIVE',
    ),
  );

  const leftCaps = units.filter((u) => u.kind === 'BoundaryCapability' || u.id === 'base_node');
  const centerUnits = units.filter((u) => u.in_sandbox);
  const rightSinks = units.filter((u) => !u.in_sandbox && u.kind !== 'BoundaryCapability' && u.id !== 'base_node');

  const pos = new Map();
  const placeColumn = (list, x, top, bottom) => {
    const step = list.length > 1 ? (bottom - top) / (list.length - 1) : 0;
    list.forEach((u, i) => {
      const y = list.length === 1 ? (top + bottom) / 2 : top + i * step;
      pos.set(u.id, { x, y, r: u.in_sandbox ? 54 : 44 });
    });
  };
  placeColumn(leftCaps, 128, 120, 440);
  placeColumn(centerUnits, 560, 155, 405);
  placeColumn(rightSinks, 985, 180, 380);

  // Draw wires first with explicit GAP-blue or crimson DENY on miss strokes.
  for (const w of wires) {
    const a = pos.get(w.from_unit);
    const b = pos.get(w.to_unit);
    if (!a || !b) continue;
    const isDeny = w.verdict !== 'ALLOW';
    const stroke = isDeny ? '#FF3B4E' : w.wire_kind === 'Capability' ? '#4DC8E0' : '#FFFFFF';
    const x1 = a.x + a.r;
    const y1 = a.y;
    const x2 = b.x - b.r;
    const y2 = b.y;
    const mx = (x1 + x2) / 2;
    svg.append(
      sEl('path', {
        d: `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`,
        fill: 'none',
        stroke,
        'stroke-width': isDeny ? 3 : 2.2,
        'stroke-dasharray': isDeny ? '6 4' : 'none',
      }),
    );
    // Boundary plug diamond where capability wire enters AEP Execution Boundary.
    if (w.wire_kind === 'Capability' && a.x < sbX && b.x > sbX) {
      const t = (sbX - x1) / Math.max(1, x2 - x1);
      const py = y1 + (y2 - y1) * t;
      svg.append(
        sEl('rect', {
          x: sbX - 7,
          y: py - 7,
          width: 14,
          height: 14,
          transform: `rotate(45 ${sbX} ${py})`,
          fill: '#020208',
          stroke,
          'stroke-width': 2.2,
        }),
      );
    }
  }

  // Draw circular MIMO-FSM units and radial perimeter pins.
  for (const u of units) {
    const p = pos.get(u.id);
    if (!p) continue;
    const denied = u.state === 'denied' || u.state === 'degraded' || u.state === 'failed';
    const ring = denied ? '#FF3B4E' : '#4DC8E0';
    svg.append(
      sEl('circle', {
        cx: p.x,
        cy: p.y,
        r: p.r,
        fill: '#0A0A14',
        stroke: ring,
        'stroke-width': 2.5,
      }),
    );
    svg.append(
      sEl('circle', {
        cx: p.x,
        cy: p.y,
        r: p.r - 8,
        fill: 'none',
        stroke: ring,
        'stroke-width': 1,
        'stroke-dasharray': '4 4',
      }),
    );
    const ins = Array.isArray(u.inputs) ? u.inputs : [];
    ins.forEach((pin, idx) => {
      const span = Math.min(1.4, Math.max(0.4, (ins.length - 1) * 0.35));
      const ang = Math.PI - span / 2 + (ins.length > 1 ? (idx * span) / (ins.length - 1) : 0);
      const px = p.x + Math.cos(ang) * p.r;
      const py = p.y + Math.sin(ang) * p.r;
      svg.append(
        sEl('circle', {
          cx: px,
          cy: py,
          r: 5,
          fill: pin.mode === 'Barrier' ? '#4DC8E0' : '#FFFFFF',
          stroke: '#020208',
          'stroke-width': 1.5,
        }),
      );
    });
    const outs = Array.isArray(u.outputs) ? u.outputs : [];
    outs.forEach((pin, idx) => {
      const span = Math.min(1.4, Math.max(0.4, (outs.length - 1) * 0.35));
      const ang = -span / 2 + (outs.length > 1 ? (idx * span) / (outs.length - 1) : 0);
      const px = p.x + Math.cos(ang) * p.r;
      const py = p.y + Math.sin(ang) * p.r;
      svg.append(
        sEl('circle', {
          cx: px,
          cy: py,
          r: 5,
          fill: '#4DC8E0',
          stroke: '#020208',
          'stroke-width': 1.5,
        }),
      );
    });
    const shortLabel = String(u.label || u.id).slice(0, 14);
    svg.append(
      sEl(
        'text',
        {
          x: p.x,
          y: p.y - 3,
          'text-anchor': 'middle',
          fill: '#FFFFFF',
          'font-family': 'Space Grotesk, sans-serif',
          'font-size': 12,
          'font-weight': 700,
        },
        shortLabel,
      ),
    );
    svg.append(
      sEl(
        'text',
        {
          x: p.x,
          y: p.y + 14,
          'text-anchor': 'middle',
          fill: denied ? '#FF3B4E' : '#4DC8E0',
          'font-family': 'JetBrains Mono, monospace',
          'font-size': 10,
        },
        String(u.state || u.kind).toUpperCase(),
      ),
    );
  }

  const graphPanel = h(
    'div',
    'nl-panel vgap-panel',
    h(
      'div',
      'nl-panel-head',
      h('span', 'nl-panel-title', 'VISUAL GAP CIRCULAR MIMO-FSM TOPOLOGY (gap.aep.vgraph.v1)'),
      h(
        'div',
        'bp-head-acts',
        btn(showSource ? 'Show Circular Graph' : 'Inspect Canonical .gap IR', 'line sm', () => {
          state.topologyShowGap = !state.topologyShowGap;
          ctx.render();
        }),
        btn('Export Canonical .gap', 'line sm', () => {
          const text = gapSrc || 'schema_id: gap.aep.vgraph.v1\n';
          const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
          const url = URL.createObjectURL(blob);
          const link = document.createElement('a');
          link.href = url;
          link.download = 'baseplate-topology.gap';
          link.click();
          URL.revokeObjectURL(url);
        }),
        btn('Refresh Topology', 'line sm', () => refreshAll(), 'refresh'),
      ),
    ),
    showSource
      ? h('pre', 'vgap-source-pre', gapSrc || 'schema_id: gap.aep.vgraph.v1')
      : h('div', 'vgap-canvas-wrap', svg),
  );

  const violationsPanel = h(
    'div',
    'nl-panel',
    h('div', 'nl-panel-head', h('span', 'nl-panel-title', `VERIFICATION VERDICTS (${violations.length} VIOLATIONS)`)),
    violations.length === 0
      ? h('div', 'nl-panel-body', h('div', 'nl-grant-row', h('span', 'nl-grant-title', 'All installed signed bundles satisfy explicit capability boundary plugs with zero ambient authority.')))
      : h(
          'div',
          'nl-panel-body',
          ...violations.map((v) =>
            h(
              'div',
              'nl-grant-row',
              h('div', 'nl-grant-copy', h('span', 'nl-grant-title', `${v.verdict}: ${v.scope}`), h('span', 'nl-grant-code', v.detail)),
            ),
          ),
        ),
  );

  return aepTag(
    h(
      'div',
      'bp-page vgap-page',
      h(
        'div',
        'nl-head-row',
        h(
          'div',
          'bp-head-copy',
          h('h1', 'bp-title', 'VISUAL GAP TOPOLOGY'),
          h('div', 'bp-sub', 'Live circular MIMO-FSM capability graph projected from signed .nlab bundles, Base Nodelets, plain-word grants and Base Node Validation Walls.'),
        ),
        h(
          'div',
          'bp-head-acts',
          btn('Control Canvas', 'line sm', () => go({ name: 'canvas' })),
          btn('Security', 'line sm', () => go({ name: 'security' }), 'verified_user'),
        ),
      ),
      h(
        'div',
        'nl-kpi-grid cols-4',
        kpiCard('VERIFICATION', h('span', verified ? 'vgap-ok' : 'vgap-deny', verified ? 'VERIFIED' : 'DENY ON MISS'), 'STATIC PROOF'),
        kpiCard('CIRCULAR UNITS', numOut(String(units.length)), `${plugs.length} BOUNDARY PLUGS`),
        kpiCard('CAPABILITY WIRES', numOut(String(wires.length)), 'ZERO AMBIENT'),
        kpiCard('TOPOLOGY DIGEST', numOut(digest.slice(0, 16)), 'SHA-256'),
      ),
      graphPanel,
      violationsPanel,
    ),
    'BP-VG-00001',
  );
}
