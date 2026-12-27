(() => {
  'use strict';

  // SECURITY INVARIANT:
  // Every string originating from agent logs, transcripts, commands, or thinking traces
  // is treated as hostile untrusted input. Never assign untrusted content to innerHTML.
  // Construct all UI strictly via createElement() + textContent.

  const state = {
    view: 'feed',
    sessions: [],
    events: [],
    counts: { total: 0, actions: 0, exec: 0, thinking: 0, logs: 0, response: 0, alerts: 0, system: 0 },
    processes: [],
    commands: [],
    sources: [],
    sparkline: [],
    posture: { listening_ports: 0, csp_mode: 'SHA-256 Strict', alerts_by_severity: {}, redaction_by_type: {} },
    totalStored: 0,
    selectedSession: '',
    activeKind: 'ALL',
    search: '',
    liveTail: true,
    selectedEventId: null,
    selectedEventDetail: null,
    inspectorTab: 'overview',
    flagged: [],
    paletteItems: [],
  };

  let rpcSeq = 1;
  const pendingRPC = new Map();
  let searchTimer = null;
  let toastTimer = null;

  const $ = (id) => document.getElementById(id);

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function fmtTime(iso) {
    if (!iso) return '--:--:--';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso).slice(11, 19);
    return d.toTimeString().slice(0, 8);
  }

  function fmtNum(n) {
    n = Number(n || 0);
    if (n >= 1000000) return (n / 1000000).toFixed(1) + 'M';
    if (n >= 1000) return (n / 1000).toFixed(1) + 'k';
    return String(n);
  }

  function fmtBytes(b) {
    b = Number(b || 0);
    if (b >= 1048576) return (b / 1048576).toFixed(1) + ' MB';
    if (b >= 1024) return (b / 1024).toFixed(1) + ' KB';
    return b + ' B';
  }

  function showToast(msg) {
    const t = $('toast');
    t.textContent = msg;
    t.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.add('hidden'), 3600);
  }

  // ---- Native WebView2 COM IPC (zero HTTP, zero localhost ports) ----
  function rpc(method, payload) {
    return new Promise((resolve, reject) => {
      const id = 'r' + (rpcSeq++);
      pendingRPC.set(id, { resolve, reject });
      try {
        window.chrome.webview.postMessage(JSON.stringify({ id, method, payload: payload || {} }));
      } catch (err) {
        pendingRPC.delete(id);
        reject(err);
      }
      setTimeout(() => {
        if (pendingRPC.has(id)) {
          pendingRPC.delete(id);
          reject(new Error('IPC timeout'));
        }
      }, 8000);
    });
  }

  if (window.chrome && window.chrome.webview) {
    window.chrome.webview.addEventListener('message', (evt) => {
      let msg = evt.data;
      if (typeof msg === 'string') {
        try { msg = JSON.parse(msg); } catch { return; }
      }
      if (!msg || typeof msg !== 'object') return;
      // Ignore raw echoed requests from go-webview2's MessageReceived echo.
      if (msg.type === 'response' && msg.id && pendingRPC.has(msg.id)) {
        const entry = pendingRPC.get(msg.id);
        pendingRPC.delete(msg.id);
        if (msg.ok) entry.resolve(msg.payload);
        else entry.reject(new Error(msg.error || 'IPC error'));
        return;
      }
      if (msg.type === 'delta' && msg.payload) {
        applyDelta(msg.payload);
      }
    });
  }

  function updateWhisper() {
    const sev = state.posture.alerts_by_severity || {};
    const crit = sev.critical || 0;
    const red = state.posture.secrets_redacted_total || 0;
    let txt = 'All agents behaving. Suspiciously quiet...';
    if (crit > 0) txt = 'YOLO maneuver detected — ' + crit + ' critical flag(s) caught';
    else if (red > 0) txt = 'Shielded ' + red + ' secret(s) before they hit your eyes';
    else if (state.counts.thinking > 0) txt = 'Brainwaves intercepted (' + fmtNum(state.counts.thinking) + ' traces)';
    $('status-whisper').textContent = txt;
  }

  function updateKPIs() {
    const activeAgents = state.sessions.filter((s) => s.status === 'active').length;
    const sev = state.posture.alerts_by_severity || {};
    const totalFlags = (sev.critical || 0) + (sev.high || 0) + (sev.warn || 0);
    let obsTok = 0;
    for (const s of state.sessions) obsTok += (s.input_tokens || 0) + (s.output_tokens || 0);

    $('kpi-agents').textContent = String(activeAgents || state.sessions.length);
    $('kpi-events').textContent = fmtNum(state.counts.total);
    $('kpi-risks').textContent = fmtNum(totalFlags);
    $('kpi-redacted').textContent = fmtNum(state.posture.secrets_redacted_total || 0);
    $('kpi-tokens').textContent = fmtNum(obsTok);
    $('buffer-meter').textContent = state.totalStored.toLocaleString() + ' / 50,000 buffered';

    $('fc-all').textContent = fmtNum(state.counts.total);
    $('fc-action').textContent = fmtNum(state.counts.actions);
    $('fc-exec').textContent = fmtNum(state.counts.exec);
    $('fc-thinking').textContent = fmtNum(state.counts.thinking);
    $('fc-log').textContent = fmtNum(state.counts.logs);
    $('fc-alerts').textContent = fmtNum((sev.critical || 0) + (sev.high || 0) + (sev.warn || 0));

    const badge = $('nav-alert-badge');
    const hiCrit = (sev.critical || 0) + (sev.high || 0);
    if (hiCrit > 0) {
      badge.textContent = String(hiCrit);
      badge.classList.remove('hidden');
    } else {
      badge.classList.add('hidden');
    }
    if (state.posture.demo_mode) $('demo-pill').classList.remove('hidden');
    updateWhisper();
  }

  // ---- Live 60s Canvas Heartbeat ----
  function drawSparkline() {
    const canvas = $('heartbeat-canvas');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    // Subtle baseline grid
    ctx.strokeStyle = 'rgba(148, 163, 184, 0.12)';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(0, h - 1);
    ctx.lineTo(w, h - 1);
    ctx.stroke();

    const data = state.sparkline || [];
    if (!data.length) return;
    let maxVal = 3;
    for (const b of data) {
      const sum = (b.actions || 0) + (b.thinking || 0) + (b.alerts || 0);
      if (sum > maxVal) maxVal = sum;
    }
    const barW = w / data.length;
    for (let i = 0; i < data.length; i++) {
      const b = data[i];
      const x = i * barW;
      let y = h - 2;
      const drawSeg = (val, color) => {
        if (!val) return;
        const bh = Math.max(2, (val / maxVal) * (h - 6));
        ctx.fillStyle = color;
        ctx.fillRect(x + 0.5, y - bh, Math.max(1.5, barW - 1.2), bh);
        y -= bh;
      };
      drawSeg(b.actions, 'rgba(34, 211, 238, 0.85)');
      drawSeg(b.thinking, 'rgba(167, 139, 250, 0.88)');
      drawSeg(b.alerts, 'rgba(244, 63, 94, 0.95)');
    }
  }

  // ---- Pure-DOM Fleet Tree ----
  function renderFleet() {
    const host = $('fleet-list');
    clearNode(host);
    $('fleet-count').textContent = String(state.sessions.length);

    const allBtn = el('button', 'session-item' + (state.selectedSession === '' ? ' active' : ''));
    allBtn.type = 'button';
    const allTop = el('div', 'sess-top');
    allTop.appendChild(el('span', 'sess-dot active'));
    allTop.appendChild(el('span', 'sess-title', 'ALL FLEET'));
    allBtn.appendChild(allTop);
    const allSub = el('div', 'sess-sub');
    allSub.appendChild(el('span', '', state.sessions.length + ' session(s)'));
    allSub.appendChild(el('span', '', fmtNum(state.counts.total) + ' ev'));
    allBtn.appendChild(allSub);
    allBtn.addEventListener('click', () => {
      state.selectedSession = '';
      renderFleet();
      refreshQuery();
    });
    host.appendChild(allBtn);

    const groups = new Map();
    for (const s of state.sessions) {
      const g = (s.agent_type || 'custom').toUpperCase();
      if (!groups.has(g)) groups.set(g, []);
      groups.get(g).push(s);
    }

    for (const [groupName, items] of groups.entries()) {
      host.appendChild(el('div', 'fleet-group-label', groupName + ' · ' + items.length));
      for (const s of items) {
        const cls = 'session-item' + (state.selectedSession === s.id ? ' active' : '') + (s.nesting_depth > 0 || s.parent_id ? ' nested' : '');
        const btn = el('button', cls);
        btn.type = 'button';
        const top = el('div', 'sess-top');
        top.appendChild(el('span', 'sess-dot' + (s.status === 'active' ? ' active' : '')));
        top.appendChild(el('span', 'sess-title', s.title || s.id.slice(0, 8)));
        if (s.highest_risk && s.highest_risk !== 'info') {
          top.appendChild(el('span', 'mini-pill pill-' + s.highest_risk, s.highest_risk.toUpperCase()));
        }
        btn.appendChild(top);
        const sub = el('div', 'sess-sub');
        sub.appendChild(el('span', '', (s.workspace || 'local')));
        sub.appendChild(el('span', '', fmtNum(s.event_count) + ' ev'));
        btn.appendChild(sub);
        btn.addEventListener('click', () => {
          state.selectedSession = s.id;
          renderFleet();
          refreshQuery();
        });
        host.appendChild(btn);
      }
    }
  }

  // ---- Pure-DOM Event Stream ----
  function renderStream() {
    const host = $('event-stream');
    clearNode(host);
    if (!state.events.length) {
      host.appendChild(el('div', 'empty-state', 'No events match this filter yet. AgentStalker is watching silently.'));
      $('btn-load-more').classList.add('hidden');
      return;
    }

    const frag = document.createDocumentFragment();
    for (const ev of state.events) {
      const row = el('button', 'ev-row kind-' + ev.kind + ' risk-' + (ev.risk_level || 'info') + (state.selectedEventId === ev.id ? ' selected' : ''));
      row.type = 'button';
      row.appendChild(el('span', 'ev-time', fmtTime(ev.timestamp)));
      row.appendChild(el('span', 'ev-kind-chip chip-' + ev.kind, ev.kind));

      const main = el('div', 'ev-main');
      main.appendChild(el('div', 'ev-title', ev.title || '(empty event)'));
      const metaParts = [ev.agent_type, ev.session_title || ev.session_id];
      if (ev.tool_name) metaParts.push(ev.tool_name);
      if (ev.workspace) metaParts.push(ev.workspace);
      main.appendChild(el('div', 'ev-meta', metaParts.filter(Boolean).join(' · ')));
      row.appendChild(main);

      const badges = el('div', 'ev-badges');
      if (ev.redacted_count > 0) badges.appendChild(el('span', 'mini-pill pill-emerald', '🛡 ' + ev.redacted_count));
      if (ev.exit_code !== undefined && ev.exit_code !== null) {
        badges.appendChild(el('span', 'mini-pill ' + (ev.exit_code === 0 ? 'pill-emerald' : 'pill-warn'), 'exit ' + ev.exit_code));
      }
      if (ev.risk_level && ev.risk_level !== 'info') {
        badges.appendChild(el('span', 'mini-pill pill-' + ev.risk_level, ev.risk_level.toUpperCase()));
      }
      row.appendChild(badges);

      row.addEventListener('click', () => selectEvent(ev.id));
      frag.appendChild(row);
    }
    host.appendChild(frag);
    $('btn-load-more').classList.toggle('hidden', state.events.length < 250);
  }

  async function selectEvent(id) {
    state.selectedEventId = id;
    renderStream();
    try {
      const full = await rpc('getEventDetail', { id });
      state.selectedEventDetail = full;
      renderInspector();
    } catch {
      const fallback = state.events.find((e) => e.id === id) || null;
      state.selectedEventDetail = fallback;
      renderInspector();
    }
  }

  // ---- Pure-DOM JSON Syntax Highlighter (ZERO innerHTML) ----
  function renderJsonTree(obj) {
    const pre = el('pre', 'code-block');
    const appendText = (cls, txt) => {
      const s = document.createElement('span');
      if (cls) s.className = cls;
      s.textContent = txt;
      pre.appendChild(s);
    };
    const walk = (val, indent) => {
      const pad = '  '.repeat(indent);
      if (val === null) { appendText('j-bool', 'null'); return; }
      if (typeof val === 'string') { appendText('j-str', JSON.stringify(val)); return; }
      if (typeof val === 'number') { appendText('j-num', String(val)); return; }
      if (typeof val === 'boolean') { appendText('j-bool', String(val)); return; }
      if (Array.isArray(val)) {
        if (!val.length) { appendText('', '[]'); return; }
        appendText('', '[\n');
        val.forEach((item, i) => {
          appendText('', pad + '  ');
          walk(item, indent + 1);
          appendText('', i < val.length - 1 ? ',\n' : '\n');
        });
        appendText('', pad + ']');
        return;
      }
      if (typeof val === 'object') {
        const keys = Object.keys(val);
        if (!keys.length) { appendText('', '{}'); return; }
        appendText('', '{\n');
        keys.forEach((k, i) => {
          appendText('', pad + '  ');
          appendText('j-key', JSON.stringify(k));
          appendText('', ': ');
          walk(val[k], indent + 1);
          appendText('', i < keys.length - 1 ? ',\n' : '\n');
        });
        appendText('', pad + '}');
      }
    };
    walk(obj, 0);
    return pre;
  }

  function renderInspector() {
    const host = $('inspector-body');
    clearNode(host);
    const ev = state.selectedEventDetail;
    if (!ev) {
      host.appendChild(el('div', 'empty-state', 'Select any event to inspect its redacted payload, thinking trace, and deterministic risk audit.'));
      return;
    }

    if (state.inspectorTab === 'overview') {
      const grid = el('div', 'kv-grid');
      const addKV = (k, v) => {
        if (v === undefined || v === null || v === '') return;
        grid.appendChild(el('div', 'kv-key', k));
        grid.appendChild(el('div', 'kv-val', v));
      };
      addKV('EVENT ID', '#' + ev.id);
      addKV('TIMESTAMP', ev.timestamp);
      addKV('AGENT', ev.agent_type);
      addKV('SESSION', ev.session_title || ev.session_id);
      addKV('KIND', ev.kind);
      addKV('TOOL', ev.tool_name);
      addKV('MODEL', ev.model);
      addKV('EXIT CODE', ev.exit_code !== undefined && ev.exit_code !== null ? String(ev.exit_code) : '');
      addKV('RISK LEVEL', (ev.risk_level || 'info').toUpperCase());
      addKV('REDACTED', ev.redacted_count ? ev.redacted_count + ' (' + (ev.redacted_types || []).join(', ') + ')' : '0');
      addKV('SOURCE', ev.source_path);
      host.appendChild(grid);

      if (ev.command) {
        host.appendChild(el('div', 'kv-key', 'COMMAND LINE'));
        host.appendChild(el('pre', 'code-block', ev.command));
      }
      if (ev.body && ev.kind === 'THINKING') {
        host.appendChild(el('div', 'kv-key', 'THINKING TRACE PREVIEW'));
        host.appendChild(el('div', 'thinking-box', ev.body));
      } else if (ev.body) {
        host.appendChild(el('div', 'kv-key', 'OUTPUT / LOG'));
        host.appendChild(el('pre', 'code-block', ev.body));
      }
      return;
    }

    if (state.inspectorTab === 'payload') {
      if (ev.args_json) {
        host.appendChild(el('div', 'kv-key', 'TOOL ARGUMENTS (REDACTED)'));
        try {
          host.appendChild(renderJsonTree(JSON.parse(ev.args_json)));
        } catch {
          host.appendChild(el('pre', 'code-block', ev.args_json));
        }
      }
      if (ev.body) {
        host.appendChild(el('div', 'kv-key', ev.kind === 'THINKING' ? 'FULL THINKING TRACE' : 'FULL BODY'));
        host.appendChild(el(ev.kind === 'THINKING' ? 'div' : 'pre', ev.kind === 'THINKING' ? 'thinking-box' : 'code-block', ev.body));
      }
      if (!ev.args_json && !ev.body) {
        host.appendChild(el('div', 'empty-state', 'No extra payload attached to this event.'));
      }
      return;
    }

    // risk tab
    const rules = ev.risk_rules || [];
    if (!rules.length) {
      const ok = el('div', 'source-card');
      ok.appendChild(el('div', 'mini-pill pill-emerald', 'CLEAN · NO RULES TRIGGERED'));
      ok.appendChild(el('div', 'risk-card-desc', 'This event passed all zero-token deterministic checks without raising warnings.'));
      host.appendChild(ok);
    } else {
      for (const r of rules) {
        const card = el('div', 'risk-card' + (r.severity === 'warn' ? ' warn' : ''));
        const head = el('div', 'risk-card-head');
        head.appendChild(el('span', '', r.rule_id + ' · ' + r.title));
        head.appendChild(el('span', 'mini-pill pill-' + r.severity, r.severity.toUpperCase()));
        card.appendChild(head);
        card.appendChild(el('div', 'risk-card-desc', r.description));
        if (r.evidence) card.appendChild(el('div', 'risk-evidence', r.evidence));
        host.appendChild(card);
      }
    }
    if (ev.redacted_count > 0) {
      const sh = el('div', 'source-card');
      sh.appendChild(el('div', 'mini-pill pill-emerald', 'SECRET SHIELD ACTIVE · ' + ev.redacted_count + ' SCRUBBED'));
      sh.appendChild(el('div', 'risk-card-desc', 'Matched patterns replaced in Go memory prior to display: ' + (ev.redacted_types || []).join(', ')));
      host.appendChild(sh);
    }
  }

  // ---- View 2: Executables & Radar ----
  function renderRadar() {
    const pHost = $('process-tree');
    clearNode(pHost);
    $('proc-count').textContent = String(state.processes.length);
    if (!state.processes.length) {
      pHost.appendChild(el('div', 'empty-state', 'No matching local agent runtimes detected right now.'));
    } else {
      const pidSet = new Set(state.processes.map((p) => p.pid));
      let maxMem = 128;
      for (const p of state.processes) if (p.memory_mb > maxMem) maxMem = p.memory_mb;
      const sorted = [...state.processes].sort((a, b) => {
        if (a.is_agent !== b.is_agent) return a.is_agent ? -1 : 1;
        return b.memory_mb - a.memory_mb;
      });
      for (const p of sorted) {
        const isChild = pidSet.has(p.ppid) && !p.is_agent;
        const row = el('div', 'proc-row' + (isChild ? ' child' : ''));
        const nameWrap = el('div', '');
        nameWrap.appendChild(el('span', '', p.name + '  '));
        if (p.is_new) nameWrap.appendChild(el('span', 'mini-pill pill-cyan', 'NEW'));
        row.appendChild(nameWrap);
        row.appendChild(el('span', 'mini-pill ' + (p.category === 'shell' ? 'pill-warn' : p.is_agent ? 'pill-cyan' : 'pill-violet'), p.category));
        row.appendChild(el('span', 'pane-meta', 'PID ' + p.pid));
        const memBox = el('div', '');
        memBox.appendChild(el('div', 'pane-meta', p.memory_mb.toFixed(1) + ' MB'));
        const bw = el('div', 'ram-bar-wrap');
        const bar = el('div', 'ram-bar');
        bar.style.width = Math.min(100, (p.memory_mb / maxMem) * 100) + '%';
        bw.appendChild(bar);
        memBox.appendChild(bw);
        row.appendChild(memBox);
        pHost.appendChild(row);
      }
    }

    const cHost = $('command-ledger');
    clearNode(cHost);
    $('cmd-count').textContent = String(state.commands.length);
    if (!state.commands.length) {
      cHost.appendChild(el('div', 'empty-state', 'No shell commands executed yet.'));
    } else {
      for (const c of state.commands) {
        const row = el('div', 'cmd-row');
        row.appendChild(el('span', 'cmd-count-box', c.count + 'x'));
        const mid = el('div', '');
        mid.appendChild(el('div', 'cmd-text', c.command));
        mid.appendChild(el('div', 'ev-meta', (c.binary || 'cmd') + ' · ' + c.last_agent + ' · ' + fmtTime(c.last_seen)));
        row.appendChild(mid);
        row.appendChild(el('span', 'mini-pill ' + (c.highest_risk && c.highest_risk !== 'info' ? 'pill-' + c.highest_risk : 'pill-emerald'), (c.highest_risk || 'info').toUpperCase()));
        cHost.appendChild(row);
      }
    }
  }

  // ---- View 3: Security Matrix ----
  function renderSecurity() {
    const sev = state.posture.alerts_by_severity || {};
    const tHost = $('sec-tiles');
    clearNode(tHost);
    const tiles = [
      ['CRITICAL FLAGS', sev.critical || 0, 'var(--crimson)'],
      ['HIGH FLAGS', sev.high || 0, '#fb7185'],
      ['WARN FLAGS', sev.warn || 0, 'var(--amber)'],
      ['SECRETS SHIELDED', state.posture.secrets_redacted_total || 0, 'var(--emerald)'],
    ];
    for (const [lbl, val, color] of tiles) {
      const tile = el('div', 'sec-tile');
      const v = el('div', 'sec-tile-val', fmtNum(val));
      v.style.color = color;
      tile.appendChild(v);
      tile.appendChild(el('div', 'sec-tile-lbl', lbl));
      tHost.appendChild(tile);
    }

    const fHost = $('flagged-table');
    clearNode(fHost);
    $('flagged-count').textContent = String(state.flagged.length);
    if (!state.flagged.length) {
      fHost.appendChild(el('div', 'empty-state', 'Zero flagged events. Suspiciously disciplined agents today.'));
    } else {
      for (const ev of state.flagged) {
        const row = el('button', 'flag-row');
        row.type = 'button';
        row.appendChild(el('span', 'mini-pill pill-' + ev.risk_level, ev.risk_level.toUpperCase()));
        const mid = el('div', 'ev-main');
        mid.appendChild(el('div', 'ev-title', ev.title));
        const ruleIds = (ev.risk_rules || []).map((r) => r.rule_id).join(', ');
        mid.appendChild(el('div', 'ev-meta', ev.agent_type + ' · ' + (ruleIds || ev.kind)));
        row.appendChild(mid);
        row.appendChild(el('span', 'ev-time', fmtTime(ev.timestamp)));
        row.addEventListener('click', () => {
          switchView('feed');
          selectEvent(ev.id);
        });
        fHost.appendChild(row);
      }
    }

    const rHost = $('redaction-breakdown');
    clearNode(rHost);
    const byType = state.posture.redaction_by_type || {};
    const keys = Object.keys(byType).sort((a, b) => byType[b] - byType[a]);
    if (!keys.length) {
      rHost.appendChild(el('div', 'empty-state', 'No secrets detected in watched logs so far. Redaction engine standing guard.'));
    } else {
      let max = 1;
      for (const k of keys) if (byType[k] > max) max = byType[k];
      for (const k of keys) {
        const item = el('div', 'shield-bar-row');
        const head = el('div', 'shield-bar-head');
        head.appendChild(el('span', '', k));
        head.appendChild(el('span', 'accent-cyan', String(byType[k])));
        item.appendChild(head);
        const bw = el('div', 'ram-bar-wrap');
        const bar = el('div', 'ram-bar');
        bar.style.width = Math.max(8, (byType[k] / max) * 100) + '%';
        bw.appendChild(bar);
        item.appendChild(bw);
        rHost.appendChild(item);
      }
    }
  }

  // ---- View 4: Sources & Plugins ----
  function renderSources() {
    const host = $('sources-grid');
    clearNode(host);
    $('sources-count').textContent = String(state.sources.length);
    for (const s of state.sources) {
      const card = el('div', 'source-card');
      const head = el('div', 'source-head');
      head.appendChild(el('span', '', s.name));
      const pillCls = s.status === 'watching' ? 'pill-emerald' : s.status === 'error' ? 'pill-critical' : 'pill-warn';
      head.appendChild(el('span', 'mini-pill ' + pillCls, (s.status || 'idle').toUpperCase()));
      card.appendChild(head);
      card.appendChild(el('div', 'source-path', s.path));
      const stats = el('div', 'source-stats');
      stats.appendChild(el('span', '', s.files_tracked + ' file(s)'));
      stats.appendChild(el('span', '', fmtBytes(s.bytes_read)));
      stats.appendChild(el('span', '', fmtNum(s.events_emitted) + ' ev'));
      card.appendChild(stats);
      if (s.custom) {
        const rm = el('button', 'mini-btn', 'REMOVE');
        rm.type = 'button';
        rm.addEventListener('click', async () => {
          try {
            const res = await rpc('removeCustomSource', { id: s.id });
            state.sources = res.sources || [];
            renderSources();
            showToast('Removed watcher: ' + s.name);
          } catch (err) { showToast('Error: ' + err.message); }
        });
        card.appendChild(rm);
      }
      host.appendChild(card);
    }
  }

  function renderAirgapModal() {
    const body = $('airgap-details');
    clearNode(body);
    const p = state.posture;
    const grid = el('div', 'kv-grid');
    const row = (k, v) => {
      grid.appendChild(el('div', 'kv-key', k));
      grid.appendChild(el('div', 'kv-val', v));
    };
    row('LISTENING PORTS', String(p.listening_ports || 0) + ' (Verified: zero TCP/UDP listeners)');
    row('IPC TRANSPORT', 'Native WebView2 COM WebMessage (in-process)');
    row('NETWORK POLICY', 'Hard-blocked via WebResourceRequested (403)');
    row('CSP POLICY', p.csp_mode || 'SHA-256 Strict');
    row('STYLE SHA-256', p.style_hash || 'computing...');
    row('SCRIPT SHA-256', p.script_hash || 'computing...');
    row('XSS SHIELD', 'Zero innerHTML — pure DOM textContent only');
    row('DLL LOADER', p.zero_win_loader ? 'Pure-Go native (zero go-winloader reflection)' : 'standard');
    row('READ-ONLY MODE', 'Enabled (no writes to any agent directory)');
    row('TOKENS SPENT', '0 (AgentStalker makes zero LLM calls)');
    row('SECRETS SHIELDED', String(p.secrets_redacted_total || 0));
    row('VERSION', 'AgentStalker v' + (p.engine_version || '0.1.0'));
    body.appendChild(grid);
  }

  function buildFilter(beforeID) {
    const f = { limit: 250 };
    if (state.selectedSession) f.session_id = state.selectedSession;
    if (state.search.trim()) f.search = state.search.trim();
    if (beforeID) f.before_id = beforeID;
    if (state.activeKind === 'ALERTS') f.min_risk = 'warn';
    else if (state.activeKind !== 'ALL') f.kinds = [state.activeKind];
    return f;
  }

  async function refreshQuery(appendOlder) {
    const beforeID = appendOlder && state.events.length ? state.events[state.events.length - 1].id : 0;
    try {
      const res = await rpc('queryEvents', buildFilter(beforeID));
      state.events = appendOlder ? state.events.concat(res.events || []) : (res.events || []);
      state.counts = res.counts || state.counts;
      state.totalStored = res.total_stored || state.totalStored;
      updateKPIs();
      renderStream();
    } catch {}
  }

  function eventMatchesCurrentFilter(ev) {
    if (state.selectedSession && ev.session_id !== state.selectedSession) return false;
    if (state.activeKind === 'ALERTS') {
      if (!ev.risk_level || ev.risk_level === 'info') return false;
    } else if (state.activeKind !== 'ALL' && ev.kind !== state.activeKind) {
      return false;
    }
    if (state.search.trim()) {
      const q = state.search.trim().toLowerCase();
      const hay = ((ev.title || '') + ' ' + (ev.command || '') + ' ' + (ev.tool_name || '') + ' ' + (ev.body || '')).toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  }

  function applyDelta(delta) {
    if (delta.counts) state.counts = delta.counts;
    if (delta.posture) state.posture = delta.posture;
    if (delta.sessions) state.sessions = delta.sessions;
    if (delta.sparkline) state.sparkline = delta.sparkline;
    if (delta.total_stored !== undefined) state.totalStored = delta.total_stored;

    updateKPIs();
    if (delta.sparkline) drawSparkline();
    if (delta.sessions) renderFleet();

    if (delta.events && delta.events.length && state.liveTail) {
      const matching = [];
      for (const ev of delta.events) {
        if (eventMatchesCurrentFilter(ev)) matching.push(ev);
      }
      if (matching.length) {
        matching.reverse();
        state.events = matching.concat(state.events).slice(0, 400);
        if (state.view === 'feed') renderStream();
      }
    }
  }

  async function switchView(name) {
    state.view = name;
    document.querySelectorAll('.nav-tab').forEach((b) => b.classList.toggle('active', b.dataset.view === name));
    document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === 'view-' + name));

    if (name === 'radar') {
      try {
        const res = await rpc('getProcesses', {});
        state.processes = res.processes || [];
        state.commands = res.commands || [];
        renderRadar();
      } catch {}
    } else if (name === 'security') {
      try {
        const res = await rpc('getSecurityMatrix', {});
        state.posture = res.posture || state.posture;
        state.flagged = res.flagged || [];
        renderSecurity();
      } catch {}
    } else if (name === 'sources') {
      try {
        const res = await rpc('getSources', {});
        state.sources = res.sources || [];
        renderSources();
      } catch {}
    }
  }

  async function exportAudit(format) {
    try {
      const res = await rpc('exportReport', {
        format,
        session_id: state.selectedSession,
        alerts_only: false,
      });
      showToast('Redacted report saved → ' + res.path);
    } catch (err) {
      showToast('Export failed: ' + err.message);
    }
  }

  // ---- Command Palette (Ctrl+K) ----
  function openPalette() {
    $('modal-palette').classList.remove('hidden');
    $('palette-input').value = '';
    renderPalette('');
    $('palette-input').focus();
  }

  function renderPalette(query) {
    const q = query.trim().toLowerCase();
    const items = [
      { label: 'View: Live Feed', tag: '1', run: () => switchView('feed') },
      { label: 'View: Executables & Radar', tag: '2', run: () => switchView('radar') },
      { label: 'View: Security Matrix', tag: '3', run: () => switchView('security') },
      { label: 'View: Sources & Plugins', tag: '4', run: () => switchView('sources') },
      { label: 'Filter: Thinking Traces Only', tag: 'FILTER', run: () => setKind('THINKING') },
      { label: 'Filter: Shell Executables Only', tag: 'FILTER', run: () => setKind('EXEC') },
      { label: 'Filter: Risk Alerts Only', tag: 'FILTER', run: () => setKind('ALERTS') },
      { label: 'Filter: Reset All Filters', tag: 'RESET', run: () => resetFilters() },
      { label: 'Export: Redacted Audit (.md)', tag: 'EXPORT', run: () => exportAudit('md') },
      { label: 'Export: Forensic Snapshot (.json)', tag: 'EXPORT', run: () => exportAudit('json') },
      { label: 'Open: Security Self-Audit Modal', tag: 'SECURITY', run: () => { renderAirgapModal(); $('modal-airgap').classList.remove('hidden'); } },
    ];
    for (const s of state.sessions.slice(0, 15)) {
      items.push({
        label: 'Session: ' + (s.title || s.id),
        tag: s.agent_type.toUpperCase(),
        run: () => { state.selectedSession = s.id; switchView('feed'); renderFleet(); refreshQuery(); },
      });
    }
    const filtered = items.filter((it) => !q || it.label.toLowerCase().includes(q) || it.tag.toLowerCase().includes(q));
    state.paletteItems = filtered;
    const host = $('palette-list');
    clearNode(host);
    for (const it of filtered) {
      const btn = el('button', 'pal-item');
      btn.type = 'button';
      btn.appendChild(el('span', '', it.label));
      btn.appendChild(el('span', 'pal-tag', it.tag));
      btn.addEventListener('click', () => {
        $('modal-palette').classList.add('hidden');
        it.run();
      });
      host.appendChild(btn);
    }
  }

  function setKind(kind) {
    state.activeKind = kind;
    document.querySelectorAll('.fpill').forEach((b) => b.classList.toggle('active', b.dataset.kind === kind));
    switchView('feed');
    refreshQuery();
  }

  function resetFilters() {
    state.selectedSession = '';
    state.activeKind = 'ALL';
    state.search = '';
    $('search-input').value = '';
    document.querySelectorAll('.fpill').forEach((b) => b.classList.toggle('active', b.dataset.kind === 'ALL'));
    renderFleet();
    refreshQuery();
  }

  // ---- Wire Events ----
  function initUI() {
    document.querySelectorAll('.nav-tab').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.dataset.view));
    });
    document.querySelectorAll('.fpill').forEach((btn) => {
      btn.addEventListener('click', () => setKind(btn.dataset.kind));
    });
    document.querySelectorAll('.itab').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.inspectorTab = btn.dataset.itab;
        document.querySelectorAll('.itab').forEach((b) => b.classList.toggle('active', b === btn));
        renderInspector();
      });
    });
    $('search-input').addEventListener('input', (e) => {
      state.search = e.target.value;
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => refreshQuery(false), 160);
    });
    $('btn-tail').addEventListener('click', () => {
      state.liveTail = !state.liveTail;
      const b = $('btn-tail');
      b.textContent = state.liveTail ? '● LIVE' : '❚❚ PAUSED';
      b.classList.toggle('live', state.liveTail);
      b.classList.toggle('paused', !state.liveTail);
    });
    $('btn-clear-filter').addEventListener('click', resetFilters);
    $('btn-load-more').addEventListener('click', () => refreshQuery(true));
    $('btn-copy-json').addEventListener('click', async () => {
      if (!state.selectedEventDetail) return;
      try {
        await rpc('copyText', { text: JSON.stringify(state.selectedEventDetail, null, 2) });
        showToast('Copied redacted event JSON to clipboard');
      } catch (err) { showToast('Copy failed: ' + err.message); }
    });
    $('btn-export-md').addEventListener('click', () => exportAudit('md'));
    $('btn-export-json').addEventListener('click', () => exportAudit('json'));
    $('btn-airgap').addEventListener('click', () => {
      renderAirgapModal();
      $('modal-airgap').classList.remove('hidden');
    });
    $('btn-close-airgap').addEventListener('click', () => $('modal-airgap').classList.add('hidden'));
    $('btn-palette').addEventListener('click', openPalette);
    $('palette-input').addEventListener('input', (e) => renderPalette(e.target.value));
    $('palette-input').addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && state.paletteItems.length) {
        $('modal-palette').classList.add('hidden');
        state.paletteItems[0].run();
      }
    });
    $('modal-airgap').addEventListener('click', (e) => {
      if (e.target === $('modal-airgap')) $('modal-airgap').classList.add('hidden');
    });
    $('modal-palette').addEventListener('click', (e) => {
      if (e.target === $('modal-palette')) $('modal-palette').classList.add('hidden');
    });

    $('add-source-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const name = $('src-name').value.trim();
      const path = $('src-path').value.trim();
      const fb = $('src-feedback');
      fb.className = 'form-feedback';
      fb.textContent = '';
      try {
        const res = await rpc('addCustomSource', { name, agent_type: 'custom', path });
        state.sources = res.sources || [];
        renderSources();
        $('src-name').value = '';
        $('src-path').value = '';
        fb.textContent = 'Watcher active!';
      } catch (err) {
        fb.className = 'form-feedback err';
        fb.textContent = err.message;
      }
    });

    document.addEventListener('keydown', (e) => {
      if (e.ctrlKey && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        openPalette();
        return;
      }
      if (e.key === 'Escape') {
        $('modal-airgap').classList.add('hidden');
        $('modal-palette').classList.add('hidden');
        return;
      }
      const tag = (document.activeElement && document.activeElement.tagName) || '';
      if (tag === 'INPUT' || tag === 'TEXTAREA') return;
      if (e.key === '1') switchView('feed');
      if (e.key === '2') switchView('radar');
      if (e.key === '3') switchView('security');
      if (e.key === '4') switchView('sources');
    });

    // Periodic refresh for active Radar / Security views
    setInterval(() => {
      if (state.view === 'radar') {
        rpc('getProcesses', {}).then((res) => {
          state.processes = res.processes || [];
          state.commands = res.commands || [];
          renderRadar();
        }).catch(() => {});
      }
    }, 3000);
  }

  async function boot() {
    initUI();
    try {
      const data = await rpc('bootstrap', {});
      state.sessions = data.sessions || [];
      state.events = data.events || [];
      state.counts = data.counts || state.counts;
      state.processes = data.processes || [];
      state.commands = data.commands || [];
      state.sources = data.sources || [];
      state.sparkline = data.sparkline || [];
      state.posture = data.posture || state.posture;
      state.totalStored = data.total_stored || 0;
      updateKPIs();
      drawSparkline();
      renderFleet();
      renderStream();
      renderInspector();
      if (state.events.length) selectEvent(state.events[0].id);
    } catch (err) {
      showToast('Boot error: ' + err.message);
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
