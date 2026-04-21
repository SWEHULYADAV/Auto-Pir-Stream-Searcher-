/* ════════════════════════════════════════════════════════════════════════════
   AntiPiracy Evidence Collector — frontend controller
   ════════════════════════════════════════════════════════════════════════════ */

/* ─── App state ────────────────────────────────────────────────────────── */
const state = {
  ws: null,
  currentCaseId: null,
  abortController: null,
  startedAt: null,
  elapsedTimer: null,
  liveEvents: [],
  feedFilter: 'all',
  phases: {},           // { stageId: { name, icon, status, startedAt, endedAt, message } }
  phaseOrder: [],
  aiDecisions: [],
  presets: [],
  presetNameTouched: false,
  lastResult: null,
  theme: localStorage.getItem('theme') || 'dark',
  blobUrlCache: new Map(),
  activeDecisionPromptId: null,
  decisionTimer: null,
};

/* Phase definitions — backend stages mapped to user-facing phase groups.
   Each stage in `matches` belongs to its phase. `order` defines display order. */
const PHASE_DEFS = [
  { id: 'init',          name: 'Initialize',          icon: '1', matches: ['start', 'init', 'sys'] },
  { id: 'research',      name: 'Web Research',        icon: '2', matches: ['web_research', 'research', 'web_search'] },
  { id: 'navigation',    name: 'Open Target',         icon: '3', matches: ['navigation', 'goto'] },
  { id: 'challenge',     name: 'Anti-Bot / Challenge',icon: '4', matches: ['challenge'] },
  { id: 'source_nav',    name: 'Source Discovery',    icon: '5', matches: ['source_nav', 'link_sweep'] },
  { id: 'stream_scan',   name: 'Stream Detection',    icon: '6', matches: ['stream_scan'] },
  { id: 'stream_check',  name: 'Live Check',          icon: '7', matches: ['stream_check'] },
  { id: 'verification',  name: 'AI Verification',     icon: '8', matches: ['verification'] },
  { id: 'forensics',     name: 'Forensic Enrichment', icon: '9', matches: ['economic', 'nexus', 'metadata', 'dns', 'asn'] },
  { id: 'report',        name: 'Report Assembly',     icon: '✓', matches: ['screenshots', 'report', 'completion', 'done'] },
];

function stageToPhase(stage) {
  const s = (stage || '').toLowerCase();
  for (const p of PHASE_DEFS) {
    if (p.matches.some(m => s.includes(m))) return p.id;
  }
  return null;
}

/* ─── DOM helpers ──────────────────────────────────────────────────────── */
const $  = (sel, root=document) => root.querySelector(sel);
const $$ = (sel, root=document) => Array.from(root.querySelectorAll(sel));
const el = (tag, cls='', html) => { const e=document.createElement(tag); if(cls) e.className=cls; if(html!==undefined) e.innerHTML=html; return e; };
const esc = s => String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
const dv  = (v, fb='—') => (v===null||v===undefined||v==='' || (Array.isArray(v)&&v.length===0)) ? fb : v;
function parseNotes(n) { if(!n) return {}; if(typeof n==='object') return n; try { return JSON.parse(n); } catch { return {}; } }
function fmtDuration(ms) {
  if (ms === null || ms === undefined) return '—';
  if (ms < 1000) return `${ms}ms`;
  const s = ms/1000;
  if (s < 60) return `${s.toFixed(1)}s`;
  const m = Math.floor(s/60), r = Math.round(s%60);
  return `${m}m ${r}s`;
}
function fmtTime(ts) {
  if (!ts) return '—';
  const d = new Date(ts);
  return d.toLocaleTimeString([], { hour12: false });
}
function fmtApiErr(e) {
  if (!e) return 'Unknown error';
  if (typeof e === 'string') return e;
  if (Array.isArray(e.detail)) return e.detail.map(i => `${(i.loc||[]).join('.')}: ${i.msg}`).join(' | ');
  if (typeof e.detail === 'string') return e.detail;
  if (typeof e.detail === 'object') return JSON.stringify(e.detail);
  return JSON.stringify(e);
}

function validateIdentity(contentType, sport, event, teams) {
  const missing = [];
  if (!sport) missing.push('Sport / Category');
  if (!event) missing.push('Event / Match Name');
  if (!teams) missing.push('Teams / Participants');
  return missing;
}

/* ─── Theme ────────────────────────────────────────────────────────────── */
function applyTheme(t) {
  state.theme = t;
  document.documentElement.setAttribute('data-theme', t);
  localStorage.setItem('theme', t);
  const btn = $('#theme-toggle');
  if (btn) btn.textContent = t === 'dark' ? '☀' : '☾';
}
function toggleTheme() { applyTheme(state.theme === 'dark' ? 'light' : 'dark'); }

/* ─── Token & API fetch ────────────────────────────────────────────────── */
function getToken() { return localStorage.getItem('apiToken') || ''; }
function setToken(t) { t ? localStorage.setItem('apiToken', t) : localStorage.removeItem('apiToken'); }
function openTokenModal(prefill) {
  const inp = $('#tk-input');
  inp.value = prefill === undefined ? getToken() : prefill;
  $('#tk-modal').classList.add('open');
  inp.focus();
}
function closeTokenModal() { $('#tk-modal').classList.remove('open'); }
function saveToken() {
  const v = $('#tk-input').value.trim();
  setToken(v);
  closeTokenModal();
  toast(v ? '✓ Token saved' : '✓ Token cleared');
  checkHealth();
}

function sendWsDecision(promptId, choice) {
  if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return;
  try {
    state.ws.send(JSON.stringify({
      event: 'decision_response',
      prompt_id: promptId,
      choice,
    }));
  } catch {}
}

function closeDecisionModal() {
  $('#decision-modal')?.classList.remove('open');
  state.activeDecisionPromptId = null;
  if (state.decisionTimer) {
    clearTimeout(state.decisionTimer);
    state.decisionTimer = null;
  }
}

function openDecisionModal(payload = {}) {
  const promptId = payload.prompt_id || `prompt-${Date.now()}`;
  const msg = payload.message || 'Choose how to proceed.';
  const title = payload.title || 'Decision Required';
  const options = Array.isArray(payload.options) && payload.options.length
    ? payload.options
    : [{ id: 'continue', label: 'Continue', style: 'primary' }];
  const timeoutSeconds = Number(payload.timeout_seconds || 0);
  const defaultChoice = payload.default_choice || options[0]?.id || 'continue';

  state.activeDecisionPromptId = promptId;
  $('#decision-title').textContent = title;
  $('#decision-message').textContent = msg;
  $('#decision-meta').textContent = timeoutSeconds > 0
    ? `Auto-continue in ${timeoutSeconds}s (${defaultChoice}) if no action is selected.`
    : '';
  const actions = $('#decision-actions');
  actions.innerHTML = '';
  options.forEach(opt => {
    const b = el('button', `btn-decision ${opt.style || ''}`, esc(opt.label || opt.id));
    b.type = 'button';
    b.addEventListener('click', async () => {
      sendWsDecision(promptId, opt.id);
      if (opt.id === 'stop_run') {
        await stopCollection();
      }
      closeDecisionModal();
    });
    actions.appendChild(b);
  });
  $('#decision-modal').classList.add('open');

  if (state.decisionTimer) clearTimeout(state.decisionTimer);
  if (timeoutSeconds > 0) {
    state.decisionTimer = setTimeout(() => {
      sendWsDecision(promptId, defaultChoice);
      closeDecisionModal();
      toast(`No response selected. Auto-applied: ${defaultChoice}`);
    }, timeoutSeconds * 1000);
  }
}
async function apiFetch(url, opts = {}) {
  const o = { ...opts, headers: { ...(opts.headers || {}) } };
  const tok = getToken();
  if (tok) o.headers['X-API-Token'] = tok;
  const r = await fetch(url, o);
  if (r.status === 401) {
    toast('⚠ API token required or invalid', 5000);
    openTokenModal('');
    throw new Error('Unauthorized — enter API token');
  }
  return r;
}

/* ─── Health ───────────────────────────────────────────────────────────── */
async function checkHealth() {
  const dot = $('#hb-dot'), txt = $('#hb-text');
  try {
    const r = await fetch('/health');
    if (r.ok) { dot.className = 'health-dot online'; txt.textContent = 'Online'; }
    else      { dot.className = 'health-dot offline'; txt.textContent = 'Offline'; }
  } catch { dot.className = 'health-dot offline'; txt.textContent = 'Offline'; }
}

/* ─── Toast ────────────────────────────────────────────────────────────── */
function toast(msg, dur = 3200) {
  const el = $('#toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.remove('show'), dur);
}

/* ─── Status strip + elapsed clock ─────────────────────────────────────── */
function setStatus(type, msg) {
  const bar = $('#status-strip');
  bar.className = 'status-strip ' + type;
  bar.querySelector('.status-dot').className = 'status-dot ' + type;
  bar.querySelector('.status-text').textContent = msg;
}
function setMeta(totalMs, liveStreams, totalStreams) {
  const el = $('#status-meta');
  const parts = [];
  if (totalMs != null)        parts.push(`<span>Elapsed:<strong>${fmtDuration(totalMs)}</strong></span>`);
  if (totalStreams != null)   parts.push(`<span>Streams:<strong>${totalStreams}</strong></span>`);
  if (liveStreams != null)    parts.push(`<span>Live:<strong>${liveStreams}</strong></span>`);
  el.innerHTML = parts.join('');
}
function startElapsedClock() {
  state.startedAt = Date.now();
  const chip = $('#case-chip'); chip.classList.add('visible');
  $('#chip-case-id').textContent = state.currentCaseId || '—';
  clearInterval(state.elapsedTimer);
  state.elapsedTimer = setInterval(() => {
    const ms = Date.now() - state.startedAt;
    $('#chip-timer').textContent = fmtDuration(ms);
  }, 250);
}
function stopElapsedClock() {
  clearInterval(state.elapsedTimer);
  state.elapsedTimer = null;
  if (state.startedAt) {
    const ms = Date.now() - state.startedAt;
    $('#chip-timer').textContent = fmtDuration(ms);
  }
}

/* ─── Phase tracker ────────────────────────────────────────────────────── */
function resetPhases() {
  state.phases = {};
  state.phaseOrder = [];
  PHASE_DEFS.forEach(p => {
    state.phases[p.id] = { def: p, status: 'pending', startedAt: null, endedAt: null, message: '' };
    state.phaseOrder.push(p.id);
  });
  renderPhases();
}
function updatePhase(stage, message, level) {
  const id = stageToPhase(stage);
  if (!id) return;
  const ph = state.phases[id];
  if (!ph) return;
  const now = Date.now();
  if (ph.status === 'pending' || ph.status === 'active' || ph.status === 'skipped') {
    if (!ph.startedAt) ph.startedAt = now;
    ph.status = 'active';
    ph.endedAt = null;
  }
  ph.message = message || ph.message;

  /* Advance ALL previous phases — active → done, pending → skipped.
     Rationale: backend only emits events for phases that run; a later
     phase firing is proof that all preceding phases are over. Pending
     phases we never saw events for are conditional (e.g. Anti-Bot fires
     only on challenge, AI Verification only on streams found) — mark
     them as 'skipped' so the UI stops saying "Waiting…" forever. */
  const idx = state.phaseOrder.indexOf(id);
  for (let i = 0; i < idx; i++) {
    const prev = state.phases[state.phaseOrder[i]];
    if (prev.status === 'active') {
      prev.status = 'done';
      prev.endedAt = prev.endedAt || now;
    } else if (prev.status === 'pending') {
      prev.status = 'skipped';
    }
  }

  /* Completion + error signals */
  if (level === 'success' && (stage||'').toLowerCase().includes('completion')) {
    Object.values(state.phases).forEach(p => {
      if (p.status === 'active') { p.status = 'done'; p.endedAt = p.endedAt || now; }
      if (p.status === 'pending') { p.status = 'skipped'; }
    });
  }
  if (level === 'error') {
    ph.status = 'failed';
    ph.endedAt = now;
  }

  renderPhases();
}
function finalizeAllPhases(ok = true) {
  const now = Date.now();
  Object.values(state.phases).forEach(p => {
    if (p.status === 'active') { p.status = ok ? 'done' : 'failed'; p.endedAt = p.endedAt || now; }
    if (p.status === 'pending') { p.status = 'skipped'; }
  });
  renderPhases();
}

function renderPhases() {
  const list = $('#phase-list');
  const gantt = $('#phase-gantt');
  if (!list) return;
  list.innerHTML = '';

  /* Find earliest start + latest end for Gantt normalization */
  const active = Object.values(state.phases).filter(p => p.startedAt);
  const t0 = active.length ? Math.min(...active.map(p => p.startedAt)) : null;
  const tNow = Date.now();

  state.phaseOrder.forEach(id => {
    const p = state.phases[id], def = p.def;
    const row = el('div', 'phase ' + p.status);
    const dur = p.startedAt ? ((p.endedAt || tNow) - p.startedAt) : null;
    const iconChar = p.status === 'done'    ? '✓'
                   : p.status === 'failed'  ? '✕'
                   : p.status === 'skipped' ? '–'
                   : def.icon;
    const defaultMsg = p.status === 'pending' ? 'Waiting…'
                     : p.status === 'skipped' ? 'Not needed for this run'
                     : '';
    row.innerHTML = `
      <div class="phase-icon">${iconChar}</div>
      <div class="phase-body">
        <div class="phase-name">${esc(def.name)}</div>
        <div class="phase-msg">${esc(p.message || defaultMsg)}</div>
      </div>
      <div class="phase-dur">${dur != null ? fmtDuration(dur) : ''}</div>
    `;
    list.appendChild(row);
  });

  /* Gantt */
  if (t0) {
    gantt.innerHTML = '';
    const tEnd = Math.max(
      tNow,
      ...active.map(p => p.endedAt || tNow),
    );
    const span = Math.max(1, tEnd - t0);
    state.phaseOrder.forEach(id => {
      const p = state.phases[id], def = p.def;
      if (!p.startedAt) return;
      const left  = ((p.startedAt - t0) / span) * 100;
      const widthPct = (((p.endedAt || tNow) - p.startedAt) / span) * 100;
      const dur = (p.endedAt || tNow) - p.startedAt;
      const row = el('div', 'pl-gantt-row');
      row.innerHTML = `
        <div class="pl-gantt-name">${esc(def.name)}</div>
        <div class="pl-gantt-track">
          <div class="pl-gantt-bar ${p.status}" style="left:${left.toFixed(2)}%;width:${Math.max(1,widthPct).toFixed(2)}%"></div>
        </div>
        <div class="pl-gantt-time">${fmtDuration(dur)}</div>
      `;
      gantt.appendChild(row);
    });
    gantt.style.display = 'block';
  } else {
    gantt.style.display = 'none';
  }
}

/* ─── Live event feed ──────────────────────────────────────────────────── */
function pushLiveEvent(stage, message, level = 'info', payload = null) {
  state.liveEvents.push({ stage, message, level, ts: Date.now(), payload });
  renderFeed();
}
function setFeedFilter(f) {
  state.feedFilter = f;
  $$('#feed-toolbar button').forEach(b => b.classList.toggle('on', b.dataset.filter === f));
  renderFeed();
}
function renderFeed() {
  const body = $('#feed-body');
  if (!body) return;
  const events = state.feedFilter === 'all' ? state.liveEvents : state.liveEvents.filter(e => e.level === state.feedFilter);
  $('#feed-count').textContent = `${state.liveEvents.length} event${state.liveEvents.length===1?'':'s'}`;
  body.innerHTML = '';
  events.slice(-200).reverse().forEach(e => {
    const row = el('div', 'feed-item ' + (e.level || 'info'));
    row.innerHTML = `
      <div class="feed-time">${fmtTime(e.ts)}</div>
      <div class="feed-stage">${esc(e.stage || 'sys')}</div>
      <div class="feed-msg">${esc(e.message || '')}</div>
    `;
    body.appendChild(row);
  });
}

/* ─── AI Decisions (derived from stream_verification_results) ─────────── */
function renderAiDecisions(verifs = []) {
  const box = $('#ai-decisions');
  if (!box) return;
  if (!verifs.length) {
    box.innerHTML = '<div class="ai-empty">No AI verifications yet. Decisions will appear here as streams are checked.</div>';
    return;
  }
  box.innerHTML = '';
  verifs.forEach((v, i) => {
    const row = el('div', 'ai-row');
    const tags = [
      `<span class="ai-tag primary">verifier</span>`,
      `<span class="ai-tag verdict ${esc(v.matches_target||'NO')}">${esc(v.matches_target||'—')}</span>`,
      v.confidence ? `<span class="ai-tag" style="background:var(--surface-3);color:var(--text-dim)">conf:${esc(v.confidence)}</span>` : '',
      v.player_type ? `<span class="ai-tag" style="background:var(--surface-3);color:var(--text-dim)">${esc(v.player_type)}</span>` : '',
    ].filter(Boolean).join('');
    row.innerHTML = `
      <div class="ai-row-top">${tags}</div>
      ${v.stream_url ? `<div class="ai-row-url">${esc(v.stream_url)}</div>` : ''}
      ${v.content_description ? `<div class="ai-row-reason">"${esc(String(v.content_description).slice(0,260))}"</div>` : ''}
    `;
    box.appendChild(row);
  });
}

/* ─── WebSocket ────────────────────────────────────────────────────────── */
function connectWS(jobId) {
  if (state.ws) { try { state.ws.close(); } catch {} }
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const tok = getToken();
  const qs = tok ? `?token=${encodeURIComponent(tok)}` : '';
  state.ws = new WebSocket(`${proto}//${location.host}/ws/${jobId}${qs}`);
  state.ws.onmessage = e => {
    try {
      const msg = JSON.parse(e.data);
      if (msg.event === 'stream_match') {
        showMatchBanner(msg.stream_url, msg.content_description, msg.confidence);
      } else if (msg.event === 'decision_required') {
        openDecisionModal(msg);
      } else if (msg.event === 'progress' || msg.event === 'job_update') {
        handleLiveEvent(msg);
      }
    } catch {}
  };
  state.ws.onerror = state.ws.onclose = () => {};
}
function handleLiveEvent(msg) {
  if (msg.event === 'job_update') {
    pushLiveEvent('job', msg.message || msg.status || 'Job update', msg.status === 'completed' ? 'success' : 'info');
    if (msg.message) setStatus(msg.status === 'completed' ? 'green' : 'yellow', msg.message);
    return;
  }
  const level = msg.level || 'info';
  pushLiveEvent(msg.stage || 'progress', msg.message || '', level, msg.payload);
  setStatus(({info:'yellow',warn:'yellow',success:'green',error:'red'})[level] || 'yellow', msg.message || '');
  updatePhase(msg.stage, msg.message, level);
  if (msg.payload?.decision_required) {
    openDecisionModal({
      title: 'Runtime Decision',
      message: msg.message || 'Choose how to proceed.',
      prompt_id: msg.payload.prompt_id,
      options: msg.payload.options,
      default_choice: msg.payload.default_choice,
      timeout_seconds: msg.payload.timeout_seconds,
    });
  }
}

/* ─── Match alert banner ───────────────────────────────────────────────── */
function showMatchBanner(url, desc, conf) {
  $('#mb-url').textContent = url || '';
  $('#mb-desc').textContent = `${conf || ''} confidence — ${desc || ''}`;
  $('#match-banner').classList.add('visible');
  toast('🚨 Infringing stream confirmed!', 8000);
}
function dismissMatchBanner() { $('#match-banner').classList.remove('visible'); }

/* ─── Presets ──────────────────────────────────────────────────────────── */
async function loadPresets() {
  try {
    const r = await apiFetch('/presets');
    state.presets = (await r.json()) || [];
    const sel = $('#f-preset');
    const prev = sel.value;
    sel.innerHTML = '<option value="">No preset — fresh run</option>';
    state.presets.forEach(p => {
      const o = document.createElement('option');
      o.value = p.name; o.textContent = p.name;
      sel.appendChild(o);
    });
    if (prev && state.presets.some(p => p.name === prev)) sel.value = prev;
    updatePresetUI();
  } catch {}
}
function applyPreset(name) {
  const p = state.presets.find(x => x.name === name);
  if (!p) { autoSuggestPresetName(true); updatePresetUI(); return; }
  if (p.content_type) { $('#f-content-type').value = p.content_type; updateContentTypeLabels(); }
  $('#f-sport').value = p.sport || '';
  $('#f-event').value = p.event || '';
  $('#f-teams').value = p.teams || '';
  $('#f-rights').value = p.rights_holder || '';
  $('#f-officer').value = p.enforcement_officer || '';
  $('#f-preset-name').value = p.name || '';
  state.presetNameTouched = false;
  updatePresetUI();
  toast(`Preset loaded: ${p.name}`, 2200);
}
function buildPresetSummary(p) {
  if (!p) return 'No preset loaded. Fresh web research will run for this case.';
  const hasCtx = !!(p.web_context || '').trim();
  return `<strong>${esc(p.name)}</strong>
    Sport/Category: ${esc(p.sport || '—')} · Event: ${esc(p.event || '—')} · Teams: ${esc(p.teams || '—')}<br>
    Research context: ${hasCtx ? 'Saved (will reuse)' : 'Not saved yet'}
    ${Array.isArray(p.keywords) && p.keywords.length ? ` · ${p.keywords.length} keywords` : ''}`;
}
function suggestedPresetName() {
  const sport = $('#f-sport').value.trim(), event = $('#f-event').value.trim(), teams = $('#f-teams').value.trim();
  return [event || sport, teams].filter(Boolean).join(' | ');
}
function hasPresetReadyData() {
  return !!($('#f-sport').value.trim() || $('#f-event').value.trim() || $('#f-teams').value.trim());
}
function autoSuggestPresetName(force = false) {
  const inp = $('#f-preset-name'); if (!inp) return;
  if (!force && state.presetNameTouched) return;
  inp.value = suggestedPresetName();
}
function updatePresetUI() {
  const presetName = $('#f-preset').value.trim();
  const preset = state.presets.find(p => p.name === presetName);
  const summary = $('#preset-summary');
  const saveChecked = $('#f-save-preset').checked;
  const nameInput = $('#f-preset-name');
  const mode = $('#preset-mode');
  const saveRow = $('#preset-save-row');
  if (summary) { summary.className = preset ? 'preset-card loaded' : 'preset-card'; summary.innerHTML = buildPresetSummary(preset); }
  if (nameInput) {
    nameInput.style.display = saveChecked ? 'block' : 'none';
    if (saveChecked && !nameInput.value.trim() && hasPresetReadyData()) autoSuggestPresetName();
  }
  if (saveRow) saveRow.classList.toggle('active', saveChecked);
  if (mode) {
    const targetName = (nameInput?.value || '').trim();
    if (preset && !saveChecked) mode.textContent = `Using preset: ${preset.name}. Form auto-filled.`;
    else if (!saveChecked) mode.textContent = 'Preset save is off. This run will not create/update presets.';
    else if (!hasPresetReadyData()) mode.textContent = 'Fill in Sport/Event/Teams above to generate a preset.';
    else if (!targetName) mode.textContent = 'Enter a preset name above.';
    else if (state.presets.find(p => p.name === targetName)) mode.textContent = `Will overwrite existing preset: "${targetName}".`;
    else mode.textContent = `Will create new preset: "${targetName}".`;
  }
}

/* ─── Content type labels ──────────────────────────────────────────────── */
const CT_LABELS = {
  sports:  { sport:'Sport / Category',    event:'Event / Match Name',     teams:'Teams / Participants',  sportPh:'Cricket, Football…',      eventPh:'IPL 2026, UCL Final…',         teamsPh:'CSK vs SRH, Real Madrid vs PSG…' },
  movie:   { sport:'Genre',               event:'Movie Title',             teams:'Cast / Director',       sportPh:'Action, Drama, Thriller…',eventPh:'Kalki 2898 AD, Pushpa 2…',      teamsPh:'Prabhas, Deepika Padukone…' },
  tv_show: { sport:'Genre / Network',     event:'Show / Series Name',      teams:'Season · Episode',      sportPh:'Drama, Comedy, OTT…',     eventPh:'Panchayat S4, The Bear S3…',   teamsPh:'Season 4 Episode 2…' },
  music:   { sport:'Genre / Label',       event:'Song / Album / Concert',  teams:'Artist(s)',             sportPh:'Pop, Hip-hop, Bollywood…',eventPh:'Stree 2 OST, Diljit Concert…', teamsPh:'Arijit Singh, Diljit Dosanjh…' },
  event:   { sport:'Event Category',      event:'Event Name',              teams:'Performers / Speakers', sportPh:'Awards, Conference, Launch…',eventPh:'Filmfare Awards 2026…',      teamsPh:'Ranveer Singh, SRK…' },
  other:   { sport:'Category',            event:'Content Title',           teams:'Key Identifiers',       sportPh:'Category…',               eventPh:'Title…',                       teamsPh:'Identifiers…' },
};
function updateContentTypeLabels() {
  const ct = $('#f-content-type').value;
  const m = CT_LABELS[ct] || CT_LABELS.other;
  $('#lbl-sport').textContent = m.sport;
  $('#lbl-event').textContent = m.event;
  $('#lbl-teams').textContent = m.teams;
  $('#f-sport').placeholder = m.sportPh;
  $('#f-event').placeholder = m.eventPh;
  $('#f-teams').placeholder = m.teamsPh;
}

/* ─── Tabs ─────────────────────────────────────────────────────────────── */
function activateTab(name) {
  $$('.tab').forEach(t => t.classList.toggle('active', t.dataset.tab === name));
  $$('.tab-panel').forEach(p => p.classList.toggle('active', p.dataset.tab === name));
}

/* ─── Stop / Abort ─────────────────────────────────────────────────────── */
async function stopCollection() {
  if (!state.currentCaseId) return;
  const id = state.currentCaseId;
  if (state.abortController) state.abortController.abort();
  try { await apiFetch(`/evidence/cancel/${encodeURIComponent(id)}`, { method: 'POST' }); } catch {}
  setStatus('yellow', `⏹ Collection stopped — Case: ${id}`);
  toast('⏹ Collection stopped');
  finalizeAllPhases(false);
}

/* ─── Loading state ────────────────────────────────────────────────────── */
function setLoading(on) {
  $('#btn-collect').disabled = on;
  $('#btn-stop').style.display = on ? 'inline-flex' : 'none';
  $('#spinner').classList.toggle('on', on);
  $('#btn-label').textContent = on ? 'Collecting…' : '🔍 Collect Evidence';
}

/* ─── Collect ──────────────────────────────────────────────────────────── */
async function collect() {
  let url = $('#f-url').value.trim();
  if (!url) { toast('⚠ Suspected URL is required'); return; }
  if (!url.startsWith('http://') && !url.startsWith('https://')) {
    url = 'https://' + url;
    $('#f-url').value = url;
  }

  const sport       = $('#f-sport').value.trim();
  const event       = $('#f-event').value.trim();
  const teams       = $('#f-teams').value.trim();
  const rights      = $('#f-rights').value.trim();
  const officer     = $('#f-officer').value.trim();
  const contentType = $('#f-content-type').value;
  const presetNameSelected = $('#f-preset').value.trim();
  const savePresetChecked  = $('#f-save-preset').checked;
  const presetNameInput    = $('#f-preset-name').value.trim();
  const caseId       = $('#f-case').value.trim() || null;
  const headedMode   = $('#f-headed')?.checked ?? true;
  const desc = [sport, event, teams].filter(Boolean).join(' — ') || 'Stream evidence';

  const missingIdentity = validateIdentity(contentType, sport, event, teams);
  if (missingIdentity.length) {
    const msg = `Fill mandatory fields: ${missingIdentity.join(', ')}`;
    setStatus('red', `❌ ${msg}`);
    toast(`⚠ ${msg}`, 4500);
    return;
  }

  const effectiveCaseId = caseId || ('CASE-' + Date.now());
  state.currentCaseId    = effectiveCaseId;
  state.abortController  = new AbortController();
  state.liveEvents       = [];
  state.aiDecisions      = [];
  state.lastResult       = null;
  resetPhases();
  renderFeed();
  renderAiDecisions([]);
  clearEvidencePanel();
  closeDecisionModal();
  activateTab('pipeline');
  setLoading(true);
  setStatus('yellow', '🔎 Starting evidence collection…');
  setMeta(0, 0, 0);
  startElapsedClock();
  pushLiveEvent('init', 'Evidence collection initiated.', 'info');
  updatePhase('init', 'Session started · browser warming up', 'info');
  connectWS(effectiveCaseId);

  try {
    const resp = await apiFetch('/evidence/collect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: state.abortController.signal,
      body: JSON.stringify({
        case_id: effectiveCaseId,
        suspected_url: url,
        content_description: desc,
        sport,
        event,
        teams,
        rights_holder: rights || '',
        enforcement_officer: officer || '',
        preset_name: presetNameSelected || presetNameInput || null,
        save_preset: savePresetChecked,
        additional_urls: [],
        headed_mode: headedMode,
        content_type: contentType,
      }),
    });
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({}));
      throw new Error(fmtApiErr(err) || resp.statusText);
    }
    const data = await resp.json();
    state.lastResult = data;
    finalizeAllPhases(true);
    stopElapsedClock();
    closeDecisionModal();

    const verifs = data.stream_verification_results || [];
    const streams = data.observed_stream_requests || [];
    const liveCount = streams.filter(s => s.live_verified).length;
    setMeta(Date.now() - state.startedAt, liveCount, streams.length);
    renderAiDecisions(verifs);
    renderResults(data);

    const confirmed = data.confirmed_match;
    setStatus(confirmed ? 'red' : 'green', confirmed
      ? `🚨 Infringing stream confirmed · Case ${data.case_id}`
      : `✅ Evidence collected · Case ${data.case_id} · ${streams.length} streams detected`);
    toast(confirmed ? '🚨 Match confirmed!' : '✅ Evidence collected', confirmed ? 8000 : 3000);
    if (confirmed && data.confirmed_stream_url) showMatchBanner(data.confirmed_stream_url, data.content_description || '', 'HIGH');
    activateTab('evidence');

    /* Optional: prompt to save preset */
    if (!presetNameSelected && !savePresetChecked && hasPresetReadyData()) {
      const ok = confirm('Save this match as a preset for quick reuse on other domains?');
      if (ok) {
        const autoName = presetNameInput || suggestedPresetName() || desc;
        const notes = parseNotes(data.notes);
        await apiFetch('/presets', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: autoName, sport, event, teams,
            rights_holder: rights || '', enforcement_officer: officer || '',
            content_description: desc, web_context: notes.web_context || '', content_type: contentType,
          }),
        });
        await loadPresets();
        $('#f-preset').value = autoName;
        toast(`Preset saved: ${autoName}`, 2600);
      }
    } else if (savePresetChecked) {
      await loadPresets();
    }

    renderJsonView(data);
  } catch (e) {
    if (e.name !== 'AbortError') {
      setStatus('red', '❌ Error: ' + e.message);
      toast('❌ ' + e.message, 5000);
      pushLiveEvent('error', e.message, 'error');
    }
    finalizeAllPhases(false);
    stopElapsedClock();
    closeDecisionModal();
  } finally {
    setLoading(false);
    state.currentCaseId = null;
    state.abortController = null;
  }
}

/* ─── Evidence panel rendering ─────────────────────────────────────────── */
function clearEvidencePanel() {
  $('#evidence-cards').innerHTML = '';
  $('#evidence-top').innerHTML = '';
  const empty = $('#evidence-empty'); if (empty) empty.style.display = 'none';
}

function renderResults(d) {
  const notes     = parseNotes(d.notes);
  const streams   = d.observed_stream_requests    || [];
  const blobs     = d.blob_streams_detected       || [];
  const iframes   = d.iframe_sources              || [];
  const verifs    = d.stream_verification_results || [];
  const dns       = d.dns_records                 || {};
  const nav       = notes.navigation              || d.navigation || {};
  const mseCodecs = notes.mse_codecs              || [];
  const jsVars    = notes.js_stream_vars          || [];
  const webCtx    = notes.web_context             || '';
  const liveCount = notes.live_verified_count     ?? streams.filter(s => s.live_verified).length;
  const playerErr = notes.player_error;
  const asnInfo   = notes.asn_info                || {};
  const bitrate   = notes.bitrate_forensic        || {};
  const adNets    = notes.ad_networks             || [];
  const ctxVault  = notes.stream_context_vault    || {};
  const sslFp     = notes.ssl_fingerprint         || {};
  const webrtc    = notes.webrtc_evidence         || [];
  const wasm      = notes.wasm_evidence           || [];
  const vault     = d.isp_evidence_vault || notes.isp_evidence_vault || [];
  const sw        = notes.service_workers         || [];
  const popups    = notes.popup_evidence          || [];
  const nexus     = notes.indian_nexus            || {};
  const econ      = notes.economic_forensics     || {};
  const dnsHist   = notes.dns_history_forensics  || {};
  const errFp     = notes.error_page_fingerprint || {};
  const assetLeak = notes.asset_subdomain_leaks  || {};
  const iframeInspection = notes.iframe_inspection || {};
  const domBlobHits = notes.dom_blob_search_results || [];
  const matched   = d.matched_stream_urls         || [];
  const review    = d.review_required_stream_urls || [];

  /* ── Top: verdict hero + metrics ─────────────────────────────────── */
  const top = $('#evidence-top'); top.innerHTML = '';
  const confirmed = d.confirmed_match;
  const anySignal = streams.length + blobs.length + verifs.length > 0;
  const heroCls   = confirmed ? 'confirmed' : (d.infringing_content_visible ? 'partial' : anySignal ? 'partial' : 'clean');
  const heroText  = confirmed ? 'Infringing Stream Confirmed'
                  : d.infringing_content_visible ? 'Content Detected (not dual-confirmed)'
                  : anySignal ? 'Signals Captured (no match)'
                  : 'No Infringement Found';
  const heroSub = [
    `Case: ${esc(d.case_id || '—')}`,
    `Collected: ${d.collected_at ? new Date(d.collected_at).toLocaleString() : '—'}`,
    matched.length ? `${matched.length} confirmed URL(s)` : null,
  ].filter(Boolean).join(' · ');

  const hero = el('div', 'ev-hero ' + heroCls);
  hero.innerHTML = `
    <div>
      <div class="ev-hero-label">Verdict</div>
      <div class="ev-hero-verdict">${esc(heroText)}</div>
    </div>
    <div class="ev-hero-sub">${heroSub}</div>
  `;
  top.appendChild(hero);

  const metric = (lbl, val, cls='', sub='') => {
    const m = el('div', 'ev-metric');
    m.innerHTML = `
      <div class="ev-metric-label">${esc(lbl)}</div>
      <div class="ev-metric-value ${cls}">${val}</div>
      ${sub ? `<div class="ev-metric-sub">${esc(sub)}</div>` : ''}
    `;
    top.appendChild(m);
  };
  metric('Streams', streams.length, '', `${liveCount} live`);
    metric('AI Verified', verifs.length, '', `${verifs.filter(v=>v.matches_target==='YES').length} YES · ${verifs.filter(v=>v.matches_target==='PARTIAL').length} PARTIAL`);
  metric('Iframes', iframes.length, '', iframes.length ? 'deep embed chains' : 'no frames');
  metric('Screenshots', (d.screenshots || []).length, '', 'chain-of-custody');

  /* ── Cards ──────────────────────────────────────────────────────── */
  const wrap = $('#evidence-cards'); wrap.innerHTML = '';

  /* 1 — Matched stream URLs (end-user deliverable) */
  if (matched.length || review.length) {
    const body = el('div', 'card-body');
    const list = el('div', 'match-list');
    const renderMatchRow = (m, isReview) => {
      const row = el('div', 'match-row ' + (isReview ? 'review' : 'confirmed'));
      const meta = [
        m.server   ? `<span class="m-server">${esc(m.server)}</span>`   : '',
        m.quality  ? `<span class="m-quality">${esc(m.quality)}</span>` : '',
        m.language ? `<span class="m-lang">${esc(m.language)}</span>`   : '',
        m.player_type ? `<span class="m-source">${esc(m.player_type)}</span>` : '',
      ].filter(Boolean).join('');
      const verdict = `${m.verdict || '?'}${m.confidence ? ` · ${m.confidence}` : ''}`;
      row.innerHTML = `
        <div class="match-row-top">
          <div class="match-meta">${meta || '<span class="m-source">stream</span>'}</div>
          <div class="match-verdict">${esc(verdict)}</div>
        </div>
        <div class="match-url">${esc(m.url)}</div>
        <div class="match-actions">
          <button class="btn-copy" data-copy="${esc(m.url).replace(/"/g,'&quot;')}">Copy URL</button>
          <button class="btn-copy" onclick="window.open('${esc(m.url).replace(/'/g,"\\'")}','_blank')">Open</button>
        </div>
      `;
      return row;
    };
    if (matched.length) {
      const h = el('div', '', `<div class="subsec-label" style="color:var(--red)">✓ Confirmed — ${matched.length} URL(s) match your target</div>`);
      body.appendChild(h);
      matched.forEach(m => list.appendChild(renderMatchRow(m, false)));
      body.appendChild(list);
      const copyAll = el('button', 'btn btn-danger', `📋 Copy all ${matched.length} confirmed URL(s)`);
      copyAll.style.marginTop = '10px';
      copyAll.onclick = () => { navigator.clipboard.writeText(matched.map(m => m.url).join('\n')); toast(`✓ ${matched.length} URLs copied`); };
      body.appendChild(copyAll);
    }
    if (review.length) {
      const h2 = el('div', '', `<div class="subsec-label" style="color:var(--yellow);margin-top:14px">⚠ Review Required — ${review.length} uncertain verdict(s)</div>`);
      body.appendChild(h2);
      const rlist = el('div', 'match-list');
      review.forEach(m => rlist.appendChild(renderMatchRow(m, true)));
      body.appendChild(rlist);
    }
    wrap.appendChild(makeCard('🎯', 'Requested Stream URLs', body, matched.length ? 'badge-red' : 'badge-yellow', `${matched.length + review.length} url(s)`));
  }

  /* 2 — Case Information */
  const caseGrid = igGrid([
    ig('Case ID',         d.case_id,          'mono'),
    ig('Collected At',    d.collected_at ? new Date(d.collected_at).toLocaleString() : '—'),
    ig('Suspected URL',   d.suspected_url,    'mono'),
    ig('Final URL',       d.final_url || '—', 'mono'),
    ig('Page Title',      d.page_title || '—'),
    ig('Rights Holder',   d.rights_holder || '—'),
    ig('Officer',         d.enforcement_officer || '—'),
    ig('Infringing',      confirmed ? 'CONFIRMED' : (d.infringing_content_visible ? 'Detected' : 'No'), confirmed ? 'red' : d.infringing_content_visible ? 'big' : 'green'),
  ]);
  if (playerErr) {
    const pe = el('div');
    pe.style.cssText = 'margin-top:10px;padding:10px 14px;background:var(--yellow-bg);border:1px solid var(--yellow-border);border-radius:var(--radius-sm);font-size:12px;color:var(--yellow)';
    pe.textContent = '⚠ Player error: ' + (playerErr.message || JSON.stringify(playerErr));
    caseGrid.appendChild(pe);
  }
  wrap.appendChild(makeCard('📋', 'Case Information', caseGrid, confirmed ? 'badge-red' : 'badge-green', confirmed ? 'Confirmed' : 'Collected'));

  /* 3 — AI Verifications */
  if (verifs.length) {
    const yes = verifs.filter(v => v.matches_target === 'YES').length;
    const par = verifs.filter(v => v.matches_target === 'PARTIAL').length;
    const vList = el('div', 'verify-list');
    verifs.forEach(v => {
      const item = el('div', 'verify-item ' + (v.matches_target || ''));
      const hdr = el('div', 'vr-header');
      hdr.innerHTML = `
        <span class="vr-badge ${esc(v.matches_target||'')}">${matchIcon(v.matches_target)} ${esc(v.matches_target || '?')}</span>
        <span class="vr-conf">Confidence: <strong>${esc(v.confidence || '—')}</strong></span>
        <span class="vr-type">${esc(v.player_type || 'unknown')}</span>
        ${v.playing ? '<span class="vr-play">▶ Playing</span>' : ''}
      `;
      item.appendChild(hdr);
      if (v.stream_url) { const u = el('div', 'vr-url'); u.textContent = v.stream_url; item.appendChild(u); }
      if (v.content_description) { const dd = el('div', 'vr-desc ' + (v.matches_target || '')); dd.textContent = `"${v.content_description}"`; item.appendChild(dd); }
      if (v.visual_evidence) item.appendChild(el('div', 'vr-evidence', `<strong>Evidence:</strong> ${esc(v.visual_evidence)}`));
      if (v.notes) item.appendChild(el('div', 'vr-evidence', esc(v.notes)));
      if (v.error) item.appendChild(el('div', 'vr-error', '⚠ ' + esc(v.error)));
      vList.appendChild(item);
    });
    const body = el('div', 'card-body'); body.appendChild(vList);
    wrap.appendChild(makeCard('🔬', 'AI Stream Verification',
      body,
      yes > 0 ? 'badge-red' : par > 0 ? 'badge-yellow' : 'badge-blue',
      `${verifs.length} checked · ${yes} YES · ${par} PARTIAL`));
  }

  /* 4 — Research context */
  if (webCtx) {
    const body = el('div', 'card-body');
    const pre = el('div');
    pre.style.cssText = 'color:var(--text);white-space:pre-wrap;word-break:break-word;background:var(--bg-elev);border:1px solid var(--border);border-radius:var(--radius-sm);padding:14px;max-height:280px;overflow-y:auto;font-family:var(--mono);font-size:11.5px;line-height:1.7';
    pre.textContent = webCtx;
    body.appendChild(pre);
    wrap.appendChild(makeCard('🔎', 'Research Intelligence', body, 'badge-cyan', 'Live Search'));
  }

  /* 5 — Navigation log */
  if (nav && (nav.steps !== undefined || nav.backend)) {
    const steps = Array.isArray(nav.steps) ? nav.steps : [];
    const body = el('div', 'card-body');
    const info = el('div');
    info.style.cssText = 'display:flex;flex-direction:column;gap:6px;margin-bottom:14px;font-size:12px;color:var(--muted)';
    if (nav.backend)   info.innerHTML += `<div>Backend: <span style="color:var(--primary);font-family:var(--mono)">${esc(nav.backend)}</span></div>`;
    info.innerHTML += `<div>Steps taken: <strong style="color:var(--text)">${steps.length}</strong></div>`;
    if (nav.description) info.innerHTML += `<div>Result: <em style="color:var(--text)">${esc(String(nav.description).slice(0,240))}</em></div>`;
    if (nav.sweep_count) info.innerHTML += `<div>Link sweep: <strong style="color:var(--text)">${nav.sweep_count} pages scanned</strong></div>`;
    body.appendChild(info);
    if (steps.length) {
      const stepsCont = el('div', 'nav-steps');
      steps.forEach(s => {
        const entry = el('div', 'nav-step');
        const top = el('div', 'nav-step-top');
        const badgeType = (s.action || '').toLowerCase().includes('click') ? 'click'
                        : (s.action || '').toLowerCase().includes('nav') ? 'navigate' : 'other';
        top.innerHTML = `
          <span class="nav-step-num">#${esc(s.step||'?')}</span>
          <span class="nav-step-act">${esc(s.action || 'action')}</span>
          <span class="nav-step-badge ${badgeType}">${esc(s.action || '?')}</span>
        `;
        entry.appendChild(top);
        if (s.reason) entry.appendChild(el('div','nav-row',`<strong>Why:</strong> ${esc(s.reason)}`));
        if (s.from_url || s.url) {
          entry.appendChild(el('div','nav-row',
            `<strong>Route:</strong> ` +
            (s.from_url ? `<span class="nav-url">${esc(s.from_url)}</span>` : '') +
            (s.url ? ` → <span class="nav-url">${esc(s.url)}</span>` : '')));
        }
        stepsCont.appendChild(entry);
      });
      body.appendChild(stepsCont);
    }
    wrap.appendChild(makeCard('🧭', 'Agent Navigation Log', body, nav.found ? 'badge-green' : 'badge-red', nav.found ? 'TARGET FOUND' : 'NOT FOUND'));
  }

  /* 6 — Detected Streams */
  {
    const body = el('div', 'card-body');
    const s1 = subSec('Network Streams (HLS/DASH/TS/m4s)', streams.length);
    if (streams.length) {
      const sl = el('div', 'stream-list');
      streams.forEach(s => {
        let domain = '', path = '';
        try { const u = new URL(s.url); domain = u.hostname; path = u.pathname + u.search; } catch { domain = s.url; }
        const isWS = /^wss?:\/\//.test(s.url || '');
        const isLive = s.live_verified === true;
        const isDead = s.live_verified === false && !isWS;
        const cls = isWS ? 'ws' : isLive ? 'live' : isDead ? 'dead' : 'unknown';
        const icon = isWS ? '🔌' : isLive ? '📡' : isDead ? '💀' : '📡';
        const tagLive = isWS ? `<span class="si-tag ws">WebSocket</span>`
                      : isLive ? `<span class="si-tag live">✓ Live</span>`
                      : isDead ? `<span class="si-tag dead">✗ Dead${s.live_check_reason?` (${esc(String(s.live_check_reason).slice(0,40))})`:''}</span>`
                      : `<span class="si-tag unknown">Unverified</span>`;
        const tagConf = s.detection_confidence ? `<span class="si-tag conf-${esc(s.detection_confidence)}">${esc(s.detection_confidence)}</span>` : '';
        const tagSrc  = s.source ? `<span class="si-tag source">${esc(s.source)}</span>` : '';
        const item = el('div', 'stream-item ' + cls);
        item.innerHTML = `
          <div class="si-icon">${icon}</div>
          <div class="si-body">
            <div class="si-domain">${esc(domain)}</div>
            <div class="si-path">${esc(path || s.url || '')}</div>
            <div class="si-meta">
              ${tagLive}
              <span class="si-tag type">${esc(s.resource_type || '—')}</span>
              ${tagConf}${tagSrc}
              ${s.status_code ? `<span class="si-tag unknown">HTTP ${s.status_code}</span>` : ''}
            </div>
          </div>
          <button class="btn-copy" data-copy="${esc(s.url||'').replace(/"/g,'&quot;')}">Copy</button>
        `;
        sl.appendChild(item);
      });
      s1.appendChild(sl);
    } else {
      s1.appendChild(el('p', 'empty-note', 'No HLS/DASH network streams detected.'));
    }
    body.appendChild(s1);

    if (blobs.length || mseCodecs.length) {
      const s2 = subSec('Blob & MSE Streams', blobs.length + mseCodecs.length);
      if (blobs.length) {
        const lbl = el('div'); lbl.innerHTML = `<div class="subsec-label">Blob URLs <span class="subsec-count">${blobs.length}</span></div>`;
        const list = el('div'); list.style.cssText = 'display:flex;flex-direction:column;gap:6px';
        blobs.forEach(b => {
          const i = el('div');
          i.style.cssText = 'font-family:var(--mono);font-size:11px;color:var(--text-dim);padding:6px 10px;background:var(--bg-elev);border:1px solid var(--border);border-radius:var(--radius-sm)';
          i.textContent = `${b.blobUrl}  [${b.type || 'MediaSource'}]  ·  ${b.ts || ''}`;
          list.appendChild(i);
        });
        lbl.appendChild(list); s2.appendChild(lbl);
      }
      if (mseCodecs.length) {
        const lbl = el('div'); lbl.style.marginTop = '12px';
        lbl.innerHTML = `<div class="subsec-label">MSE Codecs <span class="subsec-count">${mseCodecs.length}</span></div>`;
        const list = el('div'); list.style.cssText = 'display:flex;flex-direction:column;gap:6px';
        mseCodecs.forEach(m => {
          const i = el('div');
          i.style.cssText = 'font-family:var(--mono);font-size:11px;color:var(--text-dim);padding:6px 10px;background:var(--bg-elev);border:1px solid var(--border);border-radius:var(--radius-sm)';
          const xtra = m.bytes ? ` · ${(m.bytes/1024).toFixed(1)}KB · ${m.appends||0} appends` : '';
          i.textContent = `${m.mimeType}${xtra}`;
          list.appendChild(i);
        });
        lbl.appendChild(list); s2.appendChild(lbl);
      }
      body.appendChild(s2);
    }

    if (jsVars.length) {
      const s3 = subSec('JavaScript Variable Scan', jsVars.length);
      const list = el('div'); list.style.cssText = 'display:flex;flex-direction:column;gap:6px';
      jsVars.forEach(j => {
        const i = el('div');
        i.style.cssText = 'background:var(--bg-elev);border:1px solid var(--border);border-left:3px solid var(--purple);border-radius:var(--radius-sm);padding:8px 12px;font-family:var(--mono);font-size:11px';
        i.innerHTML = `<span style="color:var(--purple);font-weight:700;display:block">${esc(j.key||'')}</span><span style="color:var(--text-dim)">${esc(j.value||'')}</span>`;
        list.appendChild(i);
      });
      s3.appendChild(list); body.appendChild(s3);
    }

    const total = streams.length + blobs.length + jsVars.length;
    wrap.appendChild(makeCard('📡', 'Detected Streams', body,
      liveCount > 0 ? 'badge-green' : total > 0 ? 'badge-yellow' : 'badge-gray',
      liveCount > 0 ? `${liveCount} live` : `${total} signals`));
  }

  /* 7 — Multi-server vault */
  if (vault.length) {
    const body = el('div', 'card-body');
    const list = el('div'); list.style.cssText = 'display:flex;flex-direction:column;gap:10px';
    vault.forEach(srv => {
      const item = el('div');
      item.style.cssText = 'background:var(--bg-elev);border:1px solid var(--border);border-radius:var(--radius-sm);padding:12px';
      item.innerHTML = `
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px">
          <div style="font-size:12px;font-weight:700;color:var(--yellow)">${esc(srv.server_name)}</div>
          <div style="font-size:10.5px;color:var(--muted)">${srv.clicked_at ? new Date(srv.clicked_at).toLocaleTimeString() : ''}</div>
        </div>
        <div style="font-size:11px;color:var(--text-dim);margin-bottom:6px">
          Captured: <strong>${(srv.stream_urls||[]).length}</strong> streams · <strong>${(srv.blob_streams||[]).length}</strong> blobs
        </div>
      `;
      if ((srv.stream_urls || []).length) {
        const ul = el('div');
        ul.style.cssText = 'font-family:var(--mono);font-size:10.5px;color:var(--cyan);background:var(--surface-2);padding:8px;border-radius:var(--radius-xs);word-break:break-all';
        srv.stream_urls.forEach(u => { ul.innerHTML += `<div style="padding:1px 0">▸ ${esc(u)}</div>`; });
        item.appendChild(ul);
      }
      list.appendChild(item);
    });
    body.appendChild(list);
    wrap.appendChild(makeCard('⛓', 'Multi-Server Sweep Vault', body, 'badge-yellow', `${vault.length} targets swept`));
  }

  /* 8 — Iframes */
  if (iframes.length) {
    const body = el('div', 'card-body');
    iframes.forEach(fr => {
      const item = el('div', 'iframe-item');
      item.innerHTML = `<span class="iframe-depth">L${fr.depth||0}</span><span class="iframe-url">${esc(fr.src||'')}</span>`;
      if (fr.has_video) item.appendChild(el('span','iframe-tag vid','▶ Video'));
      if ((fr.inner_stream_urls||[]).length) {
        item.appendChild(el('span','iframe-tag str',`${fr.inner_stream_urls.length} stream URLs`));
        fr.inner_stream_urls.forEach(u => item.appendChild(el('div','iframe-inner',esc(u))));
      }
      body.appendChild(item);
    });
    wrap.appendChild(makeCard('🖼', 'Iframe Explorer', body, 'badge-blue', `${iframes.length} frame${iframes.length===1?'':'s'}`));
  }

  /* 9 — Domain & Network */
  {
    const w = d.whois || {}, h = d.http_headers || {};
    const body = el('div', 'card-body');
    const rows = [
      kv('IP Address', d.ip_address || '—', 'mono'),
      kv('HTTP Status', h.status_code != null ? String(h.status_code) : '—', 'mono'),
      kv('Server', h.server),
      kv('Content-Type', h.content_type, 'mono'),
      kv('CDN / WAF', (h.cdn_indicators || []).join(', ') || 'None detected'),
      kv('Registrar', w.registrar),
      kv('Created', w.creation_date),
      kv('Expires', w.expiry_date),
      kv('Country', w.registrant_country),
      kv('Name Servers', (w.name_servers || []).join(', ')),
    ].filter(Boolean);
    const kvt = el('div', 'kv-table'); rows.forEach(r => kvt.appendChild(r)); body.appendChild(kvt);
    if (Object.keys(dns).length) {
      const dnsWrap = el('div'); dnsWrap.style.marginTop = '14px';
      dnsWrap.innerHTML = `<div class="subsec-label">DNS Records <span class="subsec-count">${Object.keys(dns).length}</span></div>`;
      const tbl = el('table', 'data-table');
      tbl.innerHTML = '<thead><tr><th>Type</th><th>Records</th></tr></thead>';
      const tb = el('tbody');
      Object.entries(dns).forEach(([t, vals]) => {
        const tr = el('tr');
        tr.innerHTML = `<td><strong>${esc(t)}</strong></td><td class="mono">${(vals||[]).map(v=>`<div>${esc(v)}</div>`).join('')}</td>`;
        tb.appendChild(tr);
      });
      tbl.appendChild(tb); dnsWrap.appendChild(tbl); body.appendChild(dnsWrap);
    }
    wrap.appendChild(makeCard('🌐', 'Domain & Network', body, 'badge-cyan', d.ip_address || 'Unknown IP'));
  }

  /* 10 — ASN / ISP */
  if (asnInfo && asnInfo.asn) {
    const body = el('div', 'card-body');
    const rows = [
      kv('ASN', asnInfo.asn, 'mono'),
      kv('ISP / Operator', asnInfo.isp),
      kv('Organization', asnInfo.org),
      kv('Country', `${asnInfo.country||'—'} (${asnInfo.countryCode||'?'})`),
      kv('Region / City', `${asnInfo.regionName||'—'} / ${asnInfo.city||'—'}`),
      kv('Hosting / CDN', asnInfo.hosting ? '⚠ YES — Datacenter / CDN node' : 'No'),
    ].filter(Boolean);
    const kvt = el('div', 'kv-table'); rows.forEach(r => kvt.appendChild(r)); body.appendChild(kvt);
    wrap.appendChild(makeCard('🔭', 'Network Forensic DNA — ASN / ISP', body, 'badge-purple', `ASN ${asnInfo.asn}`));
  }

  /* 11 — TLS/SSL */
  if (sslFp.serial_hex) {
    const body = el('div', 'card-body');
    const rows = [
      kv('Serial', sslFp.serial_hex, 'mono'),
      kv('SHA-256 FP', sslFp.sha256_fingerprint, 'mono'),
      kv('Issuer CN', sslFp.issuer_cn),
      kv('Subject CN', sslFp.subject_cn),
      kv('Valid Until', sslFp.not_after),
      kv('TLS Version', sslFp.tls_version),
      kv('Cipher Suite', sslFp.cipher_suite),
      kv('JARM-lite', sslFp.jarm_lite, 'mono'),
      kv('Header-Order FP', notes.header_order_fp, 'mono'),
      kv('SAN Count', String(sslFp.san_count || 0)),
    ].filter(Boolean);
    const kvt = el('div', 'kv-table'); rows.forEach(r => kvt.appendChild(r)); body.appendChild(kvt);
    if ((sslFp.sans || []).length) {
      const sansBox = el('div'); sansBox.style.cssText = 'margin-top:10px;font-family:var(--mono);font-size:10.5px;color:var(--cyan);background:var(--bg-elev);border:1px solid var(--border);border-radius:var(--radius-sm);padding:8px;word-break:break-all';
      sansBox.textContent = sslFp.sans.join(' | ');
      body.appendChild(el('div','subsec-label',`SANs <span class="subsec-count">${sslFp.sans.length}</span>`));
      body.appendChild(sansBox);
    }
    wrap.appendChild(makeCard('🔐', 'TLS / SSL Certificate', body, 'badge-cyan', `JARM: ${(sslFp.jarm_lite||'').slice(0,10)}…`));
  }

  /* 12 — Bitrate forensic */
  if (Object.keys(bitrate).length) {
    const body = el('div', 'card-body');
    const tbl = el('table', 'data-table');
    tbl.innerHTML = '<thead><tr><th>CDN Domain</th><th>Bytes</th><th>Window</th><th>Mbps</th><th>Status</th></tr></thead>';
    const tb = el('tbody');
    Object.entries(bitrate).forEach(([dom, bf]) => {
      const active = bf.active;
      const tr = el('tr');
      tr.innerHTML = `
        <td class="mono">${esc(dom)}</td>
        <td class="mono">${(bf.total_bytes||0).toLocaleString()}</td>
        <td class="mono">${bf.elapsed_sec||'—'}s</td>
        <td class="mono" style="color:${active?'var(--green)':'var(--muted)'};font-weight:700">${bf.mbps||'—'}</td>
        <td><span style="font-size:10px;font-weight:700;padding:2px 7px;border-radius:3px;background:${active?'var(--green-bg)':'var(--surface-3)'};color:${active?'var(--green)':'var(--muted)'}">${active?'ACTIVE':'Low'}</span></td>
      `;
      tb.appendChild(tr);
    });
    tbl.appendChild(tb); body.appendChild(tbl);
    wrap.appendChild(makeCard('📊', 'Bitrate Forensic — Proof of Live Transmission', body, 'badge-green', `${Object.keys(bitrate).length} CDN(s)`));
  }

  /* 13 — Money trail (ad networks) */
  if (adNets.length) {
    const body = el('div', 'card-body');
    const list = el('div'); list.style.cssText = 'display:flex;flex-direction:column;gap:8px';
    adNets.forEach(ad => {
      const i = el('div');
      i.style.cssText = 'background:var(--bg-elev);border:1px solid var(--border);border-left:3px solid var(--red);border-radius:var(--radius-sm);padding:8px 12px';
      i.innerHTML = `
        <div style="font-weight:700;font-size:12px;color:var(--red);margin-bottom:4px">${esc(ad.domain||'')}</div>
        ${ad.affiliate_id?`<div style="font-size:10.5px;color:var(--yellow);font-family:var(--mono)">Affiliate: ${esc(ad.affiliate_id)}</div>`:''}
        <div style="font-size:10px;color:var(--muted);font-family:var(--mono);word-break:break-all;margin-top:3px">${esc((ad.url||'').slice(0,160))}</div>
      `;
      list.appendChild(i);
    });
    body.appendChild(list);
    wrap.appendChild(makeCard('💰', 'Money Trail — Ad Networks', body, 'badge-red', `${adNets.length} network${adNets.length===1?'':'s'}`));
  }

  /* 14 — Economic forensics */
  if ((econ.crypto_wallets||[]).length || (econ.upi_ids||[]).length || (econ.betting_affiliate_ids||[]).length) {
    const body = el('div', 'card-body');
    const sections = [
      { label: '💰 Crypto Wallets',    items: econ.crypto_wallets || [],         color: 'var(--orange)' },
      { label: '📱 UPI IDs',            items: econ.upi_ids || [],                color: 'var(--yellow)' },
      { label: '🎰 Betting Affiliates', items: econ.betting_affiliate_ids || [], color: 'var(--red)' },
      { label: '📊 Ad Tracking IDs',    items: (econ.ads_tracking_ids||[]).filter(Boolean), color: 'var(--muted)' },
    ];
    sections.forEach(({label, items, color}) => {
      if (!items.length) return;
      const sec = el('div'); sec.style.marginBottom = '10px';
      sec.innerHTML = `<div style="font-size:11px;font-weight:700;color:${color};margin-bottom:6px">${label}</div>` +
        items.slice(0,10).map(v=>`<div style="font-family:var(--mono);font-size:11px;color:var(--text);padding:2px 0;word-break:break-all">${esc(String(v))}</div>`).join('');
      body.appendChild(sec);
    });
    if (econ.monetization_notes) {
      const n = el('div'); n.style.cssText = 'margin-top:10px;font-size:10.5px;color:var(--muted);border-top:1px solid var(--border);padding-top:8px';
      n.textContent = econ.monetization_notes;
      body.appendChild(n);
    }
    const total = (econ.crypto_wallets||[]).length + (econ.upi_ids||[]).length + (econ.betting_affiliate_ids||[]).length;
    wrap.appendChild(makeCard('💳', 'Economic Forensics — Payment Trail', body, 'badge-orange', `${total} identifier(s)`));
  }

  /* 15 — Indian nexus */
  if ((nexus.telegram_groups||[]).length || (nexus.whatsapp_links||[]).length || nexus.regional_language_detected) {
    const body = el('div', 'card-body');
    if ((nexus.telegram_groups||[]).length) {
      const sec = el('div'); sec.style.marginBottom = '10px';
      sec.innerHTML = `<div style="font-size:11px;font-weight:700;color:var(--cyan);margin-bottom:6px">📢 Telegram Groups / Channels</div>` +
        (nexus.telegram_groups||[]).slice(0,15).map(g=>`<div style="font-family:var(--mono);font-size:11px;color:var(--text);padding:2px 0">t.me/${esc(g)}</div>`).join('');
      body.appendChild(sec);
    }
    if ((nexus.whatsapp_links||[]).length) {
      const sec = el('div'); sec.style.marginBottom = '10px';
      sec.innerHTML = `<div style="font-size:11px;font-weight:700;color:var(--green);margin-bottom:6px">💬 WhatsApp Links</div>` +
        (nexus.whatsapp_links||[]).slice(0,10).map(l=>`<div style="font-family:var(--mono);font-size:11px;color:var(--text);padding:2px 0;word-break:break-all">${esc(l)}</div>`).join('');
      body.appendChild(sec);
    }
    if (nexus.regional_language_detected) {
      const lang = el('div'); lang.style.cssText = 'margin-top:8px;font-size:11px;color:var(--yellow)';
      lang.textContent = `🌐 Regional Language Detected: ${nexus.regional_language_detected}`;
      body.appendChild(lang);
    }
    wrap.appendChild(makeCard('🇮🇳', 'Indian Nexus — Social Footprint', body, 'badge-green',
      `${(nexus.telegram_groups||[]).length + (nexus.whatsapp_links||[]).length} link(s)`));
  }

  /* 16 — Context vault (VLC replay) */
  if (Object.keys(ctxVault).length) {
    const body = el('div', 'card-body');
    const list = el('div'); list.style.cssText = 'display:flex;flex-direction:column;gap:10px';
    Object.entries(ctxVault).slice(0,6).forEach(([su, vdata], i) => {
      const hdrs = vdata.headers || {};
      const hdrLines = Object.entries(hdrs).map(([k,v])=>`<div><span style="color:var(--muted)">${esc(k)}:</span> ${esc(String(v).slice(0,140))}</div>`).join('');
      const item = el('div');
      item.style.cssText = 'background:var(--bg-elev);border:1px solid var(--border);border-radius:var(--radius-sm);padding:10px 12px';
      item.innerHTML = `
        <div style="font-weight:700;font-size:11px;color:var(--primary);margin-bottom:6px;font-family:var(--mono);word-break:break-all">[${i+1}] ${esc(su.slice(0,120))}</div>
        ${hdrLines?`<div style="font-family:var(--mono);font-size:10.5px;color:var(--text-dim);background:var(--surface-2);padding:6px;border-radius:var(--radius-xs);margin-bottom:6px">${hdrLines}</div>`:''}
        <div class="copy-hint" style="font-family:var(--mono);font-size:10.5px;color:var(--green);background:var(--surface-2);padding:6px;border-radius:var(--radius-xs);word-break:break-all" data-copy="${esc(vdata.vlc_command||'').replace(/"/g,'&quot;')}">${esc(vdata.vlc_command||'—')}</div>
      `;
      list.appendChild(item);
    });
    body.appendChild(list);
    wrap.appendChild(makeCard('▶', 'Context Vault — VLC Replay Commands', body, 'badge-cyan', `${Object.keys(ctxVault).length} stream(s)`));
  }

  /* 17 — WebRTC / WASM / SW (advanced) */
  if (webrtc.length) {
    const body = el('div', 'card-body');
    webrtc.slice(0,20).forEach(e => {
      const row = el('div');
      row.style.cssText = 'padding:5px 0;border-bottom:1px solid var(--border);font-size:11px';
      if (e.type === 'ice')         row.innerHTML = `🌐 ICE: <span class="mono" style="color:var(--yellow)">${esc(e.ip||'—')}</span><div class="mono" style="color:var(--muted);font-size:10.5px;word-break:break-all">${esc((e.candidate||'').slice(0,200))}</div>`;
      else if (e.type === 'sdp')    row.innerHTML = `📡 SDP Media: <span class="mono" style="color:var(--cyan)">${esc((e.media_lines||[]).slice(0,3).join(' | '))}</span>`;
      else if (e.type === 'datachannel') row.innerHTML = `🔗 DC: <span style="color:var(--green)">${esc(e.label||'—')}</span>`;
      else if (e.type === 'dc_urls')     row.innerHTML = `🔗 DC URLs:` + (e.urls||[]).slice(0,3).map(u=>`<div class="mono" style="color:var(--orange);word-break:break-all">${esc(u)}</div>`).join('');
      body.appendChild(row);
    });
    wrap.appendChild(makeCard('📡', 'WebRTC P2P Evidence', body, 'badge-orange', `${webrtc.length} entries`));
  }
  if (wasm.length) {
    const body = el('div', 'card-body');
    wasm.slice(0,8).forEach((e,i) => {
      const urls = e.urls || [];
      const row = el('div');
      row.style.cssText = 'padding:6px 0;border-bottom:1px solid var(--border)';
      row.innerHTML = `<div style="font-size:11px;color:var(--muted);margin-bottom:4px">WASM #${i+1} — ${urls.length} URL(s) from binary</div>` +
        urls.slice(0,4).map(u=>`<div class="mono" style="color:var(--orange);font-size:10.5px;word-break:break-all">${esc(u)}</div>`).join('');
      body.appendChild(row);
    });
    wrap.appendChild(makeCard('⚙', 'WASM Binary Forensics', body, 'badge-red', `${wasm.length} module(s)`));
  }
  if (sw.length) {
    const body = el('div', 'card-body');
    sw.forEach(s => {
      const i = el('div');
      i.style.cssText = 'font-family:var(--mono);font-size:10.5px;color:var(--yellow);padding:5px 8px;background:var(--yellow-bg);border:1px solid var(--yellow-border);border-radius:var(--radius-xs);margin-bottom:5px;word-break:break-all';
      i.textContent = `SW Proxy: ${s.url}`;
      body.appendChild(i);
    });
    wrap.appendChild(makeCard('🤖', 'Service Worker Proxies', body, 'badge-yellow', `${sw.length} intercepted`));
  }
  if (popups.length) {
    const body = el('div', 'card-body');
    popups.slice(0,20).forEach((p,i) => {
      const row = el('div');
      row.style.cssText = 'padding:4px 0;border-bottom:1px solid var(--border);font-size:11px';
      row.innerHTML = `<span style="color:var(--muted);margin-right:6px">#${i+1}</span><span class="mono" style="color:var(--orange);word-break:break-all">${esc(p.url||'(blank)')}</span>`;
      body.appendChild(row);
    });
    wrap.appendChild(makeCard('🪟', 'Popup Evidence', body, 'badge-red', `${popups.length} popup(s)`));
  }

  /* 18 — Error page + DNS history + asset leaks (condensed) */
  if (errFp.server || (errFp.signatures||[]).length || Object.keys(errFp.interesting_headers||{}).length) {
    const body = el('div', 'card-body');
    const rows = [
      kv('Probe URL', errFp.probe_url, 'mono'),
      kv('HTTP Status', errFp.status_code != null ? String(errFp.status_code) : null, 'mono'),
      kv('Server', errFp.server),
      kv('X-Powered-By', errFp.x_powered_by),
      kv('Title', errFp.title),
      kv('Signatures', (errFp.signatures||[]).join(' | ')),
    ].filter(Boolean);
    const kvt = el('div', 'kv-table'); rows.forEach(r => kvt.appendChild(r)); body.appendChild(kvt);
    wrap.appendChild(makeCard('🧩', 'Error Page Fingerprinting', body, 'badge-red', errFp.server || 'backend leak'));
  }
  if ((dnsHist.historical_ips||[]).length) {
    const body = el('div', 'card-body');
    const tbl = el('table', 'data-table');
    tbl.innerHTML = '<thead><tr><th>Source</th><th>IP</th><th>First Seen</th><th>Last Seen</th></tr></thead>';
    const tb = el('tbody');
    (dnsHist.historical_ips||[]).slice(0,20).forEach(h => {
      const tr = el('tr');
      tr.innerHTML = `<td>${esc(h.source||'—')}</td><td class="mono">${esc(h.ip||'—')}</td><td class="mono">${esc(h.first_seen||'—')}</td><td class="mono">${esc(h.last_seen||'—')}</td>`;
      tb.appendChild(tr);
    });
    tbl.appendChild(tb); body.appendChild(tbl);
    wrap.appendChild(makeCard('🕰', 'Temporal DNS — Historical IPs', body, 'badge-blue', `${dnsHist.historical_ips.length} record(s)`));
  }
  if ((assetLeak.findings||[]).length) {
    const body = el('div', 'card-body');
    const list = el('div');
    (assetLeak.findings||[]).slice(0,20).forEach(e => {
      const row = el('div');
      row.style.cssText = 'padding:8px 0;border-bottom:1px solid var(--border)';
      row.innerHTML = `
        <div style="font-size:12px;font-weight:700;color:var(--yellow);margin-bottom:3px">${esc(e.host||'—')}</div>
        <div class="mono" style="font-size:11px;color:var(--text)">IP: ${esc(e.ip||'—')} · Kind: ${esc(e.kind||'—')}</div>
        <div class="mono" style="font-size:10.5px;color:var(--muted);word-break:break-all">${esc(e.url||'—')}</div>
      `;
      list.appendChild(row);
    });
    body.appendChild(list);
    wrap.appendChild(makeCard('🕳', 'Origin Leak — Asset / Subdomain Trailing', body, 'badge-yellow', `${assetLeak.findings.length} leak(s)`));
  }

  if (iframeInspection.selected) {
    const sel = iframeInspection.selected || {};
    const body = el('div', 'card-body');
    const rows = [
      kv('Selected Iframe Src', sel.src, 'mono'),
      kv('Selector Score', sel.score != null ? String(sel.score) : null, 'mono'),
      kv('Dimensions', (sel.width && sel.height) ? `${sel.width} × ${sel.height}` : null, 'mono'),
      kv('Title', sel.title),
      kv('ID / Name', `${dv(sel.id)} / ${dv(sel.name)}`),
      kv('Class', sel.class_name || null, 'mono'),
      kv('Allow / Sandbox', `${dv(sel.allow)} / ${dv(sel.sandbox)}`),
      kv('Nearby Context', sel.parent_text || null),
    ].filter(Boolean);
    const kvt = el('div', 'kv-table'); rows.forEach(r => kvt.appendChild(r)); body.appendChild(kvt);
    const candidates = iframeInspection.candidates || [];
    if (candidates.length > 1) {
      const hint = el('div');
      hint.style.cssText = 'margin-top:10px;font-size:10.5px;color:var(--muted)';
      hint.textContent = `${candidates.length} iframe candidates inspected; highest-scoring frame selected as likely stream selector.`;
      body.appendChild(hint);
    }
    wrap.appendChild(makeCard('🧭', 'Iframe-First Inspection — Selected Stream Selector', body, 'badge-blue', `score ${sel.score ?? '—'}`));
  }

  if (domBlobHits.length) {
    const body = el('div', 'card-body');
    domBlobHits.slice(0, 20).forEach(hit => {
      const row = el('div');
      row.style.cssText = 'padding:8px 0;border-bottom:1px solid var(--border)';
      row.innerHTML = `
        <div style="font-size:11px;font-weight:700;color:var(--cyan);margin-bottom:4px">${esc((hit.scope||'blob') + ' / ' + (hit.kind||'blob'))}</div>
        <div class="mono" style="font-size:10.5px;color:var(--muted);word-break:break-all;margin-bottom:3px">${esc(hit.frame_url || '—')}</div>
        <div class="mono" style="font-size:10.5px;color:var(--orange);word-break:break-all">${esc(hit.url || '—')}</div>
      `;
      body.appendChild(row);
    });
    wrap.appendChild(makeCard('🫧', 'DOM Blob Fallback — Runtime Media References', body, 'badge-orange', `${domBlobHits.length} blob hit(s)`));
  }

  /* 19 — Screenshots (authenticated via blob URL) */
  if ((d.screenshots||[]).length) {
    const body = el('div', 'card-body');
    const grid = el('div', 'shots-grid');
    d.screenshots.forEach(s => {
      const wrapEl = el('div', 'shot-wrap');
      const img = el('img', 'shot-img');
      img.loading = 'lazy';
      img.alt = s.visible_content_description || 'screenshot';
      loadAuthImage(s.filename).then(src => { if (src) img.src = src; else wrapEl.style.display = 'none'; });
      img.onclick = () => openLightbox(img.src);
      wrapEl.appendChild(img);
      wrapEl.appendChild(el('div','shot-lbl', esc(s.visible_content_description || 'Screenshot')));
      if (s.file_hash_sha256) wrapEl.appendChild(el('div','shot-hash',`SHA-256: ${esc(s.file_hash_sha256)}`));
      grid.appendChild(wrapEl);
    });
    body.appendChild(grid);
    wrap.appendChild(makeCard('📸', 'Screenshots — Chain of Custody', body, 'badge-blue', `${d.screenshots.length} image${d.screenshots.length===1?'':'s'}`));
  }
}

/* ─── Card + helpers ───────────────────────────────────────────────────── */
function makeCard(icon, title, bodyEl, badgeCls, badgeTxt) {
  const card = el('div', 'card');
  const head = el('div', 'card-head');
  head.innerHTML = `
    <span class="card-head-icon">${icon}</span>
    <span class="card-head-title">${esc(title)}</span>
    ${badgeTxt ? `<span class="card-head-badge ${badgeCls||'badge-gray'}">${esc(badgeTxt)}</span>` : ''}
    <span class="card-head-caret">▾</span>
  `;
  head.addEventListener('click', () => card.classList.toggle('collapsed'));
  card.appendChild(head);
  if (bodyEl) card.appendChild(bodyEl);
  return card;
}
function ig(label, value, cls='') {
  const i = el('div', 'ig-item');
  i.innerHTML = `<div class="ig-label">${esc(label)}</div><div class="ig-value ${cls}">${esc(dv(value))}</div>`;
  return i;
}
function igGrid(items) {
  const body = el('div', 'card-body');
  const grid = el('div', 'info-grid');
  items.forEach(i => grid.appendChild(i));
  body.appendChild(grid);
  return body;
}
function kv(k, v, cls='') {
  if (!v || v === '—') return null;
  const row = el('div', 'kv-row');
  row.innerHTML = `<div class="kv-key">${esc(k)}</div><div class="kv-val ${cls}">${esc(v)}</div>`;
  return row;
}
function subSec(label, count) {
  const s = el('div', 'subsec');
  s.innerHTML = `<div class="subsec-label">${esc(label)} <span class="subsec-count">${count}</span></div>`;
  return s;
}
function matchIcon(m) { return m === 'YES' ? '⚠' : m === 'PARTIAL' ? '⚡' : m === 'NO' ? '✔' : '?'; }

/* ─── Screenshot loading (authenticated → blob URL) ─────────────────── */
async function loadAuthImage(relPath) {
  if (!relPath) return null;
  if (state.blobUrlCache.has(relPath)) return state.blobUrlCache.get(relPath);
  try {
    const r = await apiFetch('/files/' + relPath.split('/').map(encodeURIComponent).join('/'));
    if (!r.ok) return null;
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    state.blobUrlCache.set(relPath, url);
    return url;
  } catch { return null; }
}
function clearBlobCache() {
  state.blobUrlCache.forEach(u => URL.revokeObjectURL(u));
  state.blobUrlCache.clear();
}

/* ─── Lightbox ─────────────────────────────────────────────────────────── */
function openLightbox(src) { $('#lb-img').src = src; $('#lightbox').classList.add('open'); }
function closeLightbox()   { $('#lightbox').classList.remove('open'); }

/* ─── JSON raw viewer ──────────────────────────────────────────────────── */
function renderJsonView(d) {
  const pre = $('#json-view');
  if (!pre) return;
  pre.textContent = JSON.stringify(d, null, 2);
}

/* ─── Export actions ───────────────────────────────────────────────────── */
function copyJSON() {
  if (!state.lastResult) { toast('No result to copy'); return; }
  navigator.clipboard.writeText(JSON.stringify(state.lastResult, null, 2));
  toast('✓ JSON copied to clipboard');
}
async function downloadPdf() {
  if (!state.lastResult) { toast('No result available'); return; }
  const caseId = state.lastResult.case_id;
  try {
    const r = await apiFetch(`/reports/${encodeURIComponent(caseId)}/pdf`);
    if (!r.ok) { toast('✖ PDF download failed: ' + r.status); return; }
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    const a = el('a'); a.href = url; a.download = `evidence_${caseId}.pdf`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 3000);
  } catch (e) { toast('✖ PDF error: ' + e.message); }
}
function downloadJson() {
  if (!state.lastResult) { toast('No result available'); return; }
  const blob = new Blob([JSON.stringify(state.lastResult, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = el('a'); a.href = url; a.download = `evidence_${state.lastResult.case_id}.json`;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 3000);
}

/* ─── Event wiring ─────────────────────────────────────────────────────── */
function wireEvents() {
  /* Theme toggle */
  $('#theme-toggle').addEventListener('click', toggleTheme);

  /* Token modal */
  $('#token-btn').addEventListener('click', () => openTokenModal());
  $('#tk-save').addEventListener('click', saveToken);
  $('#tk-cancel').addEventListener('click', closeTokenModal);
  $('#tk-input').addEventListener('keydown', e => { if (e.key === 'Enter') saveToken(); });

  /* Collect / Stop */
  $('#btn-collect').addEventListener('click', collect);
  $('#btn-stop').addEventListener('click', stopCollection);

  /* Match banner close */
  $('#mb-close').addEventListener('click', dismissMatchBanner);

  /* Tabs */
  $$('.tab').forEach(t => t.addEventListener('click', () => activateTab(t.dataset.tab)));

  /* Feed filter */
  $$('#feed-toolbar button').forEach(b => b.addEventListener('click', () => setFeedFilter(b.dataset.filter)));

  /* Preset controls */
  $('#f-preset').addEventListener('change', e => applyPreset(e.target.value));
  $('#f-preset-refresh').addEventListener('click', () => { loadPresets(); toast('Presets refreshed'); });
  $('#f-save-preset').addEventListener('change', updatePresetUI);
  $('#f-content-type').addEventListener('change', updateContentTypeLabels);
  $('#f-preset-name').addEventListener('input', () => { state.presetNameTouched = true; updatePresetUI(); });
  ['f-sport','f-event','f-teams'].forEach(id => {
    $('#' + id).addEventListener('input', () => { autoSuggestPresetName(); updatePresetUI(); });
  });
  $('#preset-save-row').addEventListener('click', e => {
    if (e.target.tagName !== 'INPUT') { $('#f-save-preset').checked = !$('#f-save-preset').checked; updatePresetUI(); }
  });
  $('#headed-row').addEventListener('click', e => {
    if (e.target.tagName !== 'INPUT') $('#f-headed').checked = !$('#f-headed').checked;
    $('#headed-row').classList.toggle('active', $('#f-headed').checked);
  });

  /* Lightbox + key */
  $('#lightbox').addEventListener('click', closeLightbox);
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') { closeLightbox(); dismissMatchBanner(); closeTokenModal(); closeDecisionModal(); }
    if (e.key === 'Enter' && e.ctrlKey) collect();
  });

  /* Delegated click: copy buttons */
  document.addEventListener('click', e => {
    const btn = e.target.closest('[data-copy]');
    if (btn) {
      navigator.clipboard.writeText(btn.getAttribute('data-copy'));
      toast('✓ Copied to clipboard');
    }
  });

  /* Export actions */
  $('#btn-download-pdf').addEventListener('click', downloadPdf);
  $('#btn-download-json').addEventListener('click', downloadJson);
  $('#btn-copy-json').addEventListener('click', copyJSON);
}

/* ─── Boot ─────────────────────────────────────────────────────────────── */
function boot() {
  applyTheme(state.theme);
  wireEvents();
  updateContentTypeLabels();
  updatePresetUI();
  resetPhases();
  renderAiDecisions([]);
  checkHealth();
  setInterval(checkHealth, 30000);
  loadPresets();
}
document.addEventListener('DOMContentLoaded', boot);

/* Clean up blob URLs on unload */
window.addEventListener('beforeunload', clearBlobCache);
