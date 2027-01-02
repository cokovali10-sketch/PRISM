//! Embedded Glassmorphism dashboard HTML/CSS/JS (zero external assets).

pub const GLASS_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PRISM — Universal Glass Scanner</title>
<style>
  :root {
    --bg: #060911;
    --glass: rgba(255, 255, 255, 0.055);
    --glass-strong: rgba(255, 255, 255, 0.095);
    --border: rgba(255, 255, 255, 0.14);
    --text: #eef3fb;
    --muted: rgba(226, 232, 240, 0.64);
    --code-bg: rgba(4, 7, 14, 0.72);
    --cyan: #38bdf8;
    --violet: #a78bfa;
    --emerald: #34d399;
    --amber: #fbbf24;
    --rose: #fb7185;
  }
  body.light {
    --bg: #f3f6fb;
    --glass: rgba(255, 255, 255, 0.78);
    --glass-strong: rgba(255, 255, 255, 0.94);
    --border: rgba(15, 23, 42, 0.12);
    --text: #0f172a;
    --muted: rgba(15, 23, 42, 0.62);
    --code-bg: rgba(241, 245, 249, 0.95);
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: Inter, system-ui, -apple-system, Segoe UI, sans-serif;
    background: var(--bg);
    color: var(--text);
    min-height: 100vh;
    overflow-x: hidden;
    padding: 26px;
    position: relative;
    transition: background 0.2s ease, color 0.2s ease;
  }
  .orb {
    position: fixed; border-radius: 50%; filter: blur(95px); opacity: 0.36;
    pointer-events: none; z-index: 0;
  }
  body.light .orb { opacity: 0.16; }
  .orb-1 { width: 460px; height: 460px; background: radial-gradient(circle, #0ea5e9, transparent 70%); top: -120px; left: -100px; }
  .orb-2 { width: 520px; height: 520px; background: radial-gradient(circle, #8b5cf6, transparent 70%); bottom: -140px; right: -80px; }
  .orb-3 { width: 360px; height: 360px; background: radial-gradient(circle, #10b981, transparent 70%); top: 38%; left: 45%; opacity: 0.20; }

  .shell { position: relative; z-index: 1; max-width: 1240px; margin: 0 auto; }
  .glass {
    background: var(--glass);
    backdrop-filter: blur(22px) saturate(150%);
    -webkit-backdrop-filter: blur(22px) saturate(150%);
    border: 1px solid var(--border);
    border-radius: 20px;
    box-shadow: 0 18px 46px rgba(0,0,0,0.32), inset 0 1px 0 rgba(255,255,255,0.14);
  }
  body.light .glass { box-shadow: 0 12px 32px rgba(15,23,42,0.08); }
  header {
    display: flex; align-items: center; justify-content: space-between;
    padding: 16px 22px; margin-bottom: 18px; gap: 14px; flex-wrap: wrap;
  }
  .brand { display: flex; align-items: center; gap: 14px; }
  .logo {
    width: 42px; height: 42px; border-radius: 13px;
    background: linear-gradient(135deg, var(--cyan), var(--violet));
    display: grid; place-items: center; font-weight: 900; font-size: 18px; color: #060911;
    box-shadow: 0 8px 24px rgba(56,189,248,0.35);
  }
  h1 { font-size: 20px; font-weight: 700; letter-spacing: 0.6px; }
  .sub { font-size: 12px; color: var(--muted); }
  .tabs { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }
  .tab {
    background: transparent; color: var(--muted); border: 1px solid transparent;
    padding: 8px 14px; border-radius: 999px; font-size: 13px; font-weight: 600; cursor: pointer;
    transition: all 0.18s ease;
  }
  .tab:hover { color: var(--text); background: rgba(125,145,175,0.14); }
  .tab.active {
    color: var(--text); background: var(--glass-strong);
    border-color: rgba(56,189,248,0.55); box-shadow: 0 0 18px rgba(56,189,248,0.16);
  }
  .kbd {
    font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
    font-size: 11px; padding: 2px 7px; border-radius: 6px;
    border: 1px solid var(--border); color: var(--muted); background: var(--glass-strong);
  }

  .hero-grid { display: grid; grid-template-columns: 300px 1fr; gap: 18px; margin-bottom: 18px; }
  @media (max-width: 820px) { .hero-grid { grid-template-columns: 1fr; } }

  .score-card { padding: 22px; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 8px; }
  .ring {
    width: 128px; height: 128px; border-radius: 50%;
    display: grid; place-items: center; position: relative;
    background: conic-gradient(var(--cyan) calc(var(--pct, 0) * 1%), rgba(148,163,184,0.18) 0);
  }
  .ring::before {
    content: ""; position: absolute; inset: 11px; border-radius: 50%;
    background: var(--bg); border: 1px solid var(--border);
  }
  .ring-val { position: relative; z-index: 1; text-align: center; }
  .ring-val .num { font-size: 32px; font-weight: 800; line-height: 1; }
  .ring-val .gr { font-size: 12px; color: var(--cyan); font-weight: 700; margin-top: 4px; }
  .spark-wrap { width: 100%; margin-top: 6px; text-align: center; }

  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 14px; }
  .kpi { padding: 18px 20px; display: flex; flex-direction: column; justify-content: space-between; }
  .kpi .lbl { font-size: 12px; color: var(--muted); }
  .kpi .val { font-size: 28px; font-weight: 700; margin-top: 8px; }
  .kpi .hint { font-size: 11px; color: var(--muted); margin-top: 4px; }

  .controls {
    display: flex; gap: 10px; padding: 14px 18px; margin-bottom: 16px; flex-wrap: wrap; align-items: center;
  }
  input, select, button {
    background: var(--glass-strong); color: var(--text);
    border: 1px solid var(--border); border-radius: 12px;
    padding: 9px 14px; font-size: 13px; outline: none;
  }
  input:focus, select:focus { border-color: var(--cyan); }
  button.primary {
    background: linear-gradient(135deg, rgba(56,189,248,0.9), rgba(167,139,250,0.9));
    color: #060911; font-weight: 700; border: none; cursor: pointer;
    padding: 9px 18px; transition: transform 0.15s ease;
  }
  button.primary:hover { transform: translateY(-1px); }
  button.ghost { cursor: pointer; }
  button.ghost:hover { border-color: var(--cyan); }

  .panel { padding: 20px; margin-bottom: 18px; overflow-x: auto; }
  .hidden { display: none !important; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.6px; color: var(--muted); }
  tbody tr.clickable { cursor: pointer; transition: background 0.12s ease; }
  tbody tr.clickable:hover, tbody tr.clickable.selected { background: rgba(56,189,248,0.14); }
  tbody tr.clickable.selected { outline: 1px solid rgba(56,189,248,0.55); }
  tr:last-child td { border-bottom: none; }
  .pill { font-size: 11px; font-weight: 700; padding: 3px 9px; border-radius: 999px; text-transform: uppercase; display: inline-block; }
  .sev-critical, .sev-high { color: var(--rose); background: rgba(251,113,133,0.16); border: 1px solid rgba(251,113,133,0.35); }
  .sev-medium { color: var(--amber); background: rgba(251,191,36,0.15); border: 1px solid rgba(251,191,36,0.35); }
  .sev-low, .sev-info { color: var(--emerald); background: rgba(52,211,153,0.14); border: 1px solid rgba(52,211,153,0.32); }
  .mono { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; color: var(--muted); }

  .heat-grid { display: flex; gap: 4px; flex-wrap: wrap; margin-top: 14px; }
  .heat-cell { width: 22px; height: 22px; border-radius: 5px; transition: transform 0.15s; }
  .heat-cell:hover { transform: scale(1.25); }

  /* Modal / Drawer */
  .backdrop {
    position: fixed; inset: 0; background: rgba(2, 6, 15, 0.66); backdrop-filter: blur(8px);
    display: grid; place-items: center; z-index: 50; padding: 20px;
  }
  .modal { width: min(820px, 96vw); max-height: 86vh; overflow: auto; padding: 22px; }
  .modal-head { display: flex; justify-content: space-between; align-items: start; gap: 12px; margin-bottom: 12px; }
  .code-box {
    background: var(--code-bg); border: 1px solid var(--border); border-radius: 12px;
    padding: 10px 0; overflow-x: auto; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px;
  }
  .code-line { display: flex; padding: 2px 14px; white-space: pre; }
  .code-line.hl { background: rgba(251,113,133,0.20); border-left: 3px solid var(--rose); padding-left: 11px; }
  .ln { width: 44px; flex-shrink: 0; color: var(--muted); user-select: none; }
  .pal-list { margin-top: 10px; display: flex; flex-direction: column; gap: 4px; }
  .pal-item {
    display: flex; justify-content: space-between; padding: 10px 12px; border-radius: 10px;
    cursor: pointer; border: 1px solid transparent;
  }
  .pal-item:hover { background: rgba(56,189,248,0.14); border-color: rgba(56,189,248,0.4); }
</style>
</head>
<body>
<div class="orb orb-1"></div>
<div class="orb orb-2"></div>
<div class="orb orb-3"></div>

<div class="shell">
  <header class="glass">
    <div class="brand">
      <div class="logo">P</div>
      <div>
        <h1>PRISM</h1>
        <div class="sub" id="target-meta">Universal Glass Scanner · Zero Dependencies</div>
      </div>
    </div>
    <div class="tabs">
      <button class="tab active" data-tab="findings">Findings</button>
      <button class="tab" data-tab="graph">Graph</button>
      <button class="tab" data-tab="sca">SCA / SBOM</button>
      <button class="tab" data-tab="logs">Logs</button>
      <button class="tab" data-tab="math">Entropy</button>
      <button class="tab" data-tab="web">Web</button>
      <button class="tab" data-tab="env">Env</button>
      <button class="ghost" id="lang-toggle" title="EN / RU">EN</button>
      <button class="ghost" id="palette-btn" title="Command Palette">Commands <span class="kbd">Ctrl+K</span></button>
      <button class="ghost" id="theme-toggle" title="Toggle theme">Theme</button>
    </div>
  </header>

  <div class="hero-grid">
    <div class="glass score-card">
      <div class="ring" id="ring" style="--pct:0">
        <div class="ring-val">
          <div class="num" id="s-score">--</div>
          <div class="gr" id="s-grade">GRADE --</div>
        </div>
      </div>
      <div class="sub" id="s-meta">Ready to scan</div>
      <div class="sub" id="s-diff"></div>
      <div class="spark-wrap" id="sparkline"></div>
    </div>
    <div class="kpi-grid">
      <div class="glass kpi"><div class="lbl">Files Scanned</div><div class="val" id="s-files">0</div><div class="hint">Recursive target scan</div></div>
      <div class="glass kpi"><div class="lbl">Critical / High</div><div class="val" style="color:var(--rose)" id="s-crit">0</div><div class="hint">Immediate attention</div></div>
      <div class="glass kpi"><div class="lbl">Medium</div><div class="val" style="color:var(--amber)" id="s-med">0</div><div class="hint">Hardening advised</div></div>
      <div class="glass kpi"><div class="lbl">Low / Info</div><div class="val" style="color:var(--emerald)" id="s-low">0</div><div class="hint">Quality &amp; debt</div></div>
    </div>
  </div>

  <!-- FINDINGS TAB -->
  <section id="tab-findings">
    <div class="glass controls">
      <select id="preset">
        <option value="full">Preset: Full (All 6 Analyzers)</option>
        <option value="security">Preset: Security</option>
        <option value="quick">Preset: Quick (Secrets &amp; Config)</option>
      </select>
      <select id="sev">
        <option value="">All severities</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
        <option value="info">Info</option>
      </select>
      <input id="q" style="flex:1;min-width:180px" placeholder="Search file, rule, or issue... (press / to focus)">
      <span id="match-count" class="sub" style="min-width:70px;text-align:right"></span>
      <button class="primary" id="rescan">Rescan</button>
      <a id="dl-sarif" href="/api/export?format=sarif" download="prism.sarif" style="text-decoration:none"><button class="ghost" type="button">SARIF</button></a>
      <a id="dl-md" href="/api/export?format=md" download="prism-report.md" style="text-decoration:none"><button class="ghost" type="button">Markdown</button></a>
    </div>
    <div class="glass panel">
      <table>
        <thead><tr><th>Severity</th><th>Category</th><th>Rule</th><th>Location</th><th>Issue</th><th>Evidence (Redacted)</th></tr></thead>
        <tbody id="rows"></tbody>
      </table>
    </div>
  </section>

  <!-- DEPENDENCY GRAPH TAB -->
  <section id="tab-graph" class="hidden">
    <div class="glass panel">
      <h2 style="font-size:16px;margin-bottom:6px">Graph Theory — Tarjan SCC Cycles &amp; PageRank Blast Radius</h2>
      <div class="sub" id="graph-meta" style="margin-bottom:14px">Analyzing module imports...</div>
      <div id="graph-cycles" style="margin-bottom:16px"></div>
      <table><thead><tr><th>File</th><th>PageRank Blast Radius</th></tr></thead><tbody id="graph-rows"></tbody></table>
    </div>
  </section>

  <!-- SCA / SBOM TAB -->
  <section id="tab-sca" class="hidden">
    <div class="glass panel">
      <h2 style="font-size:16px;margin-bottom:6px">SCA Lockfile Inventory &amp; CycloneDX 1.5 SBOM</h2>
      <div class="sub" id="sca-meta" style="margin-bottom:14px">Loading dependency inventory...</div>
      <table><thead><tr><th>Ecosystem</th><th>Package</th><th>Version</th><th>Source</th></tr></thead><tbody id="sca-rows"></tbody></table>
    </div>
  </section>

  <!-- LOG SIGNALS TAB -->
  <section id="tab-logs" class="hidden">
    <div class="glass controls">
      <input id="log-path" style="flex:1;min-width:240px" placeholder="Path to .log or .jsonl file">
      <button class="primary" id="log-btn">Analyze Signals</button>
    </div>
    <div class="glass panel" id="log-out"><div class="sub">Runs FFT, Z-score anomaly detection, CUSUM change-point detection, and Shannon entropy on a log file.</div></div>
  </section>

  <!-- ENTROPY HEATMAP TAB -->
  <section id="tab-math" class="hidden">
    <div class="glass panel">
      <h2 style="font-size:16px;margin-bottom:6px">Information Theory — Sliding Shannon Entropy</h2>
      <div class="sub" id="entropy-meta">Computing byte distribution and 256-byte sliding entropy windows...</div>
      <div class="heat-grid" id="heat-grid"></div>
      <div class="sub" style="margin-top:14px">Scale: <span style="color:#38bdf8">Low (&lt;4.5)</span> · <span style="color:#a78bfa">Code/Text (4.5–6.5)</span> · <span style="color:#fbbf24">Dense (6.5–7.2)</span> · <span style="color:#fb7185">Packed/Secret (≥7.2)</span></div>
    </div>
  </section>

  <!-- WEB / URL TAB -->
  <section id="tab-web" class="hidden">
    <div class="glass controls">
      <input id="url-input" style="flex:1;min-width:240px" placeholder="http://127.0.0.1:8788 (authorized HTTP target)">
      <button class="primary" id="url-scan-btn">Audit Headers</button>
    </div>
    <div class="glass panel" id="web-out"><div class="sub">Enter an authorized <code>http://</code> URL to inspect security headers, CORS, and server banner exposure.</div></div>
  </section>

  <!-- ENVIRONMENT TAB -->
  <section id="tab-env" class="hidden">
    <div class="glass panel">
      <h2 style="font-size:16px;margin-bottom:10px">Local Environment &amp; Sensitive Variable Names</h2>
      <div class="sub" style="margin-bottom:12px">Only variable <strong>names</strong> are displayed — secret values are never exposed.</div>
      <table><thead><tr><th>Key</th><th>Status</th></tr></thead><tbody id="env-rows"></tbody></table>
    </div>
  </section>
</div>

<!-- CODE SNIPPET INSPECTOR MODAL -->
<div id="snippet-modal" class="backdrop hidden">
  <div class="glass modal">
    <div class="modal-head">
      <div>
        <div id="sn-title" style="font-weight:700;font-size:15px">Finding Inspector</div>
        <div id="sn-sub" class="mono" style="margin-top:4px"></div>
      </div>
      <button class="ghost" id="sn-close">Close</button>
    </div>
    <div id="sn-rem" class="sub" style="margin-bottom:12px"></div>
    <div id="sn-code" class="code-box"></div>
    <div style="display:flex;gap:8px;margin-top:12px;flex-wrap:wrap">
      <button class="ghost" id="sn-copy-rule">Copy Rule ID</button>
      <button class="ghost" id="sn-copy-ignore">Copy prism-ignore</button>
    </div>
  </div>
</div>

<!-- COMMAND PALETTE MODAL -->
<div id="cmd-modal" class="backdrop hidden">
  <div class="glass modal" style="width:min(540px,94vw)">
    <input id="cmd-input" style="width:100%" placeholder="Type a command or tab name... (Esc to close)">
    <div id="cmd-list" class="pal-list"></div>
  </div>
</div>

<script>
let last = null;
let prevFingerprints = null;
let activeFinding = null;
let selectedIdx = -1;
let visibleList = [];
let lang = 'en';
try { lang = localStorage.getItem('prism_lang') || 'en'; } catch (_) {}
const I18N = {
  en: { findings:'Findings', graph:'Graph', sca:'SCA / SBOM', logs:'Logs', math:'Entropy', web:'Web', env:'Env', rescan:'Rescan', files:'Files Scanned', crit:'Critical / High', med:'Medium', low:'Low / Info' },
  ru: { findings:'Находки', graph:'Граф', sca:'SCA / SBOM', logs:'Логи', math:'Энтропия', web:'Веб', env:'Среда', rescan:'Перескан', files:'Файлов', crit:'Критич. / Выс.', med:'Средние', low:'Низкие / Инфо' }
};
function applyLang(){
  const t = I18N[lang] || I18N.en;
  document.getElementById('lang-toggle').textContent = lang.toUpperCase();
  document.querySelectorAll('.tab').forEach(b => { if (t[b.dataset.tab]) b.textContent = t[b.dataset.tab]; });
  const rb = document.getElementById('rescan'); if (rb) rb.textContent = t.rescan;
}
const HIST_KEY = 'prism_scan_history_v1';
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}

function switchTab(id){
  document.querySelectorAll('.tab').forEach(b => b.classList.toggle('active', b.dataset.tab===id));
  ['findings','graph','sca','logs','math','web','env'].forEach(t => document.getElementById('tab-'+t).classList.toggle('hidden', t!==id));
  if (id === 'graph') loadGraph();
  if (id === 'sca') loadSca();
  if (id === 'math') loadEntropy();
  if (id === 'env') loadEnv();
}
document.querySelectorAll('.tab').forEach(btn => { btn.onclick = () => switchTab(btn.dataset.tab); });

function toggleTheme(){
  const light = document.body.classList.toggle('light');
  try { localStorage.setItem('prism_theme', light ? 'light' : 'dark'); } catch (_) {}
}
try { if (localStorage.getItem('prism_theme') === 'light') document.body.classList.add('light'); } catch (_) {}
document.getElementById('theme-toggle').onclick = toggleTheme;
document.getElementById('lang-toggle').onclick = () => {
  lang = lang === 'en' ? 'ru' : 'en';
  try { localStorage.setItem('prism_lang', lang); } catch (_) {}
  applyLang();
};
applyLang();

function recordHistory(rep){
  try {
    const hist = JSON.parse(localStorage.getItem(HIST_KEY) || '[]');
    hist.push({ t: Date.now(), s: rep.summary.score, f: rep.summary.total_findings });
    const trimmed = hist.slice(-24);
    localStorage.setItem(HIST_KEY, JSON.stringify(trimmed));
    renderSparkline(trimmed);
  } catch (_) {}
}

function renderSparkline(hist){
  const el = document.getElementById('sparkline');
  if (!hist || hist.length < 2) { el.textContent = ''; return; }
  const w = 220, h = 34;
  const pts = hist.map((p, i) => {
    const x = (i / (hist.length - 1)) * (w - 8) + 4;
    const y = h - 4 - (Math.max(0, Math.min(100, p.s)) / 100) * (h - 8);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(' ');
  el.innerHTML = `<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" style="max-width:100%"><polyline fill="none" stroke="var(--cyan)" stroke-width="2" points="${pts}"/></svg><div class="sub">${hist.length} local scan(s) trend</div>`; // prism-ignore: PRISM-SAST-XSS
}

async function openSnippet(f){
  activeFinding = f;
  document.getElementById('sn-title').textContent = `${f.rule_id} — ${f.title}`;
  document.getElementById('sn-sub').textContent = `${f.file}:${f.line} · ${f.severity.toUpperCase()} · confidence=${f.confidence}`;
  document.getElementById('sn-rem').textContent = `Remediation: ${f.remediation || 'Inspect manually.'}`;
  const box = document.getElementById('sn-code');
  box.textContent = 'Loading snippet...';
  document.getElementById('snippet-modal').classList.remove('hidden');
  try {
    const r = await fetch('/api/snippet?file=' + encodeURIComponent(f.file) + '&line=' + encodeURIComponent(f.line) + '&ctx=4').then(x => x.json());
    if (r.error) { box.textContent = r.error; return; }
    box.innerHTML = r.lines.map(l => // prism-ignore: PRISM-SAST-XSS
      `<div class="code-line ${l.highlight ? 'hl' : ''}"><span class="ln">${l.no}</span><span>${esc(l.text)}</span></div>`
    ).join('');
  } catch (e) { box.textContent = String(e); }
}

document.getElementById('sn-close').onclick = () => document.getElementById('snippet-modal').classList.add('hidden');
document.getElementById('sn-copy-rule').onclick = () => { if (activeFinding) navigator.clipboard?.writeText(activeFinding.rule_id); };
document.getElementById('sn-copy-ignore').onclick = () => { if (activeFinding) navigator.clipboard?.writeText(`// prism-ignore: ${activeFinding.rule_id}`); };
document.getElementById('snippet-modal').onclick = e => { if (e.target.id === 'snippet-modal') document.getElementById('snippet-modal').classList.add('hidden'); };

const COMMANDS = [
  { name: 'Rescan project', hint: 'Findings', run: () => { switchTab('findings'); rescan(); } },
  { name: 'Open Findings tab', hint: 'Tab', run: () => switchTab('findings') },
  { name: 'Open Dependency Graph', hint: 'Tab', run: () => switchTab('graph') },
  { name: 'Open SCA / SBOM', hint: 'Tab', run: () => switchTab('sca') },
  { name: 'Open Log Signals', hint: 'Tab', run: () => switchTab('logs') },
  { name: 'Open Entropy Heatmap', hint: 'Tab', run: () => switchTab('math') },
  { name: 'Open Web / URL Auditor', hint: 'Tab', run: () => switchTab('web') },
  { name: 'Open Environment', hint: 'Tab', run: () => switchTab('env') },
  { name: 'Toggle Dark / Light Theme', hint: 'UI', run: toggleTheme },
  { name: 'Download SARIF Report', hint: 'Export', run: () => document.getElementById('dl-sarif').click() },
  { name: 'Download Markdown Report', hint: 'Export', run: () => document.getElementById('dl-md').click() },
];
function openPalette(){
  const m = document.getElementById('cmd-modal');
  const inp = document.getElementById('cmd-input');
  m.classList.remove('hidden'); inp.value = ''; renderPalette(''); inp.focus();
}
function renderPalette(q){
  const ql = q.toLowerCase();
  const list = COMMANDS.filter(c => c.name.toLowerCase().includes(ql) || c.hint.toLowerCase().includes(ql));
  const el = document.getElementById('cmd-list');
  el.innerHTML = '';
  list.forEach(c => {
    const row = document.createElement('div');
    row.className = 'pal-item';
    row.innerHTML = `<span>${esc(c.name)}</span><span class="sub">${esc(c.hint)}</span>`; // prism-ignore: PRISM-SAST-XSS
    row.onclick = () => { document.getElementById('cmd-modal').classList.add('hidden'); c.run(); };
    el.appendChild(row);
  });
}
document.getElementById('palette-btn').onclick = openPalette;
document.getElementById('cmd-input').oninput = e => renderPalette(e.target.value);
document.getElementById('cmd-modal').onclick = e => { if (e.target.id === 'cmd-modal') document.getElementById('cmd-modal').classList.add('hidden'); };
document.addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); openPalette(); }
  if (e.key === '/' && document.activeElement.tagName !== 'INPUT') { e.preventDefault(); switchTab('findings'); document.getElementById('q').focus(); }
  if ((e.key === 'j' || e.key === 'k') && document.activeElement.tagName !== 'INPUT' && visibleList.length) {
    selectedIdx = e.key === 'j' ? Math.min(visibleList.length - 1, selectedIdx + 1) : Math.max(0, selectedIdx - 1);
    document.querySelectorAll('#rows tr.clickable').forEach((tr, i) => tr.classList.toggle('selected', i === selectedIdx));
  }
  if (e.key === 'Enter' && document.activeElement.tagName !== 'INPUT' && selectedIdx >= 0 && visibleList[selectedIdx]) {
    openSnippet(visibleList[selectedIdx]);
  }
  if (e.key === 'Escape') {
    document.getElementById('cmd-modal').classList.add('hidden');
    document.getElementById('snippet-modal').classList.add('hidden');
  }
});

function render(){
  if (!last) return;
  const s = last.summary;
  document.getElementById('ring').style.setProperty('--pct', s.score);
  document.getElementById('s-score').textContent = s.score;
  document.getElementById('s-grade').textContent = 'GRADE ' + s.grade;
  document.getElementById('s-meta').textContent = `${last.preset.toUpperCase()} · ${last.duration_ms} ms`;
  document.getElementById('target-meta').textContent = `${last.target} · Zero Dependencies`;
  document.getElementById('s-files').textContent = s.files_scanned;
  document.getElementById('s-crit').textContent = s.critical + s.high;
  document.getElementById('s-med').textContent = s.medium;
  document.getElementById('s-low').textContent = s.low + s.info;

  const sv = document.getElementById('sev').value;
  const q = document.getElementById('q').value.trim().toLowerCase();
  const list = last.findings.filter(f => (!sv || f.severity===sv) && (!q || f.file.toLowerCase().includes(q) || f.title.toLowerCase().includes(q) || f.rule_id.toLowerCase().includes(q)));
  visibleList = list;
  selectedIdx = list.length ? Math.min(Math.max(selectedIdx, 0), list.length - 1) : -1;
  const mc = document.getElementById('match-count');
  if (mc) mc.textContent = `${list.length} / ${last.findings.length}`;
  const tbody = document.getElementById('rows');
  tbody.innerHTML = '';
  if (!list.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="sub">No findings match the current filter.</td></tr>';
    return;
  }
  list.forEach((f, idx) => {
    const tr = document.createElement('tr');
    tr.className = 'clickable' + (idx === selectedIdx ? ' selected' : '');
    tr.innerHTML = `<td><span class="pill sev-${esc(f.severity)}">${esc(f.severity)}</span></td><td class="mono">${esc(f.category)}</td><td class="mono">${esc(f.rule_id)}</td><td class="mono">${esc(f.file)}:${f.line}</td><td>${esc(f.title)}</td><td class="mono">${esc(f.evidence)}</td>`; // prism-ignore: PRISM-SAST-XSS
    tr.onclick = () => { selectedIdx = idx; openSnippet(f); };
    tbody.appendChild(tr);
  });
}

async function rescan(){
  const p = document.getElementById('preset').value;
  document.getElementById('dl-sarif').href = '/api/export?format=sarif&preset=' + encodeURIComponent(p);
  document.getElementById('dl-md').href = '/api/export?format=md&preset=' + encodeURIComponent(p);
  const next = await fetch('/api/scan?preset='+encodeURIComponent(p)).then(r=>r.json());
  const nextSet = new Set((next.findings || []).map(f => f.fingerprint || `${f.rule_id}:${f.file}:${f.line}`));
  const diffEl = document.getElementById('s-diff');
  if (prevFingerprints && diffEl) {
    let added = 0, fixed = 0;
    nextSet.forEach(k => { if (!prevFingerprints.has(k)) added++; });
    prevFingerprints.forEach(k => { if (!nextSet.has(k)) fixed++; });
    diffEl.textContent = `vs prev scan: +${added} new · -${fixed} fixed`;
  } else if (diffEl) {
    diffEl.textContent = 'Baseline scan recorded';
  }
  prevFingerprints = nextSet;
  last = next;
  recordHistory(last);
  render();
}

async function loadGraph(){
  const g = await fetch('/api/graph').then(r=>r.json());
  document.getElementById('graph-meta').textContent = `Nodes: ${g.node_count} · Edges: ${g.edge_count} · Cycles: ${g.cycles.length}`;
  document.getElementById('graph-cycles').innerHTML = g.cycles.length // prism-ignore: PRISM-SAST-XSS
    ? g.cycles.map(c => `<div style="margin-bottom:6px"><span class="pill sev-high">CYCLE</span> <span class="mono">${esc(c.join(' → '))}</span></div>`).join('')
    : '<span class="pill sev-low">NO CYCLES DETECTED</span>';
  document.getElementById('graph-rows').innerHTML = g.top_nodes.map(n => `<tr><td class="mono">${esc(n.file)}</td><td><div style="display:flex;align-items:center;gap:10px"><div style="height:8px;width:${Math.max(4, Math.round(n.pagerank*400))}px;border-radius:4px;background:linear-gradient(90deg,var(--cyan),var(--violet))"></div><span class="mono">${(n.pagerank*100).toFixed(2)}%</span></div></td></tr>`).join(''); // prism-ignore: PRISM-SAST-XSS
}

async function loadEntropy(){
  const d = await fetch('/api/entropy').then(r=>r.json());
  document.getElementById('entropy-meta').textContent = `Global Shannon H = ${d.entropy.toFixed(4)} bits/byte · Diversity = ${(d.diversity*100).toFixed(1)}% · Windows = ${d.windows.length}`;
  document.getElementById('heat-grid').innerHTML = d.windows.map(([off, h]) => { // prism-ignore: PRISM-SAST-XSS
    const col = h >= 7.2 ? '#fb7185' : h >= 6.5 ? '#fbbf24' : h >= 4.5 ? '#a78bfa' : '#38bdf8';
    return `<div class="heat-cell" title="offset ${off}: H=${h.toFixed(3)}" style="background:${col};opacity:${0.35 + (h/8)*0.65}"></div>`;
  }).join('');
}

async function loadSca(){
  const [d, a] = await Promise.all([
    fetch('/api/sca').then(r=>r.json()),
    fetch('/api/sca-audit').then(r=>r.json())
  ]);
  const extra = (a.advisories?.length || a.typosquats?.length)
    ? ` · Curated CVE hits: ${a.advisories.length} · Typosquat warnings: ${a.typosquats.length}`
    : ' · 0 curated CVE hits · 0 typosquat warnings';
  document.getElementById('sca-meta').textContent = `Lockfiles: ${d.lockfiles_scanned} · Dependencies: ${d.dependency_count}${extra}`;
  document.getElementById('sca-rows').innerHTML = d.dependencies.length // prism-ignore: PRISM-SAST-XSS
    ? d.dependencies.slice(0, 100).map(x => `<tr><td class="mono">${esc(x.ecosystem)}</td><td>${esc(x.name)}</td><td class="mono">${esc(x.version)}</td><td class="mono">${esc(x.source_file)}</td></tr>`).join('')
    : '<tr><td colspan="4" class="sub">No supported lockfiles found (Cargo.lock, package-lock.json, requirements.txt, go.sum, poetry.lock, uv.lock, Gemfile.lock).</td></tr>';
}

document.getElementById('log-btn').onclick = async () => {
  const p = document.getElementById('log-path').value.trim();
  if (!p) return;
  const r = await fetch('/api/logs?path='+encodeURIComponent(p)).then(x=>x.json());
  if (r.error) { document.getElementById('log-out').innerHTML = `<span class="pill sev-high">ERROR</span> <span class="mono">${esc(r.error)}</span>`; return; } // prism-ignore: PRISM-SAST-XSS
  document.getElementById('log-out').innerHTML = `<div class="sub">File: <code>${esc(r.file)}</code> · Lines: ${r.total_lines} · Errors: ${r.error_lines} · Warnings: ${r.warn_lines} · Entropy: ${r.entropy_bits.toFixed(3)} bits/byte · Z-score spikes: [${r.zscore_spikes.join(', ')}] · CUSUM shifts: [${r.cusum_shifts.join(', ')}] · Dominant FFT bin: ${r.dominant_fft_bin ?? 'none'}</div>`; // prism-ignore: PRISM-SAST-XSS
};

async function loadEnv(){
  const rows = await fetch('/api/env').then(r=>r.json());
  document.getElementById('env-rows').innerHTML = rows.map(r => `<tr><td class="mono">${esc(r.name)}</td><td><span class="pill ${r.sensitive ? 'sev-high' : 'sev-low'}">${r.sensitive ? 'SENSITIVE' : 'STANDARD'}</span></td></tr>`).join(''); // prism-ignore: PRISM-SAST-XSS
}

document.getElementById('url-scan-btn').onclick = async () => {
  const url = document.getElementById('url-input').value.trim();
  if (!url) return;
  const res = await fetch('/api/url-scan?url='+encodeURIComponent(url)).then(r=>r.json());
  if (res.error) { document.getElementById('web-out').innerHTML = `<span class="pill sev-high">ERROR</span> <span class="mono">${esc(res.error)}</span>`; return; } // prism-ignore: PRISM-SAST-XSS
  document.getElementById('web-out').innerHTML = `<table><thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead><tbody>` + // prism-ignore: PRISM-SAST-XSS
    res.checks.map(c => `<tr><td>${esc(c.name)}</td><td><span class="pill ${c.ok ? 'sev-low' : 'sev-high'}">${c.ok ? 'PASS' : 'MISS'}</span></td><td class="mono">${esc(c.detail)}</td></tr>`).join('') +
    `</tbody></table>`;
};

document.getElementById('rescan').onclick = rescan;
document.getElementById('preset').onchange = rescan;
document.getElementById('sev').onchange = render;
document.getElementById('q').oninput = render;
rescan();
</script>
</body>
</html>
"##;
