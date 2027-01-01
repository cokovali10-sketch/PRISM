//! Zero-dependency local HTTP Glassmorphism dashboard & API for PRISM.

use prism_analyzers::analyzers_to_json;
use prism_analyzers::logs::analyze_log_file;
use prism_analyzers::sca::scan_lockfiles;
use prism_core::json_escape;
use prism_engine::intelligence::correlate_findings;
use prism_engine::os_diag::run_os_probe;
use prism_engine::scan_target;
use prism_engine::storage::analyze_storage;
use prism_engine::system::collect_system_info;
use prism_graph::analyze_dependency_graph;
use prism_math::{byte_diversity_ratio, shannon_entropy, sliding_entropy};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::time::Duration;

const GLASS_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PRISM — Universal Glass Scanner</title>
<style>
  :root {
    --bg: #060911;
    --glass: rgba(255, 255, 255, 0.055);
    --glass-strong: rgba(255, 255, 255, 0.09);
    --border: rgba(255, 255, 255, 0.14);
    --text: #eef3fb;
    --muted: rgba(226, 232, 240, 0.62);
    --cyan: #38bdf8;
    --violet: #a78bfa;
    --emerald: #34d399;
    --amber: #fbbf24;
    --rose: #fb7185;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: Inter, system-ui, -apple-system, Segoe UI, sans-serif;
    background: var(--bg);
    color: var(--text);
    min-height: 100vh;
    overflow-x: hidden;
    padding: 28px;
    position: relative;
  }
  /* Ambient Aurora Orbs for Glass Refraction */
  .orb {
    position: fixed; border-radius: 50%; filter: blur(95px); opacity: 0.42;
    pointer-events: none; z-index: 0;
  }
  .orb-1 { width: 460px; height: 460px; background: radial-gradient(circle, #0ea5e9, transparent 70%); top: -120px; left: -100px; }
  .orb-2 { width: 520px; height: 520px; background: radial-gradient(circle, #8b5cf6, transparent 70%); bottom: -140px; right: -80px; }
  .orb-3 { width: 360px; height: 360px; background: radial-gradient(circle, #10b981, transparent 70%); top: 38%; left: 45%; opacity: 0.22; }

  .shell { position: relative; z-index: 1; max-width: 1220px; margin: 0 auto; }
  .glass {
    background: var(--glass);
    backdrop-filter: blur(22px) saturate(150%);
    -webkit-backdrop-filter: blur(22px) saturate(150%);
    border: 1px solid var(--border);
    border-radius: 20px;
    box-shadow: 0 20px 50px rgba(0,0,0,0.45), inset 0 1px 0 rgba(255,255,255,0.16);
  }
  header {
    display: flex; align-items: center; justify-content: space-between;
    padding: 18px 24px; margin-bottom: 20px; gap: 16px; flex-wrap: wrap;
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
  .tabs { display: flex; gap: 8px; flex-wrap: wrap; }
  .tab {
    background: transparent; color: var(--muted); border: 1px solid transparent;
    padding: 8px 16px; border-radius: 999px; font-size: 13px; font-weight: 600; cursor: pointer;
    transition: all 0.2s ease;
  }
  .tab:hover { color: var(--text); background: rgba(255,255,255,0.06); }
  .tab.active {
    color: var(--text); background: var(--glass-strong);
    border-color: rgba(56,189,248,0.55); box-shadow: 0 0 20px rgba(56,189,248,0.18);
  }

  .hero-grid { display: grid; grid-template-columns: 280px 1fr; gap: 18px; margin-bottom: 20px; }
  @media (max-width: 820px) { .hero-grid { grid-template-columns: 1fr; } }

  .score-card { padding: 24px; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 10px; }
  .ring {
    width: 132px; height: 132px; border-radius: 50%;
    display: grid; place-items: center; position: relative;
    background: conic-gradient(var(--cyan) calc(var(--pct, 0) * 1%), rgba(255,255,255,0.08) 0);
  }
  .ring::before {
    content: ""; position: absolute; inset: 11px; border-radius: 50%;
    background: rgba(10, 14, 24, 0.88); border: 1px solid var(--border);
  }
  .ring-val { position: relative; z-index: 1; text-align: center; }
  .ring-val .num { font-size: 32px; font-weight: 800; line-height: 1; }
  .ring-val .gr { font-size: 12px; color: var(--cyan); font-weight: 700; margin-top: 4px; }

  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 14px; }
  .kpi { padding: 18px 20px; display: flex; flex-direction: column; justify-content: space-between; }
  .kpi .lbl { font-size: 12px; color: var(--muted); }
  .kpi .val { font-size: 28px; font-weight: 700; margin-top: 8px; }
  .kpi .hint { font-size: 11px; color: var(--muted); margin-top: 4px; }

  .controls {
    display: flex; gap: 10px; padding: 14px 18px; margin-bottom: 18px; flex-wrap: wrap; align-items: center;
  }
  input, select, button {
    background: rgba(255,255,255,0.06); color: var(--text);
    border: 1px solid var(--border); border-radius: 12px;
    padding: 9px 14px; font-size: 13px; outline: none;
  }
  input:focus, select:focus { border-color: var(--cyan); }
  button.primary {
    background: linear-gradient(135deg, rgba(56,189,248,0.85), rgba(167,139,250,0.85));
    color: #060911; font-weight: 700; border: none; cursor: pointer;
    padding: 9px 18px; transition: transform 0.15s ease, opacity 0.15s ease;
  }
  button.primary:hover { transform: translateY(-1px); opacity: 0.95; }
  button.ghost { cursor: pointer; }
  button.ghost:hover { border-color: var(--cyan); }

  .panel { padding: 20px; margin-bottom: 20px; overflow-x: auto; }
  .hidden { display: none; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 11px 12px; border-bottom: 1px solid rgba(255,255,255,0.07); vertical-align: top; }
  th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.6px; color: var(--muted); }
  tr:last-child td { border-bottom: none; }
  .pill { font-size: 11px; font-weight: 700; padding: 3px 9px; border-radius: 999px; text-transform: uppercase; display: inline-block; }
  .sev-critical, .sev-high { color: var(--rose); background: rgba(251,113,133,0.16); border: 1px solid rgba(251,113,133,0.35); }
  .sev-medium { color: var(--amber); background: rgba(251,191,36,0.15); border: 1px solid rgba(251,191,36,0.35); }
  .sev-low, .sev-info { color: var(--emerald); background: rgba(52,211,153,0.14); border: 1px solid rgba(52,211,153,0.32); }
  .mono { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; color: var(--muted); }

  .heat-grid { display: flex; gap: 4px; flex-wrap: wrap; margin-top: 14px; }
  .heat-cell { width: 22px; height: 22px; border-radius: 5px; transition: transform 0.15s; }
  .heat-cell:hover { transform: scale(1.25); }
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
        <div class="sub">Universal Glass Scanner · Math &amp; Physics Core · Zero Dependencies</div>
      </div>
    </div>
    <div class="tabs">
      <button class="tab active" data-tab="findings">Findings</button>
      <button class="tab" data-tab="graph">Graph &amp; PageRank</button>
      <button class="tab" data-tab="sca">SCA / SBOM</button>
      <button class="tab" data-tab="logs">Log Signals</button>
      <button class="tab" data-tab="math">Entropy Heatmap</button>
      <button class="tab" data-tab="web">Web / URL</button>
      <button class="tab" data-tab="env">Environment</button>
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
      <input id="q" style="flex:1;min-width:180px" placeholder="Search file, rule, or issue...">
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

<script>
let last = null;
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}

document.querySelectorAll('.tab').forEach(btn => {
  btn.onclick = () => {
    document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    const id = btn.dataset.tab;
    ['findings','graph','sca','logs','math','web','env'].forEach(t => document.getElementById('tab-'+t).classList.toggle('hidden', t!==id));
    if (id === 'graph') loadGraph();
    if (id === 'sca') loadSca();
    if (id === 'math') loadEntropy();
    if (id === 'env') loadEnv();
  };
});

function render(){
  if (!last) return;
  const s = last.summary;
  document.getElementById('ring').style.setProperty('--pct', s.score);
  document.getElementById('s-score').textContent = s.score;
  document.getElementById('s-grade').textContent = 'GRADE ' + s.grade;
  document.getElementById('s-meta').textContent = `${last.preset.toUpperCase()} · ${last.duration_ms} ms`;
  document.getElementById('s-files').textContent = s.files_scanned;
  document.getElementById('s-crit').textContent = s.critical + s.high;
  document.getElementById('s-med').textContent = s.medium;
  document.getElementById('s-low').textContent = s.low + s.info;

  const sv = document.getElementById('sev').value;
  const q = document.getElementById('q').value.trim().toLowerCase();
  const list = last.findings.filter(f => (!sv || f.severity===sv) && (!q || f.file.toLowerCase().includes(q) || f.title.toLowerCase().includes(q) || f.rule_id.toLowerCase().includes(q)));
  document.getElementById('rows').innerHTML = list.length ? list.map(f => // prism-ignore: PRISM-SAST-XSS
    `<tr>
    <td><span class="pill sev-${esc(f.severity)}">${esc(f.severity)}</span></td>
    <td class="mono">${esc(f.category)}</td>
    <td class="mono">${esc(f.rule_id)}</td>
    <td class="mono">${esc(f.file)}:${f.line}</td>
    <td>${esc(f.title)}</td>
    <td class="mono">${esc(f.evidence)}</td>
  </tr>`).join('') : '<tr><td colspan="6" class="sub">No findings match the current filter.</td></tr>';
}

async function rescan(){
  const p = document.getElementById('preset').value;
  document.getElementById('dl-sarif').href = '/api/export?format=sarif&preset=' + encodeURIComponent(p);
  document.getElementById('dl-md').href = '/api/export?format=md&preset=' + encodeURIComponent(p);
  last = await fetch('/api/scan?preset='+encodeURIComponent(p)).then(r=>r.json());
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
  const d = await fetch('/api/sca').then(r=>r.json());
  document.getElementById('sca-meta').textContent = `Lockfiles: ${d.lockfiles_scanned} · Dependencies: ${d.dependency_count} · ${d.note}`;
  document.getElementById('sca-rows').innerHTML = d.dependencies.length // prism-ignore: PRISM-SAST-XSS
    ? d.dependencies.slice(0, 100).map(x => `<tr><td class="mono">${esc(x.ecosystem)}</td><td>${esc(x.name)}</td><td class="mono">${esc(x.version)}</td><td class="mono">${esc(x.source_file)}</td></tr>`).join('')
    : '<tr><td colspan="4" class="sub">No supported lockfiles found (Cargo.lock, package-lock.json, requirements.txt, go.sum).</td></tr>';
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
"#;

pub fn serve_ui(target: &Path, port: u16) -> Result<(), String> {
    let addr = format!("127.0.0.1:{}", port);
    let listener = TcpListener::bind(&addr).map_err(|e| format!("bind {} failed: {}", addr, e))?;
    eprintln!(
        "PRISM Glass UI listening on http://{} (target: {})",
        addr,
        target.display()
    );
    for stream in listener.incoming().flatten() {
        let _ = handle_conn(stream, target);
    }
    Ok(())
}

pub fn dispatch(raw_target: &str, scan_path: &Path) -> (&'static str, &'static str, String) {
    let (path, query) = raw_target.split_once('?').unwrap_or((raw_target, ""));
    match path {
        "/" | "/index.html" => ("200 OK", "text/html; charset=utf-8", GLASS_HTML.to_string()),
        "/api/scan" => {
            let preset = qparam(query, "preset").unwrap_or_else(|| "full".to_string());
            match scan_target(scan_path, &preset, None) {
                Ok(r) => ("200 OK", "application/json", r.to_json()),
                Err(e) => (
                    "500 Internal Server Error",
                    "application/json",
                    format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                ),
            }
        }
        "/api/export" => {
            let preset = qparam(query, "preset").unwrap_or_else(|| "full".to_string());
            let format = qparam(query, "format").unwrap_or_else(|| "sarif".to_string());
            match scan_target(scan_path, &preset, None) {
                Ok(r) if format == "md" => {
                    ("200 OK", "text/markdown; charset=utf-8", r.to_markdown())
                }
                Ok(r) => ("200 OK", "application/json", r.to_sarif("1.0.0")),
                Err(e) => (
                    "500 Internal Server Error",
                    "application/json",
                    format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                ),
            }
        }
        "/api/graph" => {
            let rep = analyze_dependency_graph(scan_path);
            ("200 OK", "application/json", rep.to_json())
        }
        "/api/sca" => {
            let format = qparam(query, "format").unwrap_or_else(|| "json".to_string());
            let rep = scan_lockfiles(scan_path);
            if format == "sbom" {
                ("200 OK", "application/json", rep.to_cyclonedx_json())
            } else {
                ("200 OK", "application/json", rep.to_json())
            }
        }
        "/api/logs" => {
            let log_path = qparam(query, "path").unwrap_or_default();
            if log_path.is_empty() {
                (
                    "400 Bad Request",
                    "application/json",
                    "{\"error\":\"missing path parameter\"}".to_string(),
                )
            } else {
                match analyze_log_file(Path::new(&log_path)) {
                    Ok(rep) => ("200 OK", "application/json", rep.to_json()),
                    Err(e) => (
                        "400 Bad Request",
                        "application/json",
                        format!("{{\"error\":\"{}\"}}", json_escape(&e)),
                    ),
                }
            }
        }
        "/api/analyzers" => ("200 OK", "application/json", analyzers_to_json()),
        "/api/system" => (
            "200 OK",
            "application/json",
            collect_system_info().to_json(),
        ),
        "/api/os-probe" => ("200 OK", "application/json", run_os_probe().to_json()),
        "/api/storage" => (
            "200 OK",
            "application/json",
            analyze_storage(scan_path).to_json(),
        ),
        "/api/correlate" => match scan_target(scan_path, "full", None) {
            Ok(scan) => {
                let graph = analyze_dependency_graph(scan_path);
                let intel = correlate_findings(&scan, &graph.top_nodes);
                ("200 OK", "application/json", intel.to_json())
            }
            Err(e) => (
                "500 Internal Server Error",
                "application/json",
                format!("{{\"error\":\"{}\"}}", json_escape(&e)),
            ),
        },
        "/api/entropy" => {
            let mut sample = Vec::new();
            collect_sample_bytes(scan_path, &mut sample, 64 * 1024);
            let h = shannon_entropy(&sample);
            let div = byte_diversity_ratio(&sample);
            let wins = sliding_entropy(&sample, 256, 256);
            let win_json = wins
                .iter()
                .take(120)
                .map(|(o, v)| format!("[{},{:.4}]", o, v))
                .collect::<Vec<_>>()
                .join(",");
            (
                "200 OK",
                "application/json",
                format!(
                    "{{\"entropy\":{:.6},\"diversity\":{:.6},\"windows\":[{}]}}",
                    h, div, win_json
                ),
            )
        }
        "/api/env" => {
            let mut items = Vec::new();
            for (k, _) in std::env::vars() {
                let kl = k.to_ascii_lowercase();
                let sens = ["key", "secret", "token", "password", "pass", "auth", "cred"]
                    .iter()
                    .any(|m| kl.contains(m));
                items.push(format!(
                    "{{\"name\":\"{}\",\"sensitive\":{}}}",
                    json_escape(&k),
                    sens
                ));
            }
            items.sort();
            (
                "200 OK",
                "application/json",
                format!("[{}]", items.join(",")),
            )
        }
        "/api/url-scan" => {
            let url = qparam(query, "url").unwrap_or_default();
            ("200 OK", "application/json", audit_http_url(&url))
        }
        _ => (
            "404 Not Found",
            "application/json",
            "{\"error\":\"not found\"}".to_string(),
        ),
    }
}

fn collect_sample_bytes(path: &Path, out: &mut Vec<u8>, limit: usize) {
    if out.len() >= limit {
        return;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_file() {
        let take = (limit - out.len()) as u64;
        if let Ok(file) = std::fs::File::open(path) {
            let _ = file.take(take).read_to_end(out);
        }
        return;
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= limit {
            break;
        }
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if matches!(name, ".git" | "target" | "node_modules" | "__pycache__") {
            continue;
        }
        collect_sample_bytes(&p, out, limit);
    }
}

fn audit_http_url(url: &str) -> String {
    use std::net::ToSocketAddrs;
    let Some(rest) = url.strip_prefix("http://") else {
        return "{\"error\":\"Provide an authorized http:// URL (e.g. http://127.0.0.1:8788)\"}"
            .to_string();
    };
    let (host_port, req_path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if host_port.contains('@') || host_port.is_empty() {
        return "{\"error\":\"Invalid host or userinfo not permitted\"}".to_string();
    }
    let addr_str = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{}:80", host_port)
    };
    let Ok(addrs) = addr_str.to_socket_addrs() else {
        return format!(
            "{{\"error\":\"Failed to resolve {}\"}}",
            json_escape(&addr_str)
        );
    };
    let mut selected = None;
    for sa in addrs {
        if is_blocked_ip(sa.ip()) {
            return "{\"error\":\"Blocked private, loopback, link-local, multicast, or metadata address\"}"
                .to_string();
        }
        if selected.is_none() {
            selected = Some(sa);
        }
    }
    let Some(target_addr) = selected else {
        return "{\"error\":\"No valid socket address resolved\"}".to_string();
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&target_addr, Duration::from_secs(3)) else {
        return format!(
            "{{\"error\":\"Failed to connect to {}\"}}",
            json_escape(&addr_str)
        );
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        req_path, host_port
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return "{\"error\":\"Failed to send request\"}".to_string();
    }
    // Read strictly up to 16 KiB of response headers (stop at CRLFCRLF).
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];
    let mut raw = String::new();
    while buf.len() < 16 * 1024 {
        let Ok(n) = stream.read(&mut chunk) else {
            break;
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        let s = String::from_utf8_lossy(&buf);
        if let Some((hdrs, _)) = s.split_once("\r\n\r\n") {
            raw = hdrs.to_string();
            break;
        }
        raw = s.into_owned();
    }
    let headers_lower = raw.to_ascii_lowercase();
    let checks = [
        ("X-Content-Type-Options", "x-content-type-options"),
        ("X-Frame-Options", "x-frame-options"),
        ("Content-Security-Policy", "content-security-policy"),
        ("Strict-Transport-Security", "strict-transport-security"),
        ("Referrer-Policy", "referrer-policy"),
    ];
    let json_checks: Vec<String> = checks
        .iter()
        .map(|(label, needle)| {
            let ok = headers_lower.contains(needle);
            format!(
                "{{\"name\":\"{}\",\"ok\":{},\"detail\":\"{}\"}}",
                label,
                ok,
                if ok {
                    "Header present"
                } else {
                    "Header missing"
                }
            )
        })
        .collect();
    format!(
        "{{\"url\":\"{}\",\"checks\":[{}]}}",
        json_escape(url),
        json_checks.join(",")
    )
}

/// Return `true` for any IP address disallowed by PRISM's default SSRF policy.
pub fn is_blocked_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || is_cgnat
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_blocked_ip(std::net::IpAddr::V4(mapped_v4));
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_ll = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_ula || is_ll
        }
    }
}

fn qparam(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        if k == key {
            Some(pct_decode(v))
        } else {
            None
        }
    })
}

fn pct_decode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(hex) = std::str::from_utf8(&b[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v as char);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

fn handle_conn(mut stream: TcpStream, scan_path: &Path) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let mut origin_header: Option<String> = None;
    loop {
        let mut l = String::new();
        if reader.read_line(&mut l)? == 0 || l == "\r\n" || l == "\n" {
            break;
        }
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("origin") {
                origin_header = Some(v.trim().to_ascii_lowercase());
            }
        }
    }
    let cross_origin = origin_header
        .as_deref()
        .is_some_and(|o| !o.starts_with("http://127.0.0.1") && !o.starts_with("http://localhost"));
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    let (status, ct, body) = if cross_origin {
        (
            "403 Forbidden",
            "application/json",
            "{\"error\":\"cross-origin request blocked\"}".to_string(),
        )
    } else if parts.len() >= 2 && parts[0] == "GET" {
        dispatch(parts[1], scan_path)
    } else {
        (
            "405 Method Not Allowed",
            "application/json",
            "{\"error\":\"method not allowed\"}".to_string(),
        )
    };
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{}",
        status,
        ct,
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatches_glass_html_scan_entropy_and_env() {
        let (st, ct, body) = dispatch("/", Path::new("."));
        assert_eq!(st, "200 OK");
        assert!(ct.contains("text/html"));
        assert!(body.contains("backdrop-filter"));

        let (st2, _, body2) = dispatch("/api/scan?preset=quick", Path::new("."));
        assert_eq!(st2, "200 OK");
        assert!(body2.contains("\"summary\""));

        let (st3, _, body3) = dispatch("/api/entropy", Path::new("."));
        assert_eq!(st3, "200 OK");
        assert!(body3.contains("\"entropy\""));

        let (st4, _, body4) = dispatch("/api/env", Path::new("."));
        assert_eq!(st4, "200 OK");
        assert!(body4.starts_with('['));

        let (st5, _, body5) = dispatch("/api/sca", Path::new("."));
        assert_eq!(st5, "200 OK");
        assert!(body5.contains("dependency_count"));

        let (st6, _, body6) = dispatch("/api/analyzers", Path::new("."));
        assert_eq!(st6, "200 OK");
        assert!(body6.contains("prism.secrets"));

        let (st7, _, body7) = dispatch("/api/system", Path::new("."));
        assert_eq!(st7, "200 OK");
        assert!(body7.contains("\"os\""));

        let (st8, _, body8) = dispatch("/api/storage", Path::new("."));
        assert_eq!(st8, "200 OK");
        assert!(body8.contains("\"read_only\":true"));

        let (st9, _, body9) = dispatch("/api/os-probe", Path::new("."));
        assert_eq!(st9, "200 OK");
        assert!(body9.contains("\"probe_tool\""));

        // SSRF policy regression tests
        assert!(is_blocked_ip("127.0.0.1".parse().unwrap()));
        assert!(is_blocked_ip("10.0.0.5".parse().unwrap()));
        assert!(is_blocked_ip("172.16.0.1".parse().unwrap()));
        assert!(is_blocked_ip("192.168.1.1".parse().unwrap()));
        assert!(is_blocked_ip("169.254.169.254".parse().unwrap()));
        assert!(is_blocked_ip("::1".parse().unwrap()));
        assert!(is_blocked_ip("fc00::1".parse().unwrap()));
        assert!(is_blocked_ip("fe80::1".parse().unwrap()));
        assert!(is_blocked_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_blocked_ip("93.184.216.34".parse().unwrap()));
    }
}
