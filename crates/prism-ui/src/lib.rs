//! Zero-dependency local dark-mode HTTP dashboard for PRISM.

use prism_engine::scan_target;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;

const UI_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PRISM — Universal Scanner</title>
<style>
  :root { --bg:#0b0f14; --card:#131922; --border:#273142; --text:#e6edf3; --muted:#8b9bb0; --accent:#58a6ff; --crit:#f85149; --high:#ff7b72; --med:#d29922; --low:#3fb950; }
  * { box-sizing:border-box; margin:0; padding:0; }
  body { font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); padding:24px; }
  header { display:flex; align-items:center; justify-content:space-between; border-bottom:1px solid var(--border); padding-bottom:14px; margin-bottom:20px; }
  h1 { font-size:22px; letter-spacing:1px; }
  .grade { font-size:20px; font-weight:800; padding:6px 14px; border-radius:8px; border:1px solid var(--border); background:var(--card); }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:12px; margin-bottom:20px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:14px; }
  .label { font-size:12px; color:var(--muted); margin-bottom:6px; }
  .value { font-size:24px; font-weight:700; }
  .bar { display:flex; gap:10px; margin-bottom:14px; flex-wrap:wrap; }
  input, select, button { background:var(--card); color:var(--text); border:1px solid var(--border); border-radius:6px; padding:8px 12px; font-size:13px; }
  button { cursor:pointer; } button:hover { border-color:var(--accent); }
  table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:8px; overflow:hidden; font-size:13px; }
  th, td { text-align:left; padding:10px 12px; border-bottom:1px solid var(--border); vertical-align:top; }
  th { font-size:11px; text-transform:uppercase; color:var(--muted); }
  .sev { font-weight:700; font-size:11px; text-transform:uppercase; padding:2px 7px; border-radius:4px; }
  .sev-critical,.sev-high { color:var(--crit); background:rgba(248,81,73,.15); }
  .sev-medium { color:var(--med); background:rgba(210,153,34,.15); }
  .sev-low,.sev-info { color:var(--low); background:rgba(63,185,80,.15); }
  .mono { font-family:ui-monospace,Consolas,monospace; font-size:12px; color:var(--muted); }
</style>
</head>
<body>
<header>
  <div><h1>PRISM</h1><div class="mono">One scanner. Every target. Zero blind spots.</div></div>
  <div id="grade" class="grade">Score: --</div>
</header>
<div class="grid">
  <div class="card"><div class="label">Files Scanned</div><div class="value" id="s-files">0</div></div>
  <div class="card"><div class="label">Total Findings</div><div class="value" id="s-total">0</div></div>
  <div class="card"><div class="label">Critical</div><div class="value" style="color:var(--crit)" id="s-crit">0</div></div>
  <div class="card"><div class="label">High</div><div class="value" style="color:var(--high)" id="s-high">0</div></div>
  <div class="card"><div class="label">Medium</div><div class="value" style="color:var(--med)" id="s-med">0</div></div>
  <div class="card"><div class="label">Low / Info</div><div class="value" style="color:var(--low)" id="s-low">0</div></div>
</div>
<div class="bar">
  <select id="preset"><option value="full">Preset: full</option><option value="security">Preset: security</option><option value="quick">Preset: quick</option></select>
  <select id="sev"><option value="">All severities</option><option value="critical">critical</option><option value="high">high</option><option value="medium">medium</option><option value="low">low</option><option value="info">info</option></select>
  <input id="q" placeholder="Filter file or title...">
  <button id="rescan">Rescan</button>
</div>
<table>
  <thead><tr><th>Severity</th><th>Category</th><th>Rule</th><th>Location</th><th>Issue</th><th>Evidence (Redacted)</th></tr></thead>
  <tbody id="rows"></tbody>
</table>
<script>
let last = null;
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function render(){
  if (!last) return;
  const s = last.summary;
  document.getElementById('grade').textContent = `Score: ${s.score}/100 (${s.grade})`;
  document.getElementById('s-files').textContent = s.files_scanned;
  document.getElementById('s-total').textContent = s.total_findings;
  document.getElementById('s-crit').textContent = s.critical;
  document.getElementById('s-high').textContent = s.high;
  document.getElementById('s-med').textContent = s.medium;
  document.getElementById('s-low').textContent = s.low + s.info;
  const sv = document.getElementById('sev').value;
  const q = document.getElementById('q').value.trim().toLowerCase();
  const list = last.findings.filter(f => (!sv || f.severity===sv) && (!q || f.file.toLowerCase().includes(q) || f.title.toLowerCase().includes(q)));
  document.getElementById('rows').innerHTML = list.map(f => `<tr>
    <td><span class="sev sev-${esc(f.severity)}">${esc(f.severity)}</span></td>
    <td class="mono">${esc(f.category)}</td>
    <td class="mono">${esc(f.rule_id)}</td>
    <td class="mono">${esc(f.file)}:${f.line}</td>
    <td>${esc(f.title)}</td>
    <td class="mono">${esc(f.evidence)}</td>
  </tr>`).join('');
}
async function rescan(){
  const p = document.getElementById('preset').value;
  last = await fetch('/api/scan?preset='+encodeURIComponent(p)).then(r=>r.json());
  render();
}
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
    eprintln!("PRISM UI listening on http://{} (target: {})", addr, target.display());
    for stream in listener.incoming().flatten() {
        let _ = handle_conn(stream, target);
    }
    Ok(())
}

pub fn dispatch(raw_target: &str, scan_path: &Path) -> (&'static str, &'static str, String) {
    let (path, query) = raw_target.split_once('?').unwrap_or((raw_target, ""));
    match path {
        "/" | "/index.html" => ("200 OK", "text/html; charset=utf-8", UI_HTML.to_string()),
        "/api/scan" => {
            let preset = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("preset="))
                .unwrap_or("full");
            match scan_target(scan_path, preset, None) {
                Ok(r) => ("200 OK", "application/json", r.to_json()),
                Err(e) => ("500 Internal Server Error", "application/json", format!("{{\"error\":\"{}\"}}", prism_core::json_escape(&e))),
            }
        }
        _ => ("404 Not Found", "application/json", "{\"error\":\"not found\"}".to_string()),
    }
}

fn handle_conn(mut stream: TcpStream, scan_path: &Path) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    loop {
        let mut l = String::new();
        if reader.read_line(&mut l)? == 0 || l == "\r\n" || l == "\n" {
            break;
        }
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    let (status, ct, body) = if parts.len() >= 2 && parts[0] == "GET" {
        dispatch(parts[1], scan_path)
    } else {
        ("405 Method Not Allowed", "application/json", "{\"error\":\"method not allowed\"}".to_string())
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
    fn dispatches_html_and_api_scan() {
        let (st, ct, body) = dispatch("/", Path::new("."));
        assert_eq!(st, "200 OK");
        assert!(ct.contains("text/html"));
        assert!(body.contains("PRISM"));

        let (st2, _, body2) = dispatch("/api/scan?preset=quick", Path::new("."));
        assert_eq!(st2, "200 OK");
        assert!(body2.contains("\"summary\""));
    }
}
