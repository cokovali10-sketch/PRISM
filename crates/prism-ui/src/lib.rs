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

mod dashboard;
use dashboard::GLASS_HTML;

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
        "/api/snippet" => {
            let rel = qparam(query, "file").unwrap_or_default();
            let line: usize = qparam(query, "line")
                .and_then(|s| s.parse().ok())
                .unwrap_or(1)
                .max(1);
            let ctx: usize = qparam(query, "ctx")
                .and_then(|s| s.parse().ok())
                .unwrap_or(4)
                .clamp(1, 20);
            read_snippet_json(scan_path, &rel, line, ctx)
        }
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
        "/api/sca-audit" => {
            let rep = scan_lockfiles(scan_path);
            let advs = prism_analyzers::advisory_db::match_builtin_advisories(&rep);
            let typos = prism_analyzers::typosquat::detect_typosquats(&rep);
            let adv_json: Vec<String> = advs
                .iter()
                .map(|a| {
                    format!(
                        "{{\"id\":\"{}\",\"severity\":\"{}\",\"package\":\"{}\",\"version\":\"{}\",\"summary\":\"{}\"}}",
                        json_escape(&a.advisory_id),
                        json_escape(&a.severity),
                        json_escape(&a.package),
                        json_escape(&a.version),
                        json_escape(&a.summary)
                    )
                })
                .collect();
            let typo_json: Vec<String> = typos
                .iter()
                .map(|t| {
                    format!(
                        "{{\"ecosystem\":\"{}\",\"package\":\"{}\",\"looks_like\":\"{}\",\"distance\":{}}}",
                        json_escape(&t.ecosystem),
                        json_escape(&t.package),
                        json_escape(t.looks_like),
                        t.edit_distance
                    )
                })
                .collect();
            (
                "200 OK",
                "application/json",
                format!(
                    "{{\"lockfiles\":{},\"dependencies\":{},\"advisories\":[{}],\"typosquats\":[{}]}}",
                    rep.lockfiles_scanned,
                    rep.dependencies.len(),
                    adv_json.join(","),
                    typo_json.join(",")
                ),
            )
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

fn read_snippet_json(
    scan_path: &Path,
    rel: &str,
    target_line: usize,
    ctx: usize,
) -> (&'static str, &'static str, String) {
    if rel.is_empty() {
        return (
            "400 Bad Request",
            "application/json",
            "{\"error\":\"missing file parameter\"}".to_string(),
        );
    }
    let Ok(root) = std::fs::canonicalize(scan_path) else {
        return (
            "500 Internal Server Error",
            "application/json",
            "{\"error\":\"failed to canonicalize workspace root\"}".to_string(),
        );
    };
    let candidate = root.join(rel);
    let Ok(canon) = std::fs::canonicalize(&candidate) else {
        return (
            "404 Not Found",
            "application/json",
            "{\"error\":\"file not found\"}".to_string(),
        );
    };
    if !canon.starts_with(&root) || !canon.is_file() {
        return (
            "403 Forbidden",
            "application/json",
            "{\"error\":\"path outside scanned root is forbidden\"}".to_string(),
        );
    }
    let Ok(meta) = std::fs::metadata(&canon) else {
        return (
            "500 Internal Server Error",
            "application/json",
            "{\"error\":\"failed to read metadata\"}".to_string(),
        );
    };
    if meta.len() > 2 * 1024 * 1024 {
        return (
            "413 Payload Too Large",
            "application/json",
            "{\"error\":\"file exceeds 2 MB snippet limit\"}".to_string(),
        );
    }
    let Ok(content) = std::fs::read_to_string(&canon) else {
        return (
            "415 Unsupported Media Type",
            "application/json",
            "{\"error\":\"file is not valid UTF-8 text\"}".to_string(),
        );
    };

    let start = target_line.saturating_sub(ctx).max(1);
    let end = target_line.saturating_add(ctx);
    let items: Vec<String> = content
        .lines()
        .enumerate()
        .filter_map(|(idx, text)| {
            let no = idx + 1;
            if no < start || no > end {
                return None;
            }
            Some(format!(
                "{{\"no\":{},\"highlight\":{},\"text\":\"{}\"}}",
                no,
                no == target_line,
                json_escape(text)
            ))
        })
        .collect();
    (
        "200 OK",
        "application/json",
        format!(
            "{{\"file\":\"{}\",\"line\":{},\"lines\":[{}]}}",
            json_escape(rel),
            target_line,
            items.join(",")
        ),
    )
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
        assert!(body.contains("Ctrl+K"));
        assert!(body.contains("snippet-modal"));
        assert!(body.contains("sparkline"));
        assert!(body.contains("theme-toggle"));

        let (st_sn_bad, _, _) =
            dispatch("/api/snippet?file=../../etc/passwd&line=1", Path::new("."));
        assert!(st_sn_bad == "403 Forbidden" || st_sn_bad == "404 Not Found");

        let (st_sn_ok, _, body_sn_ok) =
            dispatch("/api/snippet?file=Cargo.toml&line=1&ctx=2", Path::new("."));
        assert_eq!(st_sn_ok, "200 OK");
        assert!(body_sn_ok.contains("\"highlight\":true"));
        assert!(body_sn_ok.contains("\"lines\":["));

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
