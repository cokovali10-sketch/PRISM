//! PRISM CLI — Universal local-first scanner with math/physics analysis, MCP server, and web UI.

use prism_analyzers::analyze_file;
use prism_core::{json_escape, Category};
use prism_engine::{save_baseline, scan_target};
use prism_graph::analyze_dependency_graph;
use prism_math::{byte_diversity_ratio, shannon_entropy, sliding_entropy};
use prism_ui::serve_ui;
use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, ExitCode};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_help();
        return ExitCode::SUCCESS;
    }

    match args[0].as_str() {
        "version" | "--version" | "-V" => {
            println!("prism {}", VERSION);
            ExitCode::SUCCESS
        }
        "help" | "--help" | "-h" => {
            print_help();
            ExitCode::SUCCESS
        }
        "scan" => cmd_scan(&args[1..]),
        "baseline" => cmd_baseline(&args[1..]),
        "math" => cmd_math(&args[1..]),
        "graph" => cmd_graph(&args[1..]),
        "git-scan" => cmd_git_scan(&args[1..]),
        "diff" => cmd_diff(&args[1..]),
        "mcp" => cmd_mcp(),
        "ui" => cmd_ui(&args[1..]),
        "desktop" => cmd_desktop(&args[1..]),
        other => {
            eprintln!("Unknown command '{}'. Run `prism help` for usage.", other);
            ExitCode::from(2)
        }
    }
}

fn print_help() {
    println!(
        "PRISM {} — One scanner. Every target. Zero blind spots.\n\n\
USAGE:\n\
    prism scan [path] [--preset quick|security|full] [--format text|json|sarif|md] [--baseline <file>]\n\
    prism baseline [path] [--preset full] [--out .prism-baseline.txt]\n\
    prism math <file>                                     Entropy, diversity & packing analysis\n\
    prism graph [path] [--json]                           Tarjan cycles & PageRank blast radius\n\
    prism git-scan [repo] [--limit 50]                    Scan git commit history for leaked secrets\n\
    prism diff <old_report.json> <new_report.json>        Compare two PRISM JSON scan reports\n\
    prism mcp                                             Start stdio JSON-RPC 2.0 MCP server\n\
    prism ui [path] [--port 8788]                         Launch local Glassmorphism web UI\n\
    prism desktop [path] [--port 8788]                    Launch native chromeless desktop app window\n\
    prism version\n",
        VERSION
    );
}

fn cmd_scan(args: &[String]) -> ExitCode {
    let target = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".");
    let preset = flag_value(args, "--preset").unwrap_or("full");
    let format = flag_value(args, "--format").unwrap_or("text");
    let baseline = flag_value(args, "--baseline").map(Path::new);

    let report = match scan_target(Path::new(target), preset, baseline) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{}", e);
            return ExitCode::from(1);
        }
    };

    match format.to_ascii_lowercase().as_str() {
        "json" => println!("{}", report.to_json()),
        "sarif" => println!("{}", report.to_sarif(VERSION)),
        "md" | "markdown" => print!("{}", report.to_markdown()),
        _ => {
            println!(
                "PRISM v{} | target={} | preset={} | score={}/100 ({}) | files={} | findings={} | {}ms",
                VERSION,
                report.target,
                report.preset,
                report.summary.score,
                report.summary.grade,
                report.summary.files_scanned,
                report.summary.total_findings,
                report.duration_ms
            );
            for f in &report.findings {
                println!(
                    "  [{}] ({}) {} {}:{} — {} | {}",
                    f.severity.as_str().to_uppercase(),
                    f.category.as_str(),
                    f.rule_id,
                    f.file,
                    f.line,
                    f.title,
                    f.evidence
                );
            }
        }
    }

    if report.summary.critical > 0 || report.summary.high > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn cmd_baseline(args: &[String]) -> ExitCode {
    let target = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".");
    let preset = flag_value(args, "--preset").unwrap_or("full");
    let out = flag_value(args, "--out").unwrap_or(".prism-baseline.txt");
    match scan_target(Path::new(target), preset, None) {
        Ok(r) => match save_baseline(Path::new(out), &r) {
            Ok(()) => {
                println!("Saved {} finding fingerprint(s) to {}", r.summary.total_findings, out);
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{}", e);
                ExitCode::from(1)
            }
        },
        Err(e) => {
            eprintln!("{}", e);
            ExitCode::from(1)
        }
    }
}

fn cmd_math(args: &[String]) -> ExitCode {
    let Some(file_arg) = args.first() else {
        eprintln!("Usage: prism math <file>");
        return ExitCode::from(2);
    };
    let bytes = match fs::read(file_arg) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Failed to read {}: {}", file_arg, e);
            return ExitCode::from(1);
        }
    };
    let entropy = shannon_entropy(&bytes);
    let diversity = byte_diversity_ratio(&bytes);
    let windows = sliding_entropy(&bytes, 256, 256);
    let peak = windows.iter().map(|&(_, h)| h).fold(0.0f64, f64::max);
    let packed_hint = if peak >= 7.2 {
        "HIGH (possible encrypted/compressed/packed section)"
    } else if peak >= 5.5 {
        "MEDIUM (dense text/code)"
    } else {
        "LOW (normal structured content)"
    };
    println!(
        "PRISM Math Analysis: {}\n\
         - size_bytes      : {}\n\
         - shannon_entropy : {:.4} bits/byte (max 8.0)\n\
         - peak_window_H   : {:.4} bits/byte (256B windows, {} windows)\n\
         - byte_diversity  : {:.2}% ({} / 256)\n\
         - anomaly_hint    : {}",
        file_arg,
        bytes.len(),
        entropy,
        peak,
        windows.len(),
        diversity * 100.0,
        (diversity * 256.0).round() as usize,
        packed_hint
    );
    ExitCode::SUCCESS
}

fn cmd_diff(args: &[String]) -> ExitCode {
    if args.len() < 2 {
        eprintln!("Usage: prism diff <old_report.json> <new_report.json>");
        return ExitCode::from(2);
    }
    let old_json = match fs::read_to_string(&args[0]) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{}", e);
            return ExitCode::from(1);
        }
    };
    let new_json = match fs::read_to_string(&args[1]) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{}", e);
            return ExitCode::from(1);
        }
    };
    let old_score = extract_num(&old_json, "score").unwrap_or(0) as isize;
    let new_score = extract_num(&new_json, "score").unwrap_or(0) as isize;
    let old_total = extract_num(&old_json, "total_findings").unwrap_or(0) as isize;
    let new_total = extract_num(&new_json, "total_findings").unwrap_or(0) as isize;
    println!(
        "PRISM Report Diff:\n\
         - score          : {} -> {} ({:+})\n\
         - total_findings : {} -> {} ({:+})",
        old_score,
        new_score,
        new_score - old_score,
        old_total,
        new_total,
        new_total - old_total
    );
    ExitCode::SUCCESS
}

fn extract_num(json: &str, key: &str) -> Option<usize> {
    let needle = format!("\"{}\":", key);
    let pos = json.find(&needle)?;
    let num: String = json[pos + needle.len()..]
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    num.parse().ok()
}

fn cmd_mcp() -> ExitCode {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();

    for line_res in BufReader::new(stdin.lock()).lines() {
        let Ok(line) = line_res else { break };
        if line.trim().is_empty() {
            continue;
        }
        let id = extract_num(&line, "id")
            .map(|n| n.to_string())
            .unwrap_or_else(|| "null".to_string());
        let resp = if line.contains("\"initialize\"") {
            format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"serverInfo\":{{\"name\":\"prism\",\"version\":\"{}\"}},\"capabilities\":{{\"tools\":{{}}}}}}}}",
                id, VERSION
            )
        } else if line.contains("\"tools/list\"") {
            format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"tools\":[{{\"name\":\"prism_scan\",\"description\":\"Scan a directory for secrets, SAST, config, privacy, quality, and AI safety issues.\"}},{{\"name\":\"prism_entropy\",\"description\":\"Compute Shannon entropy and peak window entropy for a file.\"}}]}}}}\n",
                id
            )
        } else if line.contains("\"prism_scan\"") {
            match scan_target(Path::new("."), "full", None) {
                Ok(r) => format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}]}}}}\n",
                    id,
                    json_escape(&r.to_json())
                ),
                Err(e) => format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32000,\"message\":\"{}\"}}}}",
                    id,
                    json_escape(&e)
                ),
            }
        } else {
            format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32601,\"message\":\"Method not supported\"}}}}",
                id
            )
        };
        let _ = writeln!(out, "{}", resp.trim_end());
        let _ = out.flush();
    }
    ExitCode::SUCCESS
}

fn cmd_graph(args: &[String]) -> ExitCode {
    let target = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".");
    let rep = analyze_dependency_graph(Path::new(target));
    if args.iter().any(|a| a == "--json") {
        println!("{}", rep.to_json());
    } else {
        println!(
            "PRISM Graph Analysis: {} | nodes={} | edges={} | cycles={}",
            target,
            rep.files.len(),
            rep.edge_count,
            rep.cycles.len()
        );
        for c in &rep.cycles {
            println!("  [CYCLE] {}", c.join(" -> "));
        }
        println!("Top Blast-Radius Files (PageRank):");
        for (file, pr) in rep.top_nodes.iter().take(10) {
            println!("  {:6.2}%  {}", pr * 100.0, file);
        }
    }
    ExitCode::SUCCESS
}

fn cmd_git_scan(args: &[String]) -> ExitCode {
    let target = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".");
    let limit = flag_value(args, "--limit").unwrap_or("50");
    let out = match Command::new("git")
        .args(["-C", target, "log", "-n", limit, "-p", "--no-color"])
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            eprintln!("Failed to run git log: {}", e);
            return ExitCode::from(1);
        }
    };
    if !out.status.success() {
        eprintln!("git log failed in {}", target);
        return ExitCode::from(1);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let cats: HashSet<Category> = [Category::Secrets].into_iter().collect();
    let added_lines: String = text
        .lines()
        .filter(|l| l.starts_with('+') && !l.starts_with("+++"))
        .map(|l| &l[1..])
        .collect::<Vec<_>>()
        .join("\n");
    let findings = analyze_file("git-history", &added_lines, &cats);
    println!(
        "PRISM Git History Scan (last {} commits in {}): {} finding(s)",
        limit,
        target,
        findings.len()
    );
    for f in &findings {
        println!("  [{}] {} — {} | {}", f.severity.as_str().to_uppercase(), f.rule_id, f.title, f.evidence);
    }
    if findings.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_desktop(args: &[String]) -> ExitCode {
    let target = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".")
        .to_string();
    let port: u16 = flag_value(args, "--port")
        .and_then(|s| s.parse().ok())
        .unwrap_or(8788);
    let url = format!("http://127.0.0.1:{}", port);

    // Spawn native chromeless desktop app window using Edge/Chrome --app mode.
    let app_arg = format!("--app={}", url);
    let browsers: &[&str] = if cfg!(windows) {
        &[
            "msedge",
            "chrome",
            "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
            "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
        ]
    } else if cfg!(target_os = "macos") {
        &["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]
    } else {
        &["google-chrome", "chromium", "chromium-browser"]
    };

    let mut launched = false;
    for b in browsers {
        if Command::new(b)
            .args([app_arg.as_str(), "--window-size=1320,860"])
            .spawn()
            .is_ok()
        {
            eprintln!("Launched PRISM Desktop window via {}", b);
            launched = true;
            break;
        }
    }
    if !launched {
        eprintln!("Open {} in your browser (no Edge/Chrome app-mode binary found).", url);
    }

    match serve_ui(Path::new(&target), port) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}", e);
            ExitCode::from(1)
        }
    }
}

fn cmd_ui(args: &[String]) -> ExitCode {
    let target = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".");
    let port: u16 = flag_value(args, "--port")
        .and_then(|s| s.parse().ok())
        .unwrap_or(8788);
    match serve_ui(Path::new(target), port) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}", e);
            ExitCode::from(1)
        }
    }
}

fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let mut i = 0;
    while i + 1 < args.len() {
        if args[i] == flag {
            return Some(&args[i + 1]);
        }
        i += 1;
    }
    None
}
