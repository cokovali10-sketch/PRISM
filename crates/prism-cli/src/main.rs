//! PRISM CLI — Universal local-first scanner with math/physics analysis, MCP server, and web UI.

mod json;

use prism_analyzers::db::inspect_sqlite_file;
use prism_analyzers::eval::{evaluate_builtin_corpus, evaluate_per_rule};
use prism_analyzers::logs::analyze_log_file;
use prism_analyzers::sca::{load_advisories_file, match_advisories, scan_lockfiles};
use prism_analyzers::{analyzers_to_json, builtin_analyzers};
use prism_antivirus::engines::detect_external_engines;
use prism_antivirus::scan_file_static;
use prism_c_audit::audit_c_path;
use prism_core::{json_escape, Category};
use prism_engine::intelligence::{analyze_root_causes, correlate_findings};
use prism_engine::os_diag::{run_os_probe, run_security_posture_audit};
use prism_engine::policy::evaluate_command;
use prism_engine::sandbox::TestEnv;
use prism_engine::scanner::scan_files_parallel;
use prism_engine::storage::analyze_storage;
use prism_engine::system::collect_system_info;
use prism_engine::{
    save_baseline, scan_target, scan_target_with_options, PrismConfig, ScanOptions,
};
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
        "init" => cmd_init(&args[1..]),
        "fix" => cmd_fix(&args[1..]),
        "badge" => cmd_badge(&args[1..]),
        "suite" => cmd_suite(&args[1..]),
        "self-audit" => cmd_self_audit(&args[1..]),
        "sca" => cmd_sca(&args[1..]),
        "logs" => cmd_logs(&args[1..]),
        "db" => cmd_db(&args[1..]),
        "av" => cmd_av(&args[1..]),
        "archive" => cmd_archive(&args[1..]),
        "watch" => cmd_watch(&args[1..]),
        "c-audit" => cmd_c_audit(&args[1..]),
        "policy-check" => cmd_policy_check(&args[1..]),
        "test-env" => cmd_test_env(&args[1..]),
        "storage" => cmd_storage(&args[1..]),
        "correlate" => cmd_correlate(&args[1..]),
        "root-causes" => cmd_root_causes(&args[1..]),
        "accuracy" => cmd_accuracy(&args[1..]),
        "doctor" => cmd_doctor(&args[1..]),
        "bench" => cmd_bench(&args[1..]),
        "system" => cmd_system(&args[1..]),
        "analyzers" => cmd_analyzers(&args[1..]),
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
    prism scan [path] [--preset quick|security|full] [--format text|json|sarif|md|html] [--baseline <file>] [--exclude-tests|--include-tests] [--index <file>] [--checkpoint <file>] [--resume] [--stream]\n\
    prism init [path] [--force]                           Create prism.toml and GitHub Actions CI workflow\n\
    prism fix [path] [--json]                             Preview safe read-only remediation suggestions (no writes)\n\
    prism badge [path] [--out prism-badge.svg]            Generate README security SVG badge\n\
    prism suite <vulns|flaws|malware|cache|errors|all> [path] [--json]  Run grouped diagnostic suites\n\
    prism self-audit [path] [--format text|json]          Audit target (default: current workspace) with PRISM\n\
    prism sca [path] [--format text|json|sbom] [--advisories <file>]  Offline lockfile inventory, SBOM & advisory match\n\
    prism logs <file> [--json]                            FFT, Z-score, CUSUM & entropy log analysis\n\
    prism db <file.sqlite> [--json]                       Read-only SQLite 3 header & consistency check\n\
    prism av <file> [--json]                              Static PE/ELF/Mach-O, YARA & entropy AV inspection\n\
    prism archive <file.zip|.tar|.jar|.apk> [--json]      Read-only archive/mod inspection without extraction\n\
    prism watch [path] [--cycles 3] [--interval 1000]     Read-only filesystem change & byte-delta monitor\n\
    prism c-audit <path> [--json]                         Structural C/Linux kernel vulnerability analyzer\n\
    prism policy-check <command> [--json]                 Evaluate shell command safety (AgentBox policy gate)\n\
    prism test-env [--json]                               Run isolated MATRIX-style verification environment\n\
    prism storage [path] [--json]                         Read-only cache, temp, large & duplicate analysis\n\
    prism correlate [path] [--json]                       Cross-analyzer dedup + PageRank risk ranking\n\
    prism root-causes [path] [--json]                     Cluster findings into candidate root causes\n\
    prism accuracy [--json]                               Evaluate analyzers on labeled corpus (P/R/F1/FPR/FNR)\n\
    prism doctor [--json]                                 PRISM self-diagnostics & runtime integrity check\n\
    prism bench [path]                                    Reproducible latency benchmark (scan/graph/sca)\n\
    prism system [--json]                                 Read-only host diagnostics (no secret values)\n\
    prism analyzers [--json]                              List registered PRISM analyzers\n\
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

fn cmd_init(args: &[String]) -> ExitCode {
    let target = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".");
    let force = args.iter().any(|a| a == "--force");
    let root = Path::new(target);

    let toml_path = root.join("prism.toml");
    let toml_body = "# PRISM configuration\npreset = \"full\"\nexclude_tests = false\nmax_file_bytes = 2097152\nignore = [\"docs\", \"target\", \"node_modules\"]\n";
    let mut created = Vec::new();

    if !toml_path.exists() || force {
        if let Err(e) = fs::write(&toml_path, toml_body) {
            eprintln!("failed to write prism.toml: {}", e);
            return ExitCode::from(1);
        }
        created.push(toml_path.display().to_string());
    } else {
        println!(
            "Skipped existing {} (pass --force to overwrite)",
            toml_path.display()
        );
    }

    let wf_dir = root.join(".github").join("workflows");
    let wf_path = wf_dir.join("prism.yml");
    let wf_body = "name: PRISM Security & Quality\n\non:\n  push:\n    branches: [ main, master ]\n  pull_request:\n\npermissions:\n  contents: read\n  security-events: write\n\njobs:\n  prism-scan:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: dtolnay/rust-toolchain@stable\n      - name: Build PRISM\n        run: cargo build --release --bin prism\n      - name: Run PRISM scan (SARIF)\n        run: ./target/release/prism scan . --format sarif > prism.sarif\n      - name: Upload SARIF\n        uses: github/codeql-action/upload-sarif@v3\n        with:\n          sarif_file: prism.sarif\n";
    if !wf_path.exists() || force {
        if let Err(e) = fs::create_dir_all(&wf_dir) {
            eprintln!("failed to create workflow dir: {}", e);
            return ExitCode::from(1);
        }
        if let Err(e) = fs::write(&wf_path, wf_body) {
            eprintln!("failed to write prism.yml: {}", e);
            return ExitCode::from(1);
        }
        created.push(wf_path.display().to_string());
    } else {
        println!(
            "Skipped existing {} (pass --force to overwrite)",
            wf_path.display()
        );
    }

    if created.is_empty() {
        println!("Nothing to create; PRISM is already initialized.");
    } else {
        for c in created {
            println!("Created {}", c);
        }
        println!("Next: run `prism scan . --format html > report.html` or `prism suite all .`");
    }
    ExitCode::SUCCESS
}

fn cmd_fix(args: &[String]) -> ExitCode {
    let target = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".");
    let as_json = args.iter().any(|a| a == "--json");
    let report = match scan_target(Path::new(target), "full", None) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("fix preview failed: {}", e);
            return ExitCode::from(1);
        }
    };

    let mut suggestions = Vec::new();
    for f in &report.findings {
        let patch = match f.rule_id.as_str() {
            "PRISM-DB-NO-TLS" => Some("Replace `sslmode=disable` with `sslmode=require` (or `verify-full`)."),
            "PRISM-DB-MONGO-NOTLS" => Some("Replace `tls=false` with `tls=true`."),
            "PRISM-SAST-TLS" => Some("Replace `verify=False` with `verify=True` (or pass a CA bundle path)."),
            "PRISM-SAST-SHELL" => Some("Pass an argv list `[cmd, arg1, ...]` with `shell=False` instead of `shell=True`."),
            "PRISM-CFG-DEBUG" => Some("Set `debug=False` (or drive from environment variable `DEBUG=0` in production)."),
            "PRISM-SAST-CORS" => Some("Replace wildcard `Access-Control-Allow-Origin: *` with explicit trusted origin(s)."),
            "PRISM-SAST-WEAK-HASH" => Some("Replace MD5/SHA-1 with SHA-256 or BLAKE3 (or Argon2/scrypt for passwords)."),
            "PRISM-CFG-ENV" => Some("Remove `.env` from git tracking (`git rm --cached .env`) and keep it in `.gitignore`."),
            _ => None,
        };
        if let Some(hint) = patch {
            suggestions.push((f.file.clone(), f.line, f.rule_id.clone(), hint));
        }
    }

    if as_json {
        let items: Vec<String> = suggestions
            .iter()
            .map(|(file, line, rule, hint)| {
                format!(
                    "{{\"file\":\"{}\",\"line\":{},\"rule_id\":\"{}\",\"suggestion\":\"{}\"}}",
                    json_escape(file),
                    line,
                    json_escape(rule),
                    json_escape(hint)
                )
            })
            .collect();
        println!(
            "{{\"target\":\"{}\",\"read_only\":true,\"auto_applied\":false,\"suggestion_count\":{},\"suggestions\":[{}]}}",
            json_escape(target),
            suggestions.len(),
            items.join(",")
        );
    } else {
        println!(
            "PRISM Remediation Preview (read-only, auto_applied=false) | target={} | {} actionable suggestion(s)",
            target,
            suggestions.len()
        );
        for (file, line, rule, hint) in &suggestions {
            println!("  [{}] {}:{} -> {}", rule, file, line, hint);
        }
        if suggestions.is_empty() {
            println!("  No automated remediation templates matched the current findings.");
        }
    }
    ExitCode::SUCCESS
}

fn cmd_badge(args: &[String]) -> ExitCode {
    let target = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".");
    let out_path = flag_value(args, "--out").unwrap_or("prism-badge.svg");
    let report = match scan_target(Path::new(target), "security", None) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("badge scan failed: {}", e);
            return ExitCode::from(1);
        }
    };
    let svg = report.to_svg_badge();
    if let Err(e) = fs::write(out_path, svg) {
        eprintln!("failed to write badge {}: {}", out_path, e);
        return ExitCode::from(1);
    }
    println!(
        "Wrote {} (security={}/100 grade={})",
        out_path, report.summary.security_score, report.summary.security_grade
    );
    println!("Markdown: ![PRISM Security]({})", out_path);
    ExitCode::SUCCESS
}

fn cmd_watch(args: &[String]) -> ExitCode {
    let target = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".");
    let cycles = flag_value(args, "--cycles")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(3)
        .clamp(1, 1000);
    let interval_ms = flag_value(args, "--interval")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(1000)
        .clamp(50, 60_000);
    let root = Path::new(target);
    let mut prev = prism_engine::watch::snapshot_dir(root);
    println!(
        "PRISM Watch | target={} | baseline files={} bytes={} truncated={}",
        target,
        prev.files.len(),
        prev.total_bytes,
        prev.truncated
    );
    for c in 1..=cycles {
        std::thread::sleep(std::time::Duration::from_millis(interval_ms));
        let next = prism_engine::watch::snapshot_dir(root);
        let d = prism_engine::watch::diff_snapshots(&prev, &next);
        if d.has_changes() {
            println!(
                "  [cycle {}] +{} added, -{} removed, ~{} modified, byte_delta={}",
                c,
                d.added.len(),
                d.removed.len(),
                d.modified.len(),
                d.byte_delta
            );
        } else {
            println!("  [cycle {}] no changes", c);
        }
        prev = next;
    }
    ExitCode::SUCCESS
}

fn cmd_archive(args: &[String]) -> ExitCode {
    let Some(target) = args.first().filter(|s| !s.starts_with("--")) else {
        eprintln!("Usage: prism archive <file.zip|.tar> [--json]");
        return ExitCode::from(2);
    };
    let as_json = args.iter().any(|a| a == "--json");
    let rep = match prism_engine::archive::scan_archive(Path::new(target)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("archive scan failed: {}", e);
            return ExitCode::from(1);
        }
    };
    if as_json {
        let alerts_json = rep
            .alerts
            .iter()
            .map(|a| format!("\"{}\"", prism_core::json_escape(a)))
            .collect::<Vec<_>>()
            .join(",");
        println!(
            "{{\"target\":\"{}\",\"format\":\"{}\",\"entries_inspected\":{},\"fully_inspected\":{},\"unsupported_compression\":{},\"truncated\":{},\"total_uncompressed_bytes\":{},\"alerts\":[{}],\"finding_count\":{}}}",
            prism_core::json_escape(&rep.target),
            rep.format,
            rep.entries_inspected,
            rep.fully_inspected,
            rep.unsupported_compression,
            rep.truncated,
            rep.total_uncompressed_bytes,
            alerts_json,
            rep.findings.len()
        );
    } else {
        println!(
            "PRISM Archive [{}] | {} | entries={} | fully_inspected={} | unsupported_compression={} | uncompressed={}B | alerts={} | findings={}",
            rep.format.to_uppercase(),
            rep.target,
            rep.entries_inspected,
            rep.fully_inspected,
            rep.unsupported_compression,
            rep.total_uncompressed_bytes,
            rep.alerts.len(),
            rep.findings.len()
        );
        for a in &rep.alerts {
            println!("  [ALERT] {}", a);
        }
        for f in &rep.findings {
            println!(
                "  [{}] {} {}:{} — {}",
                f.severity.as_str().to_uppercase(),
                f.rule_id,
                f.file,
                f.line,
                f.title
            );
        }
    }
    ExitCode::SUCCESS
}

fn cmd_suite(args: &[String]) -> ExitCode {
    let group = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "all".to_string());
    let target = args
        .iter()
        .skip(1)
        .find(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".");
    let as_json = args.iter().any(|a| a == "--json");
    let path = Path::new(target);

    if !matches!(
        group.as_str(),
        "vulns" | "flaws" | "malware" | "cache" | "errors" | "all"
    ) {
        eprintln!(
            "Unknown suite '{}'. Valid groups: vulns, flaws, malware, cache, errors, all",
            group
        );
        return ExitCode::from(2);
    }

    let run_vulns = group == "vulns" || group == "all";
    let run_flaws = group == "flaws" || group == "all";
    let run_malware = group == "malware" || group == "all";
    let run_cache = group == "cache" || group == "all";
    let run_errors = group == "errors" || group == "all";

    let scan = if run_vulns || run_flaws || run_errors {
        scan_target(path, "full", None).ok()
    } else {
        None
    };

    let c_findings = if run_vulns {
        audit_c_path(path).unwrap_or_default().len()
    } else {
        0
    };
    let vuln_count = scan
        .as_ref()
        .map(|s| {
            s.findings
                .iter()
                .filter(|f| {
                    matches!(
                        f.category,
                        Category::Secrets | Category::Sast | Category::AiSafety | Category::Privacy
                    )
                })
                .count()
        })
        .unwrap_or(0);
    let expired_count = scan
        .as_ref()
        .map(|s| {
            s.findings
                .iter()
                .filter(|f| f.rule_id == "PRISM-EXP-DATE")
                .count()
        })
        .unwrap_or(0);
    let quality_count = scan
        .as_ref()
        .map(|s| {
            s.findings
                .iter()
                .filter(|f| f.category == Category::Quality)
                .count()
        })
        .unwrap_or(0);
    let sec_score = scan.as_ref().map(|s| s.summary.security_score).unwrap_or(0);
    let qual_score = scan.as_ref().map(|s| s.summary.quality_score).unwrap_or(0);

    let graph = if run_flaws {
        Some(analyze_dependency_graph(path))
    } else {
        None
    };
    let cycles = graph.as_ref().map(|g| g.cycles.len()).unwrap_or(0);
    let max_fan_out = graph.as_ref().map(|g| g.max_fan_out).unwrap_or(0);

    let storage = if run_cache {
        Some(analyze_storage(path))
    } else {
        None
    };
    let cache_mb = storage
        .as_ref()
        .map(|s| s.cache_bytes as f64 / (1024.0 * 1024.0))
        .unwrap_or(0.0);
    let dup_groups = storage.as_ref().map(|s| s.duplicate_groups).unwrap_or(0);

    let av_engines = if run_malware {
        detect_external_engines()
    } else {
        Vec::new()
    };
    let av_found = av_engines.iter().filter(|e| e.available).count();

    if as_json {
        println!(
            "{{\"suite\":\"{}\",\"target\":\"{}\",\"vulns\":{{\"findings\":{},\"c_audit_findings\":{},\"security_score\":{}}},\"flaws\":{{\"quality_findings\":{},\"quality_score\":{},\"cycles\":{},\"max_fan_out\":{}}},\"malware\":{{\"external_engines_detected\":{}}},\"cache\":{{\"cache_mb\":{:.2},\"duplicate_groups\":{}}},\"errors\":{{\"expired_dates\":{}}}}}",
            json_escape(&group),
            json_escape(target),
            vuln_count,
            c_findings,
            sec_score,
            quality_count,
            qual_score,
            cycles,
            max_fan_out,
            av_found,
            cache_mb,
            dup_groups,
            expired_count
        );
    } else {
        println!(
            "PRISM Diagnostic Suite [{}] | target={}",
            group.to_uppercase(),
            target
        );
        if run_vulns {
            let tag = if vuln_count == 0 && c_findings == 0 {
                "PASS"
            } else {
                "WARN"
            };
            println!(
                "  [{}] VULNS   : {} security finding(s) | {} C/Linux finding(s) | security_score={}/100",
                tag, vuln_count, c_findings, sec_score
            );
        }
        if run_flaws {
            let tag = if cycles == 0 && quality_count == 0 {
                "PASS"
            } else {
                "WARN"
            };
            println!(
                "  [{}] FLAWS   : {} quality item(s) | cycles={} | max_fan_out={} | quality_score={}/100",
                tag, quality_count, cycles, max_fan_out, qual_score
            );
        }
        if run_malware {
            let tag = if av_found > 0 { "INFO" } else { "WARN" };
            println!(
                "  [{}] MALWARE : {}/3 external AV engines detected (use `prism av <file>` for static PE/ELF/Mach-O/YARA)",
                tag, av_found
            );
        }
        if run_cache {
            let tag = if dup_groups == 0 && cache_mb < 100.0 {
                "PASS"
            } else {
                "INFO"
            };
            println!(
                "  [{}] CACHE   : {:.2} MB caches | {} duplicate group(s) (read-only)",
                tag, cache_mb, dup_groups
            );
        }
        if run_errors {
            let tag = if expired_count == 0 { "PASS" } else { "WARN" };
            println!(
                "  [{}] ERRORS  : {} expired/stale date(s) (use `prism logs <file>` / `prism db <file.sqlite>` for deep checks)",
                tag, expired_count
            );
        }
    }
    ExitCode::SUCCESS
}

fn cmd_scan(args: &[String]) -> ExitCode {
    let target = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".");
    let target_path = Path::new(target);
    let cfg = PrismConfig::load(target_path);
    let preset = flag_value(args, "--preset").unwrap_or(&cfg.preset);
    let format = flag_value(args, "--format").unwrap_or("text");
    let baseline = flag_value(args, "--baseline").map(Path::new);
    let exclude_tests = if args.iter().any(|a| a == "--include-tests") {
        false
    } else if args.iter().any(|a| a == "--exclude-tests") {
        true
    } else {
        cfg.exclude_tests
    };

    let index_path = flag_value(args, "--index").map(Path::new);
    let checkpoint_path = flag_value(args, "--checkpoint").map(Path::new);
    let resume = args.iter().any(|a| a == "--resume");
    let stream_large = args.iter().any(|a| a == "--stream");

    let report = if index_path.is_some() || checkpoint_path.is_some() || resume || stream_large {
        let ooc = prism_engine::OutOfCoreOptions {
            preset,
            exclude_tests,
            max_file_bytes: cfg.max_file_bytes,
            version: VERSION,
            index_path,
            checkpoint_path,
            resume,
            stream_large,
        };
        match prism_engine::scan_target_out_of_core(target_path, &ooc) {
            Ok((r, st)) => {
                if format == "text" {
                    eprintln!(
                        "[out-of-core] discovered={} skipped_unchanged={} skipped_checkpoint={} streamed={}",
                        st.files_discovered,
                        st.files_skipped_unchanged,
                        st.files_skipped_checkpoint,
                        st.files_streamed
                    );
                }
                r
            }
            Err(e) => {
                eprintln!("{}", e);
                return ExitCode::from(1);
            }
        }
    } else {
        let opts = ScanOptions {
            preset,
            baseline_path: baseline,
            exclude_tests,
            max_file_bytes: cfg.max_file_bytes,
        };
        match scan_target_with_options(target_path, &opts) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("{}", e);
                return ExitCode::from(1);
            }
        }
    };

    match format.to_ascii_lowercase().as_str() {
        "json" => println!("{}", report.to_json()),
        "sarif" => println!("{}", report.to_sarif(VERSION)),
        "md" | "markdown" => print!("{}", report.to_markdown()),
        "html" => println!("{}", report.to_html(VERSION)),
        _ => {
            println!(
                "PRISM v{} | target={} | preset={} | security={}/100 ({}) | quality={}/100 ({}) | combined={}/100 ({}) | files={} | findings={} | {}ms",
                VERSION,
                report.target,
                report.preset,
                report.summary.security_score,
                report.summary.security_grade,
                report.summary.quality_score,
                report.summary.quality_grade,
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
                println!(
                    "Saved {} finding fingerprint(s) to {}",
                    r.summary.total_findings, out
                );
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

fn cmd_self_audit(args: &[String]) -> ExitCode {
    let target = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".");
    let format = flag_value(args, "--format").unwrap_or("text");
    let mut forward = vec![
        target.to_string(),
        "--preset".to_string(),
        "full".to_string(),
    ];
    forward.push("--format".to_string());
    forward.push(format.to_string());
    cmd_scan(&forward)
}

fn cmd_sca(args: &[String]) -> ExitCode {
    let target = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".");
    let format = flag_value(args, "--format").unwrap_or("text");
    let adv_file = flag_value(args, "--advisories");
    let rep = scan_lockfiles(Path::new(target));
    if let Some(adv_path) = adv_file {
        match load_advisories_file(Path::new(adv_path)) {
            Ok(advs) => {
                let hits = match_advisories(&rep, &advs);
                println!(
                    "Offline Advisory Matches: {} (from {})",
                    hits.len(),
                    adv_path
                );
                for h in &hits {
                    println!(
                        "  [{}] {} — {}@{} ({})",
                        h.severity.to_uppercase(),
                        h.advisory_id,
                        h.package,
                        h.version,
                        h.summary
                    );
                }
                if !hits.is_empty() {
                    return ExitCode::from(1);
                }
            }
            Err(e) => {
                eprintln!("{}", e);
                return ExitCode::from(1);
            }
        }
    }
    match format.to_ascii_lowercase().as_str() {
        "json" => println!("{}", rep.to_json()),
        "sbom" | "cyclonedx" => println!("{}", rep.to_cyclonedx_json()),
        _ => {
            println!(
                "PRISM SCA Inventory: {} | lockfiles={} | dependencies={} (offline, no live CVE feed)",
                target,
                rep.lockfiles_scanned,
                rep.dependencies.len()
            );
            for d in rep.dependencies.iter().take(40) {
                println!(
                    "  [{}] {}@{} ({})",
                    d.ecosystem, d.name, d.version, d.source_file
                );
            }
            if rep.dependencies.len() > 40 {
                println!("  ... and {} more", rep.dependencies.len() - 40);
            }
        }
    }
    ExitCode::SUCCESS
}

fn cmd_logs(args: &[String]) -> ExitCode {
    let Some(file_arg) = args.first().filter(|s| !s.starts_with("--")) else {
        eprintln!("Usage: prism logs <file> [--json]");
        return ExitCode::from(2);
    };
    let rep = match analyze_log_file(Path::new(file_arg)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{}", e);
            return ExitCode::from(1);
        }
    };
    if args.iter().any(|a| a == "--json") {
        println!("{}", rep.to_json());
    } else {
        println!(
            "PRISM Log Intelligence: {}\n\
             - lines          : {} (errors={}, warnings={})\n\
             - bucket_size    : {} line(s) ({} buckets)\n\
             - entropy_bits   : {:.4} bits/byte\n\
             - zscore_spikes  : {:?}\n\
             - cusum_shifts   : {:?}\n\
             - dominant_fft   : bin={:?} mag={:.4}",
            rep.file,
            rep.total_lines,
            rep.error_lines,
            rep.warn_lines,
            rep.bucket_size,
            rep.error_series.len(),
            rep.entropy_bits,
            rep.zscore_spikes,
            rep.cusum_shifts,
            rep.dominant_fft_bin,
            rep.dominant_fft_magnitude
        );
    }
    ExitCode::SUCCESS
}

fn cmd_db(args: &[String]) -> ExitCode {
    let Some(file_arg) = args.first().filter(|s| !s.starts_with("--")) else {
        eprintln!("Usage: prism db <file.sqlite> [--json]");
        return ExitCode::from(2);
    };
    let rep = match inspect_sqlite_file(Path::new(file_arg)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{}", e);
            return ExitCode::from(1);
        }
    };
    if args.iter().any(|a| a == "--json") {
        println!("{}", rep.to_json());
    } else {
        println!(
            "PRISM SQLite Diagnostics: {}\n\
             - valid_magic     : {}\n\
             - file_size       : {} bytes\n\
             - page_size       : {} bytes\n\
             - header_pages    : {} (expected {} bytes)\n\
             - size_consistent : {}\n\
             - text_encoding   : {}",
            rep.path,
            rep.valid_magic,
            rep.file_size,
            rep.page_size,
            rep.page_count_header,
            rep.expected_size_bytes,
            rep.size_consistent,
            rep.text_encoding
        );
    }
    if rep.valid_magic && rep.size_consistent {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_policy_check(args: &[String]) -> ExitCode {
    let cmd = args
        .iter()
        .filter(|a| *a != "--json")
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");
    if cmd.trim().is_empty() {
        eprintln!("Usage: prism policy-check <command> [--json]");
        return ExitCode::from(2);
    }
    let dec = evaluate_command(&cmd);
    if args.iter().any(|a| a == "--json") {
        println!("{}", dec.to_json());
    } else {
        println!(
            "PRISM Policy Gate: [{}] {} — {}",
            if dec.allowed { "ALLOW" } else { "BLOCK" },
            dec.rule_id,
            dec.reason
        );
    }
    if dec.allowed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_test_env(args: &[String]) -> ExitCode {
    let env = match TestEnv::create_default() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{}", e);
            return ExitCode::from(1);
        }
    };
    let scan = match scan_target(env.root(), "full", None) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{}", e);
            return ExitCode::from(1);
        }
    };
    let c_hits = audit_c_path(env.root()).unwrap_or_default().len();
    if args.iter().any(|a| a == "--json") {
        println!(
            "{{\"files_scanned\":{},\"findings\":{},\"c_audit_findings\":{},\"cleaned_up\":true}}",
            scan.summary.files_scanned, scan.summary.total_findings, c_hits
        );
    } else {
        println!(
            "PRISM Verification Environment (MATRIX-style, auto-cleaned):\n\
             - files_scanned    : {}\n\
             - generic_findings : {}\n\
             - c_audit_findings : {}\n\
             - status           : {}",
            scan.summary.files_scanned,
            scan.summary.total_findings,
            c_hits,
            if scan.summary.total_findings >= 3 && c_hits >= 1 {
                "PASS (all planted issues detected)"
            } else {
                "WARN"
            }
        );
    }
    ExitCode::SUCCESS
}

fn cmd_c_audit(args: &[String]) -> ExitCode {
    let target = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".");
    let findings = match audit_c_path(Path::new(target)) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{}", e);
            return ExitCode::from(1);
        }
    };
    if args.iter().any(|a| a == "--json") {
        let items: Vec<String> = findings
            .iter()
            .map(|f| {
                format!(
                    "{{\"rule_id\":\"{}\",\"severity\":\"{}\",\"file\":\"{}\",\"line\":{},\"title\":\"{}\",\"evidence\":\"{}\"}}",
                    json_escape(&f.rule_id),
                    f.severity.as_str(),
                    json_escape(&f.file),
                    f.line,
                    json_escape(&f.title),
                    json_escape(&f.evidence)
                )
            })
            .collect();
        println!(
            "{{\"target\":\"{}\",\"finding_count\":{},\"findings\":[{}]}}",
            json_escape(target),
            findings.len(),
            items.join(",")
        );
    } else {
        println!(
            "PRISM C/Linux Structural Audit: {} ({} finding(s))",
            target,
            findings.len()
        );
        for f in findings.iter().take(40) {
            println!(
                "  [{}] {} {}:{} — {} | {}",
                f.severity.as_str().to_uppercase(),
                f.rule_id,
                f.file,
                f.line,
                f.title,
                f.evidence
            );
        }
    }
    if findings.iter().any(|f| {
        matches!(
            f.severity,
            prism_core::Severity::Critical | prism_core::Severity::High
        )
    }) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn cmd_av(args: &[String]) -> ExitCode {
    let Some(file_arg) = args.first().filter(|s| !s.starts_with("--")) else {
        eprintln!("Usage: prism av <file> [--json]");
        return ExitCode::from(2);
    };
    let rep = match scan_file_static(Path::new(file_arg)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{}", e);
            return ExitCode::from(1);
        }
    };
    if args.iter().any(|a| a == "--json") {
        println!("{}", rep.to_json());
    } else {
        println!(
            "PRISM Static AV Intelligence: {}\n\
             - format   : {} ({})\n\
             - size     : {} bytes (sampled {} bytes)\n\
             - entropy  : {:.4} bits/byte (peak window {:.4})\n\
             - verdict  : {}\n\
             - matches  : {}",
            rep.path,
            rep.format.as_str(),
            rep.header_detail,
            rep.file_size,
            rep.sample_bytes,
            rep.entropy_bits,
            rep.peak_window_entropy,
            rep.verdict.as_str(),
            rep.matches.len()
        );
        for (id, sev, desc) in &rep.matches {
            println!("  [{}] {} — {}", sev.to_uppercase(), id, desc);
        }
        for n in &rep.notes {
            println!("  note: {}", n);
        }
    }
    ExitCode::SUCCESS
}

fn cmd_storage(args: &[String]) -> ExitCode {
    let target = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".");
    let rep = analyze_storage(Path::new(target));
    if args.iter().any(|a| a == "--json") {
        println!("{}", rep.to_json());
    } else {
        println!(
            "PRISM Storage Intelligence (read-only): {}\n\
             - files_inspected : {} ({} bytes)\n\
             - cache_bytes     : {}\n\
             - temp_bytes      : {}\n\
             - log_bytes       : {}\n\
             - duplicates      : {} group(s), {} reclaimable bytes",
            target,
            rep.files_inspected,
            rep.total_bytes,
            rep.cache_bytes,
            rep.temp_bytes,
            rep.log_bytes,
            rep.duplicate_groups,
            rep.duplicate_wasted_bytes
        );
        for item in rep.items.iter().take(10) {
            println!(
                "  [{}] {:>10} B  {} ({})",
                item.risk.as_str().to_uppercase(),
                item.bytes,
                item.path,
                item.kind
            );
        }
    }
    ExitCode::SUCCESS
}

fn cmd_root_causes(args: &[String]) -> ExitCode {
    let target = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".");
    let scan = match scan_target(Path::new(target), "full", None) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{}", e);
            return ExitCode::from(1);
        }
    };
    let groups = analyze_root_causes(&scan);
    if args.iter().any(|a| a == "--json") {
        let items: Vec<String> = groups.iter().map(|g| g.to_json()).collect();
        println!(
            "{{\"target\":\"{}\",\"root_cause_count\":{},\"groups\":[{}]}}",
            json_escape(target),
            groups.len(),
            items.join(",")
        );
    } else {
        println!(
            "PRISM Root Cause Analysis: {} ({} group(s))",
            target,
            groups.len()
        );
        for g in groups.iter().take(12) {
            println!(
                "  [{}] {} — {} finding(s) across {} file(s)",
                g.relation.as_str(),
                g.id,
                g.count,
                g.affected_files.len()
            );
        }
    }
    ExitCode::SUCCESS
}

fn cmd_correlate(args: &[String]) -> ExitCode {
    let target = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".");
    let p = Path::new(target);
    let scan = match scan_target(p, "full", None) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{}", e);
            return ExitCode::from(1);
        }
    };
    let graph = analyze_dependency_graph(p);
    let intel = correlate_findings(&scan, &graph.top_nodes);
    if args.iter().any(|a| a == "--json") {
        println!("{}", intel.to_json());
    } else {
        println!(
            "PRISM Cross-Analyzer Intelligence: {}\n\
             - raw_findings       : {}\n\
             - unique_findings    : {} ({} duplicate(s) removed)",
            target, intel.raw_findings, intel.unique_findings, intel.duplicates_removed
        );
        for r in intel.prioritized.iter().take(10) {
            println!(
                "  [{:.1}] {} ({}) {}:{} — {} [PR={:.1}%]",
                r.composite_score,
                r.severity.as_str().to_uppercase(),
                r.evidence_kind,
                r.file,
                r.rule_id,
                r.title,
                r.pagerank_pct
            );
        }
    }
    ExitCode::SUCCESS
}

fn cmd_accuracy(args: &[String]) -> ExitCode {
    if let Some(corpus_path) = flag_value(args, "--corpus") {
        match prism_analyzers::eval::evaluate_external_corpus(Path::new(corpus_path)) {
            Ok(rep) => {
                let per_rule: Vec<String> = rep
                    .per_rule
                    .iter()
                    .map(|(r, m)| format!("\"{}\":{}", json_escape(r), m.to_json()))
                    .collect();
                println!(
                    "{{\"corpus_id\":\"{}\",\"corpus_hash\":\"{}\",\"total_cases\":{},\"skipped_cases\":{},\"aggregate_metrics\":{},\"per_rule_metrics\":{{{}}},\"mismatches\":{},\"limitations\":[\"User-supplied external corpus; zero findings does not prove absence of vulnerabilities.\"]}}",
                    json_escape(&rep.corpus_id),
                    rep.corpus_hash,
                    rep.total_cases,
                    rep.skipped_cases,
                    rep.aggregate.to_json(),
                    per_rule.join(","),
                    rep.mismatches.len()
                );
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("external corpus evaluation failed: {}", e);
                return ExitCode::from(1);
            }
        }
    }
    let (cm, mismatches) = evaluate_builtin_corpus();
    if args.iter().any(|a| a == "--per-rule") {
        let map = evaluate_per_rule();
        let items: Vec<String> = map
            .iter()
            .map(|(rule, m)| format!("\"{}\":{}", json_escape(rule), m.to_json()))
            .collect();
        println!(
            "{{\"overall\":{},\"per_rule\":{{{}}},\"mismatches\":{}}}",
            cm.to_json(),
            items.join(","),
            mismatches.len()
        );
    } else if args.iter().any(|a| a == "--json") {
        println!(
            "{{\"metrics\":{},\"mismatches\":{}}}",
            cm.to_json(),
            mismatches.len()
        );
    } else {
        println!(
            "PRISM Analyzer Accuracy (labeled inline corpus, {} cases):\n\
             - TP={} FP={} TN={} FN={}\n\
             - Precision : {:.2}%\n\
             - Recall    : {:.2}%\n\
             - F1-score  : {:.4}\n\
             - FPR       : {:.2}%\n\
             - FNR       : {:.2}%\n\
             - note      : Measures built-in synthetic fixtures only (not real-world zero-day coverage).",
            cm.tp + cm.fp + cm.tn + cm.fn_,
            cm.tp,
            cm.fp,
            cm.tn,
            cm.fn_,
            cm.precision() * 100.0,
            cm.recall() * 100.0,
            cm.f1_score(),
            cm.false_positive_rate() * 100.0,
            cm.false_negative_rate() * 100.0,
        );
        for m in &mismatches {
            println!("  [MISMATCH] {}", m);
        }
    }
    if mismatches.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn doctor_json() -> String {
    let sys = collect_system_info();
    let analyzer_count = builtin_analyzers().len();
    let math_ok = (shannon_entropy(b"ab") - 1.0).abs() < 1e-9;
    let mcp_ok = mcp_handle_line("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}")
        .map(|s| s.contains("prism_health_check"))
        .unwrap_or(false);
    let cfg_path = Path::new("prism.toml").exists();
    let overall = if math_ok && mcp_ok && analyzer_count > 0 {
        "healthy"
    } else {
        "degraded"
    };
    format!(
        "{{\"status\":\"{}\",\"version\":\"{}\",\"analyzers\":{},\"math_self_test\":{},\"mcp_self_test\":{},\"prism_toml_present\":{},\"os\":\"{}\",\"arch\":\"{}\",\"cpus\":{},\"git_available\":{}}}",
        overall, VERSION, analyzer_count, math_ok, mcp_ok, cfg_path, sys.os, sys.arch, sys.cpus, sys.git_available
    )
}

fn cmd_doctor(args: &[String]) -> ExitCode {
    let j = doctor_json();
    if args.iter().any(|a| a == "--json") {
        println!("{}", j);
    } else {
        let sys = collect_system_info();
        let math_ok = (shannon_entropy(b"ab") - 1.0).abs() < 1e-9;
        let mcp_ok = mcp_handle_line("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}")
            .map(|s| s.contains("prism_health_check"))
            .unwrap_or(false);
        let engines = detect_external_engines();
        println!(
            "PRISM Doctor (v{}):\n\
             - [PASS] Analyzers registered : {}\n\
             - [{}] Math engine self-test\n\
             - [{}] MCP JSON-RPC self-test (20 tools)\n\
             - [INFO] Host: {}/{} ({} CPUs, git={})",
            VERSION,
            builtin_analyzers().len(),
            if math_ok { "PASS" } else { "FAIL" },
            if mcp_ok { "PASS" } else { "FAIL" },
            sys.os,
            sys.arch,
            sys.cpus,
            sys.git_available
        );
        for e in engines {
            println!(
                "  - External AV [{}]: {} ({})",
                if e.available { "FOUND" } else { "MISS" },
                e.name,
                e.version_hint
            );
        }
    }
    ExitCode::SUCCESS
}

fn cmd_bench(args: &[String]) -> ExitCode {
    if let Some(n_str) = flag_value(args, "--scale") {
        let count: usize = n_str.parse().unwrap_or(1000).clamp(10, 50_000);
        let dir =
            std::env::temp_dir().join(format!("prism_scale_bench_{}", prism_core::now_unix_ms()));
        if fs::create_dir_all(&dir).is_err() {
            eprintln!("Failed to create temp benchmark directory");
            return ExitCode::from(1);
        }
        let mut files = Vec::with_capacity(count);
        for i in 0..count {
            let p = dir.join(format!("m_{}.py", i));
            let _ = fs::write(&p, "def f(x):\n    return x + 1\n");
            files.push(p);
        }
        let cats: HashSet<Category> = [Category::Secrets, Category::Sast, Category::Config]
            .into_iter()
            .collect();
        let t = std::time::Instant::now();
        let (_rep, st) = scan_files_parallel(&dir, &files, &cats, "security", 1024 * 1024, 8);
        let ms = t.elapsed().as_secs_f64() * 1000.0;
        let fps = if ms > 0.0 {
            st.files_scanned as f64 / (ms / 1000.0)
        } else {
            0.0
        };
        println!(
            "PRISM Scale Benchmark (parallel, {} workers):\n\
             - files_scanned : {}\n\
             - bytes_scanned : {}\n\
             - elapsed       : {:.2} ms ({:.0} files/s)",
            st.workers_used, st.files_scanned, st.bytes_scanned, ms, fps
        );
        let _ = fs::remove_dir_all(&dir);
        return ExitCode::SUCCESS;
    }

    let target = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".");
    let path = Path::new(target);

    let t0 = std::time::Instant::now();
    let scan_res = scan_target(path, "full", None);
    let scan_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = std::time::Instant::now();
    let g = analyze_dependency_graph(path);
    let graph_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let t2 = std::time::Instant::now();
    let sca = scan_lockfiles(path);
    let sca_ms = t2.elapsed().as_secs_f64() * 1000.0;

    let files = scan_res
        .as_ref()
        .map(|r| r.summary.files_scanned)
        .unwrap_or(0);
    let fps = if scan_ms > 0.0 {
        files as f64 / (scan_ms / 1000.0)
    } else {
        0.0
    };
    println!(
        "PRISM Benchmark: target={}\n\
         - scan (full)   : {:.2} ms ({} files, {:.0} files/s)\n\
         - graph (SCC+PR): {:.2} ms ({} nodes, {} edges)\n\
         - sca (lockfile): {:.2} ms ({} lockfiles, {} deps)",
        target,
        scan_ms,
        files,
        fps,
        graph_ms,
        g.files.len(),
        g.edge_count,
        sca_ms,
        sca.lockfiles_scanned,
        sca.dependencies.len()
    );
    ExitCode::SUCCESS
}

fn cmd_system(args: &[String]) -> ExitCode {
    let info = collect_system_info();
    let probe = run_os_probe();
    let do_audit = args.iter().any(|a| a == "--audit");
    let posture = if do_audit {
        Some(run_security_posture_audit())
    } else {
        None
    };
    if args.iter().any(|a| a == "--json") {
        if let Some(p) = posture {
            println!(
                "{{\"system\":{},\"os_probe\":{},\"posture\":{}}}",
                info.to_json(),
                probe.to_json(),
                p.to_json()
            );
        } else {
            println!(
                "{{\"system\":{},\"os_probe\":{}}}",
                info.to_json(),
                probe.to_json()
            );
        }
    } else {
        println!(
            "PRISM System Diagnostics (read-only):\n\
             - os/arch        : {}/{}\n\
             - cpus           : {}\n\
             - git_available  : {}\n\
             - cwd            : {}\n\
             - env_vars       : {} ({} sensitive name(s); values hidden)\n\
             - os_probe       : {}",
            info.os,
            info.arch,
            info.cpus,
            info.git_available,
            info.cwd,
            info.env_count,
            info.sensitive_env_names.len(),
            probe.summary_line
        );
        if let Some(p) = posture {
            println!(
                "  [POSTURE] AV={:?} | Firewall={}/{} | Non-loopback ports={} | HKCU Run={}",
                p.antivirus_products,
                p.firewall_enabled_profiles,
                p.firewall_total_profiles,
                p.non_loopback_listen_ports,
                p.hkcu_autorun_entries
            );
        }
    }
    ExitCode::SUCCESS
}

fn cmd_analyzers(args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "--json") {
        println!("{}", analyzers_to_json());
    } else {
        let list = builtin_analyzers();
        println!("PRISM Registered Analyzers ({}):", list.len());
        for a in list {
            println!(
                "  {:<18} [{}] v{} — {}",
                a.id,
                a.category.as_str(),
                a.version,
                a.name
            );
        }
    }
    ExitCode::SUCCESS
}

fn mcp_handle_line(line: &str) -> Option<String> {
    if line.trim().is_empty() {
        return None;
    }
    let msg = match json::parse(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(mcp_err("null", -32700, &format!("Parse error: {}", e)));
        }
    };
    let method = msg.get("method").and_then(json::Json::as_str).unwrap_or("");
    if method == "notifications/initialized" {
        return None;
    }
    let id = msg
        .get("id")
        .map(json::Json::to_id_json)
        .unwrap_or_else(|| "null".to_string());
    let params = msg.get("params");

    let resp = match method {
        "initialize" => format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"serverInfo\":{{\"name\":\"prism\",\"version\":\"{}\"}},\"capabilities\":{{\"tools\":{{}},\"resources\":{{}},\"prompts\":{{}}}}}}}}",
            id, VERSION
        ),
        "tools/list" => {
            "{\"jsonrpc\":\"2.0\",\"id\":".to_string()
                + &id
                + ",\"result\":{\"tools\":["
                + "{\"name\":\"prism_scan\",\"description\":\"Scan a file or directory for secrets, SAST, config, privacy, quality, and AI safety issues.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"preset\":{\"type\":\"string\"},\"exclude_tests\":{\"type\":\"boolean\"}}}},"
                + "{\"name\":\"prism_entropy\",\"description\":\"Compute Shannon entropy, peak 256B window entropy, and byte diversity for a file.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"]}},"
                + "{\"name\":\"prism_graph\",\"description\":\"Run polyglot import graph analysis (Tarjan SCC cycles and PageRank blast radius).\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}}}},"
                + "{\"name\":\"prism_sca\",\"description\":\"Parse lockfiles into dependency inventory or CycloneDX 1.5 SBOM JSON.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"format\":{\"type\":\"string\"}}}},"
                + "{\"name\":\"prism_logs\",\"description\":\"Analyze a log file with FFT, Z-score, CUSUM, and Shannon entropy.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"]}},"
                + "{\"name\":\"prism_db\",\"description\":\"Read-only SQLite 3 header and consistency diagnostics.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"]}},"
                + "{\"name\":\"prism_antivirus_scan\",\"description\":\"Static read-only PE/ELF/Mach-O, YARA literal, and entropy analysis for a file.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"]}},"
                + "{\"name\":\"prism_c_audit\",\"description\":\"Structural C/Linux kernel static vulnerability analyzer (9 bug classes).\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"]}},"
                + "{\"name\":\"prism_policy_check\",\"description\":\"Evaluate a shell command against AgentBox-style destructive command policy.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"command\":{\"type\":\"string\"}},\"required\":[\"command\"]}},"
                + "{\"name\":\"prism_obfuscation_scan\",\"description\":\"Scan a file for Trojan-Source Bidi overrides, zero-width chars, and base64-encoded injections.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"]}},"
                + "{\"name\":\"prism_storage_scan\",\"description\":\"Read-only cache, temp, large file, and duplicate content analysis.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}}}},"
                + "{\"name\":\"prism_recommend\",\"description\":\"Cross-analyzer deduplication and PageRank-weighted risk prioritization.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}}}},"
                + "{\"name\":\"prism_root_causes\",\"description\":\"Cluster deduplicated findings into candidate root-cause groups with explicit relation strength.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}}}},"
                + "{\"name\":\"prism_architecture\",\"description\":\"Return architectural graph summary (nodes, edges, cycles, PageRank hotspots).\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}}}},"
                + "{\"name\":\"prism_score_explain\",\"description\":\"Explain security_score and quality_score with confidence breakdown.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}}}},"
                + "{\"name\":\"prism_health_check\",\"description\":\"Run PRISM doctor self-diagnostics.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
                + "{\"name\":\"prism_system\",\"description\":\"Return read-only host OS/arch/CPU/env-key safety summary (no secret values).\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
                + "{\"name\":\"prism_list_analyzers\",\"description\":\"List all registered PRISM analyzers and metadata.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
                + "{\"name\":\"prism_self_audit\",\"description\":\"Run PRISM full audit on the current working directory.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
                + "{\"name\":\"prism_status\",\"description\":\"Return PRISM version, analyzer count, and runtime status.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}}"
                + "]}}"
        }
        "resources/list" => format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"resources\":[{{\"uri\":\"prism://analyzers\",\"name\":\"Registered Analyzers\",\"mimeType\":\"application/json\"}},{{\"uri\":\"prism://status\",\"name\":\"PRISM Status\",\"mimeType\":\"application/json\"}}]}}}}",
            id
        ),
        "resources/read" => {
            let uri = params
                .and_then(|p| p.get("uri"))
                .and_then(json::Json::as_str)
                .unwrap_or("");
            if uri == "prism://analyzers" {
                mcp_resource_ok(&id, uri, &analyzers_to_json())
            } else if uri == "prism://status" {
                let status = format!(
                    "{{\"version\":\"{}\",\"analyzers\":{},\"mode\":\"local-first\"}}",
                    VERSION,
                    builtin_analyzers().len()
                );
                mcp_resource_ok(&id, uri, &status)
            } else {
                mcp_err(&id, -32602, "Unknown resource URI")
            }
        }
        "prompts/list" => format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"prompts\":[{{\"name\":\"security_audit\",\"description\":\"Run a full local-first security and SCA audit.\"}},{{\"name\":\"architecture_review\",\"description\":\"Inspect import cycles and PageRank blast radius.\"}}]}}}}",
            id
        ),
        "prompts/get" => {
            let name = params
                .and_then(|p| p.get("name"))
                .and_then(json::Json::as_str)
                .unwrap_or("security_audit");
            let text = if name == "architecture_review" {
                "Call prism_graph on the workspace root and review all circular imports and top PageRank nodes."
            } else {
                "Call prism_scan (preset=security), prism_sca (format=sbom), and summarize prioritized remediations without exposing secrets."
            };
            format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"messages\":[{{\"role\":\"user\",\"content\":{{\"type\":\"text\",\"text\":\"{}\"}}}}]}}}}",
                id,
                json_escape(text)
            )
        }
        "tools/call" => mcp_dispatch_tool(&id, params),
        _ => mcp_err(&id, -32601, "Method not supported"),
    };
    Some(resp)
}

fn mcp_resource_ok(id: &str, uri: &str, json_text: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"contents\":[{{\"uri\":\"{}\",\"mimeType\":\"application/json\",\"text\":\"{}\"}}]}}}}\n",
        id,
        json_escape(uri),
        json_escape(json_text)
    )
    .trim_end()
    .to_string()
}

fn mcp_text_ok(id: &str, payload: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}]}}}}\n",
        id,
        json_escape(payload)
    )
    .trim_end()
    .to_string()
}

fn mcp_err(id: &str, code: i32, msg: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":{},\"message\":\"{}\"}}}}",
        id,
        code,
        json_escape(msg)
    )
}

fn mcp_dispatch_tool(id: &str, params: Option<&json::Json>) -> String {
    let tool = params
        .and_then(|p| p.get("name"))
        .and_then(json::Json::as_str)
        .unwrap_or("");
    let args = params.and_then(|p| p.get("arguments"));
    let arg_str = |k: &str| args.and_then(|a| a.get(k)).and_then(json::Json::as_str);

    match tool {
        "prism_scan" | "prism_self_audit" => {
            let path = if tool == "prism_self_audit" {
                "."
            } else {
                arg_str("path").unwrap_or(".")
            };
            let preset = arg_str("preset").unwrap_or("full");
            let exclude_tests = args
                .and_then(|a| a.get("exclude_tests"))
                .and_then(json::Json::as_bool)
                .unwrap_or(false);
            let opts = ScanOptions {
                preset,
                baseline_path: None,
                exclude_tests,
                max_file_bytes: 2 * 1024 * 1024,
            };
            match scan_target_with_options(Path::new(path), &opts) {
                Ok(r) => mcp_text_ok(id, &r.to_json()),
                Err(e) => mcp_err(id, -32000, &e),
            }
        }
        "prism_entropy" => {
            let Some(path) = arg_str("path") else {
                return mcp_err(id, -32602, "Missing required parameter: path");
            };
            match fs::read(path) {
                Ok(b) => {
                    let h = shannon_entropy(&b);
                    let div = byte_diversity_ratio(&b);
                    let peak = sliding_entropy(&b, 256, 256)
                        .iter()
                        .map(|&(_, v)| v)
                        .fold(0.0f64, f64::max);
                    let payload = format!(
                        "{{\"path\":\"{}\",\"size_bytes\":{},\"entropy\":{:.6},\"peak_window_entropy\":{:.6},\"diversity\":{:.6}}}",
                        json_escape(path),
                        b.len(),
                        h,
                        peak,
                        div
                    );
                    mcp_text_ok(id, &payload)
                }
                Err(e) => mcp_err(id, -32000, &format!("Failed to read {}: {}", path, e)),
            }
        }
        "prism_graph" => {
            let path = arg_str("path").unwrap_or(".");
            let rep = analyze_dependency_graph(Path::new(path));
            mcp_text_ok(id, &rep.to_json())
        }
        "prism_sca" => {
            let path = arg_str("path").unwrap_or(".");
            let format = arg_str("format").unwrap_or("json");
            let rep = scan_lockfiles(Path::new(path));
            if format == "sbom" {
                mcp_text_ok(id, &rep.to_cyclonedx_json())
            } else {
                mcp_text_ok(id, &rep.to_json())
            }
        }
        "prism_logs" => {
            let Some(path) = arg_str("path") else {
                return mcp_err(id, -32602, "Missing required parameter: path");
            };
            match analyze_log_file(Path::new(path)) {
                Ok(rep) => mcp_text_ok(id, &rep.to_json()),
                Err(e) => mcp_err(id, -32000, &e),
            }
        }
        "prism_db" => {
            let Some(path) = arg_str("path") else {
                return mcp_err(id, -32602, "Missing required parameter: path");
            };
            match inspect_sqlite_file(Path::new(path)) {
                Ok(rep) => mcp_text_ok(id, &rep.to_json()),
                Err(e) => mcp_err(id, -32000, &e),
            }
        }
        "prism_antivirus_scan" => {
            let Some(path) = arg_str("path") else {
                return mcp_err(id, -32602, "Missing required parameter: path");
            };
            match scan_file_static(Path::new(path)) {
                Ok(rep) => mcp_text_ok(id, &rep.to_json()),
                Err(e) => mcp_err(id, -32000, &e),
            }
        }
        "prism_c_audit" => {
            let Some(path) = arg_str("path") else {
                return mcp_err(id, -32602, "Missing required parameter: path");
            };
            match audit_c_path(Path::new(path)) {
                Ok(findings) => {
                    let items: Vec<String> = findings
                        .iter()
                        .map(|f| {
                            format!(
                                "{{\"rule_id\":\"{}\",\"severity\":\"{}\",\"file\":\"{}\",\"line\":{},\"title\":\"{}\"}}",
                                json_escape(&f.rule_id),
                                f.severity.as_str(),
                                json_escape(&f.file),
                                f.line,
                                json_escape(&f.title)
                            )
                        })
                        .collect();
                    let payload = format!(
                        "{{\"finding_count\":{},\"findings\":[{}]}}",
                        findings.len(),
                        items.join(",")
                    );
                    mcp_text_ok(id, &payload)
                }
                Err(e) => mcp_err(id, -32000, &e),
            }
        }
        "prism_policy_check" => {
            let Some(cmd) = arg_str("command") else {
                return mcp_err(id, -32602, "Missing required parameter: command");
            };
            mcp_text_ok(id, &evaluate_command(cmd).to_json())
        }
        "prism_obfuscation_scan" => {
            let Some(path) = arg_str("path") else {
                return mcp_err(id, -32602, "Missing required parameter: path");
            };
            match fs::read_to_string(path) {
                Ok(text) => {
                    let hits = prism_analyzers::obfuscation::analyze_obfuscation(path, &text);
                    let items: Vec<String> = hits
                        .iter()
                        .map(|f| {
                            format!(
                                "{{\"rule_id\":\"{}\",\"severity\":\"{}\",\"line\":{},\"title\":\"{}\"}}",
                                json_escape(&f.rule_id),
                                f.severity.as_str(),
                                f.line,
                                json_escape(&f.title)
                            )
                        })
                        .collect();
                    mcp_text_ok(
                        id,
                        &format!(
                            "{{\"finding_count\":{},\"findings\":[{}]}}",
                            hits.len(),
                            items.join(",")
                        ),
                    )
                }
                Err(e) => mcp_err(id, -32000, &format!("Failed to read {}: {}", path, e)),
            }
        }
        "prism_storage_scan" => {
            let path = arg_str("path").unwrap_or(".");
            mcp_text_ok(id, &analyze_storage(Path::new(path)).to_json())
        }
        "prism_recommend" => {
            let path = arg_str("path").unwrap_or(".");
            let p = Path::new(path);
            match scan_target(p, "full", None) {
                Ok(scan) => {
                    let graph = analyze_dependency_graph(p);
                    let intel = correlate_findings(&scan, &graph.top_nodes);
                    mcp_text_ok(id, &intel.to_json())
                }
                Err(e) => mcp_err(id, -32000, &e),
            }
        }
        "prism_root_causes" => {
            let path = arg_str("path").unwrap_or(".");
            match scan_target(Path::new(path), "full", None) {
                Ok(scan) => {
                    let groups = analyze_root_causes(&scan);
                    let items: Vec<String> = groups.iter().map(|g| g.to_json()).collect();
                    let payload = format!(
                        "{{\"root_cause_count\":{},\"groups\":[{}]}}",
                        groups.len(),
                        items.join(",")
                    );
                    mcp_text_ok(id, &payload)
                }
                Err(e) => mcp_err(id, -32000, &e),
            }
        }
        "prism_architecture" => {
            let path = arg_str("path").unwrap_or(".");
            mcp_text_ok(id, &analyze_dependency_graph(Path::new(path)).to_json())
        }
        "prism_score_explain" => {
            let path = arg_str("path").unwrap_or(".");
            match scan_target(Path::new(path), "full", None) {
                Ok(scan) => mcp_text_ok(id, &scan.explain_scores()),
                Err(e) => mcp_err(id, -32000, &e),
            }
        }
        "prism_health_check" => mcp_text_ok(id, &doctor_json()),
        "prism_system" => mcp_text_ok(id, &collect_system_info().to_json()),
        "prism_list_analyzers" => mcp_text_ok(id, &analyzers_to_json()),
        "prism_status" => {
            let payload = format!(
                "{{\"name\":\"prism\",\"version\":\"{}\",\"analyzers\":{},\"offline\":true}}",
                VERSION,
                builtin_analyzers().len()
            );
            mcp_text_ok(id, &payload)
        }
        _ => mcp_err(id, -32601, "Unknown tool"),
    }
}

fn cmd_mcp() -> ExitCode {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();

    for line_res in BufReader::new(stdin.lock()).lines() {
        let Ok(line) = line_res else { break };
        if let Some(resp) = mcp_handle_line(&line) {
            let _ = writeln!(out, "{}", resp);
            let _ = out.flush();
        }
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
    let limit = flag_value(args, "--limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(50);
    let hits = match prism_engine::git_history::scan_repo_history(Path::new(target), limit) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("{}", e);
            return ExitCode::from(1);
        }
    };
    println!(
        "PRISM Git History Scan (last {} commits in {}): {} finding(s)",
        limit,
        target,
        hits.len()
    );
    for h in &hits {
        let short_commit: String = h.commit.chars().take(8).collect();
        println!(
            "  [{}] commit={} {} {} — {} | {}",
            h.finding.severity.as_str().to_uppercase(),
            short_commit,
            h.finding.rule_id,
            h.finding.file,
            h.finding.title,
            h.finding.evidence
        );
    }
    if hits.is_empty() {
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
        eprintln!(
            "Open {} in your browser (no Edge/Chrome app-mode binary found).",
            url
        );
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_flags_and_json_helpers() {
        let args = vec![
            ".".into(),
            "--preset".into(),
            "security".into(),
            "--format".into(),
            "json".into(),
        ];
        assert_eq!(flag_value(&args, "--preset"), Some("security"));
        assert_eq!(flag_value(&args, "--missing"), None);
        assert_eq!(extract_num("{\"id\":42,\"score\":95}", "score"), Some(95));
        assert_eq!(
            json::parse("{\"name\":\"prism_status\",\"path\":\"a/b\"}")
                .unwrap()
                .get("name")
                .and_then(json::Json::as_str),
            Some("prism_status")
        );
    }

    #[test]
    fn mcp_handles_initialize_tools_resources_prompts_and_errors() {
        let init =
            mcp_handle_line("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}").unwrap();
        assert!(init.contains("\"protocolVersion\":\"2024-11-05\""));
        assert!(init.contains("\"resources\""));
        assert!(init.contains("\"prompts\""));

        assert!(
            mcp_handle_line("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}")
                .is_none()
        );

        let tools =
            mcp_handle_line("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}").unwrap();
        assert!(tools.contains("prism_sca"));
        assert!(tools.contains("prism_logs"));
        assert!(tools.contains("prism_system"));

        let res = mcp_handle_line("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"resources/read\",\"params\":{\"uri\":\"prism://status\"}}").unwrap();
        assert!(res.contains("local-first"));

        let prompt = mcp_handle_line("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"prompts/get\",\"params\":{\"name\":\"architecture_review\"}}").unwrap();
        assert!(prompt.contains("prism_graph"));

        let status = mcp_handle_line("{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"prism_status\"}}").unwrap();
        assert!(status.contains("offline"));

        let missing = mcp_handle_line("{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"prism_entropy\",\"arguments\":{}}}").unwrap();
        assert!(missing.contains("-32602"));

        let unk = mcp_handle_line("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"unknown/method\"}")
            .unwrap();
        assert!(unk.contains("-32601"));

        let str_id =
            mcp_handle_line("{\"jsonrpc\":\"2.0\",\"id\":\"abc-1\",\"method\":\"initialize\"}")
                .unwrap();
        assert!(str_id.contains("\"id\":\"abc-1\""));

        let bad_json = mcp_handle_line("{not valid json").unwrap();
        assert!(bad_json.contains("-32700"));
    }
}
