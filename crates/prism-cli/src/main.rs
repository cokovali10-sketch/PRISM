//! PRISM CLI — Universal local-first scanner with math/physics analysis, MCP server, and web UI.

mod audit;
mod completions;
mod fix_engine;
mod json;
mod mcp;
mod ops;
mod sarif_import;

use completions::cmd_completions;

pub(crate) use audit::*;
pub(crate) use mcp::*;
pub(crate) use ops::*;
use sarif_import::cmd_import_sarif;

pub(crate) use prism_analyzers::db::inspect_sqlite_file;
pub(crate) use prism_analyzers::eval::{evaluate_builtin_corpus, evaluate_per_rule};
pub(crate) use prism_analyzers::logs::analyze_log_file;
pub(crate) use prism_analyzers::sca::{load_advisories_file, match_advisories, scan_lockfiles};
pub(crate) use prism_analyzers::{analyzers_to_json, builtin_analyzers};
pub(crate) use prism_antivirus::engines::detect_external_engines;
pub(crate) use prism_antivirus::scan_file_static;
pub(crate) use prism_c_audit::audit_c_path;
pub(crate) use prism_core::{json_escape, Category};
pub(crate) use prism_engine::intelligence::{analyze_root_causes, correlate_findings};
pub(crate) use prism_engine::os_diag::{run_os_probe, run_security_posture_audit};
pub(crate) use prism_engine::policy::evaluate_command;
pub(crate) use prism_engine::sandbox::TestEnv;
pub(crate) use prism_engine::scanner::scan_files_parallel;
pub(crate) use prism_engine::storage::analyze_storage;
pub(crate) use prism_engine::system::collect_system_info;
pub(crate) use prism_engine::{
    save_baseline, scan_target, scan_target_with_options, PrismConfig, ScanOptions,
};
pub(crate) use prism_graph::analyze_dependency_graph;
pub(crate) use prism_math::{byte_diversity_ratio, shannon_entropy, sliding_entropy};
pub(crate) use prism_ui::serve_ui;
pub(crate) use std::collections::HashSet;
pub(crate) use std::env;
pub(crate) use std::fs;
pub(crate) use std::io::{BufRead, BufReader, Write};
pub(crate) use std::path::Path;
pub(crate) use std::process::{Command, ExitCode};

pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");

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
        "import-sarif" => cmd_import_sarif(&args[1..]),
        "pr-review" => cmd_pr_review(&args[1..]),
        "completions" => cmd_completions(&args[1..]),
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
    prism scan [path] [--preset quick|security|full] [--format text|json|sarif|md|html|vscode|gnu] [--baseline <file>] [--exclude-tests|--include-tests] [--index <file>] [--checkpoint <file>] [--resume] [--stream]\n\
    prism init [path] [--force] [--hooks]                 Create prism.toml, CI workflow, and optional pre-commit hook\n\
    prism fix [path] [--dry-run|--apply --backup] [--json] Preview or apply safe deterministic fixes\n\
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
    prism import-sarif <file.sarif> [--json]              Ingest SARIF 2.1.0 from clang-tidy/cppcheck/semgrep/trivy\n\
    prism pr-review [--base origin/main] [--json]         Scan only added lines in git diff (PR comment output)\n\
    prism completions <bash|zsh|fish|powershell>          Generate shell autocompletion script\n\
    prism mcp                                             Start stdio JSON-RPC 2.0 MCP server\n\
    prism ui [path] [--port 8788]                         Launch local Glassmorphism web UI\n\
    prism desktop [path] [--port 8788]                    Launch native chromeless desktop app window\n\
    prism version\n",
        VERSION
    );
}

fn cmd_pr_review(args: &[String]) -> ExitCode {
    let base = flag_value(args, "--base").unwrap_or("HEAD~1");
    let as_json = args.iter().any(|a| a == "--json");
    match prism_engine::pr_review::review_repo_against(Path::new("."), base) {
        Ok(findings) => {
            if as_json {
                println!("{}", prism_engine::pr_review::format_json(base, &findings));
            } else {
                print!(
                    "{}",
                    prism_engine::pr_review::format_markdown(base, &findings)
                );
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
        Err(e) => {
            eprintln!("{}", e);
            ExitCode::from(1)
        }
    }
}

fn cmd_init(args: &[String]) -> ExitCode {
    let target = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".");
    let force = args.iter().any(|a| a == "--force");
    let install_hooks = args.iter().any(|a| a == "--hooks");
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

    if install_hooks {
        let hooks_dir = root.join(".git").join("hooks");
        if hooks_dir.is_dir() {
            let hook_path = hooks_dir.join("pre-commit");
            let hook_body = "#!/usr/bin/env sh\n# PRISM pre-commit security gate (installed by `prism init --hooks`)\nif command -v prism >/dev/null 2>&1; then\n  prism scan . --preset security --format gnu\nelse\n  echo \"[prism] prism binary not on PATH; skipping pre-commit scan.\"\nfi\n";
            if !hook_path.exists() || force {
                if let Err(e) = fs::write(&hook_path, hook_body) {
                    eprintln!("failed to write pre-commit hook: {}", e);
                    return ExitCode::from(1);
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Ok(meta) = fs::metadata(&hook_path) {
                        let mut perms = meta.permissions();
                        perms.set_mode(0o755);
                        let _ = fs::set_permissions(&hook_path, perms);
                    }
                }
                created.push(hook_path.display().to_string());
            } else {
                println!(
                    "Skipped existing {} (pass --force to overwrite)",
                    hook_path.display()
                );
            }
        } else {
            eprintln!(
                "Warning: {} not found; initialize a git repo first to install pre-commit hook.",
                hooks_dir.display()
            );
        }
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
    let apply = args.iter().any(|a| a == "--apply");
    let backup = args.iter().any(|a| a == "--backup");
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let report = match scan_target(Path::new(target), "full", None) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("fix preview failed: {}", e);
            return ExitCode::from(1);
        }
    };

    if apply || dry_run {
        let edits = fix_engine::collect_patches(&report.findings);
        if apply && !dry_run {
            let before_count = report.findings.len();
            match fix_engine::apply_patches(Path::new(target), &edits, backup) {
                Ok(n) => {
                    let after_count = scan_target(Path::new(target), "full", None)
                        .map(|r| r.findings.len())
                        .unwrap_or(before_count);
                    println!(
                        "PRISM Fix Applied | target={} | applied={} | backup={} | verified_findings={} -> {}",
                        target, n, backup, before_count, after_count
                    );
                    return ExitCode::SUCCESS;
                }
                Err(e) => {
                    eprintln!("fix apply failed: {}", e);
                    return ExitCode::from(1);
                }
            }
        }
        println!(
            "PRISM Fix Dry-Run (no writes) | target={} | {} patch(es)",
            target,
            edits.len()
        );
        for e in &edits {
            println!(
                "  [{}] {}:{} `{}` -> `{}`",
                e.rule_id, e.file, e.line, e.before, e.after
            );
        }
        return ExitCode::SUCCESS;
    }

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
        "vscode" | "gnu" => {
            for f in &report.findings {
                println!(
                    "{}:{}:1: {}: [{}] {}",
                    f.file,
                    f.line.max(1),
                    f.severity.as_str(),
                    f.rule_id,
                    f.title
                );
            }
        }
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

pub(crate) fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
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
