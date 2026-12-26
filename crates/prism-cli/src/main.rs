//! PRISM CLI — Universal local-first scanner for security, secrets, configs, privacy, quality, and AI safety.

use prism_engine::{save_baseline, scan_target};
use prism_ui::serve_ui;
use std::env;
use std::path::Path;
use std::process::ExitCode;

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
        "ui" => cmd_ui(&args[1..]),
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
    prism ui [path] [--port 8788]\n\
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
