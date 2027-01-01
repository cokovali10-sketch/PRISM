//! Security, AV, C-audit, SCA, DB, log, policy, and sandbox CLI commands.

use crate::*;

pub(crate) fn cmd_sca(args: &[String]) -> ExitCode {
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
    let builtin_hits = prism_analyzers::advisory_db::match_builtin_advisories(&rep);
    if adv_file.is_none() && !builtin_hits.is_empty() && format == "text" {
        println!(
            "Curated Offline Advisory Matches: {} (baseline snapshot, not a full NVD/OSV mirror)",
            builtin_hits.len()
        );
        for h in &builtin_hits {
            println!(
                "  [{}] {} — {}@{} ({})",
                h.severity.to_uppercase(),
                h.advisory_id,
                h.package,
                h.version,
                h.summary
            );
        }
    }

    let typo_hits = prism_analyzers::typosquat::detect_typosquats(&rep);
    if !typo_hits.is_empty() && format == "text" {
        println!(
            "Potential Typosquatting Warnings: {} (edit-distance=1 heuristic)",
            typo_hits.len()
        );
        for t in &typo_hits {
            println!(
                "  [WARN] [{}] {} looks like `{}` (distance={}, {})",
                t.ecosystem, t.package, t.looks_like, t.edit_distance, t.source_file
            );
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

pub(crate) fn cmd_logs(args: &[String]) -> ExitCode {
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

pub(crate) fn cmd_db(args: &[String]) -> ExitCode {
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

pub(crate) fn cmd_policy_check(args: &[String]) -> ExitCode {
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

pub(crate) fn cmd_test_env(args: &[String]) -> ExitCode {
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

pub(crate) fn cmd_c_audit(args: &[String]) -> ExitCode {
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

pub(crate) fn cmd_av(args: &[String]) -> ExitCode {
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
