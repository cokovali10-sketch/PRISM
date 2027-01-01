//! Storage, intelligence, accuracy, doctor, benchmark, system, and suite CLI commands.

use crate::*;

pub(crate) fn cmd_suite(args: &[String]) -> ExitCode {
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

pub(crate) fn cmd_storage(args: &[String]) -> ExitCode {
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

pub(crate) fn cmd_root_causes(args: &[String]) -> ExitCode {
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

pub(crate) fn cmd_correlate(args: &[String]) -> ExitCode {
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

pub(crate) fn cmd_accuracy(args: &[String]) -> ExitCode {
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

pub(crate) fn doctor_json() -> String {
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

pub(crate) fn cmd_doctor(args: &[String]) -> ExitCode {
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

pub(crate) fn cmd_bench(args: &[String]) -> ExitCode {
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

    let as_json = args.iter().any(|a| a == "--json");
    let files = scan_res
        .as_ref()
        .map(|r| r.summary.files_scanned)
        .unwrap_or(0);
    let fps = if scan_ms > 0.0 {
        files as f64 / (scan_ms / 1000.0)
    } else {
        0.0
    };
    if as_json {
        println!(
            "{{\"target\":\"{}\",\"files_scanned\":{},\"scan_ms\":{:.2},\"files_per_sec\":{:.1},\"graph_ms\":{:.2},\"graph_nodes\":{},\"graph_edges\":{},\"sca_ms\":{:.2},\"lockfiles\":{},\"dependencies\":{}}}",
            json_escape(target),
            files,
            scan_ms,
            fps,
            graph_ms,
            g.files.len(),
            g.edge_count,
            sca_ms,
            sca.lockfiles_scanned,
            sca.dependencies.len()
        );
    } else {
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
    }
    ExitCode::SUCCESS
}

pub(crate) fn cmd_system(args: &[String]) -> ExitCode {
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

pub(crate) fn cmd_analyzers(args: &[String]) -> ExitCode {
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
