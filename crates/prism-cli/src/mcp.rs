//! JSON-RPC 2.0 stdio MCP server.

use crate::*;

pub(crate) fn mcp_handle_line(line: &str) -> Option<String> {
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

pub(crate) fn cmd_mcp() -> ExitCode {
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
