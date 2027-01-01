//! Zero-dependency SARIF 2.1.0 importer for ingesting results from external tools
//! (`clang-tidy`, `cppcheck`, `semgrep`, `trivy`, `gitleaks`, CodeQL, or PRISM itself).

use crate::json::{self, Json};
use prism_core::json_escape;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedFinding {
    pub tool: String,
    pub rule_id: String,
    pub severity: &'static str,
    pub file: String,
    pub line: usize,
    pub message: String,
}

/// Parse a SARIF 2.1.0 JSON string into normalized findings.
pub fn parse_sarif(input: &str) -> Result<Vec<ImportedFinding>, String> {
    let root = json::parse(input).map_err(|e| format!("invalid SARIF JSON: {}", e))?;
    let Some(Json::Array(runs)) = root.get("runs") else {
        return Err("missing top-level `runs` array in SARIF document".to_string());
    };

    let mut out = Vec::new();
    for run in runs {
        let tool = run
            .get("tool")
            .and_then(|t| t.get("driver"))
            .and_then(|d| d.get("name"))
            .and_then(Json::as_str)
            .unwrap_or("unknown")
            .to_string();

        let Some(Json::Array(results)) = run.get("results") else {
            continue;
        };

        for res in results {
            let rule_id = res
                .get("ruleId")
                .and_then(Json::as_str)
                .unwrap_or("UNKNOWN")
                .to_string();
            let level = res.get("level").and_then(Json::as_str).unwrap_or("warning");
            let severity = match level.to_ascii_lowercase().as_str() {
                "error" => "high",
                "warning" => "medium",
                "note" => "info",
                _ => "low",
            };
            let message = res
                .get("message")
                .and_then(|m| m.get("text"))
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_string();

            let (file, line) = res
                .get("locations")
                .and_then(|l| match l {
                    Json::Array(arr) => arr.first(),
                    _ => None,
                })
                .and_then(|loc| loc.get("physicalLocation"))
                .map(|phys| {
                    let uri = phys
                        .get("artifactLocation")
                        .and_then(|a| a.get("uri"))
                        .and_then(Json::as_str)
                        .unwrap_or("unknown")
                        .to_string();
                    let ln = phys
                        .get("region")
                        .and_then(|r| r.get("startLine"))
                        .and_then(|v| match v {
                            Json::Number(n) if *n >= 1.0 => Some(*n as usize),
                            _ => None,
                        })
                        .unwrap_or(1);
                    (uri, ln)
                })
                .unwrap_or_else(|| ("unknown".to_string(), 1));

            out.push(ImportedFinding {
                tool: tool.clone(),
                rule_id,
                severity,
                file,
                line,
                message,
            });
        }
    }

    Ok(out)
}

pub(crate) fn cmd_import_sarif(args: &[String]) -> ExitCode {
    let Some(path_arg) = args.first().filter(|s| !s.starts_with("--")) else {
        eprintln!("Usage: prism import-sarif <file.sarif> [--json]");
        return ExitCode::from(2);
    };
    let as_json = args.iter().any(|a| a == "--json");
    let raw = match fs::read_to_string(Path::new(path_arg)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to read {}: {}", path_arg, e);
            return ExitCode::from(1);
        }
    };
    let findings = match parse_sarif(&raw) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{}", e);
            return ExitCode::from(1);
        }
    };

    if as_json {
        let items: Vec<String> = findings
            .iter()
            .map(|f| {
                format!(
                    "{{\"tool\":\"{}\",\"rule_id\":\"{}\",\"severity\":\"{}\",\"file\":\"{}\",\"line\":{},\"message\":\"{}\"}}",
                    json_escape(&f.tool),
                    json_escape(&f.rule_id),
                    f.severity,
                    json_escape(&f.file),
                    f.line,
                    json_escape(&f.message)
                )
            })
            .collect();
        println!(
            "{{\"source\":\"{}\",\"count\":{},\"findings\":[{}]}}",
            json_escape(path_arg),
            findings.len(),
            items.join(",")
        );
    } else {
        println!(
            "PRISM SARIF Import | source={} | findings={}",
            path_arg,
            findings.len()
        );
        for f in &findings {
            println!(
                "  [{}] ({}) {} {}:{} — {}",
                f.severity.to_ascii_uppercase(),
                f.tool,
                f.rule_id,
                f.file,
                f.line,
                f.message
            );
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_external_sarif_2_1_0_document() {
        let sample = r#"{
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "semgrep" } },
                "results": [{
                    "ruleId": "python.lang.security.audit.exec",
                    "level": "error",
                    "message": { "text": "Avoid exec on untrusted input" },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "app/runner.py" },
                            "region": { "startLine": 42 }
                        }
                    }]
                }]
            }]
        }"#;
        let hits = parse_sarif(sample).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].tool, "semgrep");
        assert_eq!(hits[0].severity, "high");
        assert_eq!(hits[0].file, "app/runner.py");
        assert_eq!(hits[0].line, 42);
    }

    #[test]
    fn rejects_invalid_sarif_missing_runs() {
        assert!(parse_sarif("{}").is_err());
        assert!(parse_sarif("not-json").is_err());
    }
}
