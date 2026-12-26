//! Read-only discovery & safe opt-in execution of external C/security analyzers
//! (`cppcheck`, `clang-tidy`, `semgrep`). Never uses shell string interpolation.

use std::path::Path;
use std::process::Command;
use std::time::Instant;

/// Status of an external C/security analyzer on the current host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CToolStatus {
    pub name: &'static str,
    pub binary: &'static str,
    pub available: bool,
    pub version_hint: String,
}

/// Probe availability of `cppcheck`, `clang-tidy`, and `semgrep`.
pub fn detect_c_tools() -> Vec<CToolStatus> {
    vec![
        probe_tool("Cppcheck", "cppcheck", &["--version"]),
        probe_tool("Clang-Tidy", "clang-tidy", &["--version"]),
        probe_tool("Semgrep", "semgrep", &["--version"]),
    ]
}

/// Result of an opt-in external tool invocation.
#[derive(Debug, Clone)]
pub struct CToolRunResult {
    pub tool: &'static str,
    pub executed: bool,
    pub exit_code: Option<i32>,
    pub output_excerpt: String,
    pub duration_ms: u128,
}

/// Safely run `cppcheck` or `semgrep` against `target` without shell interpolation.
pub fn run_c_tool(tool: &str, target: &Path) -> CToolRunResult {
    let start = Instant::now();
    let (label, mut cmd) = match tool.to_ascii_lowercase().as_str() {
        "cppcheck" => {
            let mut c = Command::new("cppcheck");
            c.args(["--enable=warning,style,portability", "--quiet"])
                .arg(target);
            ("Cppcheck", c)
        }
        "semgrep" => {
            let mut c = Command::new("semgrep");
            c.args(["--config=auto", "--quiet"]).arg(target);
            ("Semgrep", c)
        }
        "clang-tidy" => {
            let mut c = Command::new("clang-tidy");
            c.arg(target);
            ("Clang-Tidy", c)
        }
        _ => {
            return CToolRunResult {
                tool: "unknown",
                executed: false,
                exit_code: None,
                output_excerpt: "Unsupported external tool (use cppcheck, clang-tidy, or semgrep)"
                    .to_string(),
                duration_ms: 0,
            };
        }
    };

    match cmd.output() {
        Ok(out) => {
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let excerpt: String = combined.trim().chars().take(2048).collect();
            CToolRunResult {
                tool: label,
                executed: true,
                exit_code: out.status.code(),
                output_excerpt: excerpt,
                duration_ms: start.elapsed().as_millis(),
            }
        }
        Err(e) => CToolRunResult {
            tool: label,
            executed: false,
            exit_code: None,
            output_excerpt: format!("tool unavailable: {}", e),
            duration_ms: start.elapsed().as_millis(),
        },
    }
}

fn probe_tool(name: &'static str, bin: &'static str, args: &[&str]) -> CToolStatus {
    match Command::new(bin).args(args).output() {
        Ok(out) if out.status.success() => {
            let line = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .unwrap_or("available")
                .trim()
                .chars()
                .take(64)
                .collect();
            CToolStatus {
                name,
                binary: bin,
                available: true,
                version_hint: line,
            }
        }
        _ => CToolStatus {
            name,
            binary: bin,
            available: false,
            version_hint: "not installed or not on PATH".to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_c_tools_and_rejects_unknown_tool() {
        let tools = detect_c_tools();
        assert_eq!(tools.len(), 3);
        let bad = run_c_tool("nonexistent", Path::new("."));
        assert!(!bad.executed);
    }
}
