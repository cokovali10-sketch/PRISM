//! Cross-platform read-only OS diagnostics adapters (Windows, Linux, macOS).
//!
//! Uses only documented, read-only OS utilities with graceful fallback when
//! restricted by permissions or unavailable in minimal containers.

use prism_core::json_escape;
use std::process::Command;

/// Snapshot of read-only OS service/process probe results.
#[derive(Debug, Clone)]
pub struct OsProbeReport {
    pub os: &'static str,
    pub probe_tool: &'static str,
    pub available: bool,
    pub summary_line: String,
    pub entry_count: usize,
}

impl OsProbeReport {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"os\":\"{}\",\"probe_tool\":\"{}\",\"available\":{},\"entry_count\":{},\"summary\":\"{}\"}}",
            self.os,
            self.probe_tool,
            self.available,
            self.entry_count,
            json_escape(&self.summary_line),
        )
    }
}

/// Run a safe, read-only process/service probe for the current operating system.
pub fn run_os_probe() -> OsProbeReport {
    #[cfg(target_os = "windows")]
    {
        probe_command("windows", "tasklist", &["/NH"])
    }
    #[cfg(target_os = "linux")]
    {
        probe_command("linux", "ps", &["-e", "--no-headers"])
    }
    #[cfg(target_os = "macos")]
    {
        probe_command("macos", "ps", &["-e"])
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        OsProbeReport {
            os: std::env::consts::OS,
            probe_tool: "none",
            available: false,
            summary_line: "No OS probe adapter for this platform".to_string(),
            entry_count: 0,
        }
    }
}

fn probe_command(os: &'static str, tool: &'static str, args: &[&str]) -> OsProbeReport {
    match Command::new(tool).args(args).output() {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            let lines = text.lines().filter(|l| !l.trim().is_empty()).count();
            OsProbeReport {
                os,
                probe_tool: tool,
                available: true,
                summary_line: format!("{} active entries reported by {}", lines, tool),
                entry_count: lines,
            }
        }
        Ok(out) => OsProbeReport {
            os,
            probe_tool: tool,
            available: false,
            summary_line: format!("{} exited with status {:?}", tool, out.status.code()),
            entry_count: 0,
        },
        Err(e) => OsProbeReport {
            os,
            probe_tool: tool,
            available: false,
            summary_line: format!("{} unavailable: {}", tool, e),
            entry_count: 0,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_probe_returns_structured_report_without_panicking() {
        let rep = run_os_probe();
        assert!(!rep.os.is_empty());
        assert!(rep.to_json().contains("\"probe_tool\""));
    }
}
