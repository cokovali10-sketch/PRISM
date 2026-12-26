//! Read-only discovery of installed external antivirus/signature engines.
//!
//! Never executes untrusted files, never disables OS protection, and reports exact
//! availability honestly.

use prism_core::json_escape;
use std::path::Path;
use std::process::Command;

/// Explicit lifecycle state for external antivirus/signature engines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineExecState {
    EngineDetected,
    EngineAvailable,
    EngineExecuted,
    EngineCompleted,
    DetectionFound,
    NoDetection,
    ExecutionFailed,
    Unknown,
}

impl EngineExecState {
    pub fn as_str(self) -> &'static str {
        match self {
            EngineExecState::EngineDetected => "engine_detected",
            EngineExecState::EngineAvailable => "engine_available",
            EngineExecState::EngineExecuted => "engine_executed",
            EngineExecState::EngineCompleted => "engine_completed",
            EngineExecState::DetectionFound => "detection_found",
            EngineExecState::NoDetection => "no_detection",
            EngineExecState::ExecutionFailed => "execution_failed",
            EngineExecState::Unknown => "unknown",
        }
    }
}

/// Availability status for a single external engine binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineStatus {
    pub name: &'static str,
    pub binary: &'static str,
    pub available: bool,
    pub state: EngineExecState,
    pub version_hint: String,
}

impl EngineStatus {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"name\":\"{}\",\"binary\":\"{}\",\"available\":{},\"state\":\"{}\",\"version_hint\":\"{}\"}}",
            self.name,
            json_escape(self.binary),
            self.available,
            self.state.as_str(),
            json_escape(&self.version_hint),
        )
    }
}

/// Probe host for `clamscan`, `yara`, and Windows Defender (`MpCmdRun.exe`).
pub fn detect_external_engines() -> Vec<EngineStatus> {
    let mut out = vec![
        probe("ClamAV", "clamscan", &["--version"]),
        probe("YARA", "yara", &["--version"]),
    ];
    let defender_path = "C:\\Program Files\\Windows Defender\\MpCmdRun.exe";
    if cfg!(windows) && Path::new(defender_path).exists() {
        out.push(EngineStatus {
            name: "Microsoft Defender",
            binary: defender_path,
            available: true,
            state: EngineExecState::EngineDetected,
            version_hint: "present on host (not invoked during static scans)".to_string(),
        });
    } else {
        out.push(EngineStatus {
            name: "Microsoft Defender",
            binary: "MpCmdRun.exe",
            available: false,
            state: EngineExecState::Unknown,
            version_hint: "not detected".to_string(),
        });
    }
    out
}

/// Result of an explicit opt-in external engine execution (never uses a shell).
#[derive(Debug, Clone)]
pub struct ExternalScanResult {
    pub engine: &'static str,
    pub state: EngineExecState,
    pub exit_code: Option<i32>,
    pub output_excerpt: String,
    pub duration_ms: u128,
}

/// Safely execute `clamscan` or `yara` against `target` without shell interpolation.
/// Only runs when explicitly opted in by the caller.
pub fn run_external_engine(
    engine: &str,
    target: &Path,
    yara_rules: Option<&Path>,
) -> ExternalScanResult {
    let start = std::time::Instant::now();
    let mut cmd = match engine.to_ascii_lowercase().as_str() {
        "clamav" | "clamscan" => {
            let mut c = Command::new("clamscan");
            c.args(["--no-summary", "--stdout"]).arg(target);
            c
        }
        "yara" => {
            let Some(rules) = yara_rules else {
                return ExternalScanResult {
                    engine: "YARA",
                    state: EngineExecState::ExecutionFailed,
                    exit_code: None,
                    output_excerpt: "YARA execution requires a rules file path".to_string(),
                    duration_ms: 0,
                };
            };
            let mut c = Command::new("yara");
            c.arg(rules).arg(target);
            c
        }
        _ => {
            return ExternalScanResult {
                engine: "unknown",
                state: EngineExecState::Unknown,
                exit_code: None,
                output_excerpt: "Unsupported external engine requested".to_string(),
                duration_ms: 0,
            };
        }
    };

    let name = if engine.to_ascii_lowercase().starts_with("yara") {
        "YARA"
    } else {
        "ClamAV"
    };

    match cmd.output() {
        Ok(out) => {
            let code = out.status.code();
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let excerpt: String = combined.trim().chars().take(1024).collect();
            let state = match (name, code) {
                ("ClamAV", Some(0)) => EngineExecState::NoDetection,
                ("ClamAV", Some(1)) => EngineExecState::DetectionFound,
                ("YARA", Some(0)) if !excerpt.is_empty() => EngineExecState::DetectionFound,
                ("YARA", Some(0)) => EngineExecState::NoDetection,
                _ => EngineExecState::ExecutionFailed,
            };
            ExternalScanResult {
                engine: name,
                state,
                exit_code: code,
                output_excerpt: excerpt,
                duration_ms: start.elapsed().as_millis(),
            }
        }
        Err(e) => ExternalScanResult {
            engine: name,
            state: EngineExecState::ExecutionFailed,
            exit_code: None,
            output_excerpt: format!("engine unavailable: {}", e),
            duration_ms: start.elapsed().as_millis(),
        },
    }
}

fn probe(name: &'static str, bin: &'static str, args: &[&str]) -> EngineStatus {
    match Command::new(bin).args(args).output() {
        Ok(out) if out.status.success() => {
            let line = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .unwrap_or("available")
                .trim()
                .chars()
                .take(64)
                .collect::<String>();
            EngineStatus {
                name,
                binary: bin,
                available: true,
                state: EngineExecState::EngineAvailable,
                version_hint: line,
            }
        }
        _ => EngineStatus {
            name,
            binary: bin,
            available: false,
            state: EngineExecState::Unknown,
            version_hint: "not installed or not on PATH".to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_external_engines_without_panicking() {
        let engines = detect_external_engines();
        assert_eq!(engines.len(), 3);
        assert!(engines[0].to_json().contains("ClamAV"));
        let res = run_external_engine("yara", Path::new("."), None);
        assert_eq!(res.state, EngineExecState::ExecutionFailed);
    }
}
