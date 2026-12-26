//! Read-only discovery of installed external antivirus/signature engines.
//!
//! Never executes untrusted files, never disables OS protection, and reports exact
//! availability honestly.

use prism_core::json_escape;
use std::path::Path;
use std::process::Command;

/// Availability status for a single external engine binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineStatus {
    pub name: &'static str,
    pub binary: &'static str,
    pub available: bool,
    pub version_hint: String,
}

impl EngineStatus {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"name\":\"{}\",\"binary\":\"{}\",\"available\":{},\"version_hint\":\"{}\"}}",
            self.name,
            json_escape(self.binary),
            self.available,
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
            version_hint: "present on host".to_string(),
        });
    } else {
        out.push(EngineStatus {
            name: "Microsoft Defender",
            binary: "MpCmdRun.exe",
            available: false,
            version_hint: "not detected".to_string(),
        });
    }
    out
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
                version_hint: line,
            }
        }
        _ => EngineStatus {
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
    fn probes_external_engines_without_panicking() {
        let engines = detect_external_engines();
        assert_eq!(engines.len(), 3);
        assert!(engines[0].to_json().contains("ClamAV"));
    }
}
