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

/// Read-only host security posture snapshot (Windows SecurityCenter, Firewall, Ports, Autorun).
#[derive(Debug, Clone)]
pub struct SecurityPostureReport {
    pub os: &'static str,
    pub antivirus_products: Vec<String>,
    pub firewall_enabled_profiles: usize,
    pub firewall_total_profiles: usize,
    pub non_loopback_listen_ports: usize,
    pub hkcu_autorun_entries: usize,
}

impl SecurityPostureReport {
    pub fn to_json(&self) -> String {
        let avs: Vec<String> = self
            .antivirus_products
            .iter()
            .map(|a| format!("\"{}\"", json_escape(a)))
            .collect();
        format!(
            "{{\"os\":\"{}\",\"antivirus_products\":[{}],\"firewall_enabled_profiles\":{},\"firewall_total_profiles\":{},\"non_loopback_listen_ports\":{},\"hkcu_autorun_entries\":{}}}",
            self.os,
            avs.join(","),
            self.firewall_enabled_profiles,
            self.firewall_total_profiles,
            self.non_loopback_listen_ports,
            self.hkcu_autorun_entries,
        )
    }
}

/// Collect a read-only OS security posture audit without modifying any system setting.
pub fn run_security_posture_audit() -> SecurityPostureReport {
    #[cfg(target_os = "windows")]
    {
        let script = concat!(
            "$av = (Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | Select-Object -ExpandProperty displayName -Unique) -join ','; ",
            "$fw = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue); ",
            "$fwe = @($fw | Where-Object { $_.Enabled }).Count; ",
            "$ports = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -notin @('127.0.0.1','::1') } | Select-Object -ExpandProperty LocalPort -Unique).Count; ",
            "$run = (Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -ErrorAction SilentlyContinue); ",
            "$rc = if ($run) { @($run.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }).Count } else { 0 }; ",
            "Write-Output \"AV=$av\"; Write-Output \"FWE=$fwe\"; Write-Output \"FWT=$($fw.Count)\"; Write-Output \"PORTS=$ports\"; Write-Output \"RUN=$rc\""
        );
        let mut rep = SecurityPostureReport {
            os: "windows",
            antivirus_products: Vec::new(),
            firewall_enabled_profiles: 0,
            firewall_total_profiles: 0,
            non_loopback_listen_ports: 0,
            hkcu_autorun_entries: 0,
        };
        if let Ok(out) = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
        {
            if out.status.success() {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    if let Some(v) = line.strip_prefix("AV=") {
                        rep.antivirus_products = v
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToString::to_string)
                            .collect();
                    } else if let Some(v) = line.strip_prefix("FWE=") {
                        rep.firewall_enabled_profiles = v.trim().parse().unwrap_or(0);
                    } else if let Some(v) = line.strip_prefix("FWT=") {
                        rep.firewall_total_profiles = v.trim().parse().unwrap_or(0);
                    } else if let Some(v) = line.strip_prefix("PORTS=") {
                        rep.non_loopback_listen_ports = v.trim().parse().unwrap_or(0);
                    } else if let Some(v) = line.strip_prefix("RUN=") {
                        rep.hkcu_autorun_entries = v.trim().parse().unwrap_or(0);
                    }
                }
            }
        }
        rep
    }
    #[cfg(not(target_os = "windows"))]
    {
        SecurityPostureReport {
            os: std::env::consts::OS,
            antivirus_products: Vec::new(),
            firewall_enabled_profiles: 0,
            firewall_total_profiles: 0,
            non_loopback_listen_ports: 0,
            hkcu_autorun_entries: 0,
        }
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
