//! Read-only cross-platform system diagnostics (no secret values exposed).

use prism_core::json_escape;
use std::env;
use std::process::Command;

/// Snapshot of local runtime environment metadata.
#[derive(Debug, Clone)]
pub struct SystemInfo {
    pub os: &'static str,
    pub arch: &'static str,
    pub cpus: usize,
    pub cwd: String,
    pub git_available: bool,
    pub env_count: usize,
    pub sensitive_env_names: Vec<String>,
}

/// Collect read-only host diagnostics. Only variable **names** are stored.
pub fn collect_system_info() -> SystemInfo {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let cwd = env::current_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let git_available = Command::new("git")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    let mut env_count = 0usize;
    let mut sensitive_env_names = Vec::new();
    for (k, _) in env::vars() {
        env_count += 1;
        let kl = k.to_ascii_lowercase();
        if ["key", "secret", "token", "password", "pass", "auth", "cred"]
            .iter()
            .any(|m| kl.contains(m))
        {
            sensitive_env_names.push(k);
        }
    }
    sensitive_env_names.sort();

    SystemInfo {
        os: env::consts::OS,
        arch: env::consts::ARCH,
        cpus,
        cwd,
        git_available,
        env_count,
        sensitive_env_names,
    }
}

impl SystemInfo {
    pub fn to_json(&self) -> String {
        let sens: Vec<String> = self
            .sensitive_env_names
            .iter()
            .map(|s| format!("\"{}\"", json_escape(s)))
            .collect();
        format!(
            "{{\"os\":\"{}\",\"arch\":\"{}\",\"cpus\":{},\"cwd\":\"{}\",\"git_available\":{},\"env_count\":{},\"sensitive_env_names\":[{}]}}",
            self.os,
            self.arch,
            self.cpus,
            json_escape(&self.cwd),
            self.git_available,
            self.env_count,
            sens.join(","),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_system_info_without_crashing() {
        let info = collect_system_info();
        assert!(!info.os.is_empty());
        assert!(info.cpus >= 1);
        assert!(info.to_json().contains("\"os\""));
    }
}
