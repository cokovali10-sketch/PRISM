//! Curated offline vulnerability advisory snapshot (zero network, pure Rust `std`).
//!
//! Note: This is a compact offline baseline snapshot of well-known high-impact CVEs —
//! NOT a full mirror of NVD or OSV. Always combine with `--advisories <file>` for
//! organization-specific or up-to-date vulnerability feeds.

use crate::sca::{match_advisories, Advisory, AdvisoryMatch, ScaReport};

/// Return the built-in curated offline advisory snapshot.
pub fn builtin_advisories() -> Vec<Advisory> {
    let entries: &[(&str, &str, &str, &str, &str, &str)] = &[
        (
            "CVE-2021-44228",
            "maven",
            "log4j-core",
            "2.14.1",
            "critical",
            "Log4Shell remote code execution in Apache Log4j2",
        ),
        (
            "CVE-2021-23337",
            "npm",
            "lodash",
            "4.17.20",
            "high",
            "Command injection via template() in lodash < 4.17.21",
        ),
        (
            "CVE-2023-32681",
            "pypi",
            "requests",
            "2.25.0",
            "medium",
            "Unintended leak of Proxy-Authorization header on redirect",
        ),
        (
            "CVE-2022-24765",
            "pypi",
            "urllib3",
            "1.26.4",
            "medium",
            "Legacy urllib3 security baseline (upgrade to latest 2.x)",
        ),
        (
            "CVE-2023-45857",
            "npm",
            "axios",
            "1.5.1",
            "medium",
            "XSRF-TOKEN cookie exposure in axios < 1.6.0",
        ),
        (
            "CVE-2022-3786",
            "cargo",
            "openssl-sys",
            "0.9.75",
            "high",
            "OpenSSL X.509 punycode buffer overrun baseline",
        ),
        (
            "CVE-2024-21626",
            "golang",
            "github.com/opencontainers/runc",
            "1.1.11",
            "high",
            "runc container breakout via leaked file descriptor",
        ),
    ];
    entries
        .iter()
        .map(|&(id, eco, pkg, ver, sev, summary)| Advisory {
            id: id.to_string(),
            ecosystem: eco.to_string(),
            package: pkg.to_string(),
            affected_version: ver.to_string(),
            severity: sev.to_string(),
            summary: summary.to_string(),
        })
        .collect()
}

/// Match an [`ScaReport`] against the built-in curated offline advisory snapshot.
pub fn match_builtin_advisories(report: &ScaReport) -> Vec<AdvisoryMatch> {
    match_advisories(report, &builtin_advisories())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sca::Dependency;

    #[test]
    fn matches_known_curated_offline_cve() {
        let rep = ScaReport {
            lockfiles_scanned: 1,
            dependencies: vec![Dependency {
                ecosystem: "npm".to_string(),
                name: "lodash".to_string(),
                version: "4.17.20".to_string(),
                source_file: "package-lock.json".to_string(),
            }],
        };
        let hits = match_builtin_advisories(&rep);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].advisory_id, "CVE-2021-23337");
    }
}
