//! Read-only Git history diff scanner for secrets deleted in HEAD but still present in commits.
//!
//! Zero external dependencies; invokes `git log -n <limit> -p` only when called and
//! parses unified diff lines (`commit `, `+++ b/`, `+`) while keeping findings redacted.

use prism_analyzers::analyze_file;
use prism_core::{Category, Finding};
use std::collections::HashSet;
use std::path::Path;
use std::process::Command;

/// A secret finding tied to the historical commit that introduced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryFinding {
    pub commit: String,
    pub finding: Finding,
}

/// Scan unified diff output of `git log -p` (read-only helper, testable offline).
pub fn scan_git_patch_text(patch: &str) -> Vec<HistoryFinding> {
    let sec_cats: HashSet<Category> = [Category::Secrets].into_iter().collect();
    let mut commit = String::from("unknown");
    let mut file = String::from("unknown");
    let mut seen: HashSet<(String, String, String)> = HashSet::new();
    let mut out = Vec::new();

    for line in patch.lines() {
        if let Some(rest) = line.strip_prefix("commit ") {
            commit = rest
                .split_whitespace()
                .next()
                .unwrap_or("unknown")
                .to_string();
        } else if let Some(rest) = line.strip_prefix("+++ b/") {
            file = rest.trim().to_string();
        } else if line.starts_with('+') && !line.starts_with("+++") {
            let added = &line[1..];
            for f in analyze_file(&file, added, &sec_cats) {
                let key = (commit.clone(), f.rule_id.clone(), f.file.clone());
                if seen.insert(key) {
                    out.push(HistoryFinding {
                        commit: commit.clone(),
                        finding: f,
                    });
                }
            }
        }
    }
    out
}

/// Run read-only `git log -n <limit> -p` on `repo` and scan added lines for secrets.
pub fn scan_repo_history(repo: &Path, limit: usize) -> Result<Vec<HistoryFinding>, String> {
    let output = Command::new("git")
        .args([
            "-C",
            &repo.display().to_string(),
            "log",
            "-n",
            &limit.clamp(1, 500).to_string(),
            "-p",
            "--no-color",
        ])
        .output()
        .map_err(|e| format!("failed to run git log: {}", e))?;
    if !output.status.success() {
        return Err(format!(
            "git log failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(scan_git_patch_text(&text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_secret_added_in_historical_commit_patch() {
        let patch = "\
commit deadbeef12345678\n\
+++ b/config.env\n\
+AWS_KEY=AKIA9B8C7D6E5F4A3B2C\n\
-AWS_KEY=old\n\
";
        let hits = scan_git_patch_text(patch);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].commit, "deadbeef12345678");
        assert_eq!(hits[0].finding.file, "config.env");
        assert!(hits[0].finding.evidence.contains("AKIA***"));
    }
}
