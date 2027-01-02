//! Read-only Pull Request diff scanner (`prism pr-review --base <ref>`).
//!
//! Runs `git diff --unified=0 <base>...HEAD`, scans only added lines with PRISM analyzers,
//! and outputs a concise Markdown summary suitable for PR comments (or JSON).

use prism_analyzers::analyze_file;
use prism_core::{json_escape, Category, Finding};
use std::collections::HashSet;
use std::path::Path;
use std::process::Command;

/// Parsed added line from a unified git diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddedLine {
    pub file: String,
    pub line: usize,
    pub text: String,
}

/// Parse `git diff --unified=0` output into added `(file, new_line, text)` records.
pub fn parse_added_lines(diff_output: &str) -> Vec<AddedLine> {
    let mut out = Vec::new();
    let mut cur_file: Option<String> = None;
    let mut cur_line: usize = 0;

    for raw in diff_output.lines() {
        if let Some(rest) = raw.strip_prefix("+++ b/") {
            cur_file = Some(rest.trim().to_string());
            continue;
        }
        if raw.starts_with("+++ /dev/null") {
            cur_file = None;
            continue;
        }
        if let Some(rest) = raw.strip_prefix("@@ ") {
            if let Some(plus_part) = rest.split_whitespace().find(|p| p.starts_with('+')) {
                let num_str = plus_part
                    .trim_start_matches('+')
                    .split(',')
                    .next()
                    .unwrap_or("1");
                cur_line = num_str.parse::<usize>().unwrap_or(1);
            }
            continue;
        }
        if let Some(added) = raw.strip_prefix('+') {
            if !raw.starts_with("+++") {
                if let Some(ref f) = cur_file {
                    out.push(AddedLine {
                        file: f.clone(),
                        line: cur_line,
                        text: added.to_string(),
                    });
                }
                cur_line = cur_line.saturating_add(1);
            }
        }
    }

    out
}

/// Scan added lines from `diff_output` using PRISM's analyzer suite.
pub fn scan_diff_text(diff_output: &str) -> Vec<Finding> {
    let cats: HashSet<Category> = [
        Category::Secrets,
        Category::Sast,
        Category::Config,
        Category::AiSafety,
    ]
    .into_iter()
    .collect();

    let mut findings = Vec::new();
    for item in parse_added_lines(diff_output) {
        let mut hits = analyze_file(&item.file, &item.text, &cats);
        for h in &mut hits {
            h.line = item.line;
        }
        findings.extend(hits);
    }
    findings
}

/// Run `git diff --unified=0 <base>...HEAD` read-only on `repo` and scan added lines.
pub fn review_repo_against(repo: &Path, base_ref: &str) -> Result<Vec<Finding>, String> {
    let range = format!("{}...HEAD", base_ref);
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["diff", "--unified=0", &range])
        .output()
        .map_err(|e| format!("failed to run git diff: {}", e))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!("git diff failed for {}: {}", range, err.trim()));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(scan_diff_text(&text))
}

/// Format PR review findings as Markdown.
pub fn format_markdown(base_ref: &str, findings: &[Finding]) -> String {
    let mut s = format!("### PRISM PR Review (vs `{}`)\n\n", base_ref);
    if findings.is_empty() {
        s.push_str("No security or config issues detected on added lines.\n");
        return s;
    }
    s.push_str(&format!(
        "Found **{}** issue(s) on added lines:\n\n| Severity | Rule | Location | Issue |\n|---|---|---|---|\n",
        findings.len()
    ));
    for f in findings {
        s.push_str(&format!(
            "| `{}` | `{}` | `{}:{}` | {} |\n",
            f.severity.as_str().to_uppercase(),
            f.rule_id,
            f.file,
            f.line,
            f.title
        ));
    }
    s
}

/// Format PR review findings as JSON.
pub fn format_json(base_ref: &str, findings: &[Finding]) -> String {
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
    format!(
        "{{\"base\":\"{}\",\"count\":{},\"findings\":[{}]}}",
        json_escape(base_ref),
        findings.len(),
        items.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_added_lines_and_flags_secret_only_on_added_line() {
        let diff = "\
diff --git a/app.py b/app.py
index 1111111..2222222 100644
--- a/app.py
+++ b/app.py
@@ -10,0 +11,2 @@
+safe_value = 42
+cursor.execute(f\"SELECT * FROM users WHERE id = {uid}\")
";
        let hits = scan_diff_text(diff);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, "PRISM-SAST-SQLI");
        assert_eq!(hits[0].file, "app.py");
        assert_eq!(hits[0].line, 12);
    }

    #[test]
    fn clean_diff_produces_markdown_pass() {
        let md = format_markdown("origin/main", &[]);
        assert!(md.contains("No security or config issues"));
    }
}
