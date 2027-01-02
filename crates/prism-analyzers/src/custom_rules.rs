//! Declarative user-defined `[[rules]]` DSL loaded from `prism.toml` (zero external deps).
//!
//! Example:
//! ```toml
//! [[rules]]
//! id = "ORG-INTERNAL-URL"
//! pattern = "internal.corp.local"
//! severity = "high"
//! glob = "*.rs,*.py,*.yml"
//! message = "Do not hardcode internal corporate endpoints"
//! ```

use prism_core::{fingerprint, Category, Confidence, Finding, Severity};

/// A single declarative rule parsed from `prism.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomRule {
    pub id: String,
    pub pattern: String,
    pub severity: Severity,
    /// Comma-separated suffix globs (e.g. `"*.rs,*.py"`). Empty means match all files.
    pub globs: Vec<String>,
    pub message: String,
}

impl CustomRule {
    fn matches_path(&self, rel_path: &str) -> bool {
        if self.globs.is_empty() {
            return true;
        }
        let lower = rel_path.to_ascii_lowercase();
        self.globs.iter().any(|g| {
            let pat = g.trim().to_ascii_lowercase();
            if pat == "*" || pat.is_empty() {
                true
            } else if let Some(ext) = pat.strip_prefix('*') {
                lower.ends_with(ext)
            } else {
                lower.ends_with(&pat)
            }
        })
    }
}

/// Parse `[[rules]]` blocks from `prism.toml` content.
pub fn parse_custom_rules(toml: &str) -> Vec<CustomRule> {
    let mut rules = Vec::new();
    let mut in_rule = false;
    let mut id = String::new();
    let mut pattern = String::new();
    let mut severity = Severity::Medium;
    let mut globs = Vec::new();
    let mut message = String::new();

    let flush = |out: &mut Vec<CustomRule>,
                 id: &mut String,
                 pattern: &mut String,
                 severity: &mut Severity,
                 globs: &mut Vec<String>,
                 message: &mut String| {
        if !id.is_empty() && !pattern.is_empty() {
            out.push(CustomRule {
                id: std::mem::take(id),
                pattern: std::mem::take(pattern),
                severity: *severity,
                globs: std::mem::take(globs),
                message: if message.is_empty() {
                    "Matched custom rule".to_string()
                } else {
                    std::mem::take(message)
                },
            });
        } else {
            id.clear();
            pattern.clear();
            globs.clear();
            message.clear();
        }
        *severity = Severity::Medium;
    };

    for raw in toml.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "[[rules]]" {
            if in_rule {
                flush(
                    &mut rules,
                    &mut id,
                    &mut pattern,
                    &mut severity,
                    &mut globs,
                    &mut message,
                );
            }
            in_rule = true;
            continue;
        }
        if trimmed.starts_with('[') {
            if in_rule {
                flush(
                    &mut rules,
                    &mut id,
                    &mut pattern,
                    &mut severity,
                    &mut globs,
                    &mut message,
                );
                in_rule = false;
            }
            continue;
        }
        if !in_rule {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
            match key.as_str() {
                "id" => id = val,
                "pattern" => pattern = val,
                "message" => message = val,
                "glob" | "globs" => {
                    globs = val
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                }
                "severity" => {
                    severity = match val.to_ascii_lowercase().as_str() {
                        "critical" => Severity::Critical,
                        "high" => Severity::High,
                        "low" => Severity::Low,
                        "info" => Severity::Info,
                        _ => Severity::Medium,
                    };
                }
                _ => {}
            }
        }
    }
    if in_rule {
        flush(
            &mut rules,
            &mut id,
            &mut pattern,
            &mut severity,
            &mut globs,
            &mut message,
        );
    }
    rules
}

/// Evaluate parsed `custom rules` against a single file.
pub fn evaluate_custom_rules(rel_path: &str, content: &str, rules: &[CustomRule]) -> Vec<Finding> {
    let mut out = Vec::new();
    let active: Vec<&CustomRule> = rules.iter().filter(|r| r.matches_path(rel_path)).collect();
    if active.is_empty() {
        return out;
    }
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.contains("prism-ignore:") || trimmed.starts_with('#') {
            continue;
        }
        for r in &active {
            if trimmed.contains(&r.pattern) {
                let preview: String = trimmed.chars().take(80).collect();
                out.push(Finding {
                    fingerprint: fingerprint(&r.id, rel_path, idx + 1, &preview),
                    rule_id: r.id.clone(),
                    category: Category::Config,
                    severity: r.severity,
                    confidence: Confidence::High,
                    title: r.message.clone(),
                    file: rel_path.to_string(),
                    line: idx + 1,
                    evidence: preview,
                    remediation:
                        "Review or suppress with `prism-ignore: <RULE-ID>` if intentional."
                            .to_string(),
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_evaluates_custom_rules_with_glob_filter() {
        let toml = r#"
preset = "full"

[[rules]]
id = "ORG-NO-CORP-URL"
pattern = "internal.corp.local"
severity = "high"
glob = "*.py,*.yml"
message = "Hardcoded internal URL"
"#;
        let rules = parse_custom_rules(toml);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].severity, Severity::High);

        let hits = evaluate_custom_rules(
            "app.py",
            "url = 'https://internal.corp.local/api'\n",
            &rules,
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, "ORG-NO-CORP-URL");

        // Non-matching glob produces zero findings.
        assert!(evaluate_custom_rules("README.md", "internal.corp.local", &rules).is_empty());
    }
}
