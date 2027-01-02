//! Safe deterministic remediation patcher for `prism fix --dry-run / --apply --backup`.
//!
//! Only applies explicitly conservative, reversible replacements and creates `<file>.prism-backup`
//! when `--backup` is passed.

use prism_core::Finding;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Exact deterministic replacement proposed for a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchEdit {
    pub file: String,
    pub line: usize,
    pub rule_id: String,
    pub before: &'static str,
    pub after: &'static str,
}

/// Return a deterministic replacement pair for rules that can be safely patched.
pub fn patch_for_rule(rule_id: &str) -> Option<(&'static str, &'static str)> {
    match rule_id {
        "PRISM-DB-NO-TLS" => Some(("sslmode=disable", "sslmode=require")),
        "PRISM-DB-MONGO-NOTLS" => Some(("tls=false", "tls=true")),
        "PRISM-SAST-TLS" => Some(("verify=False", "verify=True")),
        "PRISM-CFG-DEBUG" => Some(("debug=True", "debug=False")),
        _ => None,
    }
}

/// Collect safe deterministic edits for a list of findings.
pub fn collect_patches(findings: &[Finding]) -> Vec<PatchEdit> {
    findings
        .iter()
        .filter_map(|f| {
            let (before, after) = patch_for_rule(&f.rule_id)?;
            Some(PatchEdit {
                file: f.file.clone(),
                line: f.line,
                rule_id: f.rule_id.clone(),
                before,
                after,
            })
        })
        .collect()
}

/// Apply collected edits under `root`, optionally saving `<file>.prism-backup` before writing.
pub fn apply_patches(root: &Path, edits: &[PatchEdit], backup: bool) -> Result<usize, String> {
    let mut by_file: BTreeMap<&str, Vec<&PatchEdit>> = BTreeMap::new();
    for e in edits {
        by_file.entry(e.file.as_str()).or_default().push(e);
    }

    let mut applied = 0usize;
    for (rel, file_edits) in by_file {
        let full = root.join(rel);
        let original =
            fs::read_to_string(&full).map_err(|err| format!("read {}: {}", full.display(), err))?;
        let mut lines: Vec<String> = original.lines().map(ToString::to_string).collect();
        let mut changed = false;

        for e in file_edits {
            if e.line == 0 || e.line > lines.len() {
                continue;
            }
            let idx = e.line - 1;
            if lines[idx].contains(e.before) {
                lines[idx] = lines[idx].replacen(e.before, e.after, 1);
                applied += 1;
                changed = true;
            }
        }

        if changed {
            if backup {
                let bak = full.with_file_name(format!(
                    "{}.prism-backup",
                    full.file_name().and_then(|n| n.to_str()).unwrap_or("file")
                ));
                fs::write(&bak, &original)
                    .map_err(|err| format!("write backup {}: {}", bak.display(), err))?;
            }
            let mut next = lines.join("\n");
            if original.ends_with('\n') {
                next.push('\n');
            }
            fs::write(&full, next).map_err(|err| format!("write {}: {}", full.display(), err))?;
        }
    }
    Ok(applied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prism_core::{Category, Confidence, Severity};

    #[test]
    fn applies_safe_patch_and_writes_backup() {
        let dir =
            std::env::temp_dir().join(format!("prism_fix_test_{}", prism_core::now_unix_ms()));
        let _ = fs::create_dir_all(&dir);
        let cfg = dir.join("app.ini");
        fs::write(
            &cfg,
            "url=postgres://u:p@db/app?sslmode=disable\ndebug=True\n",
        )
        .unwrap();

        let findings = vec![
            Finding {
                fingerprint: "1".into(),
                rule_id: "PRISM-DB-NO-TLS".into(),
                category: Category::Config,
                severity: Severity::High,
                confidence: Confidence::High,
                title: "no tls".into(),
                file: "app.ini".into(),
                line: 1,
                evidence: "sslmode=disable".into(),
                remediation: "enable".into(),
            },
            Finding {
                fingerprint: "2".into(),
                rule_id: "PRISM-CFG-DEBUG".into(),
                category: Category::Config,
                severity: Severity::Medium,
                confidence: Confidence::Medium,
                title: "debug".into(),
                file: "app.ini".into(),
                line: 2,
                evidence: "debug=True".into(),
                remediation: "disable".into(),
            },
        ];

        let edits = collect_patches(&findings);
        assert_eq!(edits.len(), 2);
        let count = apply_patches(&dir, &edits, true).unwrap();
        assert_eq!(count, 2);

        let updated = fs::read_to_string(&cfg).unwrap();
        assert!(updated.contains("sslmode=require"));
        assert!(updated.contains("debug=False"));

        let bak = fs::read_to_string(dir.join("app.ini.prism-backup")).unwrap();
        assert!(bak.contains("sslmode=disable"));
        assert!(bak.contains("debug=True"));

        let _ = fs::remove_dir_all(&dir);
    }
}
