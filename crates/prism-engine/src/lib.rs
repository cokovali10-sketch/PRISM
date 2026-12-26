//! Directory scanning engine, preset resolution, `.prismignore`, and baseline filtering.

use prism_analyzers::analyze_file;
use prism_core::{Category, Finding, ScanReport};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::Instant;

const DEFAULT_SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".prism-cache",
];

/// Resolve a preset name (`quick`, `security`, `full`) into enabled [`Category`] sets.
pub fn preset_categories(preset: &str) -> HashSet<Category> {
    match preset.trim().to_ascii_lowercase().as_str() {
        "quick" => [Category::Secrets, Category::Config].into_iter().collect(),
        "security" => [
            Category::Secrets,
            Category::Sast,
            Category::Config,
            Category::Privacy,
            Category::AiSafety,
        ]
        .into_iter()
        .collect(),
        _ => [
            Category::Secrets,
            Category::Sast,
            Category::Config,
            Category::Privacy,
            Category::Quality,
            Category::AiSafety,
        ]
        .into_iter()
        .collect(),
    }
}

/// Scan a file or directory recursively and return a normalized [`ScanReport`].
pub fn scan_target(target: &Path, preset: &str, baseline_path: Option<&Path>) -> Result<ScanReport, String> {
    if !target.exists() {
        return Err(format!("target does not exist: {}", target.display()));
    }
    let start = Instant::now();
    let categories = preset_categories(preset);
    let ignore_entries = load_prismignore(target);
    let baseline = baseline_path
        .map(load_baseline_fingerprints)
        .unwrap_or_default();

    let mut files_scanned = 0usize;
    let mut findings: Vec<Finding> = Vec::new();

    if target.is_file() {
        scan_single_file(target, target.parent().unwrap_or(target), &categories, &mut files_scanned, &mut findings);
    } else {
        walk_dir(target, target, &categories, &ignore_entries, &mut files_scanned, &mut findings);
    }

    if !baseline.is_empty() {
        findings.retain(|f| !baseline.contains(&f.fingerprint));
    }

    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.file.cmp(&b.file)));
    Ok(ScanReport::build(
        target.display().to_string(),
        preset.to_string(),
        files_scanned,
        start.elapsed().as_millis(),
        findings,
    ))
}

/// Write all current finding fingerprints to a `.prism-baseline.txt` file.
pub fn save_baseline(path: &Path, report: &ScanReport) -> Result<(), String> {
    let body = report
        .findings
        .iter()
        .map(|f| f.fingerprint.as_str())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(path, body).map_err(|e| format!("failed to write baseline {}: {}", path.display(), e))
}

fn load_baseline_fingerprints(path: &Path) -> HashSet<String> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

fn load_prismignore(root: &Path) -> Vec<String> {
    let p = root.join(".prismignore");
    if !p.exists() {
        return Vec::new();
    }
    fs::read_to_string(p)
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

fn walk_dir(
    root: &Path,
    dir: &Path,
    categories: &HashSet<Category>,
    ignores: &[String],
    files_scanned: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if ignores.iter().any(|ig| name == ig || path.display().to_string().contains(ig)) {
            continue;
        }
        if path.is_dir() {
            if DEFAULT_SKIP_DIRS.contains(&name) {
                continue;
            }
            walk_dir(root, &path, categories, ignores, files_scanned, findings);
        } else if path.is_file() {
            scan_single_file(&path, root, categories, files_scanned, findings);
        }
    }
}

fn scan_single_file(
    path: &Path,
    root: &Path,
    categories: &HashSet<Category>,
    files_scanned: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let Ok(meta) = path.metadata() else { return };
    if meta.len() > 2 * 1024 * 1024 {
        return;
    }
    let Ok(content) = fs::read_to_string(path) else { return };
    let rel = path
        .strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string();
    *files_scanned += 1;
    findings.extend(analyze_file(&rel, &content, categories));
}

#[cfg(test)]
mod tests {
    use super::*;
    use prism_core::now_unix_ms;

    #[test]
    fn scans_directory_and_applies_baseline() {
        let dir = std::env::temp_dir().join(format!("prism_eng_{}", now_unix_ms()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("app.py"), "eval(user_input)\n").unwrap();

        let report = scan_target(&dir, "full", None).unwrap();
        assert_eq!(report.summary.files_scanned, 1);
        assert!(report.summary.total_findings >= 1);

        let bl = dir.join("baseline.txt");
        save_baseline(&bl, &report).unwrap();

        let report2 = scan_target(&dir, "full", Some(&bl)).unwrap();
        assert_eq!(report2.summary.total_findings, 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
