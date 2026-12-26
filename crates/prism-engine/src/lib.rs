//! Directory scanning engine, preset resolution, `prism.toml`, `.prismignore`, baseline filtering, and scan history.

pub mod intelligence;
pub mod os_diag;
pub mod scanner;
pub mod storage;
pub mod system;

use prism_analyzers::analyze_file;
use prism_core::{json_escape, Category, Finding, ScanReport};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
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

/// Configuration loaded from `prism.toml` when present in a workspace root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrismConfig {
    pub preset: String,
    pub exclude_tests: bool,
    pub max_file_bytes: u64,
    pub ignore_paths: Vec<String>,
}

impl Default for PrismConfig {
    fn default() -> Self {
        Self {
            preset: "full".to_string(),
            exclude_tests: false,
            max_file_bytes: 2 * 1024 * 1024,
            ignore_paths: Vec::new(),
        }
    }
}

impl PrismConfig {
    /// Load `prism.toml` from `root` if present, otherwise return defaults.
    pub fn load(root: &Path) -> Self {
        let path = root.join("prism.toml");
        let Ok(content) = fs::read_to_string(path) else {
            return Self::default();
        };
        Self::parse(&content)
    }

    /// Parse minimal TOML subset for PRISM settings (`preset`, `exclude_tests`, `max_file_bytes`, `ignore`).
    pub fn parse(content: &str) -> Self {
        let mut cfg = Self::default();
        for raw in content.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() || line.starts_with('[') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            match key {
                "preset" => cfg.preset = val.trim_matches('"').trim_matches('\'').to_string(),
                "exclude_tests" => cfg.exclude_tests = val.eq_ignore_ascii_case("true"),
                "max_file_bytes" => {
                    if let Ok(n) = val.parse::<u64>() {
                        if n > 0 {
                            cfg.max_file_bytes = n;
                        }
                    }
                }
                "ignore" => {
                    let inner = val.trim_start_matches('[').trim_end_matches(']');
                    cfg.ignore_paths = inner
                        .split(',')
                        .map(|s| s.trim().trim_matches('"').trim_matches('\'').to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                }
                _ => {}
            }
        }
        cfg
    }
}

/// Fine-grained options for [`scan_target_with_options`].
#[derive(Debug, Clone)]
pub struct ScanOptions<'a> {
    pub preset: &'a str,
    pub baseline_path: Option<&'a Path>,
    pub exclude_tests: bool,
    pub max_file_bytes: u64,
}

impl<'a> Default for ScanOptions<'a> {
    fn default() -> Self {
        Self {
            preset: "full",
            baseline_path: None,
            exclude_tests: false,
            max_file_bytes: 2 * 1024 * 1024,
        }
    }
}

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
    let cfg = PrismConfig::load(target);
    let opts = ScanOptions {
        preset,
        baseline_path,
        exclude_tests: cfg.exclude_tests,
        max_file_bytes: cfg.max_file_bytes,
    };
    scan_target_with_options(target, &opts)
}

/// Scan a file or directory recursively using explicit [`ScanOptions`].
pub fn scan_target_with_options(target: &Path, opts: &ScanOptions<'_>) -> Result<ScanReport, String> {
    if !target.exists() {
        return Err(format!("target does not exist: {}", target.display()));
    }
    let start = Instant::now();
    let cfg = PrismConfig::load(target);
    let categories = preset_categories(opts.preset);
    let mut ignore_entries = load_prismignore(target);
    ignore_entries.extend(cfg.ignore_paths);
    let baseline = opts
        .baseline_path
        .map(load_baseline_fingerprints)
        .unwrap_or_default();

    let mut files_scanned = 0usize;
    let mut findings: Vec<Finding> = Vec::new();

    if target.is_file() {
        scan_single_file(
            target,
            target.parent().unwrap_or(target),
            &categories,
            opts.max_file_bytes,
            &mut files_scanned,
            &mut findings,
        );
    } else {
        walk_dir(
            target,
            target,
            &categories,
            &ignore_entries,
            opts.exclude_tests,
            opts.max_file_bytes,
            &mut files_scanned,
            &mut findings,
        );
    }

    if !baseline.is_empty() {
        findings.retain(|f| !baseline.contains(&f.fingerprint));
    }

    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.file.cmp(&b.file)));
    Ok(ScanReport::build(
        target.display().to_string(),
        opts.preset.to_string(),
        files_scanned,
        start.elapsed().as_millis(),
        findings,
    ))
}

/// Append a compact summary entry to `.prism-cache/history.jsonl`.
pub fn record_history(root: &Path, report: &ScanReport) -> Result<(), String> {
    let dir = root.join(".prism-cache");
    fs::create_dir_all(&dir).map_err(|e| format!("failed to create cache dir: {}", e))?;
    let path = dir.join("history.jsonl");
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("failed to open history file: {}", e))?;
    let line = format!(
        "{{\"timestamp_ms\":{},\"target\":\"{}\",\"preset\":\"{}\",\"score\":{},\"grade\":\"{}\",\"files\":{},\"findings\":{},\"duration_ms\":{}}}\n",
        report.timestamp_ms,
        json_escape(&report.target),
        json_escape(&report.preset),
        report.summary.score,
        report.summary.grade,
        report.summary.files_scanned,
        report.summary.total_findings,
        report.duration_ms,
    );
    file.write_all(line.as_bytes())
        .map_err(|e| format!("failed to append history: {}", e))
}

/// Load recorded scan history entries (raw JSONL lines).
pub fn load_history(root: &Path) -> Vec<String> {
    let path = root.join(".prism-cache").join("history.jsonl");
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn is_test_path(rel_path: &str) -> bool {
    let lower = rel_path.replace('\\', "/").to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    lower.contains("/tests/")
        || lower.starts_with("tests/")
        || lower.contains("/test/")
        || lower.starts_with("test/")
        || name.starts_with("test_")
        || name.ends_with("_test.rs")
        || name.ends_with("_test.go")
        || name.ends_with("_test.py")
        || name.ends_with(".test.ts")
        || name.ends_with(".test.js")
        || name.ends_with(".spec.ts")
        || name.ends_with(".spec.js")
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

#[allow(clippy::too_many_arguments)]
fn walk_dir(
    root: &Path,
    dir: &Path,
    categories: &HashSet<Category>,
    ignores: &[String],
    exclude_tests: bool,
    max_file_bytes: u64,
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
            walk_dir(root, &path, categories, ignores, exclude_tests, max_file_bytes, files_scanned, findings);
        } else if path.is_file() {
            if exclude_tests {
                let rel = path.strip_prefix(root).unwrap_or(&path).display().to_string();
                if is_test_path(&rel) {
                    continue;
                }
            }
            scan_single_file(&path, root, categories, max_file_bytes, files_scanned, findings);
        }
    }
}

fn scan_single_file(
    path: &Path,
    root: &Path,
    categories: &HashSet<Category>,
    max_file_bytes: u64,
    files_scanned: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let Ok(meta) = path.metadata() else { return };
    if meta.len() > max_file_bytes {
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

        record_history(&dir, &report).unwrap();
        assert_eq!(load_history(&dir).len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_prism_toml_and_excludes_test_files() {
        let cfg = PrismConfig::parse("preset = \"security\"\nexclude_tests = true\nmax_file_bytes = 4096\nignore = [\"vendor\", \"gen\"]\n");
        assert_eq!(cfg.preset, "security");
        assert!(cfg.exclude_tests);
        assert_eq!(cfg.max_file_bytes, 4096);
        assert_eq!(cfg.ignore_paths, vec!["vendor", "gen"]);

        let dir = std::env::temp_dir().join(format!("prism_excl_{}", now_unix_ms()));
        fs::create_dir_all(dir.join("tests")).unwrap();
        fs::write(dir.join("main.py"), "x = 1\n").unwrap();
        fs::write(dir.join("tests/test_main.py"), "eval(x)\n").unwrap();

        let opts = ScanOptions {
            preset: "full",
            baseline_path: None,
            exclude_tests: true,
            max_file_bytes: 1024 * 1024,
        };
        let r = scan_target_with_options(&dir, &opts).unwrap();
        assert_eq!(r.summary.files_scanned, 1);
        assert_eq!(r.summary.total_findings, 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
