//! Directory scanning engine, preset resolution, `prism.toml`, `.prismignore`, baseline filtering, and scan history.

pub mod archive;
pub mod checkpoint;
pub mod cross_layer;
pub mod deflate;
pub mod git_history;
pub mod gzip;
pub mod index;
pub mod intelligence;
pub mod limits;
pub mod os_diag;
pub mod policy;
pub mod port_check;
pub mod pr_review;
pub mod sandbox;
pub mod scanner;
pub mod storage;
pub mod stream;
pub mod system;
pub mod watch;

use prism_core::{json_escape, Category, ScanReport};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::Instant;

const DEFAULT_SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "site-packages",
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
pub fn scan_target(
    target: &Path,
    preset: &str,
    baseline_path: Option<&Path>,
) -> Result<ScanReport, String> {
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
pub fn scan_target_with_options(
    target: &Path,
    opts: &ScanOptions<'_>,
) -> Result<ScanReport, String> {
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

    let mut budget = limits::ScanBudget::new(limits::ResourceLimits {
        max_file_size: opts.max_file_bytes,
        ..limits::ResourceLimits::default()
    });
    let mut files = Vec::new();
    if target.is_file() {
        files.push(target.to_path_buf());
        budget.record_file();
    } else {
        collect_scannable_files(
            target,
            target,
            &ignore_entries,
            opts.exclude_tests,
            0,
            &mut budget,
            &mut files,
        );
    }

    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(8);
    let scan_root = if target.is_file() {
        target.parent().unwrap_or(target)
    } else {
        target
    };
    let (mut report, _) = scanner::scan_files_parallel(
        scan_root,
        &files,
        &categories,
        opts.preset,
        opts.max_file_bytes,
        workers,
    );

    // Git-aware `.env` check: lower severity for untracked local `.env` files.
    let mut adjusted = false;
    for f in &mut report.findings {
        if f.rule_id == "PRISM-CFG-ENV" && !is_git_tracked(scan_root, &f.file) {
            f.severity = prism_core::Severity::Info;
            f.title = "Local .env file present (not tracked by Git)".to_string();
            f.remediation = "Verified untracked; keep .env listed in .gitignore.".to_string();
            adjusted = true;
        }
    }

    // Evaluate declarative `[[rules]]` defined in `<scan_root>/prism.toml` if present.
    let toml_path = scan_root.join("prism.toml");
    if let Ok(toml_src) = fs::read_to_string(&toml_path) {
        let custom_rules = prism_analyzers::custom_rules::parse_custom_rules(&toml_src);
        if !custom_rules.is_empty() {
            for p in &files {
                let rel = p
                    .strip_prefix(scan_root)
                    .unwrap_or(p)
                    .display()
                    .to_string()
                    .replace('\\', "/");
                if let Ok(content) = fs::read_to_string(p) {
                    let hits = prism_analyzers::custom_rules::evaluate_custom_rules(
                        &rel,
                        &content,
                        &custom_rules,
                    );
                    if !hits.is_empty() {
                        report.findings.extend(hits);
                        adjusted = true;
                    }
                }
            }
        }
    }

    if !baseline.is_empty() || adjusted {
        let mut findings = report.findings;
        if !baseline.is_empty() {
            findings.retain(|f| !baseline.contains(&f.fingerprint));
        }
        report = ScanReport::build(
            target.display().to_string(),
            opts.preset.to_string(),
            report.summary.files_scanned,
            start.elapsed().as_millis(),
            findings,
        );
    } else {
        report.target = target.display().to_string();
        report.duration_ms = start.elapsed().as_millis();
    }

    Ok(report)
}

/// Options for out-of-core incremental / checkpoint-resumable / streaming scans.
#[derive(Debug, Clone)]
pub struct OutOfCoreOptions<'a> {
    pub preset: &'a str,
    pub exclude_tests: bool,
    pub max_file_bytes: u64,
    pub version: &'a str,
    pub index_path: Option<&'a Path>,
    pub checkpoint_path: Option<&'a Path>,
    pub resume: bool,
    pub stream_large: bool,
}

/// Telemetry returned alongside an out-of-core scan report.
#[derive(Debug, Clone, Default)]
pub struct OutOfCoreStats {
    pub files_discovered: usize,
    pub files_skipped_unchanged: usize,
    pub files_skipped_checkpoint: usize,
    pub files_streamed: usize,
}

/// Scan a target with optional incremental disk index, crash-safe checkpoint/resume,
/// and bounded-memory streaming for files larger than `max_file_bytes`.
pub fn scan_target_out_of_core(
    target: &Path,
    opts: &OutOfCoreOptions<'_>,
) -> Result<(ScanReport, OutOfCoreStats), String> {
    if !target.exists() {
        return Err(format!("target does not exist: {}", target.display()));
    }
    let start = Instant::now();
    let cfg = PrismConfig::load(target);
    let categories = preset_categories(opts.preset);
    let mut ignore_entries = load_prismignore(target);
    ignore_entries.extend(cfg.ignore_paths);

    let mut budget = limits::ScanBudget::new(limits::ResourceLimits {
        max_file_size: opts.max_file_bytes,
        ..limits::ResourceLimits::default()
    });
    let mut all_files = Vec::new();
    if target.is_file() {
        all_files.push(target.to_path_buf());
        budget.record_file();
    } else {
        collect_scannable_files(
            target,
            target,
            &ignore_entries,
            opts.exclude_tests,
            0,
            &mut budget,
            &mut all_files,
        );
    }

    let scan_root = if target.is_file() {
        target.parent().unwrap_or(target)
    } else {
        target
    };

    let mut out_stats = OutOfCoreStats {
        files_discovered: all_files.len(),
        ..OutOfCoreStats::default()
    };

    let mut idx = if let Some(p) = opts.index_path {
        index::IncrementalIndex::load_verified(p, opts.version, opts.preset)
            .unwrap_or_else(|_| index::IncrementalIndex::new(opts.version, opts.preset))
    } else {
        index::IncrementalIndex::new(opts.version, opts.preset)
    };

    let mut ckpt = if opts.resume {
        if let Some(p) = opts.checkpoint_path {
            checkpoint::ScanCheckpoint::load_verified(p, opts.version, opts.preset).unwrap_or_else(
                |_| checkpoint::ScanCheckpoint {
                    version: opts.version.to_string(),
                    target: target.display().to_string(),
                    preset: opts.preset.to_string(),
                    completed_files: std::collections::BTreeSet::new(),
                },
            )
        } else {
            checkpoint::ScanCheckpoint {
                version: opts.version.to_string(),
                target: target.display().to_string(),
                preset: opts.preset.to_string(),
                completed_files: std::collections::BTreeSet::new(),
            }
        }
    } else {
        checkpoint::ScanCheckpoint {
            version: opts.version.to_string(),
            target: target.display().to_string(),
            preset: opts.preset.to_string(),
            completed_files: std::collections::BTreeSet::new(),
        }
    };

    let mut to_scan = Vec::new();
    let mut streamed_findings = Vec::new();
    let mut restored_findings = Vec::new();
    let mut restored_files = 0usize;
    let mut streamed_count = 0usize;
    let mut live_paths = std::collections::BTreeSet::new();

    for path in all_files {
        // Never scan the active index or checkpoint file itself.
        if opts.index_path.is_some_and(|ip| ip == path.as_path())
            || opts.checkpoint_path.is_some_and(|cp| cp == path.as_path())
        {
            continue;
        }
        let rel = path
            .strip_prefix(scan_root)
            .unwrap_or(&path)
            .display()
            .to_string();
        live_paths.insert(rel.clone());

        if opts.resume && ckpt.completed_files.contains(&rel) {
            out_stats.files_skipped_checkpoint += 1;
            continue;
        }
        if opts.index_path.is_some() {
            if let Some(cached) = idx.get_unchanged(&rel, &path) {
                restored_findings.extend(cached.findings.iter().cloned());
                restored_files += 1;
                out_stats.files_skipped_unchanged += 1;
                continue;
            }
        }

        let len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if opts.stream_large && len > opts.max_file_bytes {
            if let Ok(sr) = stream::stream_scan_file(
                &path,
                &rel,
                &categories,
                256 * 1024,
                4 * 1024,
                64 * 1024 * 1024,
            ) {
                let f_vec = sr.findings;
                streamed_findings.extend(f_vec.iter().cloned());
                streamed_count += 1;
                out_stats.files_streamed += 1;
                idx.record(rel.clone(), &path, f_vec);
                ckpt.completed_files.insert(rel);
            }
            continue;
        }

        to_scan.push(path);
    }

    // Prune deleted files from index so stale findings never leak into warm reports.
    idx.retain_paths(&live_paths);

    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(8);
    let (report, _) = scanner::scan_files_parallel(
        scan_root,
        &to_scan,
        &categories,
        opts.preset,
        opts.max_file_bytes,
        workers,
    );

    let mut per_file_findings =
        std::collections::HashMap::<String, Vec<prism_core::Finding>>::new();
    for f in &report.findings {
        per_file_findings
            .entry(f.file.clone())
            .or_default()
            .push(f.clone());
    }
    for path in &to_scan {
        let rel = path
            .strip_prefix(scan_root)
            .unwrap_or(path)
            .display()
            .to_string();
        let file_findings = per_file_findings.remove(&rel).unwrap_or_default();
        idx.record(rel.clone(), path, file_findings);
        ckpt.completed_files.insert(rel);
    }

    if let Some(p) = opts.index_path {
        let _ = idx.save(p);
    }
    if let Some(p) = opts.checkpoint_path {
        let _ = ckpt.save(p);
    }

    let mut seen_fp = std::collections::HashSet::new();
    let mut combined_findings = Vec::new();
    for f in report
        .findings
        .into_iter()
        .chain(streamed_findings)
        .chain(restored_findings)
    {
        if seen_fp.insert(f.fingerprint.clone()) {
            combined_findings.push(f);
        }
    }
    combined_findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    let total_files = report.summary.files_scanned + streamed_count + restored_files;
    let final_report = ScanReport::build(
        target.display().to_string(),
        opts.preset.to_string(),
        total_files,
        start.elapsed().as_millis(),
        combined_findings,
    );

    Ok((final_report, out_stats))
}

/// Check read-only whether a path inside `root` is tracked by Git.
pub fn is_git_tracked(root: &Path, rel_path: &str) -> bool {
    std::process::Command::new("git")
        .args([
            "-C",
            &root.display().to_string(),
            "ls-files",
            "--error-unmatch",
            rel_path,
        ])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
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
        "{{\"timestamp_ms\":{},\"target\":\"{}\",\"preset\":\"{}\",\"score\":{},\"grade\":\"{}\",\"security_score\":{},\"security_grade\":\"{}\",\"quality_score\":{},\"quality_grade\":\"{}\",\"files\":{},\"findings\":{},\"duration_ms\":{}}}\n",
        report.timestamp_ms,
        json_escape(&report.target),
        json_escape(&report.preset),
        report.summary.score,
        report.summary.grade,
        report.summary.security_score,
        report.summary.security_grade,
        report.summary.quality_score,
        report.summary.quality_grade,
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

fn collect_scannable_files(
    root: &Path,
    dir: &Path,
    ignores: &[String],
    exclude_tests: bool,
    depth: usize,
    budget: &mut limits::ScanBudget,
    out: &mut Vec<std::path::PathBuf>,
) {
    if budget.check_before_entry(depth).is_err() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if budget.check_before_entry(depth).is_err() {
            break;
        }
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let path_norm = path.display().to_string().replace('\\', "/");
        if path_norm.contains(".cargo/registry") || path_norm.contains(".cargo/git") {
            continue;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if ignores
            .iter()
            .any(|ig| name == ig || path.display().to_string().contains(ig))
        {
            continue;
        }
        if ft.is_dir() {
            if DEFAULT_SKIP_DIRS.contains(&name) {
                continue;
            }
            collect_scannable_files(root, &path, ignores, exclude_tests, depth + 1, budget, out);
        } else if ft.is_file() {
            if exclude_tests {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .display()
                    .to_string();
                if is_test_path(&rel) {
                    continue;
                }
            }
            budget.record_file();
            out.push(path);
        }
    }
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
