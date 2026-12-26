//! Bounded-worker parallel scanner & streaming file utilities for large repositories.

use prism_analyzers::analyze_file;
use prism_core::{Category, Finding, ScanReport};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

/// Telemetry returned alongside a parallel scan run.
#[derive(Debug, Clone, Default)]
pub struct ParallelScanStats {
    pub files_discovered: usize,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub bytes_scanned: u64,
    pub workers_used: usize,
}

/// Read at most `max_bytes` from a file using a fixed streaming buffer (default 64 KiB chunks).
pub fn read_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, std::io::Error> {
    let f = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, f);
    let mut out = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    while out.len() < max_bytes {
        let remain = max_bytes - out.len();
        let to_read = remain.min(chunk.len());
        let n = reader.read(&mut chunk[..to_read])?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

/// Scan a list of files using a bounded `std::thread::scope` worker pool.
pub fn scan_files_parallel(
    root: &Path,
    files: &[PathBuf],
    categories: &HashSet<Category>,
    preset: &str,
    max_file_bytes: u64,
    requested_workers: usize,
) -> (ScanReport, ParallelScanStats) {
    let start = Instant::now();
    let cpu_count = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let workers = requested_workers
        .clamp(1, cpu_count.max(1))
        .min(files.len().max(1));

    let next_idx = Mutex::new(0usize);
    let results: Mutex<Vec<Finding>> = Mutex::new(Vec::new());
    let stats = Mutex::new(ParallelScanStats {
        files_discovered: files.len(),
        workers_used: workers,
        ..ParallelScanStats::default()
    });

    std::thread::scope(|s| {
        for _ in 0..workers {
            let next_idx = &next_idx;
            let results = &results;
            let stats = &stats;
            s.spawn(move || {
                let mut local_findings = Vec::new();
                let mut local_scanned = 0usize;
                let mut local_skipped = 0usize;
                let mut local_bytes = 0u64;

                loop {
                    let idx = {
                        let mut guard = next_idx.lock().unwrap_or_else(|e| e.into_inner());
                        if *guard >= files.len() {
                            break;
                        }
                        let cur = *guard;
                        *guard += 1;
                        cur
                    };
                    let path = &files[idx];
                    let Ok(meta) = fs::metadata(path) else {
                        local_skipped += 1;
                        continue;
                    };
                    if meta.len() > max_file_bytes {
                        local_skipped += 1;
                        continue;
                    }
                    let Ok(bytes) = read_file_bounded(path, max_file_bytes as usize) else {
                        local_skipped += 1;
                        continue;
                    };
                    let Ok(content) = String::from_utf8(bytes) else {
                        local_skipped += 1;
                        continue;
                    };
                    let rel = path
                        .strip_prefix(root)
                        .unwrap_or(path)
                        .display()
                        .to_string();
                    local_bytes += content.len() as u64;
                    local_scanned += 1;
                    local_findings.extend(analyze_file(&rel, &content, categories));
                }

                if let Ok(mut g) = results.lock() {
                    g.extend(local_findings);
                }
                if let Ok(mut st) = stats.lock() {
                    st.files_scanned += local_scanned;
                    st.files_skipped += local_skipped;
                    st.bytes_scanned += local_bytes;
                }
            });
        }
    });

    let mut findings = results.into_inner().unwrap_or_default();
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file.cmp(&b.file))
    });
    let final_stats = stats.into_inner().unwrap_or_default();
    let report = ScanReport::build(
        root.display().to_string(),
        preset.to_string(),
        final_stats.files_scanned,
        start.elapsed().as_millis(),
        findings,
    );
    (report, final_stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prism_core::now_unix_ms;

    #[test]
    fn scans_multiple_files_in_parallel_with_bounded_read() {
        let dir = std::env::temp_dir().join(format!("prism_par_{}", now_unix_ms()));
        fs::create_dir_all(&dir).unwrap();
        let mut paths = Vec::new();
        for i in 0..8 {
            let p = dir.join(format!("f{}.py", i));
            fs::write(&p, "x = 1\n").unwrap();
            paths.push(p);
        }
        let cats: HashSet<Category> = [Category::Secrets, Category::Sast].into_iter().collect();
        let (rep, st) = scan_files_parallel(&dir, &paths, &cats, "security", 1024 * 1024, 4);
        assert_eq!(st.files_scanned, 8);
        assert_eq!(st.files_skipped, 0);
        assert_eq!(rep.summary.total_findings, 0);
        assert!(st.bytes_scanned > 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
