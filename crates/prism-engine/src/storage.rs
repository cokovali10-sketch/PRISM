//! Read-only Storage, Cache & Cleanup Intelligence for PRISM.
//!
//! Identifies temporary files, build/package caches, logs, large files, and duplicate
//! content (grouped by file size first, then FNV-1a hash). **Never deletes any file.**

use prism_core::json_escape;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

const LARGE_FILE_THRESHOLD: u64 = 10 * 1024 * 1024;
const CACHE_DIRS: &[&str] = &[
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".cache",
    "target",
    ".gradle",
    ".nuget",
    ".cargo",
    "site-packages",
    ".venv",
    "venv",
    "Code Cache",
    "GPUCache",
    "Crashpad",
    "Prefetch",
];

/// Risk classification for a cleanup candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupRisk {
    Safe,
    Review,
    Keep,
}

impl CleanupRisk {
    pub fn as_str(self) -> &'static str {
        match self {
            CleanupRisk::Safe => "safe",
            CleanupRisk::Review => "review",
            CleanupRisk::Keep => "keep",
        }
    }
}

/// A single cleanup recommendation entry (preview only).
#[derive(Debug, Clone)]
pub struct StorageItem {
    pub path: String,
    pub kind: String,
    pub bytes: u64,
    pub risk: CleanupRisk,
}

/// Aggregated read-only storage report.
#[derive(Debug, Clone, Default)]
pub struct StorageReport {
    pub files_inspected: usize,
    pub total_bytes: u64,
    pub cache_bytes: u64,
    pub temp_bytes: u64,
    pub log_bytes: u64,
    pub duplicate_groups: usize,
    pub duplicate_wasted_bytes: u64,
    pub large_files: Vec<StorageItem>,
    pub items: Vec<StorageItem>,
}

impl StorageReport {
    pub fn to_json(&self) -> String {
        let large_json: Vec<String> = self
            .large_files
            .iter()
            .take(20)
            .map(|i| {
                format!(
                    "{{\"path\":\"{}\",\"kind\":\"{}\",\"bytes\":{},\"risk\":\"{}\"}}",
                    json_escape(&i.path),
                    json_escape(&i.kind),
                    i.bytes,
                    i.risk.as_str()
                )
            })
            .collect();
        let items_json: Vec<String> = self
            .items
            .iter()
            .take(30)
            .map(|i| {
                format!(
                    "{{\"path\":\"{}\",\"kind\":\"{}\",\"bytes\":{},\"risk\":\"{}\"}}",
                    json_escape(&i.path),
                    json_escape(&i.kind),
                    i.bytes,
                    i.risk.as_str()
                )
            })
            .collect();
        format!(
            "{{\"files_inspected\":{},\"total_bytes\":{},\"cache_bytes\":{},\"temp_bytes\":{},\"log_bytes\":{},\"duplicate_groups\":{},\"duplicate_wasted_bytes\":{},\"read_only\":true,\"large_files\":[{}],\"recommendations\":[{}]}}",
            self.files_inspected,
            self.total_bytes,
            self.cache_bytes,
            self.temp_bytes,
            self.log_bytes,
            self.duplicate_groups,
            self.duplicate_wasted_bytes,
            large_json.join(","),
            items_json.join(","),
        )
    }
    /// Export a read-only Safe Cleanup Manifest (no file is ever modified or deleted).
    pub fn cleanup_manifest_json(&self) -> String {
        let safe_bytes: u64 = self
            .items
            .iter()
            .filter(|i| i.risk == CleanupRisk::Safe)
            .map(|i| i.bytes)
            .sum();
        let review_bytes: u64 = self
            .items
            .iter()
            .filter(|i| i.risk == CleanupRisk::Review)
            .map(|i| i.bytes)
            .sum();
        format!(
            "{{\"read_only\":true,\"auto_delete\":false,\"safe_reclaimable_bytes\":{},\"review_reclaimable_bytes\":{},\"duplicate_wasted_bytes\":{},\"item_count\":{}}}",
            safe_bytes,
            review_bytes,
            self.duplicate_wasted_bytes,
            self.items.len()
        )
    }
}

/// Analyze storage usage under `root` without modifying or deleting any file.
pub fn analyze_storage(root: &Path) -> StorageReport {
    let mut rep = StorageReport::default();
    let mut by_size: HashMap<u64, Vec<String>> = HashMap::new();
    walk_storage(root, root, &mut rep, &mut by_size);

    for (size, paths) in by_size {
        if size == 0 || paths.len() < 2 || size > 64 * 1024 * 1024 {
            continue;
        }
        let mut by_hash: HashMap<u64, Vec<String>> = HashMap::new();
        for rel in paths {
            let full = root.join(&rel);
            if let Ok(h) = hash_file_fnv1a(&full) {
                by_hash.entry(h).or_default().push(rel);
            }
        }
        for group in by_hash.into_values() {
            if group.len() < 2 {
                continue;
            }
            // Confirm exact byte-for-byte equality to eliminate hash-collision false positives.
            let mut confirmed: Vec<String> = Vec::new();
            for cand in group {
                if confirmed.is_empty()
                    || files_byte_equal(&root.join(&confirmed[0]), &root.join(&cand))
                {
                    confirmed.push(cand);
                }
            }
            if confirmed.len() > 1 {
                rep.duplicate_groups += 1;
                rep.duplicate_wasted_bytes += size * (confirmed.len() as u64 - 1);
                rep.items.push(StorageItem {
                    path: confirmed.join(" == "),
                    kind: "duplicate".to_string(),
                    bytes: size * (confirmed.len() as u64 - 1),
                    risk: CleanupRisk::Review,
                });
            }
        }
    }

    rep.large_files.sort_by_key(|a| std::cmp::Reverse(a.bytes));
    rep.items.sort_by_key(|a| std::cmp::Reverse(a.bytes));
    rep
}

fn walk_storage(
    root: &Path,
    dir: &Path,
    rep: &mut StorageReport,
    by_size: &mut HashMap<u64, Vec<String>>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == ".git" {
            continue;
        }
        if ft.is_dir() {
            if CACHE_DIRS.contains(&name) {
                let sz = dir_size_bytes(&p);
                rep.cache_bytes += sz;
                let rel = p.strip_prefix(root).unwrap_or(&p).display().to_string();
                rep.items.push(StorageItem {
                    path: rel,
                    kind: format!("cache ({})", name),
                    bytes: sz,
                    risk: CleanupRisk::Safe,
                });
                continue;
            }
            walk_storage(root, &p, rep, by_size);
        } else if ft.is_file() {
            let Ok(meta) = p.metadata() else { continue };
            let sz = meta.len();
            let rel = p.strip_prefix(root).unwrap_or(&p).display().to_string();
            rep.files_inspected += 1;
            rep.total_bytes += sz;

            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".tmp") || lower.ends_with(".temp") || lower.ends_with(".bak") {
                rep.temp_bytes += sz;
                rep.items.push(StorageItem {
                    path: rel.clone(),
                    kind: "temp".to_string(),
                    bytes: sz,
                    risk: CleanupRisk::Safe,
                });
            } else if lower.ends_with(".log") {
                rep.log_bytes += sz;
            }
            if sz >= LARGE_FILE_THRESHOLD {
                rep.large_files.push(StorageItem {
                    path: rel.clone(),
                    kind: "large_file".to_string(),
                    bytes: sz,
                    risk: CleanupRisk::Keep,
                });
            }
            by_size.entry(sz).or_default().push(rel);
        }
    }
}

fn dir_size_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        if ft.is_dir() {
            total += dir_size_bytes(&p);
        } else if ft.is_file() {
            if let Ok(m) = entry.metadata() {
                total += m.len();
            }
        }
    }
    total
}

fn files_byte_equal(a: &Path, b: &Path) -> bool {
    let (Ok(mut fa), Ok(mut fb)) = (File::open(a), File::open(b)) else {
        return false;
    };
    let mut ba = [0u8; 32 * 1024];
    let mut bb = [0u8; 32 * 1024];
    loop {
        let (Ok(na), Ok(nb)) = (fa.read(&mut ba), fb.read(&mut bb)) else {
            return false;
        };
        if na != nb || ba[..na] != bb[..nb] {
            return false;
        }
        if na == 0 {
            return true;
        }
    }
}

fn hash_file_fnv1a(path: &Path) -> std::io::Result<u64> {
    let mut f = File::open(path)?;
    let mut buf = [0u8; 64 * 1024];
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        for &b in &buf[..n] {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    Ok(h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prism_core::now_unix_ms;

    #[test]
    fn detects_duplicates_temp_and_cache_read_only() {
        let dir = std::env::temp_dir().join(format!("prism_stor_{}", now_unix_ms()));
        fs::create_dir_all(dir.join("__pycache__")).unwrap();
        fs::write(dir.join("__pycache__/a.pyc"), b"123456").unwrap();
        fs::write(dir.join("old.tmp"), b"temp").unwrap();
        fs::write(dir.join("dup1.txt"), b"identical-content").unwrap();
        fs::write(dir.join("dup2.txt"), b"identical-content").unwrap();

        let rep = analyze_storage(&dir);
        assert!(rep.cache_bytes >= 6);
        assert!(rep.temp_bytes >= 4);
        assert_eq!(rep.duplicate_groups, 1);
        assert!(
            dir.join("old.tmp").exists(),
            "storage analyzer must never delete files"
        );
        assert!(rep.to_json().contains("\"read_only\":true"));

        let _ = fs::remove_dir_all(&dir);
    }
}
