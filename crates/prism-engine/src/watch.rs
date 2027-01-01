//! Lightweight read-only filesystem snapshot watcher & anomaly detector.
//!
//! Compares successive bounded snapshots of a directory to surface newly added
//! files, removed files, modified sizes, and sudden disk-growth deltas without
//! mutating anything on disk.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const MAX_WATCH_FILES: usize = 20_000;
const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", "__pycache__"];

/// Metadata snapshot mapping relative path -> `(size_bytes)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirSnapshot {
    pub files: BTreeMap<String, u64>,
    pub total_bytes: u64,
    pub truncated: bool,
}

/// Difference detected between two [`DirSnapshot`] runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WatchDelta {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub modified: Vec<String>,
    pub byte_delta: i128,
}

impl WatchDelta {
    pub fn has_changes(&self) -> bool {
        !self.added.is_empty() || !self.removed.is_empty() || !self.modified.is_empty()
    }
}

/// Capture a bounded read-only snapshot of `root` (never follows symlinks).
pub fn snapshot_dir(root: &Path) -> DirSnapshot {
    let mut snap = DirSnapshot::default();
    walk(root, root, &mut snap);
    snap
}

fn walk(root: &Path, dir: &Path, snap: &mut DirSnapshot) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if snap.files.len() >= MAX_WATCH_FILES {
            snap.truncated = true;
            return;
        }
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if SKIP_DIRS.contains(&name_s.as_ref()) {
                continue;
            }
            walk(root, &path, snap);
        } else if ft.is_file() {
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .display()
                .to_string();
            snap.total_bytes = snap.total_bytes.saturating_add(size);
            snap.files.insert(rel, size);
        }
    }
}

/// Compute exact additions, removals, modifications, and byte delta between two snapshots.
pub fn diff_snapshots(before: &DirSnapshot, after: &DirSnapshot) -> WatchDelta {
    let mut delta = WatchDelta {
        byte_delta: after.total_bytes as i128 - before.total_bytes as i128,
        ..WatchDelta::default()
    };
    for (k, &v) in &after.files {
        match before.files.get(k) {
            None => delta.added.push(k.clone()),
            Some(&old) if old != v => delta.modified.push(k.clone()),
            _ => {}
        }
    }
    for k in before.files.keys() {
        if !after.files.contains_key(k) {
            delta.removed.push(k.clone());
        }
    }
    delta
}

#[cfg(test)]
mod tests {
    use super::*;
    use prism_core::now_unix_ms;

    #[test]
    fn detects_added_modified_and_removed_files() {
        let dir = std::env::temp_dir().join(format!("prism_watch_{}", now_unix_ms()));
        fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a.txt");
        let b = dir.join("b.txt");
        fs::write(&a, "1234").unwrap();
        fs::write(&b, "abcd").unwrap();
        let s1 = snapshot_dir(&dir);

        fs::write(&a, "12345678").unwrap();
        fs::remove_file(&b).unwrap();
        fs::write(dir.join("c.txt"), "new").unwrap();
        let s2 = snapshot_dir(&dir);

        let d = diff_snapshots(&s1, &s2);
        assert!(d.has_changes());
        assert_eq!(d.added, vec!["c.txt"]);
        assert_eq!(d.removed, vec!["b.txt"]);
        assert_eq!(d.modified, vec!["a.txt"]);
        assert_eq!(d.byte_delta, 3);
        let _ = fs::remove_dir_all(&dir);
    }
}
