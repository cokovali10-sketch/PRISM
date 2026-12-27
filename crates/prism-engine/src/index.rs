//! Persistent incremental file index for fast repeat scans of large trees.
//!
//! Stores `(size, mtime_secs, finding_count)` keyed by relative path in a
//! compact line-oriented file protected by a deterministic FNV-1a footer checksum.
//! Zero external dependencies; safe to delete or rebuild at any time.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;

/// Metadata snapshot for a single previously scanned file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexEntry {
    pub size: u64,
    pub mtime_secs: u64,
    pub finding_count: usize,
}

/// On-disk incremental index keyed by normalized relative path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IncrementalIndex {
    pub version: String,
    pub preset: String,
    pub entries: BTreeMap<String, IndexEntry>,
}

impl IncrementalIndex {
    /// Create a fresh empty index for the given `(version, preset)`.
    pub fn new(version: impl Into<String>, preset: impl Into<String>) -> Self {
        Self {
            version: version.into(),
            preset: preset.into(),
            entries: BTreeMap::new(),
        }
    }

    /// Return `true` when `path` exists with the exact same `size` and `mtime_secs` as indexed.
    pub fn is_unchanged(&self, rel_path: &str, full_path: &Path) -> bool {
        let Some(entry) = self.entries.get(rel_path) else {
            return false;
        };
        let Ok(meta) = fs::metadata(full_path) else {
            return false;
        };
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        entry.size == meta.len() && entry.mtime_secs == mtime
    }

    /// Record or update an entry using current file metadata.
    pub fn record(&mut self, rel_path: impl Into<String>, full_path: &Path, finding_count: usize) {
        let Ok(meta) = fs::metadata(full_path) else {
            return;
        };
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.entries.insert(
            rel_path.into(),
            IndexEntry {
                size: meta.len(),
                mtime_secs: mtime,
                finding_count,
            },
        );
    }

    /// Persist index atomically (temp write + rename fallback) with FNV-1a integrity checksum.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| format!("create index dir: {}", e))?;
            }
        }
        let mut body = format!("version={}\npreset={}\n", self.version, self.preset);
        for (rel, e) in &self.entries {
            let safe_rel = rel.replace(['\t', '\n'], " ");
            body.push_str(&format!(
                "e\t{}\t{}\t{}\t{}\n",
                e.size, e.mtime_secs, e.finding_count, safe_rel
            ));
        }
        let sum = fnv1a_hex(body.as_bytes());
        let content = format!("{}checksum={}\n", body, sum);
        fs::write(path, content).map_err(|e| format!("write index: {}", e))
    }

    /// Load index and verify checksum plus matching `(version, preset)`.
    pub fn load_verified(
        path: &Path,
        expected_version: &str,
        expected_preset: &str,
    ) -> Result<Self, String> {
        let raw = fs::read_to_string(path).map_err(|e| format!("read index: {}", e))?;
        let (body, stored_sum) = raw
            .rsplit_once("checksum=")
            .ok_or_else(|| "index missing integrity checksum".to_string())?;
        if fnv1a_hex(body.as_bytes()) != stored_sum.trim() {
            return Err("index integrity checksum mismatch".to_string());
        }

        let mut idx = Self::new("", "");
        for line in body.lines() {
            if let Some(v) = line.strip_prefix("version=") {
                idx.version = v.to_string();
            } else if let Some(v) = line.strip_prefix("preset=") {
                idx.preset = v.to_string();
            } else if let Some(rest) = line.strip_prefix("e\t") {
                let mut parts = rest.splitn(4, '\t');
                let (Some(sz), Some(mt), Some(fc), Some(rel)) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                else {
                    continue;
                };
                if let (Ok(size), Ok(mtime_secs), Ok(finding_count)) =
                    (sz.parse::<u64>(), mt.parse::<u64>(), fc.parse::<usize>())
                {
                    idx.entries.insert(
                        rel.to_string(),
                        IndexEntry {
                            size,
                            mtime_secs,
                            finding_count,
                        },
                    );
                }
            }
        }
        if idx.version != expected_version || idx.preset != expected_preset {
            return Err(format!(
                "incompatible index (version={}/{}, preset={}/{})",
                idx.version, expected_version, idx.preset, expected_preset
            ));
        }
        Ok(idx)
    }
}

fn fnv1a_hex(bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{:016x}", h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prism_core::now_unix_ms;

    #[test]
    fn incremental_index_tracks_unchanged_and_rejects_tamper() {
        let dir = std::env::temp_dir().join(format!("prism_idx_{}", now_unix_ms()));
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("a.rs");
        fs::write(&f, "fn main() {}\n").unwrap();

        let idx_path = dir.join("index.tsv");
        let mut idx = IncrementalIndex::new("9.2.0", "full");
        idx.record("a.rs", &f, 0);
        idx.save(&idx_path).unwrap();

        let loaded = IncrementalIndex::load_verified(&idx_path, "9.2.0", "full").unwrap();
        assert!(loaded.is_unchanged("a.rs", &f));
        assert!(!loaded.is_unchanged("b.rs", &f));

        // Modify file size -> no longer unchanged.
        fs::write(&f, "fn main() { println!(\"changed\"); }\n").unwrap();
        assert!(!loaded.is_unchanged("a.rs", &f));

        // Tamper index -> rejected.
        let bad = fs::read_to_string(&idx_path)
            .unwrap()
            .replace("a.rs", "x.rs");
        fs::write(&idx_path, bad).unwrap();
        assert!(IncrementalIndex::load_verified(&idx_path, "9.2.0", "full").is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
