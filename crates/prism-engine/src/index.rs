//! Transactional persistent incremental index for exact repeat scans.
//!
//! Stores per-file metadata `(size, mtime_secs)` **alongside the complete list of
//! [`Finding`] records** produced for that file, using lossless hex-encoded fields
//! protected by a deterministic FNV-1a integrity checksum and atomic temp-file write.
//!
//! Guarantee: when a repository is unchanged, a warm incremental scan returns the
//! exact same `files_scanned`, `findings`, `security_score`, and `quality_score`
//! as a cold full scan (`cold_report == warm_report`).

use prism_core::{Category, Confidence, Finding, Severity};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::time::UNIX_EPOCH;

/// On-disk index schema version; bump whenever serialization format changes.
pub const INDEX_FORMAT_VERSION: &str = "2";

/// Metadata and cached findings for a single previously scanned file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexEntry {
    pub size: u64,
    pub mtime_secs: u64,
    pub findings: Vec<Finding>,
}

/// On-disk transactional incremental index keyed by normalized relative path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IncrementalIndex {
    pub format_version: String,
    pub version: String,
    pub preset: String,
    pub entries: BTreeMap<String, IndexEntry>,
}

impl IncrementalIndex {
    /// Create a fresh empty index for `(version, preset)`.
    pub fn new(version: impl Into<String>, preset: impl Into<String>) -> Self {
        Self {
            format_version: INDEX_FORMAT_VERSION.to_string(),
            version: version.into(),
            preset: preset.into(),
            entries: BTreeMap::new(),
        }
    }

    /// Return cached entry when `full_path` exists with exact same `(size, mtime_secs)`.
    pub fn get_unchanged(&self, rel_path: &str, full_path: &Path) -> Option<&IndexEntry> {
        let entry = self.entries.get(rel_path)?;
        let (size, mtime) = file_stat(full_path)?;
        if entry.size == size && entry.mtime_secs == mtime {
            Some(entry)
        } else {
            None
        }
    }

    /// Return `true` when `full_path` matches the indexed `(size, mtime_secs)`.
    pub fn is_unchanged(&self, rel_path: &str, full_path: &Path) -> bool {
        self.get_unchanged(rel_path, full_path).is_some()
    }

    /// Record or replace the cached findings for a file using current filesystem stat.
    pub fn record(
        &mut self,
        rel_path: impl Into<String>,
        full_path: &Path,
        findings: Vec<Finding>,
    ) {
        let Some((size, mtime_secs)) = file_stat(full_path) else {
            return;
        };
        self.entries.insert(
            rel_path.into(),
            IndexEntry {
                size,
                mtime_secs,
                findings,
            },
        );
    }

    /// Remove indexed entries whose relative paths are no longer present in `live_paths`.
    pub fn retain_paths(&mut self, live_paths: &BTreeSet<String>) {
        self.entries.retain(|k, _| live_paths.contains(k));
    }

    /// Persist index atomically via a sibling temp file, `sync_all`, and rename.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| format!("create index dir: {}", e))?;
            }
        }
        let mut body = format!(
            "format={}\nversion={}\npreset={}\n",
            INDEX_FORMAT_VERSION, self.version, self.preset
        );
        for (rel, e) in &self.entries {
            body.push_str(&format!(
                "e\t{}\t{}\t{}\t{}\n",
                e.size,
                e.mtime_secs,
                e.findings.len(),
                hex_encode(rel.as_bytes())
            ));
            for f in &e.findings {
                body.push_str(&format!(
                    "f\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                    hex_encode(f.fingerprint.as_bytes()),
                    hex_encode(f.rule_id.as_bytes()),
                    f.category.as_str(),
                    f.severity.as_str(),
                    f.confidence.as_str(),
                    hex_encode(f.title.as_bytes()),
                    hex_encode(f.file.as_bytes()),
                    f.line,
                    hex_encode(f.evidence.as_bytes()),
                    hex_encode(f.remediation.as_bytes()),
                ));
            }
        }
        let sum = fnv1a_hex(body.as_bytes());
        let content = format!("{}checksum={}\n", body, sum);

        let tmp_name = format!(
            "{}.tmp.{}",
            path.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("prism_index"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);
        {
            let mut file =
                File::create(&tmp_path).map_err(|e| format!("create temp index: {}", e))?;
            file.write_all(content.as_bytes())
                .map_err(|e| format!("write temp index: {}", e))?;
            file.sync_all()
                .map_err(|e| format!("sync temp index: {}", e))?;
        }
        // Windows `rename` fails if destination exists; replace cleanly only after temp is synced.
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        fs::rename(&tmp_path, path).map_err(|e| format!("commit temp index: {}", e))
    }

    /// Load index and verify FNV-1a checksum plus matching `(format, version, preset)`.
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
        idx.format_version.clear();
        let mut current_key: Option<String> = None;

        for line in body.lines() {
            if let Some(v) = line.strip_prefix("format=") {
                idx.format_version = v.to_string();
            } else if let Some(v) = line.strip_prefix("version=") {
                idx.version = v.to_string();
            } else if let Some(v) = line.strip_prefix("preset=") {
                idx.preset = v.to_string();
            } else if let Some(rest) = line.strip_prefix("e\t") {
                let mut parts = rest.splitn(4, '\t');
                let (Some(sz), Some(mt), Some(_fc), Some(rel_hex)) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                else {
                    return Err("malformed index entry record".to_string());
                };
                let size = sz
                    .parse::<u64>()
                    .map_err(|_| "invalid entry size".to_string())?;
                let mtime_secs = mt
                    .parse::<u64>()
                    .map_err(|_| "invalid entry mtime".to_string())?;
                let rel = hex_decode_utf8(rel_hex)?;
                idx.entries.insert(
                    rel.clone(),
                    IndexEntry {
                        size,
                        mtime_secs,
                        findings: Vec::new(),
                    },
                );
                current_key = Some(rel);
            } else if let Some(rest) = line.strip_prefix("f\t") {
                let key = current_key
                    .as_ref()
                    .ok_or_else(|| "orphan finding record in index".to_string())?;
                let f = decode_finding_line(rest)?;
                if let Some(entry) = idx.entries.get_mut(key) {
                    entry.findings.push(f);
                }
            }
        }

        if idx.format_version != INDEX_FORMAT_VERSION
            || idx.version != expected_version
            || idx.preset != expected_preset
        {
            return Err(format!(
                "incompatible index (format={}/{}, version={}/{}, preset={}/{})",
                idx.format_version,
                INDEX_FORMAT_VERSION,
                idx.version,
                expected_version,
                idx.preset,
                expected_preset
            ));
        }
        Ok(idx)
    }
}

fn file_stat(path: &Path) -> Option<(u64, u64)> {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Some((meta.len(), mtime))
}

fn decode_finding_line(rest: &str) -> Result<Finding, String> {
    let parts: Vec<&str> = rest.split('\t').collect();
    if parts.len() != 10 {
        return Err(format!(
            "malformed finding record (expected 10 fields, got {})",
            parts.len()
        ));
    }
    let category = Category::parse(parts[2]).ok_or_else(|| "invalid category".to_string())?;
    let severity = match parts[3] {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        "info" => Severity::Info,
        _ => return Err("invalid severity".to_string()),
    };
    let confidence = match parts[4] {
        "high" => Confidence::High,
        "medium" => Confidence::Medium,
        "low" => Confidence::Low,
        _ => return Err("invalid confidence".to_string()),
    };
    let line = parts[7]
        .parse::<usize>()
        .map_err(|_| "invalid line number".to_string())?;
    Ok(Finding {
        fingerprint: hex_decode_utf8(parts[0])?,
        rule_id: hex_decode_utf8(parts[1])?,
        category,
        severity,
        confidence,
        title: hex_decode_utf8(parts[5])?,
        file: hex_decode_utf8(parts[6])?,
        line,
        evidence: hex_decode_utf8(parts[8])?,
        remediation: hex_decode_utf8(parts[9])?,
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode_utf8(s: &str) -> Result<String, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd-length hex string".to_string());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = from_hex_digit(bytes[i]).ok_or_else(|| "invalid hex digit".to_string())?;
        let lo = from_hex_digit(bytes[i + 1]).ok_or_else(|| "invalid hex digit".to_string())?;
        out.push((hi << 4) | lo);
    }
    String::from_utf8(out).map_err(|_| "invalid utf-8 in hex field".to_string())
}

fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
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
    fn incremental_index_preserves_findings_and_rejects_tamper() {
        let dir = std::env::temp_dir().join(format!("prism_idx_v2_{}", now_unix_ms()));
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("a.rs");
        fs::write(&f, "fn main() {}\n").unwrap();

        let sample_finding = Finding {
            fingerprint: "fp-123".into(),
            rule_id: "PRISM-TEST".into(),
            category: Category::Sast,
            severity: Severity::High,
            confidence: Confidence::High,
            title: "Line\twith\ncontrol chars".into(),
            file: "a.rs".into(),
            line: 7,
            evidence: "eval(x)".into(),
            remediation: "Remove eval".into(),
        };

        let idx_path = dir.join("index.tsv");
        let mut idx = IncrementalIndex::new("11.1.0", "full");
        idx.record("a.rs", &f, vec![sample_finding.clone()]);
        idx.save(&idx_path).unwrap();

        let loaded = IncrementalIndex::load_verified(&idx_path, "11.1.0", "full").unwrap();
        let cached = loaded.get_unchanged("a.rs", &f).unwrap();
        assert_eq!(cached.findings, vec![sample_finding]);
        assert!(!loaded.is_unchanged("b.rs", &f));

        // Incompatible version rejected.
        assert!(IncrementalIndex::load_verified(&idx_path, "9.2.0", "full").is_err());

        // Modify file size -> invalidated.
        fs::write(&f, "fn main() { println!(\"changed\"); }\n").unwrap();
        assert!(!loaded.is_unchanged("a.rs", &f));

        // Tamper index -> rejected.
        let bad = fs::read_to_string(&idx_path).unwrap().replace("f\t", "z\t");
        fs::write(&idx_path, bad).unwrap();
        assert!(IncrementalIndex::load_verified(&idx_path, "11.1.0", "full").is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
