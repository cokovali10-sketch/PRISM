//! Crash-safe scan checkpoint save/load with integrity verification.
//!
//! Stores completed relative file paths plus metadata (`version`, `preset`, `target`)
//! protected by a deterministic FNV-1a checksum so corrupted or incompatible
//! checkpoints are rejected rather than silently resumed.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Persisted scan checkpoint state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanCheckpoint {
    pub version: String,
    pub target: String,
    pub preset: String,
    pub completed_files: BTreeSet<String>,
}

impl ScanCheckpoint {
    fn payload(&self) -> String {
        let mut out = format!(
            "version={}\ntarget={}\npreset={}\n",
            self.version, self.target, self.preset
        );
        for f in &self.completed_files {
            out.push_str("file=");
            out.push_str(f);
            out.push('\n');
        }
        out
    }

    /// Save checkpoint to disk with an appended integrity checksum line.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create checkpoint dir: {}", e))?;
        }
        let body = self.payload();
        let sum = fnv1a_hex(body.as_bytes());
        let content = format!("{}checksum={}\n", body, sum);
        fs::write(path, content).map_err(|e| format!("write checkpoint: {}", e))
    }

    /// Load and verify checkpoint checksum and matching `(version, preset)`.
    pub fn load_verified(
        path: &Path,
        expected_version: &str,
        expected_preset: &str,
    ) -> Result<Self, String> {
        let raw = fs::read_to_string(path).map_err(|e| format!("read checkpoint: {}", e))?;
        let (body, stored_sum) = raw
            .rsplit_once("checksum=")
            .ok_or_else(|| "checkpoint missing integrity checksum".to_string())?;
        let computed = fnv1a_hex(body.as_bytes());
        if computed != stored_sum.trim() {
            return Err("checkpoint integrity checksum mismatch".to_string());
        }

        let mut version = String::new();
        let mut target = String::new();
        let mut preset = String::new();
        let mut completed_files = BTreeSet::new();
        for line in body.lines() {
            if let Some(v) = line.strip_prefix("version=") {
                version = v.to_string();
            } else if let Some(v) = line.strip_prefix("target=") {
                target = v.to_string();
            } else if let Some(v) = line.strip_prefix("preset=") {
                preset = v.to_string();
            } else if let Some(v) = line.strip_prefix("file=") {
                completed_files.insert(v.to_string());
            }
        }
        if version != expected_version || preset != expected_preset {
            return Err(format!(
                "incompatible checkpoint (version={}/{}, preset={}/{})",
                version, expected_version, preset, expected_preset
            ));
        }

        Ok(Self {
            version,
            target,
            preset,
            completed_files,
        })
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
    fn saves_verifies_and_rejects_tampered_or_incompatible_checkpoint() {
        let dir = std::env::temp_dir().join(format!("prism_ckpt_{}", now_unix_ms()));
        let file = dir.join("checkpoint.txt");
        let mut cp = ScanCheckpoint {
            version: "6.1.0".into(),
            target: ".".into(),
            preset: "full".into(),
            completed_files: BTreeSet::new(),
        };
        cp.completed_files.insert("src/main.rs".into());
        cp.save(&file).unwrap();

        let loaded = ScanCheckpoint::load_verified(&file, "6.1.0", "full").unwrap();
        assert_eq!(loaded, cp);

        assert!(ScanCheckpoint::load_verified(&file, "6.1.0", "quick").is_err());

        let tampered = fs::read_to_string(&file)
            .unwrap()
            .replace("main.rs", "evil.rs");
        fs::write(&file, tampered).unwrap();
        assert!(ScanCheckpoint::load_verified(&file, "6.1.0", "full").is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
