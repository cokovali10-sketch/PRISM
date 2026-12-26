//! Isolated Verification Test Environment (inspired by MATRIX).
//! Generates a temporary workspace containing labeled vulnerable and clean fixtures
//! for reproducible end-to-end validation of PRISM analyzers.

use std::fs;
use std::path::{Path, PathBuf};

/// Temporary sandbox directory that cleans itself up on drop.
pub struct TestEnv {
    pub path: PathBuf,
}

impl TestEnv {
    /// Create a fresh verification environment populated with safe & vulnerable fixtures.
    pub fn create_default() -> Result<Self, String> {
        let dir = std::env::temp_dir().join(format!("prism_env_{}", prism_core::now_unix_ms()));
        fs::create_dir_all(&dir).map_err(|e| format!("create test env: {}", e))?;

        let files: &[(&str, &str)] = &[
            (
                "clean.py",
                "def add(a: int, b: int) -> int:\n    return a + b\n",
            ),
            ("vuln_shell.py", "subprocess.run(cmd, shell=True)\n"), // prism-ignore
            ("vuln_expired.toml", "cert_expires = \"2023-01-01\"\n"), // prism-ignore
            ("Dockerfile", "FROM alpine:latest\nUSER root\n"),      // prism-ignore
            ("clean_app.c", "int add(int a, int b) { return a + b; }\n"),
            ("vuln_c.c", "void f(char *d, char *s) { strcpy(d, s); }\n"),
        ];
        for (rel, body) in files {
            fs::write(dir.join(rel), body).map_err(|e| format!("write {}: {}", rel, e))?;
        }
        Ok(Self { path: dir })
    }

    pub fn root(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan_target;

    #[test]
    fn creates_isolated_env_and_detects_planted_issues() {
        let env = TestEnv::create_default().unwrap();
        let rep = scan_target(env.root(), "full", None).unwrap();
        assert!(rep.summary.files_scanned >= 5);
        assert!(rep.summary.total_findings >= 3);
        let root_copy = env.root().to_path_buf();
        drop(env);
        assert!(!root_copy.exists());
    }
}
