//! Offline supply-chain typosquatting detector (Levenshtein distance vs popular packages).

use crate::sca::ScaReport;
use prism_math::levenshtein;

/// A potential typosquatting package match found in a lockfile inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TyposquatHit {
    pub ecosystem: String,
    pub package: String,
    pub looks_like: &'static str,
    pub edit_distance: usize,
    pub source_file: String,
}

const POPULAR_NPM: &[&str] = &[
    "lodash",
    "express",
    "axios",
    "react",
    "typescript",
    "chalk",
    "commander",
    "moment",
    "webpack",
    "eslint",
    "prettier",
    "dotenv",
    "uuid",
    "jest",
];
const POPULAR_PYPI: &[&str] = &[
    "requests",
    "urllib3",
    "numpy",
    "pandas",
    "flask",
    "django",
    "fastapi",
    "pydantic",
    "pytest",
    "scipy",
    "cryptography",
    "colorama",
    "boto3",
    "pillow",
];
const POPULAR_CARGO: &[&str] = &[
    "serde",
    "tokio",
    "clap",
    "reqwest",
    "anyhow",
    "thiserror",
    "regex",
    "tracing",
    "axum",
    "chrono",
    "rand",
    "sha2",
];

/// Inspect an [`ScaReport`] for packages within edit distance 1 of well-known popular packages.
pub fn detect_typosquats(report: &ScaReport) -> Vec<TyposquatHit> {
    let mut out = Vec::new();
    for dep in &report.dependencies {
        let popular: &[&str] = match dep.ecosystem.as_str() {
            "npm" => POPULAR_NPM,
            "pypi" => POPULAR_PYPI,
            "cargo" => POPULAR_CARGO,
            _ => continue,
        };
        let pkg_lower = dep.name.to_ascii_lowercase();
        if popular.contains(&pkg_lower.as_str()) || pkg_lower.len() < 4 {
            continue;
        }
        for &target in popular {
            let d = levenshtein(&pkg_lower, target);
            if d == 1 {
                out.push(TyposquatHit {
                    ecosystem: dep.ecosystem.clone(),
                    package: dep.name.clone(),
                    looks_like: target,
                    edit_distance: d,
                    source_file: dep.source_file.clone(),
                });
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sca::Dependency;

    #[test]
    fn flags_single_edit_typosquat_and_ignores_exact_match() {
        let rep = ScaReport {
            lockfiles_scanned: 1,
            dependencies: vec![
                Dependency {
                    ecosystem: "npm".to_string(),
                    name: "lodas".to_string(),
                    version: "0.0.1".to_string(),
                    source_file: "package-lock.json".to_string(),
                },
                Dependency {
                    ecosystem: "pypi".to_string(),
                    name: "requests".to_string(),
                    version: "2.32.0".to_string(),
                    source_file: "requirements.txt".to_string(),
                },
                Dependency {
                    ecosystem: "cargo".to_string(),
                    name: "serd".to_string(),
                    version: "0.1.0".to_string(),
                    source_file: "Cargo.lock".to_string(),
                },
            ],
        };
        let hits = detect_typosquats(&rep);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].looks_like, "lodash");
        assert_eq!(hits[1].looks_like, "serde");
    }
}
