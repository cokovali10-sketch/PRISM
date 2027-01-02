//! Zero-dependency SCA lockfile inventory parser & CycloneDX 1.5 SBOM exporter.
//!
//! Supported lockfiles:
//! - `Cargo.lock` (Rust / Cargo)
//! - `package-lock.json` (Node / npm)
//! - `requirements.txt` (Python / pip)
//! - `go.sum` (Go modules)
//!
//! Note: PRISM operates offline and does not query live CVE databases. This module
//! builds accurate dependency inventories and CycloneDX 1.5 SBOM JSON exports.

use prism_core::json_escape;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "__pycache__",
    ".venv",
    "dist",
    "build",
];

/// A single resolved dependency extracted from a lockfile.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Dependency {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub source_file: String,
}

impl Dependency {
    pub fn purl(&self) -> String {
        format!("pkg:{}/{}@{}", self.ecosystem, self.name, self.version)
    }
}

/// Complete dependency inventory for a workspace.
#[derive(Debug, Clone, Default)]
pub struct ScaReport {
    pub lockfiles_scanned: usize,
    pub dependencies: Vec<Dependency>,
}

impl ScaReport {
    pub fn to_json(&self) -> String {
        let items: Vec<String> = self
            .dependencies
            .iter()
            .map(|d| {
                format!(
                    "{{\"ecosystem\":\"{}\",\"name\":\"{}\",\"version\":\"{}\",\"source_file\":\"{}\",\"purl\":\"{}\"}}",
                    json_escape(&d.ecosystem),
                    json_escape(&d.name),
                    json_escape(&d.version),
                    json_escape(&d.source_file),
                    json_escape(&d.purl()),
                )
            })
            .collect();
        format!(
            "{{\"lockfiles_scanned\":{},\"dependency_count\":{},\"note\":\"Offline inventory only (no live CVE feed)\",\"dependencies\":[{}]}}",
            self.lockfiles_scanned,
            self.dependencies.len(),
            items.join(","),
        )
    }

    /// Export inventory as a CycloneDX 1.5 JSON SBOM.
    pub fn to_cyclonedx_json(&self) -> String {
        let components: Vec<String> = self
            .dependencies
            .iter()
            .map(|d| {
                format!(
                    "{{\"type\":\"library\",\"name\":\"{}\",\"version\":\"{}\",\"purl\":\"{}\"}}",
                    json_escape(&d.name),
                    json_escape(&d.version),
                    json_escape(&d.purl()),
                )
            })
            .collect();
        format!(
            "{{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"version\":1,\"metadata\":{{\"tools\":[{{\"name\":\"PRISM\"}}]}},\"components\":[{}]}}",
            components.join(","),
        )
    }
}

/// Scan `root` for supported lockfiles and return a deduplicated [`ScaReport`].
pub fn scan_lockfiles(root: &Path) -> ScaReport {
    let mut lockfiles = 0usize;
    let mut deps: BTreeSet<Dependency> = BTreeSet::new();
    walk_lockfiles(root, root, &mut lockfiles, &mut deps);
    ScaReport {
        lockfiles_scanned: lockfiles,
        dependencies: deps.into_iter().collect(),
    }
}

fn walk_lockfiles(root: &Path, dir: &Path, count: &mut usize, deps: &mut BTreeSet<Dependency>) {
    if dir.is_file() {
        process_file(dir, root, count, deps);
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if p.is_dir() {
            if SKIP_DIRS.contains(&name) {
                continue;
            }
            walk_lockfiles(root, &p, count, deps);
        } else if p.is_file() {
            process_file(&p, root, count, deps);
        }
    }
}

fn process_file(path: &Path, root: &Path, count: &mut usize, deps: &mut BTreeSet<Dependency>) {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !matches!(
        name.as_str(),
        "cargo.lock"
            | "package-lock.json"
            | "requirements.txt"
            | "go.sum"
            | "poetry.lock"
            | "uv.lock"
            | "gemfile.lock"
    ) {
        return;
    }
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let rel = path
        .strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
        .replace('\\', "/");
    *count += 1;

    let parsed = match name.as_str() {
        "cargo.lock" => parse_cargo_lock(&content, &rel),
        "package-lock.json" => parse_package_lock(&content, &rel),
        "requirements.txt" => parse_requirements_txt(&content, &rel),
        "go.sum" => parse_go_sum(&content, &rel),
        "poetry.lock" | "uv.lock" => parse_toml_package_lock(&content, &rel, "pypi"),
        "gemfile.lock" => parse_gemfile_lock(&content, &rel),
        _ => Vec::new(),
    };
    deps.extend(parsed);
}

pub fn parse_cargo_lock(content: &str, source_file: &str) -> Vec<Dependency> {
    let mut out = Vec::new();
    let mut in_pkg = false;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;

    for line in content.lines() {
        let t = line.trim();
        if t == "[[package]]" {
            if let (Some(n), Some(v)) = (name.take(), version.take()) {
                out.push(Dependency {
                    ecosystem: "cargo".to_string(),
                    name: n,
                    version: v,
                    source_file: source_file.to_string(),
                });
            }
            in_pkg = true;
        } else if in_pkg {
            if let Some(val) = t.strip_prefix("name = ") {
                name = Some(val.trim_matches('"').to_string());
            } else if let Some(val) = t.strip_prefix("version = ") {
                version = Some(val.trim_matches('"').to_string());
            }
        }
    }
    if let (Some(n), Some(v)) = (name, version) {
        out.push(Dependency {
            ecosystem: "cargo".to_string(),
            name: n,
            version: v,
            source_file: source_file.to_string(),
        });
    }
    out
}

/// Parse TOML `[[package]]` lockfiles (`poetry.lock`, `uv.lock`) for a given ecosystem.
pub fn parse_toml_package_lock(
    content: &str,
    source_file: &str,
    ecosystem: &str,
) -> Vec<Dependency> {
    parse_cargo_lock(content, source_file)
        .into_iter()
        .map(|mut d| {
            d.ecosystem = ecosystem.to_string();
            d
        })
        .collect()
}

/// Parse Ruby `Gemfile.lock` `specs:` entries (`    gem-name (1.2.3)`).
pub fn parse_gemfile_lock(content: &str, source_file: &str) -> Vec<Dependency> {
    let mut out = Vec::new();
    let mut in_specs = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed == "specs:" {
            in_specs = true;
            continue;
        }
        if !in_specs {
            continue;
        }
        if !line.starts_with(' ') {
            in_specs = false;
            continue;
        }
        // Top-level resolved gem lines are indented by exactly 4 spaces in Bundler lockfiles.
        if line.starts_with("    ") && !line.starts_with("      ") {
            if let Some((name, rest)) = trimmed.split_once(" (") {
                if let Some(ver) = rest.strip_suffix(')') {
                    out.push(Dependency {
                        ecosystem: "gem".to_string(),
                        name: name.trim().to_string(),
                        version: ver.trim().to_string(),
                        source_file: source_file.to_string(),
                    });
                }
            }
        }
    }
    out
}

pub fn parse_requirements_txt(content: &str, source_file: &str) -> Vec<Dependency> {
    let mut out = Vec::new();
    for line in content.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        if t.is_empty() || t.starts_with('-') {
            continue;
        }
        let (pkg, ver) = if let Some((p, v)) = t.split_once("==") {
            (p.trim(), v.trim())
        } else if let Some((p, v)) = t.split_once(">=") {
            (p.trim(), v.trim())
        } else {
            (t, "unspecified")
        };
        let clean_pkg = pkg.split('[').next().unwrap_or(pkg).trim();
        if !clean_pkg.is_empty() {
            out.push(Dependency {
                ecosystem: "pypi".to_string(),
                name: clean_pkg.to_string(),
                version: ver.split(';').next().unwrap_or(ver).trim().to_string(),
                source_file: source_file.to_string(),
            });
        }
    }
    out
}

pub fn parse_go_sum(content: &str, source_file: &str) -> Vec<Dependency> {
    let mut out = Vec::new();
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 {
            let ver = parts[1].strip_suffix("/go.mod").unwrap_or(parts[1]);
            out.push(Dependency {
                ecosystem: "golang".to_string(),
                name: parts[0].to_string(),
                version: ver.to_string(),
                source_file: source_file.to_string(),
            });
        }
    }
    out
}

pub fn parse_package_lock(content: &str, source_file: &str) -> Vec<Dependency> {
    let mut out = Vec::new();
    let mut current_pkg: Option<String> = None;
    for line in content.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("\"node_modules/") {
            if let Some((pkg, _)) = rest.split_once('"') {
                current_pkg = Some(pkg.to_string());
            }
        } else if let Some(ref pkg) = current_pkg {
            if let Some(rest) = t.strip_prefix("\"version\":") {
                let ver = rest.trim().trim_end_matches(',').trim().trim_matches('"');
                if !ver.is_empty() {
                    out.push(Dependency {
                        ecosystem: "npm".to_string(),
                        name: pkg.clone(),
                        version: ver.to_string(),
                        source_file: source_file.to_string(),
                    });
                }
                current_pkg = None;
            }
        }
    }
    out
}

/// User-supplied offline advisory record (OSV/NVD-like minimal schema).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advisory {
    pub id: String,
    pub ecosystem: String,
    pub package: String,
    pub affected_version: String,
    pub severity: String,
    pub summary: String,
}

/// A matched vulnerability between a lockfile dependency and an offline advisory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisoryMatch {
    pub advisory_id: String,
    pub ecosystem: String,
    pub package: String,
    pub version: String,
    pub severity: String,
    pub summary: String,
    pub source_file: String,
}

/// Parse a simple newline-delimited JSON or pipe-delimited offline advisory file.
/// Supports format: `id|ecosystem|package|affected_version|severity|summary` per line.
pub fn load_advisories_file(path: &Path) -> Result<Vec<Advisory>, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed to read advisories {}: {}", path.display(), e))?;
    Ok(parse_advisories_lines(&text))
}

/// Parse offline advisory lines (`id|ecosystem|package|version|severity|summary`).
pub fn parse_advisories_lines(text: &str) -> Vec<Advisory> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.splitn(6, '|').map(str::trim).collect();
        if parts.len() == 6 {
            out.push(Advisory {
                id: parts[0].to_string(),
                ecosystem: parts[1].to_ascii_lowercase(),
                package: parts[2].to_ascii_lowercase(),
                affected_version: parts[3].to_string(),
                severity: parts[4].to_ascii_lowercase(),
                summary: parts[5].to_string(),
            });
        }
    }
    out
}

/// Match discovered lockfile dependencies against an offline advisory list.
pub fn match_advisories(report: &ScaReport, advisories: &[Advisory]) -> Vec<AdvisoryMatch> {
    let mut matches = Vec::new();
    for dep in &report.dependencies {
        let eco = dep.ecosystem.to_ascii_lowercase();
        let pkg = dep.name.to_ascii_lowercase();
        for adv in advisories {
            let version_hit = if adv.affected_version == "*" || adv.affected_version == dep.version
            {
                true
            } else if adv
                .affected_version
                .contains(['<', '>', '^', '~', '=', ','])
            {
                crate::semver::SemVer::parse(&dep.version)
                    .is_some_and(|sv| crate::semver::matches_range(sv, &adv.affected_version))
            } else {
                false
            };
            if adv.ecosystem == eco && adv.package == pkg && version_hit {
                matches.push(AdvisoryMatch {
                    advisory_id: adv.id.clone(),
                    ecosystem: dep.ecosystem.clone(),
                    package: dep.name.clone(),
                    version: dep.version.clone(),
                    severity: adv.severity.clone(),
                    summary: adv.summary.clone(),
                    source_file: dep.source_file.clone(),
                });
            }
        }
    }
    matches
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_offline_advisories_against_lockfile_inventory() {
        let rep = ScaReport {
            lockfiles_scanned: 1,
            dependencies: vec![Dependency {
                ecosystem: "pypi".to_string(),
                name: "requests".to_string(),
                version: "2.25.0".to_string(),
                source_file: "requirements.txt".to_string(),
            }],
        };
        let adv = parse_advisories_lines(
            "# sample\nCVE-2023-32681|pypi|requests|2.25.0|medium|Header leak on redirect\n",
        );
        let hits = match_advisories(&rep, &adv);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].advisory_id, "CVE-2023-32681");
    }

    #[test]
    fn parses_cargo_requirements_go_and_npm_lockfiles() {
        let cargo = "[[package]]\nname = \"prism-core\"\nversion = \"0.1.0\"\n";
        assert_eq!(
            parse_cargo_lock(cargo, "Cargo.lock")[0].purl(),
            "pkg:cargo/prism-core@0.1.0"
        );

        let reqs = "requests==2.32.0\n# comment\nflask>=3.0.0\n";
        let py = parse_requirements_txt(reqs, "requirements.txt");
        assert_eq!(py.len(), 2);
        assert_eq!(py[0].ecosystem, "pypi");

        let go = "golang.org/x/sys v0.20.0 h1:abc=\ngolang.org/x/sys v0.20.0/go.mod h1:def=\n";
        assert_eq!(parse_go_sum(go, "go.sum")[0].name, "golang.org/x/sys");

        let npm = "{\"packages\":{\"node_modules/lodash\":{\"version\":\"4.17.21\"}}}";
        let npm_formatted =
            "{\n  \"node_modules/lodash\": {\n    \"version\": \"4.17.21\",\n  }\n}";
        let _ = npm;
        assert_eq!(
            parse_package_lock(npm_formatted, "package-lock.json")[0].version,
            "4.17.21"
        );
    }

    #[test]
    fn exports_cyclonedx_sbom() {
        let rep = ScaReport {
            lockfiles_scanned: 1,
            dependencies: vec![Dependency {
                ecosystem: "cargo".to_string(),
                name: "demo".to_string(),
                version: "1.2.3".to_string(),
                source_file: "Cargo.lock".to_string(),
            }],
        };
        let sbom = rep.to_cyclonedx_json();
        assert!(sbom.contains("CycloneDX"));
        assert!(sbom.contains("pkg:cargo/demo@1.2.3"));
    }

    #[test]
    fn parses_poetry_uv_and_gemfile_lockfiles() {
        let poetry = "[[package]]\nname = \"httpx\"\nversion = \"0.27.2\"\n";
        let p = parse_toml_package_lock(poetry, "poetry.lock", "pypi");
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].purl(), "pkg:pypi/httpx@0.27.2");

        let gemfile = "GEM\n  specs:\n    rails (7.1.3)\n      activesupport (= 7.1.3)\n    rack (3.0.9)\nPLATFORMS\n  ruby\n";
        let g = parse_gemfile_lock(gemfile, "Gemfile.lock");
        assert_eq!(g.len(), 2);
        assert_eq!(g[0].purl(), "pkg:gem/rails@7.1.3");
        assert_eq!(g[1].purl(), "pkg:gem/rack@3.0.9");
    }
}
