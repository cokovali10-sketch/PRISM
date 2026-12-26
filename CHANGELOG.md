# Changelog

## [3.0.0] - 2026-12-26
### Added
- `Analyzer` trait & `AnalyzerMeta` registry in `prism-core` / `prism-analyzers` (11 registered analyzers).
- Zero-dependency Aho-Corasick multi-pattern matcher (`crates/prism-analyzers/src/aho_corasick.rs`).
- Offline SCA lockfile parser (`Cargo.lock`, `package-lock.json`, `requirements.txt`, `go.sum`), CycloneDX 1.5 JSON SBOM export, and offline advisory matcher (`--advisories <file>`).
- Log Intelligence engine wiring `FFT`, `Z-score`, `CUSUM`, and `Shannon entropy` to `.log`/`.jsonl` files (`prism logs`).
- Container & Cloud IaC analyzer (`prism.iac`): Kubernetes YAML, Terraform, GitHub Actions.
- Constant-memory SQLite 3 header diagnostics (`prism db`).
- Bounded-worker parallel scanner (`std::thread::scope` + streaming 64 KiB reader) in `crates/prism-engine/src/scanner.rs`.
- `prism.toml` config parser, `--exclude-tests` / `--include-tests`, inline `prism-ignore` suppression, `.prism-cache/history.jsonl`.
- Read-only `prism system` diagnostics (names only, never secret values).
- Reproducible `prism bench` command (`scan`, `graph`, `sca`).
- Expanded stdio JSON-RPC 2.0 MCP server (10 tools, `resources`, `prompts`, `notifications/initialized`).
- Glassmorphism UI upgraded with **SCA / SBOM** and **Log Signals** tabs plus `/api/sca`, `/api/logs`, `/api/analyzers`, `/api/system`.
- Portable Agent Skill (`integrations/skills/prism/SKILL.md`).
- Engineering docs: `ARCHITECTURE.md`, `ROADMAP.md`, `TEST_STRATEGY.md`, `SECURITY_MODEL.md`, `ANALYZER_CATALOG.md`, `MCP_SPECIFICATION.md`.
- Unit tests across all 7 workspace crates including `prism-cli`.

## [2.0.0]
- Added `prism-graph` (Tarjan SCC cycles + PageRank blast radius), `git-scan`, native desktop window launcher, and Glass UI Graph tab.

## [1.0.0]
- Added `prism-math` engine, `prism math`/`diff`/`mcp` CLI commands, release workflow, and docs.

## [0.1.0]
- Initial zero-dependency Rust scanner with 6 analyzers, A–F health score, SARIF 2.1.0, baseline, and web UI.
