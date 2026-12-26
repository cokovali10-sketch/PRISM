# PRISM Engineering Roadmap

Last updated: 2026-12-26 (PRISM v3.0.0 — all planned phases complete).

## Completed (v0.1.0 – v3.0.0)
- [x] Core data model, health score (0–100, Grade A–F), FNV-1a fingerprinting, JSON/SARIF 2.1.0/Markdown export (`prism-core`).
- [x] Composable `Analyzer` trait & `AnalyzerMeta` registry (`prism-core`, `prism-analyzers` — 11 registered analyzers).
- [x] Math & physics engines: Shannon entropy, sliding entropy, byte distribution, KL divergence, Tarjan SCC, PageRank, Radix-2 Cooley-Tukey FFT, Z-score, CUSUM, Bayesian risk, Euler characteristic (`prism-math`).
- [x] Polyglot dependency graph (Python, Rust, Go, JS/TS) with Tarjan cycles & PageRank (`prism-graph`).
- [x] 6 built-in analyzer categories: secrets, SAST, config, privacy, quality, AI safety (`prism-analyzers`).
- [x] Zero-dependency Aho-Corasick multi-pattern matcher (`crates/prism-analyzers/src/aho_corasick.rs`).
- [x] Offline SCA lockfile parser (`Cargo.lock`, `package-lock.json`, `requirements.txt`, `go.sum`), CycloneDX 1.5 SBOM JSON export, and offline advisory matcher (`--advisories`).
- [x] Log Intelligence engine wiring `FFT`, `Z-score`, `CUSUM`, and `Shannon entropy` to `.log`/`.jsonl` files (`crates/prism-analyzers/src/logs.rs`).
- [x] Container & Cloud IaC analyzers: Kubernetes YAML, Terraform, GitHub Actions (`crates/prism-analyzers/src/iac.rs`).
- [x] Constant-memory SQLite 3 header & consistency diagnostics (`crates/prism-analyzers/src/db.rs`).
- [x] Bounded-worker parallel scanner (`std::thread::scope` + streaming 64 KiB reader) (`crates/prism-engine/src/scanner.rs`).
- [x] Inline `prism-ignore` suppression for rule literals/tests.
- [x] Engine with presets (`quick`, `security`, `full`), `prism.toml` config loader, `.prismignore`, `ScanOptions` (`--exclude-tests`/`--include-tests`), baseline filtering, and scan history (`.prism-cache/history.jsonl`).
- [x] Read-only cross-platform system diagnostics (`prism system`, env var **names** only).
- [x] Reproducible `prism bench` command (`scan`, `graph`, `sca`).
- [x] Expanded stdio JSON-RPC 2.0 MCP server (10 tools + `resources` + `prompts` + `notifications/initialized`).
- [x] Glassmorphism local HTTP UI with **Findings**, **Graph & PageRank**, **SCA / SBOM**, **Log Signals**, **Entropy Heatmap**, **Web / URL**, and **Environment** tabs + `/api/analyzers` and `/api/system`.
- [x] Agent skill template (`integrations/skills/prism/SKILL.md`).
- [x] Complete docs (`ARCHITECTURE.md`, `ROADMAP.md`, `TEST_STRATEGY.md`, `SECURITY_MODEL.md`, `ANALYZER_CATALOG.md`, `MCP_SPECIFICATION.md`, `README.md`, `CHANGELOG.md`).
- [x] Version synced to `3.0.0` in `Cargo.toml`.
- [x] Unit tests across all 7 crates (including `prism-cli`).
- [x] GitHub Actions CI & cross-platform release workflow.

## Notes on Scope
- Offline-only by design: CVE matching requires a user-supplied advisory file (`--advisories`), and URL header checks in the UI support `http://` only.
