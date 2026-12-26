# PRISM Engineering Roadmap

Last updated: 2026-12-26 (verified against `cargo clippy -D warnings`, `cargo test --workspace` — 19 passed, and release build 679.5 KB).

## Completed (v0.1.0 – v2.0 + Evolution Pass)
- [x] Core data model, health score (0–100, Grade A–F), FNV-1a fingerprinting, JSON/SARIF 2.1.0/Markdown export (`prism-core`).
- [x] Composable `Analyzer` trait & `AnalyzerMeta` registry (`prism-core`, `prism-analyzers` — 9 registered analyzers).
- [x] Math & physics engines: Shannon entropy, sliding entropy, byte distribution, KL divergence, Tarjan SCC, PageRank, Radix-2 Cooley-Tukey FFT, Z-score, CUSUM, Bayesian risk, Euler characteristic (`prism-math`).
- [x] Polyglot dependency graph (Python, Rust, Go, JS/TS) with Tarjan cycles & PageRank (`prism-graph`).
- [x] 6 built-in analyzer categories: secrets, SAST, config, privacy, quality, AI safety (`prism-analyzers`).
- [x] Zero-dependency Aho-Corasick multi-pattern matcher (`crates/prism-analyzers/src/aho_corasick.rs`).
- [x] Offline SCA lockfile parser (`Cargo.lock`, `package-lock.json`, `requirements.txt`, `go.sum`) + CycloneDX 1.5 SBOM JSON export (`crates/prism-analyzers/src/sca.rs`).
- [x] Log Intelligence engine wiring `FFT`, `Z-score`, `CUSUM`, and `Shannon entropy` to `.log`/`.jsonl` files (`crates/prism-analyzers/src/logs.rs`).
- [x] Engine with presets (`quick`, `security`, `full`), `prism.toml` config loader, `.prismignore`, `ScanOptions` (`--exclude-tests`/`--include-tests`), baseline filtering, and scan history (`.prism-cache/history.jsonl`).
- [x] Read-only cross-platform system diagnostics (`prism system`, env var **names** only).
- [x] Expanded stdio JSON-RPC 2.0 MCP server (9 tools + `resources` + `prompts` + `notifications/initialized`).
- [x] Glassmorphism local HTTP UI with **Findings**, **Graph & PageRank**, **SCA / SBOM**, **Log Signals**, **Entropy Heatmap**, **Web / URL**, and **Environment** tabs + `/api/analyzers` and `/api/system`.
- [x] Agent skill template (`integrations/skills/prism/SKILL.md`).
- [x] Architecture & engineering docs (`ARCHITECTURE.md`, `ROADMAP.md`, `TEST_STRATEGY.md`, `SECURITY_MODEL.md`, `ANALYZER_CATALOG.md`, `MCP_SPECIFICATION.md`).
- [x] Unit tests across all 7 crates (19 passed, 0 failed, including `prism-cli`).
- [x] GitHub Actions CI & cross-platform release workflow.

## Planned (Next Iterations)
- [ ] Streaming chunked scanner & bounded worker pool for multi-GB repositories (e.g. Linux kernel).
- [ ] Offline advisory database import (OSV/NVD JSON) for SCA CVE matching.
- [ ] Suppress self-match rule literals inside analyzer definitions/docs via `#[prism-ignore]` or rule-engine metadata.
- [ ] SQLite/database offline schema & integrity diagnostics.
- [ ] Container & cloud IaC analyzers (Terraform, Kubernetes manifests, GitHub Actions permissions).
- [ ] Continuous benchmark suite tracked across commits.
