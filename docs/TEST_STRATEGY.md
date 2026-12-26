# PRISM Test Strategy

## Goals
1. Every crate has deterministic, fast unit tests runnable offline via `cargo test --workspace`.
2. Zero warnings under `cargo clippy --workspace --all-targets -- -D warnings`.
3. Every new capability (config parsing, Aho-Corasick, SCA, Log Intelligence, MCP JSON-RPC, CLI helpers) includes positive and negative/edge-case tests.

## Test Layers
- **Unit tests** (`#[cfg(test)]` inside each crate):
  - `prism-core`: scoring, grading, fingerprinting, JSON/SARIF/Markdown exports, `AnalyzerMeta` registry helpers.
  - `prism-math`: entropy bounds, KL divergence identity, Tarjan cycle detection, PageRank normalization, FFT peak frequency, Z-score, CUSUM, Bayes, Euler characteristic.
  - `prism-graph`: cross-file import cycle detection and PageRank JSON serialization.
  - `prism-analyzers`: secret/SAST/config/privacy/quality/AI-safety detection, false-positive regression tests (Google Fonts URL, `fn eval`), Aho-Corasick exact matching & overlapping patterns, SCA lockfile parsers & CycloneDX export, Log Intelligence FFT/Z-score/CUSUM pipeline.
  - `prism-engine`: directory scan, `.prismignore`, baseline filtering, `prism.toml` parsing, `--exclude-tests`, history persistence, system diagnostics.
  - `prism-ui`: HTTP dispatch routes (`/`, `/api/scan`, `/api/graph`, `/api/entropy`, `/api/env`, `/api/logs`, `/api/sca`, `/api/analyzers`, `/api/system`).
  - `prism-cli`: flag parsing, JSON helpers, MCP JSON-RPC routing (`initialize`, `tools/list`, `tools/call`, `resources/list`, `prompts/list`), self-audit, diff, unknown method errors.
- **CLI Smoke Tests**: execute `target/release/prism.exe` against the PRISM repository itself (`self-audit`, `sca .`, `graph .`, `analyzers`, `system`, `mcp` over stdin/stdout).

## Known Gaps
- No automated benchmark harness or fuzzing target yet.
- URL header checks only support `http://` (TLS requires an external crate or system binary).
