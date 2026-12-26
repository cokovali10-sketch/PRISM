# PRISM Test Audit

**Current baseline (commit `4392b76`):** 23 passed, 0 failed, 0 Clippy warnings (`-D warnings`).

| Crate | Unit Tests | Gaps Identified |
|---|---|---|
| `prism-core` | 1 | Missing analyzer accuracy metrics tests (`Precision/Recall/F1/FPR/FNR`) |
| `prism-math` | 3 | Missing Jensen-Shannon divergence & IQR outlier tests |
| `prism-graph` | 1 | Missing empty/disconnected graph edge cases |
| `prism-analyzers` | 11 | Solid coverage for Aho-Corasick, SCA, advisories, logs, IaC, SQLite, SAST, secrets |
| `prism-engine` | 4 | Missing storage cleanup/duplicate & cross-analyzer correlation tests |
| `prism-ui` | 1 | Dispatches core routes; needs new API coverage as added |
| `prism-cli` | 2 | Missing end-to-end binary **integration tests** (`tests/integration.rs`) |

## Action Plan
1. Add `crates/prism-core/src/metrics.rs` with confusion-matrix evaluation (`Precision`, `Recall`, `F1`, `FPR`, `FNR`).
2. Add comprehensive unit tests for `prism-antivirus` (valid & malformed PE/ELF/Mach-O headers, YARA literal rules, verdict classification).
3. Add unit tests for `storage.rs` (temp/cache detection, size-grouped duplicate detection, safe read-only preview) and `intelligence.rs` (dedup + PageRank risk correlation).
4. Add `crates/prism-cli/tests/integration.rs` invoking the real compiled `prism` binary on synthetic fixtures.
