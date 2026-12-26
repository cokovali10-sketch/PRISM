# PRISM Architecture Audit

**Baseline verified commit:** `4392b76` (ahead of original `dedb6ad` baseline)  
**Version:** `3.0.0`  
**External runtime dependencies:** `0` across all 7 existing crates.

## Crate Inventory
| Crate | Files | Responsibility | Status |
|---|---|---|---|
| `prism-core` | `lib.rs` | Domain model (`Finding`, `Severity`, `Confidence`, `Category`, `ScanReport`), `Analyzer` trait, FNV-1a fingerprinting, JSON/SARIF/Markdown exporters | Solid; needs quality metrics module (`Precision/Recall/F1`) |
| `prism-math` | `lib.rs` | Shannon entropy, sliding entropy, byte distribution, KL divergence, Tarjan SCC, PageRank, Radix-2 Cooley-Tukey FFT, Z-score, CUSUM, Bayes, Euler | Solid; adding Jensen-Shannon divergence & IQR outlier detection |
| `prism-graph` | `lib.rs` | Polyglot import extraction (Python, Rust, Go, JS/TS) → Tarjan SCC & PageRank | Solid; ready to feed cross-analyzer intelligence |
| `prism-analyzers` | `lib.rs`, `aho_corasick.rs`, `sca.rs`, `logs.rs`, `iac.rs`, `db.rs` | 11 registered analyzers, Aho-Corasick, SCA/SBOM + offline advisory matcher, Log Intelligence, K8s/TF/GHA IaC, SQLite header inspection | Solid; missing binary/malware static intelligence (`prism-antivirus`) |
| `prism-engine` | `lib.rs`, `scanner.rs`, `system.rs` | `PrismConfig` (`prism.toml`), `.prismignore`, baseline filtering, history JSONL, bounded parallel scanner, read-only system info | Solid; adding `storage.rs` & cross-analyzer `intelligence.rs` |
| `prism-ui` | `lib.rs` | Loopback HTTP Glassmorphism dashboard (7 tabs + REST API) | Working; needs integration tests across new routes |
| `prism-cli` | `main.rs` | CLI commands + stdio JSON-RPC 2.0 MCP server (10 tools) + desktop launcher | Working; needs `doctor`, `av`, `storage`, `correlate`, integration tests |

## Key Architectural Decisions
- Add a focused, zero-dependency `prism-antivirus` crate (PE/ELF/Mach-O header parsers, YARA-style literal rule matcher, entropy & verdict classifier).
- Add `storage.rs` and `intelligence.rs` inside `prism-engine` to avoid unnecessary crate fragmentation.
- Keep `prism-core` std-only with `metrics.rs` for real analyzer quality evaluation.
