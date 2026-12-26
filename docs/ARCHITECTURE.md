# PRISM Architecture

PRISM is a zero-dependency, local-first universal diagnostic, security, math/physics analysis, and MCP platform written in Rust (edition 2021).

## Workspace Crates

| Crate | Responsibility |
|---|---|
| `prism-core` | Core domain model (`Finding`, `Severity`, `Confidence`, `Category`, `ScanSummary`, `ScanReport`), `Analyzer` trait and `AnalyzerMeta`, FNV-1a fingerprinting, JSON/SARIF 2.1.0/Markdown exporters, `json_escape`. |
| `prism-math` | Information theory (`shannon_entropy`, `sliding_entropy`, `byte_distribution`, `kl_divergence`, `byte_diversity_ratio`), graph theory (`DirectedGraph` with Tarjan SCC & PageRank), signal processing (Radix-2 Cooley-Tukey FFT, Z-score, CUSUM), Bayesian risk fusion, Euler characteristic. |
| `prism-graph` | Polyglot local import extraction (Python, Rust, Go, JS/TS) feeding Tarjan SCC cycle detection and PageRank blast-radius ranking. |
| `prism-analyzers` | Rule-based analyzers (secrets, SAST, config, privacy, quality, AI safety), Aho-Corasick multi-pattern matcher, SCA lockfile parser & CycloneDX 1.5 SBOM exporter, Log Intelligence engine powered by `prism-math`. |
| `prism-engine` | Directory scanner, `ScanOptions` / `ScanMode`, `.prismignore` and `prism.toml` config loader, `.prism-baseline.txt` filtering, scan history (`.prism-cache/history.jsonl`), read-only system diagnostics. |
| `prism-ui` | Local loopback HTTP server (`127.0.0.1:<port>`) with Glassmorphism dashboard and JSON/SARIF/Markdown API endpoints. |
| `prism-cli` | Unified CLI binary (`prism`), native chromeless desktop launcher, and stdio JSON-RPC 2.0 MCP server. |

## Data Flow

```text
Target Path / File / Log / Lockfile
        │
        ▼
  prism-engine (PrismConfig + .prismignore + ScanOptions + baseline)
        │
        ├──► prism-analyzers (Analyzer registry + Aho-Corasick + SCA + Log Intelligence)
        ├──► prism-graph     (polyglot imports → DirectedGraph → Tarjan SCC & PageRank)
        └──► prism-math      (Shannon entropy, sliding heatmap, FFT, Z-score, CUSUM, Bayes)
        │
        ▼
  prism-core (ScanReport → Health Score 0–100 / Grade A–F → JSON / SARIF 2.1.0 / Markdown)
        │
        ├──► prism-cli (stdout / exit codes / MCP stdio JSON-RPC 2.0)
        └──► prism-ui  (127.0.0.1 HTTP API & Glassmorphism Dashboard)
```

## Design Principles

1. **Zero external runtime dependencies** in core crates — fast cold compiles, tiny release binary, minimal supply-chain surface.
2. **Local-first & read-only by default** — never modifies scanned targets, never exposes secret values in output or logs.
3. **Composable `Analyzer` trait** — every analyzer exposes metadata (`id`, `name`, `category`, `version`, `supported_targets`) and can be queried via CLI, UI, and MCP.
4. **Honest limitations** — heuristic checks and regex/substring rules report confidence levels and never claim zero false positives or CVE coverage without a live advisory database.
