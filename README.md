# PRISM

> *One scanner. Every target. Zero blind spots.*

**PRISM** is a zero-dependency Rust universal local-first scanner combining **security, secrets, SAST, misconfigurations, privacy/PII, code quality, AI prompt-safety** with a **mathematical & physics analysis engine (`prism-math`)**, a built-in dark-mode web dashboard, an MCP server, baseline filtering, health grading (A–F), and SARIF 2.1.0 export.

## Crates (6 crates, 0 external dependencies)

| Crate | Purpose |
|---|---|
| `prism-core` | Finding model, A–F health score, FNV-1a fingerprints, JSON/SARIF 2.1.0/Markdown export |
| `prism-math` | Shannon entropy, sliding heatmap, KL-divergence, Tarjan SCC, PageRank, Radix-2 FFT, Z-score, CUSUM, Bayesian risk fusion, Euler characteristic |
| `prism-analyzers` | 6 analyzers: `secrets`, `sast`, `config`, `privacy`, `quality`, `ai-safety` |
| `prism-engine` | Recursive scanner, presets (`quick`, `security`, `full`), `.prismignore`, baseline filtering |
| `prism-ui` | Zero-dependency local dark-mode HTTP dashboard (`prism ui`) |
| `prism-cli` | Single `prism` binary (`scan`, `baseline`, `math`, `diff`, `mcp`, `ui`, `version`) |

## Quick Start

```bash
cargo build --release --bin prism
cargo test --workspace

# Full scan (A-F health score)
prism scan .

# Security preset + SARIF 2.1.0 for GitHub Security tab
prism scan . --preset security --format sarif > prism.sarif

# Mathematical entropy & packing analysis of any file/binary
prism math target/release/prism.exe

# Compare two scan JSON reports
prism diff old.json new.json

# Baseline filtering
prism baseline . --out .prism-baseline.txt
prism scan . --baseline .prism-baseline.txt

# Launch dark-mode web UI (http://127.0.0.1:8788)
prism ui . --port 8788

# Start stdio JSON-RPC 2.0 MCP server for AI coding agents
prism mcp
```

## Documentation
- [Mathematical & Physics Engine](docs/MATH_ENGINE.md)
- [Changelog](CHANGELOG.md)

## License
MIT
