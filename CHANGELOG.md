# Changelog

## 1.0.0 — 2026-12-26
- Added **`prism-math`** crate: Shannon entropy, sliding-window entropy heatmap, KL-divergence, byte diversity ratio, Tarjan SCC cycle detection, PageRank, Radix-2 Cooley-Tukey FFT, Z-score anomaly detector, CUSUM change-point detector, Bayesian risk fusion, and Euler characteristic.
- Added **`prism math <file>`**, **`prism diff <old.json> <new.json>`**, and **`prism mcp`** (stdio JSON-RPC 2.0 server).
- Added [MATH_ENGINE.md](docs/MATH_ENGINE.md) and cross-platform GitHub Release workflow (`.github/workflows/release.yml`).

## 0.1.0 — 2026-12-26
- Initial 5-crate zero-dependency Rust workspace (`prism-core`, `prism-analyzers`, `prism-engine`, `prism-ui`, `prism-cli`) with 6 analyzers, A–F health score, `.prismignore`, baseline filtering, JSON/SARIF/MD export, and local dark-mode web dashboard.
