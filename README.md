# PRISM v3.0

**One scanner. Every target. Zero blind spots.**

PRISM is a zero-dependency, local-first universal diagnostic, security, math/physics analysis, and MCP platform written in Rust (edition 2021).

## Highlights
- **Zero external runtime dependencies** across all 7 workspace crates.
- **11 registered analyzers**: Secrets, Heuristic SAST, Config/Dockerfile, Privacy/PII, Code Quality, AI Safety (prompt injection), SCA Lockfile Inventory & CycloneDX 1.5 SBOM, Offline Advisory Matcher, Log Intelligence (`FFT` / `Z-score` / `CUSUM`), Dependency Graph (`Tarjan SCC` / `PageRank`), Container/Cloud IaC (Kubernetes, Terraform, GitHub Actions), and constant-memory SQLite 3 header diagnostics.
- **Bounded parallel scanner** (`std::thread::scope` + streaming 64 KiB reader) and inline `prism-ignore` suppression.
- **Aho-Corasick multi-pattern matcher** implemented from scratch.
- **MCP Server (`prism mcp`)**: stdio JSON-RPC 2.0 with 10 typed tools, `resources`, and `prompts`.
- **Glassmorphism Local UI (`prism ui` / `prism desktop`)**: 7 interactive tabs (`Findings`, `Graph & PageRank`, `SCA / SBOM`, `Log Signals`, `Entropy Heatmap`, `Web / URL`, `Environment`), bound strictly to `127.0.0.1`.
- **Portable Agent Skill**: [`integrations/skills/prism/SKILL.md`](integrations/skills/prism/SKILL.md).

## Quick Start
```bash
cargo build --release --bin prism
./target/release/prism scan . --preset full --exclude-tests
./target/release/prism graph .
./target/release/prism sca . --format sbom
./target/release/prism logs app.log
./target/release/prism db data.sqlite
./target/release/prism bench .
./target/release/prism system
./target/release/prism analyzers
./target/release/prism mcp
./target/release/prism desktop .
```

## Configuration (`prism.toml`)
```toml
preset = "full"
exclude_tests = false
max_file_bytes = 2097152
ignore = ["vendor", "generated"]
```

## Verification
```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Documentation
- [Architecture](docs/ARCHITECTURE.md)
- [Roadmap](docs/ROADMAP.md)
- [Analyzer Catalog](docs/ANALYZER_CATALOG.md)
- [MCP Specification](docs/MCP_SPECIFICATION.md)
- [Math Engine](docs/MATH_ENGINE.md)
- [Security Model](docs/SECURITY_MODEL.md)
- [Test Strategy](docs/TEST_STRATEGY.md)

## License
MIT
