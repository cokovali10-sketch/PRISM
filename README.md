# PRISM v5.1.0

**One scanner. Every target. Zero blind spots.**

PRISM is a zero-dependency, local-first universal diagnostic, security, math/physics analysis, and MCP platform written in Rust (edition 2021).

## Highlights
- **Zero external runtime dependencies** across **8 workspace crates**.
- **Split scoring model**: independent `security_score` / `security_grade` and `quality_score` / `quality_grade` (plus combined `score` / `grade`) in JSON, Markdown, and scan history.
- **12 registered analyzers**: Secrets, Heuristic SAST, Config/Dockerfile, Privacy/PII, Code Quality, AI Safety (prompt injection), SCA Lockfile Inventory & CycloneDX 1.5 SBOM, Offline Advisory Matcher, Log Intelligence (`FFT` / `Z-score` / `CUSUM`), Dependency Graph (`Tarjan SCC` / `PageRank`), Container/Cloud IaC (Kubernetes, Terraform, GitHub Actions), SQLite 3 Header Diagnostics, and Database URI/TLS Auditor (SQLite, PostgreSQL, MySQL, MariaDB, MongoDB, Redis).
- **Static Antivirus Intelligence (`prism-antivirus`)**: PE32/PE32+, ELF32/ELF64, Mach-O header parsers, lightweight YARA-style matcher, bounded entropy, external engine availability probe (`clamscan`, `yara`, Microsoft Defender), and honest verdict taxonomy.
- **Parallel & symlink-safe pipeline**: `scan_target()` uses the bounded `std::thread::scope` pool with 64 KiB streaming reads and skips symlinks in all directory walkers.
- **Hardened local Glassmorphism UI (`prism ui` / `prism desktop`)**: loopback-only `127.0.0.1`, Origin check, bounded `File::take()` reads, SSRF guard on link-local/unspecified/userinfo URLs, and 16 KiB header read cap.
- **Strict JSON-RPC 2.0 MCP Server (`prism mcp`)**: custom RFC 8259 recursive-descent JSON parser (`-32700` on malformed JSON, string & numeric IDs), **14 typed tools**, `resources`, and `prompts`.
- **Cross-Analyzer Intelligence & Storage**: dedup + PageRank-weighted risk correlation (`prism correlate`), read-only storage/cache/duplicate detector with byte-for-byte confirmation (`prism storage`).
- **Analyzer Quality Lab**: `prism accuracy` evaluates `analyze_file()` on an inline labeled corpus (counting extra unexpected findings as `FP`).

## Quick Start
```bash
cargo build --release --bin prism
./target/release/prism doctor
./target/release/prism scan . --preset security --exclude-tests
./target/release/prism accuracy
./target/release/prism correlate .
./target/release/prism storage .
./target/release/prism av ./target/release/prism
./target/release/prism graph .
./target/release/prism sca . --format sbom
./target/release/prism bench --scale 1000
./target/release/prism mcp
./target/release/prism desktop .
```

## Verification
```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Honest Limitations
- `prism accuracy` runs on a 20-case synthetic inline corpus — it verifies rule regressions, not real-world zero-day precision/recall.
- `prism-antivirus` runs local static heuristics only; external AV engines are detected by `prism doctor` but not automatically invoked during scans.
- CVE matching requires a user-supplied offline advisory file (`--advisories`).
- `quality_score` currently reflects `Category::Quality` findings only; graph/log/SQLite reports remain separate.

## License
MIT
