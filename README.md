# PRISM v8.1.0

**One scanner. Every target. Zero blind spots.**

PRISM is a zero-dependency, local-first universal diagnostic, security, structural C/Linux auditing, math/physics analysis, and MCP platform written in Rust (edition 2021).

## Highlights
- **Zero external runtime dependencies** across **9 workspace crates**.
- **Structural C/Linux Analyzer (`prism-c-audit`)**: comment/string-stripping C lexer + **9 rules** (`PRISM-C-UNBOUNDED-COPY`, `PRISM-C-ALLOC-OVERFLOW` with binary-vs-unary `*` distinction, `PRISM-C-COPY-USER-UNCHECKED`, `PRISM-C-DEREF-BEFORE-CHECK`, `PRISM-C-CMD-INJECTION`, `PRISM-C-FORMAT-STRING`, `PRISM-C-DOUBLE-FREE`, `PRISM-C-UNCHECKED-MALLOC`, `PRISM-C-USE-AFTER-FREE`) validated by a differential `vulnerable`/`fixed` CVE-pair test suite.
- **Grouped Diagnostic Suites (`prism suite`)**: `vulns`, `flaws`, `malware`, `cache`, `errors`, `all` (including C/Linux counts and expired ISO dates).
- **Split & Explainable Scoring**: independent `security_score`/`security_grade` and `quality_score`/`quality_grade` (`explain_scores()`).
- **13 registered analyzers**: Secrets (word-boundary + AWS example guard), context-aware Heuristic SAST (static vs dynamic `.innerHTML`), Config/Dockerfile, Privacy/PII, Code Quality, AI Safety, SCA & CycloneDX 1.5 SBOM, Offline Advisory Matcher, Log Intelligence (`FFT` / `Z-score` / `CUSUM`), Dependency Graph (`Tarjan SCC` / `PageRank` / `fan-in` / `fan-out`), IaC (K8s, Terraform, GitHub Actions), SQLite 3 Header Diagnostics, Database URI/TLS Auditor (6 engines), and Expired Date Detector.
- **Static Antivirus Intelligence (`prism-antivirus`)**: PE32/PE32+, ELF32/ELF64, Mach-O headers, YARA-style matcher, entropy, opt-in `clamscan`/`yara` runner with truthful `EngineExecState`.
- **Native Windows Security Audit (`prism system --audit`)**: read-only `SecurityCenter2` AV products, Firewall profiles, non-loopback listening ports, `HKCU\Run` autorun count.
- **Parallel, Checkpoint-Safe Pipeline**: `SymlinkPolicy::NeverFollow`, `ScanBudget`, `CancellationToken`, `ScanCheckpoint` (FNV-1a integrity), byte-for-byte duplicate check (`prism storage`), skips `site-packages` & `.cargo/registry`.
- **Strict JSON-RPC 2.0 MCP Server (`prism mcp`)**: custom RFC 8259 parser (`-32700`), **18 typed tools**, `resources`, and `prompts`.
- **Hardened Loopback Glassmorphism UI (`prism ui` / `prism desktop`)**: `127.0.0.1` only, Origin guard, bounded `File::take()` reads, SSRF IP blocker (IPv4/IPv6/mapped), 16 KiB header cap.

## Quick Start
```bash
cargo build --release --bin prism
./target/release/prism suite all .
./target/release/prism c-audit ./src
./target/release/prism system --audit
./target/release/prism doctor
./target/release/prism accuracy
./target/release/prism mcp
./target/release/prism desktop .
```

## Verification
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License
MIT
