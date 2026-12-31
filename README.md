<div align="center">

<img src="assets/hero.svg" alt="PRISM — Universal Zero-Dependency Rust Security & Diagnostic Scanner" width="100%" />

<p>
  <a href="https://github.com/cokovali10-sketch/PRISM/releases"><img src="https://img.shields.io/github/v/release/cokovali10-sketch/PRISM?style=flat-square&color=10b981" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Rust-2021-orange?style=flat-square&logo=rust" alt="Rust 2021" />
  <img src="https://img.shields.io/badge/dependencies-0-22d3ee?style=flat-square" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/tests-90%20passed-34d399?style=flat-square" alt="Tests" />
  <img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="MIT License" />
</p>

</div>

# PRISM v12.3.0

**One ~1.2 MB binary. Zero external dependencies. Local-first security, C/Linux audit, archive inspection, cache intelligence & MCP.**

Most tools do **one** thing and pull in hundreds of MB of runtimes. **PRISM** combines static security, C/Linux kernel bug checks, read-only archive scanning, storage/cache deduplication, mathematical anomaly detection, and a strict JSON-RPC 2.0 MCP server in a **single zero-dependency Rust binary**.

- **Zero runtime dependencies** (pure Rust 2021 `std` across **9 workspace crates**)
- **100% local & offline by default** (your code never leaves your machine)
- **Exact incremental scanning** (`cold_report == warm_report`, transactional FNV-1a checksummed index)
- **20 typed MCP tools** ready for AI agents (Claude Code, Antigravity, Gemini CLI, etc.)
- **Shareable reports**: standalone Glassmorphism **HTML**, **JSON**, **SARIF 2.1.0**, **Markdown**, and **SVG badges**

---

## 10-Second Quick Start

```bash
git clone https://github.com/cokovali10-sketch/PRISM
cd PRISM
cargo build --release --bin prism

# Generate a gorgeous standalone offline HTML report
./target/release/prism scan . --format html > prism-report.html

# One-command onboarding: creates prism.toml + GitHub Actions SARIF workflow
./target/release/prism init .

# Generate a live README SVG badge
./target/release/prism badge . --out prism-badge.svg

# Grouped diagnostic suite (vulns, flaws, malware, cache, errors)
./target/release/prism suite all .
```

---

## Why PRISM?

| Capability | Typical single-purpose tool | PRISM (single ~1.2 MB binary) |
|---|---|---|
| Secrets, SAST, IaC, AI-Safety | Gitleaks / Semgrep | Built-in (`14` analyzers) |
| Structural C/Linux bugs + taint | cppcheck / clang-tidy | Built-in (`10` rules + cross-file call graph) + opt-in adapters |
| Read-only `.zip`/`.tar` inspection | Separate script | Built-in (`prism archive`, no disk extraction, completeness status) |
| PE/ELF/Mach-O + section entropy | Custom YARA/PE scripts | Built-in (`prism av`) + opt-in ClamAV/YARA |
| Cache & exact duplicate cleanup | `ncdu` / `fdupes` | Built-in (`prism storage`, read-only manifest) |
| Exact incremental index | Rarely built-in | Built-in (`--index`, `--checkpoint`, `--resume`, `--stream`) |
| AI agent MCP integration | Requires wrapper | Built-in (`prism mcp`, **20 strict JSON-RPC 2.0 tools**) |
| External runtime dependencies | Python / Node / Go / Docker | **0** |

---

## Key Features (v11.2.0)

- **Incremental Intelligence (`--index`, `--checkpoint`, `--resume`, `--stream`)**:
  - Transactional `format=2` disk index storing complete lossless `Finding` records (atomic `.tmp.<pid>` + `sync_all()` + `rename()`).
  - Verified **`cold_report == warm_report`** equivalence (identical scores, files scanned, and findings).
  - Overlapping chunked streaming scanner for large files without blowing RAM.
- **Structural C/Linux Audit (`prism c-audit`)**:
  - Comment/string-stripping C lexer + **10 rules**: unbounded copies, alloc overflow (with `guarded_vars` bounds-check recognition), unchecked `copy_from_user`, deref before NULL check, command injection, format string, double free, unchecked `malloc`/`realloc`, use-after-free (with `return`/`goto` error-path reset), and intra-procedural `PRISM-C-TAINT-SINK`.
  - Cross-file call-graph BFS taint-path discovery (`callgraph.rs`).
  - Validated by **16 differential CVE/regression tests**.
- **Read-Only Archive Inspector (`prism archive`)**:
  - Scans `.zip` and `.tar` in memory without extracting to disk.
  - Flags Zip-Slip (`../`), zip-bombs (≥100:1), double extensions (`.pdf.exe`), and secrets in uncompressed entries.
  - Reports explicit per-entry `CompletenessStatus` (`fully_inspected`, `metadata_only`, `unsupported_compression`, `truncated`, `resource_limit_exceeded`, `invalid_archive`).
- **Deep Static AV & Storage (`prism av`, `prism storage`)**:
  - PE32/PE32+ per-section Shannon entropy (packer indicator ≥ 7.2 bits/byte) and disguised executable detection.
  - Expanded cache catalog (`target`, `node_modules`, `.cargo`, `.gradle`, `.nuget`, `site-packages`, `.venv`, `Code Cache`, `GPUCache`, `Crashpad`, `Prefetch`), byte-equal duplicate check, and read-only Safe Cleanup Manifest (`auto_delete: false`).
- **Cross-Layer Correlation Graph (`cross_layer.rs`)**:
  - Links signals across `source`, `architecture`, `storage`, and `archive` with honest relation labels (`strong_correlation`, `possible_relation`).
- **Accuracy Lab 2.0 (`prism accuracy`)**:
  - Built-in 40-case synthetic regression suite **plus** `prism accuracy --corpus <manifest.tsv>` for user-supplied external corpora with FNV-1a manifest hash and per-rule Precision/Recall/F1/FPR/FNR.
- **Glassmorphism Local UI & Desktop (`prism ui`, `prism desktop`)**:
  - Loopback-only (`127.0.0.1`), Origin guard, bounded `File::take()` reads, SSRF IP blocker.
- **20 Typed MCP Tools (`prism mcp`)**:
  `prism_scan`, `prism_entropy`, `prism_graph`, `prism_sca`, `prism_logs`, `prism_db`, `prism_antivirus_scan`, `prism_storage_scan`, `prism_recommend`, `prism_health_check`, `prism_system`, `prism_list_analyzers`, `prism_self_audit`, `prism_status`, `prism_root_causes`, `prism_architecture`, `prism_score_explain`, `prism_c_audit`, `prism_policy_check`, `prism_obfuscation_scan`.

---

## Honest Limitations

PRISM believes in **evidence over hype**:
- Compressed ZIP `DEFLATE` streams are checked by metadata, Zip-Slip, zip-bomb ratio, and filename only (`unsupported_compression`) — no custom pure-std decompressor is used.
- The URL auditor supports `http://` only (to preserve zero external dependencies).
- Offline CVE/advisory matching requires a user-supplied `--advisories` file.
- `prism-c-audit` does not replace full compiler IR analyzers (`clang-tidy`, `cppcheck`, CodeQL); opt-in adapters are built in.
- The built-in 40-case corpus measures regressions, not universal zero-day recall.

See [docs/v11.1-limitations.md](docs/v11.1-limitations.md) for details.

---

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace --doc
cargo build --release --workspace
```

## License

MIT
