<div align="center">

<img src="assets/hero.svg" alt="PRISM — Universal Zero-Dependency Rust Security & Diagnostic Scanner" width="100%" />

<p>
  <a href="https://github.com/cokovali10-sketch/PRISM/releases"><img src="https://img.shields.io/github/v/release/cokovali10-sketch/PRISM?style=flat-square&color=10b981" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Rust-2021-orange?style=flat-square&logo=rust" alt="Rust 2021" />
  <img src="https://img.shields.io/badge/dependencies-0-22d3ee?style=flat-square" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/tests-126%20passed-34d399?style=flat-square" alt="Tests" />
  <img src="https://img.shields.io/badge/self--audit-100%2F100%20A-10b981?style=flat-square" alt="Self Audit" />
  <img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="MIT License" />
</p>

</div>

# PRISM v39.0.0

**One ~1.3 MB binary. Zero external dependencies. Local-first security, C/Linux audit, archive & binary inspection, desktop UX & MCP.**

Most tools do **one** thing and pull in hundreds of MB of runtimes. **PRISM** combines static security, C/Linux kernel bug checks, read-only archive/JAR/APK scanning, PE/ELF/Mach-O hardening inspection, storage/cache deduplication, mathematical anomaly detection, a standalone desktop app (`prism-desktop`), and a strict JSON-RPC 2.0 MCP server — all in pure Rust 2021 `std`.

- **Zero runtime dependencies** (pure Rust 2021 `std` across **9 workspace crates**)
- **100% local & offline by default** (your code never leaves your machine)
- **`self-audit` score: `100/100 (A)` (`0` findings in ~21 ms)**
- **Standalone desktop launcher**: double-click `prism-desktop.exe` (no console flash on Windows)
- **Exact incremental scanning** (`cold_report == warm_report`, transactional `format=2` index)
- **20 typed MCP tools** ready for AI agents (Claude Code, Antigravity, Gemini CLI, etc.)
- **Shareable reports**: standalone Glassmorphism **HTML**, **JSON**, **SARIF 2.1.0**, **Markdown**, and **SVG badges**

---

## One-Line Install

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/cokovali10-sketch/PRISM/main/scripts/install.ps1 | iex
```

**Linux / macOS (download, inspect, then run):**
```bash
curl -fsSL https://raw.githubusercontent.com/cokovali10-sketch/PRISM/main/scripts/install.sh -o install.sh
# Inspect install.sh, then run:
sh install.sh
```

Or build from source:
```bash
git clone https://github.com/cokovali10-sketch/PRISM
cd PRISM
cargo build --release --workspace
```

---

## Quick Start

<p align="center">
  <img src="assets/demo.svg" alt="PRISM v19.0 Live CLI Demo" width="100%" />
</p>

```bash
# Audit current repo (or pass any target path)
prism self-audit .

# Generate a standalone offline Glassmorphism HTML report
prism scan . --format html > prism-report.html

# Launch the desktop window (or double-click prism-desktop.exe)
prism-desktop

# Inspect an ELF/PE/Mach-O binary (checksec, RWX sections, entropy, strings)
prism av ./target/release/prism

# Read-only inspection of .zip / .tar / .jar / .war / .apk without extraction
prism archive ./app.jar

# One-command onboarding: creates prism.toml + GitHub Actions SARIF workflow
prism init .

# Generate a live README SVG badge
prism badge . --out prism-badge.svg

# Grouped diagnostic suite (vulns, flaws, malware, cache, errors)
prism suite all .
```

---

## Real Multi-Repo Benchmark (8 Repositories, 443 Files)

Measured with `prism bench <repo> --json` on Windows x86_64 (release build). See [docs/benchmarks-v28.md](docs/benchmarks-v28.md).

| Repository | Files | `scan_ms` | `files/s` | Security | Quality | Findings |
|---|---:|---:|---:|---:|---:|---:|
| `PRISM` | 88 | 30.98 ms | **2,840.6** | 100 | 100 | 1 |
| `MCPDiet` | 18 | 17.29 ms | 1,040.9 | 100 | 100 | 0 |
| `Vellum` | 32 | 28.64 ms | 1,117.5 | 100 | 100 | 0 |
| `NanoContainer` | 73 | 48.08 ms | 1,518.5 | 91 | 98 | 5 |
| `AegisX-` | 126 | 148.98 ms | 845.8 | 92 | 100 | 7 |
| `RetroTerm` | 12 | 15.08 ms | 795.8 | 100 | 99 | 1 |
| `MockPulse` | 48 | 177.10 ms | 271.0 | 100 | 100 | 0 |
| `AgentMesh` | 46 | 44.82 ms | 1,026.4 | 100 | 100 | 0 |

## Architecture Pipeline

<p align="center">
  <img src="assets/architecture.svg" alt="PRISM v19.0 Zero-Dependency Architecture Pipeline" width="100%" />
</p>

## Why PRISM?

| Capability | Typical single-purpose tool | PRISM (single ~1.3 MB binary) |
|---|---|---|
| Secrets, SAST, IaC, Docker Compose, AI-Safety | Gitleaks / Semgrep | Built-in (`14` analyzers) |
| Structural C/Linux bugs + taint | cppcheck / clang-tidy | Built-in (`12` rules + cross-file call graph) + opt-in adapters |
| Read-only `.zip`/`.tar`/`.jar`/`.war`/`.apk` inspection | Separate scripts | Built-in (`prism archive`, no disk extraction, completeness status) |
| PE/ELF/Mach-O + `checksec` + RWX + entropy | Custom YARA/checksec scripts | Built-in (`prism av`) + opt-in ClamAV/YARA |
| Cache & exact duplicate cleanup | `ncdu` / `fdupes` | Built-in (`prism storage`, read-only manifest) |
| Desktop UI + code inspector | Heavy Electron app | Built-in (`prism-desktop.exe`, ~770 KB, `Ctrl+K`, Dark/Light) |
| Exact incremental index | Rarely built-in | Built-in (`--index`, `--checkpoint`, `--resume`, `--stream`) |
| AI agent MCP integration | Requires wrapper | Built-in (`prism mcp`, **20 strict JSON-RPC 2.0 tools**) |
| External runtime dependencies | Python / Node / Go / Docker | **0** |

---

## Key Features (v27.0.0)

- **Multi-Language Comment Lexer & `OnceLock` Aho-Corasick Secrets (`lex_strip.rs`, `secret_rules.rs`)**:
  - Strips comments (preserving strings & exact line numbers) for Python, JS/TS, Go, Shell, and YAML before SAST/secret passes, while preserving comment checks for debt markers and AI-safety prompt-injections.
  - Lazily compiled single-pass **Aho-Corasick** automaton scans **27+ provider token prefixes** at **~2,795 files/s**.
- **WASM, Go `go.buildinfo`, Curated Offline Advisories & Packaging (`wasm_go.rs`, `advisory_db.rs`, `packaging/`)**:
  - WebAssembly section inspector (`imports`/`exports`/`memory`/`code`), Go `go.buildinfo` detection, curated offline CVE baseline (combined with `--advisories`).
  - `prism bench [path] --json` reproducible telemetry + Scoop (`packaging/scoop/prism.json`) and Homebrew (`packaging/homebrew/prism.rb`) manifests.

- **Zero-Dep Bounded `DEFLATE` (RFC 1951) & Archive Inspection (`deflate.rs`, `archive.rs`)**:
  - In-memory decompression (`stored`, `fixed Huffman`, `dynamic Huffman`) with strict `max_output_bytes` zip-bomb protection and zero `unsafe`.
  - Compressed `.zip`, `.jar`, `.war`, `.apk`, `.docx`, `.xlsx`, and `.whl` entries are now **`FullyInspected`** without extracting to disk.
- **Firmware Magic Carver & External SARIF Importer (`firmware.rs`, `sarif_import.rs`)**:
  - Binwalk-style read-only carving at non-zero offsets (`SquashFS`, `XZ`, `gzip`, `ELF`, `ZIP/JAR/APK`, redacted `PEM-KEY`).
  - `prism import-sarif <file.sarif> [--json]` ingests SARIF 2.1.0 from `clang-tidy`, `cppcheck`, `semgrep`, `trivy`, `gitleaks`, CodeQL, or PRISM.

- **IDE & CI Integration (`--format vscode|gnu`, `prism init --hooks`)**:
  - Compact `file:line:1: severity: [RULE-ID] title` output for VS Code, Neovim, Vim quickfix, and CI annotations.
  - `prism init . --hooks` installs a lightweight `.git/hooks/pre-commit` security gate alongside `prism.toml` and GitHub Actions SARIF workflow.
- **Rust `unsafe` & Cloud/CI Audit (`rust_audit.rs`, `iac.rs`)**:
  - `PRISM-RUST-TRANSMUTE`, `PRISM-RUST-SHELL`, `PRISM-RUST-BIND-ALL`, and informational `PRISM-RUST-UNSAFE` (respects `#[cfg(test)]` masking).
  - Kubernetes `hostPath`, Terraform wildcard IAM (`actions = ["*"]`), GitHub Actions `${{ github.event.* }}` script injection, Docker Compose (`docker.sock`, `host`, `SYS_ADMIN`).
- **Supply Chain & Lockfiles (`sca.rs`)**:
  - **7 lockfile formats** (`Cargo.lock`, `package-lock.json`, `requirements.txt`, `go.sum`, `poetry.lock`, `uv.lock`, `Gemfile.lock`) + CycloneDX 1.5 SBOM + **`PRISM-NPM-SCRIPT-RISK`** for suspicious `preinstall`/`postinstall` scripts in `package.json`.
- **Desktop App & Glassmorphism UI (`prism-desktop`, `prism ui`)**:
  - Standalone `prism-desktop.exe` launcher (~770 KB, `windows_subsystem = "windows"`, auto-picks an open port `8788..=8798`).
  - Click any finding to open the **Code Snippet Inspector** (`/api/snippet` with strict `canonicalize()` path-traversal protection) with line highlighting and one-click `Copy Rule ID` / `Copy prism-ignore`.
  - **`Ctrl+K` Command Palette**, **Dark Glass / Light theme toggle**, and local scan history **SVG trend sparkline**.
- **Binary Hardening, Documents & Static AV (`prism av`)**:
  - **`ELF64 checksec`**: `PIE`, `NX`, `RELRO` (`none`/`partial`/`full`), `RWX_segments`, **`DT_RPATH`/`DT_RUNPATH`**, and heuristic `canary_hint`.
  - **PE32/PE32+**: per-section Shannon entropy (packer indicator ≥ 7.2 bits/byte), **RWX section detection**, and **process-injection API cluster** detection (`VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` etc.).
  - **Document Threat Inspector (`doc_scan.rs`)**: read-only **PDF** (`/JavaScript`, `/OpenAction`, `/Launch`, `/EmbeddedFile`), **Office OOXML** (`vbaProject.bin`, `xl/macrosheets/`, `activeX/`), and **SVG** (`<script>`, `onload=`, `<!ENTITY>` XXE).
  - **Mach-O 64-bit** section entropy, **JVM `.class`** constant-pool inspector, ASCII + UTF-16LE string intelligence.
- **Incremental Intelligence (`--index`, `--checkpoint`, `--resume`, `--stream`)**:
  - Transactional `format=2` disk index storing complete lossless `Finding` records (atomic `.tmp.<pid>` + `sync_all()` + `rename()`).
  - Verified **`cold_report == warm_report`** equivalence and inline Rust `#[cfg(test)]` masking that preserves line numbers.
- **Structural C/Linux Audit (`prism c-audit`)**:
  - Comment/string-stripping C lexer + **12 rules**: unbounded copies, alloc overflow (`guarded_vars`), unchecked `copy_from_user`, deref before NULL check, command injection, format string, double free, unchecked `malloc`/`realloc`, use-after-free (`return`/`goto` reset), `PRISM-C-TAINT-SINK`, `PRISM-C-TEMP-RACE`, and `PRISM-C-WEAK-RAND`.
  - Cross-file call-graph BFS taint paths + **17 differential CVE/regression tests**.
- **Read-Only Archive Inspector (`prism archive`)**:
  - Scans `.zip`, `.tar`, `.jar`, `.war`, `.apk` in memory without extracting to disk (Zip-Slip, zip-bombs ≥100:1, double extensions, JVM `.class` & manifest checks) with explicit per-entry `CompletenessStatus`.
- **Cross-Platform Verified Releases**:
  - Prebuilt `prism` and `prism-desktop` binaries for Windows, Linux, and macOS with `.sha256` checksums on every release.
- **20 Typed MCP Tools (`prism mcp`)**:
  `prism_scan`, `prism_entropy`, `prism_graph`, `prism_sca`, `prism_logs`, `prism_db`, `prism_antivirus_scan`, `prism_storage_scan`, `prism_recommend`, `prism_health_check`, `prism_system`, `prism_list_analyzers`, `prism_self_audit`, `prism_status`, `prism_root_causes`, `prism_architecture`, `prism_score_explain`, `prism_c_audit`, `prism_policy_check`, `prism_obfuscation_scan`.

---

## Honest Limitations

PRISM believes in **evidence over hype**:
- ZIP `STORE` and `DEFLATE` (RFC 1951) are inspected in memory with strict `max_output_bytes` limits; other compression methods (`LZMA`, `BZIP2`, `DEFLATE64`) are explicitly reported as `unsupported_compression`.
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
./target/release/prism self-audit .
```

## License

MIT
