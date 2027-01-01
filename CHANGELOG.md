# Changelog

## [17.0.0] - 2027-01-01
### Added (JAR/APK Inspector, `prism watch`, Clean `prism.toml`)
- **Deep `.jar`/`.war`/`.apk` inspection** (`crates/prism-engine/src/archive.rs`): runs `prism_antivirus::java_class::inspect_java_class()` on uncompressed `.class` entries and detects `fabric.mod.json`, `mods.toml`, `MANIFEST.MF`, and `AndroidManifest.xml` manifests **in memory without extracting to disk**.
- **Filesystem monitor `prism watch`** (`crates/prism-engine/src/watch.rs`): bounded read-only directory snapshot differ reporting added/removed/modified files and byte deltas across configurable `--cycles` and `--interval` ms.
- **Repository `prism.toml`**: ignores `docs`, `eval.rs`, and `tests` during PRISM's own self-audit without weakening any detection rule.

## [16.0.0] - 2027-01-01
### Docs & Polish
- Synced `README.md`, `assets/hero.svg`, and GitHub profile showcase to **`v16.0.0`**: 12 C/Linux rules (17 differential CVE pairs), PE32/PE32+ + ELF64 + Mach-O 64 section entropy, JVM `.class` inspector, ASCII + UTF-16LE binary strings, Docker Compose deep audit, signal-to-noise precision filters, targeted `prism-ignore: <RULE-ID>`, and **92/92 tests**.

## [15.0.0] - 2027-01-01
### Added (Expanded C/Linux Security Rules)
- **Rule 11: `PRISM-C-TEMP-RACE`**: flags TOCTOU-vulnerable `tmpnam()`, `tempnam()`, and `mktemp()` calls (recommends `mkstemp()` / `O_CREAT | O_EXCL`).
- **Rule 12: `PRISM-C-WEAK-RAND`**: flags non-cryptographic `rand()` / `srand()` calls (recommends `getrandom()` / `arc4random()`).
- Expanded `crates/prism-c-audit/tests/cve_pairs.rs` to **17 differential CVE/regression pairs**.

## [14.0.0] - 2027-01-01
### Added (Universal Scanners: Mach-O 64 & Docker Compose)
- **Mach-O 64-bit section entropy analyzer** (`analyze_macho64_sections` in `prism-antivirus`): parses `LC_SEGMENT_64` load commands and flags high-entropy packed/encrypted sections (≥ 7.2 bits/byte), completing parity across **PE32/PE32+**, **ELF64**, and **Mach-O 64**.
- **Docker Compose deep security audit** (`crates/prism-analyzers/src/iac.rs`): adds `PRISM-DOCKER-SOCK`, `PRISM-DOCKER-HOSTNET`, and `PRISM-DOCKER-SYSADMIN`.

## [13.0.0] - 2027-01-01
### Improved (Signal-to-Noise Revolution)
- **Rust inline `#[cfg(test)]` block awareness** (`crates/prism-analyzers/src/lib.rs`): skips unit-test fixture blocks during default scans so test keys/snippets do not flood production findings.
- **Rule-matcher & diagnostic-string filter** (`is_matcher_or_meta_line`, `db_adapters.rs`): stops flagging `.contains("...")`, `.starts_with("...")`, `description: "..."`, and remediation strings inside analyzers/linters.
- **Targeted `prism-ignore: <RULE-ID>` suppression** (`is_ignored_for_rule`): lets engineers suppress a single rule on a line without blinding all other rules.

## [12.3.0] - 2026-12-29
### Added & Improved (Safe Remediation Preview & Commit-Attributed Git Scan)
- **`prism fix [path] [--json]`**: strictly read-only remediation preview (`auto_applied: false`) mapping common security findings (`PRISM-DB-NO-TLS`, `PRISM-DB-MONGO-NOTLS`, `PRISM-SAST-TLS`, `PRISM-SAST-SHELL`, `PRISM-CFG-DEBUG`, `PRISM-SAST-CORS`, `PRISM-SAST-WEAK-HASH`, `PRISM-CFG-ENV`) to concrete fixes.
- **Upgraded `prism git-scan`**: now powered by `prism_engine::git_history::scan_repo_history()` with exact commit hash, file path, deduplication, and secret redaction.

## [12.2.0] - 2026-12-29
### Added (UTF-16LE Wide Strings & Git History Patch Scanner)
- **UTF-16LE string extraction** (`extract_utf16le_strings` in `crates/prism-antivirus/src/strings.rs`): catches Windows PE persistence paths and PowerShell commands stored as wide strings.
- **Git history unified-diff scanner** (`crates/prism-engine/src/git_history.rs`): read-only `git log -n <limit> -p` added-line secret audit with commit attribution, deduplication, and automatic redaction.

## [12.1.0] - 2026-12-29
### Added (Binary String Intelligence)
- **Binary printable ASCII string intelligence** (`crates/prism-antivirus/src/strings.rs`): bounded read-only extraction and indicator matching inside PE/ELF/Mach-O executables (persistence `CurrentVersion\Run`, `schtasks /create`, PowerShell dynamic execution, redacted embedded PEM/AWS keys).

## [12.0.0] - 2026-12-29
### Added (Universal Static Inspection & 3-OS Releases)
- **JVM `.class` static inspector** (`crates/prism-antivirus/src/java_class.rs`): read-only `0xCAFEBABE` constant-pool parser (zero execution, zero dependencies) detecting Java release version and risky API references (`Runtime`, `ProcessBuilder`, `ObjectInputStream`, `ScriptEngine`, `URLClassLoader`, `defineClass`, `Cipher`).
- **ELF64 section entropy analyzer** (`analyze_elf64_sections` in `prism-antivirus`): detects high-entropy packed/encrypted ELF64 sections (≥ 7.2 bits/byte), bringing ELF64 to parity with PE32/PE32+.
- **Automated 3-OS GitHub Releases workflow** (`.github/workflows/release.yml`): builds and uploads `prism-linux-x86_64`, `prism-windows-x86_64.exe`, and `prism-macos-arm64` on every `v*` tag push.

## [11.2.0] - 2026-12-29
### Added (Adoption, DX & Shareability)
- **Standalone offline HTML report** (`prism scan --format html`): Glassmorphism dark report with XSS-safe `html_escape()` and zero external CDN assets (`ScanReport::to_html`).
- **One-command onboarding** (`prism init [path] [--force]`): generates `prism.toml` and `.github/workflows/prism.yml` (GitHub Actions CI with SARIF upload).
- **Live README SVG badge** (`prism badge [path] [--out prism-badge.svg]`): shields-style vector badge showing live Security Score & Grade (`ScanReport::to_svg_badge`).
- **Complete `README.md` rewrite** synced from `v8.1.0` to `v11.2.0` with 10-second Quick Start, comparison table, 20 MCP tools, and honest limitations.

## [11.1.0] - 2026-12-27
### Fixed & Verified (Incremental Intelligence & Verification)
- **Exact incremental scan correctness** (`crates/prism-engine/src/index.rs`, `crates/prism-engine/src/lib.rs`, `crates/prism-engine/tests/incremental.rs`):
  - Upgraded `IncrementalIndex` to schema `format=2` storing complete lossless hex-encoded `Finding` records per file.
  - Restores cached findings on unchanged files so `cold_report == warm_report` (identical `files_scanned`, `findings`, `security_score`, `quality_score`).
  - Atomic transactional write via sibling `.tmp.<pid>` + `sync_all()` + `rename()`.
  - Automatically prunes deleted files (`retain_paths`) and excludes the active index/checkpoint file from discovery.
- **Archive completeness taxonomy** (`crates/prism-engine/src/archive.rs`): explicit per-entry `CompletenessStatus` (`FullyInspected`, `MetadataOnly`, `UnsupportedCompression`, `Truncated`, `ResourceLimitExceeded`, `InvalidArchive`) so compressed `DEFLATE` streams are never misrepresented as content-scanned.
- **Accuracy Lab 2.0** (`crates/prism-analyzers/src/eval.rs`, `prism accuracy --corpus <path>`): user-supplied TSV corpus evaluation with FNV-1a manifest hash, provenance, per-rule `ConfusionMatrix`, and honest limitations.
- **C-Audit validation** (`crates/prism-c-audit/tests/cve_pairs.rs`): added regression tests for `goto` error-path cleanup, guarded `realloc`, and clean cross-file call graphs (16 differential tests).

## [11.0.0] - 2026-12-27
### Added (Cross-Layer Correlation Graph)
- **Cross-Layer Correlation Engine** (`crates/prism-engine/src/cross_layer.rs`): unifies signals across **source** (secrets/SAST/AI safety), **architecture** (dependency cycles & high fan-out hubs), **storage** (cache bloat & duplicate groups), and **archive** anomalies with honest relation labels (`strong_correlation`, `possible_relation`).

## [10.1.0] - 2026-12-27
### Added (Inter-procedural C/C++ Call-Graph Taint)
- **Cross-file C Call Graph** (`crates/prism-c-audit/src/callgraph.rs`): indexes function definitions and call edges across `.c`/`.h` files, identifies untrusted source functions (`copy_from_user`, `getenv`, `fgets`, `read`, `recv`) and sink functions (`malloc`, `realloc`, `memcpy`, `system`, `strcpy`, etc.), and finds multi-hop inter-procedural taint paths via BFS (`source_fn -> ... -> sink_fn`).

## [10.0.0] - 2026-12-27
### Added (Deep AV & Smart Cache Catalog)
- **PE per-section Shannon entropy analyzer** (`analyze_pe_sections` in `prism-antivirus`): detects high-entropy packed/encrypted sections (≥ 7.2 bits/byte) across PE32/PE32+ binaries.
- **Disguised executable detector** (`has_extension_mismatch`): flags PE/ELF/Mach-O files masquerading as `.pdf`, `.jpg`, `.png`, `.docx`, `.txt`, `.mp3`, etc.
- **Expanded Smart Cache Catalog** (`crates/prism-engine/src/storage.rs`): adds `.gradle`, `.nuget`, `.cargo`, `site-packages`, `.venv`, `Code Cache`, `GPUCache`, `Crashpad`, `Prefetch`, plus read-only `cleanup_manifest_json()` preview (`auto_delete: false`).

## [9.3.0] - 2026-12-27
### Added (Zero-Dep Archive Inspector)
- **Read-only archive scanning** (`crates/prism-engine/src/archive.rs`): inspects `.zip` and `.tar` files **without extracting to disk**.
- Flags Zip-Slip path traversal (`../`, absolute paths), zip-bomb compression ratios (≥100:1 & ≥1 MB), suspicious double-extension executables (`.pdf.exe`, `.doc.exe`, etc.), and runs PRISM analyzers directly in memory on uncompressed `STORE`/TAR entries.
- New CLI command `prism archive <file.zip|.tar> [--json]`.

## [9.2.0] - 2026-12-27
### Added (Out-of-Core Engine)
- **Persistent Incremental Disk Index** (`crates/prism-engine/src/index.rs`): FNV-1a checksummed TSV index tracking `(size, mtime_secs, finding_count)` so repeat scans skip unchanged files.
- **Chunked Streaming Scanner** (`crates/prism-engine/src/stream.rs`): fixed-buffer overlapping window scanner (`stream_scan_file`) computing exact byte Shannon entropy and scanning UTF-8 text without loading huge files into RAM.
- **CLI Out-of-Core flags**: `prism scan --index <file> --checkpoint <file> --resume --stream` powered by `scan_target_out_of_core()`.

## [9.1.0] - 2026-12-27
### Added (`prism-c-audit` Intra-Procedural Taint & Control-Flow Awareness)
- **Rule 10: `PRISM-C-TAINT-SINK`**: intra-procedural taint tracking from untrusted sources (`copy_from_user`, `getenv`, `fgets`, `read`, `recv`) with assignment propagation to sensitive sinks (`malloc`/`kmalloc`/`kzalloc`/`vmalloc`/`realloc` size arg, `memcpy`/`memmove` length arg).
- **Control-flow error-path awareness**: tracks `return`/`goto` inside blocks so block-local `freed` state clears on closing `}`, eliminating false-positive UAF findings on early-return error paths (e.g. `zlib/gzlib.c`).
- **Bounds-check overflow-guard recognition**: tracks variables checked via `if (var > ...)` / `if (var < ...)` to suppress false-positive `PRISM-C-ALLOC-OVERFLOW` on already-guarded allocations (e.g. `nex_rt.c`).
- **Pointer reassignment fix**: clears `freed` state on `var = <expr>`.
- Expanded `crates/prism-c-audit/tests/cve_pairs.rs` to **13 differential tests** (`taint_from_copy_from_user_and_error_path_free`, `bounds_checked_capacity_suppresses_alloc_overflow`, `reassigned_pointer_is_not_double_free`).

## [9.0.0] - 2026-12-27
### Added (Ecosystem Arsenal ported from user's own tools on D:\)
- **From `BlackBoxGate`** (`crates/prism-analyzers/src/obfuscation.rs`, 14th analyzer `prism.obfuscation`): Trojan-Source Bidi control detector, zero-width Unicode detector, zero-dep Base64 decoder scanning for hidden prompt-injection/secrets.
- **From `AgentBox`** (`crates/prism-engine/src/policy.rs`): Command & Safety Policy Gate (`prism policy-check`, MCP `prism_policy_check`).
- **From `IronGate` / `BlackBoxGate` / `Qorvex`** (`crates/prism-core/src/audit_log.rs`): tamper-evident hash-chained `AuditChain` with `verify_chain()`.
- **From `MATRIX`** (`crates/prism-engine/src/sandbox.rs`): auto-cleaned isolated verification test environment (`prism test-env`).
- **From `GoPortScan`** (`crates/prism-engine/src/port_check.rs`): loopback-only TCP listener check (`127.0.0.1`).
- MCP expanded to **20 typed tools** (+`prism_policy_check`, +`prism_obfuscation_scan`).

## [8.1.0] - 2026-12-27
### Added
- Rule 9 in `prism-c-audit`: **`PRISM-C-USE-AFTER-FREE`** with differential `vulnerable`/`fixed` test (`use_after_free_vs_null_after_free`).
- Rule 8 **`PRISM-C-UNCHECKED-MALLOC`** and `has_binary_multiply()` fix (eliminates unary `*` false positives in `realloc(*buf, *cap)`).
- Wired `prism-c-audit` findings directly into `prism suite vulns` / `prism suite all`.
- Synced `README.md` to `v8.1.0` (9 crates, 13 analyzers, 18 MCP tools, 9 C/Linux rules).

## [8.0.0] - 2026-12-27
### Added
- New zero-dependency crate **`prism-c-audit`** (9 workspace crates total):
  - Comment/string-stripping C lexer/tokenizer preserving exact 1-based line numbers (`tokenizer.rs`).
  - 7 structural C/Linux kernel bug detectors: `PRISM-C-UNBOUNDED-COPY`, `PRISM-C-ALLOC-OVERFLOW`, `PRISM-C-COPY-USER-UNCHECKED`, `PRISM-C-DEREF-BEFORE-CHECK`, `PRISM-C-CMD-INJECTION`, `PRISM-C-FORMAT-STRING`, `PRISM-C-DOUBLE-FREE`.
  - Differential `vulnerable` / `fixed` CVE-pair test suite (`crates/prism-c-audit/tests/cve_pairs.rs`).
- New CLI command `prism c-audit <path> [--json]` and MCP tool **`prism_c_audit`** (**18 typed MCP tools** total).

## [7.0.0] - 2026-12-26
### Added
- Native read-only Windows security posture audit (`prism system --audit`): `SecurityCenter2` antivirus products, Firewall profiles, non-loopback listening ports, and `HKCU\Run` autorun count.
- Context-aware `PRISM-SAST-XSS` (distinguishes static literals from dynamic `.innerHTML` interpolation) and `PRISM-SAST-EVAL` (ignores rule-definition literal lists).
- Skip `.cargo/registry` and `.cargo/git` caches during whole-drive scans.
- Property-style fuzz & stress test suite (`crates/prism-cli/tests/stress.rs`).
- Accuracy corpus expanded to **40 cases** (`eval.rs`).

## [6.4.0] - 2026-12-26
### Added
- Grouped diagnostic suites (`prism suite <vulns|flaws|malware|cache|errors|all>`).
- Expired/stale ISO date detector (`prism.expired`, 13 registered analyzers).

## [6.3.0] - 2026-12-26
### Fixed
- Secret prefix word-boundary check, `sk-` mixed alphanumeric guard, `AKIAIOSFODNN7EXAMPLE` filter, and `site-packages` skip.

## [6.2.0] - 2026-12-26
### Fixed
- Git-aware `.env` severity downgrade and URL documentation placeholder filter.

## [6.1.0] - 2026-12-26
### Added
- `NodeMetrics` (`fan_in`, `fan_out`, `avg_fan_out`) in `prism-graph`, `ScanCheckpoint` with FNV-1a integrity, 30-case eval corpus + `--per-rule`, and 17-tool MCP stdio integration test.

## [6.0.0] - 2026-12-26
### Added
- Complete SSRF IP blocking (`is_blocked_ip`) covering private, loopback, link-local, unspecified, multicast, broadcast, CGNAT, IPv6 ULA, and IPv4-mapped IPv6 addresses.
- `CancellationToken`, `LimitViolation`, and `ScanBudget` enforced inside `collect_scannable_files()`.
- `RootCauseGroup` clustering and `RelationKind` taxonomy (`prism root-causes`, MCP `prism_root_causes`).
- Per-rule accuracy breakdown (`evaluate_per_rule()`) and `CaseKind` taxonomy.
- Scoring calibration test and `explain_scores()` metadata.
- Safe opt-in `run_external_engine()` for ClamAV and YARA (zero shell interpolation, bounded output, truthful `EngineExecState`).
- MCP 2.0 expanded to **17 typed tools** (`prism_root_causes`, `prism_architecture`, `prism_score_explain`).

## [5.1.0] - 2026-12-26
### Fixed & Hardened
- Symlink-loop protection across `prism-engine`, `storage.rs`, `prism-graph`, and `prism-ui` (`file_type().is_symlink()`).
- Added `SymlinkPolicy` (`NeverFollow` default) and `ResourceLimits` (`crates/prism-engine/src/limits.rs`).
- Bounded `File::take()` reads in `prism-ui::collect_sample_bytes()`.
- SSRF guard (all resolved DNS IPs checked), userinfo rejection, 3 s timeouts, 16 KiB header read cap, and `Origin` header check (`403`) in `prism-ui`.
- Replaced MCP substring parsing with a strict RFC 8259 JSON parser (`crates/prism-cli/src/json.rs`), returning `-32700` on invalid JSON and preserving string/numeric/null IDs.
- Fixed `eval.rs` FP accounting so extra unexpected rules on positive fixtures are counted as `FP`.
- Wired `scan_files_parallel()` directly into `scan_target_with_options()`.
- Added byte-for-byte confirmation (`files_byte_equal`) for duplicate detection in `storage.rs`.
- Added `explain_scores()`, `ConfusionMatrix::specificity()`, `EngineExecState`, and read-only `is_git_tracked()`.
- Updated Markdown/history exports with `security_score` / `quality_score` and synced `README.md` to `5.1.0`.

## [5.0.0] - 2026-12-26
### Added
- Split `security_score`/`security_grade` and `quality_score`/`quality_grade` in `prism-core`.
- Labeled accuracy corpus (`prism accuracy`) and external AV engine availability detector (`prism doctor`).

## [4.0.0] - 2026-12-26
### Added
- `prism-antivirus` crate (PE/ELF/Mach-O headers, YARA-style matcher, entropy, honest verdict taxonomy).
- `storage.rs`, `intelligence.rs`, `os_diag.rs`, `plugin.rs`, `metrics.rs`, `db_adapters.rs`, `prism bench --scale`, CLI integration tests, 3-OS CI matrix.

## [3.0.0] - 2026-12-26
### Added
- `Analyzer` trait & `AnalyzerMeta` registry in `prism-core` / `prism-analyzers` (11 registered analyzers).
- Zero-dependency Aho-Corasick multi-pattern matcher (`crates/prism-analyzers/src/aho_corasick.rs`).
- Offline SCA lockfile parser (`Cargo.lock`, `package-lock.json`, `requirements.txt`, `go.sum`), CycloneDX 1.5 JSON SBOM export, and offline advisory matcher (`--advisories <file>`).
- Log Intelligence engine wiring `FFT`, `Z-score`, `CUSUM`, and `Shannon entropy` to `.log`/`.jsonl` files (`prism logs`).
- Container & Cloud IaC analyzer (`prism.iac`): Kubernetes YAML, Terraform, GitHub Actions.
- Constant-memory SQLite 3 header diagnostics (`prism db`).
- Bounded-worker parallel scanner (`std::thread::scope` + streaming 64 KiB reader) in `crates/prism-engine/src/scanner.rs`.
- `prism.toml` config parser, `--exclude-tests` / `--include-tests`, inline `prism-ignore` suppression, `.prism-cache/history.jsonl`.
- Read-only `prism system` diagnostics (names only, never secret values).
- Reproducible `prism bench` command (`scan`, `graph`, `sca`).
- Expanded stdio JSON-RPC 2.0 MCP server (10 tools, `resources`, `prompts`, `notifications/initialized`).
- Glassmorphism UI upgraded with **SCA / SBOM** and **Log Signals** tabs plus `/api/sca`, `/api/logs`, `/api/analyzers`, `/api/system`.
- Portable Agent Skill (`integrations/skills/prism/SKILL.md`).
- Engineering docs: `ARCHITECTURE.md`, `ROADMAP.md`, `TEST_STRATEGY.md`, `SECURITY_MODEL.md`, `ANALYZER_CATALOG.md`, `MCP_SPECIFICATION.md`.
- Unit tests across all 7 workspace crates including `prism-cli`.

## [2.0.0]
- Added `prism-graph` (Tarjan SCC cycles + PageRank blast radius), `git-scan`, native desktop window launcher, and Glass UI Graph tab.

## [1.0.0]
- Added `prism-math` engine, `prism math`/`diff`/`mcp` CLI commands, release workflow, and docs.

## [0.1.0]
- Initial zero-dependency Rust scanner with 6 analyzers, A–F health score, SARIF 2.1.0, baseline, and web UI.
