# PRISM Global Engineering Transformation Roadmap

**Current verified baseline:** `4392b76` (v3.0.0) → target: **v4.0.0**.

## Executed in Current Transformation Pass
- [x] PHASE 1: Repository, test, security, and performance audits (`docs/audit/*`).
- [ ] PHASE 2: Analyzer quality metrics (`Precision`, `Recall`, `F1`, `FPR`, `FNR`) in `prism-core` + real CLI integration tests (`crates/prism-cli/tests/integration.rs`).
- [ ] PHASE 3–5: `prism-antivirus` crate (PE/ELF/Mach-O parsers, YARA-style rule matcher, entropy & explicit verdict enum).
- [ ] PHASE 7: `prism-engine/src/storage.rs` (temp/cache/log/large/duplicate read-only cleanup preview & risk classification).
- [ ] PHASE 10: `prism-math` expansion (Jensen-Shannon divergence + IQR outlier detection).
- [ ] PHASE 12: `prism-engine/src/intelligence.rs` (cross-analyzer finding dedup, PageRank blast-radius correlation, prioritized risk ranking).
- [ ] PHASE 13: Self-diagnostics (`prism doctor`), new CLI commands (`av`, `storage`, `correlate`), expanded MCP tools (`prism_antivirus_scan`, `prism_storage_scan`, `prism_health_check`, `prism_recommend`), and multi-client MCP configs (`integrations/claude_code`, `opencode`, `codex`, `gemini_cli`).
- [ ] Verification: `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, release build, smoke tests, clean git commit.

## Future Multi-Session Phases (Honest Scope)
- [ ] Native OS-specific service/event-log adapters (Windows Event Log API, Linux `systemd`/`journald`, macOS launchd).
- [ ] Live network/DB protocol adapters (PostgreSQL, MySQL, Redis, MongoDB read-only connectors).
- [ ] Dedicated cross-platform GUI binary (e.g. Tauri/egui) beyond the loopback Glassmorphism desktop launcher.
- [ ] 10k / 100k / 1M file benchmark runs & fuzzing harnesses (`cargo-fuzz`).
- [ ] Dynamic plugin ABI / sandboxed WASM analyzer runtime.
