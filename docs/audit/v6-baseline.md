# PRISM v6.0.0 Baseline Audit

- **Baseline commit:** `149c708` (`v5.1.0`, clean working tree, pushed to `origin/main`)
- **Workspace:** 8 crates, 0 external runtime dependencies
- **Test baseline:** 42 passed, 0 failed; `clippy -D warnings` clean; `cargo fmt --check` clean
- **Release binary:** `926 208` bytes (~904.5 KB)

## Identified Gaps to Close in v6.0.0
1. `audit_http_url()` blocked link-local/unspecified/broadcast IPs, but did not yet block RFC1918 private IPv4, loopback IPv4/IPv6, IPv6 unique-local/link-local, multicast, or IPv4-mapped IPv6 addresses.
2. `ResourceLimits` existed as a data struct, but `collect_scannable_files()` did not yet enforce `max_files`, `max_depth`, or `CancellationToken`.
3. `intelligence.rs` deduplicated and PageRank-weighted findings, but did not yet group repeated findings into Root Cause clusters with explicit relation strength (`StrongCorrelation` vs `PossibleRelation`).
4. `eval.rs` computed overall `ConfusionMatrix`, but lacked per-rule breakdown and `macro`/`micro` F1 metrics.
5. `prism-antivirus/src/engines.rs` detected external AV binaries (`clamscan`, `yara`, Microsoft Defender), but did not yet provide a safe opt-in execution wrapper with bounded output and truthful `EngineExecState`.
6. MCP exposed 14 tools; v6.0.0 adds `prism_root_causes`, `prism_architecture`, and `prism_score_explain` (17 tools total).
