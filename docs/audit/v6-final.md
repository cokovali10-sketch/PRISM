# PRISM v6.0.0 Final Audit Report

- **Version:** `6.0.0` (8 workspace crates, 0 external runtime dependencies)
- **MCP:** **17 typed tools** (added `prism_root_causes`, `prism_architecture`, `prism_score_explain`), strict RFC 8259 JSON-RPC 2.0 parser (`-32700`).
- **Security Engine 2.0:** `is_blocked_ip()` blocks IPv4 private/loopback/link-local/unspecified/multicast/broadcast/CGNAT and IPv6 loopback/unspecified/multicast/ULA/link-local/IPv4-mapped IPv6. `ScanBudget` + `CancellationToken` enforce `max_files`, `max_depth`, and `max_scan_duration_ms` inside `collect_scannable_files()`.
- **Engineering Intelligence Core:** `RootCauseGroup` clustering with explicit `RelationKind` (`ConfirmedCausal`, `StrongCorrelation`, `PossibleRelation`) + `prism root-causes` CLI & MCP tool.
- **Accuracy Lab 3.0:** `evaluate_per_rule()` breakdown + `CaseKind` taxonomy + FP accounting for extra rules on positive fixtures.
- **External Security Engines:** safe opt-in `run_external_engine()` (no shell interpolation, bounded output excerpt) with truthful `EngineExecState`.
- **Scoring Calibration:** `explain_scores()` + `scoring_calibration_isolates_security_and_quality` test.

## Honest Limitations
- External AV engines (`clamscan`, `yara`) are only executed on explicit opt-in calls; detection alone never claims execution.
- `audit_http_url()` supports `http://` only (zero-dep design without TLS crate).
- `prism-ai` LLM provider crate and incremental checkpoint/resume persistence remain future enhancements.
- `prism accuracy` measures the 20-case synthetic inline corpus only.
