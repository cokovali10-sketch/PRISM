# PRISM Security Audit

**Scope:** Self-audit of PRISM source code (`4392b76`).

## Strengths
- **Zero external runtime dependencies** — minimal supply-chain attack surface.
- **Loopback-only HTTP UI** (`127.0.0.1:<port>`) with `X-Content-Type-Options: nosniff`.
- **Secret redaction** — tokens and log emails are always masked in output; `prism system` and `/api/env` report variable **names** only.
- **Read-only scanning** — never executes scanned files, never deletes storage files, never mutates databases.
- **Bounded reads** — `read_file_bounded()` and `max_file_bytes` prevent unbounded memory allocation.

## Residual Risks & Honest Limitations
- Static regex/substring analyzers can produce false positives on documentation or rule-definition literals (mitigated via inline `prism-ignore` comments and `.prismignore`).
- `prism-antivirus` performs **static header/signature/entropy analysis only** — it is NOT a kernel/real-time AV driver and never guarantees a file is clean when no signature matches (`CleanAccordingToAvailableEngines`).
- MCP JSON-RPC parser is lightweight and expects newline-delimited valid JSON objects; callers should restrict exposed workspace paths to trusted directories.
- No live CVE feed or TLS certificate client (offline zero-dependency design).
