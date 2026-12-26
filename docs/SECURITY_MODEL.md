# PRISM Security Model

## Core Guarantees
1. **Local-first & offline**: PRISM sends zero telemetry and performs no network requests except when the user explicitly invokes the `/api/url-scan` HTTP header check in the local UI.
2. **Loopback-only UI**: `prism ui` / `prism desktop` binds strictly to `127.0.0.1:<port>` with `X-Content-Type-Options: nosniff`.
3. **Secret redaction**: Secret and PII analyzers always emit masked evidence (e.g. `ghp_***abcd`, `***@***`). Environment inspection (`/api/env` and `prism system`) reports variable **names** only — never values.
4. **Least-privilege scanning**: Scans are strictly read-only. The only files PRISM writes are explicitly requested outputs (`baseline`, opt-in scan history in `.prism-cache/history.jsonl`, or exported reports).
5. **Resource limits**: Single-file scanning enforces a configurable `max_file_bytes` ceiling (default 2 MiB) to prevent memory exhaustion on large generated blobs.

## Threat Considerations & Limitations
- **Prompt injection**: `PRISM-AI-INJECT` flags common override phrases in repository content. Treat all scanned file contents as untrusted data.
- **Path handling**: `prism-cli` scans paths explicitly passed by the user. MCP callers should only expose trusted workspace roots.
- **Static analysis limits**: Regex/substring SAST and secret checks are heuristic. They reduce blind spots but cannot replace full AST/taint analysis, dynamic testing, or manual security review.
- **Zero-dependency crypto**: PRISM uses FNV-1a solely for non-cryptographic finding fingerprinting, never for security/authentication purposes.
