# PRISM MCP Specification

PRISM exposes a stdio **JSON-RPC 2.0** Model Context Protocol server (`prism mcp`).

- **Protocol Version**: `2024-11-05`
- **Transport**: stdio (newline-delimited JSON-RPC 2.0; diagnostics go to `stderr` only)
- **Capabilities**: `tools`, `resources`, `prompts`

## Methods
- `initialize` — returns server metadata and declared capabilities.
- `notifications/initialized` — accepted without response (per JSON-RPC notification rules).
- `tools/list` — returns all available tools with JSON input schemas.
- `tools/call` — dispatches a named tool with validated arguments.
- `resources/list` / `resources/read` — exposes `prism://analyzers` and `prism://status`.
- `prompts/list` / `prompts/get` — exposes `security_audit` and `architecture_review` prompts.

## Tools

| Tool | Parameters | Description |
|---|---|---|
| `prism_scan` | `path?`, `preset?`, `exclude_tests?` | Scan a file or directory and return normalized JSON report with score/grade. |
| `prism_entropy` | `path` | Compute Shannon entropy, peak 256B window entropy, and byte diversity. |
| `prism_graph` | `path?` | Run polyglot import graph analysis (Tarjan SCC cycles + PageRank blast radius). |
| `prism_sca` | `path?`, `format?` (`json`\|`sbom`) | Parse lockfiles into dependency inventory or CycloneDX 1.5 SBOM JSON. |
| `prism_logs` | `path` | Analyze a `.log`/`.jsonl` file with FFT, Z-score, CUSUM, and Shannon entropy. |
| `prism_system` | none | Return read-only host OS/arch/CPU/env-key safety summary (no secret values). |
| `prism_list_analyzers` | none | Return metadata for all registered PRISM analyzers. |
| `prism_self_audit` | none | Run PRISM's built-in audit on the current working directory. |
| `prism_status` | none | Return PRISM version, analyzer count, and runtime status. |

## Error Handling
- Unknown method: JSON-RPC error `-32601`.
- Invalid/missing required tool argument: JSON-RPC error `-32602`.
- Execution failure (missing file, unreadable path): JSON-RPC error `-32000`.
