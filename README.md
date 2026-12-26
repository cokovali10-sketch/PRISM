# PRISM

> *One scanner. Every target. Zero blind spots.*

**PRISM** is a zero-dependency Rust universal local-first scanner for **secrets, SAST vulnerabilities, misconfigurations, privacy/PII leaks, code quality, and AI prompt-injection risks** — with a built-in dark-mode web dashboard, baseline filtering, health grading (A–F), and SARIF 2.1.0 export.

## Analyzers (v0.1.0)

| Category | Checks |
|---|---|
| `secrets` | GitHub, OpenAI, Anthropic, AWS, Google, Slack, Stripe tokens, PEM private keys, URL/DB credentials |
| `sast` | `shell=True`, `verify=False`, `eval()`, `innerHTML` / `dangerouslySetInnerHTML`, wildcard CORS |
| `config` | `.env` presence, Dockerfile `:latest`, `USER root` |
| `privacy` | Potential PII / email addresses in log files |
| `quality` | `TODO`/`FIXME`/`HACK`/`XXX` debt markers, oversized files (>1000 lines) |
| `ai-safety` | Prompt-injection markers in docs/skills/code |

## Quick Start

```bash
cargo build --release --bin prism
cargo test --workspace

# Run full scan
prism scan .

# Security preset + SARIF for GitHub Security tab
prism scan . --preset security --format sarif > prism.sarif

# Markdown report for PRs
prism scan . --format md > report.md

# Save baseline so CI fails only on new findings
prism baseline . --out .prism-baseline.txt
prism scan . --baseline .prism-baseline.txt

# Launch local dark-mode dashboard (http://127.0.0.1:8788)
prism ui . --port 8788
```

## Roadmap
- [x] v0.1: Zero-dep Rust core (5 crates), 6 analyzers, A–F health score, `.prismignore`, baseline, JSON/SARIF/MD export, local dark-mode web UI
- [ ] v0.2: Git history secret scanning, lockfile SCA checks, `prism diff`
- [ ] v0.3: Built-in `prism mcp` server for AI coding agents & pre-commit hook
- [ ] v0.4: Custom TOML/YAML rules & WASM analyzer plugins

## License
MIT
