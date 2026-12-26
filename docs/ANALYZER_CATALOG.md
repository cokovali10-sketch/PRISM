# PRISM Analyzer Catalog

| ID | Category | Version | Supported Targets | Description |
|---|---|---|---|---|
| `prism.secrets` | `secrets` | `1.0.0` | source, config, git-history | Detects API tokens (GitHub, Anthropic, OpenAI, Stripe, AWS, Google, Slack), PEM private keys, and URL-embedded credentials with redacted evidence. |
| `prism.sast` | `sast` | `1.0.0` | python, js/ts, rust, go, general | Heuristic detection of `shell=True`, `verify=False`, `eval()`, unsafe `pickle.load(s)`, `yaml.load()` without `SafeLoader`, weak hashes (`md5`/`sha1`), XSS sinks, wildcard CORS. |
| `prism.config` | `config` | `1.0.0` | `.env`, `Dockerfile`, CI, config | Flags committed `.env`, mutable `:latest` container tags, `USER root`, `debug=True`, and `curl/wget \| sh` patterns. |
| `prism.privacy` | `privacy` | `1.0.0` | `.log` | Detects potential unredacted email addresses (PII) in log files with masked evidence. |
| `prism.quality` | `quality` | `1.0.0` | source | Flags oversized source files (>1000 lines, excluding lockfiles/minified assets) and `TODO`/`FIXME`/`HACK`/`XXX` debt markers. |
| `prism.ai-safety` | `ai-safety` | `1.0.0` | docs, prompts, source | Detects common prompt-injection directives (`ignore previous instructions`, `reveal your system prompt`). |
| `prism.sca` | `config` | `1.0.0` | `Cargo.lock`, `package-lock.json`, `requirements.txt`, `go.sum` | Zero-dependency lockfile inventory parser with CycloneDX 1.5 JSON SBOM export (no live CVE feed). |
| `prism.logs` | `quality` | `1.0.0` | `.log`, `.jsonl`, `.txt` | Connects `prism-math` (`FFT`, `Z-score`, `CUSUM`, `Shannon entropy`) to log lines for spike, shift, and periodicity detection. |
| `prism.graph` | `quality` | `1.0.0` | python, rust, go, js/ts | Polyglot import graph builder with Tarjan SCC cycle detection and PageRank blast-radius ranking. |
| `prism.iac` | `config` | `1.0.0` | kubernetes, terraform, github-actions | Checks K8s manifests (`privileged`, `hostNetwork`, `hostPID`, root UID, `:latest`), Terraform (`0.0.0.0/0`, `publicly_accessible`, `encrypted = false`), and GitHub Actions (`write-all`, `@main`/`@master`, `pull_request_target`). |
| `prism.db` | `quality` | `1.0.0` | `.db`, `.sqlite`, `.sqlite3` | Constant-memory SQLite 3 header inspection (magic bytes, page size, encoding, size consistency). |
