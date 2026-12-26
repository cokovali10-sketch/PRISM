---
name: prism
description: Run local-first security, SAST, dependency graph, SCA/SBOM, entropy, and log signal analysis with PRISM CLI or MCP.
---

# PRISM Agent Skill

Use PRISM to inspect repositories safely, locally, and without leaking secrets.

## When to Use
- Before committing or opening a PR (`prism scan`, `prism git-scan`).
- When mapping module coupling or circular dependencies (`prism graph`).
- When auditing lockfiles or generating CycloneDX 1.5 SBOMs (`prism sca`).
- When analyzing application logs for spikes, shifts, or periodicity (`prism logs`).
- When checking unknown/packed files for high Shannon entropy (`prism math`).

## Recommended Workflow
1. Run `prism self-audit` (or MCP tool `prism_self_audit`) to get a baseline health score (0–100, Grade A–F).
2. Run `prism scan <path> --preset security --exclude-tests --format json` for focused production findings.
3. Run `prism graph <path> --json` to identify circular imports and high PageRank blast-radius files.
4. Run `prism sca <path> --format sbom` to export a CycloneDX 1.5 inventory.
5. Never print or commit secret values; PRISM automatically redacts secret/PII evidence.

## MCP Connection
Configure your MCP client to run:
```json
{
  "mcpServers": {
    "prism": {
      "command": "prism",
      "args": ["mcp"]
    }
  }
}
```
Exposed tools: `prism_scan`, `prism_entropy`, `prism_graph`, `prism_sca`, `prism_logs`, `prism_system`, `prism_list_analyzers`, `prism_self_audit`, `prism_status`.
