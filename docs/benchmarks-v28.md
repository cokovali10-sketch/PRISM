# PRISM v28.0.0 — Real Multi-Repository Benchmark

All figures below were measured directly with `target\release\prism.exe bench <path> --json` and `scan <path> --preset full --format json` on **Windows x86_64** (release build, zero external dependencies).

## Measured Results (8 Real Repositories, 443 Files)

| Repository | Files | `scan_ms` | `files/s` | `graph_ms` | Lockfiles (deps) | Security | Quality | Findings | Crit/High |
|---|---:|---:|---:|---:|---|---:|---:|---:|---:|
| `PRISM` | 88 | 30.98 ms | 2,840.6 | 15.49 ms | 1 (9) | 100 | 100 | 1 | 0 |
| `MCPDiet` | 18 | 17.29 ms | 1,040.9 | 1.97 ms | 1 (1) | 100 | 100 | 0 | 0 |
| `Vellum` | 32 | 28.64 ms | 1,117.5 | 5.32 ms | 1 (10) | 100 | 100 | 0 | 0 |
| `NanoContainer` | 73 | 48.08 ms | 1,518.5 | 13.75 ms | 1 (5) | 91 | 98 | 5 | 0 |
| `AegisX-` | 126 | 148.98 ms | 845.8 | 16.42 ms | 4 (200) | 92 | 100 | 7 | 1 |
| `RetroTerm` | 12 | 15.08 ms | 795.8 | 1.07 ms | 0 (0) | 100 | 99 | 1 | 0 |
| `MockPulse` | 48 | 177.10 ms | 271.0 | 6.02 ms | 0 (0) | 100 | 100 | 0 | 0 |
| `AgentMesh` | 46 | 44.82 ms | 1,026.4 | 8.73 ms | 0 (0) | 100 | 100 | 0 | 0 |
| **Total** | **443** | **510.97 ms** | — | **68.77 ms** | **8 (225)** | — | — | **14** | **1** |

## Methodology & Honest Limitations

- Each repository was scanned once with the local `target\release\prism.exe` binary on a warm OS file cache.
- `files/s` depends heavily on average file size and repository layout (`MockPulse` contains larger fixture files, so `files/s` is lower than `PRISM`).
- These numbers demonstrate practical latency and low noise on 8 real repositories — they are **not** a claim of universal zero-day recall across arbitrary codebases.
- To reproduce on any machine:
  ```bash
  prism bench /path/to/repo --json
  prism scan /path/to/repo --preset full --format json
  ```
