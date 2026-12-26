# PRISM Performance Audit

**Measured baseline (`4392b76`, Windows x86_64, 12 CPUs, release binary `734 208` bytes):**
- `prism bench .`:
  - `scan (full)`: **35.04 ms** (37 files, **1,056 files/s**)
  - `graph (SCC+PR)`: **13.15 ms** (14 nodes, 7 edges)
  - `sca (lockfile)`: **12.72 ms** (1 lockfile, 7 deps)
- `cargo test --workspace`: **~2.0 s** incremental.
- `cargo build --release --bin prism`: **5.16 s**.

## Performance Characteristics
- `prism-analyzers/src/db.rs` reads strictly the first **100 bytes** of SQLite files (constant memory).
- `prism-antivirus` reads binary headers and bounded sample bytes only — never loads multi-GB binaries into RAM.
- `prism-engine/src/scanner.rs` uses a bounded `std::thread::scope` pool capped at `available_parallelism()` and 64 KiB streaming reads.
- `prism-engine/src/storage.rs` groups candidate duplicates by **file size first** before reading bytes, eliminating unnecessary I/O on uniquely sized files.

## Not Yet Benchmarked
- Multi-hundred-thousand-file repositories (Linux Kernel / Chromium / LLVM scale) have not been executed in this environment. Do not claim measured numbers for untested scales.
