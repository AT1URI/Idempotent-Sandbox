# BENCHMARKS — Idempotent-Sandbox

All measurements below were collected directly by running:

```bash
cd apps/runtime
cargo run --release --locked --bin bench -- --iterations 120 --out ../../benchmarks
```

Raw outputs are committed verbatim in [results.json](../benchmarks/results.json) and [results.csv](../benchmarks/results.csv). Every run executed the real `workflow_3step` WebAssembly guest via `wasmtime 30.0.2` with fuel metering, epoch interruption, `ResourceLimiter`, capability checks, CRC32 disk journaling, and full SHA-256 audit-chain verification.

## Measured Results (Windows host, release build)

| Mode | Iters | P50 (µs) | P95 (µs) | P99 (µs) | Mean (µs) | Ops/sec | Dup Side Effects | Audit Chain |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `cold_engine_compile_and_run` | 30 | 8176 | 9346 | 15943 | 8393.6 | 119.1 | 0 | OK |
| `precompiled_fresh_journal_fsync` | 120 | 5914 | 6868 | 7319 | 5945.6 | 168.2 | 0 | OK |
| `precompiled_crc32_replay` | 120 | 774 | 1118 | 1779 | 835.3 | 1197.2 | 0 | OK |

## Engineering Interpretation

1. **Deterministic CRC32 replay is 7.6× faster than fresh `fsync` execution** (`774 µs` vs. `5,914 µs` P50; `1,197.2` vs. `168.2` ops/sec) and **10.6× faster than cold `Engine`+`Module` compilation** (`8,176 µs` P50).
2. **`fsync` dominates fresh-run latency:** Subtracting replay overhead (`~0.8 ms`) from fresh execution (`~5.9 ms`) shows ~`5.1 ms` is spent in per-step durable `sync_data()` flushes on local disk across the 3 tool steps — confirming why production durable-execution engines (Temporal, Restate) use **group commit** rather than per-step synchronous `fsync` under high concurrency.
3. **Zero duplicate side effects:** Across all `120` replayed 3-step runs (`360` hostcalls), live external invocations equaled **`0`** while every audit chain verified intact.
4. **Scope caveat:** Results reflect a single-host local SSD/NTFS run of the 3-step WAT fixture, not multi-tenant cloud microVM fleets or Linux ext4/XFS IOPS. Re-run `make bench` on your target Linux host for deployment sizing.
