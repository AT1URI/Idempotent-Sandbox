# Idempotent-Sandbox

[![CI - Wasmtime Sandbox Tests, Benchmarks, Trivy IaC & Signed Distroless Build](https://github.com/AT1URI/Idempotent-Sandbox/actions/workflows/ci.yaml/badge.svg)](https://github.com/AT1URI/Idempotent-Sandbox/actions/workflows/ci.yaml)
![Rust](https://img.shields.io/badge/Rust-2024%20Edition-000000?logo=rust)
![Wasmtime](https://img.shields.io/badge/Wasmtime-30.0.2-654FF0?logo=webassembly&logoColor=white)
![Kubernetes](https://img.shields.io/badge/Kubernetes-Restricted%20PSS-326CE5?logo=kubernetes&logoColor=white)
![Supply Chain](https://img.shields.io/badge/Supply%20Chain-Cosign%20%2B%20SBOM-4C1)

**Capability-isolated WebAssembly sandbox runtime with fuel/epoch preemption, linear-memory caps, CRC32 durable step replay, and SHA-256 hash-chained audit logging** — built in **Rust** to execute untrusted agent code and plugins safely without duplicate side effects after crashes.

## What It Solves

- **Runaway CPU / infinite loops** → trapped by deterministic instruction fuel metering + background epoch preemption (`Trap::Interrupt`).
- **Host OOM crashes** → bounded by `wasmtime::ResourceLimiter` enforcing hard linear-memory and table ceilings.
- **Ambient privilege abuse & SSRF** → zero WASI filesystem, env, or socket access; every hostcall goes through a deny-by-default capability broker with a hard metadata-endpoint blocklist (`169.254.169.254`, `metadata.google.internal`, `169.254.170.2`, `fd00:ec2::254`).
- **Duplicate side effects on crash** → every completed tool call is `fsync`'d to a CRC32-framed WAL journal; restarting resumes from the last committed step with **0 duplicate external calls** and fails closed (`ReplayMismatch`) if payloads diverge across retries.

## Architecture

```mermaid
flowchart LR
    G["Untrusted Wasm Guest<br/>(zero WASI, fuel + epoch + memcap)"] -->|"env::host_call"| P["Capability Policy<br/>+ SSRF Blocklist"]
    P -->|"Deny -> Trap"| AUD["SHA-256 Hash-Chained<br/>Audit Log"]
    P -->|"Allow"| WAL["CRC32 Durable WAL<br/>(fsync per step)"]
    WAL -->|"Hit & SHA-256 match"| G
    WAL -->|"Payload mismatch -> Trap"| AUD
    WAL -->|"Miss"| EXT["Host Effect Handler"]
    EXT -->|"Append frame + sync_data"| WAL
    EXT --> AUD
```

## Measured Benchmarks (`wasmtime 30.0.2`, `workflow_3step` WAT)

Collected directly by `cargo run --release --locked --bin bench -- --iterations 120 --out ../../benchmarks` — see [docs/BENCHMARKS.md](docs/BENCHMARKS.md), [benchmarks/results.csv](benchmarks/results.csv), and [benchmarks/results.json](benchmarks/results.json):

| Mode | Iters | P50 (µs) | P95 (µs) | P99 (µs) | Ops/sec | Dup Side Effects | Audit Chain |
|---|---:|---:|---:|---:|---:|---:|---|
| `cold_engine_compile_and_run` | 30 | 8176 | 9346 | 15943 | 119.1 | 0 | OK |
| `precompiled_fresh_journal_fsync` | 120 | 5914 | 6868 | 7319 | 168.2 | 0 | OK |
| `precompiled_crc32_replay` | 120 | 774 | 1118 | 1779 | 1197.2 | 0 | OK |

*Single-host local run; CRC32 replay hits **10.6× lower P50 latency** than cold compile and **7.6× lower P50** than fresh `fsync` writes with **0 duplicate side effects** across 360 replayed hostcalls.*

## HTTP API

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/healthz` | Liveness probe |
| `GET` | `/readyz` | Drain-aware readiness probe (`503` on `SIGTERM`) |
| `GET` | `/metrics` | OpenMetrics exporter (`idemp_sandbox_*`) |
| `GET` | `/v1/posture` | Reports host-kernel `NoNewPrivs` and `Seccomp` status on Linux |
| `POST` | `/v1/execute` | Runs a fixture (`workflow_3step`, `infinite_loop`, `memory_bomb`, `escape_probe`, `nondeterministic_replay`) or custom WAT |
| `GET` | `/v1/runs/{run_id}/audit` | Returns hash-chained audit trail + `chain_valid` boolean |

## Adversarial Test Coverage

All 6 integration tests run real compiled `.wat` guest payloads via `wasmtime`:

- `crash_mid_workflow_resumes_idempotently_with_zero_duplicate_side_effects`
- `mutated_payload_on_replay_fails_closed`
- `infinite_loop_traps_on_fuel_and_epoch_timeout`
- `memory_bomb_and_metadata_ssrf_escape_are_blocked`
- `journal_recovers_truncated_tail_and_rejects_bit_flip_corruption`
- `http_api_executes_replays_and_exposes_verified_audit_and_metrics`

## Local Verification

```bash
cd apps/runtime
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo run --release --locked --bin bench -- --iterations 120 --out ../../benchmarks
```

## Documentation

- [docs/DESIGN.md](docs/DESIGN.md) — threat model, Wasm vs. Firecracker boundaries, journal wire format, and 100× bottlenecks
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md) — full measured latency breakdown and `fsync` cost analysis

## License

MIT — Copyright (c) 2026 AT1URI.
