# DESIGN — Idempotent-Sandbox

## Threat Model & Problem Statement

Executing untrusted agent code or third-party plugins creates four orthogonal risks:

1. **CPU exhaustion:** Infinite loops or exponential regex/compute starve host workers.
2. **Memory exhaustion:** Unbounded allocations OOM-kill the host process and sibling tenants.
3. **Ambient privilege abuse / SSRF:** Plain containers inherit filesystem, environment, and network routes (e.g., `169.254.169.254` cloud metadata endpoints).
4. **Duplicate side effects on crash:** Restarting a workflow after a mid-run crash re-executes non-idempotent API calls (billing, provisioning, notifications).

## Layered Isolation Architecture

1. **Wasmtime Linear-Memory & Control-Flow Isolation (`src/sandbox.rs`, `src/limiter.rs`):**
   - Zero WASI filesystem, env, or socket imports — guests receive only one mediated import: `env::host_call`.
   - Dual CPU termination: **instruction fuel metering** (deterministic step budget) + **epoch wall-clock preemption** (background ticker triggering `Trap::Interrupt`).
   - Hard linear-memory and table ceilings enforced via `wasmtime::ResourceLimiter`.
2. **Deny-by-Default Capability Broker (`src/policy.rs`):**
   - Every hostcall checks `calls_made < max_calls`, `payload_len <= max_request_bytes`, explicit `(op, host)` allowlists, and a non-overridable SSRF metadata blocklist (`169.254.169.254`, `metadata.google.internal`, `169.254.170.2`, `fd00:ec2::254`).
   - Policy denials trap the guest immediately (`ExecutionStatus::PolicyDenied`) so hostile code cannot ignore return codes.
3. **CRC32-Verified Durable Step Journal (`src/journal.rs`):**
   - Frame format: `[u32 len_le][u32 crc32_le][utf8 json]`, flushed with `sync_data()` (`fsync`) before returning control to the guest.
   - Truncated frames at EOF (crash mid-write) are truncated safely back to the last valid frame; bit flips inside committed frames fail closed with a CRC32 error.
   - Replay lookup hashes the request payload with SHA-256 and fails closed (`ReplayMismatch`) if a guest mutates arguments across retries.
4. **Tamper-Evident Audit Chain (`src/audit.rs`):**
   - Every lifecycle and hostcall event links `SHA-256(prev_hash | seq | run_id | event | detail)` from a fixed genesis hash.

## Defense-in-Depth & Production Boundaries

- **Kubernetes/Container layer:** `gcr.io/distroless/cc-debian13:nonroot` (`65532:65532`), `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, default-deny `NetworkPolicy`, and Kyverno keyless Cosign signature verification.
- **Explicit limitation (Wasm vs. microVM):** WebAssembly protects against logical bugs and resource abuse inside a trusted runtime engine, **not** speculative-execution side channels (Spectre) or zero-day JIT vulnerabilities across mutually hostile tenants. Multi-tenant hostile production platforms layer **Firecracker microVMs** (hardware VT-x/AMD-V isolation) or **Landlock + strict seccomp-BPF** outside the Wasmtime host process.
- **Local journal limitation:** In `deploy/k8s/runtime.yaml`, `emptyDir` demonstrates single-pod crash recovery; multi-replica failover across terminated pods requires a replicated WAL store (PostgreSQL, etcd/Raft, or object-store-backed durable queue).

## What Breaks at 100× Scale

- **Per-step `fsync` IOPS:** Calling `sync_data()` on every individual tool step bounds single-disk throughput. Production engines (Temporal, Restate) use **group commit** / batched WAL writes across concurrent workflows.
- **Module compilation latency:** Cold Cranelift compilation dominates short-lived runs; production fleets pre-compile `.cwasm` artifacts ahead of time and cache warmed `Engine`/`InstancePre` pools.
- **In-memory audit map:** `AppState.audits` stores recent audit logs in RAM for inspection via `/v1/runs/{id}/audit`; production requires streaming hash-chained batches to immutable object storage (WORM S3 Object Lock).
