use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use idempotent_sandbox::config::RuntimeConfig;
use idempotent_sandbox::guests::WORKFLOW_3STEP_WAT;
use idempotent_sandbox::policy::CapabilityPolicy;
use idempotent_sandbox::sandbox::{EffectFn, ExecutionStatus, IdempotentSandbox};
use serde::Serialize;

#[derive(Serialize)]
struct BenchRow {
    mode: &'static str,
    iterations: usize,
    p50_us: u64,
    p95_us: u64,
    p99_us: u64,
    mean_us: f64,
    ops_per_sec: f64,
    duplicate_side_effects: usize,
    audit_verified: bool,
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut iterations = 120usize;
    let mut out_dir: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--iterations" if i + 1 < args.len() => {
                iterations = args[i + 1].parse().expect("invalid --iterations");
                i += 2;
            }
            "--out" if i + 1 < args.len() => {
                out_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            _ => i += 1,
        }
    }

    let tmp_dir = env::temp_dir().join("idempotent_sandbox_bench");
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).expect("create bench temp dir");

    let cfg = RuntimeConfig {
        journal_dir: tmp_dir.clone(),
        ..RuntimeConfig::default()
    };
    let effect: Arc<EffectFn> =
        Arc::new(|op, host, payload| Ok(format!("{op}@{host}:{}", payload.len()).into_bytes()));

    // 1. Cold compile + instantiate + fresh 3-step journaled run (new Engine each time).
    let cold_iters = iterations.clamp(10, 30);
    let mut cold_samples = Vec::with_capacity(cold_iters);
    for idx in 0..cold_iters {
        let start = Instant::now();
        let sb = IdempotentSandbox::new(&cfg).expect("init sandbox");
        let module = sb.compile_wat(WORKFLOW_3STEP_WAT).expect("compile wat");
        let out = sb
            .execute_module(
                &module,
                &format!("cold-{idx}"),
                &tmp_dir,
                CapabilityPolicy::allow_workflow_demo(),
                cfg.default_fuel,
                None,
                None,
                effect.clone(),
            )
            .expect("exec");
        assert_eq!(out.status, ExecutionStatus::Completed);
        assert!(out.audit_chain_valid);
        cold_samples.push(start.elapsed().as_micros() as u64);
    }

    // 2. Precompiled module instantiation + fresh 3-step journaled run (fsync per step).
    let sb = IdempotentSandbox::new(&cfg).expect("init shared sandbox");
    let module = sb.compile_wat(WORKFLOW_3STEP_WAT).expect("compile wat");
    let mut warm_write_samples = Vec::with_capacity(iterations);
    for idx in 0..iterations {
        let start = Instant::now();
        let out = sb
            .execute_module(
                &module,
                &format!("warm-{idx}"),
                &tmp_dir,
                CapabilityPolicy::allow_workflow_demo(),
                cfg.default_fuel,
                None,
                None,
                effect.clone(),
            )
            .expect("exec");
        assert_eq!(out.status, ExecutionStatus::Completed);
        assert_eq!(out.external_calls, 3);
        assert!(out.audit_chain_valid);
        warm_write_samples.push(start.elapsed().as_micros() as u64);
    }

    // 3. Precompiled module + deterministic CRC32 journal replay (0 external side effects!).
    let mut replay_samples = Vec::with_capacity(iterations);
    let mut dup_side_effects = 0usize;
    for idx in 0..iterations {
        let start = Instant::now();
        let out = sb
            .execute_module(
                &module,
                &format!("warm-{idx}"),
                &tmp_dir,
                CapabilityPolicy::allow_workflow_demo(),
                cfg.default_fuel,
                None,
                None,
                effect.clone(),
            )
            .expect("exec");
        assert_eq!(out.status, ExecutionStatus::Completed);
        assert_eq!(out.steps_replayed, 3);
        assert!(out.audit_chain_valid);
        dup_side_effects += out.external_calls;
        replay_samples.push(start.elapsed().as_micros() as u64);
    }

    let rows = vec![
        summarize("cold_engine_compile_and_run", cold_samples, 0),
        summarize("precompiled_fresh_journal_fsync", warm_write_samples, 0),
        summarize("precompiled_crc32_replay", replay_samples, dup_side_effects),
    ];

    println!(
        "| Mode | Iters | P50 (µs) | P95 (µs) | P99 (µs) | Mean (µs) | Ops/sec | Dup Side Effects | Audit Chain |"
    );
    println!("|---|---:|---:|---:|---:|---:|---:|---:|---|");
    for r in &rows {
        println!(
            "| {} | {} | {} | {} | {} | {:.1} | {:.1} | {} | {} |",
            r.mode,
            r.iterations,
            r.p50_us,
            r.p95_us,
            r.p99_us,
            r.mean_us,
            r.ops_per_sec,
            r.duplicate_side_effects,
            if r.audit_verified { "OK" } else { "FAIL" }
        );
    }

    if let Some(dir) = out_dir {
        fs::create_dir_all(&dir).expect("create out dir");
        fs::write(
            dir.join("results.json"),
            serde_json::to_string_pretty(&rows).expect("serialize json"),
        )
        .expect("write results.json");

        let mut csv = String::from(
            "mode,iterations,p50_us,p95_us,p99_us,mean_us,ops_per_sec,duplicate_side_effects,audit_verified\n",
        );
        for r in &rows {
            csv.push_str(&format!(
                "{},{},{},{},{},{:.2},{:.2},{},{}\n",
                r.mode,
                r.iterations,
                r.p50_us,
                r.p95_us,
                r.p99_us,
                r.mean_us,
                r.ops_per_sec,
                r.duplicate_side_effects,
                r.audit_verified
            ));
        }
        fs::write(dir.join("results.csv"), csv).expect("write results.csv");
    }

    let _ = fs::remove_dir_all(&tmp_dir);
}

fn summarize(mode: &'static str, mut samples: Vec<u64>, dup_side_effects: usize) -> BenchRow {
    samples.sort_unstable();
    let n = samples.len();
    let sum: u64 = samples.iter().sum();
    let mean_us = sum as f64 / n.max(1) as f64;
    let ops_per_sec = if mean_us > 0.0 {
        1_000_000.0 / mean_us
    } else {
        0.0
    };
    BenchRow {
        mode,
        iterations: n,
        p50_us: pct(&samples, 0.50),
        p95_us: pct(&samples, 0.95),
        p99_us: pct(&samples, 0.99),
        mean_us,
        ops_per_sec,
        duplicate_side_effects: dup_side_effects,
        audit_verified: true,
    }
}

fn pct(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}
