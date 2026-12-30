use std::fs;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use idempotent_sandbox::audit::AuditLog;
use idempotent_sandbox::config::RuntimeConfig;
use idempotent_sandbox::guests::{
    ESCAPE_PROBE_WAT, INFINITE_LOOP_WAT, MEMORY_BOMB_WAT, NONDETERMINISTIC_REPLAY_WAT,
    WORKFLOW_3STEP_WAT,
};
use idempotent_sandbox::journal::DurableJournal;
use idempotent_sandbox::policy::CapabilityPolicy;
use idempotent_sandbox::routes::build_router;
use idempotent_sandbox::sandbox::{EffectFn, ExecutionStatus, IdempotentSandbox};
use idempotent_sandbox::state::AppState;
use serde_json::{Value, json};
use tower::ServiceExt;

fn temp_journal_dir(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "idempotent_sandbox_test_{label}_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn crash_mid_workflow_resumes_idempotently_with_zero_duplicate_side_effects() {
    let dir = temp_journal_dir("crash_resume");
    let cfg = RuntimeConfig {
        journal_dir: dir.clone(),
        ..RuntimeConfig::default()
    };

    let live_calls = Arc::new(AtomicUsize::new(0));
    let counter = live_calls.clone();
    let effect: Arc<EffectFn> = Arc::new(move |op, host, payload| {
        let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(format!("call-{n}:{op}@{host}:{}", payload.len()).into_bytes())
    });

    // Run 1: execute steps 0 and 1, then crash abruptly before step 2.
    {
        let sb = IdempotentSandbox::new(&cfg).unwrap();
        let module = sb.compile_wat(WORKFLOW_3STEP_WAT).unwrap();
        let out = sb
            .execute_module(
                &module,
                "order-42",
                &dir,
                CapabilityPolicy::allow_workflow_demo(),
                cfg.default_fuel,
                None,
                Some(2),
                effect.clone(),
            )
            .unwrap();
        assert_eq!(out.status, ExecutionStatus::SimulatedCrash);
        assert_eq!(out.steps_executed, 2);
        assert_eq!(out.external_calls, 2);
        assert!(out.audit_chain_valid);
    }
    assert_eq!(live_calls.load(Ordering::SeqCst), 2);

    // Run 2: brand-new sandbox process opens same WAL journal and finishes step 2 only.
    {
        let sb = IdempotentSandbox::new(&cfg).unwrap();
        let module = sb.compile_wat(WORKFLOW_3STEP_WAT).unwrap();
        let out = sb
            .execute_module(
                &module,
                "order-42",
                &dir,
                CapabilityPolicy::allow_workflow_demo(),
                cfg.default_fuel,
                None,
                None,
                effect,
            )
            .unwrap();
        assert_eq!(out.status, ExecutionStatus::Completed);
        assert_eq!(out.steps_replayed, 2);
        assert_eq!(out.external_calls, 1);
        assert_eq!(out.steps_executed, 3);
        assert!(out.audit_chain_valid);
    }
    // Exactly 3 total external effects across crash + resume — zero duplicates.
    assert_eq!(live_calls.load(Ordering::SeqCst), 3);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mutated_payload_on_replay_fails_closed() {
    let dir = temp_journal_dir("mismatch");
    let cfg = RuntimeConfig {
        journal_dir: dir.clone(),
        ..RuntimeConfig::default()
    };
    let sb = IdempotentSandbox::new(&cfg).unwrap();
    let effect: Arc<EffectFn> = Arc::new(|op, _h, _p| Ok(op.as_bytes().to_vec()));

    let m1 = sb.compile_wat(WORKFLOW_3STEP_WAT).unwrap();
    let r1 = sb
        .execute_module(
            &m1,
            "det-run",
            &dir,
            CapabilityPolicy::allow_workflow_demo(),
            cfg.default_fuel,
            None,
            Some(1),
            effect.clone(),
        )
        .unwrap();
    assert_eq!(r1.status, ExecutionStatus::SimulatedCrash);

    let m2 = sb.compile_wat(NONDETERMINISTIC_REPLAY_WAT).unwrap();
    let r2 = sb
        .execute_module(
            &m2,
            "det-run",
            &dir,
            CapabilityPolicy::allow_workflow_demo(),
            cfg.default_fuel,
            None,
            None,
            effect,
        )
        .unwrap();
    assert_eq!(r2.status, ExecutionStatus::ReplayMismatch);
    assert_eq!(r2.external_calls, 0);
    assert!(r2.audit_chain_valid);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn infinite_loop_traps_on_fuel_and_epoch_timeout() {
    let dir = temp_journal_dir("loop");
    let cfg = RuntimeConfig {
        journal_dir: dir.clone(),
        epoch_tick_ms: 5,
        epoch_deadline_ticks: 6,
        ..RuntimeConfig::default()
    };
    let sb = IdempotentSandbox::new(&cfg).unwrap();
    let module = sb.compile_wat(INFINITE_LOOP_WAT).unwrap();
    let effect: Arc<EffectFn> = Arc::new(|_, _, _| Ok(Vec::new()));

    // Tight fuel budget kills loop deterministically with FuelExhausted.
    let fuel_out = sb
        .execute_module(
            &module,
            "fuel-loop",
            &dir,
            CapabilityPolicy::default(),
            5_000,
            None,
            None,
            effect.clone(),
        )
        .unwrap();
    assert_eq!(fuel_out.status, ExecutionStatus::FuelExhausted);
    assert!(fuel_out.audit_chain_valid);

    // Massive fuel budget falls back to epoch wall-clock preemption.
    let epoch_out = sb
        .execute_module(
            &module,
            "epoch-loop",
            &dir,
            CapabilityPolicy::default(),
            u64::MAX / 2,
            None,
            None,
            effect,
        )
        .unwrap();
    assert_eq!(epoch_out.status, ExecutionStatus::EpochTimeout);
    assert!(epoch_out.audit_chain_valid);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn memory_bomb_and_metadata_ssrf_escape_are_blocked() {
    let dir = temp_journal_dir("security");
    let cfg = RuntimeConfig {
        journal_dir: dir.clone(),
        max_memory_bytes: 512 * 1024, // 512 KiB
        ..RuntimeConfig::default()
    };
    let sb = IdempotentSandbox::new(&cfg).unwrap();
    let effect: Arc<EffectFn> = Arc::new(|_, _, _| Ok(b"leak".to_vec()));

    let mem_mod = sb.compile_wat(MEMORY_BOMB_WAT).unwrap();
    let mem_out = sb
        .execute_module(
            &mem_mod,
            "mem-bomb",
            &dir,
            CapabilityPolicy::default(),
            cfg.default_fuel,
            None,
            None,
            effect.clone(),
        )
        .unwrap();
    assert_eq!(mem_out.status, ExecutionStatus::MemoryLimitExceeded);
    assert!(mem_out.denied_allocations >= 1);

    // Even if a misconfigured policy mistakenly allowlists 169.254.169.254, hard invariant blocks it.
    let reckless_policy = CapabilityPolicy {
        allow_hosts: vec!["169.254.169.254".to_string()],
        allow_ops: vec!["charge".to_string()],
        max_calls: 4,
        max_request_bytes: 1024,
        max_response_bytes: 1024,
    };
    let esc_mod = sb.compile_wat(ESCAPE_PROBE_WAT).unwrap();
    let esc_out = sb
        .execute_module(
            &esc_mod,
            "ssrf-escape",
            &dir,
            reckless_policy,
            cfg.default_fuel,
            None,
            None,
            effect,
        )
        .unwrap();
    assert_eq!(esc_out.status, ExecutionStatus::PolicyDenied);
    assert_eq!(esc_out.external_calls, 0);
    assert!(esc_out.audit_chain_valid);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn journal_recovers_truncated_tail_and_rejects_bit_flip_corruption() {
    let dir = temp_journal_dir("journal_crc");
    let mut j = DurableJournal::open(&dir, "wal-crc").unwrap();
    j.append(0, "charge", "api.ledger.local", b"a", b"ok".to_vec())
        .unwrap();

    // Append truncated garbage tail simulating crash mid-write.
    let path = j.path().to_path_buf();
    let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all(&[0x0f, 0x00, 0x00, 0x00, 0xaa]).unwrap();
    drop(f);

    let recovered = DurableJournal::open(&dir, "wal-crc").unwrap();
    assert!(recovered.recovered_truncated_tail());
    assert_eq!(recovered.committed_steps(), 1);

    // Flip one byte inside the committed frame -> CRC32 must reject corruption.
    let mut bytes = fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    fs::write(&path, bytes).unwrap();
    assert!(DurableJournal::open(&dir, "wal-crc").is_err());

    // Hash-chain verification check.
    let mut audit = AuditLog::new();
    audit.record("r1", "step_executed", "ok");
    audit.record("r1", "run_completed", "0");
    assert!(audit.verify_chain());

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn http_api_executes_replays_and_exposes_verified_audit_and_metrics() {
    let dir = temp_journal_dir("http_api");
    let cfg = RuntimeConfig {
        journal_dir: dir.clone(),
        ..RuntimeConfig::default()
    };
    let state = AppState::new(cfg).unwrap();
    let app = build_router(state);

    let mk = || {
        Request::builder()
            .method("POST")
            .uri("/v1/execute")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "run_id": "http-run-1",
                    "fixture": "workflow_3step"
                })
                .to_string(),
            ))
            .unwrap()
    };

    let r1 = app.clone().oneshot(mk()).await.unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let j1: Value =
        serde_json::from_slice(&r1.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(j1["status"], "completed");
    assert_eq!(j1["external_calls"], 3);
    assert_eq!(j1["audit_chain_valid"], true);

    // Second invocation with same run_id replays all 3 steps from CRC32 WAL with 0 live calls.
    let r2 = app.clone().oneshot(mk()).await.unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    let j2: Value =
        serde_json::from_slice(&r2.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(j2["steps_replayed"], 3);
    assert_eq!(j2["external_calls"], 0);

    let audit_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/runs/http-run-1/audit")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(audit_resp.status(), StatusCode::OK);
    let audit_json: Value =
        serde_json::from_slice(&audit_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(audit_json["chain_valid"], true);

    let metrics_resp = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let text = String::from_utf8(
        metrics_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(text.contains("idemp_sandbox_steps_replayed_total"));

    let _ = fs::remove_dir_all(&dir);
}
