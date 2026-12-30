use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use wasmtime::{Caller, Config, Engine, Linker, Module, Store, Trap};

use crate::audit::AuditLog;
use crate::config::RuntimeConfig;
use crate::journal::{DurableJournal, ReplayLookup};
use crate::limiter::SandboxResourceLimiter;
use crate::policy::CapabilityPolicy;

/// Host-side callback executing an authorized, non-replayed external tool effect.
pub type EffectFn = dyn Fn(&str, &str, &[u8]) -> Result<Vec<u8>, String> + Send + Sync + 'static;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStatus {
    Completed,
    FuelExhausted,
    EpochTimeout,
    MemoryLimitExceeded,
    PolicyDenied,
    ReplayMismatch,
    SimulatedCrash,
    Trap,
}

#[derive(Clone, Debug, Serialize)]
pub struct ExecutionOutcome {
    pub run_id: String,
    pub status: ExecutionStatus,
    pub result_code: Option<i32>,
    pub fuel_budget: u64,
    pub fuel_consumed: u64,
    pub steps_executed: usize,
    pub steps_replayed: usize,
    pub external_calls: usize,
    pub peak_memory_bytes: usize,
    pub denied_allocations: u32,
    pub truncated_tail_recovered: bool,
    pub elapsed_us: u64,
    pub audit_chain_valid: bool,
    pub error: Option<String>,
    pub audit: AuditLog,
}

struct HostState {
    run_id: String,
    policy: CapabilityPolicy,
    journal: DurableJournal,
    audit: AuditLog,
    limiter: SandboxResourceLimiter,
    effect: Arc<EffectFn>,
    step_index: usize,
    calls_made: usize,
    steps_replayed: usize,
    external_calls: usize,
    abort_after_step: Option<usize>,
    policy_denied_msg: Option<String>,
    replay_mismatch_msg: Option<String>,
    simulated_crash: bool,
}

/// Hardened WebAssembly guest runtime with fuel metering, epoch preemption,
/// hard linear-memory limits, deny-by-default capability gating, CRC32 durable replay,
/// and SHA-256 hash-chained audit logging.
pub struct IdempotentSandbox {
    engine: Engine,
    stop_ticker: Arc<AtomicBool>,
    epoch_tick_ms: u64,
    epoch_deadline_ticks: u64,
    max_memory_bytes: usize,
    max_table_elements: usize,
}

impl Drop for IdempotentSandbox {
    fn drop(&mut self) {
        self.stop_ticker.store(true, Ordering::Relaxed);
    }
}

impl IdempotentSandbox {
    pub fn new(cfg: &RuntimeConfig) -> Result<Self, String> {
        let mut engine_cfg = Config::new();
        engine_cfg.consume_fuel(true);
        engine_cfg.epoch_interruption(true);
        // Disable Wasm SIMD/threads/relaxed-simd bloat if not needed; keep deterministic baseline.
        let engine = Engine::new(&engine_cfg).map_err(|e| format!("wasmtime engine init: {e}"))?;

        let stop_ticker = Arc::new(AtomicBool::new(false));
        let bg_engine = engine.clone();
        let bg_stop = stop_ticker.clone();
        let tick_ms = cfg.epoch_tick_ms.max(2);
        thread::spawn(move || {
            while !bg_stop.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(tick_ms));
                bg_engine.increment_epoch();
            }
        });

        Ok(Self {
            engine,
            stop_ticker,
            epoch_tick_ms: tick_ms,
            epoch_deadline_ticks: cfg.epoch_deadline_ticks.max(1),
            max_memory_bytes: cfg.max_memory_bytes,
            max_table_elements: cfg.max_table_elements,
        })
    }

    pub fn epoch_tick_ms(&self) -> u64 {
        self.epoch_tick_ms
    }

    pub fn compile_module(&self, wasm_bytes: &[u8]) -> Result<Module, String> {
        Module::new(&self.engine, wasm_bytes).map_err(|e| format!("compile wasm module: {e}"))
    }

    pub fn compile_wat(&self, wat_src: &str) -> Result<Module, String> {
        let wasm = wat::parse_str(wat_src).map_err(|e| format!("parse WAT: {e}"))?;
        self.compile_module(&wasm)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_module(
        &self,
        module: &Module,
        run_id: &str,
        journal_dir: &std::path::Path,
        policy: CapabilityPolicy,
        fuel_budget: u64,
        max_memory_bytes_override: Option<usize>,
        abort_after_step: Option<usize>,
        effect: Arc<EffectFn>,
    ) -> Result<ExecutionOutcome, String> {
        let started = Instant::now();
        let journal = DurableJournal::open(journal_dir, run_id)?;
        let truncated_tail_recovered = journal.recovered_truncated_tail();
        let mut audit = AuditLog::new();
        audit.record(
            run_id,
            "run_started",
            format!(
                "fuel={fuel_budget},committed_steps={}",
                journal.committed_steps()
            ),
        );

        let max_mem = max_memory_bytes_override.unwrap_or(self.max_memory_bytes);
        let host = HostState {
            run_id: run_id.to_string(),
            policy,
            journal,
            audit,
            limiter: SandboxResourceLimiter::new(max_mem, self.max_table_elements),
            effect,
            step_index: 0,
            calls_made: 0,
            steps_replayed: 0,
            external_calls: 0,
            abort_after_step,
            policy_denied_msg: None,
            replay_mismatch_msg: None,
            simulated_crash: false,
        };

        let mut store = Store::new(&self.engine, host);
        store.limiter(|h| &mut h.limiter);
        store
            .set_fuel(fuel_budget)
            .map_err(|e| format!("set_fuel: {e}"))?;
        store.set_epoch_deadline(self.epoch_deadline_ticks);
        store.epoch_deadline_trap();

        let mut linker: Linker<HostState> = Linker::new(&self.engine);
        linker
            .func_wrap(
                "env",
                "host_call",
                |mut caller: Caller<'_, HostState>,
                 op_ptr: i32,
                 op_len: i32,
                 host_ptr: i32,
                 host_len: i32,
                 payload_ptr: i32,
                 payload_len: i32,
                 out_ptr: i32,
                 out_cap: i32|
                 -> wasmtime::Result<i32> {
                    handle_host_call(
                        &mut caller,
                        op_ptr,
                        op_len,
                        host_ptr,
                        host_len,
                        payload_ptr,
                        payload_len,
                        out_ptr,
                        out_cap,
                    )
                },
            )
            .map_err(|e| format!("register host_call: {e}"))?;

        let instance = match linker.instantiate(&mut store, module) {
            Ok(inst) => inst,
            Err(err) => {
                let elapsed_us = started.elapsed().as_micros() as u64;
                let h = store.data_mut();
                let status = if h.limiter.memory_limit_hit {
                    ExecutionStatus::MemoryLimitExceeded
                } else {
                    ExecutionStatus::Trap
                };
                h.audit
                    .record(&h.run_id, "instantiate_failed", err.to_string());
                return Ok(finalize_outcome(
                    h,
                    fuel_budget,
                    0,
                    status,
                    None,
                    truncated_tail_recovered,
                    elapsed_us,
                    Some(err.to_string()),
                ));
            }
        };

        let run_fn = match instance.get_typed_func::<(), i32>(&mut store, "run") {
            Ok(f) => f,
            Err(err) => {
                let elapsed_us = started.elapsed().as_micros() as u64;
                let h = store.data_mut();
                h.audit.record(&h.run_id, "missing_export", err.to_string());
                return Ok(finalize_outcome(
                    h,
                    fuel_budget,
                    0,
                    ExecutionStatus::Trap,
                    None,
                    truncated_tail_recovered,
                    elapsed_us,
                    Some(err.to_string()),
                ));
            }
        };

        let call_res = run_fn.call(&mut store, ());
        let elapsed_us = started.elapsed().as_micros() as u64;
        let fuel_remaining = store.get_fuel().unwrap_or(0);
        let fuel_consumed = fuel_budget.saturating_sub(fuel_remaining);

        let h = store.data_mut();
        match call_res {
            Ok(code) => {
                h.audit
                    .record(&h.run_id, "run_completed", format!("result_code={code}"));
                Ok(finalize_outcome(
                    h,
                    fuel_budget,
                    fuel_consumed,
                    ExecutionStatus::Completed,
                    Some(code),
                    truncated_tail_recovered,
                    elapsed_us,
                    None,
                ))
            }
            Err(err) => {
                let (status, detail) = classify_error(h, &err);
                h.audit
                    .record(&h.run_id, &format!("{status:?}"), detail.clone());
                Ok(finalize_outcome(
                    h,
                    fuel_budget,
                    fuel_consumed,
                    status,
                    None,
                    truncated_tail_recovered,
                    elapsed_us,
                    Some(detail),
                ))
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_host_call(
    caller: &mut Caller<'_, HostState>,
    op_ptr: i32,
    op_len: i32,
    host_ptr: i32,
    host_len: i32,
    payload_ptr: i32,
    payload_len: i32,
    out_ptr: i32,
    out_cap: i32,
) -> wasmtime::Result<i32> {
    let mem = caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| wasmtime::Error::msg("guest missing exported linear memory"))?;

    let op_bytes = read_guest_slice(&mem, caller, op_ptr, op_len)?;
    let host_bytes = read_guest_slice(&mem, caller, host_ptr, host_len)?;
    let payload = read_guest_slice(&mem, caller, payload_ptr, payload_len)?;

    let op = std::str::from_utf8(&op_bytes)
        .map_err(|_| wasmtime::Error::msg("op is not valid UTF-8"))?
        .to_string();
    let host = std::str::from_utf8(&host_bytes)
        .map_err(|_| wasmtime::Error::msg("host is not valid UTF-8"))?
        .to_string();

    let state = caller.data_mut();
    let step_idx = state.step_index;

    if let Some(abort_at) = state.abort_after_step
        && step_idx == abort_at
    {
        state.simulated_crash = true;
        state.audit.record(
            &state.run_id,
            "simulated_crash",
            format!("step={step_idx},op={op},host={host}"),
        );
        return Err(wasmtime::Error::msg(format!(
            "simulated crash before step {step_idx}"
        )));
    }

    if let Err(reason) = state
        .policy
        .authorize(state.calls_made, &op, &host, payload.len())
    {
        state.policy_denied_msg = Some(reason.clone());
        state.audit.record(
            &state.run_id,
            "policy_denied",
            format!("step={step_idx},op={op},host={host},reason={reason}"),
        );
        return Err(wasmtime::Error::msg(reason));
    }

    // Check durable CRC32 journal before touching external side effects.
    let response_body = match state.journal.lookup(step_idx, &op, &host, &payload) {
        ReplayLookup::Hit(cached) => {
            state.steps_replayed += 1;
            state.audit.record(
                &state.run_id,
                "step_replayed",
                format!("step={step_idx},op={op},host={host}"),
            );
            cached
        }
        ReplayLookup::Mismatch(msg) => {
            state.replay_mismatch_msg = Some(msg.clone());
            state.audit.record(&state.run_id, "replay_mismatch", &msg);
            return Err(wasmtime::Error::msg(msg));
        }
        ReplayLookup::Miss => {
            let effect = state.effect.clone();
            let result = effect(&op, &host, &payload).map_err(|e| {
                wasmtime::Error::msg(format!("host effect failed at step {step_idx}: {e}"))
            })?;
            if result.len() > state.policy.max_response_bytes {
                let msg = format!(
                    "response {} bytes exceeds cap {}",
                    result.len(),
                    state.policy.max_response_bytes
                );
                state.policy_denied_msg = Some(msg.clone());
                return Err(wasmtime::Error::msg(msg));
            }
            state
                .journal
                .append(step_idx, &op, &host, &payload, result.clone())
                .map_err(wasmtime::Error::msg)?;
            state.external_calls += 1;
            state.audit.record(
                &state.run_id,
                "step_executed",
                format!(
                    "step={step_idx},op={op},host={host},resp_bytes={}",
                    result.len()
                ),
            );
            result
        }
    };

    state.step_index += 1;
    state.calls_made += 1;

    if out_cap < 0 || response_body.len() > out_cap as usize {
        return Err(wasmtime::Error::msg("guest output buffer too small"));
    }
    let out_start = usize::try_from(out_ptr)
        .map_err(|_| wasmtime::Error::msg("negative guest output pointer"))?;
    mem.write(caller, out_start, &response_body)
        .map_err(|e| wasmtime::Error::msg(format!("guest memory write OOB: {e}")))?;
    Ok(response_body.len() as i32)
}

fn read_guest_slice(
    mem: &wasmtime::Memory,
    caller: &mut Caller<'_, HostState>,
    ptr: i32,
    len: i32,
) -> wasmtime::Result<Vec<u8>> {
    if ptr < 0 || len < 0 {
        return Err(wasmtime::Error::msg("negative guest pointer or length"));
    }
    let start = ptr as usize;
    let mut buf = vec![0u8; len as usize];
    mem.read(caller, start, &mut buf)
        .map_err(|e| wasmtime::Error::msg(format!("guest memory read OOB: {e}")))?;
    Ok(buf)
}

fn classify_error(host: &HostState, err: &wasmtime::Error) -> (ExecutionStatus, String) {
    if let Some(msg) = &host.policy_denied_msg {
        return (ExecutionStatus::PolicyDenied, msg.clone());
    }
    if let Some(msg) = &host.replay_mismatch_msg {
        return (ExecutionStatus::ReplayMismatch, msg.clone());
    }
    if host.simulated_crash {
        return (ExecutionStatus::SimulatedCrash, err.to_string());
    }
    if host.limiter.memory_limit_hit {
        return (
            ExecutionStatus::MemoryLimitExceeded,
            "guest attempted memory.grow beyond configured cap".to_string(),
        );
    }
    if let Some(trap) = err.downcast_ref::<Trap>() {
        return match trap {
            Trap::OutOfFuel => (
                ExecutionStatus::FuelExhausted,
                "guest exhausted assigned instruction fuel budget".to_string(),
            ),
            Trap::Interrupt => (
                ExecutionStatus::EpochTimeout,
                "guest preempted by epoch wall-clock deadline".to_string(),
            ),
            other => (ExecutionStatus::Trap, other.to_string()),
        };
    }
    (ExecutionStatus::Trap, err.to_string())
}

#[allow(clippy::too_many_arguments)]
fn finalize_outcome(
    h: &HostState,
    fuel_budget: u64,
    fuel_consumed: u64,
    status: ExecutionStatus,
    result_code: Option<i32>,
    truncated_tail_recovered: bool,
    elapsed_us: u64,
    error: Option<String>,
) -> ExecutionOutcome {
    ExecutionOutcome {
        run_id: h.run_id.clone(),
        status,
        result_code,
        fuel_budget,
        fuel_consumed,
        steps_executed: h.step_index,
        steps_replayed: h.steps_replayed,
        external_calls: h.external_calls,
        peak_memory_bytes: h.limiter.peak_memory_bytes,
        denied_allocations: h.limiter.denied_allocations,
        truncated_tail_recovered,
        elapsed_us,
        audit_chain_valid: h.audit.verify_chain(),
        error,
        audit: h.audit.clone(),
    }
}
