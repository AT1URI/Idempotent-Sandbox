use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::trace::TraceLayer;

use crate::guests::resolve_fixture;
use crate::linux_hardening::inspect_host_posture;
use crate::metrics::StatusLabels;
use crate::policy::CapabilityPolicy;
use crate::sandbox::EffectFn;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct ExecuteRequest {
    pub run_id: String,
    #[serde(default = "default_fixture")]
    pub fixture: String,
    pub wat: Option<String>,
    pub policy: Option<CapabilityPolicy>,
    pub fuel_budget: Option<u64>,
    pub max_memory_bytes: Option<usize>,
    pub abort_after_step: Option<usize>,
}

fn default_fixture() -> String {
    "workflow_3step".to_string()
}

pub fn build_router(state: AppState) -> Router {
    let limit = state.config.max_body_bytes;
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .route("/v1/posture", get(posture))
        .route("/v1/execute", post(execute))
        .route("/v1/runs/{run_id}/audit", get(get_audit))
        .layer(RequestBodyLimitLayer::new(limit))
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid))
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({ "status": "ok" })))
}

async fn readyz(State(state): State<AppState>) -> impl IntoResponse {
    if state.shutting_down.load(Ordering::Relaxed) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "status": "draining" })),
        );
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({ "status": "ready" })),
    )
}

async fn metrics(State(state): State<AppState>) -> Response {
    let body = state.metrics.render();
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "application/openmetrics-text; version=1.0.0; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

async fn posture() -> impl IntoResponse {
    (StatusCode::OK, Json(inspect_host_posture()))
}

async fn execute(State(state): State<AppState>, Json(req): Json<ExecuteRequest>) -> Response {
    let wat_src = match req.wat.as_deref() {
        Some(custom) => custom.to_string(),
        None => match resolve_fixture(&req.fixture) {
            Ok(f) => f.to_string(),
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "invalid_fixture", "message": err })),
                )
                    .into_response();
            }
        },
    };

    let module = match state.sandbox.compile_wat(&wat_src) {
        Ok(m) => m,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "invalid_wasm", "message": err })),
            )
                .into_response();
        }
    };

    let policy = req
        .policy
        .unwrap_or_else(CapabilityPolicy::allow_workflow_demo);
    let fuel = req.fuel_budget.unwrap_or(state.config.default_fuel);
    let effect: Arc<EffectFn> =
        Arc::new(|op, host, payload| Ok(format!("{op}@{host}:{}", payload.len()).into_bytes()));

    match state.sandbox.execute_module(
        &module,
        &req.run_id,
        &state.config.journal_dir,
        policy,
        fuel,
        req.max_memory_bytes,
        req.abort_after_step,
        effect,
    ) {
        Ok(outcome) => {
            let status_label = format!("{:?}", outcome.status).to_lowercase();
            state
                .metrics
                .executions_total
                .get_or_create(&StatusLabels {
                    status: status_label,
                })
                .inc();
            state
                .metrics
                .steps_executed_total
                .inc_by(outcome.steps_executed as u64);
            state
                .metrics
                .steps_replayed_total
                .inc_by(outcome.steps_replayed as u64);
            state
                .metrics
                .external_calls_total
                .inc_by(outcome.external_calls as u64);

            state
                .audits
                .lock()
                .expect("audit map poisoned")
                .insert(req.run_id, outcome.audit.clone());
            (StatusCode::OK, Json(outcome)).into_response()
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "sandbox_error", "message": err })),
        )
            .into_response(),
    }
}

async fn get_audit(State(state): State<AppState>, Path(run_id): Path<String>) -> Response {
    let audits = state.audits.lock().expect("audit map poisoned");
    match audits.get(&run_id) {
        Some(log) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "run_id": run_id,
                "chain_valid": log.verify_chain(),
                "entries": log.entries()
            })),
        )
            .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": "run_not_found",
                "message": format!("no audit log recorded for run_id {run_id}")
            })),
        )
            .into_response(),
    }
}
