use std::sync::atomic::Ordering;

use idempotent_sandbox::config::RuntimeConfig;
use idempotent_sandbox::routes::build_router;
use idempotent_sandbox::state::AppState;
use tokio::net::TcpListener;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let cfg = match RuntimeConfig::from_env() {
        Ok(c) => c,
        Err(err) => {
            error!(error = %err, "configuration error");
            std::process::exit(1);
        }
    };

    let bind_addr = cfg.bind_addr;
    let state = match AppState::new(cfg) {
        Ok(s) => s,
        Err(err) => {
            error!(error = %err, "failed to initialize sandbox runtime");
            std::process::exit(1);
        }
    };
    let app = build_router(state.clone());

    let listener = TcpListener::bind(bind_addr)
        .await
        .expect("failed to bind TCP listener");
    info!(addr = %bind_addr, "idempotent-sandbox listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal(state.shutting_down.clone()))
        .await
        .expect("HTTP server failed");
    info!("graceful shutdown complete");
}

async fn shutdown_signal(shutting_down: std::sync::Arc<std::sync::atomic::AtomicBool>) {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    info!("shutdown signal received; flipping readiness probe to draining");
    shutting_down.store(true, Ordering::Relaxed);
}
