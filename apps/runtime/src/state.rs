use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use crate::audit::AuditLog;
use crate::config::RuntimeConfig;
use crate::metrics::SandboxMetrics;
use crate::sandbox::IdempotentSandbox;

#[derive(Clone)]
pub struct AppState {
    pub config: RuntimeConfig,
    pub sandbox: Arc<IdempotentSandbox>,
    pub metrics: Arc<SandboxMetrics>,
    pub audits: Arc<Mutex<HashMap<String, AuditLog>>>,
    pub shutting_down: Arc<AtomicBool>,
}

impl AppState {
    pub fn new(config: RuntimeConfig) -> Result<Self, String> {
        let sandbox = Arc::new(IdempotentSandbox::new(&config)?);
        let metrics = Arc::new(SandboxMetrics::new());
        Ok(Self {
            config,
            sandbox,
            metrics,
            audits: Arc::new(Mutex::new(HashMap::new())),
            shutting_down: Arc::new(AtomicBool::new(false)),
        })
    }
}
