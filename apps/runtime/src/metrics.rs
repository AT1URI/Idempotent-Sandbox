use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::registry::Registry;

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct StatusLabels {
    pub status: String,
}

pub struct SandboxMetrics {
    registry: Registry,
    pub executions_total: Family<StatusLabels, Counter>,
    pub steps_executed_total: Counter,
    pub steps_replayed_total: Counter,
    pub external_calls_total: Counter,
}

impl Default for SandboxMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl SandboxMetrics {
    pub fn new() -> Self {
        let mut registry = Registry::default();

        let executions_total = Family::<StatusLabels, Counter>::default();
        registry.register(
            "idemp_sandbox_executions",
            "Total guest executions grouped by terminal status",
            executions_total.clone(),
        );

        let steps_executed_total = Counter::default();
        registry.register(
            "idemp_sandbox_steps_executed",
            "Total mediated host calls executed or replayed",
            steps_executed_total.clone(),
        );

        let steps_replayed_total = Counter::default();
        registry.register(
            "idemp_sandbox_steps_replayed",
            "Total host calls satisfied from CRC32 durable journal without re-execution",
            steps_replayed_total.clone(),
        );

        let external_calls_total = Counter::default();
        registry.register(
            "idemp_sandbox_external_calls",
            "Total live external side-effect invocations",
            external_calls_total.clone(),
        );

        Self {
            registry,
            executions_total,
            steps_executed_total,
            steps_replayed_total,
            external_calls_total,
        }
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        encode(&mut out, &self.registry).expect("OpenMetrics encoding cannot fail");
        out
    }
}
