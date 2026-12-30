use serde::{Deserialize, Serialize};

/// Deny-by-default capability policy governing every guest-to-host call.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityPolicy {
    pub allow_hosts: Vec<String>,
    pub allow_ops: Vec<String>,
    pub max_calls: usize,
    pub max_request_bytes: usize,
    pub max_response_bytes: usize,
}

impl Default for CapabilityPolicy {
    fn default() -> Self {
        Self {
            allow_hosts: Vec::new(),
            allow_ops: Vec::new(),
            max_calls: 0,
            max_request_bytes: 4096,
            max_response_bytes: 4096,
        }
    }
}

impl CapabilityPolicy {
    pub fn allow_workflow_demo() -> Self {
        Self {
            allow_hosts: vec!["api.ledger.local".to_string(), "notify.local".to_string()],
            allow_ops: vec![
                "charge".to_string(),
                "reserve".to_string(),
                "emit".to_string(),
            ],
            max_calls: 8,
            max_request_bytes: 1024,
            max_response_bytes: 1024,
        }
    }

    pub fn authorize(
        &self,
        calls_so_far: usize,
        op: &str,
        host: &str,
        payload_len: usize,
    ) -> Result<(), String> {
        if calls_so_far >= self.max_calls {
            return Err(format!(
                "call budget exhausted ({calls_so_far}/{})",
                self.max_calls
            ));
        }
        if payload_len > self.max_request_bytes {
            return Err(format!(
                "request payload {payload_len} bytes exceeds cap {}",
                self.max_request_bytes
            ));
        }
        // Hard-block classic cloud IMDS/link-local SSRF destinations even if misconfigured.
        if is_blocked_metadata_host(host) {
            return Err(format!("metadata endpoint blocked by invariant: {host}"));
        }
        if !self.allow_ops.iter().any(|allowed| allowed == op) {
            return Err(format!("operation not granted by capability policy: {op}"));
        }
        if !self.allow_hosts.iter().any(|allowed| allowed == host) {
            return Err(format!(
                "egress host not granted by capability policy: {host}"
            ));
        }
        Ok(())
    }
}

fn is_blocked_metadata_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    lower == "169.254.169.254"
        || lower == "metadata.google.internal"
        || lower == "169.254.170.2"
        || lower == "fd00:ec2::254"
}
