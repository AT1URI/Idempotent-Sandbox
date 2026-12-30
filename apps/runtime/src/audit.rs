use serde::{Deserialize, Serialize};

use crate::journal::sha256_hex;

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub run_id: String,
    pub event: String,
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Tamper-evident SHA-256 hash-chained audit trail for one or more sandbox runs.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
}

impl AuditLog {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn record(&mut self, run_id: &str, event: &str, detail: impl Into<String>) {
        let seq = self.entries.len() as u64 + 1;
        let detail = detail.into();
        let prev_hash = self
            .entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());
        let entry_hash = compute_hash(&prev_hash, seq, run_id, event, &detail);
        self.entries.push(AuditEntry {
            seq,
            run_id: run_id.to_string(),
            event: event.to_string(),
            detail,
            prev_hash,
            entry_hash,
        });
    }

    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    /// Recomputes every link in the hash chain; returns `false` on any edit, drop, or reorder.
    pub fn verify_chain(&self) -> bool {
        let mut expected_prev = GENESIS_HASH.to_string();
        for (i, entry) in self.entries.iter().enumerate() {
            if entry.seq != i as u64 + 1 || entry.prev_hash != expected_prev {
                return false;
            }
            let recomputed = compute_hash(
                &entry.prev_hash,
                entry.seq,
                &entry.run_id,
                &entry.event,
                &entry.detail,
            );
            if entry.entry_hash != recomputed {
                return false;
            }
            expected_prev = entry.entry_hash.clone();
        }
        true
    }

    #[cfg(test)]
    pub fn entries_mut(&mut self) -> &mut [AuditEntry] {
        &mut self.entries
    }
}

fn compute_hash(prev: &str, seq: u64, run_id: &str, event: &str, detail: &str) -> String {
    let canonical = format!("{prev}|{seq}|{run_id}|{event}|{detail}");
    sha256_hex(canonical.as_bytes())
}
