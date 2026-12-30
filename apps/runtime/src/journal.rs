use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalStep {
    pub step_index: usize,
    pub op: String,
    pub host: String,
    pub request_sha256: String,
    pub response_body: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReplayLookup {
    Hit(Vec<u8>),
    Miss,
    Mismatch(String),
}

/// Append-only, CRC32-framed durable execution journal.
///
/// Frame format: `[u32 len_le][u32 crc32_le][json_bytes]`.
/// Calls `sync_data()` after every appended step so committed side effects survive host crashes.
/// Replaying a step whose `(op, host, request_sha256)` diverges fails closed.
pub struct DurableJournal {
    path: PathBuf,
    steps: BTreeMap<usize, JournalStep>,
    truncated_tail_recovered: bool,
}

impl DurableJournal {
    pub fn open(dir: &Path, run_id: &str) -> Result<Self, String> {
        validate_run_id(run_id)?;
        fs::create_dir_all(dir).map_err(|e| format!("create journal dir: {e}"))?;
        let path = dir.join(format!("{run_id}.wal"));

        let mut steps = BTreeMap::new();
        let mut truncated_tail_recovered = false;

        if path.exists() {
            let mut raw = Vec::new();
            File::open(&path)
                .map_err(|e| format!("open journal: {e}"))?
                .read_to_end(&mut raw)
                .map_err(|e| format!("read journal: {e}"))?;

            let mut offset = 0usize;
            while offset < raw.len() {
                if raw.len() - offset < 8 {
                    truncated_tail_recovered = true;
                    break;
                }
                let len = u32::from_le_bytes(raw[offset..offset + 4].try_into().unwrap()) as usize;
                let expected_crc =
                    u32::from_le_bytes(raw[offset + 4..offset + 8].try_into().unwrap());
                let payload_start = offset + 8;
                let Some(payload_end) = payload_start.checked_add(len) else {
                    return Err("journal frame length overflow".to_string());
                };
                if payload_end > raw.len() {
                    // Partial frame at EOF indicates a crash mid-write; truncate safely to last good frame.
                    truncated_tail_recovered = true;
                    break;
                }
                let payload = &raw[payload_start..payload_end];
                let actual_crc = crc32fast::hash(payload);
                if actual_crc != expected_crc {
                    return Err(format!(
                        "journal CRC32 mismatch at byte offset {offset}: expected {expected_crc:#010x}, got {actual_crc:#010x}"
                    ));
                }
                let step: JournalStep = serde_json::from_slice(payload)
                    .map_err(|e| format!("corrupt journal JSON at offset {offset}: {e}"))?;
                steps.insert(step.step_index, step);
                offset = payload_end;
            }

            if truncated_tail_recovered {
                let f = OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .map_err(|e| format!("truncate journal: {e}"))?;
                f.set_len(offset as u64)
                    .map_err(|e| format!("set_len journal: {e}"))?;
                f.sync_data().map_err(|e| format!("sync journal: {e}"))?;
            }
        }

        Ok(Self {
            path,
            steps,
            truncated_tail_recovered,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn committed_steps(&self) -> usize {
        self.steps.len()
    }

    pub fn recovered_truncated_tail(&self) -> bool {
        self.truncated_tail_recovered
    }

    pub fn lookup(&self, step_index: usize, op: &str, host: &str, payload: &[u8]) -> ReplayLookup {
        let Some(existing) = self.steps.get(&step_index) else {
            return ReplayLookup::Miss;
        };
        let req_hash = sha256_hex(payload);
        if existing.op == op && existing.host == host && existing.request_sha256 == req_hash {
            ReplayLookup::Hit(existing.response_body.clone())
        } else {
            ReplayLookup::Mismatch(format!(
                "nondeterministic replay at step {step_index}: expected ({}, {}, {}), got ({op}, {host}, {req_hash})",
                existing.op, existing.host, existing.request_sha256
            ))
        }
    }

    pub fn append(
        &mut self,
        step_index: usize,
        op: &str,
        host: &str,
        payload: &[u8],
        response_body: Vec<u8>,
    ) -> Result<(), String> {
        let step = JournalStep {
            step_index,
            op: op.to_string(),
            host: host.to_string(),
            request_sha256: sha256_hex(payload),
            response_body,
        };
        let bytes = serde_json::to_vec(&step).map_err(|e| format!("serialize step: {e}"))?;
        let len = u32::try_from(bytes.len()).map_err(|_| "step exceeds u32 frame limit")?;
        let crc = crc32fast::hash(&bytes);

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("open journal append: {e}"))?;
        file.write_all(&len.to_le_bytes())
            .and_then(|_| file.write_all(&crc.to_le_bytes()))
            .and_then(|_| file.write_all(&bytes))
            .and_then(|_| file.sync_data())
            .map_err(|e| format!("append/fsync journal: {e}"))?;

        self.steps.insert(step_index, step);
        Ok(())
    }
}

pub fn validate_run_id(run_id: &str) -> Result<(), String> {
    if run_id.is_empty()
        || run_id.len() > 64
        || !run_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("run_id must be 1..64 ASCII alphanumeric, '-', or '_' characters".to_string());
    }
    Ok(())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}
