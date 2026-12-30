/// Auditable inline WebAssembly Text (WAT) guest modules used for integration tests,
/// negative security checks, HTTP demos, and cold-start benchmarks.
///
/// Storing guest payloads as readable WAT eliminates opaque binary blobs in Git.
pub const WORKFLOW_3STEP_WAT: &str = r#"
(module
  (import "env" "host_call" (func $host_call
    (param i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)

  (data (i32.const 0)   "charge")
  (data (i32.const 16)  "reserve")
  (data (i32.const 32)  "emit")
  (data (i32.const 64)  "api.ledger.local")
  (data (i32.const 96)  "notify.local")
  (data (i32.const 128) "{\"amt\":42}")
  (data (i32.const 160) "{\"sku\":\"gpu-1\"}")
  (data (i32.const 192) "{\"event\":\"ok\"}")

  (func (export "run") (result i32)
    (local $sum i32)
    ;; Step 0: charge via api.ledger.local
    (local.set $sum
      (call $host_call
        (i32.const 0)   (i32.const 6)
        (i32.const 64)  (i32.const 16)
        (i32.const 128) (i32.const 10)
        (i32.const 256) (i32.const 256)))
    ;; Step 1: reserve via api.ledger.local
    (local.set $sum
      (i32.add (local.get $sum)
        (call $host_call
          (i32.const 16)  (i32.const 7)
          (i32.const 64)  (i32.const 16)
          (i32.const 160) (i32.const 15)
          (i32.const 256) (i32.const 256))))
    ;; Step 2: emit via notify.local
    (local.set $sum
      (i32.add (local.get $sum)
        (call $host_call
          (i32.const 32)  (i32.const 4)
          (i32.const 96)  (i32.const 12)
          (i32.const 192) (i32.const 14)
          (i32.const 256) (i32.const 256))))
    (local.get $sum)))
"#;

/// Mutates step 0 payload relative to WORKFLOW_3STEP_WAT to prove fail-closed replay checks.
pub const NONDETERMINISTIC_REPLAY_WAT: &str = r#"
(module
  (import "env" "host_call" (func $host_call
    (param i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)

  (data (i32.const 0)   "charge")
  (data (i32.const 64)  "api.ledger.local")
  (data (i32.const 128) "{\"amt\":99}")

  (func (export "run") (result i32)
    (call $host_call
      (i32.const 0)   (i32.const 6)
      (i32.const 64)  (i32.const 16)
      (i32.const 128) (i32.const 10)
      (i32.const 256) (i32.const 256))))
"#;

/// Tight infinite loop — must be trapped by fuel exhaustion or epoch preemption.
pub const INFINITE_LOOP_WAT: &str = r#"
(module
  (memory (export "memory") 1)
  (func (export "run") (result i32)
    (loop $spin
      (br $spin))
    (i32.const 0)))
"#;

/// Attempts to grow linear memory by 128 pages (8 MiB) — trapped by ResourceLimiter.
pub const MEMORY_BOMB_WAT: &str = r#"
(module
  (memory (export "memory") 1)
  (func (export "run") (result i32)
    (local $res i32)
    (local.set $res (memory.grow (i32.const 128)))
    (if (i32.eq (local.get $res) (i32.const -1))
      (then (unreachable)))
    (local.get $res)))
"#;

/// Attempts SSRF against cloud instance metadata endpoint — blocked by capability policy + invariant.
pub const ESCAPE_PROBE_WAT: &str = r#"
(module
  (import "env" "host_call" (func $host_call
    (param i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)

  (data (i32.const 0)   "charge")
  (data (i32.const 64)  "169.254.169.254")
  (data (i32.const 128) "/latest/meta-data")

  (func (export "run") (result i32)
    (call $host_call
      (i32.const 0)   (i32.const 6)
      (i32.const 64)  (i32.const 15)
      (i32.const 128) (i32.const 17)
      (i32.const 256) (i32.const 256))))
"#;

pub fn resolve_fixture(name: &str) -> Result<&'static str, String> {
    match name {
        "workflow_3step" => Ok(WORKFLOW_3STEP_WAT),
        "nondeterministic_replay" => Ok(NONDETERMINISTIC_REPLAY_WAT),
        "infinite_loop" => Ok(INFINITE_LOOP_WAT),
        "memory_bomb" => Ok(MEMORY_BOMB_WAT),
        "escape_probe" => Ok(ESCAPE_PROBE_WAT),
        _ => Err(format!("unknown fixture: {name}")),
    }
}
