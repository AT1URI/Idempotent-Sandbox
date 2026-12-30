use wasmtime::ResourceLimiter;

/// Hard linear-memory and table-element limiter enforced on every Wasm guest instance.
#[derive(Debug)]
pub struct SandboxResourceLimiter {
    max_memory_bytes: usize,
    max_table_elements: usize,
    pub peak_memory_bytes: usize,
    pub memory_limit_hit: bool,
    pub denied_allocations: u32,
}

impl SandboxResourceLimiter {
    pub fn new(max_memory_bytes: usize, max_table_elements: usize) -> Self {
        Self {
            max_memory_bytes,
            max_table_elements,
            peak_memory_bytes: 0,
            memory_limit_hit: false,
            denied_allocations: 0,
        }
    }
}

impl ResourceLimiter for SandboxResourceLimiter {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if desired > self.max_memory_bytes {
            self.memory_limit_hit = true;
            self.denied_allocations += 1;
            return Ok(false);
        }
        self.peak_memory_bytes = self.peak_memory_bytes.max(desired);
        Ok(true)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if desired > self.max_table_elements {
            self.denied_allocations += 1;
            return Ok(false);
        }
        Ok(true)
    }
}
