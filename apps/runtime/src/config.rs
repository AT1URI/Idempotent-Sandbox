use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    pub bind_addr: SocketAddr,
    pub max_body_bytes: usize,
    pub default_fuel: u64,
    pub epoch_tick_ms: u64,
    pub epoch_deadline_ticks: u64,
    pub max_memory_bytes: usize,
    pub max_table_elements: usize,
    pub journal_dir: PathBuf,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([0, 0, 0, 0], 8080)),
            max_body_bytes: 256 * 1024,
            default_fuel: 200_000,
            epoch_tick_ms: 10,
            epoch_deadline_ticks: 25,
            max_memory_bytes: 2 * 1024 * 1024, // 2 MiB hard default ceiling per guest
            max_table_elements: 128,
            journal_dir: PathBuf::from("./data/journals"),
        }
    }
}

impl RuntimeConfig {
    pub fn from_env() -> Result<Self, String> {
        let mut cfg = Self::default();
        if let Ok(port_str) = env::var("PORT") {
            let port: u16 = port_str
                .parse()
                .map_err(|_| format!("invalid PORT: {port_str}"))?;
            cfg.bind_addr = SocketAddr::from(([0, 0, 0, 0], port));
        }
        if let Ok(v) = env::var("DEFAULT_FUEL") {
            cfg.default_fuel = v
                .parse::<u64>()
                .map_err(|_| format!("invalid DEFAULT_FUEL: {v}"))?
                .max(100);
        }
        if let Ok(v) = env::var("MAX_MEMORY_BYTES") {
            cfg.max_memory_bytes = v
                .parse::<usize>()
                .map_err(|_| format!("invalid MAX_MEMORY_BYTES: {v}"))?
                .clamp(65_536, 64 * 1024 * 1024);
        }
        if let Ok(v) = env::var("EPOCH_DEADLINE_TICKS") {
            cfg.epoch_deadline_ticks = v
                .parse::<u64>()
                .map_err(|_| format!("invalid EPOCH_DEADLINE_TICKS: {v}"))?
                .max(1);
        }
        if let Ok(v) = env::var("JOURNAL_DIR") {
            cfg.journal_dir = PathBuf::from(v);
        }
        Ok(cfg)
    }
}
