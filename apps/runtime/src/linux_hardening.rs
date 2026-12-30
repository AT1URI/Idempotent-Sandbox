use serde::Serialize;

/// Honest host-kernel confinement posture reported on `/v1/posture`.
/// On Linux containers, inspects `/proc/self/status` safely without `unsafe` FFI.
#[derive(Clone, Debug, Serialize)]
pub struct HostConfinementPosture {
    pub os: &'static str,
    pub no_new_privs: Option<bool>,
    pub seccomp_mode: Option<u8>,
    pub note: &'static str,
}

pub fn inspect_host_posture() -> HostConfinementPosture {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let no_new_privs = parse_proc_value(&status, "NoNewPrivs:").map(|v| v == "1");
        let seccomp_mode = parse_proc_value(&status, "Seccomp:").and_then(|v| v.parse::<u8>().ok());
        HostConfinementPosture {
            os: "linux",
            no_new_privs,
            seccomp_mode,
            note: "Production deployments pair Wasmtime isolation with seccomp RuntimeDefault, non-root UID 65532, readOnlyRootFilesystem, and Landlock/Firecracker for hostile multi-tenant fleets.",
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        HostConfinementPosture {
            os: std::env::consts::OS,
            no_new_privs: None,
            seccomp_mode: None,
            note: "Non-Linux host: Wasmtime fuel, epoch, memory caps, capability policy, and CRC32 journal replay are enforced in-process. Deploy inside hardened Linux/microVM hosts for kernel-level defense in depth.",
        }
    }
}

#[cfg(target_os = "linux")]
fn parse_proc_value<'a>(content: &'a str, key: &str) -> Option<&'a str> {
    content
        .lines()
        .find(|line| line.starts_with(key))
        .map(|line| line[key.len()..].trim())
}
