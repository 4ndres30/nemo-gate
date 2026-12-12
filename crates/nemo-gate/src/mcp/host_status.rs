#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Telemetría de solo lectura del host vía `/sys` y `/proc` sin subprocesos ni `nvidia-smi`.
//! Diseñada para no despertar la GPU NVIDIA desde D3cold (`runtime_status=suspended`).

use nemo_core::error::GateError;
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::path::Path;

/// Instantánea estructurada de salud del host (CPU, GPU D3cold, batería, RAM/zram y PSI).
#[derive(Debug, Clone, Serialize)]
pub struct HostStatusSnapshot {
    pub uptime_secs: Option<u64>,
    pub loadavg: [Option<f64>; 3],
    pub cpu_temp_c: Option<f64>,
    pub asus_thermal_policy: Option<u8>,
    pub gpu_runtime_status: Option<String>,
    pub gpu_power_control: Option<String>,
    pub gpu_audio_runtime_status: Option<String>,
    pub gpu_d3cold_ok: bool,
    pub battery_capacity_pct: Option<u8>,
    pub battery_status: Option<String>,
    pub battery_charge_threshold_pct: Option<u8>,
    pub mem_total_mib: Option<u64>,
    pub mem_available_mib: Option<u64>,
    pub swap_total_mib: Option<u64>,
    pub swap_free_mib: Option<u64>,
    pub zram_active: bool,
    pub memory_psi_some_avg10: Option<f64>,
    pub cpu_psi_some_avg10: Option<f64>,
}

/// Esquema JSON-RPC MCP de la herramienta `host_status`.
pub fn host_status_tool_schema() -> Value {
    serde_json::json!({
        "name": "host_status",
        "description": "Telemetría de solo lectura del host Linux vía /sys y /proc (CPU, temperatura, GPU D3cold sin despertar, batería, RAM/zram y PSI)",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": false
        }
    })
}

fn read_trimmed(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn parse_loadavg(text: &str) -> [Option<f64>; 3] {
    let mut parts = text.split_whitespace();
    let l1 = parts.next().and_then(|s| s.parse::<f64>().ok());
    let l5 = parts.next().and_then(|s| s.parse::<f64>().ok());
    let l15 = parts.next().and_then(|s| s.parse::<f64>().ok());
    [l1, l5, l15]
}

fn parse_uptime_secs(text: &str) -> Option<u64> {
    text.split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| v as u64)
}

fn parse_meminfo_kib(text: &str, key: &str) -> Option<u64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok());
        }
    }
    None
}

fn parse_psi_some_avg10(text: &str) -> Option<f64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("some ") {
            for token in rest.split_whitespace() {
                if let Some(val) = token.strip_prefix("avg10=") {
                    return val.parse::<f64>().ok().filter(|v| v.is_finite());
                }
            }
        }
    }
    None
}

fn read_cpu_temp_c() -> Option<f64> {
    let thermal_root = Path::new("/sys/class/thermal");
    let entries = fs::read_dir(thermal_root).ok()?;
    let mut fallback: Option<f64> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.starts_with("thermal_zone") {
            continue;
        }
        let zone_type = fs::read_to_string(path.join("type"))
            .ok()
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let temp_mc = fs::read_to_string(path.join("temp"))
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok());
        let Some(mc) = temp_mc else {
            continue;
        };
        let temp_c = (mc as f64) / 1000.0;
        if zone_type == "x86_pkg_temp" || zone_type == "TCPU" {
            return Some(temp_c);
        }
        if fallback.is_none() && zone_type == "acpitz" {
            fallback = Some(temp_c);
        }
    }
    fallback
}

fn read_battery() -> (Option<u8>, Option<String>, Option<u8>) {
    for bat in ["BAT1", "BAT0"] {
        let base = format!("/sys/class/power_supply/{bat}");
        if Path::new(&base).exists() {
            let cap = read_trimmed(&format!("{base}/capacity"))
                .and_then(|s| s.parse::<u8>().ok());
            let status = read_trimmed(&format!("{base}/status"));
            let threshold = read_trimmed(&format!("{base}/charge_control_end_threshold"))
                .and_then(|s| s.parse::<u8>().ok());
            return (cap, status, threshold);
        }
    }
    (None, None, None)
}

/// Recolecta la instantánea de salud del host sin ejecutar procesos externos.
pub fn collect_host_status() -> HostStatusSnapshot {
    let uptime_secs = read_trimmed("/proc/uptime").and_then(|s| parse_uptime_secs(&s));
    let loadavg = read_trimmed("/proc/loadavg")
        .map(|s| parse_loadavg(&s))
        .unwrap_or([None, None, None]);
    let cpu_temp_c = read_cpu_temp_c();
    let asus_thermal_policy =
        read_trimmed("/sys/devices/platform/asus-nb-wmi/throttle_thermal_policy")
            .and_then(|s| s.parse::<u8>().ok());

    let gpu_runtime_status =
        read_trimmed("/sys/bus/pci/devices/0000:01:00.0/power/runtime_status");
    let gpu_power_control = read_trimmed("/sys/bus/pci/devices/0000:01:00.0/power/control");
    let gpu_audio_runtime_status =
        read_trimmed("/sys/bus/pci/devices/0000:01:00.1/power/runtime_status");
    let gpu_d3cold_ok = gpu_runtime_status.as_deref() == Some("suspended");

    let (battery_capacity_pct, battery_status, battery_charge_threshold_pct) = read_battery();

    let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mem_total_mib = parse_meminfo_kib(&meminfo, "MemTotal:").map(|k| k / 1024);
    let mem_available_mib = parse_meminfo_kib(&meminfo, "MemAvailable:").map(|k| k / 1024);
    let swap_total_mib = parse_meminfo_kib(&meminfo, "SwapTotal:").map(|k| k / 1024);
    let swap_free_mib = parse_meminfo_kib(&meminfo, "SwapFree:").map(|k| k / 1024);

    let zram_active = fs::read_to_string("/proc/swaps")
        .map(|s| s.contains("/dev/zram"))
        .unwrap_or(false);

    let memory_psi_some_avg10 = fs::read_to_string("/proc/pressure/memory")
        .ok()
        .and_then(|s| parse_psi_some_avg10(&s));
    let cpu_psi_some_avg10 = fs::read_to_string("/proc/pressure/cpu")
        .ok()
        .and_then(|s| parse_psi_some_avg10(&s));

    HostStatusSnapshot {
        uptime_secs,
        loadavg,
        cpu_temp_c,
        asus_thermal_policy,
        gpu_runtime_status,
        gpu_power_control,
        gpu_audio_runtime_status,
        gpu_d3cold_ok,
        battery_capacity_pct,
        battery_status,
        battery_charge_threshold_pct,
        mem_total_mib,
        mem_available_mib,
        swap_total_mib,
        swap_free_mib,
        zram_active,
        memory_psi_some_avg10,
        cpu_psi_some_avg10,
    }
}

/// Handler MCP de `host_status`.
pub fn handle_host_status() -> Result<Value, GateError> {
    let snapshot = collect_host_status();
    serde_json::to_value(snapshot)
        .map_err(|e| GateError::GithubApi(format!("serializacion host_status fallo: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_meminfo_and_psi_and_loadavg() {
        let mem = "MemTotal:       16384000 kB\nMemAvailable:   10240000 kB\nSwapTotal:       6291456 kB\n";
        assert_eq!(parse_meminfo_kib(mem, "MemTotal:"), Some(16_384_000));
        assert_eq!(parse_meminfo_kib(mem, "MemAvailable:"), Some(10_240_000));
        assert_eq!(parse_meminfo_kib(mem, "Missing:"), None);

        let psi = "some avg10=0.25 avg60=0.10 avg300=0.05 total=12345\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
        assert_eq!(parse_psi_some_avg10(psi), Some(0.25));

        let la = parse_loadavg("0.42 0.31 0.20 1/512 9876");
        assert_eq!(la, [Some(0.42), Some(0.31), Some(0.20)]);
        assert_eq!(parse_uptime_secs("3661.42 12000.00"), Some(3661));
    }

    #[test]
    fn host_status_schema_and_handler_succeed() {
        let schema = host_status_tool_schema();
        assert_eq!(schema.get("name").and_then(|v| v.as_str()), Some("host_status"));
        let val = handle_host_status();
        assert!(val.is_ok());
    }
}
