#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Telemetría de solo lectura del host vía `/sys` y `/proc` sin subprocesos ni `nvidia-smi`.
//! Auto-detecta topología DRM (`igpu_only` vs `hybrid_dgpu`) sin despertar GPU NVIDIA desde D3cold.

use nemo_core::error::GateError;
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::path::Path;

/// Instantánea estructurada de salud del host (CPU, GPU/DRM, batería, RAM/zram y PSI).
#[derive(Debug, Clone, Serialize)]
pub struct HostStatusSnapshot {
    pub uptime_secs: Option<u64>,
    pub loadavg: [Option<f64>; 3],
    pub cpu_temp_c: Option<f64>,
    pub asus_thermal_policy: Option<u8>,
    pub gpu_topology: String,
    pub dgpu_present: bool,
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
        "description": "Telemetría de solo lectura del host Linux vía /sys y /proc (CPU, temperatura, GPU/DRM sin despertar, batería, RAM/zram y PSI)",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": false
        }
    })
}

#[cfg_attr(windows, allow(dead_code))]
fn read_trimmed(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

#[cfg_attr(windows, allow(dead_code))]
fn read_trimmed_path(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

#[cfg_attr(windows, allow(dead_code))]
fn parse_loadavg(text: &str) -> [Option<f64>; 3] {
    let mut parts = text.split_whitespace();
    let l1 = parts.next().and_then(|s| s.parse::<f64>().ok());
    let l5 = parts.next().and_then(|s| s.parse::<f64>().ok());
    let l15 = parts.next().and_then(|s| s.parse::<f64>().ok());
    [l1, l5, l15]
}

#[cfg_attr(windows, allow(dead_code))]
fn parse_uptime_secs(text: &str) -> Option<u64> {
    text.split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| v as u64)
}

#[cfg_attr(windows, allow(dead_code))]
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

#[cfg_attr(windows, allow(dead_code))]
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

#[cfg_attr(windows, allow(dead_code))]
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

#[cfg_attr(windows, allow(dead_code))]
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

#[cfg_attr(windows, allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct DrmGpuInfo {
    topology: String,
    dgpu_present: bool,
    runtime_status: Option<String>,
    power_control: Option<String>,
    audio_runtime_status: Option<String>,
    d3cold_ok: bool,
}

/// Auto-detecta tarjetas DRM (`card*`) sin despertar ninguna dGPU.
/// Si no hay dGPU (ej. LENOVO 80SX Intel HD 520 iGPU-only), devuelve `igpu_only` y `d3cold_ok = true`.
#[cfg_attr(windows, allow(dead_code))]
fn detect_drm_gpu(drm_root: &Path) -> DrmGpuInfo {
    let mut dgpu_dev: Option<std::path::PathBuf> = None;
    let mut igpu_dev: Option<std::path::PathBuf> = None;

    if let Ok(entries) = fs::read_dir(drm_root) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if !name_str.starts_with("card") || name_str.contains('-') {
                continue;
            }
            let dev = entry.path().join("device");
            let vendor = read_trimmed_path(&dev.join("vendor")).unwrap_or_default();
            let boot_vga = read_trimmed_path(&dev.join("boot_vga")).unwrap_or_default();
            // 0x10de = NVIDIA, 0x1002 = AMD dGPU (si no es boot_vga)
            if vendor.eq_ignore_ascii_case("0x10de")
                || (vendor.eq_ignore_ascii_case("0x1002") && boot_vga == "0")
            {
                dgpu_dev = Some(dev);
            } else if !vendor.is_empty() && igpu_dev.is_none() {
                igpu_dev = Some(dev);
            }
        }
    }

    if let Some(dev) = dgpu_dev {
        let runtime_status = read_trimmed_path(&dev.join("power/runtime_status"));
        let power_control = read_trimmed_path(&dev.join("power/control"));
        // Funcion de audio hermana (.1) si el symlink PCI termina en .0
        let audio_runtime_status = fs::canonicalize(&dev).ok().and_then(|canon| {
            let s = canon.to_string_lossy();
            s.strip_suffix(".0")
                .map(|prefix| format!("{prefix}.1/power/runtime_status"))
                .and_then(|p| read_trimmed(&p))
        });
        let d3cold_ok = runtime_status.as_deref() == Some("suspended");
        DrmGpuInfo {
            topology: "hybrid_dgpu".to_string(),
            dgpu_present: true,
            runtime_status,
            power_control,
            audio_runtime_status,
            d3cold_ok,
        }
    } else if let Some(dev) = igpu_dev {
        let runtime_status = read_trimmed_path(&dev.join("power/runtime_status"));
        let power_control = read_trimmed_path(&dev.join("power/control"));
        DrmGpuInfo {
            topology: "igpu_only".to_string(),
            dgpu_present: false,
            runtime_status,
            power_control,
            audio_runtime_status: None,
            d3cold_ok: true,
        }
    } else {
        DrmGpuInfo {
            topology: "igpu_only".to_string(),
            dgpu_present: false,
            runtime_status: None,
            power_control: None,
            audio_runtime_status: None,
            d3cold_ok: true,
        }
    }
}

/// Recolecta la instantánea de salud del host sin ejecutar procesos externos.
pub fn collect_host_status() -> HostStatusSnapshot {
    #[cfg(windows)]
    {
        let win = nemo_platform::collect_win_telemetry().unwrap_or_default();
        return HostStatusSnapshot {
            uptime_secs: win.uptime_secs,
            loadavg: [None, None, None],
            cpu_temp_c: None,
            asus_thermal_policy: None,
            gpu_topology: "windows_wddm".to_string(),
            dgpu_present: false,
            gpu_runtime_status: None,
            gpu_power_control: None,
            gpu_audio_runtime_status: None,
            gpu_d3cold_ok: true,
            battery_capacity_pct: win.battery_capacity_pct,
            battery_status: win.battery_status,
            battery_charge_threshold_pct: None,
            mem_total_mib: win.mem_total_mib,
            mem_available_mib: win.mem_available_mib,
            swap_total_mib: win.swap_total_mib,
            swap_free_mib: win.swap_free_mib,
            zram_active: false,
            memory_psi_some_avg10: None,
            cpu_psi_some_avg10: None,
        };
    }

    #[cfg(not(windows))]
    {
        let uptime_secs = read_trimmed("/proc/uptime").and_then(|s| parse_uptime_secs(&s));
        let loadavg = read_trimmed("/proc/loadavg")
            .map(|s| parse_loadavg(&s))
            .unwrap_or([None, None, None]);
        let cpu_temp_c = read_cpu_temp_c();
        let asus_thermal_policy =
            read_trimmed("/sys/devices/platform/asus-nb-wmi/throttle_thermal_policy")
                .and_then(|s| s.parse::<u8>().ok());

        let drm = detect_drm_gpu(Path::new("/sys/class/drm"));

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
            gpu_topology: drm.topology,
            dgpu_present: drm.dgpu_present,
            gpu_runtime_status: drm.runtime_status,
            gpu_power_control: drm.power_control,
            gpu_audio_runtime_status: drm.audio_runtime_status,
            gpu_d3cold_ok: drm.d3cold_ok,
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
    fn detect_drm_igpu_only_sets_d3cold_ok_true() {
        let dir = std::env::temp_dir().join("nemo_drm_igpu_test");
        let _ = fs::remove_dir_all(&dir);
        let dev = dir.join("card0/device");
        let pwr = dev.join("power");
        assert!(fs::create_dir_all(&pwr).is_ok());
        assert!(fs::write(dev.join("vendor"), "0x8086\n").is_ok());
        assert!(fs::write(dev.join("boot_vga"), "1\n").is_ok());
        assert!(fs::write(pwr.join("runtime_status"), "active\n").is_ok());
        assert!(fs::write(pwr.join("control"), "auto\n").is_ok());

        let info = detect_drm_gpu(&dir);
        assert_eq!(info.topology, "igpu_only");
        assert!(!info.dgpu_present);
        assert!(info.d3cold_ok);
        assert_eq!(info.runtime_status.as_deref(), Some("active"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_status_schema_and_handler_succeed() {
        let schema = host_status_tool_schema();
        assert_eq!(schema.get("name").and_then(|v| v.as_str()), Some("host_status"));
        let val = handle_host_status();
        assert!(val.is_ok());
    }
}
