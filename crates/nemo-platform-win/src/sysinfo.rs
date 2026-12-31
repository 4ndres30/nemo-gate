#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Telemetria nativa Windows via Win32 (`GlobalMemoryStatusEx`, `GetTickCount64`,
//! `GetSystemPowerStatus`), cero subprocesos y cero llamadas a `nvidia-smi`.

/// Instantanea de telemetria de solo lectura recolectada por Win32.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WinHostTelemetry {
    pub uptime_secs: Option<u64>,
    pub mem_total_mib: Option<u64>,
    pub mem_available_mib: Option<u64>,
    pub swap_total_mib: Option<u64>,
    pub swap_free_mib: Option<u64>,
    pub battery_capacity_pct: Option<u8>,
    pub battery_status: Option<String>,
}

#[cfg(windows)]
mod win_impl {
    use super::WinHostTelemetry;
    use std::mem::size_of;
    use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
    use windows_sys::Win32::System::SystemInformation::{
        GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX,
    };

    const MIB: u64 = 1024 * 1024;

    pub fn collect_telemetry() -> WinHostTelemetry {
        // SAFETY: `GetTickCount64` no recibe punteros y es segura en cualquier hilo.
        let uptime_secs = Some(unsafe { GetTickCount64() } / 1000);

        let mut mem = MEMORYSTATUSEX {
            dwLength: size_of::<MEMORYSTATUSEX>() as u32,
            dwMemoryLoad: 0,
            ullTotalPhys: 0,
            ullAvailPhys: 0,
            ullTotalPageFile: 0,
            ullAvailPageFile: 0,
            ullTotalVirtual: 0,
            ullAvailVirtual: 0,
            ullAvailExtendedVirtual: 0,
        };
        // SAFETY: `mem.dwLength` esta inicializado al tamano exacto de `MEMORYSTATUSEX`.
        let mem_ok = unsafe { GlobalMemoryStatusEx(&mut mem) } != 0;
        let (mem_total_mib, mem_available_mib, swap_total_mib, swap_free_mib) = if mem_ok {
            (
                Some(mem.ullTotalPhys / MIB),
                Some(mem.ullAvailPhys / MIB),
                Some(mem.ullTotalPageFile.saturating_sub(mem.ullTotalPhys) / MIB),
                Some(mem.ullAvailPageFile.saturating_sub(mem.ullAvailPhys) / MIB),
            )
        } else {
            (None, None, None, None)
        };

        let mut pwr = SYSTEM_POWER_STATUS {
            ACLineStatus: 255,
            BatteryFlag: 255,
            BatteryLifePercent: 255,
            SystemStatusFlag: 0,
            BatteryLifeTime: u32::MAX,
            BatteryFullLifeTime: u32::MAX,
        };
        // SAFETY: `pwr` es una estructura POD valida de salida para `GetSystemPowerStatus`.
        let pwr_ok = unsafe { GetSystemPowerStatus(&mut pwr) } != 0;
        let (battery_capacity_pct, battery_status) = if pwr_ok {
            let cap = if pwr.BatteryLifePercent <= 100 {
                Some(pwr.BatteryLifePercent)
            } else {
                None
            };
            let status = match (pwr.ACLineStatus, cap) {
                (1, Some(100)) => Some("Full".to_string()),
                (1, _) => Some("Charging".to_string()),
                (0, _) => Some("Discharging".to_string()),
                _ => None,
            };
            (cap, status)
        } else {
            (None, None)
        };

        WinHostTelemetry {
            uptime_secs,
            mem_total_mib,
            mem_available_mib,
            swap_total_mib,
            swap_free_mib,
            battery_capacity_pct,
            battery_status,
        }
    }
}

/// Recolecta telemetria Win32 nativa (en Windows) o `None` en sistemas no-Windows.
pub fn collect_telemetry() -> Option<WinHostTelemetry> {
    #[cfg(windows)]
    {
        Some(win_impl::collect_telemetry())
    }
    #[cfg(not(windows))]
    {
        None
    }
}
