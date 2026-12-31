#![forbid(unsafe_code)]
#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Capa de abstraccion de plataforma 100% safe para `nemo-gate` v3 (Linux + Windows 11).
//! Aisla operaciones de FS anti-symlink/reparse-point, permisos owner-only,
//! identidad de archivo y variables de entorno requeridas por sistema.

pub mod env_safe;
pub mod fs_safe;

/// Instantanea de telemetria nativa Win32 (cero subprocesos, cero `nvidia-smi`).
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

/// Recolecta telemetria nativa Win32 (en Windows) o `None` en Unix.
pub fn collect_win_telemetry() -> Option<WinHostTelemetry> {
    #[cfg(windows)]
    {
        nemo_platform_win::sysinfo::collect_telemetry().map(|t| WinHostTelemetry {
            uptime_secs: t.uptime_secs,
            mem_total_mib: t.mem_total_mib,
            mem_available_mib: t.mem_available_mib,
            swap_total_mib: t.swap_total_mib,
            swap_free_mib: t.swap_free_mib,
            battery_capacity_pct: t.battery_capacity_pct,
            battery_status: t.battery_status,
        })
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Verifica cabecera ELF (`\x7fELF`).
pub fn is_valid_elf(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && &bytes[..4] == b"\x7fELF"
}

/// Verifica cabecera PE de Windows (`MZ` + offset `e_lfanew` en `0x3c..0x40` -> `PE\0\0`).
pub fn is_valid_pe(bytes: &[u8]) -> bool {
    if bytes.len() < 0x44 || &bytes[..2] != b"MZ" {
        return false;
    }
    let off = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    off.checked_add(4)
        .is_some_and(|end| end <= bytes.len() && &bytes[off..end] == b"PE\0\0")
}

/// Valida la cabecera ejecutable nativa del SO actual (`PE` en Windows, `ELF` en Unix).
pub fn validate_native_executable(bytes: &[u8]) -> Result<&'static str, &'static str> {
    #[cfg(windows)]
    {
        if is_valid_pe(bytes) {
            Ok("PE")
        } else {
            Err("cabecera PE invalida (se esperaba MZ + PE\\0\\0)")
        }
    }
    #[cfg(not(windows))]
    {
        if is_valid_elf(bytes) {
            Ok("ELF")
        } else {
            Err("cabecera ELF invalida (se esperaba \\x7fELF)")
        }
    }
}

/// Tope de CPU por defecto para subprocesos en Windows (18.75% = 1875 basis points).
pub const DEFAULT_WIN_CPU_RATE_BP: u32 = 1875;
/// Tope de memoria por defecto para subprocesos en Windows (3 GiB para hosts de 8 GiB RAM).
pub const DEFAULT_WIN_MEM_LIMIT_BYTES: usize = 3 * 1024 * 1024 * 1024;

/// Guarda RAII 100% safe sobre un Win32 Job Object (en Unix es un no-op de costo cero).
pub struct ProcessJobGuard {
    #[cfg(windows)]
    inner: nemo_platform_win::job::WinJobGuard,
}

impl ProcessJobGuard {
    /// Crea un Job Object con `KILL_ON_JOB_CLOSE`, `CpuRate` y limite de memoria, y adjunta `pid`.
    pub fn attach(pid: u32, cpu_rate_bp: u32, max_memory_bytes: Option<usize>) -> std::io::Result<Self> {
        #[cfg(windows)]
        {
            let inner = nemo_platform_win::job::WinJobGuard::new(cpu_rate_bp, max_memory_bytes)?;
            inner.assign_pid(pid)?;
            Ok(Self { inner })
        }
        #[cfg(not(windows))]
        {
            let _ = (pid, cpu_rate_bp, max_memory_bytes);
            Ok(Self {})
        }
    }

    /// Adjunta `pid` usando los limites por defecto (`CpuRate = 1875`, `3 GiB`).
    pub fn attach_default(pid: u32) -> std::io::Result<Self> {
        Self::attach(pid, DEFAULT_WIN_CPU_RATE_BP, Some(DEFAULT_WIN_MEM_LIMIT_BYTES))
    }

    /// Termina todo el arbol de procesos asignado al Job Object (no-op en Unix).
    pub fn terminate(&self) {
        #[cfg(windows)]
        self.inner.terminate(1);
    }
}

/// Valida que una invocacion de binario en Windows no sea vulnerable a inyeccion de argumentos
/// en shims `.cmd`/`.bat` (CVE-2024-24576 / metacaracteres de `cmd.exe`).
pub fn validate_windows_argv(binary: &str, args: &[&str]) -> Result<(), String> {
    if env_safe::is_cmd_shim(std::path::Path::new(binary)) {
        for arg in args {
            if env_safe::has_cmd_metachars(arg) {
                return Err(format!(
                    "argumento rechazado para shim .cmd/.bat '{binary}': contiene metacaracteres de cmd.exe"
                ));
            }
        }
    }
    Ok(())
}

/// Termina un proceso por PID en Windows (Win32 `TerminateProcess`); no-op en Unix.
pub fn terminate_pid(pid: u32) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        nemo_platform_win::terminate_pid(pid)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_windows_argv_blocks_cmd_shim_metachars() {
        assert!(validate_windows_argv("opencode.cmd", &["run", "hola"]).is_ok());
        assert!(validate_windows_argv("opencode.cmd", &["run", "hola & calc.exe"]).is_err());
        assert!(validate_windows_argv("opencode.exe", &["run", "hola & calc.exe"]).is_ok());
    }

    #[test]
    fn process_job_guard_attach_default_handles_invalid_or_noop() {
        // En Unix es no-op Ok; en Windows PID 0 falla limpiamente sin panic.
        let res = ProcessJobGuard::attach_default(0);
        #[cfg(not(windows))]
        assert!(res.is_ok());
        #[cfg(windows)]
        assert!(res.is_err());
    }

    #[test]
    fn executable_magic_validators_check_elf_and_pe() {
        assert!(is_valid_elf(b"\x7fELF_payload"));
        assert!(!is_valid_elf(b"MZ_payload"));

        let mut pe = vec![0u8; 0x48];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        assert!(is_valid_pe(&pe));
        assert!(!is_valid_pe(&pe[..0x42]));
        pe[0x40] = b'X';
        assert!(!is_valid_pe(&pe));
    }

    #[test]
    fn collect_win_telemetry_matches_platform() {
        let tel = collect_win_telemetry();
        #[cfg(windows)]
        {
            assert!(tel.is_some());
            if let Some(t) = tel {
                assert!(t.mem_total_mib.unwrap_or(0) > 0);
            }
        }
        #[cfg(not(windows))]
        assert!(tel.is_none());
    }
}
