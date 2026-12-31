#![forbid(unsafe_code)]
#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Capa de abstraccion de plataforma 100% safe para `nemo-gate` v3 (Linux + Windows 11).
//! Aisla operaciones de FS anti-symlink/reparse-point, permisos owner-only,
//! identidad de archivo y variables de entorno requeridas por sistema.

pub mod env_safe;
pub mod fs_safe;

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
}
