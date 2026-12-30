#![forbid(unsafe_code)]
#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Capa de abstraccion de plataforma 100% safe para `nemo-gate` v3 (Linux + Windows 11).
//! Aisla operaciones de FS anti-symlink/reparse-point, permisos owner-only,
//! identidad de archivo y variables de entorno requeridas por sistema.

pub mod env_safe;
pub mod fs_safe;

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
