#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Windows Job Objects aislados para contencion de subprocesos:
//! - `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`: elimina todo el arbol de procesos al cerrar/abortar.
//! - `JobObjectCpuRateControlInformation`: hard cap de CPU (`CpuRate = 1875` = 18.75%).
//! - `JOB_OBJECT_LIMIT_JOB_MEMORY`: tope duro de memoria para proteger hosts de 8 GiB RAM.

#[cfg(windows)]
mod win_job {
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectCpuRateControlInformation,
        JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
        JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
        JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT_JOB_MEMORY,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
    };

    /// Guarda RAII sobre un Win32 Job Object. Al hacer `Drop` cierra el handle y el
    /// kernel termina automaticamente cualquier proceso hijo sobreviviente.
    pub struct WinJobGuard {
        handle: HANDLE,
    }

    // SAFETY: Los HANDLE de Job Objects de Win32 son objetos del kernel seguros para mover/compartir entre hilos.
    unsafe impl Send for WinJobGuard {}
    unsafe impl Sync for WinJobGuard {}

    impl WinJobGuard {
        /// Crea un Job Object con `KILL_ON_JOB_CLOSE`, hard cap de CPU en basis points
        /// (`100..=10000`, donde `1875` = 18.75%) y tope opcional de memoria en bytes.
        pub fn new(cpu_rate_bp: u32, max_memory_bytes: Option<usize>) -> io::Result<Self> {
            // SAFETY: CreateJobObjectW con seguridad y nombre nulos crea un Job anonimo privado.
            let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
            if handle == 0 {
                return Err(io::Error::last_os_error());
            }
            let guard = Self { handle };

            // 1. Limite extendido: KILL_ON_JOB_CLOSE + tope opcional de memoria del Job.
            // SAFETY: Estructura POD inicializada a cero segun contrato Win32.
            let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
            let mut flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if let Some(mem) = max_memory_bytes
                && mem > 0
            {
                flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
                ext.JobMemoryLimit = mem;
            }
            ext.BasicLimitInformation.LimitFlags = flags;
            // SAFETY: `handle` es valido y `ext` coincide con `JobObjectExtendedLimitInformation`.
            let ok_ext = unsafe {
                SetInformationJobObject(
                    guard.handle,
                    JobObjectExtendedLimitInformation,
                    ptr::addr_of!(ext).cast(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok_ext == 0 {
                return Err(io::Error::last_os_error());
            }

            // 2. Hard cap de CPU (best-effort: algunos entornos anidados restringen CpuRate).
            let clamped = cpu_rate_bp.clamp(100, 10_000);
            let cpu_info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
                ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE
                    | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
                Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 { CpuRate: clamped },
            };
            // SAFETY: `handle` es valido y `cpu_info` coincide con `JobObjectCpuRateControlInformation`.
            let _ = unsafe {
                SetInformationJobObject(
                    guard.handle,
                    JobObjectCpuRateControlInformation,
                    ptr::addr_of!(cpu_info).cast(),
                    size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
                )
            };

            Ok(guard)
        }

        /// Asigna un proceso existente (por PID) a este Job Object.
        pub fn assign_pid(&self, pid: u32) -> io::Result<()> {
            // SAFETY: OpenProcess con permisos minimos requeridos por AssignProcessToJobObject.
            let proc_handle =
                unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
            if proc_handle == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: Ambos handles son validos; `proc_handle` se cierra inmediatamente despues.
            let ok = unsafe { AssignProcessToJobObject(self.handle, proc_handle) };
            let err = if ok == 0 {
                Some(io::Error::last_os_error())
            } else {
                None
            };
            // SAFETY: Cerramos el handle temporal del proceso.
            unsafe {
                let _ = CloseHandle(proc_handle);
            }
            match err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }

        /// Termina atomicamente todos los procesos asignados al Job Object.
        pub fn terminate(&self, exit_code: u32) {
            // SAFETY: `self.handle` es un Job Object valido.
            unsafe {
                let _ = TerminateJobObject(self.handle, exit_code);
            }
        }
    }

    impl Drop for WinJobGuard {
        fn drop(&mut self) {
            if self.handle != 0 {
                // SAFETY: `self.handle` es propiedad exclusiva de este guard.
                unsafe {
                    let _ = CloseHandle(self.handle);
                }
                self.handle = 0;
            }
        }
    }
}

#[cfg(windows)]
pub use win_job::WinJobGuard;

#[cfg(not(windows))]
#[derive(Debug, Default)]
pub struct WinJobGuard;

#[cfg(not(windows))]
impl WinJobGuard {
    pub fn new(_cpu_rate_bp: u32, _max_memory_bytes: Option<usize>) -> std::io::Result<Self> {
        Ok(Self)
    }

    pub fn assign_pid(&self, _pid: u32) -> std::io::Result<()> {
        Ok(())
    }

    pub fn terminate(&self, _exit_code: u32) {}
}
