#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Primitivas Win32 nativas aisladas y auditadas para `nemo-gate` v3.
//! Todo codigo `unsafe` de plataforma Windows vive exclusivamente en este crate.

pub mod job;
pub mod sysinfo;

#[cfg(windows)]
mod win_impl {
    use std::ffi::OsStr;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HLOCAL};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
        SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    const SDDL_REVISION_1: u32 = 1;

    fn to_wide_null(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Aplica una DACL NTFS protegida (sin herencia) que otorga Full Access solo al propietario
    /// actual y a SYSTEM (`D:P(A;;FA;;;OW)(A;;FA;;;SY)`).
    pub fn set_owner_only_dacl(path: &Path) -> io::Result<()> {
        let sddl = to_wide_null(OsStr::new("D:P(A;;FA;;;OW)(A;;FA;;;SY)"));
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `sddl` es UTF-16 terminado en nulo y `sd` es un puntero de salida valido.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(io::Error::last_os_error());
        }

        let mut dacl_present: i32 = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut dacl_defaulted: i32 = 0;
        // SAFETY: `sd` fue asignado por `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
        let got = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        };
        if got == 0 || dacl_present == 0 || dacl.is_null() {
            // SAFETY: liberamos `sd` antes de retornar error.
            unsafe {
                let _ = LocalFree(sd as HLOCAL);
            }
            return Err(io::Error::last_os_error());
        }

        let mut wide_path = to_wide_null(path.as_os_str());
        // SAFETY: `wide_path` es UTF-16 mutable terminado en nulo y `dacl` apunta dentro de `sd`.
        let status = unsafe {
            SetNamedSecurityInfoW(
                wide_path.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        };
        // SAFETY: `sd` ya no se referencia tras `SetNamedSecurityInfoW`.
        unsafe {
            let _ = LocalFree(sd as HLOCAL);
        }
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(())
    }

    /// Termina un proceso Windows por PID (fallback cuando no hay Job Object asignado).
    pub fn terminate_pid(pid: u32) -> io::Result<()> {
        // SAFETY: llamada Win32 estandar con acceso minimo `PROCESS_TERMINATE`.
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if handle == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `handle` es valido y se cierra inmediatamente despues.
        let ok = unsafe { TerminateProcess(handle, 1) };
        let err = if ok == 0 {
            Some(io::Error::last_os_error())
        } else {
            None
        };
        // SAFETY: cerramos el handle abierto por `OpenProcess`.
        unsafe {
            let _ = CloseHandle(handle);
        }
        match err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

#[cfg(windows)]
pub use win_impl::{set_owner_only_dacl, terminate_pid};

#[cfg(not(windows))]
pub fn set_owner_only_dacl(_path: &std::path::Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(not(windows))]
pub fn terminate_pid(_pid: u32) -> std::io::Result<()> {
    Ok(())
}
