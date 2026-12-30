#![forbid(unsafe_code)]
#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Utilidades de entorno y validacion de binarios/shims multiplataforma.

use std::env;
use std::path::{Path, PathBuf};

/// Variables minimas del sistema necesarias en Windows tras `env_clear()`
/// para que Winsock, DNS, CryptoAPI y procesos hijos funcionen sin fallos.
pub const WINDOWS_REQUIRED_ENV_VARS: &[&str] = &[
    "SystemRoot",
    "SYSTEMDRIVE",
    "TEMP",
    "TMP",
    "PATHEXT",
    "COMSPEC",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
];

/// Devuelve las variables de sistema obligatorias para el SO actual.
pub fn required_system_env_vars() -> &'static [&'static str] {
    if cfg!(windows) {
        WINDOWS_REQUIRED_ENV_VARS
    } else {
        &[]
    }
}

/// Directorio canonico de configuracion del usuario (`%APPDATA%\nemo-gate` o `$HOME/.config`).
pub fn default_config_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(appdata) = env::var("APPDATA")
            && !appdata.is_empty()
        {
            return PathBuf::from(appdata).join("nemo-gate");
        }
        if let Ok(profile) = env::var("USERPROFILE")
            && !profile.is_empty()
        {
            return PathBuf::from(profile).join(".config");
        }
        env::temp_dir()
    }
    #[cfg(not(windows))]
    {
        if let Ok(home) = env::var("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home).join(".config");
        }
        PathBuf::from("/tmp")
    }
}

/// Detecta shims `.cmd` o `.bat` que invocan `cmd.exe` implicitamente (riesgo CVE-2024-24576).
pub fn is_cmd_shim(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat"))
}

/// Detecta metacaracteres peligrosos de `cmd.exe` en argumentos.
pub fn has_cmd_metachars(arg: &str) -> bool {
    arg.bytes().any(|b| {
        matches!(
            b,
            b'&' | b'|' | b'<' | b'>' | b'^' | b'%' | b'!' | b'\r' | b'\n' | b'"'
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_cmd_shims_and_metachars() {
        assert!(is_cmd_shim(Path::new(r"C:\npm\pnpm.CMD")));
        assert!(is_cmd_shim(Path::new("script.bat")));
        assert!(!is_cmd_shim(Path::new("cargo.exe")));
        assert!(has_cmd_metachars("foo & calc.exe"));
        assert!(has_cmd_metachars("bar|baz"));
        assert!(!has_cmd_metachars("--version"));
        assert!(!has_cmd_metachars("C:\\Proyectos\\nemo-gate"));
    }
}
