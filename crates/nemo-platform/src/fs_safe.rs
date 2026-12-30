#![forbid(unsafe_code)]
#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Operaciones de sistema de archivos endurecidas multiplataforma:
//! - Anti-symlink y anti-junction (NTFS `FILE_ATTRIBUTE_REPARSE_POINT`).
//! - Apertura segura con `O_NOFOLLOW` (Unix) o `FILE_FLAG_OPEN_REPARSE_POINT` (Windows).
//! - Permisos owner-only (`0o600` en Unix, NTFS DACL owner-only en Windows).
//! - Identidad de archivo estable para cache LKG.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

#[cfg(windows)]
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

#[cfg(target_os = "linux")]
const O_NOFOLLOW: i32 = 0o400_000;
#[cfg(all(unix, not(target_os = "linux")))]
const O_NOFOLLOW: i32 = 0x0100;

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Devuelve `true` si el archivo o directorio es un symlink o NTFS reparse point (junction).
pub fn is_symlink_or_reparse(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Verifica que `path` no sea symlink ni NTFS junction (si existe).
pub fn reject_if_symlink_or_reparse(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_symlink_or_reparse(&meta) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("symlink o reparse point prohibido: {}", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Abre un archivo en solo lectura rechazando symlinks y NTFS junctions sin TOCTOU.
pub fn open_read_nofollow(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(path)
    }
    #[cfg(windows)]
    {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let meta = file.metadata()?;
        if is_symlink_or_reparse(&meta) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("reparse point prohibido en apertura: {}", path.display()),
            ));
        }
        Ok(file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        reject_if_symlink_or_reparse(path)?;
        File::open(path)
    }
}

/// Abre un archivo para escritura/creacion rechazando symlinks y aplicando permisos `0600` en Unix.
pub fn open_write_nofollow(
    path: &Path,
    create_new: bool,
    truncate: bool,
    append: bool,
) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true);
    if create_new {
        opts.create_new(true);
    } else {
        opts.create(true);
    }
    if truncate {
        opts.truncate(true);
    }
    if append {
        opts.append(true);
    }
    #[cfg(unix)]
    {
        opts.mode(0o600).custom_flags(O_NOFOLLOW);
        opts.open(path)
    }
    #[cfg(windows)]
    {
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        let file = opts.open(path)?;
        let meta = file.metadata()?;
        if is_symlink_or_reparse(&meta) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("reparse point prohibido en escritura: {}", path.display()),
            ));
        }
        Ok(file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        reject_if_symlink_or_reparse(path)?;
        opts.open(path)
    }
}

/// Aplica permisos estrictos solo para el propietario (`0o700` dir / `0o600` file en Unix, DACL en Windows).
pub fn set_owner_only_permissions(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let mode = if fs::symlink_metadata(path)
            .map(|m| m.is_dir())
            .unwrap_or(false)
        {
            0o700
        } else {
            0o600
        };
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }
    #[cfg(windows)]
    {
        nemo_platform_win::set_owner_only_dacl(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

/// Identificador estable del archivo para invalidacion rapida de cache LKG.
pub fn file_identity(meta: &Metadata) -> u64 {
    #[cfg(unix)]
    {
        meta.ino()
    }
    #[cfg(windows)]
    {
        // Mezcla determinista FNV-1a de tamanio + timestamps NTFS (sin unsafe).
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for val in [meta.file_size(), meta.creation_time(), meta.last_write_time()] {
            for b in val.to_le_bytes() {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
        }
        h
    }
    #[cfg(not(any(unix, windows)))]
    {
        meta.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn open_write_and_read_nofollow_roundtrip() {
        let dir = std::env::temp_dir().join(format!("nemo-plat-fs-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let file_path = dir.join("sample.txt");
        let _ = fs::remove_file(&file_path);

        let mut f = open_write_nofollow(&file_path, true, false, false).ok();
        assert!(f.is_some());
        if let Some(ref mut w) = f {
            assert!(w.write_all(b"hola-v3").is_ok());
        }
        drop(f);

        assert!(set_owner_only_permissions(&file_path).is_ok());
        let r = open_read_nofollow(&file_path);
        assert!(r.is_ok());
        if let Ok(file) = r {
            let meta = file.metadata().ok();
            assert!(meta.is_some());
            if let Some(m) = meta {
                assert!(!is_symlink_or_reparse(&m));
                assert_ne!(file_identity(&m), 0);
            }
        }
        let _ = fs::remove_file(&file_path);
        let _ = fs::remove_dir(&dir);
    }
}
