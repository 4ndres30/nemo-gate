#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Indice binario alineado a linea de cache L1 (`nemo-idx.bin`).
//!
//! Formato de archivo (todas las integers little-endian):
//!   [IndexHeader (64 bytes, alineado a 64)]
//!   [padding hasta entries_offset (multiplo de 64)]
//!   [FileEntry x file_count (32 bytes cada uno)]
//!   [padding hasta paths_offset (multiplo de 64)]
//!   [paths arena (bytes crudos de rutas concatenadas)]
//!   [padding hasta arena_offset (multiplo de 64)]
//!   [data arena (contenidos de archivo concatenados)]

use crate::error::GateError;
use crate::policy::Policy;
use nex0_kernels::{byte_offset_to_line_col, find_substring_all};
use std::collections::HashSet;
use std::io::Write;
use std::path::Path;

pub const INDEX_MAGIC: [u8; 8] = *b"NEMOIDX1";
pub const INDEX_VERSION: u32 = 1;

const CACHE_LINE: u64 = 64;
const MAX_SEARCH_HITS: usize = 100;

/// Encabezado del indice, exactamente 64 bytes y alineado a una linea de
/// cache L1.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub file_count: u32,
    pub entries_offset: u64,
    pub paths_offset: u64,
    pub arena_offset: u64,
    pub arena_len: u64,
    pub _reserved: [u8; 16],
}

/// Entrada de un archivo indexado, exactamente 32 bytes (2 lineas L1).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileEntry {
    pub path_off: u32,
    pub path_len: u32,
    pub data_off: u64,
    pub data_len: u64,
    pub mtime_secs: u64,
}

/// Indice en memoria de un repositorio.
pub struct RepoIndex {
    entries: Vec<FileEntry>,
    paths: Vec<u8>,
    arena: Vec<u8>,
}

const _: () = {
    assert!(core::mem::size_of::<IndexHeader>() == 64);
    assert!(core::mem::align_of::<IndexHeader>() == 64);
    assert!(core::mem::size_of::<FileEntry>() == 32);
};

impl RepoIndex {
    /// Construye un indice recursivamente sobre `repo_root`, aplicando
    /// `policy` para descartar rutas prohibidas y omitiendo directorios
    /// comunes de build (`.git`, `node_modules`, `target`, `dist`, `.astro`).
    pub fn build(repo_root: &Path, policy: &Policy) -> Result<Self, GateError> {
        let mut entries: Vec<FileEntry> = Vec::new();
        let mut paths: Vec<u8> = Vec::new();
        let mut arena: Vec<u8> = Vec::new();

        Self::walk_dir(repo_root, repo_root, policy, &mut entries, &mut paths, &mut arena)?;

        // Ordena las entradas por ruta para permitir busqueda binaria.
        entries.sort_by(|a, b| {
            let pa = Self::path_slice(&paths, a);
            let pb = Self::path_slice(&paths, b);
            pa.cmp(pb)
        });

        Ok(Self {
            entries,
            paths,
            arena,
        })
    }

    fn walk_dir(
        dir: &Path,
        repo_root: &Path,
        policy: &Policy,
        entries: &mut Vec<FileEntry>,
        paths: &mut Vec<u8>,
        arena: &mut Vec<u8>,
    ) -> Result<(), GateError> {
        let read_dir = std::fs::read_dir(dir).map_err(|error| {
            GateError::PolicyDenied(format!(
                "no se pudo leer el directorio {}: {error}",
                dir.display()
            ))
        })?;

        for entry in read_dir {
            let entry = entry.map_err(|error| {
                GateError::PolicyDenied(format!("entrada de directorio invalida: {error}"))
            })?;
            let path = entry.path();

            // Omite directorios comunes de build y version control.
            if matches!(
                path.file_name().and_then(|n| n.to_str()),
                Some(".git" | "node_modules" | "target" | "dist" | ".astro" | "_ref_python" | "Cargo.lock")
            ) {
                continue;
            }

            // No sigue enlaces simbolicos: usa symlink_metadata.
            let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
                GateError::PolicyDenied(format!(
                    "no se pudo obtener metadata de {}: {error}",
                    path.display()
                ))
            })?;

            if metadata.file_type().is_symlink() {
                continue;
            }

            if metadata.file_type().is_dir() {
                Self::walk_dir(&path, repo_root, policy, entries, paths, arena)?;
                continue;
            }

            if !metadata.file_type().is_file() {
                continue;
            }

            // Ruta relativa al raiz del repositorio.
            let relative = path
                .strip_prefix(repo_root)
                .map_err(|_| {
                    GateError::PolicyDenied(format!(
                        "ruta fuera del raiz del repositorio: {}",
                        path.display()
                    ))
                })?;
            let relative_str = relative
                .to_str()
                .ok_or_else(|| {
                    GateError::PolicyDenied(format!(
                        "ruta no UTF-8: {}",
                        path.display()
                    ))
                })?;

            // Aplica la politica de rutas prohibidas.
            if policy.forbidden.is_match(relative_str) {
                continue;
            }

            // Lee el contenido y rechaza binarios (byte NUL).
            let data = std::fs::read(&path).map_err(|error| {
                GateError::PolicyDenied(format!(
                    "no se pudo leer el archivo {}: {error}",
                    path.display()
                ))
            })?;
            if data.contains(&0) {
                continue;
            }

            let mtime_secs = Self::mtime_secs(&metadata);

            let path_off = paths.len() as u32;
            let path_len = relative_str.len() as u32;
            paths.extend_from_slice(relative_str.as_bytes());

            let data_off = arena.len() as u64;
            let data_len = data.len() as u64;
            arena.extend_from_slice(&data);

            entries.push(FileEntry {
                path_off,
                path_len,
                data_off,
                data_len,
                mtime_secs,
            });
        }

        Ok(())
    }

    fn mtime_secs(metadata: &std::fs::Metadata) -> u64 {
        metadata
            .modified()
            .map(|time| {
                time.duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            })
            .unwrap_or(0)
    }

    fn path_slice<'a>(paths: &'a [u8], entry: &FileEntry) -> &'a [u8] {
        let start = entry.path_off as usize;
        let end = start + entry.path_len as usize;
        &paths[start..end]
    }

    /// Numero de entradas indexadas.
    pub fn file_count(&self) -> usize {
        self.entries.len()
    }

    /// Longitud total del arena de datos en bytes.
    pub fn arena_len(&self) -> usize {
        self.arena.len()
    }

    /// Serializa el indice en `path`, escribiendo primero a `<path>.tmp` y
    /// renombrando atomicamente al destino.
    pub fn save(&self, path: &Path) -> Result<(), GateError> {
        let entries_count = self.entries.len() as u32;

        // Offsets alineados a lineas de cache L1 (multiplos de 64).
        let header_size = core::mem::size_of::<IndexHeader>() as u64;
        let entries_size = (core::mem::size_of::<FileEntry>() as u64) * entries_count as u64;
        let paths_len = self.paths.len() as u64;
        let arena_len = self.arena.len() as u64;

        let entries_offset = align_up(header_size, CACHE_LINE);
        let paths_offset = align_up(entries_offset + entries_size, CACHE_LINE);
        let arena_offset = align_up(paths_offset + paths_len, CACHE_LINE);

        let header = IndexHeader {
            magic: INDEX_MAGIC,
            version: INDEX_VERSION,
            file_count: entries_count,
            entries_offset,
            paths_offset,
            arena_offset,
            arena_len,
            _reserved: [0; 16],
        };

        let tmp_path = path.with_extension("tmp");
        let mut file = std::fs::File::create(&tmp_path).map_err(|error| {
            GateError::PolicyDenied(format!(
                "no se pudo crear el archivo temporal {}: {error}",
                tmp_path.display()
            ))
        })?;

        // Escribe el encabezado.
        let header_bytes = header_to_bytes(&header);
        file.write_all(&header_bytes).map_err(|error| {
            GateError::PolicyDenied(format!("error escribiendo encabezado: {error}"))
        })?;

        // Rellena hasta entries_offset.
        let pad_entries = entries_offset - header_size;
        if pad_entries > 0 {
            let zeros = vec![0u8; pad_entries as usize];
            file.write_all(&zeros).map_err(|error| {
                GateError::PolicyDenied(format!("error rellenando padding: {error}"))
            })?;
        }

        // Escribe las entradas.
        for entry in &self.entries {
            let entry_bytes = entry_to_bytes(entry);
            file.write_all(&entry_bytes).map_err(|error| {
                GateError::PolicyDenied(format!("error escribiendo entrada: {error}"))
            })?;
        }

        // Rellena hasta paths_offset.
        let after_entries = entries_offset + entries_size;
        let pad_paths = paths_offset - after_entries;
        if pad_paths > 0 {
            let zeros = vec![0u8; pad_paths as usize];
            file.write_all(&zeros).map_err(|error| {
                GateError::PolicyDenied(format!("error rellenando padding: {error}"))
            })?;
        }

        // Escribe los caminos.
        file.write_all(&self.paths).map_err(|error| {
            GateError::PolicyDenied(format!("error escribiendo caminos: {error}"))
        })?;

        // Rellena hasta arena_offset.
        let after_paths = paths_offset + paths_len;
        let pad_arena = arena_offset - after_paths;
        if pad_arena > 0 {
            let zeros = vec![0u8; pad_arena as usize];
            file.write_all(&zeros).map_err(|error| {
                GateError::PolicyDenied(format!("error rellenando padding: {error}"))
            })?;
        }

        // Escribe el arena de datos.
        file.write_all(&self.arena).map_err(|error| {
            GateError::PolicyDenied(format!("error escribiendo arena de datos: {error}"))
        })?;

        file.flush().map_err(|error| {
            GateError::PolicyDenied(format!("error haciendo flush: {error}"))
        })?;
        drop(file);

        std::fs::rename(&tmp_path, path).map_err(|error| {
            GateError::PolicyDenied(format!(
                "no se pudo renombrar {} a {}: {error}",
                tmp_path.display(),
                path.display()
            ))
        })?;

        Ok(())
    }

    /// Carga un indice desde `path`, validando magico, version y offsets.
    pub fn load(path: &Path) -> Result<Self, GateError> {
        let data = std::fs::read(path).map_err(|error| {
            GateError::PolicyDenied(format!(
                "no se pudo leer el indice {}: {error}",
                path.display()
            ))
        })?;

        if data.len() < core::mem::size_of::<IndexHeader>() {
            return Err(GateError::PolicyDenied(format!(
                "indice demasiado pequeno ({} bytes)",
                data.len()
            )));
        }

        let header = header_from_bytes(&data[..core::mem::size_of::<IndexHeader>()])?;

        if header.magic != INDEX_MAGIC {
            return Err(GateError::PolicyDenied(
                "magico del indice invalido".to_string(),
            ));
        }
        if header.version != INDEX_VERSION {
            return Err(GateError::PolicyDenied(format!(
                "version del indice no soportada: {}",
                header.version
            )));
        }

        let header_size = core::mem::size_of::<IndexHeader>() as u64;
        let entries_size = (core::mem::size_of::<FileEntry>() as u64) * header.file_count as u64;

        // Valida que los offsets esten dentro del archivo y alineados.
        if header.entries_offset < header_size {
            return Err(GateError::PolicyDenied(
                "entries_offset fuera de limites".to_string(),
            ));
        }
        if header.entries_offset % CACHE_LINE != 0 {
            return Err(GateError::PolicyDenied(
                "entries_offset no alineado a 64 bytes".to_string(),
            ));
        }
        if header.paths_offset % CACHE_LINE != 0 {
            return Err(GateError::PolicyDenied(
                "paths_offset no alineado a 64 bytes".to_string(),
            ));
        }
        if header.arena_offset % CACHE_LINE != 0 {
            return Err(GateError::PolicyDenied(
                "arena_offset no alineado a 64 bytes".to_string(),
            ));
        }

        let data_len = data.len() as u64;

        // Valida que las entradas quepan.
        let entries_end = header
            .entries_offset
            .checked_add(entries_size)
            .ok_or_else(|| {
                GateError::PolicyDenied("desbordamiento calculando entries_end".to_string())
            })?;
        if entries_end > header.paths_offset {
            return Err(GateError::PolicyDenied(
                "entries_offset + entries_size supera paths_offset".to_string(),
            ));
        }

        // Lee las entradas.
        let mut entries: Vec<FileEntry> = Vec::with_capacity(header.file_count as usize);
        let mut offset = header.entries_offset;
        for _ in 0..header.file_count {
            if offset as usize + core::mem::size_of::<FileEntry>() > data.len() {
                return Err(GateError::PolicyDenied(
                    "entrada del indice fuera de limites".to_string(),
                ));
            }
            let entry = entry_from_bytes(&data[offset as usize..offset as usize + 32])?;
            entries.push(entry);
            offset += 32;
        }

        // Valida y lee los caminos.
        if header.paths_offset > data_len {
            return Err(GateError::PolicyDenied(
                "paths_offset fuera de limites".to_string(),
            ));
        }
        if header.arena_offset < header.paths_offset {
            return Err(GateError::PolicyDenied(
                "arena_offset menor que paths_offset".to_string(),
            ));
        }
        let paths_end = header.arena_offset;
        if paths_end > data_len {
            return Err(GateError::PolicyDenied(
                "arena_offset fuera de limites".to_string(),
            ));
        }
        let paths = data[header.paths_offset as usize..paths_end as usize].to_vec();

        // Valida y lee el arena.
        let arena_end = header
            .arena_offset
            .checked_add(header.arena_len)
            .ok_or_else(|| {
                GateError::PolicyDenied("desbordamiento calculando arena_end".to_string())
            })?;
        if arena_end > data_len {
            return Err(GateError::PolicyDenied(
                "arena_offset + arena_len fuera de límites".to_string(),
            ));
        }
        let arena = data[header.arena_offset as usize..arena_end as usize].to_vec();

        Ok(Self {
            entries,
            paths,
            arena,
        })
    }

    /// Busca `query` en el contenido de cada archivo indexado usando los
    /// kernels `nex0`. Devuelve `(hits, truncated)` con hasta `max_hits.min(100)`
    /// resultados deduplicados por linea y `truncated == true` si existe al menos
    /// una linea coincidente adicional.
    pub fn search_with_truncation(
        &self,
        query: &str,
        max_hits: usize,
    ) -> (Vec<(String, u64, String)>, bool) {
        let limit = max_hits.min(MAX_SEARCH_HITS);
        if limit == 0 || query.is_empty() {
            return (Vec::new(), false);
        }

        let needle = query.as_bytes();
        let mut hits: Vec<(String, u64, String)> = Vec::new();
        let mut seen_lines: HashSet<(usize, usize)> = HashSet::new();
        let mut truncated = false;

        'entries: for entry in &self.entries {
            let path = Self::path_string(&self.paths, entry);
            let data_start = entry.data_off as usize;
            let data_end = data_start.saturating_add(entry.data_len as usize);
            if data_end > self.arena.len() {
                continue;
            }
            let data = &self.arena[data_start..data_end];

            let positions = find_substring_all(data, needle, usize::MAX);
            for pos in positions {
                let (line, _col) = byte_offset_to_line_col(data, pos);
                let key = (entry.path_off as usize, line);
                if seen_lines.contains(&key) {
                    continue;
                }
                if hits.len() >= limit {
                    truncated = true;
                    break 'entries;
                }
                seen_lines.insert(key);
                let line_text = Self::line_text(data, pos);
                hits.push((path.clone(), line as u64, line_text));
            }
        }

        (hits, truncated)
    }

    /// Busca `query` en el contenido de cada archivo indexado usando los
    /// kernels `nex0`. Devuelve hasta `max_hits.min(100)` resultados,
    /// deduplicando un hit por linea.
    pub fn search(&self, query: &str, max_hits: usize) -> Vec<(String, u64, String)> {
        self.search_with_truncation(query, max_hits).0
    }

    fn path_string(paths: &[u8], entry: &FileEntry) -> String {
        let start = entry.path_off as usize;
        let end = start + entry.path_len as usize;
        String::from_utf8_lossy(&paths[start..end]).to_string()
    }

    /// Extrae el texto de la linea que contiene `pos` (sin el salto de linea).
    fn line_text(data: &[u8], pos: usize) -> String {
        let safe_pos = pos.min(data.len().saturating_sub(1));
        let line_start = data[..=safe_pos]
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |p| p + 1);
        let line_end = data[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(data.len(), |p| pos + p);
        String::from_utf8_lossy(&data[line_start..line_end]).to_string()
    }
}

/// Alinea `valor` al multiplo de `alineacion` inmediato superior o igual.
fn align_up(valor: u64, alineacion: u64) -> u64 {
    valor.div_ceil(alineacion) * alineacion
}

/// Serializa un `IndexHeader` a 64 bytes little-endian.
fn header_to_bytes(header: &IndexHeader) -> [u8; 64] {
    let mut buf = [0u8; 64];
    buf[0..8].copy_from_slice(&header.magic);
    buf[8..12].copy_from_slice(&header.version.to_le_bytes());
    buf[12..16].copy_from_slice(&header.file_count.to_le_bytes());
    buf[16..24].copy_from_slice(&header.entries_offset.to_le_bytes());
    buf[24..32].copy_from_slice(&header.paths_offset.to_le_bytes());
    buf[32..40].copy_from_slice(&header.arena_offset.to_le_bytes());
    buf[40..48].copy_from_slice(&header.arena_len.to_le_bytes());
    buf[48..64].copy_from_slice(&header._reserved);
    buf
}

/// Deserializa 64 bytes a un `IndexHeader`.
fn header_from_bytes(bytes: &[u8]) -> Result<IndexHeader, GateError> {
    if bytes.len() < 64 {
        return Err(GateError::PolicyDenied(
            "encabezado del indice incompleto".to_string(),
        ));
    }
    let mut magic = [0u8; 8];
    magic.copy_from_slice(&bytes[0..8]);
    let version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let file_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let entries_offset = u64::from_le_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);
    let paths_offset = u64::from_le_bytes([
        bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
    ]);
    let arena_offset = u64::from_le_bytes([
        bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38], bytes[39],
    ]);
    let arena_len = u64::from_le_bytes([
        bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
    ]);
    let mut _reserved = [0u8; 16];
    _reserved.copy_from_slice(&bytes[48..64]);

    Ok(IndexHeader {
        magic,
        version,
        file_count,
        entries_offset,
        paths_offset,
        arena_offset,
        arena_len,
        _reserved,
    })
}

/// Serializa un `FileEntry` a 32 bytes little-endian.
fn entry_to_bytes(entry: &FileEntry) -> [u8; 32] {
    let mut buf = [0u8; 32];
    buf[0..4].copy_from_slice(&entry.path_off.to_le_bytes());
    buf[4..8].copy_from_slice(&entry.path_len.to_le_bytes());
    buf[8..16].copy_from_slice(&entry.data_off.to_le_bytes());
    buf[16..24].copy_from_slice(&entry.data_len.to_le_bytes());
    buf[24..32].copy_from_slice(&entry.mtime_secs.to_le_bytes());
    buf
}

/// Deserializa 32 bytes a un `FileEntry`.
fn entry_from_bytes(bytes: &[u8]) -> Result<FileEntry, GateError> {
    if bytes.len() < 32 {
        return Err(GateError::PolicyDenied(
            "entrada del indice incompleta".to_string(),
        ));
    }
    Ok(FileEntry {
        path_off: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        path_len: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        data_off: u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]),
        data_len: u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]),
        mtime_secs: u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::fs;

    fn require_ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
        match result {
            Ok(value) => value,
            Err(error) => unreachable!("operacion fallo: {error:?}"),
        }
    }

    fn make_policy() -> Policy {
        let mut builder = globset::GlobSetBuilder::new();
        if let Ok(g) = globset::Glob::new(".env") { builder.add(g); }
        let forbidden = builder.build().unwrap_or_else(|_| globset::GlobSet::empty());
        let human_gate = match globset::GlobSetBuilder::new().build() {
            Ok(value) => value,
            Err(_) => globset::GlobSet::empty(),
        };
        Policy {
            version: 1,
            workspace_root: None,
            allowed_repos: HashMap::new(),
            max_lines: 250,
            max_files: 8,
            allowed_branch_prefixes: Vec::new(),
            forbidden,
            human_gate,
            exclusive_domains: Vec::new(),
        }
    }

    #[test]
    fn header_and_entry_cache_line_layout() {
        assert_eq!(core::mem::size_of::<IndexHeader>(), 64);
        assert_eq!(core::mem::align_of::<IndexHeader>(), 64);
        assert_eq!(core::mem::size_of::<FileEntry>(), 32);
    }

    #[test]
    fn build_save_load_roundtrip_and_avx2_search() {
        let dir = require_ok(std::env::temp_dir().canonicalize()).join("nemo-idx-test");
        let _ = fs::remove_dir_all(&dir);
        require_ok(fs::create_dir_all(&dir));

        // Archivo fuente.
        let src = dir.join("main.rs");
        require_ok(fs::write(&src, b"fn main() {\n    println!(\"hola mundo\");\n}\n"));

        // Archivo prohibido (.env) -> debe saltarse.
        let env_file = dir.join(".env");
        require_ok(fs::write(&env_file, b"SECRET=123\n"));

        // Archivo binario con byte NUL -> debe saltarse.
        let bin = dir.join("data.bin");
        require_ok(fs::write(&bin, b"\x00\x01\x02\x03"));

        // Subdirectorio con otro archivo fuente.
        let sub = dir.join("lib");
        require_ok(fs::create_dir_all(&sub));
        let lib_rs = sub.join("lib.rs");
        require_ok(fs::write(&lib_rs, b"pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n"));

        let policy = make_policy();
        let index = require_ok(RepoIndex::build(&dir, &policy));

        // .env y data.bin deben estar excluidos: solo main.rs y lib/lib.rs.
        assert_eq!(index.file_count(), 2);
        assert!(index.arena_len() > 0);

        let index_path = dir.join("nemo-idx.bin");
        require_ok(index.save(&index_path));

        let reloaded = require_ok(RepoIndex::load(&index_path));
        assert_eq!(reloaded.file_count(), 2);
        assert_eq!(reloaded.arena_len(), index.arena_len());

        // Busqueda exacta: "fn" aparece en main.rs (linea 1) y lib.rs (linea 1).
        let hits = reloaded.search("fn", 100);
        assert!(!hits.is_empty());
        let hit_paths: HashSet<String> = hits.iter().map(|(p, _, _)| p.clone()).collect();
        assert!(hit_paths.contains("main.rs"));
        assert!(hit_paths.contains("lib/lib.rs"));
        assert!(hits.iter().all(|(_, ln, _)| *ln == 1));

        // Limpieza.
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rejects_bad_magic() {
        let dir = require_ok(std::env::temp_dir().canonicalize()).join("nemo-idx-bad");
        let _ = fs::remove_dir_all(&dir);
        require_ok(fs::create_dir_all(&dir));

        let index_path = dir.join("nemo-idx.bin");
        let mut bad = [0u8; 64];
        bad[0..8].copy_from_slice(b"BADMAGIC");
        require_ok(fs::write(&index_path, bad));

        let result = RepoIndex::load(&index_path);
        assert!(result.is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn search_with_truncation_en_tope_100_marca_truncated() {
        let dir = require_ok(std::env::temp_dir().canonicalize()).join("nemo-idx-trunc-105");
        let _ = fs::remove_dir_all(&dir);
        require_ok(fs::create_dir_all(&dir));

        let mut body = String::new();
        for i in 0..105 {
            body.push_str(&format!("pub fn item_{i}() {{ pub const X: usize = {i}; }}\n"));
        }
        require_ok(fs::write(dir.join("many.rs"), body.as_bytes()));

        let index = require_ok(RepoIndex::build(&dir, &make_policy()));
        let (hits, truncated) = index.search_with_truncation("pub", 100);
        assert_eq!(hits.len(), 100);
        assert!(truncated, "105 lineas coincidentes con max_hits=100 debe marcar truncated=true");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn search_with_truncation_exacto_100_no_trunca() {
        let dir = require_ok(std::env::temp_dir().canonicalize()).join("nemo-idx-trunc-100");
        let _ = fs::remove_dir_all(&dir);
        require_ok(fs::create_dir_all(&dir));

        let mut body = String::new();
        for i in 0..100 {
            body.push_str(&format!("pub fn item_{i}() {{ pub const X: usize = {i}; }}\n"));
        }
        require_ok(fs::write(dir.join("exact.rs"), body.as_bytes()));

        let index = require_ok(RepoIndex::build(&dir, &make_policy()));
        let (hits, truncated) = index.search_with_truncation("pub", 100);
        assert_eq!(hits.len(), 100);
        assert!(!truncated, "exactamente 100 lineas coincidentes con max_hits=100 no debe truncar");

        let _ = fs::remove_dir_all(&dir);
    }
}
