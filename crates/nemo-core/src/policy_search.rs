#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Busqueda segura de texto en archivos UTF-8 de un repositorio local respetando
//! directorios ignorados, anti-symlink y `forbidden_paths`, acelerada con `nex0_kernels`.

use crate::error::GateError;
use crate::policy::{normalize_rel_path, strip_verbatim_prefix, Policy};
use std::path::Path;

fn is_ignored_dir(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        ".git" | "node_modules" | "target" | "dist" | ".astro"
    )
}

impl Policy {
    /// Busca texto en archivos UTF-8 de un directorio local.
    pub fn search_files(
        &self,
        repo_root: &Path,
        query: &str,
        max_hits: usize,
    ) -> Result<Vec<(String, u64, String)>, GateError> {
        let canonical_root = strip_verbatim_prefix(&repo_root.canonicalize().map_err(|error| {
            GateError::PolicyDenied(format!("no se pudo canonicalizar repo_root: {error}"))
        })?);
        let mut hits: Vec<(String, u64, String)> = Vec::new();
        self.search_dir(&canonical_root, &canonical_root, query, max_hits, &mut hits)?;
        Ok(hits)
    }

    fn search_dir(
        &self,
        repo_root: &Path,
        current: &Path,
        query: &str,
        max_hits: usize,
        hits: &mut Vec<(String, u64, String)>,
    ) -> Result<(), GateError> {
        if hits.len() >= max_hits {
            return Ok(());
        }
        let dir_entries = std::fs::read_dir(current).map_err(|error| {
            GateError::PolicyDenied(format!("no se puede leer directorio: {error}"))
        })?;
        let mut children: Vec<_> = dir_entries.filter_map(|e| e.ok()).collect();
        children.sort_by_key(|e| e.file_name());
        for entry in children {
            if hits.len() >= max_hits {
                break;
            }
            let file_name = entry.file_name();
            let name_str = file_name.to_string_lossy().replace('\\', "/");
            if is_ignored_dir(&name_str) {
                continue;
            }
            let full_path = entry.path();
            if std::fs::symlink_metadata(&full_path)
                .map(|metadata| metadata.file_type().is_symlink())
                .unwrap_or(false)
            {
                continue;
            }
            let rel_from_repo = full_path
                .strip_prefix(repo_root)
                .map_err(|_| GateError::PolicyDenied("ruta fuera del repositorio".to_string()))?;
            let rel_str = normalize_rel_path(&rel_from_repo.to_string_lossy());
            if self.forbidden.is_match(&rel_str) {
                continue;
            }
            if full_path.is_dir() {
                self.search_dir(repo_root, &full_path, query, max_hits, hits)?;
            } else if full_path.is_file() {
                self.search_file(&full_path, &rel_str, query, max_hits, hits)?;
            }
        }
        Ok(())
    }

    fn search_file(
        &self,
        full_path: &Path,
        rel_str: &str,
        query: &str,
        max_hits: usize,
        hits: &mut Vec<(String, u64, String)>,
    ) -> Result<(), GateError> {
        if query.is_empty() {
            return Ok(());
        }
        let cap = max_hits.min(100);
        if hits.len() >= cap {
            return Ok(());
        }
        let content = std::fs::read(full_path).map_err(|error| {
            GateError::PolicyDenied(format!("no se puede leer archivo: {error}"))
        })?;
        if content.contains(&0) {
            return Ok(());
        }
        let offsets = nex0_kernels::find_substring_all(&content, query.as_bytes(), cap - hits.len());
        if offsets.is_empty() {
            return Ok(());
        }
        let mut last_line: Option<usize> = None;
        for offset in offsets {
            let (line_no, _) = nex0_kernels::byte_offset_to_line_col(&content, offset);
            if last_line == Some(line_no) {
                continue;
            }
            last_line = Some(line_no);
            let line_start = content[..offset]
                .iter()
                .rposition(|&b| b == b'\n')
                .map_or(0, |p| p + 1);
            let line_end = content[offset..]
                .iter()
                .position(|&b| b == b'\n')
                .map_or(content.len(), |p| offset + p);
            let line_bytes = &content[line_start..line_end];
            let line_text =
                String::from_utf8_lossy(line_bytes.strip_suffix(b"\r").unwrap_or(line_bytes))
                    .into_owned();
            hits.push((rel_str.to_string(), line_no as u64, line_text));
        }
        Ok(())
    }
}
