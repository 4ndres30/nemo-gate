//! Handlers MCP de exploracion de repositorios, lectura de archivos,
//! busqueda en indice SIMD, sincronizacion local/remota y mapa .nemo/MAP.sil.

use super::file_edit::{read_file_nofollow, reject_symlink_ancestors};
use super::{from_value, normalize_slug, to_value, AppState, FORBIDDEN_PATHS};
use crate::mcp_tools::{
    FileReadParams, ReadAiMapParams, ReadAiMapResult, RepoSearchParams, RepoSyncDiffParams,
    RepoSyncDiffResult, RepoTreeParams, ReposListEntry, ReposListParams, ReposListResult,
};
use base64::Engine;
use nemo_core::error::GateError;
use nemo_core::git_cli::{self, LocalSyncState};
use nemo_core::policy::Policy;
use nemo_core::types::RepoSlug;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

impl AppState {
    pub(super) async fn tool_repo_tree(&self, params: Value) -> Result<Value, GateError> {
        let p: RepoTreeParams = from_value(params).map_err(|error| {
            GateError::InvalidParams(format!("parametros repo_tree invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        let subpath = if p.subpath.is_empty() || p.subpath == "." {
            String::new()
        } else {
            p.subpath.trim_end_matches('/').to_string()
        };
        let forbidden: Vec<String> = FORBIDDEN_PATHS.iter().map(|s| s.to_string()).collect();

        // Intenta resolver en local primero
        if let Some(repo_root) = policy.local_path(&slug) {
            let root_path = Path::new(repo_root);
            if root_path.is_dir() {
                let base = root_path.join(&subpath);
                let _ = policy.resolve_safe_path(root_path, &subpath)?;
                let mut entries = Vec::new();
                collect_tree(root_path, &policy, &base, &subpath, 0, p.max_depth, &mut entries)?;
                return Ok(json!({
                    "repo": p.repo,
                    "entries": entries,
                    "source": "local"
                }));
            }
        }

        // Fallback remoto a GitHub HTTP/2
        let github = self.github.lock().await;
        let client = github
            .as_ref()
            .ok_or_else(|| GateError::GithubApi("cliente GitHub no disponible".to_string()))?;
        let entries = client
            .get_repo_tree(&slug, &subpath, p.max_depth as usize, &forbidden)
            .await?;
        drop(github);

        Ok(json!({
            "repo": p.repo,
            "entries": entries,
            "source": "remote"
        }))
    }

    pub(super) async fn tool_file_read(&self, params: Value) -> Result<Value, GateError> {
        let p: FileReadParams = from_value(params).map_err(|error| {
            GateError::InvalidParams(format!("parametros file_read invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        let forbidden: Vec<String> = FORBIDDEN_PATHS.iter().map(|s| s.to_string()).collect();

        // Intenta resolver en local primero
        if let Some(repo_root) = policy.local_path(&slug) {
            let root_path = Path::new(repo_root);
            if root_path.is_dir() {
                let canonical_root = root_path.canonicalize().map_err(|error| {
                    GateError::PolicyDenied(format!("no se pudo canonicalizar repo_root: {error}"))
                })?;
                reject_symlink_ancestors(&canonical_root, &p.path)?;
                let canonical = policy.resolve_safe_path(&canonical_root, &p.path)?;
                let rel_from_repo = canonical
                    .strip_prefix(&canonical_root)
                    .map_err(|_| GateError::PolicyDenied("ruta fuera del repositorio".to_string()))?;
                let rel_str = rel_from_repo.to_string_lossy().replace('\\', "/");
                if policy.forbidden.is_match(&rel_str) {
                    return Err(GateError::PolicyDenied(format!("ruta prohibida: {rel_str}")));
                }

                let raw_bytes = read_file_nofollow(&canonical, 6 * 1024 * 1024)?;
                let hash_fnv1a64 = format!("{:016x}", Self::fnv1a_64(&raw_bytes));
                let total_bytes = raw_bytes.len();
                if p.as_base64 {
                    let b64 = base64::engine::general_purpose::STANDARD.encode(&raw_bytes);
                    return Ok(json!({
                        "path": rel_str,
                        "bytes": total_bytes,
                        "hash_fnv1a64": hash_fnv1a64,
                        "content_base64": b64,
                        "source": "local"
                    }));
                }

                let start_line = p.start_line.max(1);
                if p.start_line > 0 && p.end_line > 0 && p.end_line < p.start_line {
                    return Err(GateError::PolicyDenied(format!(
                        "rango invalido: end_line ({}) es menor que start_line ({})",
                        p.end_line, p.start_line
                    )));
                }
                let mut end_line = p.end_line.max(start_line);
                if end_line == 0 {
                    end_line = 200;
                }
                let max_end = start_line.saturating_add(399); // max 400 lineas por llamada
                if end_line > max_end {
                    end_line = max_end;
                }

                let content = String::from_utf8(raw_bytes).map_err(|error| {
                    GateError::PolicyDenied(format!(
                        "archivo no es UTF-8 valido (usa as_base64=true): {error}"
                    ))
                })?;
                let all_lines: Vec<&str> = content.lines().collect();
                let total_lines = all_lines.len() as u64;
                let mut result_lines = Vec::new();
                let start_idx = start_line.saturating_sub(1) as usize;
                let end_idx = end_line.min(total_lines) as usize;
                if start_idx < all_lines.len() {
                    for (offset, line) in all_lines[start_idx..end_idx].iter().enumerate() {
                        result_lines.push((start_line + offset as u64, line.to_string()));
                    }
                }
                return Ok(json!({
                    "path": rel_str,
                    "total_lines": total_lines,
                    "lines": result_lines,
                    "bytes": total_bytes,
                    "hash_fnv1a64": hash_fnv1a64,
                    "source": "local"
                }));
            }
        }

        // Fallback remoto a GitHub HTTP/2
        let github = self.github.lock().await;
        let client = github
            .as_ref()
            .ok_or_else(|| GateError::GithubApi("cliente GitHub no disponible".to_string()))?;
        let start_line = p.start_line.max(1);
        let mut end_line = p.end_line.max(start_line);
        if end_line == 0 {
            end_line = 200;
        }
        let result = client
            .get_file_content(&slug, &p.path, start_line, end_line, &forbidden)
            .await?;
        drop(github);

        Ok(json!({
            "path": result.path,
            "total_lines": result.total_lines,
            "lines": result.lines,
            "source": "remote"
        }))
    }

    pub(super) async fn tool_repos_list(&self, params: Value) -> Result<Value, GateError> {
        let p: ReposListParams = from_value(params).map_err(|error| {
            GateError::InvalidParams(format!("parametros repos_list invalidos: {error}"))
        })?;
        let policy = self.load_policy()?;
        let workspace_root = policy
            .workspace_root()
            .ok_or_else(|| GateError::PolicyDenied("workspace_root no configurado".to_string()))?;

        let mut repos: Vec<ReposListEntry> = Vec::new();

        // Listar repos locales en workspace_root
        if let Ok(entries) = fs::read_dir(workspace_root) {
            let mut dirs: Vec<_> = entries.filter_map(|e| e.ok()).collect();
            dirs.sort_by_key(|e| e.file_name());
            for entry in dirs {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let git_dir = path.join(".git");
                if !git_dir.is_dir() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                let state = git_cli::local_sync_state(&path).unwrap_or_else(|_| LocalSyncState {
                    branch: String::new(),
                    local_head_sha: String::new(),
                    dirty_files: Vec::new(),
                    ahead: 0,
                    behind: 0,
                    diff_stat: String::new(),
                });
                repos.push(ReposListEntry {
                    name,
                    branch: if state.branch.is_empty() {
                        None
                    } else {
                        Some(state.branch)
                    },
                    dirty: !state.dirty_files.is_empty(),
                });
            }
        }

        // Listar repos remotos de GitHub si se solicita
        if p.include_remote {
            let github = self.github.lock().await;
            if let Some(client) = github.as_ref() {
                let user_repos = client.list_user_repos(50).await;
                drop(github);
                if let Ok(remote_repos) = user_repos {
                    for ur in remote_repos {
                        repos.push(ReposListEntry {
                            name: ur.full_name,
                            branch: ur.default_branch,
                            dirty: false,
                        });
                    }
                }
            }
        }

        to_value(ReposListResult { repos })
    }

    pub(super) async fn tool_repo_search(&self, params: Value) -> Result<Value, GateError> {
        let p: RepoSearchParams = from_value(params).map_err(|error| {
            GateError::InvalidParams(format!("parametros repo_search invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        let max_hits = if p.max_hits == 0 {
            50
        } else {
            p.max_hits.clamp(1, 100)
        };
        let forbidden: Vec<String> = FORBIDDEN_PATHS.iter().map(|s| s.to_string()).collect();

        // Intenta resolver en local primero
        if let Some(repo_root) = policy.local_path(&slug) {
            let root_path = Path::new(repo_root);
            if root_path.is_dir() {
                let index = self.get_or_build_index(slug.as_str(), root_path, &policy)?;
                let (hits, truncated) = index.search_with_truncation(&p.query, max_hits);
                let results: Vec<Value> = hits
                    .into_iter()
                    .map(|(f, ln, txt)| json!({ "f": f, "ln": ln, "txt": txt }))
                    .collect();
                return Ok(json!({
                    "hits": results,
                    "source": "local_index",
                    "indexed_files": index.file_count(),
                    "truncated": truncated,
                    "max_hits": max_hits,
                }));
            }
        }

        // Fallback remoto a GitHub HTTP/2
        let github = self.github.lock().await;
        let client = github
            .as_ref()
            .ok_or_else(|| GateError::GithubApi("cliente GitHub no disponible".to_string()))?;
        let (hits, truncated) = client
            .search_repo_code(&slug, &p.query, max_hits, &forbidden)
            .await?;
        drop(github);

        let results: Vec<Value> = hits
            .into_iter()
            .map(|h| json!({ "f": h.f, "ln": h.ln, "txt": h.txt }))
            .collect();

        Ok(json!({
            "hits": results,
            "source": "remote",
            "truncated": truncated,
            "max_hits": max_hits,
        }))
    }

    pub(super) async fn tool_repo_sync_diff(&self, params: Value) -> Result<Value, GateError> {
        let p: RepoSyncDiffParams = from_value(params).map_err(|error| {
            GateError::InvalidParams(format!("parametros repo_sync_diff invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        let repo_root = policy
            .local_path(&slug)
            .ok_or_else(|| GateError::PolicyDenied(format!("repo sin local_path: {}", slug.as_str())))?;

        let branch = p.branch.clone().unwrap_or_else(|| "main".to_string());

        // Estado local
        let state = git_cli::local_sync_state(Path::new(repo_root)).map_err(|error| {
            GateError::GitExec(format!("no se obtuvo estado local: {error}"))
        })?;
        let local_sha = state.local_head_sha;
        let dirty_files = state.dirty_files;
        let diff_stat = state.diff_stat;

        // Head SHA remoto
        let github = self.github.lock().await;
        let client = github
            .as_ref()
            .ok_or_else(|| GateError::GithubApi("cliente GitHub no disponible".to_string()))?;
        let remote_sha = client.get_branch_head_sha(&slug, &branch).await?;
        drop(github);

        let sha_match = local_sha == remote_sha.as_str();
        let in_sync = Policy::compute_in_sync(
            &local_sha,
            remote_sha.as_str(),
            state.ahead,
            state.behind,
            &dirty_files,
        );

        to_value(RepoSyncDiffResult {
            repo: p.repo,
            branch,
            local_sha,
            remote_sha: remote_sha.as_str().to_string(),
            sha_match,
            ahead: state.ahead,
            behind: state.behind,
            dirty_files,
            diff_stat,
            in_sync,
        })
    }

    pub(super) async fn tool_read_ai_map(&self, params: Value) -> Result<Value, GateError> {
        let p: ReadAiMapParams = from_value(params).map_err(|error| {
            GateError::InvalidParams(format!("parametros read_ai_map invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        let repo_root = policy
            .local_path(&slug)
            .ok_or_else(|| GateError::PolicyDenied(format!("repo sin local_path: {}", slug.as_str())))?;
        let rel_path = ".nemo/MAP.sil";
        if policy.forbidden.is_match(rel_path) {
            return Err(GateError::PolicyDenied(format!("ruta prohibida: {rel_path}")));
        }
        let map_path = Path::new(repo_root).join(rel_path);
        let content = fs::read_to_string(&map_path).map_err(|error| {
            GateError::PolicyDenied(format!("no se puede leer {rel_path}: {error}"))
        })?;
        let bytes = content.len() as u64;
        to_value(ReadAiMapResult {
            repo: p.repo,
            path: rel_path.to_string(),
            bytes,
            content,
        })
    }
}

/// Directorios ignorados al listar el arbol del repositorio.
fn is_ignored_dir(name: &str) -> bool {
    matches!(name, ".git" | "node_modules" | "target" | "dist" | ".astro")
}

/// Camina recursivamente un directorio hasta `max_depth`, recolectando rutas relativas.
/// Ignora enlaces simbolicos y salta las rutas que coincidan con `policy.forbidden`.
fn collect_tree(
    _repo_root: &Path,
    policy: &Policy,
    current: &Path,
    rel_prefix: &str,
    depth: u32,
    max_depth: u32,
    entries: &mut Vec<String>,
) -> Result<(), GateError> {
    if depth > max_depth {
        return Ok(());
    }
    let dir_entries = fs::read_dir(current).map_err(|error| {
        GateError::PolicyDenied(format!("no se puede leer directorio: {error}"))
    })?;
    let mut children: Vec<_> = dir_entries.filter_map(|e| e.ok()).collect();
    children.sort_by_key(|e| e.file_name());
    for entry in children {
        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy().replace('\\', "/");
        if is_ignored_dir(&name_str) {
            continue;
        }
        let rel_path = if rel_prefix.is_empty() {
            name_str.clone()
        } else {
            format!("{rel_prefix}/{name_str}")
        };
        let full_path = entry.path();
        // Ignorar enlaces simbolicos (no se siguen ni se listan como entradas).
        if std::fs::symlink_metadata(&full_path)
            .map_err(|error| {
                GateError::PolicyDenied(format!("no se pueden leer metadatos: {error}"))
            })?
            .file_type()
            .is_symlink()
        {
            continue;
        }
        // Saltar rutas que coincidan con forbidden_paths de la politica.
        if policy.forbidden.is_match(&rel_path) {
            continue;
        }
        entries.push(rel_path.clone());
        if full_path.is_dir() && depth < max_depth {
            collect_tree(_repo_root, policy, &full_path, &rel_path, depth + 1, max_depth, entries)?;
        }
    }
    Ok(())
}
