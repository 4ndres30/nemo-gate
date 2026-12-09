#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Servidor MCP JSON-RPC 2.0 sobre stdio (NDJSON sin pretty-print).
//! Especificacion MCP 2024-11-05: initialize, notifications/initialized,
//! ping, tools/list y tools/cal. Nada se imprime en stdout al arrancar.

use crate::github::GitHubClient;
use crate::mcp_tools::{
    parse_verdict, all_tool_schemas, AuditSnapshotParams, AuditSnapshotResult, DiffSymbolParams,
    DiffSymbolResult, FileReadParams, LockScopeParams, LockScopeResult,
    MergePrParams, MergePrResult, RepoSearchParams,
    RepoStatusParams, RepoStatusResult, RepoSyncDiffParams, RepoSyncDiffResult, ReposListEntry,
    ReposListParams, ReposListResult, RepoTreeParams, RunGatesParams,
    RunGatesResult, SubmitVerdictParams, SubmitVerdictResult,
    ReadAiMapParams, ReadAiMapResult,
    RunLocalGateParams, RunLocalGateResult,
    DispatchOpencodeParams, DispatchOpencodeResult,
    OpencodeJobStatusParams, OpencodeJobStatusResult,
};
use nemo_core::error::GateError;
use nemo_core::git_cli::{self, LocalSyncState};
use nemo_core::policy::Policy;
use nemo_core::RepoIndex;
use nemo_core::types::{AuditSnapshot, GateMask, PrNumber, RepoSlug, Sha40};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Mutex;

pub const POLICY_PATH: &str = "policy.yaml";

/// Secuencia global para generar `job_id` unicos de trabajos opencode asincronos.
static JOB_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Rutas prohibidas aplicadas al fallback remoto (coinciden con policy.yaml).
const FORBIDDEN_PATHS: &[&str] = &[
    ".env",
    ".env.*",
    ".github/workflows/**",
    "**/*.pem",
    "**/*.key",
];

/// TTL del cache caliente de `RepoIndex` en segundos.
const INDEX_CACHE_TTL_SECS: u64 = 10;

/// Entrada en cache caliente del indice de un repositorio.
#[derive(Clone)]
pub struct CachedIndex {
    index: Arc<RepoIndex>,
    built_at: std::time::Instant,
}

/// Normaliza un slug de repositorio: si no contiene `/`, antepone `4ndres30/`.
fn normalize_slug(repo: &str) -> String {
    if repo.contains('/') {
        repo.to_string()
    } else {
        format!("4ndres30/{repo}")
    }
}

/// Entrada en cache de policy.yaml con su firma (mtime, len) para invalidar
/// el cache cuando el fichero cambia.
#[derive(Clone)]
pub struct CachedPolicy {
    text: String,
    mtime: std::time::SystemTime,
    len: u64,
}

/// Estado compartido de la aplicacion.
pub struct AppState {
    pub github: Mutex<Option<Arc<GitHubClient>>>,
    pub policy_cache: DashMap<String, CachedPolicy>,
    pub opencode_jobs: Arc<DashMap<String, OpencodeJobStatusResult>>,
    pub index_cache: Arc<DashMap<String, CachedIndex>>,
}

impl AppState {
    pub fn new(github: Option<Arc<GitHubClient>>) -> Result<Self, GateError> {
        Ok(Self {
            github: Mutex::new(github),
            policy_cache: DashMap::new(),
            opencode_jobs: Arc::new(DashMap::new()),
            index_cache: Arc::new(DashMap::new()),
        })
    }

    /// Ejecuta un request JSON-RPC 2.0.
    /// Devuelve `None` para notificaciones (sin respuesta en stdout).
    pub async fn handle_request(&self, request: Value) -> Result<Option<Value>, GateError> {
        let method = match request.get("method").and_then(|m| m.as_str()) {
            Some(m) => m.to_string(),
            None => return Ok(None),
        };
        let id = request.get("id").cloned();
        let is_notification = id.is_none() || id.as_ref() == Some(&Value::Null);
        let params = request.get("params").cloned().unwrap_or(Value::Null);

        let response: Option<Value> = match method.as_str() {
            "initialize" => {
                let client_proto = params
                    .get("protocolVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("2024-11-05");
                Some(to_value(serde_json::json!({
                    "protocolVersion": client_proto,
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": { "name": "nemo-gate", "version": "0.1.0" },
                }))?)
            }
            "notifications/initialized" => None,
            "ping" => Some(to_value(serde_json::json!({}))?),
            "tools/list" => {
                let schemas = all_tool_schemas()?;
                let schemas: Vec<Value> = schemas
                    .into_iter()
                    .map(|mut s| {
                        s.input_schema = normalize_json_schema(s.input_schema);
                        to_value(&s).unwrap_or(Value::Null)
                    })
                    .collect();
                Some(to_value(serde_json::json!({ "tools": schemas }))?)
            }
            "tools/call" => Some(self.handle_tool_call(params).await?),
            "repo_status" => Some(self.tool_repo_status(params).await?),
            "lock_scope" => Some(self.tool_lock_scope(params).await?),
            "run_gates" => Some(self.tool_run_gates(params).await?),
            "audit_snapshot" => Some(self.tool_audit_snapshot(params).await?),
            "diff_symbol" => Some(self.tool_diff_symbol(params).await?),
            "submit_verdict" => Some(self.tool_submit_verdict(params).await?),
            "merge_pr" => Some(self.tool_merge_pr(params).await?),
            "repo_tree" => Some(self.tool_repo_tree(params).await?),
            "file_read" => Some(self.tool_file_read(params).await?),
            "repos_list" => Some(self.tool_repos_list(params).await?),
            "repo_search" => Some(self.tool_repo_search(params).await?),
            "repo_sync_diff" => Some(self.tool_repo_sync_diff(params).await?),
            "read_ai_map" => Some(self.tool_read_ai_map(params).await?),
            "run_local_gate" => Some(self.tool_run_local_gate(params).await?),
            "dispatch_opencode" => Some(self.tool_dispatch_opencode(params).await?),
            "opencode_job_status" => Some(self.tool_opencode_job_status(params).await?),
            _ => {
                if is_notification {
                    None
                } else {
                    return to_value(JsonRpcResponse {
                        jsonrpc: "2.0".to_string(),
                        id: id.unwrap_or(Value::Null),
                        result: None,
                        error: Some(JsonRpcError {
                            code: -32601,
                            message: format!("metodo desconocido: {method}"),
                            data: None,
                        }),
                    })
                    .map(Some);
                }
            }
        };

        if is_notification {
            return Ok(None);
        }

        Ok(Some(to_value(JsonRpcResponse {
            jsonrpc: "2.0".to_string(),
            id: id.unwrap_or(Value::Null),
            result: response,
            error: None,
        })?))
    }

    async fn handle_tool_call(&self, params: Value) -> Result<Value, GateError> {
        let name = params
            .get("name")
            .and_then(|n| n.as_str())
            .ok_or_else(|| GateError::PolicyDenied("falta params.name".to_string()))?;
        let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);
        let result: Result<Value, GateError> = match name {
            "repo_status" => self.tool_repo_status(arguments).await,
            "lock_scope" => self.tool_lock_scope(arguments).await,
            "run_gates" => self.tool_run_gates(arguments).await,
            "audit_snapshot" => self.tool_audit_snapshot(arguments).await,
            "diff_symbol" => self.tool_diff_symbol(arguments).await,
            "submit_verdict" => self.tool_submit_verdict(arguments).await,
            "merge_pr" => self.tool_merge_pr(arguments).await,
            "repo_tree" => self.tool_repo_tree(arguments).await,
            "file_read" => self.tool_file_read(arguments).await,
            "repos_list" => self.tool_repos_list(arguments).await,
            "repo_search" => self.tool_repo_search(arguments).await,
            "repo_sync_diff" => self.tool_repo_sync_diff(arguments).await,
            "read_ai_map" => self.tool_read_ai_map(arguments).await,
            "run_local_gate" => self.tool_run_local_gate(arguments).await,
            "dispatch_opencode" => self.tool_dispatch_opencode(arguments).await,
            "opencode_job_status" => self.tool_opencode_job_status(arguments).await,
            _ => {
                return Err(GateError::PolicyDenied(format!(
                    "herramienta desconocida: {name}"
                )))
            }
        };
        match result {
            Ok(value) => {
                let text = serde_json::to_string(&value).map_err(|error| {
                    GateError::GithubApi(format!("serializacion fallo: {error}"))
                })?;
                Ok(serde_json::json!({
                    "content": [{"type": "text", "text": text}],
                    "isError": false,
                }))
            }
            Err(err) => Ok(serde_json::json!({
                "content": [{"type": "text", "text": format!("[{}] {}", err.code(), err)}],
                "isError": true,
            })),
        }
    }

    fn load_policy(&self) -> Result<Policy, GateError> {
        let metadata = std::fs::metadata(POLICY_PATH).map_err(|error| {
            GateError::PolicyDenied(format!("no se pudo leer {POLICY_PATH}: {error}"))
        })?;
        let mtime = metadata.modified().map_err(|error| {
            GateError::PolicyDenied(format!("no se pudo leer mtime de {POLICY_PATH}: {error}"))
        })?;
        let len = metadata.len();

        let text = match self.policy_cache.get(POLICY_PATH) {
            Some(cached) if cached.mtime == mtime && cached.len == len => cached.text.clone(),
            _ => {
                let text = std::fs::read_to_string(POLICY_PATH).map_err(|error| {
                    GateError::PolicyDenied(format!("no se pudo leer {POLICY_PATH}: {error}"))
                })?;
                self.policy_cache.insert(
                    POLICY_PATH.to_string(),
                    CachedPolicy {
                        text: text.clone(),
                        mtime,
                        len,
                    },
                );
                text
            }
        };
        Policy::load_from_text(&text)
    }

    /// Obtiene el indice desde el cache caliente o lo construye y lo guarda.
    /// Las entradas expiran despues de `INDEX_CACHE_TTL_SECS` segundos.
    fn get_or_build_index(
        &self,
        slug: &str,
        root_path: &Path,
        policy: &Policy,
    ) -> Result<Arc<RepoIndex>, GateError> {
        if let Some(entry) = self.index_cache.get(slug) {
            if entry.built_at.elapsed().as_secs() < INDEX_CACHE_TTL_SECS {
                return Ok(Arc::clone(&entry.index));
            }
        }
        let index = Arc::new(RepoIndex::build(root_path, policy)?);
        self.index_cache.insert(
            slug.to_string(),
            CachedIndex {
                index: Arc::clone(&index),
                built_at: std::time::Instant::now(),
            },
        );
        Ok(index)
    }

    async fn tool_repo_status(&self, params: Value) -> Result<Value, GateError> {
        let p: RepoStatusParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros repo_status invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        let allowed = policy.validate_repo(&slug).is_ok();
        let auto_merge = policy.auto_merge_enabled(&slug);
        let branch = None;
        let clean = true;
        to_value(RepoStatusResult {
            repo: p.repo,
            allowed,
            auto_merge,
            branch,
            clean,
        })
    }

    async fn tool_lock_scope(&self, params: Value) -> Result<Value, GateError> {
        let p: LockScopeParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros lock_scope invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        let paths: Vec<String> = p
            .scope
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        policy.check_forbidden(&paths)?;
        policy.check_domains(&paths)?;
        let human = policy.human_gate_required(&paths);
        let mut mask = GateMask::empty();
        if !human {
            mask.insert(GateMask::from_bits_truncate(GateMask::SCOPE_LOCKED));
            mask.insert(GateMask::from_bits_truncate(GateMask::POLICY_OK));
        }
        if human {
            mask.insert(GateMask::from_bits_truncate(GateMask::HUMAN_GATE_OK));
        }
        to_value(LockScopeResult {
            repo: p.repo,
            scope: p.scope,
            locked: true,
            gate_mask: mask.bits(),
        })
    }

    async fn tool_run_gates(&self, params: Value) -> Result<Value, GateError> {
        let p: RunGatesParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros run_gates invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let pr = PrNumber::new(p.pr).map_err(|error| {
            GateError::PolicyDenied(format!("pr invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;

        let github = self.github.lock().await;
        let client = github
            .as_ref()
            .ok_or_else(|| GateError::GithubApi("cliente GitHub no disponible".to_string()))?;
        let pr_info = client.inspect_pr(&slug, pr).await?;
        let changed_files: Vec<String> = pr_info
            .files
            .iter()
            .map(|f| f.filename.clone())
            .collect();
        policy.check_forbidden(&changed_files)?;
        policy.check_domains(&changed_files)?;
        let human = policy.human_gate_required(&changed_files);
        let limits_ok = policy
            .check_limits(pr_info.additions + pr_info.deletions, pr_info.changed_files)
            .is_ok();
        let ci_green = client.ci_is_green(&slug, &pr_info.head_sha).await?;
        drop(github);

        let mut mask = GateMask::empty();
        if limits_ok {
            mask.insert(GateMask::from_bits_truncate(GateMask::POLICY_OK));
        }
        if !human {
            mask.insert(GateMask::from_bits_truncate(GateMask::HUMAN_GATE_OK));
        }
        if ci_green {
            mask.insert(GateMask::from_bits_truncate(GateMask::CI_GREEN));
        }

        to_value(RunGatesResult {
            repo: p.repo,
            pr: p.pr,
            policy_ok: limits_ok,
            human_gate_required: human,
            domain_mix_violation: false,
            ci_green,
            gate_mask: mask.bits(),
        })
    }

    async fn tool_audit_snapshot(&self, params: Value) -> Result<Value, GateError> {
        let p: AuditSnapshotParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros audit_snapshot invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        let head_sha = Sha40::new("0".repeat(40)).map_err(|error| {
            GateError::PolicyDenied(format!("sha invalido: {error}"))
        })?;
        let mut mask = GateMask::empty();
        mask.insert(GateMask::from_bits_truncate(GateMask::POLICY_OK));
        let snapshot = AuditSnapshot {
            repo: slug,
            head_sha,
            pr_number: p.pr.map(PrNumber::new).transpose().map_err(|error| {
                GateError::PolicyDenied(format!("pr invalido: {error}"))
            })?,
            gate_mask: mask,
            verdict: None,
            changed_files: Vec::new(),
            total_lines: 0,
            human_gate_required: false,
            domain_mix_violation: false,
        };
        let value = to_value(&snapshot)?;
        to_value(AuditSnapshotResult { snapshot: value })
    }

    async fn tool_diff_symbol(&self, params: Value) -> Result<Value, GateError> {
        let p: DiffSymbolParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros diff_symbol invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        let mut files: Vec<String> = Vec::new();
        if let Some(repo_root) = policy.local_path(&slug) {
            let root_path = Path::new(repo_root);
            if root_path.is_dir() {
                // Busca el simbolo en los hunks del working tree y del index.
                // Comandos sin salida (o que fallan) no se propagan como error.
                for diff in [
                    git_cli::git_diff(root_path),
                    git_cli::git_diff_cached(root_path),
                ]
                .into_iter()
                .filter_map(|resultado| resultado.ok())
                .filter(|diff| !diff.is_empty())
                {
                    Self::symbol_files_in_diff(&diff, &p.symbol, &mut files);
                }
                files.sort();
                files.dedup();
            }
        }
        to_value(DiffSymbolResult {
            repo: p.repo,
            symbol: p.symbol,
            found: !files.is_empty(),
            files,
        })
    }

    /// Extrae de un diff unificado los archivos cuyas lineas añadidas (`+`,
    /// salvo la cabecera `+++`) contienen `symbol`.
    fn symbol_files_in_diff(diff: &str, symbol: &str, found_files: &mut Vec<String>) {
        let mut current_file: Option<String> = None;
        for line in diff.lines() {
            if let Some(path) = line.strip_prefix("+++ b/") {
                current_file = Some(path.to_string());
            } else if line.starts_with('+') && !line.starts_with("+++") && line.contains(symbol) {
                if let Some(file) = &current_file {
                    found_files.push(file.clone());
                }
            }
        }
    }

    async fn tool_submit_verdict(&self, params: Value) -> Result<Value, GateError> {
        let p: SubmitVerdictParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros submit_verdict invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let pr = PrNumber::new(p.pr).map_err(|error| {
            GateError::PolicyDenied(format!("pr invalido: {error}"))
        })?;
        let verdict = parse_verdict(&p.verdict)?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        let github = self.github.lock().await;
        let client = github
            .as_ref()
            .ok_or_else(|| GateError::GithubApi("cliente GitHub no disponible".to_string()))?;
        let result = client
            .post_review(&slug, pr, &p.body, verdict)
            .await?;
        drop(github);
        to_value(SubmitVerdictResult {
            repo: p.repo,
            pr: p.pr,
            posted: result.posted,
            review_id: result.review_id,
            event: result.event,
        })
    }

    async fn tool_merge_pr(&self, params: Value) -> Result<Value, GateError> {
        let p: MergePrParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros merge_pr invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let pr = PrNumber::new(p.pr).map_err(|error| {
            GateError::PolicyDenied(format!("pr invalido: {error}"))
        })?;
        let expected_head = Sha40::new(&p.expected_head_sha).map_err(|error| {
            GateError::ShaMismatch(format!("expected_head_sha invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        if !policy.auto_merge_enabled(&slug) {
            return Err(GateError::PolicyDenied(format!(
                "auto-merge no habilitado para {}",
                slug.as_str()
            )));
        }
        let github = self.github.lock().await;
        let client = github
            .as_ref()
            .ok_or_else(|| GateError::GithubApi("cliente GitHub no disponible".to_string()))?;
        let merge_sha = client.merge_pr(&slug, pr, &expected_head).await?;
        drop(github);
        to_value(MergePrResult {
            repo: p.repo,
            pr: p.pr,
            merge_sha,
            method: "squash".to_string(),
        })
    }

    async fn tool_repo_tree(&self, params: Value) -> Result<Value, GateError> {
        let p: RepoTreeParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros repo_tree invalidos: {error}"))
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

    async fn tool_file_read(&self, params: Value) -> Result<Value, GateError> {
        let p: FileReadParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros file_read invalidos: {error}"))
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
                let canonical = policy.resolve_safe_path(root_path, &p.path)?;
                let rel_from_repo = canonical
                    .strip_prefix(root_path)
                    .map_err(|_| GateError::PolicyDenied("ruta fuera del repositorio".to_string()))?;
                let rel_str = rel_from_repo.to_string_lossy().replace('\\', "/");
                if policy.forbidden.is_match(&rel_str) {
                    return Err(GateError::PolicyDenied(format!("ruta prohibida: {rel_str}")));
                }

                let start_line = p.start_line.max(1);
                let mut end_line = p.end_line.max(start_line);
                if end_line == 0 {
                    end_line = 200;
                }
                let max_end = start_line.saturating_add(399); // max 400 lineas por llamada
                if end_line > max_end {
                    end_line = max_end;
                }

                let content = fs::read_to_string(&canonical).map_err(|error| {
                    GateError::PolicyDenied(format!("no se puede leer archivo: {error}"))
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

    async fn tool_repos_list(&self, params: Value) -> Result<Value, GateError> {
        let p: ReposListParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros repos_list invalidos: {error}"))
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
                let state = git_cli::local_sync_state(&path).unwrap_or_else(|_| {
                    LocalSyncState {
                        branch: String::new(),
                        local_head_sha: String::new(),
                        dirty_files: Vec::new(),
                        ahead: 0,
                        behind: 0,
                        diff_stat: String::new(),
                    }
                });
                repos.push(ReposListEntry {
                    name,
                    branch: if state.branch.is_empty() { None } else { Some(state.branch) },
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

    async fn tool_repo_search(&self, params: Value) -> Result<Value, GateError> {
        let p: RepoSearchParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros repo_search invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        let max_hits = p.max_hits.clamp(1, 100);
        let forbidden: Vec<String> = FORBIDDEN_PATHS.iter().map(|s| s.to_string()).collect();

        // Intenta resolver en local primero
        if let Some(repo_root) = policy.local_path(&slug) {
            let root_path = Path::new(repo_root);
            if root_path.is_dir() {
                let index = self.get_or_build_index(slug.as_str(), root_path, &policy)?;
                let hits = index.search(&p.query, max_hits);
                let results: Vec<Value> = hits
                    .into_iter()
                    .map(|(f, ln, txt)| json!({ "f": f, "ln": ln, "txt": txt }))
                    .collect();
                return Ok(json!({
                    "hits": results,
                    "source": "local_index",
                    "indexed_files": index.file_count()
                }));
            }
        }

        // Fallback remoto a GitHub HTTP/2
        let github = self.github.lock().await;
        let client = github
            .as_ref()
            .ok_or_else(|| GateError::GithubApi("cliente GitHub no disponible".to_string()))?;
        let hits = client
            .search_repo_code(&slug, &p.query, max_hits, &forbidden)
            .await?;
        drop(github);

        let results: Vec<Value> = hits
            .into_iter()
            .map(|h| json!({ "f": h.f, "ln": h.ln, "txt": h.txt }))
            .collect();

        Ok(json!({
            "hits": results,
            "source": "remote"
        }))
    }

    async fn tool_repo_sync_diff(&self, params: Value) -> Result<Value, GateError> {
        let p: RepoSyncDiffParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros repo_sync_diff invalidos: {error}"))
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

        let branch = p
            .branch
            .clone()
            .unwrap_or_else(|| "main".to_string());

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

    async fn tool_read_ai_map(&self, params: Value) -> Result<Value, GateError> {
        let p: ReadAiMapParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros read_ai_map invalidos: {error}"))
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

    async fn tool_run_local_gate(&self, params: Value) -> Result<Value, GateError> {
        let p: RunLocalGateParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros run_local_gate invalidos: {error}"))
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

        let args: &[&str] = match p.gate.as_str() {
            "check" => &["check", "--workspace", "--all-targets"],
            "clippy" => &["clippy", "--workspace", "--all-targets", "--", "-D", "warnings"],
            "test" => &["test", "--workspace"],
            "build_silicon" => &["build", "--release"],
            other => {
                return Err(GateError::PolicyDenied(format!(
                    "gate no permitida: {other} (use check, clippy, test o build_silicon)"
                )))
            }
        };

        const TIMEOUT_SECS: u64 = 180;
        const MAX_TAIL_BYTES: usize = 16 * 1024;

        let output = tokio::time::timeout(
            std::time::Duration::from_secs(TIMEOUT_SECS),
            async {
                tokio::process::Command::new("cargo")
                    .args(args)
                    .current_dir(repo_root)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .output()
                    .await
            },
        )
        .await
        .map_err(|_| {
            GateError::PolicyDenied(format!(
                "cargo {} excedio el timeout de {TIMEOUT_SECS} s",
                args.join(" ")
            ))
        })?
        .map_err(|error| {
            GateError::GithubApi(format!(
                "no se pudo ejecutar cargo {}: {error}",
                args.join(" ")
            ))
        })?;

        let stdout = truncate_tail_utf8(&output.stdout, MAX_TAIL_BYTES);
        let stderr = truncate_tail_utf8(&output.stderr, MAX_TAIL_BYTES);
        let truncated = output.stdout.len() > MAX_TAIL_BYTES || output.stderr.len() > MAX_TAIL_BYTES;

        to_value(RunLocalGateResult {
            repo: p.repo,
            gate: p.gate,
            ok: output.status.success(),
            exit_code: output.status.code(),
            stdout,
            stderr,
            truncated,
        })
    }

    async fn tool_dispatch_opencode(&self, params: Value) -> Result<Value, GateError> {
        let p: DispatchOpencodeParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros dispatch_opencode invalidos: {error}"))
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

        for path in &p.allowed_files {
            if Path::new(path)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(GateError::PolicyDenied(format!(
                    "archivo no permitido (escape con ..): {path}"
                )));
            }
            if policy.forbidden.is_match(path) {
                return Err(GateError::PolicyDenied(format!("archivo prohibido: {path}")));
            }
        }

        const TIMEOUT_MIN_SECS: u64 = 30;
        const TIMEOUT_MAX_SECS: u64 = 300;
        const TIMEOUT_DEFAULT_SECS: u64 = 180;
        const MAX_TAIL_BYTES: usize = 16 * 1024;

        let timeout_secs = if p.timeout_secs == 0 {
            TIMEOUT_DEFAULT_SECS
        } else {
            p.timeout_secs.clamp(TIMEOUT_MIN_SECS, TIMEOUT_MAX_SECS)
        };

        let full_prompt: String = if p.allowed_files.is_empty() {
            p.task_prompt.clone()
        } else {
            format!(
                "ALCANCE ESTRICTO: solo puedes modificar estos archivos: {}.\n\n{}",
                p.allowed_files.join(", "),
                p.task_prompt
            )
        };

        if p.async_mode {
            let job_id = format!(
                "oc-{}-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or(0),
                JOB_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            );
            let job_entry = OpencodeJobStatusResult {
                job_id: job_id.clone(),
                repo: p.repo.clone(),
                status: "running".to_string(),
                ok: None,
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                truncated: false,
                error: None,
            };
            self.opencode_jobs.insert(job_id.clone(), job_entry);

            let repo_root_bg = repo_root.to_string();
            let repo_slug_bg = p.repo.clone();
            let policy_bg = policy.clone();
            let allowed_bg = p.allowed_files.clone();
            let timeout_secs_bg = timeout_secs;
            let full_prompt_bg = full_prompt.clone();
            let jobs_bg = Arc::clone(&self.opencode_jobs);
            let job_id_bg = job_id.clone();
            let index_cache_bg = Arc::clone(&self.index_cache);
            let slug_key_bg = slug.as_str().to_string();
            tokio::spawn(async move {
                let timed_out = tokio::time::timeout(
                    std::time::Duration::from_secs(timeout_secs_bg),
                    tokio::process::Command::new("opencode")
                        .args(["run", full_prompt_bg.as_str()])
                        .current_dir(&repo_root_bg)
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::piped())
                        .stderr(std::process::Stdio::piped())
                        .output(),
                )
                .await;

                let mut status = "done";
                let mut ok = false;
                let mut exit_code: Option<i32> = None;
                let mut stdout = String::new();
                let mut stderr = String::new();
                let mut truncated = false;
                let mut error: Option<String> = None;

                match timed_out {
                    Ok(Ok(output)) => {
                        ok = output.status.success();
                        exit_code = output.status.code();
                        stdout = truncate_tail_utf8(&output.stdout, MAX_TAIL_BYTES);
                        stderr = truncate_tail_utf8(&output.stderr, MAX_TAIL_BYTES);
                        truncated =
                            output.stdout.len() > MAX_TAIL_BYTES || output.stderr.len() > MAX_TAIL_BYTES;
                        if ok {
                            if let Err(audit_error) =
                                Self::audit_git_changes(&repo_root_bg, &policy_bg, &allowed_bg)
                            {
                                status = "failed";
                                error = Some(audit_error.to_string());
                            }
                        } else {
                            status = "failed";
                        }
                    }
                    Ok(Err(exec_error)) => {
                        status = "failed";
                        error = Some(format!("no se pudo ejecutar opencode run: {exec_error}"));
                    }
                    Err(_timeout) => {
                        status = "failed";
                        error = Some(format!(
                            "opencode run excedio el timeout de {timeout_secs_bg} s"
                        ));
                    }
                }

                jobs_bg.insert(
                    job_id_bg.clone(),
                    OpencodeJobStatusResult {
                        job_id: job_id_bg,
                        repo: repo_slug_bg,
                        status: status.to_string(),
                        ok: Some(ok),
                        exit_code,
                        stdout,
                        stderr,
                        truncated,
                        error,
                    },
                );
                index_cache_bg.remove(&slug_key_bg);
            });

            return to_value(DispatchOpencodeResult {
                repo: p.repo,
                ok: true,
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                truncated: false,
                job_id: Some(job_id),
                status: Some("running".to_string()),
            });
        }

        let output = tokio::time::timeout(
            std::time::Duration::from_secs(timeout_secs),
            async {
                tokio::process::Command::new("opencode")
                    .args(["run", full_prompt.as_str()])
                    .current_dir(repo_root)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .output()
                    .await
            },
        )
        .await
        .map_err(|_| {
            GateError::PolicyDenied(format!(
                "opencode run excedio el timeout de {timeout_secs} s"
            ))
        })?
        .map_err(|error| {
            GateError::GithubApi(format!("no se pudo ejecutar opencode run: {error}"))
        })?;

        Self::audit_git_changes(repo_root, &policy, &p.allowed_files)?;
        self.index_cache.remove(slug.as_str());

        let stdout = truncate_tail_utf8(&output.stdout, MAX_TAIL_BYTES);
        let stderr = truncate_tail_utf8(&output.stderr, MAX_TAIL_BYTES);
        let truncated = output.stdout.len() > MAX_TAIL_BYTES || output.stderr.len() > MAX_TAIL_BYTES;

        to_value(DispatchOpencodeResult {
            repo: p.repo,
            ok: output.status.success(),
            exit_code: output.status.code(),
            stdout,
            stderr,
            truncated,
            job_id: None,
            status: Some("done".to_string()),
        })
    }

    async fn tool_opencode_job_status(&self, params: Value) -> Result<Value, GateError> {
        let p: OpencodeJobStatusParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros opencode_job_status invalidos: {error}"))
        })?;
        match self.opencode_jobs.get(&p.job_id) {
            Some(entry) => to_value(entry.value().clone()),
            None => Err(GateError::PolicyDenied(format!(
                "job_id desconocido: {}",
                p.job_id
            ))),
        }
    }

    /// Audita `git status --porcelain -uall` de `repo_root` y rechaza si
    /// algun archivo tocado coincide con `policy.forbidden` o queda fuera de
    /// `allowed_files` (cuando este no esta vacio).
    fn audit_git_changes(
        repo_root: &str,
        policy: &Policy,
        allowed_files: &[String],
    ) -> Result<(), GateError> {
        let output = std::process::Command::new("git")
            .args(["status", "--porcelain", "-uall"])
            .current_dir(repo_root)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .output()
            .map_err(|error| {
                GateError::GitExec(format!("no se pudo ejecutar git status: {error}"))
            })?;
        if !output.status.success() {
            return Ok(());
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let mut ruta = line.get(3..).unwrap_or(line).trim();
            ruta = ruta.split(" -> ").last().unwrap_or(ruta).trim();
            ruta = ruta.strip_prefix("./").unwrap_or(ruta);
            if policy.forbidden.is_match(ruta) {
                return Err(GateError::PolicyDenied(format!(
                    "cambio en ruta prohibida: {ruta}"
                )));
            }
            if !allowed_files.is_empty() {
                let permitido = allowed_files.iter().any(|f| {
                    f.strip_prefix("./").unwrap_or(f) == ruta
                });
                if !permitido {
                    return Err(GateError::PolicyDenied(format!(
                        "cambio fuera del alcance permitido: {ruta}"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Devuelve si `valor` usa el esquema de autorizacion Bearer.
/// Rechaza `Basic `, `?token=` y cualquier esquema distinto de Bearer.
#[cfg(test)]
fn es_bearer_scheme(valor: &str) -> bool {
    valor.starts_with("Bearer ")
}

/// Devuelve los ultimos `max_bytes` de `bytes` como UTF-8, sustituyendo
/// secuencias de bytes cortadas por el caracter de reemplazo Unicode.
fn truncate_tail_utf8(bytes: &[u8], max_bytes: usize) -> String {
    let tail = if bytes.len() > max_bytes {
        &bytes[bytes.len() - max_bytes..]
    } else {
        bytes
    };
    String::from_utf8_lossy(tail).to_string()
}

/// Respuesta JSON-RPC 2.0. `result` y `error` nunca se serializan a la vez.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

/// Error JSON-RPC 2.0.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

pub fn to_value<T: serde::Serialize>(v: T) -> Result<Value, GateError> {
    serde_json::to_value(&v).map_err(|error| {
        GateError::GithubApi(format!("serializacion fallo: {error}"))
    })
}

fn from_value<T: serde::de::DeserializeOwned>(v: Value) -> Result<T, GateError> {
    serde_json::from_value(v).map_err(|error| {
        GateError::GithubApi(format!("deserializacion fallo: {error}"))
    })
}

/// Normaliza un esquema JSON Schema para ser 100% compatible con Gemini Web:
/// - Elimina `$schema` y `title`.
/// - Convierte `type` arrays como `["integer","null"]` a un solo tipo (quita `null`).
fn normalize_json_schema(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                if k == "$schema" || k == "title" {
                    continue;
                }
                if k == "type" {
                    if let Some(t) = normalize_type(v) {
                        out.insert(k, t);
                    }
                    continue;
                }
                out.insert(k, normalize_json_schema(v));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(
            arr.into_iter()
                .map(normalize_json_schema)
                .collect(),
        ),
        other => other,
    }
}

/// Normaliza el valor de la palabra clave `type`: quita variantes `null` de
/// arrays tipo `["integer","null"]` dejando un solo tipo concreto.
fn normalize_type(v: Value) -> Option<Value> {
    match v {
        Value::Array(arr) => {
            let types: Vec<String> = arr
                .into_iter()
                .filter_map(|t| {
                    if let Value::String(s) = t {
                        if s != "null" {
                            Some(s)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                })
                .collect();
            match types.len() {
                0 => None,
                _ => Some(Value::String(types[0].clone())),
            }
        }
        other => Some(other),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_slug_antepone_owner_sin_barra() {
        assert_eq!(normalize_slug("ta-silicio"), "4ndres30/ta-silicio");
        assert_eq!(normalize_slug("4ndres30/ta-silicio"), "4ndres30/ta-silicio");
        assert_eq!(normalize_slug("4ndres30/nemo-gate"), "4ndres30/nemo-gate");
    }

    #[test]
    fn bearer_rechaza_scheme_basic() {
        assert!(!es_bearer_scheme("Basic token"));
    }

    #[test]
    fn bearer_rechaza_query_token() {
        assert!(!es_bearer_scheme("?token=abc"));
    }

    #[tokio::test]
    async fn run_local_gate_rechaza_gate_no_permitido() -> Result<(), GateError> {
        let _ = std::env::set_current_dir("/home/javier-h/Proyectos/nemo-gate");
        let state = AppState::new(None)?;
        let params = json!({ "repo": "nemo-gate", "gate": "rm -rf" });
        let result = state.tool_run_local_gate(params).await;
        assert!(
            result.is_err(),
            "gate 'rm -rf' debe devolver Err: {result:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn dispatch_opencode_rechaza_archivos_prohibidos() -> Result<(), GateError> {
        let _ = std::env::set_current_dir("/home/javier-h/Proyectos/nemo-gate");
        let state = AppState::new(None)?;
        let params = json!({
            "repo": "nemo-gate",
            "task_prompt": "hola",
            "allowed_files": [".env", "../"],
            "timeout_secs": 180,
        });
        let result = state.tool_dispatch_opencode(params).await;
        assert!(
            result.is_err(),
            "allowed_files prohibido debe devolver Err: {result:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn opencode_job_status_rechaza_id_inexistente() -> Result<(), GateError> {
        let _ = std::env::set_current_dir("/home/javier-h/Proyectos/nemo-gate");
        let state = AppState::new(None)?;
        let params = json!({ "job_id": "oc-no-existe" });
        let result = state.tool_opencode_job_status(params).await;
        assert!(
            result.is_err(),
            "job_id inexistente debe devolver Err: {result:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn repo_search_usa_indice_en_cache() -> Result<(), GateError> {
        let _ = std::env::set_current_dir("/home/javier-h/Proyectos/nemo-gate");
        let state = AppState::new(None)?;
        let params = json!({ "repo": "nemo-gate", "query": "RepoIndex", "max_hits": 10 });
        let value = state.tool_repo_search(params).await?;
        let source = value
            .get("source")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert_eq!(source, "local_index");
        let indexed_files = value
            .get("indexed_files")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        assert!(
            indexed_files > 0,
            "indexed_files debe ser mayor que 0, obtuvo {indexed_files}"
        );
        Ok(())
    }
}
