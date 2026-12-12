#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Servidor MCP JSON-RPC 2.0 sobre stdio (NDJSON sin pretty-print).
//! Especificacion MCP 2024-11-05: initialize, notifications/initialized,
//! ping, tools/list y tools/call. Nada se imprime en stdout al arrancar.

mod fs_tools;
mod gates;
mod opencode;
mod schema;
#[cfg(test)]
mod tests;

pub use schema::{to_value, JsonRpcError, JsonRpcResponse};
use schema::{from_value, normalize_json_schema};

use crate::github::GitHubClient;
use crate::mcp_tools::{all_tool_schemas, OpencodeJobStatusResult};
use crate::repo_ops::{create_repo, file_write};
use dashmap::DashMap;
use nemo_compute::error::ComputeError;
use nemo_compute::guardrails::{CancelFlag, TimeoutConfig};
use nemo_compute::mcp::{compute_tool_schemas, ComputeSimParams};
use nemo_core::error::GateError;
use nemo_core::policy::Policy;
use nemo_core::RepoIndex;
use serde_json::Value;
use std::collections::VecDeque;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

pub const POLICY_PATH: &str = "policy.yaml";

/// Rutas prohibidas aplicadas al fallback remoto (coinciden con policy.yaml).
pub(super) const FORBIDDEN_PATHS: &[&str] = &[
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
pub(crate) fn normalize_slug(repo: &str) -> String {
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
    pub repo_locks: Arc<DashMap<String, Arc<Mutex<()>>>>,
    /// job_id del trabajo mutante activo por repo (para REPO_LOCKED).
    pub opencode_active: Arc<DashMap<String, String>>,
    /// Proceso hijo de cada trabajo opencode asincrono (para CANCEL).
    pub opencode_children: Arc<DashMap<String, Arc<Mutex<Option<tokio::process::Child>>>>>,
    /// Conjunto de job_ids marcados como cancelados.
    pub opencode_cancelled: Arc<DashMap<String, ()>>,
    /// Bandera de cancelación cooperativa para cómputo SIM (nc_timeout_kill).
    pub compute_cancel: Arc<CancelFlag>,
    /// Orden de insercion de job_ids para eviccion FIFO (maximo 50, LOGS_LRU50).
    pub opencode_order: Arc<Mutex<VecDeque<String>>>,
}

impl AppState {
    pub fn new(github: Option<Arc<GitHubClient>>) -> Result<Self, GateError> {
        Ok(Self {
            github: Mutex::new(github),
            policy_cache: DashMap::new(),
            opencode_jobs: Arc::new(DashMap::new()),
            index_cache: Arc::new(DashMap::new()),
            repo_locks: Arc::new(DashMap::new()),
            opencode_active: Arc::new(DashMap::new()),
            opencode_children: Arc::new(DashMap::new()),
            opencode_cancelled: Arc::new(DashMap::new()),
            compute_cancel: Arc::new(CancelFlag::new()),
            opencode_order: Arc::new(Mutex::new(VecDeque::new())),
        })
    }

    /// Devuelve (o crea) el mutex de exclusion mutua para un repositorio,
    /// serializando solo escrituras sobre el mismo repo.
    pub fn repo_lock(&self, slug: &str) -> Arc<Mutex<()>> {
        self.repo_locks
            .entry(slug.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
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
                let mut schemas: Vec<Value> = schemas
                    .into_iter()
                    .map(|mut s| {
                        s.input_schema = normalize_json_schema(s.input_schema);
                        to_value(&s).unwrap_or(Value::Null)
                    })
                    .collect();
                // Herramientas de cómputo Fase 2B (nemo-compute).
                let compute_schemas = compute_tool_schemas().map_err(compute_err_to_gate)?;
                for cs in compute_schemas {
                    schemas.push(serde_json::json!({
                        "name": cs.name,
                        "description": cs.description,
                        "inputSchema": cs.input_schema,
                    }));
                }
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
            "opencode_job_cancel" => Some(self.tool_opencode_job_cancel(params).await?),
            "create_repo" => Some(self.tool_create_repo(params).await?),
            "file_write" => Some(self.tool_file_write(params).await?),
            "compute_exact" => Some(self.tool_compute_exact(params).await?),
            "compute_binary" => Some(self.tool_compute_binary(params).await?),
            "compute_math" => Some(self.tool_compute_math(params).await?),
            "compute_sim" => Some(self.tool_compute_sim(params).await?),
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
            "opencode_job_cancel" => self.tool_opencode_job_cancel(arguments).await,
            "create_repo" => self.tool_create_repo(arguments).await,
            "file_write" => self.tool_file_write(arguments).await,
            "compute_exact" => self.tool_compute_exact(arguments).await,
            "compute_binary" => self.tool_compute_binary(arguments).await,
            "compute_math" => self.tool_compute_math(arguments).await,
            "compute_sim" => self.tool_compute_sim(arguments).await,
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

    pub(crate) fn load_policy(&self) -> Result<Policy, GateError> {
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
    pub(super) fn get_or_build_index(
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

    async fn tool_create_repo(&self, params: Value) -> Result<Value, GateError> {
        create_repo(self, params).await
    }

    async fn tool_file_write(&self, params: Value) -> Result<Value, GateError> {
        file_write(self, params).await
    }

    async fn tool_compute_exact(&self, params: Value) -> Result<Value, GateError> {
        let arguments = params;
        let result = tokio::task::spawn_blocking(move || {
            nemo_compute::mcp::dispatch_compute_tool("compute_exact", arguments, &CancelFlag::new())
        })
        .await
        .map_err(|e| GateError::GithubApi(format!("compute_exact tarea falló: {e}")))?;
        result.map_err(compute_err_to_gate)
    }

    async fn tool_compute_binary(&self, params: Value) -> Result<Value, GateError> {
        let arguments = params;
        let result = tokio::task::spawn_blocking(move || {
            nemo_compute::mcp::dispatch_compute_tool("compute_binary", arguments, &CancelFlag::new())
        })
        .await
        .map_err(|e| GateError::GithubApi(format!("compute_binary tarea falló: {e}")))?;
        result.map_err(compute_err_to_gate)
    }

    async fn tool_compute_math(&self, params: Value) -> Result<Value, GateError> {
        let arguments = params;
        let result = tokio::task::spawn_blocking(move || {
            nemo_compute::mcp::dispatch_compute_tool("compute_math", arguments, &CancelFlag::new())
        })
        .await
        .map_err(|e| GateError::GithubApi(format!("compute_math tarea falló: {e}")))?;
        result.map_err(compute_err_to_gate)
    }

    async fn tool_compute_sim(&self, params: Value) -> Result<Value, GateError> {
        let p: ComputeSimParams = serde_json::from_value(params.clone()).map_err(|e| {
            GateError::GithubApi(format!("compute_sim params inválidos: {e}"))
        })?;
        let timeout = TimeoutConfig::new(p.timeout_ms).map_err(compute_err_to_gate)?;
        let flag = Arc::clone(&self.compute_cancel);
        let flag_blocking = Arc::clone(&flag);
        let handle = tokio::task::spawn_blocking(move || {
            nemo_compute::mcp::dispatch_compute_tool("compute_sim", params, &flag_blocking)
        });
        let result = tokio::time::timeout(Duration::from_millis(timeout.timeout_ms), handle)
            .await
            .map_err(|_elapsed| {
                flag.cancel();
                GateError::GithubApi(format!(
                    "[E_COMPUTE_TIMEOUT] compute_sim excedió timeout_ms={}",
                    timeout.timeout_ms
                ))
            })?
            .map_err(|e| GateError::GithubApi(format!("compute_sim tarea falló: {e}")))?;
        result.map_err(compute_err_to_gate)
    }
}

/// Mapea un `ComputeError` a `GateError` preservando el código máquina
/// `E_COMPUTE_*` en el mensaje para diagnóstico JSON-RPC.
fn compute_err_to_gate(e: ComputeError) -> GateError {
    GateError::GithubApi(format!("[{}] {}", e.code(), e))
}

/// Devuelve los ultimos `max_bytes` de `bytes` como UTF-8, sustituyendo
/// secuencias de bytes cortadas por el caracter de reemplazo Unicode.
pub(super) fn truncate_tail_utf8(bytes: &[u8], max_bytes: usize) -> String {
    let tail = if bytes.len() > max_bytes {
        &bytes[bytes.len() - max_bytes..]
    } else {
        bytes
    };
    String::from_utf8_lossy(tail).to_string()
}
