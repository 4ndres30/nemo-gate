#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Servidor MCP JSON-RPC 2.0 sobre stdio (NDJSON sin pretty-print).
//! Especificacion MCP 2024-11-05: initialize, notifications/initialized,
//! ping, tools/list y tools/call. Nada se imprime en stdout al arrancar.

mod cli_ctl;
pub(crate) mod env_manage;
pub(crate) mod file_edit;
mod fs_tools;
mod gates;
mod host_cmd;
mod host_cmd_git;
mod host_inspect;
mod host_run;
mod host_status;
mod local_gate;
mod meta_graph;
mod mp_dispatch;
mod opencode;
mod opencode_delta;
mod opencode_v3;
pub(crate) mod policy_manage;
pub(crate) mod proc_util;
pub mod profile;
mod sandbox;
mod schema;
mod ta_dispatch;
mod wa_dispatch;
#[cfg(test)]
mod tests;

pub use schema::{to_value, JsonRpcError, JsonRpcResponse};
use schema::{compact_tool_entry, from_value, normalize_json_schema};

use crate::github::GitHubClient;
use crate::mcp_tools::{all_tool_schemas, OpencodeJobStatusResult};
use crate::repo_ops::{create_repo, file_write};
use dashmap::DashMap;
use nemo_compute::error::ComputeError;
use nemo_compute::guardrails::{CancelFlag, TimeoutConfig};
use nemo_compute::mcp::compute_tool_schemas;
use nemo_core::error::GateError;
use nemo_core::policy::Policy;
use nemo_core::RepoIndex;
use serde_json::Value;
use std::collections::VecDeque;
use std::path::Path;
use std::sync::Arc;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::sync::{oneshot, Mutex, Semaphore};

static SHARED_HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

/// Cliente HTTP compartido para puentes loopback/HTTPS con timeout acotado.
pub(crate) fn shared_http_client() -> Result<reqwest::Client, GateError> {
    if let Some(c) = SHARED_HTTP_CLIENT.get() {
        return Ok(c.clone());
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| GateError::DaemonUnreachable(format!("cliente HTTP compartido fallo: {e}")))?;
    let _ = SHARED_HTTP_CLIENT.set(client.clone());
    Ok(client)
}

pub const POLICY_PATH: &str = "policy.yaml";

/// Rutas prohibidas aplicadas al fallback remoto (coinciden con policy.yaml).
pub(super) const FORBIDDEN_PATHS: &[&str] = &[
    ".env",
    ".env.*",
    ".github/workflows/**",
    "**/*.pem",
    "**/*.key",
    ".git/hooks/**",
    ".git/config",
];

/// TTL del cache caliente de `RepoIndex` en segundos.
const INDEX_CACHE_TTL_SECS: u64 = 10;

/// Handle de un trabajo opencode en ejecucion para cancelacion por PGID + oneshot.
pub struct RunningJobHandle {
    pub pgid: i32,
    pub cancel_tx: Option<oneshot::Sender<()>>,
}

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

/// Entrada en cache de policy.yaml con su firma `(mtime, len, ino, hash_fnv1a64)`
/// para invalidar el cache sin colisiones y preservar siempre LKG en RAM.
#[derive(Clone)]
pub struct CachedPolicy {
    policy: Arc<Policy>,
    mtime: std::time::SystemTime,
    len: u64,
    ino: u64,
    hash_fnv1a64: u64,
}

fn metadata_inode(meta: &std::fs::Metadata) -> u64 {
    nemo_platform::fs_safe::file_identity(meta)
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
    /// Handle PGID + oneshot de cada trabajo opencode en ejecucion (para CANCEL).
    pub opencode_children: Arc<DashMap<String, Arc<Mutex<Option<RunningJobHandle>>>>>,
    /// Conjunto de job_ids marcados como cancelados.
    pub opencode_cancelled: Arc<DashMap<String, ()>>,
    /// Semaforo global unificado de procesos pesados (opencode/agy/gates/host_run, max=2).
    pub heavy_proc_sem: Arc<Semaphore>,
    /// Orden de insercion de job_ids para eviccion FIFO (maximo 50, LOGS_LRU50).
    pub opencode_order: Arc<Mutex<VecDeque<String>>>,
    /// Perfil MCP activo (`silicio_server` o `dev_workstation`).
    pub profile: profile::McpProfile,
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
            heavy_proc_sem: proc_util::heavy_proc_semaphore(),
            opencode_order: Arc::new(Mutex::new(VecDeque::new())),
            profile: profile::McpProfile::from_env(),
        })
    }

    /// Sobrescribe el perfil MCP activo (constructor fluido para CLI/tests).
    pub fn with_profile(mut self, profile: profile::McpProfile) -> Self {
        self.profile = profile;
        self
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
                    "serverInfo": {
                        "name": "nemo-gate",
                        "version": "0.1.0",
                        "profile": self.profile.as_str(),
                    },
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
                let compute_schemas = compute_tool_schemas().map_err(compute_err_to_gate)?;
                for cs in compute_schemas {
                    schemas.push(serde_json::json!({
                        "name": cs.name,
                        "description": cs.description,
                        "inputSchema": cs.input_schema,
                    }));
                }
                schemas.push(host_status::host_status_tool_schema());
                schemas.push(host_cmd::host_cmd_tool_schema());
                schemas.push(meta_graph::meta_graph_tool_schema());
                schemas.push(wa_dispatch::wa_dispatch_tool_schema());
                schemas.push(cli_ctl::cli_ctl_tool_schema());
                schemas.push(policy_manage::policy_manage_tool_schema());
                schemas.push(file_edit::file_edit_tool_schema());
                schemas.push(host_run::host_run_tool_schema());
                schemas.push(host_inspect::host_inspect_tool_schema());
                schemas.push(env_manage::env_manage_tool_schema());
                schemas.push(mp_dispatch::mp_dispatch_tool_schema());
                schemas.push(ta_dispatch::ta_dispatch_tool_schema());
                let schemas: Vec<Value> = schemas
                    .into_iter()
                    .filter(|entry| {
                        entry
                            .get("name")
                            .and_then(|n| n.as_str())
                            .is_some_and(|n| self.profile.allows_tool(n))
                    })
                    .map(compact_tool_entry)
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
            "dispatch_agy" => Some(self.tool_dispatch_agy(params).await?),
            "opencode_job_status" => Some(self.tool_opencode_job_status(params).await?),
            "opencode_job_cancel" => Some(self.tool_opencode_job_cancel(params).await?),
            "create_repo" => Some(self.tool_create_repo(params).await?),
            "file_write" => Some(self.tool_file_write(params).await?),
            "ctx_resume" => Some(self.tool_ctx_resume(params).await?),
            "ctx_checkpoint" => Some(self.tool_ctx_checkpoint(params).await?),
            "compute_exact" => Some(self.tool_compute_exact(params).await?),
            "compute_binary" => Some(self.tool_compute_binary(params).await?),
            "compute_math" => Some(self.tool_compute_math(params).await?),
            "compute_sim" => Some(self.tool_compute_sim(params).await?),
            "host_status" => Some(self.tool_host_status()?),
            "host_cmd" => Some(self.tool_host_cmd(params).await?),
            "meta_graph" => Some(self.tool_meta_graph(params).await?),
            "wa_dispatch" => Some(self.tool_wa_dispatch(params).await?),
            "cli_ctl" => Some(self.tool_cli_ctl(params).await?),
            "policy_manage" => Some(policy_manage::handle_policy_manage(self, params).await?),
            "file_edit" => Some(file_edit::handle_file_edit(self, params).await?),
            "host_run" => Some(host_run::handle_host_run(self, params).await?),
            "host_inspect" => Some(host_inspect::handle_host_inspect(params).await?),
            "env_manage" => Some(env_manage::handle_env_manage(params).await?),
            "mp_dispatch" => Some(mp_dispatch::handle_mp_dispatch(params).await?),
            "ta_dispatch" => Some(ta_dispatch::handle_ta_dispatch(params).await?),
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
            .ok_or_else(|| GateError::InvalidParams("falta params.name".to_string()))?;
        let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);
        let result: Result<Value, GateError> = if let Err(err) = self.profile.check_tool_allowed(name) {
            Err(err)
        } else {
            match name {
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
            "dispatch_agy" => self.tool_dispatch_agy(arguments).await,
            "opencode_job_status" => self.tool_opencode_job_status(arguments).await,
            "opencode_job_cancel" => self.tool_opencode_job_cancel(arguments).await,
            "create_repo" => self.tool_create_repo(arguments).await,
            "file_write" => self.tool_file_write(arguments).await,
            "ctx_resume" => self.tool_ctx_resume(arguments).await,
            "ctx_checkpoint" => self.tool_ctx_checkpoint(arguments).await,
            "compute_exact" => self.tool_compute_exact(arguments).await,
            "compute_binary" => self.tool_compute_binary(arguments).await,
            "compute_math" => self.tool_compute_math(arguments).await,
            "compute_sim" => self.tool_compute_sim(arguments).await,
            "host_status" => self.tool_host_status(),
            "host_cmd" => self.tool_host_cmd(arguments).await,
            "meta_graph" => self.tool_meta_graph(arguments).await,
            "wa_dispatch" => self.tool_wa_dispatch(arguments).await,
            "cli_ctl" => self.tool_cli_ctl(arguments).await,
            "policy_manage" => policy_manage::handle_policy_manage(self, arguments).await,
            "file_edit" => file_edit::handle_file_edit(self, arguments).await,
            "host_run" => host_run::handle_host_run(self, arguments).await,
            "host_inspect" => host_inspect::handle_host_inspect(arguments).await,
            "env_manage" => env_manage::handle_env_manage(arguments).await,
            "mp_dispatch" => mp_dispatch::handle_mp_dispatch(arguments).await,
            "ta_dispatch" => ta_dispatch::handle_ta_dispatch(arguments).await,
            _ => {
                return Err(GateError::PolicyDenied(format!(
                    "herramienta desconocida: {name}"
                )))
            }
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
        self.load_policy_from_path(Path::new(POLICY_PATH))
    }

    /// Actualiza atomicamente la entrada LKG en RAM sin borrar nunca la cache activa.
    pub(crate) fn update_policy_cache(&self, path: &Path, policy: Policy, raw_bytes: &[u8]) {
        let cache_key = path.to_string_lossy().to_string();
        let (mtime, len, ino) = match std::fs::metadata(path) {
            Ok(m) => (
                m.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH),
                m.len(),
                metadata_inode(&m),
            ),
            Err(_) => (std::time::SystemTime::UNIX_EPOCH, raw_bytes.len() as u64, 0),
        };
        let hash_fnv1a64 = Self::fnv1a_64(raw_bytes);
        self.policy_cache.insert(
            cache_key,
            CachedPolicy {
                policy: Arc::new(policy),
                mtime,
                len,
                ino,
                hash_fnv1a64,
            },
        );
    }

    pub(crate) fn load_policy_from_path(&self, path: &Path) -> Result<Policy, GateError> {
        let cache_key = path.to_string_lossy().to_string();
        let lkg = self.policy_cache.get(&cache_key).map(|cached| {
            (
                Arc::clone(&cached.policy),
                cached.mtime,
                cached.len,
                cached.ino,
                cached.hash_fnv1a64,
            )
        });
        let metadata = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(error) => {
                if let Some((policy, _, _, _, _)) = lkg {
                    eprintln!("[policy] error metadata {}: {error}; usando LKG", path.display());
                    return Ok((*policy).clone());
                }
                let err = GateError::PolicyDenied(format!("no se pudo leer {}: {error}", path.display()));
                return self.load_policy_backup(path, &cache_key, err);
            }
        };
        let mtime = metadata.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
        let len = metadata.len();
        let ino = metadata_inode(&metadata);
        if let Some((policy, cached_mtime, cached_len, cached_ino, _)) = &lkg
            && *cached_mtime == mtime
            && *cached_len == len
            && *cached_ino == ino
        {
            return Ok((**policy).clone());
        }
        let raw_text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                if let Some((policy, _, _, _, _)) = lkg {
                    eprintln!("[policy] error leyendo {} ({e}); usando LKG", path.display());
                    return Ok((*policy).clone());
                }
                let err = GateError::PolicyDenied(format!("no se pudo leer {}: {e}", path.display()));
                return self.load_policy_backup(path, &cache_key, err);
            }
        };
        let hash_fnv1a64 = Self::fnv1a_64(raw_text.as_bytes());
        if let Some((policy, _, _, _, cached_hash)) = &lkg
            && *cached_hash == hash_fnv1a64
        {
            self.policy_cache.insert(
                cache_key,
                CachedPolicy {
                    policy: Arc::clone(policy),
                    mtime,
                    len,
                    ino,
                    hash_fnv1a64,
                },
            );
            return Ok((**policy).clone());
        }
        match Policy::load_from_text(&raw_text) {
            Ok(policy) => {
                self.policy_cache.insert(
                    cache_key,
                    CachedPolicy {
                        policy: Arc::new(policy.clone()),
                        mtime,
                        len,
                        ino,
                        hash_fnv1a64,
                    },
                );
                Ok(policy)
            }
            Err(err) => {
                if let Some((policy, _, _, _, _)) = lkg {
                    eprintln!("[policy] error recargando {} ({err}); usando LKG", path.display());
                    return Ok((*policy).clone());
                }
                self.load_policy_backup(path, &cache_key, err)
            }
        }
    }

    fn load_policy_backup(&self, path: &Path, cache_key: &str, orig_err: GateError) -> Result<Policy, GateError> {
        let bak = path.with_file_name(".policy.yaml.bak");
        if let Ok(text) = std::fs::read_to_string(&bak)
            && let Ok(policy) = Policy::load_from_text(&text)
        {
            eprintln!("[policy] usando respaldo {} tras fallo ({orig_err})", bak.display());
            self.policy_cache.insert(
                cache_key.to_string(),
                CachedPolicy {
                    policy: Arc::new(policy.clone()),
                    mtime: std::time::SystemTime::UNIX_EPOCH,
                    len: 0,
                    ino: 0,
                    hash_fnv1a64: Self::fnv1a_64(text.as_bytes()),
                },
            );
            return Ok(policy);
        }
        Err(orig_err)
    }

    /// Obtiene el indice desde el cache caliente o lo construye y lo guarda.
    /// Las entradas expiran despues de `INDEX_CACHE_TTL_SECS` segundos.
    pub(super) fn get_or_build_index(
        &self,
        slug: &str,
        root_path: &Path,
        policy: &Policy,
    ) -> Result<Arc<RepoIndex>, GateError> {
        if let Some(entry) = self.index_cache.get(slug)
            && entry.built_at.elapsed().as_secs() < INDEX_CACHE_TTL_SECS
        {
            return Ok(Arc::clone(&entry.index));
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

    /// Ejecuta una herramienta de `nemo-compute` con `CancelFlag` por solicitud
    /// y `tokio::time::timeout` cooperativo, mapeando errores a `GateError::Compute`.
    async fn run_compute_tool(
        &self,
        tool_name: &'static str,
        params: Value,
    ) -> Result<Value, GateError> {
        let requested_timeout = params.get("timeout_ms").and_then(|v| v.as_u64());
        let timeout = TimeoutConfig::new(requested_timeout).map_err(compute_err_to_gate)?;
        let flag = Arc::new(CancelFlag::new());
        let flag_blocking = Arc::clone(&flag);
        let handle = tokio::task::spawn_blocking(move || {
            nemo_compute::mcp::dispatch_compute_tool(tool_name, params, &flag_blocking)
        });
        let result = tokio::time::timeout(Duration::from_millis(timeout.timeout_ms), handle)
            .await
            .map_err(|_elapsed| {
                flag.cancel();
                GateError::Compute(format!(
                    "[E_COMPUTE_TIMEOUT] {tool_name} excedio timeout_ms={}",
                    timeout.timeout_ms
                ))
            })?
            .map_err(|e| GateError::Compute(format!("{tool_name} tarea fallo: {e}")))?;
        result.map_err(compute_err_to_gate)
    }

    async fn tool_compute_exact(&self, params: Value) -> Result<Value, GateError> {
        self.run_compute_tool("compute_exact", params).await
    }

    async fn tool_compute_binary(&self, params: Value) -> Result<Value, GateError> {
        self.run_compute_tool("compute_binary", params).await
    }

    async fn tool_compute_math(&self, params: Value) -> Result<Value, GateError> {
        self.run_compute_tool("compute_math", params).await
    }

    async fn tool_compute_sim(&self, params: Value) -> Result<Value, GateError> {
        self.run_compute_tool("compute_sim", params).await
    }

    fn tool_host_status(&self) -> Result<Value, GateError> {
        host_status::handle_host_status()
    }

    async fn tool_host_cmd(&self, params: Value) -> Result<Value, GateError> {
        host_cmd::handle_host_cmd(self, params).await
    }

    async fn tool_meta_graph(&self, params: Value) -> Result<Value, GateError> {
        meta_graph::handle_meta_graph(params).await
    }

    async fn tool_wa_dispatch(&self, params: Value) -> Result<Value, GateError> {
        wa_dispatch::handle_wa_dispatch(params).await
    }

    async fn tool_cli_ctl(&self, params: Value) -> Result<Value, GateError> {
        cli_ctl::handle_cli_ctl(self, params).await
    }
}

/// Mapea un `ComputeError` a `GateError::Compute` preservando el codigo maquina `E_COMPUTE_*`.
fn compute_err_to_gate(e: ComputeError) -> GateError {
    GateError::Compute(format!("[{}] {}", e.code(), e))
}
