#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Parametros y esquemas de las tools MCP de nemo-gate.
//! Cada struct tiene todos sus campos obligatorios (`required`).

use nemo_core::error::GateError;
use nemo_core::types::Verdict;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 1. repo_status: estado bruto de un repositorio.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct RepoStatusParams {
    pub repo: String,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct RepoStatusResult {
    pub repo: String,
    pub allowed: bool,
    pub auto_merge: bool,
    pub branch: Option<String>,
    pub clean: bool,
}

/// 2. lock_scope: bloquea el alcance de un cambio.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct LockScopeParams {
    pub repo: String,
    pub scope: String,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct LockScopeResult {
    pub repo: String,
    pub scope: String,
    pub locked: bool,
    pub gate_mask: u8,
}

/// 3. run_gates: ejecuta todas las puertas de un PR.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct RunGatesParams {
    pub repo: String,
    pub pr: u64,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct RunGatesResult {
    pub repo: String,
    pub pr: u64,
    pub policy_ok: bool,
    pub human_gate_required: bool,
    pub domain_mix_violation: bool,
    pub ci_green: bool,
    pub gate_mask: u8,
}

/// 4. audit_snapshot: instantanea de auditoria.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct AuditSnapshotParams {
    pub repo: String,
    pub pr: Option<u64>,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct AuditSnapshotResult {
    pub snapshot: serde_json::Value,
}

/// 5. diff_symbol: analiza un simbolo en el diff.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct DiffSymbolParams {
    pub repo: String,
    pub symbol: String,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct DiffSymbolResult {
    pub repo: String,
    pub symbol: String,
    pub found: bool,
    pub files: Vec<String>,
}

/// 6. submit_verdict: envia un veredicto de revision.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct SubmitVerdictParams {
    pub repo: String,
    pub pr: u64,
    pub verdict: String,
    #[serde(default)]
    pub body: String,
    /// SHA esperado de la cabeza del PR para evitar races de escritura.
    #[serde(default)]
    pub expected_head_sha: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct SubmitVerdictResult {
    pub repo: String,
    pub pr: u64,
    pub posted: bool,
    pub review_id: Option<u64>,
    pub event: String,
}

/// 7. merge_pr: ejecuta PUT /merge (squash).
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct MergePrParams {
    pub repo: String,
    pub pr: u64,
    pub expected_head_sha: String,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct MergePrResult {
    pub repo: String,
    pub pr: u64,
    pub merge_sha: String,
    pub method: String,
}

/// 8. repo_tree: lista el arbol de archivos de un repositorio local.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct RepoTreeParams {
    pub repo: String,
    #[serde(default)]
    pub subpath: String,
    #[serde(default)]
    pub max_depth: u32,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct RepoTreeResult {
    pub repo: String,
    pub entries: Vec<String>,
}

/// 9. file_read: lee un rango de lineas de un archivo local del repositorio.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct FileReadParams {
    pub repo: String,
    pub path: String,
    #[serde(default)]
    pub start_line: u64,
    #[serde(default)]
    pub end_line: u64,
    #[serde(default)]
    pub as_base64: bool,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct FileReadResult {
    pub path: String,
    pub total_lines: u64,
    pub lines: Vec<(u64, String)>,
}

/// 10. repos_list: lista repos locales y remotos.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ReposListParams {
    pub include_remote: bool,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct ReposListEntry {
    pub name: String,
    pub branch: Option<String>,
    pub dirty: bool,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct ReposListResult {
    pub repos: Vec<ReposListEntry>,
}

/// 11. repo_search: busca texto en archivos de un repositorio local.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct RepoSearchParams {
    pub repo: String,
    pub query: String,
    #[serde(default)]
    pub max_hits: usize,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct RepoSearchHit {
    pub f: String,
    pub ln: u64,
    pub txt: String,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct RepoSearchResult {
    pub hits: Vec<RepoSearchHit>,
}

/// 12. repo_sync_diff: contrasta estado local con head remoto de GitHub.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct RepoSyncDiffParams {
    pub repo: String,
    #[serde(default)]
    pub branch: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct RepoSyncDiffResult {
    pub repo: String,
    pub branch: String,
    pub local_sha: String,
    pub remote_sha: String,
    pub sha_match: bool,
    pub ahead: u64,
    pub behind: u64,
    pub dirty_files: Vec<String>,
    pub diff_stat: String,
    pub in_sync: bool,
}

/// 13. read_ai_map: lee el fichero .nemo/MAP.sil de un repositorio local.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ReadAiMapParams {
    pub repo: String,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct ReadAiMapResult {
    pub repo: String,
    pub path: String,
    pub bytes: u64,
    pub content: String,
}

/// 14. run_local_gate: ejecuta una puerta local cerrada (cargo check/clippy/test/build)
///     sobre la copia de trabajo de un repositorio permitido.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct RunLocalGateParams {
    pub repo: String,
    pub gate: String,
    #[serde(default)]
    pub target_node: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct RunLocalGateResult {
    pub repo: String,
    pub gate: String,
    pub ok: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

/// 15. dispatch_opencode: ejecuta una tarea de OpenCode en un repositorio local.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct DispatchOpencodeParams {
    pub repo: String,
    pub task_prompt: String,
    #[serde(default)]
    pub allowed_files: Vec<String>,
    #[serde(default)]
    pub timeout_secs: u64,
    #[serde(default)]
    pub async_mode: bool,
    /// Si es true y el gate falla (o toca un forbidden_path), se revierte el working tree.
    #[serde(default)]
    pub auto_rollback: bool,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub post_gate: Option<String>,
    #[serde(default)]
    pub resume_job_id: Option<String>,
    #[serde(default)]
    pub use_worktree: bool,
    #[serde(default)]
    pub target_node: Option<String>,
}

/// 15b. dispatch_agy: ejecuta una tarea de Antigravity CLI (`agy`) en un repositorio local.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct DispatchAgyParams {
    pub repo: String,
    pub task_prompt: String,
    #[serde(default)]
    pub allowed_files: Vec<String>,
    #[serde(default)]
    pub timeout_secs: u64,
    #[serde(default)]
    pub async_mode: bool,
    /// Si es true y el gate falla (o toca un forbidden_path), se revierte el working tree.
    #[serde(default)]
    pub auto_rollback: bool,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub effort: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct DispatchOpencodeResult {
    pub repo: String,
    pub ok: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    /// Timeout efectivo usado (segundos), util para diagnósticos de timeout.
    #[serde(default)]
    pub effective_timeout_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files_touched: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_err_line: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_sil: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_stat: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_patch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_gate_ok: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct OpencodeJobStatusParams {
    pub job_id: String,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct OpencodeJobStatusResult {
    pub job_id: String,
    pub repo: String,
    pub status: String,
    pub ok: Option<bool>,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    /// Timeout efectivo usado (segundos).
    #[serde(default)]
    pub effective_timeout_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files_touched: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_err_line: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_sil: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_stat: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_patch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_gate_ok: Option<bool>,
}

/// Parametros de `opencode_job_cancel`: cancela un trabajo asincrono de opencode.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct OpencodeJobCancelParams {
    pub job_id: String,
}

/// Resultado de `opencode_job_cancel`.
#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct OpencodeJobCancelResult {
    pub job_id: String,
    pub cancelled: bool,
    pub status: String,
}

/// Params de `create_repo`: crea un repositorio local y opcionalmente remoto.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct CreateRepoParams {
    pub name: String,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub create_remote: bool,
    #[serde(default = "default_true")]
    pub private: bool,
    pub description: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct CreateRepoResult {
    pub repo: String,
    pub local_path: String,
    pub remote_created: bool,
    pub clone_url: Option<String>,
}

/// Params de `file_write`: escribe un archivo en un repositorio permitido.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct FileWriteParams {
    pub repo: String,
    pub path: String,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub content_base64: Option<String>,
    #[serde(default)]
    pub expected_hash: Option<String>,
    #[serde(default)]
    pub commit_message: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct FileWriteResult {
    pub repo: String,
    pub path: String,
    pub committed: bool,
    pub hash_fnv1a64: String,
    pub bytes: usize,
}

/// Params de `ctx_resume`: lee `.nemo/STATE.sil` y devuelve su hash FNV-1a (CAS).
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct CtxResumeParams {
    pub repo: String,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct CtxResumeResult {
    pub repo: String,
    pub exists: bool,
    pub state_hash: String,
    pub summary_3lines: String,
    pub content: String,
}

/// Params de `ctx_checkpoint`: actualiza `.nemo/STATE.sil` con CAS FNV-1a.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct CtxCheckpointParams {
    pub repo: String,
    /// Hash FNV-1a 64-bit hexadecimal esperado (vacio solo si STATE.sil no existe).
    pub expected_hash: String,
    pub content: String,
}

#[derive(Debug, Clone, serde::Serialize, JsonSchema)]
pub struct CtxCheckpointResult {
    pub repo: String,
    pub prev_hash: String,
    pub new_hash: String,
    pub bytes: usize,
}

fn default_true() -> bool {
    true
}

/// Registro de esquemas JSON de las tools MCP (autogenerado por schemars).
#[derive(Debug, Clone, Serialize)]
pub struct ToolSchema {
    pub name: &'static str,
    pub description: &'static str,
    #[serde(rename = "inputSchema")]
    pub input_schema: serde_json::Value,
}

fn schema_to_value<T: JsonSchema>() -> Result<Value, GateError> {
    let schema = schemars::schema_for!(T);
    serde_json::to_value(&schema).map_err(|error| {
        GateError::GithubApi(format!("no se pudo serializar el esquema: {error}"))
    })
}

pub fn all_tool_schemas() -> Result<Vec<ToolSchema>, GateError> {
    Ok(vec![
        ToolSchema {
            name: "repo_status",
            description: "Consulta el estado de politica de un repositorio",
            input_schema: schema_to_value::<RepoStatusParams>()?,
        },
        ToolSchema {
            name: "lock_scope",
            description: "Bloquea y valida el alcance de un cambio",
            input_schema: schema_to_value::<LockScopeParams>()?,
        },
        ToolSchema {
            name: "run_gates",
            description: "Ejecuta todas las puertas de un pull request",
            input_schema: schema_to_value::<RunGatesParams>()?,
        },
        ToolSchema {
            name: "audit_snapshot",
            description: "Genera una instantanea de auditoria de un repositorio/PR",
            input_schema: schema_to_value::<AuditSnapshotParams>()?,
        },
        ToolSchema {
            name: "diff_symbol",
            description: "Busca un simbolo dentro del diff de un repositorio",
            input_schema: schema_to_value::<DiffSymbolParams>()?,
        },
        ToolSchema {
            name: "submit_verdict",
            description: "Envia un veredicto de revision a un pull request",
            input_schema: schema_to_value::<SubmitVerdictParams>()?,
        },
        ToolSchema {
            name: "merge_pr",
            description: "Ejecuta merge (squash) de un pull request tras verificar el SHA",
            input_schema: schema_to_value::<MergePrParams>()?,
        },
        ToolSchema {
            name: "repo_tree",
            description: "Lista el arbol de archivos de un repositorio local",
            input_schema: schema_to_value::<RepoTreeParams>()?,
        },
        ToolSchema {
            name: "file_read",
            description: "Lee un rango de lineas de un archivo local del repositorio",
            input_schema: schema_to_value::<FileReadParams>()?,
        },
        ToolSchema {
            name: "repos_list",
            description: "Lista repos locales y remotos",
            input_schema: schema_to_value::<ReposListParams>()?,
        },
        ToolSchema {
            name: "repo_search",
            description: "Busca texto en archivos de un repositorio local",
            input_schema: schema_to_value::<RepoSearchParams>()?,
        },
        ToolSchema {
            name: "repo_sync_diff",
            description: "Contrasta estado local con head remoto de GitHub",
            input_schema: schema_to_value::<RepoSyncDiffParams>()?,
        },
        ToolSchema {
            name: "read_ai_map",
            description: "Lee el fichero .nemo/MAP.sil de un repositorio local",
            input_schema: schema_to_value::<ReadAiMapParams>()?,
        },
        ToolSchema {
            name: "run_local_gate",
            description: "Ejecuta una puerta local cerrada (cargo check/clippy/test/build_silicon) en un repositorio local",
            input_schema: schema_to_value::<RunLocalGateParams>()?,
        },
        ToolSchema {
            name: "dispatch_opencode",
            description: "Ejecuta una tarea de OpenCode en un repositorio local con alcance auditado",
            input_schema: schema_to_value::<DispatchOpencodeParams>()?,
        },
        ToolSchema {
            name: "dispatch_agy",
            description: "Ejecuta una tarea de Antigravity CLI (agy) en un repositorio local con alcance auditado en bwrap",
            input_schema: schema_to_value::<DispatchAgyParams>()?,
        },
        ToolSchema {
            name: "opencode_job_status",
            description: "Consulta el estado y salida de un trabajo asincrono de dispatch_opencode",
            input_schema: schema_to_value::<OpencodeJobStatusParams>()?,
        },
        ToolSchema {
            name: "opencode_job_cancel",
            description: "Cancela un trabajo asincrono de opencode (SIGTERM luego SIGKILL) y libera el lock del repo",
            input_schema: schema_to_value::<OpencodeJobCancelParams>()?,
        },
        ToolSchema {
            name: "create_repo",
            description: "Crea un repositorio local (y opcionalmente remoto en GitHub) y lo registra en policy.yaml",
            input_schema: schema_to_value::<CreateRepoParams>()?,
        },
        ToolSchema {
            name: "file_write",
            description: "Escribe un archivo dentro de un repositorio permitido, opcionalmente con commit",
            input_schema: schema_to_value::<FileWriteParams>()?,
        },
        ToolSchema {
            name: "ctx_resume",
            description: "Lee .nemo/STATE.sil y devuelve su hash FNV-1a CAS y resumen de 3 lineas",
            input_schema: schema_to_value::<CtxResumeParams>()?,
        },
        ToolSchema {
            name: "ctx_checkpoint",
            description: "Actualiza .nemo/STATE.sil de forma atomica verificando expected_hash FNV-1a CAS",
            input_schema: schema_to_value::<CtxCheckpointParams>()?,
        },
    ])
}

pub fn parse_verdict(value: &str) -> Result<Verdict, nemo_core::error::GateError> {
    match value {
        "approve" => Ok(Verdict::Approve),
        "request_changes" => Ok(Verdict::RequestChanges),
        "merge" => Ok(Verdict::Merge),
        other => Err(nemo_core::error::GateError::PolicyDenied(format!(
            "veredicto invalido: {other} (use approve, request_changes o merge)"
        ))),
    }
}
