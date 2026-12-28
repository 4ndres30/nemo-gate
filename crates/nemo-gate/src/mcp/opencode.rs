#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Orquestador de trabajos `dispatch_opencode` / `dispatch_agy` (sincrono y asincrono),
//! cancelacion por PGID, LRU de trabajos activos y auditoria delta FNV-1a con rollback.

use super::sandbox::{
    build_agy_command, build_opencode_command, run_child_bounded, send_pgid_signal,
    validate_agy_effort, validate_agy_model, SIGKILL, SIGTERM,
};
use super::{from_value, normalize_slug, to_value, AppState, RunningJobHandle};
use crate::mcp_tools::{
    DispatchAgyParams, DispatchOpencodeParams, DispatchOpencodeResult, OpencodeJobCancelParams,
    OpencodeJobCancelResult, OpencodeJobStatusParams, OpencodeJobStatusResult,
};
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use nemo_core::audit::{AuditInput, AuditLogger};
use nemo_core::error::GateError;
use nemo_core::git_cli;
use nemo_core::policy::Policy;
use nemo_core::types::RepoSlug;
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{oneshot, Mutex, OwnedMutexGuard, OwnedSemaphorePermit};
use tokio::time::sleep;

/// Secuencia global para generar `job_id` unicos de trabajos opencode asincronos.
static JOB_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Numero maximo de trabajos opencode retenidos en memoria (LOGS_LRU50).
const MAX_JOBS: usize = 50;

/// Tamano maximo de stdout/stderr retenido por trabajo opencode (64 KiB).
const OPENCODE_MAX_TAIL_BYTES: usize = 64 * 1024;

/// Guardia RAII que garantiza la liberacion de lock de repo, mapa de activos,
/// mapa de hijos, directorio efimero `$HOME`, cache de indice y semaforo global.
struct ActiveJobGuard {
    slug_key: String,
    job_id: String,
    active_map: Arc<DashMap<String, String>>,
    children_map: Arc<DashMap<String, Arc<Mutex<Option<RunningJobHandle>>>>>,
    index_cache: Arc<DashMap<String, super::CachedIndex>>,
    ephemeral_home: Option<PathBuf>,
    _repo_guard: OwnedMutexGuard<()>,
    _sem_permit: OwnedSemaphorePermit,
}

impl Drop for ActiveJobGuard {
    fn drop(&mut self) {
        if let Some(current) = self.active_map.get(&self.slug_key) {
            if current.value() == &self.job_id {
                drop(current);
                self.active_map.remove(&self.slug_key);
            }
        }
        self.children_map.remove(&self.job_id);
        self.index_cache.remove(&self.slug_key);
        if let Some(ref dir) = self.ephemeral_home {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

/// Motor de agente a despachar dentro de `bwrap`.
enum AgentBackend {
    Opencode,
    Agy {
        model: Option<String>,
        effort: Option<String>,
    },
}

/// Resultado de auditoria delta tras ejecutar OpenCode / Agy.
struct DeltaAuditOutcome {
    files_touched: Vec<String>,
    violation: Option<GateError>,
    rolled_back: bool,
}

/// Registra un rollback delta en el WAL append-only `audit.jsonl` (0600, rotado 10 MiB).
fn append_rollback_audit(
    job_id: Option<&str>,
    repo_root: &str,
    ok: bool,
    files_touched: &[String],
    touched_forbidden: &[String],
) {
    let Some(logger) = AuditLogger::default_host_logger() else {
        return;
    };
    let rec = AuditInput {
        actor: "nemo-gate".to_string(),
        layer: 3,
        tool: "opencode_delta_rollback".to_string(),
        action: if touched_forbidden.is_empty() {
            "delta_rollback".to_string()
        } else {
            "forbidden_path_rollback".to_string()
        },
        scope: format!("{}:{}", repo_root, job_id.unwrap_or("sync")),
        keys_affected: files_touched.to_vec(),
        decision: if ok { "allow".to_string() } else { "rollback".to_string() },
        deny_reason: if touched_forbidden.is_empty() {
            None
        } else {
            Some(format!("forbidden={}", touched_forbidden.join(",")))
        },
        exit_code: None,
        duration_ms: 0,
    };
    let _ = logger.append(rec);
}

/// Extrae la primera linea relevante de error en stdout/stderr (capada a 160 chars).
fn extract_first_err_line(stdout: &str, stderr: &str) -> Option<String> {
    for src in [stderr, stdout] {
        for line in src.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.contains("error[")
                || trimmed.starts_with("error:")
                || trimmed.contains("FAILED")
                || trimmed.contains("E_")
            {
                let clipped: String = trimmed.chars().take(160).collect();
                return Some(clipped);
            }
        }
    }
    None
}

/// Formatea la linea compacta `sil/1` para telemetria M2M.
fn format_wire_sil(
    repo: &str,
    ok: bool,
    exit_code: Option<i32>,
    files: &[String],
    first_err: Option<&str>,
) -> String {
    let ec = exit_code.map_or_else(|| "none".to_string(), |c| c.to_string());
    let err = first_err.unwrap_or("none").replace('|', "/");
    format!(
        "@op=oc|repo={repo}|ok={ok}|ec={ec}|files={}|err={err}",
        files.len()
    )
}

impl AppState {
    pub(super) async fn tool_dispatch_opencode(&self, params: Value) -> Result<Value, GateError> {
        let p: DispatchOpencodeParams = from_value(params).map_err(|error| {
            GateError::InvalidParams(format!("parametros dispatch_opencode invalidos: {error}"))
        })?;
        self.dispatch_agent_inner(p, AgentBackend::Opencode).await
    }

    pub(super) async fn tool_dispatch_agy(&self, params: Value) -> Result<Value, GateError> {
        let p: DispatchAgyParams = from_value(params).map_err(|error| {
            GateError::InvalidParams(format!("parametros dispatch_agy invalidos: {error}"))
        })?;
        let model = match p.model.as_deref() {
            Some(m) => Some(validate_agy_model(m)?),
            None => None,
        };
        let effort = match p.effort.as_deref() {
            Some(e) => Some(validate_agy_effort(e)?),
            None => None,
        };
        let base = DispatchOpencodeParams {
            repo: p.repo,
            task_prompt: p.task_prompt,
            allowed_files: p.allowed_files,
            timeout_secs: p.timeout_secs,
            async_mode: p.async_mode,
            auto_rollback: p.auto_rollback,
        };
        self.dispatch_agent_inner(base, AgentBackend::Agy { model, effort })
            .await
    }

    async fn dispatch_agent_inner(
        &self,
        p: DispatchOpencodeParams,
        backend: AgentBackend,
    ) -> Result<Value, GateError> {
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str)
            .map_err(|error| GateError::PolicyDenied(format!("repo invalido: {error}")))?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        policy.check_writable(&slug)?;
        let repo_root = policy
            .local_path(&slug)
            .ok_or_else(|| {
                GateError::PolicyDenied(format!("repo sin local_path: {}", slug.as_str()))
            })?;

        let extra_allowed = policy
            .allowed_repos
            .get(slug.as_str())
            .map(|rp| rp.allowed_env.clone())
            .unwrap_or_default();

        for path in &p.allowed_files {
            if Path::new(path)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(GateError::GateScopeDeny(format!(
                    "archivo no permitido (escape con ..): {path}"
                )));
            }
            if policy.forbidden.is_match(path) {
                return Err(GateError::GateSecBlock(format!("archivo prohibido: {path}")));
            }
        }

        const TIMEOUT_MIN_SECS: u64 = 5;
        const TIMEOUT_MAX_SECS: u64 = 300;
        const TIMEOUT_DEFAULT_SECS: u64 = 180;

        let timeout_secs = if p.timeout_secs == 0 {
            TIMEOUT_DEFAULT_SECS
        } else {
            p.timeout_secs.clamp(TIMEOUT_MIN_SECS, TIMEOUT_MAX_SECS)
        };

        let state_header = Self::read_state_header(Path::new(repo_root));
        let mut full_prompt = String::new();
        if let Some(hdr) = state_header {
            full_prompt.push_str(&hdr);
            full_prompt.push_str("\n\n");
        }
        if !p.allowed_files.is_empty() {
            full_prompt.push_str(&format!(
                "ALCANCE ESTRICTO: solo puedes modificar estos archivos: {}.\n\n",
                p.allowed_files.join(", ")
            ));
        }
        full_prompt.push_str(&p.task_prompt);

        let (job_prefix, backend_name) = match &backend {
            AgentBackend::Opencode => ("oc", "opencode"),
            AgentBackend::Agy { .. } => ("agy", "agy"),
        };
        let slug_key = slug.as_str().to_string();
        let job_id = format!(
            "{}-{}-{}",
            job_prefix,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0),
            JOB_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );

        let sem_permit = self
            .opencode_sem
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                GateError::ConcurrencyCap(
                    "limite global de concurrencia opencode alcanzado (max=2)".to_string(),
                )
            })?;

        match self.opencode_active.entry(slug_key.clone()) {
            Entry::Occupied(existing) => {
                return Err(GateError::RepoLocked(format!(
                    "repositorio bloqueado por el trabajo activo {}",
                    existing.get()
                )));
            }
            Entry::Vacant(slot) => {
                slot.insert(job_id.clone());
            }
        }

        let repo_lock = self.repo_lock(slug.as_str());
        let repo_guard = match repo_lock.try_lock_owned() {
            Ok(g) => g,
            Err(_) => {
                self.opencode_active.remove(&slug_key);
                return Err(GateError::RepoLocked(
                    "repositorio bloqueado por otro trabajo".to_string(),
                ));
            }
        };

        let ephemeral_home = PathBuf::from("/tmp/nemo-gate-jobs").join(&job_id);
        let _ = fs::create_dir_all(&ephemeral_home);

        let guard = ActiveJobGuard {
            slug_key: slug_key.clone(),
            job_id: job_id.clone(),
            active_map: Arc::clone(&self.opencode_active),
            children_map: Arc::clone(&self.opencode_children),
            index_cache: Arc::clone(&self.index_cache),
            ephemeral_home: Some(ephemeral_home.clone()),
            _repo_guard: repo_guard,
            _sem_permit: sem_permit,
        };

        let base_head = git_cli::git_rev_parse_head(Path::new(repo_root)).unwrap_or_default();
        let pre_snapshot = Self::snapshot_dirty_hashes(repo_root)?;

        let mut cmd = match &backend {
            AgentBackend::Opencode => build_opencode_command(
                Path::new(repo_root),
                &ephemeral_home,
                &full_prompt,
                &extra_allowed,
            )?,
            AgentBackend::Agy { model, effort } => build_agy_command(
                Path::new(repo_root),
                &ephemeral_home,
                &full_prompt,
                &extra_allowed,
                timeout_secs,
                model.as_deref(),
                effort.as_deref(),
            )?,
        };
        let child = cmd.kill_on_drop(true).spawn().map_err(|error| {
            GateError::OcBootMiss(format!("no se pudo iniciar {backend_name} en bwrap: {error}"))
        })?;
        let pgid = child.id().and_then(|pid| i32::try_from(pid).ok()).unwrap_or(0);
        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        let handle_slot = Arc::new(Mutex::new(Some(RunningJobHandle {
            pgid,
            cancel_tx: Some(cancel_tx),
        })));
        self.opencode_children.insert(job_id.clone(), handle_slot);

        if p.async_mode {
            self.enqueue_opencode_job(job_id.clone()).await;
            self.opencode_jobs.insert(
                job_id.clone(),
                OpencodeJobStatusResult {
                    job_id: job_id.clone(),
                    repo: p.repo.clone(),
                    status: "running".to_string(),
                    ok: None,
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    truncated: false,
                    effective_timeout_secs: timeout_secs,
                    error: None,
                    files_touched: Vec::new(),
                    first_err_line: None,
                    wire_sil: None,
                },
            );

            let repo_root_bg = repo_root.to_string();
            let repo_slug_bg = p.repo.clone();
            let policy_bg = policy.clone();
            let allowed_bg = p.allowed_files.clone();
            let auto_rollback_bg = p.auto_rollback;
            let extra_allowed_bg = extra_allowed.clone();
            let jobs_bg = Arc::clone(&self.opencode_jobs);
            let job_id_bg = job_id.clone();
            let cancelled_bg = Arc::clone(&self.opencode_cancelled);

            tokio::spawn(async move {
                let _guard = guard;
                let run_res = run_child_bounded(
                    child,
                    timeout_secs,
                    OPENCODE_MAX_TAIL_BYTES,
                    &extra_allowed_bg,
                    cancel_rx,
                )
                .await;

                let (ok, exit_code, stdout, stderr, truncated, _effective) = match run_res {
                    Ok(r) => r,
                    Err(error) => {
                        cancelled_bg.remove(&job_id_bg);
                        let err_msg = error.to_string();
                        let wire = format_wire_sil(&repo_slug_bg, false, None, &[], Some(&err_msg));
                        jobs_bg.insert(
                            job_id_bg.clone(),
                            OpencodeJobStatusResult {
                                job_id: job_id_bg,
                                repo: repo_slug_bg,
                                status: "failed".to_string(),
                                ok: Some(false),
                                exit_code: None,
                                stdout: String::new(),
                                stderr: String::new(),
                                truncated: false,
                                effective_timeout_secs: timeout_secs,
                                error: Some(err_msg.clone()),
                                files_touched: Vec::new(),
                                first_err_line: Some(err_msg),
                                wire_sil: Some(wire),
                            },
                        );
                        return;
                    }
                };

                let was_cancelled = cancelled_bg.remove(&job_id_bg).is_some();
                let audit = Self::audit_and_delta_rollback(
                    &repo_root_bg,
                    &policy_bg,
                    &base_head,
                    &allowed_bg,
                    &pre_snapshot,
                    ok && !was_cancelled,
                    auto_rollback_bg,
                    Some(&job_id_bg),
                )
                .await;

                let final_ok = ok && !was_cancelled && audit.violation.is_none();
                let status = if was_cancelled {
                    "cancelled".to_string()
                } else if final_ok {
                    "done".to_string()
                } else {
                    "failed".to_string()
                };
                let first_err = audit
                    .violation
                    .as_ref()
                    .map(|e| e.to_string())
                    .or_else(|| extract_first_err_line(&stdout, &stderr));
                let error = if let Some(v) = audit.violation {
                    Some(v.to_string())
                } else if !ok && !was_cancelled {
                    Some(format!("{backend_name} run finalizo sin exito"))
                } else {
                    None
                };
                let wire = format_wire_sil(
                    &repo_slug_bg,
                    final_ok,
                    exit_code,
                    &audit.files_touched,
                    first_err.as_deref(),
                );

                jobs_bg.insert(
                    job_id_bg.clone(),
                    OpencodeJobStatusResult {
                        job_id: job_id_bg,
                        repo: repo_slug_bg,
                        status,
                        ok: Some(final_ok),
                        exit_code,
                        stdout,
                        stderr,
                        truncated,
                        effective_timeout_secs: timeout_secs,
                        error,
                        files_touched: audit.files_touched,
                        first_err_line: first_err,
                        wire_sil: Some(wire),
                    },
                );
            });

            return to_value(DispatchOpencodeResult {
                repo: p.repo,
                ok: true,
                exit_code: None,
                effective_timeout_secs: timeout_secs,
                stdout: String::new(),
                stderr: String::new(),
                truncated: false,
                job_id: Some(job_id),
                status: Some("running".to_string()),
                files_touched: Vec::new(),
                first_err_line: None,
                wire_sil: None,
            });
        }

        let _guard = guard;
        let (ok, exit_code, stdout, stderr, truncated, effective_timeout_secs) = run_child_bounded(
            child,
            timeout_secs,
            OPENCODE_MAX_TAIL_BYTES,
            &extra_allowed,
            cancel_rx,
        )
        .await?;

        let audit = Self::audit_and_delta_rollback(
            repo_root,
            &policy,
            &base_head,
            &p.allowed_files,
            &pre_snapshot,
            ok,
            p.auto_rollback,
            Some(&job_id),
        )
        .await;

        let final_ok = ok && audit.violation.is_none();
        let first_err = audit
            .violation
            .as_ref()
            .map(|e| e.to_string())
            .or_else(|| extract_first_err_line(&stdout, &stderr));
        let wire = format_wire_sil(
            &p.repo,
            final_ok,
            exit_code,
            &audit.files_touched,
            first_err.as_deref(),
        );

        let status_str = if final_ok {
            "done"
        } else if audit.rolled_back {
            "rolled_back"
        } else {
            "failed"
        };

        to_value(DispatchOpencodeResult {
            repo: p.repo,
            ok: final_ok,
            exit_code,
            effective_timeout_secs,
            stdout,
            stderr,
            truncated,
            job_id: None,
            status: Some(status_str.to_string()),
            files_touched: audit.files_touched,
            first_err_line: first_err,
            wire_sil: Some(wire),
        })
    }

    pub(super) async fn tool_opencode_job_cancel(&self, params: Value) -> Result<Value, GateError> {
        let p: OpencodeJobCancelParams = from_value(params).map_err(|error| {
            GateError::InvalidParams(format!("parametros opencode_job_cancel invalidos: {error}"))
        })?;
        let mut entry = match self.opencode_jobs.get_mut(&p.job_id) {
            Some(e) => e,
            None => {
                return Err(GateError::PolicyDenied(format!(
                    "job_id desconocido: {}",
                    p.job_id
                )));
            }
        };
        let already_terminal = matches!(
            entry.status.as_str(),
            "done" | "failed" | "cancelled" | "rolled_back"
        );
        if already_terminal {
            return to_value(OpencodeJobCancelResult {
                job_id: p.job_id.clone(),
                cancelled: entry.status == "cancelled",
                status: entry.status.clone(),
            });
        }
        let repo_slug = normalize_slug(&entry.repo);
        let handle_slot = self.opencode_children.get(&p.job_id).map(|r| Arc::clone(r.value()));
        if let Some(slot) = handle_slot {
            let mut guard = slot.lock().await;
            if let Some(handle) = guard.as_mut() {
                let pgid = handle.pgid;
                if let Some(tx) = handle.cancel_tx.take() {
                    let _ = tx.send(());
                }
                send_pgid_signal(pgid, SIGTERM);
                let job_id_cancel = p.job_id.clone();
                let cancelled_bg = Arc::clone(&self.opencode_cancelled);
                tokio::spawn(async move {
                    sleep(Duration::from_secs(5)).await;
                    send_pgid_signal(pgid, SIGKILL);
                    let _ = cancelled_bg.remove(&job_id_cancel);
                });
            }
        }
        self.opencode_cancelled.insert(p.job_id.clone(), ());
        entry.status = "cancelled".to_string();
        entry.ok = Some(false);
        entry.error = Some("trabajo cancelado por solicitud".to_string());
        drop(entry);
        self.opencode_active.remove(&repo_slug);
        to_value(OpencodeJobCancelResult {
            job_id: p.job_id,
            cancelled: true,
            status: "cancelled".to_string(),
        })
    }

    pub(super) async fn enqueue_opencode_job(&self, job_id: String) {
        let mut order = self.opencode_order.lock().await;
        order.push_back(job_id);
        let mut scanned = 0usize;
        while order.len() > MAX_JOBS && scanned < order.len() {
            if let Some(candidate) = order.pop_front() {
                let is_running = self
                    .opencode_jobs
                    .get(&candidate)
                    .map(|e| e.status == "running")
                    .unwrap_or(false);
                if is_running {
                    order.push_back(candidate);
                    scanned += 1;
                } else {
                    self.opencode_jobs.remove(&candidate);
                    self.opencode_children.remove(&candidate);
                    self.opencode_cancelled.remove(&candidate);
                }
            }
        }
    }

    pub(super) async fn tool_opencode_job_status(&self, params: Value) -> Result<Value, GateError> {
        let p: OpencodeJobStatusParams = from_value(params).map_err(|error| {
            GateError::InvalidParams(format!("parametros opencode_job_status invalidos: {error}"))
        })?;
        match self.opencode_jobs.get(&p.job_id) {
            Some(entry) => to_value(entry.value().clone()),
            None => Err(GateError::PolicyDenied(format!(
                "job_id desconocido: {}",
                p.job_id
            ))),
        }
    }

    fn snapshot_dirty_hashes(repo_root: &str) -> Result<HashMap<String, Option<u64>>, GateError> {
        let mut snapshot: HashMap<String, Option<u64>> = HashMap::new();
        let output = std::process::Command::new("git")
            .args(["status", "--porcelain", "-uall"])
            .current_dir(repo_root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map_err(|error| {
                GateError::GitExec(format!("no se pudo ejecutar git status: {error}"))
            })?;
        if !output.status.success() {
            return Ok(snapshot);
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let line = line.trim_end();
            if line.is_empty() {
                continue;
            }
            let mut ruta = line.get(3..).unwrap_or(line).trim();
            ruta = ruta.split(" -> ").last().unwrap_or(ruta).trim();
            ruta = ruta.strip_prefix("./").unwrap_or(ruta);
            let full_path = Path::new(repo_root).join(ruta);
            let hash = fs::read(&full_path).ok().map(|content| Self::fnv1a_64(&content));
            snapshot.insert(ruta.to_string(), hash);
        }
        Ok(snapshot)
    }

    #[allow(clippy::too_many_arguments)]
    async fn audit_and_delta_rollback(
        repo_root: &str,
        policy: &Policy,
        base_head: &str,
        allowed_files: &[String],
        pre_snapshot: &HashMap<String, Option<u64>>,
        ok: bool,
        auto_rollback: bool,
        job_id: Option<&str>,
    ) -> DeltaAuditOutcome {
        let mut files_touched: Vec<String> = Vec::new();
        let mut touched_untracked: Vec<String> = Vec::new();
        let mut touched_forbidden: Vec<String> = Vec::new();
        let mut violation: Option<GateError> = None;

        let current_head = git_cli::git_rev_parse_head(Path::new(repo_root)).unwrap_or_default();
        let head_changed =
            !base_head.is_empty() && !current_head.is_empty() && current_head != base_head;
        if head_changed {
            violation = Some(GateError::GateSecBlock(format!(
                "bypass detectado: HEAD cambio de {base_head} a {current_head}"
            )));
            let _ = tokio::process::Command::new("git")
                .args(["reset", "--mixed", base_head])
                .current_dir(repo_root)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
        }

        if let Ok(output) = tokio::process::Command::new("git")
            .args(["status", "--porcelain", "-uall"])
            .current_dir(repo_root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .await
        {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                for line in stdout.lines() {
                    let line = line.trim_end();
                    if line.is_empty() {
                        continue;
                    }
                    let is_untracked = line.starts_with("??");
                    let mut ruta = line.get(3..).unwrap_or(line).trim();
                    ruta = ruta.split(" -> ").last().unwrap_or(ruta).trim();
                    ruta = ruta.strip_prefix("./").unwrap_or(ruta);

                    let full_path = Path::new(repo_root).join(ruta);
                    let current_hash = fs::read(&full_path).ok().map(|c| Self::fnv1a_64(&c));
                    if let Some(pre_hash) = pre_snapshot.get(ruta) {
                        if pre_hash == &current_hash {
                            continue;
                        }
                    }

                    files_touched.push(ruta.to_string());
                    if is_untracked && !pre_snapshot.contains_key(ruta) {
                        touched_untracked.push(ruta.to_string());
                    }

                    if policy.forbidden.is_match(ruta) {
                        touched_forbidden.push(ruta.to_string());
                        if violation.is_none() {
                            violation = Some(GateError::GateSecBlock(format!(
                                "cambio en ruta prohibida: {ruta}"
                            )));
                        }
                    } else if !allowed_files.is_empty() {
                        let permitido = allowed_files
                            .iter()
                            .any(|f| f.strip_prefix("./").unwrap_or(f) == ruta);
                        if !permitido && violation.is_none() {
                            violation = Some(GateError::GateScopeDeny(format!(
                                "cambio fuera del alcance permitido: {ruta}"
                            )));
                        }
                    }
                }
            }
        }

        let must_rollback = head_changed
            || !touched_forbidden.is_empty()
            || violation.is_some()
            || (auto_rollback && !ok);

        if must_rollback && !files_touched.is_empty() {
            for ruta in &files_touched {
                if touched_untracked.contains(ruta) {
                    let _ = fs::remove_file(Path::new(repo_root).join(ruta));
                } else {
                    let _ = tokio::process::Command::new("git")
                        .args(["checkout", "--", ruta])
                        .current_dir(repo_root)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .await;
                }
            }
            append_rollback_audit(
                job_id,
                repo_root,
                ok,
                &files_touched,
                &touched_forbidden,
            );
        }

        DeltaAuditOutcome {
            files_touched,
            violation,
            rolled_back: must_rollback,
        }
    }
}
