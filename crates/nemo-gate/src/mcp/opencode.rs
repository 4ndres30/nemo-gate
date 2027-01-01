#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Orquestador de trabajos `dispatch_opencode` / `dispatch_agy` (sincrono y asincrono),
//! cancelacion por PGID, LRU de trabajos activos y semaforo unificado `heavy_proc_sem=2`.

use super::opencode_delta::{
    audit_and_delta_rollback, format_wire_sil, snapshot_dirty_hashes, summarize_run_outcome,
};
use super::opencode_v3::{
    build_resume_context, capture_redacted_diff, enrich_prompt, validate_role, WorktreeLease,
};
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
use nemo_core::error::GateError;
use nemo_core::git_cli;
use nemo_core::types::RepoSlug;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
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
/// mapa de hijos, directorio efimero `$HOME`, cache de indice y semaforo unificado.
struct ActiveJobGuard {
    slug_key: String,
    job_id: String,
    active_map: Arc<DashMap<String, String>>,
    children_map: Arc<DashMap<String, Arc<Mutex<Option<RunningJobHandle>>>>>,
    index_cache: Arc<DashMap<String, super::CachedIndex>>,
    ephemeral_home: Option<PathBuf>,
    _worktree: Option<WorktreeLease>,
    _repo_guard: Option<OwnedMutexGuard<()>>,
    _sem_permit: OwnedSemaphorePermit,
}

impl Drop for ActiveJobGuard {
    fn drop(&mut self) {
        if let Some(current) = self.active_map.get(&self.slug_key)
            && current.value() == &self.job_id
        {
            drop(current);
            self.active_map.remove(&self.slug_key);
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

impl AppState {
    pub(super) async fn tool_dispatch_opencode(&self, params: Value) -> Result<Value, GateError> {
        let p: DispatchOpencodeParams = from_value(params.clone()).map_err(|error| {
            GateError::InvalidParams(format!("parametros dispatch_opencode invalidos: {error}"))
        })?;
        let target = crate::peer::TargetNode::parse(p.target_node.as_deref())?;
        if let Some(remote_res) =
            crate::peer::maybe_forward_to_peer(target, "dispatch_opencode", &params).await?
        {
            return Ok(remote_res);
        }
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
            role: None,
            model: None,
            read_only: false,
            post_gate: None,
            resume_job_id: None,
            use_worktree: false,
            target_node: None,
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
        if !p.read_only {
            policy.check_writable(&slug)?;
        }
        let validated_role = match p.role.as_deref() {
            Some(r) if !r.trim().is_empty() => Some(validate_role(r)?),
            _ => None,
        };
        if let Some(m) = p.model.as_deref()
            && !m.trim().is_empty()
        {
            let _ = validate_agy_model(m)?;
        }
        let repo_root = policy
            .local_path(&slug)
            .ok_or_else(|| {
                GateError::PolicyDenied(format!("repo sin local_path: {}", slug.as_str()))
            })?;

        let extra_allowed = policy.allowed_env(&slug);

        let mut canonical_allowed = Vec::with_capacity(p.allowed_files.len());
        for path in &p.allowed_files {
            if Path::new(path)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(GateError::GateScopeDeny(format!(
                    "archivo no permitido (escape con ..): {path}"
                )));
            }
            let norm = policy.normalize_and_check_rel_path(path)?;
            if policy.forbidden.is_match(&norm) {
                return Err(GateError::GateSecBlock(format!("archivo prohibido: {norm}")));
            }
            canonical_allowed.push(norm);
        }
        let allowed_files = canonical_allowed;

        const TIMEOUT_MIN_SECS: u64 = 5;
        const TIMEOUT_MAX_SECS: u64 = 300;
        const TIMEOUT_DEFAULT_SECS: u64 = 180;

        let timeout_secs = if p.timeout_secs == 0 {
            TIMEOUT_DEFAULT_SECS
        } else {
            p.timeout_secs.clamp(TIMEOUT_MIN_SECS, TIMEOUT_MAX_SECS)
        };

        let resume_ctx = match p.resume_job_id.as_deref() {
            Some(rid) if !rid.trim().is_empty() => {
                Some(build_resume_context(&self.opencode_jobs, slug.as_str(), rid.trim())?)
            }
            _ => None,
        };
        let state_hdr = Self::read_state_header(Path::new(repo_root));
        let full_prompt = enrich_prompt(
            state_hdr.as_deref(),
            validated_role.as_deref(),
            p.read_only,
            &allowed_files,
            resume_ctx.as_deref(),
            &p.task_prompt,
        );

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
            .heavy_proc_sem
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                GateError::ConcurrencyCap(
                    "limite global de concurrencia alcanzado (heavy_proc_sem max=2)".to_string(),
                )
            })?;

        let (worktree_lease, repo_guard) = if p.use_worktree {
            let wt = WorktreeLease::create(Path::new(repo_root), &job_id)?;
            (Some(wt), None)
        } else {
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
            let rg = match repo_lock.try_lock_owned() {
                Ok(g) => g,
                Err(_) => {
                    self.opencode_active.remove(&slug_key);
                    return Err(GateError::RepoLocked(
                        "repositorio bloqueado por otro trabajo".to_string(),
                    ));
                }
            };
            (None, Some(rg))
        };

        let work_dir = worktree_lease
            .as_ref()
            .map(|wt| wt.path().to_string_lossy().into_owned())
            .unwrap_or_else(|| repo_root.to_string());

        let ephemeral_home = std::env::temp_dir().join("nemo-gate-jobs").join(&job_id);
        let _ = fs::create_dir_all(&ephemeral_home);

        let guard = ActiveJobGuard {
            slug_key: slug_key.clone(),
            job_id: job_id.clone(),
            active_map: Arc::clone(&self.opencode_active),
            children_map: Arc::clone(&self.opencode_children),
            index_cache: Arc::clone(&self.index_cache),
            ephemeral_home: Some(ephemeral_home.clone()),
            _worktree: worktree_lease,
            _repo_guard: repo_guard,
            _sem_permit: sem_permit,
        };

        let base_head = git_cli::git_rev_parse_head(Path::new(&work_dir)).unwrap_or_default();
        let pre_snapshot = snapshot_dirty_hashes(&work_dir)?;

        let mut cmd = match &backend {
            AgentBackend::Opencode => build_opencode_command(
                Path::new(&work_dir),
                &ephemeral_home,
                &full_prompt,
                &extra_allowed,
            )?,
            AgentBackend::Agy { model, effort } => build_agy_command(
                Path::new(&work_dir),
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
                    diff_stat: None,
                    diff_patch: None,
                    post_gate_ok: None,
                },
            );

            let repo_root_bg = work_dir.clone();
            let repo_slug_bg = p.repo.clone();
            let policy_bg = policy.clone();
            let allowed_bg = allowed_files.clone();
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
                                diff_stat: None,
                                diff_patch: None,
                                post_gate_ok: None,
                            },
                        );
                        return;
                    }
                };

                let was_cancelled = cancelled_bg.remove(&job_id_bg).is_some();
                let audit = audit_and_delta_rollback(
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
                let summary = summarize_run_outcome(
                    &repo_slug_bg,
                    backend_name,
                    ok,
                    was_cancelled,
                    exit_code,
                    &stdout,
                    &stderr,
                    &audit,
                );

                let (diff_stat, diff_patch) = if !audit.files_touched.is_empty() {
                    capture_redacted_diff(Path::new(&repo_root_bg))
                } else {
                    (None, None)
                };
                jobs_bg.insert(
                    job_id_bg.clone(),
                    OpencodeJobStatusResult {
                        job_id: job_id_bg,
                        repo: repo_slug_bg,
                        status: summary.status,
                        ok: Some(summary.final_ok),
                        exit_code,
                        stdout,
                        stderr,
                        truncated,
                        effective_timeout_secs: timeout_secs,
                        error: summary.error,
                        files_touched: audit.files_touched,
                        first_err_line: summary.first_err,
                        wire_sil: Some(summary.wire_sil),
                        diff_stat,
                        diff_patch,
                        post_gate_ok: None,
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
                diff_stat: None,
                diff_patch: None,
                post_gate_ok: None,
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

        let audit = audit_and_delta_rollback(
            &work_dir,
            &policy,
            &base_head,
            &p.allowed_files,
            &pre_snapshot,
            ok,
            p.auto_rollback || p.read_only,
            Some(&job_id),
        )
        .await;
        let mut summary = summarize_run_outcome(
            &p.repo,
            backend_name,
            ok,
            false,
            exit_code,
            &stdout,
            &stderr,
            &audit,
        );
        if p.read_only && !audit.files_touched.is_empty() {
            summary.final_ok = false;
            summary.status = "rolled_back".to_string();
        }
        let (diff_stat, diff_patch) = if !audit.files_touched.is_empty() && !p.read_only {
            capture_redacted_diff(Path::new(&work_dir))
        } else {
            (None, None)
        };
        drop(_guard);

        let post_gate_ok = if summary.final_ok
            && !p.use_worktree
            && let Some(ref gate_name) = p.post_gate
            && !gate_name.trim().is_empty()
        {
            let g_res = self
                .tool_run_local_gate(serde_json::json!({
                    "repo": p.repo,
                    "gate": gate_name.trim()
                }))
                .await;
            let g_ok = g_res
                .as_ref()
                .ok()
                .and_then(|v| v.get("ok"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !g_ok {
                summary.final_ok = false;
                summary.status = "failed".to_string();
            }
            Some(g_ok)
        } else {
            None
        };

        to_value(DispatchOpencodeResult {
            repo: p.repo,
            ok: summary.final_ok,
            exit_code,
            effective_timeout_secs,
            stdout,
            stderr,
            truncated,
            job_id: None,
            status: Some(summary.status),
            files_touched: audit.files_touched,
            first_err_line: summary.first_err,
            wire_sil: Some(summary.wire_sil),
            diff_stat,
            diff_patch,
            post_gate_ok,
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
        let handle_slot = self
            .opencode_children
            .get(&p.job_id)
            .map(|r| Arc::clone(r.value()));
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
}
