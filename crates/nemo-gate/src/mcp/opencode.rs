//! Ejecucion de puertas locales (`cargo`), despacho auditado de OpenCode
//! (sincrono y asincrono) y auditoria delta FNV-1a sobre cambios del working tree.

use super::{from_value, normalize_slug, to_value, truncate_tail_utf8, AppState};
use crate::mcp_tools::{
    DispatchOpencodeParams, DispatchOpencodeResult, OpencodeJobCancelParams,
    OpencodeJobCancelResult, OpencodeJobStatusParams, OpencodeJobStatusResult, RunLocalGateParams,
    RunLocalGateResult,
};
use nemo_core::error::GateError;
use nemo_core::git_cli;
use nemo_core::policy::Policy;
use nemo_core::types::RepoSlug;
use serde_json::Value;
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time::sleep;
use std::time::Duration;

/// Secuencia global para generar `job_id` unicos de trabajos opencode asincronos.
static JOB_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Numero maximo de trabajos opencode retenidos en memoria (LOGS_LRU50).
const MAX_JOBS: usize = 50;

/// Tamano maximo de stdout/stderr retenido por trabajo opencode (64 KiB).
const OPENCODE_MAX_TAIL_BYTES: usize = 64 * 1024;

/// Ruta del fichero JSONL de auditoria de rollback.
fn audit_log_path() -> PathBuf {
    let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
    let dir = PathBuf::from(&home).join(".local/share/nemo-gate");
    let _ = fs::create_dir_all(&dir);
    dir.join("audit.jsonl")
}

/// Anexa una linea JSONL al fichero de auditoria de rollback.
fn append_audit_line(record: &serde_json::Value) {
    let line = match serde_json::to_string(record) {
        Ok(l) => l,
        Err(_) => return,
    };
    let path = audit_log_path();
    let mut file = match fs::OpenOptions::new().create(true).append(true).open(&path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let _ = file.write_all(line.as_bytes());
    let _ = file.write_all(b"\n");
}

/// Comprueba si /usr/bin/bwrap existe en el host.
fn bwrap_available() -> bool {
    Path::new("/usr/bin/bwrap").exists()
}

/// Directorios de config/cache de opencode/cargo que existen y se montan en el sandbox.
fn config_bind_dirs() -> Vec<PathBuf> {
    let home = match env::var("HOME") {
        Ok(h) => h,
        Err(_) => return Vec::new(),
    };
    let home_path = PathBuf::from(&home);
    let candidates = [
        home_path.join(".config/opencode"),
        home_path.join(".local/share/opencode"),
        home_path.join(".local/state/opencode"),
        home_path.join(".cache"),
        home_path.join(".cargo"),
    ];
    candidates
        .into_iter()
        .filter(|d| d.is_dir())
        .collect()
}

/// Construye el `Command` para lanzar opencode, envuelto en bwrap cuando esta disponible.
///
/// Sandbox: `--ro-bind / /`, `--dev /dev`, `--proc /proc`, `--tmpfs /tmp`,
/// `--bind <repo> <repo>`, `--bind` a directorios de config/cache necesarios,
/// `--die-with-parent`, `--new-session` y `--tmpfs /etc/ta-suite`. No se heredan
/// variables de entorno sensibles.
fn build_opencode_command(repo_path: &Path, prompt: &str) -> Command {
    let mut cmd = if bwrap_available() {
        let mut b = Command::new("/usr/bin/bwrap");
        b.args([
            "--ro-bind", "/", "/",
            "--dev", "/dev",
            "--proc", "/proc",
            "--tmpfs", "/tmp",
            "--die-with-parent",
            "--new-session",
            "--tmpfs", "/etc/ta-suite",
        ]);
        let repo_str = repo_path.to_string_lossy();
        b.args(["--bind", repo_str.as_ref(), repo_str.as_ref()]);
        for d in config_bind_dirs() {
            let d_str = d.to_string_lossy();
            b.args(["--bind", d_str.as_ref(), d_str.as_ref()]);
        }
        b.env_remove("NEMO_GATE_TOKEN");
        b.env_remove("GITHUB_TOKEN");
        b.env_remove("GH_TOKEN");
        b.env_remove("GIT_TOKEN");
        b.env_remove("AWS_ACCESS_KEY_ID");
        b.env_remove("AWS_SECRET_ACCESS_KEY");
        b.args(["--", "opencode", "run", prompt]);
        b
    } else {
        let mut b = Command::new("opencode");
        b.args(["run", prompt]);
        b
    };
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

/// Valida un argv de gates.yaml: rechaza shells y `-c` para evitar ejecucion
/// de comando arbitrario a través de `sh -c`.
fn validate_argv(argv: &[String]) -> Result<(), GateError> {
    if argv.is_empty() {
        return Err(GateError::PolicyDenied(
            "comando vacio en gates.yaml".to_string(),
        ));
    }
    let cmd = Path::new(&argv[0])
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if matches!(cmd, "sh" | "bash" | "dash" | "zsh" | "ksh") {
        return Err(GateError::PolicyDenied(format!(
            "shell no permitida como comando: {cmd}"
        )));
    }
    if argv.iter().any(|a| a.as_str() == "-c") {
        return Err(GateError::PolicyDenied(
            "argumento -c prohibido (evita sh -c arbitrario)".to_string(),
        ));
    }
    Ok(())
}

/// Audita el working tree tras un job opencode y revierte si toco un
/// forbidden_path o si `auto_rollback` esta activo y el gate fallo.
/// Escribe una linea JSONL en el fichero de auditoria cuando se revierte.
async fn audit_and_rollback(
    repo_root: &str,
    policy: &Policy,
    base_head: &str,
    ok: bool,
    auto_rollback: bool,
    job_id: Option<&str>,
) -> Result<(), GateError> {
    let output = tokio::process::Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(repo_root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
        .map_err(|error| GateError::GitExec(format!("no se pudo ejecutar git status: {error}")))?;
    if !output.status.success() {
        return Ok(());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut touched_forbidden: Vec<String> = Vec::new();
    for line in stdout.lines() {
        let line = line.trim_end();
        if line.is_empty() {
            continue;
        }
        let mut ruta = line.get(3..).unwrap_or(line).trim();
        ruta = ruta.split(" -> ").last().unwrap_or(ruta).trim();
        ruta = ruta.strip_prefix("./").unwrap_or(ruta);
        if policy.forbidden.is_match(ruta) {
            touched_forbidden.push(ruta.to_string());
        }
    }
    let must_rollback = !touched_forbidden.is_empty() || (auto_rollback && !ok);
    if must_rollback {
        let _ = git_cli::git_reset_hard(Path::new(repo_root));
        let _ = git_cli::git_clean_fd(Path::new(repo_root));
        let record = serde_json::json!({
            "event": "opencode_rollback",
            "job_id": job_id,
            "repo": repo_root,
            "base_head": base_head,
            "rolled_back": true,
            "ok": ok,
            "auto_rollback": auto_rollback,
            "touched_forbidden": touched_forbidden,
        });
        append_audit_line(&record);
    }
    Ok(())
}

impl AppState {
    pub(super) async fn tool_run_local_gate(&self, params: Value) -> Result<Value, GateError> {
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

        let gate_commands = super::gates::load_gate_commands(Path::new(repo_root))?;
        let (cmd_binary, cmd_args): (String, Vec<String>) =
            if let Some(argv) = gate_commands.get(p.gate.as_str()) {
                validate_argv(argv)?;
                (argv[0].clone(), argv[1..].to_vec())
            } else {
                match p.gate.as_str() {
                    "check" => (
                        "cargo".to_string(),
                        vec!["check".to_string(), "--workspace".to_string(), "--all-targets".to_string()],
                    ),
                    "clippy" => (
                        "cargo".to_string(),
                        vec![
                            "clippy".to_string(),
                            "--workspace".to_string(),
                            "--all-targets".to_string(),
                            "--".to_string(),
                            "-D".to_string(),
                            "warnings".to_string(),
                        ],
                    ),
                    "test" => (
                        "cargo".to_string(),
                        vec!["test".to_string(), "--workspace".to_string()],
                    ),
                    "build_silicon" => {
                        ("cargo".to_string(), vec!["build".to_string(), "--release".to_string()])
                    }
                    other => {
                        return Err(GateError::PolicyDenied(format!(
                            "gate no permitida: {other} (use check, clippy, test o build_silicon, o definala en .nemo/gates.yaml)"
                        )))
                    }
                }
            };

        const TIMEOUT_SECS: u64 = 180;
        const MAX_TAIL_BYTES: usize = 16 * 1024;

        let repo_lock = self.repo_lock(slug.as_str());
        let _repo_guard = repo_lock.lock().await;

        let output = tokio::time::timeout(std::time::Duration::from_secs(TIMEOUT_SECS), async {
            tokio::process::Command::new(&cmd_binary)
                .args(&cmd_args)
                .current_dir(repo_root)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .output()
                .await
        })
        .await
        .map_err(|_| {
            GateError::PolicyDenied(format!(
                "{} {} excedio el timeout de {TIMEOUT_SECS} s",
                cmd_binary,
                cmd_args.join(" ")
            ))
        })?
        .map_err(|error| {
            GateError::GithubApi(format!(
                "no se pudo ejecutar {} {}: {error}",
                cmd_binary,
                cmd_args.join(" ")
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

    /// Ejecuta un proceso opencode ya spawnado con timeout, leyendo stdout y
    /// stderr por pipes separados para no perder salida parcial ante timeout.
    async fn run_opencode_child(
        mut child: tokio::process::Child,
        timeout_secs: u64,
        max_tail_bytes: usize,
    ) -> Result<(bool, Option<i32>, String, String, bool, u64), GateError> {
        let mut stdout = child.stdout.take().ok_or_else(|| {
            GateError::GithubApi("no se pudo obtener stdout de opencode".to_string())
        })?;
        let mut stderr = child.stderr.take().ok_or_else(|| {
            GateError::GithubApi("no se pudo obtener stderr de opencode".to_string())
        })?;

        let stdout_read = tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = stdout.read_to_end(&mut buf).await;
            buf
        });
        let stderr_read = tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = stderr.read_to_end(&mut buf).await;
            buf
        });

        let wait_result =
            tokio::time::timeout(std::time::Duration::from_secs(timeout_secs), child.wait()).await;

        match wait_result {
            Ok(Ok(status)) => {
                let stdout_buf = stdout_read.await.map_err(|error| {
                    GateError::GithubApi(format!("hilo de lectura stdout fallo: {error}"))
                })?;
                let stderr_buf = stderr_read.await.map_err(|error| {
                    GateError::GithubApi(format!("hilo de lectura stderr fallo: {error}"))
                })?;
                let stdout = truncate_tail_utf8(&stdout_buf, max_tail_bytes);
                let stderr = truncate_tail_utf8(&stderr_buf, max_tail_bytes);
                let truncated =
                    stdout_buf.len() > max_tail_bytes || stderr_buf.len() > max_tail_bytes;
                Ok((
                    status.success(),
                    status.code(),
                    stdout,
                    stderr,
                    truncated,
                    timeout_secs,
                ))
            }
            Ok(Err(error)) => Err(GateError::GithubApi(format!(
                "no se pudo esperar opencode: {error}"
            ))),
            Err(_timeout) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                let stdout_buf =
                    tokio::time::timeout(std::time::Duration::from_millis(200), stdout_read)
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                        .unwrap_or_default();
                let stderr_buf =
                    tokio::time::timeout(std::time::Duration::from_millis(200), stderr_read)
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                        .unwrap_or_default();
                let stdout = truncate_tail_utf8(&stdout_buf, max_tail_bytes);
                let stderr = truncate_tail_utf8(&stderr_buf, max_tail_bytes);
                let truncated =
                    stdout_buf.len() > max_tail_bytes || stderr_buf.len() > max_tail_bytes;
                Ok((false, None, stdout, stderr, truncated, timeout_secs))
            }
        }
    }

    pub(super) async fn tool_dispatch_opencode(&self, params: Value) -> Result<Value, GateError> {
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

        const TIMEOUT_MIN_SECS: u64 = 5;
        const TIMEOUT_MAX_SECS: u64 = 300;
        const TIMEOUT_DEFAULT_SECS: u64 = 180;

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

        let base_head = git_cli::git_rev_parse_head(Path::new(repo_root)).unwrap_or_default();

        if p.async_mode {
            let job_id = format!(
                "oc-{}-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or(0),
                JOB_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            );
            let slug_key = slug.as_str().to_string();

            // LOCK: rechazar si ya hay un trabajo mutante activo en este repo.
            if let Some(active) = self.opencode_active.get(&slug_key) {
                return Err(GateError::RepoLocked(format!(
                    "repositorio bloqueado por el trabajo activo {}",
                    active.value()
                )));
            }
            self.opencode_active.insert(slug_key.clone(), job_id.clone());

            // LOGS_LRU50: orden de insercion y eviccion FIFO al superar 50 trabajos.
            self.enqueue_opencode_job(job_id.clone()).await;

            let job_entry = OpencodeJobStatusResult {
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
            };
            self.opencode_jobs.insert(job_id.clone(), job_entry);

            let repo_root_bg = repo_root.to_string();
            let repo_slug_bg = p.repo.clone();
            let policy_bg = policy.clone();
            let allowed_bg = p.allowed_files.clone();
            let auto_rollback_bg = p.auto_rollback;
            let timeout_secs_bg = timeout_secs;
            let full_prompt_bg = full_prompt.clone();
            let jobs_bg = Arc::clone(&self.opencode_jobs);
            let job_id_bg = job_id.clone();
            let index_cache_bg = Arc::clone(&self.index_cache);
            let active_bg = Arc::clone(&self.opencode_active);
            let cancelled_bg = Arc::clone(&self.opencode_cancelled);
            let repo_lock_bg = self.repo_lock(slug.as_str());
            let pre_snapshot_bg = Self::snapshot_dirty_hashes(&repo_root_bg)?;

            // Spawn opencode envuelto en bwrap (si disponible) y guarda el hijo para CANCEL.
            let mut cmd = build_opencode_command(Path::new(&repo_root_bg), &full_prompt_bg);
            let child = cmd
                .kill_on_drop(true)
                .spawn()
                .map_err(|error| GateError::GithubApi(format!("no se pudo spawn opencode: {error}")))?;
            let child_slot = Arc::new(tokio::sync::Mutex::new(Some(child)));
            self.opencode_children.insert(job_id.clone(), child_slot.clone());

            tokio::spawn(async move {
                let _repo_guard = match repo_lock_bg.try_lock() {
                    Ok(g) => g,
                    Err(_) => {
                        active_bg.remove(&slug_key);
                        cancelled_bg.remove(&job_id_bg);
                        let _ = jobs_bg.insert(
                            job_id_bg.clone(),
                            OpencodeJobStatusResult {
                                job_id: job_id_bg.clone(),
                                repo: repo_slug_bg.clone(),
                                status: "failed".to_string(),
                                ok: Some(false),
                                exit_code: None,
                                stdout: String::new(),
                                stderr: String::new(),
                                truncated: false,
                                effective_timeout_secs: timeout_secs_bg,
                                error: Some("repositorio bloqueado por otro trabajo".to_string()),
                            },
                        );
                        index_cache_bg.remove(&slug_key);
                        return;
                    }
                };
                let child = match child_slot.lock().await.take() {
                    Some(c) => c,
                    None => {
                        active_bg.remove(&slug_key);
                        cancelled_bg.remove(&job_id_bg);
                        let _ = jobs_bg.insert(
                            job_id_bg.clone(),
                            OpencodeJobStatusResult {
                                job_id: job_id_bg.clone(),
                                repo: repo_slug_bg.clone(),
                                status: "failed".to_string(),
                                ok: Some(false),
                                exit_code: None,
                                stdout: String::new(),
                                stderr: String::new(),
                                truncated: false,
                                effective_timeout_secs: timeout_secs_bg,
                                error: Some(
                                    "proceso de opencode no disponible para el trabajo".to_string(),
                                ),
                            },
                        );
                        index_cache_bg.remove(&slug_key);
                        return;
                    }
                };
                let (ok, exit_code, stdout, stderr, truncated, _effective) =
                    match Self::run_opencode_child(child, timeout_secs_bg, OPENCODE_MAX_TAIL_BYTES)
                        .await
                    {
                        Ok(result) => result,
                        Err(error) => {
                            active_bg.remove(&slug_key);
                            cancelled_bg.remove(&job_id_bg);
                            let _ = jobs_bg.insert(
                                job_id_bg.clone(),
                                OpencodeJobStatusResult {
                                    job_id: job_id_bg.clone(),
                                    repo: repo_slug_bg.clone(),
                                    status: "failed".to_string(),
                                    ok: Some(false),
                                    exit_code: None,
                                    stdout: String::new(),
                                    stderr: String::new(),
                                    truncated: false,
                                    effective_timeout_secs: timeout_secs_bg,
                                    error: Some(error.to_string()),
                                },
                            );
                            index_cache_bg.remove(&slug_key);
                            return;
                        }
                    };
                let was_cancelled = cancelled_bg.remove(&job_id_bg).is_some();
                let status = if was_cancelled {
                    "cancelled".to_string()
                } else if ok {
                    "done".to_string()
                } else {
                    "failed".to_string()
                };
                let mut error: Option<String> = None;
                if ok && !was_cancelled {
                    if let Err(audit_error) = Self::audit_git_changes(
                        &repo_root_bg,
                        &policy_bg,
                        &allowed_bg,
                        &pre_snapshot_bg,
                    )
                    .await
                    {
                        error = Some(audit_error.to_string());
                    }
                } else if !ok {
                    error = Some("opencode run finalizo sin exito".to_string());
                }
                // AUDIT_ROLLBACK: revertir si toco un forbidden_path o
                // (auto_rollback y el gate fallo).
                let _ = audit_and_rollback(
                    &repo_root_bg,
                    &policy_bg,
                    &base_head,
                    ok,
                    auto_rollback_bg,
                    Some(&job_id_bg),
                )
                .await;
                active_bg.remove(&slug_key);
                jobs_bg.insert(
                    job_id_bg.clone(),
                    OpencodeJobStatusResult {
                        job_id: job_id_bg,
                        repo: repo_slug_bg,
                        status,
                        ok: Some(ok),
                        exit_code,
                        stdout,
                        stderr,
                        truncated,
                        effective_timeout_secs: timeout_secs_bg,
                        error,
                    },
                );
                index_cache_bg.remove(&slug_key);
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
            });
        }

        // Ejecucion sincronica con el mismo LOCK (no hay dos mutantes concurrentes).
        if let Some(active) = self.opencode_active.get(slug.as_str()) {
            return Err(GateError::RepoLocked(format!(
                "repositorio bloqueado por el trabajo activo {}",
                active.value()
            )));
        }
        self.opencode_active.insert(
            slug.as_str().to_string(),
            format!(
                "oc-sync-{}",
                JOB_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ),
        );
        let repo_lock = self.repo_lock(slug.as_str());
        let _repo_guard = match repo_lock.try_lock() {
            Ok(g) => g,
            Err(_) => {
                self.opencode_active.remove(slug.as_str());
                return Err(GateError::RepoLocked(
                    "repositorio bloqueado por otro trabajo".to_string(),
                ));
            }
        };

        let pre_snapshot = Self::snapshot_dirty_hashes(repo_root)?;
        let mut cmd = build_opencode_command(Path::new(repo_root), &full_prompt);
        let child = cmd
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| {
                self.opencode_active.remove(slug.as_str());
                GateError::GithubApi(format!("no se pudo spawn opencode: {error}"))
            })?;
        let result = Self::run_opencode_child(child, timeout_secs, OPENCODE_MAX_TAIL_BYTES).await;
        let (ok, exit_code, stdout, stderr, truncated, effective_timeout_secs) = match result {
            Ok(r) => r,
            Err(error) => {
                self.opencode_active.remove(slug.as_str());
                return Err(error);
            }
        };
        let mut gate_error: Option<GateError> = None;
        if ok {
            if let Err(audit_error) = Self::audit_git_changes(
                repo_root,
                &policy,
                &p.allowed_files,
                &pre_snapshot,
            )
            .await
            {
                gate_error = Some(audit_error);
            }
        } else {
            gate_error = Some(GateError::GithubApi(
                "opencode run finalizo sin exito".to_string(),
            ));
        }
        // AUDIT_ROLLBACK: revertir si toco un forbidden_path o
        // (auto_rollback y el gate fallo).
        let _ = audit_and_rollback(repo_root, &policy, &base_head, ok, p.auto_rollback, None).await;
        self.opencode_active.remove(slug.as_str());
        self.index_cache.remove(slug.as_str());
        if let Some(err) = gate_error {
            return Err(err);
        }

        to_value(DispatchOpencodeResult {
            repo: p.repo,
            ok,
            exit_code,
            effective_timeout_secs,
            stdout,
            stderr,
            truncated,
            job_id: None,
            status: Some(if ok { "done" } else { "failed" }.to_string()),
        })
    }

    /// Cancela un trabajo asincrono de opencode: envia SIGTERM y, tras un
    /// timeout corto, SIGKILL. Marca el estado `cancelled` y libera el lock
    /// del repositorio.
    pub(super) async fn tool_opencode_job_cancel(&self, params: Value) -> Result<Value, GateError> {
        let p: OpencodeJobCancelParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros opencode_job_cancel invalidos: {error}"))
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
            "done" | "failed" | "cancelled"
        );
        if already_terminal {
            return to_value(OpencodeJobCancelResult {
                job_id: p.job_id.clone(),
                cancelled: entry.status == "cancelled",
                status: entry.status.clone(),
            });
        }
        let repo = entry.repo.clone();
        // SIGTERM al proceso hijo (si todavia lo hay).
        if let Some(slot) = self.opencode_children.get(&p.job_id) {
            let mut guard = slot.lock().await;
            if let Some(child) = guard.as_mut() {
                let _ = child.start_kill();
            }
            // SIGKILL tras timeout corto si aun vive.
            let slot_cancel = slot.clone();
            let job_id_cancel = p.job_id.clone();
            let cancelled_bg = Arc::clone(&self.opencode_cancelled);
            tokio::spawn(async move {
                sleep(Duration::from_secs(5)).await;
                let mut guard = slot_cancel.lock().await;
                if let Some(mut child) = guard.take() {
                    let _ = child.kill().await;
                }
                let _ = cancelled_bg.remove(&job_id_cancel);
            });
        }
        self.opencode_cancelled.insert(p.job_id.clone(), ());
        entry.status = "cancelled".to_string();
        entry.ok = Some(false);
        entry.error = Some("trabajo cancelado por solicitud".to_string());
        self.opencode_active.remove(&repo);
        to_value(OpencodeJobCancelResult {
            job_id: p.job_id,
            cancelled: true,
            status: "cancelled".to_string(),
        })
    }

    /// Inserta un job_id en el orden FIFO y evicta los mas antiguos cuando se
    /// supera MAX_JOBS (LOGS_LRU50), eliminandolos tambien de los mapas de
    /// estado, hijos y cancelados.
    pub(super) async fn enqueue_opencode_job(&self, job_id: String) {
        let mut order = self.opencode_order.lock().await;
        order.push_back(job_id.clone());
        while order.len() > MAX_JOBS {
            if let Some(old) = order.pop_front() {
                self.opencode_jobs.remove(&old);
                self.opencode_children.remove(&old);
                self.opencode_cancelled.remove(&old);
            }
        }
    }

    pub(super) async fn tool_opencode_job_status(&self, params: Value) -> Result<Value, GateError> {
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

    /// Hash FNV-1a de 64 bits sobre `bytes`.
    fn fnv1a_64(bytes: &[u8]) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2323;
        for &byte in bytes {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash
    }

    /// Captura un instantaneo del working tree (`git status --porcelain -uall`):
    /// ruta relativa -> hash FNV-1a 64-bit del contenido en disco, o `None` si
    /// el archivo no existe o no se puede leer.
    fn snapshot_dirty_hashes(
        repo_root: &str,
    ) -> Result<HashMap<String, Option<u64>>, GateError> {
        let mut snapshot: HashMap<String, Option<u64>> = HashMap::new();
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

    /// Audita `git status --porcelain -uall` de `repo_root` pero solo
    /// inspecciona los archivos cuyo estado/hash cambiaron o aparecieron
    /// respecto al `pre_snapshot` capturado antes del job opencode,
    /// ignorando archivos sucios pre-existentes que no fueron tocados.
    async fn audit_git_changes(
        repo_root: &str,
        policy: &Policy,
        allowed_files: &[String],
        pre_snapshot: &HashMap<String, Option<u64>>,
    ) -> Result<(), GateError> {
        let output = tokio::process::Command::new("git")
            .args(["status", "--porcelain", "-uall"])
            .current_dir(repo_root)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .output()
            .await
            .map_err(|error| {
                GateError::GitExec(format!("no se pudo ejecutar git status: {error}"))
            })?;
        if !output.status.success() {
            return Ok(());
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
            let current_hash = fs::read(&full_path).ok().map(|content| Self::fnv1a_64(&content));
            // Ignorar archivos ya sucios antes del job que no cambiaron.
            if let Some(pre_hash) = pre_snapshot.get(ruta) {
                if pre_hash == &current_hash {
                    continue;
                }
            }
            if policy.forbidden.is_match(ruta) {
                return Err(GateError::PolicyDenied(format!(
                    "cambio en ruta prohibida: {ruta}"
                )));
            }
            if !allowed_files.is_empty() {
                let permitido = allowed_files
                    .iter()
                    .any(|f| f.strip_prefix("./").unwrap_or(f) == ruta);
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
