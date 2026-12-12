//! Ejecucion de puertas locales (`cargo`), despacho auditado de OpenCode
//! (sincrono y asincrono) y auditoria delta FNV-1a sobre cambios del working tree.

use super::{from_value, normalize_slug, to_value, truncate_tail_utf8, AppState};
use crate::mcp_tools::{
    DispatchOpencodeParams, DispatchOpencodeResult, OpencodeJobStatusParams,
    OpencodeJobStatusResult, RunLocalGateParams, RunLocalGateResult,
};
use nemo_core::error::GateError;
use nemo_core::policy::Policy;
use nemo_core::types::RepoSlug;
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tokio::io::AsyncReadExt;

/// Secuencia global para generar `job_id` unicos de trabajos opencode asincronos.
static JOB_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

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

        let repo_lock = self.repo_lock(slug.as_str());
        let _repo_guard = repo_lock.lock().await;

        let output = tokio::time::timeout(std::time::Duration::from_secs(TIMEOUT_SECS), async {
            tokio::process::Command::new("cargo")
                .args(args)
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

    /// Ejecuta un comando opencode con timeout, leyendo stdout y stderr por
    /// pipes separados para no perder salida parcial ante timeout.
    async fn run_opencode_with_timeout(
        command: &mut tokio::process::Command,
        timeout_secs: u64,
        max_tail_bytes: usize,
    ) -> Result<(bool, Option<i32>, String, String, bool, u64), GateError> {
        let mut child = command
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| GateError::GithubApi(format!("no se pudo spawn opencode: {error}")))?;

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
                effective_timeout_secs: timeout_secs,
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
            let repo_lock_bg = self.repo_lock(slug.as_str());
            let pre_snapshot_bg = Self::snapshot_dirty_hashes(&repo_root_bg)?;
            tokio::spawn(async move {
                let _repo_guard = repo_lock_bg.lock().await;
                let mut cmd = tokio::process::Command::new("opencode");
                cmd.args(["run", full_prompt_bg.as_str()])
                    .current_dir(&repo_root_bg)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped());
                let (ok, exit_code, stdout, stderr, truncated, _effective) =
                    match Self::run_opencode_with_timeout(&mut cmd, timeout_secs_bg, MAX_TAIL_BYTES)
                        .await
                    {
                        Ok(result) => result,
                        Err(error) => {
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
                                    effective_timeout_secs: timeout_secs_bg,
                                    error: Some(error.to_string()),
                                },
                            );
                            index_cache_bg.remove(&slug_key_bg);
                            return;
                        }
                    };
                let mut status = if ok { "done" } else { "failed" };
                let mut error: Option<String> = None;
                if ok {
                    if let Err(audit_error) = Self::audit_git_changes(
                        &repo_root_bg,
                        &policy_bg,
                        &allowed_bg,
                        &pre_snapshot_bg,
                    )
                    .await
                    {
                        status = "failed";
                        error = Some(audit_error.to_string());
                    }
                } else {
                    error = Some("opencode run finalizo sin exito".to_string());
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
                        effective_timeout_secs: timeout_secs_bg,
                        error,
                    },
                );
                index_cache_bg.remove(&slug_key_bg);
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

        let repo_lock = self.repo_lock(slug.as_str());
        let _repo_guard = repo_lock.lock().await;

        let pre_snapshot = Self::snapshot_dirty_hashes(repo_root)?;

        let mut cmd = tokio::process::Command::new("opencode");
        cmd.args(["run", full_prompt.as_str()])
            .current_dir(repo_root)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let (ok, exit_code, stdout, stderr, truncated, effective_timeout_secs) =
            Self::run_opencode_with_timeout(&mut cmd, timeout_secs, MAX_TAIL_BYTES).await?;

        if ok {
            Self::audit_git_changes(repo_root, &policy, &p.allowed_files, &pre_snapshot).await?;
        }
        self.index_cache.remove(slug.as_str());

        to_value(DispatchOpencodeResult {
            repo: p.repo,
            ok,
            exit_code,
            effective_timeout_secs,
            stdout,
            stderr,
            truncated,
            job_id: None,
            status: Some("done".to_string()),
        })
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
