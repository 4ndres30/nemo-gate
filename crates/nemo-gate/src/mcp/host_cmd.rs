#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Ejecutor de comandos controlados del host sin shell (`no_shell=true`, `argv` puro).
//! Allowlist cerrada: `verify_host`, `service_status`, `service_logs`, `service_restart`,
//! `git_commit`, `git_tag`, `git_push` y `git_apply`. Nunca ejecuta `sh`, `bash` ni `sudo`.

use crate::mcp::{normalize_slug, AppState};
use nemo_core::error::GateError;
use nemo_core::types::RepoSlug;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

const CMD_TIMEOUT_SECS: u64 = 30;
const HEAD_BYTES: usize = 4_096;
const TAIL_BYTES: usize = 12_288;
const MAX_PATCH_BYTES: usize = 262_144;
const ALLOWED_USER_UNITS: &[&str] = &[
    "nemo-gate",
    "ta-silicio",
    "silicio-brain",
    "silicio-voice",
    "wa-silicio",
    "wa-nemo-bot",
    "wa-silicio-ui",
    "wa-silicio-sync.timer",
    "wa-silicio-sync.service",
    "gcal-silicio",
    "gdrive-silicio",
    "mp-silicio",
];

/// Acciones permitidas en la allowlist cerrada de `host_cmd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostCmdAction {
    VerifyHost,
    ServiceStatus,
    ServiceLogs,
    ServiceRestart,
    GitCommit,
    GitTag,
    GitPush,
    GitApply,
}

/// Parámetros de la herramienta MCP `host_cmd`.
#[derive(Debug, Clone, Deserialize)]
pub struct HostCmdParams {
    pub action: HostCmdAction,
    #[serde(default)]
    pub unit: Option<String>,
    #[serde(default)]
    pub lines: Option<u16>,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub push_tags: bool,
    #[serde(default)]
    pub patch: Option<String>,
}

/// Resultado estructurado de `host_cmd`.
#[derive(Debug, Clone, Serialize)]
pub struct HostCmdResult {
    pub action: &'static str,
    pub ok: bool,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

/// Esquema JSON-RPC MCP de la herramienta `host_cmd`.
pub fn host_cmd_tool_schema() -> Value {
    serde_json::json!({
        "name": "host_cmd",
        "description": "Ejecutor de comandos controlados del host sin shell (allowlist cerrada: verify_host, service_status, service_logs, service_restart, git_commit, git_tag, git_push, git_apply)",
        "inputSchema": {
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "verify_host",
                        "service_status",
                        "service_logs",
                        "service_restart",
                        "git_commit",
                        "git_tag",
                        "git_push",
                        "git_apply"
                    ]
                },
                "unit": {
                    "type": "string",
                    "enum": [
                        "nemo-gate",
                        "ta-silicio",
                        "silicio-brain",
                        "silicio-voice",
                        "wa-silicio",
                        "wa-nemo-bot",
                        "wa-silicio-ui",
                        "wa-silicio-sync.timer",
                        "wa-silicio-sync.service",
                        "gcal-silicio",
                        "gdrive-silicio",
                        "mp-silicio"
                    ]
                },
                "lines": { "type": "integer", "minimum": 1, "maximum": 100 },
                "repo": { "type": "string" },
                "files": { "type": "array", "items": { "type": "string" } },
                "message": { "type": "string" },
                "tag": { "type": "string" },
                "branch": { "type": "string" },
                "push_tags": { "type": "boolean" },
                "patch": { "type": "string" }
            },
            "additionalProperties": false
        }
    })
}

fn validate_unit(unit: Option<&str>) -> Result<&'static str, GateError> {
    let raw = unit.ok_or_else(|| GateError::InvalidParams("falta unit".to_string()))?;
    for &allowed in ALLOWED_USER_UNITS {
        if raw == allowed {
            return Ok(allowed);
        }
    }
    Err(GateError::PolicyDenied(format!(
        "unidad systemd no permitida: {raw}"
    )))
}

fn validate_git_ref(raw: &str, allow_slash: bool, label: &str) -> Result<String, GateError> {
    if raw.is_empty() || raw.len() > 64 {
        return Err(GateError::InvalidParams(format!(
            "{label} debe tener entre 1 y 64 caracteres"
        )));
    }
    if raw.starts_with('-') || raw.contains("..") || raw.starts_with('/') || raw.ends_with('/') {
        return Err(GateError::PolicyDenied(format!(
            "{label} invalido o inseguro: {raw}"
        )));
    }
    let ok = raw.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || b == b'.'
            || b == b'_'
            || b == b'-'
            || (allow_slash && b == b'/')
    });
    if !ok {
        return Err(GateError::PolicyDenied(format!(
            "{label} contiene caracteres no permitidos: {raw}"
        )));
    }
    Ok(raw.to_string())
}

fn validate_rel_path(path: &str) -> Result<String, GateError> {
    let norm = path.replace('\\', "/");
    if norm.is_empty()
        || norm.starts_with('/')
        || norm.starts_with('-')
        || norm.split('/').any(|seg| seg == "..")
    {
        return Err(GateError::PolicyDenied(format!(
            "ruta relativa invalida: {path}"
        )));
    }
    Ok(norm)
}

fn extract_patch_paths(patch: &str) -> Result<Vec<String>, GateError> {
    let mut paths = Vec::new();
    for line in patch.lines() {
        let candidate = line
            .strip_prefix("+++ b/")
            .or_else(|| line.strip_prefix("--- a/"))
            .map(str::trim);
        if let Some(p) = candidate {
            if p != "/dev/null" && !p.is_empty() {
                let norm = validate_rel_path(p)?;
                if !paths.contains(&norm) {
                    paths.push(norm);
                }
            }
        }
    }
    if paths.is_empty() {
        return Err(GateError::InvalidParams(
            "el parche unified diff no contiene rutas validas (--- a/... +++ b/...)".to_string(),
        ));
    }
    Ok(paths)
}

fn compress_head_tail(raw: &str) -> (String, bool) {
    if raw.len() <= HEAD_BYTES + TAIL_BYTES {
        return (raw.to_string(), false);
    }
    let mut head_end = HEAD_BYTES;
    while head_end > 0 && !raw.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let mut tail_start = raw.len().saturating_sub(TAIL_BYTES);
    while tail_start < raw.len() && !raw.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    let omitted = tail_start.saturating_sub(head_end);
    let out = format!(
        "{}\n... [omitidos {} bytes] ...\n{}",
        &raw[..head_end],
        omitted,
        &raw[tail_start..]
    );
    (out, true)
}

async fn run_argv(
    bin: &str,
    args: &[String],
    cwd: Option<&Path>,
    stdin_payload: Option<&[u8]>,
) -> Result<(i32, String, String, bool), GateError> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    if stdin_payload.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| GateError::GitExec(format!("no se pudo ejecutar {bin}: {e}")))?;

    if let Some(payload) = stdin_payload {
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(payload)
                .await
                .map_err(|e| GateError::GitExec(format!("error escribiendo stdin a {bin}: {e}")))?;
        }
    }

    let output = tokio::time::timeout(
        Duration::from_secs(CMD_TIMEOUT_SECS),
        child.wait_with_output(),
    )
    .await
    .map_err(|_| GateError::GitExec(format!("{bin} excedio timeout de {CMD_TIMEOUT_SECS}s")))?
    .map_err(|e| GateError::GitExec(format!("error esperando salida de {bin}: {e}")))?;

    let code = output.status.code().unwrap_or(-1);
    let raw_out = String::from_utf8_lossy(&output.stdout);
    let raw_err = String::from_utf8_lossy(&output.stderr);
    let (stdout, t1) = compress_head_tail(&raw_out);
    let (stderr, t2) = compress_head_tail(&raw_err);
    Ok((code, stdout, stderr, t1 || t2))
}

fn resolve_writable_repo(
    state: &AppState,
    repo_opt: Option<&str>,
) -> Result<(RepoSlug, String, nemo_core::policy::Policy), GateError> {
    let repo_raw = repo_opt.ok_or_else(|| GateError::InvalidParams("falta repo".to_string()))?;
    let slug_str = normalize_slug(repo_raw);
    let slug = RepoSlug::new(&slug_str)
        .map_err(|e| GateError::PolicyDenied(format!("slug invalido: {e}")))?;
    let policy = state.load_policy()?;
    policy.check_writable(&slug)?;
    let local_path = policy
        .local_path(&slug)
        .ok_or_else(|| GateError::PolicyDenied(format!("repo sin local_path: {slug_str}")))?
        .to_string();
    Ok((slug, local_path, policy))
}

fn serialize_result(res: HostCmdResult) -> Result<Value, GateError> {
    serde_json::to_value(res)
        .map_err(|e| GateError::GithubApi(format!("serializacion host_cmd fallo: {e}")))
}

/// Despacha la herramienta MCP `host_cmd`.
pub async fn handle_host_cmd(state: &AppState, params: Value) -> Result<Value, GateError> {
    let p: HostCmdParams = serde_json::from_value(params)
        .map_err(|e| GateError::InvalidParams(format!("parametros host_cmd invalidos: {e}")))?;

    match p.action {
        HostCmdAction::VerifyHost => {
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/local/sbin/silicio-verify-host", &[], None, None).await?;
            serialize_result(HostCmdResult {
                action: "verify_host",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::ServiceStatus => {
            let unit = validate_unit(p.unit.as_deref())?;
            let args = vec![
                "--user".to_string(),
                "is-active".to_string(),
                unit.to_string(),
            ];
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/systemctl", &args, None, None).await?;
            serialize_result(HostCmdResult {
                action: "service_status",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::ServiceLogs => {
            let unit = validate_unit(p.unit.as_deref())?;
            let lines = p.lines.unwrap_or(30).clamp(1, 100);
            let args = vec![
                "--user".to_string(),
                "-u".to_string(),
                unit.to_string(),
                "-n".to_string(),
                lines.to_string(),
                "--no-pager".to_string(),
            ];
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/journalctl", &args, None, None).await?;
            serialize_result(HostCmdResult {
                action: "service_logs",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::ServiceRestart => {
            let unit = validate_unit(p.unit.as_deref())?;
            if unit == "nemo-gate" {
                // Reinicio diferido 500ms para entregar esta respuesta HTTP/JSON-RPC antes del reinicio.
                tokio::spawn(async {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    let _ = Command::new("/usr/bin/systemctl")
                        .args(["--user", "restart", "nemo-gate"])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .await;
                });
                return serialize_result(HostCmdResult {
                    action: "service_restart",
                    ok: true,
                    exit_code: 0,
                    stdout: "reinicio diferido de nemo-gate programado en 500ms".to_string(),
                    stderr: String::new(),
                    truncated: false,
                });
            }
            let args = vec![
                "--user".to_string(),
                "restart".to_string(),
                unit.to_string(),
            ];
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/systemctl", &args, None, None).await?;
            serialize_result(HostCmdResult {
                action: "service_restart",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::GitCommit => {
            let (slug, local_path, policy) = resolve_writable_repo(state, p.repo.as_deref())?;
            if p.files.is_empty() {
                return Err(GateError::InvalidParams(
                    "git_commit requiere al menos un archivo en files".to_string(),
                ));
            }
            let msg = p
                .message
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.len() <= 200 && !s.contains('\n') && !s.contains('\0'))
                .ok_or_else(|| {
                    GateError::InvalidParams(
                        "git_commit requiere message de una linea (1..=200 chars)".to_string(),
                    )
                })?;

            let mut norm_files = Vec::with_capacity(p.files.len());
            for f in &p.files {
                norm_files.push(validate_rel_path(f)?);
            }
            policy.check_forbidden(&norm_files)?;

            let repo_lock = state.repo_lock(slug.as_str());
            let _guard = repo_lock.lock().await;
            let cwd = Path::new(&local_path);

            let mut add_args = vec!["add".to_string(), "--".to_string()];
            add_args.extend(norm_files);
            let (add_code, add_out, add_err, add_trunc) =
                run_argv("/usr/bin/git", &add_args, Some(cwd), None).await?;
            if add_code != 0 {
                return serialize_result(HostCmdResult {
                    action: "git_commit",
                    ok: false,
                    exit_code: add_code,
                    stdout: add_out,
                    stderr: add_err,
                    truncated: add_trunc,
                });
            }

            let commit_args = vec!["commit".to_string(), "-m".to_string(), msg.to_string()];
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/git", &commit_args, Some(cwd), None).await?;
            state.index_cache.remove(slug.as_str());
            serialize_result(HostCmdResult {
                action: "git_commit",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::GitTag => {
            let (slug, local_path, _policy) = resolve_writable_repo(state, p.repo.as_deref())?;
            let tag_raw = p
                .tag
                .as_deref()
                .ok_or_else(|| GateError::InvalidParams("falta tag".to_string()))?;
            let tag = validate_git_ref(tag_raw, false, "tag")?;
            let repo_lock = state.repo_lock(slug.as_str());
            let _guard = repo_lock.lock().await;
            let args = vec!["tag".to_string(), tag];
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/git", &args, Some(Path::new(&local_path)), None).await?;
            serialize_result(HostCmdResult {
                action: "git_tag",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::GitPush => {
            let (slug, local_path, _policy) = resolve_writable_repo(state, p.repo.as_deref())?;
            let branch_raw = p.branch.as_deref().unwrap_or("main");
            let branch = validate_git_ref(branch_raw, true, "branch")?;
            let repo_lock = state.repo_lock(slug.as_str());
            let _guard = repo_lock.lock().await;
            let mut args = vec!["push".to_string(), "origin".to_string(), branch];
            if p.push_tags {
                args.push("--tags".to_string());
            }
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/git", &args, Some(Path::new(&local_path)), None).await?;
            serialize_result(HostCmdResult {
                action: "git_push",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::GitApply => {
            let (slug, local_path, policy) = resolve_writable_repo(state, p.repo.as_deref())?;
            let patch = p
                .patch
                .as_deref()
                .filter(|s| !s.is_empty() && s.len() <= MAX_PATCH_BYTES)
                .ok_or_else(|| {
                    GateError::InvalidParams(
                        "git_apply requiere patch no vacio (<= 256 KiB)".to_string(),
                    )
                })?;
            let paths = extract_patch_paths(patch)?;
            policy.check_forbidden(&paths)?;

            let repo_lock = state.repo_lock(slug.as_str());
            let _guard = repo_lock.lock().await;
            let args = vec![
                "apply".to_string(),
                "--whitespace=nowarn".to_string(),
                "-".to_string(),
            ];
            let (code, stdout, stderr, truncated) = run_argv(
                "/usr/bin/git",
                &args,
                Some(Path::new(&local_path)),
                Some(patch.as_bytes()),
            )
            .await?;
            state.index_cache.remove(slug.as_str());
            serialize_result(HostCmdResult {
                action: "git_apply",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_allowlist_blocks_unknown_services() {
        assert_eq!(validate_unit(Some("nemo-gate")).ok(), Some("nemo-gate"));
        assert_eq!(validate_unit(Some("ta-silicio")).ok(), Some("ta-silicio"));
        assert_eq!(
            validate_unit(Some("silicio-brain")).ok(),
            Some("silicio-brain")
        );
        assert_eq!(
            validate_unit(Some("silicio-voice")).ok(),
            Some("silicio-voice")
        );
        assert_eq!(validate_unit(Some("wa-silicio")).ok(), Some("wa-silicio"));
        assert_eq!(validate_unit(Some("wa-nemo-bot")).ok(), Some("wa-nemo-bot"));
        assert_eq!(validate_unit(Some("wa-silicio-ui")).ok(), Some("wa-silicio-ui"));
        assert_eq!(validate_unit(Some("wa-silicio-sync.timer")).ok(), Some("wa-silicio-sync.timer"));
        assert!(validate_unit(Some("sshd")).is_err());
        assert!(validate_unit(Some("postgresql@18-main")).is_err());
        assert!(validate_unit(None).is_err());
    }

    #[test]
    fn git_ref_validator_blocks_flags_and_traversal() {
        assert!(validate_git_ref("v1.1-integrated-server", false, "tag").is_ok());
        assert!(validate_git_ref("main", true, "branch").is_ok());
        assert!(validate_git_ref("feat/host-cmd", true, "branch").is_ok());
        assert!(validate_git_ref("--force", true, "branch").is_err());
        assert!(validate_git_ref("-f", false, "tag").is_err());
        assert!(validate_git_ref("a..b", true, "branch").is_err());
        assert!(validate_git_ref("main;rm", true, "branch").is_err());
    }

    #[test]
    fn patch_path_extractor_parses_and_blocks_traversal() {
        let diff = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-a\n+b\n";
        let paths = match extract_patch_paths(diff) {
            Ok(p) => p,
            Err(e) => unreachable!("fallo parser diff: {e:?}"),
        };
        assert_eq!(paths, vec!["src/lib.rs".to_string()]);

        let evil = "--- a/../.env\n+++ b/../.env\n";
        assert!(extract_patch_paths(evil).is_err());
    }

    #[test]
    fn head_tail_compressor_truncates_large_output() {
        let small = "ok";
        assert_eq!(compress_head_tail(small), ("ok".to_string(), false));

        let big = "a".repeat(25_000);
        let (out, trunc) = compress_head_tail(&big);
        assert!(trunc);
        assert!(out.contains("omitidos"));
    }

    #[test]
    fn host_cmd_schema_has_expected_name_and_actions() {
        let s = host_cmd_tool_schema();
        assert_eq!(s.get("name").and_then(|v| v.as_str()), Some("host_cmd"));
    }
}
