#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Ejecutor de comandos controlados del host sin shell (`no_shell=true`, `argv` puro).
//! Allowlist cerrada: 14 unidades `systemd --user` (+ `ta-finance-worker.service` RO),
//! `install_release_bin` anti-`ETXTBSY`, self-restart via `systemd-run --user --on-active=1s`,
//! `verify_host` y 13 acciones Git seguras. Nunca ejecuta `sh`, `bash` ni `sudo`.

use crate::mcp::{normalize_slug, AppState};
use nemo_core::audit::{AuditInput, AuditLogger};
use nemo_core::error::GateError;
use nemo_core::types::RepoSlug;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::process::Command;

static SELF_RESTART_SEQ: AtomicU64 = AtomicU64::new(1);

const CMD_TIMEOUT_SECS: u64 = 30;
const ALLOWED_USER_UNITS: &[&str] = &[
    "nemo-gate",
    "ta-silicio",
    "silicio-brain",
    "silicio-voice",
    "silicio-stt",
    "silicio-hub",
    "silicio-tunnel",
    "wa-silicio",
    "wa-nemo-bot",
    "wa-silicio-ui",
    "wa-silicio-sync.timer",
    "wa-silicio-sync.service",
    "gcal-silicio",
    "gdrive-silicio",
    "mp-silicio",
];
const READ_ONLY_SYSTEM_UNITS: &[&str] = &["ta-finance-worker.service"];
const ALLOWED_RELEASE_BINS: &[&str] = &[
    "nemo-gate",
    "ta-silicio",
    "wa-silicio",
    "mp-silicio",
    "silicio-brain",
    "silicio-hub",
    "wa-nemo-bot",
    "wa-silicio-ui",
    "gcal-silicio",
    "gdrive-silicio",
    "silicio-voice",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnitTarget {
    User(&'static str),
    SystemReadOnly(&'static str),
}

/// Acciones permitidas en la allowlist cerrada de `host_cmd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostCmdAction {
    VerifyHost,
    ServiceStatus,
    ServiceLogs,
    ServiceStart,
    ServiceStop,
    ServiceRestart,
    ServiceReload,
    ServiceEnable,
    ServiceDisable,
    InstallReleaseBin,
    GitStatus,
    GitDiff,
    GitLog,
    GitFetch,
    GitPull,
    GitCheckout,
    GitBranch,
    GitStash,
    GitRestore,
    GitCommit,
    GitTag,
    GitPush,
    GitApply,
    GitRebase,
    GitCleanFile,
}

/// Parametros de la herramienta MCP `host_cmd`.
#[derive(Debug, Clone, Deserialize)]
pub struct HostCmdParams {
    pub action: HostCmdAction,
    #[serde(default)]
    pub unit: Option<String>,
    #[serde(default)]
    pub lines: Option<u16>,
    #[serde(default)]
    pub bin_name: Option<String>,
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
    #[serde(default)]
    pub cached: bool,
    #[serde(default)]
    pub stat: bool,
    #[serde(default)]
    pub base_ref: Option<String>,
    #[serde(default)]
    pub head_ref: Option<String>,
    #[serde(default)]
    pub create: bool,
    #[serde(default)]
    pub prune: bool,
    #[serde(default)]
    pub stash_op: Option<String>,
    #[serde(default)]
    pub staged: bool,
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
        "description": "Comandos controlados sin shell: systemd --user (14u + ta-finance-worker RO), install_release_bin y 13 acciones Git.",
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
                        "service_start",
                        "service_stop",
                        "service_restart",
                        "service_reload",
                        "service_enable",
                        "service_disable",
                        "install_release_bin",
                        "git_status",
                        "git_diff",
                        "git_log",
                        "git_fetch",
                        "git_pull",
                        "git_checkout",
                        "git_branch",
                        "git_stash",
                        "git_restore",
                        "git_commit",
                        "git_tag",
                        "git_push",
                        "git_apply",
                        "git_rebase",
                        "git_clean_file"
                    ]
                },
                "unit": { "type": "string" },
                "lines": { "type": "integer", "minimum": 1, "maximum": 100 },
                "bin_name": { "type": "string" },
                "repo": { "type": "string" },
                "files": { "type": "array", "items": { "type": "string" } },
                "message": { "type": "string" },
                "tag": { "type": "string" },
                "branch": { "type": "string" },
                "push_tags": { "type": "boolean" },
                "patch": { "type": "string" },
                "cached": { "type": "boolean" },
                "stat": { "type": "boolean" },
                "base_ref": { "type": "string" },
                "head_ref": { "type": "string" },
                "create": { "type": "boolean" },
                "prune": { "type": "boolean" },
                "stash_op": { "type": "string", "enum": ["list", "push", "pop"] },
                "staged": { "type": "boolean" }
            },
            "additionalProperties": false
        }
    })
}

fn validate_unit(unit: Option<&str>, allow_ro_system: bool) -> Result<UnitTarget, GateError> {
    let raw = unit.ok_or_else(|| GateError::InvalidParams("falta unit".to_string()))?;
    for &allowed in ALLOWED_USER_UNITS {
        if raw == allowed {
            return Ok(UnitTarget::User(allowed));
        }
    }
    for &ro in READ_ONLY_SYSTEM_UNITS {
        if raw == ro {
            if allow_ro_system {
                return Ok(UnitTarget::SystemReadOnly(ro));
            }
            return Err(GateError::PolicyDenied(format!(
                "unidad del sistema solo lectura (mutacion bloqueada): {raw}"
            )));
        }
    }
    Err(GateError::PolicyDenied(format!(
        "unidad systemd no permitida: {raw}"
    )))
}

fn validate_elf_and_install_atomic(
    src: &Path,
    dst_dir: &Path,
    bin_name: &str,
) -> Result<(PathBuf, String, usize, Option<String>), GateError> {
    if !ALLOWED_RELEASE_BINS.contains(&bin_name) {
        return Err(GateError::PolicyDenied(format!(
            "bin_name no permitido para install_release_bin: {bin_name}"
        )));
    }
    let bytes = fs::read(src).map_err(|e| {
        GateError::GateBuildFail(format!("no se pudo leer binario {}: {e}", src.display()))
    })?;
    if let Err(reason) = nemo_platform::validate_native_executable(&bytes) {
        return Err(GateError::GateBuildFail(format!(
            "preflight binario fallo en {}: {reason}",
            src.display()
        )));
    }
    fs::create_dir_all(dst_dir).map_err(|e| {
        GateError::GitExec(format!("no se pudo crear {}: {e}", dst_dir.display()))
    })?;
    let dst = dst_dir.join(bin_name);
    let prev_backup = if dst.is_file() {
        let prev_path = dst_dir.join(format!("{bin_name}.prev"));
        if let Ok(prev_bytes) = fs::read(&dst) {
            let prev_tmp = dst_dir.join(format!(".{bin_name}.prev.tmp.{}", std::process::id()));
            if fs::write(&prev_tmp, &prev_bytes).is_ok() {
                #[cfg(unix)]
                let _ = fs::set_permissions(&prev_tmp, fs::Permissions::from_mode(0o755));
                let _ = fs::rename(&prev_tmp, &prev_path);
                Some(prev_path.to_string_lossy().into_owned())
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let tmp = dst_dir.join(format!(".{bin_name}.tmp.{}", std::process::id()));
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)
        .map_err(|e| GateError::GitExec(format!("no se pudo crear temporal {}: {e}", tmp.display())))?;
    f.write_all(&bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            GateError::GitExec(format!("error escribiendo temporal: {e}"))
        })?;
    drop(f);
    #[cfg(unix)]
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        GateError::GitExec(format!("error permisos 0755: {e}"))
    })?;
    #[cfg(windows)]
    if dst.is_file() {
        let old_slot = dst_dir.join(format!("{bin_name}.old.{}", std::process::id()));
        let _ = fs::remove_file(&old_slot);
        let _ = fs::rename(&dst, &old_slot);
    }
    fs::rename(&tmp, &dst).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        GateError::GitExec(format!("error rename anti-ETXTBSY {}: {e}", dst.display()))
    })?;
    let digest = Sha256::digest(&bytes);
    Ok((dst, hex::encode(digest), bytes.len(), prev_backup))
}

fn audit_host_op(action: &str, scope: &str, ok: bool, detail: Option<String>) {
    if let Some(logger) = AuditLogger::shared_host_logger() {
        let _ = logger.append(AuditInput {
            actor: "mcp".to_string(),
            layer: 2,
            tool: "host_cmd".to_string(),
            action: action.to_string(),
            scope: scope.to_string(),
            keys_affected: detail.into_iter().collect(),
            decision: if ok { "allow" } else { "error" }.to_string(),
            deny_reason: None,
            exit_code: Some(if ok { 0 } else { 1 }),
            duration_ms: 0,
        });
    }
}

pub(super) async fn run_argv(
    bin: &str,
    args: &[String],
    cwd: Option<&Path>,
    stdin_payload: Option<&[u8]>,
) -> Result<(i32, String, String, bool), GateError> {
    let mut cmd = Command::new(bin);
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let out = super::proc_util::run_bounded_with_stdin(
        cmd,
        stdin_payload,
        Duration::from_secs(CMD_TIMEOUT_SECS),
        super::proc_util::DEFAULT_STDOUT_CAP,
        super::proc_util::DEFAULT_STDERR_CAP,
        false,
    )
    .await?;
    Ok((out.exit_code, out.stdout, out.stderr, out.truncated))
}

pub(super) fn serialize_result(res: HostCmdResult) -> Result<Value, GateError> {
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
            let args = match validate_unit(p.unit.as_deref(), true)? {
                UnitTarget::User(u) => vec!["--user".into(), "is-active".into(), u.into()],
                UnitTarget::SystemReadOnly(u) => vec!["is-active".into(), u.into()],
            };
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
            let lines = p.lines.unwrap_or(30).clamp(1, 100);
            let args = match validate_unit(p.unit.as_deref(), true)? {
                UnitTarget::User(u) => vec![
                    "--user".into(),
                    "-u".into(),
                    u.into(),
                    "-n".into(),
                    lines.to_string(),
                    "--no-pager".into(),
                ],
                UnitTarget::SystemReadOnly(u) => vec![
                    "-u".into(),
                    u.into(),
                    "-n".into(),
                    lines.to_string(),
                    "--no-pager".into(),
                ],
            };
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
        HostCmdAction::ServiceStart => {
            let UnitTarget::User(unit) = validate_unit(p.unit.as_deref(), false)? else {
                return Err(GateError::PolicyDenied("unidad solo lectura".into()));
            };
            let args = vec!["--user".into(), "start".into(), unit.into()];
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/systemctl", &args, None, None).await?;
            audit_host_op("service_start", unit, code == 0, None);
            serialize_result(HostCmdResult {
                action: "service_start",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::ServiceStop => {
            let UnitTarget::User(unit) = validate_unit(p.unit.as_deref(), false)? else {
                return Err(GateError::PolicyDenied("unidad solo lectura".into()));
            };
            if unit == "nemo-gate" {
                return Err(GateError::PolicyDenied(
                    "prohibido detener nemo-gate (anti-autobloqueo; usa service_restart)".into(),
                ));
            }
            let args = vec!["--user".into(), "stop".into(), unit.into()];
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/systemctl", &args, None, None).await?;
            audit_host_op("service_stop", unit, code == 0, None);
            serialize_result(HostCmdResult {
                action: "service_stop",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::ServiceReload => {
            let args = vec!["--user".into(), "daemon-reload".into()];
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/systemctl", &args, None, None).await?;
            audit_host_op("service_reload", "systemd-user", code == 0, None);
            serialize_result(HostCmdResult {
                action: "service_reload",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::ServiceEnable | HostCmdAction::ServiceDisable => {
            let UnitTarget::User(unit) = validate_unit(p.unit.as_deref(), false)? else {
                return Err(GateError::PolicyDenied("unidad solo lectura".into()));
            };
            let is_disable = matches!(p.action, HostCmdAction::ServiceDisable);
            if is_disable && unit == "nemo-gate" {
                return Err(GateError::PolicyDenied(
                    "prohibido deshabilitar nemo-gate (anti-autobloqueo)".into(),
                ));
            }
            let subcmd = if is_disable { "disable" } else { "enable" };
            let args = vec!["--user".into(), subcmd.into(), unit.into()];
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/systemctl", &args, None, None).await?;
            audit_host_op(subcmd, unit, code == 0, None);
            serialize_result(HostCmdResult {
                action: if is_disable { "service_disable" } else { "service_enable" },
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::ServiceRestart => {
            let UnitTarget::User(unit) = validate_unit(p.unit.as_deref(), false)? else {
                return Err(GateError::PolicyDenied("unidad solo lectura".into()));
            };
            if unit == "nemo-gate" {
                let ts_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or(0);
                let seq = SELF_RESTART_SEQ.fetch_add(1, Ordering::Relaxed);
                let transient = format!("nemo-gate-self-restart-{ts_ms}-{seq}");
                let args = vec![
                    "--user".into(),
                    "--on-active=1s".into(),
                    format!("--unit={transient}"),
                    "/usr/bin/systemctl".into(),
                    "--user".into(),
                    "restart".into(),
                    "nemo-gate.service".into(),
                ];
                let (code, stdout, stderr, truncated) =
                    run_argv("/usr/bin/systemd-run", &args, None, None).await?;
                audit_host_op("service_restart", "nemo-gate", code == 0, Some(transient));
                return serialize_result(HostCmdResult {
                    action: "service_restart",
                    ok: code == 0,
                    exit_code: code,
                    stdout,
                    stderr,
                    truncated,
                });
            }
            let args = vec!["--user".into(), "restart".into(), unit.into()];
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/systemctl", &args, None, None).await?;
            audit_host_op("service_restart", unit, code == 0, None);
            serialize_result(HostCmdResult {
                action: "service_restart",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::InstallReleaseBin => {
            let repo_raw = p
                .repo
                .as_deref()
                .ok_or_else(|| GateError::InvalidParams("install_release_bin requiere repo".into()))?;
            let bin_name = p
                .bin_name
                .as_deref()
                .ok_or_else(|| GateError::InvalidParams("install_release_bin requiere bin_name".into()))?;
            let slug_str = normalize_slug(repo_raw);
            let slug = RepoSlug::new(&slug_str)
                .map_err(|e| GateError::PolicyDenied(format!("slug invalido: {e}")))?;
            let policy = state.load_policy()?;
            policy.check_writable(&slug)?;
            let local_path = policy
                .local_path(&slug)
                .ok_or_else(|| GateError::PolicyDenied(format!("repo sin local_path: {slug_str}")))?;
            let src = Path::new(local_path).join("target/release").join(bin_name);
            let home = env::var("HOME")
                .map_err(|_| GateError::PolicyDenied("HOME no definido".into()))?;
            let dst_dir = PathBuf::from(home).join(".local/bin");
            let (dst, sha256, bytes, prev_backup) =
                validate_elf_and_install_atomic(&src, &dst_dir, bin_name)?;
            audit_host_op(
                "install_release_bin",
                bin_name,
                true,
                Some(format!("sha256={sha256}")),
            );
            serialize_result(HostCmdResult {
                action: "install_release_bin",
                ok: true,
                exit_code: 0,
                stdout: format!(
                    "installed={} bytes={} sha256={} prev={}",
                    dst.display(),
                    bytes,
                    sha256,
                    prev_backup.unwrap_or_else(|| "none".to_string())
                ),
                stderr: String::new(),
                truncated: false,
            })
        }
        HostCmdAction::GitStatus
        | HostCmdAction::GitDiff
        | HostCmdAction::GitLog
        | HostCmdAction::GitFetch
        | HostCmdAction::GitPull
        | HostCmdAction::GitCheckout
        | HostCmdAction::GitBranch
        | HostCmdAction::GitStash
        | HostCmdAction::GitRestore
        | HostCmdAction::GitCommit
        | HostCmdAction::GitTag
        | HostCmdAction::GitPush
        | HostCmdAction::GitApply
        | HostCmdAction::GitRebase
        | HostCmdAction::GitCleanFile => super::host_cmd_git::handle_git_action(state, &p).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_allowlist_covers_15_user_units_and_ta_finance_ro_only() {
        assert_eq!(ALLOWED_USER_UNITS.len(), 15);
        assert_eq!(
            validate_unit(Some("silicio-stt"), false).ok(),
            Some(UnitTarget::User("silicio-stt"))
        );
        assert_eq!(
            validate_unit(Some("ta-finance-worker.service"), true).ok(),
            Some(UnitTarget::SystemReadOnly("ta-finance-worker.service"))
        );
        assert!(validate_unit(Some("ta-finance-worker.service"), false).is_err());
        assert!(validate_unit(Some("sshd"), true).is_err());
        assert!(validate_unit(None, true).is_err());
    }

    #[test]
    fn install_binary_atomic_replaces_target_and_computes_sha256() {
        let dir = std::env::temp_dir().join(format!("nemo-install-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let src = dir.join("nemo-gate");
        let dst_dir = dir.join("bin");
        assert!(fs::create_dir_all(&dir).is_ok());
        let make_bin = |tag: &[u8]| -> Vec<u8> {
            #[cfg(windows)]
            {
                let mut pe = vec![0u8; 0x44];
                pe[0] = b'M';
                pe[1] = b'Z';
                pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
                pe[0x40..0x44].copy_from_slice(b"PE\0\0");
                pe.extend_from_slice(tag);
                pe
            }
            #[cfg(not(windows))]
            {
                let mut elf = b"\x7fELF".to_vec();
                elf.extend_from_slice(tag);
                elf
            }
        };
        let elf_v1 = make_bin(b"_V1_OLD");
        let elf_v2 = make_bin(b"_V2_NEW");
        assert!(fs::create_dir_all(&dst_dir).is_ok());
        assert!(fs::write(dst_dir.join("nemo-gate"), &elf_v1).is_ok());
        assert!(fs::write(&src, &elf_v2).is_ok());

        let res = validate_elf_and_install_atomic(&src, &dst_dir, "nemo-gate");
        assert!(res.is_ok());
        if let Ok((dst, sha, bytes, prev)) = res {
            assert_eq!(bytes, elf_v2.len());
            assert_eq!(sha.len(), 64);
            assert!(prev.is_some());
            assert_eq!(fs::read(&dst).ok().as_deref(), Some(elf_v2.as_slice()));
            assert_eq!(
                fs::read(dst_dir.join("nemo-gate.prev")).ok().as_deref(),
                Some(elf_v1.as_slice())
            );
        }
        let non_elf = dir.join("bad");
        assert!(fs::write(&non_elf, b"NOT_ELF").is_ok());
        assert!(validate_elf_and_install_atomic(&non_elf, &dst_dir, "nemo-gate").is_err());
        assert!(validate_elf_and_install_atomic(&src, &dst_dir, "sh").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_cmd_schema_exposes_all_25_actions() {
        let s = host_cmd_tool_schema();
        assert_eq!(s.get("name").and_then(|v| v.as_str()), Some("host_cmd"));
        let actions = s
            .pointer("/inputSchema/properties/action/enum")
            .and_then(|v| v.as_array())
            .map(Vec::len);
        assert_eq!(actions, Some(25));
    }
}
