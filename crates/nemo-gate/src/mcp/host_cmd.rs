#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Ejecutor de comandos controlados del host sin shell (`no_shell=true`, `argv` puro).
//! Allowlist cerrada: servicios `systemd --user`, `verify_host` y 13 acciones Git seguras.
//! Nunca ejecuta `sh`, `bash` ni `sudo`.

use crate::mcp::AppState;
use nemo_core::error::GateError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

const CMD_TIMEOUT_SECS: u64 = 30;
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
        "description": "Comandos controlados sin shell: systemd --user, verify_host y 13 acciones Git seguras.",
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
        | HostCmdAction::GitApply => super::host_cmd_git::handle_git_action(state, &p).await,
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
        assert_eq!(
            validate_unit(Some("wa-silicio-ui")).ok(),
            Some("wa-silicio-ui")
        );
        assert_eq!(
            validate_unit(Some("wa-silicio-sync.timer")).ok(),
            Some("wa-silicio-sync.timer")
        );
        assert!(validate_unit(Some("sshd")).is_err());
        assert!(validate_unit(Some("postgresql@18-main")).is_err());
        assert!(validate_unit(None).is_err());
    }

    #[test]
    fn head_tail_compressor_truncates_large_output() {
        let small = "ok";
        assert_eq!(
            super::super::proc_util::project_mcp_output(
                small,
                super::super::proc_util::MCP_PROJECTION_MAX
            ),
            ("ok".to_string(), false)
        );

        let big = "a".repeat(25_000);
        let (out, trunc) = super::super::proc_util::project_mcp_output(
            &big,
            super::super::proc_util::MCP_PROJECTION_MAX,
        );
        assert!(trunc);
        assert!(out.contains("TRUNCATED"));
    }

    #[test]
    fn host_cmd_schema_exposes_all_17_actions() {
        let s = host_cmd_tool_schema();
        assert_eq!(s.get("name").and_then(|v| v.as_str()), Some("host_cmd"));
        let actions = s
            .pointer("/inputSchema/properties/action/enum")
            .and_then(|v| v.as_array())
            .map(Vec::len);
        assert_eq!(actions, Some(17));
    }
}
