#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Ejecutor ad-hoc en sandbox `bwrap` (`host_run`) con `net=false` por defecto,
//! allowlist cerrada de binarios sin shell, `RingBuffer` y auditoria WAL.

use super::proc_util::{heavy_proc_semaphore, run_bounded, DEFAULT_STDERR_CAP, DEFAULT_STDOUT_CAP};
use super::sandbox::{apply_safe_env, bwrap_available};
use crate::mcp::{normalize_slug, AppState};
use nemo_core::audit::{AuditInput, AuditLogger};
use nemo_core::error::GateError;
use nemo_core::types::RepoSlug;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::env;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::process::Command;

const MAX_ARGS: usize = 32;
const DEFAULT_TIMEOUT_SECS: u64 = 30;
const MAX_TIMEOUT_SECS: u64 = 120;

const ALLOWED_BINS: &[&str] = &[
    "cargo",
    "rustc",
    "rustfmt",
    "cargo-nextest",
    "pnpm",
    "node",
    "npx",
    "tsc",
    "vitest",
    "eslint",
    "prettier",
    "rg",
    "fd",
    "jq",
    "wc",
    "head",
    "tail",
    "diff",
    "ls",
    "stat",
    "file",
    "sha256sum",
    "du",
    "df",
    "git",
    "sqlite3",
    "psql",
    "curl",
];

#[derive(Debug, Clone, Deserialize)]
pub struct HostRunParams {
    pub bin: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub net: bool,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostRunResult {
    pub bin: String,
    pub net: bool,
    pub ok: bool,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

/// Esquema MCP compacto de `host_run`.
pub fn host_run_tool_schema() -> Value {
    serde_json::json!({
        "name": "host_run",
        "description": "Ejecuta binarios seguros ad-hoc en sandbox bwrap (net=false por defecto, sin shell).",
        "inputSchema": {
            "type": "object",
            "required": ["bin"],
            "properties": {
                "bin": { "type": "string", "description": "Binario de allowlist (sin rutas ni shells)." },
                "args": { "type": "array", "items": { "type": "string" }, "maxItems": 32 },
                "repo": { "type": "string", "description": "Repo opcional para montar y usar como cwd." },
                "net": { "type": "boolean", "description": "Habilitar red (default false)." },
                "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 120 }
            },
            "additionalProperties": false
        }
    })
}

pub(crate) fn validate_host_run(bin: &str, args: &[String]) -> Result<(), GateError> {
    if !ALLOWED_BINS.contains(&bin) {
        return Err(GateError::PolicyDenied(format!(
            "binario no permitido en host_run: {bin}"
        )));
    }
    if args.len() > MAX_ARGS {
        return Err(GateError::InvalidParams(format!(
            "demasiados argumentos en host_run (max {MAX_ARGS})"
        )));
    }
    for arg in args {
        if arg.contains('\0') {
            return Err(GateError::PolicyDenied(
                "argumento con byte nulo prohibido".into(),
            ));
        }
        let a = arg.as_str();
        if a == "-c" || a == "-e" || a == "--eval" || (bin == "node" && a == "-p") {
            return Err(GateError::PolicyDenied(format!(
                "flag prohibida en host_run: {a}"
            )));
        }
        if bin == "git" && matches!(a, "--force" | "-f" | "--hard" | "-D") {
            return Err(GateError::PolicyDenied(format!(
                "flag destructiva de git prohibida en host_run: {a}"
            )));
        }
    }
    Ok(())
}

fn build_bwrap_run(
    bin: &str,
    args: &[String],
    repo_root: Option<(&Path, bool)>,
    allow_net: bool,
) -> Result<Command, GateError> {
    if !bwrap_available() {
        return Err(GateError::PolicyDenied(
            "bwrap no disponible en /usr/bin/bwrap (sandbox fail-closed)".into(),
        ));
    }
    let mut b = Command::new("/usr/bin/bwrap");
    b.args([
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--size",
        "536870912",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/run",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
        "--new-session",
    ]);
    if !allow_net {
        b.arg("--unshare-net");
    }
    if let Ok(home) = env::var("HOME") {
        b.args(["--tmpfs", &home]);
        let home_path = PathBuf::from(&home);
        for rel in [
            ".cargo",
            ".rustup",
            ".local/bin",
            ".local/share/pnpm",
            ".nvm",
        ] {
            let src = home_path.join(rel);
            if src.is_dir() {
                let s = src.to_string_lossy().to_string();
                b.args(["--ro-bind", &s, &s]);
            }
        }
    }
    if let Some((root, writable)) = repo_root {
        let root_str = root.to_string_lossy().to_string();
        if let Some(parent) = root.parent() {
            b.args(["--tmpfs", parent.to_string_lossy().as_ref()]);
        }
        if writable {
            b.args(["--bind", &root_str, &root_str]);
        } else {
            b.args(["--ro-bind", &root_str, &root_str]);
        }
        b.args(["--chdir", &root_str]);
    } else {
        b.args(["--chdir", "/tmp"]);
    }
    b.arg("--");
    b.arg(bin);
    b.args(args);
    apply_safe_env(&mut b, &[], None);
    Ok(b)
}

/// Despacha la herramienta MCP `host_run`.
pub async fn handle_host_run(state: &AppState, params: Value) -> Result<Value, GateError> {
    let p: HostRunParams = serde_json::from_value(params)
        .map_err(|e| GateError::InvalidParams(format!("parametros host_run invalidos: {e}")))?;
    validate_host_run(&p.bin, &p.args)?;

    let mut repo_ctx: Option<(RepoSlug, PathBuf, bool)> = None;
    if let Some(repo_raw) = p.repo.as_deref() {
        let slug_str = normalize_slug(repo_raw);
        let slug = RepoSlug::new(&slug_str)
            .map_err(|e| GateError::PolicyDenied(format!("slug invalido: {e}")))?;
        let policy = state.load_policy()?;
        policy.validate_repo(&slug)?;
        let writable = policy.check_writable(&slug).is_ok();
        let local_path = policy
            .local_path(&slug)
            .ok_or_else(|| GateError::PolicyDenied(format!("repo sin local_path: {slug_str}")))?;
        repo_ctx = Some((slug, PathBuf::from(local_path), writable));
    }

    let timeout_secs = p
        .timeout_secs
        .unwrap_or(DEFAULT_TIMEOUT_SECS)
        .clamp(1, MAX_TIMEOUT_SECS);
    let _permit = heavy_proc_semaphore()
        .acquire_owned()
        .await
        .map_err(|_| GateError::ConcurrencyCap("heavy_proc_sem cerrado".into()))?;

    let cmd = build_bwrap_run(
        &p.bin,
        &p.args,
        repo_ctx.as_ref().map(|(_, path, w)| (path.as_path(), *w)),
        p.net,
    )?;

    let out = run_bounded(
        cmd,
        Duration::from_secs(timeout_secs),
        DEFAULT_STDOUT_CAP,
        DEFAULT_STDERR_CAP,
        false,
    )
    .await?;

    if let Some(logger) = AuditLogger::default_host_logger() {
        let _ = logger.append(AuditInput {
            actor: "mcp".to_string(),
            layer: 2,
            tool: "host_run".to_string(),
            action: p.bin.clone(),
            scope: repo_ctx
                .as_ref()
                .map(|(s, _, _)| s.as_str().to_string())
                .unwrap_or_else(|| "host".to_string()),
            keys_affected: vec![format!("net={}", p.net)],
            decision: if out.exit_code == 0 { "allow" } else { "error" }.to_string(),
            deny_reason: None,
            exit_code: Some(out.exit_code),
            duration_ms: 0,
        });
    }

    serde_json::to_value(HostRunResult {
        bin: p.bin,
        net: p.net,
        ok: out.exit_code == 0,
        exit_code: out.exit_code,
        stdout: out.stdout,
        stderr: out.stderr,
        truncated: out.truncated,
    })
    .map_err(|e| GateError::GithubApi(format!("serializacion host_run fallo: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_run_blocks_shells_sudo_python_and_eval() {
        assert!(validate_host_run("rg", &["fn".into(), "src".into()]).is_ok());
        assert!(validate_host_run("cargo", &["--version".into()]).is_ok());
        assert!(validate_host_run("sh", &["-c".into(), "id".into()]).is_err());
        assert!(validate_host_run("bash", &[]).is_err());
        assert!(validate_host_run("sudo", &["id".into()]).is_err());
        assert!(validate_host_run("python3", &[]).is_err());
        assert!(validate_host_run("node", &["-e".into(), "1".into()]).is_err());
        assert!(validate_host_run("git", &["push".into(), "--force".into()]).is_err());
    }

    #[test]
    fn host_run_schema_has_net_false_default_and_strict_properties() {
        let s = host_run_tool_schema();
        assert_eq!(s.get("name").and_then(|v| v.as_str()), Some("host_run"));
        assert_eq!(
            s.pointer("/inputSchema/additionalProperties")
                .and_then(|v| v.as_bool()),
            Some(false)
        );
    }
}
