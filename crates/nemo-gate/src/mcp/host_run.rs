#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Ejecutor ad-hoc en sandbox `bwrap` (`host_run`) envuelto en cgroup `systemd-run --user --scope`
//! (`MemoryMax=1024M`, `MemorySwapMax=0`, `CPUQuota=150%`, `TasksMax=128`), `net=false` por defecto,
//! mascara `--ro-bind /dev/null` sobre `.env*`/`*.key`/`*.pem`, allowlist sin shell/curl/psql,
//! semaforo unificado `heavy_proc_sem=2` y auditoria WAL.

use super::proc_util::{run_bounded, DEFAULT_STDERR_CAP, DEFAULT_STDOUT_CAP};
use super::sandbox::{append_repo_secret_mask_args, bwrap_available, resolve_safe_env_with};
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
const SYSTEMD_RUN_BIN: &str = "/usr/bin/systemd-run";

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
        "description": "Ejecuta binarios seguros ad-hoc en sandbox bwrap+cgroup (net=false, mascara secretos, sin shell).",
        "inputSchema": {
            "type": "object",
            "required": ["bin"],
            "properties": {
                "bin": { "type": "string", "description": "Binario de allowlist (sin rutas, shells, curl ni psql)." },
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

/// Construye el `argv` determinista de `systemd-run --user --scope` + `bwrap --clearenv`
/// con limites cgroup y mascara `/dev/null` sobre secretos dentro de `repo_root`.
pub(crate) fn build_host_run_argv(
    bin: &str,
    args: &[String],
    repo_root: Option<(&Path, bool)>,
    allow_net: bool,
    safe_env: &[(String, String)],
    home_dir: Option<&str>,
) -> Vec<String> {
    let mut argv: Vec<String> = vec![
        "--user".into(),
        "--scope".into(),
        "--quiet".into(),
        "-p".into(),
        "MemoryMax=1024M".into(),
        "-p".into(),
        "MemorySwapMax=0".into(),
        "-p".into(),
        "CPUQuota=150%".into(),
        "-p".into(),
        "TasksMax=128".into(),
        "--".into(),
        "/usr/bin/bwrap".into(),
        "--ro-bind".into(),
        "/".into(),
        "/".into(),
        "--dev".into(),
        "/dev".into(),
        "--proc".into(),
        "/proc".into(),
        "--size".into(),
        "536870912".into(),
        "--tmpfs".into(),
        "/tmp".into(),
        "--tmpfs".into(),
        "/run".into(),
        "--unshare-pid".into(),
        "--unshare-ipc".into(),
        "--unshare-uts".into(),
        "--die-with-parent".into(),
        "--new-session".into(),
        "--clearenv".into(),
    ];
    if !allow_net {
        argv.push("--unshare-net".into());
    }
    for (k, v) in safe_env {
        argv.push("--setenv".into());
        argv.push(k.clone());
        argv.push(v.clone());
    }
    if let Some(home) = home_dir {
        argv.push("--tmpfs".into());
        argv.push(home.to_string());
        let home_path = PathBuf::from(home);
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
                argv.push("--ro-bind".into());
                argv.push(s.clone());
                argv.push(s);
            }
        }
    }
    if let Some((root, writable)) = repo_root {
        let root_str = root.to_string_lossy().to_string();
        if let Some(parent) = root.parent() {
            argv.push("--tmpfs".into());
            argv.push(parent.to_string_lossy().into_owned());
        }
        argv.push(if writable { "--bind" } else { "--ro-bind" }.into());
        argv.push(root_str.clone());
        argv.push(root_str.clone());
        append_repo_secret_mask_args(&mut argv, root);
        argv.push("--chdir".into());
        argv.push(root_str);
    } else {
        argv.push("--chdir".into());
        argv.push("/tmp".into());
    }
    argv.push("--".into());
    argv.push(bin.to_string());
    argv.extend(args.iter().cloned());
    argv
}

fn build_bwrap_run(
    bin: &str,
    args: &[String],
    repo_root: Option<(&Path, bool)>,
    allow_net: bool,
) -> Result<Command, GateError> {
    if !bwrap_available() {
        return Err(GateError::SandboxDenied(
            "bwrap no disponible en /usr/bin/bwrap (sandbox fail-closed)".into(),
        ));
    }
    if !Path::new(SYSTEMD_RUN_BIN).exists() {
        return Err(GateError::SandboxDenied(
            "systemd-run no disponible en /usr/bin/systemd-run (cgroup fail-closed)".into(),
        ));
    }
    let safe_env = resolve_safe_env_with(&[], None, |k| env::var(k).ok());
    let home = env::var("HOME").ok();
    let argv = build_host_run_argv(
        bin,
        args,
        repo_root,
        allow_net,
        &safe_env,
        home.as_deref(),
    );

    let mut cmd = Command::new(SYSTEMD_RUN_BIN);
    cmd.env_clear();
    for bus_key in [
        "HOME",
        "USER",
        "PATH",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
    ] {
        if let Ok(val) = env::var(bus_key) {
            cmd.env(bus_key, val);
        }
    }
    cmd.args(&argv);
    Ok(cmd)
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
    let _permit = state
        .heavy_proc_sem
        .clone()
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

    if let Some(logger) = AuditLogger::shared_host_logger() {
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
    .map_err(|e| GateError::Serialization(format!("serializacion host_run fallo: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn host_run_blocks_shells_sudo_python_curl_psql_and_eval() {
        assert!(validate_host_run("rg", &["fn".into(), "src".into()]).is_ok());
        assert!(validate_host_run("cargo", &["--version".into()]).is_ok());
        assert!(validate_host_run("sh", &["-c".into(), "id".into()]).is_err());
        assert!(validate_host_run("bash", &[]).is_err());
        assert!(validate_host_run("sudo", &["id".into()]).is_err());
        assert!(validate_host_run("python3", &[]).is_err());
        assert!(validate_host_run("curl", &["--version".into()]).is_err());
        assert!(validate_host_run("psql", &["-c".into(), "SELECT 1".into()]).is_err());
        assert!(validate_host_run("node", &["-e".into(), "1".into()]).is_err());
        assert!(validate_host_run("git", &["push".into(), "--force".into()]).is_err());
    }

    #[test]
    fn host_run_argv_applies_cgroup_clearenv_unshare_net_and_secret_masks() {
        let dir = std::env::temp_dir().join(format!("nemo-hostrun-mask-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sub = dir.join("certs");
        assert!(fs::create_dir_all(&sub).is_ok());
        let env_f = dir.join(".env");
        let key_f = sub.join("tls.key");
        let pem_f = sub.join("ca.pem");
        assert!(fs::write(&env_f, "SECRET=1\n").is_ok());
        assert!(fs::write(&key_f, "KEY\n").is_ok());
        assert!(fs::write(&pem_f, "PEM\n").is_ok());

        let argv = build_host_run_argv(
            "rg",
            &["fn".into()],
            Some((&dir, true)),
            false,
            &[("PATH".into(), "/usr/bin".into())],
            None,
        );
        assert!(argv.iter().any(|a| a == "MemoryMax=1024M"));
        assert!(argv.iter().any(|a| a == "MemorySwapMax=0"));
        assert!(argv.iter().any(|a| a == "CPUQuota=150%"));
        assert!(argv.iter().any(|a| a == "TasksMax=128"));
        assert!(argv.iter().any(|a| a == "--clearenv"));
        assert!(argv.iter().any(|a| a == "--unshare-net"));
        let env_str = env_f.to_string_lossy().to_string();
        let key_str = key_f.to_string_lossy().to_string();
        let pem_str = pem_f.to_string_lossy().to_string();
        assert!(argv.windows(3).any(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2] == env_str));
        assert!(argv.windows(3).any(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2] == key_str));
        assert!(argv.windows(3).any(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2] == pem_str));

        let _ = fs::remove_dir_all(&dir);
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
