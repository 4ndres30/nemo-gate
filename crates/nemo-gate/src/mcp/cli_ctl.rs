#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Ejecutor controlado sin shell (`no_shell=true`, `argv` puro) para CLIs del host:
//! `inventory`, `supabase`, `gam`, `gcloud`, `cloudflared`, `wrangler`, `gh`,
//! `docker`, `gitleaks`, `tailscale`, `pnpm`, `node`, `psql`.
//! Aplica resolucion determinista de binarios, redaccion de secretos, endurecimiento
//! especifico por CLI (RO en docker/psql/tailscale, bloqueo eval en node y secret en wrangler)
//! y bloqueo de verbos destructivos.

use crate::mcp::{normalize_slug, AppState};
use nemo_core::audit::{AuditInput, AuditLogger};
use nemo_core::error::GateError;
use nemo_core::types::RepoSlug;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;
use std::time::Duration;
use tokio::process::Command;

const DEFAULT_TIMEOUT_SECS: u64 = 45;
const MIN_TIMEOUT_SECS: u64 = 5;
const MAX_TIMEOUT_SECS: u64 = 120;
const MAX_ARGS: usize = 32;
const MAX_ARG_LEN: usize = 512;

const BLOCKED_VERBS: &[&str] = &[
    "delete",
    "destroy",
    "drop",
    "reset",
    "prune",
    "wipe",
    "rm",
    "rmi",
    "remove",
    "unset",
    "purge",
    "truncate",
    "kill",
    "terminate",
    "revoke",
    "logout",
];

const BLOCKED_FLAGS: &[&str] = &[
    "--privileged",
    "--force",
    "--no-verify",
    "--pid=host",
    "--network=host",
];

const DOCKER_RO_SUBCMDS: &[&str] = &[
    "ps", "images", "inspect", "logs", "stats", "info", "version", "top", "port", "diff",
    "history", "events",
];

const TAILSCALE_RO_SUBCMDS: &[&str] = &[
    "status", "ip", "ping", "netcheck", "version", "whois", "dns",
];

const PSQL_BLOCKED_SQL: &[&str] = &[
    "insert ", "update ", "delete ", "drop ", "alter ", "create ", "truncate ", "grant ",
    "revoke ", "copy ", "vacuum", "set role", "reset role", "do ", "call ", "\\!", "\\copy",
];

const NODE_BLOCKED_FLAGS: &[&str] = &[
    "-e",
    "--eval",
    "-p",
    "--print",
    "-i",
    "--interactive",
    "--inspect",
    "--inspect-brk",
    "-r",
    "--require",
    "--import",
    "--loader",
];

const WRANGLER_BLOCKED_SUBCMDS: &[&str] = &["secret", "login", "rollback", "r2"];

const PNPM_BLOCKED_SUBCMDS: &[&str] = &["dlx", "publish", "login", "config", "setup", "self-update"];

const INVENTORY_BINS: &[&str] = &[
    "supabase",
    "gam",
    "gcloud",
    "cloudflared",
    "wrangler",
    "gh",
    "docker",
    "gitleaks",
    "psql",
    "pnpm",
    "node",
    "sccache",
    "cargo-nextest",
    "rg",
    "jq",
    "opencode",
    "agy",
    "tailscale",
    "playwright",
];

/// CLI objetivo soportada por `cli_ctl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliTarget {
    Inventory,
    Supabase,
    Gam,
    Gcloud,
    Cloudflared,
    Wrangler,
    Gh,
    Docker,
    Gitleaks,
    Tailscale,
    Pnpm,
    Node,
    Psql,
}

impl CliTarget {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Inventory => "inventory",
            Self::Supabase => "supabase",
            Self::Gam => "gam",
            Self::Gcloud => "gcloud",
            Self::Cloudflared => "cloudflared",
            Self::Wrangler => "wrangler",
            Self::Gh => "gh",
            Self::Docker => "docker",
            Self::Gitleaks => "gitleaks",
            Self::Tailscale => "tailscale",
            Self::Pnpm => "pnpm",
            Self::Node => "node",
            Self::Psql => "psql",
        }
    }
}

/// Parametros de la herramienta MCP `cli_ctl`.
#[derive(Debug, Clone, Deserialize)]
pub struct CliCtlParams {
    pub cli: CliTarget,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

/// Estado de un binario en el inventario del host.
#[derive(Debug, Clone, Serialize)]
pub struct BinaryEntry {
    pub name: &'static str,
    pub installed: bool,
    pub path: Option<String>,
}

/// Resultado de ejecucion de `cli_ctl`.
#[derive(Debug, Clone, Serialize)]
pub struct CliCtlResult {
    pub cli: &'static str,
    pub bin_path: String,
    pub ok: bool,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

/// Esquema JSON-RPC MCP de la herramienta `cli_ctl`.
pub fn cli_ctl_tool_schema() -> Value {
    serde_json::json!({
        "name": "cli_ctl",
        "description": "Ejecutor controlado sin shell para CLIs del host (inventory, supabase, gam, gcloud, cloudflared, wrangler, gh, docker RO, gitleaks, tailscale RO, pnpm, node, psql RO) con redaccion de secretos.",
        "inputSchema": {
            "type": "object",
            "required": ["cli"],
            "properties": {
                "cli": {
                    "type": "string",
                    "enum": [
                        "inventory",
                        "supabase",
                        "gam",
                        "gcloud",
                        "cloudflared",
                        "wrangler",
                        "gh",
                        "docker",
                        "gitleaks",
                        "tailscale",
                        "pnpm",
                        "node",
                        "psql"
                    ]
                },
                "args": {
                    "type": "array",
                    "items": { "type": "string" },
                    "maxItems": 32
                },
                "repo": { "type": "string" },
                "timeout_secs": { "type": "integer", "minimum": 5, "maximum": 120 }
            },
            "additionalProperties": false
        }
    })
}

fn candidate_search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        let h = PathBuf::from(home);
        dirs.push(h.join(".local/bin"));
        dirs.push(h.join(".local/share/pnpm"));
        dirs.push(h.join(".cargo/bin"));
        dirs.push(h.join(".opencode/bin"));
    }
    dirs.push(PathBuf::from("/usr/local/bin"));
    dirs.push(PathBuf::from("/usr/bin"));
    dirs.push(PathBuf::from("/bin"));
    if let Ok(path_env) = std::env::var("PATH") {
        for entry in std::env::split_paths(&path_env) {
            if !entry.as_os_str().is_empty() && !dirs.contains(&entry) {
                dirs.push(entry);
            }
        }
    }
    dirs
}

fn resolve_cli_binary(bin: &str) -> Option<PathBuf> {
    for dir in candidate_search_dirs() {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn build_child_path() -> String {
    let dirs = candidate_search_dirs();
    let joined: Vec<String> = dirs
        .into_iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    joined.join(":")
}

fn validate_args(args: &[String]) -> Result<(), GateError> {
    if args.is_empty() {
        return Err(GateError::InvalidParams(
            "cli_ctl requiere al menos un argumento en args".to_string(),
        ));
    }
    if args.len() > MAX_ARGS {
        return Err(GateError::InvalidParams(format!(
            "demasiados argumentos en args (maximo {MAX_ARGS})"
        )));
    }
    for raw in args {
        if raw.is_empty() || raw.len() > MAX_ARG_LEN {
            return Err(GateError::InvalidParams(format!(
                "argumento invalido (longitud 1..={MAX_ARG_LEN})"
            )));
        }
        if raw.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
            return Err(GateError::PolicyDenied(
                "argumento contiene caracteres de control no permitidos".to_string(),
            ));
        }
        let lower = raw.to_ascii_lowercase();
        for &flag in BLOCKED_FLAGS {
            if lower == flag || lower.starts_with(&format!("{flag}=")) {
                return Err(GateError::PolicyDenied(format!(
                    "flag bloqueado por politica de seguridad: {raw}"
                )));
            }
        }
        if !lower.starts_with('-') {
            for &verb in BLOCKED_VERBS {
                if lower == verb {
                    return Err(GateError::PolicyDenied(format!(
                        "subcomando destructivo bloqueado por politica: {raw}"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn validate_cli_specific(cli: CliTarget, args: &[String]) -> Result<(), GateError> {
    let first = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    match cli {
        CliTarget::Docker => {
            if !DOCKER_RO_SUBCMDS.contains(&first.as_str()) {
                return Err(GateError::PolicyDenied(format!(
                    "docker en cli_ctl es solo lectura; subcomando bloqueado: {first}"
                )));
            }
        }
        CliTarget::Tailscale => {
            if !TAILSCALE_RO_SUBCMDS.contains(&first.as_str()) {
                return Err(GateError::PolicyDenied(format!(
                    "tailscale en cli_ctl es solo lectura; subcomando bloqueado: {first}"
                )));
            }
        }
        CliTarget::Psql => {
            let mut has_host = false;
            let mut next_is_host = false;
            for raw in args {
                if next_is_host {
                    let h = raw.trim();
                    if !(h == "127.0.0.1" || h == "localhost" || h == "::1") {
                        return Err(GateError::PolicyDenied(format!(
                            "psql en cli_ctl solo permite host loopback (rechazado: {h})"
                        )));
                    }
                    has_host = true;
                    next_is_host = false;
                    continue;
                }
                if raw == "-h" || raw == "--host" {
                    next_is_host = true;
                    continue;
                }
                let lower = raw.to_ascii_lowercase();
                if let Some(h) = lower.strip_prefix("--host=") {
                    if !(h == "127.0.0.1" || h == "localhost" || h == "::1") {
                        return Err(GateError::PolicyDenied(format!(
                            "psql en cli_ctl solo permite host loopback (rechazado: {h})"
                        )));
                    }
                    has_host = true;
                }
                if lower == "-f"
                    || lower == "--file"
                    || lower.starts_with("--file=")
                    || lower == "-o"
                    || lower == "--output"
                    || lower.starts_with("--output=")
                {
                    return Err(GateError::PolicyDenied(format!(
                        "flag psql bloqueado por politica RO: {raw}"
                    )));
                }
                let compact = lower.replace(['\t', '\n', '\r'], " ");
                for &kw in PSQL_BLOCKED_SQL {
                    if compact.contains(kw) {
                        return Err(GateError::PolicyDenied(format!(
                            "operacion SQL de escritura bloqueada en psql RO: {kw}"
                        )));
                    }
                }
            }
            let _ = has_host;
        }
        CliTarget::Node => {
            for raw in args {
                let lower = raw.to_ascii_lowercase();
                for &flag in NODE_BLOCKED_FLAGS {
                    if lower == flag || lower.starts_with(&format!("{flag}=")) {
                        return Err(GateError::PolicyDenied(format!(
                            "flag node bloqueado por politica: {raw}"
                        )));
                    }
                }
            }
        }
        CliTarget::Wrangler => {
            if WRANGLER_BLOCKED_SUBCMDS.contains(&first.as_str()) {
                return Err(GateError::PolicyDenied(format!(
                    "subcomando wrangler bloqueado por politica: {first}"
                )));
            }
            for raw in args {
                if raw.eq_ignore_ascii_case("secret") {
                    return Err(GateError::PolicyDenied(
                        "wrangler secret bloqueado en cli_ctl".to_string(),
                    ));
                }
            }
        }
        CliTarget::Pnpm if PNPM_BLOCKED_SUBCMDS.contains(&first.as_str()) => {
            return Err(GateError::PolicyDenied(format!(
                "subcomando pnpm bloqueado por politica: {first}"
            )));
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
fn redact_secrets(input: &str) -> String {
    nemo_core::redact::redact_text(input).into_owned()
}

fn resolve_repo_cwd(state: &AppState, repo_opt: Option<&str>) -> Result<Option<PathBuf>, GateError> {
    let Some(repo_raw) = repo_opt else {
        return Ok(None);
    };
    let slug_str = normalize_slug(repo_raw);
    let slug = RepoSlug::new(&slug_str)
        .map_err(|e| GateError::PolicyDenied(format!("slug invalido: {e}")))?;
    let policy = state.load_policy()?;
    let local_path = policy
        .local_path(&slug)
        .ok_or_else(|| GateError::PolicyDenied(format!("repo sin local_path: {slug_str}")))?;
    let path = PathBuf::from(local_path);
    if !path.is_dir() {
        return Err(GateError::PolicyDenied(format!(
            "directorio local de repo inexistente: {slug_str}"
        )));
    }
    Ok(Some(path))
}

/// Despacha la herramienta MCP `cli_ctl`.
pub async fn handle_cli_ctl(state: &AppState, params: Value) -> Result<Value, GateError> {
    let p: CliCtlParams = serde_json::from_value(params)
        .map_err(|e| GateError::InvalidParams(format!("parametros cli_ctl invalidos: {e}")))?;

    if p.cli == CliTarget::Inventory {
        let entries: Vec<BinaryEntry> = INVENTORY_BINS
            .iter()
            .map(|&name| {
                let resolved = resolve_cli_binary(name);
                BinaryEntry {
                    name,
                    installed: resolved.is_some(),
                    path: resolved.map(|p| p.to_string_lossy().into_owned()),
                }
            })
            .collect();
        return serde_json::to_value(serde_json::json!({
            "cli": "inventory",
            "ok": true,
            "binaries": entries,
        }))
        .map_err(|e| GateError::GithubApi(format!("serializacion cli_ctl fallo: {e}")));
    }

    validate_args(&p.args)?;
    validate_cli_specific(p.cli, &p.args)?;
    let bin_name = p.cli.as_str();
    let bin_path = resolve_cli_binary(bin_name).ok_or_else(|| {
        GateError::PolicyDenied(format!(
            "CLI '{bin_name}' no instalada en el host (usa cli='inventory' para ver disponibles)"
        ))
    })?;
    let cwd = resolve_repo_cwd(state, p.repo.as_deref())?;
    let timeout_secs = p
        .timeout_secs
        .unwrap_or(DEFAULT_TIMEOUT_SECS)
        .clamp(MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS);

    let mut cmd = Command::new(&bin_path);
    cmd.env_clear();
    for key in [
        "HOME",
        "USER",
        "LANG",
        "LC_ALL",
        "TERM",
        "TMPDIR",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "XDG_RUNTIME_DIR",
    ] {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    if p.cli == CliTarget::Psql {
        cmd.env("PGOPTIONS", "-c default_transaction_read_only=on");
    }
    cmd.args(&p.args).env("PATH", build_child_path());
    if let Some(dir) = cwd.as_deref() {
        cmd.current_dir(dir);
    }

    let out = super::proc_util::run_bounded(
        cmd,
        Duration::from_secs(timeout_secs),
        super::proc_util::DEFAULT_STDOUT_CAP,
        super::proc_util::DEFAULT_STDERR_CAP,
        false,
    )
    .await?;

    let res = CliCtlResult {
        cli: bin_name,
        bin_path: bin_path.to_string_lossy().into_owned(),
        ok: out.exit_code == 0,
        exit_code: out.exit_code,
        stdout: out.stdout,
        stderr: out.stderr,
        truncated: out.truncated,
    };
    if let Some(logger) = AuditLogger::shared_host_logger() {
        let _ = logger.append(AuditInput {
            actor: "mcp".to_string(),
            layer: 2,
            tool: "cli_ctl".to_string(),
            action: bin_name.to_string(),
            scope: cwd
                .as_deref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "host".to_string()),
            keys_affected: p.args.iter().take(4).cloned().collect(),
            decision: if out.exit_code == 0 { "allow" } else { "error" }.to_string(),
            deny_reason: None,
            exit_code: Some(out.exit_code),
            duration_ms: 0,
        });
    }

    serde_json::to_value(res)
        .map_err(|e| GateError::Serialization(format!("serializacion cli_ctl fallo: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_destructive_subcommands_and_flags() {
        assert!(validate_args(&[]).is_err());
        assert!(validate_args(&["db".to_string(), "reset".to_string()]).is_err());
        assert!(validate_args(&["projects".to_string(), "delete".to_string()]).is_err());
        assert!(validate_args(&["system".to_string(), "prune".to_string()]).is_err());
        assert!(validate_args(&["run".to_string(), "--privileged".to_string()]).is_err());
        assert!(validate_args(&["push".to_string(), "--force".to_string()]).is_err());
        assert!(validate_args(&["status\nrm".to_string()]).is_err());
    }

    #[test]
    fn enforces_cli_specific_hardening() {
        assert!(validate_cli_specific(CliTarget::Docker, &["run".into(), "alpine".into()]).is_err());
        assert!(validate_cli_specific(CliTarget::Docker, &["exec".into(), "c1".into()]).is_err());
        assert!(validate_cli_specific(CliTarget::Docker, &["ps".into()]).is_ok());

        assert!(validate_cli_specific(CliTarget::Tailscale, &["up".into()]).is_err());
        assert!(validate_cli_specific(CliTarget::Tailscale, &["status".into()]).is_ok());

        assert!(validate_cli_specific(CliTarget::Psql, &["-c".into(), "DELETE FROM users".into()]).is_err());
        assert!(validate_cli_specific(CliTarget::Psql, &["-f".into(), "evil.sql".into()]).is_err());
        assert!(validate_cli_specific(CliTarget::Psql, &["-c".into(), "SELECT now()".into()]).is_ok());

        assert!(validate_cli_specific(CliTarget::Node, &["-e".into(), "process.exit(1)".into()]).is_err());
        assert!(validate_cli_specific(CliTarget::Node, &["--version".into()]).is_ok());

        assert!(validate_cli_specific(CliTarget::Wrangler, &["secret".into(), "put".into()]).is_err());
        assert!(validate_cli_specific(CliTarget::Wrangler, &["whoami".into()]).is_ok());

        assert!(validate_cli_specific(CliTarget::Pnpm, &["dlx".into(), "pkg".into()]).is_err());
        assert!(validate_cli_specific(CliTarget::Pnpm, &["--version".into()]).is_ok());
    }

    #[test]
    fn allows_safe_cli_invocations() {
        assert!(validate_args(&["status".to_string()]).is_ok());
        assert!(validate_args(&["projects".to_string(), "list".to_string()]).is_ok());
        assert!(validate_args(&["functions".to_string(), "list".to_string()]).is_ok());
        assert!(validate_args(&["ps".to_string(), "--format".to_string(), "json".to_string()]).is_ok());
    }

    #[test]
    fn redacts_known_secret_prefixes_and_bearer() {
        let fake_bearer = "demo000000000000";
        let fake_sbp = format!("{}{}", "sbp_", "0".repeat(16));
        let fake_jwt = format!("{}{}", "eyJhbGci", "A".repeat(16));
        let sample = format!("Authorization: Bearer {fake_bearer} val={fake_sbp} j={fake_jwt}");
        let clean = redact_secrets(&sample);
        assert!(!clean.contains(fake_bearer));
        assert!(!clean.contains(&fake_sbp));
        assert!(!clean.contains(&fake_jwt));
        assert!(clean.contains("Bearer [REDACTED]"));
    }

    #[test]
    fn cli_ctl_schema_has_expected_name_and_enum() {
        let s = cli_ctl_tool_schema();
        assert_eq!(s.get("name").and_then(|v| v.as_str()), Some("cli_ctl"));
    }
}
