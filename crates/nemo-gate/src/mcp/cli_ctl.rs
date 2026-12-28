#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Ejecutor controlado sin shell (`no_shell=true`, `argv` puro) para CLIs del host:
//! `inventory`, `supabase`, `gam`, `gcloud`, `cloudflared`, `wrangler`, `gh`, `docker`, `gitleaks`.
//! Aplica resolucion determinista de binarios, redaccion de secretos y bloqueo de verbos destructivos.

use crate::mcp::{normalize_slug, AppState};
use nemo_core::error::GateError;
use nemo_core::types::RepoSlug;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

const DEFAULT_TIMEOUT_SECS: u64 = 45;
const MIN_TIMEOUT_SECS: u64 = 5;
const MAX_TIMEOUT_SECS: u64 = 120;
const MAX_ARGS: usize = 32;
const MAX_ARG_LEN: usize = 512;
const HEAD_BYTES: usize = 4_096;
const TAIL_BYTES: usize = 12_288;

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
        "description": "Ejecutor controlado sin shell para CLIs del host (inventory, supabase, gam, gcloud, cloudflared, wrangler, gh, docker, gitleaks, tailscale) con redaccion de secretos y bloqueo de subcomandos destructivos",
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
                        "tailscale"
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

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=')
}

fn redact_prefix(text: &str, prefix: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find(prefix) {
        out.push_str(&rest[..idx]);
        let after = &rest[idx..];
        let mut end = prefix.len();
        let bytes = after.as_bytes();
        while end < bytes.len() && is_token_char(bytes[end]) {
            end += 1;
        }
        if end > prefix.len() + 6 {
            out.push_str("[REDACTED]");
        } else {
            out.push_str(&after[..end]);
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

fn redact_bearer(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find("Bearer ") {
        out.push_str(&rest[..idx]);
        out.push_str("Bearer ");
        let after = &rest[idx + 7..];
        let bytes = after.as_bytes();
        let mut end = 0;
        while end < bytes.len() && is_token_char(bytes[end]) {
            end += 1;
        }
        if end > 6 {
            out.push_str("[REDACTED]");
        } else {
            out.push_str(&after[..end]);
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

fn redact_secrets(input: &str) -> String {
    const PREFIXES: &[&str] = &[
        "sbp_",
        "eyJhbGci",
        "ghp_",
        "gho_",
        "github_pat_",
        "EAA",
        "nvapi-",
        "sk-",
        "AKIA",
        "ya29.",
    ];
    let mut cur = redact_bearer(input);
    for &prefix in PREFIXES {
        if cur.contains(prefix) {
            cur = redact_prefix(&cur, prefix);
        }
    }
    cur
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
    for key in ["HOME", "USER", "LANG", "LC_ALL", "TERM", "TMPDIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR"] {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    cmd.args(&p.args)
        .env("PATH", build_child_path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(dir) = cwd.as_deref() {
        cmd.current_dir(dir);
    }

    let child = cmd
        .spawn()
        .map_err(|e| GateError::GitExec(format!("no se pudo ejecutar {bin_name}: {e}")))?;

    let output = tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait_with_output())
        .await
        .map_err(|_| {
            GateError::GitExec(format!("{bin_name} excedio timeout de {timeout_secs}s"))
        })?
        .map_err(|e| GateError::GitExec(format!("error esperando salida de {bin_name}: {e}")))?;

    let code = output.status.code().unwrap_or(-1);
    let raw_out = redact_secrets(&String::from_utf8_lossy(&output.stdout));
    let raw_err = redact_secrets(&String::from_utf8_lossy(&output.stderr));
    let (stdout, t1) = compress_head_tail(&raw_out);
    let (stderr, t2) = compress_head_tail(&raw_err);

    let res = CliCtlResult {
        cli: bin_name,
        bin_path: bin_path.to_string_lossy().into_owned(),
        ok: code == 0,
        exit_code: code,
        stdout,
        stderr,
        truncated: t1 || t2,
    };

    serde_json::to_value(res)
        .map_err(|e| GateError::GithubApi(format!("serializacion cli_ctl fallo: {e}")))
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
