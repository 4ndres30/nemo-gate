#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Puertas locales (`run_local_gate`) en sandbox `bwrap` (Rust + Node/TS `pnpm_*` + `.nemo/gates.yaml`)
//! y persistencia CAS FNV-1a de `.nemo/STATE.sil` (`ctx_resume` / `ctx_checkpoint`).

use super::sandbox::{build_gate_command, resolve_host_cargo_bin, run_child_bounded};
use super::{from_value, normalize_slug, to_value, AppState};
use crate::mcp_tools::{
    CtxCheckpointParams, CtxCheckpointResult, CtxResumeParams, CtxResumeResult,
    RunLocalGateParams, RunLocalGateResult,
};
use nemo_core::error::GateError;
use nemo_core::types::RepoSlug;
use serde_json::Value;
use std::fs;
use std::path::Path;
use tokio::sync::oneshot;

/// Tamano maximo de stdout/stderr retenido por puerta local (16 KiB).
const LOCAL_GATE_MAX_TAIL_BYTES: usize = 16 * 1024;

/// Valida un argv de `.nemo/gates.yaml` contra una allowlist estricta de binarios
/// Rust y Node/TS. Rechaza shells, `-c`, `-e`/`--eval`, traversal `..` y binarios fuera de lista.
pub(super) fn validate_argv(argv: &[String]) -> Result<(), GateError> {
    if argv.is_empty() {
        return Err(GateError::PolicyDenied(
            "comando vacio en gates.yaml".to_string(),
        ));
    }
    let bin = argv[0].as_str();
    if bin.contains("..") {
        return Err(GateError::PolicyDenied(format!(
            "ruta de binario prohibida: {bin}"
        )));
    }
    let allowed = matches!(
        bin,
        "cargo"
            | "rustc"
            | "rustfmt"
            | "cargo-nextest"
            | "./scripts/gate.sh"
            | "pnpm"
            | "node"
            | "npx"
            | "tsc"
            | "vitest"
            | "eslint"
            | "prettier"
    );
    if !allowed {
        return Err(GateError::PolicyDenied(format!(
            "binario no permitido en gates.yaml: {bin}"
        )));
    }
    for arg in &argv[1..] {
        let a = arg.as_str();
        if a == "-c" || a == "-e" || a == "--eval" || a == "-p" && bin == "node" {
            return Err(GateError::PolicyDenied(format!(
                "argumento prohibido en gate: {a}"
            )));
        }
    }
    Ok(())
}

/// Resuelve un preset integrado (Rust o Node/TS `pnpm_*`).
pub(super) fn resolve_builtin_gate(gate: &str) -> Result<(String, Vec<String>), GateError> {
    match gate {
        "check" => Ok((
            "cargo".to_string(),
            vec![
                "check".to_string(),
                "--workspace".to_string(),
                "--all-targets".to_string(),
            ],
        )),
        "clippy" => Ok((
            "cargo".to_string(),
            vec![
                "clippy".to_string(),
                "--workspace".to_string(),
                "--all-targets".to_string(),
                "--".to_string(),
                "-D".to_string(),
                "warnings".to_string(),
            ],
        )),
        "test" => {
            if resolve_host_cargo_bin("cargo-nextest").is_some() {
                Ok((
                    "cargo".to_string(),
                    vec![
                        "nextest".to_string(),
                        "run".to_string(),
                        "--workspace".to_string(),
                        "--no-fail-fast".to_string(),
                    ],
                ))
            } else {
                Ok((
                    "cargo".to_string(),
                    vec!["test".to_string(), "--workspace".to_string()],
                ))
            }
        }
        "build_silicon" => Ok((
            "cargo".to_string(),
            vec!["build".to_string(), "--release".to_string()],
        )),
        "gate_fast" => Ok((
            "./scripts/gate.sh".to_string(),
            vec!["--fast".to_string()],
        )),
        "gate_full" => Ok((
            "./scripts/gate.sh".to_string(),
            vec!["--full".to_string()],
        )),
        "gate_release" => Ok((
            "./scripts/gate.sh".to_string(),
            vec!["--full".to_string(), "--release".to_string()],
        )),
        "pnpm_lint" => Ok(("pnpm".to_string(), vec!["run".into(), "lint".into()])),
        "pnpm_typecheck" => Ok(("pnpm".to_string(), vec!["run".into(), "typecheck".into()])),
        "pnpm_build" => Ok(("pnpm".to_string(), vec!["run".into(), "build".into()])),
        "pnpm_test" => Ok(("pnpm".to_string(), vec!["test".into()])),
        "pnpm_check" => Ok(("pnpm".to_string(), vec!["run".into(), "check".into()])),
        other => Err(GateError::PolicyDenied(format!(
            "gate no permitida: {other} (use check, clippy, test, build_silicon, gate_fast, gate_full, gate_release, pnpm_* o .nemo/gates.yaml)"
        ))),
    }
}

/// Genera un resumen de 3 lineas de `.nemo/STATE.sil` para inyeccion en `dispatch_opencode`.
pub(super) fn summarize_state_3lines(state_hash: &str, content: &str) -> String {
    let mut lines: Vec<String> = Vec::with_capacity(3);
    lines.push(format!("@state_hash={state_hash}"));
    for raw in content.lines() {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with("@phase")
            || t.starts_with("@status")
            || t.starts_with("@next")
            || t.starts_with("phase")
            || t.starts_with("next")
        {
            lines.push(t.chars().take(120).collect());
            if lines.len() == 3 {
                break;
            }
        }
    }
    while lines.len() < 3 {
        lines.push("@note=none".to_string());
    }
    lines.join("\n")
}

impl AppState {
    pub(super) async fn tool_run_local_gate(&self, params: Value) -> Result<Value, GateError> {
        let p: RunLocalGateParams = from_value(params.clone()).map_err(|error| {
            GateError::InvalidParams(format!("parametros run_local_gate invalidos: {error}"))
        })?;
        let target = crate::peer::TargetNode::parse(p.target_node.as_deref())?;
        if let Some(remote_res) =
            crate::peer::maybe_forward_to_peer(target, "run_local_gate", &params).await?
        {
            return Ok(remote_res);
        }
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str)
            .map_err(|error| GateError::PolicyDenied(format!("repo invalido: {error}")))?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        let repo_root = policy.local_path(&slug).ok_or_else(|| {
            GateError::PolicyDenied(format!("repo sin local_path: {}", slug.as_str()))
        })?;

        let gate_commands = super::gates::load_gate_commands(Path::new(repo_root))?;
        let (cmd_binary, cmd_args): (String, Vec<String>) =
            if let Some(argv) = gate_commands.get(p.gate.as_str()) {
                validate_argv(argv)?;
                (argv[0].clone(), argv[1..].to_vec())
            } else {
                resolve_builtin_gate(p.gate.as_str())?
            };

        const TIMEOUT_SECS: u64 = 180;

        let _heavy_permit = self
            .heavy_proc_sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| GateError::ConcurrencyCap("heavy_proc_sem cerrado".into()))?;
        let repo_lock = self.repo_lock(slug.as_str());
        let _repo_guard = repo_lock.lock().await;

        let mut cmd = build_gate_command(Path::new(repo_root), &cmd_binary, &cmd_args)?;
        let child = cmd.kill_on_drop(true).spawn().map_err(|error| {
            GateError::GateBuildFail(format!(
                "no se pudo ejecutar {} {}: {error}",
                cmd_binary,
                cmd_args.join(" ")
            ))
        })?;

        let (_cancel_tx, cancel_rx) = oneshot::channel::<()>();
        let (ok, exit_code, stdout, stderr, truncated, _effective) =
            run_child_bounded(child, TIMEOUT_SECS, LOCAL_GATE_MAX_TAIL_BYTES, &[], cancel_rx)
                .await?;

        to_value(RunLocalGateResult {
            repo: p.repo,
            gate: p.gate,
            ok,
            exit_code,
            stdout,
            stderr,
            truncated,
        })
    }

    /// Lee `.nemo/STATE.sil` de un repositorio y devuelve su hash FNV-1a (CAS) y resumen de 3 lineas.
    pub(super) async fn tool_ctx_resume(&self, params: Value) -> Result<Value, GateError> {
        let p: CtxResumeParams = from_value(params).map_err(|error| {
            GateError::InvalidParams(format!("parametros ctx_resume invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str)
            .map_err(|error| GateError::PolicyDenied(format!("repo invalido: {error}")))?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        let repo_root = policy.local_path(&slug).ok_or_else(|| {
            GateError::PolicyDenied(format!("repo sin local_path: {}", slug.as_str()))
        })?;

        let state_path = Path::new(repo_root).join(".nemo/STATE.sil");
        if !state_path.is_file() {
            return to_value(CtxResumeResult {
                repo: p.repo,
                exists: false,
                state_hash: String::new(),
                summary_3lines: "@state_hash=empty\n@phase=unset\n@next=unset".to_string(),
                content: String::new(),
            });
        }
        let content = fs::read_to_string(&state_path).map_err(|error| {
            GateError::GitExec(format!("no se pudo leer .nemo/STATE.sil: {error}"))
        })?;
        let state_hash = format!("{:016x}", Self::fnv1a_64(content.as_bytes()));
        let summary_3lines = summarize_state_3lines(&state_hash, &content);
        to_value(CtxResumeResult {
            repo: p.repo,
            exists: true,
            state_hash,
            summary_3lines,
            content,
        })
    }

    /// Actualiza `.nemo/STATE.sil` de forma atomica (tmp + rename) verificando
    /// `expected_hash` (FNV-1a 64-bit CAS).
    pub(super) async fn tool_ctx_checkpoint(&self, params: Value) -> Result<Value, GateError> {
        let p: CtxCheckpointParams = from_value(params).map_err(|error| {
            GateError::InvalidParams(format!("parametros ctx_checkpoint invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str)
            .map_err(|error| GateError::PolicyDenied(format!("repo invalido: {error}")))?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        policy.check_writable(&slug)?;
        let repo_root = policy.local_path(&slug).ok_or_else(|| {
            GateError::PolicyDenied(format!("repo sin local_path: {}", slug.as_str()))
        })?;

        let repo_lock = self.repo_lock(slug.as_str());
        let _repo_guard = repo_lock.lock().await;

        let nemo_dir = Path::new(repo_root).join(".nemo");
        let state_path = nemo_dir.join("STATE.sil");
        let current_hash = if state_path.is_file() {
            let cur = fs::read(&state_path).map_err(|error| {
                GateError::GitExec(format!("no se pudo leer .nemo/STATE.sil: {error}"))
            })?;
            format!("{:016x}", Self::fnv1a_64(&cur))
        } else {
            String::new()
        };

        if current_hash != p.expected_hash {
            return Err(GateError::StateCas(format!(
                "CAS mismatch en .nemo/STATE.sil: esperado='{}', actual='{}'",
                p.expected_hash, current_hash
            )));
        }

        fs::create_dir_all(&nemo_dir)
            .map_err(|error| GateError::GitExec(format!("no se pudo crear .nemo/: {error}")))?;
        let tmp_path = nemo_dir.join(format!(".STATE.sil.tmp.{}", std::process::id()));
        fs::write(&tmp_path, p.content.as_bytes()).map_err(|error| {
            GateError::GitExec(format!("no se pudo escribir temporal de STATE.sil: {error}"))
        })?;
        fs::rename(&tmp_path, &state_path).map_err(|error| {
            let _ = fs::remove_file(&tmp_path);
            GateError::GitExec(format!("no se pudo reemplazar .nemo/STATE.sil: {error}"))
        })?;

        let new_hash = format!("{:016x}", Self::fnv1a_64(p.content.as_bytes()));
        to_value(CtxCheckpointResult {
            repo: p.repo,
            prev_hash: current_hash,
            new_hash,
            bytes: p.content.len(),
        })
    }

    pub(super) fn read_state_header(repo_root: &Path) -> Option<String> {
        let state_path = repo_root.join(".nemo/STATE.sil");
        let content = fs::read_to_string(state_path).ok()?;
        let hash = format!("{:016x}", Self::fnv1a_64(content.as_bytes()));
        Some(summarize_state_3lines(&hash, &content))
    }

    /// Hash FNV-1a de 64 bits sobre `bytes`.
    pub(crate) fn fnv1a_64(bytes: &[u8]) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2323;
        for &byte in bytes {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_argv_allows_rust_and_node_blocks_shells_and_eval() {
        assert!(validate_argv(&["pnpm".into(), "run".into(), "build".into()]).is_ok());
        assert!(validate_argv(&["vitest".into(), "run".into()]).is_ok());
        assert!(validate_argv(&["tsc".into(), "--noEmit".into()]).is_ok());
        assert!(validate_argv(&["sh".into(), "-c".into(), "id".into()]).is_err());
        assert!(validate_argv(&["python3".into(), "a.py".into()]).is_err());
        assert!(validate_argv(&["node".into(), "-e".into(), "1+1".into()]).is_err());
        assert!(validate_argv(&["node".into(), "--eval".into(), "1+1".into()]).is_err());
    }

    #[test]
    fn resolve_builtin_gate_supports_pnpm_presets() {
        assert_eq!(
            resolve_builtin_gate("pnpm_build").ok(),
            Some(("pnpm".to_string(), vec!["run".into(), "build".into()]))
        );
        assert_eq!(
            resolve_builtin_gate("pnpm_typecheck").ok(),
            Some(("pnpm".to_string(), vec!["run".into(), "typecheck".into()]))
        );
        assert_eq!(
            resolve_builtin_gate("pnpm_lint").ok(),
            Some(("pnpm".to_string(), vec!["run".into(), "lint".into()]))
        );
        assert_eq!(
            resolve_builtin_gate("pnpm_test").ok(),
            Some(("pnpm".to_string(), vec!["test".into()]))
        );
        assert_eq!(
            resolve_builtin_gate("pnpm_check").ok(),
            Some(("pnpm".to_string(), vec!["run".into(), "check".into()]))
        );
        assert!(resolve_builtin_gate("rm_rf").is_err());
    }

    #[test]
    fn resolve_builtin_gate_supports_gate_sh_presets() {
        assert_eq!(
            resolve_builtin_gate("gate_fast").ok(),
            Some(("./scripts/gate.sh".to_string(), vec!["--fast".to_string()]))
        );
        assert_eq!(
            resolve_builtin_gate("gate_full").ok(),
            Some(("./scripts/gate.sh".to_string(), vec!["--full".to_string()]))
        );
        assert_eq!(
            resolve_builtin_gate("gate_release").ok(),
            Some((
                "./scripts/gate.sh".to_string(),
                vec!["--full".to_string(), "--release".to_string()]
            ))
        );
    }
}
