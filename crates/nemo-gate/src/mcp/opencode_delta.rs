#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Auditoria delta FNV-1a, rollback automatico en violaciones de alcance/politica
//! y telemetria compacta `sil/1` para trabajos `dispatch_opencode` / `dispatch_agy`.

use super::AppState;
use nemo_core::audit::{AuditInput, AuditLogger};
use nemo_core::error::GateError;
use nemo_core::git_cli;
use nemo_core::policy::Policy;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Stdio;

/// Resultado de auditoria delta tras ejecutar OpenCode / Agy.
pub(super) struct DeltaAuditOutcome {
    pub files_touched: Vec<String>,
    pub violation: Option<GateError>,
    pub rolled_back: bool,
}

/// Resumen normalizado del cierre de un job (compartido por modo sincrono y asincrono).
pub(super) struct RunOutcomeSummary {
    pub final_ok: bool,
    pub status: String,
    pub first_err: Option<String>,
    pub error: Option<String>,
    pub wire_sil: String,
}

/// Registra un rollback delta en el WAL append-only `audit.jsonl` (0600, cadena SHA-256).
pub(super) fn append_rollback_audit(
    job_id: Option<&str>,
    repo_root: &str,
    ok: bool,
    files_touched: &[String],
    touched_forbidden: &[String],
) {
    let Some(logger) = AuditLogger::shared_host_logger() else {
        return;
    };
    let rec = AuditInput {
        actor: "nemo-gate".to_string(),
        layer: 3,
        tool: "opencode_delta_rollback".to_string(),
        action: if touched_forbidden.is_empty() {
            "delta_rollback".to_string()
        } else {
            "forbidden_path_rollback".to_string()
        },
        scope: format!("{}:{}", repo_root, job_id.unwrap_or("sync")),
        keys_affected: files_touched.to_vec(),
        decision: if ok {
            "allow".to_string()
        } else {
            "rollback".to_string()
        },
        deny_reason: if touched_forbidden.is_empty() {
            None
        } else {
            Some(format!("forbidden={}", touched_forbidden.join(",")))
        },
        exit_code: None,
        duration_ms: 0,
    };
    let _ = logger.append(rec);
}

/// Extrae la primera linea relevante de error en stdout/stderr (capada a 160 chars).
pub(super) fn extract_first_err_line(stdout: &str, stderr: &str) -> Option<String> {
    for src in [stderr, stdout] {
        for line in src.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.contains("error[")
                || trimmed.starts_with("error:")
                || trimmed.contains("FAILED")
                || trimmed.contains("E_")
            {
                let clipped: String = trimmed.chars().take(160).collect();
                return Some(clipped);
            }
        }
    }
    None
}

/// Formatea la linea compacta `sil/1` para telemetria M2M.
pub(super) fn format_wire_sil(
    repo: &str,
    ok: bool,
    exit_code: Option<i32>,
    files: &[String],
    first_err: Option<&str>,
) -> String {
    let ec = exit_code.map_or_else(|| "none".to_string(), |c| c.to_string());
    let err = first_err.unwrap_or("none").replace('|', "/");
    format!(
        "@op=oc|repo={repo}|ok={ok}|ec={ec}|files={}|err={err}",
        files.len()
    )
}

/// Construye el resumen estructurado de salida para modo sincrono o asincrono.
#[allow(clippy::too_many_arguments)]
pub(super) fn summarize_run_outcome(
    repo: &str,
    backend_name: &str,
    ok: bool,
    was_cancelled: bool,
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
    audit: &DeltaAuditOutcome,
) -> RunOutcomeSummary {
    let final_ok = ok && !was_cancelled && audit.violation.is_none();
    let status = if was_cancelled {
        "cancelled".to_string()
    } else if final_ok {
        "done".to_string()
    } else if audit.rolled_back {
        "rolled_back".to_string()
    } else {
        "failed".to_string()
    };
    let first_err = audit
        .violation
        .as_ref()
        .map(|e| e.to_string())
        .or_else(|| extract_first_err_line(stdout, stderr));
    let error = if let Some(ref v) = audit.violation {
        Some(v.to_string())
    } else if !ok && !was_cancelled {
        Some(format!("{backend_name} run finalizo sin exito"))
    } else {
        None
    };
    let wire_sil = format_wire_sil(
        repo,
        final_ok,
        exit_code,
        &audit.files_touched,
        first_err.as_deref(),
    );
    RunOutcomeSummary {
        final_ok,
        status,
        first_err,
        error,
        wire_sil,
    }
}

/// Toma un snapshot FNV-1a 64-bit de los archivos sucios antes de lanzar el agente.
pub(super) fn snapshot_dirty_hashes(
    repo_root: &str,
) -> Result<HashMap<String, Option<u64>>, GateError> {
    let mut snapshot: HashMap<String, Option<u64>> = HashMap::new();
    let output = std::process::Command::new("git")
        .args(["status", "--porcelain", "-uall"])
        .current_dir(repo_root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .map_err(|error| GateError::GitExec(format!("no se pudo ejecutar git status: {error}")))?;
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
        let hash = fs::read(&full_path)
            .ok()
            .map(|content| AppState::fnv1a_64(&content));
        snapshot.insert(ruta.to_string(), hash);
    }
    Ok(snapshot)
}

/// Audita cambios respecto a `pre_snapshot`/`base_head` y revierte si hay violacion o `auto_rollback`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn audit_and_delta_rollback(
    repo_root: &str,
    policy: &Policy,
    base_head: &str,
    allowed_files: &[String],
    pre_snapshot: &HashMap<String, Option<u64>>,
    ok: bool,
    auto_rollback: bool,
    job_id: Option<&str>,
) -> DeltaAuditOutcome {
    let mut files_touched: Vec<String> = Vec::new();
    let mut touched_untracked: Vec<String> = Vec::new();
    let mut touched_forbidden: Vec<String> = Vec::new();
    let mut violation: Option<GateError> = None;

    let current_head = git_cli::git_rev_parse_head(Path::new(repo_root)).unwrap_or_default();
    let head_changed =
        !base_head.is_empty() && !current_head.is_empty() && current_head != base_head;
    if head_changed {
        violation = Some(GateError::GateSecBlock(format!(
            "bypass detectado: HEAD cambio de {base_head} a {current_head}"
        )));
        let _ = tokio::process::Command::new("git")
            .args(["reset", "--mixed", base_head])
            .current_dir(repo_root)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }

    if let Ok(output) = tokio::process::Command::new("git")
        .args(["status", "--porcelain", "-uall"])
        .current_dir(repo_root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await
    {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                let line = line.trim_end();
                if line.is_empty() {
                    continue;
                }
                let is_untracked = line.starts_with("??");
                let mut ruta = line.get(3..).unwrap_or(line).trim();
                ruta = ruta.split(" -> ").last().unwrap_or(ruta).trim();
                ruta = ruta.strip_prefix("./").unwrap_or(ruta);

                let full_path = Path::new(repo_root).join(ruta);
                let current_hash = fs::read(&full_path)
                    .ok()
                    .map(|c| AppState::fnv1a_64(&c));
                if let Some(pre_hash) = pre_snapshot.get(ruta) {
                    if pre_hash == &current_hash {
                        continue;
                    }
                }

                files_touched.push(ruta.to_string());
                if is_untracked && !pre_snapshot.contains_key(ruta) {
                    touched_untracked.push(ruta.to_string());
                }

                if policy.forbidden.is_match(ruta) {
                    touched_forbidden.push(ruta.to_string());
                    if violation.is_none() {
                        violation = Some(GateError::GateSecBlock(format!(
                            "cambio en ruta prohibida: {ruta}"
                        )));
                    }
                } else if !allowed_files.is_empty() {
                    let permitido = allowed_files
                        .iter()
                        .any(|f| f.strip_prefix("./").unwrap_or(f) == ruta);
                    if !permitido && violation.is_none() {
                        violation = Some(GateError::GateScopeDeny(format!(
                            "cambio fuera del alcance permitido: {ruta}"
                        )));
                    }
                }
            }
        }
    }

    let must_rollback = head_changed
        || !touched_forbidden.is_empty()
        || violation.is_some()
        || (auto_rollback && !ok);

    if must_rollback && !files_touched.is_empty() {
        for ruta in &files_touched {
            if touched_untracked.contains(ruta) {
                let _ = fs::remove_file(Path::new(repo_root).join(ruta));
            } else {
                let _ = tokio::process::Command::new("git")
                    .args(["checkout", "--", ruta])
                    .current_dir(repo_root)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .await;
            }
        }
        append_rollback_audit(
            job_id,
            repo_root,
            ok,
            &files_touched,
            &touched_forbidden,
        );
    }

    DeltaAuditOutcome {
        files_touched,
        violation,
        rolled_back: must_rollback,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_first_err_line_prioritizes_stderr_and_caps_160() {
        let long_err = format!("error[E0308]: {}", "x".repeat(200));
        let found = extract_first_err_line("ok\n", &long_err);
        assert!(found.as_deref().is_some_and(|s| s.starts_with("error[E0308]:")));
        assert_eq!(found.map(|s| s.chars().count()), Some(160));
    }

    #[test]
    fn format_wire_sil_escapes_pipes() {
        let wire = format_wire_sil("nemo-gate", false, Some(1), &["a.rs".into()], Some("a|b"));
        assert_eq!(wire, "@op=oc|repo=nemo-gate|ok=false|ec=1|files=1|err=a/b");
    }
}
