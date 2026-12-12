//! Tests unitarios e integrados de handlers MCP.

use super::*;
use crate::mcp_tools::OpencodeJobStatusResult;
use nemo_core::policy::Policy;
use serde_json::json;
use std::process::Stdio;
use std::sync::Arc;
use tokio::sync::Mutex;

/// Devuelve si `valor` usa el esquema de autorizacion Bearer.
/// Rechaza `Basic `, `?token=` y cualquier esquema distinto de Bearer.
fn es_bearer_scheme(valor: &str) -> bool {
    valor.starts_with("Bearer ")
}

#[test]
fn normalize_slug_antepone_owner_sin_barra() {
    assert_eq!(normalize_slug("ta-silicio"), "4ndres30/ta-silicio");
    assert_eq!(normalize_slug("4ndres30/ta-silicio"), "4ndres30/ta-silicio");
    assert_eq!(normalize_slug("4ndres30/nemo-gate"), "4ndres30/nemo-gate");
}

#[test]
fn bearer_rechaza_scheme_basic() {
    assert!(!es_bearer_scheme("Basic token"));
}

#[test]
fn bearer_rechaza_query_token() {
    assert!(!es_bearer_scheme("?token=abc"));
}

#[tokio::test]
async fn run_local_gate_rechaza_gate_no_permitido() -> Result<(), GateError> {
    let _ = std::env::set_current_dir("/home/javier-h/Proyectos/nemo-gate");
    let state = AppState::new(None)?;
    let params = json!({ "repo": "nemo-gate", "gate": "rm -rf" });
    let result = state.tool_run_local_gate(params).await;
    assert!(
        result.is_err(),
        "gate 'rm -rf' debe devolver Err: {result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn dispatch_opencode_rechaza_archivos_prohibidos() -> Result<(), GateError> {
    let _ = std::env::set_current_dir("/home/javier-h/Proyectos/nemo-gate");
    let state = AppState::new(None)?;
    let params = json!({
        "repo": "nemo-gate",
        "task_prompt": "hola",
        "allowed_files": [".env", "../"],
        "timeout_secs": 180,
    });
    let result = state.tool_dispatch_opencode(params).await;
    assert!(
        result.is_err(),
        "allowed_files prohibido debe devolver Err: {result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn opencode_job_status_rechaza_id_inexistente() -> Result<(), GateError> {
    let _ = std::env::set_current_dir("/home/javier-h/Proyectos/nemo-gate");
    let state = AppState::new(None)?;
    let params = json!({ "job_id": "oc-no-existe" });
    let result = state.tool_opencode_job_status(params).await;
    assert!(
        result.is_err(),
        "job_id inexistente debe devolver Err: {result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn repo_search_usa_indice_en_cache() -> Result<(), GateError> {
    let _ = std::env::set_current_dir("/home/javier-h/Proyectos/nemo-gate");
    let state = AppState::new(None)?;
    let params = json!({ "repo": "nemo-gate", "query": "RepoIndex", "max_hits": 10 });
    let value = state.tool_repo_search(params).await?;
    let source = value
        .get("source")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    assert_eq!(source, "local_index");
    let indexed_files = value
        .get("indexed_files")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    assert!(
        indexed_files > 0,
        "indexed_files debe ser mayor que 0, obtuvo {indexed_files}"
    );
    Ok(())
}

#[tokio::test]
async fn repo_locks_son_independientes_por_repo() -> Result<(), GateError> {
    let state = AppState::new(None)?;
    let lock_a = state.repo_lock("4ndres30/repo-a");
    let lock_b = state.repo_lock("4ndres30/repo-b");

    assert!(
        lock_a.try_lock().is_ok(),
        "repo-a debe poder bloquearse"
    );
    assert!(
        lock_b.try_lock().is_ok(),
        "repo-b debe poder bloquearse en paralelo con repo-a"
    );
    Ok(())
}

#[tokio::test]
async fn lock_scope_rechaza_scope_vacio() -> Result<(), GateError> {
    let _ = std::env::set_current_dir("/home/javier-h/Proyectos/nemo-gate");
    let state = AppState::new(None)?;
    let params = json!({ "repo": "4ndres30/nemo-gate", "scope": "" });
    let result = state.tool_lock_scope(params).await;
    assert!(
        result.is_err(),
        "scope vacio debe devolver Err: {result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn lock_scope_rechaza_traversal() -> Result<(), GateError> {
    let _ = std::env::set_current_dir("/home/javier-h/Proyectos/nemo-gate");
    let state = AppState::new(None)?;
    let params = json!({ "repo": "4ndres30/nemo-gate", "scope": "../../../etc/passwd" });
    let result = state.tool_lock_scope(params).await;
    assert!(
        result.is_err(),
        "traversal debe devolver Err: {result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn lock_scope_rechaza_ruta_absoluta() -> Result<(), GateError> {
    let _ = std::env::set_current_dir("/home/javier-h/Proyectos/nemo-gate");
    let state = AppState::new(None)?;
    let params = json!({ "repo": "4ndres30/nemo-gate", "scope": "/etc/passwd" });
    let result = state.tool_lock_scope(params).await;
    assert!(
        result.is_err(),
        "ruta absoluta debe devolver Err: {result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn lock_scope_rechaza_ruta_inexistente() -> Result<(), GateError> {
    let _ = std::env::set_current_dir("/home/javier-h/Proyectos/nemo-gate");
    let state = AppState::new(None)?;
    let params = json!({ "repo": "4ndres30/nemo-gate", "scope": "ruta/que/no/existe.rs" });
    let result = state.tool_lock_scope(params).await;
    assert!(
        result.is_err(),
        "ruta inexistente debe devolver Err: {result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn repo_status_repo_no_permitido_devuelve_clean_false() -> Result<(), GateError> {
    let _ = std::env::set_current_dir("/home/javier-h/Proyectos/nemo-gate");
    let state = AppState::new(None)?;
    let params = json!({ "repo": "nonexistent/repo" });
    let value = state.tool_repo_status(params).await?;
    let clean = value
        .get("clean")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let branch = value.get("branch").and_then(|v| v.as_str());
    assert!(!clean, "repo no permitido debe tener clean: false");
    assert!(
        branch.is_none(),
        "repo no permitido debe tener branch: None, obtuvo {branch:?}"
    );
    Ok(())
}

#[tokio::test]
async fn repo_status_lee_estado_real_de_repo_local() -> Result<(), GateError> {
    let _ = std::env::set_current_dir("/home/javier-h/Proyectos/nemo-gate");
    let state = AppState::new(None)?;
    let params = json!({ "repo": "4ndres30/nemo-gate" });
    let value = state.tool_repo_status(params).await?;
    let allowed = value
        .get("allowed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    assert!(
        allowed,
        "repo permitido debe tener allowed: true, obtuvo {value}"
    );
    let branch = value.get("branch").and_then(|v| v.as_str());
    assert!(
        branch.is_some(),
        "repo local debe tener rama real, obtuvo {value}"
    );
    Ok(())
}

#[tokio::test]
async fn audit_snapshot_sin_pr_devuelve_head_sha_real() -> Result<(), GateError> {
    let _ = std::env::set_current_dir("/home/javier-h/Proyectos/nemo-gate");
    let state = AppState::new(None)?;
    let params = json!({ "repo": "4ndres30/nemo-gate", "pr": null });
    let value = state.tool_audit_snapshot(params).await?;
    let snapshot = value
        .get("snapshot")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let head_sha = snapshot
        .get("head_sha")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    assert_ne!(
        head_sha,
        "0".repeat(40),
        "head_sha no debe ser 40 ceros: {head_sha}"
    );
    assert_eq!(
        head_sha.len(),
        40,
        "head_sha debe tener 40 caracteres, obtuvo '{head_sha}'"
    );
    Ok(())
}

#[tokio::test]
async fn submit_verdict_bloquea_merge_sin_auto_merge() -> Result<(), GateError> {
    let _ = std::env::set_current_dir("/home/javier-h/Proyectos/nemo-gate");
    let state = AppState::new(None)?;
    let params = json!({ "repo": "4ndres30/terapeutas-australes-suite", "pr": 1, "verdict": "merge" });
    let result = state.tool_submit_verdict(params).await;
    assert!(
        result.is_err(),
        "merge sin auto_merge debe devolver Err: {result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn submit_verdict_rechaza_expected_head_sha_invalido() -> Result<(), GateError> {
    let _ = std::env::set_current_dir("/home/javier-h/Proyectos/nemo-gate");
    let state = AppState::new(None)?;
    let params = json!({ "repo": "4ndres30/nemo-gate", "pr": 1, "verdict": "approve", "expected_head_sha": "invalido" });
    let result = state.tool_submit_verdict(params).await;
    assert!(
        result.is_err(),
        "expected_head_sha invalido debe devolver Err: {result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn repo_search_max_hits_cero_usa_cincuenta() -> Result<(), GateError> {
    let _ = std::env::set_current_dir("/home/javier-h/Proyectos/nemo-gate");
    let state = AppState::new(None)?;
    let params = json!({ "repo": "4ndres30/nemo-gate", "query": "fn", "max_hits": 0 });
    let value = state.tool_repo_search(params).await?;
    let max_hits = value.get("max_hits").and_then(|v| v.as_u64()).unwrap_or(0);
    assert_eq!(
        max_hits, 50,
        "max_hits==0 debe usar 50 por defecto, obtuvo {max_hits}"
    );
    let _truncated = value
        .get("truncated")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    Ok(())
}

#[tokio::test]
async fn file_read_rechaza_rango_invertido() -> Result<(), GateError> {
    let _ = std::env::set_current_dir("/home/javier-h/Proyectos/nemo-gate");
    let state = AppState::new(None)?;
    let params = json!({ "repo": "4ndres30/nemo-gate", "path": "Cargo.toml", "start_line": 10, "end_line": 5 });
    let result = state.tool_file_read(params).await;
    assert!(
        result.is_err(),
        "rango invertido debe devolver Err: {result:?}"
    );
    Ok(())
}

// ---------------- Fase 2A ----------------

#[tokio::test]
async fn opencode_lock_rechaza_segundo_job_concurrent() -> Result<(), GateError> {
    let _ = std::env::set_current_dir("/home/javier-h/Proyectos/nemo-gate");
    let state = AppState::new(None)?;
    // Simula un trabajo mutante activo sobre el mismo repo.
    state
        .opencode_active
        .insert("4ndres30/nemo-gate".to_string(), "oc-ya-corriendo".to_string());
    let params = json!({
        "repo": "4ndres30/nemo-gate",
        "task_prompt": "hola",
        "async_mode": true,
    });
    let result = state.tool_dispatch_opencode(params).await;
    assert!(
        result.is_err(),
        "segundo job mutante debe rechazar con REPO_LOCKED: {result:?}"
    );
    let err = match result {
        Err(error) => error,
        Ok(_) => unreachable!("esperaba E_REPO_LOCKED"),
    };
    assert_eq!(err.code(), "E_REPO_LOCKED");
    assert!(
        err.to_string().contains("oc-ya-corriendo"),
        "debe indicar el job_id activo, obtuvo: {err}"
    );
    Ok(())
}

#[tokio::test]
async fn globset_bloquea_env_y_key() -> Result<(), GateError> {
    let policy_text = r#"
version: 1
allowed_repos:
  - name: "owner/name"
    auto_merge: true
auto_merge_limits:
  max_lines: 250
  max_files: 8
  allowed_branch_prefixes: []
forbidden_paths:
  - ".env"
  - "**/*.key"
human_gate_paths: []
mutually_exclusive_domains: []
"#;
    let tmp = std::env::temp_dir();
    let path = tmp.join(format!("nemo-globset-{}.yaml", std::process::id()));
    std::fs::write(&path, policy_text)
        .map_err(|e| GateError::GithubApi(format!("no se pudo escribir policy: {e}")))?;
    let policy = Policy::load(&path)?;
    let hits = policy.check_forbidden(&[".env".to_string(), "secrets/key.pem".to_string()]);
    assert!(hits.is_err(), ".env y **/*.key deben ser prohibidos");
    let hits = policy.check_forbidden(&["src/lib.rs".to_string(), "README.md".to_string()]);
    assert!(hits.is_ok(), "rutas no prohibidas deben pasar");
    let _ = std::fs::remove_file(&path);
    Ok(())
}

#[tokio::test]
async fn logs_lru50_evicta_los_mas_antiguos_sobre_50() -> Result<(), GateError> {
    let state = AppState::new(None)?;
    for i in 1..=55usize {
        let jid = format!("job-{i}");
        state.opencode_jobs.insert(
            jid.clone(),
            OpencodeJobStatusResult {
                job_id: jid.clone(),
                repo: "r".to_string(),
                status: "running".to_string(),
                ok: None,
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                truncated: false,
                effective_timeout_secs: 0,
                error: None,
            },
        );
        state.enqueue_opencode_job(jid).await;
    }
    let order = state.opencode_order.lock().await;
    assert_eq!(
        order.len(),
        50,
        "debe mantener maximo 50 trabajos, obtuvo {}",
        order.len()
    );
    drop(order);
    assert!(
        state.opencode_jobs.get(&"job-1".to_string()).is_none(),
        "job-1 debe haber sido evictado"
    );
    assert!(
        state.opencode_jobs.get(&"job-5".to_string()).is_none(),
        "job-5 debe haber sido evictado"
    );
    assert!(
        state.opencode_jobs.get(&"job-55".to_string()).is_some(),
        "job-55 debe conservarse"
    );
    assert_eq!(state.opencode_jobs.len(), 50);
    Ok(())
}

#[tokio::test]
async fn gates_yaml_parser_lee_comandos_argv() -> Result<(), GateError> {
    let tmp = std::env::temp_dir();
    let dir = tmp.join(format!("nemo-gates-{}-repo", std::process::id()));
    std::fs::create_dir_all(dir.join(".nemo"))
        .map_err(|e| GateError::GithubApi(format!("no se pudo crear dir: {e}")))?;
    std::fs::write(
        dir.join(".nemo/gates.yaml"),
        r#"gates:
  check:
    argv: ["cargo", "check", "--workspace"]
  clippy:
    argv: ["cargo", "clippy", "--workspace", "--", "-D", "warnings"]
"#,
    )
    .map_err(|e| GateError::GithubApi(format!("no se pudo escribir gates.yaml: {e}")))?;
    let commands = super::gates::load_gate_commands(&dir)?;
    assert_eq!(
        commands.get("check"),
        Some(&vec!["cargo".to_string(), "check".to_string(), "--workspace".to_string()])
    );
    assert_eq!(
        commands.get("clippy"),
        Some(&vec![
            "cargo".to_string(),
            "clippy".to_string(),
            "--workspace".to_string(),
            "--".to_string(),
            "-D".to_string(),
            "warnings".to_string()
        ])
    );
    // Sin fichero -> mapa vacio (fallback a puertas hardcodeadas).
    let vacio = super::gates::load_gate_commands(&tmp.join("no-existe"))?;
    assert!(vacio.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn opencode_job_cancel_libera_lock_y_marca_cancelado() -> Result<(), GateError> {
    let state = AppState::new(None)?;
    let job_id = "oc-test-cancel".to_string();
    let repo = "4ndres30/nemo-gate".to_string();
    // Proceso hijo real que tarda, para verificar SIGTERM/SIGKILL.
    let child = tokio::process::Command::new("sleep")
        .args(["30"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| GateError::GithubApi(format!("no se pudo spawn sleep: {e}")))?;
    let slot = Arc::new(Mutex::new(Some(child)));
    state.opencode_children.insert(job_id.clone(), slot.clone());
    state.opencode_jobs.insert(
        job_id.clone(),
        OpencodeJobStatusResult {
            job_id: job_id.clone(),
            repo: repo.clone(),
            status: "running".to_string(),
            ok: None,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            effective_timeout_secs: 0,
            error: None,
        },
    );
    state.opencode_active.insert(repo.clone(), job_id.clone());

    let params = json!({ "job_id": job_id });
    let result = state.tool_opencode_job_cancel(params).await;
    assert!(result.is_ok(), "cancel debe tener exito: {result:?}");
    let value = match result {
        Ok(value) => value,
        Err(_) => unreachable!("esperaba cancel ok"),
    };
    assert_eq!(
        value.get("cancelled").and_then(|v| v.as_bool()),
        Some(true),
        "cancelled debe ser true"
    );
    assert_eq!(
        value.get("status").and_then(|v| v.as_str()),
        Some("cancelled")
    );

    // El lock del repo debe liberarse.
    assert!(state.opencode_active.get(&repo).is_none(), "lock debe liberarse");
    // El estado del trabajo refleja cancelado.
    let st = state
        .tool_opencode_job_status(json!({ "job_id": job_id }))
        .await?;
    assert_eq!(
        st.get("status").and_then(|v| v.as_str()),
        Some("cancelled")
    );
    Ok(())
}

#[tokio::test]
async fn opencode_job_cancel_rechaza_job_desconocido() -> Result<(), GateError> {
    let state = AppState::new(None)?;
    let result = state
        .tool_opencode_job_cancel(json!({ "job_id": "oc-no-existe" }))
        .await;
    assert!(
        result.is_err(),
        "job desconocido debe devolver Err: {result:?}"
    );
    let err = match result {
        Err(error) => error,
        Ok(_) => unreachable!("esperaba E_POLICY_DENIED"),
    };
    assert_eq!(err.code(), "E_POLICY_DENIED");
    Ok(())
}

#[tokio::test]
async fn opencode_job_cancel_ya_terminal_no_falla() -> Result<(), GateError> {
    let state = AppState::new(None)?;
    let job_id = "oc-test-terminal".to_string();
    state.opencode_jobs.insert(
        job_id.clone(),
        OpencodeJobStatusResult {
            job_id: job_id.clone(),
            repo: "4ndres30/nemo-gate".to_string(),
            status: "done".to_string(),
            ok: Some(true),
            exit_code: Some(0),
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            effective_timeout_secs: 0,
            error: None,
        },
    );
    let result = state.tool_opencode_job_cancel(json!({ "job_id": job_id })).await;
    assert!(result.is_ok(), "cancel ya terminal debe tener exito: {result:?}");
    let value = match result {
        Ok(value) => value,
        Err(_) => unreachable!("esperaba cancel ok"),
    };
    assert_eq!(
        value.get("cancelled").and_then(|v| v.as_bool()),
        Some(false),
        "ya terminal no se marca cancelado"
    );
    Ok(())
}
