//! Tests unitarios e integrados de handlers MCP.

use super::*;
use crate::mcp_tools::OpencodeJobStatusResult;
use nemo_core::policy::Policy;
use serde_json::json;
use std::process::Stdio;
use std::sync::Arc;
use tokio::sync::{oneshot, Mutex};

/// Posiciona el cwd en la raiz del workspace de forma portable (via CARGO_MANIFEST_DIR),
/// sin rutas absolutas hardcodeadas del usuario.
fn ensure_workspace_cwd() {
    if let Some(root) = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
    {
        let _ = std::env::set_current_dir(root);
    }
}

/// Construye un `AppState` con una politica portable en cache LKG apuntando al
/// workspace actual (`CARGO_MANIFEST_DIR/../..`), valida tanto en Linux como en Windows.
fn test_state_with_workspace_policy() -> Result<AppState, GateError> {
    ensure_workspace_cwd();
    let state = AppState::new(None)?;
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .unwrap_or_else(|| std::path::Path::new("."));
    let ws_root = repo_root.parent().unwrap_or(repo_root);
    let ws_str = ws_root.to_string_lossy().replace('\\', "/");
    let repo_str = repo_root.to_string_lossy().replace('\\', "/");
    let yaml = format!(
        "version: 1\nworkspace_root: \"{ws_str}\"\nallowed_repos:\n  - name: \"4ndres30/nemo-gate\"\n    local_path: \"{repo_str}\"\n    auto_merge: false\nauto_merge_limits:\n  max_lines: 250\n  max_files: 8\n  allowed_branch_prefixes:\n    - \"feat/\"\nforbidden_paths:\n  - \".env\"\n  - \".env.*\"\n  - \"**/*.key\"\n"
    );
    let policy = Policy::load_from_text(&yaml)?;
    state.update_policy_cache(std::path::Path::new(POLICY_PATH), policy, yaml.as_bytes());
    Ok(state)
}

/// Devuelve si `valor` usa el esquema de autorizacion Bearer.
/// Rechaza `Basic `, `?token=` y cualquier esquema distinto de Bearer.
fn es_bearer_scheme(valor: &str) -> bool {
    valor.starts_with("Bearer ")
}

fn make_job_status(job_id: &str, repo: &str, status: &str) -> OpencodeJobStatusResult {
    OpencodeJobStatusResult {
        job_id: job_id.to_string(),
        repo: repo.to_string(),
        status: status.to_string(),
        ok: if status == "done" { Some(true) } else { None },
        exit_code: if status == "done" { Some(0) } else { None },
        stdout: String::new(),
        stderr: String::new(),
        truncated: false,
        effective_timeout_secs: 0,
        error: None,
        files_touched: Vec::new(),
        first_err_line: None,
        wire_sil: None,
        diff_stat: None,
        diff_patch: None,
        post_gate_ok: None,
    }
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
    let state = test_state_with_workspace_policy()?;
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
    let state = test_state_with_workspace_policy()?;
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
async fn dispatch_agy_rechaza_archivos_prohibidos() -> Result<(), GateError> {
    let state = test_state_with_workspace_policy()?;
    let params = json!({
        "repo": "nemo-gate",
        "task_prompt": "hola",
        "allowed_files": [".env", "../"],
        "timeout_secs": 60,
    });
    let result = state.tool_dispatch_agy(params).await;
    assert!(
        result.is_err(),
        "allowed_files prohibido en dispatch_agy debe devolver Err: {result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn dispatch_agy_rechaza_effort_invalido() -> Result<(), GateError> {
    let state = test_state_with_workspace_policy()?;
    let params = json!({
        "repo": "nemo-gate",
        "task_prompt": "hola",
        "effort": "turbo",
    });
    let result = state.tool_dispatch_agy(params).await;
    assert!(
        result.is_err(),
        "effort invalido debe devolver Err: {result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn dispatch_agy_rechaza_model_flag_injection() -> Result<(), GateError> {
    let state = test_state_with_workspace_policy()?;
    let params = json!({
        "repo": "nemo-gate",
        "task_prompt": "hola",
        "model": "--evil-flag",
    });
    let result = state.tool_dispatch_agy(params).await;
    assert!(
        result.is_err(),
        "model con prefijo '-' debe devolver Err: {result:?}"
    );
    Ok(())
}

#[test]
fn all_tool_schemas_incluye_dispatch_agy() -> Result<(), GateError> {
    let schemas = crate::mcp_tools::all_tool_schemas()?;
    assert!(schemas.iter().any(|s| s.name == "dispatch_agy"));
    Ok(())
}

#[tokio::test]
async fn opencode_job_status_rechaza_id_inexistente() -> Result<(), GateError> {
    let state = test_state_with_workspace_policy()?;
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
    let state = test_state_with_workspace_policy()?;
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
    let state = test_state_with_workspace_policy()?;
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
    let state = test_state_with_workspace_policy()?;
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
    let state = test_state_with_workspace_policy()?;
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
    let state = test_state_with_workspace_policy()?;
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
    let state = test_state_with_workspace_policy()?;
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
    let state = test_state_with_workspace_policy()?;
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
    let state = test_state_with_workspace_policy()?;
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
    let state = test_state_with_workspace_policy()?;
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
    let state = test_state_with_workspace_policy()?;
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
    let state = test_state_with_workspace_policy()?;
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
    let state = test_state_with_workspace_policy()?;
    let params = json!({ "repo": "4ndres30/nemo-gate", "path": "Cargo.toml", "start_line": 10, "end_line": 5 });
    let result = state.tool_file_read(params).await;
    assert!(
        result.is_err(),
        "rango invertido debe devolver Err: {result:?}"
    );
    Ok(())
}

// ---------------- Fase 2A / B2 ----------------

#[tokio::test]
async fn opencode_lock_rechaza_segundo_job_concurrent() -> Result<(), GateError> {
    let state = test_state_with_workspace_policy()?;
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
async fn opencode_concurrency_cap_rechaza_tercer_job() -> Result<(), GateError> {
    let state = test_state_with_workspace_policy()?;
    let _p1 = state.heavy_proc_sem.clone().try_acquire_owned();
    let _p2 = state.heavy_proc_sem.clone().try_acquire_owned();
    let params = json!({
        "repo": "4ndres30/nemo-gate",
        "task_prompt": "hola",
        "async_mode": true,
    });
    let result = state.tool_dispatch_opencode(params).await;
    let err = match result {
        Err(error) => error,
        Ok(_) => unreachable!("esperaba E_CONCURRENCY_CAP"),
    };
    assert_eq!(err.code(), "E_CONCURRENCY_CAP");
    Ok(())
}

#[test]
fn heavy_proc_sem_is_unified_singleton_cap_2() -> Result<(), GateError> {
    let state = AppState::new(None)?;
    assert!(Arc::ptr_eq(
        &state.heavy_proc_sem,
        &proc_util::heavy_proc_semaphore()
    ));
    assert_eq!(proc_util::HEAVY_PROC_MAX, 2);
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
async fn logs_lru50_evicta_terminales_y_nunca_running() -> Result<(), GateError> {
    let state = AppState::new(None)?;
    // Insertar 1 job running al inicio y 54 terminales despues.
    state
        .opencode_jobs
        .insert("job-running".to_string(), make_job_status("job-running", "r", "running"));
    state.enqueue_opencode_job("job-running".to_string()).await;

    for i in 1..=54usize {
        let jid = format!("job-{i}");
        state
            .opencode_jobs
            .insert(jid.clone(), make_job_status(&jid, "r", "done"));
        state.enqueue_opencode_job(jid).await;
    }
    let order = state.opencode_order.lock().await;
    assert_eq!(order.len(), 50);
    drop(order);
    assert!(
        state.opencode_jobs.get("job-running").is_some(),
        "job running nunca debe ser evictado"
    );
    assert!(
        state.opencode_jobs.get("job-1").is_none(),
        "job-1 terminal debe haber sido evictado"
    );
    assert!(
        state.opencode_jobs.get("job-54").is_some(),
        "job-54 debe conservarse"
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
    let vacio = super::gates::load_gate_commands(&tmp.join("no-existe"))?;
    assert!(vacio.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn opencode_job_cancel_libera_lock_y_marca_cancelado() -> Result<(), GateError> {
    let state = AppState::new(None)?;
    let job_id = "oc-test-cancel".to_string();
    let repo = "4ndres30/nemo-gate".to_string();
    let mut child = tokio::process::Command::new("sleep")
        .args(["30"])
        .process_group(0)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| GateError::GithubApi(format!("no se pudo spawn sleep: {e}")))?;
    let pgid = child.id().and_then(|p| i32::try_from(p).ok()).unwrap_or(0);
    let (cancel_tx, _cancel_rx) = oneshot::channel::<()>();
    let slot = Arc::new(Mutex::new(Some(RunningJobHandle {
        pgid,
        cancel_tx: Some(cancel_tx),
    })));
    state.opencode_children.insert(job_id.clone(), slot);
    state
        .opencode_jobs
        .insert(job_id.clone(), make_job_status(&job_id, "nemo-gate", "running"));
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
    // El lock del repo (normalizado) debe liberarse incluso si entry.repo era corto.
    assert!(state.opencode_active.get(&repo).is_none(), "lock debe liberarse");
    let st = state
        .tool_opencode_job_status(json!({ "job_id": job_id }))
        .await?;
    assert_eq!(
        st.get("status").and_then(|v| v.as_str()),
        Some("cancelled")
    );
    let _ = child.kill().await;
    let _ = child.wait().await;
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
    state
        .opencode_jobs
        .insert(job_id.clone(), make_job_status(&job_id, "4ndres30/nemo-gate", "done"));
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

#[tokio::test]
async fn ctx_checkpoint_rechaza_cas_mismatch() -> Result<(), GateError> {
    let state = test_state_with_workspace_policy()?;
    let result = state
        .tool_ctx_checkpoint(json!({
            "repo": "4ndres30/nemo-gate",
            "expected_hash": "deadbeef00000000",
            "content": "@phase=test\n"
        }))
        .await;
    let err = match result {
        Err(error) => error,
        Ok(_) => unreachable!("esperaba E_STATE_CAS"),
    };
    assert_eq!(err.code(), "E_STATE_CAS");
    Ok(())
}

#[tokio::test]
async fn file_write_bloquea_policy_yaml_directo() -> Result<(), GateError> {
    let state = AppState::new(None)?;
    let res = crate::repo_ops::file_write(
        &state,
        json!({ "repo": "4ndres30/nemo-gate", "path": "policy.yaml", "content": "version: 1\n" }),
    )
    .await;
    let err = match res {
        Err(e) => e,
        Ok(_) => unreachable!("esperaba E_POLICY_DIRECT_WRITE_FORBIDDEN"),
    };
    assert_eq!(err.code(), "E_POLICY_DIRECT_WRITE_FORBIDDEN");
    Ok(())
}

#[test]
fn policy_cache_usa_lkg_si_archivo_se_corrompe() -> Result<(), GateError> {
    let state = AppState::new(None)?;
    let dir = std::env::temp_dir().join(format!("nemo-lkg-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let p = dir.join("policy.yaml");
    let valid = "version: 1\nallowed_repos:\n  - name: \"4ndres30/demo\"\n    auto_merge: false\nauto_merge_limits:\n  max_lines: 10\n  max_files: 2\n  allowed_branch_prefixes: []\nforbidden_paths: []\n";
    assert!(std::fs::write(&p, valid).is_ok());
    let first = state.load_policy_from_path(&p)?;
    let slug = nemo_core::types::RepoSlug::new("4ndres30/demo")?;
    assert!(first.validate_repo(&slug).is_ok());
    assert!(std::fs::write(&p, ":::corrupted_yaml:::").is_ok());
    let second = state.load_policy_from_path(&p)?;
    assert!(second.validate_repo(&slug).is_ok());
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn mcp_tools_list_respects_38_tools_and_15kib_budget() -> Result<(), GateError> {
    let state = AppState::new(None)?;
    let resp = state
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/list",
            "params": {}
        }))
        .await?;
    let body = match resp {
        Some(v) => v,
        None => unreachable!("tools/list debe devolver respuesta"),
    };
    let result = body.get("result").cloned().unwrap_or(Value::Null);
    let tools = result
        .get("tools")
        .and_then(|t| t.as_array())
        .cloned()
        .unwrap_or_default();
    assert_eq!(tools.len(), 38, "presupuesto exacto de tools MCP debe ser 38");
    let mut names = std::collections::BTreeSet::new();
    for t in &tools {
        let name = t.get("name").and_then(|n| n.as_str()).unwrap_or("");
        assert!(!name.is_empty(), "tool sin nombre");
        assert!(names.insert(name.to_string()), "tool duplicada: {name}");
    }
    let compact = serde_json::to_string(&result).unwrap_or_default();
    assert!(compact.len() <= 15_360, "tools/list excede 15360B: {}B", compact.len());
    Ok(())
}

#[tokio::test]
async fn mcp_dev_workstation_profile_respects_25_tools_10kib_and_blocks_server_tools()
-> Result<(), GateError> {
    let state = AppState::new(None)?.with_profile(super::profile::McpProfile::DevWorkstation);
    let resp = state
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 43,
            "method": "tools/list",
            "params": {}
        }))
        .await?;
    let body = match resp {
        Some(v) => v,
        None => unreachable!("tools/list debe devolver respuesta"),
    };
    let result = body.get("result").cloned().unwrap_or(Value::Null);
    let tools = result
        .get("tools")
        .and_then(|t| t.as_array())
        .cloned()
        .unwrap_or_default();
    assert!(
        tools.len() <= super::profile::DEV_WORKSTATION_MAX_TOOLS,
        "dev_workstation excede 25 tools: {}",
        tools.len()
    );
    let names: std::collections::BTreeSet<String> = tools
        .iter()
        .filter_map(|t| t.get("name").and_then(|n| n.as_str()).map(String::from))
        .collect();
    assert!(names.contains("dispatch_opencode"));
    assert!(!names.contains("wa_dispatch"));
    assert!(!names.contains("ta_dispatch"));
    let compact = serde_json::to_string(&result).unwrap_or_default();
    assert!(
        compact.len() <= super::profile::DEV_WORKSTATION_MAX_BYTES,
        "dev_workstation tools/list excede 10240B: {}B",
        compact.len()
    );

    let blocked = state
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 44,
            "method": "tools/call",
            "params": { "name": "wa_dispatch", "arguments": { "action": "health" } }
        }))
        .await?;
    let blocked_str = serde_json::to_string(&blocked).unwrap_or_default();
    assert!(
        blocked_str.contains("E_POLICY_DENIED"),
        "wa_dispatch debe bloquearse fail-closed en dev_workstation: {blocked_str}"
    );
    Ok(())
}

#[tokio::test]
async fn dispatch_opencode_rechaza_rutas_windows_ads_y_absolutas_en_allowed_files()
-> Result<(), GateError> {
    let state = test_state_with_workspace_policy()?;
    for bad in ["src/lib.rs:ads", "CON", "/etc/passwd", "POLICY.YAML"] {
        let params = json!({
            "repo": "nemo-gate",
            "task_prompt": "hola",
            "allowed_files": [bad],
            "timeout_secs": 30,
        });
        let res = state.tool_dispatch_opencode(params).await;
        assert!(res.is_err(), "ruta peligrosa debe rechazarse: {bad}");
    }
    Ok(())
}
