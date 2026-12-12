//! Tests unitarios e integrados de handlers MCP.

use super::*;
use serde_json::json;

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
