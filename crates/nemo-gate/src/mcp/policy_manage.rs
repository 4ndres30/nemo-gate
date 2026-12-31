#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Gestion transaccional de `policy.yaml` (`policy_manage`) con pre-validacion estricta,
//! backup `.policy.yaml.bak`, escritura atomica (`tmp + sync_all + rename`), CAS FNV-1a,
//! proteccion anti-autobloqueo sobre `4ndres30/nemo-gate` y auditoria WAL.

use super::{normalize_slug, AppState, POLICY_PATH};
use nemo_core::audit::{AuditInput, AuditLogger};
use nemo_core::error::GateError;
use nemo_core::policy::{Policy, RepoStatus};
use nemo_core::types::RepoSlug;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::Path;

const SELF_REPO_SLUG: &str = "4ndres30/nemo-gate";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepoEntry {
    name: String,
    #[serde(default, skip_serializing_if = "is_false")]
    auto_merge: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_path: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    read_only: bool,
    #[serde(default, skip_serializing_if = "is_active_status")]
    status: RawRepoStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    human_gate_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    mutually_exclusive_domains: Vec<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    allowed_env: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum RawRepoStatus {
    #[default]
    Active,
    Archived,
    #[serde(rename = "R&D_ISOLATED")]
    RdIsolated,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_active_status(s: &RawRepoStatus) -> bool {
    matches!(s, RawRepoStatus::Active)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAutoMergeLimits {
    max_lines: u64,
    max_files: u64,
    allowed_branch_prefixes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicyDoc {
    version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    workspace_root: Option<String>,
    allowed_repos: Vec<RawRepoEntry>,
    auto_merge_limits: RawAutoMergeLimits,
    forbidden_paths: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyManageAction {
    Inspect,
    UpsertRepo,
    RemoveRepo,
    SetStatus,
    Validate,
    RollbackBackup,
}

#[derive(Debug, Clone, Deserialize)]
struct PolicyManageParams {
    action: PolicyManageAction,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    local_path: Option<String>,
    #[serde(default)]
    auto_merge: Option<bool>,
    #[serde(default)]
    read_only: Option<bool>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    allowed_env: Option<Vec<String>>,
    #[serde(default)]
    human_gate_paths: Option<Vec<String>>,
    #[serde(default)]
    mutually_exclusive_domains: Option<Vec<Vec<String>>>,
    #[serde(default)]
    expected_hash: Option<String>,
    #[serde(default)]
    yaml_content: Option<String>,
}

pub fn policy_manage_tool_schema() -> Value {
    serde_json::json!({
        "name": "policy_manage",
        "description": "Gestion transaccional de policy.yaml (inspect, upsert_repo, remove_repo, set_status, validate, rollback_backup) con CAS FNV-1a, backup y anti-autobloqueo",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["inspect", "upsert_repo", "remove_repo", "set_status", "validate", "rollback_backup"]
                },
                "repo": { "type": "string" },
                "local_path": { "type": "string" },
                "auto_merge": { "type": "boolean" },
                "read_only": { "type": "boolean" },
                "status": { "type": "string", "enum": ["ACTIVE", "ARCHIVED", "R&D_ISOLATED"] },
                "allowed_env": { "type": "array", "items": { "type": "string" } },
                "human_gate_paths": { "type": "array", "items": { "type": "string" } },
                "mutually_exclusive_domains": {
                    "type": "array",
                    "items": { "type": "array", "items": { "type": "string" } }
                },
                "expected_hash": { "type": "string" },
                "yaml_content": { "type": "string" }
            },
            "required": ["action"],
            "additionalProperties": false
        }
    })
}

fn parse_status(raw: &str) -> Result<RawRepoStatus, GateError> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "ACTIVE" => Ok(RawRepoStatus::Active),
        "ARCHIVED" => Ok(RawRepoStatus::Archived),
        "R&D_ISOLATED" => Ok(RawRepoStatus::RdIsolated),
        other => Err(GateError::InvalidParams(format!(
            "status invalido: {other} (use ACTIVE, ARCHIVED o R&D_ISOLATED)"
        ))),
    }
}

fn hash_hex(bytes: &[u8]) -> String {
    format!("{:016x}", AppState::fnv1a_64(bytes))
}

fn is_self_repo(slug: &str) -> bool {
    slug.eq_ignore_ascii_case(SELF_REPO_SLUG)
}

fn audit_policy_op(action: &str, scope: &str, decision: &str, deny_reason: Option<String>) {
    let Some(logger) = AuditLogger::shared_host_logger() else {
        return;
    };
    let _ = logger.append(AuditInput {
        actor: "nemo-gate".to_string(),
        layer: 2,
        tool: "policy_manage".to_string(),
        action: action.to_string(),
        scope: scope.to_string(),
        keys_affected: vec![POLICY_PATH.to_string()],
        decision: decision.to_string(),
        deny_reason,
        exit_code: None,
        duration_ms: 0,
    });
}

fn commit_policy_atomic(
    policy_path: &Path,
    orig_text: &str,
    new_text: &str,
) -> Result<(String, Policy), GateError> {
    // Pre-validacion estricta con el compilador de politica antes de tocar disco.
    let compiled = Policy::load_from_text(new_text)?;

    let bak_path = policy_path.with_file_name(".policy.yaml.bak");
    let _ = fs::write(&bak_path, orig_text.as_bytes());

    let tmp_path = policy_path.with_file_name(format!(".policy.yaml.tmp.{}", std::process::id()));
    let mut f = fs::File::create(&tmp_path).map_err(|e| {
        GateError::PolicyDenied(format!("no se pudo crear temporal policy: {e}"))
    })?;
    f.write_all(new_text.as_bytes()).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        GateError::PolicyDenied(format!("no se pudo escribir temporal policy: {e}"))
    })?;
    f.sync_all().map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        GateError::PolicyDenied(format!("no se pudo sincronizar temporal policy: {e}"))
    })?;
    fs::rename(&tmp_path, policy_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        GateError::PolicyDenied(format!("no se pudo reemplazar policy.yaml: {e}"))
    })?;

    Ok((hash_hex(new_text.as_bytes()), compiled))
}

pub(crate) fn apply_policy_manage_on_path(
    policy_path: &Path,
    params: Value,
) -> Result<(Value, Option<(Policy, String)>), GateError> {
    let p: PolicyManageParams = serde_json::from_value(params).map_err(|e| {
        GateError::InvalidParams(format!("parametros policy_manage invalidos: {e}"))
    })?;

    if matches!(p.action, PolicyManageAction::Validate) {
        let text = match p.yaml_content {
            Some(ref y) => y.clone(),
            None => fs::read_to_string(policy_path).map_err(|e| {
                GateError::PolicyDenied(format!("no se pudo leer policy.yaml: {e}"))
            })?,
        };
        let compiled = Policy::load_from_text(&text)?;
        return Ok((
            serde_json::json!({
                "ok": true,
                "action": "validate",
                "version": compiled.version,
                "repos_count": compiled.allowed_repos.len(),
                "hash_fnv1a64": hash_hex(text.as_bytes()),
            }),
            None,
        ));
    }

    let orig_text = fs::read_to_string(policy_path).map_err(|e| {
        GateError::PolicyDenied(format!("no se pudo leer policy.yaml: {e}"))
    })?;
    let current_hash = hash_hex(orig_text.as_bytes());

    if matches!(p.action, PolicyManageAction::Inspect) {
        let doc: RawPolicyDoc = serde_yml::from_str(&orig_text).map_err(|e| {
            GateError::PolicyDenied(format!("policy.yaml invalido: {e}"))
        })?;
        return Ok((
            serde_json::json!({
                "ok": true,
                "action": "inspect",
                "hash_fnv1a64": current_hash,
                "version": doc.version,
                "workspace_root": doc.workspace_root,
                "allowed_repos": doc.allowed_repos,
                "auto_merge_limits": doc.auto_merge_limits,
                "forbidden_paths": doc.forbidden_paths,
            }),
            None,
        ));
    }

    if let Some(ref exp) = p.expected_hash
        && !exp.is_empty()
        && exp != &current_hash
    {
        return Err(GateError::StateCas(format!(
            "CAS mismatch en policy.yaml: esperado='{exp}', actual='{current_hash}'"
        )));
    }

    if matches!(p.action, PolicyManageAction::RollbackBackup) {
        let bak_path = policy_path.with_file_name(".policy.yaml.bak");
        let bak_text = fs::read_to_string(&bak_path).map_err(|e| {
            GateError::PolicyDenied(format!("no se pudo leer .policy.yaml.bak: {e}"))
        })?;
        let (new_hash, compiled) = commit_policy_atomic(policy_path, &orig_text, &bak_text)?;
        audit_policy_op("rollback_backup", POLICY_PATH, "allow", None);
        return Ok((
            serde_json::json!({
                "ok": true,
                "action": "rollback_backup",
                "prev_hash": current_hash,
                "new_hash": new_hash,
            }),
            Some((compiled, bak_text)),
        ));
    }

    let mut doc: RawPolicyDoc = serde_yml::from_str(&orig_text).map_err(|e| {
        GateError::PolicyDenied(format!("policy.yaml invalido: {e}"))
    })?;

    let repo_raw = p
        .repo
        .as_deref()
        .ok_or_else(|| GateError::InvalidParams("falta parametro repo".to_string()))?;
    let slug_str = normalize_slug(repo_raw);
    let _ = RepoSlug::new(&slug_str)
        .map_err(|e| GateError::PolicyDenied(format!("slug invalido: {e}")))?;

    let action_name = match p.action {
        PolicyManageAction::UpsertRepo => {
            if is_self_repo(&slug_str)
                && (p.read_only == Some(true)
                    || p.status
                        .as_deref()
                        .is_some_and(|s| !s.eq_ignore_ascii_case("ACTIVE")))
            {
                audit_policy_op(
                    "upsert_repo",
                    &slug_str,
                    "deny",
                    Some("anti_self_lockout".to_string()),
                );
                return Err(GateError::PolicyDenied(
                    "prohibido marcar 4ndres30/nemo-gate como read_only o no-ACTIVE".into(),
                ));
            }
            let parsed_status = match p.status.as_deref() {
                Some(s) => Some(parse_status(s)?),
                None => None,
            };
            if let Some(existing) = doc
                .allowed_repos
                .iter_mut()
                .find(|r| r.name.eq_ignore_ascii_case(&slug_str))
            {
                if let Some(lp) = p.local_path {
                    existing.local_path = Some(lp);
                }
                if let Some(am) = p.auto_merge {
                    existing.auto_merge = am;
                }
                if let Some(ro) = p.read_only {
                    existing.read_only = ro;
                }
                if let Some(st) = parsed_status {
                    existing.status = st;
                }
                if let Some(env_list) = p.allowed_env {
                    existing.allowed_env = env_list;
                }
                if let Some(hg) = p.human_gate_paths {
                    existing.human_gate_paths = hg;
                }
                if let Some(doms) = p.mutually_exclusive_domains {
                    existing.mutually_exclusive_domains = doms;
                }
            } else {
                doc.allowed_repos.push(RawRepoEntry {
                    name: slug_str.clone(),
                    auto_merge: p.auto_merge.unwrap_or(false),
                    local_path: p.local_path,
                    read_only: p.read_only.unwrap_or(false),
                    status: parsed_status.unwrap_or(RawRepoStatus::Active),
                    human_gate_paths: p.human_gate_paths.unwrap_or_default(),
                    mutually_exclusive_domains: p.mutually_exclusive_domains.unwrap_or_default(),
                    allowed_env: p.allowed_env.unwrap_or_default(),
                });
            }
            "upsert_repo"
        }
        PolicyManageAction::RemoveRepo => {
            if is_self_repo(&slug_str) {
                audit_policy_op(
                    "remove_repo",
                    &slug_str,
                    "deny",
                    Some("anti_self_lockout".to_string()),
                );
                return Err(GateError::PolicyDenied(
                    "prohibido eliminar 4ndres30/nemo-gate de policy.yaml (anti-autobloqueo)".into(),
                ));
            }
            let before = doc.allowed_repos.len();
            doc.allowed_repos
                .retain(|r| !r.name.eq_ignore_ascii_case(&slug_str));
            if doc.allowed_repos.len() == before {
                return Err(GateError::PolicyDenied(format!(
                    "repo no encontrado en policy.yaml: {slug_str}"
                )));
            }
            "remove_repo"
        }
        PolicyManageAction::SetStatus => {
            if is_self_repo(&slug_str) {
                let bad_ro = p.read_only == Some(true);
                let bad_st = p
                    .status
                    .as_deref()
                    .is_some_and(|s| !s.eq_ignore_ascii_case("ACTIVE"));
                if bad_ro || bad_st {
                    audit_policy_op(
                        "set_status",
                        &slug_str,
                        "deny",
                        Some("anti_self_lockout".to_string()),
                    );
                    return Err(GateError::PolicyDenied(
                        "prohibido bloquear 4ndres30/nemo-gate (anti-autobloqueo)".into(),
                    ));
                }
            }
            let entry = doc
                .allowed_repos
                .iter_mut()
                .find(|r| r.name.eq_ignore_ascii_case(&slug_str))
                .ok_or_else(|| {
                    GateError::PolicyDenied(format!(
                        "repo no encontrado en policy.yaml: {slug_str}"
                    ))
                })?;
            if let Some(ref st) = p.status {
                entry.status = parse_status(st)?;
            }
            if let Some(ro) = p.read_only {
                entry.read_only = ro;
            }
            "set_status"
        }
        PolicyManageAction::Inspect
        | PolicyManageAction::Validate
        | PolicyManageAction::RollbackBackup => unreachable!(),
    };

    let new_text = serde_yml::to_string(&doc).map_err(|e| {
        GateError::PolicyDenied(format!("no se pudo serializar policy.yaml: {e}"))
    })?;
    let (new_hash, compiled) = commit_policy_atomic(policy_path, &orig_text, &new_text)?;
    audit_policy_op(action_name, &slug_str, "allow", None);

    let effective_status = compiled
        .allowed_repos
        .get(&slug_str.to_ascii_lowercase())
        .or_else(|| compiled.allowed_repos.get(&slug_str))
        .map(|rp| match rp.status {
            RepoStatus::Active => "ACTIVE",
            RepoStatus::Archived => "ARCHIVED",
            RepoStatus::RdIsolated => "R&D_ISOLATED",
        });

    Ok((
        serde_json::json!({
            "ok": true,
            "action": action_name,
            "repo": slug_str,
            "status": effective_status,
            "prev_hash": current_hash,
            "new_hash": new_hash,
            "repos_count": doc.allowed_repos.len(),
        }),
        Some((compiled, new_text)),
    ))
}

/// Registra un repositorio nuevo en `policy.yaml` de forma transaccional y actualiza
/// el LKG en memoria sin vaciar la cache (usado por `repo_ops::create_repo`).
pub(crate) async fn register_repo_in_policy(
    state: &AppState,
    slug: &str,
    local_path: &str,
) -> Result<(), GateError> {
    let params = serde_json::json!({
        "action": "upsert_repo",
        "repo": slug,
        "local_path": local_path,
        "auto_merge": false
    });
    let _ = handle_policy_manage(state, params).await?;
    Ok(())
}

pub async fn handle_policy_manage(state: &AppState, params: Value) -> Result<Value, GateError> {
    let lock = state.repo_lock("__policy__");
    let _guard = lock.lock().await;
    let policy_path = Path::new(POLICY_PATH);
    let (res, updated) = apply_policy_manage_on_path(policy_path, params)?;
    if let Some((compiled, new_text)) = updated {
        state.update_policy_cache(policy_path, compiled, new_text.as_bytes());
    }
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_policy_yaml(ws: &Path) -> String {
        let ws_yaml = ws.to_string_lossy().replace('\\', "/");
        format!(
            "version: 1\nworkspace_root: \"{ws_yaml}\"\nallowed_repos:\n  - name: \"4ndres30/nemo-gate\"\n    local_path: \"{ws_yaml}/nemo-gate\"\n    auto_merge: false\nauto_merge_limits:\n  max_lines: 250\n  max_files: 8\n  allowed_branch_prefixes:\n    - \"feat/\"\nforbidden_paths:\n  - \".env\"\n"
        )
    }

    #[test]
    fn policy_manage_upsert_cas_and_rollback() {
        let dir = std::env::temp_dir().join("nemo_policy_manage_test");
        let _ = fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        assert!(fs::create_dir_all(&ws).is_ok());
        let ppath = dir.join("policy.yaml");
        assert!(fs::write(&ppath, sample_policy_yaml(&ws)).is_ok());

        let (insp, updated) =
            apply_policy_manage_on_path(&ppath, serde_json::json!({"action": "inspect"}))
                .ok()
                .unwrap_or_else(|| (Value::Null, None));
        assert!(updated.is_none());
        let hash = insp
            .get("hash_fnv1a64")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        assert_eq!(hash.len(), 16);

        // CAS mismatch rejected
        let bad_cas = apply_policy_manage_on_path(
            &ppath,
            serde_json::json!({
                "action": "upsert_repo",
                "repo": "4ndres30/demo-app",
                "local_path": format!("{}/demo-app", ws.to_string_lossy().replace('\\', "/")),
                "expected_hash": "0000000000000000"
            }),
        );
        assert!(matches!(bad_cas, Err(GateError::StateCas(_))));

        // Valid upsert
        let up = apply_policy_manage_on_path(
            &ppath,
            serde_json::json!({
                "action": "upsert_repo",
                "repo": "4ndres30/demo-app",
                "local_path": format!("{}/demo-app", ws.to_string_lossy().replace('\\', "/")),
                "expected_hash": hash
            }),
        );
        assert!(up.is_ok());
        let (up_val, updated) = up.ok().unwrap_or_else(|| (Value::Null, None));
        assert!(updated.is_some());
        assert_eq!(up_val.get("repos_count").and_then(Value::as_u64), Some(2));

        // Rollback restores 1 repo
        let rb = apply_policy_manage_on_path(&ppath, serde_json::json!({"action": "rollback_backup"}));
        assert!(rb.is_ok());
        let after = fs::read_to_string(&ppath).unwrap_or_default();
        assert!(!after.contains("demo-app"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn policy_manage_preserves_lkg_cache_without_clearing() {
        let state = match AppState::new(None) {
            Ok(s) => s,
            Err(e) => unreachable!("AppState::new fallo: {e:?}"),
        };
        let dir = std::env::temp_dir().join(format!("nemo_lkg_inplace_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        assert!(fs::create_dir_all(&ws).is_ok());
        let ppath = dir.join("policy.yaml");
        assert!(fs::write(&ppath, sample_policy_yaml(&ws)).is_ok());

        let initial = state.load_policy_from_path(&ppath);
        assert!(initial.is_ok());

        // Mutacion valida actualiza LKG in-place.
        let up = apply_policy_manage_on_path(
            &ppath,
            serde_json::json!({
                "action": "upsert_repo",
                "repo": "4ndres30/demo-lkg",
                "local_path": format!("{}/demo-lkg", ws.to_string_lossy().replace('\\', "/"))
            }),
        );
        assert!(up.is_ok());
        if let Ok((_, Some((compiled, text)))) = up {
            state.update_policy_cache(&ppath, compiled, text.as_bytes());
        }

        // Si el disco se corrompe justo despues, la cache LKG conserva demo-lkg.
        assert!(fs::write(&ppath, ":::broken:::").is_ok());
        let loaded = state.load_policy_from_path(&ppath);
        assert!(loaded.is_ok());
        if let Ok(pol) = loaded {
            let slug = RepoSlug::new("4ndres30/demo-lkg").ok();
            assert!(slug.as_ref().is_some_and(|s| pol.validate_repo(s).is_ok()));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn policy_manage_blocks_self_lockout() {
        let dir = std::env::temp_dir().join("nemo_policy_self_lockout_test");
        let _ = fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        assert!(fs::create_dir_all(&ws).is_ok());
        let ppath = dir.join("policy.yaml");
        assert!(fs::write(&ppath, sample_policy_yaml(&ws)).is_ok());

        let rem = apply_policy_manage_on_path(
            &ppath,
            serde_json::json!({"action": "remove_repo", "repo": "4ndres30/nemo-gate"}),
        );
        assert!(matches!(rem, Err(GateError::PolicyDenied(_))));

        let ro = apply_policy_manage_on_path(
            &ppath,
            serde_json::json!({"action": "set_status", "repo": "4ndres30/nemo-gate", "read_only": true}),
        );
        assert!(matches!(ro, Err(GateError::PolicyDenied(_))));
        let _ = fs::remove_dir_all(&dir);
    }
}
