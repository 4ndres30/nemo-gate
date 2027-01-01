#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Gestion ciega de archivos `.env` (`env_manage`) en 5 scopes cerrados
//! (`wa_meta`, `wa_supabase`, `mp_silicio`, `ta_silicio`, `nemo_gate`) con escritura atomica `0600`,
//! anti-symlink `O_NOFOLLOW`, bloqueo inmutable de `NEMO_GATE_TOKEN` y auditoria WAL.
//! Nunca devuelve valores de secretos.

use nemo_core::audit::{AuditInput, AuditLogger};
use nemo_core::error::GateError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const IMMUTABLE_KEYS: &[&str] = &["NEMO_GATE_TOKEN"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvScope {
    WaMeta,
    WaSupabase,
    MpSilicio,
    TaSilicio,
    NemoGate,
    DevSecrets,
}

impl EnvScope {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::WaMeta => "wa_meta",
            Self::WaSupabase => "wa_supabase",
            Self::MpSilicio => "mp_silicio",
            Self::TaSilicio => "ta_silicio",
            Self::NemoGate => "nemo_gate",
            Self::DevSecrets => "dev_secrets",
        }
    }

    pub(crate) fn resolve_path(self) -> Result<PathBuf, GateError> {
        let (env_vars, primary_rel, legacy_rel): (&[&str], &str, Option<&str>) = match self {
            Self::WaMeta => (
                &["NEMO_ENV_WA_META", "META_ENV_FILE"],
                ".config/wa-silicio/meta.env",
                None,
            ),
            Self::WaSupabase => (
                &["NEMO_ENV_WA_SUPABASE"],
                ".config/wa-silicio/supabase.env",
                None,
            ),
            Self::MpSilicio => (
                &["NEMO_ENV_MP_SILICIO"],
                ".config/mp-silicio/env",
                Some(".config/mp-silicio/mp.env"),
            ),
            Self::TaSilicio => (
                &["NEMO_ENV_TA_SILICIO"],
                ".config/ta-silicio/env",
                Some(".config/ta-silicio/ta.env"),
            ),
            Self::NemoGate => (
                &["NEMO_ENV_NEMO_GATE"],
                ".config/nemo-gate/env",
                Some(".config/nemo-gate/nemo-gate.env"),
            ),
            Self::DevSecrets => (
                &["NEMO_ENV_DEV_SECRETS"],
                ".config/nemo-gate/dev-secrets.env",
                None,
            ),
        };
        for env_var in env_vars {
            if let Ok(override_path) = env::var(env_var) {
                let trimmed = override_path.trim();
                if !trimmed.is_empty() {
                    return Ok(PathBuf::from(trimmed));
                }
            }
        }
        if cfg!(windows) {
            let local_app = env::var("LOCALAPPDATA")
                .or_else(|_| env::var("USERPROFILE"))
                .or_else(|_| env::var("HOME"))
                .map_err(|_| GateError::PolicyDenied("LOCALAPPDATA/USERPROFILE no definido".into()))?;
            let win_root = PathBuf::from(local_app).join("nemo-gate");
            return Ok(match self {
                Self::NemoGate => win_root.join(".env"),
                other => win_root.join("envs").join(format!("{}.env", other.as_str())),
            });
        }
        let home = env::var("HOME").map_err(|_| GateError::PolicyDenied("HOME no definido".into()))?;
        let base = PathBuf::from(home);
        let primary = base.join(primary_rel);
        if primary.exists() {
            return Ok(primary);
        }
        if let Some(leg) = legacy_rel {
            let legacy = base.join(leg);
            if legacy.exists() {
                return Ok(legacy);
            }
        }
        Ok(primary)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvManageAction {
    ListKeys,
    CheckKeys,
    SetKey,
    UnsetKey,
    SyncToPeer,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EnvManageParams {
    pub action: EnvManageAction,
    pub scope: EnvScope,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub keys: Vec<String>,
}

/// Esquema MCP compacto de `env_manage`.
pub fn env_manage_tool_schema() -> Value {
    json!({
        "name": "env_manage",
        "description": "Gestion ciega .env (6 scopes, owner-only, sync_to_peer).",
        "inputSchema": {
            "type": "object",
            "required": ["action", "scope"],
            "properties": {
                "action": { "type": "string", "enum": ["list_keys", "check_keys", "set_key", "unset_key", "sync_to_peer"] },
                "scope": { "type": "string", "enum": ["wa_meta", "wa_supabase", "mp_silicio", "ta_silicio", "nemo_gate", "dev_secrets"] },
                "key": { "type": "string" },
                "value": { "type": "string" },
                "keys": { "type": "array", "items": { "type": "string" }, "maxItems": 32 }
            },
            "additionalProperties": false
        }
    })
}

pub(crate) fn validate_env_key(key: &str) -> Result<(), GateError> {
    if key.len() < 2 || key.len() > 64 {
        return Err(GateError::InvalidParams(
            "key debe tener entre 2 y 64 caracteres".into(),
        ));
    }
    let bytes = key.as_bytes();
    if !bytes[0].is_ascii_uppercase() {
        return Err(GateError::InvalidParams(
            "key debe comenzar con letra mayuscula ASCII".into(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err(GateError::InvalidParams(
            "key solo permite [A-Z0-9_]".into(),
        ));
    }
    if IMMUTABLE_KEYS.contains(&key) {
        return Err(GateError::PolicyDenied(format!(
            "clave inmutable protegida por politica: {key}"
        )));
    }
    Ok(())
}

pub(crate) fn parse_env_map(path: &Path) -> Result<BTreeMap<String, String>, GateError> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let meta = fs::symlink_metadata(path).map_err(|e| {
        GateError::PolicyDenied(format!("no se pudo inspeccionar {}: {e}", path.display()))
    })?;
    if meta.file_type().is_symlink() {
        return Err(GateError::PolicyDenied(format!(
            "symlink prohibido en archivo env: {}",
            path.display()
        )));
    }
    let raw = fs::read_to_string(path).map_err(|e| {
        GateError::PolicyDenied(format!("no se pudo leer {}: {e}", path.display()))
    })?;
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed.strip_prefix("export ").unwrap_or(trimmed);
        if let Some((k, v)) = body.split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                map.insert(key.to_string(), v.trim().to_string());
            }
        }
    }
    Ok(map)
}

pub(crate) fn write_env_atomic_0600(path: &Path, map: &BTreeMap<String, String>) -> Result<(), GateError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            GateError::GitExec(format!("no se pudo crear {}: {e}", parent.display()))
        })?;
    }
    if path.exists() {
        let meta = fs::symlink_metadata(path).map_err(|e| {
            GateError::PolicyDenied(format!("error metadata {}: {e}", path.display()))
        })?;
        if meta.file_type().is_symlink() {
            return Err(GateError::PolicyDenied("symlink prohibido en destino env".into()));
        }
    }
    let mut buf = String::new();
    for (k, v) in map {
        buf.push_str(k);
        buf.push('=');
        buf.push_str(v);
        buf.push('\n');
    }
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("env");
    let tmp = path.with_file_name(format!(".{fname}.tmp.{}", std::process::id()));
    let mut file = nemo_platform::fs_safe::open_write_nofollow(&tmp, false, true, false)
        .map_err(|e| GateError::GitExec(format!("no se pudo crear temporal env: {e}")))?;
    file.write_all(buf.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            GateError::GitExec(format!("error escribiendo temporal env: {e}"))
        })?;
    drop(file);
    nemo_platform::fs_safe::set_owner_only_permissions(&tmp).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        GateError::GitExec(format!("error permisos owner-only env: {e}"))
    })?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        GateError::GitExec(format!("error rename env: {e}"))
    })
}

pub(crate) fn audit_env_op(action: &str, scope: EnvScope, key: &str, ok: bool) {
    if let Some(logger) = AuditLogger::shared_host_logger() {
        let _ = logger.append(AuditInput {
            actor: "mcp".to_string(),
            layer: 3,
            tool: "env_manage".to_string(),
            action: action.to_string(),
            scope: scope.as_str().to_string(),
            keys_affected: vec![key.to_string()],
            decision: if ok { "allow" } else { "deny" }.to_string(),
            deny_reason: None,
            exit_code: Some(if ok { 0 } else { 1 }),
            duration_ms: 0,
        });
    }
}

/// Despacha la herramienta MCP `env_manage` en una ruta explicita (testeable).
pub(crate) fn handle_env_manage_in_path(
    p: &EnvManageParams,
    path: &Path,
) -> Result<Value, GateError> {
    match p.action {
        EnvManageAction::ListKeys => {
            let map = parse_env_map(path)?;
            let keys: Vec<Value> = map
                .iter()
                .map(|(k, v)| json!({ "key": k, "present": true, "value_len": v.len() }))
                .collect();
            Ok(json!({
                "action": "list_keys",
                "scope": p.scope.as_str(),
                "exists": path.exists(),
                "count": keys.len(),
                "keys": keys
            }))
        }
        EnvManageAction::CheckKeys => {
            let map = parse_env_map(path)?;
            let mut status = serde_json::Map::new();
            for k in &p.keys {
                status.insert(k.clone(), json!(map.contains_key(k)));
            }
            Ok(json!({
                "action": "check_keys",
                "scope": p.scope.as_str(),
                "status": Value::Object(status)
            }))
        }
        EnvManageAction::SetKey => {
            let key = p
                .key
                .as_deref()
                .ok_or_else(|| GateError::InvalidParams("set_key requiere key".into()))?;
            validate_env_key(key)?;
            let value = p
                .value
                .as_deref()
                .ok_or_else(|| GateError::InvalidParams("set_key requiere value".into()))?;
            if value.contains('\n') || value.contains('\r') || value.contains('\0') {
                return Err(GateError::InvalidParams(
                    "value no puede contener saltos de linea ni NUL".into(),
                ));
            }
            let mut map = parse_env_map(path)?;
            let existed = map.insert(key.to_string(), value.to_string()).is_some();
            write_env_atomic_0600(path, &map)?;
            audit_env_op("set_key", p.scope, key, true);
            Ok(json!({
                "action": "set_key",
                "scope": p.scope.as_str(),
                "key": key,
                "updated": existed,
                "mode": "0600"
            }))
        }
        EnvManageAction::UnsetKey => {
            let key = p
                .key
                .as_deref()
                .ok_or_else(|| GateError::InvalidParams("unset_key requiere key".into()))?;
            validate_env_key(key)?;
            let mut map = parse_env_map(path)?;
            let removed = map.remove(key).is_some();
            if removed {
                write_env_atomic_0600(path, &map)?;
            }
            audit_env_op("unset_key", p.scope, key, true);
            Ok(json!({
                "action": "unset_key",
                "scope": p.scope.as_str(),
                "key": key,
                "removed": removed
            }))
        }
        EnvManageAction::SyncToPeer => Err(GateError::InvalidParams(
            "sync_to_peer requiere ejecucion asincrona via handle_env_manage".into(),
        )),
    }
}

/// Despacha la herramienta MCP `env_manage`.
pub async fn handle_env_manage(params: Value) -> Result<Value, GateError> {
    let p: EnvManageParams = serde_json::from_value(params)
        .map_err(|e| GateError::InvalidParams(format!("parametros env_manage invalidos: {e}")))?;
    if p.action == EnvManageAction::SyncToPeer {
        return crate::peer_env::push_scope_to_peer(p.scope, &p.keys).await;
    }
    let path = p.scope.resolve_path()?;
    handle_env_manage_in_path(&p, &path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_manage_sets_0600_blind_lists_and_blocks_nemo_gate_token() {
        let dir = std::env::temp_dir().join(format!("nemo-env-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let env_file = dir.join("mp.env");

        let set_p = EnvManageParams {
            action: EnvManageAction::SetKey,
            scope: EnvScope::MpSilicio,
            key: Some("MP_PUBLIC_URL".into()),
            value: Some("https://secret-value.example".into()),
            keys: vec![],
        };
        assert!(handle_env_manage_in_path(&set_p, &env_file).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&env_file)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            assert_eq!(mode, 0o600);
        }

        let list_p = EnvManageParams {
            action: EnvManageAction::ListKeys,
            scope: EnvScope::MpSilicio,
            key: None,
            value: None,
            keys: vec![],
        };
        let listed = handle_env_manage_in_path(&list_p, &env_file);
        assert!(listed.is_ok());
        let serialized = listed.map(|v| v.to_string()).unwrap_or_default();
        assert!(serialized.contains("MP_PUBLIC_URL"));
        assert!(!serialized.contains("secret-value.example"));

        let blocked_p = EnvManageParams {
            action: EnvManageAction::SetKey,
            scope: EnvScope::NemoGate,
            key: Some("NEMO_GATE_TOKEN".into()),
            value: Some("hijack".into()),
            keys: vec![],
        };
        assert!(handle_env_manage_in_path(&blocked_p, &env_file).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn env_manage_schema_exposes_five_canonical_scopes() {
        let s = env_manage_tool_schema();
        let scopes = s
            .pointer("/inputSchema/properties/scope/enum")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let names: Vec<&str> = scopes.iter().filter_map(|v| v.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "wa_meta",
                "wa_supabase",
                "mp_silicio",
                "ta_silicio",
                "nemo_gate",
                "dev_secrets"
            ]
        );
    }
}
