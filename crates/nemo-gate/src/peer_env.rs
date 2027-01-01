#![forbid(unsafe_code)]
#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Canal ciego `/peer/v1/env-sync` (Lote W6-B):
//! Sincroniza claves `.env` directo entre daemons `nemo-gate` (Linux <-> Windows)
//! sobre Tailscale con autenticacion mutua HMAC-SHA256 y escritura atomica owner-only.
//! Nunca expone valores de secretos en respuestas HTTP, MCP ni auditoria WAL.

use crate::mcp::env_manage::{
    EnvScope, audit_env_op, parse_env_map, validate_env_key, write_env_atomic_0600,
};
use crate::peer::{
    PEER_SIG_HEADER, PEER_TS_HEADER, PeerConfig, sign_peer_request, verify_peer_headers,
};
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use nemo_core::error::GateError;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PEER_ENV_SYNC_PATH: &str = "/peer/v1/env-sync";
const PEER_ENV_SYNC_TIMEOUT_SECS: u64 = 15;
const MAX_SYNC_KEYS: usize = 128;
const MAX_VALUE_BYTES: usize = 8 * 1024;

/// Claves locales de identidad/transporte que nunca se sobrescriben por sync peer.
const SYNC_EXCLUDED_KEYS: &[&str] = &[
    "NEMO_GATE_TOKEN",
    "NEMO_PEER_SECRET",
    "NEMO_PEER_URL",
    "NEMO_NODE_ID",
    "NEMO_GATE_BIND",
    "NEMO_MCP_PROFILE",
    "CARGO_BUILD_JOBS",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerEnvSyncRequest {
    pub scope: EnvScope,
    pub entries: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerEnvSyncResponse {
    pub ok: bool,
    pub node_id: String,
    pub scope: String,
    pub synced_keys: Vec<String>,
    pub skipped_keys: Vec<String>,
    pub count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

fn json_resp(status: StatusCode, body: &impl Serialize) -> Response {
    let text = serde_json::to_string(body).unwrap_or_else(|_| "{\"ok\":false}".to_string());
    (status, [("content-type", "application/json")], text).into_response()
}

pub(crate) fn is_sync_excluded(key: &str) -> bool {
    SYNC_EXCLUDED_KEYS.contains(&key)
}

/// Filtra las entradas locales elegibles para sync (excluye claves de identidad local).
pub(crate) fn collect_sync_entries(
    source_map: &BTreeMap<String, String>,
    requested_keys: &[String],
) -> Result<(BTreeMap<String, String>, Vec<String>), GateError> {
    let mut entries = BTreeMap::new();
    let mut skipped = Vec::new();
    if requested_keys.is_empty() {
        for (k, v) in source_map {
            if is_sync_excluded(k) {
                skipped.push(k.clone());
                continue;
            }
            if validate_env_key(k).is_ok() {
                entries.insert(k.clone(), v.clone());
            } else {
                skipped.push(k.clone());
            }
        }
    } else {
        for k in requested_keys {
            if is_sync_excluded(k) {
                skipped.push(k.clone());
                continue;
            }
            validate_env_key(k)?;
            if let Some(v) = source_map.get(k) {
                entries.insert(k.clone(), v.clone());
            } else {
                skipped.push(k.clone());
            }
        }
    }
    if entries.len() > MAX_SYNC_KEYS {
        return Err(GateError::InvalidParams(format!(
            "maximo {MAX_SYNC_KEYS} claves por sync peer"
        )));
    }
    Ok((entries, skipped))
}

/// Aplica un lote ciego de claves sobre una ruta `.env` con escritura atomica owner-only.
pub(crate) fn apply_env_sync_in_path(
    scope: EnvScope,
    target_path: &Path,
    incoming: &BTreeMap<String, String>,
) -> Result<(Vec<String>, Vec<String>), GateError> {
    if incoming.len() > MAX_SYNC_KEYS {
        return Err(GateError::InvalidParams(format!(
            "maximo {MAX_SYNC_KEYS} claves por sync peer"
        )));
    }
    let mut target_map = parse_env_map(target_path)?;
    let mut synced = Vec::new();
    let mut skipped = Vec::new();

    for (k, v) in incoming {
        if is_sync_excluded(k) {
            skipped.push(k.clone());
            continue;
        }
        validate_env_key(k)?;
        if v.len() > MAX_VALUE_BYTES || v.contains('\n') || v.contains('\r') || v.contains('\0') {
            return Err(GateError::InvalidParams(format!(
                "valor invalido para clave '{k}'"
            )));
        }
        target_map.insert(k.clone(), v.clone());
        synced.push(k.clone());
    }

    if !synced.is_empty() {
        write_env_atomic_0600(target_path, &target_map)?;
        audit_env_op("peer_env_sync_recv", scope, &synced.join(","), true);
    }
    Ok((synced, skipped))
}

/// Empuja claves de un scope local hacia el nodo peer (LAN -> Tailscale fallback) sin exponer valores.
pub async fn push_scope_to_peer(
    scope: EnvScope,
    requested_keys: &[String],
) -> Result<Value, GateError> {
    let cfg = PeerConfig::from_env();
    let urls = cfg.candidate_urls();
    if urls.is_empty() {
        return Err(GateError::DaemonUnreachable(
            "NEMO_PEER_URL no configurado".to_string(),
        ));
    }
    let secret = cfg
        .secret
        .as_deref()
        .ok_or_else(|| GateError::PolicyDenied("NEMO_PEER_SECRET no configurado".to_string()))?;

    let src_path = scope.resolve_path()?;
    let src_map = parse_env_map(&src_path)?;
    let (entries, local_skipped) = collect_sync_entries(&src_map, requested_keys)?;
    if entries.is_empty() {
        return Ok(json!({
            "action": "sync_to_peer",
            "scope": scope.as_str(),
            "synced_keys": [],
            "skipped_keys": local_skipped,
            "count": 0,
            "note": "sin claves elegibles para sincronizar"
        }));
    }

    let req_body = PeerEnvSyncRequest { scope, entries };
    let bytes = serde_json::to_vec(&req_body)
        .map_err(|e| GateError::Serialization(format!("serializacion env-sync fallo: {e}")))?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(PEER_ENV_SYNC_TIMEOUT_SECS))
        .build()
        .map_err(|e| GateError::DaemonUnreachable(format!("cliente env-sync fallo: {e}")))?;

    let mut last_err = None;
    let mut resp_opt = None;
    for peer_url in urls {
        let (ts, sig) = sign_peer_request(secret, unix_now_secs(), "POST", PEER_ENV_SYNC_PATH, &bytes);
        match client
            .post(format!("{peer_url}{PEER_ENV_SYNC_PATH}"))
            .header("content-type", "application/json")
            .header(PEER_TS_HEADER, ts)
            .header(PEER_SIG_HEADER, sig)
            .body(bytes.clone())
            .send()
            .await
        {
            Ok(r) => {
                resp_opt = Some(r);
                break;
            }
            Err(e) => {
                last_err = Some(GateError::DaemonUnreachable(format!(
                    "error enviando env-sync a {peer_url}: {e}"
                )));
            }
        }
    }
    let resp = match resp_opt {
        Some(r) => r,
        None => {
            return Err(last_err.unwrap_or_else(|| {
                GateError::DaemonUnreachable("ningun peer disponible".to_string())
            }));
        }
    };

    let parsed: PeerEnvSyncResponse = resp
        .json()
        .await
        .map_err(|e| GateError::Serialization(format!("respuesta env-sync invalida: {e}")))?;
    if !parsed.ok {
        return Err(GateError::DaemonUnreachable(
            parsed
                .error
                .unwrap_or_else(|| "peer rechazo env-sync".to_string()),
        ));
    }

    let mut all_skipped = local_skipped;
    all_skipped.extend(parsed.skipped_keys);
    audit_env_op("sync_to_peer", scope, &parsed.synced_keys.join(","), true);

    Ok(json!({
        "action": "sync_to_peer",
        "scope": scope.as_str(),
        "target_node_id": parsed.node_id,
        "synced_keys": parsed.synced_keys,
        "skipped_keys": all_skipped,
        "count": parsed.count,
        "mode": "owner_only"
    }))
}

/// Handler Axum `POST /peer/v1/env-sync`: autenticado por HMAC-SHA256 mutuo.
pub async fn handle_peer_env_sync(headers: &HeaderMap, body: Bytes) -> Response {
    let cfg = PeerConfig::from_env();
    let Some(secret) = cfg.secret.as_deref() else {
        return json_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            &PeerEnvSyncResponse {
                ok: false,
                node_id: cfg.node_id,
                scope: String::new(),
                synced_keys: vec![],
                skipped_keys: vec![],
                count: 0,
                error_code: Some("E_POLICY_DENIED".to_string()),
                error: Some("peer mesh no configurado".to_string()),
            },
        );
    };
    if let Err(err) = verify_peer_headers(
        headers,
        secret,
        "POST",
        PEER_ENV_SYNC_PATH,
        &body,
        unix_now_secs(),
    ) {
        return json_resp(
            StatusCode::UNAUTHORIZED,
            &PeerEnvSyncResponse {
                ok: false,
                node_id: cfg.node_id,
                scope: String::new(),
                synced_keys: vec![],
                skipped_keys: vec![],
                count: 0,
                error_code: Some(err.code().to_string()),
                error: Some(err.to_string()),
            },
        );
    }

    let req: PeerEnvSyncRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return json_resp(
                StatusCode::BAD_REQUEST,
                &PeerEnvSyncResponse {
                    ok: false,
                    node_id: cfg.node_id,
                    scope: String::new(),
                    synced_keys: vec![],
                    skipped_keys: vec![],
                    count: 0,
                    error_code: Some("E_INVALID_PARAMS".to_string()),
                    error: Some(format!("payload env-sync invalido: {e}")),
                },
            );
        }
    };

    let target_path = match req.scope.resolve_path() {
        Ok(p) => p,
        Err(err) => {
            return json_resp(
                StatusCode::BAD_REQUEST,
                &PeerEnvSyncResponse {
                    ok: false,
                    node_id: cfg.node_id,
                    scope: req.scope.as_str().to_string(),
                    synced_keys: vec![],
                    skipped_keys: vec![],
                    count: 0,
                    error_code: Some(err.code().to_string()),
                    error: Some(err.to_string()),
                },
            );
        }
    };

    match apply_env_sync_in_path(req.scope, &target_path, &req.entries) {
        Ok((synced, skipped)) => {
            let count = synced.len();
            json_resp(
                StatusCode::OK,
                &PeerEnvSyncResponse {
                    ok: true,
                    node_id: cfg.node_id,
                    scope: req.scope.as_str().to_string(),
                    synced_keys: synced,
                    skipped_keys: skipped,
                    count,
                    error_code: None,
                    error: None,
                },
            )
        }
        Err(err) => json_resp(
            StatusCode::BAD_REQUEST,
            &PeerEnvSyncResponse {
                ok: false,
                node_id: cfg.node_id,
                scope: req.scope.as_str().to_string(),
                synced_keys: vec![],
                skipped_keys: vec![],
                count: 0,
                error_code: Some(err.code().to_string()),
                error: Some(err.to_string()),
            },
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_and_apply_skip_node_local_keys_and_write_blindly() {
        let mut src = BTreeMap::new();
        src.insert("NEMO_GATE_TOKEN".to_string(), "local-only".to_string());
        src.insert("NEMO_PEER_SECRET".to_string(), "peer-only".to_string());
        src.insert("CLOUDFLARE_ACCOUNT_ID".to_string(), "acct-demo".to_string());
        src.insert("NVIDIA_NIM_ENDPOINT".to_string(), "https://nim.local".to_string());

        let collected = collect_sync_entries(&src, &[]);
        assert!(collected.is_ok());
        let Ok((entries, skipped)) = collected else {
            return;
        };
        assert_eq!(entries.len(), 2);
        assert!(skipped.iter().any(|k| k == "NEMO_GATE_TOKEN"));
        assert!(skipped.iter().any(|k| k == "NEMO_PEER_SECRET"));

        let tmp = std::env::temp_dir().join(format!("nemo_peer_env_test_{}.env", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        let apply_res = apply_env_sync_in_path(EnvScope::DevSecrets, &tmp, &entries);
        assert!(apply_res.is_ok());
        if let Ok((synced, _)) = apply_res {
            assert_eq!(synced.len(), 2);
        }
        let parsed = parse_env_map(&tmp);
        assert!(parsed.is_ok());
        if let Ok(m) = parsed {
            assert_eq!(m.get("CLOUDFLARE_ACCOUNT_ID").map(String::as_str), Some("acct-demo"));
            assert!(!m.contains_key("NEMO_GATE_TOKEN"));
        }
        let _ = std::fs::remove_file(&tmp);
    }
}
