#![forbid(unsafe_code)]
#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Lote W6 — Peer Dual-Mode Mesh (`[PEER_DUAL_MODE_MESH]`):
//! - M1: ambos nodos (Linux y Windows) permanecen soberanos con tunel/OAuth propios.
//! - M2: canal LAN/Tailscale `/peer/v1/*` con HMAC-SHA256 mutuo, ventana anti-replay
//!   de 30s, probe de 2s y failover automatico a local en modo `auto`.
//! - M3: aislamiento por carga (`heavy_proc_sem` -> `E_PEER_BUSY` HTTP 429).
//! - M4: metadatos de rama efimera Git LAN (`peer/<job_id>`, cero SMB).
//! - M5: enrutamiento `target_node: "local" | "peer" | "auto"`.

use crate::mcp::AppState;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use nemo_core::error::GateError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

/// Cabecera HTTP con timestamp Unix en segundos para proteccion anti-replay.
pub const PEER_TS_HEADER: &str = "x-nemo-peer-ts";
/// Cabecera HTTP con firma HMAC-SHA256 hexadecimal del request peer.
pub const PEER_SIG_HEADER: &str = "x-nemo-peer-sig";
/// Ventana maxima de deriva de reloj aceptada (segundos).
const MAX_SKEW_SECS: i64 = 30;
/// Timeout del probe de salud `/peer/v1/health` (2 segundos).
const PEER_PROBE_TIMEOUT_MS: u64 = 2_000;
/// Timeout maximo de delegacion remota de una herramienta al peer.
const PEER_DISPATCH_TIMEOUT_SECS: u64 = 310;

/// Modo de enrutamiento para `dispatch_opencode` y `run_local_gate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TargetNode {
    #[default]
    Local,
    Peer,
    Auto,
}

impl TargetNode {
    /// Parsea `target_node` (`local`, `peer`, `auto`; `None` o vacio => `Local`).
    pub fn parse(raw: Option<&str>) -> Result<Self, GateError> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(Self::Local),
            Some(v) if v.eq_ignore_ascii_case("local") => Ok(Self::Local),
            Some(v) if v.eq_ignore_ascii_case("peer") => Ok(Self::Peer),
            Some(v) if v.eq_ignore_ascii_case("auto") => Ok(Self::Auto),
            Some(other) => Err(GateError::InvalidParams(format!(
                "target_node invalido '{other}': usar local, peer o auto"
            ))),
        }
    }
}

/// Configuracion del canal peer cargada desde variables de entorno.
#[derive(Debug, Clone)]
pub struct PeerConfig {
    pub node_id: String,
    pub peer_url: Option<String>,
    pub fallback_url: Option<String>,
    pub secret: Option<String>,
}

impl PeerConfig {
    pub fn from_env() -> Self {
        let default_id = if cfg!(windows) {
            "windows-workstation"
        } else {
            "linux-server"
        };
        let node_id = std::env::var("NEMO_NODE_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default_id.to_string());
        let parse_url = |var: &str| {
            std::env::var(var)
                .ok()
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
        };
        let peer_url = parse_url("NEMO_PEER_URL");
        let fallback_url = parse_url("NEMO_PEER_FALLBACK_URL");
        let secret = std::env::var("NEMO_PEER_SECRET")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| s.len() >= 16);
        Self {
            node_id,
            peer_url,
            fallback_url,
            secret,
        }
    }

    /// URLs candidatas en prioridad (primario LAN -> fallback Tailscale).
    pub fn candidate_urls(&self) -> Vec<&str> {
        let mut urls = Vec::with_capacity(2);
        if let Some(u) = self.peer_url.as_deref() {
            urls.push(u);
        }
        if let Some(f) = self.fallback_url.as_deref()
            && !urls.contains(&f)
        {
            urls.push(f);
        }
        urls
    }
}

/// Instantanea de salud del nodo peer (`/peer/v1/health`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerHealth {
    pub ok: bool,
    pub node_id: String,
    pub os: String,
    pub profile: String,
    pub busy: bool,
    pub available_slots: usize,
    pub git_lan_sync: bool,
}

/// Peticion autenticada a `/peer/v1/dispatch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerDispatchRequest {
    pub tool: String,
    pub arguments: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_branch: Option<String>,
}

/// Respuesta de `/peer/v1/dispatch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerDispatchResponse {
    pub ok: bool,
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Calcula HMAC-SHA256 (RFC 2104) puro en Rust 100% safe usando `sha2::Sha256`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    res
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

/// Firma un request peer (`ts.method.path.body`) y devuelve `(ts_str, hex_sig)`.
pub fn sign_peer_request(
    secret: &str,
    ts_secs: i64,
    method: &str,
    path: &str,
    body: &[u8],
) -> (String, String) {
    let ts_str = ts_secs.to_string();
    let mut payload = Vec::with_capacity(ts_str.len() + method.len() + path.len() + body.len() + 3);
    payload.extend_from_slice(ts_str.as_bytes());
    payload.push(b'.');
    payload.extend_from_slice(method.as_bytes());
    payload.push(b'.');
    payload.extend_from_slice(path.as_bytes());
    payload.push(b'.');
    payload.extend_from_slice(body);
    let mac = hmac_sha256(secret.as_bytes(), &payload);
    (ts_str, hex::encode(mac))
}

/// Verifica firma HMAC-SHA256 mutua en tiempo constante y ventana anti-replay de 30s.
pub fn verify_peer_headers(
    headers: &HeaderMap,
    secret: &str,
    method: &str,
    path: &str,
    body: &[u8],
    now_secs: i64,
) -> Result<(), GateError> {
    let ts_raw = headers
        .get(PEER_TS_HEADER)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| GateError::PolicyDenied("falta cabecera X-Nemo-Peer-Ts".to_string()))?;
    let sig_raw = headers
        .get(PEER_SIG_HEADER)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| GateError::PolicyDenied("falta cabecera X-Nemo-Peer-Sig".to_string()))?;
    let ts: i64 = ts_raw
        .trim()
        .parse()
        .map_err(|_| GateError::PolicyDenied("timestamp peer invalido".to_string()))?;
    if (now_secs - ts).abs() > MAX_SKEW_SECS {
        return Err(GateError::PolicyDenied(
            "timestamp peer fuera de ventana anti-replay".to_string(),
        ));
    }
    let (_, expected) = sign_peer_request(secret, ts, method, path, body);
    let eq = expected.as_bytes().ct_eq(sig_raw.trim().as_bytes());
    if bool::from(eq) {
        Ok(())
    } else {
        Err(GateError::PolicyDenied("firma HMAC peer invalida".to_string()))
    }
}

/// Genera un nombre seguro de rama efimera Git LAN (`peer/<tag>`, sin SMB).
pub fn build_ephemeral_branch(job_tag: &str) -> String {
    let clean: String = job_tag
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(40)
        .collect();
    if clean.is_empty() {
        format!("peer/job-{}", unix_now_secs())
    } else {
        format!("peer/{clean}")
    }
}

/// Probe de salud del peer con timeout acotado de 2s por URL (LAN -> Tailscale fallback).
pub async fn probe_peer_health(cfg: &PeerConfig) -> Result<(String, PeerHealth), GateError> {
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
    let path = "/peer/v1/health";
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(PEER_PROBE_TIMEOUT_MS))
        .build()
        .map_err(|e| GateError::DaemonUnreachable(format!("cliente peer fallo: {e}")))?;
    let mut last_err = None;
    for peer_url in urls {
        let (ts, sig) = sign_peer_request(secret, unix_now_secs(), "GET", path, &[]);
        match client
            .get(format!("{peer_url}{path}"))
            .header(PEER_TS_HEADER, ts)
            .header(PEER_SIG_HEADER, sig)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                let health = resp.json::<PeerHealth>().await.map_err(|e| {
                    GateError::Serialization(format!("respuesta peer health invalida: {e}"))
                })?;
                return Ok((peer_url.to_string(), health));
            }
            Ok(resp) => {
                last_err = Some(GateError::DaemonUnreachable(format!(
                    "peer {peer_url}/peer/v1/health HTTP {}",
                    resp.status()
                )));
            }
            Err(e) => {
                last_err = Some(GateError::DaemonUnreachable(format!(
                    "peer {peer_url} no responde en 2s: {e}"
                )));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        GateError::DaemonUnreachable("ningun peer disponible".to_string())
    }))
}

/// Delega una herramienta (`dispatch_opencode` o `run_local_gate`) al nodo peer.
/// Fuerza `target_node = "local"` en el payload para impedir bucles.
pub async fn maybe_forward_to_peer(
    target: TargetNode,
    tool: &str,
    arguments: &Value,
) -> Result<Option<Value>, GateError> {
    if target == TargetNode::Local {
        return Ok(None);
    }
    let cfg = PeerConfig::from_env();
    let secret = match cfg.secret.as_deref() {
        Some(s) if !cfg.candidate_urls().is_empty() => s,
        _ if target == TargetNode::Auto => return Ok(None),
        _ => {
            return Err(GateError::DaemonUnreachable(
                "peer no configurado (definir NEMO_PEER_URL y NEMO_PEER_SECRET)".to_string(),
            ));
        }
    };

    let peer_url = match probe_peer_health(&cfg).await {
        Ok((live_url, h)) if !h.busy && h.available_slots > 0 => live_url,
        Ok((_, h)) if target == TargetNode::Auto => {
            eprintln!(
                "[peer] nodo {} ocupado (slots={}); failover automatico a local",
                h.node_id, h.available_slots
            );
            return Ok(None);
        }
        Ok((_, h)) => {
            return Err(GateError::PeerBusy(format!(
                "nodo peer '{}' ocupado trabajando de forma independiente",
                h.node_id
            )));
        }
        Err(_) if target == TargetNode::Auto => return Ok(None),
        Err(err) => return Err(err),
    };

    let mut fwd_args = arguments.clone();
    if let Value::Object(ref mut map) = fwd_args {
        map.insert("target_node".to_string(), Value::String("local".to_string()));
    }
    let req_body = PeerDispatchRequest {
        tool: tool.to_string(),
        arguments: fwd_args,
        ephemeral_branch: Some(build_ephemeral_branch(&format!("{}-{}", cfg.node_id, unix_now_secs()))),
    };
    let bytes = serde_json::to_vec(&req_body)
        .map_err(|e| GateError::Serialization(format!("serializacion peer dispatch fallo: {e}")))?;
    let path = "/peer/v1/dispatch";
    let (ts, sig) = sign_peer_request(secret, unix_now_secs(), "POST", path, &bytes);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(PEER_DISPATCH_TIMEOUT_SECS))
        .build()
        .map_err(|e| GateError::DaemonUnreachable(format!("cliente peer dispatch fallo: {e}")))?;
    let resp = client
        .post(format!("{peer_url}{path}"))
        .header("content-type", "application/json")
        .header(PEER_TS_HEADER, ts)
        .header(PEER_SIG_HEADER, sig)
        .body(bytes)
        .send()
        .await
        .map_err(|e| GateError::DaemonUnreachable(format!("error enviando al peer: {e}")))?;
    let status = resp.status();
    let parsed: PeerDispatchResponse = resp
        .json()
        .await
        .map_err(|e| GateError::Serialization(format!("respuesta peer dispatch invalida: {e}")))?;
    if status == StatusCode::TOO_MANY_REQUESTS
        || parsed.error_code.as_deref() == Some("E_PEER_BUSY")
    {
        if target == TargetNode::Auto {
            return Ok(None);
        }
        return Err(GateError::PeerBusy(
            parsed.error.unwrap_or_else(|| "nodo peer ocupado".to_string()),
        ));
    }
    if !parsed.ok {
        return Err(GateError::DaemonUnreachable(
            parsed.error.unwrap_or_else(|| "error en ejecucion peer".to_string()),
        ));
    }
    Ok(Some(parsed.result.unwrap_or(Value::Null)))
}

fn peer_json_response(status: StatusCode, body: &impl Serialize) -> Response {
    let text = serde_json::to_string(body).unwrap_or_else(|_| "{\"ok\":false}".to_string());
    (status, [("content-type", "application/json")], text).into_response()
}

/// Handler Axum `GET /peer/v1/health`: autenticado por HMAC mutuo, expone disponibilidad de slots.
pub async fn handle_peer_health(state: &AppState, headers: &HeaderMap) -> Response {
    let cfg = PeerConfig::from_env();
    let Some(secret) = cfg.secret.as_deref() else {
        return peer_json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &serde_json::json!({"ok": false, "error": "peer mesh no configurado"}),
        );
    };
    if let Err(err) = verify_peer_headers(headers, secret, "GET", "/peer/v1/health", &[], unix_now_secs()) {
        return peer_json_response(
            StatusCode::UNAUTHORIZED,
            &serde_json::json!({"ok": false, "error_code": err.code(), "error": err.to_string()}),
        );
    }
    let available = state.heavy_proc_sem.available_permits();
    let health = PeerHealth {
        ok: true,
        node_id: cfg.node_id,
        os: std::env::consts::OS.to_string(),
        profile: state.profile.as_str().to_string(),
        busy: available == 0,
        available_slots: available,
        git_lan_sync: true,
    };
    peer_json_response(StatusCode::OK, &health)
}

/// Handler Axum `POST /peer/v1/dispatch`: autenticado por HMAC mutuo, aplica `E_PEER_BUSY` (429).
pub async fn handle_peer_dispatch(state: &AppState, headers: &HeaderMap, body: Bytes) -> Response {
    let cfg = PeerConfig::from_env();
    let Some(secret) = cfg.secret.as_deref() else {
        return peer_json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &PeerDispatchResponse {
                ok: false,
                node_id: cfg.node_id,
                result: None,
                error_code: Some("E_POLICY_DENIED".to_string()),
                error: Some("peer mesh no configurado".to_string()),
            },
        );
    };
    if let Err(err) =
        verify_peer_headers(headers, secret, "POST", "/peer/v1/dispatch", &body, unix_now_secs())
    {
        return peer_json_response(
            StatusCode::UNAUTHORIZED,
            &PeerDispatchResponse {
                ok: false,
                node_id: cfg.node_id,
                result: None,
                error_code: Some(err.code().to_string()),
                error: Some(err.to_string()),
            },
        );
    }
    if state.heavy_proc_sem.available_permits() == 0 {
        return peer_json_response(
            StatusCode::TOO_MANY_REQUESTS,
            &PeerDispatchResponse {
                ok: false,
                node_id: cfg.node_id,
                result: None,
                error_code: Some("E_PEER_BUSY".to_string()),
                error: Some("nodo ocupado con trabajo local activo".to_string()),
            },
        );
    }
    let mut req: PeerDispatchRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return peer_json_response(
                StatusCode::BAD_REQUEST,
                &PeerDispatchResponse {
                    ok: false,
                    node_id: cfg.node_id,
                    result: None,
                    error_code: Some("E_INVALID_PARAMS".to_string()),
                    error: Some(format!("payload peer invalido: {e}")),
                },
            );
        }
    };
    if !matches!(req.tool.as_str(), "dispatch_opencode" | "run_local_gate") {
        return peer_json_response(
            StatusCode::FORBIDDEN,
            &PeerDispatchResponse {
                ok: false,
                node_id: cfg.node_id,
                result: None,
                error_code: Some("E_POLICY_DENIED".to_string()),
                error: Some(format!("tool '{}' no delegable via peer", req.tool)),
            },
        );
    }
    if let Value::Object(ref mut map) = req.arguments {
        map.insert("target_node".to_string(), Value::String("local".to_string()));
    }
    let call_res = state
        .handle_request(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": req.tool,
            "params": req.arguments,
        }))
        .await;
    match call_res {
        Ok(Some(resp)) => {
            if let Some(err) = resp.get("error") {
                peer_json_response(
                    StatusCode::BAD_REQUEST,
                    &PeerDispatchResponse {
                        ok: false,
                        node_id: cfg.node_id,
                        result: None,
                        error_code: Some("E_PEER_EXEC".to_string()),
                        error: Some(err.to_string()),
                    },
                )
            } else {
                peer_json_response(
                    StatusCode::OK,
                    &PeerDispatchResponse {
                        ok: true,
                        node_id: cfg.node_id,
                        result: resp.get("result").cloned(),
                        error_code: None,
                        error: None,
                    },
                )
            }
        }
        Ok(None) => peer_json_response(
            StatusCode::OK,
            &PeerDispatchResponse {
                ok: true,
                node_id: cfg.node_id,
                result: Some(Value::Null),
                error_code: None,
                error: None,
            },
        ),
        Err(err) => peer_json_response(
            StatusCode::BAD_REQUEST,
            &PeerDispatchResponse {
                ok: false,
                node_id: cfg.node_id,
                result: None,
                error_code: Some(err.code().to_string()),
                error: Some(err.to_string()),
            },
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn hmac_sign_and_verify_roundtrip_and_skew_rejection() {
        let key_material = "test-peer-key-".repeat(2);
        let body = b"{\"tool\":\"run_local_gate\"}";
        let now = 1_770_000_000i64;
        let (ts, sig) = sign_peer_request(&key_material, now, "POST", "/peer/v1/dispatch", body);
        let mut hdrs = HeaderMap::new();
        if let Ok(v) = HeaderValue::from_str(&ts) {
            hdrs.insert(PEER_TS_HEADER, v);
        }
        if let Ok(v) = HeaderValue::from_str(&sig) {
            hdrs.insert(PEER_SIG_HEADER, v);
        }
        assert!(verify_peer_headers(&hdrs, &key_material, "POST", "/peer/v1/dispatch", body, now + 5).is_ok());
        assert!(verify_peer_headers(&hdrs, &key_material, "POST", "/peer/v1/dispatch", body, now + 60).is_err());
        assert!(verify_peer_headers(&hdrs, &key_material, "POST", "/peer/v1/health", body, now).is_err());
    }

    #[test]
    fn target_node_parse_valid_and_invalid() {
        assert_eq!(TargetNode::parse(None).ok(), Some(TargetNode::Local));
        assert_eq!(TargetNode::parse(Some("local")).ok(), Some(TargetNode::Local));
        assert_eq!(TargetNode::parse(Some("PEER")).ok(), Some(TargetNode::Peer));
        assert_eq!(TargetNode::parse(Some("auto")).ok(), Some(TargetNode::Auto));
        assert!(TargetNode::parse(Some("cloud")).is_err());
    }

    #[test]
    fn ephemeral_branch_name_is_safe_git_ref() {
        let b = build_ephemeral_branch("win_node/../bad;rm");
        assert!(b.starts_with("peer/"));
        assert!(!b.contains(".."));
        assert!(!b.contains(';'));
    }
}
