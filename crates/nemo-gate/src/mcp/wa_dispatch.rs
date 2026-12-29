#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Puente MCP hacia el daemon local `wa-silicio` (127.0.0.1:8789) para mensajería
//! WhatsApp Business: lectura de chats/historial, envío inmediato (texto 24h o plantilla
//! aprobada) y programación/listado/cancelación de envíos diferidos.

use nemo_core::error::GateError;
use nemo_core::redact::redact_json_value;
use serde::Deserialize;
use serde_json::{json, Value};
use std::env;
use std::time::Duration;

const DEFAULT_WA_SILICIO_URL: &str = "http://127.0.0.1:8789";
const HTTP_TIMEOUT_SECS: u64 = 15;

/// Acciones soportadas por la herramienta MCP `wa_dispatch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaDispatchAction {
    Health,
    ListChats,
    GetHistory,
    SearchMessages,
    SendText,
    SendTemplate,
    ScheduleMessage,
    ListScheduled,
    CancelScheduled,
}

/// Parámetros de la herramienta MCP `wa_dispatch`.
#[derive(Debug, Clone, Deserialize)]
pub struct WaDispatchParams {
    pub action: WaDispatchAction,
    #[serde(default)]
    pub peer: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub reply_to_wamid: Option<String>,
    #[serde(default)]
    pub template_name: Option<String>,
    #[serde(default)]
    pub lang: Option<String>,
    #[serde(default)]
    pub body_params: Option<Vec<String>>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub send_at_ms: Option<u64>,
    #[serde(default)]
    pub send_at_iso: Option<String>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub job_id: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
}

/// Esquema JSON-RPC MCP de la herramienta `wa_dispatch`.
pub fn wa_dispatch_tool_schema() -> Value {
    json!({
        "name": "wa_dispatch",
        "description": "Mensajería WhatsApp Business vía wa-silicio: lectura de chats/historial, envío inmediato de texto (ventana 24h) o plantilla aprobada, y programación/listado/cancelación de envíos diferidos",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "list_chats",
                        "get_history",
                        "search_messages",
                        "send_text",
                        "send_template",
                        "schedule_message",
                        "list_scheduled",
                        "cancel_scheduled"
                    ],
                    "description": "Operación a ejecutar en wa-silicio."
                },
                "peer": {
                    "type": "string",
                    "description": "Número del paciente en formato E.164 (ej. '56912345678' o '+56912345678')."
                },
                "text": {
                    "type": "string",
                    "description": "Cuerpo del mensaje de texto (para send_text o schedule_message tipo text)."
                },
                "reply_to_wamid": {
                    "type": "string",
                    "description": "WAMID opcional del mensaje al que se responde."
                },
                "template_name": {
                    "type": "string",
                    "description": "Nombre de la plantilla aprobada en Meta (para send_template o schedule_message tipo template)."
                },
                "lang": {
                    "type": "string",
                    "description": "Código de idioma de la plantilla (por defecto 'es')."
                },
                "body_params": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Parámetros de texto opcionales para el cuerpo de la plantilla."
                },
                "kind": {
                    "type": "string",
                    "enum": ["text", "template"],
                    "description": "Tipo de mensaje programado en schedule_message (por defecto 'text')."
                },
                "send_at_ms": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Timestamp Unix en milisegundos para schedule_message."
                },
                "send_at_iso": {
                    "type": "string",
                    "description": "Fecha/hora ISO-8601/RFC-3339 con zona horaria para schedule_message (ej. '2026-12-24T18:00:00-03:00')."
                },
                "idempotency_key": {
                    "type": "string",
                    "description": "Clave opcional de idempotencia para evitar envíos duplicados."
                },
                "job_id": {
                    "type": "string",
                    "description": "ID del envío programado a cancelar (para cancel_scheduled)."
                },
                "status": {
                    "type": "string",
                    "enum": ["pending", "sending", "sent", "failed", "cancelled"],
                    "description": "Filtro opcional de estado para list_scheduled."
                },
                "query": {
                    "type": "string",
                    "description": "Texto a buscar para search_messages."
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 200,
                    "description": "Cantidad máxima de registros a devolver."
                }
            },
            "required": ["action"],
            "additionalProperties": false
        }
    })
}

fn validate_loopback_base_url(raw: &str) -> Result<String, GateError> {
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| GateError::PolicyDenied("WA_SILICIO_URL debe usar http:// en loopback".to_string()))?;
    let host_port = rest.split('/').next().unwrap_or("");
    let is_loopback = host_port == "127.0.0.1"
        || host_port.starts_with("127.0.0.1:")
        || host_port == "localhost"
        || host_port.starts_with("localhost:")
        || host_port == "[::1]"
        || host_port.starts_with("[::1]:");
    if !is_loopback {
        return Err(GateError::PolicyDenied(
            "WA_SILICIO_URL restringido estrictamente a loopback (127.0.0.1/localhost/[::1])"
                .to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn resolve_base_url() -> Result<String, GateError> {
    let raw = env::var("WA_SILICIO_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_WA_SILICIO_URL.to_string());
    validate_loopback_base_url(&raw)
}

fn normalize_peer(raw: Option<&str>) -> Result<String, GateError> {
    let s = raw
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| GateError::InvalidParams("falta parametro requerido: peer".to_string()))?;
    let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() < 8 || digits.len() > 15 {
        return Err(GateError::InvalidParams(
            "peer invalido: debe contener entre 8 y 15 digitos E.164".to_string(),
        ));
    }
    Ok(digits)
}

fn require_non_empty<'a>(val: Option<&'a str>, field: &str) -> Result<&'a str, GateError> {
    val.map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| GateError::InvalidParams(format!("falta parametro requerido: {field}")))
}

fn build_http_client() -> Result<reqwest::Client, GateError> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
        .build()
        .map_err(|e| GateError::GithubApi(format!("no se pudo crear cliente HTTP local: {e}")))
}

async fn parse_daemon_response(resp: reqwest::Response) -> Result<Value, GateError> {
    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| GateError::GithubApi(format!("error leyendo respuesta de wa-silicio: {e}")))?;
    let parsed: Value = serde_json::from_str(&body).unwrap_or_else(|_| {
        json!({
            "ok": status.is_success(),
            "http_status": status.as_u16(),
            "raw": body,
        })
    });
    if !status.is_success() {
        let err_msg = parsed
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("wa_silicio_error");
        return Err(GateError::GithubApi(format!(
            "wa-silicio HTTP {}: {}",
            status.as_u16(),
            err_msg
        )));
    }
    Ok(parsed)
}

/// Despachador principal de `wa_dispatch`.
pub async fn handle_wa_dispatch(params: Value) -> Result<Value, GateError> {
    let req: WaDispatchParams = serde_json::from_value(params)
        .map_err(|e| GateError::InvalidParams(format!("parametros wa_dispatch invalidos: {e}")))?;
    let base = resolve_base_url()?;
    let client = build_http_client()?;

    match req.action {
        WaDispatchAction::Health => {
            let resp = client
                .get(format!("{base}/health"))
                .send()
                .await
                .map_err(|e| GateError::DaemonUnreachable(format!("wa-silicio inaccesible: {e}")))?;
            let mut parsed = parse_daemon_response(resp).await?;
            redact_json_value(&mut parsed);
            Ok(parsed)
        }
        WaDispatchAction::ListChats => {
            let limit = req.limit.unwrap_or(20).clamp(1, 100);
            let resp = client
                .post(format!("{base}/api/v2/rpc"))
                .json(&json!({
                    "op": "wa.list_chats",
                    "params": { "limit": limit }
                }))
                .send()
                .await
                .map_err(|e| GateError::GithubApi(format!("wa-silicio inaccesible: {e}")))?;
            parse_daemon_response(resp).await
        }
        WaDispatchAction::GetHistory => {
            let peer = normalize_peer(req.peer.as_deref())?;
            let limit = req.limit.unwrap_or(20).clamp(1, 100);
            let resp = client
                .post(format!("{base}/api/v2/rpc"))
                .json(&json!({
                    "op": "wa.get_history",
                    "params": { "peer": peer, "limit": limit }
                }))
                .send()
                .await
                .map_err(|e| GateError::GithubApi(format!("wa-silicio inaccesible: {e}")))?;
            parse_daemon_response(resp).await
        }
        WaDispatchAction::SearchMessages => {
            let query = require_non_empty(req.query.as_deref(), "query")?;
            let limit = req.limit.unwrap_or(20).clamp(1, 100);
            let mut rpc_params = json!({ "query": query, "limit": limit });
            if let Some(p) = req.peer.as_deref().filter(|s| !s.trim().is_empty()) {
                rpc_params["peer"] = json!(normalize_peer(Some(p))?);
            }
            let resp = client
                .post(format!("{base}/api/v2/rpc"))
                .json(&json!({
                    "op": "wa.search_messages",
                    "params": rpc_params
                }))
                .send()
                .await
                .map_err(|e| GateError::GithubApi(format!("wa-silicio inaccesible: {e}")))?;
            parse_daemon_response(resp).await
        }
        WaDispatchAction::SendText => {
            let peer = normalize_peer(req.peer.as_deref())?;
            let text = require_non_empty(req.text.as_deref(), "text")?;
            let mut payload = json!({ "peer": peer, "text": text });
            if let Some(reply) = req
                .reply_to_wamid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                payload["reply_to_wamid"] = json!(reply);
            }
            let resp = client
                .post(format!("{base}/api/v2/tx"))
                .json(&payload)
                .send()
                .await
                .map_err(|e| GateError::GithubApi(format!("wa-silicio inaccesible: {e}")))?;
            parse_daemon_response(resp).await
        }
        WaDispatchAction::SendTemplate => {
            let peer = normalize_peer(req.peer.as_deref())?;
            let tpl = require_non_empty(req.template_name.as_deref(), "template_name")?;
            let lang = req
                .lang
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("es");
            let body_params = req.body_params.unwrap_or_default();
            let resp = client
                .post(format!("{base}/api/v2/template"))
                .json(&json!({
                    "peer": peer,
                    "template_name": tpl,
                    "lang": lang,
                    "body_params": body_params,
                }))
                .send()
                .await
                .map_err(|e| GateError::GithubApi(format!("wa-silicio inaccesible: {e}")))?;
            parse_daemon_response(resp).await
        }
        WaDispatchAction::ScheduleMessage => {
            let peer = normalize_peer(req.peer.as_deref())?;
            if req.send_at_ms.is_none()
                && req
                    .send_at_iso
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_none()
            {
                return Err(GateError::InvalidParams(
                    "falta send_at_ms o send_at_iso para schedule_message".to_string(),
                ));
            }
            let kind = req
                .kind
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("text");
            let mut payload = json!({ "peer": peer, "kind": kind });
            match kind {
                "text" => {
                    let text = require_non_empty(req.text.as_deref(), "text")?;
                    payload["text"] = json!(text);
                    if let Some(reply) = req
                        .reply_to_wamid
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        payload["reply_to_wamid"] = json!(reply);
                    }
                }
                "template" => {
                    let tpl = require_non_empty(req.template_name.as_deref(), "template_name")?;
                    let lang = req
                        .lang
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("es");
                    payload["template_name"] = json!(tpl);
                    payload["lang"] = json!(lang);
                    payload["body_params"] = json!(req.body_params.unwrap_or_default());
                }
                _ => {
                    return Err(GateError::InvalidParams(
                        "kind invalido: usar 'text' o 'template'".to_string(),
                    ));
                }
            }
            if let Some(ms) = req.send_at_ms {
                payload["send_at_ms"] = json!(ms);
            }
            if let Some(iso) = req
                .send_at_iso
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                payload["send_at_iso"] = json!(iso);
            }
            if let Some(key) = req
                .idempotency_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                payload["idempotency_key"] = json!(key);
            }
            let resp = client
                .post(format!("{base}/api/v2/schedule"))
                .json(&payload)
                .send()
                .await
                .map_err(|e| GateError::GithubApi(format!("wa-silicio inaccesible: {e}")))?;
            parse_daemon_response(resp).await
        }
        WaDispatchAction::ListScheduled => {
            let mut query_pairs: Vec<(&str, String)> = Vec::new();
            if let Some(st) = req
                .status
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                query_pairs.push(("status", st.to_string()));
            }
            if let Some(p) = req
                .peer
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                query_pairs.push(("peer", normalize_peer(Some(p))?));
            }
            if let Some(limit) = req.limit {
                query_pairs.push(("limit", limit.clamp(1, 200).to_string()));
            }
            let resp = client
                .get(format!("{base}/api/v2/schedule"))
                .query(&query_pairs)
                .send()
                .await
                .map_err(|e| GateError::GithubApi(format!("wa-silicio inaccesible: {e}")))?;
            parse_daemon_response(resp).await
        }
        WaDispatchAction::CancelScheduled => {
            let job_id = require_non_empty(req.job_id.as_deref(), "job_id")?;
            let resp = client
                .post(format!("{base}/api/v2/schedule/cancel"))
                .json(&json!({ "id": job_id }))
                .send()
                .await
                .map_err(|e| GateError::GithubApi(format!("wa-silicio inaccesible: {e}")))?;
            parse_daemon_response(resp).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_exposes_wa_dispatch_actions() {
        let schema = wa_dispatch_tool_schema();
        assert_eq!(schema["name"], "wa_dispatch");
        let actions = schema["inputSchema"]["properties"]["action"]["enum"]
            .as_array()
            .map(Vec::len)
            .unwrap_or(0);
        assert_eq!(actions, 8);
    }

    #[test]
    fn loopback_guard_rejects_non_local_hosts() {
        assert!(validate_loopback_base_url("http://127.0.0.1:8789").is_ok());
        assert!(validate_loopback_base_url("http://localhost:8789/").is_ok());
        assert!(validate_loopback_base_url("http://[::1]:8789").is_ok());
        assert!(validate_loopback_base_url("https://example.com").is_err());
        assert!(validate_loopback_base_url("http://192.168.1.10:8789").is_err());
    }

    #[tokio::test]
    async fn validates_required_params_before_network() {
        let r1 = handle_wa_dispatch(json!({ "action": "send_text", "peer": "56912345678" })).await;
        assert!(matches!(r1, Err(GateError::InvalidParams(_))));

        let r2 = handle_wa_dispatch(json!({ "action": "send_template", "peer": "56912345678" })).await;
        assert!(matches!(r2, Err(GateError::InvalidParams(_))));

        let r3 = handle_wa_dispatch(json!({
            "action": "schedule_message",
            "peer": "56912345678",
            "text": "Hola"
        }))
        .await;
        assert!(matches!(r3, Err(GateError::InvalidParams(_))));

        let r4 = handle_wa_dispatch(json!({ "action": "cancel_scheduled" })).await;
        assert!(matches!(r4, Err(GateError::InvalidParams(_))));
    }
}
