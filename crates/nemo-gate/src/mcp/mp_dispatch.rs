#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Puente MCP loopback hacia `mp-silicio` (`127.0.0.1:8791`) para salud,
//! configuracion de pagos, estado por peer, generacion de links Mercado Pago,
//! verificacion de transferencias y stock Live.

use nemo_core::audit::{AuditInput, AuditLogger};
use nemo_core::error::GateError;
use nemo_core::redact::redact_json_value;
use serde::Deserialize;
use serde_json::{json, Value};
use std::env;

const DEFAULT_MP_SILICIO_URL: &str = "http://127.0.0.1:8791";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MpDispatchAction {
    Health,
    PaymentsConfig,
    PaymentsStatus,
    CreateLink,
    VerifyTransfer,
    LiveStock,
    LiveStockSet,
    LiveLink,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MpDispatchParams {
    pub action: MpDispatchAction,
    #[serde(default)]
    pub peer_e164: Option<String>,
    #[serde(default)]
    pub service_title: Option<String>,
    #[serde(default)]
    pub amount_clp: Option<u64>,
    #[serde(default)]
    pub window_hours: Option<u64>,
    #[serde(default)]
    pub claim: Option<bool>,
    #[serde(default)]
    pub payment_id: Option<String>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub total: Option<u32>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

/// Esquema MCP compacto de `mp_dispatch`.
pub fn mp_dispatch_tool_schema() -> Value {
    json!({
        "name": "mp_dispatch",
        "description": "Puente loopback a mp-silicio (:8791): health, config, status, link, transfer, live_stock/set/link.",
        "inputSchema": {
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "health",
                        "payments_config",
                        "payments_status",
                        "create_link",
                        "verify_transfer",
                        "live_stock",
                        "live_stock_set",
                        "live_link"
                    ]
                },
                "peer_e164": { "type": "string" },
                "service_title": { "type": "string" },
                "amount_clp": { "type": "integer", "minimum": 1, "maximum": 10000000 },
                "window_hours": { "type": "integer", "minimum": 1, "maximum": 72 },
                "claim": { "type": "boolean" },
                "payment_id": { "type": "string" },
                "idempotency_key": { "type": "string" },
                "total": { "type": "integer", "minimum": 0, "maximum": 10000 },
                "ttl_secs": { "type": "integer", "minimum": 60, "maximum": 86400 }
            },
            "additionalProperties": false
        }
    })
}

pub(crate) fn validate_loopback_url(raw: &str) -> Result<String, GateError> {
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| GateError::PolicyDenied("MP_SILICIO_URL debe usar http:// loopback".into()))?;
    let host_port = rest.split('/').next().unwrap_or("");
    let ok = host_port == "127.0.0.1"
        || host_port.starts_with("127.0.0.1:")
        || host_port == "localhost"
        || host_port.starts_with("localhost:")
        || host_port == "[::1]"
        || host_port.starts_with("[::1]:");
    if !ok {
        return Err(GateError::PolicyDenied(
            "MP_SILICIO_URL restringido estrictamente a loopback".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn resolve_base_url() -> Result<String, GateError> {
    let raw = env::var("MP_SILICIO_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_MP_SILICIO_URL.to_string());
    validate_loopback_url(&raw)
}

fn audit_mp_op(action: &str, scope: &str, ok: bool) {
    if let Some(logger) = AuditLogger::shared_host_logger() {
        let _ = logger.append(AuditInput {
            actor: "mcp".to_string(),
            layer: 2,
            tool: "mp_dispatch".to_string(),
            action: action.to_string(),
            scope: scope.to_string(),
            keys_affected: vec![],
            decision: if ok { "allow" } else { "error" }.to_string(),
            deny_reason: None,
            exit_code: Some(if ok { 0 } else { 1 }),
            duration_ms: 0,
        });
    }
}

/// Despacha la herramienta MCP `mp_dispatch`.
pub async fn handle_mp_dispatch(params: Value) -> Result<Value, GateError> {
    let p: MpDispatchParams = serde_json::from_value(params)
        .map_err(|e| GateError::InvalidParams(format!("parametros mp_dispatch invalidos: {e}")))?;
    let base = resolve_base_url()?;
    let client = crate::mcp::shared_http_client()?;

    let (req, action_name, is_mutating) = match p.action {
        MpDispatchAction::Health => (client.get(format!("{base}/health")), "health", false),
        MpDispatchAction::PaymentsConfig => (
            client.get(format!("{base}/api/v1/payments/config")),
            "payments_config",
            false,
        ),
        MpDispatchAction::PaymentsStatus => {
            let mut url = format!("{base}/api/v1/payments/status");
            if let Some(peer) = p.peer_e164.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                url.push_str(&format!("?peer={peer}"));
            }
            (client.get(url), "payments_status", false)
        }
        MpDispatchAction::LiveStock => (
            client.get(format!("{base}/api/v1/live/stock")),
            "live_stock",
            false,
        ),
        MpDispatchAction::LiveStockSet => {
            let total = p.total.ok_or_else(|| {
                GateError::InvalidParams("live_stock_set requiere total".into())
            })?;
            let rb = client
                .post(format!("{base}/api/v1/live/stock"))
                .json(&json!({ "total": total }));
            (rb, "live_stock_set", true)
        }
        MpDispatchAction::LiveLink => {
            let peer = p
                .peer_e164
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| GateError::InvalidParams("live_link requiere peer_e164".into()))?;
            let amount = p.amount_clp.unwrap_or(3000);
            if amount == 0 || amount > 10_000_000 {
                return Err(GateError::InvalidParams(
                    "live_link requiere amount_clp en 1..=10000000".into(),
                ));
            }
            let ttl = p.ttl_secs.unwrap_or(3600).clamp(60, 86400);
            let mut rb = client.post(format!("{base}/api/v1/live/link")).json(&json!({
                "peer_e164": peer,
                "amount_clp": amount,
                "ttl_secs": ttl
            }));
            if let Some(idem) = p.idempotency_key.as_deref().filter(|s| !s.trim().is_empty()) {
                rb = rb.header("X-Idempotency-Key", idem.trim());
            }
            (rb, "live_link", true)
        }
        MpDispatchAction::CreateLink => {
            let peer = p
                .peer_e164
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| GateError::InvalidParams("create_link requiere peer_e164".into()))?;
            let amount = p
                .amount_clp
                .filter(|&a| a > 0 && a <= 10_000_000)
                .ok_or_else(|| {
                    GateError::InvalidParams("create_link requiere amount_clp en 1..=10000000".into())
                })?;
            let title = p
                .service_title
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Sesion Terapeutas Australes");
            let mut rb = client
                .post(format!("{base}/api/v1/payments/link"))
                .json(&json!({
                    "peer_e164": peer,
                    "service_title": title,
                    "amount_clp": amount
                }));
            if let Some(idem) = p.idempotency_key.as_deref().filter(|s| !s.trim().is_empty()) {
                rb = rb.header("X-Idempotency-Key", idem.trim());
            }
            (rb, "create_link", true)
        }
        MpDispatchAction::VerifyTransfer => {
            let amount = p
                .amount_clp
                .filter(|&a| a > 0 && a <= 10_000_000)
                .ok_or_else(|| {
                    GateError::InvalidParams(
                        "verify_transfer requiere amount_clp en 1..=10000000".into(),
                    )
                })?;
            let body = json!({
                "amount_clp": amount,
                "peer_e164": p.peer_e164.as_deref().unwrap_or(""),
                "window_hours": p.window_hours.unwrap_or(24).clamp(1, 72),
                "claim": p.claim.unwrap_or(true),
                "payment_id": p.payment_id
            });
            (
                client
                    .post(format!("{base}/api/v1/payments/verify_transfer"))
                    .json(&body),
                "verify_transfer",
                true,
            )
        }
    };

    let resp = req.send().await.map_err(|e| {
        GateError::DaemonUnreachable(format!("mp-silicio inaccesible: {e}"))
    })?;
    let status = resp.status().as_u16();
    let ok = resp.status().is_success();
    let text = resp
        .text()
        .await
        .map_err(|e| GateError::DaemonUnreachable(format!("lectura respuesta mp-silicio fallo: {e}")))?;
    let mut payload: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text }));
    redact_json_value(&mut payload);
    if is_mutating {
        audit_mp_op(action_name, p.peer_e164.as_deref().unwrap_or("mp"), ok);
    }
    Ok(json!({
        "action": action_name,
        "http_status": status,
        "ok": ok,
        "data": payload
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mp_dispatch_loopback_guard_blocks_remote_hosts() {
        assert!(validate_loopback_url("http://127.0.0.1:8791").is_ok());
        assert!(validate_loopback_url("http://localhost:8791/").is_ok());
        assert!(validate_loopback_url("https://127.0.0.1:8791").is_err());
        assert!(validate_loopback_url("http://192.168.1.10:8791").is_err());
    }

    #[test]
    fn mp_dispatch_schema_is_valid() {
        let s = mp_dispatch_tool_schema();
        assert_eq!(s.get("name").and_then(|v| v.as_str()), Some("mp_dispatch"));
        let actions = s["inputSchema"]["properties"]["action"]["enum"]
            .as_array()
            .map(Vec::len);
        assert_eq!(actions, Some(8));
    }
}
