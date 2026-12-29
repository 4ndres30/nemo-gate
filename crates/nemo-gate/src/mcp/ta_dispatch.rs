#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Puente MCP hacia `ta-silicio` (`127.0.0.1:8787` health) y su sidecar financiero
//! `ta-finance-worker` por socket UDS (`/run/user/1000/ta-fin.sock`, `SO_PEERCRED`).
//! Aplica frontera Layer 3 con token de confirmacion `ctok` obligatorio en `boleta_emitir`.

use super::AppState;
use nemo_core::audit::{AuditInput, AuditLogger};
use nemo_core::error::GateError;
use serde::Deserialize;
use serde_json::{json, Value};
use std::env;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

const DEFAULT_TA_URL: &str = "http://127.0.0.1:8787";
const DEFAULT_TA_FIN_SOCKET: &str = "/run/user/1000/ta-fin.sock";
const IO_TIMEOUT_SECS: u64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaDispatchAction {
    Health,
    CalcularRetencion,
    CalcularBruto,
    ValidarRut,
    CobrosListar,
    CobroCrear,
    BoletaEmitir,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TaDispatchParams {
    pub action: TaDispatchAction,
    #[serde(default)]
    pub bruto: Option<i64>,
    #[serde(default)]
    pub liquido: Option<i64>,
    #[serde(default)]
    pub rut: Option<String>,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub monto: Option<u64>,
    #[serde(default)]
    pub ctok: Option<String>,
}

/// Esquema MCP compacto de `ta_dispatch`.
pub fn ta_dispatch_tool_schema() -> Value {
    json!({
        "name": "ta_dispatch",
        "description": "Puente a ta-silicio (:8787 health) y UDS ta-fin.sock (SO_PEERCRED; boleta_emitir exige ctok).",
        "inputSchema": {
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "health",
                        "calcular_retencion",
                        "calcular_bruto",
                        "validar_rut",
                        "cobros_listar",
                        "cobro_crear",
                        "boleta_emitir"
                    ]
                },
                "bruto": { "type": "integer", "minimum": 1 },
                "liquido": { "type": "integer", "minimum": 1 },
                "rut": { "type": "string" },
                "id": { "type": "string" },
                "monto": { "type": "integer", "minimum": 1 },
                "ctok": { "type": "string", "description": "Token de confirmacion obligatorio para boleta_emitir." }
            },
            "additionalProperties": false
        }
    })
}

fn sanitize_ipc_field(raw: &str) -> Result<String, GateError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(GateError::InvalidParams(
            "campo IPC debe tener longitud 1..=128".into(),
        ));
    }
    Ok(trimmed
        .chars()
        .map(|c| {
            if c.is_whitespace() || c == '\r' || c == '\n' || c == '\0' {
                '_'
            } else {
                c
            }
        })
        .collect())
}

/// Calcula el token `ctok` determinista para autorizar `boleta_emitir`.
pub(crate) fn compute_boleta_ctok(id: &str, monto: u64, rut: &str) -> String {
    let payload = format!("ta:boleta_emitir:{id}:{monto}:{rut}");
    format!("ctok-{:016x}", AppState::fnv1a_64(payload.as_bytes()))
}

fn validate_loopback_url(raw: &str) -> Result<String, GateError> {
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| GateError::PolicyDenied("TA_SILICIO_URL debe usar http:// loopback".into()))?;
    let host_port = rest.split('/').next().unwrap_or("");
    let ok = host_port == "127.0.0.1"
        || host_port.starts_with("127.0.0.1:")
        || host_port == "localhost"
        || host_port.starts_with("localhost:")
        || host_port == "[::1]"
        || host_port.starts_with("[::1]:");
    if !ok {
        return Err(GateError::PolicyDenied(
            "TA_SILICIO_URL restringido estrictamente a loopback".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn resolve_fin_socket() -> PathBuf {
    env::var("TA_FIN_SOCKET")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_TA_FIN_SOCKET))
}

async fn send_fin_uds_line(sock: &Path, line: &str) -> Result<String, GateError> {
    let io_fut = async {
        let mut stream = UnixStream::connect(sock).await.map_err(|e| {
            GateError::GithubApi(format!(
                "[E_DAEMON_UNREACHABLE] ta-fin.sock inaccesible ({}): {e}",
                sock.display()
            ))
        })?;
        stream
            .write_all(line.as_bytes())
            .await
            .map_err(|e| GateError::GithubApi(format!("error escribiendo UDS: {e}")))?;
        stream
            .write_all(b"\n")
            .await
            .map_err(|e| GateError::GithubApi(format!("error newline UDS: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| GateError::GithubApi(format!("error flush UDS: {e}")))?;
        let mut reader = BufReader::new(stream);
        let mut resp = String::new();
        let n = reader
            .read_line(&mut resp)
            .await
            .map_err(|e| GateError::GithubApi(format!("error leyendo UDS: {e}")))?;
        if n == 0 {
            return Err(GateError::GithubApi(
                "[E_DAEMON_UNREACHABLE] ta-fin.sock cerro sin respuesta".into(),
            ));
        }
        Ok(resp.trim().to_string())
    };
    tokio::time::timeout(Duration::from_secs(IO_TIMEOUT_SECS), io_fut)
        .await
        .map_err(|_| GateError::GithubApi("timeout comunicando con ta-fin.sock".into()))?
}

fn audit_ta_op(action: &str, layer: u8, scope: &str, decision: &str) {
    if let Some(logger) = AuditLogger::default_host_logger() {
        let _ = logger.append(AuditInput {
            actor: "mcp".to_string(),
            layer,
            tool: "ta_dispatch".to_string(),
            action: action.to_string(),
            scope: scope.to_string(),
            keys_affected: vec![],
            decision: decision.to_string(),
            deny_reason: None,
            exit_code: Some(if decision == "allow" { 0 } else { 1 }),
            duration_ms: 0,
        });
    }
}

/// Despacha la herramienta MCP `ta_dispatch`.
pub async fn handle_ta_dispatch(params: Value) -> Result<Value, GateError> {
    let p: TaDispatchParams = serde_json::from_value(params)
        .map_err(|e| GateError::InvalidParams(format!("parametros ta_dispatch invalidos: {e}")))?;

    if p.action == TaDispatchAction::Health {
        let raw_url = env::var("TA_SILICIO_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_TA_URL.to_string());
        let base = validate_loopback_url(&raw_url)?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(IO_TIMEOUT_SECS))
            .build()
            .map_err(|e| GateError::GithubApi(format!("cliente HTTP ta_dispatch fallo: {e}")))?;
        let resp = client
            .get(format!("{base}/health"))
            .send()
            .await
            .map_err(|e| {
                GateError::GithubApi(format!("[E_DAEMON_UNREACHABLE] ta-silicio inaccesible: {e}"))
            })?;
        let status = resp.status().as_u16();
        let ok = resp.status().is_success();
        let text = resp.text().await.unwrap_or_default();
        let data: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text }));
        return Ok(json!({
            "action": "health",
            "http_status": status,
            "ok": ok,
            "data": data
        }));
    }

    let (wire, action_name, audit_layer, scope) = match p.action {
        TaDispatchAction::CalcularRetencion => {
            let b = p
                .bruto
                .filter(|&v| v > 0)
                .ok_or_else(|| GateError::InvalidParams("requiere bruto > 0".into()))?;
            (format!("CALCULAR_RETENCION {b}"), "calcular_retencion", 1u8, "tributario".to_string())
        }
        TaDispatchAction::CalcularBruto => {
            let l = p
                .liquido
                .filter(|&v| v > 0)
                .ok_or_else(|| GateError::InvalidParams("requiere liquido > 0".into()))?;
            (format!("CALCULAR_BRUTO {l}"), "calcular_bruto", 1u8, "tributario".to_string())
        }
        TaDispatchAction::ValidarRut => {
            let rut = sanitize_ipc_field(
                p.rut
                    .as_deref()
                    .ok_or_else(|| GateError::InvalidParams("requiere rut".into()))?,
            )?;
            (format!("VALIDAR_RUT {rut}"), "validar_rut", 1u8, "tributario".to_string())
        }
        TaDispatchAction::CobrosListar => {
            let id = match p.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(s) => sanitize_ipc_field(s)?,
                None => "*".to_string(),
            };
            (format!("COBROS_LISTAR {id}"), "cobros_listar", 1u8, id)
        }
        TaDispatchAction::CobroCrear => {
            let id = sanitize_ipc_field(
                p.id.as_deref()
                    .ok_or_else(|| GateError::InvalidParams("cobro_crear requiere id".into()))?,
            )?;
            let monto = p
                .monto
                .filter(|&m| m > 0)
                .ok_or_else(|| GateError::InvalidParams("cobro_crear requiere monto > 0".into()))?;
            let rut = match p.rut.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(r) => sanitize_ipc_field(r)?,
                None => "-".to_string(),
            };
            (format!("COBRO_CREAR {id} {monto} {rut}"), "cobro_crear", 2u8, id)
        }
        TaDispatchAction::BoletaEmitir => {
            let id = sanitize_ipc_field(
                p.id.as_deref()
                    .ok_or_else(|| GateError::InvalidParams("boleta_emitir requiere id".into()))?,
            )?;
            let monto = p
                .monto
                .filter(|&m| m > 0)
                .ok_or_else(|| GateError::InvalidParams("boleta_emitir requiere monto > 0".into()))?;
            let rut = sanitize_ipc_field(
                p.rut
                    .as_deref()
                    .ok_or_else(|| GateError::InvalidParams("boleta_emitir requiere rut".into()))?,
            )?;
            let expected = compute_boleta_ctok(&id, monto, &rut);
            if p.ctok.as_deref() != Some(expected.as_str()) {
                audit_ta_op("boleta_emitir", 3, &id, "ctok_challenge");
                return Ok(json!({
                    "action": "boleta_emitir",
                    "ok": false,
                    "requires_ctok": true,
                    "expected_ctok": expected,
                    "message": "Emision de boleta SII requiere confirmacion explicita reenviando ctok."
                }));
            }
            (format!("BOLETA_EMITIR {id} {monto} {rut}"), "boleta_emitir", 3u8, id)
        }
        TaDispatchAction::Health => unreachable!(),
    };

    let sock = resolve_fin_socket();
    let reply = send_fin_uds_line(&sock, &wire).await?;
    let ok = reply.starts_with("OK ");
    if audit_layer >= 2 {
        audit_ta_op(action_name, audit_layer, &scope, if ok { "allow" } else { "error" });
    }
    Ok(json!({
        "action": action_name,
        "ok": ok,
        "response": reply
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn boleta_emitir_requires_matching_ctok_before_uds() {
        let res = handle_ta_dispatch(json!({
            "action": "boleta_emitir",
            "id": "cita-01",
            "monto": 45000,
            "rut": "12345678-5"
        }))
        .await;
        assert!(res.is_ok());
        if let Ok(v) = res {
            assert_eq!(v.get("requires_ctok").and_then(|x| x.as_bool()), Some(true));
            let expected = compute_boleta_ctok("cita-01", 45000, "12345678-5");
            assert_eq!(
                v.get("expected_ctok").and_then(|x| x.as_str()),
                Some(expected.as_str())
            );
        }
    }

    #[test]
    fn ta_dispatch_loopback_and_schema() {
        assert!(validate_loopback_url("http://127.0.0.1:8787").is_ok());
        assert!(validate_loopback_url("http://10.0.0.1:8787").is_err());
        let s = ta_dispatch_tool_schema();
        assert_eq!(s.get("name").and_then(|v| v.as_str()), Some("ta_dispatch"));
    }
}
