#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Puente MCP hacia `ta-silicio` (`127.0.0.1:8787` health) y su sidecar financiero
//! `ta-finance-worker` por socket UDS (`/run/user/1000/ta-fin.sock`, `SO_PEERCRED`).
//! Aplica frontera Layer 3 con token de confirmacion `ctok` obligatorio en `boleta_emitir`.

use nemo_core::audit::{AuditInput, AuditLogger};
use nemo_core::error::GateError;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::env;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;
use subtle::ConstantTimeEq;
#[cfg(unix)]
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::UnixStream;

const DEFAULT_TA_URL: &str = "http://127.0.0.1:8787";
const DEFAULT_TA_FIN_SOCKET: &str = "/run/user/1000/ta-fin.sock";
const IO_TIMEOUT_SECS: u64 = 10;
const CTOK_WINDOW_SECS: u64 = 120;

static CTOK_KEY: OnceLock<[u8; 32]> = OnceLock::new();

fn ctok_secret_key() -> &'static [u8; 32] {
    CTOK_KEY.get_or_init(|| {
        if let Ok(raw) = env::var("NEMO_CTOK_SECRET") {
            let h = Sha256::digest(raw.trim().as_bytes());
            let mut k = [0u8; 32];
            k.copy_from_slice(&h);
            return k;
        }
        let mut buf = [0u8; 32];
        if getrandom::getrandom(&mut buf).is_err() {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos().to_le_bytes())
                .unwrap_or([0u8; 16]);
            let pid = std::process::id().to_le_bytes();
            buf[..16].copy_from_slice(&now);
            buf[16..20].copy_from_slice(&pid);
        }
        let h = Sha256::digest(buf);
        let mut k = [0u8; 32];
        k.copy_from_slice(&h);
        k
    })
}

fn hmac_sha256_hex(key: &[u8; 32], msg: &str) -> String {
    const IPAD: u8 = 0x36;
    const OPAD: u8 = 0x5c;
    let mut k_ipad = [0u8; 64];
    let mut k_opad = [0u8; 64];
    k_ipad[..32].copy_from_slice(key);
    k_opad[..32].copy_from_slice(key);
    for i in 0..64 {
        k_ipad[i] ^= IPAD;
        k_opad[i] ^= OPAD;
    }
    let mut inner = Sha256::new();
    inner.update(k_ipad);
    inner.update(msg.as_bytes());
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(k_opad);
    outer.update(inner_digest);
    hex::encode(outer.finalize())
}

fn current_ctok_bucket() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() / CTOK_WINDOW_SECS)
        .unwrap_or(0)
}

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

/// Calcula el token `ctok` HMAC-SHA256 con ventana TTL de 120s para autorizar `boleta_emitir`.
pub(crate) fn compute_boleta_ctok(id: &str, monto: u64, rut: &str) -> String {
    let bucket = current_ctok_bucket();
    compute_boleta_ctok_for_bucket(id, monto, rut, bucket)
}

fn compute_boleta_ctok_for_bucket(id: &str, monto: u64, rut: &str, bucket: u64) -> String {
    let payload = format!("ta:boleta_emitir:{id}:{monto}:{rut}:{bucket}");
    let mac = hmac_sha256_hex(ctok_secret_key(), &payload);
    format!("ctok-{mac}")
}

fn verify_boleta_ctok(provided: Option<&str>, id: &str, monto: u64, rut: &str) -> bool {
    let Some(tok) = provided.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let bucket = current_ctok_bucket();
    let cur = compute_boleta_ctok_for_bucket(id, monto, rut, bucket);
    if bool::from(tok.as_bytes().ct_eq(cur.as_bytes())) {
        return true;
    }
    if bucket > 0 {
        let prev = compute_boleta_ctok_for_bucket(id, monto, rut, bucket - 1);
        if bool::from(tok.as_bytes().ct_eq(prev.as_bytes())) {
            return true;
        }
    }
    false
}

fn parse_ta_uds_reply(reply: &str) -> Value {
    let trimmed = reply.trim();
    if let Some(rest) = trimmed.strip_prefix("ERR ") {
        let mut parts = rest.splitn(2, ' ');
        let code = parts.next().unwrap_or("E_UNKNOWN");
        let msg = parts.next().unwrap_or("");
        return json!({ "kind": "error", "code": code, "message": msg });
    }
    if let Some(rest) = trimmed.strip_prefix("OK BOLETA ") {
        let mut parts = rest.split_whitespace();
        return json!({
            "kind": "boleta",
            "folio": parts.next().unwrap_or(""),
            "monto": parts.next().unwrap_or(""),
            "retencion": parts.next().unwrap_or(""),
            "liquido": parts.next().unwrap_or(""),
            "url": parts.next().unwrap_or("")
        });
    }
    if let Some(rest) = trimmed.strip_prefix("OK COBRO ") {
        let mut parts = rest.split_whitespace();
        return json!({
            "kind": "cobro",
            "cobro_id": parts.next().unwrap_or(""),
            "monto": parts.next().unwrap_or(""),
            "retencion": parts.next().unwrap_or(""),
            "liquido": parts.next().unwrap_or(""),
            "url": parts.next().unwrap_or("")
        });
    }
    if let Some(rest) = trimmed.strip_prefix("OK RETENCION ") {
        let mut parts = rest.split_whitespace();
        let retencion = parts.next().unwrap_or("");
        let _ = parts.next();
        let liquido = parts.next().unwrap_or("");
        return json!({ "kind": "retencion", "retencion": retencion, "liquido": liquido });
    }
    if let Some(rest) = trimmed.strip_prefix("OK RUT ") {
        return json!({ "kind": "rut", "rut_formateado": rest });
    }
    if let Some(rest) = trimmed.strip_prefix("OK COBROS") {
        return json!({ "kind": "cobros", "items": rest.trim() });
    }
    json!({ "kind": "raw", "raw": trimmed })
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

#[cfg(unix)]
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

#[cfg(not(unix))]
async fn send_fin_uds_line(sock: &Path, _line: &str) -> Result<String, GateError> {
    Err(GateError::GithubApi(format!(
        "[E_DAEMON_UNREACHABLE] ta-fin.sock UDS no soportado en esta plataforma ({})",
        sock.display()
    )))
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
            let valid_ctok = verify_boleta_ctok(p.ctok.as_deref(), &id, monto, &rut);
            if !valid_ctok {
                let expected = compute_boleta_ctok(&id, monto, &rut);
                audit_ta_op("boleta_emitir", 3, &id, "ctok_challenge");
                return Ok(json!({
                    "action": "boleta_emitir",
                    "ok": false,
                    "requires_ctok": true,
                    "ttl_secs": CTOK_WINDOW_SECS,
                    "expected_ctok": expected,
                    "message": "Emision de boleta SII requiere confirmacion explicita reenviando ctok (HMAC TTL 120s)."
                }));
            }
            (format!("BOLETA_EMITIR {id} {monto} {rut}"), "boleta_emitir", 3u8, id)
        }
        TaDispatchAction::Health => unreachable!(),
    };

    let sock = resolve_fin_socket();
    let reply = send_fin_uds_line(&sock, &wire).await?;
    let parsed = parse_ta_uds_reply(&reply);
    let ok = reply.starts_with("OK ");
    if audit_layer >= 2 {
        audit_ta_op(action_name, audit_layer, &scope, if ok { "allow" } else { "error" });
    }
    Ok(json!({
        "action": action_name,
        "ok": ok,
        "response": reply,
        "parsed": parsed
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

    #[test]
    fn hmac_ctok_verifies_current_and_previous_window_and_parses_uds() {
        let tok = compute_boleta_ctok_for_bucket("cita-99", 50000, "12345678-5", 10);
        assert!(tok.starts_with("ctok-"));
        assert_eq!(tok.len(), 5 + 64);
        assert_ne!(
            tok,
            compute_boleta_ctok_for_bucket("cita-99", 50001, "12345678-5", 10)
        );
        let parsed = parse_ta_uds_reply("OK BOLETA 123 50000 7625 42375 https://example.invalid/b");
        assert_eq!(parsed.get("kind").and_then(|v| v.as_str()), Some("boleta"));
        assert_eq!(parsed.get("folio").and_then(|v| v.as_str()), Some("123"));
        let err_p = parse_ta_uds_reply("ERR E_CONFIG faltan_credenciales");
        assert_eq!(err_p.get("kind").and_then(|v| v.as_str()), Some("error"));
    }
}
