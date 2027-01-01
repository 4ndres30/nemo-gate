#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Transporte MCP Streamable HTTP sobre axum con soporte OAuth 2.1.
//! Endpoints: GET /health, GET/HEAD/POST/DELETE /mcp, POST /, OPTIONS para CORS,
//! y endpoints OAuth 2.1 delegados a `http_oauth.rs`.
//! Cero `unsafe`: apagado limpio con `tokio::signal`, redaccion de stderr y
//! `/mcp/{token}` legado desactivado por defecto.

#[path = "http_oauth.rs"]
mod http_oauth;
#[path = "oauth.rs"]
mod oauth;

use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::{header, HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use dashmap::DashMap;
use http_oauth::{
    base_url_from_headers, oauth_auth_server_handler, oauth_authorize_get, oauth_authorize_post,
    oauth_openid_handler, oauth_register_handler, oauth_token_handler, oauth_well_known_handler,
};
use nemo_core::error::GateError;
use nemo_core::redact::redact_text;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;

use crate::mcp::{to_value, AppState, JsonRpcError, JsonRpcResponse};

const MAX_HTTP_BODY_BYTES: usize = 8 * 1024 * 1024;
const SESSION_TTL_SECS: u64 = 86_400;
const MAX_SESSIONS: usize = 1024;
static SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

#[allow(dead_code)]
pub const MCP_SESSION_ID: &str = "nemo-gate-session-1";

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
    eprintln!("nemo-gate HTTP recibio senal de apagado; drenando conexiones...");
}

fn legacy_path_token_enabled() -> bool {
    std::env::var("NEMO_ALLOW_LEGACY_PATH_TOKEN")
        .ok()
        .is_some_and(|v| v.trim() == "1")
}

fn next_session_id() -> String {
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("nemo-gate-s-{ts_ms}-{seq}")
}

/// Estado compartido del servidor: configuracion y tabla de sesiones activas.
pub(super) struct HttpState {
    config: HttpConfig,
    sessions: DashMap<String, Instant>,
}

impl HttpState {
    /// Refresca (o registra) una sesion. Cuando se alcanza el maximo de
    /// sesiones, purga primero las expiradas para no crecer sin limite.
    fn touch_session(&self, sid: &str) {
        if self.sessions.len() >= MAX_SESSIONS {
            self.sessions
                .retain(|_, instant| instant.elapsed().as_secs() <= SESSION_TTL_SECS);
        }
        self.sessions.insert(sid.to_string(), Instant::now());
    }
}

/// Cabeceras CORS aplicables a todas las respuestas HTTP.
fn cors_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        header::HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        header::HeaderValue::from_static(
            "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version",
        ),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        header::HeaderValue::from_static("POST, GET, OPTIONS, DELETE"),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        header::HeaderValue::from_static("Mcp-Session-Id"),
    );
    headers
}

/// Configuracion del servidor HTTP Streamable MCP.
pub struct HttpConfig {
    pub addr: SocketAddr,
    pub token: String,
    pub state: Arc<AppState>,
}

#[derive(Serialize)]
struct HealthBody {
    ok: bool,
}

/// Ejecuta el servidor HTTP Streamable MCP.
pub async fn run(config: HttpConfig) -> Result<(), GateError> {
    let addr = config.addr;
    if legacy_path_token_enabled() {
        eprintln!("[http][WARN] NEMO_ALLOW_LEGACY_PATH_TOKEN=1 habilitado; migrar a Authorization: Bearer");
    }
    let http_state = Arc::new(HttpState {
        config,
        sessions: DashMap::new(),
    });
    let app = Router::new()
        .route("/health", get(health_handler))
        .route(
            "/mcp",
            get(mcp_get_handler)
                .head(mcp_get_handler)
                .post(mcp_handler)
                .delete(mcp_delete_handler)
                .options(options_handler),
        )
        .route("/mcp/{token}", post(mcp_handler_path).options(options_handler))
        .route(
            "/mcp/s/{slot}",
            get(mcp_get_handler)
                .head(mcp_get_handler)
                .post(mcp_handler)
                .delete(mcp_delete_handler)
                .options(options_handler),
        )
        .route("/", post(mcp_handler).options(options_handler))
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth_well_known_handler),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(oauth_well_known_handler),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp/s/{slot}",
            get(oauth_well_known_handler),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth_auth_server_handler),
        )
        .route(
            "/.well-known/openid-configuration",
            get(oauth_openid_handler),
        )
        .route("/oauth/register", post(oauth_register_handler))
        .route(
            "/oauth/authorize",
            get(oauth_authorize_get).post(oauth_authorize_post),
        )
        .route("/oauth/token", post(oauth_token_handler))
        .route("/peer/v1/health", get(peer_health_handler))
        .route("/peer/v1/dispatch", post(peer_dispatch_handler))
        .route("/peer/v1/env-sync", post(peer_env_sync_handler))
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .with_state(http_state);

    let listener = TcpListener::bind(addr).await.map_err(|error| {
        GateError::GitExec(format!("no se pudo enlazar HTTP en {addr}: {error}"))
    })?;

    let bind_addr = listener.local_addr().map_err(|error| {
        GateError::GitExec(format!("no se obtuvo direccion local: {error}"))
    })?;
    eprintln!("nemo-gate HTTP escuchando en {bind_addr}");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|error| GateError::GitExec(format!("servidor HTTP fallo: {error}")))
}

async fn options_handler() -> Response {
    cors_headers().into_response()
}

async fn health_handler() -> Response {
    let body = serde_json::to_string(&HealthBody { ok: true })
        .unwrap_or_else(|_| "{\"ok\":true}".to_string());
    body.into_response()
}

async fn peer_health_handler(
    State(http_state): State<Arc<HttpState>>,
    headers: HeaderMap,
) -> Response {
    crate::peer::handle_peer_health(&http_state.config.state, &headers).await
}

async fn peer_dispatch_handler(
    State(http_state): State<Arc<HttpState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    crate::peer::handle_peer_dispatch(&http_state.config.state, &headers, body).await
}

async fn peer_env_sync_handler(
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    crate::peer_env::handle_peer_env_sync(&headers, body).await
}

/// Redacta posibles tokens en la ruta para logs de stderr.
fn redact_path(path: &str) -> String {
    if path.starts_with("/mcp/") && path.len() > 5 {
        "/mcp/<redacted>".to_string()
    } else {
        path.to_string()
    }
}

fn unauthorized_response(headers: &HeaderMap, method_str: &str, path_str: &str) -> Response {
    let base_url = base_url_from_headers(headers);
    let www_auth = format!(
        "Bearer resource_metadata=\"{base_url}/.well-known/oauth-protected-resource\""
    );
    let www_auth_value = header::HeaderValue::from_str(&www_auth)
        .unwrap_or_else(|_| header::HeaderValue::from_static(""));
    let mut resp = StatusCode::UNAUTHORIZED.into_response();
    resp.headers_mut()
        .insert(header::WWW_AUTHENTICATE, www_auth_value);
    resp.headers_mut()
        .insert(header::CONTENT_LENGTH, header::HeaderValue::from_static("0"));
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::CONNECTION, header::HeaderValue::from_static("close"));
    eprintln!("[http] {method_str} {path_str} -> 401");
    resp
}

fn method_not_allowed_response(method_str: &str, path_str: &str) -> Response {
    let mut resp = StatusCode::METHOD_NOT_ALLOWED.into_response();
    resp.headers_mut()
        .insert(header::CONTENT_LENGTH, header::HeaderValue::from_static("0"));
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::CONNECTION, header::HeaderValue::from_static("close"));
    resp.headers_mut().insert(
        header::ALLOW,
        header::HeaderValue::from_static("POST, DELETE, OPTIONS"),
    );
    eprintln!("[http] {method_str} {path_str} -> 405");
    resp
}

/// GET /mcp y HEAD /mcp: autenticado -> 405; sin auth -> 401 con WWW-Authenticate OAuth.
async fn mcp_get_handler(
    State(http_state): State<Arc<HttpState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let method_str = method.as_str();
    let path_str = redact_path(uri.path());
    if method_str == "HEAD" {
        return method_not_allowed_response(method_str, &path_str);
    }
    if !validate_oauth_request(&headers, uri.query(), &http_state.config.token) {
        return unauthorized_response(&headers, method_str, &path_str);
    }
    method_not_allowed_response(method_str, &path_str)
}

/// POST /mcp: sin auth -> 401; notificaciones -> 202 Accepted vacia.
async fn mcp_handler(
    State(http_state): State<Arc<HttpState>>,
    uri: Uri,
    headers: HeaderMap,
    body: String,
) -> Response {
    let method_str = "POST";
    let path_str = redact_path(uri.path());
    if !validate_oauth_request(&headers, uri.query(), &http_state.config.token) {
        return unauthorized_response(&headers, method_str, &path_str);
    }
    let value: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let req_sid = headers
        .get(header::HeaderName::from_static("mcp-session-id"))
        .and_then(|v| v.to_str().ok());
    build_response(&http_state, value, path_str.as_str(), method_str, req_sid).await
}

/// Handler legado para POST /mcp/{token}: desactivado por defecto (403 Forbidden)
/// salvo `NEMO_ALLOW_LEGACY_PATH_TOKEN=1`.
async fn mcp_handler_path(
    State(http_state): State<Arc<HttpState>>,
    Path(token): Path<String>,
    _uri: Uri,
    headers: HeaderMap,
    body: String,
) -> Response {
    let method_str = "POST";
    let path_str = "/mcp/<redacted>";
    if !legacy_path_token_enabled() {
        let mut resp = (
            StatusCode::FORBIDDEN,
            "{\"error\":\"E_LEGACY_PATH_TOKEN_DISABLED\",\"hint\":\"use Authorization: Bearer\"}",
        )
            .into_response();
        apply_mcp_headers(&mut resp);
        eprintln!("[http] {method_str} {path_str} -> 403 (legacy path token disabled)");
        return resp;
    }
    if !constant_time_eq(&token, &http_state.config.token) {
        return unauthorized_response(&headers, method_str, path_str);
    }
    let value: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let req_sid = headers
        .get(header::HeaderName::from_static("mcp-session-id"))
        .and_then(|v| v.to_str().ok());
    build_response(&http_state, value, path_str, method_str, req_sid).await
}

/// DELETE /mcp y DELETE /mcp/s/{slot}: elimina solo la sesion indicada y responde 204.
async fn mcp_delete_handler(
    State(http_state): State<Arc<HttpState>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let method_str = "DELETE";
    let path_str = redact_path(uri.path());
    if !validate_oauth_request(&headers, uri.query(), &http_state.config.token) {
        return unauthorized_response(&headers, method_str, &path_str);
    }
    if let Some(sid) = headers
        .get(header::HeaderName::from_static("mcp-session-id"))
        .and_then(|v| v.to_str().ok())
    {
        http_state.sessions.remove(sid);
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().extend(cors_headers());
    eprintln!("[http] {method_str} {path_str} -> 204");
    resp
}

fn mcp_headers() -> Vec<(&'static str, &'static str)> {
    vec![
        ("Content-Type", "application/json"),
        ("Cache-Control", "no-store"),
        ("X-Accel-Buffering", "no"),
    ]
}

fn apply_mcp_headers(resp: &mut Response) {
    for (k, v) in &mcp_headers() {
        if let (Ok(hk), Ok(hv)) = (
            header::HeaderName::from_bytes(k.as_bytes()),
            header::HeaderValue::from_bytes(v.as_bytes()),
        ) {
            resp.headers_mut().insert(hk, hv);
        }
    }
    resp.headers_mut().extend(cors_headers());
}

async fn build_response(
    http_state: &Arc<HttpState>,
    body: Value,
    path_str: &str,
    method_str: &str,
    req_session_id: Option<&str>,
) -> Response {
    let rpc_method = body
        .get("method")
        .and_then(|m| m.as_str())
        .unwrap_or("-")
        .to_string();
    let id = body.get("id").cloned().unwrap_or(Value::Null);
    let result = http_state.config.state.handle_request(body).await;

    match result {
        Ok(Some(response)) => {
            let is_init = response
                .get("result")
                .and_then(|r| r.get("protocolVersion"))
                .is_some();
            let body_str = serde_json::to_string(&response).unwrap_or_else(|_| "{}".to_string());
            let mut resp = if is_init {
                let sid = next_session_id();
                http_state.touch_session(&sid);
                let mut r = body_str.into_response();
                r.headers_mut().insert(
                    "Mcp-Session-Id",
                    header::HeaderValue::from_str(&sid)
                        .unwrap_or_else(|_| header::HeaderValue::from_static("")),
                );
                r
            } else if let Some(sid) = req_session_id.filter(|s| !s.is_empty()) {
                http_state.touch_session(sid);
                let mut r = body_str.into_response();
                r.headers_mut().insert(
                    "Mcp-Session-Id",
                    header::HeaderValue::from_str(sid)
                        .unwrap_or_else(|_| header::HeaderValue::from_static("")),
                );
                r
            } else {
                body_str.into_response()
            };
            apply_mcp_headers(&mut resp);
            eprintln!("[http] {method_str} {path_str} ({rpc_method}) -> 200");
            resp
        }
        Ok(None) => {
            let mut resp = StatusCode::ACCEPTED.into_response();
            resp.headers_mut()
                .insert(header::CONTENT_LENGTH, header::HeaderValue::from_static("0"));
            if let Some(sid) = req_session_id.filter(|s| !s.is_empty()) {
                http_state.touch_session(sid);
                resp.headers_mut().insert(
                    "Mcp-Session-Id",
                    header::HeaderValue::from_str(sid)
                        .unwrap_or_else(|_| header::HeaderValue::from_static("")),
                );
            }
            apply_mcp_headers(&mut resp);
            eprintln!("[http] {method_str} {path_str} ({rpc_method}) -> 202");
            resp
        }
        Err(error) => {
            let body_json = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32603, "message": "internal error"}
            });
            let body_str = serde_json::to_string(&body_json).unwrap_or_else(|_| "{}".to_string());
            let mut resp = body_str.into_response();
            *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            apply_mcp_headers(&mut resp);
            let safe_err = redact_text(&error.to_string()).into_owned();
            eprintln!("[http] error ({rpc_method}): {safe_err}");
            resp
        }
    }
}

/// Comparacion en tiempo constante: SHA-256 de ambos lados y XOR byte a byte.
fn constant_time_eq(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    let mut diff = 0u8;
    for (x, y) in ha.iter().zip(hb.iter()) {
        diff |= *x ^ *y;
    }
    diff == 0
}

/// Valida el request: solo `Authorization: Bearer <token>`.
fn validate_oauth_request(
    headers: &HeaderMap,
    _query: Option<&str>,
    expected_token: &str,
) -> bool {
    let auth_values: Vec<&str> = headers
        .get_all(header::AUTHORIZATION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    if auth_values.len() != 1 {
        return false;
    }
    let Some(token) = auth_values[0].strip_prefix("Bearer ") else {
        return false;
    };
    if token.is_empty() {
        return false;
    }
    constant_time_eq(token, expected_token) || oauth::validate_oauth_token(token)
}

pub fn build_error_response(id: Value, code: i32, message: String) -> Result<Value, GateError> {
    to_value(JsonRpcResponse {
        jsonrpc: "2.0".to_string(),
        id,
        result: None,
        error: Some(JsonRpcError {
            code,
            message,
            data: None,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_session_id_is_unique() {
        let id1 = next_session_id();
        let id2 = next_session_id();
        assert!(id1.starts_with("nemo-gate-s-"));
        assert!(id2.starts_with("nemo-gate-s-"));
        assert_ne!(id1, id2);
    }

    #[test]
    fn delete_removes_only_target_session() {
        let sessions: DashMap<String, Instant> = DashMap::new();
        sessions.insert("session-a".to_string(), Instant::now());
        sessions.insert("session-b".to_string(), Instant::now());
        sessions.remove("session-a");
        assert!(!sessions.contains_key("session-a"));
        assert!(sessions.contains_key("session-b"));
    }

    #[test]
    fn legacy_path_token_is_disabled_by_default() {
        if std::env::var("NEMO_ALLOW_LEGACY_PATH_TOKEN").is_err() {
            assert!(!legacy_path_token_enabled());
        }
    }
}
