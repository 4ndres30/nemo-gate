#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Transporte MCP Streamable HTTP sobre axum con soporte OAuth 2.1.
//! Endpoints: GET /health, GET/HEAD/POST /mcp, POST /, OPTIONS para CORS,
//! y todos los endpoints de OAuth 2.1 /.well-known y /oauth/.
//! Trazas operativas solo a stderr, nunca a stdout. Tokens nunca se registran.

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
use nemo_core::error::GateError;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;

use crate::mcp::{AppState, JsonRpcError, JsonRpcResponse, to_value};

const MAX_HTTP_BODY_BYTES: usize = 8 * 1024 * 1024;
static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" {
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
}

#[cfg(unix)]
extern "C" fn handle_termination_signal(_sig: i32) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        const SIGINT: i32 = 2;
        const SIGTERM: i32 = 15;
        // SAFETY: `handle_termination_signal` solo realiza un store atomico lock-free (async-signal-safe).
        unsafe {
            let _ = signal(SIGINT, handle_termination_signal);
            let _ = signal(SIGTERM, handle_termination_signal);
        }
    }
    while !SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    eprintln!("nemo-gate HTTP recibio senal de apagado; drenando conexiones...");
}

static SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

const SESSION_TTL_SECS: u64 = 86_400;
const MAX_SESSIONS: usize = 1024;

fn next_session_id() -> String {
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = SESSION_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("nemo-gate-s-{ts_ms}-{seq}")
}

#[allow(dead_code)]
pub const MCP_SESSION_ID: &str = "nemo-gate-session-1";

/// Estado compartido del servidor: configuracion y tabla de sesiones activas.
struct HttpState {
    config: HttpConfig,
    sessions: DashMap<String, Instant>,
}

impl HttpState {
    /// Refresca (o registra) una sesion. Cuando se alcanza el maximo de
    /// sesiones, purga primero las expiradas para no crecer sin limite.
    fn touch_session(&self, sid: &str) {
        if self.sessions.len() >= MAX_SESSIONS {
            self.sessions.retain(|_, instant| {
                instant.elapsed().as_secs() <= SESSION_TTL_SECS
            });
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
        .route("/.well-known/oauth-protected-resource", get(oauth_well_known_handler))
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
        .route("/oauth/authorize", get(oauth_authorize_get).post(oauth_authorize_post))
        .route("/oauth/token", post(oauth_token_handler))
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .with_state(http_state);

    let listener = TcpListener::bind(addr).await.map_err(|error| {
        GateError::GithubApi(format!("no se pudo enlazar HTTP en {addr}: {error}"))
    })?;

    let bind_addr = listener.local_addr().map_err(|error| {
        GateError::GithubApi(format!("no se obtuvo direccion local: {error}"))
    })?;
    eprintln!("nemo-gate HTTP escuchando en {bind_addr}");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|error| {
            GateError::GithubApi(format!("servidor HTTP fallo: {error}"))
        })
}

/// Resuelve la URL base (`scheme://host`) a partir de `NEMO_PUBLIC_URL` o las
/// cabeceras `X-Forwarded-Host` / `Host`. Nunca devuelve vacía.
fn base_url_from_headers(headers: &HeaderMap) -> String {
    let xfh = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let xff = headers
        .get(http::header::HeaderName::from_static("x-forwarded-host"))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    oauth::base_url(xff.as_deref(), xfh.as_deref())
}

async fn options_handler() -> Response {
    cors_headers().into_response()
}

async fn health_handler() -> Response {
    let body = serde_json::to_string(&HealthBody { ok: true }).unwrap_or_else(|_| "{\"ok\":true}".to_string());
    body.into_response()
}

async fn oauth_well_known_handler(
    State(_http_state): State<Arc<HttpState>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let base_url = base_url_from_headers(&headers);
    let path = uri.path();
    let resp = oauth::handle_oauth_route(
        "GET",
        path,
        uri.query().unwrap_or(""),
        b"",
        "",
        None,
        None,
        base_url.as_str(),
    );
    match resp {
        Some(r) => oauth_render(r),
        None => not_found_response(),
    }
}

async fn oauth_auth_server_handler(
    State(_http_state): State<Arc<HttpState>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let base_url = base_url_from_headers(&headers);
    let path = uri.path();
    let resp = oauth::handle_oauth_route(
        "GET",
        path,
        uri.query().unwrap_or(""),
        b"",
        "",
        None,
        None,
        base_url.as_str(),
    );
    match resp {
        Some(r) => oauth_render(r),
        None => not_found_response(),
    }
}

async fn oauth_openid_handler(
    State(_http_state): State<Arc<HttpState>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let base_url = base_url_from_headers(&headers);
    let path = uri.path();
    let resp = oauth::handle_oauth_route(
        "GET",
        path,
        uri.query().unwrap_or(""),
        b"",
        "",
        None,
        None,
        base_url.as_str(),
    );
    match resp {
        Some(r) => oauth_render(r),
        None => not_found_response(),
    }
}

async fn oauth_register_handler(
    State(_http_state): State<Arc<HttpState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let base_url = base_url_from_headers(&headers);
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let resp = oauth::handle_oauth_route(
        "POST",
        "/oauth/register",
        "",
        body.as_bytes(),
        content_type,
        None,
        None,
        base_url.as_str(),
    );
    match resp {
        Some(r) => oauth_render(r),
        None => not_found_response(),
    }
}

async fn oauth_authorize_get(
    State(_http_state): State<Arc<HttpState>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let base_url = base_url_from_headers(&headers);
    let path = uri.path();
    let resp = oauth::handle_oauth_route(
        "GET",
        path,
        uri.query().unwrap_or(""),
        b"",
        "",
        None,
        None,
        base_url.as_str(),
    );
    match resp {
        Some(r) => oauth_render(r),
        None => not_found_response(),
    }
}

async fn oauth_authorize_post(
    State(_http_state): State<Arc<HttpState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let base_url = base_url_from_headers(&headers);
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let resp = oauth::handle_oauth_route(
        "POST",
        "/oauth/authorize",
        "",
        body.as_bytes(),
        content_type,
        None,
        None,
        base_url.as_str(),
    );
    match resp {
        Some(r) => oauth_render(r),
        None => not_found_response(),
    }
}

async fn oauth_token_handler(
    State(_http_state): State<Arc<HttpState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let base_url = base_url_from_headers(&headers);
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let auth_basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic "));
    let resp = oauth::handle_oauth_route(
        "POST",
        "/oauth/token",
        "",
        body.as_bytes(),
        content_type,
        None,
        auth_basic,
        base_url.as_str(),
    );
    match resp {
        Some(r) => oauth_render(r),
        None => not_found_response(),
    }
}

/// Cabeceras comunes de respuesta OAuth (no-store, sin cuerpo sensible).
fn oauth_headers() -> Vec<(&'static str, String)> {
    vec![
        ("Cache-Control", "no-store".to_string()),
        ("X-Accel-Buffering", "no".to_string()),
        ("Connection", "close".to_string()),
    ]
}

fn oauth_render(r: oauth::OAuthResponse) -> Response {
    let mut resp = r.body.into_response();
    *resp.status_mut() = StatusCode::from_u16(r.status).unwrap_or(StatusCode::OK);
    let ct = header::HeaderValue::from_str(r.content_type)
        .unwrap_or_else(|_| header::HeaderValue::from_static("application/octet-stream"));
    resp.headers_mut().insert(header::CONTENT_TYPE, ct);
    for (k, v) in &r.extra_headers {
        if let (Ok(hk), Ok(hv)) = (
            header::HeaderName::from_bytes(k.as_bytes()),
            header::HeaderValue::from_bytes(v.as_bytes()),
        ) {
            resp.headers_mut().insert(hk, hv);
        }
    }
    for (k, v) in &oauth_headers() {
        if let (Ok(hk), Ok(hv)) = (
            header::HeaderName::from_bytes(k.as_bytes()),
            header::HeaderValue::from_bytes(v.as_bytes()),
        ) {
            resp.headers_mut().insert(hk, hv);
        }
    }
    resp
}

fn not_found_response() -> Response {
    let mut resp = "not found".into_response();
    *resp.status_mut() = StatusCode::NOT_FOUND;
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, header::HeaderValue::from_static("text/plain"));
    resp
}

/// Redacta posibles tokens en la ruta para logs de stderr.
/// Cualquier ruta que empiece con /mcp/ se imprime como /mcp/<redacted>.
fn redact_path(path: &str) -> String {
    if path.starts_with("/mcp/") && path.len() > 5 {
        "/mcp/<redacted>".to_string()
    } else {
        path.to_string()
    }
}

/// GET /mcp y HEAD /mcp: autenticado -> 405 Method Not Allowed (Content-Length: 0,
/// 0 bytes de body); sin auth -> 401 con WWW-Authenticate al metadata OAuth.
async fn mcp_get_handler(
    State(http_state): State<Arc<HttpState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let method_str = method.as_str();
    let path_str = redact_path(uri.path());
    let base_url = base_url_from_headers(&headers);

    // HEAD /mcp: siempre 405 sin chequear auth (como ta-silicio)
    if method_str == "HEAD" {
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
        return resp;
    }

    // GET /mcp: chequear auth
    let token_valid =
        validate_oauth_request(&headers, uri.query(), &http_state.config.token);
    if !token_valid {
        let www_auth = format!(
            "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
            base_url
        );
        let www_auth_value = header::HeaderValue::from_str(&www_auth)
            .unwrap_or_else(|_| header::HeaderValue::from_static(""));
        let mut resp = StatusCode::UNAUTHORIZED.into_response();
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, www_auth_value);
        resp.headers_mut()
            .insert(header::CONTENT_LENGTH, header::HeaderValue::from_static("0"));
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
        resp.headers_mut()
            .insert(header::CONNECTION, header::HeaderValue::from_static("close"));
        eprintln!("[http] {method_str} {path_str} -> 401");
        return resp;
    }

    // 405 Method Not Allowed, Content-Length: 0, 0 bytes de body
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

/// POST /mcp: sin auth -> 401 con WWW-Authenticate al metadata OAuth.
/// Notificaciones (sin id) -> 202 Accepted vacía.
async fn mcp_handler(
    State(http_state): State<Arc<HttpState>>,
    uri: Uri,
    headers: HeaderMap,
    body: String,
) -> Response {
    let method_str = "POST";
    let path_str = redact_path(uri.path());

    let token_valid =
        validate_oauth_request(&headers, uri.query(), &http_state.config.token);
    if !token_valid {
        let base_url = base_url_from_headers(&headers);
        let www_auth = format!(
            "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
            base_url
        );
        let www_auth_value = header::HeaderValue::from_str(&www_auth)
            .unwrap_or_else(|_| header::HeaderValue::from_static(""));
        let mut resp = StatusCode::UNAUTHORIZED.into_response();
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, www_auth_value);
        resp.headers_mut()
            .insert(header::CONTENT_LENGTH, header::HeaderValue::from_static("0"));
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
        resp.headers_mut()
            .insert(header::CONNECTION, header::HeaderValue::from_static("close"));
        eprintln!("[http] {method_str} {path_str} -> 401");
        return resp;
    }

    let value: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let req_sid = headers
        .get(header::HeaderName::from_static("mcp-session-id"))
        .and_then(|v| v.to_str().ok());
    build_response(&http_state, value, path_str.as_str(), method_str, req_sid).await
}

/// Handler para POST /mcp/{token}: valida el token desde el path de la URL.
async fn mcp_handler_path(
    State(http_state): State<Arc<HttpState>>,
    Path(token): Path<String>,
    _uri: Uri,
    headers: HeaderMap,
    body: String,
) -> Response {
    let method_str = "POST";
    let path_str = "/mcp/<redacted>";

    if !constant_time_eq(&token, &http_state.config.token) {
        let base_url = base_url_from_headers(&headers);
        let www_auth = format!(
            "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
            base_url
        );
        let www_auth_value = header::HeaderValue::from_str(&www_auth)
            .unwrap_or_else(|_| header::HeaderValue::from_static(""));
        let mut resp = StatusCode::UNAUTHORIZED.into_response();
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, www_auth_value);
        resp.headers_mut()
            .insert(header::CONTENT_LENGTH, header::HeaderValue::from_static("0"));
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
        resp.headers_mut()
            .insert(header::CONNECTION, header::HeaderValue::from_static("close"));
        eprintln!("[http] {method_str} {path_str} -> 401");
        return resp;
    }

    let value: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let req_sid = headers
        .get(header::HeaderName::from_static("mcp-session-id"))
        .and_then(|v| v.to_str().ok());
    build_response(&http_state, value, path_str, method_str, req_sid).await
}

/// DELETE /mcp y DELETE /mcp/s/{slot}: elimina solo la sesion indicada en
/// `Mcp-Session-Id` (sin afectar otras sesiones activas) y responde 204.
async fn mcp_delete_handler(
    State(http_state): State<Arc<HttpState>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let method_str = "DELETE";
    let path_str = redact_path(uri.path());
    let token_valid =
        validate_oauth_request(&headers, uri.query(), &http_state.config.token);
    if !token_valid {
        let base_url = base_url_from_headers(&headers);
        let www_auth = format!(
            "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
            base_url
        );
        let www_auth_value = header::HeaderValue::from_str(&www_auth)
            .unwrap_or_else(|_| header::HeaderValue::from_static(""));
        let mut resp = StatusCode::UNAUTHORIZED.into_response();
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, www_auth_value);
        resp.headers_mut()
            .insert(header::CONTENT_LENGTH, header::HeaderValue::from_static("0"));
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
        resp.headers_mut()
            .insert(header::CONNECTION, header::HeaderValue::from_static("close"));
        eprintln!("[http] {method_str} {path_str} -> 401");
        return resp;
    }

    if let Some(sid) = headers
        .get(header::HeaderName::from_static("mcp-session-id"))
        .and_then(|v| v.to_str().ok())
    {
        // Solo se elimina la sesion objetivo, nunca las demas.
        http_state.sessions.remove(sid);
    }

    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().extend(cors_headers());
    eprintln!("[http] {method_str} {path_str} -> 204");
    resp
}

/// Cabeceras comunes de respuesta MCP (igual que ta-silicio).
fn mcp_headers() -> Vec<(&'static str, &'static str)> {
    vec![
        ("Content-Type", "application/json"),
        ("Cache-Control", "no-store"),
        ("X-Accel-Buffering", "no"),
    ]
}

/// Aplica cabeceras comunes MCP a una respuesta.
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

/// Logica compartida de procesamiento MCP para ambos handlers.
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
            let body_str =
                serde_json::to_string(&response).unwrap_or_else(|_| "{}".to_string());
            let mut resp = if is_init {
                let sid = next_session_id();
                http_state.touch_session(&sid);
                let mut r = body_str.into_response();
                r.headers_mut()
                    .insert("Mcp-Session-Id", header::HeaderValue::from_str(&sid).unwrap_or_else(|_| header::HeaderValue::from_static("")));
                r
            } else if let Some(sid) = req_session_id.filter(|s| !s.is_empty()) {
                http_state.touch_session(sid);
                let mut r = body_str.into_response();
                r.headers_mut()
                    .insert("Mcp-Session-Id", header::HeaderValue::from_str(sid).unwrap_or_else(|_| header::HeaderValue::from_static("")));
                r
            } else {
                body_str.into_response()
            };
            apply_mcp_headers(&mut resp);
            eprintln!("[http] {method_str} {path_str} ({rpc_method}) -> 200");
            resp
        }
        Ok(None) => {
            // Notificacion (p. ej. notifications/initialized): 202 Accepted vacia.
            let mut resp = StatusCode::ACCEPTED.into_response();
            resp.headers_mut()
                .insert(header::CONTENT_LENGTH, header::HeaderValue::from_static("0"));
            if let Some(sid) = req_session_id.filter(|s| !s.is_empty()) {
                http_state.touch_session(sid);
                resp.headers_mut()
                    .insert("Mcp-Session-Id", header::HeaderValue::from_str(sid).unwrap_or_else(|_| header::HeaderValue::from_static("")));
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
            eprintln!("[http] error ({rpc_method}): {error}");
            resp
        }
    }
}

/// Comparación en tiempo constante: SHA-256 de ambos lados y XOR byte a
/// byte sin corte temprano. Oculta longitudes y evita fugas por timing.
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
/// Rechaza `Basic `, query `?token=` y cualquier esquema distinto de Bearer.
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
    let auth_value = auth_values[0];
    let Some(token) = auth_value.strip_prefix("Bearer ") else {
        return false;
    };
    if token.is_empty() {
        return false;
    }
    constant_time_eq(token, expected_token) || oauth::validate_oauth_token(token)
}

pub fn build_error_response(
    id: Value,
    code: i32,
    message: String,
) -> Result<Value, GateError> {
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
}
