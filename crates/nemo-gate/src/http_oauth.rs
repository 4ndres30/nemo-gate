#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Handlers Axum para endpoints OAuth 2.1 (`/.well-known/*`, `/oauth/*`)
//! y resolucion de URL publica base desde cabeceras HTTP.

use super::{oauth, HttpState};
use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use std::sync::Arc;

/// Resuelve la URL base (`scheme://host`) a partir de `NEMO_PUBLIC_URL` o las
/// cabeceras `X-Forwarded-Host` / `Host`. Nunca devuelve vacia.
pub(super) fn base_url_from_headers(headers: &HeaderMap) -> String {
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

pub(super) async fn oauth_well_known_handler(
    State(_http_state): State<Arc<HttpState>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    handle_get_oauth(uri, headers)
}

pub(super) async fn oauth_auth_server_handler(
    State(_http_state): State<Arc<HttpState>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    handle_get_oauth(uri, headers)
}

pub(super) async fn oauth_openid_handler(
    State(_http_state): State<Arc<HttpState>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    handle_get_oauth(uri, headers)
}

pub(super) async fn oauth_authorize_get(
    State(_http_state): State<Arc<HttpState>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    handle_get_oauth(uri, headers)
}

fn handle_get_oauth(uri: Uri, headers: HeaderMap) -> Response {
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

pub(super) async fn oauth_register_handler(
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

pub(super) async fn oauth_authorize_post(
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

pub(super) async fn oauth_token_handler(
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
