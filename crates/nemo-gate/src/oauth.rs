#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Soporte OAuth 2.1 + compatibilidad Gemini Web para `nemo-gate`.
//! Endpoints: `/.well-known/oauth-protected-resource`,
//! `/.well-known/oauth-authorization-server`, `/.well-known/openid-configuration`,
//! `POST /oauth/register`, `GET/POST /oauth/authorize`, `POST /oauth/token` (PKCE S256).
//! Nada se imprime en stdout. Tokens nunca se escriben en logs.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use sha2::{Digest, Sha256};
use std::sync::RwLock;

#[allow(dead_code)]
pub struct OAuthClient {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_uris: Vec<String>,
}

#[derive(Clone)]
#[allow(dead_code)]
pub struct OAuthCode {
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub expires_at: u64,
}

pub struct OAuthState {
    pub clients: HashMap<String, OAuthClient>,
    pub codes: HashMap<String, OAuthCode>,
    pub counter: u64,
    pub failed_attempts: HashMap<String, (u32, u64)>,
}

pub struct OAuthResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub extra_headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Resuelve el host público. Prioridad: variable `NEMO_PUBLIC_URL`, luego
/// cabecera `X-Forwarded-Host`, luego cabecera `Host`. Nunca devuelve vacía;
/// fallback `"localhost"`.
fn public_host(x_forwarded_host: Option<&str>, host: Option<&str>) -> String {
    if let Ok(v) = std::env::var("NEMO_PUBLIC_URL") {
        if !v.is_empty() {
            let v = v.trim_end_matches('/');
            let v = v
                .strip_prefix("https://")
                .or_else(|| v.strip_prefix("http://"))
                .unwrap_or(v);
            return v.to_string();
        }
    }
    if let Some(h) = x_forwarded_host.filter(|h| !h.is_empty()) {
        return h.trim_end_matches('/').to_string();
    }
    if let Some(h) = host.filter(|h| !h.is_empty()) {
        return h.trim_end_matches('/').to_string();
    }
    "localhost".to_string()
}

/// Escoje el esquema: `http://` solo para `127.0.0.1` o `localhost`,
/// `https://` en cualquier otro caso.
fn scheme_for(host: &str) -> &'static str {
    let h = host.to_lowercase();
    if h.starts_with("127.0.0.1") || h.starts_with("localhost") {
        "http"
    } else {
        "https"
    }
}

/// URL base completa (`scheme://host`). Nunca vacía.
pub fn base_url(x_forwarded_host: Option<&str>, host: Option<&str>) -> String {
    let host = public_host(x_forwarded_host, host);
    format!("{}://{}", scheme_for(&host), host)
}

pub fn auth_token() -> Result<String, String> {
    if let Ok(v) = std::env::var("NEMO_GATE_TOKEN") {
        if !v.is_empty() && v.len() >= 32 {
            return Ok(v);
        }
    }
    let p = std::path::Path::new(
        &std::env::var("HOME").unwrap_or_else(|_| "/tmp".into()),
    )
    .join(".config/nemo-gate.env");
    if let Ok(s) = std::fs::read_to_string(&p) {
        for line in s.lines() {
            let line = line.trim();
            if line.starts_with("NEMO_GATE_TOKEN=") {
                let v = line
                    .strip_prefix("NEMO_GATE_TOKEN=")
                    .unwrap_or("")
                    .to_string();
                if v.len() >= 32 {
                    return Ok(v);
                }
            }
        }
    }
    Err("NEMO_GATE_TOKEN no configurado (minimo 32 caracteres)".into())
}

pub fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    const BS: usize = 64;
    let mut kpad = [0u8; BS];
    let kl = key.len().min(BS);
    kpad[..kl].copy_from_slice(&key[..kl]);
    for k in kpad.iter_mut().skip(kl) {
        *k = 0;
    }
    let mut ipad = [0u8; BS];
    let mut opad = [0u8; BS];
    for ((ip, op), k) in ipad.iter_mut().zip(opad.iter_mut()).zip(kpad.iter()) {
        *ip = *k ^ 0x36;
        *op = *k ^ 0x5c;
    }
    let mut h = Sha256::new();
    h.update(ipad);
    h.update(msg);
    let inner = h.finalize();
    let mut h2 = Sha256::new();
    h2.update(opad);
    h2.update(inner);
    hex::encode(h2.finalize())
}

fn derive_client_secret(client_id: &str, secret: &str) -> String {
    let msg = format!("csec:{}", client_id);
    hmac_sha256_hex(secret.as_bytes(), msg.as_bytes())
}

fn is_stateless_client_valid(cid: &str, csec: &str) -> bool {
    if !cid.starts_with("nemo_cid_") || csec.is_empty() {
        return false;
    }
    match auth_token() {
        Ok(secret) => {
            let expected = derive_client_secret(cid, &secret);
            constant_time_eq(csec.as_bytes(), expected.as_bytes())
        }
        Err(_) => false,
    }
}

fn validate_client_credentials(stw: &OAuthState, cid: &str, csec: &str) -> bool {
    if cid.is_empty() {
        return false;
    }
    if let Some(c) = stw.clients.get(cid) {
        return match &c.client_secret {
            Some(s) => constant_time_eq(csec.as_bytes(), s.as_bytes()),
            None => csec.is_empty(),
        };
    }
    if let Some(st_cid) = static_client_id() {
        if cid == st_cid {
            return match static_client_secret() {
                Some(st_csec) => constant_time_eq(csec.as_bytes(), st_csec.as_bytes()),
                None => csec.is_empty(),
            };
        }
    }
    is_stateless_client_valid(cid, csec)
}

pub fn oauth_state() -> Arc<RwLock<OAuthState>> {
    static STATE: once_cell::sync::Lazy<Arc<RwLock<OAuthState>>> = once_cell::sync::Lazy::new(|| {
        let mut clients = HashMap::new();
        if let (Some(cid), Some(csec)) = (static_client_id(), static_client_secret()) {
            clients.insert(cid.clone(), OAuthClient {
                client_id: cid,
                client_secret: Some(csec),
                redirect_uris: Vec::new(),
            });
        }
        Arc::new(RwLock::new(OAuthState {
            clients,
            codes: HashMap::new(),
            counter: 0,
            failed_attempts: HashMap::new(),
        }))
    });
    STATE.clone()
}

fn next_id(st: &mut OAuthState) -> u64 {
    st.counter += 1;
    st.counter
}

pub fn b64url_no_pad(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut r: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        r |= x ^ y;
    }
    r == 0
}

fn parse_form(body: &[u8]) -> HashMap<String, String> {
    let mut m = HashMap::new();
    let s = std::str::from_utf8(body).unwrap_or("");
    for pair in s.split('&') {
        let kv: Vec<&str> = pair.splitn(2, '=').collect();
        if kv.len() == 2 {
            m.insert(url_decode(kv[0]), url_decode(kv[1]));
        }
    }
    m
}

fn url_decode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_val(bytes[i + 1]);
            let lo = hex_val(bytes[i + 2]);
            if hi.is_some() && lo.is_some() {
                out.push((hi.unwrap_or(0) << 4 | lo.unwrap_or(0)) as char);
                i += 3;
            } else {
                out.push(bytes[i] as char);
                i += 1;
            }
        } else if bytes[i] == b'+' {
            out.push(' ');
            i += 1;
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn check_rate_limit(ip: &str, st: &mut OAuthState) -> bool {
    let now = now_secs();
    if let Some((count, first_ts)) = st.failed_attempts.get(ip) {
        if *count >= 10 && now - *first_ts < 900 {
            return false;
        }
    }
    true
}

pub fn record_failed_attempt(ip: &str, st: &mut OAuthState) {
    let now = now_secs();
    match st.failed_attempts.get_mut(ip) {
        Some((count, first_ts)) => {
            if now - *first_ts >= 900 {
                *count = 1;
                *first_ts = now;
            } else {
                *count += 1;
            }
        }
        None => {
            st.failed_attempts.insert(ip.to_string(), (1, now));
        }
    }
    st.failed_attempts
        .retain(|_, (_, ts)| now - *ts < 900);
}

pub fn protected_resource_json(public_url: &str) -> String {
    format!(
        "{{\"resource\":\"{}/mcp\",\"authorization_servers\":[\"{}\"],\"bearer_methods_supported\":[\"header\"],\"scopes_supported\":[\"mcp\"]}}",
        public_url, public_url
    )
}

pub fn authorization_server_json(public_url: &str) -> String {
    format!(
        "{{\"issuer\":\"{}\",\"authorization_endpoint\":\"{}/oauth/authorize\",\"token_endpoint\":\"{}/oauth/token\",\"registration_endpoint\":\"{}/oauth/register\",\"response_types_supported\":[\"code\"],\"grant_types_supported\":[\"authorization_code\",\"refresh_token\"],\"token_endpoint_auth_methods_supported\":[\"client_secret_post\",\"client_secret_basic\",\"none\"],\"code_challenge_methods_supported\":[\"S256\"]}}",
        public_url, public_url, public_url, public_url
    )
}


fn static_client_id() -> Option<String> {
    std::env::var("NEMO_OAUTH_CLIENT_ID")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let p = std::path::Path::new(&std::env::var("HOME").unwrap_or_else(|_| "/tmp".into()))
                .join(".config/nemo-gate.env");
            std::fs::read_to_string(&p).ok().and_then(|s| {
                s.lines()
                    .find(|l| l.trim().starts_with("NEMO_OAUTH_CLIENT_ID="))
                    .and_then(|l| l.trim().strip_prefix("NEMO_OAUTH_CLIENT_ID="))
                    .map(|v| v.to_string())
                    .filter(|v| !v.is_empty())
            })
        })
}

fn static_client_secret() -> Option<String> {
    std::env::var("NEMO_OAUTH_CLIENT_SECRET")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let p = std::path::Path::new(&std::env::var("HOME").unwrap_or_else(|_| "/tmp".into()))
                .join(".config/nemo-gate.env");
            std::fs::read_to_string(&p).ok().and_then(|s| {
                s.lines()
                    .find(|l| l.trim().starts_with("NEMO_OAUTH_CLIENT_SECRET="))
                    .and_then(|l| l.trim().strip_prefix("NEMO_OAUTH_CLIENT_SECRET="))
                    .map(|v| v.to_string())
                    .filter(|v| !v.is_empty())
            })
        })
}

fn parse_query(qs: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for pair in qs.split('&') {
        let kv: Vec<&str> = pair.splitn(2, '=').collect();
        if kv.len() == 2 {
            m.insert(url_decode(kv[0]), url_decode(kv[1]));
        }
    }
    m
}

fn is_google_redirect_uri(uri: &str) -> bool {
    if !uri.starts_with("https://") {
        return false;
    }
    let host = uri.strip_prefix("https://").unwrap_or(uri);
    let host = host.split('/').next().unwrap_or(host);
    let host = host.split(':').next().unwrap_or(host);
    host.ends_with("google.com")
        || host.ends_with("googleapis.com")
        || host.ends_with("googleusercontent.com")
}

/// Resuelve la ruta OAuth / well-known. Devuelve `None` si la ruta no coincide
/// con ningún endpoint OAuth (delega al llamador).
#[allow(clippy::too_many_arguments)]
pub fn handle_oauth_route(
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    content_type: &str,
    cf_ip: Option<&str>,
    auth_basic: Option<&str>,
    base_url: &str,
) -> Option<OAuthResponse> {
    if let Some(ip) = cf_ip {
        let st = oauth_state();
        let mut stw = match st.write() {
            Ok(g) => g,
            Err(_) => return None,
        };
        if !check_rate_limit(ip, &mut stw) {
            return Some(OAuthResponse {
                status: 429,
                content_type: "text/plain; charset=utf-8",
                extra_headers: Vec::new(),
                body: b"429 Too Many Requests".to_vec(),
            });
        }
    }

    match (method, path) {
        ("GET", "/.well-known/oauth-protected-resource")
        | ("GET", "/.well-known/oauth-protected-resource/mcp") => Some(OAuthResponse {
            status: 200,
            content_type: "application/json",
            extra_headers: Vec::new(),
            body: protected_resource_json(base_url).into_bytes(),
        }),
        ("GET", "/.well-known/oauth-authorization-server")
        | ("GET", "/.well-known/openid-configuration") => Some(OAuthResponse {
            status: 200,
            content_type: "application/json",
            extra_headers: Vec::new(),
            body: authorization_server_json(base_url).into_bytes(),
        }),
        ("POST", "/oauth/register") => {
            let st = oauth_state();
            let mut stw = match st.write() {
                Ok(g) => g,
                Err(_) => return None,
            };
            let m = parse_form(body);
            if m.is_empty() {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) {
                    if let Some(uris) = v.get("redirect_uris").and_then(|u| u.as_array()) {
                        let cid = format!("nemo_cid_{}_{}", now_secs(), next_id(&mut stw));
                        let csec = Some(match auth_token() {
                            Ok(sec) => derive_client_secret(&cid, &sec),
                            Err(_) => format!("nemo_csec_{}", next_id(&mut stw)),
                        });
                        let mut reg_uris = Vec::new();
                        for u in uris {
                            if let Some(s) = u.as_str() {
                                reg_uris.push(s.to_string());
                            }
                        }
                        let csec_clone = csec.clone();
                        let reg_uris_clone = reg_uris.clone();
                        stw.clients.insert(
                            cid.clone(),
                            OAuthClient {
                                client_id: cid.clone(),
                                client_secret: csec,
                                redirect_uris: reg_uris,
                            },
                        );
                        let resp = serde_json::json!({
                            "client_id": cid,
                            "client_secret": csec_clone,
                            "redirect_uris": reg_uris_clone,
                            "token_endpoint_auth_methods_supported": ["client_secret_post","client_secret_basic","none"],
                            "grant_types_supported": ["authorization_code","refresh_token"],
                            "response_types_supported": ["code"],
                            "code_challenge_methods_supported": ["S256"]
                        });
                        return Some(OAuthResponse {
                            status: 201,
                            content_type: "application/json",
                            extra_headers: Vec::new(),
                            body: serde_json::to_vec(&resp).unwrap_or_default(),
                        });
                    }
                }
                return Some(OAuthResponse {
                    status: 400,
                    content_type: "application/json",
                    extra_headers: Vec::new(),
                    body: b"{\"error\":\"invalid_request\"}".to_vec(),
                });
            }
            let redirect_uris: Vec<String> = m
                .get("redirect_uris")
                .map(|s| {
                    s.split(',')
                        .map(|u| u.trim().to_string())
                        .filter(|u| !u.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let cid = format!("nemo_cid_{}_{}", now_secs(), next_id(&mut stw));
            let csec = Some(match auth_token() {
                Ok(sec) => derive_client_secret(&cid, &sec),
                Err(_) => format!("nemo_csec_{}", next_id(&mut stw)),
            });
            let csec_clone = csec.clone();
            let redirect_uris_clone = redirect_uris.clone();
            stw.clients.insert(
                cid.clone(),
                OAuthClient {
                    client_id: cid.clone(),
                    client_secret: csec,
                    redirect_uris,
                },
            );
            let resp = serde_json::json!({
                "client_id": cid,
                "client_secret": csec_clone,
                "redirect_uris": redirect_uris_clone,
                "token_endpoint_auth_methods_supported": ["client_secret_post","client_secret_basic","none"],
                "grant_types_supported": ["authorization_code","refresh_token"],
                "response_types_supported": ["code"],
                "code_challenge_methods_supported": ["S256"]
            });
            Some(OAuthResponse {
                status: 201,
                content_type: "application/json",
                extra_headers: Vec::new(),
                body: serde_json::to_vec(&resp).unwrap_or_default(),
            })
        }
        ("GET", "/oauth/authorize") => {
            let m = parse_query(query);
            let client_id = m.get("client_id").cloned().unwrap_or_default();
            let redirect_uri = m.get("redirect_uri").cloned().unwrap_or_default();
            let state = m.get("state").cloned().unwrap_or_default();
            let code_challenge = m.get("code_challenge").cloned().unwrap_or_default();
            let html = format!(
                r#"<!DOCTYPE html><html><head><meta charset="utf-8"><title>Autorizar Gemini</title></head><body>
                <h2>Autorizar acceso a Gemini Web</h2>
                <p>Cliente: {}</p>
                <p>Redirect URI: {}</p>
                <form method="POST" action="/oauth/authorize">
                <input type="hidden" name="client_id" value="{}"/>
                <input type="hidden" name="redirect_uri" value="{}"/>
                <input type="hidden" name="state" value="{}"/>
                <input type="hidden" name="code_challenge" value="{}"/>
                <label>NEMO_GATE_TOKEN: <input name="auth_token" type="password" required/></label><br/>
                <button type="submit">Aprobar</button>
                </form></body></html>"#,
                html_escape(&client_id),
                html_escape(&redirect_uri),
                html_escape(&client_id),
                html_escape(&redirect_uri),
                html_escape(&state),
                html_escape(&code_challenge)
            );
            Some(OAuthResponse {
                status: 200,
                content_type: "text/html",
                extra_headers: Vec::new(),
                body: html.into_bytes(),
            })
        }
        ("POST", "/oauth/authorize") => {
            if content_type.contains("application/x-www-form-urlencoded") {
                let ip = cf_ip.unwrap_or("unknown");
                let st = oauth_state();
                let mut stw = match st.write() {
                    Ok(g) => g,
                    Err(_) => return None,
                };
                if !check_rate_limit(ip, &mut stw) {
                    return Some(OAuthResponse {
                        status: 429,
                        content_type: "text/plain",
                        extra_headers: Vec::new(),
                        body: b"429 Too Many Requests".to_vec(),
                    });
                }
                let m = parse_form(body);
                let auth_token_val = m.get("auth_token").cloned().unwrap_or_default();
                let expected = match auth_token() {
                    Ok(s) => s,
                    Err(_) => {
                        record_failed_attempt(ip, &mut stw);
                        return Some(OAuthResponse {
                            status: 403,
                            content_type: "text/html",
                            extra_headers: Vec::new(),
                            body: b"<html><body>Token invalido</body></html>".to_vec(),
                        });
                    }
                };
                if !constant_time_eq(auth_token_val.as_bytes(), expected.as_bytes()) {
                    record_failed_attempt(ip, &mut stw);
                    return Some(OAuthResponse {
                        status: 403,
                        content_type: "text/html",
                        extra_headers: Vec::new(),
                        body: b"<html><body>Token invalido</body></html>".to_vec(),
                    });
                }
                let redirect_uri = m.get("redirect_uri").cloned().unwrap_or_default();
                let state = m.get("state").cloned().unwrap_or_default();
                let code_challenge = m.get("code_challenge").cloned().unwrap_or_default();
                let client_id = m.get("client_id").cloned().unwrap_or_default();
                let client_ok = client_id.starts_with("nemo_cid_")
                    || stw.clients.contains_key(&client_id)
                    || static_client_id().as_deref() == Some(client_id.as_str());
                if !client_ok {
                    record_failed_attempt(ip, &mut stw);
                    return Some(OAuthResponse {
                        status: 400,
                        content_type: "text/html",
                        extra_headers: Vec::new(),
                        body: b"<html><body>Cliente no registrado</body></html>".to_vec(),
                    });
                }
                let redirect_ok = redirect_uri.is_empty()
                    || is_google_redirect_uri(&redirect_uri)
                    || stw
                        .clients
                        .get(&client_id)
                        .map(|c| c.redirect_uris.contains(&redirect_uri))
                        .unwrap_or(false);
                if !redirect_ok {
                    record_failed_attempt(ip, &mut stw);
                    return Some(OAuthResponse {
                        status: 400,
                        content_type: "text/html",
                        extra_headers: Vec::new(),
                        body: b"<html><body>Redirect URI invalido</body></html>".to_vec(),
                    });
                }
                let code = format!("nemo_code_{}_{}", next_id(&mut stw), now_secs());
                stw.codes.insert(
                    code.clone(),
                    OAuthCode {
                        client_id,
                        redirect_uri: redirect_uri.clone(),
                        code_challenge: if code_challenge.is_empty() {
                            None
                        } else {
                            Some(code_challenge)
                        },
                        code_challenge_method: Some("S256".into()),
                        expires_at: now_secs() + 300,
                    },
                );
                let location = if !redirect_uri.is_empty() {
                    format!("{}?code={}&state={}", redirect_uri, code, state)
                } else {
                    format!("/oauth/authorize?code={}&state={}", code, state)
                };
                Some(OAuthResponse {
                    status: 302,
                    content_type: "text/html",
                    extra_headers: vec![("Location", location)],
                    body: Vec::new(),
                })
            } else {
                Some(OAuthResponse {
                    status: 400,
                    content_type: "text/html",
                    extra_headers: Vec::new(),
                    body: b"<html><body>Bad request</body></html>".to_vec(),
                })
            }
        }
        ("POST", "/oauth/token") => {
            if content_type.contains("application/x-www-form-urlencoded") {
                let m = parse_form(body);
                let grant_type = m.get("grant_type").cloned().unwrap_or_default();
                let form_client_id = m.get("client_id").cloned().unwrap_or_default();
                let form_client_secret = m.get("client_secret").cloned().unwrap_or_default();
                let (eff_client_id, eff_client_secret) = if !form_client_id.is_empty() {
                    (form_client_id, form_client_secret)
                } else if let Some(auth_val) = auth_basic {
                    extract_basic_auth_from_header(auth_val).unwrap_or_default()
                } else {
                    (String::new(), String::new())
                };
                let st = oauth_state();
                let stw = match st.read() {
                    Ok(g) => g,
                    Err(_) => return None,
                };
                let client_valid =
                    validate_client_credentials(&stw, &eff_client_id, &eff_client_secret);
                drop(stw);
                match grant_type.as_str() {
                    "authorization_code" => {
                        if !client_valid {
                            return Some(OAuthResponse {
                                status: 401,
                                content_type: "application/json",
                                extra_headers: Vec::new(),
                                body: b"{\"error\":\"invalid_client\"}".to_vec(),
                            });
                        }
                        let code = m.get("code").cloned().unwrap_or_default();
                        let code_verifier = m.get("code_verifier").cloned().unwrap_or_default();
                        let redirect_uri = m.get("redirect_uri").cloned().unwrap_or_default();
                        let st = oauth_state();
                        let codes = match st.read() {
                            Ok(g) => g,
                            Err(_) => return None,
                        };
                        let oc = codes.codes.get(&code).cloned();
                        drop(codes);
                        let oc = match oc {
                            Some(c) => c,
                            None => {
                                return Some(OAuthResponse {
                                    status: 400,
                                    content_type: "application/json",
                                    extra_headers: Vec::new(),
                                    body: b"{\"error\":\"invalid_grant\"}".to_vec(),
                                })
                            }
                        };
                        if now_secs() > oc.expires_at {
                            return Some(OAuthResponse {
                                status: 400,
                                content_type: "application/json",
                                extra_headers: Vec::new(),
                                body: b"{\"error\":\"invalid_grant\"}".to_vec(),
                            });
                        }
                        if oc.client_id != eff_client_id {
                            return Some(OAuthResponse {
                                status: 400,
                                content_type: "application/json",
                                extra_headers: Vec::new(),
                                body: b"{\"error\":\"invalid_grant\"}".to_vec(),
                            });
                        }
                        if oc.redirect_uri != redirect_uri {
                            return Some(OAuthResponse {
                                status: 400,
                                content_type: "application/json",
                                extra_headers: Vec::new(),
                                body: b"{\"error\":\"invalid_grant\"}".to_vec(),
                            });
                        }
                        if let Some(ch) = &oc.code_challenge {
                            if !verify_pkce(&code_verifier, ch) {
                                return Some(OAuthResponse {
                                    status: 400,
                                    content_type: "application/json",
                                    extra_headers: Vec::new(),
                                    body: b"{\"error\":\"invalid_grant\"}".to_vec(),
                                });
                            }
                        }
                        let secret = match auth_token() {
                            Ok(s) => s,
                            Err(_) => {
                                return Some(OAuthResponse {
                                    status: 500,
                                    content_type: "application/json",
                                    extra_headers: Vec::new(),
                                    body: b"{\"error\":\"server_error\"}".to_vec(),
                                })
                            }
                        };
                        let access_token = sign_stateless("at", now_secs() + 86400, &secret);
                        let refresh_token = sign_stateless("rt", now_secs() + 2592000, &secret);
                        let resp = serde_json::json!({
                            "access_token": access_token,
                            "token_type": "Bearer",
                            "expires_in": 86400,
                            "refresh_token": refresh_token,
                            "scope": "mcp"
                        });
                        return Some(OAuthResponse {
                            status: 200,
                            content_type: "application/json",
                            extra_headers: Vec::new(),
                            body: serde_json::to_vec(&resp).unwrap_or_default(),
                        });
                    }
                    "refresh_token" => {
                        let refresh_token = m.get("refresh_token").cloned().unwrap_or_default();
                        let secret = match auth_token() {
                            Ok(s) => s,
                            Err(_) => {
                                return Some(OAuthResponse {
                                    status: 500,
                                    content_type: "application/json",
                                    extra_headers: Vec::new(),
                                    body: b"{\"error\":\"server_error\"}".to_vec(),
                                })
                            }
                        };
                        if !verify_stateless(&refresh_token, "rt", 2592000, &secret) {
                            return Some(OAuthResponse {
                                status: 400,
                                content_type: "application/json",
                                extra_headers: Vec::new(),
                                body: b"{\"error\":\"invalid_grant\"}".to_vec(),
                            });
                        }
                        if !client_valid && !eff_client_id.starts_with("nemo_cid_") {
                            return Some(OAuthResponse {
                                status: 401,
                                content_type: "application/json",
                                extra_headers: Vec::new(),
                                body: b"{\"error\":\"invalid_client\"}".to_vec(),
                            });
                        }
                        let access_token = sign_stateless("at", now_secs() + 86400, &secret);
                        let new_refresh_token =
                            sign_stateless("rt", now_secs() + 2592000, &secret);
                        let resp = serde_json::json!({
                            "access_token": access_token,
                            "token_type": "Bearer",
                            "expires_in": 86400,
                            "refresh_token": new_refresh_token,
                            "scope": "mcp"
                        });
                        return Some(OAuthResponse {
                            status: 200,
                            content_type: "application/json",
                            extra_headers: Vec::new(),
                            body: serde_json::to_vec(&resp).unwrap_or_default(),
                        });
                    }
                    _ => {
                        if !client_valid {
                            return Some(OAuthResponse {
                                status: 401,
                                content_type: "application/json",
                                extra_headers: Vec::new(),
                                body: b"{\"error\":\"invalid_client\"}".to_vec(),
                            });
                        }
                        return Some(OAuthResponse {
                            status: 400,
                            content_type: "application/json",
                            extra_headers: Vec::new(),
                            body: b"{\"error\":\"unsupported_grant_type\"}".to_vec(),
                        })
                    }
                }
            }
            Some(OAuthResponse {
                status: 400,
                content_type: "application/json",
                extra_headers: Vec::new(),
                body: b"{\"error\":\"invalid_request\"}".to_vec(),
            })
        }
        _ => None,
    }
}

pub fn extract_basic_auth_from_header(auth_header: &str) -> Option<(String, String)> {
    let b64 = auth_header
        .strip_prefix("Basic ")
        .unwrap_or(auth_header)
        .trim();
    let decoded = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let s = std::str::from_utf8(&decoded).ok()?;
    let mut parts = s.splitn(2, ':');
    let cid = url_decode(parts.next()?);
    let csec = url_decode(parts.next()?);
    Some((cid, csec))
}

pub fn verify_pkce(code_verifier: &str, code_challenge: &str) -> bool {
    let challenge = b64url_no_pad(&sha256_bytes(code_verifier.as_bytes()));
    constant_time_eq(challenge.as_bytes(), code_challenge.as_bytes())
}

fn sign_stateless(kind: &str, secs: u64, secret: &str) -> String {
    let msg = format!("{}:{}", kind, secs);
    let sig = hmac_sha256_hex(secret.as_bytes(), msg.as_bytes());
    format!("{}:{}:{}", kind, secs, sig)
}

fn verify_stateless(token: &str, kind: &str, max_age: u64, secret: &str) -> bool {
    let parts: Vec<&str> = token.splitn(3, ':').collect();
    if parts.len() != 3 {
        return false;
    }
    let k = parts[0];
    let ts: u64 = match parts[1].parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let sig = parts[2];
    if k != kind {
        return false;
    }
    if now_secs().saturating_sub(ts) > max_age {
        return false;
    }
    let msg = format!("{}:{}", kind, ts);
    let expect = hmac_sha256_hex(secret.as_bytes(), msg.as_bytes());
    constant_time_eq(sig.as_bytes(), expect.as_bytes())
}

/// Valida un token Bearer: acepta el `NEMO_GATE_TOKEN` de respaldo o un access
/// token OAuth emitido por este servidor (stateless, tipo "at").
pub fn validate_oauth_token(token: &str) -> bool {
    let secret = match auth_token() {
        Ok(s) => s,
        Err(_) => return false,
    };
    if constant_time_eq(token.as_bytes(), secret.as_bytes()) {
        return true;
    }
    verify_stateless(token, "at", 86400, &secret)
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_resource_is_pure_json_and_has_authorization_servers() {
        let resp = handle_oauth_route(
            "GET",
            "/.well-known/oauth-protected-resource",
            "",
            b"",
            "",
            None,
            None,
            "https://example.com",
        );
        assert!(resp.is_some());
        let resp = match resp {
            Some(r) => r,
            None => return,
        };
        let body = String::from_utf8_lossy(&resp.body);
        assert!(!body.starts_with("HTTP/1.1"), "body no debe comenzar con linea de estado HTTP");
        assert!(
            body.contains("\"resource\":\"https://example.com/mcp\""),
            "resource debe apuntar a <base_url>/mcp"
        );
        let mut es_json_valido = false;
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
            es_json_valido = true;
            if let Some(servers) = v.get("authorization_servers").and_then(|s| s.as_array()) {
                assert!(!servers.is_empty(), "authorization_servers no debe estar vacia");
            }
        }
        assert!(es_json_valido, "body no es JSON valido");
    }

    #[test]
    fn basic_auth_parses_with_and_without_prefix() {
        let b64 = base64::engine::general_purpose::STANDARD.encode("nemo_cid_1:secret_abc");
        let with_prefix = format!("Basic {}", b64);
        assert_eq!(
            extract_basic_auth_from_header(&with_prefix),
            Some(("nemo_cid_1".to_string(), "secret_abc".to_string()))
        );
        assert_eq!(
            extract_basic_auth_from_header(&b64),
            Some(("nemo_cid_1".to_string(), "secret_abc".to_string()))
        );
    }

    #[test]
    fn stateless_client_secret_is_deterministic() {
        let s1 = derive_client_secret("nemo_cid_123_1", "test_master_secret_32_chars_minimum");
        let s2 = derive_client_secret("nemo_cid_123_1", "test_master_secret_32_chars_minimum");
        let s3 = derive_client_secret("nemo_cid_123_2", "test_master_secret_32_chars_minimum");
        assert_eq!(s1, s2);
        assert_ne!(s1, s3);
        assert_eq!(s1.len(), 64);
    }
}
