#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Auditoría de solo lectura de Meta Graph API y WhatsApp Business Platform (WABA).
//! Resuelve credenciales desde variables de entorno (`META_*` / fallback `WA_*`) o desde
//! `~/.config/wa-silicio/meta.env` (override con `META_ENV_FILE`) estrictamente en memoria,
//! sin exponer secretos en respuestas ni errores.

use nemo_core::error::GateError;
use serde::Deserialize;
use serde_json::{json, Value};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

const GRAPH_BASE: &str = "https://graph.facebook.com";
const DEFAULT_GRAPH_VERSION: &str = "v27.0";
const HTTP_TIMEOUT_SECS: u64 = 15;
const DEFAULT_TEMPLATE_LIMIT: u16 = 50;
const MAX_TEMPLATE_LIMIT: u16 = 100;

/// Acciones de solo lectura soportadas por `meta_graph`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetaGraphAction {
    ConfigStatus,
    DebugToken,
    AppInspect,
    WabaStatus,
    WabaWebhooks,
    TemplatesList,
}

/// Parámetros de la herramienta MCP `meta_graph`.
#[derive(Debug, Clone, Deserialize)]
pub struct MetaGraphParams {
    pub action: MetaGraphAction,
    #[serde(default)]
    pub app_id: Option<String>,
    #[serde(default)]
    pub business_id: Option<String>,
    #[serde(default)]
    pub waba_id: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
}

/// Esquema JSON-RPC MCP de la herramienta `meta_graph`.
pub fn meta_graph_tool_schema() -> Value {
    json!({
        "name": "meta_graph",
        "description": "Auditoría de solo lectura de Meta Graph API y WhatsApp Business (config_status, debug_token, app_inspect, waba_status, waba_webhooks, templates_list) sin exponer secretos",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "config_status",
                        "debug_token",
                        "app_inspect",
                        "waba_status",
                        "waba_webhooks",
                        "templates_list"
                    ],
                    "description": "Acción de solo lectura a ejecutar contra Meta Graph API."
                },
                "app_id": {
                    "type": "string",
                    "description": "ID numérico de la app de Meta (opcional; por defecto usa META_APP_ID / WA_APP_ID)."
                },
                "business_id": {
                    "type": "string",
                    "description": "ID numérico del Business Manager (opcional; por defecto usa META_BUSINESS_ID / WA_BUSINESS_ID)."
                },
                "waba_id": {
                    "type": "string",
                    "description": "ID numérico de la cuenta WhatsApp Business (opcional; por defecto usa META_WABA_ID / WA_WABA_ID)."
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "description": "Límite de registros para templates_list (por defecto 50, máx 100)."
                }
            },
            "required": ["action"],
            "additionalProperties": false
        }
    })
}

fn non_empty_env(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn default_meta_env_path() -> Option<PathBuf> {
    if let Some(explicit) = non_empty_env("META_ENV_FILE") {
        return Some(PathBuf::from(explicit));
    }
    non_empty_env("HOME").map(|home| PathBuf::from(home).join(".config/wa-silicio/meta.env"))
}

fn parse_env_file_value(content: &str, keys: &[&str]) -> Option<String> {
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let k = k.trim();
        if !keys.contains(&k) {
            continue;
        }
        let mut val = v.trim();
        if val.len() >= 2
            && ((val.starts_with('"') && val.ends_with('"'))
                || (val.starts_with('\'') && val.ends_with('\'')))
        {
            val = &val[1..val.len() - 1];
        }
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn resolve_setting(keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(val) = non_empty_env(key) {
            return Some(val);
        }
    }
    let path = default_meta_env_path()?;
    let content = fs::read_to_string(path).ok()?;
    parse_env_file_value(&content, keys)
}

fn require_setting(label: &str, keys: &[&str]) -> Result<String, GateError> {
    resolve_setting(keys).ok_or_else(|| {
        GateError::PolicyDenied(format!(
            "E_META_CONFIG: falta {label} (claves buscadas: {}) en entorno o ~/.config/wa-silicio/meta.env",
            keys.join(", ")
        ))
    })
}

fn validate_numeric_id<'a>(field: &str, value: &'a str) -> Result<&'a str, GateError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 32 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(GateError::InvalidParams(format!(
            "E_META_INVALID_ID: {field} debe ser un identificador numérico válido"
        )));
    }
    Ok(trimmed)
}

fn validate_graph_version(raw: &str) -> Result<String, GateError> {
    let v = raw.trim();
    let Some(rest) = v.strip_prefix('v') else {
        return Err(GateError::InvalidParams(
            "E_META_INVALID_VERSION: META_GRAPH_VERSION debe tener formato v<mayor>.<menor>"
                .to_string(),
        ));
    };
    let mut parts = rest.split('.');
    let major = parts.next().unwrap_or_default();
    let minor = parts.next().unwrap_or_default();
    let extra = parts.next();
    let valid = extra.is_none()
        && !major.is_empty()
        && !minor.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
        && minor.bytes().all(|b| b.is_ascii_digit());
    if !valid {
        return Err(GateError::InvalidParams(
            "E_META_INVALID_VERSION: META_GRAPH_VERSION debe tener formato v<mayor>.<menor>"
                .to_string(),
        ));
    }
    Ok(v.to_string())
}

fn resolve_graph_version() -> Result<String, GateError> {
    match resolve_setting(&["META_GRAPH_VERSION", "WA_GRAPH_VERSION"]) {
        Some(v) => validate_graph_version(&v),
        None => Ok(DEFAULT_GRAPH_VERSION.to_string()),
    }
}

fn redact_secrets(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    out
}

fn build_http_client() -> Result<reqwest::Client, GateError> {
    reqwest::Client::builder()
        .https_only(true)
        .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
        .user_agent("nemo-gate-meta-graph/0.1")
        .build()
        .map_err(|e| GateError::GithubApi(format!("E_META_HTTP_CLIENT: {e}")))
}

async fn graph_get(
    client: &reqwest::Client,
    url: &str,
    bearer_token: &str,
    query: &[(&str, &str)],
    secrets_to_redact: &[&str],
) -> Result<Value, GateError> {
    let resp = client
        .get(url)
        .bearer_auth(bearer_token)
        .query(query)
        .send()
        .await
        .map_err(|e| {
            GateError::GithubApi(format!(
                "E_META_NETWORK: {}",
                redact_secrets(&e.to_string(), secrets_to_redact)
            ))
        })?;

    let status = resp.status();
    let body_text = resp.text().await.map_err(|e| {
        GateError::GithubApi(format!(
            "E_META_BODY: {}",
            redact_secrets(&e.to_string(), secrets_to_redact)
        ))
    })?;

    let parsed: Value = serde_json::from_str(&body_text).unwrap_or_else(|_| {
        json!({
            "raw_body": redact_secrets(&body_text, secrets_to_redact)
        })
    });

    if !status.is_success() {
        let sanitized = redact_secrets(&parsed.to_string(), secrets_to_redact);
        return Err(GateError::GithubApi(format!(
            "E_META_API_HTTP_{}: {}",
            status.as_u16(),
            sanitized
        )));
    }

    Ok(parsed)
}

fn resolve_id_or_setting(
    explicit: Option<&str>,
    label: &str,
    keys: &[&str],
    field: &str,
) -> Result<String, GateError> {
    if let Some(val) = explicit {
        return Ok(validate_numeric_id(field, val)?.to_string());
    }
    let from_env = require_setting(label, keys)?;
    Ok(validate_numeric_id(field, &from_env)?.to_string())
}

const TOKEN_KEYS: &[&str] = &["META_SYSTEM_USER_TOKEN", "WA_ACCESS_TOKEN"];
const APP_ID_KEYS: &[&str] = &["META_APP_ID", "WA_APP_ID", "APP_ID"];
const APP_SECRET_KEYS: &[&str] = &["META_APP_SECRET", "WA_APP_SECRET"];
const BUSINESS_ID_KEYS: &[&str] = &["META_BUSINESS_ID", "WA_BUSINESS_ID"];
const WABA_ID_KEYS: &[&str] = &["META_WABA_ID", "WA_WABA_ID", "WABA_ID"];

/// Despachador principal de `meta_graph`.
pub async fn handle_meta_graph(params: Value) -> Result<Value, GateError> {
    let parsed: MetaGraphParams = serde_json::from_value(params)
        .map_err(|e| GateError::InvalidParams(format!("parametros meta_graph invalidos: {e}")))?;

    let version = resolve_graph_version()?;

    if parsed.action == MetaGraphAction::ConfigStatus {
        let meta_env_file_exists = default_meta_env_path().is_some_and(|p| p.is_file());
        return Ok(json!({
            "action": "config_status",
            "graph_version": version,
            "meta_env_file_exists": meta_env_file_exists,
            "resolved": {
                "token": resolve_setting(TOKEN_KEYS).is_some(),
                "app_id": resolve_setting(APP_ID_KEYS).is_some(),
                "app_secret": resolve_setting(APP_SECRET_KEYS).is_some(),
                "business_id": resolve_setting(BUSINESS_ID_KEYS).is_some(),
                "waba_id": resolve_setting(WABA_ID_KEYS).is_some(),
            }
        }));
    }

    let client = build_http_client()?;

    match parsed.action {
        MetaGraphAction::ConfigStatus => unreachable!(),
        MetaGraphAction::DebugToken => {
            let sys_token = require_setting("token Meta", TOKEN_KEYS)?;
            let app_id =
                resolve_id_or_setting(parsed.app_id.as_deref(), "app_id", APP_ID_KEYS, "app_id")?;
            let app_secret = require_setting("app_secret", APP_SECRET_KEYS)?;
            let app_token = format!("{app_id}|{app_secret}");
            let secrets = [sys_token.as_str(), app_secret.as_str(), app_token.as_str()];
            let url = format!("{GRAPH_BASE}/{version}/debug_token");
            let data = graph_get(
                &client,
                &url,
                &app_token,
                &[("input_token", sys_token.as_str())],
                &secrets,
            )
            .await?;
            Ok(json!({
                "action": "debug_token",
                "graph_version": version,
                "app_id": app_id,
                "result": data
            }))
        }
        MetaGraphAction::AppInspect => {
            let app_id =
                resolve_id_or_setting(parsed.app_id.as_deref(), "app_id", APP_ID_KEYS, "app_id")?;
            let app_secret = require_setting("app_secret", APP_SECRET_KEYS)?;
            let app_token = format!("{app_id}|{app_secret}");
            let secrets = [app_secret.as_str(), app_token.as_str()];

            let app_url = format!("{GRAPH_BASE}/{version}/{app_id}");
            let app_info = graph_get(
                &client,
                &app_url,
                &app_token,
                &[(
                    "fields",
                    "id,name,namespace,category,link,app_domains,privacy_policy_url,restrictions",
                )],
                &secrets,
            )
            .await?;

            let subs_url = format!("{GRAPH_BASE}/{version}/{app_id}/subscriptions");
            let subscriptions = graph_get(&client, &subs_url, &app_token, &[], &secrets).await?;

            Ok(json!({
                "action": "app_inspect",
                "graph_version": version,
                "app_id": app_id,
                "app": app_info,
                "webhook_subscriptions": subscriptions
            }))
        }
        MetaGraphAction::WabaStatus => {
            let sys_token = require_setting("token Meta", TOKEN_KEYS)?;
            let secrets = [sys_token.as_str()];
            let explicit_waba = parsed
                .waba_id
                .as_deref()
                .map(|v| validate_numeric_id("waba_id", v).map(str::to_string))
                .transpose()?;
            let env_waba = resolve_setting(WABA_ID_KEYS)
                .map(|v| validate_numeric_id("waba_id", &v).map(str::to_string))
                .transpose()?;
            let resolved_waba = explicit_waba.or(env_waba);

            if let Some(waba_id) = resolved_waba {
                let waba_url = format!("{GRAPH_BASE}/{version}/{waba_id}");
                let waba = graph_get(
                    &client,
                    &waba_url,
                    &sys_token,
                    &[(
                        "fields",
                        "id,name,currency,timezone_id,message_template_namespace,account_review_status,business_verification_status",
                    )],
                    &secrets,
                )
                .await?;
                let phones_url = format!("{GRAPH_BASE}/{version}/{waba_id}/phone_numbers");
                let phone_numbers = graph_get(
                    &client,
                    &phones_url,
                    &sys_token,
                    &[(
                        "fields",
                        "id,display_phone_number,verified_name,quality_rating,status,code_verification_status,name_status,platform_type,throughput",
                    )],
                    &secrets,
                )
                .await?;
                return Ok(json!({
                    "action": "waba_status",
                    "graph_version": version,
                    "waba_id": waba_id,
                    "waba": waba,
                    "phone_numbers": phone_numbers
                }));
            }

            let business_id = resolve_id_or_setting(
                parsed.business_id.as_deref(),
                "business_id",
                BUSINESS_ID_KEYS,
                "business_id",
            )?;
            let url =
                format!("{GRAPH_BASE}/{version}/{business_id}/owned_whatsapp_business_accounts");
            let accounts = graph_get(
                &client,
                &url,
                &sys_token,
                &[(
                    "fields",
                    "id,name,currency,timezone_id,account_review_status,business_verification_status",
                )],
                &secrets,
            )
            .await?;
            Ok(json!({
                "action": "waba_status",
                "graph_version": version,
                "business_id": business_id,
                "owned_whatsapp_business_accounts": accounts
            }))
        }
        MetaGraphAction::WabaWebhooks => {
            let sys_token = require_setting("token Meta", TOKEN_KEYS)?;
            let waba_id = resolve_id_or_setting(
                parsed.waba_id.as_deref(),
                "waba_id",
                WABA_ID_KEYS,
                "waba_id",
            )?;
            let secrets = [sys_token.as_str()];
            let url = format!("{GRAPH_BASE}/{version}/{waba_id}/subscribed_apps");
            let subscribed_apps = graph_get(&client, &url, &sys_token, &[], &secrets).await?;
            Ok(json!({
                "action": "waba_webhooks",
                "graph_version": version,
                "waba_id": waba_id,
                "subscribed_apps": subscribed_apps
            }))
        }
        MetaGraphAction::TemplatesList => {
            let sys_token = require_setting("token Meta", TOKEN_KEYS)?;
            let waba_id = resolve_id_or_setting(
                parsed.waba_id.as_deref(),
                "waba_id",
                WABA_ID_KEYS,
                "waba_id",
            )?;
            let limit = parsed
                .limit
                .unwrap_or(DEFAULT_TEMPLATE_LIMIT)
                .clamp(1, MAX_TEMPLATE_LIMIT);
            let limit_str = limit.to_string();
            let secrets = [sys_token.as_str()];
            let url = format!("{GRAPH_BASE}/{version}/{waba_id}/message_templates");
            let templates = graph_get(
                &client,
                &url,
                &sys_token,
                &[
                    (
                        "fields",
                        "id,name,status,category,language,rejected_reason",
                    ),
                    ("limit", limit_str.as_str()),
                ],
                &secrets,
            )
            .await?;
            Ok(json!({
                "action": "templates_list",
                "graph_version": version,
                "waba_id": waba_id,
                "limit": limit,
                "templates": templates
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_has_expected_name_and_actions() {
        let schema = meta_graph_tool_schema();
        assert_eq!(schema["name"], "meta_graph");
        let actions = schema["inputSchema"]["properties"]["action"]["enum"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert_eq!(actions.len(), 6);
    }

    #[test]
    fn numeric_id_rejects_traversal_and_non_digits() {
        assert!(validate_numeric_id("app_id", "123456789012345").is_ok());
        assert!(validate_numeric_id("app_id", "").is_err());
        assert!(validate_numeric_id("app_id", "../me").is_err());
        assert!(validate_numeric_id("app_id", "123?fields=secret").is_err());
    }

    #[test]
    fn graph_version_validation_works() {
        assert_eq!(validate_graph_version("v27.0").ok().as_deref(), Some("v27.0"));
        assert!(validate_graph_version("27.0").is_err());
        assert!(validate_graph_version("v27.0/../evil").is_err());
    }

    #[test]
    fn parse_env_file_supports_quotes_and_export() {
        let sample = "# comment\nexport WA_ACCESS_TOKEN=\"tok_123\"\nWA_APP_SECRET='sec_456'\n";
        assert_eq!(
            parse_env_file_value(sample, TOKEN_KEYS).as_deref(),
            Some("tok_123")
        );
        assert_eq!(
            parse_env_file_value(sample, APP_SECRET_KEYS).as_deref(),
            Some("sec_456")
        );
        assert_eq!(parse_env_file_value(sample, BUSINESS_ID_KEYS), None);
    }

    #[test]
    fn redact_secrets_strips_tokens() {
        let raw = "error with EAA_SECRET_TOKEN and APP_SECRET_XYZ in payload";
        let clean = redact_secrets(raw, &["EAA_SECRET_TOKEN", "APP_SECRET_XYZ"]);
        assert!(!clean.contains("EAA_SECRET_TOKEN"));
        assert!(!clean.contains("APP_SECRET_XYZ"));
        assert!(clean.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn config_status_succeeds_without_network() {
        let res = handle_meta_graph(json!({ "action": "config_status" })).await;
        assert!(res.is_ok());
        if let Ok(val) = res {
            assert_eq!(val["action"], "config_status");
            assert_eq!(val["graph_version"], "v27.0");
            assert!(val["resolved"].is_object());
        }
    }
}
