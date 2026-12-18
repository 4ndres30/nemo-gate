#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Auditoría de solo lectura de Meta Graph API y WhatsApp Business Platform (WABA).
//! Lee credenciales estrictamente desde variables de entorno del host (`META_*`) y nunca
//! expone secretos (`META_SYSTEM_USER_TOKEN`, `META_APP_SECRET`) en respuestas ni errores.

use nemo_core::error::GateError;
use serde::Deserialize;
use serde_json::{json, Value};
use std::env;
use std::time::Duration;

const GRAPH_BASE: &str = "https://graph.facebook.com";
const DEFAULT_GRAPH_VERSION: &str = "v23.0";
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
                    "description": "ID numérico de la app de Meta (opcional; por defecto usa META_APP_ID)."
                },
                "business_id": {
                    "type": "string",
                    "description": "ID numérico del Business Manager (opcional; por defecto usa META_BUSINESS_ID)."
                },
                "waba_id": {
                    "type": "string",
                    "description": "ID numérico de la cuenta WhatsApp Business (opcional; por defecto usa META_WABA_ID)."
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
    match non_empty_env("META_GRAPH_VERSION") {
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

fn require_env(key: &str) -> Result<String, GateError> {
    non_empty_env(key).ok_or_else(|| {
        GateError::PolicyDenied(format!(
            "E_META_CONFIG: falta variable de entorno {key} en el servicio nemo-gate"
        ))
    })
}

fn resolve_id_or_env(explicit: Option<&str>, env_key: &str, field: &str) -> Result<String, GateError> {
    if let Some(val) = explicit {
        return Ok(validate_numeric_id(field, val)?.to_string());
    }
    let from_env = require_env(env_key)?;
    Ok(validate_numeric_id(field, &from_env)?.to_string())
}

/// Despachador principal de `meta_graph`.
pub async fn handle_meta_graph(params: Value) -> Result<Value, GateError> {
    let parsed: MetaGraphParams = serde_json::from_value(params)
        .map_err(|e| GateError::InvalidParams(format!("parametros meta_graph invalidos: {e}")))?;

    let version = resolve_graph_version()?;

    if parsed.action == MetaGraphAction::ConfigStatus {
        return Ok(json!({
            "action": "config_status",
            "graph_version": version,
            "env_present": {
                "META_SYSTEM_USER_TOKEN": non_empty_env("META_SYSTEM_USER_TOKEN").is_some(),
                "META_APP_ID": non_empty_env("META_APP_ID").is_some(),
                "META_APP_SECRET": non_empty_env("META_APP_SECRET").is_some(),
                "META_BUSINESS_ID": non_empty_env("META_BUSINESS_ID").is_some(),
                "META_WABA_ID": non_empty_env("META_WABA_ID").is_some(),
                "META_GRAPH_VERSION": non_empty_env("META_GRAPH_VERSION").is_some(),
            }
        }));
    }

    let client = build_http_client()?;

    match parsed.action {
        MetaGraphAction::ConfigStatus => unreachable!(),
        MetaGraphAction::DebugToken => {
            let sys_token = require_env("META_SYSTEM_USER_TOKEN")?;
            let app_id = resolve_id_or_env(parsed.app_id.as_deref(), "META_APP_ID", "app_id")?;
            let app_secret = require_env("META_APP_SECRET")?;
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
            let app_id = resolve_id_or_env(parsed.app_id.as_deref(), "META_APP_ID", "app_id")?;
            let app_secret = require_env("META_APP_SECRET")?;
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
            let sys_token = require_env("META_SYSTEM_USER_TOKEN")?;
            let secrets = [sys_token.as_str()];
            let explicit_waba = parsed
                .waba_id
                .as_deref()
                .map(|v| validate_numeric_id("waba_id", v).map(str::to_string))
                .transpose()?;
            let env_waba = non_empty_env("META_WABA_ID")
                .map(|v| validate_numeric_id("META_WABA_ID", &v).map(str::to_string))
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

            let business_id = resolve_id_or_env(
                parsed.business_id.as_deref(),
                "META_BUSINESS_ID",
                "business_id",
            )?;
            let url = format!("{GRAPH_BASE}/{version}/{business_id}/owned_whatsapp_business_accounts");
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
            let sys_token = require_env("META_SYSTEM_USER_TOKEN")?;
            let waba_id = resolve_id_or_env(parsed.waba_id.as_deref(), "META_WABA_ID", "waba_id")?;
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
            let sys_token = require_env("META_SYSTEM_USER_TOKEN")?;
            let waba_id = resolve_id_or_env(parsed.waba_id.as_deref(), "META_WABA_ID", "waba_id")?;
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
        assert_eq!(validate_graph_version("v23.0").ok().as_deref(), Some("v23.0"));
        assert!(validate_graph_version("23.0").is_err());
        assert!(validate_graph_version("v23.0/../evil").is_err());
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
            assert!(val["env_present"].is_object());
        }
    }
}
