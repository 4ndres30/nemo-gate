//! Serializacion JSON-RPC 2.0 y normalizacion de JSON Schema para clientes MCP.

use nemo_core::error::GateError;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Respuesta JSON-RPC 2.0. `result` y `error` nunca se serializan a la vez.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

/// Error JSON-RPC 2.0.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

pub fn to_value<T: serde::Serialize>(v: T) -> Result<Value, GateError> {
    serde_json::to_value(&v).map_err(|error| {
        GateError::GithubApi(format!("serializacion fallo: {error}"))
    })
}

pub(super) fn from_value<T: serde::de::DeserializeOwned>(v: Value) -> Result<T, GateError> {
    serde_json::from_value(v).map_err(|error| {
        GateError::GithubApi(format!("deserializacion fallo: {error}"))
    })
}

/// Normaliza un esquema JSON Schema para ser 100% compatible con Gemini Web
/// y compacto para el presupuesto MCP (`<= 15360` bytes en `tools/list`):
/// - Elimina metadatos redundantes (`$schema`, `title`, `format`, `default`, `description`, rangos numericos/longitud).
/// - Convierte `type` arrays como `["integer","null"]` a un solo tipo (quita `null`).
pub(super) fn normalize_json_schema(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                if matches!(
                    k.as_str(),
                    "$schema"
                        | "title"
                        | "format"
                        | "default"
                        | "description"
                        | "minimum"
                        | "maximum"
                        | "minItems"
                        | "maxItems"
                        | "minLength"
                        | "maxLength"
                ) {
                    continue;
                }
                if k == "type" {
                    if let Some(t) = normalize_type(v) {
                        out.insert(k, t);
                    }
                    continue;
                }
                out.insert(k, normalize_json_schema(v));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(normalize_json_schema).collect()),
        other => other,
    }
}

/// Compacta una entrada de herramienta MCP (descripcion <= 80 chars e `inputSchema` normalizado)
/// para garantizar el presupuesto global `<= 15360` bytes en `tools/list`.
pub(super) fn compact_tool_entry(value: Value) -> Value {
    let Value::Object(mut map) = value else {
        return value;
    };
    if let Some(Value::String(desc)) = map.get_mut("description") {
        let first_line = desc.lines().next().unwrap_or("").trim();
        let truncated: String = if first_line.chars().count() > 80 {
            let mut s: String = first_line.chars().take(77).collect();
            s.push_str("...");
            s
        } else {
            first_line.to_string()
        };
        *desc = truncated;
    }
    if let Some(schema) = map.remove("inputSchema") {
        map.insert("inputSchema".to_string(), normalize_json_schema(schema));
    }
    Value::Object(map)
}

/// Normaliza el valor de la palabra clave `type`: quita variantes `null` de
/// arrays tipo `["integer","null"]` dejando un solo tipo concreto.
fn normalize_type(v: Value) -> Option<Value> {
    match v {
        Value::Array(arr) => {
            let types: Vec<String> = arr
                .into_iter()
                .filter_map(|t| {
                    if let Value::String(s) = t {
                        if s != "null" {
                            Some(s)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                })
                .collect();
            match types.len() {
                0 => None,
                _ => Some(Value::String(types[0].clone())),
            }
        }
        other => Some(other),
    }
}
