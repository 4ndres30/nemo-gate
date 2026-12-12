#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Schemas y parámetros de las 4 herramientas MCP de `nemo-compute`:
//! `compute_exact`, `compute_binary`, `compute_math`, `compute_sim`.
//! Los `inputSchema` se construyen manualmente (sin `schemars::schema_for!`)
//! porque los tipos internos usan `i128`, que no implementa `JsonSchema`.

use crate::{
    binary::BinaryInput,
    error::ComputeError,
    exact::ExactInput,
    math::MathInput,
    sim::SimInput,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Parámetros de la herramienta MCP `compute_exact`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ComputeExactParams {
    pub input: ExactInput,
}

/// Resultado de `compute_exact`.
#[derive(Debug, Clone, Serialize)]
pub struct ComputeExactResult {
    pub output: crate::exact::ExactOutput,
}

/// Parámetros de la herramienta MCP `compute_binary`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ComputeBinaryParams {
    pub input: BinaryInput,
}

/// Resultado de `compute_binary`.
#[derive(Debug, Clone, Serialize)]
pub struct ComputeBinaryResult {
    pub output: crate::binary::BinaryOutput,
}

/// Parámetros de la herramienta MCP `compute_math`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ComputeMathParams {
    pub input: MathInput,
}

/// Resultado de `compute_math`.
#[derive(Debug, Clone, Serialize)]
pub struct ComputeMathResult {
    pub output: crate::math::MathOutput,
}

/// Parámetros de la herramienta MCP `compute_sim`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ComputeSimParams {
    pub input: SimInput,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// Resultado de `compute_sim`.
#[derive(Debug, Clone, Serialize)]
pub struct ComputeSimResult {
    pub output: crate::sim::SimOutput,
}

/// Registro de esquemas JSON de las 4 herramientas MCP de cómputo.
#[derive(Debug, Clone, Serialize)]
pub struct ComputeToolSchema {
    pub name: &'static str,
    pub description: &'static str,
    #[serde(rename = "inputSchema")]
    pub input_schema: serde_json::Value,
}

/// Esquema JSON manual de `compute_exact`.
fn exact_input_schema() -> Value {
    serde_json::json!({
        "type": "object",
        "required": ["input"],
        "properties": {
            "input": {
                "type": "object",
                "required": ["mode", "retencion_bps"],
                "properties": {
                    "mode": { "type": "string", "enum": ["gross_to_net", "net_to_gross"] },
                    "retencion_bps": { "type": "integer", "minimum": 0, "maximum": 9999 },
                    "bruto": { "type": "integer" },
                    "liquido": { "type": "integer" }
                }
            }
        }
    })
}

/// Esquema JSON manual de `compute_binary`.
fn binary_input_schema() -> Value {
    serde_json::json!({
        "type": "object",
        "required": ["input"],
        "properties": {
            "input": {
                "type": "object",
                "required": ["op", "data"],
                "properties": {
                    "op": { "type": "string", "enum": ["sha256","count_lines","find_pattern","base64_encode","base64_decode","hex_encode","hex_decode"] },
                    "data": { "type": "string", "contentEncoding": "base64" },
                    "pattern": { "type": "string" },
                    "max_hits": { "type": "integer", "minimum": 0 }
                }
            }
        }
    })
}

/// Esquema JSON manual de `compute_math`.
fn math_input_schema() -> Value {
    serde_json::json!({
        "type": "object",
        "required": ["input"],
        "properties": {
            "input": {
                "type": "object",
                "required": ["op"],
                "properties": {
                    "op": { "type": "string", "enum": ["mean","std_dev","min","max","p50","p90","p95","dot_product","cosine_similarity","mat_mul","linear_regression"] },
                    "a": { "type": "array", "items": { "type": "number" } },
                    "b": { "type": "array", "items": { "type": "number" } },
                    "matrix_a": { "type": "array", "items": { "type": "number" } },
                    "matrix_b": { "type": "array", "items": { "type": "number" } },
                    "rows_a": { "type": "integer" },
                    "cols_a": { "type": "integer" },
                    "cols_b": { "type": "integer" }
                }
            }
        }
    })
}

/// Esquema JSON manual de `compute_sim`.
fn sim_input_schema() -> Value {
    serde_json::json!({
        "type": "object",
        "required": ["input"],
        "properties": {
            "input": {
                "type": "object",
                "required": ["seed","iterations","scenario","distribution"],
                "properties": {
                    "seed": { "type": "integer" },
                    "iterations": { "type": "integer" },
                    "scenario": { "type": "string", "enum": ["cash_flow","clinical_session"] },
                    "distribution": { "type": "string", "enum": ["triangular","normal"] },
                    "triangular": { "type": "array", "items": { "type": "number" } },
                    "normal": { "type": "array", "items": { "type": "number" } },
                    "timeout_ms": { "type": "integer" }
                }
            }
        }
    })
}

/// Devuelve los esquemas JSON de las 4 herramientas de cómputo.
pub fn compute_tool_schemas() -> Result<Vec<ComputeToolSchema>, ComputeError> {
    Ok(vec![
        ComputeToolSchema {
            name: "compute_exact",
            description: "Aritmética entera exacta i128: boleta de honorarios Ley 21.133, sumas y percentiles",
            input_schema: exact_input_schema(),
        },
        ComputeToolSchema {
            name: "compute_binary",
            description: "SHA-256, conteo de líneas, búsqueda de patrones AVX2, base64/hex",
            input_schema: binary_input_schema(),
        },
        ComputeToolSchema {
            name: "compute_math",
            description: "Estadística, coseno, matmul y regresión lineal sobre pool RAYON2 (2 hilos)",
            input_schema: math_input_schema(),
        },
        ComputeToolSchema {
            name: "compute_sim",
            description: "Monte Carlo determinista con semilla (flujo de caja / sesiones clínicas)",
            input_schema: sim_input_schema(),
        },
    ])
}

/// Ejecuta una herramienta de cómputo por nombre y devuelve el resultado como `Value`.
pub fn dispatch_compute_tool(
    name: &str,
    arguments: Value,
    cancel_flag: &crate::guardrails::CancelFlag,
) -> Result<Value, ComputeError> {
    match name {
        "compute_exact" => {
            let p: ComputeExactParams = serde_json::from_value(arguments).map_err(|e| {
                ComputeError::Invalid(format!("compute_exact params inválidos: {e}"))
            })?;
            let output = crate::exact::compute_exact(&p.input)?;
            Ok(serde_json::to_value(ComputeExactResult { output }).map_err(|e| {
                ComputeError::Invalid(format!("serialización compute_exact: {e}"))
            })?)
        }
        "compute_binary" => {
            let p: ComputeBinaryParams = serde_json::from_value(arguments).map_err(|e| {
                ComputeError::Invalid(format!("compute_binary params inválidos: {e}"))
            })?;
            let output = crate::binary::compute_binary(&p.input)?;
            Ok(serde_json::to_value(ComputeBinaryResult { output }).map_err(|e| {
                ComputeError::Invalid(format!("serialización compute_binary: {e}"))
            })?)
        }
        "compute_math" => {
            let p: ComputeMathParams = serde_json::from_value(arguments).map_err(|e| {
                ComputeError::Invalid(format!("compute_math params inválidos: {e}"))
            })?;
            let output = crate::math::compute_math(&p.input)?;
            Ok(serde_json::to_value(ComputeMathResult { output }).map_err(|e| {
                ComputeError::Invalid(format!("serialización compute_math: {e}"))
            })?)
        }
        "compute_sim" => {
            let p: ComputeSimParams = serde_json::from_value(arguments).map_err(|e| {
                ComputeError::Invalid(format!("compute_sim params inválidos: {e}"))
            })?;
            let output = crate::sim::compute_sim(&p.input, cancel_flag)?;
            Ok(serde_json::to_value(ComputeSimResult { output }).map_err(|e| {
                ComputeError::Invalid(format!("serialización compute_sim: {e}"))
            })?)
        }
        other => Err(ComputeError::UnsupportedOp(format!(
            "herramienta de cómputo desconocida: {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_tool_schemas_has_four() {
        let schemas = match compute_tool_schemas() {
            Ok(s) => s,
            Err(e) => unreachable!("{e:?}"),
        };
        assert_eq!(schemas.len(), 4);
        let names: Vec<&str> = schemas.iter().map(|s| s.name).collect();
        assert!(names.contains(&"compute_exact"));
        assert!(names.contains(&"compute_binary"));
        assert!(names.contains(&"compute_math"));
        assert!(names.contains(&"compute_sim"));
    }

    #[test]
    fn compute_tool_schemas_are_objects() {
        for s in match compute_tool_schemas() {
            Ok(s) => s,
            Err(e) => unreachable!("{e:?}"),
        } {
            let schema = s.input_schema;
            assert_eq!(schema.get("type").and_then(|v| v.as_str()), Some("object"));
            assert!(schema.get("properties").is_some());
        }
    }
}
