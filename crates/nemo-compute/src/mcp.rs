#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Schemas y parámetros de las 4 herramientas MCP de `nemo-compute`:
//! `compute_exact`, `compute_binary`, `compute_math`, `compute_sim`.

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
    #[serde(default)]
    pub timeout_ms: Option<u64>,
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
    #[serde(default)]
    pub timeout_ms: Option<u64>,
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
    #[serde(default)]
    pub timeout_ms: Option<u64>,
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

fn exact_input_schema() -> Value {
    serde_json::json!({
        "type": "object",
        "required": ["input"],
        "properties": {
            "timeout_ms": { "type": "integer", "minimum": 1, "maximum": 30000 },
            "input": {
                "type": "object",
                "properties": {
                    "op": { "type": "string", "enum": ["bps_withholding", "sum", "percentile"] },
                    "direction": { "type": "string", "enum": ["gross_to_net", "net_to_gross"] },
                    "rate_bps": { "type": "integer", "minimum": 0, "maximum": 9999 },
                    "gross": { "type": "integer" },
                    "net": { "type": "integer" },
                    "values": { "type": "array", "items": { "type": "integer" } },
                    "percentile_p": { "type": "number", "minimum": 0, "maximum": 100 }
                }
            }
        }
    })
}

fn binary_input_schema() -> Value {
    serde_json::json!({
        "type": "object",
        "required": ["input"],
        "properties": {
            "timeout_ms": { "type": "integer", "minimum": 1, "maximum": 30000 },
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

fn math_input_schema() -> Value {
    serde_json::json!({
        "type": "object",
        "required": ["input"],
        "properties": {
            "timeout_ms": { "type": "integer", "minimum": 1, "maximum": 30000 },
            "input": {
                "type": "object",
                "required": ["op"],
                "properties": {
                    "op": { "type": "string", "enum": ["mean","std_dev","min","max","p50","p90","p95","dot_product","cosine_similarity","mat_mul","linear_regression"] },
                    "a": { "type": "array", "items": { "type": "number" } },
                    "b": { "type": "array", "items": { "type": "number" } },
                    "matrix_a": { "type": "array", "items": { "type": "number" } },
                    "matrix_b": { "type": "array", "items": { "type": "number" } },
                    "rows_a": { "type": "integer", "minimum": 1 },
                    "cols_a": { "type": "integer", "minimum": 1 },
                    "cols_b": { "type": "integer", "minimum": 1 }
                }
            }
        }
    })
}

fn sim_input_schema() -> Value {
    serde_json::json!({
        "type": "object",
        "required": ["input"],
        "properties": {
            "timeout_ms": { "type": "integer", "minimum": 1, "maximum": 30000 },
            "input": {
                "type": "object",
                "required": ["seed", "iterations", "distribution"],
                "properties": {
                    "seed": { "type": "integer" },
                    "iterations": { "type": "integer", "minimum": 1 },
                    "bounds": { "type": "string", "enum": ["unbounded", "non_negative"] },
                    "distribution": { "type": "string", "enum": ["triangular", "normal"] },
                    "triangular": { "type": "array", "items": { "type": "number" }, "minItems": 3, "maxItems": 3 },
                    "normal": { "type": "array", "items": { "type": "number" }, "minItems": 2, "maxItems": 2 }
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
            description: "Aritmética entera exacta i128: conversión por basis points, sumas y percentiles",
            input_schema: exact_input_schema(),
        },
        ComputeToolSchema {
            name: "compute_binary",
            description: "SHA-256, conteo de líneas, búsqueda de patrones AVX2 y base64/hex",
            input_schema: binary_input_schema(),
        },
        ComputeToolSchema {
            name: "compute_math",
            description: "Estadística, producto punto/coseno AVX2+FMA, matmul tiled y regresión lineal sobre RAYON2",
            input_schema: math_input_schema(),
        },
        ComputeToolSchema {
            name: "compute_sim",
            description: "Monte Carlo determinista paralelo (SplitMix64 contador) triangular/normal",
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
            serde_json::to_value(ComputeExactResult { output })
                .map_err(|e| ComputeError::Invalid(format!("serialización compute_exact: {e}")))
        }
        "compute_binary" => {
            let p: ComputeBinaryParams = serde_json::from_value(arguments).map_err(|e| {
                ComputeError::Invalid(format!("compute_binary params inválidos: {e}"))
            })?;
            let output = crate::binary::compute_binary(&p.input)?;
            serde_json::to_value(ComputeBinaryResult { output })
                .map_err(|e| ComputeError::Invalid(format!("serialización compute_binary: {e}")))
        }
        "compute_math" => {
            let p: ComputeMathParams = serde_json::from_value(arguments).map_err(|e| {
                ComputeError::Invalid(format!("compute_math params inválidos: {e}"))
            })?;
            let output = crate::math::compute_math_with_cancel(&p.input, cancel_flag)?;
            serde_json::to_value(ComputeMathResult { output })
                .map_err(|e| ComputeError::Invalid(format!("serialización compute_math: {e}")))
        }
        "compute_sim" => {
            let p: ComputeSimParams = serde_json::from_value(arguments).map_err(|e| {
                ComputeError::Invalid(format!("compute_sim params inválidos: {e}"))
            })?;
            let output = crate::sim::compute_sim(&p.input, cancel_flag)?;
            serde_json::to_value(ComputeSimResult { output })
                .map_err(|e| ComputeError::Invalid(format!("serialización compute_sim: {e}")))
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
    fn compute_tool_schemas_has_four_and_root_timeout_ms() {
        let schemas = match compute_tool_schemas() {
            Ok(s) => s,
            Err(e) => unreachable!("{e:?}"),
        };
        assert_eq!(schemas.len(), 4);
        for s in &schemas {
            assert_eq!(s.input_schema.get("type").and_then(|v| v.as_str()), Some("object"));
            let has_timeout = s
                .input_schema
                .get("properties")
                .and_then(|p| p.get("timeout_ms"))
                .is_some();
            assert!(has_timeout, "schema {} debe tener timeout_ms en raiz", s.name);
        }
    }
}
