#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Códigos de error máquina del cómputo (Gate G2).
///
/// Cada variante lleva un código fijo `E_COMPUTE_*` usable como clave de
/// diagnóstico tanto en JSON-RPC/MCP como en trazas de auditoría.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(deny_unknown_fields)]
pub enum ComputeError {
    #[error("E_COMPUTE_RAM_LIMIT: {0}")]
    RamLimitExceeded(String),
    #[error("E_COMPUTE_NOSHELL: {0}")]
    UnsupportedOp(String),
    #[error("E_COMPUTE_TIMEOUT: {0}")]
    Timeout(String),
    #[error("E_COMPUTE_INVALID: {0}")]
    Invalid(String),
}

impl ComputeError {
    /// Devuelve el código máquina asociado a esta variante de error.
    pub fn code(&self) -> &'static str {
        match self {
            ComputeError::RamLimitExceeded(_) => "E_COMPUTE_RAM_LIMIT",
            ComputeError::UnsupportedOp(_) => "E_COMPUTE_NOSHELL",
            ComputeError::Timeout(_) => "E_COMPUTE_TIMEOUT",
            ComputeError::Invalid(_) => "E_COMPUTE_INVALID",
        }
    }
}
