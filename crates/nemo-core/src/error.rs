#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Códigos de error máquina del gate `nemo-gate`.
///
/// Cada variante lleva un código fijo (`E_*`) usable como clave de
/// diagnóstico tanto en JSON-RPC como en trazas de auditoría.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(deny_unknown_fields)]
pub enum GateError {
    #[error("E_POLICY_DENIED: {0}")]
    PolicyDenied(String),
    #[error("E_SCOPE_DRIFT: {0}")]
    ScopeDrift(String),
    #[error("E_DOMAIN_MIX: {0}")]
    DomainMix(String),
    #[error("E_SHA_MISMATCH: {0}")]
    ShaMismatch(String),
    #[error("E_HUMAN_GATE: {0}")]
    HumanGate(String),
    #[error("E_GITHUB_API: {0}")]
    GithubApi(String),
    #[error("E_GIT_EXEC: {0}")]
    GitExec(String),
    #[error("E_REPO_LOCKED: {0}")]
    RepoLocked(String),
}

impl GateError {
    /// Devuelve el código máquina asociado a esta variante de error.
    pub fn code(&self) -> &'static str {
        match self {
            GateError::PolicyDenied(_) => "E_POLICY_DENIED",
            GateError::ScopeDrift(_) => "E_SCOPE_DRIFT",
            GateError::DomainMix(_) => "E_DOMAIN_MIX",
            GateError::ShaMismatch(_) => "E_SHA_MISMATCH",
            GateError::HumanGate(_) => "E_HUMAN_GATE",
            GateError::GithubApi(_) => "E_GITHUB_API",
            GateError::GitExec(_) => "E_GIT_EXEC",
            GateError::RepoLocked(_) => "E_REPO_LOCKED",
        }
    }
}
