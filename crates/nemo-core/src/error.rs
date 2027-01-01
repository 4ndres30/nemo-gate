#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Codigos de error maquina del gate `nemo-gate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(deny_unknown_fields)]
pub enum GateError {
    #[error("E_POLICY_DENIED: {0}")]
    PolicyDenied(String),
    #[error("E_POLICY_DIRECT_WRITE_FORBIDDEN: {0}")]
    PolicyDirectWriteForbidden(String),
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
    #[error("E_COMPUTE: {0}")]
    Compute(String),
    #[error("E_CONCURRENCY_CAP: {0}")]
    ConcurrencyCap(String),
    #[error("E_STATE_CAS: {0}")]
    StateCas(String),
    #[error("OC_BOOT_MISS: {0}")]
    OcBootMiss(String),
    #[error("OC_JOB_TIMEOUT: {0}")]
    OcJobTimeout(String),
    #[error("GATE_SCOPE_DENY: {0}")]
    GateScopeDeny(String),
    #[error("GATE_BUILD_FAIL: {0}")]
    GateBuildFail(String),
    #[error("GATE_SEC_BLOCK: {0}")]
    GateSecBlock(String),
    #[error("E_INVALID_PARAMS: {0}")]
    InvalidParams(String),
    #[error("E_DAEMON_UNREACHABLE: {0}")]
    DaemonUnreachable(String),
    #[error("E_SERIALIZATION: {0}")]
    Serialization(String),
    #[error("E_SANDBOX_DENIED: {0}")]
    SandboxDenied(String),
    #[error("E_CTOK_REQUIRED: {0}")]
    CtokRequired(String),
    #[error("E_PEER_BUSY: {0}")]
    PeerBusy(String),
}

impl GateError {
    /// Devuelve el codigo maquina asociado a esta variante de error.
    pub fn code(&self) -> &'static str {
        match self {
            GateError::PolicyDenied(_) => "E_POLICY_DENIED",
            GateError::PolicyDirectWriteForbidden(_) => "E_POLICY_DIRECT_WRITE_FORBIDDEN",
            GateError::ScopeDrift(_) => "E_SCOPE_DRIFT",
            GateError::DomainMix(_) => "E_DOMAIN_MIX",
            GateError::ShaMismatch(_) => "E_SHA_MISMATCH",
            GateError::HumanGate(_) => "E_HUMAN_GATE",
            GateError::GithubApi(_) => "E_GITHUB_API",
            GateError::GitExec(_) => "E_GIT_EXEC",
            GateError::RepoLocked(_) => "E_REPO_LOCKED",
            GateError::Compute(_) => "E_COMPUTE",
            GateError::ConcurrencyCap(_) => "E_CONCURRENCY_CAP",
            GateError::StateCas(_) => "E_STATE_CAS",
            GateError::OcBootMiss(_) => "OC_BOOT_MISS",
            GateError::OcJobTimeout(_) => "OC_JOB_TIMEOUT",
            GateError::GateScopeDeny(_) => "GATE_SCOPE_DENY",
            GateError::GateBuildFail(_) => "GATE_BUILD_FAIL",
            GateError::GateSecBlock(_) => "GATE_SEC_BLOCK",
            GateError::InvalidParams(_) => "E_INVALID_PARAMS",
            GateError::DaemonUnreachable(_) => "E_DAEMON_UNREACHABLE",
            GateError::Serialization(_) => "E_SERIALIZATION",
            GateError::SandboxDenied(_) => "E_SANDBOX_DENIED",
            GateError::CtokRequired(_) => "E_CTOK_REQUIRED",
            GateError::PeerBusy(_) => "E_PEER_BUSY",
        }
    }

    /// Politica de reintento canonica alineada con ERRORS.sil.
    pub fn retry_policy(&self) -> &'static str {
        match self {
            GateError::ConcurrencyCap(_) => "YES:WAIT15",
            GateError::DaemonUnreachable(_) | GateError::PeerBusy(_) => "YES:WAIT5",
            GateError::StateCas(_) | GateError::OcJobTimeout(_) | GateError::GateBuildFail(_) => {
                "YES:1"
            }
            _ => "NO",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_error_codes_and_retry_policies() {
        assert_eq!(GateError::DaemonUnreachable("x".into()).code(), "E_DAEMON_UNREACHABLE");
        assert_eq!(GateError::DaemonUnreachable("x".into()).retry_policy(), "YES:WAIT5");
        assert_eq!(GateError::Serialization("x".into()).code(), "E_SERIALIZATION");
        assert_eq!(GateError::SandboxDenied("x".into()).code(), "E_SANDBOX_DENIED");
        assert_eq!(GateError::CtokRequired("x".into()).code(), "E_CTOK_REQUIRED");
        assert_eq!(GateError::CtokRequired("x".into()).retry_policy(), "NO");
        assert_eq!(GateError::PeerBusy("x".into()).code(), "E_PEER_BUSY");
        assert_eq!(GateError::PeerBusy("x".into()).retry_policy(), "YES:WAIT5");
    }
}
