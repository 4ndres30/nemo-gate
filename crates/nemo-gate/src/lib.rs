#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Servidor MCP nativo `nemo-gate` (Fase 1).
//! JSON-RPC 2.0 sobre stdio con 7 tools de gateo de pull requests.

pub mod github;
pub mod http;
pub mod mcp;
pub mod mcp_tools;
pub mod peer;
pub mod peer_env;
pub mod repo_ops;

use nemo_core::error::GateError;
use std::sync::Arc;

pub async fn bootstrap() -> Result<Arc<mcp::AppState>, GateError> {
    let github = github::GitHubClient::new().ok();
    let state = mcp::AppState::new(github.map(Arc::new))?;
    Ok(Arc::new(state))
}

pub use nex0_kernels::kernel_ready;
