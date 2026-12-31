//! Perfiles MCP configurables (A5): `silicio_server` (<=38 tools / <=15,360 B)
//! vs `dev_workstation` (<=25 tools / <=10,240 B) con enforcement fail-closed.

use nemo_core::error::GateError;

/// Presupuesto maximo de herramientas para el perfil `dev_workstation`.
pub const DEV_WORKSTATION_MAX_TOOLS: usize = 25;
/// Presupuesto maximo en bytes de `tools/list` para `dev_workstation`.
pub const DEV_WORKSTATION_MAX_BYTES: usize = 10_240;

/// Perfil operativo del servidor MCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum McpProfile {
    /// Servidor 24/7 completo (hasta 38 tools, <=15,360 B).
    #[default]
    SilicioServer,
    /// Estacion de desarrollo ligera (24 tools esenciales, <=10,240 B).
    DevWorkstation,
}

/// Allowlist estatica de herramientas habilitadas en `dev_workstation` (24 tools).
/// Excluye puentes exclusivos de servidor (`wa_dispatch`, `ta_dispatch`, `mp_dispatch`,
/// `meta_graph`, `cli_ctl`, `env_manage`, `host_run`, `host_inspect`, `create_repo`,
/// `merge_pr` y los 4 kernels `compute_*`).
const DEV_WORKSTATION_TOOLS: &[&str] = &[
    "repo_status",
    "repos_list",
    "repo_tree",
    "repo_search",
    "repo_sync_diff",
    "read_ai_map",
    "file_read",
    "file_write",
    "file_edit",
    "diff_symbol",
    "lock_scope",
    "audit_snapshot",
    "ctx_resume",
    "ctx_checkpoint",
    "run_local_gate",
    "dispatch_opencode",
    "opencode_job_status",
    "opencode_job_cancel",
    "dispatch_agy",
    "run_gates",
    "host_status",
    "host_cmd",
    "policy_manage",
    "submit_verdict",
];

impl McpProfile {
    /// Parsea un nombre de perfil (`dev_workstation` / `silicio_server`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dev_workstation" | "dev" | "workstation" => Some(Self::DevWorkstation),
            "silicio_server" | "server" | "full" => Some(Self::SilicioServer),
            _ => None,
        }
    }

    /// Resuelve el perfil desde `NEMO_MCP_PROFILE` (default: `silicio_server`).
    pub fn from_env() -> Self {
        std::env::var("NEMO_MCP_PROFILE")
            .ok()
            .as_deref()
            .and_then(Self::parse)
            .unwrap_or_default()
    }

    /// Nombre canonico del perfil para `initialize` y auditoria.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SilicioServer => "silicio_server",
            Self::DevWorkstation => "dev_workstation",
        }
    }

    /// Indica si una herramienta MCP esta permitida bajo este perfil.
    pub fn allows_tool(self, name: &str) -> bool {
        match self {
            Self::SilicioServer => true,
            Self::DevWorkstation => DEV_WORKSTATION_TOOLS.contains(&name),
        }
    }

    /// Verifica fail-closed que una herramienta pueda invocarse en este perfil.
    pub fn check_tool_allowed(self, name: &str) -> Result<(), GateError> {
        if self.allows_tool(name) {
            Ok(())
        } else {
            Err(GateError::PolicyDenied(format!(
                "herramienta '{name}' deshabilitada en perfil {}",
                self.as_str()
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_handles_canonical_and_aliases() {
        assert_eq!(McpProfile::parse("dev_workstation"), Some(McpProfile::DevWorkstation));
        assert_eq!(McpProfile::parse("DEV"), Some(McpProfile::DevWorkstation));
        assert_eq!(McpProfile::parse("silicio_server"), Some(McpProfile::SilicioServer));
        assert_eq!(McpProfile::parse("unknown"), None);
    }

    #[test]
    fn dev_workstation_allowlist_within_25_and_blocks_server_bridges() {
        assert!(DEV_WORKSTATION_TOOLS.len() <= DEV_WORKSTATION_MAX_TOOLS);
        assert!(McpProfile::DevWorkstation.allows_tool("dispatch_opencode"));
        assert!(McpProfile::DevWorkstation.allows_tool("file_edit"));
        assert!(McpProfile::DevWorkstation.check_tool_allowed("wa_dispatch").is_err());
        assert!(McpProfile::DevWorkstation.check_tool_allowed("ta_dispatch").is_err());
        assert!(McpProfile::DevWorkstation.check_tool_allowed("mp_dispatch").is_err());
        assert!(McpProfile::SilicioServer.check_tool_allowed("wa_dispatch").is_ok());
    }
}
