#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Inspeccion de solo lectura del host (`/proc`, `/run/user/<uid>`, sockets UDS,
//! puertos TCP LISTEN, procesos y unidades `systemd --user` + `ta-finance-worker.service` RO).

use super::proc_util::{run_bounded, DEFAULT_STDERR_CAP, DEFAULT_STDOUT_CAP};
use nemo_core::error::GateError;
use nemo_core::redact::redact_text;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::env;
use std::fs;
use std::path::Path;
use std::time::Duration;
use tokio::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostInspectAction {
    Ports,
    Procs,
    Uds,
    Units,
    Summary,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HostInspectParams {
    pub action: HostInspectAction,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ListeningPort {
    pub proto: &'static str,
    pub local_addr: String,
    pub port: u16,
    pub inode: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcEntry {
    pub pid: u32,
    pub name: String,
    pub rss_kib: u64,
    pub state: String,
    pub cmdline: String,
}

/// Esquema MCP compacto de `host_inspect`.
pub fn host_inspect_tool_schema() -> Value {
    json!({
        "name": "host_inspect",
        "description": "Inspeccion RO del host: puertos TCP LISTEN, procesos /proc, sockets UDS y unidades systemd.",
        "inputSchema": {
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["ports", "procs", "uds", "units", "summary"]
                },
                "limit": { "type": "integer", "minimum": 1, "maximum": 60 }
            },
            "additionalProperties": false
        }
    })
}

/// Parsea una tabla `/proc/net/tcp` o `/proc/net/tcp6` devolviendo solo sockets en `LISTEN` (`0A`).
pub(crate) fn parse_proc_net_tcp(content: &str, proto: &'static str) -> Vec<ListeningPort> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 || cols[3] != "0A" {
            continue;
        }
        let Some((addr_hex, port_hex)) = cols[1].split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        let inode = cols[9].parse::<u64>().unwrap_or(0);
        let local_addr = decode_hex_ip(addr_hex, proto == "tcp6");
        out.push(ListeningPort {
            proto,
            local_addr,
            port,
            inode,
        });
    }
    out.sort_by_key(|p| (p.port, p.proto));
    out
}

fn decode_hex_ip(hex: &str, ipv6: bool) -> String {
    if !ipv6 && hex.len() == 8 {
        if let Ok(raw) = u32::from_str_radix(hex, 16) {
            let b = raw.to_le_bytes();
            return format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]);
        }
    }
    if ipv6 && hex.len() == 32 {
        if hex == "00000000000000000000000000000000" {
            return "::".to_string();
        }
        if hex == "00000000000000000000000001000000" {
            return "::1".to_string();
        }
    }
    hex.to_string()
}

fn collect_ports() -> Vec<ListeningPort> {
    let mut all = Vec::new();
    if let Ok(t4) = fs::read_to_string("/proc/net/tcp") {
        all.extend(parse_proc_net_tcp(&t4, "tcp4"));
    }
    if let Ok(t6) = fs::read_to_string("/proc/net/tcp6") {
        all.extend(parse_proc_net_tcp(&t6, "tcp6"));
    }
    all.sort_by_key(|p| (p.port, p.proto));
    all
}

fn collect_procs(limit: usize) -> Vec<ProcEntry> {
    let mut entries = Vec::new();
    let Ok(rd) = fs::read_dir("/proc") else {
        return entries;
    };
    for ent in rd.flatten() {
        let fname = ent.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let pdir = ent.path();
        let Ok(status) = fs::read_to_string(pdir.join("status")) else {
            continue;
        };
        let mut name = String::new();
        let mut state = String::new();
        let mut rss_kib = 0u64;
        for line in status.lines() {
            if let Some(v) = line.strip_prefix("Name:") {
                name = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("State:") {
                state = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("VmRSS:") {
                rss_kib = v
                    .split_whitespace()
                    .next()
                    .and_then(|n| n.parse::<u64>().ok())
                    .unwrap_or(0);
            }
        }
        let raw_cmd = fs::read(pdir.join("cmdline"))
            .map(|bytes| {
                let s = bytes
                    .split(|&b| b == 0)
                    .filter(|seg| !seg.is_empty())
                    .map(|seg| String::from_utf8_lossy(seg).into_owned())
                    .collect::<Vec<_>>()
                    .join(" ");
                redact_text(&s).chars().take(180).collect::<String>()
            })
            .unwrap_or_default();
        entries.push(ProcEntry {
            pid,
            name,
            rss_kib,
            state,
            cmdline: raw_cmd,
        });
    }
    entries.sort_by(|a, b| b.rss_kib.cmp(&a.rss_kib).then(a.pid.cmp(&b.pid)));
    entries.truncate(limit);
    entries
}

fn collect_uds_sockets() -> Vec<String> {
    let mut out = Vec::new();
    let run_dir = env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/run/user/1000".to_string());
    if let Ok(rd) = fs::read_dir(&run_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            let s = p.to_string_lossy().to_string();
            if s.ends_with(".sock") || s.contains("silicio") || s.contains("nemo") || s.contains("ta-")
            {
                out.push(s);
            }
        }
    }
    if let Ok(unix_tbl) = fs::read_to_string("/proc/net/unix") {
        for line in unix_tbl.lines().skip(1) {
            if let Some(path) = line.split_whitespace().nth(7) {
                if (path.starts_with(&run_dir) || path.starts_with("/tmp/nemo-"))
                    && !out.iter().any(|x| x == path)
                {
                    out.push(path.to_string());
                }
            }
        }
    }
    out.sort();
    out
}

async fn collect_units() -> Result<Value, GateError> {
    let mut user_cmd = Command::new("/usr/bin/systemctl");
    user_cmd.args([
        "--user",
        "list-units",
        "--type=service,timer",
        "--all",
        "--no-pager",
        "--no-legend",
    ]);
    let user_out = run_bounded(
        user_cmd,
        Duration::from_secs(10),
        DEFAULT_STDOUT_CAP,
        DEFAULT_STDERR_CAP,
        false,
    )
    .await?;

    let mut fin_cmd = Command::new("/usr/bin/systemctl");
    fin_cmd.args(["is-active", "ta-finance-worker.service"]);
    let fin_out = run_bounded(
        fin_cmd,
        Duration::from_secs(5),
        4096,
        4096,
        false,
    )
    .await?;

    Ok(json!({
        "user_units_ok": user_out.exit_code == 0,
        "user_units": user_out.stdout,
        "ta_finance_worker_ro": fin_out.stdout.trim(),
        "ta_finance_worker_active": fin_out.exit_code == 0
    }))
}

/// Despacha la herramienta MCP `host_inspect`.
pub async fn handle_host_inspect(params: Value) -> Result<Value, GateError> {
    let p: HostInspectParams = serde_json::from_value(params)
        .map_err(|e| GateError::InvalidParams(format!("parametros host_inspect invalidos: {e}")))?;
    let limit = p.limit.unwrap_or(25).clamp(1, 60);
    match p.action {
        HostInspectAction::Ports => {
            let ports = collect_ports();
            Ok(json!({ "action": "ports", "count": ports.len(), "ports": ports }))
        }
        HostInspectAction::Procs => {
            let procs = collect_procs(limit);
            Ok(json!({ "action": "procs", "count": procs.len(), "procs": procs }))
        }
        HostInspectAction::Uds => {
            let sockets = collect_uds_sockets();
            let runtime_dir =
                env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/run/user/1000".to_string());
            let runtime_exists = Path::new(&runtime_dir).is_dir();
            Ok(json!({
                "action": "uds",
                "runtime_dir": runtime_dir,
                "runtime_exists": runtime_exists,
                "count": sockets.len(),
                "sockets": sockets
            }))
        }
        HostInspectAction::Units => {
            let mut val = collect_units().await?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert("action".to_string(), json!("units"));
            }
            Ok(val)
        }
        HostInspectAction::Summary => {
            let ports = collect_ports();
            let procs = collect_procs(limit.min(10));
            let sockets = collect_uds_sockets();
            Ok(json!({
                "action": "summary",
                "ports_count": ports.len(),
                "ports": ports,
                "uds_count": sockets.len(),
                "sockets": sockets,
                "top_procs": procs
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_net_tcp_decodes_loopback_listen_port() {
        let sample = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:2254 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 42424 1 0000\n   1: 0100007F:2254 0100007F:C123 01 00000000:00000000 00:00000000 00000000  1000        0 99999 1 0000\n";
        let ports = parse_proc_net_tcp(sample, "tcp4");
        assert_eq!(ports.len(), 1);
        assert_eq!(ports[0].local_addr, "127.0.0.1");
        assert_eq!(ports[0].port, 8788);
        assert_eq!(ports[0].inode, 42424);
    }

    #[test]
    fn host_inspect_schema_is_compact_and_valid() {
        let s = host_inspect_tool_schema();
        assert_eq!(s.get("name").and_then(|v| v.as_str()), Some("host_inspect"));
    }
}
