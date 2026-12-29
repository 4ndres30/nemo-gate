#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Punto de entrada del servidor MCP `nemo-gate`.
//! Modos: stdio (default) o Streamable HTTP (--http <addr>).
//! Nada se imprime en stdout al arrancar. Trazas operativas solo a stderr.

use nemo_core::error::GateError;
use nemo_gate::github::GitHubClient;
use nemo_gate::mcp::{AppState, JsonRpcError, JsonRpcResponse, to_value};
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::sync::Arc;

fn write_response(out: &mut impl Write, value: &serde_json::Value) -> std::io::Result<()> {
    let mut line = serde_json::to_string(value).map_err(|error| {
        std::io::Error::other(format!("serializacion fallo: {error}"))
    })?;
    line.push('\n');
    out.write_all(line.as_bytes())?;
    out.flush()
}

async fn run_stdio(state: Arc<AppState>) -> Result<(), GateError> {
    let stdin = BufReader::new(std::io::stdin());
    let stdout = std::io::stdout();
    let mut out = stdout.lock();

    for line in stdin.lines() {
        let line = line.map_err(|error| {
            GateError::GithubApi(format!("lectura de stdin fallo: {error}"))
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let request: serde_json::Value = match serde_json::from_str(trimmed) {
            Ok(value) => value,
            Err(error) => {
                let _ = write_response(
                    &mut out,
                    &to_value(JsonRpcResponse {
                        jsonrpc: "2.0".to_string(),
                        id: serde_json::Value::Null,
                        result: None,
                        error: Some(JsonRpcError {
                            code: -32700,
                            message: format!("error de parseo: {error}"),
                            data: None,
                        }),
                    })?,
                );
                continue;
            }
        };

        match state.handle_request(request).await {
            Ok(Some(response)) => {
                let _ = write_response(&mut out, &response);
            }
            Ok(None) => {
                // notificacion (p. ej. notifications/initialized): no responder en stdout.
            }
            Err(error) => {
                let _ = write_response(
                    &mut out,
                    &to_value(JsonRpcResponse {
                        jsonrpc: "2.0".to_string(),
                        id: serde_json::Value::Null,
                        result: None,
                        error: Some(JsonRpcError {
                            code: -32603,
                            message: error.to_string(),
                            data: Some(serde_json::json!({ "code": error.code() })),
                        }),
                    })?,
                );
            }
        }
    }

    Ok(())
}

fn main() -> Result<(), GateError> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()
        .map_err(|error| {
            GateError::GitExec(format!("no se pudo iniciar runtime tokio: {error}"))
        })?;
    runtime.block_on(async_main())
}

async fn async_main() -> Result<(), GateError> {
    let github = GitHubClient::new().ok();
    let state = Arc::new(AppState::new(github.map(Arc::new))?);

    // Parsear --http <addr> (admite --http addr y --http=addr)
    let mut args = std::env::args().skip(1);
    let http_addr: Option<String> = loop {
        match args.next() {
            Some(arg) if arg == "--http" => match args.next() {
                Some(addr) => break Some(addr),
                None => {
                    return Err(GateError::GithubApi(
                        "--http requiere una direccion (ej. --http 127.0.0.1:8787)".to_string(),
                    ))
                }
            },
            Some(arg) => {
                if let Some(addr) = arg.strip_prefix("--http=") {
                    break Some(addr.to_string());
                }
            }
            None => break None,
        }
    };

    match http_addr {
        Some(addr_str) => {
            // Modo HTTP Streamable: exige NEMO_GATE_TOKEN (>= 32 chars)
            let token = std::env::var("NEMO_GATE_TOKEN").map_err(|_| {
                GateError::GithubApi(
                    "NEMO_GATE_TOKEN no configurada (requerida en modo --http)".to_string(),
                )
            })?;
            if token.len() < 32 {
                return Err(GateError::GithubApi(
                    "NEMO_GATE_TOKEN debe tener al menos 32 caracteres".to_string(),
                ));
            }
            let addr: SocketAddr = addr_str.parse().map_err(|_| {
                GateError::GithubApi(format!("direccion HTTP invalida: {addr_str}"))
            })?;
            let config = nemo_gate::http::HttpConfig {
                addr,
                token,
                state,
            };
            nemo_gate::http::run(config).await?;
        }
        None => {
            // Modo stdio
            run_stdio(state).await?;
        }
    }

    Ok(())
}
