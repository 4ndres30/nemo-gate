# Plan Atómico — Nemo Gate P0 + Puente OpenCode

Regla global: `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` en código y tests. Cero `sh -c`. Cero logs en `stdout` (solo `stderr`).

- [x] **T1 — Auth P0 y errores HTTP (`crates/nemo-gate/src/http.rs`)**
  - En `validate_oauth_request` (576-610) y `mcp_handler_path` (469): eliminar `Basic `, rechazar `?token=`, aceptar solo 1 header `Authorization: Bearer <token>` y comparar tokens en tiempo constante (SHA-256 + XOR byte a byte sin corte temprano).
  - En `build_response` (559-571): preservar el `id` JSON-RPC original y loguear `eprintln!("[http] error ({rpc_method}): {error}")`.
  - Verificar: `cargo test -p nemo-gate`

- [x] **T2 — Errores MCP y Política P0 (`crates/nemo-gate/src/mcp.rs`)**
  - En `handle_tool_call` (142-174): capturar `Err(err)` y devolver `Ok(json!({"content":[{"type":"text","text":format!("[{}] {}", err.code(), err)}],"isError":true}))`.
  - Aplicar `normalize_slug(&p.repo)` en todos los handlers.
  - Exigir `policy.validate_repo(&slug)?` en `tool_submit_verdict`, `tool_merge_pr` (+ `auto_merge_enabled`) y `tool_diff_symbol`.
  - En `collect_tree` (812-846): ignorar symlinks (`symlink_metadata`) y saltar rutas que coincidan con `policy.forbidden`.
  - En `load_policy` (176-187): invalidar caché si cambia `(mtime, len)` de `policy.yaml`.
  - Verificar: `cargo clippy --workspace --all-targets -- -D warnings`

- [x] **T3 — Runtime Multi-Thread (`crates/nemo-gate/Cargo.toml`, `src/main.rs`)**
  - Añadir features `"rt-multi-thread"` y `"time"` a `tokio` en `crates/nemo-gate/Cargo.toml`.
  - Cambiar `#[tokio::main(flavor = "current_thread")]` en `main.rs:84` a `#[tokio::main(flavor = "multi_thread", worker_threads = 4)]`.
  - Verificar: `cargo check --workspace`

- [x] **T4 — Puente 1: `read_ai_map` (`mcp_tools.rs`, `mcp.rs`)**
  - Registrar schema y handler `read_ai_map { repo: String }`.
  - Validar `normalize_slug` + `policy.validate_repo` + `local_path`, leer `<repo_root>/.nemo/MAP.sil` y devolver `{ repo, path, bytes, content }`.
  - Verificar: `cargo check --workspace`

- [x] **T5 — Puente 2: `run_local_gate` (`mcp_tools.rs`, `mcp.rs`)**
  - Registrar schema y handler `run_local_gate { repo: String, gate: String }`.
  - Enum cerrado (`"check"`, `"clippy"`, `"test"`, `"build_silicon"` -> `Command::new("cargo")` en `local_path`, timeout 180 s, `stdout`/`stderr` truncados a últimos 16 KiB UTF-8). Cualquier otro valor -> `PolicyDenied`.
  - Verificar: `cargo clippy --workspace --all-targets -- -D warnings`

- [x] **T6 — Puente 3: `dispatch_opencode` + Tests (`mcp_tools.rs`, `mcp.rs`)**
  - Registrar `dispatch_opencode { repo, task_prompt, allowed_files: Vec<String>, timeout_secs: u64 }`.
  - Validar `repo`, rechazar `..` o `policy.forbidden` en `allowed_files`, ejecutar `Command::new("opencode").args(["run", &full_prompt])` en `local_path` (timeout `clamp(30, 300)`, default 180 s), auditar `git status --porcelain` y `git diff --stat` contra `policy.forbidden`.
  - Añadir 4 tests unitarios: `Basic` -> false, `?token=` -> false, `run_local_gate("rm -rf")` -> Err, `dispatch_opencode` con `.env`/`../` -> Err.
  - Verificar: `cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && cargo build --release`
