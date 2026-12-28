# Plan Maestro — Nemo Gate Control Total Autónomo (L0 → L6)

Regla global: `#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]` en código y tests. Cero Python. Cero `sh -c` (`no_shell=true`). Techo: `<= 600 LOC` productivas por módulo, `<= 38` tools MCP y `<= 15 KiB` compact JSON en `tools/list`. Artefacto máquina canónico: `.nemo/PLAN_CONTROL_TOTAL.sil`.

## Fase 1 — Histórica Cerrada (T1–T6)

- [x] **T1 — Auth P0 y errores HTTP (`crates/nemo-gate/src/http.rs`)**
- [x] **T2 — Errores MCP y Política P0 (`crates/nemo-gate/src/mcp.rs`)**
- [x] **T3 — Runtime Multi-Thread (`crates/nemo-gate/Cargo.toml`, `src/main.rs`)**
- [x] **T4 — Puente 1: `read_ai_map` (`mcp_tools.rs`, `mcp.rs`)**
- [x] **T5 — Puente 2: `run_local_gate` (`mcp_tools.rs`, `mcp.rs`)**
- [x] **T6 — Puente 3: `dispatch_opencode` + Tests (`mcp_tools.rs`, `mcp.rs`)**

## Fase 2 — Plan Maestro de Control Total (L0 → L6)

- [ ] **L0 — Anti-Autobloqueo, Higiene y Parches P0**
  - Implementar `RepoSlug` case-insensitive + `PolicyStore` con LKG en RAM + `.policy.yaml.bak`, bloquear `file_write` sobre `policy.yaml`, y restaurar limpiamente los repos intencionales (`Web-IA-Studio`, `Web-IA-studio-2`, `terapeutas-austral-app-V2.0` ARCHIVED) sin solapamiento.
  - Tapar 3 huecos P0: ocultar `$HOME` en `bwrap` (`opencode.rs:498-575`), eliminar montaje `$XDG_RUNTIME_DIR/bus` (`opencode.rs:438-446`), añadir `env_clear()` en `cli_ctl.rs:408-418`.
  - Higiene: `start-tunnel.sh:13,29` (`:8787` -> `:8788`), `.gitignore` (`.wrangler/`), `.nemo/MAP.sil` (`cli_ctl.rs`, `wa_dispatch.rs`).
- [ ] **L1 — Núcleo de Seguridad, Redacción, WAL y Hardware LENOVO 80SX**
  - Crear `nemo_core::redact`, `nemo_core::audit` (`audit.jsonl` WAL rotado 10 MiB, `0600`), `mcp/proc_util.rs` (`RingBuffer` 128K/64K + proyección 16K + `heavy_proc_sem=2`).
  - Dividir `opencode.rs` en `mcp/sandbox.rs`, `mcp/local_gate.rs` y `mcp/opencode.rs` (`<= 500 LOC`).
  - Hardware-tuning LENOVO 80SX: auto-detección DRM iGPU/dGPU en `host_status.rs`, `worker_threads=2` en `main.rs`, `jobs=2` en `.cargo/config.toml`, actualizar `nemo-compute/src/guardrails.rs`.
- [ ] **L2 — `policy_manage`, `file_edit` y Transporte Atómico**
  - Implementar `policy_manage` transaccional, `file_edit` (`patch|delete|move`), extender `file_read`/`file_write` (`hash_fnv1a64`, `content_base64`, `expected_hash`), anti-symlink `O_NOFOLLOW`, `DefaultBodyLimit(8 MiB)` y `with_graceful_shutdown` en `http.rs`.
- [ ] **L3 — Git Completo y Gates Multi-Stack**
  - Añadir 9 acciones Git seguras en `host_cmd.rs` y presets Node/TS (`pnpm_*`) + `.nemo/gates.yaml` en `local_gate.rs`.
- [ ] **L4 — Control de Host (`host_run`, `host_inspect`, `systemd`, Self-Upgrade)**
  - Implementar `host_run`, `host_inspect`, ciclo de vida `systemd --user` (14 unidades + `ta-finance-worker.service` RO), `install_release_bin` anti-`ETXTBSY` y auto-reinicio vía `systemd-run --user --on-active=1s`.
- [ ] **L5 — `env_manage` Ciego, `mp_dispatch`, `ta_dispatch` y `cli_ctl` Extendido**
  - Implementar `env_manage` (4 scopes, `0600` atómico, bloqueo `NEMO_GATE_TOKEN`), `mp_dispatch` (`:8791`), `ta_dispatch` (`:8787` + UDS `ta-fin.sock` `SO_PEERCRED` + `ctok`) y extensiones/endurecimiento `cli_ctl` (`pnpm`, `node`, `psql`, `tailscale`, `wrangler`).
- [ ] **L6 — Cierre AI-Native, Gate de Presupuesto MCP y Verificación E2E**
  - Gate CI `tools.len() == 38` y `tools_list_bytes <= 15360`, sincronización final `.nemo/{MAP,STATE,PLAN_CONTROL_TOTAL}.sil`, `scripts/gate.sh` exit `0`, `install_release_bin` y self-restart en LENOVO 80SX.
