# AGENTS.md — 4ndres30/nemo-gate

Gateway MCP (`127.0.0.1:8788`), motor de cómputo CPU AVX2 (`nemo-compute` + `nex0-kernels`) y puente M2M Gemini ↔ OpenCode.

## Invariantes no negociables
- **Rust 2021 estricto:** `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` en todo código de producción.
- **Cero Python y cero shell libre:** `no_shell=true`, prohibido `sh -c` en gates, `stdout` NDJSON limpio en modo stdio.
- **Aislamiento de repositorios:** `policy.yaml` enforza `#[serde(deny_unknown_fields)]`, reglas `human_gate_paths` y `mutually_exclusive_domains` por repositorio, y `read_only: true` para repos sellados (`axir-lang`, `silicio-v3`). Prohibido filtrar lógica de producto en `nemo-compute`.
- **Mapa vivo 1:1:** leer `.nemo/MAP.sil` y `.nemo/STATE.sil` antes de editar; actualizar `.nemo/MAP.sil` en el mismo cambio al crear, renombrar o eliminar cualquier `.rs`.

## Verificación bloqueante
```bash
./scripts/gate.sh --full --release
```
