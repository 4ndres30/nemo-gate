//! Ejecucion de puertas locales (`cargo`), despacho auditado de OpenCode
//! (sincrono y asincrono), sandbox `bwrap` fail-closed, CAS `.nemo/STATE.sil`
//! y auditoria delta FNV-1a sobre cambios del working tree.

use super::{from_value, normalize_slug, to_value, AppState, RunningJobHandle};
use crate::mcp_tools::{
    CtxCheckpointParams, CtxCheckpointResult, CtxResumeParams, CtxResumeResult,
    DispatchAgyParams, DispatchOpencodeParams, DispatchOpencodeResult, OpencodeJobCancelParams,
    OpencodeJobCancelResult, OpencodeJobStatusParams, OpencodeJobStatusResult, RunLocalGateParams,
    RunLocalGateResult,
};
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use nemo_core::error::GateError;
use nemo_core::git_cli;
use nemo_core::policy::Policy;
use nemo_core::types::RepoSlug;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::{oneshot, Mutex, OwnedMutexGuard, OwnedSemaphorePermit};
use tokio::time::sleep;

/// Secuencia global para generar `job_id` unicos de trabajos opencode asincronos.
static JOB_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Numero maximo de trabajos opencode retenidos en memoria (LOGS_LRU50).
const MAX_JOBS: usize = 50;

/// Tamano maximo de stdout/stderr retenido por trabajo opencode (64 KiB).
const OPENCODE_MAX_TAIL_BYTES: usize = 64 * 1024;

/// Tamano maximo de stdout/stderr retenido por puerta local (16 KiB).
const LOCAL_GATE_MAX_TAIL_BYTES: usize = 16 * 1024;

const SIGTERM: i32 = 15;
const SIGKILL: i32 = 9;

extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

/// Envia una senal POSIX al grupo de procesos `-pgid` cuando `pgid > 0`.
pub(super) fn send_pgid_signal(pgid: i32, sig: i32) {
    if pgid > 0 {
        // SAFETY: `kill(-pgid, sig)` es una llamada POSIX estandar sobre el PGID
        // creado con `process_group(0)` por este proceso.
        unsafe {
            let _ = kill(-pgid, sig);
        }
    }
}

/// Buffer circular acotado a `max_bytes` para capturar la cola de stdout/stderr
/// sin crecimiento ilimitado de RAM.
struct RingBuffer {
    buf: VecDeque<u8>,
    max_bytes: usize,
    truncated: bool,
}

impl RingBuffer {
    fn new(max_bytes: usize) -> Self {
        Self {
            buf: VecDeque::with_capacity(max_bytes.min(64 * 1024)),
            max_bytes,
            truncated: false,
        }
    }

    fn push_slice(&mut self, chunk: &[u8]) {
        if self.max_bytes == 0 || chunk.is_empty() {
            return;
        }
        if chunk.len() >= self.max_bytes {
            self.buf.clear();
            let start = chunk.len() - self.max_bytes;
            self.buf.extend(&chunk[start..]);
            self.truncated = true;
            return;
        }
        let excess = (self.buf.len() + chunk.len()).saturating_sub(self.max_bytes);
        if excess > 0 {
            self.buf.drain(..excess);
            self.truncated = true;
        }
        self.buf.extend(chunk);
    }

    fn into_utf8_lossy(mut self) -> (String, bool) {
        let slice = self.buf.make_contiguous();
        (String::from_utf8_lossy(slice).to_string(), self.truncated)
    }
}

/// Guardia RAII que garantiza la liberacion de lock de repo, mapa de activos,
/// mapa de hijos, directorio efimero `$HOME`, cache de indice y semaforo global.
struct ActiveJobGuard {
    slug_key: String,
    job_id: String,
    active_map: Arc<DashMap<String, String>>,
    children_map: Arc<DashMap<String, Arc<Mutex<Option<RunningJobHandle>>>>>,
    index_cache: Arc<DashMap<String, super::CachedIndex>>,
    ephemeral_home: Option<PathBuf>,
    _repo_guard: OwnedMutexGuard<()>,
    _sem_permit: OwnedSemaphorePermit,
}

impl Drop for ActiveJobGuard {
    fn drop(&mut self) {
        if let Some(current) = self.active_map.get(&self.slug_key) {
            if current.value() == &self.job_id {
                drop(current);
                self.active_map.remove(&self.slug_key);
            }
        }
        self.children_map.remove(&self.job_id);
        self.index_cache.remove(&self.slug_key);
        if let Some(ref dir) = self.ephemeral_home {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

/// Ruta del fichero JSONL de auditoria de rollback.
fn audit_log_path() -> PathBuf {
    let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
    let dir = PathBuf::from(&home).join(".local/share/nemo-gate");
    let _ = fs::create_dir_all(&dir);
    dir.join("audit.jsonl")
}

/// Anexa una linea JSONL al fichero de auditoria de rollback.
fn append_audit_line(record: &serde_json::Value) {
    let line = match serde_json::to_string(record) {
        Ok(l) => l,
        Err(_) => return,
    };
    let path = audit_log_path();
    let mut file = match fs::OpenOptions::new().create(true).append(true).open(&path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let _ = file.write_all(line.as_bytes());
    let _ = file.write_all(b"\n");
}

/// Comprueba si /usr/bin/bwrap existe en el host.
fn bwrap_available() -> bool {
    Path::new("/usr/bin/bwrap").exists()
}

/// Resuelve variables de entorno seguras: las siempre permitidas (`SAFE_VARS`)
/// mas las de `extra_allowed` que no esten prohibidas mediante
/// `is_forbidden_env_var`, usando `lookup` para obtener el valor de cada clave.
/// Devuelve pares `(clave, valor)` listos para inyectar en un `Command`.
fn resolve_safe_env_with<F>(
    extra_allowed: &[String],
    override_home: Option<&str>,
    mut lookup: F,
) -> Vec<(String, String)>
where
    F: FnMut(&str) -> Option<String>,
{
    const SAFE_VARS: &[&str] = &[
        "PATH",
        "USER",
        "LANG",
        "LC_ALL",
        "TERM",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "RUSTC_WRAPPER",
        "SCCACHE_DIR",
        "CARGO_TARGET_DIR",
        "RUSTFLAGS",
        "CARGO_BUILD_JOBS",
        "CARGO_INCREMENTAL",
        "SCCACHE_CACHE_SIZE",
        "XDG_CACHE_HOME",
        "NVIDIA_API_KEY",
    ];
    let mut out: Vec<(String, String)> = Vec::new();
    for key in SAFE_VARS {
        if let Some(val) = lookup(key) {
            out.push((key.to_string(), val));
        }
    }
    for key in extra_allowed {
        if !nemo_core::policy::is_forbidden_env_var(key) {
            if let Some(val) = lookup(key) {
                out.push((key.clone(), val));
            }
        }
    }
    if let Some(home) = override_home {
        out.push(("HOME".to_string(), home.to_string()));
    } else if let Some(home) = lookup("HOME") {
        out.push(("HOME".to_string(), home));
    }
    out
}

/// Aplica `env_clear()` y reinyecta solo variables seguras de entorno de desarrollo
/// (jamas `NEMO_GATE_TOKEN`, `GITHUB_TOKEN`, `GH_TOKEN`, `GIT_TOKEN` ni `AWS_*`).
fn apply_safe_env(cmd: &mut Command, extra_allowed: &[String], override_home: Option<&str>) {
    cmd.env_clear();
    for (key, val) in resolve_safe_env_with(extra_allowed, override_home, |k| env::var(k).ok())
    {
        cmd.env(key, val);
    }
}

/// Construye el `Command` para lanzar `opencode` dentro de `bwrap` en modo fail-closed.
///
/// Aislamiento:
/// - `--unshare-pid --unshare-ipc --unshare-uts --die-with-parent --new-session`
/// - `--tmpfs <workspace_root>` + `--bind <repo_path> <repo_path>` (oculta repos hermanos)
/// - `$HOME` efimero por job con `.config/opencode`, `.local/share/opencode` y `.cargo/registry` RO
/// - `env_clear()` con allowlist estricta y `process_group(0)` para cancelacion por PGID.
fn build_opencode_command(
    repo_path: &Path,
    ephemeral_home: &Path,
    prompt: &str,
    extra_allowed: &[String],
) -> Result<Command, GateError> {
    if !bwrap_available() {
        return Err(GateError::PolicyDenied(
            "bwrap no disponible en /usr/bin/bwrap (sandbox fail-closed)".to_string(),
        ));
    }
    let repo_str = repo_path.to_string_lossy().to_string();
    let eph_str = ephemeral_home.to_string_lossy().to_string();

    let mut b = Command::new("/usr/bin/bwrap");
    b.args([
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--size",
        "1073741824",
        "--tmpfs",
        "/tmp",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
        "--new-session",
    ]);

    if let Ok(real_home) = env::var("HOME") {
        let real_home_path = PathBuf::from(&real_home);
        // Monta HOME efimero RW sobre real_home para aislar estado/credenciales.
        b.args(["--bind", &eph_str, &real_home]);
        // Monta configuracion/registro necesarios en solo lectura.
        for rel in [
            ".config/opencode",
            ".cargo/registry",
            ".opencode/bin",
            ".cargo/bin",
            ".rustup",
            ".local/bin",
            ".cache/ms-playwright",
            ".local/share/pnpm",
        ] {
            let src = real_home_path.join(rel);
            if src.is_dir() {
                let s = src.to_string_lossy().to_string();
                b.args(["--ro-bind", &s, &s]);
            }
        }
        // Monta configuracion Cargo (mold/sccache) en solo lectura si existe.
        let cargo_cfg = real_home_path.join(".cargo/config.toml");
        if cargo_cfg.is_file() {
            let s = cargo_cfg.to_string_lossy().to_string();
            b.args(["--ro-bind", &s, &s]);
        }
        // Monta caches de compilacion RW (sccache y CARGO_TARGET_DIR externo) para acelerar builds.
        let sccache_dir = env::var("SCCACHE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| real_home_path.join(".cache/sccache"));
        if sccache_dir.is_dir() {
            let s = sccache_dir.to_string_lossy().to_string();
            b.args(["--bind", &s, &s]);
        }
        if let Ok(target_dir) = env::var("CARGO_TARGET_DIR") {
            let target_path = PathBuf::from(&target_dir);
            if target_path.is_dir() && !target_path.starts_with(repo_path) {
                let s = target_path.to_string_lossy().to_string();
                b.args(["--bind", &s, &s]);
            }
        }
        // .local/share/opencode queda RW dentro del HOME efimero (log, SQLite, storage)
        // copiando credenciales OpenCode v1/v2 en copia aislada RW y montando bin/ RO.
        let eph_oc_share = ephemeral_home.join(".local/share/opencode");
        let _ = std::fs::create_dir_all(&eph_oc_share);
        for fname in ["auth.json", "credentials.json", "opencode.db", "opencode.db-wal", "opencode.db-shm"] {
            let src = real_home_path.join(".local/share/opencode").join(fname);
            if src.is_file() {
                let _ = std::fs::copy(&src, eph_oc_share.join(fname));
            }
        }
        let oc_bin = real_home_path.join(".local/share/opencode/bin");
        if oc_bin.is_dir() {
            let s = oc_bin.to_string_lossy().to_string();
            b.args(["--ro-bind", &s, &s]);
        }
        apply_safe_env(&mut b, extra_allowed, Some(&real_home));
    } else {
        apply_safe_env(&mut b, extra_allowed, Some(&eph_str));
    }
    // Desactiva sccache dentro de bwrap para evitar fallos cross-namespace (os error 2).
    b.env("RUSTC_WRAPPER", "");
    b.env_remove("SCCACHE_DIR");
    b.env_remove("SCCACHE_CACHE_SIZE");

    if let Some(parent) = repo_path.parent() {
        let parent_str = parent.to_string_lossy();
        b.args(["--tmpfs", parent_str.as_ref()]);
    }
    b.args(["--bind", &repo_str, &repo_str]);

    b.args(["--chdir", &repo_str, "--", "opencode", "run", prompt]);
    b.current_dir(repo_path)
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    Ok(b)
}

/// Motor de agente a despachar dentro de `bwrap`.
enum AgentBackend {
    Opencode,
    Agy { model: Option<String>, effort: Option<String> },
}

fn validate_agy_effort(effort: &str) -> Result<String, GateError> {
    match effort {
        "low" | "medium" | "high" | "xhigh" | "max" => Ok(effort.to_string()),
        other => Err(GateError::InvalidParams(format!(
            "effort invalido para agy: {other} (use low, medium, high, xhigh o max)"
        ))),
    }
}

fn validate_agy_model(model: &str) -> Result<String, GateError> {
    if model.is_empty() || model.len() > 64 || model.starts_with('-') {
        return Err(GateError::InvalidParams(format!("model invalido para agy: {model}")));
    }
    if !model.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '/')) {
        return Err(GateError::InvalidParams(format!("caracteres no permitidos en model de agy: {model}")));
    }
    Ok(model.to_string())
}

fn copy_dir_shallow(src: &Path, dst: &Path, depth: u8) {
    let Ok(entries) = std::fs::read_dir(src) else { return; };
    let _ = std::fs::create_dir_all(dst);
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else { continue; };
        let name = entry.file_name();
        if meta.file_type().is_file() && meta.len() <= 8 * 1024 * 1024 {
            let _ = std::fs::copy(&path, dst.join(name));
        } else if meta.file_type().is_dir() && depth > 0 {
            copy_dir_shallow(&path, &dst.join(name), depth - 1);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_agy_command(
    repo_path: &Path,
    ephemeral_home: &Path,
    prompt: &str,
    extra_allowed: &[String],
    timeout_secs: u64,
    model: Option<&str>,
    effort: Option<&str>,
) -> Result<Command, GateError> {
    if !bwrap_available() {
        return Err(GateError::PolicyDenied("bwrap no disponible en /usr/bin/bwrap (sandbox fail-closed)".to_string()));
    }
    let repo_str = repo_path.to_string_lossy().to_string();
    let eph_str = ephemeral_home.to_string_lossy().to_string();
    let mut b = Command::new("/usr/bin/bwrap");
    b.args(["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--size", "1073741824", "--tmpfs", "/tmp", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--die-with-parent", "--new-session"]);
    if let Ok(real_home) = env::var("HOME") {
        let real_home_path = PathBuf::from(&real_home);
        b.args(["--bind", &eph_str, &real_home]);
        for rel in [".cargo/registry", ".cargo/bin", ".rustup", ".local/bin", ".gemini/bin", ".gemini/config/plugins", ".cache/ms-playwright", ".local/share/pnpm"] {
            let src = real_home_path.join(rel);
            if src.is_dir() { let s = src.to_string_lossy().to_string(); b.args(["--ro-bind", &s, &s]); }
        }
        let cargo_cfg = real_home_path.join(".cargo/config.toml");
        if cargo_cfg.is_file() { let s = cargo_cfg.to_string_lossy().to_string(); b.args(["--ro-bind", &s, &s]); }
        let sccache_dir = env::var("SCCACHE_DIR").map(PathBuf::from).unwrap_or_else(|_| real_home_path.join(".cache/sccache"));
        if sccache_dir.is_dir() { let s = sccache_dir.to_string_lossy().to_string(); b.args(["--bind", &s, &s]); }
        if let Ok(target_dir) = env::var("CARGO_TARGET_DIR") {
            let target_path = PathBuf::from(&target_dir);
            if target_path.is_dir() && !target_path.starts_with(repo_path) { let s = target_path.to_string_lossy().to_string(); b.args(["--bind", &s, &s]); }
        }
        let eph_cfg_agy = ephemeral_home.join(".config/antigravity");
        let _ = std::fs::create_dir_all(&eph_cfg_agy);
        let cred_scope = real_home_path.join(".config/antigravity/credential-user-scope");
        if cred_scope.is_file() { let _ = std::fs::copy(&cred_scope, eph_cfg_agy.join("credential-user-scope")); }
        let eph_gem_cfg = ephemeral_home.join(".gemini/config");
        let _ = std::fs::create_dir_all(&eph_gem_cfg);
        for fname in [".migrated", "config.json", "mcp_config.json"] {
            let src = real_home_path.join(".gemini/config").join(fname);
            if src.is_file() { let _ = std::fs::copy(&src, eph_gem_cfg.join(fname)); }
        }
        let eph_agy_cli = ephemeral_home.join(".gemini/antigravity-cli");
        let _ = std::fs::create_dir_all(&eph_agy_cli);
        for fname in ["settings.json", "installation_id", "jetski_state.pbtxt", "jetbox_summaries_proto.pb", "conversation_summaries.db"] {
            let src = real_home_path.join(".gemini/antigravity-cli").join(fname);
            if src.is_file() { let _ = std::fs::copy(&src, eph_agy_cli.join(fname)); }
        }
        let real_agy_dir = real_home_path.join(".gemini/antigravity");
        if real_agy_dir.is_dir() { copy_dir_shallow(&real_agy_dir, &ephemeral_home.join(".gemini/antigravity"), 2); }
        apply_safe_env(&mut b, extra_allowed, Some(&real_home));
    } else {
        apply_safe_env(&mut b, extra_allowed, Some(&eph_str));
    }
    if let Ok(xdg_runtime) = env::var("XDG_RUNTIME_DIR") {
        let bus_path = PathBuf::from(&xdg_runtime).join("bus");
        if bus_path.exists() {
            let bus_str = bus_path.to_string_lossy().to_string();
            b.args(["--ro-bind", &bus_str, &bus_str]);
            b.env("XDG_RUNTIME_DIR", &xdg_runtime);
            if let Ok(dbus_addr) = env::var("DBUS_SESSION_BUS_ADDRESS") { b.env("DBUS_SESSION_BUS_ADDRESS", dbus_addr); }
        }
    }
    b.env("RUSTC_WRAPPER", "");
    b.env_remove("SCCACHE_DIR");
    b.env_remove("SCCACHE_CACHE_SIZE");
    if let Some(parent) = repo_path.parent() { b.args(["--tmpfs", parent.to_string_lossy().as_ref()]); }
    b.args(["--bind", &repo_str, &repo_str]);
    let agy_bin = resolve_host_cargo_bin("agy")
        .ok_or_else(|| GateError::OcBootMiss("binario agy no encontrado en el host".to_string()))?;
    let agy_resolved = fs::canonicalize(&agy_bin).unwrap_or(agy_bin);
    let agy_bin_str = agy_resolved.to_string_lossy().to_string();
    if env::var("HOME").ok().is_some_and(|h| agy_bin_str.starts_with(&h)) {
        b.args(["--ro-bind", &agy_bin_str, &agy_bin_str]);
    }
    let timeout_flag = format!("{timeout_secs}s");
    b.args(["--chdir", &repo_str, "--", &agy_bin_str, "-p", prompt, "--output-format", "json", "--dangerously-skip-permissions", "--print-timeout", &timeout_flag]);
    if let Some(m) = model { b.args(["--model", m]); }
    if let Some(e) = effort { b.args(["--effort", e]); }
    b.current_dir(repo_path).process_group(0).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    Ok(b)
}

/// Resuelve un binario auxiliar de Rust (`sccache`, `cargo-nextest`, etc.) en el host.
fn resolve_host_cargo_bin(name: &str) -> Option<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(home) = env::var("HOME") {
        let h = PathBuf::from(home);
        dirs.push(h.join(".cargo/bin"));
        dirs.push(h.join(".local/bin"));
    }
    dirs.push(PathBuf::from("/usr/local/bin"));
    dirs.push(PathBuf::from("/usr/bin"));
    for dir in dirs {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Resuelve el directorio persistente de cache para `sccache` y lo crea si no existe.
fn ensure_sccache_dir() -> Option<PathBuf> {
    let dir = env::var("SCCACHE_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::var("HOME").ok().map(|h| PathBuf::from(h).join(".cache/sccache")))?;
    let _ = std::fs::create_dir_all(&dir);
    if dir.is_dir() { Some(dir) } else { None }
}

/// Construye el `Command` para ejecutar una puerta local dentro de `bwrap` fail-closed.
fn build_gate_command(
    repo_path: &Path,
    cmd_binary: &str,
    cmd_args: &[String],
) -> Result<Command, GateError> {
    if !bwrap_available() {
        return Err(GateError::PolicyDenied(
            "bwrap no disponible en /usr/bin/bwrap (sandbox fail-closed)".to_string(),
        ));
    }
    let repo_str = repo_path.to_string_lossy().to_string();
    let mut b = Command::new("/usr/bin/bwrap");
    b.args([
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--size",
        "1073741824",
        "--tmpfs",
        "/tmp",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
        "--new-session",
    ]);

    if let Some(parent) = repo_path.parent() {
        let parent_str = parent.to_string_lossy();
        b.args(["--tmpfs", parent_str.as_ref()]);
    }
    b.args(["--bind", &repo_str, &repo_str]);

    if let Ok(home) = env::var("HOME") {
        let home_path = PathBuf::from(&home);
        let cargo_dir = home_path.join(".cargo");
        if cargo_dir.is_dir() {
            let s = cargo_dir.to_string_lossy().to_string();
            b.args(["--bind", &s, &s]);
        }
    }
    let sccache_bin = resolve_host_cargo_bin("sccache");
    let sccache_dir = if sccache_bin.is_some() {
        ensure_sccache_dir()
    } else {
        None
    };
    if let Some(ref dir) = sccache_dir {
        let s = dir.to_string_lossy().to_string();
        b.args(["--bind", &s, &s]);
    }

    b.args(["--chdir", &repo_str, "--", cmd_binary]);
    b.args(cmd_args);
    apply_safe_env(&mut b, &[], None);
    if let (Some(bin), Some(dir)) = (sccache_bin, sccache_dir) {
        // Ejecuta un servidor sccache aislado por UDS dentro de /tmp del sandbox,
        // evitando colisiones cross-namespace mientras reutiliza el cache en disco.
        b.env("RUSTC_WRAPPER", bin);
        b.env("SCCACHE_DIR", dir);
        b.env("SCCACHE_SERVER_UDS", "/tmp/nemo-gate-sccache.sock");
        b.env("SCCACHE_IDLE_TIMEOUT", "10");
        b.env("CARGO_INCREMENTAL", "0");
    } else {
        b.env("RUSTC_WRAPPER", "");
        b.env_remove("SCCACHE_DIR");
        b.env_remove("SCCACHE_CACHE_SIZE");
    }
    b.current_dir(repo_path)
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    Ok(b)
}

/// Reemplaza cada aparicion de `secrets` (longitud >= 4) en `input` por `[REDACTED]`.
fn redact_secrets(input: &str, secrets: &[String]) -> String {
    let mut out = input.to_string();
    for secret in secrets {
        if secret.len() >= 4 {
            out = out.replace(secret.as_str(), "[REDACTED]");
        }
    }
    out
}

/// Valida un argv de `.nemo/gates.yaml` contra una allowlist estricta de binarios.
/// Rechaza shells, `-c`, traversal `..` y cualquier binario fuera de la lista.
fn validate_argv(argv: &[String]) -> Result<(), GateError> {
    if argv.is_empty() {
        return Err(GateError::PolicyDenied(
            "comando vacio en gates.yaml".to_string(),
        ));
    }
    let bin = argv[0].as_str();
    if bin.contains("..") {
        return Err(GateError::PolicyDenied(format!(
            "ruta de binario prohibida: {bin}"
        )));
    }
    let allowed = matches!(
        bin,
        "cargo" | "rustc" | "rustfmt" | "cargo-nextest" | "./scripts/gate.sh"
    );
    if !allowed {
        return Err(GateError::PolicyDenied(format!(
            "binario no permitido en gates.yaml: {bin} (allowlist: cargo, rustc, rustfmt, cargo-nextest, ./scripts/gate.sh)"
        )));
    }
    if argv.iter().any(|a| a.as_str() == "-c") {
        return Err(GateError::PolicyDenied(
            "argumento -c prohibido".to_string(),
        ));
    }
    Ok(())
}

/// Extrae la primera linea relevante de error en stdout/stderr (capada a 160 chars).
fn extract_first_err_line(stdout: &str, stderr: &str) -> Option<String> {
    for src in [stderr, stdout] {
        for line in src.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.contains("error[")
                || trimmed.starts_with("error:")
                || trimmed.contains("FAILED")
                || trimmed.contains("E_")
            {
                let clipped: String = trimmed.chars().take(160).collect();
                return Some(clipped);
            }
        }
    }
    None
}

/// Formatea la linea compacta `sil/1` para telemetria M2M.
fn format_wire_sil(
    repo: &str,
    ok: bool,
    exit_code: Option<i32>,
    files: &[String],
    first_err: Option<&str>,
) -> String {
    let ec = exit_code.map_or_else(|| "none".to_string(), |c| c.to_string());
    let err = first_err.unwrap_or("none").replace('|', "/");
    format!(
        "@op=oc|repo={repo}|ok={ok}|ec={ec}|files={}|err={err}",
        files.len()
    )
}

/// Genera un resumen de 3 lineas de `.nemo/STATE.sil` para inyeccion en `dispatch_opencode`.
fn summarize_state_3lines(state_hash: &str, content: &str) -> String {
    let mut lines: Vec<String> = Vec::with_capacity(3);
    lines.push(format!("@state_hash={state_hash}"));
    for raw in content.lines() {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with("@phase")
            || t.starts_with("@status")
            || t.starts_with("@next")
            || t.starts_with("phase")
            || t.starts_with("next")
        {
            lines.push(t.chars().take(120).collect());
            if lines.len() == 3 {
                break;
            }
        }
    }
    while lines.len() < 3 {
        lines.push("@note=none".to_string());
    }
    lines.join("\n")
}

/// Resultado de auditoria delta tras ejecutar OpenCode.
struct DeltaAuditOutcome {
    files_touched: Vec<String>,
    violation: Option<GateError>,
    rolled_back: bool,
}

impl AppState {
    pub(super) async fn tool_run_local_gate(&self, params: Value) -> Result<Value, GateError> {
        let p: RunLocalGateParams = from_value(params).map_err(|error| {
            GateError::InvalidParams(format!("parametros run_local_gate invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        let repo_root = policy
            .local_path(&slug)
            .ok_or_else(|| GateError::PolicyDenied(format!("repo sin local_path: {}", slug.as_str())))?;

        let gate_commands = super::gates::load_gate_commands(Path::new(repo_root))?;
        let (cmd_binary, cmd_args): (String, Vec<String>) =
            if let Some(argv) = gate_commands.get(p.gate.as_str()) {
                validate_argv(argv)?;
                (argv[0].clone(), argv[1..].to_vec())
            } else {
                match p.gate.as_str() {
                    "check" => (
                        "cargo".to_string(),
                        vec![
                            "check".to_string(),
                            "--workspace".to_string(),
                            "--all-targets".to_string(),
                        ],
                    ),
                    "clippy" => (
                        "cargo".to_string(),
                        vec![
                            "clippy".to_string(),
                            "--workspace".to_string(),
                            "--all-targets".to_string(),
                            "--".to_string(),
                            "-D".to_string(),
                            "warnings".to_string(),
                        ],
                    ),
                    "test" => {
                        if resolve_host_cargo_bin("cargo-nextest").is_some() {
                            (
                                "cargo".to_string(),
                                vec![
                                    "nextest".to_string(),
                                    "run".to_string(),
                                    "--workspace".to_string(),
                                    "--no-fail-fast".to_string(),
                                ],
                            )
                        } else {
                            (
                                "cargo".to_string(),
                                vec!["test".to_string(), "--workspace".to_string()],
                            )
                        }
                    }
                    "build_silicon" => (
                        "cargo".to_string(),
                        vec!["build".to_string(), "--release".to_string()],
                    ),
                    other => {
                        return Err(GateError::PolicyDenied(format!(
                            "gate no permitida: {other} (use check, clippy, test o build_silicon, o definala en .nemo/gates.yaml)"
                        )))
                    }
                }
            };

        const TIMEOUT_SECS: u64 = 180;

        let repo_lock = self.repo_lock(slug.as_str());
        let _repo_guard = repo_lock.lock().await;

        let mut cmd = build_gate_command(Path::new(repo_root), &cmd_binary, &cmd_args)?;
        let child = cmd.kill_on_drop(true).spawn().map_err(|error| {
            GateError::GateBuildFail(format!(
                "no se pudo ejecutar {} {}: {error}",
                cmd_binary,
                cmd_args.join(" ")
            ))
        })?;

        let (_cancel_tx, cancel_rx) = oneshot::channel::<()>();
        let (ok, exit_code, stdout, stderr, truncated, _effective) =
            Self::run_child_bounded(child, TIMEOUT_SECS, LOCAL_GATE_MAX_TAIL_BYTES, &[], cancel_rx)
                .await?;

        to_value(RunLocalGateResult {
            repo: p.repo,
            gate: p.gate,
            ok,
            exit_code,
            stdout,
            stderr,
            truncated,
        })
    }

    /// Ejecuta un proceso hijo ya spawnado con timeout, cancelacion cooperativa via
    /// `oneshot` y captura acotada por `RingBuffer` de 64 KiB sin perder salida parcial.
    async fn run_child_bounded(
        mut child: tokio::process::Child,
        timeout_secs: u64,
        max_tail_bytes: usize,
        extra_allowed: &[String],
        mut cancel_rx: oneshot::Receiver<()>,
    ) -> Result<(bool, Option<i32>, String, String, bool, u64), GateError> {
        let pgid = child.id().and_then(|p| i32::try_from(p).ok()).unwrap_or(0);
        let mut stdout = child.stdout.take().ok_or_else(|| {
            GateError::OcBootMiss("no se pudo obtener stdout del subproceso".to_string())
        })?;
        let mut stderr = child.stderr.take().ok_or_else(|| {
            GateError::OcBootMiss("no se pudo obtener stderr del subproceso".to_string())
        })?;

        let stdout_read = tokio::spawn(async move {
            let mut rb = RingBuffer::new(max_tail_bytes);
            let mut chunk = [0u8; 4096];
            loop {
                match stdout.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => rb.push_slice(&chunk[..n]),
                }
            }
            rb.into_utf8_lossy()
        });
        let stderr_read = tokio::spawn(async move {
            let mut rb = RingBuffer::new(max_tail_bytes);
            let mut chunk = [0u8; 4096];
            loop {
                match stderr.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => rb.push_slice(&chunk[..n]),
                }
            }
            rb.into_utf8_lossy()
        });

        let outcome = tokio::select! {
            wait_res = tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait()) => {
                match wait_res {
                    Ok(Ok(status)) => Ok(Some(status)),
                    Ok(Err(error)) => Err(GateError::OcBootMiss(format!("error esperando subproceso: {error}"))),
                    Err(_elapsed) => {
                        send_pgid_signal(pgid, SIGTERM);
                        if tokio::time::timeout(Duration::from_secs(2), child.wait()).await.is_err() {
                            send_pgid_signal(pgid, SIGKILL);
                            let _ = child.kill().await;
                            let _ = child.wait().await;
                        }
                        Ok(None)
                    }
                }
            }
            _ = &mut cancel_rx => {
                send_pgid_signal(pgid, SIGTERM);
                if tokio::time::timeout(Duration::from_secs(5), child.wait()).await.is_err() {
                    send_pgid_signal(pgid, SIGKILL);
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                }
                Ok(None)
            }
        }?;

        let (stdout_str, stdout_trunc) =
            tokio::time::timeout(Duration::from_millis(250), stdout_read)
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or_default();
        let (stderr_str, stderr_trunc) =
            tokio::time::timeout(Duration::from_millis(250), stderr_read)
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or_default();
        let truncated = stdout_trunc || stderr_trunc;

        // Redactar valores de variables de entorno permitidas en la salida capturada.
        let secret_values: Vec<String> = extra_allowed
            .iter()
            .filter_map(|name| env::var(name).ok())
            .collect();
        let stdout_str = redact_secrets(&stdout_str, &secret_values);
        let stderr_str = redact_secrets(&stderr_str, &secret_values);

        match outcome {
            Some(status) => Ok((
                status.success(),
                status.code(),
                stdout_str,
                stderr_str,
                truncated,
                timeout_secs,
            )),
            None => Ok((false, None, stdout_str, stderr_str, truncated, timeout_secs)),
        }
    }

    pub(super) async fn tool_dispatch_opencode(&self, params: Value) -> Result<Value, GateError> {
        let p: DispatchOpencodeParams = from_value(params).map_err(|error| {
            GateError::InvalidParams(format!("parametros dispatch_opencode invalidos: {error}"))
        })?;
        self.dispatch_agent_inner(p, AgentBackend::Opencode).await
    }

    pub(super) async fn tool_dispatch_agy(&self, params: Value) -> Result<Value, GateError> {
        let p: DispatchAgyParams = from_value(params).map_err(|error| {
            GateError::InvalidParams(format!("parametros dispatch_agy invalidos: {error}"))
        })?;
        let model = match p.model.as_deref() {
            Some(m) => Some(validate_agy_model(m)?),
            None => None,
        };
        let effort = match p.effort.as_deref() {
            Some(e) => Some(validate_agy_effort(e)?),
            None => None,
        };
        let base = DispatchOpencodeParams {
            repo: p.repo,
            task_prompt: p.task_prompt,
            allowed_files: p.allowed_files,
            timeout_secs: p.timeout_secs,
            async_mode: p.async_mode,
            auto_rollback: p.auto_rollback,
        };
        self.dispatch_agent_inner(base, AgentBackend::Agy { model, effort }).await
    }

    async fn dispatch_agent_inner(
        &self,
        p: DispatchOpencodeParams,
        backend: AgentBackend,
    ) -> Result<Value, GateError> {
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        policy.check_writable(&slug)?;
        let repo_root = policy
            .local_path(&slug)
            .ok_or_else(|| GateError::PolicyDenied(format!("repo sin local_path: {}", slug.as_str())))?;

        let extra_allowed = policy
            .allowed_repos
            .get(slug.as_str())
            .map(|rp| rp.allowed_env.clone())
            .unwrap_or_default();

        for path in &p.allowed_files {
            if Path::new(path)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(GateError::GateScopeDeny(format!(
                    "archivo no permitido (escape con ..): {path}"
                )));
            }
            if policy.forbidden.is_match(path) {
                return Err(GateError::GateSecBlock(format!("archivo prohibido: {path}")));
            }
        }

        const TIMEOUT_MIN_SECS: u64 = 5;
        const TIMEOUT_MAX_SECS: u64 = 300;
        const TIMEOUT_DEFAULT_SECS: u64 = 180;

        let timeout_secs = if p.timeout_secs == 0 {
            TIMEOUT_DEFAULT_SECS
        } else {
            p.timeout_secs.clamp(TIMEOUT_MIN_SECS, TIMEOUT_MAX_SECS)
        };

        // Inyeccion viva de cabecera de 3 lineas de .nemo/STATE.sil si existe.
        let state_header = Self::read_state_header(Path::new(repo_root));
        let mut full_prompt = String::new();
        if let Some(hdr) = state_header {
            full_prompt.push_str(&hdr);
            full_prompt.push_str("\n\n");
        }
        if !p.allowed_files.is_empty() {
            full_prompt.push_str(&format!(
                "ALCANCE ESTRICTO: solo puedes modificar estos archivos: {}.\n\n",
                p.allowed_files.join(", ")
            ));
        }
        full_prompt.push_str(&p.task_prompt);

        let (job_prefix, backend_name) = match &backend {
            AgentBackend::Opencode => ("oc", "opencode"),
            AgentBackend::Agy { .. } => ("agy", "agy"),
        };
        let slug_key = slug.as_str().to_string();
        let job_id = format!(
            "{}-{}-{}",
            job_prefix,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0),
            JOB_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );

        // Semaforo global de concurrencia (maximo 2 trabajos opencode simultaneos).
        let sem_permit = self
            .opencode_sem
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                GateError::ConcurrencyCap(
                    "limite global de concurrencia opencode alcanzado (max=2)".to_string(),
                )
            })?;

        // Adquisicion atomica de opencode_active + repo_lock ANTES de spawn.
        match self.opencode_active.entry(slug_key.clone()) {
            Entry::Occupied(existing) => {
                return Err(GateError::RepoLocked(format!(
                    "repositorio bloqueado por el trabajo activo {}",
                    existing.get()
                )));
            }
            Entry::Vacant(slot) => {
                slot.insert(job_id.clone());
            }
        }

        let repo_lock = self.repo_lock(slug.as_str());
        let repo_guard = match repo_lock.try_lock_owned() {
            Ok(g) => g,
            Err(_) => {
                self.opencode_active.remove(&slug_key);
                return Err(GateError::RepoLocked(
                    "repositorio bloqueado por otro trabajo".to_string(),
                ));
            }
        };

        let ephemeral_home = PathBuf::from("/tmp/nemo-gate-jobs").join(&job_id);
        let _ = fs::create_dir_all(&ephemeral_home);

        let guard = ActiveJobGuard {
            slug_key: slug_key.clone(),
            job_id: job_id.clone(),
            active_map: Arc::clone(&self.opencode_active),
            children_map: Arc::clone(&self.opencode_children),
            index_cache: Arc::clone(&self.index_cache),
            ephemeral_home: Some(ephemeral_home.clone()),
            _repo_guard: repo_guard,
            _sem_permit: sem_permit,
        };

        let base_head = git_cli::git_rev_parse_head(Path::new(repo_root)).unwrap_or_default();
        let pre_snapshot = Self::snapshot_dirty_hashes(repo_root)?;

        let mut cmd = match &backend {
            AgentBackend::Opencode => {
                build_opencode_command(Path::new(repo_root), &ephemeral_home, &full_prompt, &extra_allowed)?
            }
            AgentBackend::Agy { model, effort } => build_agy_command(
                Path::new(repo_root),
                &ephemeral_home,
                &full_prompt,
                &extra_allowed,
                timeout_secs,
                model.as_deref(),
                effort.as_deref(),
            )?,
        };
        let child = cmd.kill_on_drop(true).spawn().map_err(|error| {
            GateError::OcBootMiss(format!("no se pudo iniciar {backend_name} en bwrap: {error}"))
        })?;
        let pgid = child.id().and_then(|pid| i32::try_from(pid).ok()).unwrap_or(0);
        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        let handle_slot = Arc::new(Mutex::new(Some(RunningJobHandle {
            pgid,
            cancel_tx: Some(cancel_tx),
        })));
        self.opencode_children.insert(job_id.clone(), handle_slot);

        if p.async_mode {
            self.enqueue_opencode_job(job_id.clone()).await;
            self.opencode_jobs.insert(
                job_id.clone(),
                OpencodeJobStatusResult {
                    job_id: job_id.clone(),
                    repo: p.repo.clone(),
                    status: "running".to_string(),
                    ok: None,
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    truncated: false,
                    effective_timeout_secs: timeout_secs,
                    error: None,
                    files_touched: Vec::new(),
                    first_err_line: None,
                    wire_sil: None,
                },
            );

            let repo_root_bg = repo_root.to_string();
            let repo_slug_bg = p.repo.clone();
            let policy_bg = policy.clone();
            let allowed_bg = p.allowed_files.clone();
            let auto_rollback_bg = p.auto_rollback;
            let extra_allowed_bg = extra_allowed.clone();
            let jobs_bg = Arc::clone(&self.opencode_jobs);
            let job_id_bg = job_id.clone();
            let cancelled_bg = Arc::clone(&self.opencode_cancelled);

            tokio::spawn(async move {
                let _guard = guard;
                let run_res = Self::run_child_bounded(
                    child,
                    timeout_secs,
                    OPENCODE_MAX_TAIL_BYTES,
                    &extra_allowed_bg,
                    cancel_rx,
                )
                .await;

                let (ok, exit_code, stdout, stderr, truncated, _effective) = match run_res {
                    Ok(r) => r,
                    Err(error) => {
                        cancelled_bg.remove(&job_id_bg);
                        let err_msg = error.to_string();
                        let wire = format_wire_sil(&repo_slug_bg, false, None, &[], Some(&err_msg));
                        jobs_bg.insert(
                            job_id_bg.clone(),
                            OpencodeJobStatusResult {
                                job_id: job_id_bg,
                                repo: repo_slug_bg,
                                status: "failed".to_string(),
                                ok: Some(false),
                                exit_code: None,
                                stdout: String::new(),
                                stderr: String::new(),
                                truncated: false,
                                effective_timeout_secs: timeout_secs,
                                error: Some(err_msg.clone()),
                                files_touched: Vec::new(),
                                first_err_line: Some(err_msg),
                                wire_sil: Some(wire),
                            },
                        );
                        return;
                    }
                };

                let was_cancelled = cancelled_bg.remove(&job_id_bg).is_some();
                let audit = Self::audit_and_delta_rollback(
                    &repo_root_bg,
                    &policy_bg,
                    &base_head,
                    &allowed_bg,
                    &pre_snapshot,
                    ok && !was_cancelled,
                    auto_rollback_bg,
                    Some(&job_id_bg),
                )
                .await;

                let final_ok = ok && !was_cancelled && audit.violation.is_none();
                let status = if was_cancelled {
                    "cancelled".to_string()
                } else if final_ok {
                    "done".to_string()
                } else {
                    "failed".to_string()
                };
                let first_err = audit
                    .violation
                    .as_ref()
                    .map(|e| e.to_string())
                    .or_else(|| extract_first_err_line(&stdout, &stderr));
                let error = if let Some(v) = audit.violation {
                    Some(v.to_string())
                } else if !ok && !was_cancelled {
                    Some(format!("{backend_name} run finalizo sin exito"))
                } else {
                    None
                };
                let wire = format_wire_sil(
                    &repo_slug_bg,
                    final_ok,
                    exit_code,
                    &audit.files_touched,
                    first_err.as_deref(),
                );

                jobs_bg.insert(
                    job_id_bg.clone(),
                    OpencodeJobStatusResult {
                        job_id: job_id_bg,
                        repo: repo_slug_bg,
                        status,
                        ok: Some(final_ok),
                        exit_code,
                        stdout,
                        stderr,
                        truncated,
                        effective_timeout_secs: timeout_secs,
                        error,
                        files_touched: audit.files_touched,
                        first_err_line: first_err,
                        wire_sil: Some(wire),
                    },
                );
            });

            return to_value(DispatchOpencodeResult {
                repo: p.repo,
                ok: true,
                exit_code: None,
                effective_timeout_secs: timeout_secs,
                stdout: String::new(),
                stderr: String::new(),
                truncated: false,
                job_id: Some(job_id),
                status: Some("running".to_string()),
                files_touched: Vec::new(),
                first_err_line: None,
                wire_sil: None,
            });
        }

        // Modo sincrono: mantiene RAII guard y preserva stdout/stderr/exit_code aunque falle.
        let _guard = guard;
        let (ok, exit_code, stdout, stderr, truncated, effective_timeout_secs) =
            Self::run_child_bounded(child, timeout_secs, OPENCODE_MAX_TAIL_BYTES, &extra_allowed, cancel_rx)
                .await?;

        let audit = Self::audit_and_delta_rollback(
            repo_root,
            &policy,
            &base_head,
            &p.allowed_files,
            &pre_snapshot,
            ok,
            p.auto_rollback,
            Some(&job_id),
        )
        .await;

        let final_ok = ok && audit.violation.is_none();
        let first_err = audit
            .violation
            .as_ref()
            .map(|e| e.to_string())
            .or_else(|| extract_first_err_line(&stdout, &stderr));
        let wire = format_wire_sil(
            &p.repo,
            final_ok,
            exit_code,
            &audit.files_touched,
            first_err.as_deref(),
        );

        let status_str = if final_ok {
            "done"
        } else if audit.rolled_back {
            "rolled_back"
        } else {
            "failed"
        };

        to_value(DispatchOpencodeResult {
            repo: p.repo,
            ok: final_ok,
            exit_code,
            effective_timeout_secs,
            stdout,
            stderr,
            truncated,
            job_id: None,
            status: Some(status_str.to_string()),
            files_touched: audit.files_touched,
            first_err_line: first_err,
            wire_sil: Some(wire),
        })
    }

    /// Cancela un trabajo asincrono de opencode via `oneshot` + `SIGTERM`/`SIGKILL`
    /// sobre su grupo de procesos (`-pgid`). Normaliza el slug al liberar el lock.
    pub(super) async fn tool_opencode_job_cancel(&self, params: Value) -> Result<Value, GateError> {
        let p: OpencodeJobCancelParams = from_value(params).map_err(|error| {
            GateError::InvalidParams(format!("parametros opencode_job_cancel invalidos: {error}"))
        })?;
        let mut entry = match self.opencode_jobs.get_mut(&p.job_id) {
            Some(e) => e,
            None => {
                return Err(GateError::PolicyDenied(format!(
                    "job_id desconocido: {}",
                    p.job_id
                )));
            }
        };
        let already_terminal = matches!(
            entry.status.as_str(),
            "done" | "failed" | "cancelled" | "rolled_back"
        );
        if already_terminal {
            return to_value(OpencodeJobCancelResult {
                job_id: p.job_id.clone(),
                cancelled: entry.status == "cancelled",
                status: entry.status.clone(),
            });
        }
        let repo_slug = normalize_slug(&entry.repo);
        let handle_slot = self.opencode_children.get(&p.job_id).map(|r| Arc::clone(r.value()));
        if let Some(slot) = handle_slot {
            let mut guard = slot.lock().await;
            if let Some(handle) = guard.as_mut() {
                let pgid = handle.pgid;
                if let Some(tx) = handle.cancel_tx.take() {
                    let _ = tx.send(());
                }
                send_pgid_signal(pgid, SIGTERM);
                let job_id_cancel = p.job_id.clone();
                let cancelled_bg = Arc::clone(&self.opencode_cancelled);
                tokio::spawn(async move {
                    sleep(Duration::from_secs(5)).await;
                    send_pgid_signal(pgid, SIGKILL);
                    let _ = cancelled_bg.remove(&job_id_cancel);
                });
            }
        }
        self.opencode_cancelled.insert(p.job_id.clone(), ());
        entry.status = "cancelled".to_string();
        entry.ok = Some(false);
        entry.error = Some("trabajo cancelado por solicitud".to_string());
        drop(entry);
        self.opencode_active.remove(&repo_slug);
        to_value(OpencodeJobCancelResult {
            job_id: p.job_id,
            cancelled: true,
            status: "cancelled".to_string(),
        })
    }

    /// Inserta un job_id en el orden FIFO y evicta los trabajos terminales mas
    /// antiguos cuando se supera MAX_JOBS (LOGS_LRU50), sin evictar nunca `running`.
    pub(super) async fn enqueue_opencode_job(&self, job_id: String) {
        let mut order = self.opencode_order.lock().await;
        order.push_back(job_id);
        let mut scanned = 0usize;
        while order.len() > MAX_JOBS && scanned < order.len() {
            if let Some(candidate) = order.pop_front() {
                let is_running = self
                    .opencode_jobs
                    .get(&candidate)
                    .map(|e| e.status == "running")
                    .unwrap_or(false);
                if is_running {
                    order.push_back(candidate);
                    scanned += 1;
                } else {
                    self.opencode_jobs.remove(&candidate);
                    self.opencode_children.remove(&candidate);
                    self.opencode_cancelled.remove(&candidate);
                }
            }
        }
    }

    pub(super) async fn tool_opencode_job_status(&self, params: Value) -> Result<Value, GateError> {
        let p: OpencodeJobStatusParams = from_value(params).map_err(|error| {
            GateError::InvalidParams(format!("parametros opencode_job_status invalidos: {error}"))
        })?;
        match self.opencode_jobs.get(&p.job_id) {
            Some(entry) => to_value(entry.value().clone()),
            None => Err(GateError::PolicyDenied(format!(
                "job_id desconocido: {}",
                p.job_id
            ))),
        }
    }

    /// Lee `.nemo/STATE.sil` de un repositorio y devuelve su hash FNV-1a (CAS) y resumen de 3 lineas.
    pub(super) async fn tool_ctx_resume(&self, params: Value) -> Result<Value, GateError> {
        let p: CtxResumeParams = from_value(params).map_err(|error| {
            GateError::InvalidParams(format!("parametros ctx_resume invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        let repo_root = policy
            .local_path(&slug)
            .ok_or_else(|| GateError::PolicyDenied(format!("repo sin local_path: {}", slug.as_str())))?;

        let state_path = Path::new(repo_root).join(".nemo/STATE.sil");
        if !state_path.is_file() {
            return to_value(CtxResumeResult {
                repo: p.repo,
                exists: false,
                state_hash: String::new(),
                summary_3lines: "@state_hash=empty\n@phase=unset\n@next=unset".to_string(),
                content: String::new(),
            });
        }
        let content = fs::read_to_string(&state_path).map_err(|error| {
            GateError::GitExec(format!("no se pudo leer .nemo/STATE.sil: {error}"))
        })?;
        let state_hash = format!("{:016x}", Self::fnv1a_64(content.as_bytes()));
        let summary_3lines = summarize_state_3lines(&state_hash, &content);
        to_value(CtxResumeResult {
            repo: p.repo,
            exists: true,
            state_hash,
            summary_3lines,
            content,
        })
    }

    /// Actualiza `.nemo/STATE.sil` de forma atomica (tmp + rename) verificando
    /// `expected_hash` (FNV-1a 64-bit CAS).
    pub(super) async fn tool_ctx_checkpoint(&self, params: Value) -> Result<Value, GateError> {
        let p: CtxCheckpointParams = from_value(params).map_err(|error| {
            GateError::InvalidParams(format!("parametros ctx_checkpoint invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        policy.check_writable(&slug)?;
        let repo_root = policy
            .local_path(&slug)
            .ok_or_else(|| GateError::PolicyDenied(format!("repo sin local_path: {}", slug.as_str())))?;

        let repo_lock = self.repo_lock(slug.as_str());
        let _repo_guard = repo_lock.lock().await;

        let nemo_dir = Path::new(repo_root).join(".nemo");
        let state_path = nemo_dir.join("STATE.sil");
        let current_hash = if state_path.is_file() {
            let cur = fs::read(&state_path).map_err(|error| {
                GateError::GitExec(format!("no se pudo leer .nemo/STATE.sil: {error}"))
            })?;
            format!("{:016x}", Self::fnv1a_64(&cur))
        } else {
            String::new()
        };

        if current_hash != p.expected_hash {
            return Err(GateError::StateCas(format!(
                "CAS mismatch en .nemo/STATE.sil: esperado='{}', actual='{}'",
                p.expected_hash, current_hash
            )));
        }

        fs::create_dir_all(&nemo_dir).map_err(|error| {
            GateError::GitExec(format!("no se pudo crear .nemo/: {error}"))
        })?;
        let tmp_path = nemo_dir.join(format!(".STATE.sil.tmp.{}", std::process::id()));
        fs::write(&tmp_path, p.content.as_bytes()).map_err(|error| {
            GateError::GitExec(format!("no se pudo escribir temporal de STATE.sil: {error}"))
        })?;
        fs::rename(&tmp_path, &state_path).map_err(|error| {
            let _ = fs::remove_file(&tmp_path);
            GateError::GitExec(format!("no se pudo reemplazar .nemo/STATE.sil: {error}"))
        })?;

        let new_hash = format!("{:016x}", Self::fnv1a_64(p.content.as_bytes()));
        to_value(CtxCheckpointResult {
            repo: p.repo,
            prev_hash: current_hash,
            new_hash,
            bytes: p.content.len(),
        })
    }

    fn read_state_header(repo_root: &Path) -> Option<String> {
        let state_path = repo_root.join(".nemo/STATE.sil");
        let content = fs::read_to_string(state_path).ok()?;
        let hash = format!("{:016x}", Self::fnv1a_64(content.as_bytes()));
        Some(summarize_state_3lines(&hash, &content))
    }

    /// Hash FNV-1a de 64 bits sobre `bytes`.
    pub(super) fn fnv1a_64(bytes: &[u8]) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2323;
        for &byte in bytes {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash
    }

    /// Captura un instantaneo del working tree (`git status --porcelain -uall`):
    /// ruta relativa -> hash FNV-1a 64-bit del contenido en disco, o `None` si
    /// el archivo no existe o no se puede leer.
    fn snapshot_dirty_hashes(
        repo_root: &str,
    ) -> Result<HashMap<String, Option<u64>>, GateError> {
        let mut snapshot: HashMap<String, Option<u64>> = HashMap::new();
        let output = std::process::Command::new("git")
            .args(["status", "--porcelain", "-uall"])
            .current_dir(repo_root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map_err(|error| {
                GateError::GitExec(format!("no se pudo ejecutar git status: {error}"))
            })?;
        if !output.status.success() {
            return Ok(snapshot);
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let line = line.trim_end();
            if line.is_empty() {
                continue;
            }
            let mut ruta = line.get(3..).unwrap_or(line).trim();
            ruta = ruta.split(" -> ").last().unwrap_or(ruta).trim();
            ruta = ruta.strip_prefix("./").unwrap_or(ruta);
            let full_path = Path::new(repo_root).join(ruta);
            let hash = fs::read(&full_path).ok().map(|content| Self::fnv1a_64(&content));
            snapshot.insert(ruta.to_string(), hash);
        }
        Ok(snapshot)
    }

    /// Audita cambios delta (incluyendo anti-bypass `git commit` verificando `HEAD != base_head`)
    /// y ejecuta rollback **solo sobre archivos delta** preservando archivos sucios previos.
    #[allow(clippy::too_many_arguments)]
    async fn audit_and_delta_rollback(
        repo_root: &str,
        policy: &Policy,
        base_head: &str,
        allowed_files: &[String],
        pre_snapshot: &HashMap<String, Option<u64>>,
        ok: bool,
        auto_rollback: bool,
        job_id: Option<&str>,
    ) -> DeltaAuditOutcome {
        let mut files_touched: Vec<String> = Vec::new();
        let mut touched_untracked: Vec<String> = Vec::new();
        let mut touched_forbidden: Vec<String> = Vec::new();
        let mut violation: Option<GateError> = None;

        // 1. Anti-bypass: detectar si el subproceso creo commits locales (HEAD != base_head).
        let current_head = git_cli::git_rev_parse_head(Path::new(repo_root)).unwrap_or_default();
        let head_changed = !base_head.is_empty() && !current_head.is_empty() && current_head != base_head;
        if head_changed {
            violation = Some(GateError::GateSecBlock(format!(
                "bypass detectado: HEAD cambio de {base_head} a {current_head}"
            )));
            let _ = tokio::process::Command::new("git")
                .args(["reset", "--mixed", base_head])
                .current_dir(repo_root)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
        }

        // 2. Inspeccionar working tree y aislar solo el delta respecto a `pre_snapshot`.
        if let Ok(output) = tokio::process::Command::new("git")
            .args(["status", "--porcelain", "-uall"])
            .current_dir(repo_root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .await
        {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                for line in stdout.lines() {
                    let line = line.trim_end();
                    if line.is_empty() {
                        continue;
                    }
                    let is_untracked = line.starts_with("??");
                    let mut ruta = line.get(3..).unwrap_or(line).trim();
                    ruta = ruta.split(" -> ").last().unwrap_or(ruta).trim();
                    ruta = ruta.strip_prefix("./").unwrap_or(ruta);

                    let full_path = Path::new(repo_root).join(ruta);
                    let current_hash = fs::read(&full_path).ok().map(|c| Self::fnv1a_64(&c));
                    if let Some(pre_hash) = pre_snapshot.get(ruta) {
                        if pre_hash == &current_hash {
                            continue;
                        }
                    }

                    files_touched.push(ruta.to_string());
                    if is_untracked && !pre_snapshot.contains_key(ruta) {
                        touched_untracked.push(ruta.to_string());
                    }

                    if policy.forbidden.is_match(ruta) {
                        touched_forbidden.push(ruta.to_string());
                        if violation.is_none() {
                            violation = Some(GateError::GateSecBlock(format!(
                                "cambio en ruta prohibida: {ruta}"
                            )));
                        }
                    } else if !allowed_files.is_empty() {
                        let permitido = allowed_files
                            .iter()
                            .any(|f| f.strip_prefix("./").unwrap_or(f) == ruta);
                        if !permitido && violation.is_none() {
                            violation = Some(GateError::GateScopeDeny(format!(
                                "cambio fuera del alcance permitido: {ruta}"
                            )));
                        }
                    }
                }
            }
        }

        let must_rollback =
            head_changed || !touched_forbidden.is_empty() || violation.is_some() || (auto_rollback && !ok);

        if must_rollback && !files_touched.is_empty() {
            for ruta in &files_touched {
                if touched_untracked.contains(ruta) {
                    let _ = fs::remove_file(Path::new(repo_root).join(ruta));
                } else {
                    let _ = tokio::process::Command::new("git")
                        .args(["checkout", "--", ruta])
                        .current_dir(repo_root)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .await;
                }
            }
            let record = serde_json::json!({
                "event": "opencode_delta_rollback",
                "job_id": job_id,
                "repo": repo_root,
                "base_head": base_head,
                "head_changed": head_changed,
                "rolled_back": true,
                "ok": ok,
                "auto_rollback": auto_rollback,
                "files_touched": files_touched,
                "touched_forbidden": touched_forbidden,
            });
            append_audit_line(&record);
        }

        DeltaAuditOutcome {
            files_touched,
            violation,
            rolled_back: must_rollback,
        }
    }
}

#[cfg(test)]
mod env_tests {
    use super::*;

    #[test]
    fn resolve_safe_env_with_filtra_prohibidas() {
        let extra = vec![
            "GITHUB_TOKEN".to_string(),
            "NEMO_GATE_TOKEN".to_string(),
            "AWS_SECRET".to_string(),
            "CLOUDFLARE_API_TOKEN".to_string(),
            "".to_string(),
            "BAD=VAL".to_string(),
        ];
        let env = resolve_safe_env_with(&extra, None, |k| match k {
            "PATH" => Some("/bin".to_string()),
            "CLOUDFLARE_API_TOKEN" => Some("tok1234".to_string()),
            _ => None,
        });
        let keys: Vec<&str> = env.iter().map(|(k, _)| k.as_str()).collect();
        assert!(keys.contains(&"PATH"));
        assert!(keys.contains(&"CLOUDFLARE_API_TOKEN"));
        assert!(!keys.contains(&"GITHUB_TOKEN"));
        assert!(!keys.contains(&"NEMO_GATE_TOKEN"));
        assert!(!keys.contains(&"AWS_SECRET"));
    }

    #[test]
    fn resolve_safe_env_with_override_home_gana() {
        let env = resolve_safe_env_with(&[], Some("/tmp/override-home"), |k| {
            if k == "HOME" {
                Some("/home/real".to_string())
            } else {
                None
            }
        });
        let home: Option<&str> = env
            .iter()
            .find(|(k, _)| k == "HOME")
            .map(|(_, v)| v.as_str());
        assert_eq!(home, Some("/tmp/override-home"));
    }

    #[test]
    fn redact_secrets_oculta_largos_y_deja_cortos() {
        let secrets = vec![
            "TOKEN1234".to_string(),
            "ab".to_string(),
            "X".to_string(),
        ];
        let out = redact_secrets("valor=TOKEN1234 y ab y X", &secrets);
        assert!(out.contains("[REDACTED]"));
        assert!(!out.contains("TOKEN1234"));
        assert!(out.contains("ab"));
        assert!(out.contains("X"));
    }
}
