#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Sandbox `bwrap` fail-closed, construccion de comandos para `opencode`, `agy` y
//! puertas locales (`cargo`), entorno seguro (`env_clear`), redaccion unificada y
//! ejecucion acotada con cancelacion cooperativa por PGID.

use super::proc_util::RingBuffer;
use nemo_core::error::GateError;
use nemo_core::redact::redact_text;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::oneshot;

pub(super) const SIGTERM: i32 = 15;
pub(super) const SIGKILL: i32 = 9;

#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

/// Aisla el proceso hijo en su propio grupo de procesos en Unix (`process_group(0)`).
pub(super) fn configure_process_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }
    #[cfg(not(unix))]
    {
        let _ = cmd;
    }
}

/// Envia una senal POSIX al grupo de procesos `-pgid` en Unix o termina el PID en Windows.
pub(super) fn send_pgid_signal(pgid: i32, sig: i32) {
    if pgid > 0 {
        #[cfg(unix)]
        {
            // SAFETY: `kill(-pgid, sig)` es una llamada POSIX estandar sobre el PGID
            // creado con `process_group(0)` por este proceso.
            unsafe {
                let _ = kill(-pgid, sig);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = sig;
            if let Ok(pid) = u32::try_from(pgid) {
                let _ = nemo_platform::terminate_pid(pid);
            }
        }
    }
}

/// Comprueba si `/usr/bin/bwrap` existe en el host.
pub(super) fn bwrap_available() -> bool {
    Path::new("/usr/bin/bwrap").exists()
}

const MAX_SECRET_SCAN_DEPTH: u8 = 4;
const MAX_SECRET_MASKS: usize = 128;

fn is_secret_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == ".env"
        || lower.starts_with(".env.")
        || lower.ends_with(".key")
        || lower.ends_with(".pem")
}

fn is_secret_scan_ignored_dir(name: &str) -> bool {
    matches!(
        name,
        ".git" | "target" | "node_modules" | "dist" | ".astro" | ".next" | ".wrangler" | ".cache"
    )
}

fn walk_repo_secrets(dir: &Path, depth: u8, out: &mut Vec<PathBuf>) {
    if out.len() >= MAX_SECRET_MASKS {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<_> = entries.flatten().collect();
    children.sort_by_key(|e| e.file_name());
    for entry in children {
        if out.len() >= MAX_SECRET_MASKS {
            break;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if meta.file_type().is_file() {
            if is_secret_filename(&name_str) {
                out.push(path);
            }
        } else if meta.file_type().is_dir() && depth > 0 && !is_secret_scan_ignored_dir(&name_str) {
            walk_repo_secrets(&path, depth - 1, out);
        }
    }
}

/// Recolecta archivos regulares sensibles (`.env`, `.env.*`, `*.key`, `*.pem`) dentro de `repo_root`
/// sin seguir symlinks, para enmascararlos con `--ro-bind /dev/null <path>` dentro de `bwrap`.
pub(super) fn collect_repo_secret_paths(repo_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    walk_repo_secrets(repo_root, MAX_SECRET_SCAN_DEPTH, &mut out);
    out
}

/// Agrega flags `--ro-bind /dev/null <secret>` a un vector de argumentos `bwrap`.
pub(super) fn append_repo_secret_mask_args(args: &mut Vec<String>, repo_root: &Path) {
    for secret in collect_repo_secret_paths(repo_root) {
        args.push("--ro-bind".to_string());
        args.push("/dev/null".to_string());
        args.push(secret.to_string_lossy().into_owned());
    }
}

/// Agrega flags `--ro-bind /dev/null <secret>` directamente a un `Command` de `bwrap`.
pub(super) fn append_repo_secret_masks(cmd: &mut Command, repo_root: &Path) {
    let mut mask_args = Vec::new();
    append_repo_secret_mask_args(&mut mask_args, repo_root);
    if !mask_args.is_empty() {
        cmd.args(&mask_args);
    }
}

/// Resuelve variables de entorno seguras: `SAFE_VARS` mas las de `extra_allowed`
/// que no esten prohibidas mediante `is_forbidden_env_var`.
pub(super) fn resolve_safe_env_with<F>(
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
        "PNPM_HOME",
        "XDG_CACHE_HOME",
        "NVIDIA_API_KEY",
    ];
    let mut out: Vec<(String, String)> = Vec::new();
    for key in SAFE_VARS {
        if let Some(val) = lookup(key) {
            out.push((key.to_string(), val));
        }
    }
    #[cfg(windows)]
    for key in nemo_platform::env_safe::WINDOWS_REQUIRED_ENV_VARS {
        if !out.iter().any(|(k, _)| k.eq_ignore_ascii_case(key))
            && let Some(val) = lookup(key)
        {
            out.push(((*key).to_string(), val));
        }
    }
    for key in extra_allowed {
        if !nemo_core::policy::is_forbidden_env_var(key)
            && let Some(val) = lookup(key)
        {
            out.push((key.clone(), val));
        }
    }
    if let Some(home) = override_home {
        out.push(("HOME".to_string(), home.to_string()));
    } else if let Some(home) = lookup("HOME") {
        out.push(("HOME".to_string(), home));
    }
    out
}

/// Aplica `env_clear()` y reinyecta solo variables seguras de entorno de desarrollo.
pub(super) fn apply_safe_env(
    cmd: &mut Command,
    extra_allowed: &[String],
    override_home: Option<&str>,
) {
    cmd.env_clear();
    for (key, val) in resolve_safe_env_with(extra_allowed, override_home, |k| env::var(k).ok()) {
        cmd.env(key, val);
    }
}

/// Resuelve un binario auxiliar de Rust (`sccache`, `cargo-nextest`, `agy`, etc.) en el host.
pub(super) fn resolve_host_cargo_bin(name: &str) -> Option<PathBuf> {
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

pub(super) fn validate_agy_effort(effort: &str) -> Result<String, GateError> {
    match effort {
        "low" | "medium" | "high" | "xhigh" | "max" => Ok(effort.to_string()),
        other => Err(GateError::InvalidParams(format!(
            "effort invalido para agy: {other} (use low, medium, high, xhigh o max)"
        ))),
    }
}

pub(super) fn validate_agy_model(model: &str) -> Result<String, GateError> {
    if model.is_empty() || model.len() > 64 || model.starts_with('-') {
        return Err(GateError::InvalidParams(format!(
            "model invalido para agy: {model}"
        )));
    }
    if !model
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '/'))
    {
        return Err(GateError::InvalidParams(format!(
            "caracteres no permitidos en model de agy: {model}"
        )));
    }
    Ok(model.to_string())
}

fn copy_dir_shallow(src: &Path, dst: &Path, depth: u8) {
    let Ok(entries) = fs::read_dir(src) else {
        return;
    };
    let _ = fs::create_dir_all(dst);
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let name = entry.file_name();
        if meta.file_type().is_file() && meta.len() <= 8 * 1024 * 1024 {
            let _ = fs::copy(&path, dst.join(name));
        } else if meta.file_type().is_dir() && depth > 0 {
            copy_dir_shallow(&path, &dst.join(name), depth - 1);
        }
    }
}

fn new_bwrap_base() -> Result<Command, GateError> {
    if !bwrap_available() {
        return Err(GateError::PolicyDenied(
            "bwrap no disponible en /usr/bin/bwrap (sandbox fail-closed)".to_string(),
        ));
    }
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
    Ok(b)
}

/// Construye el `Command` para lanzar `opencode` dentro de `bwrap` en Linux
/// o con entorno limpio + validacion anti-shim `.cmd`/`.bat` + Job Object en Windows.
pub(super) fn build_opencode_command(
    repo_path: &Path,
    ephemeral_home: &Path,
    prompt: &str,
    extra_allowed: &[String],
) -> Result<Command, GateError> {
    #[cfg(windows)]
    {
        let eph_str = ephemeral_home.to_string_lossy().to_string();
        nemo_platform::validate_windows_argv("opencode", &["run", prompt])
            .map_err(GateError::PolicyDenied)?;
        let mut b = Command::new("opencode");
        b.args(["run", prompt]);
        apply_safe_env(&mut b, extra_allowed, Some(&eph_str));
        b.env("RUSTC_WRAPPER", "");
        b.env("CARGO_BUILD_JOBS", "2");
        b.env_remove("SCCACHE_DIR");
        b.env_remove("SCCACHE_CACHE_SIZE");
        b.current_dir(repo_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        return Ok(b);
    }

    #[cfg(not(windows))]
    {
        let repo_str = repo_path.to_string_lossy().to_string();
        let eph_str = ephemeral_home.to_string_lossy().to_string();
        let mut b = new_bwrap_base()?;

    if let Ok(real_home) = env::var("HOME") {
        let real_home_path = PathBuf::from(&real_home);
        b.args(["--bind", &eph_str, &real_home]);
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
        let cargo_cfg = real_home_path.join(".cargo/config.toml");
        if cargo_cfg.is_file() {
            let s = cargo_cfg.to_string_lossy().to_string();
            b.args(["--ro-bind", &s, &s]);
        }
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
        let eph_oc_share = ephemeral_home.join(".local/share/opencode");
        let _ = fs::create_dir_all(&eph_oc_share);
        for fname in [
            "auth.json",
            "credentials.json",
            "opencode.db",
            "opencode.db-wal",
            "opencode.db-shm",
        ] {
            let src = real_home_path.join(".local/share/opencode").join(fname);
            if src.is_file() {
                let _ = fs::copy(&src, eph_oc_share.join(fname));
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
    b.env("RUSTC_WRAPPER", "");
    b.env_remove("SCCACHE_DIR");
    b.env_remove("SCCACHE_CACHE_SIZE");

    if let Some(parent) = repo_path.parent() {
        let parent_str = parent.to_string_lossy();
        b.args(["--tmpfs", parent_str.as_ref()]);
    }
    b.args(["--bind", &repo_str, &repo_str]);
    append_repo_secret_masks(&mut b, repo_path);
    b.args(["--chdir", &repo_str, "--", "opencode", "run", prompt]);
    b.current_dir(repo_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_process_group(&mut b);
    Ok(b)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_agy_command(
    repo_path: &Path,
    ephemeral_home: &Path,
    prompt: &str,
    extra_allowed: &[String],
    timeout_secs: u64,
    model: Option<&str>,
    effort: Option<&str>,
) -> Result<Command, GateError> {
    let repo_str = repo_path.to_string_lossy().to_string();
    let eph_str = ephemeral_home.to_string_lossy().to_string();
    let mut b = new_bwrap_base()?;

    if let Ok(real_home) = env::var("HOME") {
        let real_home_path = PathBuf::from(&real_home);
        b.args(["--bind", &eph_str, &real_home]);
        for rel in [
            ".cargo/registry",
            ".cargo/bin",
            ".rustup",
            ".local/bin",
            ".gemini/bin",
            ".gemini/config/plugins",
            ".cache/ms-playwright",
            ".local/share/pnpm",
        ] {
            let src = real_home_path.join(rel);
            if src.is_dir() {
                let s = src.to_string_lossy().to_string();
                b.args(["--ro-bind", &s, &s]);
            }
        }
        let cargo_cfg = real_home_path.join(".cargo/config.toml");
        if cargo_cfg.is_file() {
            let s = cargo_cfg.to_string_lossy().to_string();
            b.args(["--ro-bind", &s, &s]);
        }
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
        let eph_cfg_agy = ephemeral_home.join(".config/antigravity");
        let _ = fs::create_dir_all(&eph_cfg_agy);
        let cred_scope = real_home_path.join(".config/antigravity/credential-user-scope");
        if cred_scope.is_file() {
            let _ = fs::copy(&cred_scope, eph_cfg_agy.join("credential-user-scope"));
        }
        let eph_gem_cfg = ephemeral_home.join(".gemini/config");
        let _ = fs::create_dir_all(&eph_gem_cfg);
        for fname in [".migrated", "config.json", "mcp_config.json"] {
            let src = real_home_path.join(".gemini/config").join(fname);
            if src.is_file() {
                let _ = fs::copy(&src, eph_gem_cfg.join(fname));
            }
        }
        let eph_agy_cli = ephemeral_home.join(".gemini/antigravity-cli");
        let _ = fs::create_dir_all(&eph_agy_cli);
        for fname in [
            "settings.json",
            "installation_id",
            "jetski_state.pbtxt",
            "jetbox_summaries_proto.pb",
            "conversation_summaries.db",
        ] {
            let src = real_home_path.join(".gemini/antigravity-cli").join(fname);
            if src.is_file() {
                let _ = fs::copy(&src, eph_agy_cli.join(fname));
            }
        }
        let real_agy_dir = real_home_path.join(".gemini/antigravity");
        if real_agy_dir.is_dir() {
            copy_dir_shallow(&real_agy_dir, &ephemeral_home.join(".gemini/antigravity"), 2);
        }
        apply_safe_env(&mut b, extra_allowed, Some(&real_home));
    } else {
        apply_safe_env(&mut b, extra_allowed, Some(&eph_str));
    }
    b.env("RUSTC_WRAPPER", "");
    b.env_remove("SCCACHE_DIR");
    b.env_remove("SCCACHE_CACHE_SIZE");
    if let Some(parent) = repo_path.parent() {
        b.args(["--tmpfs", parent.to_string_lossy().as_ref()]);
    }
    b.args(["--bind", &repo_str, &repo_str]);
    append_repo_secret_masks(&mut b, repo_path);
    let agy_bin = resolve_host_cargo_bin("agy")
        .ok_or_else(|| GateError::OcBootMiss("binario agy no encontrado en el host".to_string()))?;
    let agy_resolved = fs::canonicalize(&agy_bin).unwrap_or(agy_bin);
    let agy_bin_str = agy_resolved.to_string_lossy().to_string();
    if env::var("HOME").ok().is_some_and(|h| agy_bin_str.starts_with(&h)) {
        b.args(["--ro-bind", &agy_bin_str, &agy_bin_str]);
    }
    let timeout_flag = format!("{timeout_secs}s");
    b.args([
        "--chdir",
        &repo_str,
        "--",
        &agy_bin_str,
        "-p",
        prompt,
        "--output-format",
        "json",
        "--dangerously-skip-permissions",
        "--print-timeout",
        &timeout_flag,
    ]);
    if let Some(m) = model {
        b.args(["--model", m]);
    }
    if let Some(e) = effort {
        b.args(["--effort", e]);
    }
    b.current_dir(repo_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_process_group(&mut b);
    Ok(b)
}

/// Construye el `Command` para ejecutar una puerta local dentro de `bwrap` fail-closed en Linux
/// o con entorno limpio + validacion anti-shim + Job Object en Windows.
pub(super) fn build_gate_command(
    repo_path: &Path,
    cmd_binary: &str,
    cmd_args: &[String],
) -> Result<Command, GateError> {
    #[cfg(windows)]
    {
        let arg_refs: Vec<&str> = cmd_args.iter().map(String::as_str).collect();
        nemo_platform::validate_windows_argv(cmd_binary, &arg_refs)
            .map_err(GateError::PolicyDenied)?;
        let mut b = Command::new(cmd_binary);
        b.args(cmd_args);
        apply_safe_env(&mut b, &[], None);
        b.env("RUSTC_WRAPPER", "");
        b.env("CARGO_BUILD_JOBS", "2");
        b.env_remove("SCCACHE_DIR");
        b.env_remove("SCCACHE_CACHE_SIZE");
        b.env_remove("SCCACHE_SERVER_UDS");
        b.current_dir(repo_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        return Ok(b);
    }

    #[cfg(not(windows))]
    {
        let repo_str = repo_path.to_string_lossy().to_string();
        let mut b = new_bwrap_base()?;
    b.arg("--unshare-net");

    if let Ok(home) = env::var("HOME") {
        b.args(["--tmpfs", &home]);
    }
    if let Some(parent) = repo_path.parent() {
        let parent_str = parent.to_string_lossy();
        b.args(["--tmpfs", parent_str.as_ref()]);
    }
    b.args(["--bind", &repo_str, &repo_str]);
    append_repo_secret_masks(&mut b, repo_path);

    if let Ok(home) = env::var("HOME") {
        let home_path = PathBuf::from(&home);
        let cargo_dir = home_path.join(".cargo");
        if cargo_dir.is_dir() {
            let s = cargo_dir.to_string_lossy().to_string();
            b.args(["--bind", &s, &s]);
        }
        let rustup_dir = home_path.join(".rustup");
        if rustup_dir.is_dir() {
            let s = rustup_dir.to_string_lossy().to_string();
            b.args(["--ro-bind", &s, &s]);
        }
        for rel in [
            ".local/share/pnpm",
            ".local/bin",
            ".nvm",
            ".cache/ms-playwright",
            ".cache/node/corepack",
        ] {
            let src = home_path.join(rel);
            if src.is_dir() {
                let s = src.to_string_lossy().to_string();
                b.args(["--ro-bind", &s, &s]);
            }
        }
    }

    b.args(["--chdir", &repo_str, "--", cmd_binary]);
    b.args(cmd_args);
    apply_safe_env(&mut b, &[], None);
    // Dentro de `bwrap` cada ejecucion tiene su propio `--tmpfs /tmp`; deshabilitar
    // `sccache` evita el fallback/warning por socket UDS efimero inexistente.
    b.env("RUSTC_WRAPPER", "");
    b.env_remove("SCCACHE_DIR");
    b.env_remove("SCCACHE_CACHE_SIZE");
    b.env_remove("SCCACHE_SERVER_UDS");
    b.current_dir(repo_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_process_group(&mut b);
    Ok(b)
    }
}

/// Redacta secretos conocidos via `nemo_core::redact` y ademas oculta cualquier
/// secreto explicito de `secrets` (longitud >= 4).
pub(super) fn redact_secrets(input: &str, secrets: &[String]) -> String {
    let mut out = redact_text(input).into_owned();
    for secret in secrets {
        if secret.len() >= 4 {
            out = out.replace(secret.as_str(), "[REDACTED]");
        }
    }
    out
}

/// Ejecuta un proceso hijo ya spawnado con timeout, cancelacion cooperativa via
/// `oneshot` y captura acotada por `RingBuffer` sin perder salida parcial.
pub(super) async fn run_child_bounded(
    mut child: tokio::process::Child,
    timeout_secs: u64,
    max_tail_bytes: usize,
    extra_allowed: &[String],
    mut cancel_rx: oneshot::Receiver<()>,
) -> Result<(bool, Option<i32>, String, String, bool, u64), GateError> {
    let pgid = child.id().and_then(|p| i32::try_from(p).ok()).unwrap_or(0);
    let job_guard = child
        .id()
        .and_then(|pid| nemo_platform::ProcessJobGuard::attach_default(pid).ok());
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
        let trunc = rb.truncated();
        (rb.into_redacted_string(), trunc)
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
        let trunc = rb.truncated();
        (rb.into_redacted_string(), trunc)
    });

    let outcome = tokio::select! {
        wait_res = tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait()) => {
            match wait_res {
                Ok(Ok(status)) => Ok(Some(status)),
                Ok(Err(error)) => Err(GateError::OcBootMiss(format!("error esperando subproceso: {error}"))),
                Err(_elapsed) => {
                    if let Some(ref jg) = job_guard {
                        jg.terminate();
                    }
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
            if let Some(ref jg) = job_guard {
                jg.terminate();
            }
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

    #[test]
    fn collect_repo_secret_paths_finds_env_key_pem_and_skips_ignored_dirs() {
        let dir = std::env::temp_dir().join(format!("nemo-secret-scan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert!(fs::create_dir_all(dir.join("apps/api")).is_ok());
        assert!(fs::create_dir_all(dir.join("node_modules/pkg")).is_ok());
        assert!(fs::write(dir.join(".env"), "A=1\n").is_ok());
        assert!(fs::write(dir.join(".env.production"), "B=2\n").is_ok());
        assert!(fs::write(dir.join("apps/api/tls.key"), "KEY\n").is_ok());
        assert!(fs::write(dir.join("apps/api/cert.PEM"), "PEM\n").is_ok());
        assert!(fs::write(dir.join("apps/api/main.rs"), "fn main() {}\n").is_ok());
        assert!(fs::write(dir.join("node_modules/pkg/.env"), "IGNORED=1\n").is_ok());

        let found = collect_repo_secret_paths(&dir);
        let names: Vec<String> = found
            .iter()
            .filter_map(|p| p.strip_prefix(&dir).ok())
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .collect();
        assert_eq!(names.len(), 4);
        assert!(names.contains(&".env".to_string()));
        assert!(names.contains(&".env.production".to_string()));
        assert!(names.contains(&"apps/api/tls.key".to_string()));
        assert!(names.contains(&"apps/api/cert.PEM".to_string()));
        let _ = fs::remove_dir_all(&dir);
    }
}
