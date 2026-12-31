#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Upgrades agenticos v3 (A1-A4, A6) para `dispatch_opencode`:
//! - A1: validacion de `role` (`coder`/`reviewer`/`researcher`/`fast`) y modo `read_only`.
//! - A2: captura redactada de `diff_stat` y `diff_patch` (tope 16 KiB).
//! - A3: reanudacion de contexto por `resume_job_id` (aislado por repo, redactado <= 2 KiB).
//! - A6: `WorktreeLease` RAII para ejecucion paralela aislada con `use_worktree: true`.

use crate::mcp::normalize_slug;
use crate::mcp_tools::OpencodeJobStatusResult;
use dashmap::DashMap;
use nemo_core::error::GateError;
use nemo_core::git_cli;
use nemo_core::redact::redact_text;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

/// Tope maximo de bytes para `diff_patch` redactado (A2: 16 KiB).
pub(super) const MAX_DIFF_PATCH_BYTES: usize = 16 * 1024;
/// Tope maximo de bytes de `stdout` heredado en `resume_job_id` (A3: 2 KiB).
const MAX_RESUME_TAIL_BYTES: usize = 2048;

/// Valida el rol solicitado contra la allowlist cerrada de v3 (A1).
pub(super) fn validate_role(raw: &str) -> Result<String, GateError> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "coder" | "reviewer" | "researcher" | "fast" => Ok(norm),
        _ => Err(GateError::InvalidParams(format!(
            "role invalido '{raw}': usa coder, reviewer, researcher o fast"
        ))),
    }
}

/// Extrae contexto resumido y redactado de un trabajo previo en el mismo repo (A3).
pub(super) fn build_resume_context(
    jobs: &DashMap<String, OpencodeJobStatusResult>,
    target_slug: &str,
    resume_job_id: &str,
) -> Result<String, GateError> {
    let entry = jobs.get(resume_job_id).ok_or_else(|| {
        GateError::InvalidParams(format!("resume_job_id no encontrado: {resume_job_id}"))
    })?;
    let prev_slug = normalize_slug(&entry.repo);
    if !prev_slug.eq_ignore_ascii_case(target_slug) {
        return Err(GateError::PolicyDenied(format!(
            "resume_job_id '{resume_job_id}' pertenece a '{prev_slug}', no a '{target_slug}'"
        )));
    }
    let mut ctx = format!(
        "[CONTEXTO PREVIO job_id={resume_job_id} status={}]\n",
        entry.status
    );
    if !entry.files_touched.is_empty() {
        ctx.push_str(&format!(
            "Archivos tocados: {}\n",
            entry.files_touched.join(", ")
        ));
    }
    if let Some(ref err) = entry.first_err_line {
        ctx.push_str(&format!("Ultimo error: {}\n", redact_text(err)));
    }
    if !entry.stdout.is_empty() {
        let tail = tail_utf8(&entry.stdout, MAX_RESUME_TAIL_BYTES);
        ctx.push_str("Salida previa (tail):\n");
        ctx.push_str(&redact_text(tail));
        ctx.push('\n');
    }
    Ok(ctx)
}

/// Construye el prompt final integrando STATE.sil, rol, read_only, alcance y resume (A1/A3/A4).
pub(super) fn enrich_prompt(
    state_hdr: Option<&str>,
    role: Option<&str>,
    read_only: bool,
    allowed_files: &[String],
    resume_ctx: Option<&str>,
    task_prompt: &str,
) -> String {
    let mut out = String::new();
    if let Some(hdr) = state_hdr {
        out.push_str(hdr);
        out.push_str("\n\n");
    }
    if let Some(r) = role {
        out.push_str(&format!("ROL ACTIVO: {r}.\n"));
    }
    if read_only {
        out.push_str("MODO READ-ONLY ESTRICTO: prohibido modificar, crear o borrar archivos.\n");
    } else if !allowed_files.is_empty() {
        out.push_str(&format!(
            "ALCANCE ESTRICTO: solo puedes modificar estos archivos: {}.\n",
            allowed_files.join(", ")
        ));
    }
    if let Some(ctx) = resume_ctx {
        out.push('\n');
        out.push_str(ctx);
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(task_prompt);
    out
}

/// Captura `git diff --stat` y `git diff` redactados y acotados a `MAX_DIFF_PATCH_BYTES` (A2).
pub(super) fn capture_redacted_diff(repo_path: &Path) -> (Option<String>, Option<String>) {
    let stat = run_git_capture(repo_path, &["diff", "--stat"])
        .map(|s| redact_text(s.trim()).into_owned())
        .filter(|s| !s.is_empty());
    let patch = run_git_capture(repo_path, &["diff"])
        .map(|raw| cap_and_redact_diff(&raw, MAX_DIFF_PATCH_BYTES))
        .filter(|s| !s.is_empty());
    (stat, patch)
}

fn run_git_capture(repo_path: &Path, args: &[&str]) -> Option<String> {
    let out = StdCommand::new("git")
        .arg("-C")
        .arg(repo_path)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub(super) fn cap_and_redact_diff(raw: &str, max_bytes: usize) -> String {
    let redacted = redact_text(raw);
    if redacted.len() <= max_bytes {
        return redacted.into_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !redacted.is_char_boundary(end) {
        end -= 1;
    }
    let mut s = redacted[..end].to_string();
    s.push_str("\n...[TRUNCATED_16KIB]");
    s
}

fn tail_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut start = s.len().saturating_sub(max_bytes);
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
}

/// Arrendamiento RAII de un git worktree efimero para ejecucion paralela (A6).
pub(super) struct WorktreeLease {
    repo_root: PathBuf,
    wt_path: PathBuf,
}

impl WorktreeLease {
    pub(super) fn create(repo_root: &Path, job_id: &str) -> Result<Self, GateError> {
        let base = std::env::temp_dir().join("nemo-gate-wt");
        let _ = std::fs::create_dir_all(&base);
        let wt_path = base.join(job_id);
        let head = git_cli::git_rev_parse_head(repo_root)?;
        let wt_str = wt_path.to_string_lossy().replace('\\', "/");
        let out = StdCommand::new("git")
            .arg("-C")
            .arg(repo_root)
            .args(["worktree", "add", "--detach", &wt_str, &head])
            .output()
            .map_err(|e| GateError::GitExec(format!("no se pudo crear worktree: {e}")))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(GateError::GitExec(format!("git worktree add fallo: {err}")));
        }
        Ok(Self {
            repo_root: repo_root.to_path_buf(),
            wt_path,
        })
    }

    pub(super) fn path(&self) -> &Path {
        &self.wt_path
    }
}

impl Drop for WorktreeLease {
    fn drop(&mut self) {
        let wt_str = self.wt_path.to_string_lossy().replace('\\', "/");
        let _ = StdCommand::new("git")
            .arg("-C")
            .arg(&self.repo_root)
            .args(["worktree", "remove", "--force", &wt_str])
            .output();
        let _ = std::fs::remove_dir_all(&self.wt_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_role_accepts_known_and_rejects_unknown() {
        assert_eq!(validate_role("Coder").ok().as_deref(), Some("coder"));
        assert_eq!(validate_role("reviewer").ok().as_deref(), Some("reviewer"));
        assert_eq!(validate_role("researcher").ok().as_deref(), Some("researcher"));
        assert_eq!(validate_role("fast").ok().as_deref(), Some("fast"));
        assert!(validate_role("--shell").is_err());
    }

    #[test]
    fn cap_and_redact_diff_truncates_and_masks_secrets() {
        let synthetic = format!("{}_{}", "ghp", "1234567890".repeat(4));
        let raw = format!("+token={synthetic}\n{}", "a".repeat(200));
        let out = cap_and_redact_diff(&raw, 64);
        assert!(!out.contains(&synthetic[..12]));
        assert!(out.contains("TRUNCATED_16KIB"));
    }

    #[test]
    fn enrich_prompt_marks_read_only_and_role() {
        let p = enrich_prompt(None, Some("reviewer"), true, &[], None, "audita src/");
        assert!(p.contains("ROL ACTIVO: reviewer"));
        assert!(p.contains("MODO READ-ONLY ESTRICTO"));
        assert!(p.ends_with("audita src/"));
    }
}
