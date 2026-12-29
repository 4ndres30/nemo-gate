#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Acciones Git seguras (`no_shell=true`, `argv` puro) para `host_cmd`.
//! Cubre 4 operaciones base (`git_commit`, `git_tag`, `git_push`, `git_apply`) y
//! 9 operaciones seguras de Lote L3 (`git_status`, `git_diff`, `git_log`,
//! `git_fetch`, `git_pull`, `git_checkout`, `git_branch`, `git_stash`, `git_restore`).

use super::host_cmd::{run_argv, serialize_result, HostCmdAction, HostCmdParams, HostCmdResult};
use crate::mcp::{normalize_slug, AppState};
use nemo_core::audit::{AuditInput, AuditLogger};
use nemo_core::error::GateError;
use nemo_core::git_cli;
use nemo_core::policy::Policy;
use nemo_core::types::RepoSlug;
use serde_json::Value;
use std::path::Path;

const MAX_PATCH_BYTES: usize = 262_144;

pub(super) fn validate_git_ref(
    raw: &str,
    allow_slash: bool,
    label: &str,
) -> Result<String, GateError> {
    if raw.is_empty() || raw.len() > 64 {
        return Err(GateError::InvalidParams(format!(
            "{label} debe tener entre 1 y 64 caracteres"
        )));
    }
    if raw.starts_with('-') || raw.contains("..") || raw.starts_with('/') || raw.ends_with('/') {
        return Err(GateError::PolicyDenied(format!(
            "{label} invalido o inseguro: {raw}"
        )));
    }
    let ok = raw.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || b == b'.'
            || b == b'_'
            || b == b'-'
            || (allow_slash && b == b'/')
    });
    if !ok {
        return Err(GateError::PolicyDenied(format!(
            "{label} contiene caracteres no permitidos: {raw}"
        )));
    }
    Ok(raw.to_string())
}

pub(super) fn validate_rel_path(path: &str) -> Result<String, GateError> {
    let norm = path.replace('\\', "/");
    if norm.is_empty()
        || norm == "."
        || norm.starts_with('/')
        || norm.starts_with('-')
        || norm.split('/').any(|seg| seg == "..")
    {
        return Err(GateError::PolicyDenied(format!(
            "ruta relativa invalida: {path}"
        )));
    }
    Ok(norm)
}

pub(super) fn extract_patch_paths(patch: &str) -> Result<Vec<String>, GateError> {
    let mut paths = Vec::new();
    for line in patch.lines() {
        let candidate = line
            .strip_prefix("+++ b/")
            .or_else(|| line.strip_prefix("--- a/"))
            .map(str::trim);
        if let Some(p) = candidate {
            if p != "/dev/null" && !p.is_empty() {
                let norm = validate_rel_path(p)?;
                if !paths.contains(&norm) {
                    paths.push(norm);
                }
            }
        }
    }
    if paths.is_empty() {
        return Err(GateError::InvalidParams(
            "el parche unified diff no contiene rutas validas (--- a/... +++ b/...)".to_string(),
        ));
    }
    Ok(paths)
}

fn resolve_readable_repo(
    state: &AppState,
    repo_opt: Option<&str>,
) -> Result<(RepoSlug, String, Policy), GateError> {
    let repo_raw = repo_opt.ok_or_else(|| GateError::InvalidParams("falta repo".to_string()))?;
    let slug_str = normalize_slug(repo_raw);
    let slug = RepoSlug::new(&slug_str)
        .map_err(|e| GateError::PolicyDenied(format!("slug invalido: {e}")))?;
    let policy = state.load_policy()?;
    policy.validate_repo(&slug)?;
    let local_path = policy
        .local_path(&slug)
        .ok_or_else(|| GateError::PolicyDenied(format!("repo sin local_path: {slug_str}")))?
        .to_string();
    Ok((slug, local_path, policy))
}

fn resolve_writable_repo(
    state: &AppState,
    repo_opt: Option<&str>,
) -> Result<(RepoSlug, String, Policy), GateError> {
    let (slug, local_path, policy) = resolve_readable_repo(state, repo_opt)?;
    policy.check_writable(&slug)?;
    Ok((slug, local_path, policy))
}

fn audit_git_mutation(action: &str, repo: &str, ok: bool, detail: Option<String>) {
    if let Some(logger) = AuditLogger::default_host_logger() {
        let _ = logger.append(AuditInput {
            actor: "mcp".to_string(),
            layer: 2,
            tool: "host_cmd".to_string(),
            action: action.to_string(),
            scope: repo.to_string(),
            keys_affected: detail.into_iter().collect(),
            decision: if ok { "allow" } else { "error" }.to_string(),
            deny_reason: None,
            exit_code: Some(if ok { 0 } else { 1 }),
            duration_ms: 0,
        });
    }
}

/// Despacha las 13 acciones Git de `host_cmd`.
pub(super) async fn handle_git_action(
    state: &AppState,
    p: &HostCmdParams,
) -> Result<Value, GateError> {
    match p.action {
        HostCmdAction::GitStatus => {
            let (_slug, local_path, _policy) = resolve_readable_repo(state, p.repo.as_deref())?;
            let args = vec![
                "status".to_string(),
                "--porcelain=v2".to_string(),
                "-b".to_string(),
            ];
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/git", &args, Some(Path::new(&local_path)), None).await?;
            serialize_result(HostCmdResult {
                action: "git_status",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::GitDiff => {
            let (_slug, local_path, policy) = resolve_readable_repo(state, p.repo.as_deref())?;
            let mut args = vec!["diff".to_string()];
            if p.cached {
                args.push("--cached".to_string());
            }
            if p.stat {
                args.push("--stat".to_string());
            }
            if let Some(base) = p.base_ref.as_deref() {
                let b = validate_git_ref(base, true, "base_ref")?;
                if let Some(head) = p.head_ref.as_deref() {
                    let h = validate_git_ref(head, true, "head_ref")?;
                    args.push(format!("{b}..{h}"));
                } else {
                    args.push(b);
                }
            }
            if !p.files.is_empty() {
                let mut norm_files = Vec::with_capacity(p.files.len());
                for f in &p.files {
                    let nf = validate_rel_path(f)?;
                    norm_files.push(policy.normalize_and_check_rel_path(&nf)?);
                }
                args.push("--".to_string());
                args.extend(norm_files);
            } else {
                let name_args = vec!["diff".to_string(), "--name-only".to_string()];
                if let Ok((0, names_out, _, _)) =
                    run_argv("/usr/bin/git", &name_args, Some(Path::new(&local_path)), None).await
                {
                    let excluded: Vec<String> = names_out
                        .lines()
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && policy.forbidden.is_match(s))
                        .map(|s| format!(":(exclude){s}"))
                        .collect();
                    if !excluded.is_empty() {
                        args.push("--".to_string());
                        args.push(".".to_string());
                        args.extend(excluded);
                    }
                }
            }
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/git", &args, Some(Path::new(&local_path)), None).await?;
            serialize_result(HostCmdResult {
                action: "git_diff",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::GitLog => {
            let (_slug, local_path, _policy) = resolve_readable_repo(state, p.repo.as_deref())?;
            let count = p.lines.unwrap_or(20).clamp(1, 100);
            let mut args = vec![
                "log".to_string(),
                "-n".to_string(),
                count.to_string(),
                "--oneline".to_string(),
                "--decorate".to_string(),
            ];
            if let Some(branch) = p.branch.as_deref() {
                args.push(validate_git_ref(branch, true, "branch")?);
            }
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/git", &args, Some(Path::new(&local_path)), None).await?;
            serialize_result(HostCmdResult {
                action: "git_log",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::GitFetch => {
            let (slug, local_path, _policy) = resolve_readable_repo(state, p.repo.as_deref())?;
            let repo_lock = state.repo_lock(slug.as_str());
            let _guard = repo_lock.lock().await;
            let mut args = vec!["fetch".to_string(), "origin".to_string()];
            if p.prune {
                args.push("--prune".to_string());
            }
            if p.push_tags {
                args.push("--tags".to_string());
            }
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/git", &args, Some(Path::new(&local_path)), None).await?;
            serialize_result(HostCmdResult {
                action: "git_fetch",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::GitPull => {
            let (slug, local_path, _policy) = resolve_writable_repo(state, p.repo.as_deref())?;
            let branch_raw = p.branch.as_deref().unwrap_or("main");
            let branch = validate_git_ref(branch_raw, true, "branch")?;
            let repo_lock = state.repo_lock(slug.as_str());
            let _guard = repo_lock.lock().await;
            let args = vec![
                "pull".to_string(),
                "--ff-only".to_string(),
                "origin".to_string(),
                branch.clone(),
            ];
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/git", &args, Some(Path::new(&local_path)), None).await?;
            state.index_cache.remove(slug.as_str());
            audit_git_mutation("git_pull", slug.as_str(), code == 0, Some(branch));
            serialize_result(HostCmdResult {
                action: "git_pull",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::GitCheckout => {
            let (slug, local_path, _policy) = resolve_writable_repo(state, p.repo.as_deref())?;
            let branch_raw = p
                .branch
                .as_deref()
                .ok_or_else(|| GateError::InvalidParams("git_checkout requiere branch".into()))?;
            let branch = validate_git_ref(branch_raw, true, "branch")?;
            let repo_lock = state.repo_lock(slug.as_str());
            let _guard = repo_lock.lock().await;
            let mut args = vec!["checkout".to_string()];
            if p.create {
                args.push("-b".to_string());
            }
            args.push(branch.clone());
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/git", &args, Some(Path::new(&local_path)), None).await?;
            state.index_cache.remove(slug.as_str());
            audit_git_mutation("git_checkout", slug.as_str(), code == 0, Some(branch));
            serialize_result(HostCmdResult {
                action: "git_checkout",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::GitBranch => {
            if let Some(branch_raw) = p.branch.as_deref() {
                let (slug, local_path, _policy) = resolve_writable_repo(state, p.repo.as_deref())?;
                let branch = validate_git_ref(branch_raw, true, "branch")?;
                let repo_lock = state.repo_lock(slug.as_str());
                let _guard = repo_lock.lock().await;
                let args = vec!["branch".to_string(), branch.clone()];
                let (code, stdout, stderr, truncated) =
                    run_argv("/usr/bin/git", &args, Some(Path::new(&local_path)), None).await?;
                audit_git_mutation("git_branch", slug.as_str(), code == 0, Some(branch));
                serialize_result(HostCmdResult {
                    action: "git_branch",
                    ok: code == 0,
                    exit_code: code,
                    stdout,
                    stderr,
                    truncated,
                })
            } else {
                let (_slug, local_path, _policy) =
                    resolve_readable_repo(state, p.repo.as_deref())?;
                let args = vec!["branch".to_string(), "-a".to_string(), "-v".to_string()];
                let (code, stdout, stderr, truncated) =
                    run_argv("/usr/bin/git", &args, Some(Path::new(&local_path)), None).await?;
                serialize_result(HostCmdResult {
                    action: "git_branch",
                    ok: code == 0,
                    exit_code: code,
                    stdout,
                    stderr,
                    truncated,
                })
            }
        }
        HostCmdAction::GitStash => {
            let op = p.stash_op.as_deref().unwrap_or("list");
            match op {
                "list" => {
                    let (_slug, local_path, _policy) =
                        resolve_readable_repo(state, p.repo.as_deref())?;
                    let args = vec!["stash".to_string(), "list".to_string()];
                    let (code, stdout, stderr, truncated) =
                        run_argv("/usr/bin/git", &args, Some(Path::new(&local_path)), None).await?;
                    serialize_result(HostCmdResult {
                        action: "git_stash",
                        ok: code == 0,
                        exit_code: code,
                        stdout,
                        stderr,
                        truncated,
                    })
                }
                "push" => {
                    let (slug, local_path, policy) =
                        resolve_writable_repo(state, p.repo.as_deref())?;
                    let mut args = vec!["stash".to_string(), "push".to_string()];
                    if let Some(msg) = p.message.as_deref().map(str::trim).filter(|s| !s.is_empty())
                    {
                        if msg.len() > 160 || msg.contains('\n') || msg.contains('\0') {
                            return Err(GateError::InvalidParams(
                                "message invalido para git_stash".into(),
                            ));
                        }
                        args.push("-m".to_string());
                        args.push(msg.to_string());
                    }
                    if !p.files.is_empty() {
                        let mut norm_files = Vec::with_capacity(p.files.len());
                        for f in &p.files {
                            norm_files.push(validate_rel_path(f)?);
                        }
                        policy.check_forbidden(&norm_files)?;
                        args.push("--".to_string());
                        args.extend(norm_files);
                    }
                    let repo_lock = state.repo_lock(slug.as_str());
                    let _guard = repo_lock.lock().await;
                    let (code, stdout, stderr, truncated) =
                        run_argv("/usr/bin/git", &args, Some(Path::new(&local_path)), None).await?;
                    state.index_cache.remove(slug.as_str());
                    audit_git_mutation("git_stash", slug.as_str(), code == 0, Some("push".into()));
                    serialize_result(HostCmdResult {
                        action: "git_stash",
                        ok: code == 0,
                        exit_code: code,
                        stdout,
                        stderr,
                        truncated,
                    })
                }
                "pop" => {
                    let (slug, local_path, _policy) =
                        resolve_writable_repo(state, p.repo.as_deref())?;
                    let repo_lock = state.repo_lock(slug.as_str());
                    let _guard = repo_lock.lock().await;
                    let args = vec!["stash".to_string(), "pop".to_string()];
                    let (code, stdout, stderr, truncated) =
                        run_argv("/usr/bin/git", &args, Some(Path::new(&local_path)), None).await?;
                    state.index_cache.remove(slug.as_str());
                    audit_git_mutation("git_stash", slug.as_str(), code == 0, Some("pop".into()));
                    serialize_result(HostCmdResult {
                        action: "git_stash",
                        ok: code == 0,
                        exit_code: code,
                        stdout,
                        stderr,
                        truncated,
                    })
                }
                other => Err(GateError::PolicyDenied(format!(
                    "stash_op no permitido: {other} (use list, push o pop)"
                ))),
            }
        }
        HostCmdAction::GitRestore => {
            let (slug, local_path, policy) = resolve_writable_repo(state, p.repo.as_deref())?;
            if p.files.is_empty() {
                return Err(GateError::InvalidParams(
                    "git_restore requiere al menos un archivo en files".into(),
                ));
            }
            let mut norm_files = Vec::with_capacity(p.files.len());
            for f in &p.files {
                norm_files.push(validate_rel_path(f)?);
            }
            policy.check_forbidden(&norm_files)?;
            let mut args = vec!["restore".to_string()];
            if p.staged {
                args.push("--staged".to_string());
            }
            args.push("--".to_string());
            args.extend(norm_files.clone());
            let repo_lock = state.repo_lock(slug.as_str());
            let _guard = repo_lock.lock().await;
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/git", &args, Some(Path::new(&local_path)), None).await?;
            state.index_cache.remove(slug.as_str());
            audit_git_mutation(
                "git_restore",
                slug.as_str(),
                code == 0,
                Some(norm_files.join(",")),
            );
            serialize_result(HostCmdResult {
                action: "git_restore",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::GitCommit => {
            let (slug, local_path, policy) = resolve_writable_repo(state, p.repo.as_deref())?;
            if p.files.is_empty() {
                return Err(GateError::InvalidParams(
                    "git_commit requiere al menos un archivo en files".to_string(),
                ));
            }
            let msg = p
                .message
                .as_deref()
                .map(str::trim)
                .filter(|s| {
                    !s.is_empty() && s.len() <= 200 && !s.contains('\n') && !s.contains('\0')
                })
                .ok_or_else(|| {
                    GateError::InvalidParams(
                        "git_commit requiere message de una linea (1..=200 chars)".to_string(),
                    )
                })?;

            let mut norm_files = Vec::with_capacity(p.files.len());
            for f in &p.files {
                let nf = validate_rel_path(f)?;
                norm_files.push(policy.normalize_and_check_rel_path(&nf)?);
            }

            let repo_lock = state.repo_lock(slug.as_str());
            let _guard = repo_lock.lock().await;
            let cwd = Path::new(&local_path);

            let mut add_args = vec!["add".to_string(), "--".to_string()];
            add_args.extend(norm_files.clone());
            let (add_code, add_out, add_err, add_trunc) =
                run_argv("/usr/bin/git", &add_args, Some(cwd), None).await?;
            if add_code != 0 {
                return serialize_result(HostCmdResult {
                    action: "git_commit",
                    ok: false,
                    exit_code: add_code,
                    stdout: add_out,
                    stderr: add_err,
                    truncated: add_trunc,
                });
            }

            let mut commit_args = vec!["commit".to_string(), "-m".to_string(), msg.to_string(), "--".to_string()];
            commit_args.extend(norm_files);
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/git", &commit_args, Some(cwd), None).await?;
            state.index_cache.remove(slug.as_str());
            audit_git_mutation("git_commit", slug.as_str(), code == 0, None);
            serialize_result(HostCmdResult {
                action: "git_commit",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::GitTag => {
            let (slug, local_path, _policy) = resolve_writable_repo(state, p.repo.as_deref())?;
            let tag_raw = p
                .tag
                .as_deref()
                .ok_or_else(|| GateError::InvalidParams("falta tag".to_string()))?;
            let tag = validate_git_ref(tag_raw, false, "tag")?;
            let repo_lock = state.repo_lock(slug.as_str());
            let _guard = repo_lock.lock().await;
            let args = vec!["tag".to_string(), tag.clone()];
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/git", &args, Some(Path::new(&local_path)), None).await?;
            audit_git_mutation("git_tag", slug.as_str(), code == 0, Some(tag));
            serialize_result(HostCmdResult {
                action: "git_tag",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::GitPush => {
            let (slug, local_path, _policy) = resolve_writable_repo(state, p.repo.as_deref())?;
            let branch_raw = p.branch.as_deref().unwrap_or("main");
            let branch = validate_git_ref(branch_raw, true, "branch")?;
            let repo_lock = state.repo_lock(slug.as_str());
            let _guard = repo_lock.lock().await;
            let mut args = vec!["push".to_string(), "origin".to_string(), branch.clone()];
            if p.push_tags {
                args.push("--tags".to_string());
            }
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/git", &args, Some(Path::new(&local_path)), None).await?;
            audit_git_mutation("git_push", slug.as_str(), code == 0, Some(branch));
            serialize_result(HostCmdResult {
                action: "git_push",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::GitApply => {
            let (slug, local_path, policy) = resolve_writable_repo(state, p.repo.as_deref())?;
            let patch = p
                .patch
                .as_deref()
                .filter(|s| !s.is_empty() && s.len() <= MAX_PATCH_BYTES)
                .ok_or_else(|| {
                    GateError::InvalidParams(
                        "git_apply requiere patch no vacio (<= 256 KiB)".to_string(),
                    )
                })?;
            let paths = extract_patch_paths(patch)?;
            policy.check_forbidden(&paths)?;

            let repo_lock = state.repo_lock(slug.as_str());
            let _guard = repo_lock.lock().await;
            let args = vec![
                "apply".to_string(),
                "--whitespace=nowarn".to_string(),
                "-".to_string(),
            ];
            let (code, stdout, stderr, truncated) = run_argv(
                "/usr/bin/git",
                &args,
                Some(Path::new(&local_path)),
                Some(patch.as_bytes()),
            )
            .await?;
            state.index_cache.remove(slug.as_str());
            audit_git_mutation("git_apply", slug.as_str(), code == 0, None);
            serialize_result(HostCmdResult {
                action: "git_apply",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::GitRebase => {
            let (slug, local_path, _policy) = resolve_writable_repo(state, p.repo.as_deref())?;
            let repo_lock = state.repo_lock(slug.as_str());
            let _guard = repo_lock.lock().await;
            let cwd = Path::new(&local_path);
            let branch = git_cli::current_branch(cwd).unwrap_or_default();
            if branch == "main" || branch == "master" {
                return Err(GateError::PolicyDenied(format!(
                    "git_rebase prohibido en rama protegida '{branch}'"
                )));
            }
            let args = if let Some(base_raw) = p.base_ref.as_deref() {
                let base = validate_git_ref(base_raw, true, "base_ref")?;
                vec!["rebase".to_string(), base]
            } else {
                vec!["rebase".to_string(), "--abort".to_string()]
            };
            let (code, stdout, stderr, truncated) =
                run_argv("/usr/bin/git", &args, Some(cwd), None).await?;
            state.index_cache.remove(slug.as_str());
            audit_git_mutation("git_rebase", slug.as_str(), code == 0, p.base_ref.clone());
            serialize_result(HostCmdResult {
                action: "git_rebase",
                ok: code == 0,
                exit_code: code,
                stdout,
                stderr,
                truncated,
            })
        }
        HostCmdAction::GitCleanFile => {
            let (slug, local_path, policy) = resolve_writable_repo(state, p.repo.as_deref())?;
            if p.files.is_empty() {
                return Err(GateError::InvalidParams(
                    "git_clean_file requiere al menos un archivo untracked en files".into(),
                ));
            }
            let repo_lock = state.repo_lock(slug.as_str());
            let _guard = repo_lock.lock().await;
            let cwd = Path::new(&local_path);
            let status_out = git_cli::git_status_porcelain(cwd)?;
            let (_dirty, untracked) = git_cli::parse_porcelain_v2_paths(&status_out);
            let mut removed: Vec<String> = Vec::new();
            for raw in &p.files {
                let rel = validate_rel_path(raw)?;
                let norm = policy.normalize_and_check_rel_path(&rel)?;
                if !untracked.iter().any(|u| u == &norm) {
                    return Err(GateError::PolicyDenied(format!(
                        "git_clean_file solo elimina archivos untracked: {norm}"
                    )));
                }
                let full = super::file_edit::reject_symlink_ancestors(cwd, &norm)?;
                std::fs::remove_file(&full).map_err(|e| {
                    GateError::GitExec(format!("no se pudo eliminar {norm}: {e}"))
                })?;
                removed.push(norm);
            }
            state.index_cache.remove(slug.as_str());
            audit_git_mutation("git_clean_file", slug.as_str(), true, Some(removed.join(",")));
            serialize_result(HostCmdResult {
                action: "git_clean_file",
                ok: true,
                exit_code: 0,
                stdout: format!("removed={}", removed.join(",")),
                stderr: String::new(),
                truncated: false,
            })
        }
        _ => Err(GateError::InvalidParams(
            "accion no-git enviada a handle_git_action".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_rel_path_blocks_dot_and_traversal() {
        assert!(validate_rel_path("src/lib.rs").is_ok());
        assert!(validate_rel_path(".").is_err());
        assert!(validate_rel_path("../.env").is_err());
        assert!(validate_rel_path("/etc/passwd").is_err());
        assert!(validate_rel_path("-rf").is_err());
    }

    #[test]
    fn git_ref_validator_blocks_flags_and_traversal() {
        assert!(validate_git_ref("v1.1-integrated-server", false, "tag").is_ok());
        assert!(validate_git_ref("main", true, "branch").is_ok());
        assert!(validate_git_ref("feat/host-cmd", true, "branch").is_ok());
        assert!(validate_git_ref("--force", true, "branch").is_err());
        assert!(validate_git_ref("-f", false, "tag").is_err());
        assert!(validate_git_ref("a..b", true, "branch").is_err());
        assert!(validate_git_ref("main;rm", true, "branch").is_err());
    }

    #[test]
    fn patch_path_extractor_parses_and_blocks_traversal() {
        let diff = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-a\n+b\n";
        let paths = match extract_patch_paths(diff) {
            Ok(p) => p,
            Err(e) => unreachable!("fallo parser diff: {e:?}"),
        };
        assert_eq!(paths, vec!["src/lib.rs".to_string()]);

        let evil = "--- a/../.env\n+++ b/../.env\n";
        assert!(extract_patch_paths(evil).is_err());
    }
}
