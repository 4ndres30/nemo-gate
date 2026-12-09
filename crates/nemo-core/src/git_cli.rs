#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::error::GateError;
use std::path::Path;
use std::process::{Command, Stdio};

pub const WORKTREE_ROOT: &str = "../.worktrees";

pub fn worktree_dir(slug: &str) -> String {
    format!("{WORKTREE_ROOT}/nemo-{slug}")
}

fn run_git(repo: &Path, args: &[&str]) -> Result<String, GateError> {
    if args.iter().any(|arg| arg == &"--force") {
        return Err(GateError::GitExec(
            "el flag --force esta bloqueado por politica de seguridad".to_string(),
        ));
    }
    let output = Command::new("git")
        .arg("-C")
        .arg(repo.display().to_string())
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|error| GateError::GitExec(format!("no se pudo ejecutar git: {error}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let code = output.status.code().unwrap_or(-1);
        return Err(GateError::GitExec(format!(
            "git fallo (codigo {code}): {stderr}"
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

pub fn git_status_porcelain(repo: &Path) -> Result<String, GateError> {
    run_git(repo, &["status", "--porcelain=v2"])
}

pub fn git_diff_numstat(repo: &Path) -> Result<String, GateError> {
    run_git(repo, &["diff", "--numstat"])
}

pub fn git_diff(repo: &Path) -> Result<String, GateError> {
    run_git(repo, &["diff"])
}

pub fn git_diff_cached(repo: &Path) -> Result<String, GateError> {
    run_git(repo, &["diff", "--cached"])
}

pub fn current_branch(repo: &Path) -> Result<String, GateError> {
    run_git(repo, &["branch", "--show-current"])
}

pub fn list_worktrees(repo: &Path) -> Result<Vec<String>, GateError> {
    let output = run_git(repo, &["worktree", "list", "--porcelain"])?;
    let mut paths = Vec::new();
    for line in output.lines() {
        if let Some(rest) = line.strip_prefix("worktree ") {
            paths.push(rest.to_string());
        }
    }
    Ok(paths)
}

pub fn add_worktree(repo: &Path, slug: &str, branch: &str) -> Result<(), GateError> {
    let dir = worktree_dir(slug);
    run_git(repo, &["worktree", "add", &dir, "-b", branch])?;
    Ok(())
}

pub fn remove_worktree(repo: &Path, slug: &str) -> Result<(), GateError> {
    let dir = worktree_dir(slug);
    run_git(repo, &["worktree", "remove", &dir])?;
    Ok(())
}

/// Estado de sincronizacion local de un repositorio git.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSyncState {
    pub branch: String,
    pub local_head_sha: String,
    pub dirty_files: Vec<String>,
    pub ahead: u64,
    pub behind: u64,
    pub diff_stat: String,
}

/// Obtiene el estado de sincronizacion local de un repositorio.
pub fn local_sync_state(repo_path: &Path) -> Result<LocalSyncState, GateError> {
    let branch = run_git(repo_path, &["branch", "--show-current"])?;
    let local_head_sha = run_git(repo_path, &["rev-parse", "HEAD"])?;
    let dirty_output = run_git(repo_path, &["status", "--porcelain=v2"])?;
    let dirty_files: Vec<String> = if dirty_output.is_empty() {
        Vec::new()
    } else {
        dirty_output
            .lines()
            .filter(|line| !line.is_empty())
            .map(|line| {
                // porcelain v2: "1 <xy> <sub> <m> -> <path>" o "2 ..."
                let parts: Vec<&str> = line.splitn(5, ' ').collect();
                parts.last().copied().unwrap_or(line).to_string()
            })
            .collect()
    };

    // Intentar obtener upstream y ahead/behind
    let (ahead, behind) = match run_git(repo_path, &["rev-list", "--left-right", "--count", "@{u}...HEAD"]) {
        Ok(output) => {
            let parts: Vec<&str> = output.split('\t').collect();
                let a = parts.first().copied().and_then(|v| v.parse().ok()).unwrap_or(0);
                let b = parts.get(1).copied().and_then(|v| v.parse().ok()).unwrap_or(0);
                (a, b)
        }
        Err(_) => (0, 0),
    };

    // diff_stat contra origin/<rama> si existe
    let diff_stat = run_git(repo_path, &["diff", "--numstat", &format!("origin/{branch}")])
        .unwrap_or_default();

    Ok(LocalSyncState {
        branch,
        local_head_sha,
        dirty_files,
        ahead,
        behind,
        diff_stat,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn require_ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
        match result {
            Ok(value) => value,
            Err(error) => unreachable!("operacion fallo: {error:?}"),
        }
    }

    fn init_git_repo(dir: &std::path::Path) {
        require_ok(std::fs::create_dir_all(dir));
        let run = |args: &[&str]| {
            std::process::Command::new("git")
                .arg("-C")
                .arg(dir.display().to_string())
                .args(args)
                .status()
                .map(|status| if !status.success() { unreachable!("git comando fallo") })
        };
        require_ok(run(&["init", "--quiet"]));
        require_ok(run(&["config", "user.email", "test@nemo.local"]));
        require_ok(run(&["config", "user.name", "nemo-test"]));
        let readme = dir.join("README.md");
        require_ok(std::fs::write(&readme, "# hola\n"));
        require_ok(run(&["add", "README.md"]));
        require_ok(run(&["commit", "--quiet", "-m", "init"]));
    }

    #[test]
    fn status_and_numstat_work_in_repo() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let repo = tmp.join(format!("nemo-git-test-{}", std::process::id()));
        init_git_repo(&repo);
        let _status = require_ok(git_status_porcelain(&repo));
        let numstat = require_ok(git_diff_numstat(&repo));
        assert_eq!(numstat, "");
        let _branch = require_ok(current_branch(&repo));
    }

    #[test]
    fn worktree_add_list_remove_cycle() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let repo = tmp.join(format!("nemo-wt-test-{}", std::process::id()));
        init_git_repo(&repo);
        let before = require_ok(list_worktrees(&repo));
        require_ok(add_worktree(&repo, "test-slug", "nemo/wt-branch"));
        let after = require_ok(list_worktrees(&repo));
        assert_eq!(after.len(), before.len() + 1);
        assert!(after
            .iter()
            .any(|path| path.ends_with(".worktrees/nemo-test-slug")));
        require_ok(remove_worktree(&repo, "test-slug"));
        let after_removal = require_ok(list_worktrees(&repo));
        assert_eq!(after_removal.len(), before.len());
    }

    #[test]
    fn force_flag_is_blocked() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let repo = tmp.join(format!("nemo-force-test-{}", std::process::id()));
        init_git_repo(&repo);
        let err = match run_git(&repo, &["status", "--force"]) {
            Err(error) => error,
            Ok(_) => unreachable!("esperaba E_GIT_EXEC por --force"),
        };
        assert_eq!(err.code(), "E_GIT_EXEC");
        let _status = require_ok(git_status_porcelain(&repo));
    }
}
