#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::error::GateError;
use std::fs;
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

/// Devuelve el SHA de HEAD (`git rev-parse HEAD`) para auditoria de base.
pub fn git_rev_parse_head(repo: &Path) -> Result<String, GateError> {
    run_git(repo, &["rev-parse", "HEAD"])
}

/// Revierte el working tree a HEAD (`git reset --hard HEAD`).
pub fn git_reset_hard(repo: &Path) -> Result<(), GateError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo.display().to_string())
        .args(["reset", "--hard", "HEAD"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|error| GateError::GitExec(format!("no se pudo ejecutar git reset: {error}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let code = output.status.code().unwrap_or(-1);
        return Err(GateError::GitExec(format!(
            "git reset fallo (codigo {code}): {stderr}"
        )));
    }
    Ok(())
}

/// Elimina archivos no trackeados (`git clean -fd`).
pub fn git_clean_fd(repo: &Path) -> Result<(), GateError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo.display().to_string())
        .args(["clean", "-fd"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|error| GateError::GitExec(format!("no se pudo ejecutar git clean: {error}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let code = output.status.code().unwrap_or(-1);
        return Err(GateError::GitExec(format!(
            "git clean fallo (codigo {code}): {stderr}"
        )));
    }
    Ok(())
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

/// Entrada de un `git diff --numstat`.
pub struct NumstatEntry {
    pub additions: Option<u64>,
    pub deletions: Option<u64>,
    pub path: String,
    pub is_binary: bool,
}

/// Parsea la salida de `git diff --numstat`, soportando archivos binarios
/// (`-\t-\t<path>`).
pub fn parse_numstat(output: &str) -> Vec<NumstatEntry> {
    let mut entries = Vec::new();
    for line in output.split('\n') {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 3 {
            continue;
        }
        let is_binary = parts[0] == "-" && parts[1] == "-";
        let additions = if is_binary {
            None
        } else {
            parts[0].parse::<u64>().ok()
        };
        let deletions = if is_binary {
            None
        } else {
            parts[1].parse::<u64>().ok()
        };
        entries.push(NumstatEntry {
            additions,
            deletions,
            path: parts[2].to_string(),
            is_binary,
        });
    }
    entries
}

/// Parsea la salida de `git status --porcelain=v2` devolviendo
/// `(all_dirty, untracked)`.
pub fn parse_porcelain_v2_paths(output: &str) -> (Vec<String>, Vec<String>) {
    let mut all_dirty = Vec::new();
    let mut untracked = Vec::new();
    for raw_line in output.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        if line.starts_with('?') {
            let rest = line.strip_prefix('?').unwrap_or(line);
            let path = rest.strip_prefix(' ').unwrap_or(rest);
            all_dirty.push(path.to_string());
            untracked.push(path.to_string());
            continue;
        }
        if line.starts_with("1 ") {
            // 1 <XY> <sub> <mH> <mI> <mW> <hH> <hI> <path>
            if let Some(path) = line.splitn(9, ' ').nth(8) {
                all_dirty.push(path.to_string());
            }
            continue;
        }
        if line.starts_with("2 ") {
            // 2 <XY> <sub> <mH> <mI> <mW> <hH> <hI> <X><score> <path>\t<origPath>
            if let Some(path_with_tab) = line.splitn(10, ' ').nth(9) {
                let path = path_with_tab.split('\t').next().unwrap_or(path_with_tab);
                all_dirty.push(path.to_string());
            }
            continue;
        }
        if line.starts_with("u ") {
            // u <XY> <sub> <m1> <m2> <m3> <mW> <h1> <h2> <h3> <path>
            if let Some(path) = line.splitn(11, ' ').nth(10) {
                all_dirty.push(path.to_string());
            }
            continue;
        }
    }
    (all_dirty, untracked)
}

/// Cuenta lineas de texto de un archivo no trackeado.
/// Devuelve 0 si esta vacio, no es legible o contiene byte NUL (`0`).
pub fn count_untracked_text_lines(repo_path: &Path, rel_path: &str) -> u64 {
    let full_path = repo_path.join(rel_path);
    let content = match fs::read(&full_path) {
        Ok(bytes) => bytes,
        Err(_) => return 0,
    };
    if content.is_empty() || content.contains(&0) {
        return 0;
    }
    let text = match String::from_utf8(content) {
        Ok(text) => text,
        Err(_) => return 0,
    };
    text.lines().count() as u64
}

/// Resuelve el `diff_stat` con cadena de fallback:
/// `git diff --numstat @{u}` -> `git diff --numstat origin/<branch>`
/// -> `git diff --numstat HEAD` -> `git diff --cached --numstat`
/// + `git diff --numstat`.
pub fn resolve_diff_stat(repo_path: &Path, branch: &str, has_head: bool) -> String {
    let try_cmd = |args: &[&str]| -> Option<String> {
        run_git(repo_path, args).ok().filter(|output| !output.is_empty())
    };
    if let Some(output) = try_cmd(&["diff", "--numstat", "@{u}"]) {
        return output;
    }
    if !branch.is_empty()
        && let Some(output) = try_cmd(&["diff", "--numstat", &format!("origin/{branch}")])
    {
        return output;
    }
    if has_head
        && let Some(output) = try_cmd(&["diff", "--numstat", "HEAD"])
    {
        return output;
    }
    let cached = run_git(repo_path, &["diff", "--cached", "--numstat"]).unwrap_or_default();
    let unstaged = run_git(repo_path, &["diff", "--numstat"]).unwrap_or_default();
    let mut combined = String::new();
    if !cached.is_empty() {
        combined.push_str(&cached);
        combined.push('\n');
    }
    combined.push_str(&unstaged);
    combined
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
    let branch = run_git(repo_path, &["branch", "--show-current"]).unwrap_or_default();
    let local_head_sha =
        run_git(repo_path, &["rev-parse", "--verify", "HEAD"]).unwrap_or_default();
    let dirty_output = run_git(
        repo_path,
        &["-c", "core.quotePath=false", "status", "--porcelain=v2"],
    )
    .unwrap_or_default();
    let (dirty_files, _untracked) = parse_porcelain_v2_paths(&dirty_output);

    // parts[0] = behind (left of @{u}...HEAD), parts[1] = ahead (right).
    let (ahead, behind) = match run_git(repo_path, &["rev-list", "--left-right", "--count", "@{u}...HEAD"])
    {
        Ok(output) => {
            let parts: Vec<&str> = output.split('\t').collect();
            let behind = parts
                .first()
                .copied()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let ahead = parts
                .get(1)
                .copied()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            (ahead, behind)
        }
        Err(_) => (0, 0),
    };

    let diff_stat = resolve_diff_stat(repo_path, &branch, !local_head_sha.is_empty());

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

    #[test]
    fn parse_porcelain_v2_paths_cubre_todos_los_registros() {
        let output = "\
# branch.oid abc\n\
# branch.head master\n\
# branch.upstream origin/master\n\
# abandoned\n\
\n\
1 M? . 000000 000000 000000 000000 000000 src/lib.rs\r\n\
2 M? . 000000 000000 000000 000000 000000 R100 src/lib.rs\torig.rs\r\n\
u M? . 000000 000000 000000 000000 000000 000000 000000 conflicted.txt\r\n\
? path con espacios.txt\r\n\
! path ignorado\n\
";
        let (all, untracked) = parse_porcelain_v2_paths(output);
        assert_eq!(
            all,
            vec![
                "src/lib.rs",
                "src/lib.rs",
                "conflicted.txt",
                "path con espacios.txt",
            ]
        );
        assert_eq!(untracked, vec!["path con espacios.txt"]);
    }

    #[test]
    fn parse_numstat_texto_y_binario() {
        let output = "10\t5\tsrc/a.rs\n-\t-\tsrc/b.bin\n3\t0\tc d.rs\n";
        let entries = parse_numstat(output);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].additions, Some(10));
        assert_eq!(entries[0].deletions, Some(5));
        assert_eq!(entries[0].path, "src/a.rs");
        assert!(!entries[0].is_binary);
        assert_eq!(entries[1].additions, None);
        assert_eq!(entries[1].deletions, None);
        assert_eq!(entries[1].path, "src/b.bin");
        assert!(entries[1].is_binary);
        assert_eq!(entries[2].additions, Some(3));
        assert_eq!(entries[2].deletions, Some(0));
        assert_eq!(entries[2].path, "c d.rs");
        assert!(!entries[2].is_binary);
    }

    #[test]
    fn count_untracked_text_lines_texto_y_binario() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let repo = tmp.join(format!("nemo-count-{}", std::process::id()));
        require_ok(std::fs::create_dir_all(&repo));
        let texto = repo.join("texto.txt");
        require_ok(std::fs::write(&texto, "linea1\nlinea2\nlinea3\n"));
        let binario = repo.join("binario.bin");
        require_ok(std::fs::write(&binario, vec![0u8, 1, 2, 3]));
        let vacio = repo.join("vacio.txt");
        require_ok(std::fs::write(&vacio, ""));
        assert_eq!(count_untracked_text_lines(&repo, "texto.txt"), 3);
        assert_eq!(count_untracked_text_lines(&repo, "binario.bin"), 0);
        assert_eq!(count_untracked_text_lines(&repo, "vacio.txt"), 0);
        assert_eq!(count_untracked_text_lines(&repo, "noexiste.txt"), 0);
    }

    #[test]
    fn local_sync_state_sin_remoto() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let repo = tmp.join(format!("nemo-noremote-{}", std::process::id()));
        init_git_repo(&repo);
        require_ok(std::fs::write(repo.join("staged.txt"), "staged\n"));
        require_ok(run_git(&repo, &["add", "staged.txt"]));
        require_ok(std::fs::write(repo.join("unstaged.txt"), "un\n"));
        require_ok(std::fs::write(repo.join("untracked.txt"), "new\n"));
        let state = require_ok(local_sync_state(&repo));
        assert!(!state.branch.is_empty());
        assert!(!state.local_head_sha.is_empty());
        assert_eq!(state.ahead, 0);
        assert_eq!(state.behind, 0);
        let mut paths: Vec<&String> = state.dirty_files.iter().collect();
        paths.sort();
        assert_eq!(
            paths,
            vec![
                &"staged.txt".to_string(),
                &"unstaged.txt".to_string(),
                &"untracked.txt".to_string(),
            ]
        );
    }

    #[test]
    fn local_sync_state_con_origen() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let repo = tmp.join(format!("nemo-origin-{}", std::process::id()));
        init_git_repo(&repo);
        let branch = require_ok(current_branch(&repo));
        let bare = tmp.join(format!("nemo-bare-{}", std::process::id()));
        require_ok(std::fs::create_dir_all(&bare));
        require_ok(run_git(&bare, &["init", "--bare", "--quiet"]));
        let bare_clean = crate::policy::strip_verbatim_prefix(&bare)
            .to_string_lossy()
            .replace('\\', "/");
        require_ok(run_git(&repo, &["remote", "add", "origin", &bare_clean]));
        require_ok(run_git(&repo, &["push", "--quiet", "-u", "origin", &branch]));
        require_ok(std::fs::write(repo.join("extra.txt"), "extra\n"));
        require_ok(run_git(&repo, &["add", "extra.txt"]));
        require_ok(run_git(&repo, &["commit", "--quiet", "-m", "extra"]));
        let state = require_ok(local_sync_state(&repo));
        assert_eq!(state.ahead, 1);
        assert_eq!(state.behind, 0);
        assert!(!state.branch.is_empty());
    }

    #[test]
    fn local_sync_state_repo_sin_head() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let repo = tmp.join(format!("nemo-nohead-{}", std::process::id()));
        require_ok(std::fs::create_dir_all(&repo));
        require_ok(run_git(&repo, &["init", "--quiet"]));
        let state = require_ok(local_sync_state(&repo));
        assert!(!state.branch.is_empty());
        assert_eq!(state.local_head_sha, "");
        assert_eq!(state.ahead, 0);
        assert_eq!(state.behind, 0);
        assert!(state.dirty_files.is_empty());
    }
}
