#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Operaciones de repositorio para `create_repo` y `file_write`.
//! Cero shell: solo `std::process::Command` directo, `O_NOFOLLOW` anti-symlink y CAS FNV-1a.

use crate::mcp::file_edit::{read_file_nofollow, reject_symlink_ancestors, write_atomic_nofollow};
use crate::mcp::{normalize_slug, AppState};
use base64::Engine;
use nemo_core::error::GateError;
use nemo_core::policy::Policy;
use nemo_core::types::RepoSlug;
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;

const MAX_WRITE_BYTES: usize = 6 * 1024 * 1024;

#[derive(Debug, Clone, serde::Deserialize)]
pub struct CreateRepoParams {
    pub name: String,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub create_remote: bool,
    #[serde(default = "default_true")]
    pub private: bool,
    pub description: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CreateRepoResult {
    pub repo: String,
    pub local_path: String,
    pub remote_created: bool,
    pub clone_url: Option<String>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct FileWriteParams {
    pub repo: String,
    pub path: String,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub content_base64: Option<String>,
    #[serde(default)]
    pub expected_hash: Option<String>,
    #[serde(default)]
    pub commit_message: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct FileWriteResult {
    pub repo: String,
    pub path: String,
    pub committed: bool,
    pub hash_fnv1a64: String,
    pub bytes: usize,
}

fn default_true() -> bool {
    true
}

fn validar_nombre(name: &str) -> Result<(), GateError> {
    if name.is_empty()
        || name.contains("..")
        || name.contains('/')
        || !name
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_'))
    {
        return Err(GateError::PolicyDenied(format!("nombre invalido: {name}")));
    }
    Ok(())
}

fn validar_ruta(path: &str, policy: &Policy) -> Result<(), GateError> {
    if path.is_empty() {
        return Err(GateError::PolicyDenied("ruta vacia".into()));
    }
    if path.split('/').any(|c| c == "..") {
        return Err(GateError::PolicyDenied(format!(
            "ruta insegura (..): {path}"
        )));
    }
    if path == ".git" || path.starts_with(".git/") || policy.forbidden.is_match(path) {
        return Err(GateError::PolicyDenied(format!("ruta prohibida: {path}")));
    }
    Ok(())
}

fn run_git(dir: &Path, args: &[&str]) -> Result<std::process::Output, GateError> {
    Command::new("git")
        .args(args)
        .current_dir(dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output()
        .map_err(|e| GateError::GitExec(format!("git fallo: {e}")))
}

fn check_ok(output: &std::process::Output, cmd: &str) -> Result<(), GateError> {
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    Err(GateError::GitExec(format!("{cmd} fallo: {stderr}")))
}

pub async fn create_repo(state: &AppState, params: Value) -> Result<Value, GateError> {
    let p: CreateRepoParams = serde_json::from_value(params).map_err(|e| {
        GateError::InvalidParams(format!("parametros create_repo invalidos: {e}"))
    })?;
    let owner = p.owner.as_deref().unwrap_or("4ndres30");
    validar_nombre(&p.name)?;
    let slug_str = format!("{owner}/{}", p.name);
    let slug = RepoSlug::new(&slug_str)
        .map_err(|e| GateError::PolicyDenied(format!("slug invalido: {e}")))?;
    let policy = state.load_policy()?;
    let workspace_root = policy
        .workspace_root()
        .ok_or_else(|| GateError::PolicyDenied("workspace_root no configurado".into()))?;
    let target_dir = workspace_root.join(&p.name);
    if target_dir.exists() {
        return Err(GateError::PolicyDenied(format!(
            "ya existe: {}",
            target_dir.display()
        )));
    }
    fs::create_dir_all(&target_dir)
        .map_err(|e| GateError::GitExec(format!("no se pudo crear dir: {e}")))?;
    let out = run_git(&target_dir, &["init", "-b", "main"])?;
    check_ok(&out, "git init")?;
    fs::write(target_dir.join(".gitignore"), "target/\n*.rs.bak\n")
        .map_err(|e| GateError::GitExec(format!("no se pudo escribir .gitignore: {e}")))?;
    let map_dir = target_dir.join(".nemo");
    fs::create_dir_all(&map_dir)
        .map_err(|e| GateError::GitExec(format!("no se pudo crear .nemo: {e}")))?;
    fs::write(
        map_dir.join("MAP.sil"),
        format!(
            "H|repo={slug_str}|root={}|lang=rust2021|schema=ngm/1|gen=1|policy=policy.yaml\n",
            target_dir.display()
        ),
    )
    .map_err(|e| GateError::GitExec(format!("no se pudo escribir MAP.sil: {e}")))?;
    let mut remote_created = false;
    let mut clone_url: Option<String> = None;
    if p.create_remote {
        let github = state.github.lock().await;
        let client = github
            .as_ref()
            .ok_or_else(|| GateError::GithubApi("cliente GitHub no disponible".into()))?;
        let created = client
            .create_repo(&slug, p.description.as_deref(), p.private)
            .await
            .map_err(|e| GateError::GithubApi(format!("no se pudo crear repo remoto: {e}")))?;
        clone_url = Some(created.clone_url.clone());
        remote_created = true;
        drop(github);
        let out = run_git(&target_dir, &["remote", "add", "origin", &created.clone_url])?;
        check_ok(&out, "git remote add")?;
    }
    let policy_path = std::path::Path::new("policy.yaml");
    let mut text = fs::read_to_string(policy_path)
        .map_err(|e| GateError::PolicyDenied(format!("no se pudo leer policy.yaml: {e}")))?;
    let orig_text = text.clone();
    let marker = "allowed_repos:\n";
    let pos = text
        .find(marker)
        .ok_or_else(|| GateError::PolicyDenied("allowed_repos no encontrado".into()))?;
    text.insert_str(
        pos + marker.len(),
        &format!(
            "\n  - name: \"{slug_str}\"\n    local_path: \"{}\"\n    auto_merge: false",
            target_dir.display()
        ),
    );
    Policy::load_from_text(&text)?;
    let _ = fs::write(policy_path.with_file_name(".policy.yaml.bak"), &orig_text);
    let tmp_policy = policy_path.with_file_name(".policy.yaml.tmp");
    let mut f = fs::File::create(&tmp_policy)
        .map_err(|e| GateError::PolicyDenied(format!("no se pudo crear temporal policy: {e}")))?;
    std::io::Write::write_all(&mut f, text.as_bytes())
        .map_err(|e| GateError::PolicyDenied(format!("no se pudo escribir temporal policy: {e}")))?;
    f.sync_all()
        .map_err(|e| GateError::PolicyDenied(format!("no se pudo sincronizar temporal policy: {e}")))?;
    fs::rename(&tmp_policy, policy_path)
        .map_err(|e| GateError::PolicyDenied(format!("no se pudo reemplazar policy.yaml: {e}")))?;
    state.policy_cache.clear();
    serde_json::to_value(&CreateRepoResult {
        repo: slug_str,
        local_path: target_dir.to_string_lossy().to_string(),
        remote_created,
        clone_url,
    })
    .map_err(|e| GateError::GithubApi(format!("serializacion fallo: {e}")))
}

fn is_policy_yaml_path(path: &str) -> bool {
    let norm = path.replace('\\', "/");
    let trimmed = norm.trim_start_matches("./");
    trimmed == "policy.yaml" || Path::new(trimmed).file_name().is_some_and(|n| n == "policy.yaml")
}

pub async fn file_write(state: &AppState, params: Value) -> Result<Value, GateError> {
    let p: FileWriteParams = serde_json::from_value(params)
        .map_err(|e| GateError::InvalidParams(format!("parametros file_write invalidos: {e}")))?;
    if is_policy_yaml_path(&p.path) {
        return Err(GateError::PolicyDirectWriteForbidden(
            "escritura directa sobre policy.yaml prohibida; usa policy_manage".into(),
        ));
    }
    let payload: Vec<u8> = match (p.content, p.content_base64) {
        (Some(_), Some(_)) => {
            return Err(GateError::InvalidParams(
                "especifica solo content o content_base64, no ambos".into(),
            ));
        }
        (Some(text), None) => text.into_bytes(),
        (None, Some(b64)) => base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|e| GateError::InvalidParams(format!("content_base64 invalido: {e}")))?,
        (None, None) => {
            return Err(GateError::InvalidParams(
                "file_write requiere content o content_base64".into(),
            ));
        }
    };
    if payload.len() > MAX_WRITE_BYTES {
        return Err(GateError::InvalidParams(format!(
            "payload excede limite maximo de {} bytes",
            MAX_WRITE_BYTES
        )));
    }
    let slug_str = normalize_slug(&p.repo);
    let slug = RepoSlug::new(&slug_str)
        .map_err(|e| GateError::PolicyDenied(format!("slug invalido: {e}")))?;
    let policy = state.load_policy()?;
    policy.check_writable(&slug)?;
    let repo_root = policy
        .local_path(&slug)
        .ok_or_else(|| GateError::PolicyDenied(format!("repo sin local_path: {slug_str}")))?;
    validar_ruta(&p.path, &policy)?;
    let repo_lock = state.repo_lock(slug.as_str());
    let _guard = repo_lock.lock().await;
    let root_path = Path::new(repo_root);
    let full_path = reject_symlink_ancestors(root_path, &p.path)?;

    if let Some(ref exp) = p.expected_hash {
        let cur_hash = if full_path.exists() {
            let cur_bytes = read_file_nofollow(&full_path, MAX_WRITE_BYTES)?;
            format!("{:016x}", AppState::fnv1a_64(&cur_bytes))
        } else {
            String::new()
        };
        if exp != &cur_hash {
            return Err(GateError::StateCas(format!(
                "CAS mismatch en {}: esperado='{exp}', actual='{cur_hash}'",
                p.path
            )));
        }
    }

    let hash_fnv1a64 = write_atomic_nofollow(root_path, &p.path, &payload)?;
    let mut committed = false;
    if let Some(msg) = &p.commit_message {
        if !msg.is_empty() {
            let rel = p.path.replace('\\', "/");
            let out = run_git(root_path, &["add", "--", &rel])?;
            check_ok(&out, "git add")?;
            let out = run_git(root_path, &["commit", "-m", msg])?;
            check_ok(&out, "git commit")?;
            committed = true;
        }
    }
    state.index_cache.remove(slug.as_str());
    serde_json::to_value(&FileWriteResult {
        repo: p.repo,
        path: p.path,
        committed,
        hash_fnv1a64,
        bytes: payload.len(),
    })
    .map_err(|e| GateError::GithubApi(format!("serializacion fallo: {e}")))
}
