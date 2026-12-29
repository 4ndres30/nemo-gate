#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Edicion quirurgica de archivos (`file_edit`: `patch`, `delete`, `move`) y primitivas
//! compartidas anti-symlink `O_NOFOLLOW` + escritura atomica para `file_read`/`file_write`.

use super::{normalize_slug, AppState};
use base64::Engine;
use nemo_core::audit::{AuditInput, AuditLogger};
use nemo_core::error::GateError;
use nemo_core::types::RepoSlug;
use serde::Deserialize;
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

#[cfg(target_os = "linux")]
const O_NOFOLLOW: i32 = 0x20000;

/// Verifica que ningun componente existente desde `repo_root` hasta `rel_path` sea un symlink.
pub(crate) fn reject_symlink_ancestors(repo_root: &Path, rel_path: &str) -> Result<PathBuf, GateError> {
    let mut cur = repo_root.to_path_buf();
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                if let Ok(meta) = fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        return Err(GateError::PolicyDenied(format!(
                            "symlink prohibido en ruta: {}",
                            cur.display()
                        )));
                    }
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(GateError::PolicyDenied(format!(
                    "ruta insegura fuera de repo: {rel_path}"
                )));
            }
        }
    }
    Ok(cur)
}

/// Abre y lee un archivo regular con `O_NOFOLLOW` (bloqueando symlinks en el destino final).
pub(crate) fn read_file_nofollow(path: &Path, max_bytes: usize) -> Result<Vec<u8>, GateError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "linux")]
    opts.custom_flags(O_NOFOLLOW);

    let mut file = opts.open(path).map_err(|e| {
        GateError::PolicyDenied(format!("no se puede abrir archivo sin symlink: {e}"))
    })?;
    let meta = file.metadata().map_err(|e| {
        GateError::PolicyDenied(format!("no se puede leer metadata: {e}"))
    })?;
    if !meta.is_file() {
        return Err(GateError::PolicyDenied("el destino no es un archivo regular".into()));
    }
    if meta.len() as usize > max_bytes {
        return Err(GateError::PolicyDenied(format!(
            "archivo excede limite de lectura ({} > {max_bytes} bytes)",
            meta.len()
        )));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.read_to_end(&mut buf).map_err(|e| {
        GateError::PolicyDenied(format!("error leyendo archivo: {e}"))
    })?;
    Ok(buf)
}

/// Escribe bytes de forma atomica (`tmp + sync_all + rename`) tras verificar que el destino
/// y sus ancestros dentro de `repo_root` no sean symlinks.
pub(crate) fn write_atomic_nofollow(
    repo_root: &Path,
    rel_path: &str,
    bytes: &[u8],
) -> Result<String, GateError> {
    let full_path = reject_symlink_ancestors(repo_root, rel_path)?;
    if let Some(parent) = full_path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            GateError::GitExec(format!("no se pudo crear directorio padre: {e}"))
        })?;
    }
    let tmp_name = format!(
        ".{}.nemo-tmp.{}",
        full_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file"),
        std::process::id()
    );
    let tmp_path = full_path.with_file_name(tmp_name);
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(target_os = "linux")]
    opts.custom_flags(O_NOFOLLOW);

    let mut f: File = opts.open(&tmp_path).map_err(|e| {
        GateError::GitExec(format!("no se pudo crear archivo temporal: {e}"))
    })?;
    f.write_all(bytes).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        GateError::GitExec(format!("no se pudo escribir temporal: {e}"))
    })?;
    f.sync_all().map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        GateError::GitExec(format!("no se pudo sincronizar temporal: {e}"))
    })?;
    fs::rename(&tmp_path, &full_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        GateError::GitExec(format!("no se pudo renombrar archivo atomico: {e}"))
    })?;
    Ok(format!("{:016x}", AppState::fnv1a_64(bytes)))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileEditAction {
    Patch,
    Delete,
    Move,
}

#[derive(Debug, Clone, Deserialize)]
struct FileEditParams {
    repo: String,
    action: FileEditAction,
    path: String,
    #[serde(default)]
    old_text: Option<String>,
    #[serde(default)]
    old_text_base64: Option<String>,
    #[serde(default)]
    new_text: Option<String>,
    #[serde(default)]
    new_text_base64: Option<String>,
    #[serde(default)]
    replace_all: bool,
    #[serde(default)]
    dest_path: Option<String>,
    #[serde(default)]
    overwrite: bool,
    #[serde(default)]
    expected_hash: Option<String>,
}

pub fn file_edit_tool_schema() -> Value {
    serde_json::json!({
        "name": "file_edit",
        "description": "Edicion atomica de archivos (patch texto/base64, delete, move) con CAS FNV-1a y anti-symlink O_NOFOLLOW",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": { "type": "string" },
                "action": { "type": "string", "enum": ["patch", "delete", "move"] },
                "path": { "type": "string" },
                "old_text": { "type": "string" },
                "old_text_base64": { "type": "string" },
                "new_text": { "type": "string" },
                "new_text_base64": { "type": "string" },
                "replace_all": { "type": "boolean" },
                "dest_path": { "type": "string" },
                "overwrite": { "type": "boolean" },
                "expected_hash": { "type": "string" }
            },
            "required": ["repo", "action", "path"],
            "additionalProperties": false
        }
    })
}

fn decode_utf8_base64(raw: &str, field: &str) -> Result<String, GateError> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(raw.trim())
        .map_err(|e| GateError::InvalidParams(format!("{field} base64 invalido: {e}")))?;
    String::from_utf8(bytes)
        .map_err(|_| GateError::InvalidParams(format!("{field} debe decodificar a UTF-8 valido")))
}

fn resolve_patch_texts(
    old_text: Option<&str>,
    old_text_base64: Option<&str>,
    new_text: Option<&str>,
    new_text_base64: Option<&str>,
) -> Result<(String, String), GateError> {
    let resolved_old = match (old_text, old_text_base64) {
        (Some(_), Some(_)) => {
            return Err(GateError::InvalidParams(
                "especifica solo old_text o old_text_base64, no ambos".into(),
            ));
        }
        (Some(s), None) => s.to_string(),
        (None, Some(b64)) => decode_utf8_base64(b64, "old_text_base64")?,
        (None, None) => String::new(),
    };
    if resolved_old.is_empty() {
        return Err(GateError::InvalidParams(
            "patch requiere old_text o old_text_base64 no vacio".to_string(),
        ));
    }
    let resolved_new = match (new_text, new_text_base64) {
        (Some(_), Some(_)) => {
            return Err(GateError::InvalidParams(
                "especifica solo new_text o new_text_base64, no ambos".into(),
            ));
        }
        (Some(s), None) => s.to_string(),
        (None, Some(b64)) => decode_utf8_base64(b64, "new_text_base64")?,
        (None, None) => String::new(),
    };
    Ok((resolved_old, resolved_new))
}

fn audit_file_edit(action: &str, repo: &str, paths: Vec<String>) {
    let Some(logger) = AuditLogger::shared_host_logger() else {
        return;
    };
    let _ = logger.append(AuditInput {
        actor: "nemo-gate".to_string(),
        layer: 2,
        tool: "file_edit".to_string(),
        action: action.to_string(),
        scope: repo.to_string(),
        keys_affected: paths,
        decision: "allow".to_string(),
        deny_reason: None,
        exit_code: None,
        duration_ms: 0,
    });
}

pub async fn handle_file_edit(state: &AppState, params: Value) -> Result<Value, GateError> {
    let p: FileEditParams = serde_json::from_value(params).map_err(|e| {
        GateError::InvalidParams(format!("parametros file_edit invalidos: {e}"))
    })?;
    let slug_str = normalize_slug(&p.repo);
    let slug = RepoSlug::new(&slug_str)
        .map_err(|e| GateError::PolicyDenied(format!("slug invalido: {e}")))?;
    let policy = state.load_policy()?;
    policy.check_writable(&slug)?;
    let repo_root = policy
        .local_path(&slug)
        .ok_or_else(|| GateError::PolicyDenied(format!("repo sin local_path: {slug_str}")))?;
    let root_path = Path::new(repo_root);
    let norm_path = policy.normalize_and_check_rel_path(&p.path)?;

    let repo_lock = state.repo_lock(slug.as_str());
    let _guard = repo_lock.lock().await;

    let src_full = reject_symlink_ancestors(root_path, &norm_path)?;
    let cur_bytes = read_file_nofollow(&src_full, 6 * 1024 * 1024)?;
    let cur_hash = format!("{:016x}", AppState::fnv1a_64(&cur_bytes));

    if let Some(ref exp) = p.expected_hash {
        if !exp.is_empty() && exp != &cur_hash {
            return Err(GateError::StateCas(format!(
                "CAS mismatch en {norm_path}: esperado='{exp}', actual='{cur_hash}'"
            )));
        }
    }

    let res = match p.action {
        FileEditAction::Patch => {
            let (old_text, new_text) = resolve_patch_texts(
                p.old_text.as_deref(),
                p.old_text_base64.as_deref(),
                p.new_text.as_deref(),
                p.new_text_base64.as_deref(),
            )?;
            let src_str = String::from_utf8(cur_bytes).map_err(|_| {
                GateError::InvalidParams("patch solo admite archivos UTF-8 validos".to_string())
            })?;
            let count = src_str.matches(&old_text).count();
            if count == 0 {
                return Err(GateError::InvalidParams(
                    "old_text no encontrado en el archivo".to_string(),
                ));
            }
            if count > 1 && !p.replace_all {
                return Err(GateError::InvalidParams(format!(
                    "old_text aparece {count} veces; especifica contexto unico o replace_all=true"
                )));
            }
            let updated = if p.replace_all {
                src_str.replace(&old_text, &new_text)
            } else {
                src_str.replacen(&old_text, &new_text, 1)
            };
            let new_hash = write_atomic_nofollow(root_path, &norm_path, updated.as_bytes())?;
            audit_file_edit("patch", &slug_str, vec![norm_path.clone()]);
            serde_json::json!({
                "ok": true,
                "repo": p.repo,
                "action": "patch",
                "path": norm_path,
                "replacements": if p.replace_all { count } else { 1 },
                "bytes": updated.len(),
                "prev_hash": cur_hash,
                "hash_fnv1a64": new_hash,
            })
        }
        FileEditAction::Delete => {
            fs::remove_file(&src_full).map_err(|e| {
                GateError::GitExec(format!("no se pudo eliminar {norm_path}: {e}"))
            })?;
            audit_file_edit("delete", &slug_str, vec![norm_path.clone()]);
            serde_json::json!({
                "ok": true,
                "repo": p.repo,
                "action": "delete",
                "path": norm_path,
                "prev_hash": cur_hash,
            })
        }
        FileEditAction::Move => {
            let dest_rel = p.dest_path.as_deref().ok_or_else(|| {
                GateError::InvalidParams("move requiere dest_path".to_string())
            })?;
            let norm_dest = policy.normalize_and_check_rel_path(dest_rel)?;
            let dest_full = reject_symlink_ancestors(root_path, &norm_dest)?;
            if dest_full.exists() && !p.overwrite {
                return Err(GateError::PolicyDenied(format!(
                    "dest_path ya existe (usa overwrite=true): {norm_dest}"
                )));
            }
            if let Some(parent) = dest_full.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    GateError::GitExec(format!("no se pudo crear directorio destino: {e}"))
                })?;
            }
            fs::rename(&src_full, &dest_full).map_err(|e| {
                GateError::GitExec(format!("no se pudo mover {norm_path} -> {norm_dest}: {e}"))
            })?;
            audit_file_edit("move", &slug_str, vec![norm_path.clone(), norm_dest.clone()]);
            serde_json::json!({
                "ok": true,
                "repo": p.repo,
                "action": "move",
                "path": norm_path,
                "dest_path": norm_dest,
                "hash_fnv1a64": cur_hash,
            })
        }
    };

    state.index_cache.remove(slug.as_str());
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_and_nofollow_read_roundtrip() {
        let dir = std::env::temp_dir().join("nemo_file_edit_roundtrip");
        let _ = fs::remove_dir_all(&dir);
        assert!(fs::create_dir_all(&dir).is_ok());

        let hash = write_atomic_nofollow(&dir, "sub/hello.txt", b"hola mundo");
        assert!(hash.is_ok());
        let data = read_file_nofollow(&dir.join("sub/hello.txt"), 1024);
        assert_eq!(data.ok(), Some(b"hola mundo".to_vec()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn nofollow_rejects_symlink_read_and_ancestors() {
        let dir = std::env::temp_dir().join("nemo_file_edit_symlink");
        let _ = fs::remove_dir_all(&dir);
        assert!(fs::create_dir_all(&dir).is_ok());
        let target = dir.join("real.txt");
        let link = dir.join("link.txt");
        assert!(fs::write(&target, b"secret").is_ok());
        assert!(std::os::unix::fs::symlink(&target, &link).is_ok());

        assert!(read_file_nofollow(&link, 1024).is_err());
        assert!(reject_symlink_ancestors(&dir, "link.txt").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dot_slash_and_backslash_env_paths_are_rejected_by_canonical_policy() {
        let pol = nemo_core::policy::Policy::load_from_text(
            "version: 1\nallowed_repos:\n  - name: \"4ndres30/demo\"\nauto_merge_limits:\n  max_lines: 10\n  max_files: 2\n  allowed_branch_prefixes: []\nforbidden_paths:\n  - \".env\"\n  - \".env.*\"\n  - \"**/*.key\"\n",
        );
        assert!(pol.is_ok());
        if let Ok(p) = pol {
            assert!(p.normalize_and_check_rel_path("./.env").is_err());
            assert!(p.normalize_and_check_rel_path(".\\.env.local").is_err());
            assert!(p.normalize_and_check_rel_path("apps/api/./.env").is_err());
            assert!(p.normalize_and_check_rel_path("./policy.yaml").is_err());
            assert_eq!(
                p.normalize_and_check_rel_path("./src/lib.rs").ok().as_deref(),
                Some("src/lib.rs")
            );
        }
    }

    #[test]
    fn resolve_patch_texts_supports_base64_and_rejects_conflict() {
        let old_b64 = base64::engine::general_purpose::STANDARD.encode("port = 8787");
        let new_b64 = base64::engine::general_purpose::STANDARD.encode("port = 8788");
        let resolved = resolve_patch_texts(None, Some(&old_b64), None, Some(&new_b64));
        assert_eq!(
            resolved.ok(),
            Some(("port = 8787".to_string(), "port = 8788".to_string()))
        );
        assert!(resolve_patch_texts(Some("a"), Some(&old_b64), Some("b"), None).is_err());
        assert!(resolve_patch_texts(Some("a"), None, Some("b"), Some(&new_b64)).is_err());
        assert!(resolve_patch_texts(None, Some("!!!not_b64!!!"), Some("b"), None).is_err());
        assert!(resolve_patch_texts(None, None, Some("b"), None).is_err());
    }
}
