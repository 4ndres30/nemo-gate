#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::error::GateError;
use crate::types::RepoSlug;
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

/// Estado de ciclo de vida de un repositorio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RepoStatus {
    #[default]
    Active,
    Archived,
    #[serde(rename = "R&D_ISOLATED")]
    RdIsolated,
}

/// Entrada de repositorio permitido en el fichero de politica.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RepoEntry {
    pub name: String,
    #[serde(default)]
    pub auto_merge: bool,
    #[serde(default)]
    pub local_path: Option<String>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub status: RepoStatus,
    #[serde(default)]
    pub human_gate_paths: Vec<String>,
    #[serde(default)]
    pub mutually_exclusive_domains: Vec<Vec<String>>,
    #[serde(default)]
    pub allowed_env: Vec<String>,
}

/// Politica por repositorio compilada.
#[derive(Debug, Clone)]
pub struct RepoPolicy {
    pub auto_merge: bool,
    pub local_path: Option<String>,
    pub read_only: bool,
    pub status: RepoStatus,
    pub human_gate: GlobSet,
    pub exclusive_domains: Vec<Vec<String>>,
    pub allowed_env: Vec<String>,
}

/// Limites de auto-merge del fichero de politica.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoMergeLimits {
    pub max_lines: u64,
    pub max_files: u64,
    pub allowed_branch_prefixes: Vec<String>,
}

/// Representacion cruda de policy.yaml antes de compilar globs.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyYaml {
    pub version: u64,
    #[serde(default)]
    pub workspace_root: Option<String>,
    pub allowed_repos: Vec<RepoEntry>,
    pub auto_merge_limits: AutoMergeLimits,
    pub forbidden_paths: Vec<String>,
}

/// Politica compilada y lista para evaluar contra un cambio.
#[derive(Debug, Clone)]
pub struct Policy {
    pub version: u64,
    pub workspace_root: Option<PathBuf>,
    pub allowed_repos: HashMap<String, RepoPolicy>,
    pub max_lines: u64,
    pub max_files: u64,
    pub allowed_branch_prefixes: Vec<String>,
    pub forbidden: GlobSet,
}

fn compile_globset(patterns: &[String], label: &str) -> Result<GlobSet, GateError> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = GlobBuilder::new(pattern).build().map_err(|error| {
            GateError::PolicyDenied(format!("glob {label} invalido '{pattern}': {error}"))
        })?;
        builder.add(glob);
    }
    builder.build().map_err(|error| {
        GateError::PolicyDenied(format!("no se pudo compilar globs {label}: {error}"))
    })
}

/// Devuelve true si `name` es una variable de entorno prohibida (case-insensitive):
/// vacia, contiene `=`, `NEMO_GATE_TOKEN`, `GITHUB_TOKEN`, `GH_TOKEN`, `GIT_TOKEN`,
/// `LD_PRELOAD`, `LD_LIBRARY_PATH` o prefijo `AWS_`.
pub fn is_forbidden_env_var(name: &str) -> bool {
    let upper = name.to_uppercase();
    if upper.is_empty() || upper.contains('=') {
        return true;
    }
    matches!(
        upper.as_str(),
        "NEMO_GATE_TOKEN"
            | "GITHUB_TOKEN"
            | "GH_TOKEN"
            | "GIT_TOKEN"
            | "LD_PRELOAD"
            | "LD_LIBRARY_PATH"
    ) || upper.starts_with("AWS_")
}

fn normalize_lexical_abs(raw: &str, label: &str) -> Result<PathBuf, GateError> {
    let p = Path::new(raw);
    if !p.is_absolute() {
        return Err(GateError::PolicyDenied(format!(
            "{label} debe ser ruta absoluta: {raw}"
        )));
    }
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::ParentDir => {
                return Err(GateError::PolicyDenied(format!(
                    "{label} contiene '..': {raw}"
                )));
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    Ok(out)
}

fn normalize_rel_path(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    parts.join("/")
}

impl Policy {
    /// Carga y compila un fichero policy.yaml.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, GateError> {
        let text = std::fs::read_to_string(path.as_ref()).map_err(|error| {
            GateError::PolicyDenied(format!(
                "no se pudo leer el fichero de politica {}: {error}",
                path.as_ref().display()
            ))
        })?;
        Self::load_from_text(&text)
    }

    pub fn load_from_text(text: &str) -> Result<Self, GateError> {
        let raw: PolicyYaml = serde_yml::from_str(text).map_err(|error| {
            GateError::PolicyDenied(format!("policy.yaml invalido: {error}"))
        })?;

        let forbidden = compile_globset(&raw.forbidden_paths, "prohibido")?;

        let workspace_root = match raw.workspace_root.as_deref() {
            Some(ws) => Some(normalize_lexical_abs(ws, "workspace_root")?),
            None => None,
        };

        let mut allowed_repos = HashMap::new();
        let mut seen_slugs: HashMap<String, String> = HashMap::new();
        let mut seen_paths: Vec<(String, PathBuf)> = Vec::new();

        for entry in &raw.allowed_repos {
            let slug = RepoSlug::new(&entry.name).map_err(|error| {
                GateError::PolicyDenied(format!(
                    "repositorio permitido invalido '{}': {error}",
                    entry.name
                ))
            })?;

            let canonical_slug = slug.as_str().to_ascii_lowercase();
            if let Some(prev) = seen_slugs.insert(canonical_slug, slug.as_str().to_string()) {
                return Err(GateError::PolicyDenied(format!(
                    "slug duplicado (case-insensitive) entre '{prev}' y '{}'",
                    slug.as_str()
                )));
            }
            let sealed = entry.status != RepoStatus::Active;
            if sealed && entry.auto_merge {
                return Err(GateError::PolicyDenied(format!(
                    "repositorio sellado '{}' no puede tener auto_merge=true",
                    slug.as_str()
                )));
            }
            let effective_read_only = entry.read_only || sealed;
            let effective_auto_merge = if effective_read_only {
                false
            } else {
                entry.auto_merge
            };

            if let Some(lp) = entry.local_path.as_deref() {
                let norm = normalize_lexical_abs(lp, "local_path")?;
                if let Some(ws) = workspace_root.as_ref() {
                    if !norm.starts_with(ws) {
                        return Err(GateError::PolicyDenied(format!(
                            "local_path '{}' fuera de workspace_root '{}'",
                            norm.display(),
                            ws.display()
                        )));
                    }
                    if let (Ok(c_ws), Ok(c_lp)) = (ws.canonicalize(), norm.canonicalize()) {
                        if !c_lp.starts_with(&c_ws) {
                            return Err(GateError::PolicyDenied(format!(
                                "local_path canonico '{}' fuera de workspace_root '{}'",
                                c_lp.display(),
                                c_ws.display()
                            )));
                        }
                    }
                }
                for (prev_name, prev_path) in &seen_paths {
                    if norm.starts_with(prev_path) || prev_path.starts_with(&norm) {
                        return Err(GateError::PolicyDenied(format!(
                            "local_path solapado entre '{}' y '{}'",
                            prev_name,
                            slug.as_str()
                        )));
                    }
                }
                seen_paths.push((slug.as_str().to_string(), norm));
            }

            for env_name in &entry.allowed_env {
                if is_forbidden_env_var(env_name) {
                    return Err(GateError::PolicyDenied(format!(
                        "variable de entorno prohibida en '{}': {env_name}",
                        slug.as_str()
                    )));
                }
            }

            let human_gate = compile_globset(&entry.human_gate_paths, "human-gate")?;
            allowed_repos.insert(
                slug.as_str().to_string(),
                RepoPolicy {
                    auto_merge: effective_auto_merge,
                    local_path: entry.local_path.clone(),
                    read_only: effective_read_only,
                    status: entry.status,
                    human_gate,
                    exclusive_domains: entry.mutually_exclusive_domains.clone(),
                    allowed_env: entry.allowed_env.clone(),
                },
            );
        }

        Ok(Self {
            version: raw.version,
            workspace_root,
            allowed_repos,
            max_lines: raw.auto_merge_limits.max_lines,
            max_files: raw.auto_merge_limits.max_files,
            allowed_branch_prefixes: raw.auto_merge_limits.allowed_branch_prefixes,
            forbidden,
        })
    }

    fn repo_policy(&self, slug: &RepoSlug) -> Option<&RepoPolicy> {
        self.allowed_repos.get(slug.as_str()).or_else(|| {
            self.allowed_repos
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(slug.as_str()))
                .map(|(_, v)| v)
        })
    }

    /// Valida que el repositorio este en la lista de permitidos.
    pub fn validate_repo(&self, slug: &RepoSlug) -> Result<(), GateError> {
        if self.repo_policy(slug).is_none() {
            return Err(GateError::PolicyDenied(format!(
                "repositorio no permitido: {}",
                slug.as_str()
            )));
        }
        Ok(())
    }

    /// Valida que el repositorio sea escribible (no read_only y status == Active).
    pub fn check_writable(&self, slug: &RepoSlug) -> Result<(), GateError> {
        let Some(rp) = self.repo_policy(slug) else {
            return Err(GateError::PolicyDenied(format!(
                "repositorio no permitido: {}",
                slug.as_str()
            )));
        };
        if rp.read_only || rp.status != RepoStatus::Active {
            return Err(GateError::PolicyDenied(format!(
                "repositorio sellado en solo lectura ({:?}): {}",
                rp.status,
                slug.as_str()
            )));
        }
        Ok(())
    }

    /// Devuelve true si `slug` permite auto-merge.
    pub fn auto_merge_enabled(&self, slug: &RepoSlug) -> bool {
        self.repo_policy(slug)
            .map(|p| p.auto_merge && !p.read_only && p.status == RepoStatus::Active)
            .unwrap_or(false)
    }

    /// Devuelve true si `slug` esta en solo lectura.
    pub fn is_read_only(&self, slug: &RepoSlug) -> bool {
        self.repo_policy(slug)
            .map(|p| p.read_only || p.status != RepoStatus::Active)
            .unwrap_or(true)
    }

    /// Devuelve la ruta local configurada para `slug`, si existe.
    pub fn local_path(&self, slug: &RepoSlug) -> Option<&str> {
        self.repo_policy(slug)
            .and_then(|p| p.local_path.as_deref())
    }

    /// Devuelve las variables de entorno permitidas para `slug` (busqueda case-insensitive).
    pub fn allowed_env(&self, slug: &RepoSlug) -> Vec<String> {
        self.repo_policy(slug)
            .map(|p| p.allowed_env.clone())
            .unwrap_or_default()
    }

    /// Devuelve true si la ruta relativa apunta a `policy.yaml` tras normalizar separadores y `./`.
    pub fn is_policy_file(raw: &str) -> bool {
        let norm = normalize_rel_path(raw);
        norm == "policy.yaml"
            || Path::new(&norm)
                .file_name()
                .is_some_and(|n| n == "policy.yaml")
    }

    /// Normaliza una ruta relativa (`\` -> `/`, colapsa `.`) y valida contra escapes (`..`, absoluta),
    /// escritura directa en `policy.yaml`, `.git/**` y `forbidden_paths`.
    pub fn normalize_and_check_rel_path(&self, raw: &str) -> Result<String, GateError> {
        if raw.is_empty() || raw.contains('\0') {
            return Err(GateError::PolicyDenied("ruta vacia o invalida".into()));
        }
        let replaced = raw.replace('\\', "/");
        if replaced.starts_with('/') {
            return Err(GateError::PolicyDenied(format!(
                "ruta absoluta prohibida: {raw}"
            )));
        }
        let mut segments: Vec<String> = Vec::new();
        for comp in Path::new(&replaced).components() {
            match comp {
                Component::Normal(seg) => {
                    segments.push(seg.to_string_lossy().into_owned());
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(GateError::PolicyDenied(format!(
                        "ruta insegura fuera de repo: {raw}"
                    )));
                }
            }
        }
        if segments.is_empty() {
            return Err(GateError::PolicyDenied(format!("ruta vacia: {raw}")));
        }
        let norm = segments.join("/");
        if Self::is_policy_file(&norm) {
            return Err(GateError::PolicyDirectWriteForbidden(
                "edicion directa sobre policy.yaml prohibida; usa policy_manage".into(),
            ));
        }
        let basename_forbidden = Path::new(&norm)
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| {
                (name == ".env" || name.starts_with(".env.")) && self.forbidden.is_match(name)
            });
        if norm == ".git"
            || norm.starts_with(".git/")
            || self.forbidden.is_match(&norm)
            || basename_forbidden
        {
            return Err(GateError::PolicyDenied(format!("ruta prohibida: {norm}")));
        }
        Ok(norm)
    }

    /// Resuelve una ruta relativa dentro de un repositorio de forma segura.
    pub fn resolve_safe_path(
        &self,
        repo_root: &Path,
        rel_path: &str,
    ) -> Result<std::path::PathBuf, GateError> {
        for component in std::path::Path::new(rel_path).components() {
            if let std::path::Component::ParentDir = component {
                return Err(GateError::PolicyDenied(format!(
                    "ruta insegura (escape con ..): {rel_path}"
                )));
            }
        }

        let repo_canonical = repo_root.canonicalize().map_err(|error| {
            GateError::PolicyDenied(format!("no se pudo canonicalizar repo_root: {error}"))
        })?;

        let joined = repo_root.join(rel_path);
        let canonical = joined.canonicalize().map_err(|error| {
            GateError::PolicyDenied(format!("no se pudo canonicalizar '{rel_path}': {error}"))
        })?;

        if !canonical.starts_with(&repo_canonical) {
            return Err(GateError::PolicyDenied(format!(
                "ruta fuera del repositorio: {rel_path}"
            )));
        }

        let rel_from_repo = canonical
            .strip_prefix(&repo_canonical)
            .map_err(|_| GateError::PolicyDenied(format!("ruta fuera del repositorio: {rel_path}")))?;

        let rel_str = normalize_rel_path(&rel_from_repo.to_string_lossy());
        if self.forbidden.is_match(&rel_str) {
            return Err(GateError::PolicyDenied(format!("ruta prohibida: {rel_str}")));
        }

        Ok(canonical)
    }

    /// Devuelve las rutas que coinciden con forbidden_paths.
    pub fn forbidden_hits<'a>(&'a self, paths: impl Iterator<Item = &'a str>) -> Vec<String> {
        paths
            .filter(|path| {
                let norm = normalize_rel_path(path);
                self.forbidden.is_match(&norm)
            })
            .map(ToOwned::to_owned)
            .collect()
    }

    /// Bloquea si algun camino toca una ruta prohibida.
    pub fn check_forbidden(&self, paths: &[String]) -> Result<(), GateError> {
        let hits: Vec<String> = self.forbidden_hits(paths.iter().map(String::as_str));
        if !hits.is_empty() {
            return Err(GateError::PolicyDenied(format!(
                "rutas prohibidas tocadas: {}",
                hits.join(", ")
            )));
        }
        Ok(())
    }

    /// Devuelve true si algun camino requiere revision humana obligatoria en `slug` (fail-closed).
    pub fn human_gate_required(&self, slug: &RepoSlug, paths: &[String]) -> bool {
        let Some(rp) = self.repo_policy(slug) else {
            return true;
        };
        paths
            .iter()
            .any(|path| rp.human_gate.is_match(normalize_rel_path(path)))
    }

    /// Bloquea si los caminos mezclan dominios mutuamente excluyentes configurados para `slug`.
    pub fn check_domains(&self, slug: &RepoSlug, paths: &[String]) -> Result<(), GateError> {
        let Some(rp) = self.repo_policy(slug) else {
            return Err(GateError::PolicyDenied(format!(
                "repositorio no permitido: {}",
                slug.as_str()
            )));
        };
        let norm_paths: Vec<String> = paths.iter().map(|p| normalize_rel_path(p)).collect();
        for group in &rp.exclusive_domains {
            let mut touched: Vec<&str> = Vec::new();
            for domain in group {
                let norm_domain = normalize_rel_path(domain);
                if norm_paths.iter().any(|path| path.starts_with(&norm_domain)) {
                    touched.push(domain.as_str());
                }
            }
            if touched.len() > 1 {
                return Err(GateError::DomainMix(format!(
                    "dominios mutuamente excluyentes mezclados: {}",
                    touched.join(" + ")
                )));
            }
        }
        Ok(())
    }

    /// Evalua los limites de lineas y ficheros del auto-merge.
    pub fn check_limits(&self, total_lines: u64, total_files: u64) -> Result<(), GateError> {
        let mut violations: Vec<String> = Vec::new();
        if total_lines > self.max_lines {
            violations.push(format!("lineas {total_lines} > maximo {}", self.max_lines));
        }
        if total_files > self.max_files {
            violations.push(format!("ficheros {total_files} > maximo {}", self.max_files));
        }
        if !violations.is_empty() {
            return Err(GateError::PolicyDenied(format!(
                "limites de auto-merge excedidos: {}",
                violations.join("; ")
            )));
        }
        Ok(())
    }

    /// Valida el prefijo de rama contra los permitidos (cuando la lista no esta vacia).
    pub fn check_branch_prefix(&self, branch: &str) -> Result<(), GateError> {
        if self.allowed_branch_prefixes.is_empty() {
            return Ok(());
        }
        if !self
            .allowed_branch_prefixes
            .iter()
            .any(|prefix| branch.starts_with(prefix.as_str()))
        {
            return Err(GateError::PolicyDenied(format!(
                "rama '{branch}' no usa un prefijo permitido: {}",
                self.allowed_branch_prefixes.join(", ")
            )));
        }
        Ok(())
    }

    /// Devuelve el `workspace_root` configurado en policy.yaml.
    pub fn workspace_root(&self) -> Option<&Path> {
        self.workspace_root.as_deref()
    }

    /// Busca texto en archivos UTF-8 de un directorio local.
    pub fn search_files(
        &self,
        repo_root: &Path,
        query: &str,
        max_hits: usize,
    ) -> Result<Vec<(String, u64, String)>, GateError> {
        let canonical_root = repo_root.canonicalize().map_err(|error| {
            GateError::PolicyDenied(format!("no se pudo canonicalizar repo_root: {error}"))
        })?;
        let mut hits: Vec<(String, u64, String)> = Vec::new();
        self.search_dir(&canonical_root, &canonical_root, query, max_hits, &mut hits)?;
        Ok(hits)
    }

    fn search_dir(
        &self,
        repo_root: &Path,
        current: &Path,
        query: &str,
        max_hits: usize,
        hits: &mut Vec<(String, u64, String)>,
    ) -> Result<(), GateError> {
        if hits.len() >= max_hits {
            return Ok(());
        }
        let dir_entries = std::fs::read_dir(current).map_err(|error| {
            GateError::PolicyDenied(format!("no se puede leer directorio: {error}"))
        })?;
        let mut children: Vec<_> = dir_entries.filter_map(|e| e.ok()).collect();
        children.sort_by_key(|e| e.file_name());
        for entry in children {
            if hits.len() >= max_hits {
                break;
            }
            let file_name = entry.file_name();
            let name_str = file_name.to_string_lossy().replace('\\', "/");
            if is_ignored_dir(&name_str) {
                continue;
            }
            let full_path = entry.path();
            if std::fs::symlink_metadata(&full_path)
                .map(|metadata| metadata.file_type().is_symlink())
                .unwrap_or(false)
            {
                continue;
            }
            let rel_from_repo = full_path
                .strip_prefix(repo_root)
                .map_err(|_| GateError::PolicyDenied("ruta fuera del repositorio".to_string()))?;
            let rel_str = normalize_rel_path(&rel_from_repo.to_string_lossy());
            if self.forbidden.is_match(&rel_str) {
                continue;
            }
            if full_path.is_dir() {
                self.search_dir(repo_root, &full_path, query, max_hits, hits)?;
            } else if full_path.is_file() {
                self.search_file(&full_path, &rel_str, query, max_hits, hits)?;
            }
        }
        Ok(())
    }

    fn search_file(
        &self,
        full_path: &Path,
        rel_str: &str,
        query: &str,
        max_hits: usize,
        hits: &mut Vec<(String, u64, String)>,
    ) -> Result<(), GateError> {
        if query.is_empty() {
            return Ok(());
        }
        let cap = max_hits.min(100);
        if hits.len() >= cap {
            return Ok(());
        }
        let content = std::fs::read(full_path).map_err(|error| {
            GateError::PolicyDenied(format!("no se puede leer archivo: {error}"))
        })?;
        if content.contains(&0) {
            return Ok(());
        }
        let offsets = nex0_kernels::find_substring_all(&content, query.as_bytes(), cap - hits.len());
        if offsets.is_empty() {
            return Ok(());
        }
        let mut last_line: Option<usize> = None;
        for offset in offsets {
            let (line_no, _) = nex0_kernels::byte_offset_to_line_col(&content, offset);
            if last_line == Some(line_no) {
                continue;
            }
            last_line = Some(line_no);
            let line_start = content[..offset]
                .iter()
                .rposition(|&b| b == b'\n')
                .map_or(0, |p| p + 1);
            let line_end = content[offset..]
                .iter()
                .position(|&b| b == b'\n')
                .map_or(content.len(), |p| offset + p);
            let line_bytes = &content[line_start..line_end];
            let line_text =
                String::from_utf8_lossy(line_bytes.strip_suffix(b"\r").unwrap_or(line_bytes))
                    .into_owned();
            hits.push((rel_str.to_string(), line_no as u64, line_text));
        }
        Ok(())
    }

    /// Calcula si el estado local esta sincronizado con el remoto.
    pub fn compute_in_sync(
        local_sha: &str,
        remote_sha: &str,
        ahead: u64,
        behind: u64,
        dirty_files: &[String],
    ) -> bool {
        local_sha == remote_sha && ahead == 0 && behind == 0 && dirty_files.is_empty()
    }
}

fn is_ignored_dir(name: &str) -> bool {
    matches!(name, ".git" | "node_modules" | "target" | "dist" | ".astro")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn write_policy(dir: &std::path::Path, content: &str) -> std::path::PathBuf {
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let subdir = dir.join(format!("nemo-policy-{n}"));
        require_ok(std::fs::create_dir_all(&subdir));
        let path = subdir.join("policy.yaml");
        require_ok(std::fs::write(&path, content));
        path
    }

    fn require_ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
        match result {
            Ok(value) => value,
            Err(error) => unreachable!("operacion fallo: {error:?}"),
        }
    }

    fn sample_policy_text() -> String {
        r#"
version: 1
allowed_repos:
  - name: "owner/name"
    auto_merge: true
    human_gate_paths:
      - "db/**"
      - "**/*rls*"
    mutually_exclusive_domains:
      - ["db/", "apps/web-publica/"]
  - name: "owner/platform"
    auto_merge: false
  - name: "owner/legacy"
    status: "ARCHIVED"
    read_only: true
    auto_merge: false
  - name: "owner/rd"
    status: "R&D_ISOLATED"
    read_only: true
    auto_merge: false
auto_merge_limits:
  max_lines: 250
  max_files: 8
  allowed_branch_prefixes:
    - "nemo/"
forbidden_paths:
  - ".env"
  - ".github/workflows/**"
  - "**/*.pem"
  - ".git/hooks/**"
  - ".git/config"
"#
        .to_string()
    }

    #[test]
    fn rejects_unknown_yaml_fields() {
        let bad = r#"
version: 1
allowed_repos:
  - name: "owner/name"
auto_merge_limits:
  max_lines: 10
  max_files: 2
  allowed_branch_prefixes: []
forbidden_paths: []
human_gate_paths:
  - "db/**"
"#;
        assert!(Policy::load_from_text(bad).is_err());
    }

    #[test]
    fn isolates_human_gate_and_domains_per_repo() {
        let policy = require_ok(Policy::load_from_text(&sample_policy_text()));
        let prod = require_ok(RepoSlug::new("owner/name"));
        let plat = require_ok(RepoSlug::new("owner/platform"));
        let paths = vec![
            "./db/schema.sql".to_string(),
            "apps/web-publica/page.tsx".to_string(),
        ];
        assert!(policy.human_gate_required(&prod, &paths));
        assert!(!policy.human_gate_required(&plat, &paths));
        assert!(policy.check_domains(&prod, &paths).is_err());
        assert!(policy.check_domains(&plat, &paths).is_ok());
    }

    #[test]
    fn enforces_read_only_and_sealed_repos() {
        let policy = require_ok(Policy::load_from_text(&sample_policy_text()));
        let active = require_ok(RepoSlug::new("owner/name"));
        let legacy = require_ok(RepoSlug::new("owner/legacy"));
        let rd = require_ok(RepoSlug::new("owner/rd"));
        assert!(policy.check_writable(&active).is_ok());
        assert!(policy.check_writable(&legacy).is_err());
        assert!(policy.check_writable(&rd).is_err());
        assert!(!policy.auto_merge_enabled(&legacy));
        assert!(policy.is_read_only(&rd));
    }

    #[test]
    fn rejects_local_path_outside_workspace_or_overlapping() {
        let outside = r#"
version: 1
workspace_root: "/tmp/ws"
allowed_repos:
  - name: "owner/a"
    local_path: "/var/other"
auto_merge_limits:
  max_lines: 10
  max_files: 2
  allowed_branch_prefixes: []
forbidden_paths: []
"#;
        assert!(Policy::load_from_text(outside).is_err());

        let overlap = r#"
version: 1
workspace_root: "/tmp/ws"
allowed_repos:
  - name: "owner/a"
    local_path: "/tmp/ws/repo"
  - name: "owner/b"
    local_path: "/tmp/ws/repo/sub"
auto_merge_limits:
  max_lines: 10
  max_files: 2
  allowed_branch_prefixes: []
forbidden_paths: []
"#;
        assert!(Policy::load_from_text(overlap).is_err());
    }

    #[test]
    fn blocks_forbidden_git_hooks_and_config() {
        let policy = require_ok(Policy::load_from_text(&sample_policy_text()));
        assert!(policy
            .check_forbidden(&[".git/hooks/pre-commit".to_string()])
            .is_err());
        assert!(policy
            .check_forbidden(&[".git/config".to_string()])
            .is_err());
    }

    #[test]
    fn validates_allowed_repos_and_limits() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let path = write_policy(&tmp, &sample_policy_text());
        let policy = require_ok(Policy::load(&path));
        assert!(policy
            .validate_repo(&require_ok(RepoSlug::new("owner/name")))
            .is_ok());
        assert!(policy
            .validate_repo(&require_ok(RepoSlug::new("other/repo")))
            .is_err());
        assert!(policy.check_limits(100, 3).is_ok());
        assert!(policy.check_limits(1000, 3).is_err());
        let keys: BTreeSet<String> = policy.allowed_repos.keys().cloned().collect();
        assert!(keys.contains("owner/name"));
    }

    #[test]
    fn resolve_safe_path_blocks_parent_dir_escape() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let repo_root = tmp.join(format!("nemo-safe-test-{}", std::process::id()));
        require_ok(std::fs::create_dir_all(&repo_root));
        let policy = require_ok(Policy::load_from_text(&sample_policy_text()));
        let err = match policy.resolve_safe_path(&repo_root, "../../etc/passwd") {
            Err(error) => error,
            Ok(_) => unreachable!("esperaba E_POLICY_DENIED por escape con .."),
        };
        assert_eq!(err.code(), "E_POLICY_DENIED");
    }

    #[test]
    fn allowed_env_carga_valida_y_copia_en_repo_policy() {
        let text = r#"
version: 1
allowed_repos:
  - name: "owner/name"
    allowed_env:
      - "CLOUDFLARE_API_TOKEN"
      - "CLOUDFLARE_ACCOUNT_ID"
auto_merge_limits:
  max_lines: 10
  max_files: 2
  allowed_branch_prefixes: []
forbidden_paths: []
"#;
        let policy = require_ok(Policy::load_from_text(text));
        let slug = require_ok(RepoSlug::new("owner/name"));
        assert_eq!(
            policy
                .allowed_repos
                .get(slug.as_str())
                .map(|rp| rp.allowed_env.clone()),
            Some(vec![
                "CLOUDFLARE_API_TOKEN".to_string(),
                "CLOUDFLARE_ACCOUNT_ID".to_string()
            ])
        );
    }

    #[test]
    fn allowed_env_rechaza_prohibidas_con_e_policy_denied() {
        for bad in ["GITHUB_TOKEN", "NEMO_GATE_TOKEN", "AWS_SECRET"] {
            let text = format!(
                r#"
version: 1
allowed_repos:
  - name: "owner/name"
    allowed_env:
      - "{bad}"
auto_merge_limits:
  max_lines: 10
  max_files: 2
  allowed_branch_prefixes: []
forbidden_paths: []
"#
            );
            let res = Policy::load_from_text(&text);
        assert!(res.is_err());
            if let Err(err) = res { assert_eq!(err.code(), "E_POLICY_DENIED"); }
        }
    }

    #[test]
    fn rechaza_colision_de_casing_en_slugs_y_resuelve_case_insensitive() {
        let dup = r#"
version: 1
allowed_repos:
  - name: "4ndres30/Web-IA-studio"
    auto_merge: false
  - name: "4ndres30/Web-IA-Studio"
    auto_merge: false
auto_merge_limits:
  max_lines: 10
  max_files: 2
  allowed_branch_prefixes: []
forbidden_paths: []
"#;
        let err = Policy::load_from_text(dup);
        assert!(err.is_err());
        if let Err(e) = err {
            assert_eq!(e.code(), "E_POLICY_DENIED");
        }

        let clean = r#"
version: 1
allowed_repos:
  - name: "4ndres30/Web-IA-Studio"
    auto_merge: false
auto_merge_limits:
  max_lines: 10
  max_files: 2
  allowed_branch_prefixes: []
forbidden_paths: []
"#;
        let policy = require_ok(Policy::load_from_text(clean));
        let lower = require_ok(RepoSlug::new("4ndres30/web-ia-studio"));
        assert!(policy.validate_repo(&lower).is_ok());
    }

    #[test]
    fn normalize_and_check_rel_path_blocks_dot_slash_backslash_git_and_policy() {
        let policy = require_ok(Policy::load_from_text(&sample_policy_text()));
        for forbidden in [
            "./.env",
            ".\\.env",
            "sub/./.env",
            "./.git/config",
            ".git",
            "../.env",
            "/etc/passwd",
            "",
            ".",
        ] {
            let err = policy.normalize_and_check_rel_path(forbidden);
            assert!(err.is_err(), "esperaba rechazo para '{forbidden}'");
            if let Err(e) = err {
                assert_eq!(e.code(), "E_POLICY_DENIED", "ruta '{forbidden}'");
            }
        }
        for pol in ["policy.yaml", "./policy.yaml", "sub/./policy.yaml", ".\\policy.yaml"] {
            let err = policy.normalize_and_check_rel_path(pol);
            assert!(err.is_err(), "esperaba E_POLICY_DIRECT_WRITE_FORBIDDEN para '{pol}'");
            if let Err(e) = err {
                assert_eq!(e.code(), "E_POLICY_DIRECT_WRITE_FORBIDDEN");
            }
        }
        assert_eq!(
            require_ok(policy.normalize_and_check_rel_path("./src/./lib.rs")),
            "src/lib.rs"
        );
    }

    #[test]
    fn allowed_env_resolves_case_insensitive_slug() {
        let text = r#"
version: 1
allowed_repos:
  - name: "4ndres30/Web-IA-Studio"
    allowed_env:
      - "CLOUDFLARE_API_TOKEN"
auto_merge_limits:
  max_lines: 10
  max_files: 2
  allowed_branch_prefixes: []
forbidden_paths: []
"#;
        let policy = require_ok(Policy::load_from_text(text));
        let slug = require_ok(RepoSlug::new("4ndres30/web-ia-studio"));
        assert_eq!(
            policy.allowed_env(&slug),
            vec!["CLOUDFLARE_API_TOKEN".to_string()]
        );
    }
}
