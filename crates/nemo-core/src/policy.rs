#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::error::GateError;
use crate::types::RepoSlug;
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Entrada de repositorio permitido en el fichero de politica.
#[derive(Debug, Clone, Deserialize)]
struct RepoEntry {
    pub name: String,
    #[serde(default)]
    pub auto_merge: bool,
    #[serde(default)]
    pub local_path: Option<String>,
}

/// Politica por repositorio compilada.
#[derive(Debug, Clone)]
pub struct RepoPolicy {
    pub auto_merge: bool,
    pub local_path: Option<String>,
}

/// Limites de auto-merge del fichero de politica.
#[derive(Debug, Clone, Deserialize)]
pub struct AutoMergeLimits {
    pub max_lines: u64,
    pub max_files: u64,
    pub allowed_branch_prefixes: Vec<String>,
}

/// Representacion cruda de policy.yaml antes de compilar globs.
#[derive(Debug, Clone, Deserialize)]
struct PolicyYaml {
    pub version: u64,
    #[serde(default)]
    pub workspace_root: Option<String>,
    pub allowed_repos: Vec<RepoEntry>,
    pub auto_merge_limits: AutoMergeLimits,
    pub forbidden_paths: Vec<String>,
    pub human_gate_paths: Vec<String>,
    pub mutually_exclusive_domains: Vec<Vec<String>>,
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
    pub human_gate: GlobSet,
    pub exclusive_domains: Vec<Vec<String>>,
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

        let mut forbidden_builder = GlobSetBuilder::new();
        for pattern in &raw.forbidden_paths {
            let glob = GlobBuilder::new(pattern).build().map_err(|error| {
                GateError::PolicyDenied(format!("glob prohibido invalido '{pattern}': {error}"))
            })?;
            forbidden_builder.add(glob);
        }
        let forbidden = forbidden_builder.build().map_err(|error| {
            GateError::PolicyDenied(format!("no se pudo compilar globs prohibidos: {error}"))
        })?;

        let mut human_gate_builder = GlobSetBuilder::new();
        for pattern in &raw.human_gate_paths {
            let glob = GlobBuilder::new(pattern).build().map_err(|error| {
                GateError::PolicyDenied(format!("glob human-gate invalido '{pattern}': {error}"))
            })?;
            human_gate_builder.add(glob);
        }
        let human_gate = human_gate_builder.build().map_err(|error| {
            GateError::PolicyDenied(format!("no se pudo compilar globs human-gate: {error}"))
        })?;

        let mut allowed_repos = HashMap::new();
        for entry in &raw.allowed_repos {
            let slug = RepoSlug::new(&entry.name).map_err(|error| {
                GateError::PolicyDenied(format!("repositorio permitido invalido '{}': {error}", entry.name))
            })?;
            allowed_repos.insert(
                slug.as_str().to_string(),
                RepoPolicy {
                    auto_merge: entry.auto_merge,
                    local_path: entry.local_path.clone(),
                },
            );
        }

        let workspace_root = raw.workspace_root.as_deref().map(PathBuf::from);

        Ok(Self {
            version: raw.version,
            workspace_root,
            allowed_repos,
            max_lines: raw.auto_merge_limits.max_lines,
            max_files: raw.auto_merge_limits.max_files,
            allowed_branch_prefixes: raw.auto_merge_limits.allowed_branch_prefixes,
            forbidden,
            human_gate,
            exclusive_domains: raw.mutually_exclusive_domains,
        })
    }

    /// Valida que el repositorio este en la lista de permitidos.
    pub fn validate_repo(&self, slug: &RepoSlug) -> Result<(), GateError> {
        if !self.allowed_repos.contains_key(slug.as_str()) {
            return Err(GateError::PolicyDenied(format!(
                "repositorio no permitido: {}",
                slug.as_str()
            )));
        }
        Ok(())
    }

    /// Devuelve true si `slug` permite auto-merge.
    pub fn auto_merge_enabled(&self, slug: &RepoSlug) -> bool {
        self.allowed_repos
            .get(slug.as_str())
            .map(|p| p.auto_merge)
            .unwrap_or(false)
    }

    /// Devuelve la ruta local configurada para `slug`, si existe.
    pub fn local_path(&self, slug: &RepoSlug) -> Option<&str> {
        self.allowed_repos
            .get(slug.as_str())
            .and_then(|p| p.local_path.as_deref())
    }

    /// Resuelve una ruta relativa dentro de un repositorio de forma segura.
    ///
    /// 1. Rechaza componentes `..` en `rel_path` (`E_POLICY_DENIED`).
    /// 2. Canonicaliza `repo_root.join(rel_path)`.
    /// 3. Rechaza si el resultado queda fuera de `repo_root` (`E_POLICY_DENIED`).
    /// 4. Bloquea si el path relativo coincide con `forbidden_paths` (`E_POLICY_DENIED`).
    pub fn resolve_safe_path(
        &self,
        repo_root: &Path,
        rel_path: &str,
    ) -> Result<std::path::PathBuf, GateError> {
        // Rechazar componentes ParentDir ("..") explicitos antes de canonicalizar.
        for component in std::path::Path::new(rel_path).components() {
            if let std::path::Component::ParentDir = component {
                return Err(GateError::PolicyDenied(format!(
                    "ruta insegura (escape con ..): {rel_path}"
                )));
            }
        }

        let repo_canonical = repo_root.canonicalize().map_err(|error| {
            GateError::PolicyDenied(format!(
                "no se pudo canonicalizar repo_root: {error}"
            ))
        })?;

        let joined = repo_root.join(rel_path);
        let canonical = joined.canonicalize().map_err(|error| {
            GateError::PolicyDenied(format!(
                "no se pudo canonicalizar '{rel_path}': {error}"
            ))
        })?;

        if !canonical.starts_with(&repo_canonical) {
            return Err(GateError::PolicyDenied(format!(
                "ruta fuera del repositorio: {rel_path}"
            )));
        }

        let rel_from_repo = canonical
            .strip_prefix(&repo_canonical)
            .map_err(|_| {
                GateError::PolicyDenied(format!("ruta fuera del repositorio: {rel_path}"))
            })?;

        let rel_str = rel_from_repo.to_string_lossy().replace('\\', "/");
        if self.forbidden.is_match(&rel_str) {
            return Err(GateError::PolicyDenied(format!(
                "ruta prohibida: {rel_str}"
            )));
        }

        Ok(canonical)
    }

    /// Devuelve las rutas que coinciden con forbidden_paths.
    pub fn forbidden_hits<'a>(&'a self, paths: impl Iterator<Item = &'a str>) -> Vec<String> {
        paths
            .filter(|path| self.forbidden.is_match(path))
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

    /// Devuelve true si algun camino requiere revisión humana obligatoria.
    pub fn human_gate_required(&self, paths: &[String]) -> bool {
        paths
            .iter()
            .map(String::as_str)
            .any(|path| self.human_gate.is_match(path))
    }

    /// Bloquea si los caminos mezclan dominios mutuamente excluyentes.
    pub fn check_domains(&self, paths: &[String]) -> Result<(), GateError> {
        for group in &self.exclusive_domains {
            let mut touched: Vec<&str> = Vec::new();
            for domain in group {
                if paths.iter().any(|path| path.starts_with(domain.as_str())) {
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
            violations.push(format!(
                "lineas {total_lines} > maximo {}",
                self.max_lines
            ));
        }
        if total_files > self.max_files {
            violations.push(format!(
                "ficheros {total_files} > maximo {}",
                self.max_files
            ));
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
    ///
    /// Ignora directorios `.git`, `node_modules`, `target`, `dist`, `.astro`
    /// y cualquier ruta que coincida con `forbidden_paths`.
    /// Descarta archivos binarios (que contengan bytes nulos).
    ///
    /// Devuelve hits como `(ruta_relativa, numero_linea, texto_linea)`.
    pub fn search_files(
        &self,
        repo_root: &Path,
        query: &str,
        max_hits: usize,
    ) -> Result<Vec<(String, u64, String)>, GateError> {
        let _canonical_root = repo_root.canonicalize().map_err(|error| {
            GateError::PolicyDenied(format!(
                "no se pudo canonicalizar repo_root: {error}"
            ))
        })?;
        let mut hits: Vec<(String, u64, String)> = Vec::new();
        self.search_dir(repo_root, repo_root, query, max_hits, &mut hits)?;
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
                // Saltar enlaces simbólicos antes de entrar a directorios o leer archivos.
                continue;
            }
            let rel_from_repo = full_path
                .strip_prefix(repo_root)
                .map_err(|_| GateError::PolicyDenied("ruta fuera del repositorio".to_string()))?;
            let rel_str = rel_from_repo.to_string_lossy().replace('\\', "/");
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
            // archivo binario: saltar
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
                // Un solo hit por linea, igual que antes.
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

/// Directorios ignorados al buscar o listar archivos.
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
auto_merge_limits:
  max_lines: 250
  max_files: 8
  allowed_branch_prefixes:
    - "nemo/"
forbidden_paths:
  - ".github/workflows/**"
  - "**/*.pem"
human_gate_paths:
  - "db/**"
  - "**/*rls*"
mutually_exclusive_domains:
  - ["db/", "apps/web-publica/"]
"#
        .to_string()
    }

    #[test]
    fn blocks_forbidden_github_workflows() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let path = write_policy(&tmp, &sample_policy_text());
        let policy = require_ok(Policy::load(&path));
        let paths = vec!["src/lib.rs".to_string(), ".github/workflows/ci.yml".to_string()];
        let err = match policy.check_forbidden(&paths) {
            Err(error) => error,
            Ok(()) => unreachable!("esperaba E_POLICY_DENIED"),
        };
        assert_eq!(err.code(), "E_POLICY_DENIED");
        assert!(err.to_string().contains(".github/workflows/ci.yml"));
    }

    #[test]
    fn allows_non_forbidden_paths() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let path = write_policy(&tmp, &sample_policy_text());
        let policy = require_ok(Policy::load(&path));
        let paths = vec!["src/lib.rs".to_string(), "README.md".to_string()];
        assert!(policy.check_forbidden(&paths).is_ok());
    }

    #[test]
    fn blocks_domain_mix_db_and_web_publica() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let path = write_policy(&tmp, &sample_policy_text());
        let policy = require_ok(Policy::load(&path));
        let paths = vec![
            "db/schema.sql".to_string(),
            "apps/web-publica/page.tsx".to_string(),
        ];
        let err = match policy.check_domains(&paths) {
            Err(error) => error,
            Ok(()) => unreachable!("esperaba E_DOMAIN_MIX"),
        };
        assert_eq!(err.code(), "E_DOMAIN_MIX");
    }

    #[test]
    fn allows_single_domain() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let path = write_policy(&tmp, &sample_policy_text());
        let policy = require_ok(Policy::load(&path));
        let paths = vec!["db/migrations/001.sql".to_string(), "db/schema.sql".to_string()];
        assert!(policy.check_domains(&paths).is_ok());
    }

    #[test]
    fn human_gate_activates_on_rls_files() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let path = write_policy(&tmp, &sample_policy_text());
        let policy = require_ok(Policy::load(&path));
        let paths = vec!["db/policies/row_rls.sql".to_string()];
        assert!(policy.human_gate_required(&paths));
        let paths2 = vec!["src/lib.rs".to_string()];
        assert!(!policy.human_gate_required(&paths2));
    }

    #[test]
    fn validates_allowed_repos() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let path = write_policy(&tmp, &sample_policy_text());
        let policy = require_ok(Policy::load(&path));
        assert!(policy.validate_repo(&require_ok(RepoSlug::new("owner/name"))).is_ok());
        let err = match policy.validate_repo(&require_ok(RepoSlug::new("other/repo"))) {
            Err(error) => error,
            Ok(()) => unreachable!("esperaba E_POLICY_DENIED"),
        };
        assert_eq!(err.code(), "E_POLICY_DENIED");
    }

    #[test]
    fn enforces_line_and_file_limits() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let path = write_policy(&tmp, &sample_policy_text());
        let policy = require_ok(Policy::load(&path));
        assert!(policy.check_limits(100, 3).is_ok());
        let err = match policy.check_limits(1000, 3) {
            Err(error) => error,
            Ok(()) => unreachable!("esperaba E_POLICY_DENIED"),
        };
        assert_eq!(err.code(), "E_POLICY_DENIED");
    }

    #[test]
    fn policy_round_trip_keeps_entry_set() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let path = write_policy(&tmp, &sample_policy_text());
        let policy = require_ok(Policy::load(&path));
        let keys: BTreeSet<String> = policy
            .allowed_repos
            .keys()
            .cloned()
            .collect();
        assert_eq!(keys, BTreeSet::from_iter(["owner/name".to_string()]));
    }

    #[test]
    fn resolve_safe_path_blocks_parent_dir_escape() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let repo_root = tmp.join(format!("nemo-safe-test-{}", std::process::id()));
        require_ok(std::fs::create_dir_all(&repo_root));

        let policy_text = r#"
version: 1
allowed_repos:
  - name: "owner/name"
    auto_merge: true
auto_merge_limits:
  max_lines: 250
  max_files: 8
  allowed_branch_prefixes:
    - "nemo/"
forbidden_paths:
  - ".env"
  - "**/*.pem"
human_gate_paths:
  - "db/**"
mutually_exclusive_domains:
  - ["db/", "apps/web-publica/"]
"#;
        let path = write_policy(&tmp, policy_text);
        let policy = require_ok(Policy::load(&path));

        let err = match policy.resolve_safe_path(&repo_root, "../../etc/passwd") {
            Err(error) => error,
            Ok(_) => unreachable!("esperaba E_POLICY_DENIED por escape con .."),
        };
        assert_eq!(err.code(), "E_POLICY_DENIED");

        require_ok(std::fs::remove_dir_all(&repo_root));
    }

    #[test]
    fn resolve_safe_path_blocks_env_file() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let repo_root = tmp.join(format!("nemo-safe-env-{}", std::process::id()));
        require_ok(std::fs::create_dir_all(&repo_root));
        let env_file = repo_root.join(".env");
        require_ok(std::fs::write(&env_file, "SECRET=1\n"));

        let policy_text = r#"
version: 1
allowed_repos:
  - name: "owner/name"
    auto_merge: true
auto_merge_limits:
  max_lines: 250
  max_files: 8
  allowed_branch_prefixes:
    - "nemo/"
forbidden_paths:
  - ".env"
  - "**/*.pem"
human_gate_paths:
  - "db/**"
mutually_exclusive_domains:
  - ["db/", "apps/web-publica/"]
"#;
        let path = write_policy(&tmp, policy_text);
        let policy = require_ok(Policy::load(&path));

        let err = match policy.resolve_safe_path(&repo_root, ".env") {
            Err(error) => error,
            Ok(_) => unreachable!("esperaba E_POLICY_DENIED por .env prohibido"),
        };
        assert_eq!(err.code(), "E_POLICY_DENIED");

        require_ok(std::fs::remove_dir_all(&repo_root));
    }

    #[test]
    fn resolve_safe_path_accepts_safe_relative_path() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let repo_root = tmp.join(format!("nemo-safe-ok-{}", std::process::id()));
        require_ok(std::fs::create_dir_all(&repo_root));
        let src_file = repo_root.join("src");
        require_ok(std::fs::create_dir_all(&src_file));
        let lib_file = src_file.join("lib.rs");
        require_ok(std::fs::write(&lib_file, "fn main() {}\n"));

        let policy_text = r#"
version: 1
allowed_repos:
  - name: "owner/name"
    auto_merge: true
auto_merge_limits:
  max_lines: 250
  max_files: 8
  allowed_branch_prefixes:
    - "nemo/"
forbidden_paths:
  - ".env"
  - "**/*.pem"
human_gate_paths:
  - "db/**"
mutually_exclusive_domains:
  - ["db/", "apps/web-publica/"]
"#;
        let path = write_policy(&tmp, policy_text);
        let policy = require_ok(Policy::load(&path));

        let result = policy.resolve_safe_path(&repo_root, "src/lib.rs");
        assert!(result.is_ok());
        let canonical = require_ok(result);
        assert!(canonical.starts_with(&repo_root));

        require_ok(std::fs::remove_dir_all(&repo_root));
    }

    #[test]
    fn repo_search_ignores_env_file() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let repo_root = tmp.join(format!("nemo-search-env-{}", std::process::id()));
        require_ok(std::fs::create_dir_all(&repo_root));
        require_ok(std::fs::write(repo_root.join("hello.txt"), "hola mundo\n"));
        require_ok(std::fs::write(repo_root.join(".env"), "SECRET=clave\n"));

        let policy_text = r#"
version: 1
allowed_repos:
  - name: "owner/name"
    auto_merge: true
auto_merge_limits:
  max_lines: 250
  max_files: 8
  allowed_branch_prefixes:
    - "nemo/"
forbidden_paths:
  - ".env"
  - "**/*.pem"
human_gate_paths:
  - "db/**"
mutually_exclusive_domains:
  - ["db/", "apps/web-publica/"]
"#;
        let path = write_policy(&tmp, policy_text);
        let policy = require_ok(Policy::load(&path));

        let hits = require_ok(policy.search_files(&repo_root, "SECRET", 50));
        assert!(
            hits.is_empty(),
            "SECRET no deberia encontrarse en .env porque esta prohibido: {hits:?}"
        );

        let hits = require_ok(policy.search_files(&repo_root, "hola", 50));
        assert!(!hits.is_empty(), "deberia encontrar 'hola' en hello.txt");

        require_ok(std::fs::remove_dir_all(&repo_root));
    }

    #[test]
    fn repo_search_respects_max_hits() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let repo_root = tmp.join(format!("nemo-search-max-{}", std::process::id()));
        require_ok(std::fs::create_dir_all(&repo_root));
        for i in 0..10usize {
            require_ok(std::fs::write(
                repo_root.join(format!("file-{i}.txt")),
                "TOKEN contenido\n",
            ));
        }
        let policy_text = r#"
version: 1
allowed_repos:
  - name: "owner/name"
    auto_merge: true
auto_merge_limits:
  max_lines: 250
  max_files: 8
  allowed_branch_prefixes:
    - "nemo/"
forbidden_paths: []
human_gate_paths: []
mutually_exclusive_domains: []
"#;
        let path = write_policy(&tmp, policy_text);
        let policy = require_ok(Policy::load(&path));

        let hits = require_ok(policy.search_files(&repo_root, "TOKEN", 5));
        assert_eq!(
            hits.len(),
            5,
            "nunca debe devolver mas de max_hits hits: {hits:?}"
        );

        require_ok(std::fs::remove_dir_all(&repo_root));
    }

    #[test]
    fn repo_search_avx2_deduplica_linea() {
        let tmp = require_ok(std::env::temp_dir().canonicalize());
        let repo_root = tmp.join(format!("nemo-search-avx2-{}", std::process::id()));
        require_ok(std::fs::create_dir_all(&repo_root));
        // Dos coincidencias de "TOKEN" en la misma linea: debe dar 1 solo hit.
        require_ok(std::fs::write(
            repo_root.join("dup.txt"),
            "inicio TOKEN medio TOKEN final\notra linea TOKEN\n",
        ));

        let policy_text = r#"
version: 1
allowed_repos:
  - name: "owner/name"
    auto_merge: true
auto_merge_limits:
  max_lines: 250
  max_files: 8
  allowed_branch_prefixes:
    - "nemo/"
forbidden_paths: []
human_gate_paths: []
mutually_exclusive_domains: []
"#;
        let path = write_policy(&tmp, policy_text);
        let policy = require_ok(Policy::load(&path));

        let hits = require_ok(policy.search_files(&repo_root, "TOKEN", 50));
        assert_eq!(
            hits.len(),
            2,
            "debe haber 1 hit por linea aunque haya 2 coincidencias en la primera linea: {hits:?}"
        );
        assert_eq!(
            hits[0],
            (
                "dup.txt".to_string(),
                1,
                "inicio TOKEN medio TOKEN final".to_string()
            )
        );
        assert_eq!(
            hits[1],
            (
                "dup.txt".to_string(),
                2,
                "otra linea TOKEN".to_string()
            )
        );

        require_ok(std::fs::remove_dir_all(&repo_root));
    }

    #[test]
    fn compute_in_sync_logic() {
        // sincronizado: mismos SHA, sin ahead/behind, sin dirty
        assert!(Policy::compute_in_sync(
            "abc123",
            "abc123",
            0,
            0,
            &[]
        ));
        // no sincronizado: SHA diferente
        assert!(!Policy::compute_in_sync(
            "abc123",
            "def456",
            0,
            0,
            &[]
        ));
        // no sincronizado: ahead > 0
        assert!(!Policy::compute_in_sync(
            "abc123",
            "abc123",
            1,
            0,
            &[]
        ));
        // no sincronizado: behind > 0
        assert!(!Policy::compute_in_sync(
            "abc123",
            "abc123",
            0,
            1,
            &[]
        ));
        // no sincronizado: archivos sucios
        assert!(!Policy::compute_in_sync(
            "abc123",
            "abc123",
            0,
            0,
            &["src/main.rs".to_string()]
        ));
    }
}
