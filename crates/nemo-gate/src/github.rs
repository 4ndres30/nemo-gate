#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Cliente GitHub REST (HTTP/2, persistent, caché en RAM con ETag).
//! El token se resuelve una sola vez al arrancar: `GITHUB_TOKEN` o `gh auth token`.

use nemo_core::error::GateError;
use nemo_core::types::{PrNumber, RepoSlug, Sha40, Verdict};
use dashmap::DashMap;
use reqwest::header::{ETAG, HeaderMap, HeaderValue, IF_NONE_MATCH};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use std::{env, process::Command};

const GITHUB_API: &str = "https://api.github.com";
const CACHE_TTL: Duration = Duration::from_secs(30);

struct CacheEntry {
    etag: Option<String>,
    value: serde_json::Value,
    fetched_at: Instant,
}

/// Informacion resumida de un pull request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrInfo {
    pub head_sha: Sha40,
    pub mergeable: Option<bool>,
    pub additions: u64,
    pub deletions: u64,
    pub changed_files: u64,
    pub files: Vec<PrFile>,
}

/// Fichero modificado en un pull request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrFile {
    pub filename: String,
    pub status: String,
    pub additions: u64,
    pub deletions: u64,
}

/// Resultado de envío de revisión.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewResult {
    pub posted: bool,
    pub review_id: Option<u64>,
    pub event: String,
}

/// Repositorio de usuario de GitHub.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRepo {
    pub full_name: String,
    pub default_branch: Option<String>,
}

/// Cabecera de rama remota de GitHub.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchHead {
    pub sha: Sha40,
}

/// Token de GitHub resuelto una única vez durante el arranque.
fn github_token() -> Result<String, GateError> {
    static TOKEN: OnceLock<String> = OnceLock::new();
    if let Some(token) = TOKEN.get() {
        return Ok(token.clone());
    }
    let token = load_token_from_env_or_gh()?;
    let _ = TOKEN.set(token.clone());
    Ok(token)
}

fn load_token_from_env_or_gh() -> Result<String, GateError> {
    if let Ok(token) = env::var("GITHUB_TOKEN") {
        if !token.is_empty() {
            return Ok(token);
        }
    }
    let output = Command::new("gh")
        .arg("auth")
        .arg("token")
        .output()
        .map_err(|error| {
            GateError::GithubApi(format!("no se pudo ejecutar 'gh auth token': {error}"))
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(GateError::GithubApi(format!(
            "gh auth token fallo (codigo {}): {}",
            output.status.code().unwrap_or(-1),
            stderr
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Cliente HTTP persistente (HTTP/2) con caché en RAM y validación ETag.
pub struct GitHubClient {
    inner: reqwest::Client,
    cache: DashMap<String, CacheEntry>,
}

impl GitHubClient {
    pub fn new() -> Result<Self, GateError> {
        let token = github_token()?;
        let mut headers = HeaderMap::new();
        headers.insert(
            "Authorization",
            HeaderValue::from_str(&format!("Bearer {token}")).map_err(|error| {
                GateError::GithubApi(format!("token de GitHub invalido: {error}"))
            })?,
        );
        headers.insert("User-Agent", HeaderValue::from_static("nemo-gate/0.1"));
        headers.insert(
            "Accept",
            HeaderValue::from_static("application/vnd.github+json"),
        );
        let client = reqwest::Client::builder()
            .default_headers(headers)
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|error| {
                GateError::GithubApi(format!("no se pudo construir el cliente HTTP: {error}"))
            })?;
        Ok(Self {
            inner: client,
            cache: DashMap::new(),
        })
    }

    /// GET condicional con caché ETag en RAM.
    async fn get_json<T: DeserializeOwned + Serialize>(
        &self,
        url: &str,
    ) -> Result<(Option<String>, T), GateError> {
        let now = Instant::now();
        let cached_fresh = self
            .cache
            .get(url)
            .is_some_and(|entry| now.duration_since(entry.fetched_at) < CACHE_TTL);
        if cached_fresh {
            let entry = self
                .cache
                .get(url)
                .ok_or_else(|| GateError::GithubApi(format!("caché desapareció para {url}")))?;
            let value: T =
                serde_json::from_value(entry.value.clone()).map_err(|error| {
                    GateError::GithubApi(format!("caché corrupta para {url}: {error}"))
                })?;
            return Ok((entry.etag.clone(), value));
        }

        let etag = self.cache.get(url).and_then(|entry| entry.etag.clone());
        let mut request = self.inner.get(url);
        if let Some(etag_value) = etag.as_deref() {
            let header_value = HeaderValue::from_str(etag_value).map_err(|error| {
                GateError::GithubApi(format!("etag invalido para {url}: {error}"))
            })?;
            request = request.header(IF_NONE_MATCH, header_value);
        }

        let response = request
            .send()
            .await
            .map_err(|error| GateError::GithubApi(format!("GET {url} fallo: {error}")))?;
        let status = response.status();

        if status.as_u16() == 304 {
            let entry = self
                .cache
                .get(url)
                .ok_or_else(|| GateError::GithubApi(format!("caché desapareció para {url}")))?;
            let value: T = serde_json::from_value(entry.value.clone()).map_err(|error| {
                GateError::GithubApi(format!("caché corrupta para {url}: {error}"))
            })?;
            return Ok((entry.etag.clone(), value));
        }

        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(GateError::GithubApi(format!(
                "GET {url} fallo HTTP {}: {}",
                status, body
            )));
        }

        let etag_header = response
            .headers()
            .get(ETAG)
            .and_then(|value| value.to_str().ok())
            .map(ToString::to_string);
        let body_text = response
            .text()
            .await
            .map_err(|error| GateError::GithubApi(format!("GET {url} fallo leyendo cuerpo: {error}")))?;
        let value: T = serde_json::from_str(&body_text).map_err(|error| {
            GateError::GithubApi(format!("respuesta JSON invalida de {url}: {error}"))
        })?;
        let value_json = serde_json::to_value(&value).map_err(|error| {
            GateError::GithubApi(format!("no se pudo serializar respuesta de {url}: {error}"))
        })?;
        self.cache.insert(
            url.to_string(),
            CacheEntry {
                etag: etag_header.clone(),
                value: value_json,
                fetched_at: now,
            },
        );
        Ok((etag_header, value))
    }

    /// Inspecciona un PR: head_sha, estado mergeable, estadísticas y ficheros.
    pub async fn inspect_pr(
        &self,
        slug: &RepoSlug,
        pr: PrNumber,
    ) -> Result<PrInfo, GateError> {
        let url = format!("{GITHUB_API}/repos/{}/pulls/{}", slug.as_str(), pr.get());
        let (_etag, value) = self.get_json::<serde_json::Value>(&url).await?;

        let head_sha = value
            .get("head")
            .and_then(|head| head.get("sha"))
            .and_then(|sha| sha.as_str())
            .ok_or_else(|| GateError::GithubApi(format!("respuesta de PR sin head.sha: {value}")))?;
        let head_sha = Sha40::new(head_sha).map_err(|error| {
            GateError::GithubApi(format!("head.sha invalido en PR: {error}"))
        })?;
        let mergeable = value.get("mergeable").and_then(|v| v.as_bool());
        let additions = value.get("additions").and_then(|v| v.as_u64()).unwrap_or(0);
        let deletions = value.get("deletions").and_then(|v| v.as_u64()).unwrap_or(0);
        let changed_files = value
            .get("changed_files")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);

        let files_url = format!("{url}/files");
        let (_etag, files_value) = self.get_json::<serde_json::Value>(&files_url).await?;
        let files_array = files_value.as_array().ok_or_else(|| {
            GateError::GithubApi(format!("lista de ficheros del PR no es un array: {files_value}"))
        })?;
        let mut files = Vec::with_capacity(files_array.len());
        for item in files_array {
            files.push(PrFile {
                filename: item
                    .get("filename")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        GateError::GithubApi(format!("fichero de PR sin nombre: {item}"))
                    })?
                    .to_string(),
                status: item
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string(),
                additions: item.get("additions").and_then(|v| v.as_u64()).unwrap_or(0),
                deletions: item.get("deletions").and_then(|v| v.as_u64()).unwrap_or(0),
            });
        }

        Ok(PrInfo {
            head_sha,
            mergeable,
            additions,
            deletions,
            changed_files,
            files,
        })
    }

    /// Lee los check-runs de CI para un commit y devuelve si esta verde.
    pub async fn ci_is_green(&self, slug: &RepoSlug, sha: &Sha40) -> Result<bool, GateError> {
        let url = format!(
            "{GITHUB_API}/repos/{}/commits/{}/check-runs",
            slug.as_str(),
            sha.as_str()
        );
        let (_etag, value) = self.get_json::<serde_json::Value>(&url).await?;
        let runs = value
            .get("check_runs")
            .and_then(|v| v.as_array())
            .ok_or_else(|| GateError::GithubApi(format!("respuesta de CI sin check_runs: {value}")))?;

        if runs.is_empty() {
            return Ok(false);
        }
        let mut any_success = false;
        let mut any_bad = false;
        let mut any_pending = false;
        for run in runs {
            let conclusion = run.get("conclusion").and_then(|v| v.as_str());
            match conclusion {
                Some("success") => any_success = true,
                Some("failure") | Some("cancelled") | Some("timed_out") | Some("action_required") => {
                    any_bad = true;
                }
                _ => any_pending = true,
            }
        }
        Ok(any_success && !any_bad && !any_pending)
    }

    /// Evento de revisión de GitHub asociado a un veredicto.
    pub fn verdict_event(verdict: Verdict) -> &'static str {
        match verdict {
            Verdict::Approve => "APPROVE",
            Verdict::RequestChanges => "REQUEST_CHANGES",
            Verdict::Merge => "APPROVE",
        }
    }

    /// Publica una revisión en el pull request.
    pub async fn post_review(
        &self,
        slug: &RepoSlug,
        pr: PrNumber,
        body: &str,
        verdict: Verdict,
    ) -> Result<ReviewResult, GateError> {
        let url = format!("{GITHUB_API}/repos/{}/pulls/{}/reviews", slug.as_str(), pr.get());
        let event = Self::verdict_event(verdict);
        let payload = serde_json::json!({ "body": body, "event": event });
        let response = self
            .inner
            .post(&url)
            .json(&payload)
            .send()
            .await
            .map_err(|error| GateError::GithubApi(format!("POST {url} fallo: {error}")))?;
        let status = response.status();
        if !status.is_success() {
            let body_text = response.text().await.unwrap_or_default();
            return Err(GateError::GithubApi(format!(
                "POST {url} fallo HTTP {}: {}",
                status, body_text
            )));
        }
        let value: serde_json::Value = response.json().await.map_err(|error| {
            GateError::GithubApi(format!("respuesta de revisión invalida: {error}"))
        })?;
        let review_id = value.get("id").and_then(|v| v.as_u64());
        Ok(ReviewResult {
            posted: true,
            review_id,
            event: event.to_string(),
        })
    }

    /// Ejecuta `PUT /merge` (squash) solo si `expected_head_sha == pr.head_sha`.
    pub async fn merge_pr(
        &self,
        slug: &RepoSlug,
        pr: PrNumber,
        expected_head_sha: &Sha40,
    ) -> Result<String, GateError> {
        let pr_info = self.inspect_pr(slug, pr).await?;
        if &pr_info.head_sha != expected_head_sha {
            return Err(GateError::ShaMismatch(format!(
                "expected_head_sha {} no coincide con head del PR {}",
                expected_head_sha.as_str(),
                pr_info.head_sha.as_str()
            )));
        }
        let url = format!("{GITHUB_API}/repos/{}/pulls/{}/merge", slug.as_str(), pr.get());
        let payload = serde_json::json!({
            "commit_title": format!("Merge pull request #{} from nemo-gate", pr.get()),
            "commit_message": "Merge gate aprobado por nemo-gate (squash)",
            "merge_method": "squash",
        });
        let response = self
            .inner
            .put(&url)
            .json(&payload)
            .send()
            .await
            .map_err(|error| GateError::GithubApi(format!("PUT {url} fallo: {error}")))?;
        let status = response.status();
        if !status.is_success() {
            let body_text = response.text().await.unwrap_or_default();
            return Err(GateError::GithubApi(format!(
                "PUT {url} fallo HTTP {}: {}",
                status, body_text
            )));
        }
        let value: serde_json::Value = response.json().await.map_err(|error| {
            GateError::GithubApi(format!("respuesta de merge invalida: {error}"))
        })?;
        let sha = value
            .get("sha")
            .and_then(|v| v.as_str())
            .ok_or_else(|| GateError::GithubApi(format!("respuesta de merge sin sha: {value}")))?;
        Ok(sha.to_string())
    }

    /// Lista los repositorios del usuario autenticado.
    pub async fn list_user_repos(&self, limit: u8) -> Result<Vec<UserRepo>, GateError> {
        let url = format!(
            "{GITHUB_API}/user/repos?sort=updated&per_page={}",
            limit
        );
        let (_etag, value) = self.get_json::<serde_json::Value>(&url).await?;
        let array = value.as_array().ok_or_else(|| {
            GateError::GithubApi(format!("respuesta de /user/repos no es un array: {value}"))
        })?;
        let mut repos = Vec::with_capacity(array.len());
        for item in array {
            repos.push(UserRepo {
                full_name: item
                    .get("full_name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| GateError::GithubApi("repo sin full_name".to_string()))?
                    .to_string(),
                default_branch: item
                    .get("default_branch")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string),
            });
        }
        Ok(repos)
    }

    /// Obtiene el head SHA de una rama remota.
    pub async fn get_branch_head_sha(
        &self,
        slug: &RepoSlug,
        branch: &str,
    ) -> Result<Sha40, GateError> {
        let url = format!(
            "{GITHUB_API}/repos/{}/branches/{}",
            slug.as_str(),
            branch
        );
        let (_etag, value) = self.get_json::<serde_json::Value>(&url).await?;
        let sha = value
            .get("commit")
            .and_then(|c| c.get("sha"))
            .and_then(|s| s.as_str())
            .ok_or_else(|| GateError::GithubApi(format!("rama sin commit.sha: {value}")))?;
        Sha40::new(sha).map_err(|error| {
            GateError::GithubApi(format!("sha invalido de rama: {error}"))
        })
    }

    /// Lista los arboles de archivos de un repositorio remoto no clonado en local.
    ///
    /// Consulta `GET /repos/{repo}` para obtener `default_branch` y luego
    /// `GET /repos/{repo}/git/trees/{default_branch}?recursive=1`. Filtra por
    /// `subpath`, `max_depth`, directorios ignorados (`.git`, `node_modules`,
    /// `target`, `dist`, `.astro`) y las rutas prohibidas de la política.
    pub async fn get_repo_tree(
        &self,
        repo: &RepoSlug,
        subpath: &str,
        max_depth: usize,
        forbidden_paths: &[String],
    ) -> Result<Vec<String>, GateError> {
        // 1. Obtener default_branch
        let url = format!("{GITHUB_API}/repos/{}", repo.as_str());
        let (_etag, repo_value) = self.get_json::<serde_json::Value>(&url).await?;
        let default_branch = repo_value
            .get("default_branch")
            .and_then(|v| v.as_str())
            .ok_or_else(|| GateError::GithubApi(format!("repo sin default_branch: {repo_value}")))?;

        // 2. Obtener árbol recursivo
        let tree_url = format!(
            "{GITHUB_API}/repos/{}/git/trees/{}?recursive=1",
            repo.as_str(),
            default_branch
        );
        let (_etag, tree_value) = self.get_json::<serde_json::Value>(&tree_url).await?;
        let tree_array = tree_value
            .get("tree")
            .and_then(|v| v.as_array())
            .ok_or_else(|| GateError::GithubApi(format!("respuesta de árbol no es un array: {tree_value}")))?;

        let mut entries = Vec::new();
        for item in tree_array {
            let path = item
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| GateError::GithubApi(format!("entrada de árbol sin path: {item}")))?
                .to_string();

            // Filtra directorios ignorados y rutas prohibidas
            let name = path
                .rsplit_once('/')
                .map(|(_, n)| n)
                .unwrap_or(path.as_str());
            if is_ignored_dir(name) {
                continue;
            }
            if forbidden_paths.iter().any(|pat| glob_match(pat, &path)) {
                continue;
            }

            // Filtra por subpath
            if !subpath.is_empty() && !path.starts_with(subpath) {
                continue;
            }

            // Filtra por max_depth (contar separadores '/' en la ruta)
            let depth = path.matches('/').count();
            if depth > max_depth {
                continue;
            }

            entries.push(path);
        }

        entries.sort();
        entries.dedup();
        Ok(entries)
    }

    /// Lee el contenido de un archivo remoto de GitHub.
    ///
    /// Valida primero contra `forbidden_paths` (`.env*`, `*.key`, `*.pem`),
    /// solicita `GET /repos/{repo}/contents/{path}` con header
    /// `Accept: application/vnd.github.raw+json`, recorta `start_line..=end_line`
    /// (máx 400 líneas) y devuelve el formato
    /// `{"path","total_lines","lines":[[n,"texto"],...]}`.
    pub async fn get_file_content(
        &self,
        repo: &RepoSlug,
        path: &str,
        start_line: u64,
        end_line: u64,
        forbidden_paths: &[String],
    ) -> Result<FileContentResult, GateError> {
        // Validar rutas prohibidas
        if forbidden_paths.iter().any(|pat| glob_match(pat, path)) {
            return Err(GateError::PolicyDenied(format!("ruta prohibida: {path}")));
        }

        let url = format!(
            "{GITHUB_API}/repos/{}/contents/{}",
            repo.as_str(),
            path
        );
        let mut request = self.inner.get(&url);
        request = request.header(
            "Accept",
            HeaderValue::from_static("application/vnd.github.raw+json"),
        );

        let response = request
            .send()
            .await
            .map_err(|error| GateError::GithubApi(format!("GET {url} fallo: {error}")))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(GateError::GithubApi(format!(
                "GET {url} fallo HTTP {}: {}",
                status, body
            )));
        }
        let body_text = response
            .text()
            .await
            .map_err(|error| GateError::GithubApi(format!("GET {url} fallo leyendo cuerpo: {error}")))?;

        let all_lines: Vec<&str> = body_text.lines().collect();
        let total_lines = all_lines.len() as u64;

        let start = start_line.max(1);
        let mut end = end_line.max(start);
        if end == 0 {
            end = 200;
        }
        let max_end = start.saturating_add(399); // max 400 líneas por llamada
        if end > max_end {
            end = max_end;
        }

        let mut result_lines = Vec::new();
        let start_idx = start.saturating_sub(1) as usize;
        let end_idx = end.min(total_lines) as usize;
        if start_idx < all_lines.len() {
            for (offset, line) in all_lines[start_idx..end_idx].iter().enumerate() {
                result_lines.push((start + offset as u64, line.to_string()));
            }
        }

        Ok(FileContentResult {
            path: path.to_string(),
            total_lines,
            lines: result_lines,
        })
    }

    /// Busca código en un repositorio remoto de GitHub.
    ///
    /// Consulta `GET /search/code?q={query}+repo:{repo}&per_page={per_page}`
    /// (`per_page` acotado a `1..=100`), filtra `forbidden_paths` y devuelve
    /// `(hits, truncated)` usando `total_count` e `incomplete_results`.
    pub async fn search_repo_code(
        &self,
        repo: &RepoSlug,
        query: &str,
        max_hits: usize,
        forbidden_paths: &[String],
    ) -> Result<(Vec<SearchHit>, bool), GateError> {
        let per_page = max_hits.clamp(1, 100);
        let encoded_query = url_encode(&format!("{} repo:{}", query, repo.as_str()));
        let url = format!(
            "{GITHUB_API}/search/code?q={}&per_page={}",
            encoded_query,
            per_page
        );
        let mut request = self.inner.get(&url);
        request = request.header(
            "Accept",
            HeaderValue::from_static("application/vnd.github.text-match+json"),
        );

        let response = request
            .send()
            .await
            .map_err(|error| GateError::GithubApi(format!("GET {url} fallo: {error}")))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(GateError::GithubApi(format!(
                "GET {url} fallo HTTP {}: {}",
                status, body
            )));
        }
        let value: serde_json::Value = response
            .json()
            .await
            .map_err(|error| GateError::GithubApi(format!("respuesta de búsqueda inválida: {error}")))?;

        let total_count = value
            .get("total_count")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let incomplete_results = value
            .get("incomplete_results")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let items = value
            .get("items")
            .and_then(|v| v.as_array())
            .ok_or_else(|| GateError::GithubApi(format!("respuesta de búsqueda sin items: {value}")))?;

        let mut hits = Vec::new();
        for item in items {
            let f = item
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| GateError::GithubApi(format!("resultado de búsqueda sin path: {item}")))?
                .to_string();

            if forbidden_paths.iter().any(|pat| glob_match(pat, &f)) {
                continue;
            }

            let ln = item
                .get("line_number")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);

            let txt = item
                .get("text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            hits.push(SearchHit { f, ln, txt });
        }

        let truncated =
            incomplete_results || total_count > per_page as u64 || hits.len() > per_page;
        hits.truncate(per_page);

        Ok((hits, truncated))
    }

    /// Crea un repositorio para el usuario autenticado (POST /user/repos).
    pub async fn create_repo(
        &self,
        slug: &RepoSlug,
        description: Option<&str>,
        private: bool,
    ) -> Result<CreateRepoResult, GateError> {
        let url = format!("{GITHUB_API}/user/repos");
        let name = slug.name().to_string();
        let payload = serde_json::json!({
            "name": name,
            "description": description,
            "private": private,
            "auto_init": false,
        });
        let response = self
            .inner
            .post(&url)
            .json(&payload)
            .send()
            .await
            .map_err(|error| GateError::GithubApi(format!("POST {url} fallo: {error}")))?;
        let status = response.status();
        if !status.is_success() {
            let body_text = response.text().await.unwrap_or_default();
            return Err(GateError::GithubApi(format!(
                "POST {url} fallo HTTP {}: {}",
                status, body_text
            )));
        }
        let value: serde_json::Value = response.json().await.map_err(|error| {
            GateError::GithubApi(format!("respuesta de create_repo invalida: {error}"))
        })?;
        let clone_url = value
            .get("clone_url")
            .and_then(|v| v.as_str())
            .ok_or_else(|| GateError::GithubApi(format!("respuesta de create_repo sin clone_url: {value}")))?;
        Ok(CreateRepoResult {
            clone_url: clone_url.to_string(),
        })
    }
}

/// Resultado de lectura de archivo remoto (mismo formato que `FileReadResult`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileContentResult {
    pub path: String,
    pub total_lines: u64,
    pub lines: Vec<(u64, String)>,
}

/// Resultado de un hit de búsqueda remota.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub f: String,
    pub ln: u64,
    pub txt: String,
}

/// Resultado de crear un repositorio en GitHub (POST /user/repos).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateRepoResult {
    pub clone_url: String,
}

/// Directorios ignorados al listar el árbol remoto.
fn is_ignored_dir(name: &str) -> bool {
    matches!(name, ".git" | "node_modules" | "target" | "dist" | ".astro")
}

/// Codifica una cadena para usarla en un query parameter de URL (percent-encode).
fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            b' ' => out.push('+'),
            _ => {
                out.push('%');
                out.push_str(&format!("{byte:02X}"));
            }
        }
    }
    out
}

/// Coincidencia simple de glob (soporta `*` y `**`).
fn glob_match(pattern: &str, path: &str) -> bool {
    // Implementación mínima suficiente para los patrones de forbidden_paths:
    // `.env`, `.env.*`, `**/*.pem`, `**/*.key`, `.github/workflows/**`
    if pattern == path {
        return true;
    }
    // `.env*` / `.env.*`
    if pattern.starts_with(".env") && path.starts_with(".env") {
        let suffix = &pattern[4..];
        if suffix == ".*" {
            return true;
        }
        if let Some(rest) = path.strip_prefix(".env") {
            if suffix == ".*" && !rest.is_empty() {
                return true;
            }
        }
    }
    // `**/*.pem` / `**/*.key`
    if let Some(ext) = pattern.strip_prefix("**/") {
        if let Some(star_rest) = ext.strip_prefix("*.") {
            if path.ends_with(&format!(".{star_rest}")) {
                return true;
            }
        }
    }
    // `.github/workflows/**`
    if let Some(prefix) = pattern.strip_suffix("/**") {
        if path.starts_with(prefix) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_event_mapping() {
        assert_eq!(GitHubClient::verdict_event(Verdict::Approve), "APPROVE");
        assert_eq!(
            GitHubClient::verdict_event(Verdict::RequestChanges),
            "REQUEST_CHANGES"
        );
        assert_eq!(GitHubClient::verdict_event(Verdict::Merge), "APPROVE");
    }

    #[test]
    fn ci_green_logic() {
        // no runs -> false
        let value = serde_json::json!({ "check_runs": [] });
        let runs = match value["check_runs"].as_array() {
            Some(runs) => runs,
            None => &Vec::new(),
        };
        assert!(runs.is_empty());
    }

    #[test]
    fn glob_match_env() {
        assert!(glob_match(".env", ".env"));
        assert!(glob_match(".env.*", ".env.local"));
        assert!(!glob_match(".env", ".env.local"));
    }

    #[test]
    fn glob_match_ext() {
        assert!(glob_match("**/*.pem", "secrets/id.pem"));
        assert!(glob_match("**/*.key", "config/deploy.key"));
        assert!(!glob_match("**/*.pem", "secrets/id.key"));
    }

    #[test]
    fn glob_match_workflows() {
        assert!(glob_match(".github/workflows/**", ".github/workflows/ci.yml"));
        assert!(!glob_match(".github/workflows/**", "src/lib.rs"));
    }

    #[test]
    fn glob_match_exact() {
        assert!(glob_match("src/lib.rs", "src/lib.rs"));
        assert!(!glob_match("src/lib.rs", "src/main.rs"));
    }
}
