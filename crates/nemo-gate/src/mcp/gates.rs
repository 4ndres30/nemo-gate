//! Handlers MCP de politica, auditoria, puertas de PR, veredictos y merge.

use super::{from_value, normalize_slug, to_value, AppState};
use crate::mcp_tools::{
    parse_verdict, AuditSnapshotParams, AuditSnapshotResult, DiffSymbolParams, DiffSymbolResult,
    LockScopeParams, LockScopeResult, MergePrParams, MergePrResult, RepoStatusParams,
    RepoStatusResult, RunGatesParams, RunGatesResult, SubmitVerdictParams, SubmitVerdictResult,
};
use nemo_core::error::GateError;
use nemo_core::git_cli;
use nemo_core::types::{AuditSnapshot, GateMask, PrNumber, RepoSlug, Sha40, Verdict};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;

/// Entrada de un comando allowlisted en `.nemo/gates.yaml`.
/// Acepta tanto `nombre: [argv...]` como `nombre: { argv: [...] }`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum GateEntry {
    Argv(Vec<String>),
    Def { argv: Vec<String> },
}

#[derive(Debug, Clone, Deserialize)]
struct GatesFile {
    gates: HashMap<String, GateEntry>,
}

/// Carga `.nemo/gates.yaml` del repositorio destino y devuelve
/// `nombre_de_puerta -> argv`. Si el archivo no existe, devuelve un mapa vacio
/// para que el caller use el fallback de puertas hardcodeadas.
pub(crate) fn load_gate_commands(
    repo_root: &Path,
) -> Result<HashMap<String, Vec<String>>, GateError> {
    let path = repo_root.join(".nemo/gates.yaml");
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => return Ok(HashMap::new()),
    };
    let file: GatesFile = serde_yml::from_str(&text).map_err(|error| {
        GateError::PolicyDenied(format!("gates.yaml invalido: {error}"))
    })?;
    let mut out = HashMap::new();
    for (name, entry) in file.gates {
        let argv = match entry {
            GateEntry::Argv(argv) => argv,
            GateEntry::Def { argv } => argv,
        };
        out.insert(name, argv);
    }
    Ok(out)
}

impl AppState {
    pub(super) async fn tool_repo_status(&self, params: Value) -> Result<Value, GateError> {
        let p: RepoStatusParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros repo_status invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        let allowed = policy.validate_repo(&slug).is_ok();
        let auto_merge = policy.auto_merge_enabled(&slug);
        let mut branch: Option<String> = None;
        let mut clean = false;
        if allowed {
            if let Some(repo_root) = policy.local_path(&slug) {
                let root_path = Path::new(repo_root);
                if root_path.is_dir() {
                    match git_cli::local_sync_state(root_path) {
                        Ok(state) => {
                            branch = if state.branch.is_empty() {
                                None
                            } else {
                                Some(state.branch)
                            };
                            clean = state.dirty_files.is_empty();
                        }
                        Err(_) => {
                            branch = None;
                            clean = false;
                        }
                    }
                }
            }
        }
        to_value(RepoStatusResult {
            repo: p.repo,
            allowed,
            auto_merge,
            branch,
            clean,
        })
    }

    pub(super) async fn tool_lock_scope(&self, params: Value) -> Result<Value, GateError> {
        let p: LockScopeParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros lock_scope invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        let paths: Vec<String> = p
            .scope
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if paths.is_empty() {
            return Err(GateError::PolicyDenied(
                "scope vacio: debes indicar al menos una ruta valida".to_string(),
            ));
        }
        for path in &paths {
            let components = std::path::Path::new(path).components();
            if components
                .clone()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(GateError::PolicyDenied(format!(
                    "ruta no permitida (escape con ..): {path}"
                )));
            }
            if components
                .clone()
                .any(|c| matches!(c, std::path::Component::RootDir))
            {
                return Err(GateError::PolicyDenied(format!(
                    "ruta absoluta no permitida: {path}"
                )));
            }
            if components
                .clone()
                .any(|c| matches!(c, std::path::Component::Prefix(_)))
            {
                return Err(GateError::PolicyDenied(format!(
                    "ruta con prefijo no permitida: {path}"
                )));
            }
        }
        if let Some(repo_root) = policy.local_path(&slug) {
            let root_path = Path::new(repo_root);
            if root_path.is_dir() {
                for path in &paths {
                    policy.resolve_safe_path(root_path, path)?;
                }
            }
        }
        policy.check_forbidden(&paths)?;
        policy.check_domains(&paths)?;
        let human = policy.human_gate_required(&paths);
        let mut mask = GateMask::empty();
        if !human {
            mask.insert(GateMask::from_bits_truncate(GateMask::SCOPE_LOCKED));
            mask.insert(GateMask::from_bits_truncate(GateMask::POLICY_OK));
        }
        if human {
            mask.insert(GateMask::from_bits_truncate(GateMask::HUMAN_GATE_OK));
        }
        to_value(LockScopeResult {
            repo: p.repo,
            scope: p.scope,
            locked: true,
            gate_mask: mask.bits(),
        })
    }

    pub(super) async fn tool_run_gates(&self, params: Value) -> Result<Value, GateError> {
        let p: RunGatesParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros run_gates invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let pr = PrNumber::new(p.pr).map_err(|error| {
            GateError::PolicyDenied(format!("pr invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;

        let github = self.github.lock().await;
        let client = github
            .as_ref()
            .ok_or_else(|| GateError::GithubApi("cliente GitHub no disponible".to_string()))?;
        let pr_info = client.inspect_pr(&slug, pr).await?;
        let changed_files: Vec<String> = pr_info
            .files
            .iter()
            .map(|f| f.filename.clone())
            .collect();
        policy.check_forbidden(&changed_files)?;
        policy.check_domains(&changed_files)?;
        let human = policy.human_gate_required(&changed_files);
        let limits_ok = policy
            .check_limits(pr_info.additions + pr_info.deletions, pr_info.changed_files)
            .is_ok();
        let ci_green = client.ci_is_green(&slug, &pr_info.head_sha).await?;
        drop(github);

        let mut mask = GateMask::empty();
        if limits_ok {
            mask.insert(GateMask::from_bits_truncate(GateMask::POLICY_OK));
        }
        if !human {
            mask.insert(GateMask::from_bits_truncate(GateMask::HUMAN_GATE_OK));
        }
        if ci_green {
            mask.insert(GateMask::from_bits_truncate(GateMask::CI_GREEN));
        }

        to_value(RunGatesResult {
            repo: p.repo,
            pr: p.pr,
            policy_ok: limits_ok,
            human_gate_required: human,
            domain_mix_violation: false,
            ci_green,
            gate_mask: mask.bits(),
        })
    }

    pub(super) async fn tool_audit_snapshot(&self, params: Value) -> Result<Value, GateError> {
        let p: AuditSnapshotParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros audit_snapshot invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        let mut mask = GateMask::empty();
        mask.insert(GateMask::from_bits_truncate(GateMask::POLICY_OK));
        let pr_number = p.pr.map(PrNumber::new).transpose().map_err(|error| {
            GateError::PolicyDenied(format!("pr invalido: {error}"))
        })?;
        if let Some(pr) = pr_number {
            let github = self.github.lock().await;
            let client = github
                .as_ref()
                .ok_or_else(|| GateError::GithubApi("cliente GitHub no disponible".to_string()))?;
            let pr_info = client.inspect_pr(&slug, pr).await?;
            drop(github);
            let changed_files: Vec<String> = pr_info
                .files
                .iter()
                .map(|f| f.filename.clone())
                .collect();
            let total_lines = pr_info.additions.saturating_add(pr_info.deletions);
            let human_gate_required = policy.human_gate_required(&changed_files);
            let domain_mix_violation = policy.check_domains(&changed_files).is_err();
            let snapshot = AuditSnapshot {
                repo: slug,
                head_sha: pr_info.head_sha,
                pr_number: Some(pr),
                gate_mask: mask,
                verdict: None,
                changed_files,
                total_lines,
                human_gate_required,
                domain_mix_violation,
            };
            let value = to_value(&snapshot)?;
            return to_value(AuditSnapshotResult { snapshot: value });
        }
        // Sin PR: leer el estado local real del repositorio.
        if let Some(repo_root) = policy.local_path(&slug) {
            let root_path = Path::new(repo_root);
            if root_path.is_dir() {
                if let Ok(state) = git_cli::local_sync_state(root_path) {
                    let head_sha = if !state.local_head_sha.is_empty() {
                        match Sha40::new(&state.local_head_sha) {
                            Ok(sha) => sha,
                            Err(_) => Sha40::new("0".repeat(40)).map_err(|_| {
                                GateError::PolicyDenied("sha de fallback invalido".to_string())
                            })?,
                        }
                    } else {
                        Sha40::new("0".repeat(40)).map_err(|_| {
                            GateError::PolicyDenied("sha de fallback invalido".to_string())
                        })?
                    };
                    let mut changed_files_set: BTreeSet<String> = BTreeSet::new();
                    for dirty in &state.dirty_files {
                        changed_files_set.insert(dirty.clone());
                    }
                    let mut total_lines: u64 = 0;
                    for entry in git_cli::parse_numstat(&state.diff_stat) {
                        changed_files_set.insert(entry.path.clone());
                        if !entry.is_binary {
                            total_lines =
                                total_lines.saturating_add(entry.additions.unwrap_or(0));
                            total_lines =
                                total_lines.saturating_add(entry.deletions.unwrap_or(0));
                        }
                    }
                    let dirty_output =
                        git_cli::git_status_porcelain(root_path).unwrap_or_default();
                    let (_all_dirty, untracked) =
                        git_cli::parse_porcelain_v2_paths(&dirty_output);
                    for rel_path in &untracked {
                        changed_files_set.insert(rel_path.clone());
                        total_lines = total_lines.saturating_add(
                            git_cli::count_untracked_text_lines(root_path, rel_path),
                        );
                    }
                    let changed_files: Vec<String> = changed_files_set.into_iter().collect();
                    let human_gate_required = policy.human_gate_required(&changed_files);
                    let domain_mix_violation = policy.check_domains(&changed_files).is_err();
                    let snapshot = AuditSnapshot {
                        repo: slug,
                        head_sha,
                        pr_number: None,
                        gate_mask: mask,
                        verdict: None,
                        changed_files,
                        total_lines,
                        human_gate_required,
                        domain_mix_violation,
                    };
                    let value = to_value(&snapshot)?;
                    return to_value(AuditSnapshotResult { snapshot: value });
                }
            }
        }
        let head_sha = Sha40::new("0".repeat(40)).map_err(|error| {
            GateError::PolicyDenied(format!("sha invalido: {error}"))
        })?;
        let snapshot = AuditSnapshot {
            repo: slug,
            head_sha,
            pr_number: None,
            gate_mask: mask,
            verdict: None,
            changed_files: Vec::new(),
            total_lines: 0,
            human_gate_required: false,
            domain_mix_violation: false,
        };
        let value = to_value(&snapshot)?;
        to_value(AuditSnapshotResult { snapshot: value })
    }

    pub(super) async fn tool_diff_symbol(&self, params: Value) -> Result<Value, GateError> {
        let p: DiffSymbolParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros diff_symbol invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        let mut files: Vec<String> = Vec::new();
        if let Some(repo_root) = policy.local_path(&slug) {
            let root_path = Path::new(repo_root);
            if root_path.is_dir() {
                // Busca el simbolo en los hunks del working tree y del index.
                // Comandos sin salida (o que fallan) no se propagan como error.
                for diff in [
                    git_cli::git_diff(root_path),
                    git_cli::git_diff_cached(root_path),
                ]
                .into_iter()
                .filter_map(|resultado| resultado.ok())
                .filter(|diff| !diff.is_empty())
                {
                    Self::symbol_files_in_diff(&diff, &p.symbol, &mut files);
                }
                files.sort();
                files.dedup();
            }
        }
        to_value(DiffSymbolResult {
            repo: p.repo,
            symbol: p.symbol,
            found: !files.is_empty(),
            files,
        })
    }

    /// Extrae de un diff unificado los archivos cuyas lineas anadidas (`+`,
    /// salvo la cabecera `+++`) contienen `symbol`.
    fn symbol_files_in_diff(diff: &str, symbol: &str, found_files: &mut Vec<String>) {
        let mut current_file: Option<String> = None;
        for line in diff.lines() {
            if let Some(path) = line.strip_prefix("+++ b/") {
                current_file = Some(path.to_string());
            } else if line.starts_with('+') && !line.starts_with("+++") && line.contains(symbol) {
                if let Some(file) = &current_file {
                    found_files.push(file.clone());
                }
            }
        }
    }

    pub(super) async fn tool_submit_verdict(&self, params: Value) -> Result<Value, GateError> {
        let p: SubmitVerdictParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros submit_verdict invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let pr = PrNumber::new(p.pr).map_err(|error| {
            GateError::PolicyDenied(format!("pr invalido: {error}"))
        })?;
        let verdict = parse_verdict(&p.verdict)?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        if verdict == Verdict::Merge && !policy.auto_merge_enabled(&slug) {
            return Err(GateError::PolicyDenied(format!(
                "auto-merge no habilitado para {}",
                slug.as_str()
            )));
        }
        if let Some(expected_sha) = &p.expected_head_sha {
            if !expected_sha.is_empty() {
                let expected = Sha40::new(expected_sha).map_err(|error| {
                    GateError::ShaMismatch(format!("expected_head_sha invalido: {error}"))
                })?;
                let github = self.github.lock().await;
                let client = github
                    .as_ref()
                    .ok_or_else(|| GateError::GithubApi("cliente GitHub no disponible".to_string()))?;
                let pr_info = client.inspect_pr(&slug, pr).await?;
                drop(github);
                if pr_info.head_sha != expected {
                    return Err(GateError::ShaMismatch(format!(
                        "expected_head_sha {} no coincide con head del PR {}",
                        expected.as_str(),
                        pr_info.head_sha.as_str()
                    )));
                }
            }
        }
        let github = self.github.lock().await;
        let client = github
            .as_ref()
            .ok_or_else(|| GateError::GithubApi("cliente GitHub no disponible".to_string()))?;
        let result = client.post_review(&slug, pr, &p.body, verdict).await?;
        drop(github);
        to_value(SubmitVerdictResult {
            repo: p.repo,
            pr: p.pr,
            posted: result.posted,
            review_id: result.review_id,
            event: result.event,
        })
    }

    pub(super) async fn tool_merge_pr(&self, params: Value) -> Result<Value, GateError> {
        let p: MergePrParams = from_value(params).map_err(|error| {
            GateError::GithubApi(format!("parametros merge_pr invalidos: {error}"))
        })?;
        let slug_str = normalize_slug(&p.repo);
        let slug = RepoSlug::new(&slug_str).map_err(|error| {
            GateError::PolicyDenied(format!("repo invalido: {error}"))
        })?;
        let pr = PrNumber::new(p.pr).map_err(|error| {
            GateError::PolicyDenied(format!("pr invalido: {error}"))
        })?;
        let expected_head = Sha40::new(&p.expected_head_sha).map_err(|error| {
            GateError::ShaMismatch(format!("expected_head_sha invalido: {error}"))
        })?;
        let policy = self.load_policy()?;
        policy.validate_repo(&slug)?;
        if !policy.auto_merge_enabled(&slug) {
            return Err(GateError::PolicyDenied(format!(
                "auto-merge no habilitado para {}",
                slug.as_str()
            )));
        }
        let github = self.github.lock().await;
        let client = github
            .as_ref()
            .ok_or_else(|| GateError::GithubApi("cliente GitHub no disponible".to_string()))?;
        let merge_sha = client.merge_pr(&slug, pr, &expected_head).await?;
        drop(github);
        to_value(MergePrResult {
            repo: p.repo,
            pr: p.pr,
            merge_sha,
            method: "squash".to_string(),
        })
    }
}
