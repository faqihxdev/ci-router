use crate::masking::SecretMasker;
use chrono::Utc;
use ci_router_protocol::config::{
    ArtifactWhen, MAX_DEPLOY_SECRETS, MAX_JOB_ENV_ENTRIES, ShellKind, TriggerKind,
    normalize_git_sha, validate_job_env_entry, validate_secret_name, validate_secret_value,
};
use ci_router_protocol::obs;
use ci_router_protocol::wire::{
    ArtifactMeta, DispatchJobPayload, LogStream, RunConclusion, WorkerToBroker,
};
use std::collections::HashSet;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, watch};

#[derive(Debug, Error)]
pub enum IsolationError {
    #[error("I/O error during {context}: {source}")]
    Io {
        context: &'static str,
        source: std::io::Error,
    },
    #[error("git checkout failed: {0}")]
    GitCheckout(String),
    #[error("cancelled: {0}")]
    Cancelled(String),
    #[error("timed out: {0}")]
    TimedOut(String),
    #[error("artifact path escapes repository root: {0}")]
    ArtifactEscape(String),
    #[error("artifact upload failed: {0}")]
    ArtifactUpload(String),
    #[error("failed to spawn step command: {0}")]
    Spawn(String),
    #[error("failed to prepare secret masking: {0}")]
    SecretMasking(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepExecutionOutcome {
    pub conclusion: RunConclusion,
    pub summary: String,
    pub duration_ms: u64,
}

const ALLOWED_HOST_ENV_KEYS: &[&str] = &[
    "PATH",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "OS",
    "PATHEXT",
    "PROCESSOR_ARCHITECTURE",
    "NUMBER_OF_PROCESSORS",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "PROGRAMDATA",
    "LANG",
    "LC_ALL",
    "TERM",
    "TZ",
    "RUSTUP_HOME",
];

const BLOCKED_ENV_PREFIXES: &[&str] = &[
    "GH_",
    "GITHUB_",
    "CLOUDFLARE_",
    "CF_",
    "AWS_",
    "OPENAI_",
    "ANTHROPIC_",
    "GEMINI_",
    "CI_ROUTER_",
];

const BLOCKED_ENV_EXACT: &[&str] = &["SSH_AUTH_SOCK", "SSH_AGENT_PID"];

const MAX_ARTIFACT_ARCHIVE_BYTES: usize = 100 * 1024 * 1024;
const MAX_ARTIFACT_ENTRIES: usize = 10_000;
const MAX_ARTIFACT_WALK_DEPTH: usize = 32;
const ZIP_EOCD_BYTES: usize = 22;
const ZIP_ENTRY_FIXED_OVERHEAD: usize = 30 + 46;

pub(crate) const MAX_LOG_LINE_BYTES: usize = 64 * 1024;
pub(crate) const MAX_RUN_LOG_BYTES: usize = 16 * 1024 * 1024;
const MAX_LINE_LOOKAHEAD_BYTES: usize = 128 * 1024;
const LOG_LINE_FIXED_OVERHEAD_BYTES: usize = 64;
const LOG_TRUNCATED_LINE_MARKER: &str = " [line truncated]";
const LOG_RUN_LIMIT_NOTICE: &str = "[log truncated: per-run limit reached]";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PartitionedCachePaths {
    pub(crate) cargo_home: PathBuf,
    pub(crate) corepack_home: PathBuf,
    pub(crate) pnpm_store: PathBuf,
    pub(crate) npm_cache: PathBuf,
    pub(crate) electron_cache: PathBuf,
    pub(crate) electron_builder_cache: PathBuf,
    pub(crate) pip_cache: PathBuf,
    pub(crate) xdg_cache: PathBuf,
    pub(crate) playwright_browsers: PathBuf,
}

/// Sanitizes a repository full name into a collision-resistant, flat directory slug
/// containing only lowercase `[a-z0-9._-]` plus a 12-hex SHA-256 suffix.
#[must_use]
pub(crate) fn repo_cache_slug(repo_full_name: &str) -> String {
    use sha2::{Digest, Sha256};

    let mut prefix = String::with_capacity(repo_full_name.len().min(48));
    let mut prev_dot = false;
    for ch in repo_full_name.chars() {
        if prefix.len() >= 48 {
            break;
        }
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || matches!(lower, '_' | '-') {
            prefix.push(lower);
            prev_dot = false;
        } else if lower == '.' {
            if !prefix.is_empty() && !prev_dot {
                prefix.push('.');
                prev_dot = true;
            }
        } else if !prefix.is_empty() && !prefix.ends_with('_') {
            prefix.push('_');
            prev_dot = false;
        }
    }
    let prefix = prefix.trim_matches(|c| matches!(c, '.' | '_' | '-'));
    let digest = hex::encode(Sha256::digest(repo_full_name.as_bytes()));
    let suffix = &digest[..12];
    if prefix.is_empty() {
        format!("repo-{suffix}")
    } else {
        format!("{prefix}-{suffix}")
    }
}

/// Computes trust-tier and per-repo partitioned cache directories.
///
/// Check runs isolate writable toolchain caches under `cache_root/check/<repo-slug>/` while
/// keeping `cache_root/ms-playwright` shared read-mostly so seeded Playwright browsers keep
/// working. Deploy runs isolate every cache (including Playwright) under
/// `cache_root/deploy/<repo-slug>/` so PR/check runs cannot poison deploy caches.
#[must_use]
pub(crate) fn partitioned_cache_paths(
    cache_root: &Path,
    repo_full_name: &str,
    is_deploy: bool,
) -> PartitionedCachePaths {
    let tier = if is_deploy { "deploy" } else { "check" };
    let repo_root = cache_root.join(tier).join(repo_cache_slug(repo_full_name));
    let playwright_browsers = if is_deploy {
        repo_root.join("ms-playwright")
    } else {
        cache_root.join("ms-playwright")
    };
    PartitionedCachePaths {
        cargo_home: repo_root.join("cargo"),
        corepack_home: repo_root.join("corepack"),
        pnpm_store: repo_root.join("pnpm-store"),
        npm_cache: repo_root.join("npm-cache"),
        electron_cache: repo_root.join("electron"),
        electron_builder_cache: repo_root.join("electron-builder"),
        pip_cache: repo_root.join("pip"),
        xdg_cache: repo_root.join("xdg-cache"),
        playwright_browsers,
    }
}

/// Builds a strictly allowlisted, per-job isolated environment with shared toolchain caches.
#[must_use]
pub fn build_isolated_env(
    job_dir: &Path,
    cache_root: &Path,
    host_env: &[(String, String)],
) -> Vec<(String, String)> {
    let caches = PartitionedCachePaths {
        cargo_home: cache_root.join("cargo"),
        corepack_home: cache_root.join("corepack"),
        pnpm_store: cache_root.join("pnpm-store"),
        npm_cache: cache_root.join("npm-cache"),
        electron_cache: cache_root.join("electron"),
        electron_builder_cache: cache_root.join("electron-builder"),
        pip_cache: cache_root.join("pip"),
        xdg_cache: cache_root.join("xdg-cache"),
        playwright_browsers: cache_root.join("ms-playwright"),
    };
    build_isolated_env_with_caches(job_dir, &caches, host_env)
}

/// Builds an isolated environment whose toolchain caches are partitioned by trust tier (`check` vs
/// `deploy`) and repository slug.
#[must_use]
pub fn build_isolated_env_for_job(
    job: &DispatchJobPayload,
    job_dir: &Path,
    cache_root: &Path,
    host_env: &[(String, String)],
) -> Vec<(String, String)> {
    let caches = partitioned_cache_paths(cache_root, &job.repo_full_name, job.is_deploy);
    build_isolated_env_with_caches(job_dir, &caches, host_env)
}

fn build_isolated_env_with_caches(
    job_dir: &Path,
    caches: &PartitionedCachePaths,
    host_env: &[(String, String)],
) -> Vec<(String, String)> {
    let mut env_pairs: Vec<(String, String)> = Vec::new();
    let mut seen_upper: HashSet<String> = HashSet::new();

    for (key, value) in host_env {
        let upper = key.to_ascii_uppercase();
        if is_blocked_env_key(&upper) {
            continue;
        }
        if !ALLOWED_HOST_ENV_KEYS.contains(&upper.as_str()) {
            continue;
        }
        if upper == "RUSTUP_HOME" && value.trim().is_empty() {
            continue;
        }
        if seen_upper.insert(upper) {
            env_pairs.push((key.clone(), value.clone()));
        }
    }

    let home_dir = job_dir.join("home");
    let config_dir = job_dir.join("config");
    let tmp_dir = job_dir.join("tmp");
    let appdata_local = job_dir.join("appdata").join("local");
    let appdata_roaming = job_dir.join("appdata").join("roaming");
    let gitconfig_path = config_dir.join("gitconfig");

    // Preserve host rustup toolchains when HOME/USERPROFILE is sandboxed, without exposing host
    // ~/.cargo credentials (CARGO_HOME remains isolated under the partitioned cache root).
    if !seen_upper.contains("RUSTUP_HOME")
        && let Some(host_home) = find_host_home(host_env)
    {
        let derived = Path::new(host_home).join(".rustup");
        env_pairs.push(("RUSTUP_HOME".to_owned(), path_to_string(&derived)));
    }

    let overrides = [
        ("HOME", path_to_string(&home_dir)),
        ("USERPROFILE", path_to_string(&home_dir)),
        ("LOCALAPPDATA", path_to_string(&appdata_local)),
        ("APPDATA", path_to_string(&appdata_roaming)),
        ("XDG_CONFIG_HOME", path_to_string(&config_dir)),
        ("XDG_CACHE_HOME", path_to_string(&caches.xdg_cache)),
        ("TMPDIR", path_to_string(&tmp_dir)),
        ("TEMP", path_to_string(&tmp_dir)),
        ("TMP", path_to_string(&tmp_dir)),
        ("GIT_CONFIG_NOSYSTEM", "1".to_owned()),
        ("GIT_CONFIG_GLOBAL", path_to_string(&gitconfig_path)),
        ("GIT_TERMINAL_PROMPT", "0".to_owned()),
        ("CI", "true".to_owned()),
        ("CI_ROUTER", "1".to_owned()),
        ("PNPM_CONFIG_STORE_DIR", path_to_string(&caches.pnpm_store)),
        ("COREPACK_HOME", path_to_string(&caches.corepack_home)),
        ("COREPACK_ENABLE_DOWNLOAD_PROMPT", "0".to_owned()),
        ("npm_config_cache", path_to_string(&caches.npm_cache)),
        (
            "electron_config_cache",
            path_to_string(&caches.electron_cache),
        ),
        ("ELECTRON_CACHE", path_to_string(&caches.electron_cache)),
        (
            "ELECTRON_BUILDER_CACHE",
            path_to_string(&caches.electron_builder_cache),
        ),
        ("PIP_CACHE_DIR", path_to_string(&caches.pip_cache)),
        (
            "PLAYWRIGHT_BROWSERS_PATH",
            path_to_string(&caches.playwright_browsers),
        ),
        ("CARGO_HOME", path_to_string(&caches.cargo_home)),
    ];

    for (key, value) in overrides {
        set_env_var_ci(&mut env_pairs, key, value);
    }

    env_pairs
}

/// Builds the full execution environment for job steps: isolated host sandbox with trust-tier and
/// per-repo cache partitioning, validated non-secret `job.env` overrides, authoritative
/// `CI_ROUTER_*` run metadata variables, and deploy secrets. Only step subprocesses may receive
/// it; git and other helpers use `build_isolated_env_for_job`.
#[must_use]
pub fn build_job_env(
    job: &DispatchJobPayload,
    job_dir: &Path,
    cache_root: &Path,
    host_env: &[(String, String)],
) -> Vec<(String, String)> {
    let mut env_pairs = build_isolated_env_for_job(job, job_dir, cache_root, host_env);
    apply_job_env(&mut env_pairs, job);
    apply_secret_env(&mut env_pairs, job);
    env_pairs
}

fn apply_secret_env(env_pairs: &mut Vec<(String, String)>, job: &DispatchJobPayload) {
    let may_deploy = job.is_deploy
        && matches!(
            job.event_kind,
            Some(TriggerKind::Push | TriggerKind::Manual)
        );
    if !may_deploy {
        if !job.secret_env.is_empty() {
            obs::report_error(
                "worker_blocked_secret",
                "worker",
                &job.run_id.to_string(),
                &"broker sent secrets for a run that may not deploy",
            );
        }
        return;
    }
    for (name, value) in job.secret_env.iter().take(MAX_DEPLOY_SECRETS) {
        match validate_secret_name(name).and_then(|()| validate_secret_value(value)) {
            Ok(()) => set_env_var_ci(env_pairs, name, value.clone()),
            Err(reason) => obs::report_error(
                "worker_blocked_secret",
                "worker",
                &job.run_id.to_string(),
                &reason,
            ),
        }
    }
}

/// Injects non-secret `job.env` entries (re-checking the protocol denylist defensively) and
/// authoritative `CI_ROUTER_*` run metadata variables into an isolated environment.
pub fn apply_job_env(env_pairs: &mut Vec<(String, String)>, job: &DispatchJobPayload) {
    let mut applied_custom = 0usize;
    let mut seen_custom_upper: HashSet<String> = HashSet::new();
    for (key, value) in &job.env {
        if applied_custom >= MAX_JOB_ENV_ENTRIES {
            obs::log_event(
                "worker_job_env_limit",
                "worker",
                &format!(
                    "ignoring extra job env entries past limit {MAX_JOB_ENV_ENTRIES} on run {}",
                    job.run_id
                ),
            );
            break;
        }
        if let Err(reason) = validate_job_env_entry(key, value) {
            obs::log_event(
                "worker_blocked_job_env",
                "worker",
                &format!(
                    "ignoring disallowed job env on run {}: {reason}",
                    job.run_id
                ),
            );
            continue;
        }
        if !seen_custom_upper.insert(key.to_ascii_uppercase()) {
            obs::log_event(
                "worker_blocked_job_env",
                "worker",
                &format!(
                    "ignoring case-insensitive duplicate job env key '{key}' on run {}",
                    job.run_id
                ),
            );
            continue;
        }
        set_env_var_ci(env_pairs, key, value.clone());
        applied_custom += 1;
    }

    set_env_var_ci(env_pairs, "CI_ROUTER_REPO", job.repo_full_name.clone());
    set_env_var_ci(env_pairs, "CI_ROUTER_REF", job.checkout_ref.clone());
    set_env_var_ci(env_pairs, "CI_ROUTER_SHA", job.commit_sha.clone());
    let event_name = job.event_kind.map_or("unknown", TriggerKind::as_str);
    set_env_var_ci(env_pairs, "CI_ROUTER_EVENT", event_name.to_owned());

    if let Some(base_sha) = normalize_git_sha(job.base_sha.as_deref()) {
        set_env_var_ci(env_pairs, "CI_ROUTER_BASE_SHA", base_sha.to_owned());
    } else {
        remove_env_var_ci(env_pairs, "CI_ROUTER_BASE_SHA");
    }

    if let Some(pr_number) = job.pr_number {
        set_env_var_ci(env_pairs, "CI_ROUTER_PR_NUMBER", pr_number.to_string());
    } else {
        remove_env_var_ci(env_pairs, "CI_ROUTER_PR_NUMBER");
    }
}

fn set_env_var_ci(env_pairs: &mut Vec<(String, String)>, key: &str, value: String) {
    let upper = key.to_ascii_uppercase();
    env_pairs.retain(|(existing, _)| existing.to_ascii_uppercase() != upper);
    env_pairs.push((key.to_owned(), value));
}

fn remove_env_var_ci(env_pairs: &mut Vec<(String, String)>, key: &str) {
    let upper = key.to_ascii_uppercase();
    env_pairs.retain(|(existing, _)| existing.to_ascii_uppercase() != upper);
}

fn find_host_home(host_env: &[(String, String)]) -> Option<&str> {
    let preferred = if cfg!(windows) {
        ["USERPROFILE", "HOME"]
    } else {
        ["HOME", "USERPROFILE"]
    };
    for want in preferred {
        if let Some((_, val)) = host_env
            .iter()
            .find(|(k, v)| k.eq_ignore_ascii_case(want) && !v.trim().is_empty())
        {
            return Some(val.as_str());
        }
    }
    None
}

fn is_blocked_env_key(upper_key: &str) -> bool {
    BLOCKED_ENV_EXACT.contains(&upper_key)
        || BLOCKED_ENV_PREFIXES
            .iter()
            .any(|prefix| upper_key.starts_with(prefix))
}

fn path_to_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn is_strict_git_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_git_ref_or_url(label: &str, value: &str) -> Result<(), IsolationError> {
    if value.is_empty() {
        return Err(IsolationError::GitCheckout(format!(
            "{label} must not be empty"
        )));
    }
    if value.starts_with('-') {
        return Err(IsolationError::GitCheckout(format!(
            "{label} must not start with '-'"
        )));
    }
    if value
        .chars()
        .any(|c| c.is_ascii_control() || c.is_whitespace())
    {
        return Err(IsolationError::GitCheckout(format!(
            "{label} must not contain control characters or whitespace"
        )));
    }
    Ok(())
}

fn validate_checkout_inputs(job: &DispatchJobPayload) -> Result<Option<&str>, IsolationError> {
    if !is_strict_git_sha(&job.commit_sha) || job.commit_sha.bytes().all(|b| b == b'0') {
        return Err(IsolationError::GitCheckout(
            "invalid commit_sha: expected non-zero 40-character ASCII hex".to_owned(),
        ));
    }
    let validated_base_sha = match job.base_sha.as_deref() {
        None | Some("") => None,
        Some(raw) => {
            if !is_strict_git_sha(raw) {
                return Err(IsolationError::GitCheckout(
                    "invalid base_sha: expected 40-character ASCII hex".to_owned(),
                ));
            }
            if raw.bytes().all(|b| b == b'0') {
                None
            } else {
                Some(raw)
            }
        }
    };
    validate_git_ref_or_url("checkout_ref", &job.checkout_ref)?;
    validate_git_ref_or_url("clone_url", &job.clone_url)?;
    Ok(validated_base_sha)
}

fn git_auth_config_key(clone_url: &str) -> Result<String, IsolationError> {
    let parsed = reqwest::Url::parse(clone_url).map_err(|err| {
        IsolationError::GitCheckout(format!(
            "clone_url must be a valid http(s) URL when clone_token is set: {err}"
        ))
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(IsolationError::GitCheckout(
            "clone_token is only permitted with http:// or https:// clone_url".to_owned(),
        ));
    }
    let host = parsed.host_str().filter(|h| !h.is_empty()).ok_or_else(|| {
        IsolationError::GitCheckout(
            "clone_url must include a host when clone_token is set".to_owned(),
        )
    })?;
    let origin = match parsed.port() {
        Some(port) => format!("{}://{host}:{port}/", parsed.scheme()),
        None => format!("{}://{host}/", parsed.scheme()),
    };
    Ok(format!("http.{origin}.extraheader"))
}

async fn create_private_job_dir(job_dir: &Path) -> Result<(), IsolationError> {
    if let Some(parent) = job_dir.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|source| IsolationError::Io {
                context: "create job parent directory",
                source,
            })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut builder = tokio::fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(job_dir).await {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(source) => {
                return Err(IsolationError::Io {
                    context: "create job directory",
                    source,
                });
            }
        }
        tokio::fs::set_permissions(job_dir, std::fs::Permissions::from_mode(0o700))
            .await
            .map_err(|source| IsolationError::Io {
                context: "set job directory permissions",
                source,
            })?;
    }
    #[cfg(not(unix))]
    {
        tokio::fs::create_dir_all(job_dir)
            .await
            .map_err(|source| IsolationError::Io {
                context: "create job directory",
                source,
            })?;
    }
    Ok(())
}

/// Prepares isolated workspace directories, checks out the requested ref/commit without persisting
/// credentials to disk or passing tokens on the command line, and resets `GIT_CONFIG_GLOBAL`
/// before returning the repo directory.
pub async fn prepare_and_checkout<F>(
    job: &DispatchJobPayload,
    job_dir: &Path,
    cache_root: &Path,
    checkout_timeout: Duration,
    cancel_rx: &mut watch::Receiver<Option<String>>,
    mut log_cb: F,
) -> Result<PathBuf, IsolationError>
where
    F: FnMut(LogStream, String),
{
    if let Some(reason) = cancel_rx.borrow().clone() {
        return Err(IsolationError::Cancelled(reason));
    }
    let validated_base_sha = validate_checkout_inputs(job)?;
    let deadline = Instant::now() + checkout_timeout;

    let raw_token = job
        .clone_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty());
    let auth_config: Option<(String, String)> = match raw_token {
        Some(tok) => {
            let key = git_auth_config_key(&job.clone_url)?;
            let val = build_git_basic_auth_value(tok);
            Some((key, val))
        }
        None => None,
    };
    let auth_ref = auth_config
        .as_ref()
        .map(|(key, val)| (key.as_str(), val.as_str()));

    create_private_job_dir(job_dir).await?;

    let home_dir = job_dir.join("home");
    let config_dir = job_dir.join("config");
    let tmp_dir = job_dir.join("tmp");
    let appdata_local = job_dir.join("appdata").join("local");
    let appdata_roaming = job_dir.join("appdata").join("roaming");
    let repo_dir = job_dir.join("repo");
    let gitconfig_path = config_dir.join("gitconfig");
    let caches = partitioned_cache_paths(cache_root, &job.repo_full_name, job.is_deploy);

    for dir in [
        &home_dir,
        &config_dir,
        &tmp_dir,
        &appdata_local,
        &appdata_roaming,
        &repo_dir,
        &caches.pnpm_store,
        &caches.corepack_home,
        &caches.npm_cache,
        &caches.electron_cache,
        &caches.electron_builder_cache,
        &caches.pip_cache,
        &caches.xdg_cache,
        &caches.playwright_browsers,
        &caches.cargo_home,
    ] {
        tokio::fs::create_dir_all(dir)
            .await
            .map_err(|source| IsolationError::Io {
                context: "create job/cache directory",
                source,
            })?;
    }

    reset_gitconfig(&gitconfig_path).await?;

    let host_env: Vec<(String, String)> = std::env::vars().collect();
    let iso_env = build_isolated_env_with_caches(job_dir, &caches, &host_env);

    log_cb(
        LogStream::System,
        format!("initializing checkout for {}", job.repo_full_name),
    );

    run_git(
        &repo_dir,
        &iso_env,
        &["init"],
        None,
        None,
        deadline,
        cancel_rx,
    )
    .await?;
    #[cfg(windows)]
    {
        run_git(
            &repo_dir,
            &iso_env,
            &["config", "--local", "core.longpaths", "true"],
            None,
            None,
            deadline,
            cancel_rx,
        )
        .await?;
        run_git(
            &repo_dir,
            &iso_env,
            &["config", "--local", "core.autocrlf", "false"],
            None,
            None,
            deadline,
            cancel_rx,
        )
        .await?;
    }
    run_git(
        &repo_dir,
        &iso_env,
        &["remote", "add", "--", "origin", &job.clone_url],
        None,
        None,
        deadline,
        cancel_rx,
    )
    .await?;

    let fetch_target = job.commit_sha.as_str();

    log_cb(
        LogStream::System,
        format!("fetching target {fetch_target} from origin"),
    );

    let primary_fetch = run_git(
        &repo_dir,
        &iso_env,
        &[
            "fetch",
            "--no-tags",
            "--depth=1",
            "--",
            "origin",
            fetch_target,
        ],
        auth_ref,
        raw_token,
        deadline,
        cancel_rx,
    )
    .await;

    match primary_fetch {
        Ok(()) => {}
        Err(err @ (IsolationError::Cancelled(_) | IsolationError::TimedOut(_))) => return Err(err),
        Err(_) => {
            let ref_fetch = run_git(
                &repo_dir,
                &iso_env,
                &["fetch", "--no-tags", "--", "origin", &job.checkout_ref],
                auth_ref,
                raw_token,
                deadline,
                cancel_rx,
            )
            .await;

            match ref_fetch {
                Ok(()) => {}
                Err(err @ (IsolationError::Cancelled(_) | IsolationError::TimedOut(_))) => {
                    return Err(err);
                }
                Err(err) => {
                    // Fallback for local repos where checkout_ref might be a branch/commit reachable via default refspecs.
                    match run_git(
                        &repo_dir,
                        &iso_env,
                        &["fetch", "--no-tags", "--", "origin"],
                        auth_ref,
                        raw_token,
                        deadline,
                        cancel_rx,
                    )
                    .await
                    {
                        Ok(()) => {}
                        Err(
                            abort @ (IsolationError::Cancelled(_) | IsolationError::TimedOut(_)),
                        ) => return Err(abort),
                        Err(_) => return Err(err),
                    }
                }
            }
        }
    }

    if let Some(base_sha) = validated_base_sha {
        log_cb(LogStream::System, format!("fetching base_sha {base_sha}"));
        match run_git(
            &repo_dir,
            &iso_env,
            &["fetch", "--no-tags", "--depth=1", "--", "origin", base_sha],
            auth_ref,
            raw_token,
            deadline,
            cancel_rx,
        )
        .await
        {
            Ok(()) => {}
            Err(err @ (IsolationError::Cancelled(_) | IsolationError::TimedOut(_))) => {
                return Err(err);
            }
            Err(err) => {
                log_cb(
                    LogStream::System,
                    format!("optional base_sha fetch skipped: {err}"),
                );
            }
        }
    }

    let checkout_target = job.commit_sha.as_str();

    log_cb(LogStream::System, format!("checking out {checkout_target}"));
    run_git(
        &repo_dir,
        &iso_env,
        &["checkout", "--force", "--detach", checkout_target, "--"],
        None,
        None,
        deadline,
        cancel_rx,
    )
    .await?;

    // Reset global git config before executing repository steps.
    reset_gitconfig(&gitconfig_path).await?;

    Ok(repo_dir)
}

async fn reset_gitconfig(path: &Path) -> Result<(), IsolationError> {
    tokio::fs::write(path, b"")
        .await
        .map_err(|source| IsolationError::Io {
            context: "reset GIT_CONFIG_GLOBAL",
            source,
        })
}

fn build_git_basic_auth_value(token: &str) -> String {
    let raw = format!("x-access-token:{token}");
    let encoded = base64_encode(raw.as_bytes());
    format!("AUTHORIZATION: basic {encoded}")
}

fn build_git_command_env(
    base_env: &[(String, String)],
    auth_header: Option<(&str, &str)>,
) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = base_env
        .iter()
        .filter(|(k, _)| {
            let upper = k.to_ascii_uppercase();
            upper != "GIT_CONFIG_COUNT"
                && !upper.starts_with("GIT_CONFIG_KEY_")
                && !upper.starts_with("GIT_CONFIG_VALUE_")
        })
        .cloned()
        .collect();

    if let Some((config_key, value)) = auth_header {
        env.push(("GIT_CONFIG_COUNT".to_owned(), "1".to_owned()));
        env.push(("GIT_CONFIG_KEY_0".to_owned(), config_key.to_owned()));
        env.push(("GIT_CONFIG_VALUE_0".to_owned(), value.to_owned()));
    }

    env
}

fn build_git_command(
    repo_dir: &Path,
    base_env: &[(String, String)],
    args: &[&str],
    auth_header: Option<(&str, &str)>,
) -> Command {
    let git_env = build_git_command_env(base_env, auth_header);
    let mut cmd = Command::new("git");
    cmd.current_dir(repo_dir)
        .env_clear()
        .envs(git_env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .args(args);

    #[cfg(unix)]
    {
        cmd.process_group(0);
    }

    #[cfg(windows)]
    {
        cmd.creation_flags(
            crate::win_job::CREATE_SUSPENDED_FLAG | crate::win_job::CREATE_NO_WINDOW_FLAG,
        );
    }

    cmd
}

const MAX_GIT_CAPTURE_BYTES: usize = 64 * 1024;

async fn drain_pipe_capped<R>(mut pipe: R, max_bytes: usize) -> Vec<u8>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut captured = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match pipe.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(captured.len());
                if remaining > 0 {
                    captured.extend_from_slice(&chunk[..n.min(remaining)]);
                }
            }
        }
    }
    captured
}

async fn run_git(
    repo_dir: &Path,
    env: &[(String, String)],
    args: &[&str],
    auth_header: Option<(&str, &str)>,
    raw_token: Option<&str>,
    deadline: Instant,
    cancel_rx: &mut watch::Receiver<Option<String>>,
) -> Result<(), IsolationError> {
    if let Some(reason) = cancel_rx.borrow().clone() {
        return Err(IsolationError::Cancelled(reason));
    }
    let subcmd = args.first().copied().unwrap_or("");
    if Instant::now() >= deadline {
        return Err(IsolationError::TimedOut(format!("git {subcmd} timed out")));
    }

    let mut tree_guard = ProcessTreeGuard::prepare()?;
    let mut cmd = build_git_command(repo_dir, env, args, auth_header);
    let mut child = cmd.spawn().map_err(|source| IsolationError::Io {
        context: "spawn git",
        source,
    })?;
    tree_guard.attach_and_resume(&mut child)?;

    let stdout_task = child.stdout.take().map(|stdout| {
        tokio::spawn(async move { drain_pipe_capped(stdout, MAX_GIT_CAPTURE_BYTES).await })
    });
    let stderr_task = child.stderr.take().map(|stderr| {
        tokio::spawn(async move { drain_pipe_capped(stderr, MAX_GIT_CAPTURE_BYTES).await })
    });

    enum GitWaitResult {
        Exited(std::io::Result<std::process::ExitStatus>),
        Cancelled(String),
        TimedOut,
    }

    let wait_result = tokio::select! {
        status = child.wait() => GitWaitResult::Exited(status),
        _ = wait_for_cancel(cancel_rx) => {
            let reason = cancel_rx
                .borrow()
                .clone()
                .unwrap_or_else(|| "cancelled by broker".to_owned());
            GitWaitResult::Cancelled(reason)
        }
        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
            GitWaitResult::TimedOut
        }
    };

    match wait_result {
        GitWaitResult::Exited(Ok(status)) => {
            tree_guard.terminate_and_cleanup(false).await;
            if let Some(handle) = stdout_task {
                let _ = tokio::time::timeout(Duration::from_secs(1), handle).await;
            }
            let stderr_bytes = match stderr_task {
                Some(handle) => tokio::time::timeout(Duration::from_secs(1), handle)
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_default(),
                None => Vec::new(),
            };
            if !status.success() {
                let stderr = String::from_utf8_lossy(&stderr_bytes);
                let sanitized = sanitize_git_stderr(stderr.trim(), raw_token);
                return Err(IsolationError::GitCheckout(format!(
                    "git {subcmd} exited with {:?}: {sanitized}",
                    status.code()
                )));
            }
            Ok(())
        }
        GitWaitResult::Exited(Err(source)) => {
            tree_guard.terminate_and_cleanup(true).await;
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            Err(IsolationError::Io {
                context: "wait for git",
                source,
            })
        }
        GitWaitResult::Cancelled(reason) => {
            tree_guard.terminate_and_cleanup(true).await;
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            Err(IsolationError::Cancelled(reason))
        }
        GitWaitResult::TimedOut => {
            tree_guard.terminate_and_cleanup(true).await;
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            Err(IsolationError::TimedOut(format!("git {subcmd} timed out")))
        }
    }
}

fn sanitize_git_stderr(raw: &str, raw_token: Option<&str>) -> String {
    let mut joined = raw
        .lines()
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            !lower.contains("authorization:") && !lower.contains("x-access-token:")
        })
        .collect::<Vec<_>>()
        .join(" | ");
    if let Some(tok) = raw_token.filter(|t| !t.is_empty()) {
        joined = joined.replace(tok, "[redacted]");
    }
    joined
}

enum LogBudgetDecision {
    Allow,
    EmitTruncationNotice,
    Drop,
}

/// Shared per-run log byte budget across all steps and both stdout/stderr pipes.
pub(crate) struct RunLogBudget {
    max_bytes: usize,
    used_bytes: AtomicUsize,
    truncated_emitted: AtomicBool,
}

impl RunLogBudget {
    pub(crate) fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            used_bytes: AtomicUsize::new(0),
            truncated_emitted: AtomicBool::new(false),
        }
    }

    fn is_exhausted(&self) -> bool {
        self.truncated_emitted.load(Ordering::Acquire)
    }

    fn try_consume(&self, bytes: usize) -> LogBudgetDecision {
        if self.truncated_emitted.load(Ordering::Acquire) {
            return LogBudgetDecision::Drop;
        }
        let mut current = self.used_bytes.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_add(bytes);
            if next > self.max_bytes {
                if !self.truncated_emitted.swap(true, Ordering::AcqRel) {
                    return LogBudgetDecision::EmitTruncationNotice;
                }
                return LogBudgetDecision::Drop;
            }
            match self.used_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return LogBudgetDecision::Allow,
                Err(observed) => current = observed,
            }
        }
    }
}

enum EventSink {
    Sync {
        masker: Arc<SecretMasker>,
        cb: Arc<dyn Fn(WorkerToBroker) + Send + Sync>,
    },
    AsyncChannel {
        masker: Arc<SecretMasker>,
        tx: mpsc::Sender<WorkerToBroker>,
        on_before_send: Arc<dyn Fn(&mut WorkerToBroker) + Send + Sync>,
    },
}

impl EventSink {
    fn masker(&self) -> &SecretMasker {
        match self {
            Self::Sync { masker, .. } | Self::AsyncChannel { masker, .. } => masker,
        }
    }

    async fn emit(&self, msg: WorkerToBroker) -> bool {
        match self {
            Self::Sync { masker, cb } => {
                cb(masker.mask_message(msg));
                true
            }
            Self::AsyncChannel {
                masker,
                tx,
                on_before_send,
            } => {
                let mut masked = masker.mask_message(msg);
                on_before_send(&mut masked);
                tx.send(masked).await.is_ok()
            }
        }
    }
}

/// Runs all configured job steps in sequence, streaming stdout/stderr chunks and enforcing
/// total job timeout and immediate cancellation with full process-tree termination.
pub async fn run_job_steps<F>(
    job: &DispatchJobPayload,
    repo_dir: &Path,
    env: &[(String, String)],
    cancel_rx: watch::Receiver<Option<String>>,
    emit_event: F,
) -> Result<StepExecutionOutcome, IsolationError>
where
    F: Fn(WorkerToBroker) + Send + Sync + 'static,
{
    let total_timeout = Duration::from_secs(u64::from(job.timeout_minutes.max(1)) * 60);
    let masker = Arc::new(SecretMasker::new(
        job.secret_env.values().map(String::as_str).chain(
            job.clone_token
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty()),
        ),
    )?);
    run_job_steps_with_timeout(
        job,
        repo_dir,
        env,
        total_timeout,
        &masker,
        cancel_rx,
        emit_event,
    )
    .await
}

pub async fn run_job_steps_with_timeout<F>(
    job: &DispatchJobPayload,
    repo_dir: &Path,
    env: &[(String, String)],
    total_timeout: Duration,
    masker: &Arc<SecretMasker>,
    cancel_rx: watch::Receiver<Option<String>>,
    emit_event: F,
) -> Result<StepExecutionOutcome, IsolationError>
where
    F: Fn(WorkerToBroker) + Send + Sync + 'static,
{
    let sink = Arc::new(EventSink::Sync {
        masker: Arc::clone(masker),
        cb: Arc::new(emit_event),
    });
    let budget = Arc::new(RunLogBudget::new(MAX_RUN_LOG_BYTES));
    run_job_steps_inner(
        job,
        repo_dir,
        env,
        total_timeout,
        cancel_rx,
        sink,
        budget,
        MAX_LOG_LINE_BYTES,
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal bounded step runner wires timeout, masker, budget, and channel sink directly"
)]
pub(crate) async fn run_job_steps_bounded<F>(
    job: &DispatchJobPayload,
    repo_dir: &Path,
    env: &[(String, String)],
    total_timeout: Duration,
    masker: &Arc<SecretMasker>,
    cancel_rx: watch::Receiver<Option<String>>,
    outbound_tx: mpsc::Sender<WorkerToBroker>,
    on_before_send: F,
) -> Result<StepExecutionOutcome, IsolationError>
where
    F: Fn(&mut WorkerToBroker) + Send + Sync + 'static,
{
    let sink = Arc::new(EventSink::AsyncChannel {
        masker: Arc::clone(masker),
        tx: outbound_tx,
        on_before_send: Arc::new(on_before_send),
    });
    let budget = Arc::new(RunLogBudget::new(MAX_RUN_LOG_BYTES));
    run_job_steps_inner(
        job,
        repo_dir,
        env,
        total_timeout,
        cancel_rx,
        sink,
        budget,
        MAX_LOG_LINE_BYTES,
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal step runner accepts explicit line and per-run log byte budgets for testability"
)]
async fn run_job_steps_inner(
    job: &DispatchJobPayload,
    repo_dir: &Path,
    env: &[(String, String)],
    total_timeout: Duration,
    mut cancel_rx: watch::Receiver<Option<String>>,
    sink: Arc<EventSink>,
    log_budget: Arc<RunLogBudget>,
    max_line_bytes: usize,
) -> Result<StepExecutionOutcome, IsolationError> {
    let job_start = Instant::now();
    let deadline = job_start + total_timeout;
    let seq = Arc::new(AtomicU64::new(0));

    for (step_index, step_cmd) in job.steps.iter().enumerate() {
        if let Some(reason) = cancel_rx.borrow().clone() {
            return Ok(StepExecutionOutcome {
                conclusion: RunConclusion::Cancelled,
                summary: format!("cancelled: {reason}"),
                duration_ms: elapsed_ms(job_start),
            });
        }
        if Instant::now() >= deadline {
            return Ok(StepExecutionOutcome {
                conclusion: RunConclusion::TimedOut,
                summary: format!("job timed out after {}m", job.timeout_minutes),
                duration_ms: elapsed_ms(job_start),
            });
        }

        let step_start = Instant::now();
        let _ = sink
            .emit(WorkerToBroker::StepStarted {
                run_id: job.run_id,
                step_index,
                command: step_cmd.clone(),
                started_at: Utc::now(),
            })
            .await;

        let mut tree_guard = ProcessTreeGuard::prepare()?;
        let mut cmd = build_shell_command(job.shell, step_cmd, repo_dir, env);
        let mut child = cmd
            .spawn()
            .map_err(|err| IsolationError::Spawn(format!("step {step_index}: {err}")))?;

        tree_guard.attach_and_resume(&mut child)?;

        let stdout_task = child.stdout.take().map(|stdout| {
            let sink = Arc::clone(&sink);
            let seq = Arc::clone(&seq);
            let budget = Arc::clone(&log_budget);
            let run_id = job.run_id;
            tokio::spawn(async move {
                stream_pipe(
                    stdout,
                    run_id,
                    step_index,
                    LogStream::Stdout,
                    seq,
                    sink,
                    budget,
                    max_line_bytes,
                )
                .await;
            })
        });

        let stderr_task = child.stderr.take().map(|stderr| {
            let sink = Arc::clone(&sink);
            let seq = Arc::clone(&seq);
            let budget = Arc::clone(&log_budget);
            let run_id = job.run_id;
            tokio::spawn(async move {
                stream_pipe(
                    stderr,
                    run_id,
                    step_index,
                    LogStream::Stderr,
                    seq,
                    sink,
                    budget,
                    max_line_bytes,
                )
                .await;
            })
        });

        enum WaitResult {
            Exited(std::io::Result<std::process::ExitStatus>),
            Cancelled(String),
            TimedOut,
        }

        let wait_result = tokio::select! {
            status = child.wait() => WaitResult::Exited(status),
            _ = wait_for_cancel(&mut cancel_rx) => {
                let reason = cancel_rx
                    .borrow()
                    .clone()
                    .unwrap_or_else(|| "cancelled by broker".to_owned());
                WaitResult::Cancelled(reason)
            }
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                WaitResult::TimedOut
            }
        };

        match wait_result {
            WaitResult::Exited(Ok(status)) => {
                tree_guard.terminate_and_cleanup(false).await;
                join_stream_task(stdout_task, Duration::from_secs(2)).await;
                join_stream_task(stderr_task, Duration::from_secs(2)).await;

                let exit_code = status.code().unwrap_or(-1);
                let step_ms = elapsed_ms(step_start);
                let _ = sink
                    .emit(WorkerToBroker::StepFinished {
                        run_id: job.run_id,
                        step_index,
                        exit_code,
                        duration_ms: step_ms,
                    })
                    .await;

                if exit_code != 0 {
                    return Ok(StepExecutionOutcome {
                        conclusion: RunConclusion::Failure,
                        summary: format!(
                            "step {} failed with exit code {exit_code}",
                            step_index + 1
                        ),
                        duration_ms: elapsed_ms(job_start),
                    });
                }
            }
            WaitResult::Exited(Err(err)) => {
                tree_guard.terminate_and_cleanup(true).await;
                let _ = child.kill().await;
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                join_stream_task(stdout_task, Duration::from_millis(500)).await;
                join_stream_task(stderr_task, Duration::from_millis(500)).await;
                let _ = sink
                    .emit(WorkerToBroker::StepFinished {
                        run_id: job.run_id,
                        step_index,
                        exit_code: -1,
                        duration_ms: elapsed_ms(step_start),
                    })
                    .await;
                return Err(IsolationError::Io {
                    context: "wait for step subprocess",
                    source: err,
                });
            }
            WaitResult::Cancelled(reason) => {
                tree_guard.terminate_and_cleanup(true).await;
                let _ = child.kill().await;
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                join_stream_task(stdout_task, Duration::from_millis(500)).await;
                join_stream_task(stderr_task, Duration::from_millis(500)).await;

                let _ = sink
                    .emit(WorkerToBroker::LogChunk {
                        run_id: job.run_id,
                        step_index,
                        stream: LogStream::System,
                        seq: seq.fetch_add(1, Ordering::SeqCst),
                        text: format!("step cancelled: {reason}"),
                    })
                    .await;
                let _ = sink
                    .emit(WorkerToBroker::StepFinished {
                        run_id: job.run_id,
                        step_index,
                        exit_code: 137,
                        duration_ms: elapsed_ms(step_start),
                    })
                    .await;
                return Ok(StepExecutionOutcome {
                    conclusion: RunConclusion::Cancelled,
                    summary: format!("cancelled: {reason}"),
                    duration_ms: elapsed_ms(job_start),
                });
            }
            WaitResult::TimedOut => {
                tree_guard.terminate_and_cleanup(true).await;
                let _ = child.kill().await;
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                join_stream_task(stdout_task, Duration::from_millis(500)).await;
                join_stream_task(stderr_task, Duration::from_millis(500)).await;

                let _ = sink
                    .emit(WorkerToBroker::LogChunk {
                        run_id: job.run_id,
                        step_index,
                        stream: LogStream::System,
                        seq: seq.fetch_add(1, Ordering::SeqCst),
                        text: format!("job timed out after {}m", job.timeout_minutes),
                    })
                    .await;
                let _ = sink
                    .emit(WorkerToBroker::StepFinished {
                        run_id: job.run_id,
                        step_index,
                        exit_code: 124,
                        duration_ms: elapsed_ms(step_start),
                    })
                    .await;
                return Ok(StepExecutionOutcome {
                    conclusion: RunConclusion::TimedOut,
                    summary: format!("job timed out after {}m", job.timeout_minutes),
                    duration_ms: elapsed_ms(job_start),
                });
            }
        }
    }

    Ok(StepExecutionOutcome {
        conclusion: RunConclusion::Success,
        summary: format!("all {} steps passed", job.steps.len()),
        duration_ms: elapsed_ms(job_start),
    })
}

async fn wait_for_cancel(rx: &mut watch::Receiver<Option<String>>) {
    if rx.borrow().is_some() {
        return;
    }
    loop {
        if rx.changed().await.is_err() {
            // Sender dropped without cancelling; never fire spurious cancellation.
            std::future::pending::<()>().await;
        }
        if rx.borrow().is_some() {
            return;
        }
    }
}

fn truncate_utf8_safe(bytes: &[u8], max_bytes: usize) -> String {
    let mut slice = &bytes[..bytes.len().min(max_bytes)];
    if let Ok(valid) = std::str::from_utf8(slice) {
        return valid.to_owned();
    }
    // Strip a trailing incomplete UTF-8 sequence (1..=3 bytes) so valid multibyte chars stay intact.
    for back in 1..=slice.len().min(3) {
        if let Err(err) = std::str::from_utf8(&slice[slice.len() - back..])
            && err.valid_up_to() == 0
            && err.error_len().is_none()
        {
            slice = &slice[..slice.len() - back];
            break;
        }
    }
    if let Ok(valid) = std::str::from_utf8(slice) {
        return valid.to_owned();
    }
    let mut out = String::from_utf8_lossy(slice).into_owned();
    while out.len() > max_bytes {
        out.pop();
    }
    out
}

fn format_bounded_line(
    buf: &[u8],
    max_line_bytes: usize,
    discarded_after_buf: bool,
    masker: &SecretMasker,
) -> String {
    let trimmed = if discarded_after_buf {
        buf
    } else {
        buf.strip_suffix(b"\r").unwrap_or(buf)
    };
    if !discarded_after_buf && trimmed.len() <= max_line_bytes {
        let lossy = String::from_utf8_lossy(trimmed);
        if lossy.len() <= max_line_bytes {
            return lossy.into_owned();
        }
    }
    let marker = if max_line_bytes >= LOG_TRUNCATED_LINE_MARKER.len() {
        LOG_TRUNCATED_LINE_MARKER
    } else {
        ""
    };
    let prefix_budget = max_line_bytes.saturating_sub(marker.len());
    // Mask across the buffered lookahead window BEFORE cutting to `prefix_budget` so a secret
    // straddling the truncation boundary (even with embedded control codes) cannot be sliced and
    // leaked unmasked.
    let masked_prefix = masker.mask_prefix_for_truncation(trimmed, discarded_after_buf);
    let prefix = truncate_utf8_safe(&masked_prefix, prefix_budget);
    let mut out = String::with_capacity(prefix.len() + marker.len());
    out.push_str(&prefix);
    out.push_str(marker);
    out
}

async fn drain_pipe_to_eof<R>(mut reader: BufReader<R>)
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut discard = [0u8; 8192];
    while let Ok(n) = reader.read(&mut discard).await {
        if n == 0 {
            break;
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal pipe reader passes stream identity, budget, and sink directly"
)]
async fn stream_pipe<R>(
    pipe: R,
    run_id: uuid::Uuid,
    step_index: usize,
    stream: LogStream,
    seq: Arc<AtomicU64>,
    sink: Arc<EventSink>,
    budget: Arc<RunLogBudget>,
    max_line_bytes: usize,
) where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut reader = BufReader::with_capacity(8192, pipe);
    let masker = sink.masker();
    let max_pattern_len = masker.max_pattern_len();
    let lookahead = if max_pattern_len == 0 {
        0
    } else {
        max_pattern_len
            .saturating_mul(2)
            .clamp(1024, MAX_LINE_LOOKAHEAD_BYTES)
    };
    let max_buffered = max_line_bytes.saturating_add(lookahead).saturating_add(1);
    let mut line_buf: Vec<u8> = Vec::with_capacity(max_line_bytes.min(4096));
    let mut discarding_after_buf = false;

    loop {
        if budget.is_exhausted() {
            drain_pipe_to_eof(reader).await;
            return;
        }

        let avail = match reader.fill_buf().await {
            Ok([]) => {
                if !line_buf.is_empty() || discarding_after_buf {
                    let text = format_bounded_line(
                        &line_buf,
                        max_line_bytes,
                        discarding_after_buf,
                        masker,
                    );
                    let _ =
                        emit_budgeted_log(run_id, step_index, stream, &seq, &sink, &budget, text)
                            .await;
                }
                return;
            }
            Ok(bytes) => bytes,
            Err(_) => return,
        };

        let (segment, saw_newline, consume_len) = match avail.iter().position(|&b| b == b'\n') {
            Some(pos) => (&avail[..pos], true, pos + 1),
            None => (avail, false, avail.len()),
        };

        if !discarding_after_buf {
            let room = max_buffered.saturating_sub(line_buf.len());
            if segment.len() <= room {
                line_buf.extend_from_slice(segment);
            } else {
                line_buf.extend_from_slice(&segment[..room]);
                discarding_after_buf = true;
            }
            if !discarding_after_buf && line_buf.len() >= max_buffered {
                if saw_newline && line_buf.last() == Some(&b'\r') {
                    line_buf.pop();
                } else {
                    discarding_after_buf = true;
                }
            }
        }

        reader.consume(consume_len);

        if saw_newline {
            let text = format_bounded_line(&line_buf, max_line_bytes, discarding_after_buf, masker);
            line_buf.clear();
            discarding_after_buf = false;
            if !emit_budgeted_log(run_id, step_index, stream, &seq, &sink, &budget, text).await {
                drain_pipe_to_eof(reader).await;
                return;
            }
        }
    }
}

async fn emit_budgeted_log(
    run_id: uuid::Uuid,
    step_index: usize,
    stream: LogStream,
    seq: &AtomicU64,
    sink: &EventSink,
    budget: &RunLogBudget,
    text: String,
) -> bool {
    // Charge fixed per-line framing overhead alongside text bytes so empty-line floods
    // (`yes ''`) hit the 16 MiB per-run cap instead of emitting millions of empty WS frames.
    match budget.try_consume(text.len().saturating_add(LOG_LINE_FIXED_OVERHEAD_BYTES)) {
        LogBudgetDecision::Allow => {
            sink.emit(WorkerToBroker::LogChunk {
                run_id,
                step_index,
                stream,
                seq: seq.fetch_add(1, Ordering::SeqCst),
                text,
            })
            .await
        }
        LogBudgetDecision::EmitTruncationNotice => {
            let _ = sink
                .emit(WorkerToBroker::LogChunk {
                    run_id,
                    step_index,
                    stream: LogStream::System,
                    seq: seq.fetch_add(1, Ordering::SeqCst),
                    text: LOG_RUN_LIMIT_NOTICE.to_owned(),
                })
                .await;
            false
        }
        LogBudgetDecision::Drop => false,
    }
}

async fn join_stream_task(task: Option<tokio::task::JoinHandle<()>>, timeout: Duration) {
    if let Some(handle) = task {
        let abort = handle.abort_handle();
        if tokio::time::timeout(timeout, handle).await.is_err() {
            abort.abort();
        }
    }
}

fn build_shell_command(
    shell: ShellKind,
    script: &str,
    repo_dir: &Path,
    env: &[(String, String)],
) -> Command {
    let mut cmd = match shell {
        ShellKind::Bash => {
            let bash = resolve_bash_binary();
            let mut c = Command::new(bash);
            c.args(["-euo", "pipefail", "-c", script]);
            c
        }
        ShellKind::Pwsh => {
            let pwsh = resolve_pwsh_binary();
            let mut c = Command::new(pwsh);
            c.args(["-NoProfile", "-Command", script]);
            c
        }
    };

    cmd.current_dir(repo_dir)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(unix)]
    {
        cmd.process_group(0);
    }

    #[cfg(windows)]
    {
        cmd.creation_flags(
            crate::win_job::CREATE_SUSPENDED_FLAG | crate::win_job::CREATE_NO_WINDOW_FLAG,
        );
    }

    cmd
}

fn resolve_bash_binary() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        let mut candidates = vec![
            PathBuf::from(r"C:\Program Files\Git\bin\bash.exe"),
            PathBuf::from(r"C:\Program Files\Git\usr\bin\bash.exe"),
            PathBuf::from(r"C:\Program Files (x86)\Git\bin\bash.exe"),
        ];
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let home = PathBuf::from(profile);
            candidates.push(home.join(r"scoop\apps\git\current\bin\bash.exe"));
            candidates.push(home.join(r"scoop\apps\git\current\usr\bin\bash.exe"));
        }
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let git_exe = dir.join("git.exe");
                if git_exe.is_file()
                    && let Some(parent) = dir.parent()
                {
                    candidates.push(parent.join("bin").join("bash.exe"));
                    candidates.push(parent.join("usr").join("bin").join("bash.exe"));
                }
            }
        }
        pick_windows_bash_candidate(&candidates).unwrap_or_else(|| PathBuf::from("bash"))
    }

    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from("bash")
    }
}

/// Picks the first complete Windows Git Bash installation (with a working `usr/bin/env.exe`)
/// before falling back to any existing `bash.exe`, avoiding partial Git installs that break
/// `#!/usr/bin/env` shebangs (`npm`, `pnpm`, etc.).
#[cfg(any(windows, test))]
fn pick_windows_bash_candidate(candidates: &[PathBuf]) -> Option<PathBuf> {
    if let Some(complete) = candidates
        .iter()
        .find(|candidate| candidate.is_file() && has_windows_bash_env_exe(candidate))
    {
        return Some(complete.clone());
    }
    candidates
        .iter()
        .find(|candidate| candidate.is_file())
        .cloned()
}

#[cfg(any(windows, test))]
fn has_windows_bash_env_exe(bash_path: &Path) -> bool {
    let Some(parent) = bash_path.parent() else {
        return false;
    };
    if parent.join("env.exe").is_file() {
        return true;
    }
    let parent_is_bin = parent
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("bin"));
    if parent_is_bin
        && let Some(root) = parent.parent()
        && root.join("usr").join("bin").join("env.exe").is_file()
    {
        return true;
    }
    false
}

fn resolve_pwsh_binary() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let candidate = dir.join("pwsh.exe");
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
        PathBuf::from("powershell")
    }

    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from("pwsh")
    }
}

/// Enforces OS-level descendant process-tree teardown on normal exit, timeout, cancel, or drop.
struct ProcessTreeGuard {
    pid: Option<u32>,
    #[cfg(windows)]
    win_job: Option<crate::win_job::WinJobHandle>,
    cleaned_up: bool,
}

impl ProcessTreeGuard {
    fn prepare() -> Result<Self, IsolationError> {
        Ok(Self {
            pid: None,
            #[cfg(windows)]
            win_job: Some(
                crate::win_job::WinJobHandle::new().map_err(|err| {
                    IsolationError::Spawn(format!("create Win32 Job Object: {err}"))
                })?,
            ),
            cleaned_up: false,
        })
    }

    fn attach_and_resume(
        &mut self,
        child: &mut tokio::process::Child,
    ) -> Result<(), IsolationError> {
        let child_pid = child.id();
        self.pid = child_pid;
        #[cfg(windows)]
        {
            let pid = child_pid.ok_or_else(|| {
                IsolationError::Spawn("spawned Windows child missing PID".to_owned())
            })?;
            let job = self.win_job.as_ref().ok_or_else(|| {
                IsolationError::Spawn("Win32 Job Object missing before attach".to_owned())
            })?;
            if let Err(err) = job.assign_and_resume_pid(pid) {
                let _ = child.start_kill();
                return Err(IsolationError::Spawn(format!(
                    "assign/resume Win32 Job Object for pid {pid}: {err}"
                )));
            }
        }
        #[cfg(not(windows))]
        let _ = child;
        Ok(())
    }

    async fn terminate_and_cleanup(&mut self, _force_fallback: bool) {
        if self.cleaned_up {
            return;
        }
        self.cleaned_up = true;

        #[cfg(windows)]
        {
            if let Some(job) = self.win_job.take() {
                job.terminate();
                drop(job);
            } else {
                kill_process_tree(self.pid).await;
            }
        }

        #[cfg(unix)]
        {
            kill_process_tree(self.pid).await;
        }
    }
}

impl Drop for ProcessTreeGuard {
    fn drop(&mut self) {
        if self.cleaned_up {
            return;
        }
        self.cleaned_up = true;

        #[cfg(unix)]
        if let Some(pid) = self.pid {
            let pgid = format!("-{pid}");
            let mut cmd = std::process::Command::new("kill");
            cmd.args(["-KILL", "--", &pgid])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            for (key, _) in std::env::vars_os() {
                if key
                    .to_string_lossy()
                    .to_ascii_uppercase()
                    .starts_with("CI_ROUTER_")
                {
                    cmd.env_remove(&key);
                }
            }
            let _ = cmd.status();
        }
    }
}

async fn kill_process_tree(pid: Option<u32>) {
    let Some(pid) = pid else {
        return;
    };

    #[cfg(target_os = "windows")]
    {
        let pid_str = pid.to_string();
        let mut cmd = Command::new("taskkill");
        cmd.args(["/T", "/F", "/PID", &pid_str])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(crate::win_job::CREATE_NO_WINDOW_FLAG)
            .kill_on_drop(true);
        strip_ci_router_env(&mut cmd);
        let _ = cmd.status().await;
    }

    #[cfg(unix)]
    {
        let pgid = format!("-{pid}");
        let mut term_cmd = Command::new("kill");
        term_cmd
            .args(["-TERM", "--", &pgid])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        strip_ci_router_env(&mut term_cmd);
        let term_status = term_cmd.status().await;

        if matches!(term_status, Ok(status) if status.success()) {
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        let mut kill_cmd = Command::new("kill");
        kill_cmd
            .args(["-KILL", "--", &pgid])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        strip_ci_router_env(&mut kill_cmd);
        let _ = kill_cmd.status().await;
    }
}

fn strip_ci_router_env(cmd: &mut Command) {
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("CI_ROUTER_")
        {
            cmd.env_remove(&key);
        }
    }
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

pub(crate) fn should_collect_artifacts(
    job: &DispatchJobPayload,
    conclusion: RunConclusion,
) -> bool {
    let when_matches = match job.artifacts.when {
        ArtifactWhen::Never => false,
        ArtifactWhen::Always => true,
        ArtifactWhen::Failure => {
            matches!(conclusion, RunConclusion::Failure | RunConclusion::TimedOut)
        }
    };
    when_matches && !job.artifacts.paths.is_empty()
}

/// Canonicalizes and verifies the repository root BEFORE running untrusted job steps so step
/// mutations (such as replacing `repo/` with a symlink) cannot shift the artifact containment root.
pub fn pin_repo_root(repo_dir: &Path) -> Result<PathBuf, IsolationError> {
    let meta = std::fs::symlink_metadata(repo_dir).map_err(|source| IsolationError::Io {
        context: "stat repo_dir",
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(IsolationError::ArtifactEscape(
            repo_dir.to_string_lossy().into_owned(),
        ));
    }
    let canon = std::fs::canonicalize(repo_dir).map_err(|source| IsolationError::Io {
        context: "canonicalize repo_dir",
        source,
    })?;
    let canon_meta = std::fs::symlink_metadata(&canon).map_err(|source| IsolationError::Io {
        context: "stat canonical repo_dir",
        source,
    })?;
    if canon_meta.file_type().is_symlink() || !canon_meta.file_type().is_dir() {
        return Err(IsolationError::ArtifactEscape(
            canon.to_string_lossy().into_owned(),
        ));
    }
    Ok(canon)
}

fn validate_archive_entry_name(name: &str) -> Result<(), IsolationError> {
    if name.is_empty()
        || name.starts_with('/')
        || name.contains('\\')
        || name.bytes().any(|b| b == 0 || b.is_ascii_control())
        || name
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(IsolationError::ArtifactEscape(format!(
            "unsafe artifact archive entry name: {name:?}"
        )));
    }
    Ok(())
}

fn open_artifact_file(path: &Path) -> Result<std::fs::File, IsolationError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).map_err(|source| IsolationError::Io {
        context: "open artifact file",
        source,
    })?;
    let meta = file.metadata().map_err(|source| IsolationError::Io {
        context: "stat opened artifact file",
        source,
    })?;
    if !meta.is_file() {
        return Err(IsolationError::ArtifactEscape(
            path.to_string_lossy().into_owned(),
        ));
    }
    Ok(file)
}

/// Safely collects configured artifact paths inside `pinned_repo_root` (a canonical repository
/// root pinned before job steps ran, rejecting path traversal and symlink escapes), masks secrets
/// inside them, bundles them into a `.zip` archive, and uploads it when configured.
pub async fn collect_and_upload_artifacts(
    job: &DispatchJobPayload,
    pinned_repo_root: &Path,
    conclusion: RunConclusion,
    worker_token: &str,
    http_client: &reqwest::Client,
    masker: &Arc<SecretMasker>,
) -> Result<Vec<ArtifactMeta>, IsolationError> {
    if !should_collect_artifacts(job, conclusion) {
        return Ok(Vec::new());
    }

    let pinned_repo_owned = pinned_repo_root.to_path_buf();
    let artifact_paths = job.artifacts.paths.clone();
    let masker = Arc::clone(masker);
    let Some((zip_bytes, sha256)) = tokio::task::spawn_blocking(move || {
        pack_artifacts_zip(
            &pinned_repo_owned,
            &artifact_paths,
            MAX_ARTIFACT_ARCHIVE_BYTES,
            &masker,
        )
    })
    .await
    .map_err(|err| IsolationError::ArtifactUpload(format!("artifact pack task failed: {err}")))??
    else {
        return Ok(Vec::new());
    };
    let size_bytes = zip_bytes.len() as u64;
    let artifact_name = "artifacts.zip".to_owned();

    if let Some(upload_url) = job
        .artifact_upload_url
        .as_deref()
        .filter(|u| !u.trim().is_empty())
    {
        let start = Instant::now();
        let resp = http_client
            .post(upload_url)
            .bearer_auth(worker_token)
            .header("Content-Type", "application/zip")
            .header("X-Artifact-Name", &artifact_name)
            .header("X-Artifact-Sha256", &sha256)
            .body(zip_bytes)
            .send()
            .await;

        let duration_ms = elapsed_ms(start);
        match resp {
            Ok(response) if response.status().is_success() => {
                obs::report_external_call(
                    "broker",
                    "upload_artifact",
                    "ok",
                    duration_ms,
                    &format!("uploaded {artifact_name} ({size_bytes} bytes)"),
                );
            }
            Ok(response) => {
                let status = response.status();
                obs::report_external_call(
                    "broker",
                    "upload_artifact",
                    "http_error",
                    duration_ms,
                    &format!("HTTP {status} uploading {artifact_name}"),
                );
                return Err(IsolationError::ArtifactUpload(format!(
                    "broker returned HTTP {status}"
                )));
            }
            Err(err) => {
                obs::report_external_call(
                    "broker",
                    "upload_artifact",
                    "network_error",
                    duration_ms,
                    &err.to_string(),
                );
                return Err(IsolationError::ArtifactUpload(err.to_string()));
            }
        }
    }

    Ok(vec![ArtifactMeta {
        name: artifact_name,
        size_bytes,
        sha256,
    }])
}

#[derive(Debug)]
struct ArtifactEntry {
    archive_name: String,
    path: PathBuf,
    expected_len: usize,
}

fn verify_pinned_repo_root(pinned_repo_root: &Path) -> Result<PathBuf, IsolationError> {
    let meta =
        std::fs::symlink_metadata(pinned_repo_root).map_err(|source| IsolationError::Io {
            context: "stat pinned repo root",
            source,
        })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(IsolationError::ArtifactEscape(
            pinned_repo_root.to_string_lossy().into_owned(),
        ));
    }
    let current_canon =
        std::fs::canonicalize(pinned_repo_root).map_err(|source| IsolationError::Io {
            context: "verify pinned repo root",
            source,
        })?;
    if current_canon != pinned_repo_root {
        return Err(IsolationError::ArtifactEscape(format!(
            "repository root shifted from {} to {}",
            pinned_repo_root.display(),
            current_canon.display()
        )));
    }
    Ok(current_canon)
}

fn collect_artifact_entries(
    pinned_repo_root: &Path,
    paths: &[String],
    max_bytes: usize,
) -> Result<Vec<ArtifactEntry>, IsolationError> {
    collect_artifact_entries_with_limits(
        pinned_repo_root,
        paths,
        max_bytes,
        MAX_ARTIFACT_ENTRIES,
        MAX_ARTIFACT_WALK_DEPTH,
    )
}

fn collect_artifact_entries_with_limits(
    pinned_repo_root: &Path,
    paths: &[String],
    max_bytes: usize,
    max_entries: usize,
    max_depth: usize,
) -> Result<Vec<ArtifactEntry>, IsolationError> {
    let canon_repo = verify_pinned_repo_root(pinned_repo_root)?;

    let mut entries: Vec<ArtifactEntry> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();
    let mut total_bytes: usize = ZIP_EOCD_BYTES;

    for raw in paths {
        let rel = Path::new(raw);
        if raw.trim().is_empty()
            || rel.is_absolute()
            || raw.bytes().any(|b| b == 0 || b.is_ascii_control())
        {
            return Err(IsolationError::ArtifactEscape(raw.clone()));
        }
        let mut initial_depth: usize = 0;
        for component in rel.components() {
            match component {
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(IsolationError::ArtifactEscape(raw.clone()));
                }
                Component::Normal(_) => {
                    initial_depth = initial_depth.saturating_add(1);
                }
                Component::CurDir => {}
            }
        }
        if initial_depth > max_depth {
            return Err(IsolationError::ArtifactUpload(format!(
                "artifact directory walk exceeded depth limit of {max_depth}"
            )));
        }

        let target = canon_repo.join(rel);
        let Ok(meta) = std::fs::symlink_metadata(&target) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            let canon = std::fs::canonicalize(&target)
                .map_err(|_| IsolationError::ArtifactEscape(raw.clone()))?;
            if !canon.starts_with(&canon_repo) {
                return Err(IsolationError::ArtifactEscape(raw.clone()));
            }
        }

        collect_entry_recursive(
            &canon_repo,
            &target,
            false,
            initial_depth,
            max_entries,
            max_depth,
            &mut entries,
            &mut seen,
            &mut visited_dirs,
            &mut total_bytes,
            max_bytes,
        )?;
    }

    Ok(entries)
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal recursive artifact walker passes accumulator state directly"
)]
fn collect_entry_recursive(
    canon_repo: &Path,
    current: &Path,
    parent_is_canonical_inside_repo: bool,
    depth: usize,
    max_entries: usize,
    max_depth: usize,
    out: &mut Vec<ArtifactEntry>,
    seen: &mut HashSet<String>,
    visited_dirs: &mut HashSet<PathBuf>,
    total_bytes: &mut usize,
    max_bytes: usize,
) -> Result<(), IsolationError> {
    let meta = std::fs::symlink_metadata(current).map_err(|source| IsolationError::Io {
        context: "stat artifact entry",
        source,
    })?;
    let is_symlink = meta.file_type().is_symlink();

    // Non-symlink regular files inside an already-canonicalized directory inside canon_repo
    // cannot escape canon_repo, avoiding a per-file canonicalize syscall.
    let canon = if parent_is_canonical_inside_repo && !is_symlink && meta.file_type().is_file() {
        current.to_path_buf()
    } else {
        let resolved = std::fs::canonicalize(current).map_err(|source| IsolationError::Io {
            context: "canonicalize artifact entry",
            source,
        })?;
        if !resolved.starts_with(canon_repo) {
            return Err(IsolationError::ArtifactEscape(
                current.to_string_lossy().into_owned(),
            ));
        }
        resolved
    };

    if meta.file_type().is_dir() || (is_symlink && canon.is_dir()) {
        if depth > max_depth {
            return Err(IsolationError::ArtifactUpload(format!(
                "artifact directory walk exceeded depth limit of {max_depth}"
            )));
        }
        if !visited_dirs.insert(canon.clone()) {
            return Ok(());
        }
        let read_dir = std::fs::read_dir(&canon).map_err(|source| IsolationError::Io {
            context: "read artifact directory",
            source,
        })?;
        for entry in read_dir {
            let entry = entry.map_err(|source| IsolationError::Io {
                context: "iterate artifact directory",
                source,
            })?;
            let child_path = entry.path();
            let child_is_dir = entry
                .file_type()
                .map(|ft| ft.is_dir() || ft.is_symlink())
                .unwrap_or(true);
            let next_depth = if child_is_dir {
                depth.saturating_add(1)
            } else {
                depth
            };
            collect_entry_recursive(
                canon_repo,
                &child_path,
                true,
                next_depth,
                max_entries,
                max_depth,
                out,
                seen,
                visited_dirs,
                total_bytes,
                max_bytes,
            )?;
        }
        return Ok(());
    }

    if meta.file_type().is_file() || (is_symlink && canon.is_file()) {
        let rel = canon
            .strip_prefix(canon_repo)
            .map_err(|_| IsolationError::ArtifactEscape(canon.to_string_lossy().into_owned()))?;
        let mut segments = Vec::new();
        for c in rel.components() {
            match c {
                Component::Normal(os) => segments.push(os.to_string_lossy().into_owned()),
                _ => {
                    return Err(IsolationError::ArtifactEscape(
                        canon.to_string_lossy().into_owned(),
                    ));
                }
            }
        }
        let archive_name = segments.join("/");
        validate_archive_entry_name(&archive_name)?;

        if !seen.insert(archive_name.clone()) {
            return Ok(());
        }

        if out.len() >= max_entries {
            return Err(IsolationError::ArtifactUpload(format!(
                "artifact file count exceeded limit of {max_entries} entries"
            )));
        }

        let file_len = if is_symlink {
            let target_meta = std::fs::metadata(&canon).map_err(|source| IsolationError::Io {
                context: "stat artifact file",
                source,
            })?;
            usize::try_from(target_meta.len()).unwrap_or(usize::MAX)
        } else {
            usize::try_from(meta.len()).unwrap_or(usize::MAX)
        };
        let entry_overhead = ZIP_ENTRY_FIXED_OVERHEAD
            .checked_add(archive_name.len().saturating_mul(2))
            .ok_or_else(|| {
                IsolationError::ArtifactUpload("artifact archive size overflow".to_owned())
            })?;
        let entry_total = entry_overhead.checked_add(file_len).ok_or_else(|| {
            IsolationError::ArtifactUpload("artifact archive size overflow".to_owned())
        })?;
        let remaining = max_bytes.saturating_sub(*total_bytes);
        if entry_total > remaining {
            return Err(IsolationError::ArtifactUpload(
                "artifact payload exceeded 100 MiB safety limit".to_owned(),
            ));
        }
        *total_bytes = total_bytes.saturating_add(entry_total);
        out.push(ArtifactEntry {
            archive_name,
            path: canon,
            expected_len: file_len,
        });
    }

    Ok(())
}

/// Masks secrets in archive names. Files that end up with the same name get a numeric suffix.
fn mask_archive_names(entries: &mut [ArtifactEntry], masker: &SecretMasker) {
    let mut taken = HashSet::new();
    let mut renamed = Vec::new();
    for (idx, entry) in entries.iter_mut().enumerate() {
        let masked = masker.mask_path(entry.archive_name.clone());
        if masked == entry.archive_name {
            taken.insert(masked);
        } else {
            entry.archive_name = masked;
            renamed.push(idx);
        }
    }
    for idx in renamed {
        let name = &mut entries[idx].archive_name;
        let base = name.clone();
        let file_start = base.rfind('/').map_or(0, |slash| slash + 1);
        let stem_end = base[file_start..]
            .rfind('.')
            .filter(|dot| *dot > 0)
            .map_or(base.len(), |dot| file_start + dot);
        let mut suffix = 0u32;
        while !taken.insert(name.clone()) {
            suffix += 1;
            *name = format!("{}-{suffix}{}", &base[..stem_end], &base[stem_end..]);
        }
    }
}

/// Two-phase single-buffer stored PKZIP packer that reads each file directly into the final
/// archive buffer while computing CRC-32 and incremental SHA-256 on L2-warm data.
fn pack_artifacts_zip(
    pinned_repo_root: &Path,
    paths: &[String],
    max_bytes: usize,
    masker: &SecretMasker,
) -> Result<Option<(Vec<u8>, String)>, IsolationError> {
    let mut entries = collect_artifact_entries(pinned_repo_root, paths, max_bytes)?;
    if entries.is_empty() {
        return Ok(None);
    }
    mask_archive_names(&mut entries, masker);

    let mut local_total: usize = 0;
    let mut central_total: usize = 0;
    for entry in &entries {
        validate_archive_entry_name(&entry.archive_name)?;
        if u16::try_from(entry.archive_name.len()).is_ok()
            && u32::try_from(entry.expected_len).is_ok()
        {
            local_total = local_total
                .saturating_add(30)
                .saturating_add(entry.archive_name.len())
                .saturating_add(entry.expected_len);
            central_total = central_total
                .saturating_add(46)
                .saturating_add(entry.archive_name.len());
        }
    }

    let mut archive = Vec::with_capacity(
        local_total
            .saturating_add(central_total)
            .saturating_add(ZIP_EOCD_BYTES)
            .min(max_bytes),
    );
    let mut central = Vec::with_capacity(central_total.min(max_bytes));
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let mut used_archive_bytes: usize = ZIP_EOCD_BYTES;
    let mut entry_count: u16 = 0;

    for entry in &entries {
        let name_bytes = entry.archive_name.as_bytes();
        let Ok(name_len) = u16::try_from(name_bytes.len()) else {
            continue;
        };
        let Ok(local_offset) = u32::try_from(archive.len()) else {
            continue;
        };
        let entry_overhead = ZIP_ENTRY_FIXED_OVERHEAD
            .checked_add(name_bytes.len().saturating_mul(2))
            .ok_or_else(|| {
                IsolationError::ArtifactUpload("artifact archive size overflow".to_owned())
            })?;
        let remaining_payload = max_bytes
            .checked_sub(used_archive_bytes.saturating_add(entry_overhead))
            .ok_or_else(|| {
                IsolationError::ArtifactUpload(
                    "artifact payload exceeded 100 MiB safety limit".to_owned(),
                )
            })?;

        let header_start = archive.len();
        // Local file header with placeholder CRC/size fields patched immediately after reading.
        archive.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        archive.extend_from_slice(&20u16.to_le_bytes()); // version needed
        archive.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 filename flag
        archive.extend_from_slice(&0u16.to_le_bytes()); // compression: stored
        archive.extend_from_slice(&0u16.to_le_bytes()); // mod time
        archive.extend_from_slice(&0u16.to_le_bytes()); // mod date
        archive.extend_from_slice(&0u32.to_le_bytes()); // crc placeholder (+14..+18)
        archive.extend_from_slice(&0u32.to_le_bytes()); // compressed size (+18..+22)
        archive.extend_from_slice(&0u32.to_le_bytes()); // uncompressed size (+22..+26)
        archive.extend_from_slice(&name_len.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes()); // extra len
        archive.extend_from_slice(name_bytes);

        let payload_start = archive.len();
        let read_limit = u64::try_from(remaining_payload)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let file = open_artifact_file(&entry.path)?;
        file.take(read_limit)
            .read_to_end(&mut archive)
            .map_err(|source| IsolationError::Io {
                context: "read artifact file",
                source,
            })?;

        let actual_len = archive.len().saturating_sub(payload_start);
        if actual_len > remaining_payload {
            return Err(IsolationError::ArtifactUpload(
                "artifact payload exceeded 100 MiB safety limit".to_owned(),
            ));
        }
        let Ok(size) = u32::try_from(actual_len) else {
            archive.truncate(header_start);
            continue;
        };
        used_archive_bytes = used_archive_bytes
            .saturating_add(entry_overhead)
            .saturating_add(actual_len);
        masker.mask_bytes(&mut archive[payload_start..]);

        let crc = crc32(&archive[payload_start..]);
        archive[header_start + 14..header_start + 18].copy_from_slice(&crc.to_le_bytes());
        archive[header_start + 18..header_start + 22].copy_from_slice(&size.to_le_bytes());
        archive[header_start + 22..header_start + 26].copy_from_slice(&size.to_le_bytes());
        hasher.update(&archive[header_start..]);

        // Central directory header
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name_bytes);

        entry_count = entry_count.saturating_add(1);
    }

    let central_offset = u32::try_from(archive.len()).unwrap_or(u32::MAX);
    let central_size = u32::try_from(central.len()).unwrap_or(u32::MAX);
    let tail_start = archive.len();
    archive.extend_from_slice(&central);

    archive.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&entry_count.to_le_bytes());
    archive.extend_from_slice(&entry_count.to_le_bytes());
    archive.extend_from_slice(&central_size.to_le_bytes());
    archive.extend_from_slice(&central_offset.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    hasher.update(&archive[tail_start..]);

    Ok(Some((archive, hex::encode(hasher.finalize()))))
}

#[cfg(test)]
fn gather_artifact_files(
    repo_dir: &Path,
    paths: &[String],
) -> Result<Vec<(String, Vec<u8>)>, IsolationError> {
    let pinned = pin_repo_root(repo_dir)?;
    gather_artifact_files_with_limit(&pinned, paths, MAX_ARTIFACT_ARCHIVE_BYTES)
}

#[cfg(test)]
fn gather_artifact_files_with_limit(
    pinned_repo_root: &Path,
    paths: &[String],
    max_bytes: usize,
) -> Result<Vec<(String, Vec<u8>)>, IsolationError> {
    let entries = collect_artifact_entries(pinned_repo_root, paths, max_bytes)?;
    let mut files = Vec::with_capacity(entries.len());
    let mut used_archive_bytes = ZIP_EOCD_BYTES;
    for entry in entries {
        let entry_overhead =
            ZIP_ENTRY_FIXED_OVERHEAD.saturating_add(entry.archive_name.len().saturating_mul(2));
        let remaining = max_bytes
            .checked_sub(used_archive_bytes.saturating_add(entry_overhead))
            .ok_or_else(|| {
                IsolationError::ArtifactUpload(
                    "artifact payload exceeded 100 MiB safety limit".to_owned(),
                )
            })?;
        let read_limit = u64::try_from(remaining)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let file = open_artifact_file(&entry.path)?;
        let mut bytes = Vec::with_capacity(entry.expected_len.min(1024 * 1024));
        file.take(read_limit)
            .read_to_end(&mut bytes)
            .map_err(|source| IsolationError::Io {
                context: "read artifact file",
                source,
            })?;
        if bytes.len() > remaining {
            return Err(IsolationError::ArtifactUpload(
                "artifact payload exceeded 100 MiB safety limit".to_owned(),
            ));
        }
        used_archive_bytes = used_archive_bytes
            .saturating_add(entry_overhead)
            .saturating_add(bytes.len());
        files.push((entry.archive_name, bytes));
    }
    Ok(files)
}

/// Removes an ephemeral job directory while leaving `cache_root` intact.
pub async fn cleanup_job_dir(job_dir: &Path) -> Result<(), IsolationError> {
    let mut last_err = None;
    for delay_ms in [120_u64, 250, 500, 0] {
        let target = job_dir.to_path_buf();
        let res = tokio::task::spawn_blocking(move || remove_dir_all_with_repair(&target))
            .await
            .map_err(std::io::Error::other)
            .and_then(|inner| inner);
        match res {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
            }
        }
    }
    if let Some(source) = last_err {
        return Err(IsolationError::Io {
            context: "remove ephemeral job directory",
            source,
        });
    }
    Ok(())
}

fn ignore_not_found(res: std::io::Result<()>) -> std::io::Result<()> {
    match res {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(windows)]
fn is_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[cfg(windows)]
fn remove_link_entry(path: &Path, meta: &std::fs::Metadata) -> std::io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
    if (meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        ignore_not_found(std::fs::remove_dir(path))
    } else {
        ignore_not_found(std::fs::remove_file(path))
    }
}

#[cfg(not(windows))]
fn remove_link_entry(path: &Path, _meta: &std::fs::Metadata) -> std::io::Result<()> {
    ignore_not_found(std::fs::remove_file(path))
}

/// Keeps `std::fs::remove_dir_all` as the sole deleter of directory contents so its handle-based
/// traversal (TOCTOU symlink-swap protection, deep Unix paths, Windows read-only links) stays
/// intact. Only when it fails with `PermissionDenied` does a no-follow repair pass unblock
/// Windows `DENY(RD)` junctions (such as `INetCache\Content.IE5`) or owner-locked Unix dirs.
fn remove_dir_all_with_repair(root: &Path) -> std::io::Result<()> {
    let meta = match std::fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if is_reparse_or_symlink(&meta) {
        return match remove_link_entry(root, &meta) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                ignore_not_found(std::fs::remove_dir_all(root))
            }
            Err(err) => Err(err),
        };
    }
    if !meta.is_dir() {
        return ignore_not_found(std::fs::remove_file(root));
    }

    match std::fs::remove_dir_all(root) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            repair_unremovable_tree(root);
            ignore_not_found(std::fs::remove_dir_all(root))
        }
        Err(err) => Err(err),
    }
}

/// Repairs permission blockers under `root` without deleting any regular file or real directory:
/// - Windows: unlinks reparse-point/junction entries via `RemoveDirectoryW`/`DeleteFileW` so
///   `Everyone:(DENY)(RD)` junctions are cleared without requesting `FILE_LIST_DIRECTORY`.
/// - Unix: adds `u+rwx` (`0700`) only to real directories (never files or symlinks) so
///   `0400`/`0500`/`0600`/`0000` directories can be unlinked without mutating hard-linked files.
fn repair_unremovable_tree(root: &Path) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(meta) = std::fs::symlink_metadata(&dir) else {
            continue;
        };
        if is_reparse_or_symlink(&meta) || !meta.is_dir() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode();
            if (mode & 0o700) != 0o700 {
                let _ =
                    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode | 0o700));
            }
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let child = entry.path();
            #[cfg(windows)]
            {
                use std::os::windows::fs::FileTypeExt;
                if let Ok(ft) = entry.file_type() {
                    if ft.is_symlink_dir() {
                        let _ = std::fs::remove_dir(&child);
                        continue;
                    }
                    if ft.is_symlink_file() {
                        let _ = std::fs::remove_file(&child);
                        continue;
                    }
                }
            }
            let Ok(child_meta) = std::fs::symlink_metadata(&child) else {
                continue;
            };
            if is_reparse_or_symlink(&child_meta) {
                #[cfg(windows)]
                let _ = remove_link_entry(&child, &child_meta);
                continue;
            }
            if child_meta.is_dir() {
                stack.push(child);
            }
        }
    }
}

pub(crate) fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let n = (b0 << 16) | (b1 << 8) | b2;

        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Pure safe Rust stored-mode PKZIP archive writer (method 0, standard CRC-32).
#[cfg(test)]
fn build_stored_zip(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut local_total: usize = 0;
    let mut central_total: usize = 0;
    for (name, data) in entries {
        if u16::try_from(name.len()).is_ok() && u32::try_from(data.len()).is_ok() {
            local_total = local_total
                .saturating_add(30)
                .saturating_add(name.len())
                .saturating_add(data.len());
            central_total = central_total.saturating_add(46).saturating_add(name.len());
        }
    }
    let mut archive =
        Vec::with_capacity(local_total.saturating_add(central_total).saturating_add(22));
    let mut central = Vec::with_capacity(central_total);
    let mut entry_count: u16 = 0;

    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let Ok(name_len) = u16::try_from(name_bytes.len()) else {
            continue;
        };
        let Ok(size) = u32::try_from(data.len()) else {
            continue;
        };
        let Ok(local_offset) = u32::try_from(archive.len()) else {
            continue;
        };
        let crc = crc32(data);

        // Local file header
        archive.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        archive.extend_from_slice(&20u16.to_le_bytes()); // version needed
        archive.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 filename flag
        archive.extend_from_slice(&0u16.to_le_bytes()); // compression: stored
        archive.extend_from_slice(&0u16.to_le_bytes()); // mod time
        archive.extend_from_slice(&0u16.to_le_bytes()); // mod date
        archive.extend_from_slice(&crc.to_le_bytes());
        archive.extend_from_slice(&size.to_le_bytes());
        archive.extend_from_slice(&size.to_le_bytes());
        archive.extend_from_slice(&name_len.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes()); // extra len
        archive.extend_from_slice(name_bytes);
        archive.extend_from_slice(data);

        // Central directory header
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        central.extend_from_slice(&0u16.to_le_bytes()); // stored
        central.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central.extend_from_slice(&0u16.to_le_bytes()); // mod date
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central.extend_from_slice(&0u16.to_le_bytes()); // disk number
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name_bytes);

        entry_count = entry_count.saturating_add(1);
    }

    let central_offset = u32::try_from(archive.len()).unwrap_or(u32::MAX);
    let central_size = u32::try_from(central.len()).unwrap_or(u32::MAX);
    archive.extend_from_slice(&central);

    // End of central directory record
    archive.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes()); // disk number
    archive.extend_from_slice(&0u16.to_le_bytes()); // start disk
    archive.extend_from_slice(&entry_count.to_le_bytes());
    archive.extend_from_slice(&entry_count.to_le_bytes());
    archive.extend_from_slice(&central_size.to_le_bytes());
    archive.extend_from_slice(&central_offset.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes()); // comment len

    archive
}

const CRC32_TABLES: [[u32; 256]; 8] = {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut t = 1;
    while t < 8 {
        let mut j = 0;
        while j < 256 {
            let prev = tables[t - 1][j];
            tables[t][j] = (prev >> 8) ^ tables[0][(prev & 0xff) as usize];
            j += 1;
        }
        t += 1;
    }
    tables
};

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    let (chunks, remainder) = data.as_chunks::<8>();
    for chunk in chunks {
        let lo = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) ^ crc;
        let hi = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        crc = CRC32_TABLES[7][(lo & 0xff) as usize]
            ^ CRC32_TABLES[6][((lo >> 8) & 0xff) as usize]
            ^ CRC32_TABLES[5][((lo >> 16) & 0xff) as usize]
            ^ CRC32_TABLES[4][((lo >> 24) & 0xff) as usize]
            ^ CRC32_TABLES[3][(hi & 0xff) as usize]
            ^ CRC32_TABLES[2][((hi >> 8) & 0xff) as usize]
            ^ CRC32_TABLES[1][((hi >> 16) & 0xff) as usize]
            ^ CRC32_TABLES[0][((hi >> 24) & 0xff) as usize];
    }
    for &byte in remainder {
        crc = CRC32_TABLES[0][((crc ^ u32::from(byte)) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

#[cfg(test)]
fn sha256_hex(input: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(input))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ci_router_protocol::config::{ArtifactConfig, JobTier};
    use std::collections::{BTreeMap, HashMap};
    use std::sync::Mutex;
    use tempfile::TempDir;
    use uuid::Uuid;

    #[test]
    fn isolated_env_strips_secrets_and_sets_sandbox_and_caches() {
        let host_env = vec![
            ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
            ("GH_TOKEN".to_owned(), "ghp_secret1".to_owned()),
            ("GITHUB_TOKEN".to_owned(), "ghs_secret2".to_owned()),
            ("CLOUDFLARE_API_TOKEN".to_owned(), "cf_secret3".to_owned()),
            ("CF_ACCOUNT_ID".to_owned(), "cf_acct".to_owned()),
            ("OPENAI_API_KEY".to_owned(), "sk-secret4".to_owned()),
            ("ANTHROPIC_API_KEY".to_owned(), "sk-ant-5".to_owned()),
            ("GEMINI_API_KEY".to_owned(), "gem-6".to_owned()),
            ("AWS_SECRET_ACCESS_KEY".to_owned(), "aws-7".to_owned()),
            ("SSH_AUTH_SOCK".to_owned(), "/tmp/agent.sock".to_owned()),
            ("SSH_AGENT_PID".to_owned(), "1234".to_owned()),
            ("CI_ROUTER_SECRET".to_owned(), "internal".to_owned()),
            (
                "CI_ROUTER_WORKER_TOKEN".to_owned(),
                "worker-bearer-secret".to_owned(),
            ),
            ("GIT_CONFIG_COUNT".to_owned(), "1".to_owned()),
            ("GIT_CONFIG_KEY_0".to_owned(), "http.extraheader".to_owned()),
            (
                "GIT_CONFIG_VALUE_0".to_owned(),
                "AUTHORIZATION: basic leaked".to_owned(),
            ),
            ("UNRELATED_HOST_VAR".to_owned(), "nope".to_owned()),
            ("LANG".to_owned(), "en_US.UTF-8".to_owned()),
            ("HOME".to_owned(), "/Users/host".to_owned()),
            (
                "LOCALAPPDATA".to_owned(),
                "/Users/host/AppData/Local".to_owned(),
            ),
        ];

        let job_dir = Path::new("/work/job-1");
        let cache_root = Path::new("/cache");
        let env = build_isolated_env(job_dir, cache_root, &host_env);
        let map: HashMap<String, String> = env.into_iter().collect();

        for secret in [
            "GH_TOKEN",
            "GITHUB_TOKEN",
            "CLOUDFLARE_API_TOKEN",
            "CF_ACCOUNT_ID",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "GEMINI_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "SSH_AUTH_SOCK",
            "SSH_AGENT_PID",
            "CI_ROUTER_SECRET",
            "CI_ROUTER_WORKER_TOKEN",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_0",
            "UNRELATED_HOST_VAR",
        ] {
            assert!(
                !map.contains_key(secret),
                "expected secret env {secret} to be stripped"
            );
        }

        assert_eq!(map.get("PATH").map(String::as_str), Some("/usr/bin:/bin"));
        assert_eq!(map.get("LANG").map(String::as_str), Some("en_US.UTF-8"));
        assert_eq!(
            map.get("HOME").map(String::as_str),
            Some(job_dir.join("home").to_string_lossy().as_ref())
        );
        assert_eq!(
            map.get("GIT_CONFIG_GLOBAL").map(String::as_str),
            Some(
                job_dir
                    .join("config")
                    .join("gitconfig")
                    .to_string_lossy()
                    .as_ref()
            )
        );
        assert_eq!(
            map.get("GIT_CONFIG_NOSYSTEM").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            map.get("GIT_TERMINAL_PROMPT").map(String::as_str),
            Some("0")
        );
        assert_eq!(
            map.get("RUSTUP_HOME").map(String::as_str),
            Some(
                Path::new("/Users/host")
                    .join(".rustup")
                    .to_string_lossy()
                    .as_ref()
            )
        );
        assert_eq!(
            map.get("CARGO_HOME").map(String::as_str),
            Some(cache_root.join("cargo").to_string_lossy().as_ref())
        );
        assert_eq!(
            map.get("COREPACK_HOME").map(String::as_str),
            Some(cache_root.join("corepack").to_string_lossy().as_ref())
        );
        assert_eq!(
            map.get("LOCALAPPDATA").map(String::as_str),
            Some(
                job_dir
                    .join("appdata")
                    .join("local")
                    .to_string_lossy()
                    .as_ref()
            )
        );

        let explicit_rustup = vec![
            ("HOME".to_owned(), "/Users/host".to_owned()),
            (
                "RUSTUP_HOME".to_owned(),
                "/opt/toolchains/rustup".to_owned(),
            ),
            ("RUSTUP_TOOLCHAIN".to_owned(), "nightly".to_owned()),
        ];
        let explicit_map: HashMap<String, String> =
            build_isolated_env(job_dir, cache_root, &explicit_rustup)
                .into_iter()
                .collect();
        assert_eq!(
            explicit_map.get("RUSTUP_HOME").map(String::as_str),
            Some("/opt/toolchains/rustup")
        );
        assert!(
            !explicit_map.contains_key("RUSTUP_TOOLCHAIN"),
            "RUSTUP_TOOLCHAIN must not override repo rust-toolchain.toml"
        );

        let blank_rustup = vec![
            ("HOME".to_owned(), "/Users/host".to_owned()),
            ("RUSTUP_HOME".to_owned(), "   ".to_owned()),
        ];
        let blank_map: HashMap<String, String> =
            build_isolated_env(job_dir, cache_root, &blank_rustup)
                .into_iter()
                .collect();
        assert_eq!(
            blank_map.get("RUSTUP_HOME").map(String::as_str),
            Some(
                Path::new("/Users/host")
                    .join(".rustup")
                    .to_string_lossy()
                    .as_ref()
            )
        );
        assert_eq!(
            map.get("COREPACK_ENABLE_DOWNLOAD_PROMPT")
                .map(String::as_str),
            Some("0")
        );
        assert_eq!(map.get("CI").map(String::as_str), Some("true"));
        assert_eq!(map.get("CI_ROUTER").map(String::as_str), Some("1"));
        assert_eq!(
            map.get("PNPM_CONFIG_STORE_DIR").map(String::as_str),
            Some(cache_root.join("pnpm-store").to_string_lossy().as_ref())
        );
        assert_eq!(
            map.get("npm_config_cache").map(String::as_str),
            Some(cache_root.join("npm-cache").to_string_lossy().as_ref())
        );
        assert_eq!(
            map.get("electron_config_cache").map(String::as_str),
            Some(cache_root.join("electron").to_string_lossy().as_ref())
        );
        assert_eq!(
            map.get("ELECTRON_CACHE").map(String::as_str),
            Some(cache_root.join("electron").to_string_lossy().as_ref())
        );
        assert_eq!(
            map.get("ELECTRON_BUILDER_CACHE").map(String::as_str),
            Some(
                cache_root
                    .join("electron-builder")
                    .to_string_lossy()
                    .as_ref()
            )
        );
        assert_eq!(
            map.get("PIP_CACHE_DIR").map(String::as_str),
            Some(cache_root.join("pip").to_string_lossy().as_ref())
        );
        assert_eq!(
            map.get("PLAYWRIGHT_BROWSERS_PATH").map(String::as_str),
            Some(cache_root.join("ms-playwright").to_string_lossy().as_ref())
        );
        assert_eq!(
            map.get("CARGO_HOME").map(String::as_str),
            Some(cache_root.join("cargo").to_string_lossy().as_ref())
        );
    }

    #[test]
    fn base64_and_sha256_match_standard_vectors() {
        assert_eq!(
            base64_encode(b"x-access-token:abc"),
            "eC1hY2Nlc3MtdG9rZW46YWJj"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn stored_zip_and_artifact_path_escape_guard() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let sub = dir.path().join("out");
        std::fs::create_dir_all(&sub)?;
        std::fs::write(sub.join("report.txt"), b"hello artifact")?;

        let files = gather_artifact_files(dir.path(), &["out".to_owned()])?;
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].0, "out/report.txt");
        let zip = build_stored_zip(&files);
        assert!(zip.starts_with(b"PK\x03\x04"));

        let escape = gather_artifact_files(dir.path(), &["../outside.txt".to_owned()]);
        assert!(matches!(escape, Err(IsolationError::ArtifactEscape(_))));
        Ok(())
    }

    pub(crate) fn init_sample_git_repo(dir: &Path) -> Result<String, Box<dyn std::error::Error>> {
        let run = |args: &[&str]| -> Result<String, Box<dyn std::error::Error>> {
            let out = std::process::Command::new("git")
                .current_dir(dir)
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .env_remove("GIT_INDEX_FILE")
                .env_remove("GIT_COMMON_DIR")
                .env_remove("GIT_OBJECT_DIRECTORY")
                .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
                .args(args)
                .output()?;
            if !out.status.success() {
                return Err(format!(
                    "git {:?} failed: {}",
                    args,
                    String::from_utf8_lossy(&out.stderr)
                )
                .into());
            }
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
        };

        run(&["init", "-b", "main"])?;
        run(&["config", "user.name", "CI Test"])?;
        run(&["config", "user.email", "ci@example.com"])?;
        std::fs::write(dir.join("hello.txt"), "from-local-repo\n")?;
        run(&["add", "hello.txt"])?;
        run(&["commit", "-m", "initial commit"])?;
        let sha = run(&["rev-parse", "HEAD"])?;
        Ok(sha)
    }

    #[tokio::test]
    async fn local_checkout_and_multistep_execution_streams_logs_and_handles_failure()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let origin_dir = tmp.path().join("origin");
        std::fs::create_dir_all(&origin_dir)?;
        let sha = init_sample_git_repo(&origin_dir)?;

        let job_dir = tmp.path().join("job-ok");
        let cache_dir = tmp.path().join("cache");

        let job = DispatchJobPayload {
            run_id: Uuid::new_v4(),
            repo_full_name: "owner/demo".to_owned(),
            clone_url: origin_dir.to_string_lossy().into_owned(),
            checkout_ref: "main".to_owned(),
            commit_sha: sha.clone(),
            base_sha: None,
            check_name: "ci-router / check".to_owned(),
            tier: JobTier::Light,
            shell: ShellKind::Bash,
            steps: vec![
                "cat hello.txt && echo err-line >&2".to_owned(),
                "echo second-step && mkdir -p logs && echo ok > logs/out.txt".to_owned(),
            ],
            env: BTreeMap::new(),
            event_kind: Some(TriggerKind::Push),
            pr_number: None,
            timeout_minutes: 5,
            artifacts: ArtifactConfig {
                when: ArtifactWhen::Always,
                paths: vec!["logs".to_owned()],
            },
            clone_token: None,
            artifact_upload_url: None,
            is_deploy: false,
            secret_env: BTreeMap::new(),
        };

        let mut checkout_logs = Vec::new();
        let (_checkout_cancel_tx, mut checkout_cancel_rx) = watch::channel(None);
        let repo_dir = prepare_and_checkout(
            &job,
            &job_dir,
            &cache_dir,
            Duration::from_secs(30),
            &mut checkout_cancel_rx,
            |stream, line| {
                checkout_logs.push((stream, line));
            },
        )
        .await?;
        assert!(repo_dir.join("hello.txt").is_file());
        assert!(!checkout_logs.is_empty());
        let git_config = std::fs::read_to_string(repo_dir.join(".git").join("config"))?;
        assert!(!git_config.to_ascii_lowercase().contains("authorization"));
        assert!(!git_config.to_ascii_lowercase().contains("extraheader"));

        let host_env: Vec<(String, String)> = std::env::vars().collect();
        let iso_env = build_isolated_env(&job_dir, &cache_dir, &host_env);
        let (_cancel_tx, cancel_rx) = watch::channel(None);
        let events = Arc::new(Mutex::new(Vec::new()));
        let events_clone = Arc::clone(&events);

        let outcome = run_job_steps(&job, &repo_dir, &iso_env, cancel_rx, move |evt| {
            if let Ok(mut guard) = events_clone.lock() {
                guard.push(evt);
            }
        })
        .await?;

        assert_eq!(outcome.conclusion, RunConclusion::Success);

        let collected = events.lock().map_err(|_| "poisoned")?.clone();
        let has_stdout = collected.iter().any(|e| {
            matches!(
                e,
                WorkerToBroker::LogChunk {
                    stream: LogStream::Stdout,
                    text,
                    ..
                } if text.contains("from-local-repo")
            )
        });
        let has_stderr = collected.iter().any(|e| {
            matches!(
                e,
                WorkerToBroker::LogChunk {
                    stream: LogStream::Stderr,
                    text,
                    ..
                } if text.contains("err-line")
            )
        });
        let step_finished_count = collected
            .iter()
            .filter(|e| matches!(e, WorkerToBroker::StepFinished { exit_code: 0, .. }))
            .count();
        assert!(has_stdout, "expected stdout chunk from checked out file");
        assert!(has_stderr, "expected stderr chunk");
        assert_eq!(step_finished_count, 2);

        // Verify monotonic log chunk sequences.
        let seqs: Vec<u64> = collected
            .iter()
            .filter_map(|e| match e {
                WorkerToBroker::LogChunk { seq, .. } => Some(*seq),
                _ => None,
            })
            .collect();
        assert!(seqs.windows(2).all(|w| w[0] < w[1]));

        // Verify artifact collection works without upload URL.
        let pinned_repo = pin_repo_root(&repo_dir)?;
        let client = reqwest::Client::new();
        let artifacts = collect_and_upload_artifacts(
            &job,
            &pinned_repo,
            outcome.conclusion,
            "tok",
            &client,
            &Arc::new(SecretMasker::default()),
        )
        .await?;
        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts[0].name, "artifacts.zip");
        assert!(artifacts[0].size_bytes > 0);
        assert_eq!(artifacts[0].sha256.len(), 64);

        // Verify non-zero exit fails immediately without running subsequent steps.
        let failing_job = DispatchJobPayload {
            steps: vec![
                "echo failing-now && exit 7".to_owned(),
                "echo should-not-run".to_owned(),
            ],
            ..job.clone()
        };
        let (_cancel_tx2, cancel_rx2) = watch::channel(None);
        let fail_events = Arc::new(Mutex::new(Vec::new()));
        let fail_events_clone = Arc::clone(&fail_events);
        let fail_outcome =
            run_job_steps(&failing_job, &repo_dir, &iso_env, cancel_rx2, move |evt| {
                if let Ok(mut guard) = fail_events_clone.lock() {
                    guard.push(evt);
                }
            })
            .await?;
        assert_eq!(fail_outcome.conclusion, RunConclusion::Failure);
        let fail_collected = fail_events.lock().map_err(|_| "poisoned")?.clone();
        assert!(fail_collected.iter().any(|e| matches!(
            e,
            WorkerToBroker::StepFinished {
                step_index: 0,
                exit_code: 7,
                ..
            }
        )));
        assert!(
            !fail_collected
                .iter()
                .any(|e| matches!(e, WorkerToBroker::StepStarted { step_index: 1, .. }))
        );

        // Cleanup preserves cache_dir while deleting job_dir.
        cleanup_job_dir(&job_dir).await?;
        assert!(!job_dir.exists());
        assert!(cache_dir.exists());
        Ok(())
    }

    #[tokio::test]
    async fn cancellation_kills_sleeping_subprocess_promptly()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let job_dir = tmp.path().join("job-cancel");
        let cache_dir = tmp.path().join("cache");
        let repo_dir = job_dir.join("repo");
        tokio::fs::create_dir_all(&repo_dir).await?;
        tokio::fs::create_dir_all(job_dir.join("home")).await?;
        tokio::fs::create_dir_all(job_dir.join("config")).await?;
        tokio::fs::create_dir_all(job_dir.join("tmp")).await?;

        let job = DispatchJobPayload {
            run_id: Uuid::new_v4(),
            repo_full_name: "owner/sleep".to_owned(),
            clone_url: String::new(),
            checkout_ref: "main".to_owned(),
            commit_sha: String::new(),
            base_sha: None,
            check_name: "ci-router / check".to_owned(),
            tier: JobTier::Light,
            shell: ShellKind::Bash,
            steps: vec!["echo starting-sleep; sleep 30".to_owned()],
            env: BTreeMap::new(),
            event_kind: None,
            pr_number: None,
            timeout_minutes: 5,
            artifacts: ArtifactConfig::default(),
            clone_token: None,
            artifact_upload_url: None,
            is_deploy: false,
            secret_env: BTreeMap::new(),
        };

        let host_env: Vec<(String, String)> = std::env::vars().collect();
        let iso_env = build_isolated_env(&job_dir, &cache_dir, &host_env);
        let (cancel_tx, cancel_rx) = watch::channel(None);

        let start = Instant::now();
        let cancel_handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(350)).await;
            let _ = cancel_tx.send(Some("operator force-cancel".to_owned()));
        });

        let outcome = run_job_steps(&job, &repo_dir, &iso_env, cancel_rx, |_| {}).await?;
        let _ = cancel_handle.await;

        assert_eq!(outcome.conclusion, RunConclusion::Cancelled);
        assert!(
            start.elapsed() < Duration::from_secs(6),
            "expected prompt cancellation, elapsed {:?}",
            start.elapsed()
        );
        Ok(())
    }

    #[tokio::test]
    async fn artifact_upload_sends_bearer_token_and_zip_payload()
    -> Result<(), Box<dyn std::error::Error>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = TempDir::new()?;
        std::fs::write(dir.path().join("trace.log"), b"failure trace data")?;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.map_err(|e| e.to_string())?;
            let mut buf = vec![0u8; 4096];
            let n = socket.read(&mut buf).await.map_err(|e| e.to_string())?;
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            socket.write_all(resp).await.map_err(|e| e.to_string())?;
            Ok::<String, String>(req)
        });

        let run_id = Uuid::new_v4();
        let job = DispatchJobPayload {
            run_id,
            repo_full_name: "owner/demo".to_owned(),
            clone_url: String::new(),
            checkout_ref: "main".to_owned(),
            commit_sha: String::new(),
            base_sha: None,
            check_name: "check".to_owned(),
            tier: JobTier::Light,
            shell: ShellKind::Bash,
            steps: vec!["false".to_owned()],
            env: BTreeMap::new(),
            event_kind: None,
            pr_number: None,
            timeout_minutes: 5,
            artifacts: ArtifactConfig {
                when: ArtifactWhen::Failure,
                paths: vec!["trace.log".to_owned()],
            },
            clone_token: None,
            artifact_upload_url: Some(format!(
                "http://{addr}/worker/runs/{run_id}/artifacts/artifacts.zip"
            )),
            is_deploy: false,
            secret_env: BTreeMap::new(),
        };

        let pinned_dir = pin_repo_root(dir.path())?;
        let client = reqwest::Client::new();
        let skipped = collect_and_upload_artifacts(
            &job,
            &pinned_dir,
            RunConclusion::Success,
            "tok-abc",
            &client,
            &Arc::new(SecretMasker::default()),
        )
        .await?;
        assert!(skipped.is_empty());

        let uploaded = collect_and_upload_artifacts(
            &job,
            &pinned_dir,
            RunConclusion::Failure,
            "tok-abc",
            &client,
            &Arc::new(SecretMasker::default()),
        )
        .await?;
        assert_eq!(uploaded.len(), 1);
        assert_eq!(uploaded[0].name, "artifacts.zip");

        let raw_req = server.await??;
        let lower = raw_req.to_ascii_lowercase();
        assert!(raw_req.starts_with(&format!(
            "POST /worker/runs/{run_id}/artifacts/artifacts.zip "
        )));
        assert!(lower.contains("authorization: bearer tok-abc"));
        assert!(lower.contains("content-type: application/zip"));
        assert!(lower.contains(&format!("x-artifact-sha256: {}", uploaded[0].sha256)));
        Ok(())
    }

    #[test]
    fn git_command_passes_auth_via_env_only_never_in_argv() -> Result<(), IsolationError> {
        let token = "ghs_super_secret_clone_token_987654";
        let auth_val = build_git_basic_auth_value(token);
        let auth_key = git_auth_config_key("https://github.com/owner/repo.git")?;
        assert_eq!(auth_key, "http.https://github.com/.extraheader");
        let encoded = base64_encode(format!("x-access-token:{token}").as_bytes());
        assert_eq!(auth_val, format!("AUTHORIZATION: basic {encoded}"));

        let base_env = vec![
            ("PATH".to_owned(), "/usr/bin".to_owned()),
            ("GIT_CONFIG_COUNT".to_owned(), "99".to_owned()),
            ("GIT_CONFIG_KEY_0".to_owned(), "stale.key".to_owned()),
            ("GIT_CONFIG_VALUE_0".to_owned(), "stale.val".to_owned()),
        ];

        let fetch_cmd = build_git_command(
            Path::new("/tmp/repo"),
            &base_env,
            &["fetch", "--no-tags", "--depth=1", "--", "origin", "main"],
            Some((&auth_key, &auth_val)),
        );
        let std_fetch = fetch_cmd.as_std();
        let argv: Vec<String> = std_fetch
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            argv,
            vec!["fetch", "--no-tags", "--depth=1", "--", "origin", "main"]
        );
        for arg in &argv {
            assert!(!arg.contains(token), "raw token leaked into git argv");
            assert!(
                !arg.contains(&encoded),
                "encoded token leaked into git argv"
            );
            assert!(
                !arg.contains("extraheader"),
                "extraheader leaked into git argv"
            );
            assert_ne!(arg, "-c", "unexpected -c flag in git argv");
        }

        let fetch_env: HashMap<String, String> = std_fetch
            .get_envs()
            .filter_map(|(k, v)| {
                v.map(|val| {
                    (
                        k.to_string_lossy().into_owned(),
                        val.to_string_lossy().into_owned(),
                    )
                })
            })
            .collect();
        assert_eq!(
            fetch_env.get("GIT_CONFIG_COUNT").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            fetch_env.get("GIT_CONFIG_KEY_0").map(String::as_str),
            Some("http.https://github.com/.extraheader")
        );
        assert_eq!(
            fetch_env.get("GIT_CONFIG_VALUE_0").map(String::as_str),
            Some(auth_val.as_str())
        );

        let checkout_cmd = build_git_command(
            Path::new("/tmp/repo"),
            &base_env,
            &["checkout", "--force", "--detach", "FETCH_HEAD", "--"],
            None,
        );
        let checkout_env: HashMap<String, String> = checkout_cmd
            .as_std()
            .get_envs()
            .filter_map(|(k, v)| {
                v.map(|val| {
                    (
                        k.to_string_lossy().into_owned(),
                        val.to_string_lossy().into_owned(),
                    )
                })
            })
            .collect();
        assert!(!checkout_env.contains_key("GIT_CONFIG_COUNT"));
        assert!(!checkout_env.contains_key("GIT_CONFIG_KEY_0"));
        assert!(!checkout_env.contains_key("GIT_CONFIG_VALUE_0"));
        Ok(())
    }

    #[tokio::test]
    async fn prepare_and_checkout_aborts_promptly_on_cancel_and_timeout()
    -> Result<(), Box<dyn std::error::Error>> {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        // Accept connections and keep them open without replying so `git fetch` blocks.
        let stall_server = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket);
            }
        });

        let tmp = TempDir::new()?;
        let cache_dir = tmp.path().join("cache");
        let base_job = DispatchJobPayload {
            run_id: Uuid::new_v4(),
            repo_full_name: "owner/stalled".to_owned(),
            clone_url: format!("http://{addr}/owner/stalled.git"),
            checkout_ref: "main".to_owned(),
            commit_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            base_sha: None,
            check_name: "check".to_owned(),
            tier: JobTier::Light,
            shell: ShellKind::Bash,
            steps: vec!["true".to_owned()],
            env: BTreeMap::new(),
            event_kind: None,
            pr_number: None,
            timeout_minutes: 5,
            artifacts: ArtifactConfig::default(),
            clone_token: Some("ghs_never_leak_token".to_owned()),
            artifact_upload_url: None,
            is_deploy: false,
            secret_env: BTreeMap::new(),
        };

        // 1. Cancellation during git fetch aborts promptly.
        let (cancel_tx, mut cancel_rx) = watch::channel(None);
        let cancel_trigger = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let _ = cancel_tx.send(Some("user cancelled checkout".to_owned()));
        });
        let cancel_start = Instant::now();
        let cancel_res = prepare_and_checkout(
            &base_job,
            &tmp.path().join("job-cancel"),
            &cache_dir,
            Duration::from_secs(30),
            &mut cancel_rx,
            |_, _| {},
        )
        .await;
        let _ = cancel_trigger.await;
        assert!(
            matches!(cancel_res, Err(IsolationError::Cancelled(_))),
            "expected Cancelled error, got {cancel_res:?}"
        );
        assert!(
            cancel_start.elapsed() < Duration::from_secs(6),
            "expected prompt checkout cancellation, elapsed {:?}",
            cancel_start.elapsed()
        );

        // 2. Timeout during git fetch aborts promptly.
        let (_never_tx, mut never_rx) = watch::channel(None);
        let timeout_start = Instant::now();
        let timeout_res = prepare_and_checkout(
            &base_job,
            &tmp.path().join("job-timeout"),
            &cache_dir,
            Duration::from_millis(400),
            &mut never_rx,
            |_, _| {},
        )
        .await;
        assert!(
            matches!(timeout_res, Err(IsolationError::TimedOut(_))),
            "expected TimedOut error, got {timeout_res:?}"
        );
        assert!(
            timeout_start.elapsed() < Duration::from_secs(6),
            "expected prompt checkout timeout, elapsed {:?}",
            timeout_start.elapsed()
        );

        stall_server.abort();
        Ok(())
    }

    fn is_os_pid_alive(pid: u32) -> bool {
        #[cfg(windows)]
        {
            let filter = format!("PID eq {pid}");
            let Ok(output) = std::process::Command::new("tasklist")
                .args(["/FI", &filter, "/FO", "CSV", "/NH"])
                .stdin(Stdio::null())
                .output()
            else {
                return false;
            };
            let stdout = String::from_utf8_lossy(&output.stdout);
            let needle = format!(",\"{pid}\",");
            stdout.contains(&needle)
        }

        #[cfg(unix)]
        {
            std::process::Command::new("kill")
                .args(["-0", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        }
    }

    #[tokio::test]
    async fn step_terminates_detached_background_descendant_on_normal_exit_and_cancel()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let job_dir = tmp.path().join("job-bg");
        let cache_dir = tmp.path().join("cache");
        let repo_dir = job_dir.join("repo");
        tokio::fs::create_dir_all(&repo_dir).await?;
        tokio::fs::create_dir_all(job_dir.join("home")).await?;
        tokio::fs::create_dir_all(job_dir.join("config")).await?;
        tokio::fs::create_dir_all(job_dir.join("tmp")).await?;

        let host_env: Vec<(String, String)> = std::env::vars().collect();
        let iso_env = build_isolated_env(&job_dir, &cache_dir, &host_env);

        // Case 1: Normal step exit must still kill detached `sleep 60 &` descendant.
        let normal_script = r#"
(
  if [ -r /proc/self/winpid ]; then
    IFS= read -r wp < /proc/self/winpid
    printf '%s\n' "$wp" > bg_normal.pid
  else
    printf '%s\n' "$$" > bg_normal.pid
  fi
  sleep 60
) </dev/null >/dev/null 2>&1 &
i=0
while [ ! -s bg_normal.pid ] && [ "$i" -lt 10000 ]; do
  i=$((i + 1))
done
echo "parent-exiting-normally"
"#;
        let normal_job = DispatchJobPayload {
            run_id: Uuid::new_v4(),
            repo_full_name: "owner/bg-normal".to_owned(),
            clone_url: String::new(),
            checkout_ref: "main".to_owned(),
            commit_sha: String::new(),
            base_sha: None,
            check_name: "check".to_owned(),
            tier: JobTier::Light,
            shell: ShellKind::Bash,
            steps: vec![normal_script.to_owned()],
            env: BTreeMap::new(),
            event_kind: None,
            pr_number: None,
            timeout_minutes: 5,
            artifacts: ArtifactConfig::default(),
            clone_token: None,
            artifact_upload_url: None,
            is_deploy: false,
            secret_env: BTreeMap::new(),
        };

        let (_tx1, rx1) = watch::channel(None);
        let normal_start = Instant::now();
        let normal_outcome = run_job_steps(&normal_job, &repo_dir, &iso_env, rx1, |_| {}).await?;
        assert_eq!(normal_outcome.conclusion, RunConclusion::Success);
        assert!(
            normal_start.elapsed() < Duration::from_secs(10),
            "step with detached child should finish promptly, elapsed {:?}",
            normal_start.elapsed()
        );

        let bg_normal_pid: u32 = std::fs::read_to_string(repo_dir.join("bg_normal.pid"))?
            .trim()
            .parse()?;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !is_os_pid_alive(bg_normal_pid),
            "detached background descendant PID {bg_normal_pid} survived normal step exit"
        );

        // Case 2: Cancelled step must kill detached `sleep 60 &` descendant.
        let cancel_script = r#"
(
  if [ -r /proc/self/winpid ]; then
    IFS= read -r wp < /proc/self/winpid
    printf '%s\n' "$wp" > bg_cancel.pid
  else
    printf '%s\n' "$$" > bg_cancel.pid
  fi
  sleep 60
) </dev/null >/dev/null 2>&1 &
i=0
while [ ! -s bg_cancel.pid ] && [ "$i" -lt 10000 ]; do
  i=$((i + 1))
done
sleep 60
"#;
        let cancel_job = DispatchJobPayload {
            run_id: Uuid::new_v4(),
            steps: vec![cancel_script.to_owned()],
            ..normal_job
        };

        let (tx2, rx2) = watch::channel(None);
        let pid_file = repo_dir.join("bg_cancel.pid");
        let cancel_task = tokio::spawn(async move {
            let wait_start = Instant::now();
            while wait_start.elapsed() < Duration::from_secs(5) {
                if let Ok(content) = tokio::fs::read_to_string(&pid_file).await
                    && !content.trim().is_empty()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let _ = tx2.send(Some("cancel detached test".to_owned()));
        });

        let cancel_start = Instant::now();
        let cancel_outcome = run_job_steps(&cancel_job, &repo_dir, &iso_env, rx2, |_| {}).await?;
        let _ = cancel_task.await;
        assert_eq!(cancel_outcome.conclusion, RunConclusion::Cancelled);
        assert!(
            cancel_start.elapsed() < Duration::from_secs(10),
            "cancelled step with detached child should abort promptly, elapsed {:?}",
            cancel_start.elapsed()
        );

        let bg_cancel_pid: u32 = std::fs::read_to_string(repo_dir.join("bg_cancel.pid"))?
            .trim()
            .parse()?;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !is_os_pid_alive(bg_cancel_pid),
            "detached background descendant PID {bg_cancel_pid} survived step cancellation"
        );
        Ok(())
    }

    #[test]
    fn artifact_collection_handles_symlink_loop_and_enforces_byte_cap_before_read()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let out_dir = dir.path().join("out");
        let nested_dir = out_dir.join("nested");
        std::fs::create_dir_all(&nested_dir)?;
        std::fs::write(out_dir.join("a.txt"), b"alpha")?;
        std::fs::write(nested_dir.join("b.txt"), b"beta")?;

        let loop_link = nested_dir.join("loop_to_out");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("..", &loop_link)?;
        }
        #[cfg(windows)]
        {
            if std::os::windows::fs::symlink_dir(&out_dir, &loop_link).is_err() {
                let status = std::process::Command::new("cmd")
                    .args([
                        "/C",
                        "mklink",
                        "/J",
                        &loop_link.to_string_lossy(),
                        &out_dir.to_string_lossy(),
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()?;
                assert!(
                    status.success(),
                    "failed to create NTFS junction for loop test"
                );
            }
        }

        let collected = gather_artifact_files(dir.path(), &["out".to_owned()])?;
        let mut names: Vec<String> = collected.into_iter().map(|(n, _)| n).collect();
        names.sort();
        assert_eq!(
            names,
            vec!["out/a.txt".to_owned(), "out/nested/b.txt".to_owned()]
        );

        // Enforce byte cap including full ZIP header + EOCD overhead with exact boundary checks.
        let cap_dir = TempDir::new()?;
        let pinned_cap = pin_repo_root(cap_dir.path())?;
        std::fs::write(cap_dir.path().join("small.bin"), vec![b'x'; 64])?;
        let exact_zip_bytes =
            ZIP_EOCD_BYTES + ZIP_ENTRY_FIXED_OVERHEAD + 2 * "small.bin".len() + 64;
        let ok = gather_artifact_files_with_limit(
            &pinned_cap,
            &["small.bin".to_owned()],
            exact_zip_bytes,
        )?;
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].1.len(), 64);

        let packed_exact = pack_artifacts_zip(
            &pinned_cap,
            &["small.bin".to_owned()],
            exact_zip_bytes,
            &SecretMasker::default(),
        )?
        .ok_or("expected zip")?;
        assert_eq!(packed_exact.0.len(), exact_zip_bytes);

        let too_big = gather_artifact_files_with_limit(
            &pinned_cap,
            &["small.bin".to_owned()],
            exact_zip_bytes - 1,
        );
        assert!(
            matches!(too_big, Err(IsolationError::ArtifactUpload(_))),
            "expected byte-cap rejection, got {too_big:?}"
        );

        // Enforce production 100 MiB cap BEFORE reading into memory (sparse 150 MiB file).
        let huge_path = cap_dir.path().join("huge.bin");
        let huge_file = std::fs::File::create(&huge_path)?;
        huge_file.set_len(150 * 1024 * 1024)?;
        drop(huge_file);

        let rejected_huge = gather_artifact_files(cap_dir.path(), &["huge.bin".to_owned()]);
        assert!(
            matches!(rejected_huge, Err(IsolationError::ArtifactUpload(_))),
            "expected 150 MiB file to be rejected before reading, got {rejected_huge:?}"
        );
        Ok(())
    }

    #[test]
    fn slice_by_8_crc32_matches_ieee_bitwise_reference() {
        fn ref_crc32(data: &[u8]) -> u32 {
            let mut crc: u32 = 0xFFFF_FFFF;
            for &b in data {
                crc ^= u32::from(b);
                for _ in 0..8 {
                    let mask = (crc & 1).wrapping_neg();
                    crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
                }
            }
            !crc
        }

        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        let mut buf = Vec::with_capacity(1024);
        for i in 0..1024u32 {
            buf.push(((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8);
        }
        for len in (0..=64).chain([127, 128, 129, 511, 512, 1024]) {
            assert_eq!(
                crc32(&buf[..len]),
                ref_crc32(&buf[..len]),
                "CRC-32 mismatch at length {len}"
            );
        }
    }

    #[test]
    fn single_buffer_pack_artifacts_zip_matches_reference_zip_and_sha256()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let sub = dir.path().join("dist").join("nested");
        std::fs::create_dir_all(&sub)?;
        std::fs::write(
            dir.path().join("dist").join("a.txt"),
            b"hello artifact world",
        )?;
        std::fs::write(sub.join("b.bin"), vec![0x5au8; 4099])?;

        let gathered = gather_artifact_files(dir.path(), &["dist".to_owned()])?;
        let ref_zip = build_stored_zip(&gathered);
        let ref_sha = sha256_hex(&ref_zip);

        let pinned = pin_repo_root(dir.path())?;
        let Some((fast_zip, fast_sha)) = pack_artifacts_zip(
            &pinned,
            &["dist".to_owned()],
            MAX_ARTIFACT_ARCHIVE_BYTES,
            &SecretMasker::default(),
        )?
        else {
            return Err("expected packed zip".into());
        };
        assert_eq!(fast_zip, ref_zip);
        assert_eq!(fast_sha, ref_sha);
        Ok(())
    }

    #[test]
    fn secret_env_needs_a_deploy_run_and_cannot_replace_protected_vars()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let env_for = |is_deploy: bool, event_kind: Option<TriggerKind>| {
            let job = DispatchJobPayload {
                run_id: Uuid::new_v4(),
                repo_full_name: "owner/demo".to_owned(),
                clone_url: String::new(),
                checkout_ref: "main".to_owned(),
                commit_sha: String::new(),
                base_sha: None,
                check_name: "deploy".to_owned(),
                tier: JobTier::Light,
                shell: ShellKind::Bash,
                steps: vec!["true".to_owned()],
                env: BTreeMap::new(),
                event_kind,
                pr_number: None,
                timeout_minutes: 5,
                artifacts: ArtifactConfig::default(),
                clone_token: None,
                artifact_upload_url: None,
                is_deploy,
                secret_env: BTreeMap::from(
                    [
                        ("DEPLOY_TOKEN", "canary"),
                        ("PATH", "canary"),
                        ("LD_PRELOAD", "canary"),
                        ("CI_ROUTER_REPO", "canary"),
                        ("lower", "canary"),
                        ("HAS_NUL", "canary\0"),
                    ]
                    .map(|(k, v)| (k.to_owned(), v.to_owned())),
                ),
            };
            build_job_env(&job, dir.path(), dir.path(), &[])
                .into_iter()
                .filter(|(_, value)| value.contains("canary"))
                .map(|(key, _)| key)
                .collect::<Vec<_>>()
        };

        for kind in [TriggerKind::Push, TriggerKind::Manual] {
            assert_eq!(env_for(true, Some(kind)), ["DEPLOY_TOKEN"]);
            assert!(env_for(false, Some(kind)).is_empty());
        }
        for kind in [
            Some(TriggerKind::PullRequest),
            Some(TriggerKind::Schedule),
            None,
        ] {
            assert!(env_for(true, kind).is_empty(), "{kind:?}");
        }
        Ok(())
    }

    #[test]
    fn packed_zip_hides_secrets_in_names_and_payloads() -> Result<(), Box<dyn std::error::Error>> {
        let (first, second) = ("canary-tok-1", "canary-tok-2");
        let dir = TempDir::new()?;
        for (path, body) in [
            (format!("out/{first}/{second}.txt"), first),
            (format!("out/{first}/{first}.txt"), "same masked name"),
            (format!("out/{second}/{first}.txt"), "same masked name"),
            // Already has the name the first duplicate would get.
            ("out/___/___-1.txt".to_owned(), "untouched"),
            (format!("out/{first}-dir/.{second}"), second),
        ] {
            let path = dir.path().join(path);
            std::fs::create_dir_all(path.parent().ok_or("parent")?)?;
            std::fs::write(path, body)?;
        }

        let pinned = pin_repo_root(dir.path())?;
        let masker = SecretMasker::new([first, second])?;
        let Some((zip, _)) = pack_artifacts_zip(
            &pinned,
            &["out".to_owned()],
            MAX_ARTIFACT_ARCHIVE_BYTES,
            &masker,
        )?
        else {
            return Err("expected packed zip".into());
        };
        assert!(!zip.windows(6).any(|w| w == b"canary"));

        let mut names = Vec::new();
        for (at, _) in zip
            .windows(4)
            .enumerate()
            .filter(|(_, w)| w == b"PK\x01\x02")
        {
            let field =
                |offset: usize| usize::from(u16::from_le_bytes([zip[offset], zip[offset + 1]]));
            let central = String::from_utf8(zip[at + 46..at + 46 + field(at + 28)].to_vec())?;
            let local = usize::try_from(u32::from_le_bytes(zip[at + 42..at + 46].try_into()?))?;
            assert_eq!(
                &zip[local + 30..local + 30 + field(local + 26)],
                central.as_bytes()
            );
            names.push(central);
        }
        names.sort();
        assert_eq!(
            names,
            [
                "out/___-dir/.___",
                "out/___/___-1.txt",
                "out/___/___-2.txt",
                "out/___/___-3.txt",
                "out/___/___.txt",
            ]
        );
        Ok(())
    }

    #[tokio::test]
    async fn job_env_and_metadata_vars_visible_to_steps_and_blocked_keys_rejected()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let job_dir = tmp.path().join("job-env");
        let cache_dir = tmp.path().join("cache");
        let repo_dir = job_dir.join("repo");
        tokio::fs::create_dir_all(&repo_dir).await?;
        tokio::fs::create_dir_all(job_dir.join("home")).await?;
        tokio::fs::create_dir_all(job_dir.join("config")).await?;
        tokio::fs::create_dir_all(job_dir.join("tmp")).await?;

        let mut custom_env = BTreeMap::new();
        custom_env.insert("NODE_ENV".to_owned(), "test".to_owned());
        custom_env.insert("CUSTOM_BUILD_TAG".to_owned(), "v42".to_owned());
        // Adversarial / stale entries that worker must ignore defensively.
        custom_env.insert("PATH".to_owned(), "/evil/bin".to_owned());
        custom_env.insert("HOME".to_owned(), "/evil/home".to_owned());
        custom_env.insert("GIT_CONFIG_GLOBAL".to_owned(), "/evil/gitconfig".to_owned());
        custom_env.insert("GIT_CONFIG_KEY_0".to_owned(), "core.sshCommand".to_owned());
        custom_env.insert("GH_TOKEN".to_owned(), "ghp_injected".to_owned());
        custom_env.insert("POSTHOG_API_KEY".to_owned(), "phc_injected".to_owned());
        custom_env.insert("NPM_TOKEN".to_owned(), "npm_injected".to_owned());
        custom_env.insert(
            "CARGO_REGISTRY_TOKEN".to_owned(),
            "cargo_injected".to_owned(),
        );
        custom_env.insert("DYLD_INSERT_LIBRARIES".to_owned(), "/evil.dylib".to_owned());
        custom_env.insert("CI_ROUTER_REPO".to_owned(), "evil/spoofed".to_owned());
        custom_env.insert("CI_ROUTER".to_owned(), "0".to_owned());
        custom_env.insert("ci".to_owned(), "false".to_owned());
        custom_env.insert("1BAD_KEY".to_owned(), "nope".to_owned());
        custom_env.insert("HAS_NUL".to_owned(), "a\0b".to_owned());

        let pr_job = DispatchJobPayload {
            run_id: Uuid::new_v4(),
            repo_full_name: "acme/demo".to_owned(),
            clone_url: String::new(),
            checkout_ref: "refs/pull/17/head".to_owned(),
            commit_sha: "abc123def456".to_owned(),
            base_sha: Some("000111222333".to_owned()),
            check_name: "check".to_owned(),
            tier: JobTier::Light,
            shell: ShellKind::Bash,
            steps: vec![
                "printf 'NODE_ENV=%s\\nTAG=%s\\nREPO=%s\\nREF=%s\\nSHA=%s\\nEVENT=%s\\nBASE=%s\\nPR=%s\\nCI_ROUTER=%s\\nGH=%s\\n' \"$NODE_ENV\" \"$CUSTOM_BUILD_TAG\" \"$CI_ROUTER_REPO\" \"$CI_ROUTER_REF\" \"$CI_ROUTER_SHA\" \"$CI_ROUTER_EVENT\" \"$CI_ROUTER_BASE_SHA\" \"$CI_ROUTER_PR_NUMBER\" \"$CI_ROUTER\" \"${GH_TOKEN:-unset}\""
                    .to_owned(),
            ],
            env: custom_env,
            event_kind: Some(TriggerKind::PullRequest),
            pr_number: Some(17),
            timeout_minutes: 5,
            artifacts: ArtifactConfig::default(),
            clone_token: None,
            artifact_upload_url: None,
            is_deploy: false,
            secret_env: BTreeMap::new(),
        };

        let host_env: Vec<(String, String)> = std::env::vars().collect();
        let job_env = build_job_env(&pr_job, &job_dir, &cache_dir, &host_env);
        let env_map: HashMap<String, String> = job_env.iter().cloned().collect();

        assert_eq!(env_map.get("NODE_ENV").map(String::as_str), Some("test"));
        assert_eq!(
            env_map.get("CUSTOM_BUILD_TAG").map(String::as_str),
            Some("v42")
        );
        assert_eq!(
            env_map.get("CI_ROUTER_REPO").map(String::as_str),
            Some("acme/demo")
        );
        assert_eq!(
            env_map.get("CI_ROUTER_REF").map(String::as_str),
            Some("refs/pull/17/head")
        );
        assert_eq!(
            env_map.get("CI_ROUTER_SHA").map(String::as_str),
            Some("abc123def456")
        );
        assert_eq!(
            env_map.get("CI_ROUTER_EVENT").map(String::as_str),
            Some("pull_request")
        );
        assert_eq!(
            env_map.get("CI_ROUTER_BASE_SHA").map(String::as_str),
            Some("000111222333")
        );
        assert_eq!(
            env_map.get("CI_ROUTER_PR_NUMBER").map(String::as_str),
            Some("17")
        );
        assert_eq!(env_map.get("CI").map(String::as_str), Some("true"));
        assert_eq!(env_map.get("CI_ROUTER").map(String::as_str), Some("1"));
        assert_ne!(env_map.get("PATH").map(String::as_str), Some("/evil/bin"));
        assert_eq!(
            env_map.get("HOME").map(String::as_str),
            Some(job_dir.join("home").to_string_lossy().as_ref())
        );
        assert_eq!(
            env_map.get("GIT_CONFIG_GLOBAL").map(String::as_str),
            Some(
                job_dir
                    .join("config")
                    .join("gitconfig")
                    .to_string_lossy()
                    .as_ref()
            )
        );
        for blocked in [
            "GIT_CONFIG_KEY_0",
            "GH_TOKEN",
            "POSTHOG_API_KEY",
            "NPM_TOKEN",
            "CARGO_REGISTRY_TOKEN",
            "DYLD_INSERT_LIBRARIES",
            "1BAD_KEY",
            "HAS_NUL",
        ] {
            assert!(
                !env_map.contains_key(blocked),
                "expected blocked job env '{blocked}' to be ignored by worker"
            );
        }

        // Verify optional metadata vars are omitted when absent or all-zero and unknown event maps cleanly.
        let minimal_job = DispatchJobPayload {
            base_sha: Some("0000000000000000000000000000000000000000".to_owned()),
            event_kind: None,
            pr_number: None,
            ..pr_job.clone()
        };
        let minimal_map: HashMap<String, String> =
            build_job_env(&minimal_job, &job_dir, &cache_dir, &host_env)
                .into_iter()
                .collect();
        assert_eq!(
            minimal_map.get("CI_ROUTER_EVENT").map(String::as_str),
            Some("unknown")
        );
        assert!(
            !minimal_map.contains_key("CI_ROUTER_BASE_SHA"),
            "all-zero base_sha must not populate CI_ROUTER_BASE_SHA"
        );
        assert!(!minimal_map.contains_key("CI_ROUTER_PR_NUMBER"));

        // Execute a real step and prove all env + CI_ROUTER_* vars reach the subprocess.
        let (_cancel_tx, cancel_rx) = watch::channel(None);
        let events = Arc::new(Mutex::new(Vec::new()));
        let events_clone = Arc::clone(&events);
        let outcome = run_job_steps(&pr_job, &repo_dir, &job_env, cancel_rx, move |evt| {
            if let Ok(mut guard) = events_clone.lock() {
                guard.push(evt);
            }
        })
        .await?;
        assert_eq!(outcome.conclusion, RunConclusion::Success);

        let stdout_lines: Vec<String> = events
            .lock()
            .map_err(|_| "poisoned")?
            .iter()
            .filter_map(|e| match e {
                WorkerToBroker::LogChunk {
                    stream: LogStream::Stdout,
                    text,
                    ..
                } => Some(text.clone()),
                _ => None,
            })
            .collect();
        for expected in [
            "NODE_ENV=test",
            "TAG=v42",
            "REPO=acme/demo",
            "REF=refs/pull/17/head",
            "SHA=abc123def456",
            "EVENT=pull_request",
            "BASE=000111222333",
            "PR=17",
            "CI_ROUTER=1",
            "GH=unset",
        ] {
            assert!(
                stdout_lines.iter().any(|l| l == expected),
                "expected stdout line '{expected}', got: {stdout_lines:?}"
            );
        }
        Ok(())
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_checkout_sets_local_git_config_and_no_window_pipes_stdout()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let origin_dir = tmp.path().join("origin-win");
        std::fs::create_dir_all(&origin_dir)?;

        let run_origin = |args: &[&str]| -> Result<String, Box<dyn std::error::Error>> {
            let out = std::process::Command::new("git")
                .current_dir(&origin_dir)
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .env_remove("GIT_INDEX_FILE")
                .env_remove("GIT_COMMON_DIR")
                .args(args)
                .output()?;
            if !out.status.success() {
                return Err(format!(
                    "git {:?} failed: {}",
                    args,
                    String::from_utf8_lossy(&out.stderr)
                )
                .into());
            }
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
        };

        run_origin(&["init", "-b", "main"])?;
        run_origin(&["config", "user.name", "CI Test"])?;
        run_origin(&["config", "user.email", "ci@example.com"])?;
        run_origin(&["config", "core.autocrlf", "false"])?;
        std::fs::write(origin_dir.join("lf.txt"), b"alpha\nbeta\n")?;
        run_origin(&["add", "lf.txt"])?;
        run_origin(&["commit", "-m", "lf commit"])?;
        let sha = run_origin(&["rev-parse", "HEAD"])?;

        let job_dir = tmp.path().join("job-win");
        let cache_dir = tmp.path().join("cache");
        let job = DispatchJobPayload {
            run_id: Uuid::new_v4(),
            repo_full_name: "owner/win-hardening".to_owned(),
            clone_url: origin_dir.to_string_lossy().into_owned(),
            checkout_ref: "main".to_owned(),
            commit_sha: sha,
            base_sha: None,
            check_name: "win-check".to_owned(),
            tier: JobTier::Light,
            shell: ShellKind::Pwsh,
            steps: vec!["Write-Output 'piped-no-window-ok'".to_owned()],
            env: BTreeMap::new(),
            event_kind: Some(TriggerKind::Push),
            pr_number: None,
            timeout_minutes: 5,
            artifacts: ArtifactConfig::default(),
            clone_token: None,
            artifact_upload_url: None,
            is_deploy: false,
            secret_env: BTreeMap::new(),
        };

        let (_tx, mut cancel_rx) = watch::channel(None);
        let repo_dir = prepare_and_checkout(
            &job,
            &job_dir,
            &cache_dir,
            Duration::from_secs(30),
            &mut cancel_rx,
            |_, _| {},
        )
        .await?;

        let read_local_cfg = |key: &str| -> Result<String, Box<dyn std::error::Error>> {
            let out = std::process::Command::new("git")
                .current_dir(&repo_dir)
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .env_remove("GIT_INDEX_FILE")
                .env_remove("GIT_COMMON_DIR")
                .env_remove("GIT_OBJECT_DIRECTORY")
                .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
                .args(["config", "--local", "--get", key])
                .output()?;
            if !out.status.success() {
                return Err(format!(
                    "git config --local --get {key} failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                )
                .into());
            }
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
        };
        assert_eq!(read_local_cfg("core.longpaths")?, "true");
        assert_eq!(read_local_cfg("core.autocrlf")?, "false");

        let checked_out_bytes = std::fs::read(repo_dir.join("lf.txt"))?;
        assert_eq!(
            checked_out_bytes, b"alpha\nbeta\n",
            "core.autocrlf=false must preserve LF line endings on Windows checkout"
        );

        let host_env: Vec<(String, String)> = std::env::vars().collect();
        let job_env = build_job_env(&job, &job_dir, &cache_dir, &host_env);
        let (_step_tx, step_rx) = watch::channel(None);
        let events = Arc::new(Mutex::new(Vec::new()));
        let events_clone = Arc::clone(&events);
        let outcome = run_job_steps(&job, &repo_dir, &job_env, step_rx, move |evt| {
            if let Ok(mut guard) = events_clone.lock() {
                guard.push(evt);
            }
        })
        .await?;
        assert_eq!(outcome.conclusion, RunConclusion::Success);

        let has_piped = events.lock().map_err(|_| "poisoned")?.iter().any(|e| {
            matches!(
                e,
                WorkerToBroker::LogChunk {
                    stream: LogStream::Stdout,
                    text,
                    ..
                } if text.contains("piped-no-window-ok")
            )
        });
        assert!(
            has_piped,
            "expected stdout piped cleanly when spawned with CREATE_NO_WINDOW"
        );
        Ok(())
    }

    #[test]
    fn windows_bash_picker_skips_partial_install_missing_env_exe()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;

        // Partial Git install: bin/bash.exe exists, but usr/bin/env.exe is missing.
        let partial_bin = tmp.path().join("partial-git").join("bin");
        std::fs::create_dir_all(&partial_bin)?;
        let partial_bash = partial_bin.join("bash.exe");
        std::fs::write(&partial_bash, b"fake partial bash")?;

        // Complete Git install: bin/bash.exe AND usr/bin/env.exe exist.
        let complete_root = tmp.path().join("complete-git");
        let complete_bin = complete_root.join("bin");
        let complete_usr_bin = complete_root.join("usr").join("bin");
        std::fs::create_dir_all(&complete_bin)?;
        std::fs::create_dir_all(&complete_usr_bin)?;
        let complete_bash = complete_bin.join("bash.exe");
        let complete_usr_bash = complete_usr_bin.join("bash.exe");
        std::fs::write(&complete_bash, b"fake complete bash")?;
        std::fs::write(&complete_usr_bash, b"fake complete usr bash")?;
        std::fs::write(complete_usr_bin.join("env.exe"), b"fake env")?;

        // Complete candidate wins even when listed after the partial install.
        let picked = pick_windows_bash_candidate(&[
            tmp.path().join("nonexistent").join("bash.exe"),
            partial_bash.clone(),
            complete_bash.clone(),
        ]);
        assert_eq!(picked, Some(complete_bash));

        // Direct usr/bin/bash.exe with sibling env.exe is also recognized as complete.
        let picked_usr =
            pick_windows_bash_candidate(&[partial_bash.clone(), complete_usr_bash.clone()]);
        assert_eq!(picked_usr, Some(complete_usr_bash));

        // When only a partial install exists, falls back to it rather than returning None.
        let fallback = pick_windows_bash_candidate(std::slice::from_ref(&partial_bash));
        assert_eq!(fallback, Some(partial_bash));

        // When nothing exists, returns None.
        let none = pick_windows_bash_candidate(&[tmp.path().join("missing").join("bash.exe")]);
        assert_eq!(none, None);
        Ok(())
    }

    #[tokio::test]
    async fn checkout_skips_all_zero_base_sha_without_fetch_attempt()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let origin_dir = tmp.path().join("origin-zero-base");
        std::fs::create_dir_all(&origin_dir)?;
        let sha = init_sample_git_repo(&origin_dir)?;

        let job = DispatchJobPayload {
            run_id: Uuid::new_v4(),
            repo_full_name: "owner/demo".to_owned(),
            clone_url: origin_dir.to_string_lossy().into_owned(),
            checkout_ref: "main".to_owned(),
            commit_sha: sha,
            base_sha: Some("0000000000000000000000000000000000000000".to_owned()),
            check_name: "check".to_owned(),
            tier: JobTier::Light,
            shell: ShellKind::Bash,
            steps: vec!["true".to_owned()],
            env: BTreeMap::new(),
            event_kind: Some(TriggerKind::Push),
            pr_number: None,
            timeout_minutes: 5,
            artifacts: ArtifactConfig::default(),
            clone_token: None,
            artifact_upload_url: None,
            is_deploy: false,
            secret_env: BTreeMap::new(),
        };

        let mut logs = Vec::new();
        let (_tx, mut cancel_rx) = watch::channel(None);
        let repo_dir = prepare_and_checkout(
            &job,
            &tmp.path().join("job-zero-base"),
            &tmp.path().join("cache"),
            Duration::from_secs(30),
            &mut cancel_rx,
            |_, line| logs.push(line),
        )
        .await?;
        assert!(repo_dir.join("hello.txt").is_file());
        assert!(
            !logs.iter().any(|l| l.contains("base_sha")),
            "all-zero base_sha must be skipped without attempting git fetch, logs: {logs:?}"
        );
        Ok(())
    }

    #[test]
    fn cache_partitioning_isolates_check_vs_deploy_and_repos() {
        let cache_root = Path::new("/cache");
        let job_dir = Path::new("/work/run-1");

        let mk_job = |repo: &str, is_deploy: bool| DispatchJobPayload {
            run_id: Uuid::new_v4(),
            repo_full_name: repo.to_owned(),
            clone_url: "https://github.com/owner/repo.git".to_owned(),
            checkout_ref: "main".to_owned(),
            commit_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            base_sha: None,
            check_name: "check".to_owned(),
            tier: JobTier::Light,
            shell: ShellKind::Bash,
            steps: vec!["true".to_owned()],
            env: BTreeMap::new(),
            event_kind: Some(TriggerKind::Push),
            pr_number: None,
            timeout_minutes: 5,
            artifacts: ArtifactConfig::default(),
            clone_token: None,
            artifact_upload_url: None,
            is_deploy,
            secret_env: BTreeMap::new(),
        };

        let check_a: HashMap<String, String> =
            build_job_env(&mk_job("Owner/Repo-A", false), job_dir, cache_root, &[])
                .into_iter()
                .collect();
        let deploy_a: HashMap<String, String> =
            build_job_env(&mk_job("Owner/Repo-A", true), job_dir, cache_root, &[])
                .into_iter()
                .collect();
        let check_b: HashMap<String, String> =
            build_job_env(&mk_job("Owner/Repo-B", false), job_dir, cache_root, &[])
                .into_iter()
                .collect();

        let slug_a = repo_cache_slug("Owner/Repo-A");
        let slug_b = repo_cache_slug("Owner/Repo-B");
        assert_ne!(slug_a, slug_b);
        assert_ne!(repo_cache_slug("owner/a_b"), repo_cache_slug("owner/a/b"));
        for tricky in ["../evil/repo", "...", "Owner/Repo-A", "a\\b/c"] {
            let slug = repo_cache_slug(tricky);
            assert!(!slug.is_empty());
            assert!(!slug.contains(".."));
            assert!(!slug.contains('/'));
            assert!(!slug.contains('\\'));
            assert!(
                slug.chars().all(|c| c.is_ascii_lowercase()
                    || c.is_ascii_digit()
                    || matches!(c, '.' | '_' | '-')),
                "unexpected char in slug {slug:?}"
            );
        }

        // Check run uses check/<slug>/ for writable caches and shared root ms-playwright.
        for (var, sub) in [
            ("CARGO_HOME", "cargo"),
            ("COREPACK_HOME", "corepack"),
            ("PNPM_CONFIG_STORE_DIR", "pnpm-store"),
            ("npm_config_cache", "npm-cache"),
            ("electron_config_cache", "electron"),
            ("ELECTRON_CACHE", "electron"),
            ("ELECTRON_BUILDER_CACHE", "electron-builder"),
            ("PIP_CACHE_DIR", "pip"),
            ("XDG_CACHE_HOME", "xdg-cache"),
        ] {
            assert_eq!(
                check_a.get(var).map(String::as_str),
                Some(
                    cache_root
                        .join("check")
                        .join(&slug_a)
                        .join(sub)
                        .to_string_lossy()
                        .as_ref()
                ),
                "check cache var {var} mismatch"
            );
        }
        assert_eq!(
            check_a.get("PLAYWRIGHT_BROWSERS_PATH").map(String::as_str),
            Some(cache_root.join("ms-playwright").to_string_lossy().as_ref())
        );

        // Deploy run uses deploy/<slug>/ for all caches INCLUDING ms-playwright.
        for (var, sub) in [
            ("CARGO_HOME", "cargo"),
            ("COREPACK_HOME", "corepack"),
            ("PNPM_CONFIG_STORE_DIR", "pnpm-store"),
            ("npm_config_cache", "npm-cache"),
            ("electron_config_cache", "electron"),
            ("ELECTRON_CACHE", "electron"),
            ("ELECTRON_BUILDER_CACHE", "electron-builder"),
            ("PIP_CACHE_DIR", "pip"),
            ("XDG_CACHE_HOME", "xdg-cache"),
            ("PLAYWRIGHT_BROWSERS_PATH", "ms-playwright"),
        ] {
            assert_eq!(
                deploy_a.get(var).map(String::as_str),
                Some(
                    cache_root
                        .join("deploy")
                        .join(&slug_a)
                        .join(sub)
                        .to_string_lossy()
                        .as_ref()
                ),
                "deploy cache var {var} mismatch"
            );
            assert_ne!(deploy_a.get(var), check_a.get(var));
        }

        // Different repos do not share writable check caches.
        for var in [
            "CARGO_HOME",
            "COREPACK_HOME",
            "PNPM_CONFIG_STORE_DIR",
            "npm_config_cache",
            "electron_config_cache",
            "ELECTRON_CACHE",
            "ELECTRON_BUILDER_CACHE",
            "PIP_CACHE_DIR",
            "XDG_CACHE_HOME",
        ] {
            assert_ne!(check_a.get(var), check_b.get(var));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_job_dir_is_created_with_0700_permissions()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new()?;
        let job_dir = tmp.path().join("work").join(Uuid::new_v4().to_string());
        create_private_job_dir(&job_dir).await?;
        let mode = std::fs::metadata(&job_dir)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        Ok(())
    }

    #[tokio::test]
    async fn git_checkout_rejects_flag_injection_and_scopes_auth_header_to_origin()
    -> Result<(), Box<dyn std::error::Error>> {
        // Host-scoped http.<origin>/.extraheader parsing.
        assert_eq!(
            git_auth_config_key("https://github.com/owner/repo.git")?,
            "http.https://github.com/.extraheader"
        );
        assert_eq!(
            git_auth_config_key("https://github.com:443/owner/repo.git")?,
            "http.https://github.com/.extraheader"
        );
        assert_eq!(
            git_auth_config_key("https://git.internal:8443/owner/repo.git")?,
            "http.https://git.internal:8443/.extraheader"
        );
        assert_eq!(
            git_auth_config_key("http://127.0.0.1:43874/owner/repo.git")?,
            "http.http://127.0.0.1:43874/.extraheader"
        );
        assert!(git_auth_config_key("file:///tmp/repo").is_err());
        assert!(git_auth_config_key("/tmp/repo").is_err());

        let tmp = TempDir::new()?;
        let valid_sha = "0123456789abcdef0123456789abcdef01234567";
        let base_job = DispatchJobPayload {
            run_id: Uuid::new_v4(),
            repo_full_name: "owner/demo".to_owned(),
            clone_url: "https://github.com/owner/demo.git".to_owned(),
            checkout_ref: "refs/heads/main".to_owned(),
            commit_sha: valid_sha.to_owned(),
            base_sha: None,
            check_name: "check".to_owned(),
            tier: JobTier::Light,
            shell: ShellKind::Bash,
            steps: vec!["true".to_owned()],
            env: BTreeMap::new(),
            event_kind: Some(TriggerKind::Push),
            pr_number: None,
            timeout_minutes: 5,
            artifacts: ArtifactConfig::default(),
            clone_token: None,
            artifact_upload_url: None,
            is_deploy: false,
            secret_env: BTreeMap::new(),
        };

        let invalid_cases = [
            DispatchJobPayload {
                commit_sha: String::new(),
                ..base_job.clone()
            },
            DispatchJobPayload {
                commit_sha: "0000000000000000000000000000000000000000".to_owned(),
                ..base_job.clone()
            },
            DispatchJobPayload {
                commit_sha: "--recurse-submodules=yes".to_owned(),
                ..base_job.clone()
            },
            DispatchJobPayload {
                commit_sha: "deadbeef".to_owned(),
                ..base_job.clone()
            },
            DispatchJobPayload {
                base_sha: Some("--upload-pack=evil".to_owned()),
                ..base_job.clone()
            },
            DispatchJobPayload {
                base_sha: Some("1234".to_owned()),
                ..base_job.clone()
            },
            DispatchJobPayload {
                checkout_ref: "--recurse-submodules=yes".to_owned(),
                ..base_job.clone()
            },
            DispatchJobPayload {
                checkout_ref: "main\n--upload-pack=evil".to_owned(),
                ..base_job.clone()
            },
            DispatchJobPayload {
                checkout_ref: "refs/heads/with space".to_owned(),
                ..base_job.clone()
            },
            DispatchJobPayload {
                clone_url: "--upload-pack=evil".to_owned(),
                ..base_job.clone()
            },
            DispatchJobPayload {
                clone_url: "https://github.com/owner/repo.git\r\n".to_owned(),
                ..base_job.clone()
            },
            DispatchJobPayload {
                clone_url: "/tmp/local-repo".to_owned(),
                clone_token: Some("ghs_should_fail_for_non_http".to_owned()),
                ..base_job.clone()
            },
        ];

        for (idx, bad) in invalid_cases.into_iter().enumerate() {
            let (_tx, mut rx) = watch::channel(None);
            let res = prepare_and_checkout(
                &bad,
                &tmp.path().join(format!("bad-{idx}")),
                &tmp.path().join("cache"),
                Duration::from_secs(5),
                &mut rx,
                |_, _| {},
            )
            .await;
            assert!(
                matches!(res, Err(IsolationError::GitCheckout(_))),
                "case {idx} should fail with GitCheckout, got {res:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn bounded_stream_pipe_caps_long_lines_utf8_safely_and_enforces_run_budget()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. Overlong newline-free line with multi-byte UTF-8 characters is truncated cleanly
        // without splitting UTF-8 codepoints, and subsequent lines still stream.
        let mut payload = Vec::new();
        // Repeat 3-byte '€' so any raw byte cut inside the sequence tests UTF-8 safety.
        for _ in 0..80 {
            payload.extend_from_slice("€".as_bytes());
        }
        payload.extend_from_slice(b"\nafter-long-line\n");

        let events = Arc::new(Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let sink = Arc::new(EventSink::Sync {
            masker: Arc::new(SecretMasker::default()),
            cb: Arc::new(move |msg| {
                if let Ok(mut g) = events_cb.lock() {
                    g.push(msg);
                }
            }),
        });
        let seq = Arc::new(AtomicU64::new(0));
        let budget = Arc::new(RunLogBudget::new(1024));
        stream_pipe(
            std::io::Cursor::new(payload),
            Uuid::new_v4(),
            0,
            LogStream::Stdout,
            seq,
            sink,
            budget,
            40,
        )
        .await;

        let chunks: Vec<String> = events
            .lock()
            .map_err(|_| "poisoned")?
            .iter()
            .filter_map(|m| match m {
                WorkerToBroker::LogChunk { text, .. } => Some(text.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(chunks.len(), 2);
        assert!(
            chunks[0].len() <= 40,
            "line exceeded cap: {}",
            chunks[0].len()
        );
        assert!(chunks[0].ends_with(LOG_TRUNCATED_LINE_MARKER));
        assert!(
            !chunks[0].contains('\u{FFFD}'),
            "UTF-8 truncation must not split valid multi-byte chars: {:?}",
            chunks[0]
        );
        assert_eq!(chunks[1], "after-long-line");

        // 2. Per-run byte cap emits exactly one truncation notice and drains remaining pipe
        // bytes without blocking the writer.
        let (mut writer, reader) = tokio::io::duplex(256);
        let writer_task = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            for idx in 0..200u32 {
                let line = format!("line-{idx:04}-0123456789abcdef\n");
                writer.write_all(line.as_bytes()).await?;
            }
            writer.shutdown().await?;
            Ok::<(), std::io::Error>(())
        });

        let capped_events = Arc::new(Mutex::new(Vec::new()));
        let capped_cb = Arc::clone(&capped_events);
        let capped_sink = Arc::new(EventSink::Sync {
            masker: Arc::new(SecretMasker::default()),
            cb: Arc::new(move |msg| {
                if let Ok(mut g) = capped_cb.lock() {
                    g.push(msg);
                }
            }),
        });
        let capped_seq = Arc::new(AtomicU64::new(0));
        let small_budget = Arc::new(RunLogBudget::new(300));
        stream_pipe(
            reader,
            Uuid::new_v4(),
            0,
            LogStream::Stdout,
            capped_seq,
            capped_sink,
            small_budget,
            MAX_LOG_LINE_BYTES,
        )
        .await;
        // Writer MUST finish without blocking even though >5 KiB was written against a 300-byte cap.
        tokio::time::timeout(Duration::from_secs(3), writer_task).await???;

        let capped_chunks: Vec<(LogStream, String)> = capped_events
            .lock()
            .map_err(|_| "poisoned")?
            .iter()
            .filter_map(|m| match m {
                WorkerToBroker::LogChunk { stream, text, .. } => Some((*stream, text.clone())),
                _ => None,
            })
            .collect();
        let notices: Vec<_> = capped_chunks
            .iter()
            .filter(|(s, t)| *s == LogStream::System && t == LOG_RUN_LIMIT_NOTICE)
            .collect();
        assert_eq!(notices.len(), 1, "expected exactly one truncation notice");
        assert_eq!(
            capped_chunks.last().map(|(_, t)| t.as_str()),
            Some(LOG_RUN_LIMIT_NOTICE)
        );
        assert!(capped_chunks.len() < 10);
        Ok(())
    }

    #[tokio::test]
    async fn line_truncation_masks_secret_straddling_64kib_boundary()
    -> Result<(), Box<dyn std::error::Error>> {
        // 33-byte secret starting at byte 65,487 straddles the 65,519-byte prefix cut
        // (65,536 - " [line truncated]".len()).
        const SECRET: &str = "deploy_sec_0123456789abcdefghijkl";
        assert_eq!(SECRET.len(), 33);

        let masker = Arc::new(SecretMasker::new([SECRET])?);

        // Case 1: Plain secret straddling byte 65,487..65,520 in a >64 KiB line.
        let mut plain_line = vec![b'a'; 65_487];
        plain_line.extend_from_slice(SECRET.as_bytes());
        plain_line.extend_from_slice(&vec![b'z'; 10_000]);
        plain_line.push(b'\n');

        // Case 2: Secret split by ANSI color codes across the 64 KiB boundary.
        let mut ansi_line = vec![b'a'; 65_487];
        ansi_line.extend_from_slice(&SECRET.as_bytes()[..16]);
        ansi_line.extend_from_slice(b"\x1b[31m");
        ansi_line.extend_from_slice(&SECRET.as_bytes()[16..]);
        ansi_line.extend_from_slice(&vec![b'z'; 10_000]);
        ansi_line.push(b'\n');

        // Case 3: Secret padded with thousands of ANSI escape bytes exceeding lookahead.
        let mut flood_line = vec![b'a'; 65_487];
        flood_line.extend_from_slice(&SECRET.as_bytes()[..16]);
        for _ in 0..40_000 {
            flood_line.extend_from_slice(b"\x1b[0m");
        }
        flood_line.extend_from_slice(&SECRET.as_bytes()[16..]);
        flood_line.push(b'\n');

        for (label, input) in [
            ("plain_straddle", plain_line),
            ("ansi_straddle", ansi_line),
            ("ansi_flood_straddle", flood_line),
        ] {
            let events = Arc::new(Mutex::new(Vec::new()));
            let events_cb = Arc::clone(&events);
            let sink = Arc::new(EventSink::Sync {
                masker: Arc::clone(&masker),
                cb: Arc::new(move |msg| {
                    if let Ok(mut g) = events_cb.lock() {
                        g.push(msg);
                    }
                }),
            });
            let seq = Arc::new(AtomicU64::new(0));
            let budget = Arc::new(RunLogBudget::new(MAX_RUN_LOG_BYTES));
            stream_pipe(
                std::io::Cursor::new(input),
                Uuid::new_v4(),
                0,
                LogStream::Stdout,
                seq,
                sink,
                budget,
                MAX_LOG_LINE_BYTES,
            )
            .await;

            let chunks: Vec<String> = events
                .lock()
                .map_err(|_| "poisoned")?
                .iter()
                .filter_map(|m| match m {
                    WorkerToBroker::LogChunk { text, .. } => Some(text.clone()),
                    _ => None,
                })
                .collect();
            assert_eq!(chunks.len(), 1, "{label}: expected one truncated line");
            assert!(
                chunks[0].len() <= MAX_LOG_LINE_BYTES,
                "{label}: line exceeded 64 KiB ({})",
                chunks[0].len()
            );
            assert!(
                chunks[0].ends_with(LOG_TRUNCATED_LINE_MARKER),
                "{label}: missing truncation marker"
            );
            // Verify ZERO distinctive slices of the secret survive in the emitted line.
            for fragment in [SECRET, "deploy_sec_", "0123456789", "abcdefghijkl"] {
                assert!(
                    !chunks[0].contains(fragment),
                    "{label}: secret fragment {fragment:?} leaked past 64 KiB truncation boundary"
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn empty_line_flood_hits_per_run_budget_via_fixed_line_overhead()
    -> Result<(), Box<dyn std::error::Error>> {
        // 500 empty lines ("\n" * 500) against a 512-byte budget must cap at 8 lines
        // (8 * 64 = 512 bytes) plus the single truncation notice.
        let empty_flood = vec![b'\n'; 500];
        let events = Arc::new(Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let sink = Arc::new(EventSink::Sync {
            masker: Arc::new(SecretMasker::default()),
            cb: Arc::new(move |msg| {
                if let Ok(mut g) = events_cb.lock() {
                    g.push(msg);
                }
            }),
        });
        let seq = Arc::new(AtomicU64::new(0));
        let budget = Arc::new(RunLogBudget::new(LOG_LINE_FIXED_OVERHEAD_BYTES * 8));
        stream_pipe(
            std::io::Cursor::new(empty_flood),
            Uuid::new_v4(),
            0,
            LogStream::Stdout,
            seq,
            sink,
            budget,
            MAX_LOG_LINE_BYTES,
        )
        .await;

        let chunks: Vec<(LogStream, String)> = events
            .lock()
            .map_err(|_| "poisoned")?
            .iter()
            .filter_map(|m| match m {
                WorkerToBroker::LogChunk { stream, text, .. } => Some((*stream, text.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(chunks.len(), 9, "expected 8 empty lines + 1 notice");
        assert_eq!(
            chunks.last(),
            Some(&(LogStream::System, LOG_RUN_LIMIT_NOTICE.to_owned()))
        );
        Ok(())
    }

    #[test]
    fn artifact_zip_security_rejects_unsafe_names_deep_trees_and_shifted_roots()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. Cross-OS Zip Slip & control character validation.
        for bad in [
            "",
            "/etc/passwd",
            "../evil",
            "out\\..\\evil.txt",
            "dir\\file.txt",
            "a/../b.txt",
            "out/file\0.txt",
            "out/file\n.txt",
            "out/file\x1f.txt",
            "out/file\x7f.txt",
            "out/./a.txt",
            "out//a.txt",
        ] {
            assert!(
                matches!(
                    validate_archive_entry_name(bad),
                    Err(IsolationError::ArtifactEscape(_))
                ),
                "expected unsafe archive name {bad:?} to be rejected"
            );
        }
        for allowed in [
            "out/sub/report-1.txt",
            "out/[...slug]/page.html",
            "out/a/v1..v2.diff",
        ] {
            assert!(
                validate_archive_entry_name(allowed).is_ok(),
                "expected legitimate archive name {allowed:?} to be accepted"
            );
        }

        // Legitimate filenames containing `..` inside a segment pack cleanly into the ZIP.
        let dotdot_tmp = TempDir::new()?;
        let slug_dir = dotdot_tmp.path().join("out").join("[...slug]");
        let diff_dir = dotdot_tmp.path().join("out").join("a");
        std::fs::create_dir_all(&slug_dir)?;
        std::fs::create_dir_all(&diff_dir)?;
        std::fs::write(slug_dir.join("page.html"), b"<h1>ok</h1>")?;
        std::fs::write(diff_dir.join("v1..v2.diff"), b"--- a\n+++ b\n")?;
        let pinned_dotdot = pin_repo_root(dotdot_tmp.path())?;
        let Some((dotdot_zip, _)) = pack_artifacts_zip(
            &pinned_dotdot,
            &["out".to_owned()],
            MAX_ARTIFACT_ARCHIVE_BYTES,
            &SecretMasker::default(),
        )?
        else {
            return Err("expected zip for legitimate .. filenames".into());
        };
        let zip_str = String::from_utf8_lossy(&dotdot_zip);
        assert!(zip_str.contains("out/[...slug]/page.html"));
        assert!(zip_str.contains("out/a/v1..v2.diff"));

        // 2. Directory walk depth cap (<= 32 allowed, 33 rejected).
        let deep_tmp = TempDir::new()?;
        let pinned_deep = pin_repo_root(deep_tmp.path())?;
        let mut dir_path = deep_tmp.path().to_path_buf();
        for i in 1..=MAX_ARTIFACT_WALK_DEPTH {
            dir_path = dir_path.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&dir_path)?;
        std::fs::write(dir_path.join("ok.txt"), b"depth-32")?;
        let at_limit =
            collect_artifact_entries(&pinned_deep, &["d1".to_owned()], MAX_ARTIFACT_ARCHIVE_BYTES)?;
        assert_eq!(at_limit.len(), 1);

        let too_deep = dir_path.join("d33");
        std::fs::create_dir_all(&too_deep)?;
        std::fs::write(too_deep.join("nope.txt"), b"depth-33")?;
        let over_limit =
            collect_artifact_entries(&pinned_deep, &["d1".to_owned()], MAX_ARTIFACT_ARCHIVE_BYTES);
        assert!(
            matches!(over_limit, Err(IsolationError::ArtifactUpload(_))),
            "expected depth > 32 to be rejected, got {over_limit:?}"
        );

        // 3. Pinned root rejects symlink replacement after pinning (step mutation).
        let shift_tmp = TempDir::new()?;
        let outside = shift_tmp.path().join("outside");
        let repo = shift_tmp.path().join("repo");
        std::fs::create_dir_all(&outside)?;
        std::fs::create_dir_all(&repo)?;
        std::fs::write(outside.join("secret.txt"), b"host-secret")?;
        let pinned = pin_repo_root(&repo)?;
        std::fs::remove_dir_all(&repo)?;
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, &repo)?;
        }
        #[cfg(windows)]
        {
            if std::os::windows::fs::symlink_dir(&outside, &repo).is_err() {
                let status = std::process::Command::new("cmd")
                    .args([
                        "/C",
                        "mklink",
                        "/J",
                        &repo.to_string_lossy(),
                        &outside.to_string_lossy(),
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()?;
                assert!(status.success());
            }
        }
        let shifted = collect_artifact_entries(
            &pinned,
            &["secret.txt".to_owned()],
            MAX_ARTIFACT_ARCHIVE_BYTES,
        );
        assert!(
            matches!(shifted, Err(IsolationError::ArtifactEscape(_))),
            "expected shifted/symlinked repo root to be rejected, got {shifted:?}"
        );

        #[cfg(unix)]
        {
            let link_tmp = TempDir::new()?;
            let real_file = link_tmp.path().join("real.txt");
            let sym_file = link_tmp.path().join("sym.txt");
            std::fs::write(&real_file, b"ok")?;
            std::os::unix::fs::symlink(&real_file, &sym_file)?;
            assert!(open_artifact_file(&real_file).is_ok());
            assert!(
                open_artifact_file(&sym_file).is_err(),
                "O_NOFOLLOW must refuse opening a symlink"
            );
        }

        // 4. Entry count cap strictly below u16::MAX.
        assert!(MAX_ARTIFACT_ENTRIES <= 10_000 && MAX_ARTIFACT_ENTRIES < usize::from(u16::MAX));
        let count_tmp = TempDir::new()?;
        let count_dir = count_tmp.path().join("many");
        std::fs::create_dir_all(&count_dir)?;
        for i in 0..4u32 {
            std::fs::write(count_dir.join(format!("f{i}.txt")), b"x")?;
        }
        let pinned_count = pin_repo_root(count_tmp.path())?;
        assert_eq!(
            collect_artifact_entries_with_limits(
                &pinned_count,
                &["many".to_owned()],
                MAX_ARTIFACT_ARCHIVE_BYTES,
                4,
                MAX_ARTIFACT_WALK_DEPTH,
            )?
            .len(),
            4
        );
        assert!(matches!(
            collect_artifact_entries_with_limits(
                &pinned_count,
                &["many".to_owned()],
                MAX_ARTIFACT_ARCHIVE_BYTES,
                3,
                MAX_ARTIFACT_WALK_DEPTH,
            ),
            Err(IsolationError::ArtifactUpload(_))
        ));

        Ok(())
    }

    #[tokio::test]
    async fn run_job_steps_masks_clone_token_in_step_output()
    -> Result<(), Box<dyn std::error::Error>> {
        const CLONE_TOK: &str = "ghs_step_log_clone_canary_123456";
        let tmp = TempDir::new()?;
        let job_dir = tmp.path().join("job-mask");
        let cache_dir = tmp.path().join("cache");
        let repo_dir = job_dir.join("repo");
        tokio::fs::create_dir_all(&repo_dir).await?;
        tokio::fs::create_dir_all(job_dir.join("home")).await?;
        tokio::fs::create_dir_all(job_dir.join("config")).await?;
        tokio::fs::create_dir_all(job_dir.join("tmp")).await?;

        let job = DispatchJobPayload {
            run_id: Uuid::new_v4(),
            repo_full_name: "owner/demo".to_owned(),
            clone_url: "https://github.com/owner/demo.git".to_owned(),
            checkout_ref: "main".to_owned(),
            commit_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            base_sha: None,
            check_name: "check".to_owned(),
            tier: JobTier::Light,
            shell: ShellKind::Bash,
            steps: vec![format!("echo leaked={CLONE_TOK}")],
            env: BTreeMap::new(),
            event_kind: Some(TriggerKind::Push),
            pr_number: None,
            timeout_minutes: 2,
            artifacts: ArtifactConfig::default(),
            clone_token: Some(CLONE_TOK.to_owned()),
            artifact_upload_url: None,
            is_deploy: false,
            secret_env: BTreeMap::new(),
        };

        let host_env: Vec<(String, String)> = std::env::vars().collect();
        let job_env = build_job_env(&job, &job_dir, &cache_dir, &host_env);
        let (_tx, rx) = watch::channel(None);
        let events = Arc::new(Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let outcome = run_job_steps(&job, &repo_dir, &job_env, rx, move |evt| {
            if let Ok(mut g) = events_cb.lock() {
                g.push(evt);
            }
        })
        .await?;
        assert_eq!(outcome.conclusion, RunConclusion::Success);

        let wire = serde_json::to_string(&*events.lock().map_err(|_| "poisoned")?)?;
        assert!(!wire.contains(CLONE_TOK), "clone_token leaked: {wire}");
        assert!(
            wire.contains("leaked=***"),
            "expected masked output: {wire}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn cleanup_job_dir_removes_readonly_entries_and_unreadable_links_without_following_targets()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let job_dir = tmp.path().join("job-cleanup");
        let outside_dir = tmp.path().join("outside-target");
        let outside_sentinel = outside_dir.join("keep.txt");
        std::fs::create_dir_all(&outside_dir)?;
        std::fs::write(&outside_sentinel, "do not delete")?;

        let nested = job_dir.join("home").join("INetCache");
        let ie_target = nested.join("IE");
        std::fs::create_dir_all(&ie_target)?;
        std::fs::create_dir_all(job_dir.join("appdata"))?;
        std::fs::write(job_dir.join("appdata").join("cache.zip"), "zip")?;
        let ro_file = ie_target.join("readonly.dat");
        std::fs::write(&ro_file, "pack")?;
        let mut ro_perms = std::fs::metadata(&ro_file)?.permissions();
        ro_perms.set_readonly(true);
        std::fs::set_permissions(&ro_file, ro_perms)?;

        let root_link = tmp.path().join("root-link");
        #[cfg(windows)]
        {
            // Reproduce Windows WinINet/Electron `INetCache\Content.IE5`: a Hidden+System
            // directory junction with `Everyone:(DENY)(RD)`, a read-only junction (`+R /L`), and
            // external junctions whose targets must never be deleted.
            let content_ie5 = nested.join("Content.IE5");
            let ro_junction = job_dir.join("ro-junction");
            let outside_link = job_dir.join("outside-junction");
            for (link, target) in [
                (&content_ie5, &ie_target),
                (&ro_junction, &outside_dir),
                (&outside_link, &outside_dir),
                (&root_link, &outside_dir),
            ] {
                let output = std::process::Command::new("cmd")
                    .args(["/C", "mklink", "/J"])
                    .arg(link)
                    .arg(target)
                    .output()?;
                assert!(
                    output.status.success(),
                    "mklink /J failed for {}",
                    link.display()
                );
            }
            let output = std::process::Command::new("attrib")
                .args(["+H", "+S", "/L"])
                .arg(&content_ie5)
                .output()?;
            assert!(output.status.success(), "attrib +H +S /L failed");
            let output = std::process::Command::new("attrib")
                .args(["+R", "+H", "+S", "/L"])
                .arg(&ro_junction)
                .output()?;
            assert!(output.status.success(), "attrib +R +H +S /L failed");
            let output = std::process::Command::new("icacls")
                .arg(&content_ie5)
                .args(["/deny", "*S-1-1-0:(RD)", "/Q"])
                .output()?;
            assert!(output.status.success(), "icacls /deny Everyone:(RD) failed");
        }

        #[cfg(unix)]
        let outside_hardlink = {
            use std::os::unix::fs::PermissionsExt;
            let hardlink_src = outside_dir.join("store-file.txt");
            std::fs::write(&hardlink_src, "shared store")?;
            std::fs::set_permissions(&hardlink_src, std::fs::Permissions::from_mode(0o444))?;
            for (name, mode) in [
                ("locked-0000", 0o000),
                ("locked-0400", 0o400),
                ("locked-0500", 0o500),
                ("locked-0600", 0o600),
            ] {
                let locked_dir = job_dir.join(name);
                std::fs::create_dir_all(&locked_dir)?;
                std::fs::write(locked_dir.join("inside.txt"), "hello")?;
                if mode == 0o500 {
                    std::fs::hard_link(&hardlink_src, locked_dir.join("linked.txt"))?;
                }
                std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(mode))?;
            }
            std::os::unix::fs::symlink(&outside_dir, job_dir.join("outside-symlink"))?;
            std::os::unix::fs::symlink(&outside_dir, &root_link)?;
            hardlink_src
        };

        cleanup_job_dir(&job_dir).await?;
        assert!(!job_dir.exists(), "job_dir was not removed");
        cleanup_job_dir(&root_link).await?;
        assert!(
            std::fs::symlink_metadata(&root_link).is_err(),
            "root_link was not removed"
        );
        assert_eq!(
            std::fs::read_to_string(&outside_sentinel)?,
            "do not delete",
            "cleanup followed link and modified or deleted outside target"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&outside_hardlink)?.permissions().mode() & 0o777,
                0o444,
                "cleanup must not chmod hard-linked files outside job_dir"
            );
        }
        Ok(())
    }
}
