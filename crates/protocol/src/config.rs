use globset::{Glob, GlobSetBuilder};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::str::FromStr;
use thiserror::Error;

pub const MAX_JOB_ENV_ENTRIES: usize = 64;
pub const MAX_JOB_ENV_VALUE_BYTES: usize = 4 * 1024;
pub const MAX_DEPLOY_SECRETS: usize = 32;
pub const MAX_SECRET_NAME_BYTES: usize = 128;
pub const MAX_SECRET_VALUE_BYTES: usize = 64 * 1024;

/// Ref prefix kept on tag runs so a tag can never be mistaken for a branch of the same name.
pub const TAG_REF_PREFIX: &str = "refs/tags/";

const BLOCKED_JOB_ENV_PREFIXES: &[&str] = &[
    "GH_",
    "GITHUB_",
    "CLOUDFLARE_",
    "CF_",
    "AWS_",
    "OPENAI_",
    "ANTHROPIC_",
    "GEMINI_",
    "CI_ROUTER_",
    "SSH_",
    "POSTHOG_",
    "NPM_TOKEN",
    "CARGO_REGISTRY_TOKEN",
];

const PROTECTED_JOB_ENV_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "RUSTUP_HOME",
    "CARGO_HOME",
    "PNPM_CONFIG_STORE_DIR",
    "COREPACK_HOME",
    "NPM_CONFIG_CACHE",
    "ELECTRON_CONFIG_CACHE",
    "ELECTRON_CACHE",
    "ELECTRON_BUILDER_CACHE",
    "PIP_CACHE_DIR",
    "PLAYWRIGHT_BROWSERS_PATH",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_CONFIG_COUNT",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "CI",
    "CI_ROUTER",
];

const PROTECTED_JOB_ENV_PREFIXES: &[&str] = &["GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_", "DYLD_"];

const PROTECTED_SECRET_PREFIXES: &[&str] = &["CI_ROUTER_", "XDG_", "TMP", "GIT_CONFIG_", "DYLD_"];

const EVENT_DEPENDENT_METADATA_VARS: &[&str] = &[
    "CI_ROUTER_EVENT",
    "CI_ROUTER_BASE_SHA",
    "CI_ROUTER_PR_NUMBER",
    "CI_ROUTER_REF",
    "CI_ROUTER_SHA",
];

/// Returns `None` for missing, blank, or all-zero Git SHAs (such as GitHub's 40-zero `before`
/// SHA on a newly created branch push).
#[must_use]
pub fn normalize_git_sha(raw: Option<&str>) -> Option<&str> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() || trimmed.bytes().all(|b| b == b'0') {
        None
    } else {
        Some(trimmed)
    }
}

/// Returns the trimmed repository default branch, falling back to `"main"` when absent or blank.
#[must_use]
pub fn normalize_default_branch(raw: Option<&str>) -> &str {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("main")
}

/// Returns `true` if any step script references an event-dependent `CI_ROUTER_*` variable
/// (`CI_ROUTER_EVENT`, `CI_ROUTER_BASE_SHA`, `CI_ROUTER_PR_NUMBER`, `CI_ROUTER_REF`, or
/// `CI_ROUTER_SHA`), making tested-tree reuse across events unsafe.
#[must_use]
pub fn steps_use_event_dependent_metadata(steps: &[String]) -> bool {
    steps.iter().any(|step| {
        let upper = step.to_ascii_uppercase();
        EVENT_DEPENDENT_METADATA_VARS
            .iter()
            .any(|var| contains_identifier(&upper, var))
    })
}

fn contains_identifier(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut search_from = 0;
    while let Some(rel) = haystack[search_from..].find(needle) {
        let start = search_from + rel;
        let end = start + needle.len();
        let before_ok =
            start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let after_ok =
            end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if before_ok && after_ok {
            return true;
        }
        search_from = start + 1;
    }
    false
}

/// Returns `true` for a workflow file name such as `ci.yml` or a numeric workflow ID, the two
/// forms the GitHub workflow dispatch API accepts as one path segment.
#[must_use]
pub fn is_valid_fallback_workflow(workflow: &str) -> bool {
    if (1..=20).contains(&workflow.len()) && workflow.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let stem = workflow
        .strip_suffix(".yml")
        .or_else(|| workflow.strip_suffix(".yaml"));
    stem.is_some_and(|stem| {
        !stem.is_empty()
            && !workflow.contains("..")
            && stem
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    })
}

fn is_valid_schedule_branch(branch: &str) -> bool {
    !branch.is_empty()
        && !branch.starts_with('-')
        && !branch.contains("..")
        && !branch
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '?' | '#' | '%' | '\\'))
}

#[must_use]
pub fn is_valid_posix_env_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[must_use]
pub fn is_blocked_job_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    BLOCKED_JOB_ENV_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
        || PROTECTED_JOB_ENV_KEYS.contains(&upper.as_str())
        || PROTECTED_JOB_ENV_PREFIXES
            .iter()
            .any(|prefix| upper.starts_with(prefix))
}

pub fn validate_job_env_entry(key: &str, value: &str) -> Result<(), String> {
    if !is_valid_posix_env_key(key) {
        return Err(format!(
            "env key '{key}' must be a valid POSIX identifier matching ^[A-Za-z_][A-Za-z0-9_]*$"
        ));
    }
    let upper = key.to_ascii_uppercase();
    if BLOCKED_JOB_ENV_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
    {
        return Err(format!(
            "env key '{key}' uses a blocked secret or reserved prefix"
        ));
    }
    if PROTECTED_JOB_ENV_KEYS.contains(&upper.as_str())
        || PROTECTED_JOB_ENV_PREFIXES
            .iter()
            .any(|prefix| upper.starts_with(prefix))
    {
        return Err(format!(
            "env key '{key}' is sandbox-protected and cannot be overridden"
        ));
    }
    if value.as_bytes().contains(&0) {
        return Err(format!("env value for '{key}' must not contain NUL bytes"));
    }
    if value.len() > MAX_JOB_ENV_VALUE_BYTES {
        return Err(format!(
            "env value for '{key}' exceeds maximum size of {MAX_JOB_ENV_VALUE_BYTES} bytes"
        ));
    }
    Ok(())
}

pub fn validate_job_env_map(env: &BTreeMap<String, String>) -> Result<(), ConfigError> {
    if env.len() > MAX_JOB_ENV_ENTRIES {
        return Err(ConfigError::Validation(format!(
            "env must contain at most {MAX_JOB_ENV_ENTRIES} entries (got {})",
            env.len()
        )));
    }
    let mut seen_upper: BTreeMap<String, &str> = BTreeMap::new();
    for (key, value) in env {
        validate_job_env_entry(key, value).map_err(ConfigError::Validation)?;
        let upper = key.to_ascii_uppercase();
        if let Some(prev) = seen_upper.insert(upper, key.as_str()) {
            return Err(ConfigError::Validation(format!(
                "env contains duplicate keys differing only by case: '{prev}' and '{key}'"
            )));
        }
    }
    Ok(())
}

/// Validates a repository secret name. Secrets may use credential prefixes such as
/// `CLOUDFLARE_`, unlike plain `env` keys, but never sandbox-protected variables.
pub fn validate_secret_name(name: &str) -> Result<(), String> {
    if name.len() > MAX_SECRET_NAME_BYTES {
        return Err(format!(
            "secret name exceeds maximum length of {MAX_SECRET_NAME_BYTES} characters"
        ));
    }
    let well_formed = name
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if !well_formed {
        return Err(format!(
            "secret name '{}' must match ^[A-Z_][A-Z0-9_]*$",
            name.escape_default()
        ));
    }
    if PROTECTED_JOB_ENV_KEYS.contains(&name)
        || PROTECTED_SECRET_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
    {
        return Err(format!(
            "secret name '{name}' is reserved or sandbox-protected"
        ));
    }
    Ok(())
}

/// Validates a secret value. Errors never include the value.
pub fn validate_secret_value(value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err("secret value must not be empty".to_owned());
    }
    if value.len() > MAX_SECRET_VALUE_BYTES {
        return Err(format!(
            "secret value exceeds maximum size of {MAX_SECRET_VALUE_BYTES} bytes"
        ));
    }
    if value.as_bytes().contains(&0) {
        return Err("secret value must not contain NUL bytes".to_owned());
    }
    Ok(())
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid JSON in .ci.json: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("invalid .ci.json: {0}")]
    Validation(String),
    #[error("invalid glob pattern '{pattern}': {source}")]
    InvalidGlob {
        pattern: String,
        source: globset::Error,
    },
    #[error("invalid cron expression '{expr}': {message}")]
    InvalidCron { expr: String, message: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "lowercase")]
pub enum JobTier {
    #[default]
    Light,
    Heavy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum TargetOs {
    Any,
    Linux,
    Macos,
    Windows,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum OsRequirement {
    Single(TargetOs),
    Multiple(Vec<TargetOs>),
}

impl Default for OsRequirement {
    fn default() -> Self {
        Self::Single(TargetOs::Any)
    }
}

impl OsRequirement {
    #[must_use]
    pub fn as_list(&self) -> Vec<TargetOs> {
        match self {
            Self::Single(os) => vec![*os],
            Self::Multiple(list) => list.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "lowercase")]
pub enum ShellKind {
    #[default]
    Bash,
    Pwsh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ConcurrencyPolicy {
    CancelInProgress,
    QueueLatest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "lowercase")]
pub enum FallbackMode {
    #[default]
    Queue,
    Github,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FallbackConfig {
    #[serde(default)]
    pub mode: FallbackMode,
    #[serde(default = "default_fallback_after_minutes")]
    pub after_minutes: u32,
    #[serde(default)]
    pub workflow: Option<String>,
}

impl Default for FallbackConfig {
    fn default() -> Self {
        Self {
            mode: FallbackMode::Queue,
            after_minutes: default_fallback_after_minutes(),
            workflow: None,
        }
    }
}

const fn default_fallback_after_minutes() -> u32 {
    5
}

const fn default_timeout_minutes() -> u32 {
    15
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "lowercase")]
pub enum ArtifactWhen {
    #[default]
    Failure,
    Always,
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactConfig {
    #[serde(default)]
    pub when: ArtifactWhen,
    #[serde(default)]
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "camelCase")]
pub struct PullRequestEventConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub skip_draft: bool,
    #[serde(default)]
    pub steps: Option<Vec<String>>,
    #[serde(default)]
    pub tier: Option<JobTier>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PushEventConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Branches that trigger push checks. Omit to match the repository's default branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branches: Option<Vec<String>>,
    #[serde(default)]
    pub steps: Option<Vec<String>>,
    #[serde(default)]
    pub tier: Option<JobTier>,
}

impl Default for PushEventConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            branches: None,
            steps: None,
            tier: None,
        }
    }
}

impl PushEventConfig {
    /// Returns whether `branch` matches this push trigger, defaulting to `default_branch`
    /// when `branches` is omitted.
    #[must_use]
    pub fn matches_branch(&self, branch: &str, default_branch: &str) -> bool {
        match &self.branches {
            Some(branches) => branches.iter().any(|b| b == branch),
            None => branch == default_branch,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleEventConfig {
    pub cron: String,
    /// Branch to run scheduled checks against. Omit to use the repository's default branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default)]
    pub steps: Option<Vec<String>>,
    #[serde(default)]
    pub tier: Option<JobTier>,
}

impl ScheduleEventConfig {
    /// Returns the explicit scheduled branch or `default_branch` when omitted.
    #[must_use]
    pub fn effective_branch<'a>(&'a self, default_branch: &'a str) -> &'a str {
        self.branch.as_deref().unwrap_or(default_branch)
    }
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub struct EventsConfig {
    #[serde(default)]
    pub pull_request: Option<PullRequestEventConfig>,
    #[serde(default)]
    pub push: Option<PushEventConfig>,
    #[serde(default)]
    pub schedule: Option<ScheduleEventConfig>,
}

/// Deploy phase with encrypted repository secrets. It runs only for pushes to an allowed branch
/// or tag, or an explicit admin trigger. Pull requests and schedules never deploy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeployConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Exact branch names, plus tag patterns ending in `*` such as `v*`. Omit to deploy on
    /// the repository's default branch. A pattern matches tags only, never branches. Any ref
    /// other than the default branch must also be allowed by the default branch's `.ci.json`,
    /// may use only the secrets listed there, and cannot turn off its `afterCheck`. An empty
    /// list leaves only admin-triggered deploys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branches: Option<Vec<String>>,
    /// Deploy only after the check run for the same commit succeeds.
    #[serde(default = "default_true")]
    pub after_check: bool,
    #[serde(default)]
    pub tier: JobTier,
    #[serde(default)]
    pub os: OsRequirement,
    #[serde(default)]
    pub shell: ShellKind,
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default)]
    pub steps: Vec<String>,
    /// Non-secret variables for deploy steps. The top-level `env` is not inherited.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Names of broker-stored secrets exposed to deploy steps as environment variables.
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default = "default_timeout_minutes")]
    pub timeout_minutes: u32,
    #[serde(default)]
    pub artifacts: ArtifactConfig,
}

impl DeployConfig {
    /// `ref_name` is a branch name, or a full `refs/tags/<tag>` ref for tags.
    #[must_use]
    pub fn allows_ref(&self, ref_name: &str, default_branch: &str) -> bool {
        if !self.enabled {
            return false;
        }
        match &self.branches {
            Some(branches) => match ref_name.strip_prefix(TAG_REF_PREFIX) {
                Some(tag) => branches
                    .iter()
                    .filter_map(|entry| entry.strip_suffix('*'))
                    .any(|prefix| !prefix.is_empty() && tag.starts_with(prefix)),
                None => !ref_name.contains('*') && branches.iter().any(|b| b == ref_name),
            },
            None => {
                !ref_name.starts_with(TAG_REF_PREFIX)
                    && !ref_name.contains('*')
                    && !default_branch.is_empty()
                    && ref_name == default_branch
            }
        }
    }

    /// Checks this deploy of `ref_name` against `base`, the default branch's deploy block.
    pub fn check_policy(
        &self,
        base: Option<&Self>,
        ref_name: &str,
        default_branch: &str,
    ) -> Result<(), String> {
        let Some(base) = base.filter(|base| base.allows_ref(ref_name, default_branch)) else {
            return Err(
                "the default branch's .ci.json does not allow this ref to deploy".to_owned(),
            );
        };
        if let Some(extra) = self.secrets.iter().find(|s| !base.secrets.contains(s)) {
            return Err(format!(
                "secret '{extra}' is not in deploy.secrets on the default branch"
            ));
        }
        if base.after_check && !self.after_check {
            return Err("the default branch requires deploy.afterCheck".to_owned());
        }
        Ok(())
    }

    pub fn plan(&self, check_name: &str, config_hash: String) -> Result<ResolvedPlan, ConfigError> {
        let os = self.os.as_list();
        let plan_hash = compute_plan_hash(
            self.tier,
            &os,
            self.shell,
            &self.tools,
            &self.steps,
            &self.env,
        )?;
        Ok(ResolvedPlan {
            check_name: format!("{check_name} / deploy"),
            tier: self.tier,
            os,
            shell: self.shell,
            tools: self.tools.clone(),
            steps: self.steps.clone(),
            env: self.env.clone(),
            timeout_minutes: self.timeout_minutes,
            concurrency: Some(ConcurrencyPolicy::QueueLatest),
            fallback: FallbackConfig::default(),
            artifacts: self.artifacts.clone(),
            tested_tree_skip: false,
            config_hash,
            plan_hash,
            is_deploy: true,
            deploy_secrets: self.secrets.clone(),
            pending_deploy: None,
        })
    }

    fn validate(&self, push: &PushEventConfig) -> Result<(), ConfigError> {
        let invalid = |msg: String| Err(ConfigError::Validation(msg));
        if !(1..=120).contains(&self.timeout_minutes) {
            return invalid("deploy.timeoutMinutes must be between 1 and 120".to_owned());
        }
        if self.os.as_list().is_empty() {
            return invalid("deploy.os list must not be empty".to_owned());
        }
        if self.enabled && self.steps.is_empty() {
            return invalid("deploy.steps must not be empty when deploy is enabled".to_owned());
        }
        validate_step_list("deploy.steps", &self.steps)?;
        validate_artifact_paths(&self.artifacts)?;
        validate_job_env_map(&self.env)?;

        let mut first_non_tag_branch: Option<&str> = None;
        if let Some(branches) = &self.branches {
            for entry in branches {
                let literal = entry.strip_suffix('*').unwrap_or(entry);
                if literal.trim().is_empty()
                    || literal.trim() != literal
                    || literal.contains(['*', '?', '[', ']'])
                    || literal.starts_with("refs/")
                {
                    return invalid(format!(
                        "deploy.branches entry '{entry}' must be an exact branch name or a tag prefix ending in '*' such as 'v*'"
                    ));
                }
                if self.enabled && self.after_check && !entry.ends_with('*') {
                    match &push.branches {
                        Some(push_branches) => {
                            if !push_branches.contains(entry) {
                                return invalid(format!(
                                    "deploy.branches entry '{entry}' must also be in events.push.branches when deploy.afterCheck is true"
                                ));
                            }
                        }
                        None => {
                            if let Some(prev) = first_non_tag_branch
                                && prev != entry
                            {
                                return invalid(format!(
                                    "deploy.branches lists multiple branches ('{prev}', '{entry}'); list them in events.push.branches when deploy.afterCheck is true"
                                ));
                            }
                            first_non_tag_branch = Some(entry);
                        }
                    }
                }
            }
        }
        let has_push_gated_refs = self.branches.as_ref().is_none_or(|b| !b.is_empty());
        if self.enabled && self.after_check && has_push_gated_refs && !push.enabled {
            return invalid(
                "events.push must be enabled when deploy.afterCheck is true".to_owned(),
            );
        }

        if self.secrets.len() > MAX_DEPLOY_SECRETS {
            return invalid(format!(
                "deploy.secrets must contain at most {MAX_DEPLOY_SECRETS} names (got {})",
                self.secrets.len()
            ));
        }
        for (idx, name) in self.secrets.iter().enumerate() {
            validate_secret_name(name).map_err(ConfigError::Validation)?;
            if self.secrets[..idx].contains(name) {
                return invalid(format!("deploy.secrets lists '{name}' more than once"));
            }
            if self.env.keys().any(|key| key.eq_ignore_ascii_case(name)) {
                return invalid(format!(
                    "'{name}' must not be in both deploy.env and deploy.secrets"
                ));
            }
        }
        Ok(())
    }
}

/// Repository CI manifest committed as `.ci.json` at the repository root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CiConfig {
    #[serde(rename = "$schema", default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub tier: JobTier,
    #[serde(default)]
    pub os: OsRequirement,
    #[serde(default)]
    pub shell: ShellKind,
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default)]
    pub steps: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub paths_ignore: Vec<String>,
    #[serde(default)]
    pub tested_tree_skip: bool,
    #[serde(default = "default_timeout_minutes")]
    pub timeout_minutes: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concurrency: Option<ConcurrencyPolicy>,
    #[serde(default)]
    pub fallback: FallbackConfig,
    #[serde(default)]
    pub events: EventsConfig,
    #[serde(default)]
    pub artifacts: ArtifactConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deploy: Option<DeployConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerKind {
    Push,
    PullRequest,
    Schedule,
    Manual,
}

impl TriggerKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Push => "push",
            Self::PullRequest => "pull_request",
            Self::Schedule => "schedule",
            Self::Manual => "manual",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerContext {
    pub kind: TriggerKind,
    pub branch: String,
    pub default_branch: Option<String>,
    pub is_draft: bool,
    pub changed_files: Option<Vec<String>>,
}

impl TriggerContext {
    #[must_use]
    pub fn effective_default_branch(&self) -> &str {
        normalize_default_branch(self.default_branch.as_deref())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPlan {
    pub check_name: String,
    pub tier: JobTier,
    pub os: Vec<TargetOs>,
    pub shell: ShellKind,
    pub tools: Vec<String>,
    pub steps: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub timeout_minutes: u32,
    pub concurrency: Option<ConcurrencyPolicy>,
    pub fallback: FallbackConfig,
    pub artifacts: ArtifactConfig,
    pub tested_tree_skip: bool,
    pub config_hash: String,
    pub plan_hash: String,
    pub is_deploy: bool,
    pub deploy_secrets: Vec<String>,
    /// Deploy to enqueue once this check run succeeds.
    pub pending_deploy: Option<DeployConfig>,
}

impl ResolvedPlan {
    #[must_use]
    pub fn uses_event_dependent_metadata(&self) -> bool {
        steps_use_event_dependent_metadata(&self.steps)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventResolution {
    Run(Box<ResolvedPlan>),
    Skip(String),
}

impl CiConfig {
    pub fn parse_and_validate(raw: &str) -> Result<Self, ConfigError> {
        let cfg: Self = serde_json::from_str(raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if !(1..=120).contains(&self.timeout_minutes) {
            return Err(ConfigError::Validation(
                "timeoutMinutes must be between 1 and 120".to_owned(),
            ));
        }

        let os_list = self.os.as_list();
        if os_list.is_empty() {
            return Err(ConfigError::Validation(
                "os list must not be empty".to_owned(),
            ));
        }

        let has_event_steps = self
            .events
            .pull_request
            .as_ref()
            .and_then(|e| e.steps.as_ref())
            .is_some_and(|s| !s.is_empty())
            || self
                .events
                .push
                .as_ref()
                .and_then(|e| e.steps.as_ref())
                .is_some_and(|s| !s.is_empty())
            || self
                .events
                .schedule
                .as_ref()
                .and_then(|e| e.steps.as_ref())
                .is_some_and(|s| !s.is_empty());

        if self.steps.is_empty() && !has_event_steps {
            return Err(ConfigError::Validation(
                "at least one command is required in steps or events.<name>.steps".to_owned(),
            ));
        }

        validate_step_list("steps", &self.steps)?;
        validate_job_env_map(&self.env)?;
        if let Some(pr) = &self.events.pull_request
            && let Some(steps) = &pr.steps
        {
            validate_step_list("events.pull_request.steps", steps)?;
        }
        if let Some(push) = &self.events.push {
            if let Some(steps) = &push.steps {
                validate_step_list("events.push.steps", steps)?;
            }
            if push.enabled && push.branches.as_ref().is_some_and(Vec::is_empty) {
                return Err(ConfigError::Validation(
                    "events.push.branches must not be empty when push is enabled".to_owned(),
                ));
            }
        }
        if let Some(schedule) = &self.events.schedule {
            if let Some(steps) = &schedule.steps {
                validate_step_list("events.schedule.steps", steps)?;
            }
            parse_cron_schedule(&schedule.cron)?;
            if let Some(branch) = &schedule.branch
                && !is_valid_schedule_branch(branch)
            {
                return Err(ConfigError::Validation(format!(
                    "events.schedule.branch '{}' is not a valid branch name",
                    branch.escape_default()
                )));
            }
        }

        for pattern in &self.paths_ignore {
            Glob::new(pattern).map_err(|source| ConfigError::InvalidGlob {
                pattern: pattern.clone(),
                source,
            })?;
        }

        let workflow = self
            .fallback
            .workflow
            .as_deref()
            .filter(|w| !w.trim().is_empty());
        if let Some(workflow) = workflow
            && !is_valid_fallback_workflow(workflow)
        {
            return Err(ConfigError::Validation(format!(
                "fallback.workflow '{}' must be a workflow file name such as 'ci.yml' or a numeric workflow ID",
                workflow.escape_default()
            )));
        }
        if self.fallback.mode == FallbackMode::Github {
            if self.fallback.after_minutes == 0 || self.fallback.after_minutes > 120 {
                return Err(ConfigError::Validation(
                    "fallback.afterMinutes must be between 1 and 120 when mode is github"
                        .to_owned(),
                ));
            }
            if workflow.is_none() {
                return Err(ConfigError::Validation(
                    "fallback.workflow is required when fallback.mode is github".to_owned(),
                ));
            }
        }

        validate_artifact_paths(&self.artifacts)?;
        if let Some(deploy) = &self.deploy {
            deploy.validate(&self.events.push.clone().unwrap_or_default())?;
        }

        Ok(())
    }

    /// Returns the deploy block when a push to `ref_name` may run it.
    #[must_use]
    pub fn deploy_for_ref(&self, ref_name: &str, default_branch: &str) -> Option<&DeployConfig> {
        self.deploy
            .as_ref()
            .filter(|d| d.allows_ref(ref_name, default_branch))
    }

    pub fn ignores_changes(&self, changed_files: Option<&[String]>) -> Result<bool, ConfigError> {
        match changed_files {
            Some(files) if !files.is_empty() && !self.paths_ignore.is_empty() => {
                all_paths_ignored(files, &self.paths_ignore)
            }
            _ => Ok(false),
        }
    }

    #[must_use]
    pub fn check_name(&self) -> &str {
        self.name.as_deref().unwrap_or("ci-router / check")
    }

    pub fn config_hash(&self) -> Result<String, ConfigError> {
        let canonical = serde_json::to_vec(self)?;
        let digest = Sha256::digest(&canonical);
        Ok(hex::encode(digest))
    }

    pub fn resolve(&self, ctx: &TriggerContext) -> Result<EventResolution, ConfigError> {
        if self.ignores_changes(ctx.changed_files.as_deref())? {
            return Ok(EventResolution::Skip(
                "all changed files match pathsIgnore".to_owned(),
            ));
        }

        let default_branch = ctx.effective_default_branch();
        let pending_deploy = if ctx.kind == TriggerKind::Push {
            self.deploy_for_ref(&ctx.branch, default_branch)
                .filter(|deploy| deploy.after_check)
                .cloned()
        } else {
            None
        };

        let (steps, tier_override) = match ctx.kind {
            TriggerKind::PullRequest => {
                let pr_cfg = self
                    .events
                    .pull_request
                    .clone()
                    .unwrap_or(PullRequestEventConfig {
                        enabled: true,
                        skip_draft: false,
                        steps: None,
                        tier: None,
                    });
                if !pr_cfg.enabled {
                    return Ok(EventResolution::Skip(
                        "pull_request event disabled in .ci.json".to_owned(),
                    ));
                }
                if pr_cfg.skip_draft && ctx.is_draft {
                    return Ok(EventResolution::Skip(
                        "draft pull request skipped by .ci.json".to_owned(),
                    ));
                }
                (
                    pr_cfg.steps.unwrap_or_else(|| self.steps.clone()),
                    pr_cfg.tier,
                )
            }
            TriggerKind::Push => {
                let push_cfg = self.events.push.clone().unwrap_or_default();
                if !push_cfg.enabled {
                    return Ok(EventResolution::Skip(
                        "push event disabled in .ci.json".to_owned(),
                    ));
                }
                let gates_tag_deploy =
                    ctx.branch.starts_with(TAG_REF_PREFIX) && pending_deploy.is_some();
                if !gates_tag_deploy && !push_cfg.matches_branch(&ctx.branch, default_branch) {
                    let reason = match &push_cfg.branches {
                        Some(branches) => format!(
                            "branch '{}' is not in events.push.branches [{}]",
                            ctx.branch,
                            branches.join(", ")
                        ),
                        None => format!(
                            "branch '{}' does not match default branch '{default_branch}'",
                            ctx.branch
                        ),
                    };
                    return Ok(EventResolution::Skip(reason));
                }
                (
                    push_cfg.steps.unwrap_or_else(|| self.steps.clone()),
                    push_cfg.tier,
                )
            }
            TriggerKind::Schedule => {
                let Some(sched) = &self.events.schedule else {
                    return Ok(EventResolution::Skip(
                        "schedule event not configured in .ci.json".to_owned(),
                    ));
                };
                (
                    sched.steps.clone().unwrap_or_else(|| self.steps.clone()),
                    sched.tier,
                )
            }
            TriggerKind::Manual => (self.steps.clone(), None),
        };

        if steps.is_empty() {
            return Ok(EventResolution::Skip(
                "no steps configured for this event".to_owned(),
            ));
        }

        let effective_tier = tier_override.unwrap_or(self.tier);
        let effective_os = self.os.as_list();
        let plan_hash = compute_plan_hash(
            effective_tier,
            &effective_os,
            self.shell,
            &self.tools,
            &steps,
            &self.env,
        )?;

        Ok(EventResolution::Run(Box::new(ResolvedPlan {
            check_name: self.check_name().to_owned(),
            tier: effective_tier,
            os: effective_os,
            shell: self.shell,
            tools: self.tools.clone(),
            steps,
            env: self.env.clone(),
            timeout_minutes: self.timeout_minutes,
            concurrency: self.concurrency,
            fallback: self.fallback.clone(),
            artifacts: self.artifacts.clone(),
            tested_tree_skip: self.tested_tree_skip,
            config_hash: self.config_hash()?,
            plan_hash,
            is_deploy: false,
            deploy_secrets: Vec::new(),
            pending_deploy,
        })))
    }
}

pub fn compute_plan_hash(
    tier: JobTier,
    os: &[TargetOs],
    shell: ShellKind,
    tools: &[String],
    steps: &[String],
    env: &BTreeMap<String, String>,
) -> Result<String, ConfigError> {
    let canonical = serde_json::to_vec(&(tier, os, shell, tools, steps, env))?;
    let digest = Sha256::digest(&canonical);
    Ok(hex::encode(digest))
}

fn validate_step_list(field: &str, steps: &[String]) -> Result<(), ConfigError> {
    for (idx, step) in steps.iter().enumerate() {
        if step.trim().is_empty() {
            return Err(ConfigError::Validation(format!(
                "{field}[{idx}] must not be empty"
            )));
        }
    }
    Ok(())
}

fn validate_artifact_paths(artifacts: &ArtifactConfig) -> Result<(), ConfigError> {
    for path in &artifacts.paths {
        if path.trim().is_empty() || path.contains("..") || path.starts_with('/') {
            return Err(ConfigError::Validation(format!(
                "artifact path '{path}' must be a relative path inside the repository"
            )));
        }
    }
    Ok(())
}

/// Accepts standard 5-field Unix cron expressions (min hour dom mon dow) and 6/7-field cron crate syntax.
pub fn parse_cron_schedule(expr: &str) -> Result<cron::Schedule, ConfigError> {
    let trimmed = expr.trim();
    let fields: Vec<&str> = trimmed.split_whitespace().collect();
    let normalized = if fields.len() == 5 {
        format!("0 {trimmed}")
    } else {
        trimmed.to_owned()
    };
    cron::Schedule::from_str(&normalized).map_err(|e| ConfigError::InvalidCron {
        expr: expr.to_owned(),
        message: e.to_string(),
    })
}

fn all_paths_ignored(files: &[String], patterns: &[String]) -> Result<bool, ConfigError> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = Glob::new(pattern).map_err(|source| ConfigError::InvalidGlob {
            pattern: pattern.clone(),
            source,
        })?;
        builder.add(glob);
    }
    let set = builder.build().map_err(|source| ConfigError::InvalidGlob {
        pattern: patterns.join(","),
        source,
    })?;
    Ok(files.iter().all(|f| set.is_match(f)))
}

pub fn generate_schema_json() -> Result<String, ConfigError> {
    let schema = schemars::schema_for!(CiConfig);
    Ok(serde_json::to_string_pretty(&schema)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_config_validates_with_defaults() -> Result<(), ConfigError> {
        let cfg = CiConfig::parse_and_validate(
            r#"{ "steps": ["pnpm install --frozen-lockfile", "pnpm check"] }"#,
        )?;
        assert_eq!(cfg.tier, JobTier::Light);
        assert_eq!(cfg.shell, ShellKind::Bash);
        assert_eq!(cfg.timeout_minutes, 15);
        assert_eq!(cfg.fallback.mode, FallbackMode::Queue);
        Ok(())
    }

    #[test]
    fn rejects_empty_steps_and_bad_github_fallback() {
        assert!(CiConfig::parse_and_validate(r#"{}"#).is_err());
        assert!(
            CiConfig::parse_and_validate(
                r#"{ "steps": ["pnpm check"], "fallback": { "mode": "github" } }"#
            )
            .is_err()
        );
    }

    #[test]
    fn paths_ignore_skips_docs_only_pr() -> Result<(), ConfigError> {
        let cfg = CiConfig::parse_and_validate(
            r#"{
                "steps": ["pnpm check"],
                "pathsIgnore": ["**/*.md", ".gitmessage"],
                "events": {
                    "pull_request": { "skipDraft": true },
                    "schedule": { "cron": "30 19 * * *", "steps": ["pnpm test:ui"] }
                }
            }"#,
        )?;

        let docs_only = cfg.resolve(&TriggerContext {
            kind: TriggerKind::PullRequest,
            branch: "feat/docs".to_owned(),
            default_branch: None,
            is_draft: false,
            changed_files: Some(vec!["README.md".to_owned(), "docs/guide.md".to_owned()]),
        })?;
        assert!(matches!(docs_only, EventResolution::Skip(_)));

        let code_change = cfg.resolve(&TriggerContext {
            kind: TriggerKind::PullRequest,
            branch: "feat/code".to_owned(),
            default_branch: None,
            is_draft: false,
            changed_files: Some(vec!["README.md".to_owned(), "src/main.rs".to_owned()]),
        })?;
        assert!(matches!(code_change, EventResolution::Run(_)));

        let draft = cfg.resolve(&TriggerContext {
            kind: TriggerKind::PullRequest,
            branch: "feat/code".to_owned(),
            default_branch: None,
            is_draft: true,
            changed_files: Some(vec!["src/main.rs".to_owned()]),
        })?;
        assert!(matches!(draft, EventResolution::Skip(_)));
        Ok(())
    }

    #[test]
    fn schema_generates_valid_json() -> Result<(), ConfigError> {
        let json = generate_schema_json()?;
        let parsed: serde_json::Value = serde_json::from_str(&json)?;
        assert!(parsed.get("properties").is_some());
        assert!(parsed["properties"].get("concurrency").is_some());
        assert!(parsed["properties"].get("env").is_some());
        Ok(())
    }

    #[test]
    fn concurrency_policy_validates_kebab_case_variants() -> Result<(), ConfigError> {
        let pr_cfg = CiConfig::parse_and_validate(
            r#"{ "steps": ["cargo test"], "concurrency": "cancel-in-progress" }"#,
        )?;
        assert_eq!(
            pr_cfg.concurrency,
            Some(ConcurrencyPolicy::CancelInProgress)
        );

        let push_cfg = CiConfig::parse_and_validate(
            r#"{ "steps": ["cargo test"], "concurrency": "queue-latest" }"#,
        )?;
        assert_eq!(push_cfg.concurrency, Some(ConcurrencyPolicy::QueueLatest));

        assert!(
            CiConfig::parse_and_validate(
                r#"{ "steps": ["cargo test"], "concurrency": "invalid-policy" }"#
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn plan_hash_reflects_effective_execution_plan_only() -> Result<(), ConfigError> {
        let cfg = CiConfig::parse_and_validate(
            r#"{
                "name": "app / check",
                "steps": ["cargo check"],
                "events": {
                    "pull_request": { "steps": ["cargo check"] },
                    "push": { "branches": ["main"], "steps": ["cargo check", "cargo test"] }
                }
            }"#,
        )?;

        let pr_plan = match cfg.resolve(&TriggerContext {
            kind: TriggerKind::PullRequest,
            branch: "feat/a".to_owned(),
            default_branch: None,
            is_draft: false,
            changed_files: None,
        })? {
            EventResolution::Run(p) => p,
            EventResolution::Skip(r) => panic!("unexpected skip: {r}"),
        };

        let push_plan = match cfg.resolve(&TriggerContext {
            kind: TriggerKind::Push,
            branch: "main".to_owned(),
            default_branch: None,
            is_draft: false,
            changed_files: None,
        })? {
            EventResolution::Run(p) => p,
            EventResolution::Skip(r) => panic!("unexpected skip: {r}"),
        };

        assert_eq!(pr_plan.config_hash, push_plan.config_hash);
        assert_ne!(pr_plan.plan_hash, push_plan.plan_hash);

        let same_steps_cfg = CiConfig::parse_and_validate(
            r#"{
                "name": "renamed / check",
                "pathsIgnore": ["**/*.md"],
                "steps": ["cargo check"]
            }"#,
        )?;
        let same_plan = match same_steps_cfg.resolve(&TriggerContext {
            kind: TriggerKind::Push,
            branch: "main".to_owned(),
            default_branch: None,
            is_draft: false,
            changed_files: None,
        })? {
            EventResolution::Run(p) => p,
            EventResolution::Skip(r) => panic!("unexpected skip: {r}"),
        };
        assert_ne!(pr_plan.config_hash, same_plan.config_hash);
        assert_eq!(pr_plan.plan_hash, same_plan.plan_hash);
        Ok(())
    }

    #[test]
    fn env_validation_accepts_non_secret_vars_and_updates_plan_hash() -> Result<(), ConfigError> {
        let base_cfg = CiConfig::parse_and_validate(r#"{ "steps": ["cargo test"] }"#)?;
        assert!(base_cfg.env.is_empty());

        let env_cfg = CiConfig::parse_and_validate(
            r#"{
                "steps": ["cargo test"],
                "env": {
                    "NODE_ENV": "test",
                    "RUST_BACKTRACE": "1",
                    "_CUSTOM_FLAG_2": "enabled"
                }
            }"#,
        )?;
        assert_eq!(
            env_cfg.env.get("NODE_ENV").map(String::as_str),
            Some("test")
        );
        assert_eq!(
            env_cfg.env.get("RUST_BACKTRACE").map(String::as_str),
            Some("1")
        );

        let ctx = TriggerContext {
            kind: TriggerKind::Push,
            branch: "main".to_owned(),
            default_branch: None,
            is_draft: false,
            changed_files: None,
        };
        let EventResolution::Run(base_plan) = base_cfg.resolve(&ctx)? else {
            panic!("expected Run for base_cfg");
        };
        let EventResolution::Run(env_plan) = env_cfg.resolve(&ctx)? else {
            panic!("expected Run for env_cfg");
        };
        assert_eq!(env_plan.env, env_cfg.env);
        assert_ne!(
            base_plan.plan_hash, env_plan.plan_hash,
            "adding env vars must change plan_hash"
        );

        let env_cfg_modified = CiConfig::parse_and_validate(
            r#"{
                "steps": ["cargo test"],
                "env": {
                    "NODE_ENV": "production",
                    "RUST_BACKTRACE": "1",
                    "_CUSTOM_FLAG_2": "enabled"
                }
            }"#,
        )?;
        let EventResolution::Run(modified_plan) = env_cfg_modified.resolve(&ctx)? else {
            panic!("expected Run for env_cfg_modified");
        };
        assert_ne!(
            env_plan.plan_hash, modified_plan.plan_hash,
            "changing an env value must change plan_hash"
        );
        Ok(())
    }

    #[test]
    fn env_validation_rejects_invalid_keys_limits_and_values() -> Result<(), ConfigError> {
        for bad_key in ["", "1BAD", "BAD-KEY", "BAD KEY", "BAD=KEY", "BAD.KEY"] {
            let raw = serde_json::json!({
                "steps": ["true"],
                "env": { bad_key: "val" }
            })
            .to_string();
            assert!(
                CiConfig::parse_and_validate(&raw).is_err(),
                "expected invalid key '{bad_key}' to be rejected"
            );
        }

        // Exact 4 KiB value allowed, 4 KiB + 1 rejected.
        let max_val = "a".repeat(MAX_JOB_ENV_VALUE_BYTES);
        let ok_raw = serde_json::json!({
            "steps": ["true"],
            "env": { "MAX_OK": max_val }
        })
        .to_string();
        assert!(CiConfig::parse_and_validate(&ok_raw).is_ok());

        let too_big_val = "a".repeat(MAX_JOB_ENV_VALUE_BYTES + 1);
        let err_raw = serde_json::json!({
            "steps": ["true"],
            "env": { "TOO_BIG": too_big_val }
        })
        .to_string();
        assert!(CiConfig::parse_and_validate(&err_raw).is_err());

        // NUL byte rejected.
        let nul_raw = serde_json::json!({
            "steps": ["true"],
            "env": { "HAS_NUL": "abc\u{0000}def" }
        })
        .to_string();
        assert!(CiConfig::parse_and_validate(&nul_raw).is_err());

        // Exact 64 entries allowed, 65 entries rejected.
        let mut map_64 = BTreeMap::new();
        for i in 0..MAX_JOB_ENV_ENTRIES {
            map_64.insert(format!("VAR_{i}"), "1".to_owned());
        }
        let ok_count = serde_json::json!({
            "steps": ["true"],
            "env": map_64
        })
        .to_string();
        assert!(CiConfig::parse_and_validate(&ok_count).is_ok());

        let mut map_65 = BTreeMap::new();
        for i in 0..=MAX_JOB_ENV_ENTRIES {
            map_65.insert(format!("VAR_{i}"), "1".to_owned());
        }
        let err_count = serde_json::json!({
            "steps": ["true"],
            "env": map_65
        })
        .to_string();
        assert!(CiConfig::parse_and_validate(&err_count).is_err());
        Ok(())
    }

    #[test]
    fn env_validation_rejects_secret_prefixes_and_sandbox_protected_keys_case_insensitively() {
        let disallowed = [
            // Secret/credential prefixes (mixed cases)
            "GH_TOKEN",
            "gh_enterprise_token",
            "GITHUB_TOKEN",
            "Github_Actions",
            "CLOUDFLARE_API_TOKEN",
            "cf_api_key",
            "AWS_SECRET_ACCESS_KEY",
            "aws_region",
            "OPENAI_API_KEY",
            "Anthropic_Api_Key",
            "GEMINI_API_KEY",
            "CI_ROUTER_REPO",
            "ci_router_secret",
            "CI",
            "ci",
            "CI_ROUTER",
            "SSH_AUTH_SOCK",
            "ssh_private_key",
            "POSTHOG_API_KEY",
            "posthog_host",
            "NPM_TOKEN",
            "npm_token_extra",
            "CARGO_REGISTRY_TOKEN",
            "cargo_registry_token_prod",
            // Sandbox-protected keys and prefixes (mixed cases)
            "PATH",
            "path",
            "HOME",
            "UserProfile",
            "LOCALAPPDATA",
            "appdata",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "TMPDIR",
            "TEMP",
            "tmp",
            "RUSTUP_HOME",
            "CARGO_HOME",
            "PNPM_CONFIG_STORE_DIR",
            "COREPACK_HOME",
            "npm_config_cache",
            "NPM_CONFIG_CACHE",
            "electron_config_cache",
            "ELECTRON_CACHE",
            "ELECTRON_BUILDER_CACHE",
            "PIP_CACHE_DIR",
            "PLAYWRIGHT_BROWSERS_PATH",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_NOSYSTEM",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_KEY_0",
            "git_config_value_0",
            "LD_PRELOAD",
            "ld_library_path",
            "DYLD_INSERT_LIBRARIES",
            "dyld_library_path",
        ];

        for key in disallowed {
            let raw = serde_json::json!({
                "steps": ["true"],
                "env": { key: "x" }
            })
            .to_string();
            assert!(
                CiConfig::parse_and_validate(&raw).is_err(),
                "expected disallowed key '{key}' to be rejected"
            );
        }
    }

    #[test]
    fn env_validation_rejects_case_insensitive_duplicate_keys() {
        let raw = serde_json::json!({
            "steps": ["true"],
            "env": {
                "HTTP_PROXY": "http://proxy.internal:8080",
                "http_proxy": "http://other.internal:8080"
            }
        })
        .to_string();
        let err = CiConfig::parse_and_validate(&raw);
        assert!(
            err.is_err(),
            "expected case-insensitive duplicate env keys to be rejected"
        );
    }

    #[test]
    fn resolved_plan_detects_event_dependent_metadata_vars_and_normalizes_zero_sha()
    -> Result<(), ConfigError> {
        let ctx = TriggerContext {
            kind: TriggerKind::PullRequest,
            branch: "feat/x".to_owned(),
            default_branch: None,
            is_draft: false,
            changed_files: None,
        };

        for step in [
            "echo \"$CI_ROUTER_EVENT\"",
            "git diff \"$CI_ROUTER_BASE_SHA\"...HEAD",
            "Write-Output $env:ci_router_pr_number",
            "echo ${CI_ROUTER_REF}",
            "docker build -t app:$CI_ROUTER_SHA .",
        ] {
            let cfg =
                CiConfig::parse_and_validate(&serde_json::json!({ "steps": [step] }).to_string())?;
            let EventResolution::Run(plan) = cfg.resolve(&ctx)? else {
                panic!("expected Run");
            };
            assert!(
                plan.uses_event_dependent_metadata(),
                "expected step '{step}' to be flagged as event-dependent"
            );
        }

        for safe_step in [
            "cargo test",
            "echo \"$CI_ROUTER_REPO\"",
            "echo \"$NOT_CI_ROUTER_EVENT\" \"$CI_ROUTER_EVENT_EXTRA\"",
        ] {
            let cfg = CiConfig::parse_and_validate(
                &serde_json::json!({ "steps": [safe_step] }).to_string(),
            )?;
            let EventResolution::Run(plan) = cfg.resolve(&ctx)? else {
                panic!("expected Run");
            };
            assert!(
                !plan.uses_event_dependent_metadata(),
                "expected step '{safe_step}' not to be flagged as event-dependent"
            );
        }

        assert_eq!(normalize_git_sha(None), None);
        assert_eq!(normalize_git_sha(Some("")), None);
        assert_eq!(normalize_git_sha(Some("   ")), None);
        assert_eq!(
            normalize_git_sha(Some("0000000000000000000000000000000000000000")),
            None
        );
        assert_eq!(normalize_git_sha(Some("0000000")), None);
        assert_eq!(
            normalize_git_sha(Some("  0123456789abcdef  ")),
            Some("0123456789abcdef")
        );
        Ok(())
    }

    #[test]
    fn fallback_workflow_is_limited_to_a_file_name_or_numeric_id() {
        let accepts = |workflow: &str, mode: &str| {
            let raw = serde_json::json!({
                "steps": ["true"],
                "fallback": { "mode": mode, "workflow": workflow }
            });
            CiConfig::parse_and_validate(&raw.to_string()).is_ok()
        };
        for ok in ["ci.yml", "CI_full-1.2.yaml", "123456789", "1.yml"] {
            assert!(accepts(ok, "github"), "rejected {ok}");
        }
        for bad in [
            "../../../user/repos?x=.yml",
            "dir/ci.yml",
            "dir\\ci.yml",
            "a..yml",
            "..yml",
            ".yml",
            "ci.yml?ref=x",
            "ci.yml#x",
            "ci .yml",
            " ci.yml",
            "ci.yml\n",
            "ci%2F.yml",
            "ci.json",
            "ci",
            "123456789012345678901",
            "\u{0661}\u{0662}",
        ] {
            assert!(!accepts(bad, "github"), "accepted {bad:?}");
            assert!(!accepts(bad, "queue"), "accepted {bad:?} in queue mode");
        }
    }

    #[test]
    fn schedule_branch_is_validated() {
        let accepts = |branch: &str| {
            let raw = serde_json::json!({
                "steps": ["true"],
                "events": { "schedule": { "cron": "0 3 * * *", "branch": branch } }
            });
            CiConfig::parse_and_validate(&raw.to_string()).is_ok()
        };
        for ok in ["main", "release/1.x", "feat/a-b_c"] {
            assert!(accepts(ok), "rejected {ok}");
        }
        for bad in [
            "", " ", "a b", "a\tb", "a\0b", "a/../b", "-x", "a?b", "a#b", "a%2Fb", "a\\b",
        ] {
            assert!(!accepts(bad), "accepted {bad:?}");
        }
    }

    #[test]
    fn deploy_policy_limits_ref_secrets_and_check_gating() -> Result<(), ConfigError> {
        let deploy = |value: serde_json::Value| {
            deploy_config(value)?
                .deploy
                .ok_or_else(|| ConfigError::Validation("missing deploy".to_owned()))
        };
        let base = deploy(serde_json::json!({
            "steps": ["ship"], "branches": ["main", "v*"], "secrets": ["TOKEN", "OTHER"]
        }))?;
        let tag = "refs/tags/v1";
        let same = deploy(serde_json::json!({
            "steps": ["ship --tag"], "branches": ["v*"], "secrets": ["TOKEN"]
        }))?;
        assert_eq!(same.check_policy(Some(&base), tag, "main"), Ok(()));
        assert!(same.check_policy(None, tag, "main").is_err());
        assert!(
            same.check_policy(Some(&base), "refs/tags/x1", "main")
                .is_err()
        );

        let extra_secret = deploy(serde_json::json!({
            "steps": ["ship"], "branches": ["v*"], "secrets": ["TOKEN", "PROD_TOKEN"]
        }))?;
        assert!(extra_secret.check_policy(Some(&base), tag, "main").is_err());

        let ungated = deploy(serde_json::json!({
            "steps": ["ship"], "branches": ["v*"], "afterCheck": false
        }))?;
        assert!(ungated.check_policy(Some(&base), tag, "main").is_err());
        assert_eq!(ungated.check_policy(Some(&ungated), tag, "main"), Ok(()));
        Ok(())
    }

    fn deploy_config(deploy: serde_json::Value) -> Result<CiConfig, ConfigError> {
        CiConfig::parse_and_validate(
            &serde_json::json!({ "steps": ["true"], "deploy": deploy }).to_string(),
        )
    }

    fn push_plan(cfg: &CiConfig, kind: TriggerKind, branch: &str) -> Option<Box<ResolvedPlan>> {
        push_plan_for_default(cfg, kind, branch, None)
    }

    fn push_plan_for_default(
        cfg: &CiConfig,
        kind: TriggerKind,
        branch: &str,
        default_branch: Option<&str>,
    ) -> Option<Box<ResolvedPlan>> {
        match cfg.resolve(&TriggerContext {
            kind,
            branch: branch.to_owned(),
            default_branch: default_branch.map(str::to_owned),
            is_draft: false,
            changed_files: None,
        }) {
            Ok(EventResolution::Run(plan)) => Some(plan),
            _ => None,
        }
    }

    #[test]
    fn omitted_branches_follow_repository_default_branch() -> Result<(), ConfigError> {
        let cfg = CiConfig::parse_and_validate(
            r#"{
                "steps": ["cargo test"],
                "events": {
                    "schedule": { "cron": "0 3 * * *" }
                },
                "deploy": {
                    "steps": ["ship"],
                    "secrets": ["TOKEN"]
                }
            }"#,
        )?;
        assert_eq!(
            cfg.events
                .schedule
                .as_ref()
                .map(|s| s.effective_branch("master")),
            Some("master")
        );

        // Omitted branch filters must stay absent in serialized JSON so older brokers decoding
        // persisted `pending_deploy_json` or CLI payloads fall back to `#[serde(default)]`.
        let serialized_cfg = serde_json::to_value(&cfg)?;
        assert!(serialized_cfg["events"]["schedule"].get("branch").is_none());
        assert!(serialized_cfg["deploy"].get("branches").is_none());
        let serialized_push = serde_json::to_value(PushEventConfig::default())?;
        assert!(serialized_push.get("branches").is_none());

        let master_plan = push_plan_for_default(&cfg, TriggerKind::Push, "master", Some("master"));
        assert!(
            master_plan.is_some_and(|p| p.pending_deploy.is_some()),
            "push to repo default branch 'master' should run and arm deploy"
        );

        let wrong_branch = cfg.resolve(&TriggerContext {
            kind: TriggerKind::Push,
            branch: "main".to_owned(),
            default_branch: Some("master".to_owned()),
            is_draft: false,
            changed_files: None,
        })?;
        assert_eq!(
            wrong_branch,
            EventResolution::Skip(
                "branch 'main' does not match default branch 'master'".to_owned()
            )
        );
        assert!(cfg.deploy_for_ref("main", "master").is_none());
        assert!(cfg.deploy_for_ref("refs/tags/v1", "master").is_none());
        assert!(cfg.deploy_for_ref("master", "master").is_some());

        let explicit_cfg = CiConfig::parse_and_validate(
            r#"{
                "steps": ["cargo test"],
                "events": { "push": { "branches": ["main"] } }
            }"#,
        )?;
        let skipped = explicit_cfg.resolve(&TriggerContext {
            kind: TriggerKind::Push,
            branch: "master".to_owned(),
            default_branch: Some("master".to_owned()),
            is_draft: false,
            changed_files: None,
        })?;
        assert_eq!(
            skipped,
            EventResolution::Skip(
                "branch 'master' is not in events.push.branches [main]".to_owned()
            )
        );
        Ok(())
    }

    #[test]
    fn deploy_defaults_and_schema() -> Result<(), ConfigError> {
        let cfg = deploy_config(serde_json::json!({
            "steps": ["pnpm run deploy"],
            "secrets": ["CLOUDFLARE_API_TOKEN"]
        }))?;
        let Some(deploy) = &cfg.deploy else {
            panic!("expected deploy block");
        };
        assert!(deploy.enabled);
        assert!(deploy.after_check);
        assert_eq!(deploy.branches, None);
        assert!(deploy.allows_ref("main", "main"));
        assert!(deploy.allows_ref("master", "master"));
        assert!(!deploy.allows_ref("main", "master"));
        assert_eq!(deploy.tier, JobTier::Light);
        assert_eq!(deploy.os, OsRequirement::Single(TargetOs::Any));
        assert_eq!(deploy.shell, ShellKind::Bash);
        assert_eq!(deploy.timeout_minutes, 15);
        assert_eq!(deploy.artifacts.when, ArtifactWhen::Failure);

        let schema: serde_json::Value = serde_json::from_str(&generate_schema_json()?)?;
        assert!(schema["properties"].get("deploy").is_some());
        let props = &schema["$defs"]["DeployConfig"]["properties"];
        for field in ["afterCheck", "branches", "secrets", "timeoutMinutes"] {
            assert!(props.get(field).is_some(), "schema is missing {field}");
        }
        Ok(())
    }

    #[test]
    fn deploy_validation_rejects_unsafe_blocks() {
        use serde_json::json;
        let too_many: Vec<String> = (0..=MAX_DEPLOY_SECRETS).map(|i| format!("S_{i}")).collect();
        for bad in [
            json!({}),
            json!({ "steps": ["  "] }),
            json!({ "steps": ["x"], "timeoutMinutes": 0 }),
            json!({ "steps": ["x"], "timeoutMinutes": 121 }),
            json!({ "steps": ["x"], "os": [] }),
            json!({ "steps": ["x"], "branchs": ["main"] }),
            json!({ "steps": ["x"], "branches": ["*"] }),
            json!({ "steps": ["x"], "branches": ["v*x"] }),
            json!({ "steps": ["x"], "branches": [""] }),
            json!({ "steps": ["x"], "branches": ["refs/heads/main"] }),
            json!({ "steps": ["x"], "branches": ["main", "release"] }),
            json!({ "steps": ["x"], "artifacts": { "paths": ["../out"] } }),
            json!({ "steps": ["x"], "env": { "GITHUB_TOKEN": "x" } }),
            json!({ "steps": ["x"], "secrets": ["lower"] }),
            json!({ "steps": ["x"], "secrets": ["PATH"] }),
            json!({ "steps": ["x"], "secrets": ["A", "A"] }),
            json!({ "steps": ["x"], "secrets": ["API_URL"], "env": { "api_url": "x" } }),
            json!({ "steps": ["x"], "secrets": too_many }),
        ] {
            assert!(deploy_config(bad.clone()).is_err(), "accepted {bad}");
        }

        let explicit_mismatch = json!({
            "steps": ["true"],
            "events": { "push": { "branches": ["main"] } },
            "deploy": { "steps": ["x"], "branches": ["release"] }
        });
        assert!(CiConfig::parse_and_validate(&explicit_mismatch.to_string()).is_err());

        assert!(deploy_config(json!({ "enabled": false })).is_ok());
        assert!(deploy_config(json!({ "steps": ["x"], "branches": ["master", "v*"] })).is_ok());
        assert!(
            deploy_config(json!({ "steps": ["x"], "branches": ["release"], "afterCheck": false }))
                .is_ok()
        );
        let push_disabled = json!({
            "steps": ["true"],
            "events": { "push": { "enabled": false } },
            "deploy": { "steps": ["x"] }
        });
        assert!(CiConfig::parse_and_validate(&push_disabled.to_string()).is_err());
        let admin_only_deploy = json!({
            "steps": ["true"],
            "events": { "push": { "enabled": false } },
            "deploy": { "steps": ["x"], "branches": [] }
        });
        assert!(CiConfig::parse_and_validate(&admin_only_deploy.to_string()).is_ok());
    }

    #[test]
    fn deploy_is_pending_only_for_allowed_pushes() -> Result<(), ConfigError> {
        let cfg = deploy_config(serde_json::json!({
            "steps": ["ship"],
            "branches": ["main", "v*"],
            "secrets": ["TOKEN"]
        }))?;

        let Some(main) = push_plan(&cfg, TriggerKind::Push, "main") else {
            panic!("expected main plan");
        };
        assert!(!main.is_deploy);
        assert!(main.deploy_secrets.is_empty());
        assert!(main.pending_deploy.is_some());

        for kind in [
            TriggerKind::PullRequest,
            TriggerKind::Schedule,
            TriggerKind::Manual,
        ] {
            if let Some(plan) = push_plan(&cfg, kind, "main") {
                assert!(plan.pending_deploy.is_none(), "{kind:?} must never deploy");
            }
        }

        let tag = push_plan(&cfg, TriggerKind::Push, "refs/tags/v1.2.0");
        assert!(tag.is_some_and(|plan| plan.pending_deploy.is_some()));
        for denied in ["v1.2.0", "v*", "refs/tags/main", "refs/tags/nightly", "dev"] {
            assert!(
                cfg.deploy_for_ref(denied, "main").is_none(),
                "allowed {denied}"
            );
            assert!(push_plan(&cfg, TriggerKind::Push, denied).is_none());
        }

        let Some(deploy) = &cfg.deploy else {
            panic!("expected deploy block");
        };
        let plan = deploy.plan("app / check", "hash".to_owned())?;
        assert_eq!(plan.check_name, "app / check / deploy");
        assert!(plan.is_deploy);
        assert_eq!(plan.deploy_secrets, ["TOKEN"]);
        assert_eq!(plan.concurrency, Some(ConcurrencyPolicy::QueueLatest));
        assert_eq!(plan.fallback.mode, FallbackMode::Queue);
        assert!(plan.pending_deploy.is_none());
        Ok(())
    }

    #[test]
    fn secret_names_and_values_are_strictly_validated() {
        for ok in ["CLOUDFLARE_API_TOKEN", "GH_TOKEN", "_X", "A1", "NPM_TOKEN"] {
            assert!(validate_secret_name(ok).is_ok(), "rejected {ok}");
        }
        for bad in [
            "",
            "1A",
            "a",
            "A-B",
            "A B",
            "A\nB",
            "PATH",
            "HOME",
            "USERPROFILE",
            "LOCALAPPDATA",
            "APPDATA",
            "XDG_DATA_HOME",
            "TMP",
            "TMPDIR",
            "TEMP",
            "RUSTUP_HOME",
            "CARGO_HOME",
            "PNPM_CONFIG_STORE_DIR",
            "COREPACK_HOME",
            "NPM_CONFIG_CACHE",
            "ELECTRON_CONFIG_CACHE",
            "ELECTRON_CACHE",
            "ELECTRON_BUILDER_CACHE",
            "PIP_CACHE_DIR",
            "PLAYWRIGHT_BROWSERS_PATH",
            "GIT_CONFIG_PARAMETERS",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
            "CI",
            "CI_ROUTER",
            "CI_ROUTER_SHA",
        ] {
            assert!(validate_secret_name(bad).is_err(), "accepted {bad}");
        }
        assert!(validate_secret_name(&"A".repeat(MAX_SECRET_NAME_BYTES)).is_ok());
        assert!(validate_secret_name(&"A".repeat(MAX_SECRET_NAME_BYTES + 1)).is_err());

        assert!(validate_secret_value(&"a".repeat(MAX_SECRET_VALUE_BYTES)).is_ok());
        assert!(validate_secret_value(&"a".repeat(MAX_SECRET_VALUE_BYTES + 1)).is_err());
        assert!(validate_secret_value("").is_err());
        assert_eq!(
            validate_secret_value("hunter2\0"),
            Err("secret value must not contain NUL bytes".to_owned())
        );
    }
}
