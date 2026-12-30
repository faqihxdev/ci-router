use crate::secrets::SECRETS_KEY_PATH_ENV;
use ci_router_protocol::obs::PostHogConfig;
use ci_router_protocol::routing::PriorityOrder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const DEFAULT_PORT: u16 = 43874;
pub const DEFAULT_LOG_RETENTION_DAYS: u32 = 14;
pub const DEFAULT_ARTIFACT_RETENTION_DAYS: u32 = 7;
pub const DEFAULT_MAX_ARTIFACTS_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const DEFAULT_GITHUB_API_BASE_URL: &str = "https://api.github.com";
pub const DEFAULT_MONTHLY_FREE_MINUTES: u32 = 2000;
pub const DEFAULT_OVERFLOW_RESERVE_MINUTES: u32 = 100;
pub const GITHUB_BILLING_TOKEN_ENV: &str = "CI_ROUTER_GITHUB_BILLING_TOKEN";

#[derive(Debug, Error)]
pub enum BrokerConfigError {
    #[error("failed to read broker config file '{path}': {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid broker config JSON: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("invalid broker config: {0}")]
    Validation(String),
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitHubAppConfig {
    pub app_id: u64,
    #[serde(default)]
    pub private_key_pem: String,
    #[serde(default)]
    pub private_key_pem_path: Option<PathBuf>,
    pub webhook_secret: String,
    #[serde(default = "default_github_api_base_url")]
    pub api_base_url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_installation_ids: Vec<u64>,
}

impl fmt::Debug for GitHubAppConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitHubAppConfig")
            .field("app_id", &self.app_id)
            .field("private_key_pem", &"[redacted]")
            .field("private_key_pem_path", &self.private_key_pem_path)
            .field("webhook_secret", &"[redacted]")
            .field("api_base_url", &self.api_base_url)
            .field("allowed_installation_ids", &self.allowed_installation_ids)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitHubBillingConfig {
    pub username: String,
    #[serde(default = "default_monthly_free_minutes")]
    pub monthly_free_minutes: u32,
    #[serde(default = "default_overflow_reserve_minutes")]
    pub overflow_reserve_minutes: u32,
    #[serde(default, skip_serializing)]
    pub token: String,
    #[serde(default = "default_github_api_base_url")]
    pub api_base_url: String,
}

impl fmt::Debug for GitHubBillingConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitHubBillingConfig")
            .field("username", &self.username)
            .field("monthly_free_minutes", &self.monthly_free_minutes)
            .field("overflow_reserve_minutes", &self.overflow_reserve_minutes)
            .field("token", &"[redacted]")
            .field("api_base_url", &self.api_base_url)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudflareAccessConfig {
    pub team_domain: String,
    pub aud: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotifyHubConfig {
    pub url: String,
    pub token: String,
    pub topic: String,
}

impl fmt::Debug for NotifyHubConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotifyHubConfig")
            .field("url", &self.url)
            .field("token", &"[redacted]")
            .field("topic", &self.topic)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrokerConfig {
    #[serde(default = "default_bind_addr")]
    pub bind_addr: SocketAddr,
    #[serde(default = "default_public_url")]
    pub public_url: String,
    #[serde(default = "default_db_path")]
    pub db_path: PathBuf,
    #[serde(default = "default_artifacts_dir")]
    pub artifacts_dir: PathBuf,
    #[serde(default = "default_log_retention_days")]
    pub log_retention_days: u32,
    #[serde(default = "default_artifact_retention_days")]
    pub artifact_retention_days: u32,
    #[serde(default = "default_max_artifacts_bytes")]
    pub max_artifacts_bytes: u64,
    #[serde(default)]
    pub priority: PriorityOrder,
    /// Maps `worker_id` to lowercase SHA-256 hex digest of the worker's bearer token.
    #[serde(default)]
    pub worker_tokens: HashMap<String, String>,
    #[serde(default)]
    pub admin_token_sha256: Option<String>,
    #[serde(default)]
    pub cloudflare_access: Option<CloudflareAccessConfig>,
    #[serde(default)]
    pub require_admin_auth: bool,
    #[serde(default)]
    pub github: Option<GitHubAppConfig>,
    #[serde(default)]
    pub github_billing: Option<GitHubBillingConfig>,
    #[serde(default)]
    pub notify_hub: Option<NotifyHubConfig>,
    #[serde(default)]
    pub posthog: Option<PostHogConfig>,
    /// Master key file for encrypted repository secrets. Falls back to
    /// `CI_ROUTER_SECRETS_KEY_PATH`. The secret store stays off while the file is absent.
    #[serde(default)]
    pub secrets_key_path: Option<PathBuf>,
}

impl fmt::Debug for BrokerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let worker_ids: Vec<&str> = self.worker_tokens.keys().map(String::as_str).collect();
        f.debug_struct("BrokerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("public_url", &self.public_url)
            .field("db_path", &self.db_path)
            .field("artifacts_dir", &self.artifacts_dir)
            .field("log_retention_days", &self.log_retention_days)
            .field("artifact_retention_days", &self.artifact_retention_days)
            .field("max_artifacts_bytes", &self.max_artifacts_bytes)
            .field("priority", &self.priority)
            .field("worker_ids", &worker_ids)
            .field("require_admin_auth", &self.require_admin_auth)
            .field("admin_token_configured", &self.admin_token_sha256.is_some())
            .field("cloudflare_access", &self.cloudflare_access)
            .field("github", &self.github)
            .field("github_billing", &self.github_billing)
            .field("notify_hub", &self.notify_hub)
            .field("posthog", &self.posthog)
            .field("secrets_key_path", &self.secrets_key_path)
            .finish()
    }
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            bind_addr: default_bind_addr(),
            public_url: default_public_url(),
            db_path: default_db_path(),
            artifacts_dir: default_artifacts_dir(),
            log_retention_days: default_log_retention_days(),
            artifact_retention_days: default_artifact_retention_days(),
            max_artifacts_bytes: default_max_artifacts_bytes(),
            priority: PriorityOrder::default(),
            worker_tokens: HashMap::new(),
            admin_token_sha256: None,
            cloudflare_access: None,
            require_admin_auth: false,
            github: None,
            github_billing: None,
            notify_hub: None,
            posthog: None,
            secrets_key_path: None,
        }
    }
}

impl BrokerConfig {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, BrokerConfigError> {
        let path_ref = path.as_ref();
        let raw = std::fs::read_to_string(path_ref).map_err(|source| BrokerConfigError::Io {
            path: path_ref.to_path_buf(),
            source,
        })?;
        let mut cfg: Self = serde_json::from_str(&raw)?;
        cfg.normalize_and_validate()?;
        Ok(cfg)
    }

    pub fn normalize_and_validate(&mut self) -> Result<(), BrokerConfigError> {
        self.public_url = self.public_url.trim().trim_end_matches('/').to_owned();
        if self.public_url.is_empty() {
            return Err(BrokerConfigError::Validation(
                "publicUrl must not be empty".to_owned(),
            ));
        }
        if let Some(gh) = &mut self.github {
            gh.api_base_url = gh.api_base_url.trim().trim_end_matches('/').to_owned();
            if gh.app_id == 0 {
                return Err(BrokerConfigError::Validation(
                    "github.appId must be non-zero".to_owned(),
                ));
            }
            if gh.webhook_secret.trim().is_empty() {
                return Err(BrokerConfigError::Validation(
                    "github.webhookSecret must not be empty".to_owned(),
                ));
            }
            if gh.private_key_pem.trim().is_empty()
                && let Some(pem_path) = &gh.private_key_pem_path
            {
                gh.private_key_pem =
                    std::fs::read_to_string(pem_path).map_err(|source| BrokerConfigError::Io {
                        path: pem_path.clone(),
                        source,
                    })?;
            }
            if gh.private_key_pem.trim().is_empty() {
                return Err(BrokerConfigError::Validation(
                    "github.privateKeyPem or github.privateKeyPemPath must be set".to_owned(),
                ));
            }
            if gh.api_base_url.is_empty() {
                gh.api_base_url = default_github_api_base_url();
            }
            if gh.allowed_installation_ids.contains(&0) {
                return Err(BrokerConfigError::Validation(
                    "github.allowedInstallationIds entries must be non-zero".to_owned(),
                ));
            }
            gh.allowed_installation_ids.sort_unstable();
            gh.allowed_installation_ids.dedup();
        }
        if let Some(billing) = &mut self.github_billing {
            billing.username = billing.username.trim().to_owned();
            if billing.username.is_empty() {
                return Err(BrokerConfigError::Validation(
                    "githubBilling.username must not be empty".to_owned(),
                ));
            }
            if !billing
                .username
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(BrokerConfigError::Validation(
                    "githubBilling.username must be a valid GitHub username".to_owned(),
                ));
            }
            billing.token = billing.token.trim().to_owned();
            if billing.token.is_empty()
                && let Ok(env_tok) = std::env::var(GITHUB_BILLING_TOKEN_ENV)
            {
                let trimmed = env_tok.trim();
                if !trimmed.is_empty() {
                    billing.token = trimmed.to_owned();
                }
            }
            billing.api_base_url = billing.api_base_url.trim().trim_end_matches('/').to_owned();
            if billing.api_base_url.is_empty() {
                billing.api_base_url = default_github_api_base_url();
            }
            validate_github_billing_api_base_url(&billing.api_base_url)?;
        }
        for (worker_id, token_hash) in &mut self.worker_tokens {
            if worker_id.trim().is_empty() {
                return Err(BrokerConfigError::Validation(
                    "workerTokens contains an empty worker id".to_owned(),
                ));
            }
            let normalized =
                validate_sha256_hex(token_hash, &format!("workerTokens['{worker_id}']"))?;
            *token_hash = normalized;
        }
        if let Some(hash) = &mut self.admin_token_sha256 {
            *hash = validate_sha256_hex(hash, "adminTokenSha256")?;
        }
        if let Some(cf) = &mut self.cloudflare_access {
            cf.team_domain = cf.team_domain.trim().trim_end_matches('/').to_owned();
            cf.aud = cf.aud.trim().to_owned();
            if !cf.team_domain.starts_with("https://") {
                return Err(BrokerConfigError::Validation(
                    "cloudflareAccess.teamDomain must be an https:// URL".to_owned(),
                ));
            }
            if cf.aud.is_empty() {
                return Err(BrokerConfigError::Validation(
                    "cloudflareAccess.aud must not be empty".to_owned(),
                ));
            }
        }
        if self.require_admin_auth
            && self.admin_token_sha256.is_none()
            && self.cloudflare_access.is_none()
        {
            return Err(BrokerConfigError::Validation(
                "requireAdminAuth is true, so adminTokenSha256 or cloudflareAccess must be set"
                    .to_owned(),
            ));
        }
        if let Some(ph) = &mut self.posthog {
            ph.normalize_and_validate()
                .map_err(BrokerConfigError::Validation)?;
        }
        if self.secrets_key_path.is_none() {
            self.secrets_key_path = std::env::var_os(SECRETS_KEY_PATH_ENV)
                .filter(|path| !path.is_empty())
                .map(PathBuf::from);
        }
        Ok(())
    }

    #[must_use]
    pub fn with_bind_addr(mut self, addr: SocketAddr) -> Self {
        self.bind_addr = addr;
        self
    }

    #[must_use]
    pub fn with_public_url(mut self, url: impl Into<String>) -> Self {
        self.public_url = url.into().trim_end_matches('/').to_owned();
        self
    }

    #[must_use]
    pub fn with_db_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.db_path = path.into();
        self
    }

    #[must_use]
    pub fn with_artifacts_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.artifacts_dir = dir.into();
        self
    }

    #[must_use]
    pub fn with_worker_token_hash(
        mut self,
        worker_id: impl Into<String>,
        sha256_hex_hash: impl Into<String>,
    ) -> Self {
        self.worker_tokens.insert(
            worker_id.into(),
            sha256_hex_hash.into().trim().to_ascii_lowercase(),
        );
        self
    }

    #[must_use]
    pub fn with_worker_plaintext_token(
        self,
        worker_id: impl Into<String>,
        plaintext_token: &str,
    ) -> Self {
        self.with_worker_token_hash(worker_id, sha256_hex(plaintext_token))
    }

    #[must_use]
    pub fn with_github(mut self, github: GitHubAppConfig) -> Self {
        self.github = Some(github);
        self
    }

    #[must_use]
    pub fn with_github_billing(mut self, billing: GitHubBillingConfig) -> Self {
        self.github_billing = Some(billing);
        self
    }

    #[must_use]
    pub fn with_notify_hub(mut self, notify_hub: NotifyHubConfig) -> Self {
        self.notify_hub = Some(notify_hub);
        self
    }

    #[must_use]
    pub fn with_priority(mut self, priority: PriorityOrder) -> Self {
        self.priority = priority;
        self
    }

    #[must_use]
    pub fn with_require_admin_auth(mut self, require: bool) -> Self {
        self.require_admin_auth = require;
        self
    }

    #[must_use]
    pub fn with_admin_token_sha256(mut self, sha256_hex_hash: impl Into<String>) -> Self {
        self.admin_token_sha256 = Some(sha256_hex_hash.into().trim().to_ascii_lowercase());
        self
    }

    #[must_use]
    pub fn with_admin_plaintext_token(self, plaintext_token: &str) -> Self {
        self.with_admin_token_sha256(sha256_hex(plaintext_token))
    }

    #[must_use]
    pub fn with_secrets_key_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.secrets_key_path = Some(path.into());
        self
    }

    #[must_use]
    pub fn with_cloudflare_access(mut self, cf: CloudflareAccessConfig) -> Self {
        self.cloudflare_access = Some(cf);
        self
    }
}

fn validate_sha256_hex(raw: &str, field: &str) -> Result<String, BrokerConfigError> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BrokerConfigError::Validation(format!(
            "{field} must be a 64-character SHA-256 hex string"
        )));
    }
    Ok(normalized)
}

#[must_use]
pub fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    hex::encode(digest)
}

const fn default_bind_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_PORT)
}

fn default_public_url() -> String {
    format!("http://127.0.0.1:{DEFAULT_PORT}")
}

fn default_db_path() -> PathBuf {
    PathBuf::from("data/broker.db")
}

fn default_artifacts_dir() -> PathBuf {
    PathBuf::from("data/artifacts")
}

const fn default_log_retention_days() -> u32 {
    DEFAULT_LOG_RETENTION_DAYS
}

const fn default_artifact_retention_days() -> u32 {
    DEFAULT_ARTIFACT_RETENTION_DAYS
}

const fn default_max_artifacts_bytes() -> u64 {
    DEFAULT_MAX_ARTIFACTS_BYTES
}

fn validate_github_billing_api_base_url(url: &str) -> Result<(), BrokerConfigError> {
    if url
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(BrokerConfigError::Validation(
            "githubBilling.apiBaseUrl must not contain whitespace".to_owned(),
        ));
    }
    if let Some(rest) = url.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return Err(BrokerConfigError::Validation(
                "githubBilling.apiBaseUrl must be a valid https:// URL".to_owned(),
            ));
        }
        return Ok(());
    }
    if let Some(rest) = url.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        if !authority.contains('@') && is_loopback_authority(authority) {
            return Ok(());
        }
    }
    Err(BrokerConfigError::Validation(
        "githubBilling.apiBaseUrl must use https:// (http:// is allowed only for 127.0.0.1 or localhost)"
            .to_owned(),
    ))
}

fn is_loopback_authority(authority: &str) -> bool {
    let host = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6, rem)) = after_open.split_once(']') else {
            return false;
        };
        if !rem.is_empty()
            && !rem
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return false;
        }
        v6
    } else {
        match authority.split_once(':') {
            Some((h, p)) => {
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return false;
                }
                h
            }
            None => authority,
        }
    };
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

fn default_github_api_base_url() -> String {
    DEFAULT_GITHUB_API_BASE_URL.to_owned()
}

const fn default_monthly_free_minutes() -> u32 {
    DEFAULT_MONTHLY_FREE_MINUTES
}

const fn default_overflow_reserve_minutes() -> u32 {
    DEFAULT_OVERFLOW_RESERVE_MINUTES
}
