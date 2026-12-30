pub mod cf_access;
pub mod config;
pub mod github;
pub mod secrets;
pub mod server;
pub mod state;
pub mod store;

pub use cf_access::{CloudflareAccessVerifier, extract_cf_access_jwt};
pub use config::{
    BrokerConfig, BrokerConfigError, CloudflareAccessConfig, GitHubAppConfig, GitHubBillingConfig,
    NotifyHubConfig, sha256_hex,
};
pub use github::{
    CheckRunConclusion, CheckRunStatus, CheckRunUpdate, CommitHead, GitHubClient, GitHubError,
    HttpGitHubClient, NoopGitHubClient, PullRequestInfo, fetch_github_actions_usage,
    parse_github_billing_usage, verify_webhook_signature,
};
pub use secrets::{SecretCipher, SecretError, generate_key_hex, normalize_scope};
pub use server::{EMBEDDED_UI_HTML, FALLBACK_UI_HTML, build_router, build_router_with_ui, serve};
pub use state::{BrokerError, BrokerState, EnqueueRequest, spawn_background_loops};
pub use store::{
    PruneReport, RepoScheduleRecord, Store, StoreError, StoredArtifact, StoredRun, TestedTreeEntry,
    WorkerControlRecord,
};

pub fn crate_name() -> &'static str {
    "ci-router-broker"
}

#[cfg(test)]
mod tests;
