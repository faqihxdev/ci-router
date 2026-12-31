use crate::cf_access::{AdminAuthSource, CloudflareAccessVerifier, cf_access_auth_source};
use crate::config::{BrokerConfig, BrokerConfigError, sha256_hex};
use crate::github::{
    BoxFuture, FailureLogContext, GitHubClient, GitHubError, build_check_run_update,
    fetch_github_actions_usage,
};
use crate::secrets::{GLOBAL_SCOPE, SecretCipher, SecretError, normalize_scope};
use crate::store::{
    CancelScope, LOG_TRUNCATION_NOTICE, MIN_LOG_LINE_COST, NotifyStateInput, NotifyStateUpdate,
    RepoScheduleRecord, SecretMetadata, Store, StoreError, StoredRun, WorkerControlRecord,
};
use axum::http::HeaderMap;
use chrono::{DateTime, Datelike, Duration, TimeZone, Utc};
use ci_router_protocol::PROTOCOL_VERSION;
use ci_router_protocol::config::{
    CiConfig, ConcurrencyPolicy, DeployConfig, EventResolution, FallbackMode, JobTier,
    ResolvedPlan, TriggerContext, TriggerKind, normalize_default_branch, parse_cron_schedule,
    steps_use_event_dependent_metadata, validate_secret_name, validate_secret_value,
};
use ci_router_protocol::obs;
use ci_router_protocol::routing::{
    ActiveRunSummary, CpuSample, JobRequirements, WorkerArch, WorkerCapabilities, WorkerGuardState,
    WorkerOs, WorkerSnapshot, WorkerVitals, evaluate_routing,
};
use ci_router_protocol::text::truncate_utf8;
use ci_router_protocol::wire::{
    BrokerToWorker, DashboardSnapshot, DispatchJobPayload, GitHubActionsQuota, HealthResponse,
    LogLineRecord, LogStream, QuotaSummary, RunConclusion, RunRecord, RunStatus, SseEvent,
    StepRecord, WorkerControlMode, WorkerToBroker,
};
use cron::Schedule as CronSchedule;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration as StdDuration, Instant};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::sync::{Mutex, RwLock, broadcast, mpsc};
use tokio::task::JoinHandle;
use uuid::Uuid;

// Batched SSE LogBatch payloads are capped at 64 KiB each; 128 slots bound worst-case
// stalled-client memory (~8-12 MiB) while buffering bursty log batches cleanly.
const SSE_CHANNEL_CAPACITY: usize = 128;
const REJECT_BACKOFF_SECONDS: i64 = 5;
const STALLED_QUEUE_ALERT_MINUTES: i64 = 30;
const WORKER_HEARTBEAT_TIMEOUT_SECONDS: i64 = 60;
const WORKER_HELLO_TIMEOUT_SECONDS: i64 = 15;
const WORKER_CPU_HISTORY_LIMIT: usize = 30;
const FAILURE_LOG_SCAN_LIMIT: usize = 2_000;
const NOTIFY_TIMEOUT: StdDuration = StdDuration::from_secs(15);
const GITHUB_QUOTA_REFRESH_INTERVAL: StdDuration = StdDuration::from_secs(15 * 60);
const QUOTA_ROLLOVER_RETRY_COOLDOWN: StdDuration = StdDuration::from_secs(30);
const GITHUB_QUOTA_MAX_AGE_HOURS: i64 = 6;
const DEPLOY_RECONNECT_GRACE_SECONDS: i64 = 60;
const MAX_RUN_LOG_BYTES: u64 = 16 * 1024 * 1024;
const LOG_USAGE_CACHE_RUNS: usize = 256;
const MISSING_BILLING_TOKEN_ERROR: &str = "CI_ROUTER_GITHUB_BILLING_TOKEN is not set";

#[derive(Debug, Error)]
pub enum BrokerError {
    #[error("config error: {0}")]
    Config(#[from] BrokerConfigError),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("github error: {0}")]
    GitHub(#[from] GitHubError),
    #[error("ci config error: {0}")]
    CiConfig(#[from] ci_router_protocol::config::ConfigError),
    #[error("secret store error: {0}")]
    Secrets(#[from] SecretError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("payload too large: {0}")]
    PayloadTooLarge(String),
    #[error("service unavailable: {0}")]
    ServiceUnavailable(String),
}

#[derive(Debug, Clone)]
pub struct LogChunkInput {
    pub run_id: Uuid,
    pub step_index: usize,
    pub stream: ci_router_protocol::wire::LogStream,
    pub seq: u64,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct EnqueueRequest {
    pub repo_full_name: String,
    pub installation_id: Option<u64>,
    pub event_kind: TriggerKind,
    pub ref_name: String,
    pub pr_number: Option<u64>,
    pub is_draft: bool,
    pub trusted_for_tested_tree: bool,
    pub default_branch: Option<String>,
    pub commit_sha: String,
    pub tree_sha: Option<String>,
    pub base_sha: Option<String>,
    pub clone_url: String,
    pub plan: ResolvedPlan,
    pub target_override: Option<String>,
}

struct ConnectedWorker {
    snapshot: WorkerSnapshot,
    tx: Option<mpsc::UnboundedSender<BrokerToWorker>>,
    connection_id: Uuid,
    announced: bool,
    pending_accept: HashMap<Uuid, ActiveRunSummary>,
    replaced_active_ids: Vec<Uuid>,
}

#[derive(Clone)]
struct CachedGitHubQuota {
    quota: GitHubActionsQuota,
    verified: bool,
}

enum OverflowQuotaCheck {
    Allowed,
    Held {
        reason: String,
        trigger_refresh: bool,
    },
}

#[derive(Clone, Copy)]
struct RunLogUsage {
    bytes: u64,
    truncated: bool,
}

type ActiveUploads = Arc<std::sync::Mutex<HashSet<Uuid>>>;

/// Marks a run as having an artifact upload in progress until dropped.
pub(crate) struct ArtifactUploadGuard {
    active: ActiveUploads,
    run_id: Uuid,
}

impl Drop for ArtifactUploadGuard {
    fn drop(&mut self) {
        if let Ok(mut active) = self.active.lock() {
            active.remove(&self.run_id);
        }
    }
}

struct AtomicFlagReset(Arc<AtomicBool>);

impl Drop for AtomicFlagReset {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[derive(Clone)]
struct QuotaRefreshCtx {
    billing: crate::config::GitHubBillingConfig,
    http_client: reqwest::Client,
    store: Store,
    github_quota: Arc<RwLock<Option<CachedGitHubQuota>>>,
    events_tx: broadcast::Sender<SseEvent>,
    snapshot_version: Arc<AtomicU64>,
    refresh_lock: Arc<Mutex<()>>,
    in_flight: Arc<AtomicBool>,
    last_rollover_attempt: Arc<Mutex<Option<Instant>>>,
}

pub struct BrokerState {
    pub config: BrokerConfig,
    pub store: Store,
    pub github: Arc<dyn GitHubClient>,
    cf_access: Option<Arc<CloudflareAccessVerifier>>,
    workers: RwLock<HashMap<String, ConnectedWorker>>,
    events_tx: broadcast::Sender<SseEvent>,
    snapshot_version: Arc<AtomicU64>,
    ui_watchers: AtomicUsize,
    schedule_lock: Mutex<()>,
    rejected_backoff: Mutex<HashMap<(Uuid, String), DateTime<Utc>>>,
    stalled_alerted: Mutex<HashSet<Uuid>>,
    /// When each running deploy's worker was first seen disconnected.
    disconnected_deploys: Mutex<HashMap<Uuid, DateTime<Utc>>>,
    log_usage: Mutex<HashMap<Uuid, RunLogUsage>>,
    artifact_uploads: ActiveUploads,
    github_quota: Arc<RwLock<Option<CachedGitHubQuota>>>,
    quota_refresh_lock: Arc<Mutex<()>>,
    quota_refresh_in_flight: Arc<AtomicBool>,
    quota_rollover_last_attempt: Arc<Mutex<Option<Instant>>>,
    http_client: reqwest::Client,
    secrets: Option<SecretCipher>,
}

enum FallbackDispatchOutcome {
    Dispatched,
    NotClaimed,
    CancelledByPolicy(String),
}

enum DeploySecretsError {
    /// Permanent until an operator acts, so the run must fail. Safe to show publicly.
    Blocked(String),
    Store(StoreError),
}

impl From<StoreError> for DeploySecretsError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

pub struct UiWatcherGuard {
    state: Arc<BrokerState>,
}

impl Drop for UiWatcherGuard {
    fn drop(&mut self) {
        let prev = self.state.ui_watchers.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            if let Ok(workers) = self.state.workers.try_read() {
                for worker in workers.values() {
                    if let Some(tx) = &worker.tx {
                        let _ = tx.send(BrokerToWorker::SetVitalsStreaming { enabled: false });
                    }
                }
            } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let state = Arc::clone(&self.state);
                handle.spawn(async move {
                    state.broadcast_vitals_streaming(false).await;
                });
            }
        }
    }
}

impl BrokerState {
    pub fn new(
        config: BrokerConfig,
        store: Store,
        github: Arc<dyn GitHubClient>,
    ) -> Result<Self, BrokerError> {
        let (events_tx, _) = broadcast::channel(SSE_CHANNEL_CAPACITY);
        let http_client = reqwest::Client::builder()
            .timeout(NOTIFY_TIMEOUT)
            .user_agent(format!("ci-router-broker/{}", obs::RELEASE_VERSION))
            .build()
            .map_err(GitHubError::Http)?;

        let cf_access = match &config.cloudflare_access {
            Some(cf_cfg) => Some(Arc::new(
                CloudflareAccessVerifier::new(cf_cfg).map_err(GitHubError::Http)?,
            )),
            None => None,
        };

        let secrets = match &config.secrets_key_path {
            Some(path) => {
                let cipher = SecretCipher::load(path)?;
                let state = if cipher.is_some() {
                    "enabled"
                } else {
                    "disabled: key file not found"
                };
                obs::log_event("secret_store", "broker", state);
                cipher
            }
            None => None,
        };
        if secrets.is_some()
            && config.admin_token_sha256.is_none()
            && config.cloudflare_access.is_none()
        {
            return Err(BrokerConfigError::Validation(
                "the secret store requires adminTokenSha256 or cloudflareAccess".to_owned(),
            )
            .into());
        }

        let initial_quota = if let Some(billing) = config.github_billing.as_ref()
            && billing.token.trim().is_empty()
        {
            let now = Utc::now();
            obs::report_error(
                "github_billing_token_missing",
                "broker",
                &billing.username,
                &GitHubError::Config(MISSING_BILLING_TOKEN_ERROR.to_owned()),
            );
            Some(CachedGitHubQuota {
                quota: GitHubActionsQuota {
                    month: format_utc_month(now),
                    used_minutes: 0.0,
                    limit_minutes: billing.monthly_free_minutes,
                    remaining_minutes: 0.0,
                    reserve_minutes: billing.overflow_reserve_minutes,
                    overflow_blocked: true,
                    refreshed_at: now,
                    stale_error: Some(MISSING_BILLING_TOKEN_ERROR.to_owned()),
                },
                verified: false,
            })
        } else {
            None
        };

        Ok(Self {
            config,
            store,
            github,
            cf_access,
            workers: RwLock::new(HashMap::new()),
            events_tx,
            snapshot_version: Arc::new(AtomicU64::new(1)),
            ui_watchers: AtomicUsize::new(0),
            schedule_lock: Mutex::new(()),
            rejected_backoff: Mutex::new(HashMap::new()),
            stalled_alerted: Mutex::new(HashSet::new()),
            disconnected_deploys: Mutex::new(HashMap::new()),
            log_usage: Mutex::new(HashMap::new()),
            artifact_uploads: ActiveUploads::default(),
            github_quota: Arc::new(RwLock::new(initial_quota)),
            quota_refresh_lock: Arc::new(Mutex::new(())),
            quota_refresh_in_flight: Arc::new(AtomicBool::new(false)),
            quota_rollover_last_attempt: Arc::new(Mutex::new(None)),
            http_client,
            secrets,
        })
    }

    #[must_use]
    pub fn with_cf_access_verifier(mut self, verifier: Arc<CloudflareAccessVerifier>) -> Self {
        self.cf_access = Some(verifier);
        self
    }

    pub async fn verify_cloudflare_access(&self, headers: &HeaderMap) -> Option<AdminAuthSource> {
        let verifier = self.cf_access.as_ref()?;
        verifier
            .verify_headers(headers)
            .await
            .then(|| cf_access_auth_source(headers))
    }

    /// Returns `None` while another upload for the same run is in progress, so concurrent uploads
    /// cannot each spend the run's whole artifact budget.
    pub(crate) fn begin_artifact_upload(&self, run_id: Uuid) -> Option<ArtifactUploadGuard> {
        let started = self
            .artifact_uploads
            .lock()
            .is_ok_and(|mut active| active.insert(run_id));
        started.then(|| ArtifactUploadGuard {
            active: Arc::clone(&self.artifact_uploads),
            run_id,
        })
    }

    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<SseEvent> {
        self.events_tx.subscribe()
    }

    #[must_use]
    pub fn ui_watcher_count(&self) -> usize {
        self.ui_watchers.load(Ordering::Acquire)
    }

    pub async fn register_ui_watcher(self: &Arc<Self>) -> UiWatcherGuard {
        let prev = self.ui_watchers.fetch_add(1, Ordering::AcqRel);
        if prev == 0 {
            self.broadcast_vitals_streaming(true).await;
        }
        UiWatcherGuard {
            state: Arc::clone(self),
        }
    }

    async fn broadcast_vitals_streaming(&self, enabled: bool) {
        let workers = self.workers.read().await;
        for worker in workers.values() {
            if let Some(tx) = &worker.tx {
                let _ = tx.send(BrokerToWorker::SetVitalsStreaming { enabled });
            }
        }
    }

    #[must_use]
    pub fn snapshot_version(&self) -> u64 {
        self.snapshot_version.load(Ordering::Acquire)
    }

    fn bump_snapshot_version(&self) {
        self.snapshot_version.fetch_add(1, Ordering::AcqRel);
    }

    fn emit_event(&self, event: SseEvent) {
        if matches!(
            event,
            SseEvent::WorkerUpdated(_) | SseEvent::RunUpdated(_) | SseEvent::Snapshot(_)
        ) {
            self.bump_snapshot_version();
        }
        let _ = self.events_tx.send(event);
    }

    /// Authenticates a worker bearer token against configured SHA-256 hashes in constant time.
    #[must_use]
    pub fn authenticate_worker(&self, bearer_token: &str) -> Option<String> {
        if bearer_token.is_empty() {
            return None;
        }
        let presented = sha256_hex(bearer_token);
        let presented_bytes = presented.as_bytes();
        let mut matched: Option<String> = None;
        for (worker_id, expected_hash) in &self.config.worker_tokens {
            let expected = expected_hash.to_ascii_lowercase();
            if expected.len() == presented_bytes.len()
                && bool::from(expected.as_bytes().ct_eq(presented_bytes))
            {
                matched = Some(worker_id.clone());
            }
        }
        matched
    }

    fn quota_refresh_ctx(&self) -> Option<QuotaRefreshCtx> {
        let billing = self.config.github_billing.clone()?;
        Some(QuotaRefreshCtx {
            billing,
            http_client: self.http_client.clone(),
            store: self.store.clone(),
            github_quota: Arc::clone(&self.github_quota),
            events_tx: self.events_tx.clone(),
            snapshot_version: Arc::clone(&self.snapshot_version),
            refresh_lock: Arc::clone(&self.quota_refresh_lock),
            in_flight: Arc::clone(&self.quota_refresh_in_flight),
            last_rollover_attempt: Arc::clone(&self.quota_rollover_last_attempt),
        })
    }

    pub async fn refresh_github_quota(&self) {
        self.refresh_github_quota_at(Utc::now()).await;
    }

    pub async fn refresh_github_quota_at(&self, now: DateTime<Utc>) {
        let Some(ctx) = self.quota_refresh_ctx() else {
            return;
        };
        execute_quota_refresh(&ctx, now).await;
    }

    fn trigger_rollover_quota_refresh(&self) {
        let Some(ctx) = self.quota_refresh_ctx() else {
            return;
        };
        if ctx.billing.token.trim().is_empty() {
            return;
        }
        if ctx
            .in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _reset = AtomicFlagReset(Arc::clone(&ctx.in_flight));
                let now_inst = Instant::now();
                {
                    let mut last = ctx.last_rollover_attempt.lock().await;
                    if let Some(prev) = *last
                        && now_inst.duration_since(prev) < QUOTA_ROLLOVER_RETRY_COOLDOWN
                    {
                        return;
                    }
                    *last = Some(now_inst);
                }
                execute_quota_refresh(&ctx, Utc::now()).await;
            });
        } else {
            ctx.in_flight.store(false, Ordering::Release);
        }
    }

    async fn emit_quota_updated(&self) {
        emit_quota_updated_parts(
            &self.store,
            &self.github_quota,
            &self.events_tx,
            &self.snapshot_version,
            Utc::now(),
        )
        .await;
    }

    pub async fn current_github_quota(&self) -> Option<GitHubActionsQuota> {
        self.github_quota
            .read()
            .await
            .as_ref()
            .map(|c| c.quota.clone())
    }

    #[cfg(test)]
    pub(crate) async fn set_cached_quota_for_test(
        &self,
        quota: GitHubActionsQuota,
        verified: bool,
    ) {
        *self.github_quota.write().await = Some(CachedGitHubQuota { quota, verified });
    }

    async fn check_overflow_quota(&self, now: DateTime<Utc>) -> OverflowQuotaCheck {
        let Some(billing) = self.config.github_billing.as_ref() else {
            return OverflowQuotaCheck::Allowed;
        };
        let current_month = format_utc_month(now);
        let cached = self.github_quota.read().await.clone();
        match cached {
            None => OverflowQuotaCheck::Held {
                reason: "GitHub overflow held: Actions quota not yet verified".to_owned(),
                trigger_refresh: false,
            },
            Some(entry) if billing.token.trim().is_empty() => {
                let reason = match entry.quota.stale_error.as_deref() {
                    Some(err) if !err.trim().is_empty() => {
                        format!("GitHub overflow held: Actions quota not yet verified ({err})")
                    }
                    _ => "GitHub overflow held: Actions quota not yet verified (CI_ROUTER_GITHUB_BILLING_TOKEN is not set)".to_owned(),
                };
                OverflowQuotaCheck::Held {
                    reason,
                    trigger_refresh: false,
                }
            }
            Some(entry) if entry.quota.month != current_month => OverflowQuotaCheck::Held {
                reason: "GitHub overflow held: refreshing new month quota".to_owned(),
                trigger_refresh: true,
            },
            Some(entry) if !entry.verified => {
                let reason = match entry.quota.stale_error.as_deref() {
                    Some(err) if !err.trim().is_empty() => {
                        format!("GitHub overflow held: Actions quota not yet verified ({err})")
                    }
                    _ => "GitHub overflow held: Actions quota not yet verified".to_owned(),
                };
                OverflowQuotaCheck::Held {
                    reason,
                    trigger_refresh: false,
                }
            }
            Some(entry)
                if now - entry.quota.refreshed_at > Duration::hours(GITHUB_QUOTA_MAX_AGE_HOURS) =>
            {
                OverflowQuotaCheck::Held {
                    reason: format!(
                        "GitHub overflow held: Actions quota is more than {GITHUB_QUOTA_MAX_AGE_HOURS}h old"
                    ),
                    trigger_refresh: false,
                }
            }
            Some(entry) if entry.quota.overflow_blocked => OverflowQuotaCheck::Held {
                reason: format!(
                    "GitHub overflow paused: free Actions quota below reserve ({:.0}m remaining, {}m reserve)",
                    entry.quota.remaining_minutes.floor().max(0.0),
                    entry.quota.reserve_minutes
                ),
                trigger_refresh: false,
            },
            Some(_) => OverflowQuotaCheck::Allowed,
        }
    }

    pub async fn dashboard_snapshot(&self) -> Result<DashboardSnapshot, BrokerError> {
        // Read snapshot_version BEFORE querying state so any concurrent mutation that
        // bumps the version forces an SSE client passing this version to refresh.
        let snapshot_version = self.snapshot_version.load(Ordering::Acquire);
        let workers = self.list_worker_snapshots().await;
        let dash = self.store.read_dashboard_runs(200, 50)?;
        let now = Utc::now();
        let current_month = format_utc_month(now);
        let (self_hosted_runs_this_month, self_hosted_minutes_this_month) =
            self.store.monthly_self_hosted_usage(utc_month_start(now))?;
        let mut needs_rollover_refresh = false;
        let github_actions = {
            let guard = self.github_quota.read().await;
            guard.as_ref().map(|entry| {
                let mut q = entry.quota.clone();
                if q.month != current_month {
                    needs_rollover_refresh = true;
                    q.overflow_blocked = true;
                    if q.stale_error.is_none() {
                        q.stale_error = Some("Refreshing new month quota".to_owned());
                    }
                }
                q
            })
        };
        if needs_rollover_refresh {
            self.trigger_rollover_quota_refresh();
        }

        let priority = &self.config.priority;
        let mut worker_order = priority.light.clone();
        for id in &priority.heavy {
            if !worker_order.contains(id) {
                worker_order.push(id.clone());
            }
        }

        Ok(DashboardSnapshot {
            workers,
            queued_runs: dash.queued,
            running_runs: dash.running,
            recent_runs: dash.recent,
            total_completed_runs: dash.total_completed,
            github_configured: self.config.github.is_some(),
            snapshot_version,
            filter_repos: dash.filter_repos,
            filter_workers: dash.filter_workers,
            worker_order,
            quota: Some(QuotaSummary {
                self_hosted_minutes_this_month,
                self_hosted_runs_this_month,
                github_actions,
            }),
            generated_at: now,
        })
    }

    pub async fn health(&self) -> HealthResponse {
        let db_ok = self.store.health_check();
        let workers = self.list_worker_snapshots().await;
        let connected_workers = workers.iter().filter(|w| w.connected).count();
        let ready_workers = workers
            .iter()
            .filter(|w| w.connected && matches!(w.guard_state, WorkerGuardState::Ready))
            .count();
        let queued_runs = self
            .store
            .list_runs_by_status(RunStatus::Queued, true, 1000)
            .map(|v| v.len())
            .unwrap_or(0);
        let running_runs = self
            .store
            .list_runs_by_status(RunStatus::Running, true, 1000)
            .map(|v| v.len())
            .unwrap_or(0);

        HealthResponse {
            ok: db_ok,
            version: obs::RELEASE_VERSION.to_owned(),
            db_ok,
            connected_workers,
            ready_workers,
            queued_runs,
            running_runs,
            checked_at: Utc::now(),
        }
    }

    pub async fn list_worker_snapshots(&self) -> Vec<WorkerSnapshot> {
        let workers = self.workers.read().await;
        let mut list: Vec<WorkerSnapshot> = workers
            .values()
            .filter(|w| w.announced)
            .map(|w| w.snapshot.clone())
            .collect();
        list.sort_by(|a, b| a.capabilities.id.cmp(&b.capabilities.id));
        list
    }

    pub async fn enqueue_run(&self, req: EnqueueRequest) -> Result<RunRecord, BrokerError> {
        self.enqueue_run_inner(req, None).await
    }

    pub(crate) async fn enqueue_run_with_origin(
        &self,
        req: EnqueueRequest,
        origin_created_at: Option<DateTime<Utc>>,
    ) -> Result<RunRecord, BrokerError> {
        self.enqueue_run_inner(req, origin_created_at).await
    }

    async fn enqueue_run_inner(
        &self,
        mut req: EnqueueRequest,
        origin_created_at: Option<DateTime<Utc>>,
    ) -> Result<RunRecord, BrokerError> {
        let now = Utc::now();
        let is_deploy = req.plan.is_deploy;
        if is_deploy && !may_deploy(req.event_kind) {
            return Err(BrokerError::Forbidden(format!(
                "{} events can never deploy",
                req.event_kind.as_str()
            )));
        }
        let pending_deploy = req
            .plan
            .pending_deploy
            .take()
            .filter(|_| !is_deploy && req.event_kind == TriggerKind::Push);
        let concurrency_group = match req.event_kind {
            _ if is_deploy => format!("deploy:{}", req.repo_full_name.to_ascii_lowercase()),
            TriggerKind::PullRequest => {
                format!("pr:{}:{}", req.repo_full_name, req.pr_number.unwrap_or(0))
            }
            TriggerKind::Push => format!("push:{}:{}", req.repo_full_name, req.ref_name),
            TriggerKind::Schedule => format!("schedule:{}:{}", req.repo_full_name, req.ref_name),
            TriggerKind::Manual => format!("manual:{}:{}", req.repo_full_name, req.ref_name),
        };

        let effective_concurrency = match req.event_kind {
            _ if is_deploy => ConcurrencyPolicy::QueueLatest,
            TriggerKind::PullRequest => req
                .plan
                .concurrency
                .unwrap_or(ConcurrencyPolicy::CancelInProgress),
            TriggerKind::Push | TriggerKind::Schedule | TriggerKind::Manual => req
                .plan
                .concurrency
                .unwrap_or(ConcurrencyPolicy::QueueLatest),
        };

        // Honor resolved concurrency policy before tested-tree reuse so a cached newest push
        // still cancels any superseded older queued runs in the same concurrency group.
        match effective_concurrency {
            ConcurrencyPolicy::CancelInProgress => {
                let active = self.store.find_runs_in_concurrency_group(
                    &concurrency_group,
                    &[RunStatus::Queued, RunStatus::Running],
                )?;
                for old in active {
                    self.cancel_stored_run(
                        old,
                        CancelScope::QueuedOrRunning,
                        "Superseded by newer commit in concurrency group",
                    )
                    .await?;
                }
            }
            ConcurrencyPolicy::QueueLatest => {
                let queued = self
                    .store
                    .find_runs_in_concurrency_group(&concurrency_group, &[RunStatus::Queued])?;
                for old in queued {
                    self.cancel_stored_run(
                        old,
                        CancelScope::QueuedOnly,
                        "Coalesced by newer run in concurrency group",
                    )
                    .await?;
                }
            }
        }

        // Tested-tree skip applies only to default-branch push runs matching the exact effective
        // plan, and never when steps reference event-dependent CI_ROUTER_* metadata variables.
        let default_branch_str = normalize_default_branch(req.default_branch.as_deref());
        let event_dependent = req.plan.uses_event_dependent_metadata();
        if req.event_kind == TriggerKind::Push
            && req.ref_name == default_branch_str
            && req.plan.tested_tree_skip
            && !event_dependent
            && let Some(tree_sha) = req.tree_sha.as_deref()
            && let Some(prior) =
                self.store
                    .find_tested_tree(&req.repo_full_name, tree_sha, &req.plan.plan_hash)?
        {
            let run_id = Uuid::new_v4();
            let summary = format!(
                "Skipped via tested-tree cache; identical tree `{}` already passed on PR run {} ({}/runs/{})",
                truncate_utf8(tree_sha, 12),
                prior.run_id,
                self.config.public_url,
                prior.run_id
            );
            let mut stored = StoredRun {
                record: RunRecord {
                    id: run_id,
                    repo_full_name: req.repo_full_name,
                    installation_id: req.installation_id,
                    event_kind: req.event_kind,
                    ref_name: req.ref_name,
                    pr_number: req.pr_number,
                    commit_sha: req.commit_sha,
                    tree_sha: req.tree_sha,
                    base_sha: req.base_sha,
                    check_name: req.plan.check_name,
                    check_run_id: None,
                    tier: req.plan.tier,
                    os_requirement: req.plan.os,
                    tools: req.plan.tools,
                    shell: req.plan.shell,
                    steps: req.plan.steps,
                    env: req.plan.env,
                    timeout_minutes: req.plan.timeout_minutes,
                    fallback: req.plan.fallback,
                    artifacts_cfg: req.plan.artifacts,
                    tested_tree_skip: req.plan.tested_tree_skip,
                    config_hash: req.plan.config_hash,
                    concurrency_group,
                    status: RunStatus::Completed,
                    conclusion: Some(RunConclusion::Success),
                    assigned_worker: None,
                    target_override: req.target_override,
                    routing: None,
                    summary: Some(summary),
                    fallback_error: None,
                    is_deploy,
                    created_at: now,
                    started_at: Some(now),
                    finished_at: Some(now),
                },
                clone_url: req.clone_url,
                is_draft: req.is_draft,
                plan_hash: req.plan.plan_hash,
                trusted_for_tested_tree: false,
                concurrency: effective_concurrency,
                default_branch: req.default_branch,
                origin_created_at,
                deploy_secrets: req.plan.deploy_secrets,
                pending_deploy,
            };

            self.store.insert_run(&stored)?;
            self.sync_github_check_run(&mut stored, &[]).await;
            self.maybe_notify_run_outcome(&stored, &[]);
            self.emit_event(SseEvent::RunUpdated(Box::new(stored.record.clone())));
            obs::log_event(
                "run_tested_tree_skipped",
                "broker",
                &format!("run {} reused PR run {}", run_id, prior.run_id),
            );
            self.enqueue_pending_deploy(&stored).await;
            return Ok(stored.record);
        }

        let run_id = Uuid::new_v4();
        let mut stored = StoredRun {
            record: RunRecord {
                id: run_id,
                repo_full_name: req.repo_full_name,
                installation_id: req.installation_id,
                event_kind: req.event_kind,
                ref_name: req.ref_name,
                pr_number: req.pr_number,
                commit_sha: req.commit_sha,
                tree_sha: req.tree_sha,
                base_sha: req.base_sha,
                check_name: req.plan.check_name,
                check_run_id: None,
                tier: req.plan.tier,
                os_requirement: req.plan.os,
                tools: req.plan.tools,
                shell: req.plan.shell,
                steps: req.plan.steps,
                env: req.plan.env,
                timeout_minutes: req.plan.timeout_minutes,
                fallback: req.plan.fallback,
                artifacts_cfg: req.plan.artifacts,
                tested_tree_skip: req.plan.tested_tree_skip,
                config_hash: req.plan.config_hash,
                concurrency_group,
                status: RunStatus::Queued,
                conclusion: None,
                assigned_worker: None,
                target_override: req.target_override,
                routing: None,
                summary: None,
                fallback_error: None,
                is_deploy,
                created_at: now,
                started_at: None,
                finished_at: None,
            },
            clone_url: req.clone_url,
            is_draft: req.is_draft,
            plan_hash: req.plan.plan_hash,
            trusted_for_tested_tree: req.trusted_for_tested_tree && !event_dependent,
            concurrency: effective_concurrency,
            default_branch: req.default_branch,
            origin_created_at,
            deploy_secrets: req.plan.deploy_secrets,
            pending_deploy,
        };

        self.store.insert_run(&stored)?;
        self.sync_github_check_run(&mut stored, &[]).await;
        self.emit_event(SseEvent::RunUpdated(Box::new(stored.record.clone())));
        obs::log_event(
            "run_enqueued",
            "broker",
            &format!("run {} for {}", run_id, stored.record.repo_full_name),
        );

        self.schedule_pending().await;

        let latest = self
            .store
            .get_run(run_id)?
            .map_or(stored.record, |s| s.record);
        Ok(latest)
    }

    /// Enqueues the deploy recorded on a push check run that just succeeded.
    fn enqueue_pending_deploy<'a>(&'a self, check: &'a StoredRun) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let record = &check.record;
            let Some(deploy) = check.pending_deploy.as_ref().filter(|deploy| {
                !record.is_deploy
                    && record.event_kind == TriggerKind::Push
                    && record.conclusion == Some(RunConclusion::Success)
                    && deploy.allows_ref(
                        &record.ref_name,
                        normalize_default_branch(check.default_branch.as_deref()),
                    )
            }) else {
                return;
            };
            if let Err(err) = self.enqueue_deploy_for_check(check, deploy).await {
                obs::report_error("enqueue_deploy", "broker", &record.id.to_string(), &err);
            }
        })
    }

    async fn enqueue_deploy_for_check(
        &self,
        check: &StoredRun,
        deploy: &DeployConfig,
    ) -> Result<(), BrokerError> {
        let record = &check.record;
        if self.config.github.is_some()
            && let Some(inst_id) = record.installation_id
        {
            if !self.is_installation_allowed(Some(inst_id)) {
                obs::log_event(
                    "deploy_skipped_policy",
                    "broker",
                    &format!(
                        "run {}: skipped post-check deploy (installation {} not allowlisted)",
                        record.id, inst_id
                    ),
                );
                return Ok(());
            }
            match self
                .github
                .fetch_repo_private(inst_id, &record.repo_full_name)
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    let _ = self.store.delete_repo_schedule(&record.repo_full_name);
                    obs::log_event(
                        "deploy_skipped_policy",
                        "broker",
                        &format!(
                            "run {}: skipped post-check deploy (repository {} is public)",
                            record.id, record.repo_full_name
                        ),
                    );
                    return Ok(());
                }
                Err(err) => {
                    // Enqueue anyway so a transient GitHub failure cannot silently drop a deploy;
                    // dispatch re-checks privacy and fails closed until GitHub recovers.
                    obs::report_error(
                        "verify_repo_private_before_deploy_enqueue",
                        "broker",
                        &record.id.to_string(),
                        &err,
                    );
                }
            }
        }
        let origin = check.origin_created_at.unwrap_or(record.created_at);
        // A re-run of an old commit must not roll back a newer commit's deploy.
        if self.store.has_newer_push_deploy(
            &record.repo_full_name,
            &record.ref_name,
            &record.commit_sha,
            origin,
        )? {
            obs::log_event(
                "deploy_skipped_stale",
                "broker",
                &format!("run {}: a newer commit already deployed", record.id),
            );
            return Ok(());
        }
        let run = self
            .enqueue_run_inner(
                EnqueueRequest {
                    repo_full_name: record.repo_full_name.clone(),
                    installation_id: record.installation_id,
                    event_kind: record.event_kind,
                    ref_name: record.ref_name.clone(),
                    pr_number: None,
                    is_draft: false,
                    trusted_for_tested_tree: false,
                    default_branch: check.default_branch.clone(),
                    commit_sha: record.commit_sha.clone(),
                    tree_sha: record.tree_sha.clone(),
                    base_sha: record.base_sha.clone(),
                    clone_url: check.clone_url.clone(),
                    plan: deploy.plan(&record.check_name, record.config_hash.clone())?,
                    target_override: None,
                },
                Some(origin),
            )
            .await?;
        obs::log_event(
            "deploy_enqueued",
            "broker",
            &format!("run {} deploys after check run {}", run.id, record.id),
        );
        Ok(())
    }

    /// Whether the default branch's current `.ci.json` allows this deploy of `ref_name`. Anything
    /// that prevents checking counts as a denial.
    pub(crate) async fn default_branch_permits_deploy(
        &self,
        installation_id: Option<u64>,
        repo_full_name: &str,
        default_branch: &str,
        ref_name: &str,
        deploy: &DeployConfig,
    ) -> bool {
        let verdict = match installation_id {
            None => Err("the run has no GitHub installation".to_owned()),
            Some(inst_id) => match self
                .github
                .fetch_ci_config(inst_id, repo_full_name, default_branch)
                .await
            {
                Ok(raw) => match raw.as_deref().map(CiConfig::parse_and_validate).transpose() {
                    Ok(base) => deploy.check_policy(
                        base.as_ref().and_then(|c| c.deploy.as_ref()),
                        ref_name,
                        default_branch,
                    ),
                    Err(err) => Err(err.to_string()),
                },
                Err(err) => {
                    obs::report_error("authorize_deploy_ref", "broker", repo_full_name, &err);
                    Err(format!("could not load .ci.json from {default_branch}"))
                }
            },
        };
        if let Err(reason) = &verdict {
            obs::log_event(
                "deploy_ref_denied",
                "broker",
                &format!("{repo_full_name}: no deploy from {ref_name}: {reason}"),
            );
        }
        verdict.is_ok()
    }

    /// Decrypts the secrets a deploy run declares, preferring repository scope over `*`.
    fn deploy_secret_env(
        &self,
        stored: &StoredRun,
    ) -> Result<BTreeMap<String, String>, DeploySecretsError> {
        let blocked = |reason: String| Err(DeploySecretsError::Blocked(reason));
        let record = &stored.record;
        if !record.is_deploy {
            return Ok(BTreeMap::new());
        }
        if !may_deploy(record.event_kind) {
            return blocked(format!(
                "{} events can never deploy",
                record.event_kind.as_str()
            ));
        }
        if stored.deploy_secrets.is_empty() {
            return Ok(BTreeMap::new());
        }
        let Some(cipher) = &self.secrets else {
            return blocked(format!(
                "Deploy needs secrets ({}) but the broker has no secrets master key configured",
                stored.deploy_secrets.join(", ")
            ));
        };
        let repo_scope =
            normalize_scope(&record.repo_full_name).map_err(DeploySecretsError::Blocked)?;

        let mut env = BTreeMap::new();
        let mut missing = Vec::new();
        for name in &stored.deploy_secrets {
            validate_secret_name(name).map_err(DeploySecretsError::Blocked)?;
            let found = match self.store.get_secret(&repo_scope, name)? {
                Some(secret) => Some((repo_scope.as_str(), secret)),
                None => self
                    .store
                    .get_secret(GLOBAL_SCOPE, name)?
                    .map(|secret| (GLOBAL_SCOPE, secret)),
            };
            match found {
                Some((scope, secret)) => {
                    let value = cipher
                        .decrypt(scope, name, &secret)
                        .map_err(|err| DeploySecretsError::Blocked(format!("Deploy {err}")))?;
                    env.insert(name.clone(), value);
                }
                None => missing.push(name.as_str()),
            }
        }
        if !missing.is_empty() {
            return blocked(format!(
                "Deploy is missing secrets for {repo_scope}: {}. Add them with `ci-router secret set`",
                missing.join(", ")
            ));
        }
        Ok(env)
    }

    pub fn is_installation_allowed(&self, installation_id: Option<u64>) -> bool {
        let Some(gh) = &self.config.github else {
            return true;
        };
        if gh.allowed_installation_ids.is_empty() {
            return true;
        }
        installation_id.is_some_and(|id| gh.allowed_installation_ids.contains(&id))
    }

    async fn cancel_queued_policy(&self, stored: &mut StoredRun, reason: &str) {
        let run_id = stored.record.id;
        let now = Utc::now();
        match self
            .store
            .try_cancel_run(run_id, CancelScope::QueuedOnly, reason, now)
        {
            Ok(Some(_)) => {}
            Ok(None) => return,
            Err(err) => {
                obs::report_error("cancel_queued_policy", "broker", &run_id.to_string(), &err);
                return;
            }
        }
        stored.record.status = RunStatus::Completed;
        stored.record.conclusion = Some(RunConclusion::Cancelled);
        stored.record.summary = Some(reason.to_owned());
        stored.record.finished_at = Some(now);
        self.emit_event(SseEvent::RunUpdated(Box::new(stored.record.clone())));
        obs::log_event(
            "run_cancelled_policy",
            "broker",
            &format!("run {run_id}: {reason}"),
        );
    }

    async fn fail_queued_run(&self, mut stored: StoredRun, reason: &str) {
        let run_id = stored.record.id;
        let now = Utc::now();
        match self.store.try_fail_queued_run(run_id, reason, now) {
            Ok(true) => {}
            Ok(false) => return,
            Err(err) => {
                obs::report_error("fail_queued_run", "broker", &run_id.to_string(), &err);
                return;
            }
        }
        stored.record.status = RunStatus::Completed;
        stored.record.conclusion = Some(RunConclusion::Failure);
        stored.record.summary = Some(reason.to_owned());
        stored.record.finished_at = Some(now);
        self.sync_github_check_run(&mut stored, &[]).await;
        self.maybe_notify_run_outcome(&stored, &[]);
        self.emit_event(SseEvent::RunUpdated(Box::new(stored.record)));
        obs::log_event(
            "run_failed_before_dispatch",
            "broker",
            &format!("run {run_id}: {reason}"),
        );
    }

    pub fn set_secret(
        &self,
        scope: &str,
        name: &str,
        value: &str,
    ) -> Result<SecretMetadata, BrokerError> {
        let scope = normalize_scope(scope).map_err(BrokerError::BadRequest)?;
        validate_secret_name(name).map_err(BrokerError::BadRequest)?;
        validate_secret_value(value).map_err(BrokerError::BadRequest)?;
        let Some(cipher) = &self.secrets else {
            return Err(BrokerError::ServiceUnavailable(
                "secret store is disabled: no secrets master key is configured".to_owned(),
            ));
        };
        let sealed = cipher.encrypt(&scope, name, value)?;
        let meta = SecretMetadata {
            scope,
            name: name.to_owned(),
            updated_at: Utc::now(),
        };
        self.store.upsert_secret(&meta, &sealed)?;
        obs::log_event(
            "secret_set",
            "broker",
            &format!("{} {}", meta.scope, meta.name),
        );
        Ok(meta)
    }

    pub fn list_secrets(&self, scope: Option<&str>) -> Result<Vec<SecretMetadata>, BrokerError> {
        let scope = scope
            .map(normalize_scope)
            .transpose()
            .map_err(BrokerError::BadRequest)?;
        Ok(self.store.list_secrets(scope.as_deref())?)
    }

    pub fn delete_secret(&self, scope: &str, name: &str) -> Result<(), BrokerError> {
        let scope = normalize_scope(scope).map_err(BrokerError::BadRequest)?;
        validate_secret_name(name).map_err(BrokerError::BadRequest)?;
        if !self.store.delete_secret(&scope, name)? {
            return Err(BrokerError::NotFound(format!("secret {name} in {scope}")));
        }
        obs::log_event("secret_deleted", "broker", &format!("{scope} {name}"));
        Ok(())
    }

    pub async fn schedule_pending(&self) {
        let _guard = self.schedule_lock.lock().await;

        let queued = match self.store.list_runs_by_status(RunStatus::Queued, true, 500) {
            Ok(list) => list,
            Err(err) => {
                obs::report_error("schedule_list_queued", "broker", "scheduler", &err);
                return;
            }
        };
        if queued.is_empty() {
            return;
        }

        let running = match self
            .store
            .list_runs_by_status(RunStatus::Running, true, 500)
        {
            Ok(list) => list,
            Err(err) => {
                obs::report_error("schedule_list_running", "broker", "scheduler", &err);
                return;
            }
        };

        // Track ALL currently running concurrency groups so a queued `QueueLatest` run always
        // waits behind any active run in the same group, even if the earlier run used
        // `CancelInProgress`.
        let mut running_groups: HashSet<String> = running
            .iter()
            .map(|r| r.record.concurrency_group.clone())
            .collect();

        // A deploy has its worker to itself: secrets are in its environment, and a second job could
        // slow it down or fail alongside it.
        let mut deploy_workers: HashSet<String> = running
            .iter()
            .filter(|r| r.record.is_deploy)
            .filter_map(|r| r.record.assigned_worker.clone())
            .collect();
        let mut busy_workers: HashSet<String> = running
            .iter()
            .filter_map(|r| r.record.assigned_worker.clone())
            .collect();
        // Workers a waiting deploy gets next, so later queued runs cannot starve it.
        let mut reserved_workers: HashSet<String> = HashSet::new();

        let now = Utc::now();
        let active_backoffs: HashMap<(Uuid, String), DateTime<Utc>> = {
            let mut map = self.rejected_backoff.lock().await;
            map.retain(|_, until| *until > now);
            map.clone()
        };

        let mut snapshots = self.list_worker_snapshots().await;

        for mut stored in queued {
            let run_id = stored.record.id;
            let serial_blocked = stored.concurrency == ConcurrencyPolicy::QueueLatest
                && running_groups.contains(&stored.record.concurrency_group);

            let is_deploy = stored.record.is_deploy;
            let recently_rejected = |w: &WorkerSnapshot| {
                active_backoffs.contains_key(&(run_id, w.capabilities.id.clone()))
            };
            let eval_workers: Vec<WorkerSnapshot> = snapshots
                .iter()
                .map(|w| {
                    let mut cloned = w.clone();
                    let id = &w.capabilities.id;
                    let hold = if recently_rejected(w) {
                        Some(("recent_reject", "backoff after recent job rejection"))
                    } else if w.guard_state != WorkerGuardState::Ready {
                        None
                    } else if deploy_workers.contains(id) {
                        Some(("deploy_running", "a deploy is running on this worker"))
                    } else if reserved_workers.contains(id) {
                        Some(("deploy_next", "reserved for a queued deploy"))
                    } else if is_deploy && (busy_workers.contains(id) || !w.active_runs.is_empty())
                    {
                        Some(("deploy_waiting", "a deploy needs an idle worker"))
                    } else {
                        None
                    };
                    if let Some((code, reason)) = hold {
                        cloned.guard_state = WorkerGuardState::Guarded {
                            code: code.to_owned(),
                            reason: reason.to_owned(),
                        };
                    }
                    cloned
                })
                .collect();

            let reqs = JobRequirements {
                tier: stored.record.tier,
                os: stored.record.os_requirement.clone(),
                tools: stored.record.tools.clone(),
                target_override: stored.record.target_override.clone(),
            };
            let mut decision = evaluate_routing(&reqs, &eval_workers, &self.config.priority);
            if serial_blocked {
                decision.selected_worker = None;
                let hold = if is_deploy {
                    "waiting for active deploy to finish".to_owned()
                } else if let Some(pr) = stored.record.pr_number {
                    format!("waiting for earlier PR #{pr} run to finish")
                } else {
                    let branch = stored
                        .record
                        .ref_name
                        .strip_prefix("refs/heads/")
                        .or_else(|| stored.record.ref_name.strip_prefix("refs/tags/"))
                        .unwrap_or(&stored.record.ref_name);
                    if branch.is_empty() {
                        "waiting for earlier run to finish".to_owned()
                    } else {
                        format!("waiting for earlier {branch} run to finish")
                    }
                };
                decision.hold_reason = Some(hold);
            }
            let routing_changed = stored.record.routing.as_ref() != Some(&decision);
            stored.record.routing = Some(decision.clone());

            if let Err(err) = self.store.update_run_routing(run_id, &decision) {
                obs::report_error("update_run_routing", "broker", &run_id.to_string(), &err);
            }

            if serial_blocked {
                if routing_changed {
                    self.emit_event(SseEvent::RunUpdated(Box::new(stored.record.clone())));
                }
                continue;
            }

            if self.config.github.is_some()
                && stored.record.installation_id.is_some()
                && !self.is_installation_allowed(stored.record.installation_id)
            {
                self.cancel_queued_policy(&mut stored, "installation is not allowlisted")
                    .await;
                continue;
            }

            let secret_env = match self.deploy_secret_env(&stored) {
                Ok(env) => env,
                Err(DeploySecretsError::Blocked(reason)) => {
                    if let Some(inst_id) = stored.record.installation_id
                        && self.config.github.is_some()
                    {
                        match self
                            .github
                            .fetch_repo_private(inst_id, &stored.record.repo_full_name)
                            .await
                        {
                            Ok(true) => {}
                            Ok(false) => {
                                let _ = self
                                    .store
                                    .delete_repo_schedule(&stored.record.repo_full_name);
                                self.cancel_queued_policy(
                                    &mut stored,
                                    "repository is public; private-only policy",
                                )
                                .await;
                                continue;
                            }
                            Err(err) => {
                                obs::report_error(
                                    "verify_repo_private",
                                    "broker",
                                    &run_id.to_string(),
                                    &err,
                                );
                                continue;
                            }
                        }
                    }
                    self.fail_queued_run(stored, &reason).await;
                    continue;
                }
                Err(DeploySecretsError::Store(err)) => {
                    obs::report_error("load_deploy_secrets", "broker", &run_id.to_string(), &err);
                    continue;
                }
            };

            if let Some(worker_id) = decision.selected_worker {
                if let Some(inst_id) = stored.record.installation_id
                    && self.config.github.is_some()
                {
                    match self
                        .github
                        .fetch_repo_private(inst_id, &stored.record.repo_full_name)
                        .await
                    {
                        Ok(true) => {}
                        Ok(false) => {
                            let _ = self
                                .store
                                .delete_repo_schedule(&stored.record.repo_full_name);
                            self.cancel_queued_policy(
                                &mut stored,
                                "repository is public; private-only policy",
                            )
                            .await;
                            continue;
                        }
                        Err(err) => {
                            obs::report_error(
                                "verify_repo_private",
                                "broker",
                                &run_id.to_string(),
                                &err,
                            );
                            continue;
                        }
                    }
                }

                let clone_token = if let Some(inst_id) = stored.record.installation_id
                    && self.config.github.is_some()
                {
                    match self
                        .github
                        .mint_clone_token(inst_id, &stored.record.repo_full_name)
                        .await
                    {
                        Ok(token) if !token.is_empty() => Some(token),
                        Ok(_) => None,
                        Err(err) => {
                            obs::report_error(
                                "mint_clone_token",
                                "broker",
                                &run_id.to_string(),
                                &err,
                            );
                            continue;
                        }
                    }
                } else {
                    None
                };

                let payload = DispatchJobPayload {
                    run_id,
                    repo_full_name: stored.record.repo_full_name.clone(),
                    clone_url: stored.clone_url.clone(),
                    checkout_ref: stored.record.ref_name.clone(),
                    commit_sha: stored.record.commit_sha.clone(),
                    base_sha: stored.record.base_sha.clone(),
                    check_name: stored.record.check_name.clone(),
                    tier: stored.record.tier,
                    shell: stored.record.shell,
                    steps: stored.record.steps.clone(),
                    env: stored.record.env.clone(),
                    event_kind: Some(stored.record.event_kind),
                    pr_number: stored.record.pr_number,
                    timeout_minutes: stored.record.timeout_minutes,
                    artifacts: stored.record.artifacts_cfg.clone(),
                    clone_token,
                    artifact_upload_url: Some(format!(
                        "{}/worker/runs/{run_id}/artifacts/artifacts.zip",
                        self.config.public_url
                    )),
                    is_deploy: stored.record.is_deploy,
                    secret_env,
                };

                let active_summary = ActiveRunSummary {
                    run_id,
                    repo: stored.record.repo_full_name.clone(),
                    ref_name: stored.record.ref_name.clone(),
                    tier: stored.record.tier,
                    current_step: None,
                    step_index: 0,
                    total_steps: stored.record.steps.len(),
                    started_at: now,
                };

                // Hold `workers` write lock across the atomic SQLite `Queued -> Running` CAS and
                // WS channel send so `cancel_stored_run` is strictly serialized with dispatch:
                // either cancel wins before CAS, or DispatchJob is guaranteed to precede CancelJob.
                let dispatched_snapshot = {
                    let mut workers = self.workers.write().await;
                    let worker_ready = workers
                        .get(&worker_id)
                        .is_some_and(|w| w.announced && w.snapshot.connected && w.tx.is_some());
                    if !worker_ready {
                        None
                    } else {
                        let marked_running = match self.store.try_mark_run_running(
                            run_id,
                            &worker_id,
                            now,
                            stored.record.routing.as_ref(),
                        ) {
                            Ok(ok) => ok,
                            Err(err) => {
                                obs::report_error(
                                    "cas_mark_run_running",
                                    "broker",
                                    &run_id.to_string(),
                                    &err,
                                );
                                continue;
                            }
                        };
                        if !marked_running {
                            obs::log_event(
                                "run_dispatch_cas_skipped",
                                "broker",
                                &format!("run {run_id} is no longer queued; skipping dispatch"),
                            );
                            continue;
                        }

                        if let Some(worker) = workers.get_mut(&worker_id)
                            && let Some(tx) = &worker.tx
                            && tx
                                .send(BrokerToWorker::DispatchJob(Box::new(payload)))
                                .is_ok()
                        {
                            worker.pending_accept.insert(run_id, active_summary.clone());
                            worker.snapshot.active_runs.push(active_summary.clone());
                            Some(worker.snapshot.clone())
                        } else {
                            if let Err(err) = self.store.try_requeue_running_run(run_id, &worker_id)
                            {
                                obs::report_error(
                                    "revert_failed_dispatch",
                                    "broker",
                                    &run_id.to_string(),
                                    &err,
                                );
                            }
                            None
                        }
                    }
                };

                if let Some(updated_worker) = dispatched_snapshot {
                    stored.record.status = RunStatus::Running;
                    stored.record.assigned_worker = Some(worker_id.clone());
                    stored.record.started_at = Some(now);
                    self.sync_github_check_run(&mut stored, &[]).await;
                    self.emit_event(SseEvent::RunUpdated(Box::new(stored.record.clone())));
                    self.emit_event(SseEvent::WorkerUpdated(Box::new(updated_worker.clone())));
                    obs::log_event(
                        "run_dispatched",
                        "broker",
                        &format!("run {run_id} dispatched to {worker_id}"),
                    );

                    // Update local snapshot list for subsequent runs in this scheduling pass.
                    if let Some(local) = snapshots
                        .iter_mut()
                        .find(|w| w.capabilities.id == worker_id)
                    {
                        *local = updated_worker;
                    }
                    running_groups.insert(stored.record.concurrency_group.clone());
                    if is_deploy {
                        deploy_workers.insert(worker_id.clone());
                    }
                    busy_workers.insert(worker_id);
                }
                continue;
            }

            if is_deploy {
                let when_idle: Vec<WorkerSnapshot> = snapshots
                    .iter()
                    .filter(|w| {
                        !recently_rejected(w) && !reserved_workers.contains(&w.capabilities.id)
                    })
                    .map(|w| WorkerSnapshot {
                        active_runs: Vec::new(),
                        ..w.clone()
                    })
                    .collect();
                let next = evaluate_routing(&reqs, &when_idle, &self.config.priority);
                reserved_workers.extend(next.selected_worker);
            }

            if routing_changed {
                self.emit_event(SseEvent::RunUpdated(Box::new(stored.record.clone())));
            }

            // Check GitHub Actions overflow timeout and surface failure/unconfigured states clearly.
            let mut dispatched_overflow = false;
            if !stored.record.is_deploy
                && stored.record.fallback.mode == FallbackMode::Github
                && (now - stored.record.created_at)
                    >= Duration::minutes(i64::from(stored.record.fallback.after_minutes))
            {
                let workflow = stored
                    .record
                    .fallback
                    .workflow
                    .clone()
                    .filter(|w| !w.trim().is_empty());
                if self.config.github.is_none() {
                    self.record_fallback_error(
                        &mut stored,
                        "GitHub App is not configured on broker",
                    );
                } else if stored.record.installation_id.is_none() {
                    self.record_fallback_error(
                        &mut stored,
                        "Run has no GitHub installation ID for workflow dispatch",
                    );
                } else if let Some(workflow) = workflow {
                    match self.check_overflow_quota(now).await {
                        OverflowQuotaCheck::Held {
                            reason,
                            trigger_refresh,
                        } => {
                            self.record_fallback_error(&mut stored, &reason);
                            if trigger_refresh {
                                self.trigger_rollover_quota_refresh();
                            }
                        }
                        OverflowQuotaCheck::Allowed => {
                            match self.dispatch_github_fallback(&mut stored, &workflow).await {
                                Ok(
                                    FallbackDispatchOutcome::Dispatched
                                    | FallbackDispatchOutcome::NotClaimed
                                    | FallbackDispatchOutcome::CancelledByPolicy(_),
                                ) => dispatched_overflow = true,
                                Err(err) => {
                                    obs::report_error(
                                        "github_overflow_dispatch",
                                        "broker",
                                        &run_id.to_string(),
                                        &err,
                                    );
                                    self.record_fallback_error(&mut stored, &err.to_string());
                                }
                            }
                        }
                    }
                } else {
                    self.record_fallback_error(
                        &mut stored,
                        "No fallback workflow configured in .ci.json",
                    );
                }
            }
            if !dispatched_overflow
                && (now - stored.record.created_at)
                    >= Duration::minutes(STALLED_QUEUE_ALERT_MINUTES)
            {
                let should_alert = {
                    let mut alerted = self.stalled_alerted.lock().await;
                    alerted.insert(run_id)
                };
                if should_alert {
                    let msg = format!(
                        "Run {} ({} @ {}) has been queued for over {} minutes.",
                        run_id,
                        stored.record.repo_full_name,
                        stored.record.ref_name,
                        STALLED_QUEUE_ALERT_MINUTES
                    );
                    self.send_notify_hub("CI Router stalled queue", &msg);
                }
            }
        }
    }

    fn record_fallback_error(&self, stored: &mut StoredRun, message: &str) {
        if stored.record.fallback_error.as_deref() == Some(message) {
            return;
        }
        stored.record.fallback_error = Some(message.to_owned());
        if let Err(err) = self
            .store
            .update_run_fallback_error(stored.record.id, Some(message))
        {
            obs::report_error(
                "update_run_fallback_error",
                "broker",
                &stored.record.id.to_string(),
                &err,
            );
        }
        self.emit_event(SseEvent::RunUpdated(Box::new(stored.record.clone())));
    }

    async fn dispatch_github_fallback(
        &self,
        stored: &mut StoredRun,
        workflow: &str,
    ) -> Result<FallbackDispatchOutcome, BrokerError> {
        if stored.record.is_deploy {
            return Err(BrokerError::BadRequest(
                "deploy runs never overflow to GitHub Actions".to_owned(),
            ));
        }
        let inst_id = match (stored.record.installation_id, &self.config.github) {
            (Some(id), _) => id,
            (None, Some(_)) => {
                return Err(BrokerError::BadRequest(
                    "run has no GitHub installation id for workflow_dispatch".to_owned(),
                ));
            }
            (None, None) => 0,
        };
        if self.config.github.is_some() {
            if !self.is_installation_allowed(Some(inst_id)) {
                let reason = "installation is not allowlisted";
                self.cancel_queued_policy(stored, reason).await;
                return Ok(FallbackDispatchOutcome::CancelledByPolicy(
                    reason.to_owned(),
                ));
            }
            if !self
                .github
                .fetch_repo_private(inst_id, &stored.record.repo_full_name)
                .await?
            {
                let _ = self
                    .store
                    .delete_repo_schedule(&stored.record.repo_full_name);
                let reason = "repository is public; private-only policy";
                self.cancel_queued_policy(stored, reason).await;
                return Ok(FallbackDispatchOutcome::CancelledByPolicy(
                    reason.to_owned(),
                ));
            }
        }

        let run_id = stored.record.id;
        let now = Utc::now();
        let claim = format!("Dispatching GitHub Actions workflow '{workflow}'");
        if !self
            .store
            .try_claim_queued_for_fallback(run_id, &claim, now)?
        {
            return Ok(FallbackDispatchOutcome::NotClaimed);
        }
        if let Err(err) = self
            .github
            .trigger_workflow_dispatch(
                inst_id,
                &stored.record.repo_full_name,
                workflow,
                &stored.record.ref_name,
            )
            .await
        {
            self.store
                .release_fallback_claim(run_id, stored.record.summary.as_deref())?;
            return Err(err.into());
        }

        stored.record.status = RunStatus::Completed;
        stored.record.conclusion = Some(RunConclusion::DispatchedGithub);
        stored.record.finished_at = Some(now);
        stored.record.fallback_error = None;
        stored.record.summary = Some(format!(
            "Overflowed to GitHub Actions workflow '{workflow}'"
        ));
        self.store.update_run(stored)?;
        let steps = self.store.list_steps(stored.record.id)?;
        self.sync_github_check_run(stored, &steps).await;
        self.emit_event(SseEvent::RunUpdated(Box::new(stored.record.clone())));
        obs::log_event(
            "run_fallback_github",
            "broker",
            &format!(
                "run {} dispatched to workflow {}",
                stored.record.id, workflow
            ),
        );
        Ok(FallbackDispatchOutcome::Dispatched)
    }

    pub async fn handle_worker_connect(
        &self,
        worker_id: String,
        tx: mpsc::UnboundedSender<BrokerToWorker>,
    ) -> Uuid {
        let conn_id = Uuid::new_v4();
        let now = Utc::now();
        let persisted_control = match self.store.get_worker_control(&worker_id) {
            Ok(ctrl) => ctrl,
            Err(err) => {
                obs::report_error("load_worker_control", "broker", &worker_id, &err);
                None
            }
        };

        {
            let mut workers = self.workers.write().await;
            let entry = workers
                .entry(worker_id.clone())
                .or_insert_with(|| ConnectedWorker {
                    snapshot: WorkerSnapshot {
                        capabilities: WorkerCapabilities {
                            id: worker_id.clone(),
                            display_name: worker_id.clone(),
                            os: WorkerOs::Linux,
                            arch: WorkerArch::X86_64,
                            allowed_tiers: Vec::new(),
                            max_slots: 0,
                            max_heavy_slots: 0,
                            tools: Vec::new(),
                            version: String::new(),
                        },
                        guard_state: WorkerGuardState::Offline,
                        vitals: WorkerVitals::default(),
                        cpu_history: Vec::new(),
                        active_runs: Vec::new(),
                        connected: true,
                        connected_at: Some(now),
                        last_heartbeat_at: Some(now),
                    },
                    tx: None,
                    connection_id: conn_id,
                    announced: false,
                    pending_accept: HashMap::new(),
                    replaced_active_ids: Vec::new(),
                });
            // Preserve previously tracked active runs for Hello orphan reconciliation while
            // marking this replacement socket unannounced until its Hello arrives.
            for active in &entry.snapshot.active_runs {
                if !entry.replaced_active_ids.contains(&active.run_id) {
                    entry.replaced_active_ids.push(active.run_id);
                }
            }
            let was_announced = entry.announced;
            entry.tx = Some(tx.clone());
            entry.connection_id = conn_id;
            entry.announced = false;
            entry.pending_accept.clear();
            entry.snapshot.active_runs.clear();
            entry.snapshot.connected = false;
            entry.snapshot.guard_state = WorkerGuardState::Offline;
            entry.snapshot.connected_at = Some(now);
            entry.snapshot.last_heartbeat_at = Some(now);
            if was_announced {
                self.bump_snapshot_version();
            }
        }

        let stream_vitals = self.ui_watchers.load(Ordering::Acquire) > 0;
        let _ = tx.send(BrokerToWorker::Welcome {
            protocol_version: PROTOCOL_VERSION,
            stream_vitals,
        });

        if let Some(ctrl) = persisted_control
            && ctrl.mode != WorkerControlMode::Resume
        {
            let _ = tx.send(BrokerToWorker::SetControl {
                mode: ctrl.mode,
                reason: ctrl.reason,
            });
        }

        obs::log_event("worker_connected", "broker", &worker_id);
        conn_id
    }

    pub async fn handle_worker_log_batch(
        &self,
        worker_id: &str,
        conn_id: Uuid,
        batch: Vec<LogChunkInput>,
    ) {
        if batch.is_empty() {
            return;
        }
        let now = Utc::now();
        let is_current = {
            let mut workers = self.workers.write().await;
            match workers.get_mut(worker_id) {
                Some(entry) if entry.connection_id == conn_id && entry.tx.is_some() => {
                    entry.snapshot.last_heartbeat_at = Some(now);
                    true
                }
                _ => false,
            }
        };
        if !is_current {
            return;
        }

        // Validate worker ownership once per distinct run_id in this batch using a narrow cached query.
        let mut owned_cache: HashMap<Uuid, bool> = HashMap::new();
        let mut accepted = Vec::with_capacity(batch.len());
        for item in batch {
            let owned = *owned_cache.entry(item.run_id).or_insert_with(|| {
                match self.store.worker_owns_running_run(worker_id, item.run_id) {
                    Ok(true) => true,
                    Ok(false) => {
                        obs::log_event(
                            "worker_ownership_rejected",
                            "broker",
                            &format!(
                                "ignored log_chunk from worker {worker_id} for unowned/non-running run {}",
                                item.run_id
                            ),
                        );
                        false
                    }
                    Err(err) => {
                        obs::report_error(
                            "verify_worker_ownership",
                            "broker",
                            &item.run_id.to_string(),
                            &err,
                        );
                        false
                    }
                }
            });
            if owned {
                accepted.push(LogLineRecord {
                    run_id: item.run_id,
                    step_index: item.step_index,
                    stream: item.stream,
                    seq: item.seq,
                    text: item.text,
                    created_at: now,
                });
            }
        }
        let accepted = self.apply_log_cap(accepted).await;
        if accepted.is_empty() {
            return;
        }

        if let Err(err) = self.store.append_log_batch(&accepted) {
            obs::report_error("append_log_batch", "broker", worker_id, &err);
        }

        if self.events_tx.receiver_count() == 0 {
            return;
        }

        if accepted.len() == 1 {
            if let Some(record) = accepted.into_iter().next() {
                self.emit_event(SseEvent::LogChunk(record));
            }
            return;
        }

        // Group contiguous/same-run lines into compact LogBatch SSE frames so high-throughput
        // bursts never overflow the SSE broadcast ring buffer.
        let mut per_run: Vec<(Uuid, Vec<LogLineRecord>)> = Vec::new();
        for record in accepted {
            if let Some((last_id, lines)) = per_run.last_mut()
                && *last_id == record.run_id
            {
                lines.push(record);
            } else {
                let run_id = record.run_id;
                per_run.push((run_id, vec![record]));
            }
        }
        for (run_id, mut lines) in per_run {
            if lines.len() == 1 {
                if let Some(record) = lines.pop() {
                    self.emit_event(SseEvent::LogChunk(record));
                }
            } else {
                self.emit_event(SseEvent::LogBatch { run_id, lines });
            }
        }
    }

    /// Drops lines beyond the per-run log limit, replacing the first one with a notice.
    async fn apply_log_cap(&self, lines: Vec<LogLineRecord>) -> Vec<LogLineRecord> {
        let mut usage = self.log_usage.lock().await;
        if usage.len() > LOG_USAGE_CACHE_RUNS {
            usage.clear();
        }
        let mut kept = Vec::with_capacity(lines.len());
        for mut line in lines {
            let run_usage = match usage.entry(line.run_id) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => match self.store.log_usage(line.run_id) {
                    Ok((bytes, truncated)) => entry.insert(RunLogUsage { bytes, truncated }),
                    Err(err) => {
                        obs::report_error("log_usage", "broker", &line.run_id.to_string(), &err);
                        continue;
                    }
                },
            };
            if run_usage.truncated {
                continue;
            }
            let cost = (line.text.len() as u64).max(MIN_LOG_LINE_COST);
            run_usage.bytes = run_usage.bytes.saturating_add(cost);
            if run_usage.bytes > MAX_RUN_LOG_BYTES {
                run_usage.truncated = true;
                line.stream = LogStream::System;
                line.text = LOG_TRUNCATION_NOTICE.to_owned();
            }
            kept.push(line);
        }
        kept
    }

    /// Replaces a worker-reported state with the operator's persisted pause or drain, if any.
    fn apply_worker_control(
        &self,
        worker_id: &str,
        reported: WorkerGuardState,
    ) -> WorkerGuardState {
        match self.store.get_worker_control(worker_id) {
            Ok(ctrl) => ctrl
                .and_then(|c| manual_guard_state(c.mode, c.reason))
                .unwrap_or(reported),
            Err(err) => {
                obs::report_error("load_worker_control", "broker", worker_id, &err);
                WorkerGuardState::Guarded {
                    code: "control_unknown".to_owned(),
                    reason: "operator pause state could not be read".to_owned(),
                }
            }
        }
    }

    /// Drops the heavy tier unless this worker is one of the configured heavy workers. An empty
    /// heavy list means no restriction.
    fn clamp_allowed_tiers(&self, capabilities: &mut WorkerCapabilities) {
        let heavy = &self.config.priority.heavy;
        if !heavy.is_empty() && !heavy.contains(&capabilities.id) {
            capabilities.allowed_tiers.retain(|t| *t != JobTier::Heavy);
            capabilities.max_heavy_slots = 0;
        }
    }

    pub async fn handle_worker_message(&self, worker_id: &str, conn_id: Uuid, msg: WorkerToBroker) {
        let now = Utc::now();
        let is_current = {
            let mut workers = self.workers.write().await;
            match workers.get_mut(worker_id) {
                Some(entry) if entry.connection_id == conn_id && entry.tx.is_some() => {
                    entry.snapshot.last_heartbeat_at = Some(now);
                    true
                }
                _ => false,
            }
        };
        if !is_current {
            return;
        }

        match msg {
            WorkerToBroker::Hello {
                mut capabilities,
                guard_state,
                active_runs,
            } => {
                capabilities.id = worker_id.to_owned();
                self.clamp_allowed_tiers(&mut capabilities);
                let reported_active: HashSet<Uuid> = active_runs.iter().map(|r| r.run_id).collect();
                let (updated, prev_active_ids) = {
                    let mut workers = self.workers.write().await;
                    match workers.get_mut(worker_id) {
                        Some(w) if w.connection_id == conn_id && w.tx.is_some() => {
                            let mut prev_ids: Vec<Uuid> =
                                std::mem::take(&mut w.replaced_active_ids);
                            for active in &w.snapshot.active_runs {
                                if !prev_ids.contains(&active.run_id) {
                                    prev_ids.push(active.run_id);
                                }
                            }
                            w.announced = true;
                            w.snapshot.capabilities = capabilities;
                            w.snapshot.guard_state =
                                self.apply_worker_control(worker_id, guard_state);
                            w.snapshot.active_runs = active_runs;
                            w.snapshot.connected = true;
                            (Some(w.snapshot.clone()), prev_ids)
                        }
                        _ => (None, Vec::new()),
                    }
                };
                if let Some(snap) = updated {
                    self.reconcile_reported_deploys(worker_id, conn_id, &reported_active)
                        .await;
                    self.fail_orphaned_worker_runs(
                        worker_id,
                        &prev_active_ids,
                        &reported_active,
                        now,
                    )
                    .await;
                    self.emit_event(SseEvent::WorkerUpdated(Box::new(snap)));
                    self.schedule_pending().await;
                }
            }
            WorkerToBroker::StateUpdate {
                guard_state,
                mut active_runs,
            } => {
                let updated = {
                    let mut workers = self.workers.write().await;
                    let current = workers
                        .get_mut(worker_id)
                        .filter(|w| w.connection_id == conn_id);
                    current.map(|w| {
                        // Preserve runs dispatched but not yet acknowledged so an in-flight
                        // StateUpdate cannot make the scheduler over-commit worker slots.
                        for (pending_id, summary) in &w.pending_accept {
                            if !active_runs.iter().any(|r| r.run_id == *pending_id) {
                                active_runs.push(summary.clone());
                            }
                        }
                        w.snapshot.guard_state = self.apply_worker_control(worker_id, guard_state);
                        w.snapshot.active_runs = active_runs;
                        w.snapshot.clone()
                    })
                };
                if let Some(snap) = updated {
                    self.emit_event(SseEvent::WorkerUpdated(Box::new(snap)));
                }
                self.schedule_pending().await;
            }
            WorkerToBroker::VitalsReport { vitals } => {
                let updated = {
                    let mut workers = self.workers.write().await;
                    let current = workers
                        .get_mut(worker_id)
                        .filter(|w| w.connection_id == conn_id);
                    current.map(|w| {
                        if let Some(cpu_pct) = vitals.cpu_pct {
                            let sample_at = vitals.sampled_at.unwrap_or(now);
                            let keep_sample = w
                                .snapshot
                                .cpu_history
                                .last()
                                .is_none_or(|last| sample_at > last.at);
                            if keep_sample {
                                w.snapshot.cpu_history.push(CpuSample {
                                    at: sample_at,
                                    cpu_pct,
                                });
                                if w.snapshot.cpu_history.len() > WORKER_CPU_HISTORY_LIMIT {
                                    let drop_count =
                                        w.snapshot.cpu_history.len() - WORKER_CPU_HISTORY_LIMIT;
                                    w.snapshot.cpu_history.drain(0..drop_count);
                                }
                            }
                        }
                        w.snapshot.vitals = vitals;
                        w.snapshot.clone()
                    })
                };
                if let Some(snap) = updated {
                    self.emit_event(SseEvent::WorkerUpdated(Box::new(snap)));
                }
            }
            WorkerToBroker::JobAccepted { run_id } => {
                {
                    let mut workers = self.workers.write().await;
                    if let Some(w) = workers.get_mut(worker_id) {
                        w.pending_accept.remove(&run_id);
                    }
                }
                obs::log_event(
                    "job_accepted",
                    "broker",
                    &format!("worker {worker_id} accepted run {run_id}"),
                );
            }
            WorkerToBroker::JobRejected { run_id, reason } => {
                obs::log_event(
                    "job_rejected",
                    "broker",
                    &format!("worker {worker_id} rejected run {run_id}: {reason}"),
                );
                let summary =
                    format!("Re-queued after worker '{worker_id}' rejected job: {reason}");
                // Atomically requeue only if the run is still Running and assigned to this worker,
                // serialized under `workers.write()` so a late rejection can never resurrect a
                // concurrently cancelled run.
                let (requeued, updated_worker) = {
                    let mut workers = self.workers.write().await;
                    let ok = match self.store.try_requeue_running_run_with_summary(
                        run_id,
                        worker_id,
                        Some(&summary),
                    ) {
                        Ok(ok) => ok,
                        Err(err) => {
                            obs::report_error(
                                "requeue_rejected_run",
                                "broker",
                                &run_id.to_string(),
                                &err,
                            );
                            false
                        }
                    };
                    let snap = workers.get_mut(worker_id).map(|w| {
                        w.pending_accept.remove(&run_id);
                        w.snapshot.active_runs.retain(|r| r.run_id != run_id);
                        w.snapshot.clone()
                    });
                    (ok, snap)
                };
                if let Some(snap) = updated_worker {
                    self.emit_event(SseEvent::WorkerUpdated(Box::new(snap)));
                }

                if requeued {
                    {
                        let mut backoff = self.rejected_backoff.lock().await;
                        backoff.insert(
                            (run_id, worker_id.to_owned()),
                            now + Duration::seconds(REJECT_BACKOFF_SECONDS),
                        );
                    }
                    if let Ok(Some(mut stored)) = self.store.get_run(run_id) {
                        self.sync_github_check_run(&mut stored, &[]).await;
                        self.emit_event(SseEvent::RunUpdated(Box::new(stored.record)));
                    }
                }
                self.schedule_pending().await;
            }
            WorkerToBroker::StepStarted {
                run_id,
                step_index,
                command,
                started_at,
            } => {
                if self
                    .verify_worker_owns_running_run(worker_id, run_id, "step_started")
                    .is_none()
                {
                    return;
                }
                let step = StepRecord {
                    step_index,
                    command: command.clone(),
                    exit_code: None,
                    started_at: Some(started_at),
                    finished_at: None,
                    duration_ms: None,
                };
                if let Err(err) = self.store.upsert_step(run_id, &step) {
                    obs::report_error("upsert_step_started", "broker", &run_id.to_string(), &err);
                }
                let updated_worker = {
                    let mut workers = self.workers.write().await;
                    workers.get_mut(worker_id).and_then(|w| {
                        let active = w
                            .snapshot
                            .active_runs
                            .iter_mut()
                            .find(|r| r.run_id == run_id)?;
                        active.current_step = Some(command);
                        active.step_index = step_index;
                        Some(w.snapshot.clone())
                    })
                };
                if let Some(snap) = updated_worker {
                    self.emit_event(SseEvent::WorkerUpdated(Box::new(snap)));
                }
            }
            WorkerToBroker::LogChunk {
                run_id,
                step_index,
                stream,
                seq,
                text,
            } => {
                let line = LogChunkInput {
                    run_id,
                    step_index,
                    stream,
                    seq,
                    text,
                };
                self.handle_worker_log_batch(worker_id, conn_id, vec![line])
                    .await;
            }
            WorkerToBroker::StepFinished {
                run_id,
                step_index,
                exit_code,
                duration_ms,
            } => {
                if self
                    .verify_worker_owns_running_run(worker_id, run_id, "step_finished")
                    .is_none()
                {
                    return;
                }
                let step = StepRecord {
                    step_index,
                    command: String::new(),
                    exit_code: Some(exit_code),
                    started_at: None,
                    finished_at: Some(now),
                    duration_ms: Some(duration_ms),
                };
                if let Err(err) = self.store.upsert_step(run_id, &step) {
                    obs::report_error("upsert_step_finished", "broker", &run_id.to_string(), &err);
                }
                let updated_worker = {
                    let workers = self.workers.read().await;
                    workers.get(worker_id).map(|w| w.snapshot.clone())
                };
                if let Some(snap) = updated_worker {
                    self.emit_event(SseEvent::WorkerUpdated(Box::new(snap)));
                }
            }
            WorkerToBroker::JobFinished {
                run_id,
                conclusion,
                summary,
                duration_ms,
                artifacts: _,
            } => {
                let Some(mut stored) =
                    self.verify_worker_owns_running_run(worker_id, run_id, "job_finished")
                else {
                    return;
                };

                // Atomically transition Running -> Completed only if still owned & uncancelled,
                // serialized against `cancel_stored_run` via the workers write lock.
                let (completed_cas, updated_worker) = {
                    let mut workers = self.workers.write().await;
                    let cas = match self
                        .store
                        .try_complete_running_run(run_id, worker_id, conclusion, &summary, now)
                    {
                        Ok(ok) => ok,
                        Err(err) => {
                            obs::report_error("finish_run", "broker", &run_id.to_string(), &err);
                            false
                        }
                    };
                    let snap = workers.get_mut(worker_id).map(|w| {
                        w.pending_accept.remove(&run_id);
                        w.snapshot.active_runs.retain(|r| r.run_id != run_id);
                        w.snapshot.clone()
                    });
                    (cas, snap)
                };
                if let Some(snap) = updated_worker {
                    self.emit_event(SseEvent::WorkerUpdated(Box::new(snap)));
                }
                if !completed_cas {
                    obs::log_event(
                        "job_finished_cas_skipped",
                        "broker",
                        &format!(
                            "ignored late job_finished from {worker_id} for already-completed/cancelled run {run_id}"
                        ),
                    );
                    self.schedule_pending().await;
                    return;
                }

                stored.record.status = RunStatus::Completed;
                stored.record.conclusion = Some(conclusion);
                stored.record.summary = Some(summary);
                stored.record.finished_at = Some(now);

                // Record tested tree only on successful, verified same-repo non-draft PR runs.
                if conclusion == RunConclusion::Success
                    && stored.record.event_kind == TriggerKind::PullRequest
                    && stored.trusted_for_tested_tree
                    && !stored.is_draft
                    && !steps_use_event_dependent_metadata(&stored.record.steps)
                    && let Some(tree_sha) = stored.record.tree_sha.as_deref()
                    && let Err(err) = self.store.record_tested_tree(
                        &stored.record.repo_full_name,
                        tree_sha,
                        &stored.plan_hash,
                        run_id,
                        now,
                    )
                {
                    obs::report_error("record_tested_tree", "broker", &run_id.to_string(), &err);
                }

                let steps = self.store.list_steps(run_id).unwrap_or_default();
                self.sync_github_check_run(&mut stored, &steps).await;
                self.maybe_notify_run_outcome(&stored, &steps);
                self.emit_event(SseEvent::RunUpdated(Box::new(stored.record.clone())));
                self.emit_quota_updated().await;
                obs::log_event(
                    "job_finished",
                    "broker",
                    &format!(
                        "run {run_id} on {worker_id} finished {:?} in {duration_ms}ms",
                        conclusion
                    ),
                );

                self.enqueue_pending_deploy(&stored).await;
                self.schedule_pending().await;
            }
            WorkerToBroker::Pong { .. } => {}
        }
    }

    fn verify_worker_owns_running_run(
        &self,
        worker_id: &str,
        run_id: Uuid,
        event: &str,
    ) -> Option<StoredRun> {
        match self.store.get_run(run_id) {
            Ok(Some(stored))
                if stored.record.status == RunStatus::Running
                    && stored.record.assigned_worker.as_deref() == Some(worker_id) =>
            {
                Some(stored)
            }
            Ok(Some(stored)) => {
                obs::log_event(
                    "worker_ownership_rejected",
                    "broker",
                    &format!(
                        "ignored {event} from worker '{worker_id}' for run {run_id} (status={:?}, assigned={:?})",
                        stored.record.status, stored.record.assigned_worker
                    ),
                );
                None
            }
            Ok(None) => {
                obs::log_event(
                    "worker_ownership_rejected",
                    "broker",
                    &format!("ignored {event} from worker '{worker_id}' for unknown run {run_id}"),
                );
                None
            }
            Err(err) => {
                obs::report_error(
                    "verify_worker_ownership",
                    "broker",
                    &run_id.to_string(),
                    &err,
                );
                None
            }
        }
    }

    async fn fail_orphaned_worker_runs(
        &self,
        worker_id: &str,
        prev_active_ids: &[Uuid],
        reported_active: &HashSet<Uuid>,
        now: DateTime<Utc>,
    ) {
        let mut orphaned: Vec<StoredRun> = Vec::new();
        let mut seen_ids: HashSet<Uuid> = HashSet::new();

        match self.store.find_running_runs_for_worker(worker_id) {
            Ok(runs) => {
                for stored in runs {
                    if !reported_active.contains(&stored.record.id)
                        && seen_ids.insert(stored.record.id)
                    {
                        orphaned.push(stored);
                    }
                }
            }
            Err(err) => {
                obs::report_error("find_orphaned_runs", "broker", worker_id, &err);
            }
        }

        for run_id in prev_active_ids {
            if reported_active.contains(run_id) || !seen_ids.insert(*run_id) {
                continue;
            }
            if let Ok(Some(stored)) = self.store.get_run(*run_id)
                && stored.record.status == RunStatus::Running
                && stored.record.assigned_worker.as_deref() == Some(worker_id)
            {
                orphaned.push(stored);
            }
        }

        let failed = self
            .fail_running_runs(
                worker_id,
                orphaned,
                "worker reconnected without active run",
                now,
            )
            .await;
        for run_id in failed {
            obs::log_event(
                "worker_reconnect_orphaned_run",
                "broker",
                &format!("failed orphaned run {run_id} after worker '{worker_id}' reconnected"),
            );
        }
    }

    /// Fails each run that is still running on `worker_id`, returning the IDs that changed.
    async fn fail_running_runs(
        &self,
        worker_id: &str,
        runs: Vec<StoredRun>,
        summary: &str,
        now: DateTime<Utc>,
    ) -> Vec<Uuid> {
        let mut failed: Vec<StoredRun> = Vec::with_capacity(runs.len());
        for mut stored in runs {
            let run_id = stored.record.id;
            match self.store.try_complete_running_run(
                run_id,
                worker_id,
                RunConclusion::Failure,
                summary,
                now,
            ) {
                Ok(true) => {
                    stored.record.status = RunStatus::Completed;
                    stored.record.conclusion = Some(RunConclusion::Failure);
                    stored.record.finished_at = Some(now);
                    stored.record.summary = Some(summary.to_owned());
                    failed.push(stored);
                }
                Ok(false) => {}
                Err(err) => {
                    obs::report_error("fail_running_run", "broker", &run_id.to_string(), &err);
                }
            }
        }
        if failed.is_empty() {
            return Vec::new();
        }
        let ids = failed.iter().map(|stored| stored.record.id).collect();
        for mut stored in failed {
            let steps = self.store.list_steps(stored.record.id).unwrap_or_default();
            self.sync_github_check_run(&mut stored, &steps).await;
            self.maybe_notify_run_outcome(&stored, &steps);
            self.emit_event(SseEvent::RunUpdated(Box::new(stored.record)));
        }
        self.emit_quota_updated().await;
        ids
    }

    fn alert_interrupted_runs(&self, worker_id: &str, run_ids: &[Uuid]) {
        if run_ids.is_empty() {
            return;
        }
        let ids: Vec<String> = run_ids.iter().map(Uuid::to_string).collect();
        let message = format!(
            "Worker '{worker_id}' disconnected mid-job; interrupted runs: {}",
            ids.join(", ")
        );
        self.send_notify_hub("CI Router worker disconnected mid-job", &message);
    }

    /// Ends the reconnect grace period of deploys the worker still runs, and tells it to stop
    /// deploys that were failed or cancelled while it was away.
    async fn reconcile_reported_deploys(
        &self,
        worker_id: &str,
        conn_id: Uuid,
        reported: &HashSet<Uuid>,
    ) {
        {
            let mut grace = self.disconnected_deploys.lock().await;
            grace.retain(|run_id, _| !reported.contains(run_id));
        }
        for run_id in reported {
            let ended = match self.store.get_run(*run_id) {
                Ok(run) => run
                    .is_some_and(|r| r.record.is_deploy && r.record.status == RunStatus::Completed),
                Err(err) => {
                    obs::report_error("load_reported_run", "broker", &run_id.to_string(), &err);
                    false
                }
            };
            if !ended {
                continue;
            }
            let workers = self.workers.read().await;
            if let Some(tx) = workers
                .get(worker_id)
                .filter(|w| w.connection_id == conn_id)
                .and_then(|w| w.tx.as_ref())
            {
                let _ = tx.send(BrokerToWorker::CancelJob {
                    run_id: *run_id,
                    reason: "deploy already ended while the worker was disconnected".to_owned(),
                });
            }
        }
    }

    pub async fn handle_worker_disconnect(&self, worker_id: &str, conn_id: Uuid) {
        let updated_snapshot = {
            let mut workers = self.workers.write().await;
            let Some(entry) = workers.get_mut(worker_id) else {
                return;
            };
            if entry.connection_id != conn_id {
                return;
            }
            // Rotate connection_id and clear tx so late frames on the expired session are rejected,
            // while keeping `announced` so previously-seen workers stay visible as Offline in the UI.
            entry.connection_id = Uuid::new_v4();
            entry.tx = None;
            entry.pending_accept.clear();
            entry.snapshot.connected = false;
            entry.snapshot.guard_state = WorkerGuardState::Offline;
            entry.snapshot.active_runs.clear();
            entry.announced.then(|| entry.snapshot.clone())
        };

        obs::log_event("worker_disconnected", "broker", worker_id);
        if let Some(snap) = updated_snapshot {
            self.emit_event(SseEvent::WorkerUpdated(Box::new(snap)));
        }

        let running = match self.store.find_running_runs_for_worker(worker_id) {
            Ok(runs) => runs,
            Err(err) => {
                obs::report_error("find_interrupted_runs", "broker", worker_id, &err);
                return;
            }
        };
        if running.is_empty() {
            return;
        }

        let now = Utc::now();
        // The worker may still be running a deploy. Failing it now would let the next deploy of
        // the same repository start alongside it, so give the worker time to reconnect.
        let (deploys, interrupted): (Vec<_>, Vec<_>) =
            running.into_iter().partition(|r| r.record.is_deploy);
        if !deploys.is_empty() {
            let mut grace = self.disconnected_deploys.lock().await;
            for deploy in &deploys {
                grace.entry(deploy.record.id).or_insert(now);
            }
        }
        let summary = format!("Worker '{worker_id}' disconnected while run was in progress");
        let failed = self
            .fail_running_runs(worker_id, interrupted, &summary, now)
            .await;
        self.alert_interrupted_runs(worker_id, &failed);
        self.schedule_pending().await;
    }

    pub async fn set_worker_control(
        &self,
        worker_id: &str,
        mode: WorkerControlMode,
        reason: Option<String>,
    ) -> Result<Option<WorkerSnapshot>, BrokerError> {
        let now = Utc::now();
        let clean_reason = reason
            .map(|r| r.trim().to_owned())
            .filter(|r| !r.is_empty());

        self.store.upsert_worker_control(&WorkerControlRecord {
            worker_id: worker_id.to_owned(),
            mode,
            reason: clean_reason.clone(),
            updated_at: now,
        })?;

        let updated_snapshot = {
            let mut workers = self.workers.write().await;
            if let Some(entry) = workers.get_mut(worker_id) {
                if let Some(tx) = &entry.tx {
                    let _ = tx.send(BrokerToWorker::SetControl {
                        mode,
                        reason: clean_reason.clone(),
                    });
                }
                if entry.snapshot.connected {
                    if let Some(manual) = manual_guard_state(mode, clean_reason) {
                        entry.snapshot.guard_state = manual;
                    } else if matches!(
                        entry.snapshot.guard_state,
                        WorkerGuardState::PausedManual { .. } | WorkerGuardState::Draining { .. }
                    ) {
                        entry.snapshot.guard_state = WorkerGuardState::Ready;
                    }
                }
                entry.announced.then(|| entry.snapshot.clone())
            } else {
                None
            }
        };

        if let Some(snap) = &updated_snapshot {
            self.emit_event(SseEvent::WorkerUpdated(Box::new(snap.clone())));
        }

        obs::log_event(
            "worker_control_updated",
            "broker",
            &format!("worker {worker_id} set to {:?}", mode),
        );

        if mode == WorkerControlMode::Resume {
            self.schedule_pending().await;
        }

        Ok(updated_snapshot)
    }

    pub async fn force_cancel_worker(
        &self,
        worker_id: &str,
        reason: &str,
    ) -> Result<Vec<Uuid>, BrokerError> {
        let running = self.store.find_running_runs_for_worker(worker_id)?;
        let mut cancelled = Vec::with_capacity(running.len());
        for stored in running {
            let id = stored.record.id;
            self.cancel_stored_run(stored, CancelScope::QueuedOrRunning, reason)
                .await?;
            cancelled.push(id);
        }
        self.schedule_pending().await;
        Ok(cancelled)
    }

    pub async fn cancel_run(&self, run_id: Uuid, reason: &str) -> Result<RunRecord, BrokerError> {
        let stored = self
            .store
            .get_run(run_id)?
            .ok_or_else(|| BrokerError::NotFound(format!("run {run_id}")))?;
        let record = self
            .cancel_stored_run(stored, CancelScope::QueuedOrRunning, reason)
            .await?;
        self.schedule_pending().await;
        Ok(record)
    }

    async fn cancel_stored_run(
        &self,
        mut stored: StoredRun,
        scope: CancelScope,
        reason: &str,
    ) -> Result<RunRecord, BrokerError> {
        let now = Utc::now();
        // Hold `workers` write lock across the atomic SQLite cancel CAS and `CancelJob` send so
        // dispatch cannot enqueue `DispatchJob` after `CancelJob`, nor can `JobFinished` overwrite
        // a cancelled run.
        let (cancelled_prev, updated_worker) = {
            let mut workers = self.workers.write().await;
            let Some((prev_status, prev_worker)) =
                self.store
                    .try_cancel_run(stored.record.id, scope, reason, now)?
            else {
                let latest = self
                    .store
                    .get_run(stored.record.id)?
                    .map_or(stored.record, |s| s.record);
                return Ok(latest);
            };
            let snap = if prev_status == RunStatus::Running
                && let Some(worker_id) = prev_worker.as_deref()
                && let Some(entry) = workers.get_mut(worker_id)
            {
                if let Some(tx) = &entry.tx {
                    let _ = tx.send(BrokerToWorker::CancelJob {
                        run_id: stored.record.id,
                        reason: reason.to_owned(),
                    });
                }
                entry.pending_accept.remove(&stored.record.id);
                entry
                    .snapshot
                    .active_runs
                    .retain(|r| r.run_id != stored.record.id);
                entry.announced.then(|| entry.snapshot.clone())
            } else {
                None
            };
            ((prev_status, prev_worker), snap)
        };

        if let Some(snap) = updated_worker {
            self.emit_event(SseEvent::WorkerUpdated(Box::new(snap)));
        }

        stored.record.status = RunStatus::Completed;
        stored.record.conclusion = Some(RunConclusion::Cancelled);
        stored.record.finished_at = Some(now);
        stored.record.summary = Some(reason.to_owned());
        if cancelled_prev.0 == RunStatus::Running {
            stored.record.assigned_worker = cancelled_prev.1;
        }
        let steps = self.store.list_steps(stored.record.id)?;
        self.sync_github_check_run(&mut stored, &steps).await;
        self.emit_event(SseEvent::RunUpdated(Box::new(stored.record.clone())));
        if cancelled_prev.0 == RunStatus::Running {
            self.emit_quota_updated().await;
        }
        obs::log_event(
            "run_cancelled",
            "broker",
            &format!("run {}: {reason}", stored.record.id),
        );
        Ok(stored.record)
    }

    pub async fn rerun(&self, run_id: Uuid) -> Result<RunRecord, BrokerError> {
        self.rerun_with_target(run_id, None).await
    }

    pub async fn rerun_with_target(
        &self,
        run_id: Uuid,
        target_override: Option<Option<String>>,
    ) -> Result<RunRecord, BrokerError> {
        let orig = self
            .store
            .get_run(run_id)?
            .ok_or_else(|| BrokerError::NotFound(format!("run {run_id}")))?;
        let r = orig.record;
        if self.config.github.is_some()
            && let Some(inst_id) = r.installation_id
        {
            if !self.is_installation_allowed(Some(inst_id)) {
                return Err(BrokerError::BadRequest(
                    "installation is not allowlisted".to_owned(),
                ));
            }
            if !self
                .github
                .fetch_repo_private(inst_id, &r.repo_full_name)
                .await?
            {
                let _ = self.store.delete_repo_schedule(&r.repo_full_name);
                return Err(BrokerError::BadRequest(
                    "cannot rerun a public repository".to_owned(),
                ));
            }
        }
        let resolved_target = match target_override {
            Some(explicit) => explicit,
            None => r.target_override,
        };
        let origin_created_at = Some(orig.origin_created_at.unwrap_or(r.created_at));
        let mut pending_deploy = orig.pending_deploy.filter(|_| !r.is_deploy);
        if let Some(deploy) = &pending_deploy
            && !self
                .default_branch_permits_deploy(
                    r.installation_id,
                    &r.repo_full_name,
                    normalize_default_branch(orig.default_branch.as_deref()),
                    &r.ref_name,
                    deploy,
                )
                .await
        {
            pending_deploy = None;
        }
        self.enqueue_run_inner(
            EnqueueRequest {
                repo_full_name: r.repo_full_name,
                installation_id: r.installation_id,
                event_kind: r.event_kind,
                ref_name: r.ref_name,
                pr_number: r.pr_number,
                is_draft: orig.is_draft,
                trusted_for_tested_tree: orig.trusted_for_tested_tree && !orig.is_draft,
                default_branch: orig.default_branch,
                commit_sha: r.commit_sha,
                tree_sha: r.tree_sha,
                base_sha: r.base_sha,
                clone_url: orig.clone_url,
                plan: ResolvedPlan {
                    check_name: r.check_name,
                    tier: r.tier,
                    os: r.os_requirement,
                    shell: r.shell,
                    tools: r.tools,
                    steps: r.steps,
                    env: r.env,
                    timeout_minutes: r.timeout_minutes,
                    concurrency: Some(orig.concurrency),
                    fallback: r.fallback,
                    artifacts: r.artifacts_cfg,
                    tested_tree_skip: false, // explicit re-run always executes fresh
                    config_hash: r.config_hash,
                    plan_hash: orig.plan_hash,
                    is_deploy: r.is_deploy,
                    deploy_secrets: orig.deploy_secrets,
                    pending_deploy,
                },
                target_override: resolved_target,
            },
            origin_created_at,
        )
        .await
    }

    pub async fn manual_fallback(&self, run_id: Uuid) -> Result<RunRecord, BrokerError> {
        if self.config.github.is_none() {
            return Err(BrokerError::BadRequest(
                "GitHub App integration is not configured for fallback".to_owned(),
            ));
        }
        let mut stored = self
            .store
            .get_run(run_id)?
            .ok_or_else(|| BrokerError::NotFound(format!("run {run_id}")))?;
        if stored.record.status != RunStatus::Queued {
            return Err(BrokerError::BadRequest(
                "only queued runs can be dispatched to GitHub Actions fallback".to_owned(),
            ));
        }
        if stored.record.fallback.mode != FallbackMode::Github {
            return Err(BrokerError::BadRequest(
                "run fallback.mode is not configured as github".to_owned(),
            ));
        }
        let workflow = stored
            .record
            .fallback
            .workflow
            .clone()
            .filter(|w| !w.trim().is_empty())
            .ok_or_else(|| {
                BrokerError::BadRequest(
                    "run has no fallback.workflow configured in .ci.json".to_owned(),
                )
            })?;
        match self.dispatch_github_fallback(&mut stored, &workflow).await {
            Ok(FallbackDispatchOutcome::Dispatched) => Ok(stored.record),
            Ok(FallbackDispatchOutcome::NotClaimed) => {
                Err(BrokerError::Conflict("run is no longer queued".to_owned()))
            }
            Ok(FallbackDispatchOutcome::CancelledByPolicy(reason)) => {
                Err(BrokerError::BadRequest(reason))
            }
            Err(err) => {
                self.record_fallback_error(&mut stored, &err.to_string());
                Err(err)
            }
        }
    }

    async fn sync_github_check_run(&self, stored: &mut StoredRun, steps: &[StepRecord]) {
        let Some(inst_id) = stored.record.installation_id else {
            return;
        };
        let failure_logs = if stored.record.status == RunStatus::Completed
            && matches!(
                stored.record.conclusion,
                Some(RunConclusion::Failure | RunConclusion::TimedOut)
            ) {
            let failing_step = steps.iter().find(|s| s.exit_code.is_some_and(|c| c != 0));
            match self.store.list_step_logs_tail(
                stored.record.id,
                failing_step.map(|s| s.step_index),
                FAILURE_LOG_SCAN_LIMIT,
            ) {
                Ok(Some((step_index, lines))) => {
                    let step_command = steps
                        .iter()
                        .find(|s| s.step_index == step_index)
                        .map(|s| s.command.clone())
                        .filter(|c| !c.is_empty())
                        .or_else(|| stored.record.steps.get(step_index).cloned());
                    let exit_code = steps
                        .iter()
                        .find(|s| s.step_index == step_index)
                        .and_then(|s| s.exit_code);
                    Some(FailureLogContext {
                        step_index,
                        step_command,
                        exit_code,
                        lines,
                    })
                }
                Ok(None) => failing_step.map(|step| FailureLogContext {
                    step_index: step.step_index,
                    step_command: (!step.command.trim().is_empty())
                        .then(|| step.command.clone())
                        .or_else(|| stored.record.steps.get(step.step_index).cloned()),
                    exit_code: step.exit_code,
                    lines: Vec::new(),
                }),
                Err(err) => {
                    obs::report_error(
                        "load_failure_excerpt_logs",
                        "broker",
                        &stored.record.id.to_string(),
                        &err,
                    );
                    None
                }
            }
        } else {
            None
        };
        let payload = build_check_run_update(
            &stored.record,
            steps,
            &self.config.public_url,
            failure_logs.as_ref(),
        );
        if let Some(check_run_id) = stored.record.check_run_id {
            if let Err(err) = self
                .github
                .update_check_run(
                    inst_id,
                    &stored.record.repo_full_name,
                    check_run_id,
                    payload,
                )
                .await
            {
                obs::report_error(
                    "update_check_run",
                    "broker",
                    &stored.record.id.to_string(),
                    &err,
                );
            }
        } else {
            match self
                .github
                .create_check_run(inst_id, &stored.record.repo_full_name, payload)
                .await
            {
                Ok(id) if id > 0 => {
                    stored.record.check_run_id = Some(id);
                    if let Err(err) = self.store.update_run_check_run_id(stored.record.id, id) {
                        obs::report_error(
                            "persist_check_run_id",
                            "broker",
                            &stored.record.id.to_string(),
                            &err,
                        );
                    } else {
                        self.bump_snapshot_version();
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    obs::report_error(
                        "create_check_run",
                        "broker",
                        &stored.record.id.to_string(),
                        &err,
                    );
                }
            }
        }
    }

    pub async fn tick_schedules(&self, now: DateTime<Utc>) {
        let schedules = match self.store.list_repo_schedules() {
            Ok(list) => list,
            Err(err) => {
                obs::report_error("list_repo_schedules", "broker", "cron", &err);
                return;
            }
        };

        for sched in schedules {
            let parsed: CronSchedule = match parse_cron_schedule(&sched.cron_expr) {
                Ok(s) => s,
                Err(err) => {
                    obs::report_error("parse_cron_schedule", "broker", &sched.repo_full_name, &err);
                    continue;
                }
            };
            let since = sched
                .last_triggered_at
                .unwrap_or_else(|| now - Duration::seconds(60));
            let Some(next_fire) = parsed.after(&since).next() else {
                continue;
            };
            if next_fire > now {
                continue;
            }

            if let Err(err) = self.trigger_scheduled_repo(&sched, now).await {
                obs::report_error(
                    "trigger_scheduled_repo",
                    "broker",
                    &sched.repo_full_name,
                    &err,
                );
            }
        }
    }

    async fn trigger_scheduled_repo(
        &self,
        sched: &RepoScheduleRecord,
        now: DateTime<Utc>,
    ) -> Result<(), BrokerError> {
        let Some(inst_id) = sched.installation_id else {
            return Err(BrokerError::BadRequest(
                "scheduled repo has no installation_id".to_owned(),
            ));
        };
        if !self.is_installation_allowed(Some(inst_id)) {
            self.store
                .delete_repo_schedule_for_branch(&sched.repo_full_name, &sched.branch)?;
            obs::log_event(
                "schedule_removed",
                "broker",
                &format!(
                    "removed schedule for {}@{} (installation {} not allowlisted)",
                    sched.repo_full_name, sched.branch, inst_id
                ),
            );
            return Ok(());
        }
        if !self
            .github
            .fetch_repo_private(inst_id, &sched.repo_full_name)
            .await?
        {
            self.store
                .delete_repo_schedule_for_branch(&sched.repo_full_name, &sched.branch)?;
            obs::log_event(
                "schedule_removed",
                "broker",
                &format!(
                    "removed schedule for {}@{} (repo is public)",
                    sched.repo_full_name, sched.branch
                ),
            );
            return Ok(());
        }
        let head = self
            .github
            .fetch_branch_head(inst_id, &sched.repo_full_name, &sched.branch)
            .await?;

        let Some(raw_cfg) = self
            .github
            .fetch_ci_config(inst_id, &sched.repo_full_name, &head.commit_sha)
            .await?
        else {
            self.store
                .delete_repo_schedule_for_branch(&sched.repo_full_name, &sched.branch)?;
            obs::log_event(
                "schedule_removed",
                "broker",
                &format!(
                    "removed schedule for {}@{} (.ci.json not found)",
                    sched.repo_full_name, sched.branch
                ),
            );
            return Ok(());
        };

        let cfg = CiConfig::parse_and_validate(&raw_cfg)?;
        if cfg.events.schedule.is_none() {
            self.store
                .delete_repo_schedule_for_branch(&sched.repo_full_name, &sched.branch)?;
            obs::log_event(
                "schedule_removed",
                "broker",
                &format!(
                    "removed schedule for {}@{} (events.schedule removed)",
                    sched.repo_full_name, sched.branch
                ),
            );
            return Ok(());
        }

        let ctx = TriggerContext {
            kind: TriggerKind::Schedule,
            branch: sched.branch.clone(),
            default_branch: None,
            is_draft: false,
            changed_files: None,
        };
        self.store
            .update_schedule_last_triggered(&sched.repo_full_name, &sched.branch, now)?;

        match cfg.resolve(&ctx)? {
            EventResolution::Run(plan) => {
                let clone_url = if sched.clone_url.is_empty() {
                    format!("https://github.com/{}.git", sched.repo_full_name)
                } else {
                    sched.clone_url.clone()
                };
                self.enqueue_run(EnqueueRequest {
                    repo_full_name: sched.repo_full_name.clone(),
                    installation_id: sched.installation_id,
                    event_kind: TriggerKind::Schedule,
                    ref_name: sched.branch.clone(),
                    pr_number: None,
                    is_draft: false,
                    trusted_for_tested_tree: false,
                    default_branch: None,
                    commit_sha: head.commit_sha,
                    tree_sha: Some(head.tree_sha),
                    base_sha: None,
                    clone_url,
                    plan: *plan,
                    target_override: None,
                })
                .await?;
            }
            EventResolution::Skip(reason) => {
                obs::log_event(
                    "schedule_skipped",
                    "broker",
                    &format!("{} ({}): {reason}", sched.repo_full_name, sched.branch),
                );
            }
        }
        Ok(())
    }

    pub async fn ping_workers_and_check_heartbeats(&self) {
        let now = Utc::now();
        let ts = now.timestamp();
        let stale: Vec<(String, Uuid)> = {
            let workers = self.workers.read().await;
            let mut expired = Vec::new();
            for (worker_id, entry) in workers.iter() {
                if entry.tx.is_none() {
                    continue;
                }
                if !entry.announced {
                    if let Some(connected_at) = entry.snapshot.connected_at
                        && (now - connected_at) > Duration::seconds(WORKER_HELLO_TIMEOUT_SECONDS)
                    {
                        expired.push((worker_id.clone(), entry.connection_id));
                    }
                    continue;
                }
                if !entry.snapshot.connected {
                    continue;
                }
                if let Some(last) = entry.snapshot.last_heartbeat_at
                    && (now - last) > Duration::seconds(WORKER_HEARTBEAT_TIMEOUT_SECONDS)
                {
                    expired.push((worker_id.clone(), entry.connection_id));
                    continue;
                }
                if let Some(tx) = &entry.tx {
                    let _ = tx.send(BrokerToWorker::Ping { ts });
                }
            }
            expired
        };

        for (worker_id, conn_id) in stale {
            obs::log_event(
                "worker_heartbeat_timeout",
                "broker",
                &format!("worker {worker_id} timed out"),
            );
            self.handle_worker_disconnect(&worker_id, conn_id).await;
        }
        self.expire_disconnected_deploys(now).await;
    }

    /// Fails running deploys whose worker has been gone for the whole reconnect grace period.
    pub(crate) async fn expire_disconnected_deploys(&self, now: DateTime<Utc>) {
        let running = match self
            .store
            .list_runs_by_status(RunStatus::Running, true, 500)
        {
            Ok(runs) => runs,
            Err(err) => {
                obs::report_error("list_running_deploys", "broker", "watchdog", &err);
                return;
            }
        };
        let connected: HashSet<String> = {
            let workers = self.workers.read().await;
            workers
                .iter()
                .filter(|(_, w)| w.announced && w.snapshot.connected)
                .map(|(id, _)| id.clone())
                .collect()
        };
        let mut expired: BTreeMap<String, Vec<StoredRun>> = BTreeMap::new();
        {
            let mut grace = self.disconnected_deploys.lock().await;
            let mut still_waiting = HashMap::new();
            for stored in running {
                let run_id = stored.record.id;
                let Some(worker_id) = stored
                    .record
                    .assigned_worker
                    .clone()
                    .filter(|id| stored.record.is_deploy && !connected.contains(id))
                else {
                    continue;
                };
                let since = grace.get(&run_id).copied().unwrap_or(now);
                if now - since >= Duration::seconds(DEPLOY_RECONNECT_GRACE_SECONDS) {
                    expired.entry(worker_id).or_default().push(stored);
                } else {
                    still_waiting.insert(run_id, since);
                }
            }
            *grace = still_waiting;
        }
        if expired.is_empty() {
            return;
        }
        for (worker_id, deploys) in expired {
            let summary = format!(
                "Worker '{worker_id}' disconnected during this deploy and did not reconnect within {DEPLOY_RECONNECT_GRACE_SECONDS}s"
            );
            let failed = self
                .fail_running_runs(&worker_id, deploys, &summary, now)
                .await;
            self.alert_interrupted_runs(&worker_id, &failed);
        }
        self.schedule_pending().await;
    }

    fn maybe_notify_run_outcome(&self, stored: &StoredRun, steps: &[StepRecord]) {
        let record = &stored.record;
        let subject = if record.is_deploy { "Deploy" } else { "CI" };
        let (event_label, event_scope) = match record.event_kind {
            kind if record.is_deploy => (kind.as_str(), format!("deploy:{}", record.ref_name)),
            TriggerKind::Push => {
                if !is_default_branch_push(stored) {
                    return;
                }
                ("push", format!("push:{}", record.ref_name))
            }
            TriggerKind::Schedule => ("schedule", format!("schedule:{}", record.ref_name)),
            TriggerKind::PullRequest | TriggerKind::Manual => return,
        };
        let Some(conclusion) = record.conclusion else {
            return;
        };
        if !matches!(
            conclusion,
            RunConclusion::Failure | RunConclusion::TimedOut | RunConclusion::Success
        ) {
            return;
        }

        let now = record.finished_at.unwrap_or_else(Utc::now);
        let effective_created_at = stored.origin_created_at.unwrap_or(record.created_at);
        let update = match self.store.record_repo_notify_state(&NotifyStateInput {
            repo_full_name: &record.repo_full_name,
            event_scope: &event_scope,
            conclusion,
            run_id: record.id,
            commit_sha: &record.commit_sha,
            run_created_at: effective_created_at,
            is_rerun: stored.origin_created_at.is_some(),
            updated_at: now,
        }) {
            Ok(update) => update,
            Err(err) => {
                obs::report_error(
                    "record_repo_notify_state",
                    "broker",
                    &record.id.to_string(),
                    &err,
                );
                return;
            }
        };

        let NotifyStateUpdate::Recorded { previous: prev } = update else {
            return;
        };

        let short_sha: String = record.commit_sha.chars().take(7).collect();
        let run_url = format!(
            "{}/runs/{}",
            self.config.public_url.trim_end_matches('/'),
            record.id
        );

        match conclusion {
            RunConclusion::Failure | RunConclusion::TimedOut => {
                let outcome_label = if conclusion == RunConclusion::TimedOut {
                    "timed out"
                } else {
                    "failed"
                };
                let step_summary = format_failure_step_summary(record, steps, conclusion);
                let title = format!(
                    "{subject} {outcome_label}: {} ({event_label} {})",
                    record.repo_full_name, record.ref_name
                );
                let message = format!(
                    "{} @ {} ({event_label}) commit {short_sha}\n{step_summary}\n{run_url}",
                    record.repo_full_name, record.ref_name
                );
                self.spawn_notify_hub_event(title, message, "error", false, run_url);
            }
            RunConclusion::Success
                if matches!(prev, Some(RunConclusion::Failure | RunConclusion::TimedOut)) =>
            {
                let title = format!(
                    "{subject} back to green: {} ({event_label} {})",
                    record.repo_full_name, record.ref_name
                );
                let message = format!(
                    "{} @ {} ({event_label}) commit {short_sha} is back to green.\n{run_url}",
                    record.repo_full_name, record.ref_name
                );
                self.spawn_notify_hub_event(title, message, "success", true, run_url);
            }
            RunConclusion::Success
            | RunConclusion::Cancelled
            | RunConclusion::Skipped
            | RunConclusion::DispatchedGithub => {}
        }
    }

    fn send_notify_hub(&self, title: &str, message: &str) {
        self.spawn_notify_hub_event(
            title.to_owned(),
            message.to_owned(),
            "warning",
            false,
            self.config.public_url.clone(),
        );
    }

    fn spawn_notify_hub_event(
        &self,
        title: String,
        message: String,
        level: &'static str,
        silent: bool,
        url: String,
    ) {
        let Some(cfg) = self.config.notify_hub.clone() else {
            return;
        };
        let http_client = self.http_client.clone();
        let fut = async move {
            let started = Instant::now();
            let mut payload = serde_json::json!({
                "project": cfg.topic,
                "title": title,
                "message": message,
                "level": level,
                "url": url,
            });
            if silent {
                payload["silent"] = serde_json::json!(true);
            }
            let resp = http_client
                .post(&cfg.url)
                .bearer_auth(&cfg.token)
                .json(&payload)
                .send()
                .await;
            let elapsed = started.elapsed().as_millis() as u64;
            match resp {
                Ok(r) if r.status().is_success() => {
                    obs::report_external_call("notify_hub", "send_alert", "ok", elapsed, &title);
                }
                Ok(r) => {
                    obs::report_external_call(
                        "notify_hub",
                        "send_alert",
                        "error",
                        elapsed,
                        &format!("http {}", r.status().as_u16()),
                    );
                }
                Err(err) => {
                    obs::report_external_call(
                        "notify_hub",
                        "send_alert",
                        "error",
                        elapsed,
                        &err.to_string(),
                    );
                }
            }
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(fut);
        }
    }
}

/// Secrets and deploys are limited to pushes and explicit admin triggers.
const fn may_deploy(kind: TriggerKind) -> bool {
    matches!(kind, TriggerKind::Push | TriggerKind::Manual)
}

/// The guard state an operator's control mode imposes, or `None` for `Resume`.
fn manual_guard_state(mode: WorkerControlMode, reason: Option<String>) -> Option<WorkerGuardState> {
    match mode {
        WorkerControlMode::Pause => Some(WorkerGuardState::PausedManual {
            reason: reason.unwrap_or_else(|| "paused by operator".to_owned()),
        }),
        WorkerControlMode::Drain => Some(WorkerGuardState::Draining {
            reason: reason.unwrap_or_else(|| "draining by operator".to_owned()),
        }),
        WorkerControlMode::Resume => None,
    }
}

fn is_default_branch_push(stored: &StoredRun) -> bool {
    match stored
        .default_branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(default_branch) => stored.record.ref_name == default_branch,
        None => matches!(stored.record.ref_name.as_str(), "main" | "master"),
    }
}

fn format_failure_step_summary(
    record: &RunRecord,
    steps: &[StepRecord],
    conclusion: RunConclusion,
) -> String {
    let failing_step = steps
        .iter()
        .find(|s| s.exit_code.is_some_and(|c| c != 0))
        .or_else(|| steps.iter().rev().find(|s| s.exit_code.is_none()));

    let summary_text = record
        .summary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(obs::sanitize_error_text);

    let step_part = failing_step.map(|step| {
        let cmd = if step.command.trim().is_empty() {
            record
                .steps
                .get(step.step_index)
                .map_or("step", String::as_str)
        } else {
            step.command.as_str()
        };
        let clean_cmd = obs::sanitize_error_text(cmd);
        match step.exit_code {
            Some(code) => format!("Step {} (`{clean_cmd}`) exited {code}", step.step_index + 1),
            None => format!("Step {} (`{clean_cmd}`)", step.step_index + 1),
        }
    });

    let raw = match (step_part, summary_text) {
        (Some(step), Some(sum)) => format!("{step}: {sum}"),
        (Some(step), None) => step,
        (None, Some(sum)) => sum,
        (None, None) => {
            if conclusion == RunConclusion::TimedOut {
                "Run timed out".to_owned()
            } else {
                "Checks failed".to_owned()
            }
        }
    };
    obs::sanitize_error_text(&raw)
}

fn format_utc_month(now: DateTime<Utc>) -> String {
    format!("{:04}-{:02}", now.year(), now.month())
}

fn utc_month_start(now: DateTime<Utc>) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(now.year(), now.month(), 1, 0, 0, 0)
        .single()
        .unwrap_or(now)
}

async fn emit_quota_updated_parts(
    store: &Store,
    github_quota: &Arc<RwLock<Option<CachedGitHubQuota>>>,
    events_tx: &broadcast::Sender<SseEvent>,
    snapshot_version: &Arc<AtomicU64>,
    now: DateTime<Utc>,
) {
    let version = snapshot_version.fetch_add(1, Ordering::AcqRel) + 1;
    let (self_hosted_runs_this_month, self_hosted_minutes_this_month) =
        match store.monthly_self_hosted_usage(utc_month_start(now)) {
            Ok(usage) => usage,
            Err(err) => {
                obs::report_error("monthly_self_hosted_usage", "broker", "quota", &err);
                return;
            }
        };
    let current_month = format_utc_month(now);
    let github_actions = {
        let guard = github_quota.read().await;
        guard.as_ref().map(|entry| {
            let mut q = entry.quota.clone();
            if q.month != current_month {
                q.overflow_blocked = true;
                if q.stale_error.is_none() {
                    q.stale_error = Some("Refreshing new month quota".to_owned());
                }
            }
            q
        })
    };
    let _ = events_tx.send(SseEvent::QuotaUpdated {
        version,
        quota: QuotaSummary {
            self_hosted_minutes_this_month,
            self_hosted_runs_this_month,
            github_actions,
        },
    });
}

async fn execute_quota_refresh(ctx: &QuotaRefreshCtx, now: DateTime<Utc>) {
    let _serial = ctx.refresh_lock.lock().await;
    let current_month = format_utc_month(now);
    if ctx.billing.token.trim().is_empty() {
        obs::report_error(
            "github_billing_token_missing",
            "broker",
            &ctx.billing.username,
            &GitHubError::Config(MISSING_BILLING_TOKEN_ERROR.to_owned()),
        );
        *ctx.github_quota.write().await = Some(CachedGitHubQuota {
            quota: GitHubActionsQuota {
                month: current_month,
                used_minutes: 0.0,
                limit_minutes: ctx.billing.monthly_free_minutes,
                remaining_minutes: 0.0,
                reserve_minutes: ctx.billing.overflow_reserve_minutes,
                overflow_blocked: true,
                refreshed_at: now,
                stale_error: Some(MISSING_BILLING_TOKEN_ERROR.to_owned()),
            },
            verified: false,
        });
        emit_quota_updated_parts(
            &ctx.store,
            &ctx.github_quota,
            &ctx.events_tx,
            &ctx.snapshot_version,
            now,
        )
        .await;
        return;
    }

    match fetch_github_actions_usage(&ctx.http_client, &ctx.billing, now).await {
        Ok(quota) => {
            *ctx.github_quota.write().await = Some(CachedGitHubQuota {
                quota,
                verified: true,
            });
        }
        Err(err) => {
            let clean_err = obs::sanitize_error_text(&err.to_string());
            obs::report_error(
                "refresh_github_quota",
                "broker",
                &ctx.billing.username,
                &err,
            );
            let mut guard = ctx.github_quota.write().await;
            match guard.as_mut() {
                Some(existing) if existing.verified && existing.quota.month == current_month => {
                    existing.quota.stale_error = Some(clean_err);
                }
                _ => {
                    *guard = Some(CachedGitHubQuota {
                        quota: GitHubActionsQuota {
                            month: current_month,
                            used_minutes: 0.0,
                            limit_minutes: ctx.billing.monthly_free_minutes,
                            remaining_minutes: 0.0,
                            reserve_minutes: ctx.billing.overflow_reserve_minutes,
                            overflow_blocked: true,
                            refreshed_at: now,
                            stale_error: Some(clean_err),
                        },
                        verified: false,
                    });
                }
            }
        }
    }

    emit_quota_updated_parts(
        &ctx.store,
        &ctx.github_quota,
        &ctx.events_tx,
        &ctx.snapshot_version,
        now,
    )
    .await;
}

/// Spawns broker background maintenance tasks (scheduler, cron triggers, retention pruning,
/// worker heartbeat watchdog, and optional GitHub Actions quota refresh).
pub fn spawn_background_loops(state: Arc<BrokerState>) -> Vec<JoinHandle<()>> {
    let mut handles = Vec::with_capacity(5);

    // 1. Periodic scheduler & fallback timeout tick (every 5s)
    {
        let st = Arc::clone(&state);
        handles.push(tokio::spawn(async move {
            let mut interval = tokio::time::interval(StdDuration::from_secs(5));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                st.schedule_pending().await;
            }
        }));
    }

    // 2. Cron schedule loop (every 30s)
    {
        let st = Arc::clone(&state);
        handles.push(tokio::spawn(async move {
            let mut interval = tokio::time::interval(StdDuration::from_secs(30));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                st.tick_schedules(Utc::now()).await;
            }
        }));
    }

    // 3. Retention pruning loop (every 1h)
    {
        let st = Arc::clone(&state);
        handles.push(tokio::spawn(async move {
            let mut interval = tokio::time::interval(StdDuration::from_secs(3600));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                match st.store.prune_retention(
                    &st.config.artifacts_dir,
                    st.config.log_retention_days,
                    st.config.artifact_retention_days,
                    st.config.max_artifacts_bytes,
                    Utc::now(),
                ) {
                    Ok(report) => {
                        if report.deleted_logs > 0 || report.deleted_artifacts > 0 {
                            obs::log_event(
                                "retention_pruned",
                                "broker",
                                &format!(
                                    "deleted {} logs, {} artifacts ({} bytes)",
                                    report.deleted_logs,
                                    report.deleted_artifacts,
                                    report.reclaimed_bytes
                                ),
                            );
                        }
                    }
                    Err(err) => {
                        obs::report_error("prune_retention", "broker", "retention", &err);
                    }
                }
            }
        }));
    }

    // 4. Worker ping / heartbeat watchdog (every 15s)
    {
        let st = Arc::clone(&state);
        handles.push(tokio::spawn(async move {
            let mut interval = tokio::time::interval(StdDuration::from_secs(15));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                st.ping_workers_and_check_heartbeats().await;
            }
        }));
    }

    // 5. GitHub Actions free-tier quota refresh (at startup and every 15m)
    if state
        .config
        .github_billing
        .as_ref()
        .is_some_and(|b| !b.token.trim().is_empty())
    {
        let st = Arc::clone(&state);
        handles.push(tokio::spawn(async move {
            let mut interval = tokio::time::interval(GITHUB_QUOTA_REFRESH_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                st.refresh_github_quota().await;
            }
        }));
    }

    handles
}
