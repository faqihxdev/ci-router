use crate::config::{ArtifactConfig, FallbackConfig, JobTier, ShellKind, TargetOs, TriggerKind};
use crate::routing::{
    ActiveRunSummary, RoutingDecision, WorkerCapabilities, WorkerGuardState, WorkerSnapshot,
    WorkerVitals,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerControlMode {
    Resume,
    Pause,
    Drain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogStream {
    Stdout,
    Stderr,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Queued,
    Running,
    Completed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunConclusion {
    Success,
    Failure,
    Cancelled,
    TimedOut,
    Skipped,
    DispatchedGithub,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactMeta {
    pub name: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DispatchJobPayload {
    pub run_id: Uuid,
    pub repo_full_name: String,
    pub clone_url: String,
    pub checkout_ref: String,
    pub commit_sha: String,
    pub base_sha: Option<String>,
    pub check_name: String,
    pub tier: JobTier,
    pub shell: ShellKind,
    pub steps: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub event_kind: Option<TriggerKind>,
    #[serde(default)]
    pub pr_number: Option<u64>,
    pub timeout_minutes: u32,
    pub artifacts: ArtifactConfig,
    /// Short-lived read-only token used exclusively for git fetch, never passed to job steps.
    pub clone_token: Option<String>,
    pub artifact_upload_url: Option<String>,
    #[serde(default)]
    pub is_deploy: bool,
    /// Decrypted secrets for deploy step subprocesses only. Never log or persist these values.
    #[serde(default)]
    pub secret_env: BTreeMap<String, String>,
}

impl fmt::Debug for DispatchJobPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DispatchJobPayload")
            .field("run_id", &self.run_id)
            .field("repo_full_name", &self.repo_full_name)
            .field("checkout_ref", &self.checkout_ref)
            .field("commit_sha", &self.commit_sha)
            .field("event_kind", &self.event_kind)
            .field("pr_number", &self.pr_number)
            .field("tier", &self.tier)
            .field("steps_len", &self.steps.len())
            .field("env_len", &self.env.len())
            .field(
                "clone_token",
                &self.clone_token.as_ref().map(|_| "[redacted]"),
            )
            .field("is_deploy", &self.is_deploy)
            .field("secret_names", &self.secret_env.keys())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkerToBroker {
    Hello {
        capabilities: WorkerCapabilities,
        guard_state: WorkerGuardState,
        active_runs: Vec<ActiveRunSummary>,
    },
    StateUpdate {
        guard_state: WorkerGuardState,
        active_runs: Vec<ActiveRunSummary>,
    },
    VitalsReport {
        vitals: WorkerVitals,
    },
    JobAccepted {
        run_id: Uuid,
    },
    JobRejected {
        run_id: Uuid,
        reason: String,
    },
    StepStarted {
        run_id: Uuid,
        step_index: usize,
        command: String,
        started_at: DateTime<Utc>,
    },
    LogChunk {
        run_id: Uuid,
        step_index: usize,
        stream: LogStream,
        seq: u64,
        text: String,
    },
    StepFinished {
        run_id: Uuid,
        step_index: usize,
        exit_code: i32,
        duration_ms: u64,
    },
    JobFinished {
        run_id: Uuid,
        conclusion: RunConclusion,
        summary: String,
        duration_ms: u64,
        artifacts: Vec<ArtifactMeta>,
    },
    Pong {
        ts: i64,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BrokerToWorker {
    Welcome {
        protocol_version: u32,
        stream_vitals: bool,
    },
    SetVitalsStreaming {
        enabled: bool,
    },
    DispatchJob(Box<DispatchJobPayload>),
    CancelJob {
        run_id: Uuid,
        reason: String,
    },
    SetControl {
        mode: WorkerControlMode,
        reason: Option<String>,
    },
    Ping {
        ts: i64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StepRecord {
    pub step_index: usize,
    pub command: String,
    pub exit_code: Option<i32>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub duration_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunRecord {
    pub id: Uuid,
    pub repo_full_name: String,
    pub installation_id: Option<u64>,
    pub event_kind: TriggerKind,
    pub ref_name: String,
    pub pr_number: Option<u64>,
    pub commit_sha: String,
    pub tree_sha: Option<String>,
    pub base_sha: Option<String>,
    pub check_name: String,
    pub check_run_id: Option<u64>,
    pub tier: JobTier,
    pub os_requirement: Vec<TargetOs>,
    pub tools: Vec<String>,
    pub shell: ShellKind,
    pub steps: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    pub timeout_minutes: u32,
    pub fallback: FallbackConfig,
    pub artifacts_cfg: ArtifactConfig,
    pub tested_tree_skip: bool,
    pub config_hash: String,
    pub concurrency_group: String,
    pub status: RunStatus,
    pub conclusion: Option<RunConclusion>,
    pub assigned_worker: Option<String>,
    pub target_override: Option<String>,
    pub routing: Option<RoutingDecision>,
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_error: Option<String>,
    #[serde(default)]
    pub is_deploy: bool,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogLineRecord {
    pub run_id: Uuid,
    pub step_index: usize,
    pub stream: LogStream,
    pub seq: u64,
    pub text: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitHubActionsQuota {
    pub month: String,
    pub used_minutes: f64,
    pub limit_minutes: u32,
    pub remaining_minutes: f64,
    pub reserve_minutes: u32,
    pub overflow_blocked: bool,
    pub refreshed_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuotaSummary {
    pub self_hosted_minutes_this_month: f64,
    pub self_hosted_runs_this_month: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_actions: Option<GitHubActionsQuota>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DashboardSnapshot {
    pub workers: Vec<WorkerSnapshot>,
    pub queued_runs: Vec<RunRecord>,
    pub running_runs: Vec<RunRecord>,
    pub recent_runs: Vec<RunRecord>,
    #[serde(default)]
    pub total_completed_runs: u64,
    #[serde(default)]
    pub github_configured: bool,
    #[serde(default)]
    pub snapshot_version: u64,
    #[serde(default)]
    pub filter_repos: Vec<String>,
    #[serde(default)]
    pub filter_workers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub worker_order: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota: Option<QuotaSummary>,
    pub generated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthResponse {
    pub ok: bool,
    pub version: String,
    pub db_ok: bool,
    pub connected_workers: usize,
    pub ready_workers: usize,
    pub queued_runs: usize,
    pub running_runs: usize,
    pub checked_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SseEvent {
    Snapshot(Box<DashboardSnapshot>),
    WorkerUpdated(Box<WorkerSnapshot>),
    RunUpdated(Box<RunRecord>),
    #[serde(rename_all = "camelCase")]
    QuotaUpdated {
        version: u64,
        quota: QuotaSummary,
    },
    LogChunk(LogLineRecord),
    #[serde(rename_all = "camelCase")]
    LogBatch {
        run_id: Uuid,
        lines: Vec<LogLineRecord>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_payload_debug_redacts_secrets_and_defaults_to_no_deploy()
    -> Result<(), serde_json::Error> {
        let mut raw = serde_json::json!({
            "runId": Uuid::nil(),
            "repoFullName": "owner/app",
            "cloneUrl": "https://github.com/owner/app.git",
            "checkoutRef": "main",
            "commitSha": "abc",
            "baseSha": null,
            "checkName": "check",
            "tier": "light",
            "shell": "bash",
            "steps": ["true"],
            "timeoutMinutes": 5,
            "artifacts": {},
            "cloneToken": "ghs_clone_canary",
            "artifactUploadUrl": null
        });
        let legacy: DispatchJobPayload = serde_json::from_value(raw.clone())?;
        assert!(!legacy.is_deploy);
        assert!(legacy.secret_env.is_empty());

        raw["isDeploy"] = true.into();
        raw["secretEnv"] = serde_json::json!({ "API_TOKEN": "secret-canary" });
        let deploy = BrokerToWorker::DispatchJob(Box::new(serde_json::from_value(raw)?));
        let debug = format!("{deploy:?}");
        assert!(debug.contains("API_TOKEN"));
        assert!(!debug.contains("secret-canary"));
        assert!(!debug.contains("ghs_clone_canary"));
        Ok(())
    }
}
