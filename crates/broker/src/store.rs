use crate::secrets::EncryptedSecret;
use chrono::{DateTime, Duration, Utc};
use ci_router_protocol::config::{
    ArtifactConfig, ConcurrencyPolicy, DeployConfig, FallbackConfig, JobTier, ShellKind, TargetOs,
    TriggerKind, compute_plan_hash,
};
use ci_router_protocol::obs;
use ci_router_protocol::routing::RoutingDecision;
use ci_router_protocol::wire::{
    ArtifactMeta, LogLineRecord, LogStream, RunConclusion, RunRecord, RunStatus, StepRecord,
    WorkerControlMode,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use thiserror::Error;
use uuid::Uuid;

/// Log lines are charged at least this many bytes, so floods of empty lines still hit the caps.
pub(crate) const MIN_LOG_LINE_COST: u64 = 64;
pub(crate) const LOG_TRUNCATION_NOTICE: &str =
    "[ci-router] log limit reached for this run; further output was dropped";
const MAX_TOTAL_LOG_BYTES: u64 = 512 * 1024 * 1024;
const WEBHOOK_DELIVERY_RETENTION_DAYS: i64 = 7;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("data corruption: {0}")]
    Corruption(String),
    #[error("store lock poisoned")]
    LockPoisoned,
}

#[derive(Debug, Clone)]
pub struct StoredRun {
    pub record: RunRecord,
    pub clone_url: String,
    pub is_draft: bool,
    pub plan_hash: String,
    pub trusted_for_tested_tree: bool,
    pub concurrency: ConcurrencyPolicy,
    pub default_branch: Option<String>,
    pub origin_created_at: Option<DateTime<Utc>>,
    /// Names only. Values are decrypted at dispatch and never stored on a run.
    pub deploy_secrets: Vec<String>,
    /// Deploy config of this exact commit, enqueued once the check run succeeds.
    pub pending_deploy: Option<DeployConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelScope {
    QueuedOnly,
    QueuedOrRunning,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretMetadata {
    pub scope: String,
    pub name: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy)]
pub struct NotifyStateInput<'a> {
    pub repo_full_name: &'a str,
    pub event_scope: &'a str,
    pub conclusion: RunConclusion,
    pub run_id: Uuid,
    pub commit_sha: &'a str,
    pub run_created_at: DateTime<Utc>,
    pub is_rerun: bool,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOriginInfo {
    pub origin_created_at: DateTime<Utc>,
    pub default_branch: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyStateUpdate {
    Recorded { previous: Option<RunConclusion> },
    IgnoredStale,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredArtifact {
    pub meta: ArtifactMeta,
    pub rel_path: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestedTreeEntry {
    pub repo_full_name: String,
    pub tree_sha: String,
    pub config_hash: String,
    pub run_id: Uuid,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoScheduleRecord {
    pub repo_full_name: String,
    pub installation_id: Option<u64>,
    pub branch: String,
    pub clone_url: String,
    pub cron_expr: String,
    pub config_json: String,
    pub last_triggered_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerControlRecord {
    pub worker_id: String,
    pub mode: WorkerControlMode,
    pub reason: Option<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PruneReport {
    pub deleted_logs: usize,
    pub deleted_artifacts: usize,
    pub reclaimed_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct RunListFilter {
    pub repo: Option<String>,
    pub status: Option<String>,
    pub worker: Option<String>,
    pub limit: usize,
    pub offset: usize,
}

#[derive(Debug, Clone)]
pub struct PagedRuns {
    pub runs: Vec<RunRecord>,
    pub total: u64,
    pub has_more: bool,
    pub repos: Vec<String>,
    pub workers: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DashboardRuns {
    pub queued: Vec<RunRecord>,
    pub running: Vec<RunRecord>,
    pub recent: Vec<RunRecord>,
    pub total_completed: u64,
    pub filter_repos: Vec<String>,
    pub filter_workers: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RawLogsChunk {
    pub bytes: Vec<u8>,
    pub next_cursor: Option<(u64, i64)>,
    pub current_step: Option<usize>,
    pub row_count: usize,
}

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        Self::init_connection(conn)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        Self::init_connection(conn)
    }

    fn init_connection(conn: Connection) -> Result<Self, StoreError> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA busy_timeout = 5000;
            PRAGMA foreign_keys = ON;
            PRAGMA temp_store = MEMORY;
            PRAGMA cache_size = -16000;
            ",
        )?;
        run_migrations(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>, StoreError> {
        self.conn.lock().map_err(|_| StoreError::LockPoisoned)
    }

    #[must_use]
    pub fn health_check(&self) -> bool {
        let Ok(conn) = self.lock() else {
            return false;
        };
        conn.query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
            .is_ok()
    }

    pub fn insert_run(&self, stored: &StoredRun) -> Result<(), StoreError> {
        let conn = self.lock()?;
        let r = &stored.record;
        conn.execute(
            "
            INSERT INTO runs (
                id, repo_full_name, installation_id, event_kind, ref_name, pr_number,
                commit_sha, tree_sha, base_sha, clone_url, is_draft,
                check_name, check_run_id, tier, os_requirement_json, tools_json,
                shell, steps_json, timeout_minutes, fallback_json, artifacts_cfg_json,
                tested_tree_skip, config_hash, concurrency_group, status, conclusion,
                assigned_worker, target_override, routing_json, summary,
                created_at, started_at, finished_at, plan_hash, trusted_for_tested_tree,
                concurrency_policy, fallback_error, default_branch, origin_created_at, env_json,
                is_deploy, deploy_secrets_json, pending_deploy_json
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10, ?11,
                ?12, ?13, ?14, ?15, ?16,
                ?17, ?18, ?19, ?20, ?21,
                ?22, ?23, ?24, ?25, ?26,
                ?27, ?28, ?29, ?30,
                ?31, ?32, ?33, ?34, ?35,
                ?36, ?37, ?38, ?39, ?40,
                ?41, ?42, ?43
            )
            ",
            params![
                r.id.to_string(),
                r.repo_full_name,
                r.installation_id.map(|v| v as i64),
                to_json_string(&r.event_kind)?,
                r.ref_name,
                r.pr_number.map(|v| v as i64),
                r.commit_sha,
                r.tree_sha,
                r.base_sha,
                stored.clone_url,
                i32::from(stored.is_draft),
                r.check_name,
                r.check_run_id.map(|v| v as i64),
                to_json_string(&r.tier)?,
                serde_json::to_string(&r.os_requirement)?,
                serde_json::to_string(&r.tools)?,
                to_json_string(&r.shell)?,
                serde_json::to_string(&r.steps)?,
                i64::from(r.timeout_minutes),
                serde_json::to_string(&r.fallback)?,
                serde_json::to_string(&r.artifacts_cfg)?,
                i32::from(r.tested_tree_skip),
                r.config_hash,
                r.concurrency_group,
                status_to_str(r.status),
                r.conclusion.map(conclusion_to_str),
                r.assigned_worker,
                r.target_override,
                r.routing.as_ref().map(serde_json::to_string).transpose()?,
                r.summary,
                r.created_at.to_rfc3339(),
                r.started_at.map(|t| t.to_rfc3339()),
                r.finished_at.map(|t| t.to_rfc3339()),
                stored.plan_hash,
                i32::from(stored.trusted_for_tested_tree),
                to_json_string(&stored.concurrency)?,
                r.fallback_error,
                stored.default_branch,
                stored.origin_created_at.map(|t| t.to_rfc3339()),
                serde_json::to_string(&r.env)?,
                i32::from(r.is_deploy),
                serde_json::to_string(&stored.deploy_secrets)?,
                stored
                    .pending_deploy
                    .as_ref()
                    .map(serde_json::to_string)
                    .transpose()?,
            ],
        )?;
        Ok(())
    }

    pub fn update_run(&self, stored: &StoredRun) -> Result<(), StoreError> {
        let conn = self.lock()?;
        let r = &stored.record;
        conn.execute(
            "
            UPDATE runs SET
                check_run_id = ?2,
                status = ?3,
                conclusion = ?4,
                assigned_worker = ?5,
                routing_json = ?6,
                summary = ?7,
                started_at = ?8,
                finished_at = ?9,
                fallback_error = ?10
            WHERE id = ?1
            ",
            params![
                r.id.to_string(),
                r.check_run_id.map(|v| v as i64),
                status_to_str(r.status),
                r.conclusion.map(conclusion_to_str),
                r.assigned_worker,
                r.routing.as_ref().map(serde_json::to_string).transpose()?,
                r.summary,
                r.started_at.map(|t| t.to_rfc3339()),
                r.finished_at.map(|t| t.to_rfc3339()),
                r.fallback_error,
            ],
        )?;
        Ok(())
    }

    pub fn try_mark_run_running(
        &self,
        run_id: Uuid,
        worker_id: &str,
        started_at: DateTime<Utc>,
        routing: Option<&RoutingDecision>,
    ) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let rows = conn.execute(
            "
            UPDATE runs
            SET status = 'running',
                assigned_worker = ?2,
                started_at = ?3,
                routing_json = COALESCE(?4, routing_json)
            WHERE id = ?1 AND status = 'queued'
            ",
            params![
                run_id.to_string(),
                worker_id,
                started_at.to_rfc3339(),
                routing.map(serde_json::to_string).transpose()?,
            ],
        )?;
        Ok(rows == 1)
    }

    pub fn try_requeue_running_run_with_summary(
        &self,
        run_id: Uuid,
        worker_id: &str,
        summary: Option<&str>,
    ) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let rows = conn.execute(
            "
            UPDATE runs
            SET status = 'queued',
                assigned_worker = NULL,
                started_at = NULL,
                summary = COALESCE(?3, summary)
            WHERE id = ?1 AND status = 'running' AND assigned_worker = ?2
            ",
            params![run_id.to_string(), worker_id, summary],
        )?;
        Ok(rows == 1)
    }

    pub fn try_requeue_running_run(
        &self,
        run_id: Uuid,
        worker_id: &str,
    ) -> Result<bool, StoreError> {
        self.try_requeue_running_run_with_summary(run_id, worker_id, None)
    }

    /// Atomically transitions a `Running` run assigned to `worker_id` into `Completed`.
    /// Returns `Ok(false)` if the run was already cancelled or reassigned concurrently.
    pub fn try_complete_running_run(
        &self,
        run_id: Uuid,
        worker_id: &str,
        conclusion: RunConclusion,
        summary: &str,
        finished_at: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let rows = conn.execute(
            "
            UPDATE runs
            SET status = 'completed',
                conclusion = ?3,
                summary = ?4,
                finished_at = ?5
            WHERE id = ?1 AND status = 'running' AND assigned_worker = ?2
            ",
            params![
                run_id.to_string(),
                worker_id,
                conclusion_to_str(conclusion),
                summary,
                finished_at.to_rfc3339(),
            ],
        )?;
        Ok(rows == 1)
    }

    /// Atomically fails a run that has not been dispatched yet.
    pub fn try_fail_queued_run(
        &self,
        run_id: Uuid,
        summary: &str,
        finished_at: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let rows = conn.execute(
            "
            UPDATE runs
            SET status = 'completed',
                conclusion = 'failure',
                summary = ?2,
                finished_at = ?3
            WHERE id = ?1 AND status = 'queued'
            ",
            params![run_id.to_string(), summary, finished_at.to_rfc3339()],
        )?;
        Ok(rows == 1)
    }

    /// Atomically takes a queued run out of the queue before its GitHub workflow is dispatched, so
    /// a concurrent cancel, worker dispatch or second fallback cannot also act on it.
    pub fn try_claim_queued_for_fallback(
        &self,
        run_id: Uuid,
        summary: &str,
        claimed_at: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let rows = conn.execute(
            "
            UPDATE runs
            SET status = 'completed',
                conclusion = ?2,
                summary = ?3,
                finished_at = ?4
            WHERE id = ?1 AND status = 'queued'
            ",
            params![
                run_id.to_string(),
                conclusion_to_str(RunConclusion::DispatchedGithub),
                summary,
                claimed_at.to_rfc3339(),
            ],
        )?;
        Ok(rows == 1)
    }

    /// Returns a run claimed by [`Self::try_claim_queued_for_fallback`] to the queue.
    pub fn release_fallback_claim(
        &self,
        run_id: Uuid,
        summary: Option<&str>,
    ) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let rows = conn.execute(
            "
            UPDATE runs
            SET status = 'queued', conclusion = NULL, finished_at = NULL, summary = ?3
            WHERE id = ?1 AND status = 'completed' AND conclusion = ?2
            ",
            params![
                run_id.to_string(),
                conclusion_to_str(RunConclusion::DispatchedGithub),
                summary,
            ],
        )?;
        Ok(rows == 1)
    }

    /// Atomically cancels a run within `scope`, returning its prior status and assigned worker.
    /// Returns `Ok(None)` if the run does not exist, is `Completed`, or is outside `scope`.
    pub fn try_cancel_run(
        &self,
        run_id: Uuid,
        scope: CancelScope,
        reason: &str,
        finished_at: DateTime<Utc>,
    ) -> Result<Option<(RunStatus, Option<String>)>, StoreError> {
        let conn = self.lock()?;
        let current: Option<(String, Option<String>)> = conn
            .query_row(
                "SELECT status, assigned_worker FROM runs WHERE id = ?1",
                params![run_id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((status_raw, assigned_worker)) = current else {
            return Ok(None);
        };
        let prev_status = parse_status(&status_raw)?;
        let in_scope = match prev_status {
            RunStatus::Queued => true,
            RunStatus::Running => scope == CancelScope::QueuedOrRunning,
            RunStatus::Completed => false,
        };
        if !in_scope {
            return Ok(None);
        }
        let rows = conn.execute(
            "
            UPDATE runs
            SET status = 'completed',
                conclusion = 'cancelled',
                summary = ?2,
                finished_at = ?3
            WHERE id = ?1 AND status != 'completed'
            ",
            params![run_id.to_string(), reason, finished_at.to_rfc3339()],
        )?;
        if rows == 1 {
            Ok(Some((prev_status, assigned_worker)))
        } else {
            Ok(None)
        }
    }

    pub fn update_run_routing(
        &self,
        run_id: Uuid,
        routing: &RoutingDecision,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE runs SET routing_json = ?2 WHERE id = ?1",
            params![run_id.to_string(), serde_json::to_string(routing)?],
        )?;
        Ok(())
    }

    pub fn update_run_fallback_error(
        &self,
        run_id: Uuid,
        fallback_error: Option<&str>,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE runs SET fallback_error = ?2 WHERE id = ?1",
            params![run_id.to_string(), fallback_error],
        )?;
        Ok(())
    }

    pub fn update_run_check_run_id(
        &self,
        run_id: Uuid,
        check_run_id: u64,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE runs SET check_run_id = ?2 WHERE id = ?1",
            params![run_id.to_string(), check_run_id as i64],
        )?;
        Ok(())
    }

    pub fn get_run(&self, run_id: Uuid) -> Result<Option<StoredRun>, StoreError> {
        let conn = self.lock()?;
        let mut stmt =
            conn.prepare_cached(&format!("SELECT {RUN_COLUMNS} FROM runs WHERE id = ?1"))?;
        let mut rows = stmt.query(params![run_id.to_string()])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row_to_stored_run(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn list_runs_by_status(
        &self,
        status: RunStatus,
        ascending: bool,
        limit: usize,
    ) -> Result<Vec<StoredRun>, StoreError> {
        let conn = self.lock()?;
        let order = if ascending { "ASC" } else { "DESC" };
        let sql = format!(
            "SELECT {RUN_COLUMNS} FROM runs WHERE status = ?1 ORDER BY created_at {order} LIMIT ?2"
        );
        let mut stmt = conn.prepare_cached(&sql)?;
        let mut rows = stmt.query(params![status_to_str(status), limit as i64])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_stored_run(row)?);
        }
        Ok(out)
    }

    pub fn list_recent_runs(&self, limit: usize) -> Result<Vec<RunRecord>, StoreError> {
        let conn = self.lock()?;
        let sql = format!(
            "SELECT {RUN_COLUMNS} FROM runs WHERE status = 'completed' ORDER BY COALESCE(finished_at, created_at) DESC LIMIT ?1"
        );
        let mut stmt = conn.prepare_cached(&sql)?;
        let mut rows = stmt.query(params![limit as i64])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_stored_run(row)?.record);
        }
        Ok(out)
    }

    pub fn count_completed_runs(&self) -> Result<u64, StoreError> {
        let conn = self.lock()?;
        let mut stmt =
            conn.prepare_cached("SELECT COUNT(*) FROM runs WHERE status = 'completed'")?;
        let count: i64 = stmt.query_row([], |row| row.get(0))?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// Sums completed self-hosted runs and wall-clock minutes since `month_start` (UTC)
    /// without scanning `run_logs`.
    pub fn monthly_self_hosted_usage(
        &self,
        month_start: DateTime<Utc>,
    ) -> Result<(u64, f64), StoreError> {
        let conn = self.lock()?;
        // Pre-filter 1 day before month_start so any non-UTC RFC3339 offset still lands in range,
        // then enforce exact `finished >= month_start` after parsing.
        let sql_floor = (month_start - Duration::days(1)).to_rfc3339();
        let mut stmt = conn.prepare_cached(
            "
            SELECT started_at, finished_at
            FROM runs
            WHERE status = 'completed'
              AND assigned_worker IS NOT NULL
              AND started_at IS NOT NULL
              AND finished_at IS NOT NULL
              AND finished_at >= ?1
            ",
        )?;
        let mut rows = stmt.query(params![sql_floor])?;
        let mut run_count = 0u64;
        let mut total_ms = 0u128;
        while let Some(row) = rows.next()? {
            let started_raw: String = row.get(0)?;
            let finished_raw: String = row.get(1)?;
            let started = parse_dt(&started_raw)?;
            let finished = parse_dt(&finished_raw)?;
            if finished < month_start {
                continue;
            }
            run_count += 1;
            let elapsed_ms = (finished - started).num_milliseconds();
            if elapsed_ms > 0 {
                total_ms = total_ms.saturating_add(elapsed_ms as u128);
            }
        }
        let total_minutes = ((total_ms as f64 / 60_000.0) * 100.0).round() / 100.0;
        Ok((run_count, total_minutes))
    }

    /// Reads queued, running, recent completed runs, and total completed count under a single
    /// SQLite lock using cached statements for `GET /api/snapshot` and SSR boot.
    pub fn read_dashboard_runs(
        &self,
        active_limit: usize,
        recent_limit: usize,
    ) -> Result<DashboardRuns, StoreError> {
        let conn = self.lock()?;
        let status_sql = format!(
            "SELECT {RUN_COLUMNS} FROM runs WHERE status = ?1 ORDER BY created_at ASC LIMIT ?2"
        );
        let mut status_stmt = conn.prepare_cached(&status_sql)?;

        let mut queued = Vec::new();
        {
            let mut rows = status_stmt.query(params!["queued", active_limit as i64])?;
            while let Some(row) = rows.next()? {
                queued.push(row_to_stored_run(row)?.record);
            }
        }
        let mut running = Vec::new();
        {
            let mut rows = status_stmt.query(params!["running", active_limit as i64])?;
            while let Some(row) = rows.next()? {
                running.push(row_to_stored_run(row)?.record);
            }
        }

        let recent_sql = format!(
            "SELECT {RUN_COLUMNS} FROM runs WHERE status = 'completed' ORDER BY COALESCE(finished_at, created_at) DESC LIMIT ?1"
        );
        let mut recent_stmt = conn.prepare_cached(&recent_sql)?;
        let mut recent = Vec::with_capacity(recent_limit);
        {
            let mut rows = recent_stmt.query(params![recent_limit as i64])?;
            while let Some(row) = rows.next()? {
                recent.push(row_to_stored_run(row)?.record);
            }
        }

        let mut count_stmt =
            conn.prepare_cached("SELECT COUNT(*) FROM runs WHERE status = 'completed'")?;
        let count_i64: i64 = count_stmt.query_row([], |row| row.get(0))?;
        let total_completed = u64::try_from(count_i64).unwrap_or(0);

        let mut repo_stmt = conn.prepare_cached(
            "SELECT DISTINCT repo_full_name FROM runs WHERE status != 'queued' ORDER BY repo_full_name ASC",
        )?;
        let mut repo_rows = repo_stmt.query([])?;
        let mut filter_repos = Vec::new();
        while let Some(row) = repo_rows.next()? {
            filter_repos.push(row.get(0)?);
        }

        let mut worker_stmt = conn.prepare_cached(
            "SELECT DISTINCT assigned_worker FROM runs WHERE status != 'queued' AND assigned_worker IS NOT NULL ORDER BY assigned_worker ASC",
        )?;
        let mut worker_rows = worker_stmt.query([])?;
        let mut filter_workers = Vec::new();
        while let Some(row) = worker_rows.next()? {
            filter_workers.push(row.get(0)?);
        }

        Ok(DashboardRuns {
            queued,
            running,
            recent,
            total_completed,
            filter_repos,
            filter_workers,
        })
    }

    pub fn list_runs_filtered(&self, filter: &RunListFilter) -> Result<PagedRuns, StoreError> {
        let conn = self.lock()?;
        let mut clauses: Vec<String> = Vec::new();
        let mut bind_values: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(status) = filter.status.as_deref().filter(|s| !s.is_empty()) {
            match status {
                "running" | "queued" => {
                    bind_values.push(rusqlite::types::Value::Text(status.to_owned()));
                    clauses.push(format!("status = ?{}", bind_values.len()));
                }
                "success" | "failure" | "timed_out" | "cancelled" | "skipped"
                | "dispatched_github" => {
                    clauses.push("status = 'completed'".to_owned());
                    bind_values.push(rusqlite::types::Value::Text(status.to_owned()));
                    clauses.push(format!("conclusion = ?{}", bind_values.len()));
                }
                _ => {
                    clauses.push("1 = 0".to_owned());
                }
            }
        } else {
            clauses.push("status != 'queued'".to_owned());
        }

        if let Some(repo) = filter.repo.as_deref().filter(|s| !s.is_empty()) {
            bind_values.push(rusqlite::types::Value::Text(repo.to_owned()));
            clauses.push(format!("repo_full_name = ?{}", bind_values.len()));
        }

        if let Some(worker) = filter.worker.as_deref().filter(|s| !s.is_empty()) {
            if worker == "github" {
                clauses.push("conclusion = 'dispatched_github'".to_owned());
            } else {
                bind_values.push(rusqlite::types::Value::Text(worker.to_owned()));
                clauses.push(format!("assigned_worker = ?{}", bind_values.len()));
            }
        }

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };

        let count_sql = format!("SELECT COUNT(*) FROM runs {where_sql}");
        let mut count_stmt = conn.prepare_cached(&count_sql)?;
        let total_i64: i64 = count_stmt
            .query_row(rusqlite::params_from_iter(bind_values.iter()), |row| {
                row.get(0)
            })?;
        let total = u64::try_from(total_i64).unwrap_or(0);

        let limit = filter.limit.clamp(1, 200);
        let offset = filter.offset;
        let limit_idx = bind_values.len() + 1;
        let offset_idx = bind_values.len() + 2;
        bind_values.push(rusqlite::types::Value::Integer(limit as i64));
        bind_values.push(rusqlite::types::Value::Integer(offset as i64));

        let data_sql = format!(
            "SELECT {RUN_COLUMNS} FROM runs {where_sql} \
             ORDER BY CASE WHEN status = 'running' THEN 0 ELSE 1 END ASC, \
                      COALESCE(finished_at, created_at) DESC, id DESC \
             LIMIT ?{limit_idx} OFFSET ?{offset_idx}"
        );
        let mut stmt = conn.prepare_cached(&data_sql)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(bind_values.iter()))?;
        let mut runs = Vec::new();
        while let Some(row) = rows.next()? {
            runs.push(row_to_stored_run(row)?.record);
        }

        let mut repo_stmt = conn.prepare_cached(
            "SELECT DISTINCT repo_full_name FROM runs WHERE status != 'queued' ORDER BY repo_full_name ASC",
        )?;
        let mut repo_rows = repo_stmt.query([])?;
        let mut repos = Vec::new();
        while let Some(row) = repo_rows.next()? {
            repos.push(row.get(0)?);
        }

        let mut worker_stmt = conn.prepare_cached(
            "SELECT DISTINCT assigned_worker FROM runs WHERE status != 'queued' AND assigned_worker IS NOT NULL ORDER BY assigned_worker ASC",
        )?;
        let mut worker_rows = worker_stmt.query([])?;
        let mut workers = Vec::new();
        while let Some(row) = worker_rows.next()? {
            workers.push(row.get(0)?);
        }

        let has_more = (offset as u64).saturating_add(runs.len() as u64) < total;
        Ok(PagedRuns {
            runs,
            total,
            has_more,
            repos,
            workers,
        })
    }

    pub fn find_runs_in_concurrency_group(
        &self,
        group: &str,
        statuses: &[RunStatus],
    ) -> Result<Vec<StoredRun>, StoreError> {
        if statuses.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.lock()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {RUN_COLUMNS} FROM runs WHERE concurrency_group = ?1 ORDER BY created_at ASC"
        ))?;
        let mut rows = stmt.query(params![group])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let run = row_to_stored_run(row)?;
            if statuses.contains(&run.record.status) {
                out.push(run);
            }
        }
        Ok(out)
    }

    pub fn find_running_runs_for_worker(
        &self,
        worker_id: &str,
    ) -> Result<Vec<StoredRun>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {RUN_COLUMNS} FROM runs WHERE status = 'running' AND assigned_worker = ?1 ORDER BY created_at ASC"
        ))?;
        let mut rows = stmt.query(params![worker_id])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(row_to_stored_run(row)?);
        }
        Ok(out)
    }

    pub fn upsert_step(&self, run_id: Uuid, step: &StepRecord) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "
            INSERT INTO run_steps (run_id, step_index, command, exit_code, started_at, finished_at, duration_ms)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT(run_id, step_index) DO UPDATE SET
                command = CASE WHEN excluded.command != '' THEN excluded.command ELSE run_steps.command END,
                exit_code = COALESCE(excluded.exit_code, run_steps.exit_code),
                started_at = COALESCE(run_steps.started_at, excluded.started_at),
                finished_at = COALESCE(excluded.finished_at, run_steps.finished_at),
                duration_ms = COALESCE(excluded.duration_ms, run_steps.duration_ms)
            ",
            params![
                run_id.to_string(),
                step.step_index as i64,
                step.command,
                step.exit_code,
                step.started_at.map(|t| t.to_rfc3339()),
                step.finished_at.map(|t| t.to_rfc3339()),
                step.duration_ms.map(|d| d as i64),
            ],
        )?;
        Ok(())
    }

    pub fn list_steps(&self, run_id: Uuid) -> Result<Vec<StepRecord>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "
            SELECT step_index, command, exit_code, started_at, finished_at, duration_ms
            FROM run_steps
            WHERE run_id = ?1
            ORDER BY step_index ASC
            ",
        )?;
        let mut rows = stmt.query(params![run_id.to_string()])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let step_index: i64 = row.get(0)?;
            let started_at: Option<String> = row.get(3)?;
            let finished_at: Option<String> = row.get(4)?;
            let duration_ms: Option<i64> = row.get(5)?;
            out.push(StepRecord {
                step_index: usize::try_from(step_index).unwrap_or(0),
                command: row.get(1)?,
                exit_code: row.get(2)?,
                started_at: started_at.as_deref().map(parse_dt).transpose()?,
                finished_at: finished_at.as_deref().map(parse_dt).transpose()?,
                duration_ms: duration_ms.and_then(|d| u64::try_from(d).ok()),
            });
        }
        Ok(out)
    }

    pub fn run_exists(&self, run_id: Uuid) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached("SELECT 1 FROM runs WHERE id = ?1 LIMIT 1")?;
        let found: Option<i64> = stmt
            .query_row(params![run_id.to_string()], |row| row.get(0))
            .optional()?;
        Ok(found.is_some())
    }

    pub fn worker_owns_running_run(
        &self,
        worker_id: &str,
        run_id: Uuid,
    ) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "
            SELECT 1 FROM runs
            WHERE id = ?1 AND status = 'running' AND assigned_worker = ?2
            LIMIT 1
            ",
        )?;
        let owned: Option<i64> = stmt
            .query_row(params![run_id.to_string(), worker_id], |row| row.get(0))
            .optional()?;
        Ok(owned.is_some())
    }

    pub fn append_log(&self, line: &LogLineRecord) -> Result<(), StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "
            INSERT INTO run_logs (run_id, step_index, stream, seq, text, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ",
        )?;
        stmt.execute(params![
            line.run_id.to_string(),
            line.step_index as i64,
            log_stream_to_str(line.stream),
            line.seq as i64,
            line.text,
            line.created_at.to_rfc3339(),
        ])?;
        Ok(())
    }

    pub fn append_log_batch(&self, lines: &[LogLineRecord]) -> Result<(), StoreError> {
        if lines.is_empty() {
            return Ok(());
        }
        if lines.len() == 1 {
            return self.append_log(&lines[0]);
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        {
            let mut stmt = tx.prepare_cached(
                "
                INSERT INTO run_logs (run_id, step_index, stream, seq, text, created_at)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                ",
            )?;
            let mut cached_run_id: Option<(Uuid, String)> = None;
            let mut cached_ts: Option<(DateTime<Utc>, String)> = None;
            for line in lines {
                let run_id_str = match &cached_run_id {
                    Some((id, s)) if *id == line.run_id => s.as_str(),
                    _ => {
                        let s = line.run_id.to_string();
                        cached_run_id = Some((line.run_id, s));
                        cached_run_id
                            .as_ref()
                            .map(|(_, s)| s.as_str())
                            .unwrap_or("")
                    }
                };
                let ts_str = match &cached_ts {
                    Some((ts, s)) if *ts == line.created_at => s.as_str(),
                    _ => {
                        let s = line.created_at.to_rfc3339();
                        cached_ts = Some((line.created_at, s));
                        cached_ts.as_ref().map(|(_, s)| s.as_str()).unwrap_or("")
                    }
                };
                stmt.execute(params![
                    run_id_str,
                    line.step_index as i64,
                    log_stream_to_str(line.stream),
                    line.seq as i64,
                    line.text,
                    ts_str,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Returns the bytes charged to a run's logs and whether its truncation notice was written.
    pub fn log_usage(&self, run_id: Uuid) -> Result<(u64, bool), StoreError> {
        let conn = self.lock()?;
        let (bytes, truncated): (i64, bool) = conn.query_row(
            "
            SELECT COALESCE(SUM(MAX(octet_length(text), ?2)), 0),
                   COALESCE(MAX(stream = 'system' AND text = ?3), 0)
            FROM run_logs WHERE run_id = ?1
            ",
            params![
                run_id.to_string(),
                MIN_LOG_LINE_COST as i64,
                LOG_TRUNCATION_NOTICE
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok((u64::try_from(bytes).unwrap_or(0), truncated))
    }

    /// Deletes whole completed runs' logs, oldest first, until all logs fit in `max_bytes`.
    pub(crate) fn prune_logs_to_budget(&self, max_bytes: u64) -> Result<usize, StoreError> {
        let completed_oldest_first: Vec<(String, u64)>;
        let mut total: u64;
        {
            let conn = self.lock()?;
            // Skip the full scan while the whole database is smaller than the budget.
            let used_bytes: i64 = conn.query_row(
                "
                SELECT (p.page_count - f.freelist_count) * s.page_size
                FROM pragma_page_count() p, pragma_freelist_count() f, pragma_page_size() s
                ",
                [],
                |row| row.get(0),
            )?;
            if u64::try_from(used_bytes).unwrap_or(0) <= max_bytes {
                return Ok(0);
            }
            let mut stmt = conn.prepare(
                "
                SELECT l.run_id, SUM(MAX(octet_length(l.text), ?1)), r.status = 'completed'
                FROM run_logs l JOIN runs r ON r.id = l.run_id
                GROUP BY l.run_id
                ORDER BY COALESCE(r.finished_at, r.created_at) ASC
                ",
            )?;
            let mut rows = stmt.query(params![MIN_LOG_LINE_COST as i64])?;
            let mut candidates = Vec::new();
            total = 0;
            while let Some(row) = rows.next()? {
                let bytes = u64::try_from(row.get::<_, i64>(1)?).unwrap_or(0);
                total = total.saturating_add(bytes);
                if row.get(2)? {
                    candidates.push((row.get(0)?, bytes));
                }
            }
            completed_oldest_first = candidates;
        }

        let mut deleted = 0;
        for (run_id, bytes) in completed_oldest_first {
            if total <= max_bytes {
                break;
            }
            deleted += self
                .lock()?
                .execute("DELETE FROM run_logs WHERE run_id = ?1", params![run_id])?;
            total = total.saturating_sub(bytes);
        }
        Ok(deleted)
    }

    pub fn count_logs(&self, run_id: Uuid) -> Result<u64, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached("SELECT COUNT(*) FROM run_logs WHERE run_id = ?1")?;
        let count: i64 = stmt.query_row(params![run_id.to_string()], |row| row.get(0))?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    pub fn has_logs_before(&self, run_id: Uuid, seq: u64) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let mut stmt =
            conn.prepare_cached("SELECT 1 FROM run_logs WHERE run_id = ?1 AND seq < ?2 LIMIT 1")?;
        let found: Option<i64> = stmt
            .query_row(params![run_id.to_string(), seq as i64], |row| row.get(0))
            .optional()?;
        Ok(found.is_some())
    }

    /// Reads one log page + total count + `has_earlier` under a single SQLite lock and serializes
    /// directly from borrowed SQLite slices into JSON bytes with zero per-row heap allocations.
    pub fn read_logs_json_page(
        &self,
        run_id: Uuid,
        after_seq: Option<u64>,
        before_seq: Option<u64>,
        tail: bool,
        limit: usize,
    ) -> Result<Option<(Vec<u8>, u64, bool)>, StoreError> {
        let conn = self.lock()?;
        let run_id_str = run_id.to_string();
        let exists: Option<i64> = conn
            .prepare_cached("SELECT 1 FROM runs WHERE id = ?1 LIMIT 1")?
            .query_row(params![run_id_str], |row| row.get(0))
            .optional()?;
        if exists.is_none() {
            return Ok(None);
        }

        let total_i64: i64 = conn
            .prepare_cached("SELECT COUNT(*) FROM run_logs WHERE run_id = ?1")?
            .query_row(params![run_id_str], |row| row.get(0))?;
        let total = u64::try_from(total_i64).unwrap_or(0);

        let capped = limit.clamp(1, 25_000);
        let use_tail = tail || before_seq.is_some();
        let fetch_limit = if use_tail { capped + 1 } else { capped } as i64;
        let est_rows = capped.min(total as usize);
        let prefix = format!(r#"{{"runId":"{run_id_str}","stepIndex":"#);
        let prefix_bytes = prefix.as_bytes();

        if use_tail {
            let mut scratch = Vec::with_capacity(est_rows.saturating_mul(210));
            let mut offsets: Vec<(usize, usize)> = Vec::with_capacity(est_rows.saturating_add(1));
            let mut has_earlier = false;

            let mut encode_desc = |rows: &mut rusqlite::Rows<'_>| -> Result<(), StoreError> {
                while let Some(row) = rows.next()? {
                    if offsets.len() == capped {
                        has_earlier = true;
                        break;
                    }
                    let start = scratch.len();
                    write_log_row_json(&mut scratch, prefix_bytes, row)?;
                    offsets.push((start, scratch.len()));
                }
                Ok(())
            };

            if let Some(seq) = before_seq {
                let mut stmt = conn.prepare_cached(
                    "
                    SELECT step_index, stream, seq, text, created_at
                    FROM run_logs
                    WHERE run_id = ?1 AND seq < ?2
                    ORDER BY seq DESC, id DESC
                    LIMIT ?3
                    ",
                )?;
                let mut rows = stmt.query(params![run_id_str, seq as i64, fetch_limit])?;
                encode_desc(&mut rows)?;
            } else {
                let mut stmt = conn.prepare_cached(
                    "
                    SELECT step_index, stream, seq, text, created_at
                    FROM run_logs
                    WHERE run_id = ?1
                    ORDER BY seq DESC, id DESC
                    LIMIT ?2
                    ",
                )?;
                let mut rows = stmt.query(params![run_id_str, fetch_limit])?;
                encode_desc(&mut rows)?;
            }
            drop(conn);

            let mut buf = Vec::with_capacity(
                scratch
                    .len()
                    .saturating_add(offsets.len())
                    .saturating_add(4),
            );
            buf.push(b'[');
            for (idx, &(start, end)) in offsets.iter().rev().enumerate() {
                if idx > 0 {
                    buf.push(b',');
                }
                buf.extend_from_slice(&scratch[start..end]);
            }
            buf.push(b']');
            Ok(Some((buf, total, has_earlier)))
        } else {
            let mut buf = Vec::with_capacity(est_rows.saturating_mul(210).saturating_add(16));
            buf.push(b'[');
            let mut count = 0usize;
            let mut encode_asc = |rows: &mut rusqlite::Rows<'_>| -> Result<(), StoreError> {
                while let Some(row) = rows.next()? {
                    if count > 0 {
                        buf.push(b',');
                    }
                    write_log_row_json(&mut buf, prefix_bytes, row)?;
                    count += 1;
                }
                Ok(())
            };

            if let Some(seq) = after_seq {
                let mut stmt = conn.prepare_cached(
                    "
                    SELECT step_index, stream, seq, text, created_at
                    FROM run_logs
                    WHERE run_id = ?1 AND seq > ?2
                    ORDER BY seq ASC, id ASC
                    LIMIT ?3
                    ",
                )?;
                let mut rows = stmt.query(params![run_id_str, seq as i64, fetch_limit])?;
                encode_asc(&mut rows)?;
            } else {
                let mut stmt = conn.prepare_cached(
                    "
                    SELECT step_index, stream, seq, text, created_at
                    FROM run_logs
                    WHERE run_id = ?1
                    ORDER BY seq ASC, id ASC
                    LIMIT ?2
                    ",
                )?;
                let mut rows = stmt.query(params![run_id_str, fetch_limit])?;
                encode_asc(&mut rows)?;
            }
            drop(conn);
            buf.push(b']');
            Ok(Some((buf, total, false)))
        }
    }

    pub fn list_logs(
        &self,
        run_id: Uuid,
        after_seq: Option<u64>,
        limit: usize,
    ) -> Result<Vec<LogLineRecord>, StoreError> {
        let conn = self.lock()?;
        let capped = limit.clamp(1, 25_000) as i64;
        let mut out = Vec::new();
        if let Some(seq) = after_seq {
            let mut stmt = conn.prepare(
                "
                SELECT run_id, step_index, stream, seq, text, created_at
                FROM run_logs
                WHERE run_id = ?1 AND seq > ?2
                ORDER BY seq ASC, id ASC
                LIMIT ?3
                ",
            )?;
            let mut rows = stmt.query(params![run_id.to_string(), seq as i64, capped])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_log_line(row)?);
            }
        } else {
            let mut stmt = conn.prepare(
                "
                SELECT run_id, step_index, stream, seq, text, created_at
                FROM run_logs
                WHERE run_id = ?1
                ORDER BY seq ASC, id ASC
                LIMIT ?2
                ",
            )?;
            let mut rows = stmt.query(params![run_id.to_string(), capped])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_log_line(row)?);
            }
        }
        Ok(out)
    }

    pub fn list_logs_tail(
        &self,
        run_id: Uuid,
        before_seq: Option<u64>,
        limit: usize,
    ) -> Result<Vec<LogLineRecord>, StoreError> {
        let conn = self.lock()?;
        let capped = limit.clamp(1, 25_000) as i64;
        let mut out = Vec::new();
        if let Some(seq) = before_seq {
            let mut stmt = conn.prepare(
                "
                SELECT run_id, step_index, stream, seq, text, created_at
                FROM run_logs
                WHERE run_id = ?1 AND seq < ?2
                ORDER BY seq DESC, id DESC
                LIMIT ?3
                ",
            )?;
            let mut rows = stmt.query(params![run_id.to_string(), seq as i64, capped])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_log_line(row)?);
            }
        } else {
            let mut stmt = conn.prepare(
                "
                SELECT run_id, step_index, stream, seq, text, created_at
                FROM run_logs
                WHERE run_id = ?1
                ORDER BY seq DESC, id DESC
                LIMIT ?2
                ",
            )?;
            let mut rows = stmt.query(params![run_id.to_string(), capped])?;
            while let Some(row) = rows.next()? {
                out.push(row_to_log_line(row)?);
            }
        }
        out.reverse();
        Ok(out)
    }

    /// Fetches up to `limit` trailing log chunks for `failing_step` (in chronological order).
    /// When `failing_step` is `Some(idx)`, returns ONLY that step's logs (`Ok(None)` if silent)
    /// so an earlier passing step's output is never misattributed to a silent failure.
    /// When `failing_step` is `None` (no non-zero exit code recorded), falls back to the last
    /// step with non-empty log output.
    pub fn list_step_logs_tail(
        &self,
        run_id: Uuid,
        failing_step: Option<usize>,
        limit: usize,
    ) -> Result<Option<(usize, Vec<String>)>, StoreError> {
        let conn = self.lock()?;
        let run_id_str = run_id.to_string();
        let capped = limit.clamp(1, 5_000) as i64;

        let fetch_for_step = |step_idx: usize| -> Result<Vec<String>, StoreError> {
            let mut stmt = conn.prepare_cached(
                "
                SELECT text
                FROM run_logs
                WHERE run_id = ?1 AND step_index = ?2
                ORDER BY seq DESC, id DESC
                LIMIT ?3
                ",
            )?;
            let mut rows = stmt.query(params![run_id_str, step_idx as i64, capped])?;
            let mut lines = Vec::new();
            while let Some(row) = rows.next()? {
                lines.push(row.get::<_, String>(0)?);
            }
            lines.reverse();
            Ok(lines)
        };

        if let Some(step_idx) = failing_step {
            let lines = fetch_for_step(step_idx)?;
            return if lines.iter().any(|l| !l.trim().is_empty()) {
                Ok(Some((step_idx, lines)))
            } else {
                Ok(None)
            };
        }

        let mut last_step_stmt = conn.prepare_cached(
            "
            SELECT step_index
            FROM run_logs
            WHERE run_id = ?1
              AND TRIM(text, ' ' || char(9) || char(10) || char(13)) != ''
            ORDER BY seq DESC, id DESC
            LIMIT 1
            ",
        )?;
        let fallback_step: Option<i64> = last_step_stmt
            .query_row(params![run_id_str], |row| row.get(0))
            .optional()?;
        let Some(step_raw) = fallback_step else {
            return Ok(None);
        };
        let step_idx = usize::try_from(step_raw).unwrap_or(0);
        let lines = fetch_for_step(step_idx)?;
        if lines.iter().any(|l| !l.trim().is_empty()) {
            Ok(Some((step_idx, lines)))
        } else {
            Ok(None)
        }
    }

    /// Formats one raw log download page directly from borrowed SQLite text slices into a single
    /// byte buffer (zero per-row String allocations).
    pub fn read_logs_raw_chunk(
        &self,
        run_id: Uuid,
        after_cursor: Option<(u64, i64)>,
        limit: usize,
        steps: &[StepRecord],
        mut current_step: Option<usize>,
    ) -> Result<RawLogsChunk, StoreError> {
        let conn = self.lock()?;
        let capped = limit.clamp(1, 10_000) as i64;
        let mut buf = Vec::with_capacity((capped as usize).saturating_mul(96));
        let mut next_cursor = after_cursor;
        let mut row_count = 0usize;

        let mut format_rows = |rows: &mut rusqlite::Rows<'_>| -> Result<(), StoreError> {
            while let Some(row) = rows.next()? {
                let row_id: i64 = row.get(0)?;
                let seq_i64: i64 = row.get(1)?;
                let step_i64: i64 = row.get(2)?;
                let text = row_str(row, 3)?;
                let seq = u64::try_from(seq_i64).unwrap_or(0);
                let step_idx = usize::try_from(step_i64).unwrap_or(0);
                next_cursor = Some((seq, row_id));
                row_count += 1;

                if current_step != Some(step_idx) {
                    if current_step.is_some() {
                        buf.push(b'\n');
                    }
                    let cmd = steps
                        .iter()
                        .find(|s| s.step_index == step_idx)
                        .map(|s| s.command.as_str())
                        .filter(|c| !c.is_empty())
                        .unwrap_or("Setup");
                    buf.extend_from_slice(b"=== Step ");
                    push_u64(&mut buf, (step_idx + 1) as u64);
                    buf.extend_from_slice(b": ");
                    buf.extend_from_slice(cmd.as_bytes());
                    buf.extend_from_slice(b" ===\n");
                    current_step = Some(step_idx);
                }
                buf.extend_from_slice(text.as_bytes());
                if !text.ends_with('\n') {
                    buf.push(b'\n');
                }
            }
            Ok(())
        };

        if let Some((after_seq, after_id)) = after_cursor {
            let mut stmt = conn.prepare_cached(
                "
                SELECT id, seq, step_index, text
                FROM run_logs
                WHERE run_id = ?1 AND (seq, id) > (?2, ?3)
                ORDER BY seq ASC, id ASC
                LIMIT ?4
                ",
            )?;
            let mut rows = stmt.query(params![
                run_id.to_string(),
                after_seq as i64,
                after_id,
                capped
            ])?;
            format_rows(&mut rows)?;
        } else {
            let mut stmt = conn.prepare_cached(
                "
                SELECT id, seq, step_index, text
                FROM run_logs
                WHERE run_id = ?1
                ORDER BY seq ASC, id ASC
                LIMIT ?2
                ",
            )?;
            let mut rows = stmt.query(params![run_id.to_string(), capped])?;
            format_rows(&mut rows)?;
        }

        Ok(RawLogsChunk {
            bytes: buf,
            next_cursor,
            current_step,
            row_count,
        })
    }

    pub fn list_logs_raw_page(
        &self,
        run_id: Uuid,
        after_cursor: Option<(u64, i64)>,
        limit: usize,
    ) -> Result<Vec<(i64, u64, usize, String)>, StoreError> {
        let conn = self.lock()?;
        let capped = limit.clamp(1, 5_000) as i64;
        let mut out = Vec::with_capacity(capped as usize);
        if let Some((after_seq, after_id)) = after_cursor {
            let mut stmt = conn.prepare_cached(
                "
                SELECT id, seq, step_index, text
                FROM run_logs
                WHERE run_id = ?1 AND (seq, id) > (?2, ?3)
                ORDER BY seq ASC, id ASC
                LIMIT ?4
                ",
            )?;
            let mut rows = stmt.query(params![
                run_id.to_string(),
                after_seq as i64,
                after_id,
                capped
            ])?;
            while let Some(row) = rows.next()? {
                let id: i64 = row.get(0)?;
                let seq_raw: i64 = row.get(1)?;
                let step_raw: i64 = row.get(2)?;
                let text: String = row.get(3)?;
                out.push((
                    id,
                    u64::try_from(seq_raw).unwrap_or(0),
                    usize::try_from(step_raw).unwrap_or(0),
                    text,
                ));
            }
        } else {
            let mut stmt = conn.prepare_cached(
                "
                SELECT id, seq, step_index, text
                FROM run_logs
                WHERE run_id = ?1
                ORDER BY seq ASC, id ASC
                LIMIT ?2
                ",
            )?;
            let mut rows = stmt.query(params![run_id.to_string(), capped])?;
            while let Some(row) = rows.next()? {
                let id: i64 = row.get(0)?;
                let seq_raw: i64 = row.get(1)?;
                let step_raw: i64 = row.get(2)?;
                let text: String = row.get(3)?;
                out.push((
                    id,
                    u64::try_from(seq_raw).unwrap_or(0),
                    usize::try_from(step_raw).unwrap_or(0),
                    text,
                ));
            }
        }
        Ok(out)
    }

    pub fn insert_artifact(
        &self,
        run_id: Uuid,
        meta: &ArtifactMeta,
        rel_path: &str,
        created_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "
            INSERT INTO run_artifacts (run_id, name, rel_path, size_bytes, sha256, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT(run_id, name) DO UPDATE SET
                rel_path = excluded.rel_path,
                size_bytes = excluded.size_bytes,
                sha256 = excluded.sha256,
                created_at = excluded.created_at
            ",
            params![
                run_id.to_string(),
                meta.name,
                rel_path,
                meta.size_bytes as i64,
                meta.sha256,
                created_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn list_artifacts(&self, run_id: Uuid) -> Result<Vec<ArtifactMeta>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "
            SELECT name, size_bytes, sha256
            FROM run_artifacts
            WHERE run_id = ?1
            ORDER BY name ASC
            ",
        )?;
        let mut rows = stmt.query(params![run_id.to_string()])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let size_bytes: i64 = row.get(1)?;
            out.push(ArtifactMeta {
                name: row.get(0)?,
                size_bytes: u64::try_from(size_bytes).unwrap_or(0),
                sha256: row.get(2)?,
            });
        }
        Ok(out)
    }

    pub fn get_artifact(
        &self,
        run_id: Uuid,
        name: &str,
    ) -> Result<Option<StoredArtifact>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "
            SELECT name, rel_path, size_bytes, sha256, created_at
            FROM run_artifacts
            WHERE run_id = ?1 AND name = ?2
            ",
        )?;
        let mut rows = stmt.query(params![run_id.to_string(), name])?;
        if let Some(row) = rows.next()? {
            let size_bytes: i64 = row.get(2)?;
            let created_at_raw: String = row.get(4)?;
            Ok(Some(StoredArtifact {
                meta: ArtifactMeta {
                    name: row.get(0)?,
                    size_bytes: u64::try_from(size_bytes).unwrap_or(0),
                    sha256: row.get(3)?,
                },
                rel_path: row.get(1)?,
                created_at: parse_dt(&created_at_raw)?,
            }))
        } else {
            Ok(None)
        }
    }

    pub fn find_tested_tree(
        &self,
        repo_full_name: &str,
        tree_sha: &str,
        config_hash: &str,
    ) -> Result<Option<TestedTreeEntry>, StoreError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "
                SELECT run_id, created_at
                FROM tested_trees
                WHERE repo_full_name = ?1 AND tree_sha = ?2 AND config_hash = ?3
                ",
                params![repo_full_name, tree_sha, config_hash],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        match row {
            Some((run_id_raw, created_raw)) => Ok(Some(TestedTreeEntry {
                repo_full_name: repo_full_name.to_owned(),
                tree_sha: tree_sha.to_owned(),
                config_hash: config_hash.to_owned(),
                run_id: parse_uuid(&run_id_raw)?,
                created_at: parse_dt(&created_raw)?,
            })),
            None => Ok(None),
        }
    }

    pub fn record_tested_tree(
        &self,
        repo_full_name: &str,
        tree_sha: &str,
        config_hash: &str,
        run_id: Uuid,
        created_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "
            INSERT INTO tested_trees (repo_full_name, tree_sha, config_hash, run_id, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(repo_full_name, tree_sha, config_hash) DO UPDATE SET
                run_id = excluded.run_id,
                created_at = excluded.created_at
            ",
            params![
                repo_full_name,
                tree_sha,
                config_hash,
                run_id.to_string(),
                created_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn upsert_worker_control(&self, control: &WorkerControlRecord) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "
            INSERT INTO worker_controls (worker_id, mode, reason, updated_at)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(worker_id) DO UPDATE SET
                mode = excluded.mode,
                reason = excluded.reason,
                updated_at = excluded.updated_at
            ",
            params![
                control.worker_id,
                control_mode_to_str(control.mode),
                control.reason,
                control.updated_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn get_worker_control(
        &self,
        worker_id: &str,
    ) -> Result<Option<WorkerControlRecord>, StoreError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "
                SELECT worker_id, mode, reason, updated_at
                FROM worker_controls
                WHERE worker_id = ?1
                ",
                params![worker_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?;
        match row {
            Some((id, mode_raw, reason, updated_raw)) => Ok(Some(WorkerControlRecord {
                worker_id: id,
                mode: parse_control_mode(&mode_raw)?,
                reason,
                updated_at: parse_dt(&updated_raw)?,
            })),
            None => Ok(None),
        }
    }

    pub fn list_worker_controls(&self) -> Result<Vec<WorkerControlRecord>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT worker_id, mode, reason, updated_at FROM worker_controls ORDER BY worker_id ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let mode_raw: String = row.get(1)?;
            let updated_raw: String = row.get(3)?;
            out.push(WorkerControlRecord {
                worker_id: row.get(0)?,
                mode: parse_control_mode(&mode_raw)?,
                reason: row.get(2)?,
                updated_at: parse_dt(&updated_raw)?,
            });
        }
        Ok(out)
    }

    pub fn upsert_repo_schedule(&self, sched: &RepoScheduleRecord) -> Result<(), StoreError> {
        let conn = self.lock()?;
        // Each repository manifest defines at most one active schedule; drop stale branch rows.
        conn.execute(
            "DELETE FROM repo_schedules WHERE repo_full_name = ?1 AND branch != ?2",
            params![sched.repo_full_name, sched.branch],
        )?;
        conn.execute(
            "
            INSERT INTO repo_schedules (
                repo_full_name, installation_id, branch, clone_url, cron_expr, config_json, last_triggered_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT(repo_full_name, branch) DO UPDATE SET
                installation_id = COALESCE(excluded.installation_id, repo_schedules.installation_id),
                clone_url = CASE WHEN excluded.clone_url != '' THEN excluded.clone_url ELSE repo_schedules.clone_url END,
                cron_expr = excluded.cron_expr,
                config_json = excluded.config_json
            ",
            params![
                sched.repo_full_name,
                sched.installation_id.map(|v| v as i64),
                sched.branch,
                sched.clone_url,
                sched.cron_expr,
                sched.config_json,
                sched.last_triggered_at.map(|t| t.to_rfc3339()),
            ],
        )?;
        Ok(())
    }

    pub fn delete_repo_schedule(&self, repo_full_name: &str) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM repo_schedules WHERE repo_full_name = ?1",
            params![repo_full_name],
        )?;
        Ok(())
    }

    pub fn delete_repo_schedule_for_branch(
        &self,
        repo_full_name: &str,
        branch: &str,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM repo_schedules WHERE repo_full_name = ?1 AND branch = ?2",
            params![repo_full_name, branch],
        )?;
        Ok(())
    }

    pub fn list_repo_schedules(&self) -> Result<Vec<RepoScheduleRecord>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "
            SELECT repo_full_name, installation_id, branch, clone_url, cron_expr, config_json, last_triggered_at
            FROM repo_schedules
            ORDER BY repo_full_name ASC, branch ASC
            ",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let inst_id: Option<i64> = row.get(1)?;
            let last_raw: Option<String> = row.get(6)?;
            out.push(RepoScheduleRecord {
                repo_full_name: row.get(0)?,
                installation_id: inst_id.and_then(|v| u64::try_from(v).ok()),
                branch: row.get(2)?,
                clone_url: row.get(3)?,
                cron_expr: row.get(4)?,
                config_json: row.get(5)?,
                last_triggered_at: last_raw.as_deref().map(parse_dt).transpose()?,
            });
        }
        Ok(out)
    }

    pub fn update_schedule_last_triggered(
        &self,
        repo_full_name: &str,
        branch: &str,
        triggered_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "
            UPDATE repo_schedules
            SET last_triggered_at = ?3
            WHERE repo_full_name = ?1 AND branch = ?2
            ",
            params![repo_full_name, branch, triggered_at.to_rfc3339()],
        )?;
        Ok(())
    }

    /// Atomically updates the last concluded status for `(repo_full_name, event_scope)` unless
    /// the completing run is stale relative to a newer recorded run.
    pub fn record_repo_notify_state(
        &self,
        input: &NotifyStateInput<'_>,
    ) -> Result<NotifyStateUpdate, StoreError> {
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existing: Option<(String, String, String)> = tx
            .query_row(
                "
                SELECT last_conclusion, last_run_created_at, last_commit_sha
                FROM repo_notify_states
                WHERE repo_full_name = ?1 AND event_scope = ?2
                ",
                params![input.repo_full_name, input.event_scope],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;

        let mut effective_created_at = input.run_created_at;
        let previous = match existing {
            Some((prev_conclusion_raw, prev_created_raw, prev_commit_sha)) => {
                let prev_conclusion = parse_conclusion(&prev_conclusion_raw)?;
                if !prev_created_raw.is_empty() {
                    let prev_ts = parse_dt(&prev_created_raw)?;
                    let same_commit =
                        !prev_commit_sha.is_empty() && input.commit_sha == prev_commit_sha;
                    if input.run_created_at < prev_ts {
                        if input.is_rerun && same_commit {
                            effective_created_at = prev_ts;
                        } else {
                            return Ok(NotifyStateUpdate::IgnoredStale);
                        }
                    } else if input.is_rerun
                        && input.run_created_at == prev_ts
                        && !prev_commit_sha.is_empty()
                        && !same_commit
                    {
                        return Ok(NotifyStateUpdate::IgnoredStale);
                    }
                }
                Some(prev_conclusion)
            }
            None => None,
        };

        tx.execute(
            "
            INSERT INTO repo_notify_states (
                repo_full_name, event_scope, last_conclusion, run_id, updated_at,
                last_run_created_at, last_commit_sha
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT(repo_full_name, event_scope) DO UPDATE SET
                last_conclusion = excluded.last_conclusion,
                run_id = excluded.run_id,
                updated_at = excluded.updated_at,
                last_run_created_at = excluded.last_run_created_at,
                last_commit_sha = excluded.last_commit_sha
            ",
            params![
                input.repo_full_name,
                input.event_scope,
                conclusion_to_str(input.conclusion),
                input.run_id.to_string(),
                input.updated_at.to_rfc3339(),
                effective_created_at.to_rfc3339(),
                input.commit_sha,
            ],
        )?;
        tx.commit()?;
        Ok(NotifyStateUpdate::Recorded { previous })
    }

    pub fn get_repo_notify_state(
        &self,
        repo_full_name: &str,
        event_scope: &str,
    ) -> Result<Option<RunConclusion>, StoreError> {
        let conn = self.lock()?;
        let raw: Option<String> = conn
            .query_row(
                "
                SELECT last_conclusion
                FROM repo_notify_states
                WHERE repo_full_name = ?1 AND event_scope = ?2
                ",
                params![repo_full_name, event_scope],
                |row| row.get(0),
            )
            .optional()?;
        raw.as_deref().map(parse_conclusion).transpose()
    }

    /// Finds the earliest original creation timestamp (and persisted default branch, if any)
    /// among prior runs for `(repo_full_name, event_kind, ref_name, commit_sha)`.
    pub fn find_earliest_run_origin(
        &self,
        repo_full_name: &str,
        event_kind: &TriggerKind,
        ref_name: &str,
        commit_sha: &str,
    ) -> Result<Option<RunOriginInfo>, StoreError> {
        let conn = self.lock()?;
        let event_kind_json = to_json_string(event_kind)?;
        let mut stmt = conn.prepare_cached(
            "
            SELECT COALESCE(origin_created_at, created_at), default_branch
            FROM runs
            WHERE repo_full_name = ?1
              AND event_kind = ?2
              AND ref_name = ?3
              AND commit_sha = ?4
            ",
        )?;
        let mut rows = stmt.query(params![
            repo_full_name,
            event_kind_json,
            ref_name,
            commit_sha
        ])?;
        let mut earliest: Option<RunOriginInfo> = None;
        while let Some(row) = rows.next()? {
            let ts_raw: String = row.get(0)?;
            let ts = parse_dt(&ts_raw)?;
            let def_branch: Option<String> = row.get(1)?;
            match &mut earliest {
                Some(best) => {
                    if ts < best.origin_created_at {
                        best.origin_created_at = ts;
                        if def_branch.is_some() {
                            best.default_branch = def_branch;
                        }
                    } else if best.default_branch.is_none() && def_branch.is_some() {
                        best.default_branch = def_branch;
                    }
                }
                None => {
                    earliest = Some(RunOriginInfo {
                        origin_created_at: ts,
                        default_branch: def_branch,
                    });
                }
            }
        }
        Ok(earliest)
    }

    /// Whether another commit pushed to `ref_name` after `origin` already has a deploy run, in
    /// which case deploying this older commit would roll the target back.
    pub fn has_newer_push_deploy(
        &self,
        repo_full_name: &str,
        ref_name: &str,
        commit_sha: &str,
        origin: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare_cached(
            "
            SELECT COALESCE(origin_created_at, created_at)
            FROM runs
            WHERE repo_full_name = ?1 AND ref_name = ?2 AND commit_sha != ?3
              AND event_kind = ?4 AND is_deploy = 1
            ",
        )?;
        let mut rows = stmt.query(params![
            repo_full_name,
            ref_name,
            commit_sha,
            to_json_string(&TriggerKind::Push)?,
        ])?;
        while let Some(row) = rows.next()? {
            if parse_dt(row_str(row, 0)?)? > origin {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether a push or pull request webhook already ran this exact ref and commit.
    pub fn has_trusted_branch_run(
        &self,
        repo_full_name: &str,
        ref_name: &str,
        commit_sha: &str,
    ) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let found: Option<i64> = conn
            .query_row(
                "
                SELECT 1 FROM runs
                WHERE repo_full_name = ?1 AND ref_name = ?2 AND commit_sha = ?3
                  AND installation_id IS NOT NULL AND event_kind != ?4
                LIMIT 1
                ",
                params![
                    repo_full_name,
                    ref_name,
                    commit_sha,
                    to_json_string(&TriggerKind::Manual)?,
                ],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Records a webhook delivery ID, returning `false` if it was already recorded.
    pub fn try_record_webhook_delivery(
        &self,
        delivery_id: &str,
        received_at: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let rows = self.lock()?.execute(
            "INSERT OR IGNORE INTO webhook_deliveries (delivery_id, received_at) VALUES (?1, ?2)",
            params![delivery_id, received_at.to_rfc3339()],
        )?;
        Ok(rows == 1)
    }

    /// Forgets a delivery whose processing failed, so GitHub can redeliver it.
    pub fn forget_webhook_delivery(&self, delivery_id: &str) -> Result<(), StoreError> {
        self.lock()?.execute(
            "DELETE FROM webhook_deliveries WHERE delivery_id = ?1",
            params![delivery_id],
        )?;
        Ok(())
    }

    /// Whether a verified push webhook already authorized a deploy for this exact ref and commit.
    pub fn has_authorized_push_deploy(
        &self,
        repo_full_name: &str,
        ref_name: &str,
        commit_sha: &str,
    ) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let found: Option<i64> = conn
            .query_row(
                "
                SELECT 1 FROM runs
                WHERE repo_full_name = ?1 AND ref_name = ?2 AND commit_sha = ?3
                  AND event_kind = ?4 AND (is_deploy = 1 OR pending_deploy_json IS NOT NULL)
                LIMIT 1
                ",
                params![
                    repo_full_name,
                    ref_name,
                    commit_sha,
                    to_json_string(&TriggerKind::Push)?,
                ],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn latest_installation_id(&self, repo_full_name: &str) -> Result<Option<u64>, StoreError> {
        let conn = self.lock()?;
        let id: Option<i64> = conn
            .query_row(
                "
                SELECT installation_id FROM runs
                WHERE repo_full_name = ?1 COLLATE NOCASE AND installation_id IS NOT NULL
                ORDER BY created_at DESC
                LIMIT 1
                ",
                params![repo_full_name],
                |row| row.get(0),
            )
            .optional()?;
        Ok(id.and_then(|v| u64::try_from(v).ok()))
    }

    pub fn upsert_secret(
        &self,
        meta: &SecretMetadata,
        secret: &EncryptedSecret,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "
            INSERT INTO repo_secrets (scope, name, nonce, ciphertext, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(scope, name) DO UPDATE SET
                nonce = excluded.nonce,
                ciphertext = excluded.ciphertext,
                updated_at = excluded.updated_at
            ",
            params![
                meta.scope,
                meta.name,
                secret.nonce,
                secret.ciphertext,
                meta.updated_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn get_secret(
        &self,
        scope: &str,
        name: &str,
    ) -> Result<Option<EncryptedSecret>, StoreError> {
        let conn = self.lock()?;
        Ok(conn
            .query_row(
                "SELECT nonce, ciphertext FROM repo_secrets WHERE scope = ?1 AND name = ?2",
                params![scope, name],
                |row| {
                    Ok(EncryptedSecret {
                        nonce: row.get(0)?,
                        ciphertext: row.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn list_secrets(&self, scope: Option<&str>) -> Result<Vec<SecretMetadata>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "
            SELECT scope, name, updated_at FROM repo_secrets
            WHERE ?1 IS NULL OR scope = ?1
            ORDER BY scope ASC, name ASC
            ",
        )?;
        let mut rows = stmt.query(params![scope])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(SecretMetadata {
                scope: row.get(0)?,
                name: row.get(1)?,
                updated_at: parse_dt(row_str(row, 2)?)?,
            });
        }
        Ok(out)
    }

    pub fn delete_secret(&self, scope: &str, name: &str) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let rows = conn.execute(
            "DELETE FROM repo_secrets WHERE scope = ?1 AND name = ?2",
            params![scope, name],
        )?;
        Ok(rows == 1)
    }

    /// Prunes expired logs, artifacts and webhook deliveries, then enforces the total log budget
    /// and `max_artifacts_bytes` (strictly inside `artifacts_dir`, never following symlinks).
    pub fn prune_retention(
        &self,
        artifacts_dir: &Path,
        log_retention_days: u32,
        artifact_retention_days: u32,
        max_artifacts_bytes: u64,
        now: DateTime<Utc>,
    ) -> Result<PruneReport, StoreError> {
        let mut report = PruneReport::default();

        let log_cutoff = (now - Duration::days(i64::from(log_retention_days))).to_rfc3339();
        let artifact_cutoff =
            (now - Duration::days(i64::from(artifact_retention_days))).to_rfc3339();

        let expired_artifacts: Vec<(i64, String, u64)>;
        {
            let conn = self.lock()?;
            report.deleted_logs = conn.execute(
                "DELETE FROM run_logs WHERE created_at < ?1",
                params![log_cutoff],
            )?;
            conn.execute(
                "DELETE FROM webhook_deliveries WHERE received_at < ?1",
                params![(now - Duration::days(WEBHOOK_DELIVERY_RETENTION_DAYS)).to_rfc3339()],
            )?;

            let mut stmt = conn.prepare(
                "
                SELECT id, rel_path, size_bytes
                FROM run_artifacts
                WHERE created_at < ?1
                ORDER BY created_at ASC, id ASC
                ",
            )?;
            let mut rows = stmt.query(params![artifact_cutoff])?;
            let mut list = Vec::new();
            while let Some(row) = rows.next()? {
                let id: i64 = row.get(0)?;
                let rel_path: String = row.get(1)?;
                let size_bytes: i64 = row.get(2)?;
                list.push((id, rel_path, u64::try_from(size_bytes).unwrap_or(0)));
            }
            expired_artifacts = list;
        }
        report.deleted_logs += self.prune_logs_to_budget(MAX_TOTAL_LOG_BYTES)?;

        for (id, rel_path, size_bytes) in expired_artifacts {
            if safe_remove_artifact_file(artifacts_dir, &rel_path) {
                let conn = self.lock()?;
                conn.execute("DELETE FROM run_artifacts WHERE id = ?1", params![id])?;
                report.deleted_artifacts += 1;
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(size_bytes);
            }
        }

        // Enforce total byte budget across remaining artifacts (oldest first).
        let remaining: Vec<(i64, String, u64)> = {
            let conn = self.lock()?;
            let mut stmt = conn.prepare(
                "
                SELECT id, rel_path, size_bytes
                FROM run_artifacts
                ORDER BY created_at ASC, id ASC
                ",
            )?;
            let mut rows = stmt.query([])?;
            let mut list = Vec::new();
            while let Some(row) = rows.next()? {
                let id: i64 = row.get(0)?;
                let rel_path: String = row.get(1)?;
                let size_bytes: i64 = row.get(2)?;
                list.push((id, rel_path, u64::try_from(size_bytes).unwrap_or(0)));
            }
            list
        };

        let mut total_bytes: u64 = remaining
            .iter()
            .fold(0u64, |acc, (_, _, sz)| acc.saturating_add(*sz));

        for (id, rel_path, size_bytes) in remaining {
            if total_bytes <= max_artifacts_bytes {
                break;
            }
            if safe_remove_artifact_file(artifacts_dir, &rel_path) {
                let conn = self.lock()?;
                conn.execute("DELETE FROM run_artifacts WHERE id = ?1", params![id])?;
                total_bytes = total_bytes.saturating_sub(size_bytes);
                report.deleted_artifacts += 1;
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(size_bytes);
            }
        }

        cleanup_empty_artifact_subdirs(artifacts_dir);
        Ok(report)
    }
}

/// Resolves a relative artifact path strictly within `artifacts_dir` and ensures no path component
/// is a symlink or traversal segment (`..`, root, prefix).
pub fn resolve_safe_artifact_path(artifacts_dir: &Path, rel_path: &str) -> Option<PathBuf> {
    let base_meta = std::fs::symlink_metadata(artifacts_dir).ok()?;
    if base_meta.file_type().is_symlink() || !base_meta.is_dir() {
        return None;
    }

    let rel = Path::new(rel_path);
    let mut current = artifacts_dir.to_path_buf();
    let mut component_count = 0usize;
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => {
                component_count += 1;
                current.push(part);
                if let Ok(meta) = std::fs::symlink_metadata(&current)
                    && meta.file_type().is_symlink()
                {
                    return None;
                }
            }
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => return None,
        }
    }
    if component_count == 0 {
        return None;
    }
    Some(current)
}

fn safe_remove_artifact_file(artifacts_dir: &Path, rel_path: &str) -> bool {
    let Some(target) = resolve_safe_artifact_path(artifacts_dir, rel_path) else {
        obs::log_event(
            "prune_skip_unsafe_path",
            "store",
            &format!("refused unsafe or symlinked artifact path '{rel_path}'"),
        );
        return false;
    };
    let meta = match std::fs::symlink_metadata(&target) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return true,
        Err(err) => {
            obs::report_error("prune_stat_artifact", "store", rel_path, &err);
            return false;
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        obs::log_event(
            "prune_skip_non_file",
            "store",
            &format!("refused non-regular artifact path '{rel_path}'"),
        );
        return false;
    }
    match std::fs::remove_file(&target) {
        Ok(()) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
        Err(err) => {
            obs::report_error("prune_remove_artifact", "store", rel_path, &err);
            false
        }
    }
}

fn cleanup_empty_artifact_subdirs(artifacts_dir: &Path) {
    let Ok(base_meta) = std::fs::symlink_metadata(artifacts_dir) else {
        return;
    };
    if base_meta.file_type().is_symlink() || !base_meta.is_dir() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(artifacts_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        if let Ok(mut inner) = std::fs::read_dir(&path)
            && inner.next().is_none()
        {
            let _ = std::fs::remove_dir(&path);
        }
    }
}

const RUN_COLUMNS: &str = "
    id, repo_full_name, installation_id, event_kind, ref_name, pr_number,
    commit_sha, tree_sha, base_sha, clone_url, is_draft,
    check_name, check_run_id, tier, os_requirement_json, tools_json,
    shell, steps_json, timeout_minutes, fallback_json, artifacts_cfg_json,
    tested_tree_skip, config_hash, concurrency_group, status, conclusion,
    assigned_worker, target_override, routing_json, summary,
    created_at, started_at, finished_at, plan_hash, trusted_for_tested_tree,
    concurrency_policy, fallback_error, default_branch, origin_created_at, env_json,
    is_deploy, deploy_secrets_json, pending_deploy_json
";

fn run_migrations(conn: &Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS runs (
            id TEXT PRIMARY KEY,
            repo_full_name TEXT NOT NULL,
            installation_id INTEGER,
            event_kind TEXT NOT NULL,
            ref_name TEXT NOT NULL,
            pr_number INTEGER,
            commit_sha TEXT NOT NULL,
            tree_sha TEXT,
            base_sha TEXT,
            clone_url TEXT NOT NULL,
            is_draft INTEGER NOT NULL DEFAULT 0,
            check_name TEXT NOT NULL,
            check_run_id INTEGER,
            tier TEXT NOT NULL,
            os_requirement_json TEXT NOT NULL,
            tools_json TEXT NOT NULL,
            shell TEXT NOT NULL,
            steps_json TEXT NOT NULL,
            timeout_minutes INTEGER NOT NULL,
            fallback_json TEXT NOT NULL,
            artifacts_cfg_json TEXT NOT NULL,
            tested_tree_skip INTEGER NOT NULL DEFAULT 0,
            config_hash TEXT NOT NULL,
            concurrency_group TEXT NOT NULL,
            status TEXT NOT NULL,
            conclusion TEXT,
            assigned_worker TEXT,
            target_override TEXT,
            routing_json TEXT,
            summary TEXT,
            created_at TEXT NOT NULL,
            started_at TEXT,
            finished_at TEXT,
            plan_hash TEXT NOT NULL DEFAULT '',
            trusted_for_tested_tree INTEGER NOT NULL DEFAULT 0,
            concurrency_policy TEXT NOT NULL DEFAULT '',
            fallback_error TEXT,
            default_branch TEXT,
            origin_created_at TEXT,
            env_json TEXT NOT NULL DEFAULT '{}',
            is_deploy INTEGER NOT NULL DEFAULT 0,
            deploy_secrets_json TEXT NOT NULL DEFAULT '[]',
            pending_deploy_json TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_runs_status_created ON runs(status, created_at);
        CREATE INDEX IF NOT EXISTS idx_runs_status_sort ON runs(status, COALESCE(finished_at, created_at) DESC, id DESC);
        CREATE INDEX IF NOT EXISTS idx_runs_repo_sort ON runs(repo_full_name, status, COALESCE(finished_at, created_at) DESC);
        CREATE INDEX IF NOT EXISTS idx_runs_concurrency ON runs(concurrency_group, status);
        CREATE INDEX IF NOT EXISTS idx_runs_worker_status ON runs(assigned_worker, status);

        CREATE TABLE IF NOT EXISTS run_steps (
            run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
            step_index INTEGER NOT NULL,
            command TEXT NOT NULL,
            exit_code INTEGER,
            started_at TEXT,
            finished_at TEXT,
            duration_ms INTEGER,
            PRIMARY KEY (run_id, step_index)
        );

        CREATE TABLE IF NOT EXISTS run_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
            step_index INTEGER NOT NULL,
            stream TEXT NOT NULL,
            seq INTEGER NOT NULL,
            text TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_run_logs_run_seq ON run_logs(run_id, seq, id);
        CREATE INDEX IF NOT EXISTS idx_run_logs_run_step_seq ON run_logs(run_id, step_index, seq DESC, id DESC);
        CREATE INDEX IF NOT EXISTS idx_run_logs_created ON run_logs(created_at);

        CREATE TABLE IF NOT EXISTS run_artifacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            rel_path TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE (run_id, name)
        );
        CREATE INDEX IF NOT EXISTS idx_run_artifacts_created ON run_artifacts(created_at);

        CREATE TABLE IF NOT EXISTS tested_trees (
            repo_full_name TEXT NOT NULL,
            tree_sha TEXT NOT NULL,
            config_hash TEXT NOT NULL,
            run_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (repo_full_name, tree_sha, config_hash)
        );

        CREATE TABLE IF NOT EXISTS repo_schedules (
            repo_full_name TEXT NOT NULL,
            installation_id INTEGER,
            branch TEXT NOT NULL,
            clone_url TEXT NOT NULL DEFAULT '',
            cron_expr TEXT NOT NULL,
            config_json TEXT NOT NULL,
            last_triggered_at TEXT,
            PRIMARY KEY (repo_full_name, branch)
        );

        CREATE TABLE IF NOT EXISTS worker_controls (
            worker_id TEXT PRIMARY KEY,
            mode TEXT NOT NULL,
            reason TEXT,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS repo_notify_states (
            repo_full_name TEXT NOT NULL,
            event_scope TEXT NOT NULL,
            last_conclusion TEXT NOT NULL,
            run_id TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            last_run_created_at TEXT NOT NULL DEFAULT '',
            last_commit_sha TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (repo_full_name, event_scope)
        );

        CREATE TABLE IF NOT EXISTS repo_secrets (
            scope TEXT NOT NULL,
            name TEXT NOT NULL,
            nonce BLOB NOT NULL,
            ciphertext BLOB NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (scope, name)
        );

        CREATE TABLE IF NOT EXISTS webhook_deliveries (
            delivery_id TEXT PRIMARY KEY,
            received_at TEXT NOT NULL
        );
        ",
    )?;
    ensure_runs_columns(conn)?;
    ensure_repo_notify_states_columns(conn)?;
    Ok(())
}

fn ensure_runs_columns(conn: &Connection) -> Result<(), StoreError> {
    let mut existing = std::collections::HashSet::new();
    let mut stmt = conn.prepare("PRAGMA table_info(runs)")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let col_name: String = row.get(1)?;
        existing.insert(col_name);
    }
    if !existing.contains("plan_hash") {
        conn.execute(
            "ALTER TABLE runs ADD COLUMN plan_hash TEXT NOT NULL DEFAULT ''",
            [],
        )?;
    }
    if !existing.contains("trusted_for_tested_tree") {
        conn.execute(
            "ALTER TABLE runs ADD COLUMN trusted_for_tested_tree INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    if !existing.contains("concurrency_policy") {
        conn.execute(
            "ALTER TABLE runs ADD COLUMN concurrency_policy TEXT NOT NULL DEFAULT ''",
            [],
        )?;
    }
    if !existing.contains("fallback_error") {
        conn.execute("ALTER TABLE runs ADD COLUMN fallback_error TEXT", [])?;
    }
    if !existing.contains("default_branch") {
        conn.execute("ALTER TABLE runs ADD COLUMN default_branch TEXT", [])?;
    }
    if !existing.contains("origin_created_at") {
        conn.execute("ALTER TABLE runs ADD COLUMN origin_created_at TEXT", [])?;
    }
    if !existing.contains("env_json") {
        conn.execute(
            "ALTER TABLE runs ADD COLUMN env_json TEXT NOT NULL DEFAULT '{}'",
            [],
        )?;
    }
    if !existing.contains("is_deploy") {
        conn.execute(
            "ALTER TABLE runs ADD COLUMN is_deploy INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    if !existing.contains("deploy_secrets_json") {
        conn.execute(
            "ALTER TABLE runs ADD COLUMN deploy_secrets_json TEXT NOT NULL DEFAULT '[]'",
            [],
        )?;
    }
    if !existing.contains("pending_deploy_json") {
        conn.execute("ALTER TABLE runs ADD COLUMN pending_deploy_json TEXT", [])?;
    }
    Ok(())
}

fn ensure_repo_notify_states_columns(conn: &Connection) -> Result<(), StoreError> {
    let mut existing = std::collections::HashSet::new();
    let mut stmt = conn.prepare("PRAGMA table_info(repo_notify_states)")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let col_name: String = row.get(1)?;
        existing.insert(col_name);
    }
    if !existing.contains("last_run_created_at") {
        conn.execute(
            "ALTER TABLE repo_notify_states ADD COLUMN last_run_created_at TEXT NOT NULL DEFAULT ''",
            [],
        )?;
    }
    if !existing.contains("last_commit_sha") {
        conn.execute(
            "ALTER TABLE repo_notify_states ADD COLUMN last_commit_sha TEXT NOT NULL DEFAULT ''",
            [],
        )?;
    }
    Ok(())
}

fn row_to_stored_run(row: &rusqlite::Row<'_>) -> Result<StoredRun, StoreError> {
    let id_raw: String = row.get(0)?;
    let installation_id: Option<i64> = row.get(2)?;
    let event_kind_raw: String = row.get(3)?;
    let pr_number: Option<i64> = row.get(5)?;
    let is_draft: i32 = row.get(10)?;
    let check_run_id: Option<i64> = row.get(12)?;
    let tier_raw: String = row.get(13)?;
    let os_req_json: String = row.get(14)?;
    let tools_json: String = row.get(15)?;
    let shell_raw: String = row.get(16)?;
    let steps_json: String = row.get(17)?;
    let timeout_minutes: i64 = row.get(18)?;
    let fallback_json: String = row.get(19)?;
    let artifacts_cfg_json: String = row.get(20)?;
    let tested_tree_skip: i32 = row.get(21)?;
    let status_raw: String = row.get(24)?;
    let conclusion_raw: Option<String> = row.get(25)?;
    let routing_json: Option<String> = row.get(28)?;
    let created_raw: String = row.get(30)?;
    let started_raw: Option<String> = row.get(31)?;
    let finished_raw: Option<String> = row.get(32)?;
    let stored_plan_hash: String = row.get(33)?;
    let trusted_for_tested_tree: i32 = row.get(34)?;
    let concurrency_raw: String = row.get(35)?;
    let fallback_error: Option<String> = row.get(36)?;
    let default_branch: Option<String> = row.get(37)?;
    let origin_created_raw: Option<String> = row.get(38)?;
    let env_json: String = row.get(39)?;
    let is_deploy: i32 = row.get(40)?;
    let deploy_secrets_json: String = row.get(41)?;
    let pending_deploy_json: Option<String> = row.get(42)?;

    let event_kind: TriggerKind = serde_json::from_str(&event_kind_raw)?;
    let concurrency = if concurrency_raw.is_empty() {
        match event_kind {
            TriggerKind::PullRequest => ConcurrencyPolicy::CancelInProgress,
            TriggerKind::Push | TriggerKind::Schedule | TriggerKind::Manual => {
                ConcurrencyPolicy::QueueLatest
            }
        }
    } else {
        serde_json::from_str(&concurrency_raw)?
    };
    let tier: JobTier = serde_json::from_str(&tier_raw)?;
    let os_requirement: Vec<TargetOs> = serde_json::from_str(&os_req_json)?;
    let tools: Vec<String> = serde_json::from_str(&tools_json)?;
    let shell: ShellKind = serde_json::from_str(&shell_raw)?;
    let steps: Vec<String> = serde_json::from_str(&steps_json)?;
    let env: BTreeMap<String, String> = if env_json.trim().is_empty() {
        BTreeMap::new()
    } else {
        serde_json::from_str(&env_json)?
    };
    let fallback: FallbackConfig = serde_json::from_str(&fallback_json)?;
    let artifacts_cfg: ArtifactConfig = serde_json::from_str(&artifacts_cfg_json)?;
    let routing: Option<RoutingDecision> = routing_json
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?;
    let plan_hash = if stored_plan_hash.is_empty() {
        compute_plan_hash(tier, &os_requirement, shell, &tools, &steps, &env)
            .map_err(|e| StoreError::Corruption(format!("failed to compute plan_hash: {e}")))?
    } else {
        stored_plan_hash
    };

    Ok(StoredRun {
        record: RunRecord {
            id: parse_uuid(&id_raw)?,
            repo_full_name: row.get(1)?,
            installation_id: installation_id.and_then(|v| u64::try_from(v).ok()),
            event_kind,
            ref_name: row.get(4)?,
            pr_number: pr_number.and_then(|v| u64::try_from(v).ok()),
            commit_sha: row.get(6)?,
            tree_sha: row.get(7)?,
            base_sha: row.get(8)?,
            check_name: row.get(11)?,
            check_run_id: check_run_id.and_then(|v| u64::try_from(v).ok()),
            tier,
            os_requirement,
            tools,
            shell,
            steps,
            env,
            timeout_minutes: u32::try_from(timeout_minutes).unwrap_or(15),
            fallback,
            artifacts_cfg,
            tested_tree_skip: tested_tree_skip != 0,
            config_hash: row.get(22)?,
            concurrency_group: row.get(23)?,
            status: parse_status(&status_raw)?,
            conclusion: conclusion_raw
                .as_deref()
                .map(parse_conclusion)
                .transpose()?,
            assigned_worker: row.get(26)?,
            target_override: row.get(27)?,
            routing,
            summary: row.get(29)?,
            fallback_error,
            is_deploy: is_deploy != 0,
            created_at: parse_dt(&created_raw)?,
            started_at: started_raw.as_deref().map(parse_dt).transpose()?,
            finished_at: finished_raw.as_deref().map(parse_dt).transpose()?,
        },
        clone_url: row.get(9)?,
        is_draft: is_draft != 0,
        plan_hash,
        trusted_for_tested_tree: trusted_for_tested_tree != 0,
        concurrency,
        default_branch,
        origin_created_at: origin_created_raw.as_deref().map(parse_dt).transpose()?,
        deploy_secrets: serde_json::from_str(&deploy_secrets_json)?,
        pending_deploy: pending_deploy_json
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?,
    })
}

fn row_to_log_line(row: &rusqlite::Row<'_>) -> Result<LogLineRecord, StoreError> {
    let run_id_raw: String = row.get(0)?;
    let step_index: i64 = row.get(1)?;
    let stream_raw: String = row.get(2)?;
    let seq: i64 = row.get(3)?;
    let created_raw: String = row.get(5)?;
    Ok(LogLineRecord {
        run_id: parse_uuid(&run_id_raw)?,
        step_index: usize::try_from(step_index).unwrap_or(0),
        stream: parse_log_stream(&stream_raw)?,
        seq: u64::try_from(seq).unwrap_or(0),
        text: row.get(4)?,
        created_at: parse_dt(&created_raw)?,
    })
}

fn to_json_string<T: serde::Serialize>(value: &T) -> Result<String, StoreError> {
    Ok(serde_json::to_string(value)?)
}

fn parse_uuid(raw: &str) -> Result<Uuid, StoreError> {
    Uuid::parse_str(raw).map_err(|e| StoreError::Corruption(format!("invalid uuid '{raw}': {e}")))
}

fn parse_dt(raw: &str) -> Result<DateTime<Utc>, StoreError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| StoreError::Corruption(format!("invalid timestamp '{raw}': {e}")))
}

const fn status_to_str(status: RunStatus) -> &'static str {
    match status {
        RunStatus::Queued => "queued",
        RunStatus::Running => "running",
        RunStatus::Completed => "completed",
    }
}

fn parse_status(raw: &str) -> Result<RunStatus, StoreError> {
    match raw {
        "queued" => Ok(RunStatus::Queued),
        "running" => Ok(RunStatus::Running),
        "completed" => Ok(RunStatus::Completed),
        other => Err(StoreError::Corruption(format!(
            "unknown run status '{other}'"
        ))),
    }
}

const fn conclusion_to_str(c: RunConclusion) -> &'static str {
    match c {
        RunConclusion::Success => "success",
        RunConclusion::Failure => "failure",
        RunConclusion::Cancelled => "cancelled",
        RunConclusion::TimedOut => "timed_out",
        RunConclusion::Skipped => "skipped",
        RunConclusion::DispatchedGithub => "dispatched_github",
    }
}

fn parse_conclusion(raw: &str) -> Result<RunConclusion, StoreError> {
    match raw {
        "success" => Ok(RunConclusion::Success),
        "failure" => Ok(RunConclusion::Failure),
        "cancelled" => Ok(RunConclusion::Cancelled),
        "timed_out" => Ok(RunConclusion::TimedOut),
        "skipped" => Ok(RunConclusion::Skipped),
        "dispatched_github" => Ok(RunConclusion::DispatchedGithub),
        other => Err(StoreError::Corruption(format!(
            "unknown run conclusion '{other}'"
        ))),
    }
}

const fn log_stream_to_str(stream: LogStream) -> &'static str {
    match stream {
        LogStream::Stdout => "stdout",
        LogStream::Stderr => "stderr",
        LogStream::System => "system",
    }
}

fn parse_log_stream(raw: &str) -> Result<LogStream, StoreError> {
    match raw {
        "stdout" => Ok(LogStream::Stdout),
        "stderr" => Ok(LogStream::Stderr),
        "system" => Ok(LogStream::System),
        other => Err(StoreError::Corruption(format!(
            "unknown log stream '{other}'"
        ))),
    }
}

const fn control_mode_to_str(mode: WorkerControlMode) -> &'static str {
    match mode {
        WorkerControlMode::Resume => "resume",
        WorkerControlMode::Pause => "pause",
        WorkerControlMode::Drain => "drain",
    }
}

fn parse_control_mode(raw: &str) -> Result<WorkerControlMode, StoreError> {
    match raw {
        "resume" => Ok(WorkerControlMode::Resume),
        "pause" => Ok(WorkerControlMode::Pause),
        "drain" => Ok(WorkerControlMode::Drain),
        other => Err(StoreError::Corruption(format!(
            "unknown worker control mode '{other}'"
        ))),
    }
}

fn row_str<'a>(row: &'a rusqlite::Row<'_>, idx: usize) -> Result<&'a str, StoreError> {
    row.get_ref(idx)?
        .as_str()
        .map_err(|err| StoreError::Corruption(format!("non-text column {idx}: {err}")))
}

fn write_log_row_json(
    buf: &mut Vec<u8>,
    prefix_bytes: &[u8],
    row: &rusqlite::Row<'_>,
) -> Result<(), StoreError> {
    let step_i64: i64 = row.get(0)?;
    let stream_raw = row_str(row, 1)?;
    let seq_i64: i64 = row.get(2)?;
    let text = row_str(row, 3)?;
    let created_at = row_str(row, 4)?;

    let step_u = u64::try_from(step_i64).unwrap_or(0);
    let seq_u = u64::try_from(seq_i64).unwrap_or(0);
    let stream_bytes: &[u8] = match stream_raw {
        "stderr" => br#","stream":"stderr","seq":"#,
        "system" => br#","stream":"system","seq":"#,
        _ => br#","stream":"stdout","seq":"#,
    };

    buf.extend_from_slice(prefix_bytes);
    push_u64(buf, step_u);
    buf.extend_from_slice(stream_bytes);
    push_u64(buf, seq_u);
    buf.extend_from_slice(br#","text":"#);
    push_json_escaped_str(buf, text);
    buf.extend_from_slice(br#","createdAt":"#);
    push_json_escaped_str(buf, created_at);
    buf.push(b'}');
    Ok(())
}

fn push_u64(buf: &mut Vec<u8>, mut value: u64) {
    let mut digits = [0u8; 20];
    let mut idx = digits.len();
    loop {
        idx -= 1;
        digits[idx] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    buf.extend_from_slice(&digits[idx..]);
}

/// Writes an RFC 8259 JSON-escaped string literal directly into `buf` without intermediate allocations.
fn push_json_escaped_str(buf: &mut Vec<u8>, input: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = input.as_bytes();
    buf.push(b'"');
    let mut chunk_start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        let esc: Option<&[u8]> = match b {
            b'"' => Some(br#"\""#),
            b'\\' => Some(br"\\"),
            0x08 => Some(br"\b"),
            0x0c => Some(br"\f"),
            b'\n' => Some(br"\n"),
            b'\r' => Some(br"\r"),
            b'\t' => Some(br"\t"),
            0x00..=0x1f => None,
            _ => continue,
        };
        if idx > chunk_start {
            buf.extend_from_slice(&bytes[chunk_start..idx]);
        }
        if let Some(seq) = esc {
            buf.extend_from_slice(seq);
        } else {
            let hi = HEX[(b >> 4) as usize];
            let lo = HEX[(b & 0x0f) as usize];
            buf.extend_from_slice(&[b'\\', b'u', b'0', b'0', hi, lo]);
        }
        chunk_start = idx + 1;
    }
    if chunk_start < bytes.len() {
        buf.extend_from_slice(&bytes[chunk_start..]);
    }
    buf.push(b'"');
}
