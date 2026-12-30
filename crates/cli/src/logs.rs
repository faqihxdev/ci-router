use ci_router_protocol::text::percent_encode_component;
use ci_router_protocol::wire::{LogLineRecord, RunConclusion, RunRecord, RunStatus, StepRecord};
use serde::Deserialize;
use std::collections::VecDeque;
use std::time::Duration;
use uuid::Uuid;

const LATEST_FETCH_LIMIT: usize = 200;
const LOG_PAGE_LIMIT: usize = 5_000;
const MAX_TAIL_PAGE_LIMIT: usize = 25_000;

#[derive(Debug, Clone)]
pub struct LogsArgs {
    pub run_id: Option<Uuid>,
    pub latest: bool,
    pub repo: Option<String>,
    pub step: Option<usize>,
    pub tail: Option<usize>,
    pub broker: String,
    pub admin_token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RunsListResp {
    runs: Vec<RunRecord>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RunDetailResp {
    run: RunRecord,
    #[serde(default)]
    steps: Vec<StepRecord>,
}

pub async fn run_logs(args: LogsArgs) -> Result<(), String> {
    let mut emit_stdout = |line: &str| crate::write_stdout_line_checked(line);
    let mut emit_stderr = |line: &str| crate::write_stderr_line(line);
    run_logs_with_writers(args, &mut emit_stdout, &mut emit_stderr).await
}

async fn run_logs_with_writers(
    args: LogsArgs,
    emit_stdout: &mut dyn FnMut(&str) -> Result<bool, String>,
    emit_stderr: &mut dyn FnMut(&str) -> Result<(), String>,
) -> Result<(), String> {
    let step_filter = validate_args(&args)?;

    let token = args.admin_token.as_deref();
    let base = crate::http::broker_base(&args.broker, token)?;
    let metadata_client =
        crate::http::client(Duration::from_secs(10), Some(Duration::from_secs(30)))?;

    // Raw log streaming must not enforce a total request timeout so large logs or slow
    // downstream pagers (e.g. `less`) are not aborted mid-stream.
    let stream_client = crate::http::client(Duration::from_secs(15), None)?;

    let run_id = match args.run_id {
        Some(id) => id,
        None => fetch_latest_run_id(&metadata_client, base, token, args.repo.as_deref()).await?,
    };

    let detail = fetch_run_detail(&metadata_client, base, token, run_id).await?;
    if let Some(target_step_idx) = step_filter {
        let total_steps = run_step_count(&detail.run, &detail.steps);
        if target_step_idx >= total_steps {
            return Err(format!(
                "step {} does not exist; run has {total_steps} step(s)",
                target_step_idx + 1
            ));
        }
    }

    emit_stderr(&format_run_header(&detail.run))?;

    if args.tail == Some(0) {
        return Ok(());
    }

    match (step_filter, args.tail) {
        (None, None) => {
            stream_raw_logs(&stream_client, base, token, run_id, emit_stdout).await?;
        }
        (None, Some(tail_n)) => {
            let records =
                fetch_tail_log_records(&metadata_client, base, token, run_id, tail_n).await?;
            let formatted =
                format_filtered_logs(&records, &detail.run, &detail.steps, Some(tail_n));
            for line in formatted {
                if !emit_stdout(&line)? {
                    break;
                }
            }
        }
        (Some(target_step_idx), tail_opt) => {
            let records = fetch_step_log_records(
                &metadata_client,
                base,
                token,
                run_id,
                target_step_idx,
                tail_opt,
            )
            .await?;
            let formatted = format_filtered_logs(&records, &detail.run, &detail.steps, tail_opt);
            for line in formatted {
                if !emit_stdout(&line)? {
                    break;
                }
            }
        }
    }

    Ok(())
}

fn run_step_count(run: &RunRecord, steps: &[StepRecord]) -> usize {
    let max_recorded = steps.iter().map(|s| s.step_index + 1).max().unwrap_or(0);
    run.steps.len().max(max_recorded)
}

fn validate_args(args: &LogsArgs) -> Result<Option<usize>, String> {
    if args.run_id.is_some() && args.latest {
        return Err("cannot specify both <run-id> and --latest".to_owned());
    }
    if args.run_id.is_none() && !args.latest {
        return Err("provide <run-id> or pass --latest".to_owned());
    }
    if args.repo.is_some() && !args.latest {
        return Err("--repo can only be used with --latest".to_owned());
    }
    match args.step {
        Some(0) => Err("--step is 1-based (use --step 1 for the first step)".to_owned()),
        Some(n) => Ok(Some(n - 1)),
        None => Ok(None),
    }
}

async fn fetch_runs_page(
    client: &reqwest::Client,
    url: &str,
    token: Option<&str>,
) -> Result<Vec<RunRecord>, String> {
    let resp = crate::apply_admin_auth(client.get(url), token)
        .send()
        .await
        .map_err(|e| format!("request to {url} failed: {e}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("broker returned {status}: {body}"));
    }
    let list: RunsListResp = resp
        .json()
        .await
        .map_err(|e| format!("invalid /api/runs JSON: {e}"))?;
    Ok(list.runs)
}

async fn fetch_latest_run_id(
    client: &reqwest::Client,
    base: &str,
    token: Option<&str>,
    repo: Option<&str>,
) -> Result<Uuid, String> {
    let repo_trimmed = repo.map(str::trim).filter(|s| !s.is_empty());
    let repo_param = repo_trimmed
        .map(|r| format!("&repo={}", percent_encode_component(r)))
        .unwrap_or_default();

    // `/api/runs` without `status` excludes queued runs and prioritizes running/finished_at order.
    // Query queued runs first, then recent/running runs sequentially so a run dispatched between
    // the two requests is observed in at least one response instead of slipping between both.
    let queued_url =
        format!("{base}/api/runs?status=queued&limit={LATEST_FETCH_LIMIT}{repo_param}");
    let recent_url = format!("{base}/api/runs?limit={LATEST_FETCH_LIMIT}{repo_param}");

    let queued = fetch_runs_page(client, &queued_url, token).await?;
    let recent = fetch_runs_page(client, &recent_url, token).await?;

    let newest = select_newest_run(queued.into_iter().chain(recent));
    match newest {
        Some(run) => Ok(run.id),
        None => match repo_trimmed {
            Some(r) => Err(format!("no runs found for repo '{r}'")),
            None => Err("no runs found on broker".to_owned()),
        },
    }
}

fn select_newest_run(runs: impl IntoIterator<Item = RunRecord>) -> Option<RunRecord> {
    runs.into_iter()
        .max_by(|a, b| (a.created_at, a.started_at, a.id).cmp(&(b.created_at, b.started_at, b.id)))
}

async fn fetch_run_detail(
    client: &reqwest::Client,
    base: &str,
    token: Option<&str>,
    run_id: Uuid,
) -> Result<RunDetailResp, String> {
    let url = format!("{base}/api/runs/{run_id}");
    let resp = crate::apply_admin_auth(client.get(&url), token)
        .send()
        .await
        .map_err(|e| format!("request to {url} failed: {e}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("broker returned {status}: {body}"));
    }
    resp.json()
        .await
        .map_err(|e| format!("invalid run detail JSON: {e}"))
}

async fn stream_raw_logs(
    client: &reqwest::Client,
    base: &str,
    token: Option<&str>,
    run_id: Uuid,
    emit_stdout: &mut dyn FnMut(&str) -> Result<bool, String>,
) -> Result<(), String> {
    let url = format!("{base}/api/runs/{run_id}/logs/raw");
    let mut resp = crate::apply_admin_auth(client.get(&url), token)
        .send()
        .await
        .map_err(|e| format!("request to {url} failed: {e}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("broker returned {status}: {body}"));
    }

    let mut pending = Vec::<u8>::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("failed reading raw log stream: {e}"))?
    {
        pending.extend_from_slice(&chunk);
        let mut start = 0;
        while let Some(rel) = pending[start..].iter().position(|&b| b == b'\n') {
            let nl = start + rel;
            let end = if nl > start && pending[nl - 1] == b'\r' {
                nl - 1
            } else {
                nl
            };
            let line = String::from_utf8_lossy(&pending[start..end]);
            if !emit_stdout(&line)? {
                return Ok(());
            }
            start = nl + 1;
        }
        if start > 0 {
            pending.drain(..start);
        }
    }

    if !pending.is_empty() {
        if pending.last() == Some(&b'\r') {
            pending.pop();
        }
        let line = String::from_utf8_lossy(&pending);
        let _ = emit_stdout(&line)?;
    }

    Ok(())
}

async fn fetch_tail_log_records(
    client: &reqwest::Client,
    base: &str,
    token: Option<&str>,
    run_id: Uuid,
    tail_n: usize,
) -> Result<Vec<LogLineRecord>, String> {
    let url = format!("{base}/api/runs/{run_id}/logs");
    let mut pages_desc: Vec<Vec<LogLineRecord>> = Vec::new();
    let mut collected = 0usize;
    let mut before_seq: Option<u64> = None;

    while collected < tail_n {
        let remaining = tail_n - collected;
        let limit = remaining.min(MAX_TAIL_PAGE_LIMIT);
        let page_url = match before_seq {
            Some(seq) => format!("{url}?tail=true&limit={limit}&before_seq={seq}"),
            None => format!("{url}?tail=true&limit={limit}"),
        };

        let resp = crate::apply_admin_auth(client.get(&page_url), token)
            .send()
            .await
            .map_err(|e| format!("request to {page_url} failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(format!("broker returned {status}: {body}"));
        }

        let has_earlier = resp
            .headers()
            .get("x-has-earlier-logs")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.eq_ignore_ascii_case("true"));

        let page: Vec<LogLineRecord> = resp
            .json()
            .await
            .map_err(|e| format!("invalid logs page JSON: {e}"))?;
        if page.is_empty() {
            break;
        }

        let earliest_seq = page.first().map(|r| r.seq);
        collected += page.len();
        pages_desc.push(page);

        if !has_earlier {
            break;
        }
        match (before_seq, earliest_seq) {
            (Some(prev), Some(curr)) if curr >= prev => break,
            (_, Some(curr)) => before_seq = Some(curr),
            (_, None) => break,
        }
    }

    let mut out = Vec::with_capacity(collected);
    for page in pages_desc.into_iter().rev() {
        out.extend(page);
    }
    Ok(out)
}

async fn fetch_step_log_records(
    client: &reqwest::Client,
    base: &str,
    token: Option<&str>,
    run_id: Uuid,
    target_step_idx: usize,
    tail_opt: Option<usize>,
) -> Result<Vec<LogLineRecord>, String> {
    let url = format!("{base}/api/runs/{run_id}/logs");
    let mut after_seq: Option<u64> = None;
    let mut ring: VecDeque<LogLineRecord> = VecDeque::new();
    let mut all_matching: Vec<LogLineRecord> = Vec::new();

    loop {
        let page_url = match after_seq {
            Some(seq) => format!("{url}?limit={LOG_PAGE_LIMIT}&after_seq={seq}"),
            None => format!("{url}?limit={LOG_PAGE_LIMIT}"),
        };

        let resp = crate::apply_admin_auth(client.get(&page_url), token)
            .send()
            .await
            .map_err(|e| format!("request to {page_url} failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(format!("broker returned {status}: {body}"));
        }

        let page: Vec<LogLineRecord> = resp
            .json()
            .await
            .map_err(|e| format!("invalid logs page JSON: {e}"))?;
        let page_len = page.len();
        if page_len == 0 {
            break;
        }
        let last_seq = page.last().map(|r| r.seq);

        for rec in page {
            if rec.step_index != target_step_idx {
                continue;
            }
            if let Some(max_keep) = tail_opt {
                if ring.len() >= max_keep {
                    ring.pop_front();
                }
                ring.push_back(rec);
            } else {
                all_matching.push(rec);
            }
        }

        if page_len < LOG_PAGE_LIMIT {
            break;
        }
        match (after_seq, last_seq) {
            (Some(prev), Some(curr)) if curr <= prev => break,
            (_, Some(curr)) => after_seq = Some(curr),
            (_, None) => break,
        }
    }

    if tail_opt.is_some() {
        Ok(ring.into_iter().collect())
    } else {
        Ok(all_matching)
    }
}

pub fn format_run_header(run: &RunRecord) -> String {
    let status = format_run_status(run.status);
    let state = match run.conclusion {
        Some(c) => format!("{status}/{}", format_run_conclusion(c)),
        None => status.to_owned(),
    };
    let worker = run.assigned_worker.as_deref().unwrap_or("none");
    let short_sha: String = run.commit_sha.chars().take(7).collect();
    let ref_part = if short_sha.is_empty() {
        run.ref_name.clone()
    } else {
        format!("{} @ {short_sha}", run.ref_name)
    };
    format!(
        "run {} | {} ({ref_part}) | {} | worker={}",
        run.id, run.repo_full_name, state, worker
    )
}

fn format_run_status(status: RunStatus) -> &'static str {
    match status {
        RunStatus::Queued => "queued",
        RunStatus::Running => "running",
        RunStatus::Completed => "completed",
    }
}

fn format_run_conclusion(conclusion: RunConclusion) -> &'static str {
    match conclusion {
        RunConclusion::Success => "success",
        RunConclusion::Failure => "failure",
        RunConclusion::Cancelled => "cancelled",
        RunConclusion::TimedOut => "timed_out",
        RunConclusion::Skipped => "skipped",
        RunConclusion::DispatchedGithub => "dispatched_github",
    }
}

pub fn format_filtered_logs(
    records: &[LogLineRecord],
    run: &RunRecord,
    steps: &[StepRecord],
    tail_lines: Option<usize>,
) -> Vec<String> {
    let mut expanded: Vec<(usize, String)> = Vec::with_capacity(records.len());
    for rec in records {
        let trimmed = rec.text.strip_suffix('\n').unwrap_or(&rec.text);
        let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
        for line in trimmed.split('\n') {
            let clean = line.strip_suffix('\r').unwrap_or(line);
            expanded.push((rec.step_index, clean.to_owned()));
        }
    }

    let slice = match tail_lines {
        Some(0) => &expanded[expanded.len()..],
        Some(n) if expanded.len() > n => &expanded[expanded.len() - n..],
        _ => &expanded[..],
    };

    let mut out = Vec::with_capacity(slice.len() + 4);
    let mut current_step: Option<usize> = None;
    for (step_idx, line) in slice {
        if current_step != Some(*step_idx) {
            if current_step.is_some() {
                out.push(String::new());
            }
            let cmd = resolve_step_command(*step_idx, run, steps);
            out.push(format!("=== Step {}: {cmd} ===", step_idx + 1));
            current_step = Some(*step_idx);
        }
        out.push(line.clone());
    }
    out
}

fn resolve_step_command<'a>(
    step_idx: usize,
    run: &'a RunRecord,
    steps: &'a [StepRecord],
) -> &'a str {
    steps
        .iter()
        .find(|s| s.step_index == step_idx)
        .map(|s| s.command.as_str())
        .filter(|c| !c.is_empty())
        .or_else(|| {
            run.steps
                .get(step_idx)
                .map(String::as_str)
                .filter(|c| !c.is_empty())
        })
        .unwrap_or("Setup")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    struct SampleRun<'a> {
        id: Uuid,
        repo: &'a str,
        ref_name: &'a str,
        commit_sha: &'a str,
        status: &'a str,
        conclusion: Option<&'a str>,
        worker: Option<&'a str>,
        created_at: &'a str,
    }

    fn sample_run_json_spec(spec: SampleRun<'_>) -> serde_json::Value {
        serde_json::json!({
            "id": spec.id,
            "repoFullName": spec.repo,
            "installationId": null,
            "eventKind": "push",
            "refName": spec.ref_name,
            "prNumber": null,
            "commitSha": spec.commit_sha,
            "treeSha": null,
            "baseSha": null,
            "checkName": "ci-router / check",
            "checkRunId": null,
            "tier": "light",
            "osRequirement": ["any"],
            "tools": ["rust"],
            "shell": "bash",
            "steps": ["cargo fmt --check", "cargo test"],
            "timeoutMinutes": 15,
            "fallback": { "mode": "queue", "afterMinutes": 5, "workflow": null },
            "artifactsCfg": { "when": "failure", "paths": [] },
            "testedTreeSkip": false,
            "configHash": "abc",
            "concurrencyGroup": "g",
            "status": spec.status,
            "conclusion": spec.conclusion,
            "assignedWorker": spec.worker,
            "targetOverride": null,
            "routing": null,
            "summary": null,
            "createdAt": spec.created_at,
            "startedAt": "2026-01-01T00:00:01Z",
            "finishedAt": "2026-01-01T00:00:10Z"
        })
    }

    fn sample_run_json(
        id: Uuid,
        repo: &str,
        status: &str,
        conclusion: Option<&str>,
        worker: Option<&str>,
    ) -> serde_json::Value {
        sample_run_json_spec(SampleRun {
            id,
            repo,
            ref_name: "main",
            commit_sha: "deadbeef1234567890",
            status,
            conclusion,
            worker,
            created_at: "2026-01-01T00:00:00Z",
        })
    }

    fn sample_run_record(
        id: Uuid,
        repo: &str,
        status: &str,
        conclusion: Option<&str>,
        worker: Option<&str>,
    ) -> Result<RunRecord, String> {
        serde_json::from_value(sample_run_json(id, repo, status, conclusion, worker))
            .map_err(|e| format!("failed to build sample RunRecord: {e}"))
    }

    fn sample_log_line(
        run_id: Uuid,
        step_index: usize,
        seq: u64,
        text: &str,
    ) -> Result<LogLineRecord, String> {
        serde_json::from_value(serde_json::json!({
            "runId": run_id,
            "stepIndex": step_index,
            "stream": "stdout",
            "seq": seq,
            "text": text,
            "createdAt": "2026-01-01T00:00:02Z"
        }))
        .map_err(|e| format!("failed to build LogLineRecord: {e}"))
    }

    #[test]
    fn select_newest_run_orders_by_created_at_over_broker_status_order() -> Result<(), String> {
        let older_running_id = Uuid::new_v4();
        let newer_completed_id = Uuid::new_v4();
        let older_running: RunRecord = serde_json::from_value(sample_run_json_spec(SampleRun {
            id: older_running_id,
            repo: "acme/demo",
            ref_name: "main",
            commit_sha: "1111111",
            status: "running",
            conclusion: None,
            worker: Some("mac-1"),
            created_at: "2026-01-01T00:00:00Z",
        }))
        .map_err(|e| e.to_string())?;
        let newer_completed: RunRecord = serde_json::from_value(sample_run_json_spec(SampleRun {
            id: newer_completed_id,
            repo: "acme/demo",
            ref_name: "feat/fast",
            commit_sha: "2222222",
            status: "completed",
            conclusion: Some("success"),
            worker: Some("vps-1"),
            created_at: "2026-01-01T00:02:00Z",
        }))
        .map_err(|e| e.to_string())?;

        let chosen = select_newest_run([older_running, newer_completed])
            .ok_or_else(|| "expected a chosen run".to_owned())?;
        assert_eq!(chosen.id, newer_completed_id);
        Ok(())
    }

    #[test]
    fn formats_run_header_variants() -> Result<(), String> {
        let id = Uuid::new_v4();
        let completed = sample_run_record(
            id,
            "owner/repo",
            "completed",
            Some("failure"),
            Some("mac-1"),
        )?;
        assert_eq!(
            format_run_header(&completed),
            format!("run {id} | owner/repo (main @ deadbee) | completed/failure | worker=mac-1")
        );

        let running = sample_run_record(id, "owner/repo", "running", None, Some("win-1"))?;
        assert_eq!(
            format_run_header(&running),
            format!("run {id} | owner/repo (main @ deadbee) | running | worker=win-1")
        );

        let queued = sample_run_record(id, "owner/repo", "queued", None, None)?;
        assert_eq!(
            format_run_header(&queued),
            format!("run {id} | owner/repo (main @ deadbee) | queued | worker=none")
        );
        Ok(())
    }

    #[test]
    fn validates_argument_combinations() -> Result<(), String> {
        let base_args = LogsArgs {
            run_id: None,
            latest: false,
            repo: None,
            step: None,
            tail: None,
            broker: "http://127.0.0.1:43874".to_owned(),
            admin_token: None,
        };
        assert!(validate_args(&base_args).is_err());

        let both = LogsArgs {
            run_id: Some(Uuid::new_v4()),
            latest: true,
            ..base_args.clone()
        };
        assert!(validate_args(&both).is_err());

        let step_zero = LogsArgs {
            latest: true,
            step: Some(0),
            ..base_args.clone()
        };
        assert!(validate_args(&step_zero).is_err());

        let repo_without_latest = LogsArgs {
            run_id: Some(Uuid::new_v4()),
            repo: Some("owner/repo".to_owned()),
            ..base_args.clone()
        };
        assert!(validate_args(&repo_without_latest).is_err());

        let ok_step = LogsArgs {
            latest: true,
            step: Some(2),
            ..base_args
        };
        assert_eq!(validate_args(&ok_step)?, Some(1));
        Ok(())
    }

    #[test]
    fn formats_filtered_logs_with_step_headers_and_tail() -> Result<(), String> {
        let id = Uuid::new_v4();
        let run = sample_run_record(
            id,
            "owner/repo",
            "completed",
            Some("failure"),
            Some("vps-1"),
        )?;
        let steps = vec![
            StepRecord {
                step_index: 0,
                command: "cargo fmt --check".to_owned(),
                exit_code: Some(0),
                started_at: None,
                finished_at: None,
                duration_ms: Some(100),
            },
            StepRecord {
                step_index: 1,
                command: "cargo test".to_owned(),
                exit_code: Some(1),
                started_at: None,
                finished_at: None,
                duration_ms: Some(500),
            },
        ];
        let records = vec![
            sample_log_line(id, 0, 1, "fmt ok\n")?,
            sample_log_line(id, 1, 2, "running 2 tests\n")?,
            sample_log_line(id, 1, 3, "test fail\n")?,
        ];

        let all = format_filtered_logs(&records, &run, &steps, None);
        assert_eq!(
            all,
            vec![
                "=== Step 1: cargo fmt --check ===",
                "fmt ok",
                "",
                "=== Step 2: cargo test ===",
                "running 2 tests",
                "test fail",
            ]
        );

        let tailed = format_filtered_logs(&records, &run, &steps, Some(2));
        assert_eq!(
            tailed,
            vec!["=== Step 2: cargo test ===", "running 2 tests", "test fail",]
        );
        Ok(())
    }

    #[derive(Clone)]
    struct MockResponse {
        status: &'static str,
        content_type: &'static str,
        extra_headers: Vec<(&'static str, &'static str)>,
        body: String,
    }

    type RecordedRequests = Arc<Mutex<Vec<(String, Option<String>)>>>;

    async fn spawn_mock_broker<F>(
        handler: F,
    ) -> Result<(String, RecordedRequests, tokio::task::JoinHandle<()>), String>
    where
        F: Fn(&str) -> MockResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind failed: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr failed: {e}"))?;
        let seen = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
        let seen_clone = Arc::clone(&seen);
        let handler = Arc::new(handler);

        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let seen_req = Arc::clone(&seen_clone);
                let h = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = match stream.read(&mut buf).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    let req_text = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req_text.lines().next().unwrap_or_default();
                    let target = first_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_owned();
                    let auth = req_text.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.eq_ignore_ascii_case("authorization") {
                            Some(v.trim().to_owned())
                        } else {
                            None
                        }
                    });
                    if let Ok(mut guard) = seen_req.lock() {
                        guard.push((target.clone(), auth));
                    }

                    let resp = h(&target);
                    let mut head = format!(
                        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                        resp.status,
                        resp.content_type,
                        resp.body.len()
                    );
                    for (k, v) in resp.extra_headers {
                        head.push_str(&format!("{k}: {v}\r\n"));
                    }
                    head.push_str("\r\n");
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(resp.body.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        Ok((format!("http://{addr}"), seen, handle))
    }

    #[tokio::test]
    async fn logs_latest_prefers_newer_queued_run_by_created_at_and_sends_auth()
    -> Result<(), String> {
        let older_completed_id = Uuid::new_v4();
        let newer_queued_id = Uuid::new_v4();
        let older_json = sample_run_json_spec(SampleRun {
            id: older_completed_id,
            repo: "acme/demo",
            ref_name: "main",
            commit_sha: "1111111aaaa",
            status: "completed",
            conclusion: Some("success"),
            worker: Some("mac-1"),
            created_at: "2026-01-01T00:00:00Z",
        });
        let newer_queued_json = sample_run_json_spec(SampleRun {
            id: newer_queued_id,
            repo: "acme/demo",
            ref_name: "feat/new",
            commit_sha: "abcdef9876543",
            status: "queued",
            conclusion: None,
            worker: None,
            created_at: "2026-01-01T00:05:00Z",
        });

        let recent_body = serde_json::json!({
            "runs": [older_json],
            "total": 1,
            "hasMore": false,
            "repos": ["acme/demo"],
            "workers": ["mac-1"]
        })
        .to_string();
        let queued_body = serde_json::json!({
            "runs": [newer_queued_json.clone()],
            "total": 1,
            "hasMore": false,
            "repos": ["acme/demo"],
            "workers": []
        })
        .to_string();
        let detail_body = serde_json::json!({
            "run": newer_queued_json,
            "steps": [],
            "artifacts": []
        })
        .to_string();
        let raw_body = "=== Step 1: cargo fmt --check ===\nwaiting\n".to_owned();

        let (broker_url, seen, handle) = spawn_mock_broker(move |target| {
            if target == "/api/runs?limit=200&repo=acme%2Fdemo" {
                MockResponse {
                    status: "200 OK",
                    content_type: "application/json",
                    extra_headers: vec![],
                    body: recent_body.clone(),
                }
            } else if target == "/api/runs?status=queued&limit=200&repo=acme%2Fdemo" {
                MockResponse {
                    status: "200 OK",
                    content_type: "application/json",
                    extra_headers: vec![],
                    body: queued_body.clone(),
                }
            } else if target == format!("/api/runs/{newer_queued_id}") {
                MockResponse {
                    status: "200 OK",
                    content_type: "application/json",
                    extra_headers: vec![],
                    body: detail_body.clone(),
                }
            } else if target == format!("/api/runs/{newer_queued_id}/logs/raw") {
                MockResponse {
                    status: "200 OK",
                    content_type: "text/plain; charset=utf-8",
                    extra_headers: vec![],
                    body: raw_body.clone(),
                }
            } else {
                MockResponse {
                    status: "404 Not Found",
                    content_type: "application/json",
                    extra_headers: vec![],
                    body: r#"{"error":"not found"}"#.to_owned(),
                }
            }
        })
        .await?;

        let mut stdout_lines = Vec::new();
        let mut stderr_lines = Vec::new();
        let res = run_logs_with_writers(
            LogsArgs {
                run_id: None,
                latest: true,
                repo: Some("acme/demo".to_owned()),
                step: None,
                tail: None,
                broker: broker_url,
                admin_token: Some("secret-token".to_owned()),
            },
            &mut |line| {
                stdout_lines.push(line.to_owned());
                Ok(true)
            },
            &mut |line| {
                stderr_lines.push(line.to_owned());
                Ok(())
            },
        )
        .await;
        handle.abort();
        res?;

        assert_eq!(
            stderr_lines,
            vec![format!(
                "run {newer_queued_id} | acme/demo (feat/new @ abcdef9) | queued | worker=none"
            )]
        );
        assert_eq!(
            stdout_lines,
            vec!["=== Step 1: cargo fmt --check ===", "waiting"]
        );

        let recorded = seen.lock().map_err(|_| "lock poisoned".to_owned())?;
        assert_eq!(recorded.len(), 4);
        assert_eq!(
            recorded[0].0,
            "/api/runs?status=queued&limit=200&repo=acme%2Fdemo"
        );
        assert_eq!(recorded[1].0, "/api/runs?limit=200&repo=acme%2Fdemo");
        assert!(
            recorded
                .iter()
                .all(|(_, auth)| auth.as_deref() == Some("Bearer secret-token"))
        );
        Ok(())
    }

    #[tokio::test]
    async fn logs_filters_by_step_and_tail_via_json_endpoint() -> Result<(), String> {
        let run_id = Uuid::new_v4();
        let run_json = sample_run_json(
            run_id,
            "acme/demo",
            "completed",
            Some("failure"),
            Some("win-1"),
        );
        let detail_body = serde_json::json!({
            "run": run_json,
            "steps": [
                { "stepIndex": 0, "command": "cargo fmt --check", "exitCode": 0, "startedAt": null, "finishedAt": null, "durationMs": 50 },
                { "stepIndex": 1, "command": "cargo test", "exitCode": 1, "startedAt": null, "finishedAt": null, "durationMs": 200 }
            ],
            "artifacts": []
        })
        .to_string();
        let logs_body = serde_json::json!([
            { "runId": run_id, "stepIndex": 0, "stream": "stdout", "seq": 1, "text": "fmt ok\n", "createdAt": "2026-01-01T00:00:02Z" },
            { "runId": run_id, "stepIndex": 1, "stream": "stdout", "seq": 2, "text": "line 1\n", "createdAt": "2026-01-01T00:00:03Z" },
            { "runId": run_id, "stepIndex": 1, "stream": "stdout", "seq": 3, "text": "line 2\n", "createdAt": "2026-01-01T00:00:04Z" },
            { "runId": run_id, "stepIndex": 1, "stream": "stderr", "seq": 4, "text": "boom\n", "createdAt": "2026-01-01T00:00:05Z" }
        ])
        .to_string();

        let (broker_url, _seen, handle) = spawn_mock_broker(move |target| {
            if target == format!("/api/runs/{run_id}") {
                MockResponse {
                    status: "200 OK",
                    content_type: "application/json",
                    extra_headers: vec![],
                    body: detail_body.clone(),
                }
            } else if target.starts_with(&format!("/api/runs/{run_id}/logs?")) {
                MockResponse {
                    status: "200 OK",
                    content_type: "application/json",
                    extra_headers: vec![
                        ("x-total-log-lines", "4"),
                        ("x-has-earlier-logs", "false"),
                    ],
                    body: logs_body.clone(),
                }
            } else {
                MockResponse {
                    status: "404 Not Found",
                    content_type: "application/json",
                    extra_headers: vec![],
                    body: r#"{"error":"not found"}"#.to_owned(),
                }
            }
        })
        .await?;

        let mut stdout_lines = Vec::new();
        let mut stderr_lines = Vec::new();
        let res = run_logs_with_writers(
            LogsArgs {
                run_id: Some(run_id),
                latest: false,
                repo: None,
                step: Some(2),
                tail: Some(2),
                broker: broker_url,
                admin_token: None,
            },
            &mut |line| {
                stdout_lines.push(line.to_owned());
                Ok(true)
            },
            &mut |line| {
                stderr_lines.push(line.to_owned());
                Ok(())
            },
        )
        .await;
        handle.abort();
        res?;

        assert_eq!(
            stderr_lines,
            vec![format!(
                "run {run_id} | acme/demo (main @ deadbee) | completed/failure | worker=win-1"
            )]
        );
        assert_eq!(
            stdout_lines,
            vec!["=== Step 2: cargo test ===", "line 2", "boom"]
        );
        Ok(())
    }

    #[tokio::test]
    async fn logs_rejects_out_of_range_step_number() -> Result<(), String> {
        let run_id = Uuid::new_v4();
        let run_json = sample_run_json(
            run_id,
            "acme/demo",
            "completed",
            Some("success"),
            Some("win-1"),
        );
        let detail_body = serde_json::json!({
            "run": run_json,
            "steps": [],
            "artifacts": []
        })
        .to_string();

        let (broker_url, _seen, handle) = spawn_mock_broker(move |target| {
            if target == format!("/api/runs/{run_id}") {
                MockResponse {
                    status: "200 OK",
                    content_type: "application/json",
                    extra_headers: vec![],
                    body: detail_body.clone(),
                }
            } else {
                MockResponse {
                    status: "404 Not Found",
                    content_type: "application/json",
                    extra_headers: vec![],
                    body: r#"{"error":"not found"}"#.to_owned(),
                }
            }
        })
        .await?;

        let mut stdout_lines = Vec::new();
        let mut stderr_lines = Vec::new();
        let res = run_logs_with_writers(
            LogsArgs {
                run_id: Some(run_id),
                latest: false,
                repo: None,
                step: Some(5),
                tail: None,
                broker: broker_url,
                admin_token: None,
            },
            &mut |line| {
                stdout_lines.push(line.to_owned());
                Ok(true)
            },
            &mut |line| {
                stderr_lines.push(line.to_owned());
                Ok(())
            },
        )
        .await;
        handle.abort();

        let err = res
            .err()
            .ok_or_else(|| "expected out-of-range step error".to_owned())?;
        assert!(err.contains("step 5 does not exist; run has 2 step(s)"));
        assert!(stdout_lines.is_empty());
        assert!(stderr_lines.is_empty());
        Ok(())
    }

    #[test]
    fn percent_encodes_repo_query_values() {
        assert_eq!(
            percent_encode_component("acme/ci-router"),
            "acme%2Fci-router"
        );
        assert_eq!(percent_encode_component("a&b=c d"), "a%26b%3Dc%20d");
    }

    #[tokio::test]
    async fn logs_tail_only_queries_tail_endpoint() -> Result<(), String> {
        let run_id = Uuid::new_v4();
        let run_json = sample_run_json(run_id, "acme/demo", "running", None, Some("vps-1"));
        let detail_body = serde_json::json!({
            "run": run_json,
            "steps": [
                { "stepIndex": 0, "command": "cargo fmt --check", "exitCode": 0, "startedAt": null, "finishedAt": null, "durationMs": 50 },
                { "stepIndex": 1, "command": "cargo test", "exitCode": null, "startedAt": null, "finishedAt": null, "durationMs": null }
            ],
            "artifacts": []
        })
        .to_string();
        let logs_body = serde_json::json!([
            { "runId": run_id, "stepIndex": 0, "stream": "stdout", "seq": 9, "text": "fmt ok\n", "createdAt": "2026-01-01T00:00:02Z" },
            { "runId": run_id, "stepIndex": 1, "stream": "stdout", "seq": 10, "text": "running tests\n", "createdAt": "2026-01-01T00:00:03Z" }
        ])
        .to_string();

        let (broker_url, seen, handle) = spawn_mock_broker(move |target| {
            if target == format!("/api/runs/{run_id}") {
                MockResponse {
                    status: "200 OK",
                    content_type: "application/json",
                    extra_headers: vec![],
                    body: detail_body.clone(),
                }
            } else if target == format!("/api/runs/{run_id}/logs?tail=true&limit=2") {
                MockResponse {
                    status: "200 OK",
                    content_type: "application/json",
                    extra_headers: vec![
                        ("x-total-log-lines", "10"),
                        ("x-has-earlier-logs", "true"),
                    ],
                    body: logs_body.clone(),
                }
            } else {
                MockResponse {
                    status: "404 Not Found",
                    content_type: "application/json",
                    extra_headers: vec![],
                    body: r#"{"error":"not found"}"#.to_owned(),
                }
            }
        })
        .await?;

        let mut stdout_lines = Vec::new();
        let mut stderr_lines = Vec::new();
        let res = run_logs_with_writers(
            LogsArgs {
                run_id: Some(run_id),
                latest: false,
                repo: None,
                step: None,
                tail: Some(2),
                broker: broker_url,
                admin_token: None,
            },
            &mut |line| {
                stdout_lines.push(line.to_owned());
                Ok(true)
            },
            &mut |line| {
                stderr_lines.push(line.to_owned());
                Ok(())
            },
        )
        .await;
        handle.abort();
        res?;

        assert_eq!(
            stderr_lines,
            vec![format!(
                "run {run_id} | acme/demo (main @ deadbee) | running | worker=vps-1"
            )]
        );
        assert_eq!(
            stdout_lines,
            vec![
                "=== Step 1: cargo fmt --check ===",
                "fmt ok",
                "",
                "=== Step 2: cargo test ===",
                "running tests",
            ]
        );
        let recorded = seen.lock().map_err(|_| "lock poisoned".to_owned())?;
        assert_eq!(recorded.len(), 2);
        assert_eq!(
            recorded[1].0,
            format!("/api/runs/{run_id}/logs?tail=true&limit=2")
        );
        Ok(())
    }

    #[tokio::test]
    async fn logs_stops_cleanly_on_broken_pipe_signal() -> Result<(), String> {
        let run_id = Uuid::new_v4();
        let run_json = sample_run_json(
            run_id,
            "acme/demo",
            "completed",
            Some("success"),
            Some("vps-1"),
        );
        let detail_body = serde_json::json!({
            "run": run_json,
            "steps": [],
            "artifacts": []
        })
        .to_string();
        let raw_body = "line 1\nline 2\nline 3\n".to_owned();

        let (broker_url, _seen, handle) = spawn_mock_broker(move |target| {
            if target == format!("/api/runs/{run_id}") {
                MockResponse {
                    status: "200 OK",
                    content_type: "application/json",
                    extra_headers: vec![],
                    body: detail_body.clone(),
                }
            } else if target == format!("/api/runs/{run_id}/logs/raw") {
                MockResponse {
                    status: "200 OK",
                    content_type: "text/plain; charset=utf-8",
                    extra_headers: vec![],
                    body: raw_body.clone(),
                }
            } else {
                MockResponse {
                    status: "404 Not Found",
                    content_type: "application/json",
                    extra_headers: vec![],
                    body: r#"{"error":"not found"}"#.to_owned(),
                }
            }
        })
        .await?;

        let mut received = Vec::new();
        let res = run_logs_with_writers(
            LogsArgs {
                run_id: Some(run_id),
                latest: false,
                repo: None,
                step: None,
                tail: None,
                broker: broker_url,
                admin_token: None,
            },
            &mut |line| {
                received.push(line.to_owned());
                Ok(false)
            },
            &mut |_| Ok(()),
        )
        .await;
        handle.abort();
        res?;
        assert_eq!(received, vec!["line 1"]);
        Ok(())
    }

    #[tokio::test]
    async fn logs_latest_errors_cleanly_when_no_runs_match() -> Result<(), String> {
        let empty_body = serde_json::json!({
            "runs": [],
            "total": 0,
            "hasMore": false,
            "repos": [],
            "workers": []
        })
        .to_string();

        let (broker_url, _seen, handle) = spawn_mock_broker(move |_| MockResponse {
            status: "200 OK",
            content_type: "application/json",
            extra_headers: vec![],
            body: empty_body.clone(),
        })
        .await?;

        let mut stdout_lines = Vec::new();
        let mut stderr_lines = Vec::new();
        let res = run_logs_with_writers(
            LogsArgs {
                run_id: None,
                latest: true,
                repo: Some("acme/missing".to_owned()),
                step: None,
                tail: None,
                broker: broker_url,
                admin_token: None,
            },
            &mut |line| {
                stdout_lines.push(line.to_owned());
                Ok(true)
            },
            &mut |line| {
                stderr_lines.push(line.to_owned());
                Ok(())
            },
        )
        .await;
        handle.abort();

        let err = res.err().ok_or_else(|| "expected error".to_owned())?;
        assert!(err.contains("acme/missing"));
        assert!(stdout_lines.is_empty());
        assert!(stderr_lines.is_empty());
        Ok(())
    }
}
