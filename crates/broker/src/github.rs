use crate::config::{GitHubAppConfig, GitHubBillingConfig};
use chrono::{DateTime, Datelike, Utc};
use ci_router_protocol::config::is_valid_fallback_workflow;
use ci_router_protocol::obs;
use ci_router_protocol::text::{percent_encode_component, truncate_utf8};
use ci_router_protocol::wire::{
    GitHubActionsQuota, RunConclusion, RunRecord, RunStatus, StepRecord,
};
use hmac::{Hmac, KeyInit, Mac};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use thiserror::Error;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

const GITHUB_API_TIMEOUT: Duration = Duration::from_secs(15);
const GITHUB_API_VERSION: &str = "2022-11-28";
const EXCERPT_CONTEXT_BEFORE: usize = 4;
const EXCERPT_CONTEXT_AFTER: usize = 25;
const EXCERPT_FALLBACK_TAIL_LINES: usize = 40;
const MAX_EXCERPT_BYTES: usize = 8_000;
const MAX_CHECK_RUN_TEXT_BYTES: usize = 60_000;
const MAX_EXCERPT_LINE_BYTES: usize = 4 * 1024;
const MAX_API_ERROR_BYTES: usize = 240;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailureLogContext {
    pub step_index: usize,
    pub step_command: Option<String>,
    pub exit_code: Option<i32>,
    pub lines: Vec<String>,
}

#[derive(Debug, Error)]
pub enum GitHubError {
    #[error("GitHub App JWT error: {0}")]
    Jwt(#[from] jsonwebtoken::errors::Error),
    #[error("GitHub HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("GitHub API returned HTTP {status}: {message}")]
    ApiStatus { status: u16, message: String },
    #[error("GitHub config error: {0}")]
    Config(String),
    #[error("GitHub response parse error: {0}")]
    Parse(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitHead {
    pub commit_sha: String,
    pub tree_sha: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequestInfo {
    pub number: u64,
    pub draft: bool,
    pub head_sha: String,
    pub base_sha: String,
    pub head_ref: String,
    pub head_repo_full_name: String,
    pub base_repo_full_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckRunStatus {
    Queued,
    InProgress,
    Completed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckRunConclusion {
    Success,
    Failure,
    Cancelled,
    TimedOut,
    Skipped,
    Neutral,
}

#[derive(Debug, Clone)]
pub struct CheckRunUpdate {
    pub name: String,
    pub head_sha: String,
    pub status: CheckRunStatus,
    pub conclusion: Option<CheckRunConclusion>,
    pub details_url: String,
    pub external_id: String,
    pub title: String,
    pub summary: String,
    pub text: Option<String>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
}

/// Verifies GitHub `X-Hub-Signature-256` webhook HMAC using constant-time digest comparison.
#[must_use]
pub fn verify_webhook_signature(secret: &str, body: &[u8], signature_header: Option<&str>) -> bool {
    if secret.is_empty() {
        return false;
    }
    let Some(header) = signature_header else {
        return false;
    };
    let Some(hex_sig) = header.strip_prefix("sha256=") else {
        return false;
    };
    let Ok(provided_bytes) = hex::decode(hex_sig) else {
        return false;
    };
    if provided_bytes.len() != 32 {
        return false;
    }
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(body);
    let expected = mac.finalize().into_bytes();
    bool::from(expected.as_slice().ct_eq(provided_bytes.as_slice()))
}

#[must_use]
pub fn build_check_run_update(
    run: &RunRecord,
    steps: &[StepRecord],
    public_url: &str,
    failure_logs: Option<&FailureLogContext>,
) -> CheckRunUpdate {
    let status = match run.status {
        RunStatus::Queued => CheckRunStatus::Queued,
        RunStatus::Running => CheckRunStatus::InProgress,
        RunStatus::Completed => CheckRunStatus::Completed,
    };

    let conclusion = run.conclusion.map(|c| match c {
        RunConclusion::Success => CheckRunConclusion::Success,
        RunConclusion::Failure => CheckRunConclusion::Failure,
        RunConclusion::Cancelled => CheckRunConclusion::Cancelled,
        RunConclusion::TimedOut => CheckRunConclusion::TimedOut,
        RunConclusion::Skipped => CheckRunConclusion::Skipped,
        RunConclusion::DispatchedGithub => CheckRunConclusion::Neutral,
    });

    let machine_badge = match (run.conclusion, run.assigned_worker.as_deref()) {
        (Some(RunConclusion::DispatchedGithub), _) => "[github-hosted]".to_owned(),
        (_, Some(worker)) => format!("[{worker}]"),
        _ => "[queued]".to_owned(),
    };

    let title = match run.status {
        RunStatus::Queued => format!("{machine_badge} Queued on CI Router"),
        RunStatus::Running => format!("{machine_badge} Running checks"),
        RunStatus::Completed => match run.conclusion {
            Some(RunConclusion::Success) => format!("{machine_badge} Checks passed"),
            Some(RunConclusion::Failure) => format!("{machine_badge} Checks failed"),
            Some(RunConclusion::Cancelled) => format!("{machine_badge} Run cancelled"),
            Some(RunConclusion::TimedOut) => format!("{machine_badge} Run timed out"),
            Some(RunConclusion::Skipped) => format!("{machine_badge} Run skipped"),
            Some(RunConclusion::DispatchedGithub) => {
                format!("{machine_badge} Overflowed to GitHub Actions")
            }
            None => format!("{machine_badge} Completed"),
        },
    };

    let mut summary_lines = Vec::new();
    if let Some(s) = &run.summary {
        summary_lines.push(s.clone());
    }
    summary_lines.push(format!(
        "Machine: `{}` | Tier: `{:?}` | Commit: `{}`",
        run.assigned_worker.as_deref().unwrap_or("unassigned"),
        run.tier,
        truncate_utf8(&run.commit_sha, 12)
    ));

    let step_table = if steps.is_empty() {
        None
    } else {
        let mut lines = vec![
            "| # | Command | Exit | Duration |".to_owned(),
            "| --- | --- | --- | --- |".to_owned(),
        ];
        for step in steps {
            let exit = step
                .exit_code
                .map_or_else(|| "running".to_owned(), |c| c.to_string());
            let dur = step
                .duration_ms
                .map_or_else(|| "-".to_owned(), |ms| format!("{ms} ms"));
            let cmd = step.command.replace('|', "\\|");
            lines.push(format!(
                "| {} | `{}` | {} | {} |",
                step.step_index + 1,
                cmd,
                exit,
                dur
            ));
        }
        Some(lines.join("\n"))
    };

    let is_failed = run.status == RunStatus::Completed
        && matches!(
            run.conclusion,
            Some(RunConclusion::Failure | RunConclusion::TimedOut)
        );
    let text = assemble_check_run_text(step_table, if is_failed { failure_logs } else { None });

    let details_url = format!("{}/runs/{}", public_url.trim_end_matches('/'), run.id);

    CheckRunUpdate {
        name: run.check_name.clone(),
        head_sha: run.commit_sha.clone(),
        status,
        conclusion,
        details_url,
        external_id: run.id.to_string(),
        title,
        summary: summary_lines.join("\n\n"),
        text,
        started_at: run.started_at,
        completed_at: run.finished_at,
    }
}

/// Extracts a concise, sanitized failure log excerpt focused on the first strong error marker
/// (preferring real errors over generic footers and stack frames), or the trailing 40 lines.
#[must_use]
pub fn extract_failure_excerpt(raw_chunks: &[String]) -> Option<String> {
    extract_failure_excerpt_with_cap(raw_chunks, MAX_EXCERPT_BYTES)
}

fn extract_failure_excerpt_with_cap(raw_chunks: &[String], max_bytes: usize) -> Option<String> {
    let mut lines: Vec<String> = Vec::new();
    for chunk in raw_chunks {
        let cleaned = strip_ansi(chunk);
        let without_trailing_nl = cleaned.trim_end_matches('\n');
        if without_trailing_nl.is_empty() {
            if !lines.is_empty() {
                lines.push(String::new());
            }
            continue;
        }
        for line in without_trailing_nl.split('\n') {
            if lines.is_empty() && line.trim().is_empty() {
                continue;
            }
            lines.push(truncate_utf8(line, MAX_EXCERPT_LINE_BYTES).to_owned());
        }
    }
    while lines.last().is_some_and(|l| l.trim().is_empty()) {
        lines.pop();
    }
    if lines.is_empty() {
        return None;
    }

    let matched_idx = find_best_error_line(&lines);
    let selected = match matched_idx {
        Some(idx) => {
            let start = idx.saturating_sub(EXCERPT_CONTEXT_BEFORE);
            let end = (idx + 1 + EXCERPT_CONTEXT_AFTER).min(lines.len());
            &lines[start..end]
        }
        None => {
            let start = lines.len().saturating_sub(EXCERPT_FALLBACK_TAIL_LINES);
            &lines[start..]
        }
    };

    let mut sanitized_lines = Vec::with_capacity(selected.len());
    for line in selected {
        sanitized_lines.push(obs::sanitize_error_text(line));
    }
    let joined = sanitized_lines.join("\n");
    if joined.trim().is_empty() {
        return None;
    }
    if matched_idx.is_some() {
        Some(truncate_utf8_with_suffix(
            &joined,
            max_bytes,
            "\n... (truncated)",
        ))
    } else {
        Some(truncate_tail_utf8_with_prefix(
            &joined,
            max_bytes,
            "... (earlier lines truncated)\n",
        ))
    }
}

fn find_best_error_line(lines: &[String]) -> Option<usize> {
    // Pass 1: strong error markers, skipping generic footers and stack frames.
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || is_generic_footer(trimmed) || is_stack_frame(trimmed) {
            continue;
        }
        if has_strong_error_marker(trimmed) {
            return Some(idx);
        }
    }

    // Pass 2: generic lowercase `error:` lines (e.g. clippy `-D warnings`), still skipping footers/frames.
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || is_generic_footer(trimmed) || is_stack_frame(trimmed) {
            continue;
        }
        if trimmed.to_ascii_lowercase().starts_with("error:") {
            return Some(idx);
        }
    }

    None
}

fn is_generic_footer(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("error: could not compile")
        || lower.starts_with("error: test failed")
        || lower.starts_with("error: aborting due to")
        || trimmed == "FAIL"
}

fn is_stack_frame(trimmed: &str) -> bool {
    trimmed.starts_with("at ")
}

fn has_strong_error_marker(trimmed: &str) -> bool {
    if trimmed.starts_with('✗') || trimmed.starts_with('×') || trimmed.starts_with('✖') {
        return true;
    }
    const SUBSTRING_MARKERS: &[&str] = &[
        "error[",
        "--- FAIL:",
        "AssertionError",
        "panicked at",
        "error TS",
        "Error:",
        "ERROR:",
        "fatal:",
    ];
    if SUBSTRING_MARKERS
        .iter()
        .any(|marker| trimmed.contains(marker))
    {
        return true;
    }
    contains_nonzero_fail_marker(trimmed)
}

/// Matches `FAIL <rest>` at a word boundary while excluding zero-failure summaries such as
/// `PASS 40 FAIL 0` or `FAIL 0 failed`.
fn contains_nonzero_fail_marker(trimmed: &str) -> bool {
    let bytes = trimmed.as_bytes();
    let mut last_zero_summary = None;
    let mut offset = 0usize;
    while let Some(rel) = trimmed[offset..].find("FAIL ") {
        let idx = offset + rel;
        let word_start_ok =
            idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric() && bytes[idx - 1] != b'_';
        if word_start_ok {
            let after = trimmed[idx + 5..].trim_start();
            let zero_summary =
                *last_zero_summary.get_or_insert_with(|| last_zero_failed_summary(trimmed));
            if !after.is_empty()
                && !starts_with_zero_word(after)
                && zero_summary.is_none_or(|pos| pos < trimmed.len() - after.len())
            {
                return true;
            }
        }
        offset = idx + 5;
    }
    false
}

fn starts_with_zero_word(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('0') else {
        return false;
    };
    rest.chars()
        .next()
        .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_')
}

/// Returns the byte offset of the last standalone `0 failed` in `s`.
fn last_zero_failed_summary(s: &str) -> Option<usize> {
    let lower = s.to_ascii_lowercase();
    let mut last = None;
    let mut offset = 0usize;
    while let Some(rel) = lower[offset..].find("0 failed") {
        let idx = offset + rel;
        let before_ok = idx == 0 || !lower.as_bytes()[idx - 1].is_ascii_alphanumeric();
        let after_idx = idx + "0 failed".len();
        let after_ok = lower[after_idx..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        if before_ok && after_ok {
            last = Some(idx);
        }
        offset = after_idx;
    }
    last
}

fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            continue;
        }
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(c) if ('@'..='_').contains(&c) => {
                    let _ = chars.next();
                }
                _ => {}
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn markdown_code_fence(content: &str) -> String {
    let mut max_run = 0usize;
    let mut current = 0usize;
    for ch in content.chars() {
        if ch == '`' {
            current += 1;
            if current > max_run {
                max_run = current;
            }
        } else {
            current = 0;
        }
    }
    "`".repeat(max_run.max(2) + 1)
}

fn build_failure_excerpt_markdown(
    ctx: &FailureLogContext,
    max_section_bytes: usize,
) -> Option<String> {
    let heading = match ctx
        .step_command
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(cmd) => {
            let safe_cmd = obs::sanitize_error_text(cmd).replace('`', "'");
            format!(
                "### Failure excerpt (Step {}: `{safe_cmd}`)",
                ctx.step_index + 1
            )
        }
        None => format!("### Failure excerpt (Step {})", ctx.step_index + 1),
    };
    // Reserve room for heading, newlines, language tag, and opening/closing fences.
    let wrapper_reserve = heading.len() + 32;
    if max_section_bytes <= wrapper_reserve + 32 {
        return None;
    }
    let excerpt_budget = (max_section_bytes - wrapper_reserve).min(MAX_EXCERPT_BYTES);
    let Some(excerpt) = extract_failure_excerpt_with_cap(&ctx.lines, excerpt_budget) else {
        let code = ctx.exit_code.filter(|&c| c != 0)?;
        let note = format!(
            "{heading}\n\nStep {} exited with code {code} (no log output).",
            ctx.step_index + 1
        );
        return (note.len() <= max_section_bytes).then_some(note);
    };
    let fence = markdown_code_fence(&excerpt);
    let section = format!("{heading}\n\n{fence}text\n{excerpt}\n{fence}");
    if section.len() <= max_section_bytes {
        return Some(section);
    }
    // Re-cap strictly if an unusually long backtick run widened the fence beyond our reserve.
    let exact_wrapper = heading.len() + 2 + fence.len() + 4 + 1 + 1 + fence.len();
    let tight_budget = max_section_bytes.checked_sub(exact_wrapper)?;
    let tight_excerpt = extract_failure_excerpt_with_cap(&ctx.lines, tight_budget)?;
    let tight_fence = markdown_code_fence(&tight_excerpt);
    Some(format!(
        "{heading}\n\n{tight_fence}text\n{tight_excerpt}\n{tight_fence}"
    ))
}

fn assemble_check_run_text(
    step_table: Option<String>,
    failure_logs: Option<&FailureLogContext>,
) -> Option<String> {
    match step_table {
        Some(table) => {
            if table.len() >= MAX_CHECK_RUN_TEXT_BYTES {
                return Some(truncate_utf8_with_suffix(
                    &table,
                    MAX_CHECK_RUN_TEXT_BYTES,
                    "\n... (truncated)",
                ));
            }
            let remaining = MAX_CHECK_RUN_TEXT_BYTES.saturating_sub(table.len() + 2);
            if let Some(excerpt_section) =
                failure_logs.and_then(|ctx| build_failure_excerpt_markdown(ctx, remaining))
            {
                Some(format!("{table}\n\n{excerpt_section}"))
            } else {
                Some(table)
            }
        }
        None => failure_logs
            .and_then(|ctx| build_failure_excerpt_markdown(ctx, MAX_CHECK_RUN_TEXT_BYTES)),
    }
}

fn truncate_utf8_with_suffix(input: &str, max_bytes: usize, suffix: &str) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let keep = max_bytes.saturating_sub(suffix.len());
    let mut end = keep.min(input.len());
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + suffix.len());
    out.push_str(&input[..end]);
    out.push_str(suffix);
    out
}

/// Drops leading bytes/lines so the trailing end of the log is preserved within `max_bytes`.
fn truncate_tail_utf8_with_prefix(input: &str, max_bytes: usize, prefix: &str) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let budget = max_bytes.saturating_sub(prefix.len());
    if budget == 0 {
        return truncate_utf8_with_suffix(prefix, max_bytes, "");
    }
    let mut start = input.len().saturating_sub(budget);
    while start < input.len() && !input.is_char_boundary(start) {
        start += 1;
    }
    // Snap forward to the next full line when cutting mid-line, unless doing so would drop the tail.
    if start > 0
        && input.as_bytes()[start - 1] != b'\n'
        && let Some(nl_rel) = input[start..].find('\n')
        && start + nl_rel + 1 < input.len()
    {
        start += nl_rel + 1;
    }
    let tail = &input[start..];
    let mut out = String::with_capacity(prefix.len() + tail.len());
    out.push_str(prefix);
    out.push_str(tail);
    out
}

pub trait GitHubClient: Send + Sync {
    fn fetch_ci_config<'a>(
        &'a self,
        installation_id: u64,
        repo_full_name: &'a str,
        git_ref: &'a str,
    ) -> BoxFuture<'a, Result<Option<String>, GitHubError>>;

    fn fetch_pr_files<'a>(
        &'a self,
        installation_id: u64,
        repo_full_name: &'a str,
        pr_number: u64,
    ) -> BoxFuture<'a, Result<Option<Vec<String>>, GitHubError>>;

    fn fetch_pull_request<'a>(
        &'a self,
        installation_id: u64,
        repo_full_name: &'a str,
        pr_number: u64,
    ) -> BoxFuture<'a, Result<PullRequestInfo, GitHubError>>;

    /// Resolves a branch, tag or SHA. GitHub also resolves SHAs that exist only in a fork, so
    /// pass an untrusted branch name as `heads/<name>`.
    fn fetch_branch_head<'a>(
        &'a self,
        installation_id: u64,
        repo_full_name: &'a str,
        git_ref: &'a str,
    ) -> BoxFuture<'a, Result<CommitHead, GitHubError>>;

    fn fetch_repo_private<'a>(
        &'a self,
        installation_id: u64,
        repo_full_name: &'a str,
    ) -> BoxFuture<'a, Result<bool, GitHubError>>;

    fn mint_clone_token<'a>(
        &'a self,
        installation_id: u64,
        repo_full_name: &'a str,
    ) -> BoxFuture<'a, Result<String, GitHubError>>;

    fn create_check_run<'a>(
        &'a self,
        installation_id: u64,
        repo_full_name: &'a str,
        payload: CheckRunUpdate,
    ) -> BoxFuture<'a, Result<u64, GitHubError>>;

    fn update_check_run<'a>(
        &'a self,
        installation_id: u64,
        repo_full_name: &'a str,
        check_run_id: u64,
        payload: CheckRunUpdate,
    ) -> BoxFuture<'a, Result<(), GitHubError>>;

    fn trigger_workflow_dispatch<'a>(
        &'a self,
        installation_id: u64,
        repo_full_name: &'a str,
        workflow: &'a str,
        git_ref: &'a str,
    ) -> BoxFuture<'a, Result<(), GitHubError>>;
}

pub struct NoopGitHubClient;

impl GitHubClient for NoopGitHubClient {
    fn fetch_ci_config<'a>(
        &'a self,
        _installation_id: u64,
        _repo_full_name: &'a str,
        _commit_sha: &'a str,
    ) -> BoxFuture<'a, Result<Option<String>, GitHubError>> {
        Box::pin(async { Ok(None) })
    }

    fn fetch_pr_files<'a>(
        &'a self,
        _installation_id: u64,
        _repo_full_name: &'a str,
        _pr_number: u64,
    ) -> BoxFuture<'a, Result<Option<Vec<String>>, GitHubError>> {
        Box::pin(async { Ok(Some(Vec::new())) })
    }

    fn fetch_pull_request<'a>(
        &'a self,
        _installation_id: u64,
        _repo_full_name: &'a str,
        _pr_number: u64,
    ) -> BoxFuture<'a, Result<PullRequestInfo, GitHubError>> {
        Box::pin(async {
            Err(GitHubError::Config(
                "GitHub client not configured".to_owned(),
            ))
        })
    }

    fn fetch_branch_head<'a>(
        &'a self,
        _installation_id: u64,
        _repo_full_name: &'a str,
        _branch: &'a str,
    ) -> BoxFuture<'a, Result<CommitHead, GitHubError>> {
        Box::pin(async {
            Err(GitHubError::Config(
                "GitHub client not configured".to_owned(),
            ))
        })
    }

    fn fetch_repo_private<'a>(
        &'a self,
        _installation_id: u64,
        _repo_full_name: &'a str,
    ) -> BoxFuture<'a, Result<bool, GitHubError>> {
        Box::pin(async {
            Err(GitHubError::Config(
                "GitHub client not configured".to_owned(),
            ))
        })
    }

    fn mint_clone_token<'a>(
        &'a self,
        _installation_id: u64,
        _repo_full_name: &'a str,
    ) -> BoxFuture<'a, Result<String, GitHubError>> {
        Box::pin(async { Ok(String::new()) })
    }

    fn create_check_run<'a>(
        &'a self,
        _installation_id: u64,
        _repo_full_name: &'a str,
        _payload: CheckRunUpdate,
    ) -> BoxFuture<'a, Result<u64, GitHubError>> {
        Box::pin(async { Ok(0) })
    }

    fn update_check_run<'a>(
        &'a self,
        _installation_id: u64,
        _repo_full_name: &'a str,
        _check_run_id: u64,
        _payload: CheckRunUpdate,
    ) -> BoxFuture<'a, Result<(), GitHubError>> {
        Box::pin(async { Ok(()) })
    }

    fn trigger_workflow_dispatch<'a>(
        &'a self,
        _installation_id: u64,
        _repo_full_name: &'a str,
        _workflow: &'a str,
        _git_ref: &'a str,
    ) -> BoxFuture<'a, Result<(), GitHubError>> {
        Box::pin(async { Ok(()) })
    }
}

pub struct HttpGitHubClient {
    app_id: u64,
    encoding_key: EncodingKey,
    api_base_url: String,
    http: reqwest::Client,
}

#[derive(Serialize)]
struct JwtClaims {
    iat: i64,
    exp: i64,
    iss: String,
}

#[derive(Deserialize)]
struct AccessTokenResponse {
    token: String,
}

#[derive(Deserialize)]
struct PrFileResponse {
    filename: String,
}

#[derive(Deserialize)]
struct PullRequestResponse {
    number: u64,
    #[serde(default)]
    draft: bool,
    head: PullRequestBranchResponse,
    base: PullRequestBranchResponse,
}

#[derive(Deserialize)]
struct PullRequestBranchResponse {
    sha: String,
    #[serde(rename = "ref")]
    git_ref: String,
    #[serde(default)]
    repo: Option<PullRequestRepoResponse>,
}

#[derive(Deserialize)]
struct PullRequestRepoResponse {
    full_name: String,
}

#[derive(Deserialize)]
struct RepoResponse {
    private: bool,
}

#[derive(Deserialize)]
struct CommitResponse {
    sha: String,
    commit: CommitInner,
}

#[derive(Deserialize)]
struct CommitInner {
    tree: CommitTree,
}

#[derive(Deserialize)]
struct CommitTree {
    sha: String,
}

#[derive(Deserialize)]
struct CheckRunCreateResponse {
    id: u64,
}

#[derive(Serialize)]
struct CheckRunOutputBody {
    title: String,
    summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
}

#[derive(Serialize)]
struct CheckRunRequestBody {
    name: String,
    head_sha: String,
    status: CheckRunStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    conclusion: Option<CheckRunConclusion>,
    details_url: String,
    external_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    started_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    completed_at: Option<DateTime<Utc>>,
    output: CheckRunOutputBody,
}

#[derive(Clone, Copy)]
enum TokenScope<'a> {
    Installation,
    CloneRepo(&'a str),
    DispatchWorkflow(&'a str),
}

impl TokenScope<'_> {
    const fn operation(self) -> &'static str {
        match self {
            Self::Installation => "mint_installation_token",
            Self::CloneRepo(_) => "mint_clone_token",
            Self::DispatchWorkflow(_) => "mint_dispatch_token",
        }
    }

    fn request_body(self) -> serde_json::Value {
        // The access token API takes repository names without their owner.
        let name = |full_name: &str| {
            full_name
                .split_once('/')
                .map_or(full_name, |(_, name)| name)
                .to_owned()
        };
        match self {
            Self::Installation => serde_json::json!({}),
            Self::CloneRepo(repo) => serde_json::json!({
                "repositories": [name(repo)],
                "permissions": { "contents": "read" }
            }),
            Self::DispatchWorkflow(repo) => serde_json::json!({
                "repositories": [name(repo)],
                "permissions": { "actions": "write" }
            }),
        }
    }
}

/// Encodes a branch, tag or commit as one URL component that cannot change the API path.
fn encode_git_ref(git_ref: &str) -> Result<String, GitHubError> {
    let invalid = git_ref.is_empty()
        || git_ref
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
        || git_ref
            .split('/')
            .any(|part| matches!(part, "" | "." | ".."));
    if invalid {
        return Err(GitHubError::Config(format!(
            "invalid git ref '{}'",
            git_ref.escape_default()
        )));
    }
    Ok(percent_encode_component(git_ref))
}

impl HttpGitHubClient {
    pub fn new(config: &GitHubAppConfig) -> Result<Self, GitHubError> {
        let encoding_key = EncodingKey::from_rsa_pem(config.private_key_pem.as_bytes())?;
        let http = reqwest::Client::builder()
            .timeout(GITHUB_API_TIMEOUT)
            .user_agent(format!("ci-router-broker/{}", obs::RELEASE_VERSION))
            .build()?;
        Ok(Self {
            app_id: config.app_id,
            encoding_key,
            api_base_url: config.api_base_url.trim_end_matches('/').to_owned(),
            http,
        })
    }

    pub fn mint_app_jwt(&self) -> Result<String, GitHubError> {
        let now = Utc::now().timestamp();
        let claims = JwtClaims {
            iat: now - 60,
            exp: now + 540,
            iss: self.app_id.to_string(),
        };
        let header = Header::new(Algorithm::RS256);
        Ok(jsonwebtoken::encode(&header, &claims, &self.encoding_key)?)
    }

    async fn exchange_installation_token(
        &self,
        installation_id: u64,
        scope: TokenScope<'_>,
    ) -> Result<String, GitHubError> {
        let started = Instant::now();
        let op = scope.operation();
        let jwt = self.mint_app_jwt()?;
        let url = format!(
            "{}/app/installations/{installation_id}/access_tokens",
            self.api_base_url
        );

        let resp = self
            .http
            .post(&url)
            .bearer_auth(jwt)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .json(&scope.request_body())
            .send()
            .await;

        let elapsed = started.elapsed().as_millis() as u64;
        match resp {
            Ok(r) if r.status().is_success() => {
                let parsed: AccessTokenResponse = r.json().await?;
                obs::report_external_call("github", op, "ok", elapsed, "token exchanged");
                Ok(parsed.token)
            }
            Ok(r) => {
                let status = r.status().as_u16();
                let text = r.text().await.unwrap_or_default();
                obs::report_external_call(
                    "github",
                    op,
                    "error",
                    elapsed,
                    &format!("http {status}"),
                );
                Err(GitHubError::ApiStatus {
                    status,
                    message: truncate_error(&text),
                })
            }
            Err(err) => {
                obs::report_external_call("github", op, "error", elapsed, &err.to_string());
                Err(GitHubError::Http(err))
            }
        }
    }
}

impl GitHubClient for HttpGitHubClient {
    fn fetch_ci_config<'a>(
        &'a self,
        installation_id: u64,
        repo_full_name: &'a str,
        git_ref: &'a str,
    ) -> BoxFuture<'a, Result<Option<String>, GitHubError>> {
        Box::pin(async move {
            let encoded_ref = encode_git_ref(git_ref)?;
            let token = self
                .exchange_installation_token(installation_id, TokenScope::Installation)
                .await?;
            let started = Instant::now();
            let url = format!(
                "{}/repos/{repo_full_name}/contents/.ci.json?ref={encoded_ref}",
                self.api_base_url
            );
            let resp = self
                .http
                .get(&url)
                .bearer_auth(&token)
                .header("Accept", "application/vnd.github.raw+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .send()
                .await;
            let elapsed = started.elapsed().as_millis() as u64;
            match resp {
                Ok(r) if r.status().as_u16() == 404 => {
                    obs::report_external_call(
                        "github",
                        "fetch_ci_config",
                        "ok",
                        elapsed,
                        "404 no .ci.json",
                    );
                    Ok(None)
                }
                Ok(r) if r.status().is_success() => {
                    let body = r.text().await?;
                    obs::report_external_call(
                        "github",
                        "fetch_ci_config",
                        "ok",
                        elapsed,
                        repo_full_name,
                    );
                    Ok(Some(body))
                }
                Ok(r) => {
                    let status = r.status().as_u16();
                    let text = r.text().await.unwrap_or_default();
                    obs::report_external_call(
                        "github",
                        "fetch_ci_config",
                        "error",
                        elapsed,
                        &format!("http {status}"),
                    );
                    Err(GitHubError::ApiStatus {
                        status,
                        message: truncate_error(&text),
                    })
                }
                Err(err) => {
                    obs::report_external_call(
                        "github",
                        "fetch_ci_config",
                        "error",
                        elapsed,
                        &err.to_string(),
                    );
                    Err(GitHubError::Http(err))
                }
            }
        })
    }

    fn fetch_pr_files<'a>(
        &'a self,
        installation_id: u64,
        repo_full_name: &'a str,
        pr_number: u64,
    ) -> BoxFuture<'a, Result<Option<Vec<String>>, GitHubError>> {
        Box::pin(async move {
            let token = self
                .exchange_installation_token(installation_id, TokenScope::Installation)
                .await?;
            fetch_pr_files_from_api(
                &self.http,
                &self.api_base_url,
                &token,
                repo_full_name,
                pr_number,
            )
            .await
        })
    }

    fn fetch_pull_request<'a>(
        &'a self,
        installation_id: u64,
        repo_full_name: &'a str,
        pr_number: u64,
    ) -> BoxFuture<'a, Result<PullRequestInfo, GitHubError>> {
        Box::pin(async move {
            let token = self
                .exchange_installation_token(installation_id, TokenScope::Installation)
                .await?;
            let started = Instant::now();
            let url = format!(
                "{}/repos/{repo_full_name}/pulls/{pr_number}",
                self.api_base_url
            );
            let resp = self
                .http
                .get(&url)
                .bearer_auth(&token)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .send()
                .await;
            let elapsed = started.elapsed().as_millis() as u64;
            match resp {
                Ok(r) if r.status().is_success() => {
                    let parsed: PullRequestResponse = r.json().await?;
                    obs::report_external_call(
                        "github",
                        "fetch_pull_request",
                        "ok",
                        elapsed,
                        &format!("{repo_full_name}#{pr_number}"),
                    );
                    Ok(PullRequestInfo {
                        number: parsed.number,
                        draft: parsed.draft,
                        head_sha: parsed.head.sha,
                        base_sha: parsed.base.sha,
                        head_ref: parsed.head.git_ref,
                        head_repo_full_name: parsed
                            .head
                            .repo
                            .map(|r| r.full_name)
                            .unwrap_or_default(),
                        base_repo_full_name: parsed
                            .base
                            .repo
                            .map(|r| r.full_name)
                            .unwrap_or_default(),
                    })
                }
                Ok(r) => {
                    let status = r.status().as_u16();
                    let text = r.text().await.unwrap_or_default();
                    obs::report_external_call(
                        "github",
                        "fetch_pull_request",
                        "error",
                        elapsed,
                        &format!("http {status}"),
                    );
                    Err(GitHubError::ApiStatus {
                        status,
                        message: truncate_error(&text),
                    })
                }
                Err(err) => {
                    obs::report_external_call(
                        "github",
                        "fetch_pull_request",
                        "error",
                        elapsed,
                        &err.to_string(),
                    );
                    Err(GitHubError::Http(err))
                }
            }
        })
    }

    fn fetch_branch_head<'a>(
        &'a self,
        installation_id: u64,
        repo_full_name: &'a str,
        git_ref: &'a str,
    ) -> BoxFuture<'a, Result<CommitHead, GitHubError>> {
        Box::pin(async move {
            let encoded_ref = encode_git_ref(git_ref)?;
            let token = self
                .exchange_installation_token(installation_id, TokenScope::Installation)
                .await?;
            let started = Instant::now();
            let url = format!(
                "{}/repos/{repo_full_name}/commits/{encoded_ref}",
                self.api_base_url
            );
            let resp = self
                .http
                .get(&url)
                .bearer_auth(&token)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .send()
                .await;
            let elapsed = started.elapsed().as_millis() as u64;
            match resp {
                Ok(r) if r.status().is_success() => {
                    let parsed: CommitResponse = r.json().await?;
                    obs::report_external_call(
                        "github",
                        "fetch_branch_head",
                        "ok",
                        elapsed,
                        git_ref,
                    );
                    Ok(CommitHead {
                        commit_sha: parsed.sha,
                        tree_sha: parsed.commit.tree.sha,
                    })
                }
                Ok(r) => {
                    let status = r.status().as_u16();
                    let text = r.text().await.unwrap_or_default();
                    obs::report_external_call(
                        "github",
                        "fetch_branch_head",
                        "error",
                        elapsed,
                        &format!("http {status}"),
                    );
                    Err(GitHubError::ApiStatus {
                        status,
                        message: truncate_error(&text),
                    })
                }
                Err(err) => {
                    obs::report_external_call(
                        "github",
                        "fetch_branch_head",
                        "error",
                        elapsed,
                        &err.to_string(),
                    );
                    Err(GitHubError::Http(err))
                }
            }
        })
    }

    fn fetch_repo_private<'a>(
        &'a self,
        installation_id: u64,
        repo_full_name: &'a str,
    ) -> BoxFuture<'a, Result<bool, GitHubError>> {
        Box::pin(async move {
            let token = self
                .exchange_installation_token(installation_id, TokenScope::Installation)
                .await?;
            let started = Instant::now();
            let url = format!("{}/repos/{repo_full_name}", self.api_base_url);
            let resp = self
                .http
                .get(&url)
                .bearer_auth(&token)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .send()
                .await;
            let elapsed = started.elapsed().as_millis() as u64;
            match resp {
                Ok(r) if r.status().is_success() => {
                    let parsed: RepoResponse = r.json().await?;
                    obs::report_external_call(
                        "github",
                        "fetch_repo_private",
                        "ok",
                        elapsed,
                        repo_full_name,
                    );
                    Ok(parsed.private)
                }
                Ok(r) => {
                    let status = r.status().as_u16();
                    let text = r.text().await.unwrap_or_default();
                    obs::report_external_call(
                        "github",
                        "fetch_repo_private",
                        "error",
                        elapsed,
                        &format!("http {status}"),
                    );
                    Err(GitHubError::ApiStatus {
                        status,
                        message: truncate_error(&text),
                    })
                }
                Err(err) => {
                    obs::report_external_call(
                        "github",
                        "fetch_repo_private",
                        "error",
                        elapsed,
                        &err.to_string(),
                    );
                    Err(GitHubError::Http(err))
                }
            }
        })
    }

    fn mint_clone_token<'a>(
        &'a self,
        installation_id: u64,
        repo_full_name: &'a str,
    ) -> BoxFuture<'a, Result<String, GitHubError>> {
        Box::pin(async move {
            self.exchange_installation_token(installation_id, TokenScope::CloneRepo(repo_full_name))
                .await
        })
    }

    fn create_check_run<'a>(
        &'a self,
        installation_id: u64,
        repo_full_name: &'a str,
        payload: CheckRunUpdate,
    ) -> BoxFuture<'a, Result<u64, GitHubError>> {
        Box::pin(async move {
            let token = self
                .exchange_installation_token(installation_id, TokenScope::Installation)
                .await?;
            let started = Instant::now();
            let url = format!("{}/repos/{repo_full_name}/check-runs", self.api_base_url);
            let body = to_check_run_body(payload);
            let resp = self
                .http
                .post(&url)
                .bearer_auth(&token)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .json(&body)
                .send()
                .await;
            let elapsed = started.elapsed().as_millis() as u64;
            match resp {
                Ok(r) if r.status().is_success() => {
                    let parsed: CheckRunCreateResponse = r.json().await?;
                    obs::report_external_call(
                        "github",
                        "create_check_run",
                        "ok",
                        elapsed,
                        &parsed.id.to_string(),
                    );
                    Ok(parsed.id)
                }
                Ok(r) => {
                    let status = r.status().as_u16();
                    let text = r.text().await.unwrap_or_default();
                    obs::report_external_call(
                        "github",
                        "create_check_run",
                        "error",
                        elapsed,
                        &format!("http {status}"),
                    );
                    Err(GitHubError::ApiStatus {
                        status,
                        message: truncate_error(&text),
                    })
                }
                Err(err) => {
                    obs::report_external_call(
                        "github",
                        "create_check_run",
                        "error",
                        elapsed,
                        &err.to_string(),
                    );
                    Err(GitHubError::Http(err))
                }
            }
        })
    }

    fn update_check_run<'a>(
        &'a self,
        installation_id: u64,
        repo_full_name: &'a str,
        check_run_id: u64,
        payload: CheckRunUpdate,
    ) -> BoxFuture<'a, Result<(), GitHubError>> {
        Box::pin(async move {
            let token = self
                .exchange_installation_token(installation_id, TokenScope::Installation)
                .await?;
            let started = Instant::now();
            let url = format!(
                "{}/repos/{repo_full_name}/check-runs/{check_run_id}",
                self.api_base_url
            );
            let body = to_check_run_body(payload);
            let resp = self
                .http
                .patch(&url)
                .bearer_auth(&token)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .json(&body)
                .send()
                .await;
            let elapsed = started.elapsed().as_millis() as u64;
            match resp {
                Ok(r) if r.status().is_success() => {
                    obs::report_external_call(
                        "github",
                        "update_check_run",
                        "ok",
                        elapsed,
                        &check_run_id.to_string(),
                    );
                    Ok(())
                }
                Ok(r) => {
                    let status = r.status().as_u16();
                    let text = r.text().await.unwrap_or_default();
                    obs::report_external_call(
                        "github",
                        "update_check_run",
                        "error",
                        elapsed,
                        &format!("http {status}"),
                    );
                    Err(GitHubError::ApiStatus {
                        status,
                        message: truncate_error(&text),
                    })
                }
                Err(err) => {
                    obs::report_external_call(
                        "github",
                        "update_check_run",
                        "error",
                        elapsed,
                        &err.to_string(),
                    );
                    Err(GitHubError::Http(err))
                }
            }
        })
    }

    fn trigger_workflow_dispatch<'a>(
        &'a self,
        installation_id: u64,
        repo_full_name: &'a str,
        workflow: &'a str,
        git_ref: &'a str,
    ) -> BoxFuture<'a, Result<(), GitHubError>> {
        Box::pin(async move {
            if !is_valid_fallback_workflow(workflow) {
                return Err(GitHubError::Config(format!(
                    "invalid fallback workflow '{}'",
                    workflow.escape_default()
                )));
            }
            let token = self
                .exchange_installation_token(
                    installation_id,
                    TokenScope::DispatchWorkflow(repo_full_name),
                )
                .await?;
            let started = Instant::now();
            let url = format!(
                "{}/repos/{repo_full_name}/actions/workflows/{workflow}/dispatches",
                self.api_base_url
            );
            let resp = self
                .http
                .post(&url)
                .bearer_auth(&token)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .json(&serde_json::json!({ "ref": git_ref }))
                .send()
                .await;
            let elapsed = started.elapsed().as_millis() as u64;
            match resp {
                Ok(r) if r.status().is_success() => {
                    obs::report_external_call(
                        "github",
                        "trigger_workflow_dispatch",
                        "ok",
                        elapsed,
                        workflow,
                    );
                    Ok(())
                }
                Ok(r) => {
                    let status = r.status().as_u16();
                    let text = r.text().await.unwrap_or_default();
                    obs::report_external_call(
                        "github",
                        "trigger_workflow_dispatch",
                        "error",
                        elapsed,
                        &format!("http {status}"),
                    );
                    Err(GitHubError::ApiStatus {
                        status,
                        message: truncate_error(&text),
                    })
                }
                Err(err) => {
                    obs::report_external_call(
                        "github",
                        "trigger_workflow_dispatch",
                        "error",
                        elapsed,
                        &err.to_string(),
                    );
                    Err(GitHubError::Http(err))
                }
            }
        })
    }
}

fn to_check_run_body(payload: CheckRunUpdate) -> CheckRunRequestBody {
    CheckRunRequestBody {
        name: payload.name,
        head_sha: payload.head_sha,
        status: payload.status,
        conclusion: payload.conclusion,
        details_url: payload.details_url,
        external_id: payload.external_id,
        started_at: payload.started_at,
        completed_at: payload.completed_at,
        output: CheckRunOutputBody {
            title: payload.title,
            summary: payload.summary,
            text: payload.text,
        },
    }
}

pub(crate) async fn fetch_pr_files_from_api(
    http: &reqwest::Client,
    api_base_url: &str,
    token: &str,
    repo_full_name: &str,
    pr_number: u64,
) -> Result<Option<Vec<String>>, GitHubError> {
    let started = Instant::now();
    let base = api_base_url.trim_end_matches('/');
    let mut all_files = Vec::new();
    let mut truncated = false;
    for page in 1u32..=5 {
        let url = format!(
            "{base}/repos/{repo_full_name}/pulls/{pr_number}/files?per_page=100&page={page}"
        );
        let resp = http
            .get(&url)
            .bearer_auth(token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .send()
            .await;
        let elapsed = started.elapsed().as_millis() as u64;
        match resp {
            Ok(r) if r.status().is_success() => {
                let batch: Vec<PrFileResponse> = r.json().await?;
                let count = batch.len();
                all_files.extend(batch.into_iter().map(|f| f.filename));
                if count < 100 {
                    obs::report_external_call(
                        "github",
                        "fetch_pr_files",
                        "ok",
                        elapsed,
                        &format!("{} files", all_files.len()),
                    );
                    break;
                }
                if page == 5 {
                    truncated = true;
                    obs::report_external_call(
                        "github",
                        "fetch_pr_files",
                        "ok",
                        elapsed,
                        "truncated at 500 files",
                    );
                }
            }
            Ok(r) => {
                let status = r.status().as_u16();
                let text = r.text().await.unwrap_or_default();
                obs::report_external_call(
                    "github",
                    "fetch_pr_files",
                    "error",
                    elapsed,
                    &format!("http {status}"),
                );
                return Err(GitHubError::ApiStatus {
                    status,
                    message: truncate_error(&text),
                });
            }
            Err(err) => {
                obs::report_external_call(
                    "github",
                    "fetch_pr_files",
                    "error",
                    elapsed,
                    &err.to_string(),
                );
                return Err(GitHubError::Http(err));
            }
        }
    }
    if truncated {
        Ok(None)
    } else {
        Ok(Some(all_files))
    }
}

const LINUX_STANDARD_USD_PER_MIN: f64 = 0.006;
const MAX_PUBLIC_REPO_PAGES: u32 = 10;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BillingUsageResponse {
    usage_items: Vec<BillingUsageItem>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BillingUsageItem {
    #[serde(default)]
    product: String,
    #[serde(default)]
    sku: String,
    #[serde(default)]
    quantity: f64,
    #[serde(default)]
    unit_type: String,
    #[serde(default)]
    price_per_unit: Option<f64>,
    #[serde(default)]
    repository_name: Option<String>,
}

#[derive(Deserialize)]
struct PublicRepoItem {
    #[serde(default)]
    name: String,
    #[serde(default)]
    full_name: String,
    #[serde(default)]
    private: bool,
}

fn sku_rate_usd(sku: &str) -> f64 {
    let lower = sku.to_ascii_lowercase();
    if lower.contains("macos") {
        0.062
    } else if lower.contains("windows") {
        0.01
    } else if lower.contains("slim") {
        0.002
    } else if lower.contains("linux_arm") || lower.contains("arm") {
        0.005
    } else {
        LINUX_STANDARD_USD_PER_MIN
    }
}

fn normalize_public_repo_set(public_repos: &HashSet<String>) -> HashSet<String> {
    let mut normalized = HashSet::with_capacity(public_repos.len() * 2);
    for entry in public_repos {
        let lower = entry.trim().to_ascii_lowercase();
        if lower.is_empty() {
            continue;
        }
        if let Some((_, bare)) = lower.rsplit_once('/')
            && !bare.is_empty()
        {
            normalized.insert(bare.to_owned());
        }
        normalized.insert(lower);
    }
    normalized
}

fn is_public_repo_entry(repo_name: Option<&str>, normalized_public: &HashSet<String>) -> bool {
    if normalized_public.is_empty() {
        return false;
    }
    let Some(raw) = repo_name else {
        return false;
    };
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if normalized_public.contains(&lower) {
        return true;
    }
    if let Some((_, bare)) = lower.rsplit_once('/') {
        return normalized_public.contains(bare);
    }
    false
}

/// Parses GitHub Enhanced Billing usage JSON into Linux-equivalent Actions free-tier quota.
///
/// Converts each private Actions minute row via `quantity * rate / 0.006` (preferring the live
/// `pricePerUnit` field and falling back to GitHub SKU rates) and excludes public repositories
/// whose standard runners do not draw from the private-repo free allowance.
pub fn parse_github_billing_usage(
    body: &str,
    year: i32,
    month: u32,
    limit_minutes: u32,
    reserve_minutes: u32,
    refreshed_at: DateTime<Utc>,
    public_repos: &HashSet<String>,
) -> Result<GitHubActionsQuota, GitHubError> {
    let parsed: BillingUsageResponse =
        serde_json::from_str(body).map_err(|err| GitHubError::Parse(err.to_string()))?;
    let normalized_public = normalize_public_repo_set(public_repos);

    let mut used_minutes = 0.0_f64;
    for item in &parsed.usage_items {
        if !item.product.eq_ignore_ascii_case("actions")
            || !item.unit_type.eq_ignore_ascii_case("minutes")
        {
            continue;
        }
        if !item.quantity.is_finite() || item.quantity <= 0.0 {
            continue;
        }
        if is_public_repo_entry(item.repository_name.as_deref(), &normalized_public) {
            continue;
        }
        let rate = item
            .price_per_unit
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or_else(|| sku_rate_usd(&item.sku));
        used_minutes += item.quantity * rate / LINUX_STANDARD_USD_PER_MIN;
    }

    let used_minutes = (used_minutes * 100.0).round() / 100.0;
    let limit_f64 = f64::from(limit_minutes);
    let remaining_minutes = ((limit_f64 - used_minutes).max(0.0) * 100.0).round() / 100.0;
    let overflow_blocked = remaining_minutes <= f64::from(reserve_minutes);

    Ok(GitHubActionsQuota {
        month: format!("{year:04}-{month:02}"),
        used_minutes,
        limit_minutes,
        remaining_minutes,
        reserve_minutes,
        overflow_blocked,
        refreshed_at,
        stale_error: None,
    })
}

async fn fetch_public_repos(
    http: &reqwest::Client,
    base: &str,
    username: &str,
    token: &str,
) -> Result<HashSet<String>, GitHubError> {
    let started = Instant::now();
    let mut public_repos = HashSet::new();
    for page in 1u32..=MAX_PUBLIC_REPO_PAGES {
        let url = format!("{base}/users/{username}/repos?type=owner&per_page=100&page={page}");
        let resp = http
            .get(&url)
            .timeout(GITHUB_API_TIMEOUT)
            .bearer_auth(token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .send()
            .await;
        let elapsed = started.elapsed().as_millis() as u64;
        match resp {
            Ok(r) if r.status().is_success() => match r.json::<Vec<PublicRepoItem>>().await {
                Ok(batch) => {
                    let count = batch.len();
                    for repo in batch {
                        if repo.private {
                            continue;
                        }
                        let name = repo.name.trim().to_ascii_lowercase();
                        if !name.is_empty() {
                            public_repos.insert(name);
                        }
                        let full = repo.full_name.trim().to_ascii_lowercase();
                        if !full.is_empty() {
                            public_repos.insert(full);
                        }
                    }
                    if count < 100 {
                        obs::report_external_call(
                            "github",
                            "fetch_public_repos",
                            "ok",
                            elapsed,
                            &format!("{} repos", public_repos.len()),
                        );
                        return Ok(public_repos);
                    }
                }
                Err(err) => {
                    let sanitized = obs::sanitize_error_text(&err.to_string());
                    obs::report_external_call(
                        "github",
                        "fetch_public_repos",
                        "error",
                        elapsed,
                        &sanitized,
                    );
                    return Err(GitHubError::Parse(format!(
                        "public repo lookup parse error: {sanitized}"
                    )));
                }
            },
            Ok(r) => {
                let status = r.status().as_u16();
                let text = r.text().await.unwrap_or_default();
                obs::report_external_call(
                    "github",
                    "fetch_public_repos",
                    "error",
                    elapsed,
                    &format!("http {status}"),
                );
                return Err(GitHubError::ApiStatus {
                    status,
                    message: obs::sanitize_error_text(&truncate_error(&text)),
                });
            }
            Err(err) => {
                let sanitized = obs::sanitize_error_text(&err.to_string());
                obs::report_external_call(
                    "github",
                    "fetch_public_repos",
                    "error",
                    elapsed,
                    &sanitized,
                );
                return Err(GitHubError::Http(err));
            }
        }
    }
    obs::report_external_call(
        "github",
        "fetch_public_repos",
        "ok",
        started.elapsed().as_millis() as u64,
        &format!("{} repos (page cap)", public_repos.len()),
    );
    Ok(public_repos)
}

/// Fetches the current UTC month's GitHub Actions usage for a user account.
pub async fn fetch_github_actions_usage(
    http: &reqwest::Client,
    config: &GitHubBillingConfig,
    now: DateTime<Utc>,
) -> Result<GitHubActionsQuota, GitHubError> {
    let token = config.token.trim();
    if token.is_empty() {
        return Err(GitHubError::Config(
            "CI_ROUTER_GITHUB_BILLING_TOKEN is not set".to_owned(),
        ));
    }
    let started = Instant::now();
    let base = config.api_base_url.trim_end_matches('/');
    let url = format!(
        "{base}/users/{}/settings/billing/usage?year={}&month={}",
        config.username,
        now.year(),
        now.month()
    );
    let resp = http
        .get(&url)
        .timeout(GITHUB_API_TIMEOUT)
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
        .send()
        .await;
    let elapsed = started.elapsed().as_millis() as u64;
    match resp {
        Ok(r) if r.status().is_success() => {
            let body = r.text().await?;
            let public_repos = fetch_public_repos(http, base, &config.username, token).await?;
            match parse_github_billing_usage(
                &body,
                now.year(),
                now.month(),
                config.monthly_free_minutes,
                config.overflow_reserve_minutes,
                now,
                &public_repos,
            ) {
                Ok(quota) => {
                    obs::report_external_call(
                        "github",
                        "fetch_billing_usage",
                        "ok",
                        elapsed,
                        &format!("{}m/{}m", quota.used_minutes, quota.limit_minutes),
                    );
                    Ok(quota)
                }
                Err(err) => {
                    obs::report_external_call(
                        "github",
                        "fetch_billing_usage",
                        "error",
                        elapsed,
                        "parse error",
                    );
                    Err(err)
                }
            }
        }
        Ok(r) => {
            let status = r.status().as_u16();
            let text = r.text().await.unwrap_or_default();
            obs::report_external_call(
                "github",
                "fetch_billing_usage",
                "error",
                elapsed,
                &format!("http {status}"),
            );
            Err(GitHubError::ApiStatus {
                status,
                message: obs::sanitize_error_text(&truncate_error(&text)),
            })
        }
        Err(err) => {
            let sanitized = obs::sanitize_error_text(&err.to_string());
            obs::report_external_call(
                "github",
                "fetch_billing_usage",
                "error",
                elapsed,
                &sanitized,
            );
            Err(GitHubError::Http(err))
        }
    }
}

fn truncate_error(raw: &str) -> String {
    let trimmed = raw.trim();
    let kept = truncate_utf8(trimmed, MAX_API_ERROR_BYTES);
    if kept.len() == trimmed.len() {
        trimmed.to_owned()
    } else {
        format!("{kept}...")
    }
}
