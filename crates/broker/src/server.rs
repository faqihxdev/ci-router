use crate::cf_access::{AdminAuthSource, verify_same_origin_mutation};
use crate::config::{BrokerConfig, sha256_hex};
use crate::github::{GitHubClient, HttpGitHubClient, NoopGitHubClient, verify_webhook_signature};
use crate::state::{
    BrokerError, BrokerState, EnqueueRequest, LogChunkInput, UiWatcherGuard, spawn_background_loops,
};
use crate::store::{
    RepoScheduleRecord, RunListFilter, SecretMetadata, Store, resolve_safe_artifact_path,
};
use axum::body::{Body, Bytes};
use axum::extract::rejection::JsonRejection;
use axum::extract::ws::{Message, Utf8Bytes, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use ci_router_protocol::config::{
    CiConfig, DeployConfig, EventResolution, TAG_REF_PREFIX, TriggerContext, TriggerKind,
    generate_schema_json, normalize_default_branch, normalize_git_sha,
};
use ci_router_protocol::obs;
use ci_router_protocol::routing::WorkerSnapshot;
use ci_router_protocol::text::truncate_utf8;
use ci_router_protocol::wire::{
    ArtifactMeta, BrokerToWorker, RunRecord, SseEvent, StepRecord, WorkerControlMode,
    WorkerToBroker,
};
use futures_util::{FutureExt, SinkExt, Stream, StreamExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::convert::Infallible;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use subtle::ConstantTimeEq;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;
use uuid::Uuid;

pub const EMBEDDED_UI_HTML: &str = include_str!("../ui/index.html");

pub const FALLBACK_UI_HTML: &str = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>ci-router</title></head>
<body><h1>ci-router broker</h1><p>Dashboard UI bundle not embedded.</p></body>
</html>"#;

const DEFAULT_API_BODY_LIMIT: usize = 2 * 1024 * 1024;
const MAX_RUN_ARTIFACT_BYTES: u64 = 128 * 1024 * 1024;
const MAX_RUN_ARTIFACTS: usize = 16;
const UPLOAD_TEMP_DIR: &str = ".uploads";
const HTML_CSP: &str = "frame-ancestors 'none'; object-src 'none'; base-uri 'none'";
const NON_HTML_CSP: &str = "default-src 'none'; frame-ancestors 'none'";
const CI_BOOT_MARKER: &str = "<!--CI_BOOT-->";

/// Serializes JSON safely for embedding inside an HTML `<script type="application/json">` tag
/// by escaping `<`, `>`, `&`, and JS line separators so closing tags can never break out.
fn serialize_inline_json<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let raw = serde_json::to_string(value)?;
    let mut out = String::with_capacity(raw.len() + 32);
    for ch in raw.chars() {
        match ch {
            '<' => out.push_str(r"\u003c"),
            '>' => out.push_str(r"\u003e"),
            '&' => out.push_str(r"\u0026"),
            '\u{2028}' => out.push_str(r"\u2028"),
            '\u{2029}' => out.push_str(r"\u2029"),
            other => out.push(other),
        }
    }
    Ok(out)
}

#[derive(Clone)]
struct AppRouterState {
    broker: Arc<BrokerState>,
    ui_html: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ErrorBody {
    error: String,
}

struct ApiError(BrokerError);

impl From<BrokerError> for ApiError {
    fn from(value: BrokerError) -> Self {
        Self(value)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, msg) = match &self.0 {
            BrokerError::NotFound(m) => (StatusCode::NOT_FOUND, m.clone()),
            BrokerError::BadRequest(m) => (StatusCode::BAD_REQUEST, m.clone()),
            BrokerError::Unauthorized(m) => (StatusCode::UNAUTHORIZED, m.clone()),
            BrokerError::Forbidden(m) => (StatusCode::FORBIDDEN, m.clone()),
            BrokerError::Conflict(m) => (StatusCode::CONFLICT, m.clone()),
            BrokerError::PayloadTooLarge(m) => (StatusCode::PAYLOAD_TOO_LARGE, m.clone()),
            BrokerError::ServiceUnavailable(m) => (StatusCode::SERVICE_UNAVAILABLE, m.clone()),
            BrokerError::CiConfig(e) => (StatusCode::BAD_REQUEST, e.to_string()),
            other => {
                obs::report_error("http_handler", "broker", "api", other);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal error".to_owned(),
                )
            }
        };
        (status, Json(ErrorBody { error: msg })).into_response()
    }
}

pub fn build_router(state: Arc<BrokerState>) -> Router {
    build_router_with_ui(state, EMBEDDED_UI_HTML)
}

pub fn build_router_with_ui(state: Arc<BrokerState>, ui_html: &'static str) -> Router {
    let app_state = AppRouterState {
        broker: state,
        ui_html,
    };

    let artifact_upload_route = Router::new()
        .route("/worker/runs/{id}/artifacts/{name}", post(upload_artifact))
        .route(
            "/api/runs/{id}/artifacts/{name}",
            post(upload_artifact).get(download_artifact),
        );

    let main_routes = Router::new()
        .route("/", get(serve_ui))
        .route("/runs/{id}", get(serve_ui_run))
        .route("/health", get(health))
        .route("/schema/ci.v1.json", get(ci_schema))
        .route("/webhooks/github", post(github_webhook))
        .route("/ws/worker", get(worker_ws))
        .route("/api/snapshot", get(api_snapshot))
        .route("/api/events", get(api_events))
        .route("/api/runs", get(list_runs))
        .route("/api/runs/{id}", get(get_run_detail))
        .route("/api/runs/{id}/logs", get(get_run_logs))
        .route("/api/runs/{id}/logs/raw", get(download_raw_logs))
        .route("/api/runs/{id}/cancel", post(cancel_run))
        .route("/api/runs/{id}/rerun", post(rerun))
        .route("/api/runs/{id}/fallback", post(fallback_run))
        .route("/api/workers/{id}/control", post(worker_control))
        .route("/api/workers/{id}/force-cancel", post(worker_force_cancel))
        .route("/api/trigger", post(manual_trigger))
        .route(
            "/api/secrets",
            get(list_secrets).put(put_secret).delete(delete_secret),
        )
        .route("/api/client-error", post(report_client_error))
        .layer(DefaultBodyLimit::max(DEFAULT_API_BODY_LIMIT))
        .layer(RequestBodyLimitLayer::new(DEFAULT_API_BODY_LIMIT));

    main_routes
        .merge(artifact_upload_route)
        .layer(axum::middleware::map_response(add_security_headers))
        .layer(TraceLayer::new_for_http())
        .with_state(app_state)
}

async fn add_security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    let is_html = headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes().starts_with(b"text/html"));
    let csp = if is_html { HTML_CSP } else { NON_HTML_CSP };
    for (name, value) in [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CONTENT_SECURITY_POLICY, csp),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

pub async fn serve(mut config: BrokerConfig, ui_html: &'static str) -> Result<(), BrokerError> {
    config.normalize_and_validate()?;
    std::fs::create_dir_all(&config.artifacts_dir)?;
    if let Some(stale_uploads) = resolve_safe_artifact_path(&config.artifacts_dir, UPLOAD_TEMP_DIR)
        && stale_uploads.is_dir()
    {
        std::fs::remove_dir_all(stale_uploads)?;
    }
    let store = Store::open(&config.db_path)?;
    let github: Arc<dyn GitHubClient> = match &config.github {
        Some(gh_cfg) => Arc::new(HttpGitHubClient::new(gh_cfg)?),
        None => Arc::new(NoopGitHubClient),
    };

    let bind_addr = config.bind_addr;
    let state = Arc::new(BrokerState::new(config, store, github)?);
    let bg_handles = spawn_background_loops(Arc::clone(&state));
    let router = build_router_with_ui(state, ui_html);

    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    obs::log_event(
        "broker_started",
        "broker",
        &format!("listening on {bind_addr}"),
    );

    let serve_result = axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await;

    for handle in bg_handles {
        handle.abort();
    }

    serve_result?;
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    obs::log_event("broker_shutdown", "broker", "received shutdown signal");
}

async fn serve_ui(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    authorize_admin(&headers, &state.broker).await?;
    let html = if let Some((head, tail)) = state.ui_html.split_once(CI_BOOT_MARKER) {
        if let Ok(snap) = state.broker.dashboard_snapshot().await
            && let Ok(json) = serialize_inline_json(&snap)
        {
            let mut out = String::with_capacity(state.ui_html.len() + json.len() + 64);
            out.push_str(head);
            out.push_str(r#"<script id="ci-boot" type="application/json">"#);
            out.push_str(&json);
            out.push_str("</script>");
            out.push_str(tail);
            out
        } else {
            state.ui_html.to_owned()
        }
    } else {
        state.ui_html.to_owned()
    };
    Ok(([(header::CACHE_CONTROL, "no-store")], Html(html)).into_response())
}

async fn serve_ui_run(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
    Path(_id): Path<String>,
) -> Result<Response, ApiError> {
    authorize_admin(&headers, &state.broker).await?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Html(state.ui_html)).into_response())
}

async fn health(State(state): State<AppRouterState>) -> impl IntoResponse {
    let resp = state.broker.health().await;
    let status = if resp.ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(resp))
}

async fn ci_schema() -> Result<Response, ApiError> {
    let json = generate_schema_json().map_err(BrokerError::CiConfig)?;
    Ok((
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "application/schema+json; charset=utf-8",
        )],
        json,
    )
        .into_response())
}

async fn api_snapshot(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    authorize_admin(&headers, &state.broker).await?;
    let snap = state.broker.dashboard_snapshot().await?;
    Ok(Json(snap).into_response())
}

struct GuardedSseStream<S> {
    inner: S,
    _guard: UiWatcherGuard,
}

impl<S: Stream<Item = Result<Event, Infallible>> + Unpin> Stream for GuardedSseStream<S> {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }
}

#[derive(Debug, Default, Deserialize)]
struct EventsQuery {
    since_ver: Option<u64>,
}

async fn api_events(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
    Query(query): Query<EventsQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    authorize_admin(&headers, &state.broker).await?;
    let guard = state.broker.register_ui_watcher().await;
    // Subscribe BEFORE inspecting snapshot_version so any concurrent state change either
    // invalidates since_ver or is queued on `rx`.
    let rx = state.broker.subscribe_events();
    let skip_initial_snapshot = query
        .since_ver
        .is_some_and(|v| v > 0 && v == state.broker.snapshot_version());
    let initial_event = if skip_initial_snapshot {
        Event::default().comment("sync")
    } else {
        let initial_snapshot = state.broker.dashboard_snapshot().await?;
        sse_event_to_axum(&SseEvent::Snapshot(Box::new(initial_snapshot)))
    };
    let broker = Arc::clone(&state.broker);

    let initial_stream =
        futures_util::stream::once(async move { Ok::<_, Infallible>(initial_event) });

    let live_stream = BroadcastStream::new(rx).filter_map(move |item| {
        let broker = Arc::clone(&broker);
        async move {
            match item {
                Ok(evt) => Some(Ok::<_, Infallible>(sse_event_to_axum(&evt))),
                Err(BroadcastStreamRecvError::Lagged(_)) => {
                    match broker.dashboard_snapshot().await {
                        Ok(snap) => {
                            Some(Ok(sse_event_to_axum(&SseEvent::Snapshot(Box::new(snap)))))
                        }
                        Err(_) => None,
                    }
                }
            }
        }
    });

    let combined = Box::pin(initial_stream.chain(live_stream));
    let stream = GuardedSseStream {
        inner: combined,
        _guard: guard,
    };

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

fn sse_event_to_axum(event: &SseEvent) -> Event {
    let data = serde_json::to_string(event).unwrap_or_else(|_| "{}".to_owned());
    Event::default().data(data)
}

#[derive(Debug, Deserialize)]
struct RunsListQuery {
    repo: Option<String>,
    status: Option<String>,
    worker: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RunsListResponse {
    runs: Vec<RunRecord>,
    total: u64,
    has_more: bool,
    repos: Vec<String>,
    workers: Vec<String>,
}

async fn list_runs(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
    Query(query): Query<RunsListQuery>,
) -> Result<Json<RunsListResponse>, ApiError> {
    authorize_admin(&headers, &state.broker).await?;
    let filter = RunListFilter {
        repo: query
            .repo
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        status: query
            .status
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        worker: query
            .worker
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        limit: query.limit.unwrap_or(40).clamp(1, 200),
        offset: query.offset.unwrap_or(0),
    };
    let page = state
        .broker
        .store
        .list_runs_filtered(&filter)
        .map_err(BrokerError::Store)?;
    Ok(Json(RunsListResponse {
        runs: page.runs,
        total: page.total,
        has_more: page.has_more,
        repos: page.repos,
        workers: page.workers,
    }))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RunDetailResponse {
    run: RunRecord,
    steps: Vec<StepRecord>,
    artifacts: Vec<ArtifactMeta>,
}

async fn get_run_detail(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<RunDetailResponse>, ApiError> {
    authorize_admin(&headers, &state.broker).await?;
    let stored = state
        .broker
        .store
        .get_run(id)
        .map_err(BrokerError::Store)?
        .ok_or_else(|| BrokerError::NotFound(format!("run {id}")))?;
    let steps = state
        .broker
        .store
        .list_steps(id)
        .map_err(BrokerError::Store)?;
    let artifacts = state
        .broker
        .store
        .list_artifacts(id)
        .map_err(BrokerError::Store)?;
    Ok(Json(RunDetailResponse {
        run: stored.record,
        steps,
        artifacts,
    }))
}

#[derive(Debug, Deserialize)]
struct LogsQuery {
    after_seq: Option<u64>,
    before_seq: Option<u64>,
    tail: Option<bool>,
    limit: Option<usize>,
}

async fn get_run_logs(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Query(query): Query<LogsQuery>,
) -> Result<Response, ApiError> {
    authorize_admin(&headers, &state.broker).await?;
    let limit = query.limit.unwrap_or(5_000).clamp(1, 25_000);
    let tail = query.tail.unwrap_or(false);
    let after_seq = query.after_seq;
    let before_seq = query.before_seq;
    let store = state.broker.store.clone();
    let page = tokio::task::spawn_blocking(move || {
        store.read_logs_json_page(id, after_seq, before_seq, tail, limit)
    })
    .await
    .map_err(|err| BrokerError::Io(std::io::Error::other(err.to_string())))?
    .map_err(BrokerError::Store)?;
    let Some((json_bytes, total, has_earlier)) = page else {
        return Err(BrokerError::NotFound(format!("run {id}")).into());
    };
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json".to_owned()),
            (
                header::HeaderName::from_static("x-total-log-lines"),
                total.to_string(),
            ),
            (
                header::HeaderName::from_static("x-has-earlier-logs"),
                has_earlier.to_string(),
            ),
        ],
        json_bytes,
    )
        .into_response())
}

async fn download_raw_logs(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Response, ApiError> {
    authorize_admin(&headers, &state.broker).await?;
    let exists = state
        .broker
        .store
        .run_exists(id)
        .map_err(BrokerError::Store)?;
    if !exists {
        return Err(BrokerError::NotFound(format!("run {id}")).into());
    }
    let steps = Arc::new(
        state
            .broker
            .store
            .list_steps(id)
            .map_err(BrokerError::Store)?,
    );
    let store = state.broker.store.clone();
    let short_id = &id.simple().to_string()[..8];
    let disposition = format!("attachment; filename=\"ci-router-{short_id}.log\"");

    // Stream logs in bounded pages, releasing the SQLite mutex between chunks so large downloads
    // never stall concurrent broker requests or allocate unbounded memory.
    const PAGE_SIZE: usize = 8_192;
    struct StreamState {
        store: Store,
        steps: Arc<Vec<StepRecord>>,
        run_id: Uuid,
        cursor: Option<(u64, i64)>,
        current_step: Option<usize>,
        done: bool,
    }
    let init = StreamState {
        store,
        steps,
        run_id: id,
        cursor: None,
        current_step: None,
        done: false,
    };
    let stream = futures_util::stream::unfold(init, |mut st| async move {
        if st.done {
            return None;
        }
        let store_clone = st.store.clone();
        let steps_clone = Arc::clone(&st.steps);
        let run_id = st.run_id;
        let cursor = st.cursor;
        let current_step = st.current_step;
        let page_res = tokio::task::spawn_blocking(move || {
            store_clone.read_logs_raw_chunk(run_id, cursor, PAGE_SIZE, &steps_clone, current_step)
        })
        .await;
        let chunk = match page_res {
            Ok(Ok(res)) => res,
            Ok(Err(err)) => {
                obs::report_error("stream_raw_logs", "broker", &run_id.to_string(), &err);
                return Some((Err(std::io::Error::other(err.to_string())), {
                    st.done = true;
                    st
                }));
            }
            Err(err) => {
                return Some((Err(std::io::Error::other(err.to_string())), {
                    st.done = true;
                    st
                }));
            }
        };
        if chunk.row_count == 0 {
            return None;
        }
        st.cursor = chunk.next_cursor;
        st.current_step = chunk.current_step;
        if chunk.row_count < PAGE_SIZE {
            st.done = true;
        }
        Some((Ok::<Bytes, std::io::Error>(Bytes::from(chunk.bytes)), st))
    });

    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8".to_owned()),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        Body::from_stream(stream),
    )
        .into_response())
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReasonBody {
    reason: Option<String>,
}

async fn cancel_run(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    body: Option<Json<ReasonBody>>,
) -> Result<Json<RunRecord>, ApiError> {
    authorize_admin_mutation(&headers, &state.broker).await?;
    let reason = body
        .and_then(|Json(b)| b.reason)
        .filter(|r| !r.trim().is_empty())
        .unwrap_or_else(|| "Cancelled by operator".to_owned());
    let run = state.broker.cancel_run(id, &reason).await?;
    Ok(Json(run))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RerunBody {
    #[serde(default)]
    target_override: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RerunResponse {
    run: RunRecord,
}

async fn rerun(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    body: Option<Json<RerunBody>>,
) -> Result<(StatusCode, Json<RerunResponse>), ApiError> {
    authorize_admin_mutation(&headers, &state.broker).await?;
    let target = body.map(|Json(b)| {
        b.target_override
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    });
    let run = state.broker.rerun_with_target(id, target).await?;
    Ok((StatusCode::CREATED, Json(RerunResponse { run })))
}

async fn fallback_run(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<RunRecord>, ApiError> {
    authorize_admin_mutation(&headers, &state.broker).await?;
    let run = state.broker.manual_fallback(id).await?;
    Ok(Json(run))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorkerControlRequest {
    mode: WorkerControlMode,
    reason: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct WorkerControlResponse {
    ok: bool,
    worker: Option<WorkerSnapshot>,
}

async fn worker_control(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
    Path(worker_id): Path<String>,
    Json(req): Json<WorkerControlRequest>,
) -> Result<Json<WorkerControlResponse>, ApiError> {
    authorize_admin_mutation(&headers, &state.broker).await?;
    let worker = state
        .broker
        .set_worker_control(&worker_id, req.mode, req.reason)
        .await?;
    Ok(Json(WorkerControlResponse { ok: true, worker }))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ForceCancelResponse {
    ok: bool,
    cancelled_run_ids: Vec<Uuid>,
}

async fn worker_force_cancel(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
    Path(worker_id): Path<String>,
    body: Option<Json<ReasonBody>>,
) -> Result<Json<ForceCancelResponse>, ApiError> {
    authorize_admin_mutation(&headers, &state.broker).await?;
    let reason = body
        .and_then(|Json(b)| b.reason)
        .filter(|r| !r.trim().is_empty())
        .unwrap_or_else(|| "Force-cancelled by operator".to_owned());
    let cancelled_run_ids = state
        .broker
        .force_cancel_worker(&worker_id, &reason)
        .await?;
    Ok(Json(ForceCancelResponse {
        ok: true,
        cancelled_run_ids,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManualTriggerRequest {
    pub repo_full_name: String,
    pub ref_name: String,
    pub commit_sha: String,
    pub clone_url: String,
    pub config: CiConfig,
    #[serde(default)]
    pub target_override: Option<String>,
    #[serde(default)]
    pub tree_sha: Option<String>,
    #[serde(default)]
    pub base_sha: Option<String>,
    #[serde(default)]
    pub event_kind: Option<TriggerKind>,
    #[serde(default)]
    pub pr_number: Option<u64>,
    #[serde(default)]
    pub default_branch: Option<String>,
    #[serde(default)]
    pub is_draft: bool,
    /// Runs the config's `deploy` block, with its secrets, instead of the check steps.
    #[serde(default)]
    pub deploy: bool,
}

async fn manual_trigger(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
    Json(req): Json<ManualTriggerRequest>,
) -> Result<(StatusCode, Json<RunRecord>), ApiError> {
    authorize_admin_mutation(&headers, &state.broker).await?;
    if req.repo_full_name.trim().is_empty()
        || req.ref_name.trim().is_empty()
        || req.commit_sha.trim().is_empty()
    {
        return Err(BrokerError::BadRequest(
            "repoFullName, refName, and commitSha are required".to_owned(),
        )
        .into());
    }
    req.config.validate().map_err(BrokerError::CiConfig)?;
    let kind = req.event_kind.unwrap_or(TriggerKind::Manual);
    let (plan, installation_id) = if req.deploy {
        if kind != TriggerKind::Manual {
            return Err(BrokerError::BadRequest(
                "deploy can only be triggered with eventKind 'manual'".to_owned(),
            )
            .into());
        }
        let Some(deploy) = req.config.deploy.as_ref().filter(|d| d.enabled) else {
            return Err(
                BrokerError::BadRequest("config has no enabled deploy block".to_owned()).into(),
            );
        };
        let config_hash = req.config.config_hash().map_err(BrokerError::CiConfig)?;
        let plan = deploy
            .plan(req.config.check_name(), config_hash)
            .map_err(BrokerError::CiConfig)?;
        // Private clones need an installation token, which must only ever reach GitHub itself.
        let is_github_host = is_github_clone_host(&req.clone_url);
        let matches_github_repo = is_canonical_github_repo_url(&req.clone_url, &req.repo_full_name);
        let installation_id = if matches_github_repo {
            state
                .broker
                .store
                .latest_installation_id(&req.repo_full_name)
                .map_err(BrokerError::Store)?
        } else {
            None
        };
        if state.broker.config.github.is_some() && is_github_host {
            let Some(inst_id) = installation_id else {
                return Err(BrokerError::BadRequest(
                    "cannot trigger a GitHub deploy without a known private installation"
                        .to_owned(),
                )
                .into());
            };
            if !state.broker.is_installation_allowed(Some(inst_id)) {
                return Err(
                    BrokerError::BadRequest("installation is not allowlisted".to_owned()).into(),
                );
            }
            if !state
                .broker
                .github
                .fetch_repo_private(inst_id, &req.repo_full_name)
                .await
                .map_err(BrokerError::GitHub)?
            {
                return Err(BrokerError::BadRequest(
                    "cannot trigger a public repository".to_owned(),
                )
                .into());
            }
        }
        (plan, installation_id)
    } else {
        // Non-deploy manual triggers support local proof repos without GitHub credentials.
        let ctx = TriggerContext {
            kind,
            branch: req.ref_name.clone(),
            default_branch: req.default_branch.clone(),
            is_draft: req.is_draft,
            changed_files: None,
        };
        match req.config.resolve(&ctx).map_err(BrokerError::CiConfig)? {
            EventResolution::Run(mut plan) => {
                // Only a verified push webhook may arm a post-check deploy.
                plan.pending_deploy = None;
                (*plan, None)
            }
            EventResolution::Skip(reason) => {
                return Err(BrokerError::BadRequest(format!("trigger skipped: {reason}")).into());
            }
        }
    };

    let run = state
        .broker
        .enqueue_run(EnqueueRequest {
            repo_full_name: req.repo_full_name,
            installation_id,
            event_kind: kind,
            ref_name: req.ref_name,
            pr_number: req.pr_number,
            is_draft: req.is_draft,
            trusted_for_tested_tree: false,
            default_branch: req.default_branch,
            commit_sha: req.commit_sha,
            tree_sha: req.tree_sha,
            base_sha: normalize_git_sha(req.base_sha.as_deref()).map(str::to_owned),
            clone_url: req.clone_url,
            plan,
            target_override: req.target_override,
        })
        .await?;

    Ok((StatusCode::CREATED, Json(run)))
}

fn is_github_clone_host(clone_url: &str) -> bool {
    let trimmed = clone_url.trim();
    let host_matches = |host: &str| {
        let host = host.trim_end_matches('.');
        host.eq_ignore_ascii_case("github.com")
            || host.to_ascii_lowercase().ends_with(".github.com")
    };
    if let Ok(parsed) = reqwest::Url::parse(trimmed)
        && let Some(host) = parsed.host_str()
    {
        return host_matches(host);
    }
    // Also recognize SCP-style Git remotes such as `git@github.com:owner/repo.git`.
    if !trimmed.contains("://")
        && let Some((left, path)) = trimmed.split_once(':')
        && !path.is_empty()
        && !left.contains('/')
        && !left.contains('\\')
    {
        let host = left.rsplit_once('@').map_or(left, |(_, h)| h);
        return host_matches(host);
    }
    false
}

fn is_canonical_github_repo_url(clone_url: &str, repo_full_name: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(clone_url.trim()) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if !parsed.scheme().eq_ignore_ascii_case("https")
        || !host.eq_ignore_ascii_case("github.com")
        || parsed.port().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return false;
    }
    let path = parsed.path().trim_start_matches('/').trim_end_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    path.eq_ignore_ascii_case(repo_full_name)
}

#[derive(Debug, Deserialize)]
struct SecretsQuery {
    scope: Option<String>,
}

#[derive(Debug, Serialize)]
struct SecretsListResponse {
    secrets: Vec<SecretMetadata>,
}

// No `Debug`: this holds a plaintext secret.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PutSecretRequest {
    scope: String,
    name: String,
    value: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteSecretRequest {
    scope: String,
    name: String,
}

/// Drops the rejection detail because serde errors can quote the submitted value.
fn secret_body<T>(body: Result<Json<T>, JsonRejection>) -> Result<T, BrokerError> {
    body.map(|Json(req)| req)
        .map_err(|_| BrokerError::BadRequest("invalid secret request body".to_owned()))
}

async fn list_secrets(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
    Query(query): Query<SecretsQuery>,
) -> Result<Json<SecretsListResponse>, ApiError> {
    authorize_admin(&headers, &state.broker).await?;
    let secrets = state.broker.list_secrets(query.scope.as_deref())?;
    Ok(Json(SecretsListResponse { secrets }))
}

async fn put_secret(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
    body: Result<Json<PutSecretRequest>, JsonRejection>,
) -> Result<Json<SecretMetadata>, ApiError> {
    authorize_admin_mutation(&headers, &state.broker).await?;
    let req = secret_body(body)?;
    let meta = state.broker.set_secret(&req.scope, &req.name, &req.value)?;
    Ok(Json(meta))
}

async fn delete_secret(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
    body: Result<Json<DeleteSecretRequest>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    authorize_admin_mutation(&headers, &state.broker).await?;
    let req = secret_body(body)?;
    state.broker.delete_secret(&req.scope, &req.name)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientErrorBody {
    message: String,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    line: Option<u32>,
    #[serde(default)]
    col: Option<u32>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    stack: Option<String>,
}

async fn report_client_error(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
    Json(body): Json<ClientErrorBody>,
) -> Result<StatusCode, ApiError> {
    authorize_admin_mutation(&headers, &state.broker).await?;
    let msg = body.message.trim();
    if msg.is_empty() {
        return Err(BrokerError::BadRequest("message must not be empty".to_owned()).into());
    }
    let path = body
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_utf8(s, 128))
        .unwrap_or("/");
    let loc = match (body.source.as_deref(), body.line, body.col) {
        (Some(src), Some(l), Some(c)) => format!(" ({}:{l}:{c})", truncate_utf8(src.trim(), 120)),
        (Some(src), Some(l), None) => format!(" ({}:{l})", truncate_utf8(src.trim(), 120)),
        _ => String::new(),
    };
    let stack = body
        .stack
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!(" | {}", truncate_utf8(s, 400)))
        .unwrap_or_default();
    let detail = format!("{}{loc}{stack}", truncate_utf8(msg, 300));
    let fp_basis = format!(
        "{}|{}|{}",
        truncate_utf8(msg, 120).to_ascii_lowercase(),
        body.source.as_deref().map(str::trim).unwrap_or(""),
        body.line.unwrap_or(0)
    );
    let fp_hash = sha256_hex(&fp_basis);
    let fingerprint = format!("ui:client_error:{}", &fp_hash[..12]);
    obs::report_error_with_fingerprint("client_error", "ui", path, &fingerprint, &detail);
    Ok(StatusCode::NO_CONTENT)
}

fn token_matches_sha256(token: &str, expected_hash: &str) -> bool {
    let presented = sha256_hex(token);
    let expected = expected_hash.trim().to_ascii_lowercase();
    expected.len() == presented.len() && bool::from(expected.as_bytes().ct_eq(presented.as_bytes()))
}

/// Authorizes a state-changing request. A browser session must also prove that the dashboard sent
/// it, because browsers attach the session cookie to requests from other sites.
async fn authorize_admin_mutation(
    headers: &HeaderMap,
    broker: &BrokerState,
) -> Result<(), BrokerError> {
    match authorize_admin(headers, broker).await? {
        AdminAuthSource::CfAccessCookie => {
            verify_same_origin_mutation(headers, &broker.config.public_url)
                .map_err(BrokerError::Forbidden)
        }
        AdminAuthSource::Bearer
        | AdminAuthSource::CfAccessHeader
        | AdminAuthSource::UnrestrictedDev => Ok(()),
    }
}

async fn authorize_admin(
    headers: &HeaderMap,
    broker: &BrokerState,
) -> Result<AdminAuthSource, BrokerError> {
    let config = &broker.config;
    if !config.require_admin_auth
        && config.admin_token_sha256.is_none()
        && config.cloudflare_access.is_none()
    {
        return Ok(AdminAuthSource::UnrestrictedDev);
    }

    if let (Some(expected), Some(token)) = (
        config.admin_token_sha256.as_deref(),
        extract_bearer_token(headers),
    ) && token_matches_sha256(token, expected)
    {
        return Ok(AdminAuthSource::Bearer);
    }

    if let Some(source) = broker.verify_cloudflare_access(headers).await {
        return Ok(source);
    }

    Err(BrokerError::Unauthorized(
        "admin bearer token or valid Cloudflare Access JWT required".to_owned(),
    ))
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?;
    let trimmed = token.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn sanitize_artifact_name(name: &str) -> Result<&str, BrokerError> {
    if name.is_empty()
        || name.len() > 200
        || name == "."
        || name == ".."
        || name.contains("..")
        || name.contains('/')
        || name.contains('\\')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(BrokerError::BadRequest(
            "invalid artifact name: must be a flat filename without path traversal".to_owned(),
        ));
    }
    Ok(name)
}

/// Deletes a partial upload when dropped. Does nothing once the file was renamed into place.
struct TempUpload(PathBuf);

impl Drop for TempUpload {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn upload_artifact(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
    Path((run_id, name)): Path<(Uuid, String)>,
    body: Body,
) -> Result<(StatusCode, Json<ArtifactMeta>), ApiError> {
    let token = extract_bearer_token(&headers)
        .ok_or_else(|| BrokerError::Unauthorized("missing worker bearer token".to_owned()))?;
    let worker_id = state
        .broker
        .authenticate_worker(token)
        .ok_or_else(|| BrokerError::Unauthorized("invalid worker token".to_owned()))?;

    let store = &state.broker.store;
    if !store.run_exists(run_id).map_err(BrokerError::Store)? {
        return Err(BrokerError::NotFound(format!("run {run_id}")).into());
    }
    let require_active_run = || match store.worker_owns_running_run(&worker_id, run_id) {
        Ok(true) => Ok(()),
        Ok(false) => Err(BrokerError::Forbidden(format!(
            "worker '{worker_id}' is not assigned to active run {run_id}"
        ))),
        Err(err) => Err(BrokerError::Store(err)),
    };
    require_active_run()?;

    let safe_name = sanitize_artifact_name(&name)?;

    let _upload = state.broker.begin_artifact_upload(run_id).ok_or_else(|| {
        BrokerError::Conflict(format!("another upload for run {run_id} is in progress"))
    })?;
    // Uploading a name again replaces the file, so it does not count against the budget.
    let others: Vec<ArtifactMeta> = store
        .list_artifacts(run_id)
        .map_err(BrokerError::Store)?
        .into_iter()
        .filter(|artifact| artifact.name != safe_name)
        .collect();
    if others.len() >= MAX_RUN_ARTIFACTS {
        return Err(BrokerError::PayloadTooLarge(format!(
            "run already has {MAX_RUN_ARTIFACTS} artifacts"
        ))
        .into());
    }
    let used_bytes = others.iter().fold(0u64, |sum, artifact| {
        sum.saturating_add(artifact.size_bytes)
    });
    let remaining_bytes = MAX_RUN_ARTIFACT_BYTES.saturating_sub(used_bytes);
    let too_large = || {
        BrokerError::PayloadTooLarge(format!(
            "artifacts of one run are limited to {MAX_RUN_ARTIFACT_BYTES} bytes"
        ))
    };
    let declared_bytes = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
    if remaining_bytes == 0 || declared_bytes.is_some_and(|len| len > remaining_bytes) {
        return Err(too_large().into());
    }

    let artifacts_dir = &state.broker.config.artifacts_dir;
    std::fs::create_dir_all(artifacts_dir).map_err(BrokerError::Io)?;
    let run_dir = artifacts_dir.join(run_id.to_string());
    std::fs::create_dir_all(&run_dir).map_err(BrokerError::Io)?;

    let rel_path = format!("{run_id}/{safe_name}");
    let target_path = resolve_safe_artifact_path(artifacts_dir, &rel_path).ok_or_else(|| {
        BrokerError::BadRequest("refused unsafe or symlinked artifact target path".to_owned())
    })?;

    if let Ok(meta) = std::fs::symlink_metadata(&target_path)
        && meta.file_type().is_symlink()
    {
        return Err(BrokerError::BadRequest("refused symlink artifact target".to_owned()).into());
    }

    let temp_rel_path = format!("{UPLOAD_TEMP_DIR}/{}.part", Uuid::new_v4());
    let temp_path = resolve_safe_artifact_path(artifacts_dir, &temp_rel_path).ok_or_else(|| {
        BrokerError::BadRequest("refused unsafe or symlinked upload path".to_owned())
    })?;
    std::fs::create_dir_all(artifacts_dir.join(UPLOAD_TEMP_DIR)).map_err(BrokerError::Io)?;
    let temp = TempUpload(temp_path);
    let mut file = tokio::fs::File::create_new(&temp.0)
        .await
        .map_err(BrokerError::Io)?;
    let mut hasher = Sha256::new();
    let mut size_bytes = 0u64;
    let mut chunks = body.into_data_stream();
    while let Some(chunk) = chunks.next().await {
        let chunk =
            chunk.map_err(|err| BrokerError::BadRequest(format!("upload interrupted: {err}")))?;
        size_bytes = size_bytes.saturating_add(chunk.len() as u64);
        if size_bytes > remaining_bytes {
            return Err(too_large().into());
        }
        hasher.update(&chunk);
        file.write_all(&chunk).await.map_err(BrokerError::Io)?;
    }
    file.flush().await.map_err(BrokerError::Io)?;
    drop(file);

    require_active_run()?;
    tokio::fs::rename(&temp.0, &target_path)
        .await
        .map_err(BrokerError::Io)?;
    let meta = ArtifactMeta {
        name: safe_name.to_owned(),
        size_bytes,
        sha256: hex::encode(hasher.finalize()),
    };

    store
        .insert_artifact(run_id, &meta, &rel_path, Utc::now())
        .map_err(BrokerError::Store)?;

    Ok((StatusCode::CREATED, Json(meta)))
}

async fn download_artifact(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
    Path((run_id, name)): Path<(Uuid, String)>,
) -> Result<Response, ApiError> {
    authorize_admin(&headers, &state.broker).await?;
    let safe_name = sanitize_artifact_name(&name)?;
    let stored = state
        .broker
        .store
        .get_artifact(run_id, safe_name)
        .map_err(BrokerError::Store)?
        .ok_or_else(|| BrokerError::NotFound(format!("artifact {safe_name}")))?;

    let target_path =
        resolve_safe_artifact_path(&state.broker.config.artifacts_dir, &stored.rel_path)
            .ok_or_else(|| BrokerError::NotFound(format!("artifact {safe_name}")))?;

    let meta = std::fs::symlink_metadata(&target_path)
        .map_err(|_| BrokerError::NotFound(format!("artifact {safe_name}")))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(BrokerError::NotFound(format!("artifact {safe_name}")).into());
    }

    let data = tokio::fs::read(&target_path)
        .await
        .map_err(BrokerError::Io)?;
    let disposition = format!("attachment; filename=\"{safe_name}\"");

    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        data,
    )
        .into_response())
}

async fn worker_ws(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let token = extract_bearer_token(&headers)
        .ok_or_else(|| BrokerError::Unauthorized("missing worker bearer token".to_owned()))?;
    let worker_id = state
        .broker
        .authenticate_worker(token)
        .ok_or_else(|| BrokerError::Unauthorized("invalid worker bearer token".to_owned()))?;
    let broker = Arc::clone(&state.broker);
    Ok(ws.on_upgrade(move |socket| handle_worker_socket(socket, broker, worker_id)))
}

async fn handle_worker_socket(socket: WebSocket, broker: Arc<BrokerState>, worker_id: String) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<BrokerToWorker>();
    let conn_id = broker.handle_worker_connect(worker_id.clone(), tx).await;

    loop {
        tokio::select! {
            outbound = rx.recv() => {
                match outbound {
                    Some(msg) => {
                        let encoded = match serde_json::to_string(&msg) {
                            Ok(s) => s,
                            Err(err) => {
                                obs::report_error("ws_encode", "broker", &worker_id, &err);
                                continue;
                            }
                        };
                        if ws_tx
                            .send(Message::Text(Utf8Bytes::from(encoded)))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    None => {
                        // Broker invalidated/replaced this session; actively close the socket.
                        let _ = ws_tx.send(Message::Close(None)).await;
                        break;
                    }
                }
            }
            inbound = ws_rx.next() => {
                match inbound {
                    Some(Ok(Message::Text(text))) => {
                        match serde_json::from_str::<WorkerToBroker>(text.as_str()) {
                            Ok(WorkerToBroker::LogChunk {
                                run_id,
                                step_index,
                                stream,
                                seq,
                                text,
                            }) => {
                                const MAX_BATCH_LINES: usize = 512;
                                const MAX_BATCH_BYTES: usize = 64 * 1024;
                                let mut batch_bytes = text.len();
                                let mut batch = Vec::with_capacity(64);
                                batch.push(LogChunkInput {
                                    run_id,
                                    step_index,
                                    stream,
                                    seq,
                                    text,
                                });
                                let mut trailing_msg: Option<WorkerToBroker> = None;
                                let mut should_close = false;

                                // Greedily drain already-buffered LogChunk frames without delaying
                                // single lines or reordering any subsequent control/finish frame.
                                while batch.len() < MAX_BATCH_LINES && batch_bytes < MAX_BATCH_BYTES {
                                    let Some(next_item) = ws_rx.next().now_or_never() else {
                                        break;
                                    };
                                    match next_item {
                                        Some(Ok(Message::Text(next_text))) => {
                                            match serde_json::from_str::<WorkerToBroker>(next_text.as_str()) {
                                                Ok(WorkerToBroker::LogChunk {
                                                    run_id,
                                                    step_index,
                                                    stream,
                                                    seq,
                                                    text,
                                                }) => {
                                                    batch_bytes = batch_bytes.saturating_add(text.len());
                                                    batch.push(LogChunkInput {
                                                        run_id,
                                                        step_index,
                                                        stream,
                                                        seq,
                                                        text,
                                                    });
                                                }
                                                Ok(other) => {
                                                    trailing_msg = Some(other);
                                                    break;
                                                }
                                                Err(err) => {
                                                    obs::report_error("ws_decode", "broker", &worker_id, &err);
                                                }
                                            }
                                        }
                                        Some(Ok(Message::Close(_))) | None => {
                                            should_close = true;
                                            break;
                                        }
                                        Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Binary(_))) => {}
                                        Some(Err(err)) => {
                                            if obs::is_benign_ws_disconnect(&err.to_string()) {
                                                obs::log_event(
                                                    "ws_disconnected",
                                                    "broker",
                                                    &format!("{worker_id}: {err}"),
                                                );
                                            } else {
                                                obs::report_error("ws_recv", "broker", &worker_id, &err);
                                            }
                                            should_close = true;
                                            break;
                                        }
                                    }
                                }

                                broker
                                    .handle_worker_log_batch(&worker_id, conn_id, batch)
                                    .await;
                                if let Some(msg) = trailing_msg {
                                    broker
                                        .handle_worker_message(&worker_id, conn_id, msg)
                                        .await;
                                }
                                if should_close {
                                    break;
                                }
                            }
                            Ok(parsed) => {
                                broker
                                    .handle_worker_message(&worker_id, conn_id, parsed)
                                    .await;
                            }
                            Err(err) => {
                                obs::report_error("ws_decode", "broker", &worker_id, &err);
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Binary(_))) => {}
                    Some(Err(err)) => {
                        if obs::is_benign_ws_disconnect(&err.to_string()) {
                            obs::log_event(
                                "ws_disconnected",
                                "broker",
                                &format!("{worker_id}: {err}"),
                            );
                        } else {
                            obs::report_error("ws_recv", "broker", &worker_id, &err);
                        }
                        break;
                    }
                }
            }
        }
    }

    broker.handle_worker_disconnect(&worker_id, conn_id).await;
}

// ---------- GitHub Webhooks ----------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct WebhookResponse {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    run_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
struct WebhookEnvelope {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    installation: Option<WebhookInstallation>,
    #[serde(default)]
    repository: Option<WebhookRepo>,
    #[serde(rename = "ref", default)]
    git_ref: Option<String>,
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    before: Option<String>,
    #[serde(default)]
    deleted: bool,
    #[serde(default)]
    head_commit: Option<WebhookCommit>,
    #[serde(default)]
    commits: Vec<WebhookCommit>,
    #[serde(default)]
    pull_request: Option<WebhookPullRequest>,
    #[serde(default)]
    check_suite: Option<WebhookCheckSuite>,
    #[serde(default)]
    check_run: Option<WebhookCheckRun>,
}

#[derive(Debug, Deserialize)]
struct WebhookInstallation {
    id: u64,
}

#[derive(Debug, Deserialize)]
struct WebhookRepo {
    full_name: String,
    #[serde(default)]
    private: Option<bool>,
    #[serde(default)]
    clone_url: Option<String>,
    #[serde(default)]
    default_branch: Option<String>,
    /// Unix seconds in push events, an ISO 8601 string in all others.
    #[serde(default)]
    pushed_at: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct WebhookCommit {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    tree_id: Option<String>,
    #[serde(default)]
    added: Vec<String>,
    #[serde(default)]
    modified: Vec<String>,
    #[serde(default)]
    removed: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct WebhookPullRequest {
    number: u64,
    #[serde(default)]
    draft: bool,
    head: WebhookPrRef,
    base: WebhookPrRef,
}

#[derive(Debug, Deserialize)]
struct WebhookPrRef {
    sha: String,
    #[serde(rename = "ref")]
    git_ref: String,
    #[serde(default)]
    repo: Option<WebhookRepo>,
}

#[derive(Debug, Deserialize)]
struct WebhookCheckSuite {
    head_sha: String,
    #[serde(default)]
    head_branch: Option<String>,
    #[serde(default)]
    pull_requests: Vec<WebhookCheckPr>,
}

#[derive(Debug, Deserialize)]
struct WebhookCheckRun {
    head_sha: String,
    #[serde(default)]
    check_suite: Option<WebhookCheckSuite>,
}

#[derive(Debug, Deserialize)]
struct WebhookCheckPr {
    number: u64,
}

/// Forgets a recorded webhook delivery unless it was handled, so a failed or timed-out delivery
/// can be sent again.
struct DeliveryClaim {
    store: Store,
    delivery_id: String,
    handled: bool,
}

impl Drop for DeliveryClaim {
    fn drop(&mut self) {
        if !self.handled
            && let Err(err) = self.store.forget_webhook_delivery(&self.delivery_id)
        {
            obs::report_error("forget_webhook_delivery", "broker", &self.delivery_id, &err);
        }
    }
}

async fn github_webhook(
    State(state): State<AppRouterState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<WebhookResponse>), ApiError> {
    let Some(gh_cfg) = &state.broker.config.github else {
        return Err(BrokerError::ServiceUnavailable(
            "GitHub App integration is not configured".to_owned(),
        )
        .into());
    };

    let sig_header = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok());
    if !verify_webhook_signature(&gh_cfg.webhook_secret, &body, sig_header) {
        return Err(BrokerError::Unauthorized("invalid webhook signature".to_owned()).into());
    }

    let delivery_id = headers
        .get("x-github-delivery")
        .and_then(|v| v.to_str().ok())
        .filter(|id| !id.is_empty());
    let mut claim = None;
    if let Some(delivery_id) = delivery_id {
        let store = state.broker.store.clone();
        let is_new = store
            .try_record_webhook_delivery(delivery_id, Utc::now())
            .map_err(BrokerError::Store)?;
        if !is_new {
            let (_, body) = ignored_webhook("duplicate webhook delivery");
            return Ok((StatusCode::OK, body));
        }
        claim = Some(DeliveryClaim {
            store,
            delivery_id: delivery_id.to_owned(),
            handled: false,
        });
    }

    let result = process_github_webhook(&state, &headers, &body).await;
    if let Some(claim) = &mut claim {
        claim.handled = result.is_ok();
    }
    result
}

async fn process_github_webhook(
    state: &AppRouterState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(StatusCode, Json<WebhookResponse>), ApiError> {
    let event = headers
        .get("x-github-event")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if event == "ping" {
        return Ok((
            StatusCode::OK,
            Json(WebhookResponse {
                status: "pong",
                reason: None,
                run_id: None,
            }),
        ));
    }

    let payload: WebhookEnvelope = serde_json::from_slice(body)
        .map_err(|e| BrokerError::BadRequest(format!("invalid webhook JSON: {e}")))?;

    let Some(repo) = payload.repository.as_ref() else {
        return Ok(ignored_webhook("missing repository field"));
    };

    // Strict security invariant: never run checks for public repositories on personal hardware.
    if repo.private != Some(true) {
        obs::log_event(
            "webhook_ignored_public",
            "broker",
            &format!("ignored public repo {}", repo.full_name),
        );
        return Ok(ignored_webhook("public repository stays on GitHub Actions"));
    }

    let installation_id = payload.installation.as_ref().map(|i| i.id);
    if !state.broker.is_installation_allowed(installation_id) {
        obs::log_event(
            "webhook_ignored_installation",
            "broker",
            &format!(
                "ignored webhook for {} from unallowlisted installation {:?}",
                repo.full_name, installation_id
            ),
        );
        return Ok(ignored_webhook("installation is not allowlisted"));
    }
    let clone_url = repo
        .clone_url
        .clone()
        .unwrap_or_else(|| format!("https://github.com/{}.git", repo.full_name));

    match event {
        "push" => {
            handle_push_webhook(&state.broker, &payload, repo, installation_id, clone_url).await
        }
        "pull_request" => {
            handle_pr_webhook(&state.broker, &payload, repo, installation_id, clone_url).await
        }
        "check_suite" => {
            handle_check_suite_webhook(&state.broker, &payload, repo, installation_id, clone_url)
                .await
        }
        "check_run" => {
            handle_check_run_webhook(&state.broker, &payload, repo, installation_id, clone_url)
                .await
        }
        other => Ok(ignored_webhook(&format!("unhandled event '{other}'"))),
    }
}

fn ignored_webhook(reason: &str) -> (StatusCode, Json<WebhookResponse>) {
    (
        StatusCode::ACCEPTED,
        Json(WebhookResponse {
            status: "ignored",
            reason: Some(reason.to_owned()),
            run_id: None,
        }),
    )
}

/// Returns the deploy block a push may run. A commit cannot allow its own ref or secrets: a deploy
/// from any ref other than the default branch must also satisfy the default branch's config.
async fn authorized_push_deploy<'c>(
    broker: &BrokerState,
    installation_id: u64,
    repo_full_name: &str,
    default_branch: &str,
    ref_name: &str,
    cfg: &'c CiConfig,
) -> Option<&'c DeployConfig> {
    let deploy = cfg.deploy_for_ref(ref_name, default_branch)?;
    let allowed = ref_name == default_branch
        || broker
            .default_branch_permits_deploy(
                Some(installation_id),
                repo_full_name,
                default_branch,
                ref_name,
                deploy,
            )
            .await;
    allowed.then_some(deploy)
}

/// Whether deploying `commit_sha` now would roll back a newer push that already deployed.
async fn is_stale_push_deploy(
    broker: &BrokerState,
    installation_id: u64,
    repo: &WebhookRepo,
    ref_name: &str,
    commit_sha: &str,
) -> Result<bool, BrokerError> {
    let pushed_at = repo
        .pushed_at
        .as_ref()
        .and_then(serde_json::Value::as_i64)
        .and_then(|secs| DateTime::from_timestamp(secs, 0));
    let origin = match pushed_at {
        Some(pushed_at) => pushed_at,
        None => broker
            .store
            .find_earliest_run_origin(&repo.full_name, &TriggerKind::Push, ref_name, commit_sha)?
            .map_or_else(Utc::now, |info| info.origin_created_at),
    };
    if !broker
        .store
        .has_newer_push_deploy(&repo.full_name, ref_name, commit_sha, origin)?
    {
        return Ok(false);
    }
    // Push times have one-second precision and an earlier push may have been handled late, so the
    // commit the ref points to now decides.
    let api_ref = if ref_name.starts_with(TAG_REF_PREFIX) {
        ref_name.to_owned()
    } else {
        format!("heads/{ref_name}")
    };
    match broker
        .github
        .fetch_branch_head(installation_id, &repo.full_name, &api_ref)
        .await
    {
        Ok(head) => Ok(head.commit_sha != commit_sha),
        Err(err) => {
            obs::report_error("check_stale_deploy", "broker", &repo.full_name, &err);
            Ok(true)
        }
    }
}

async fn handle_push_webhook(
    broker: &BrokerState,
    payload: &WebhookEnvelope,
    repo: &WebhookRepo,
    installation_id: Option<u64>,
    clone_url: String,
) -> Result<(StatusCode, Json<WebhookResponse>), ApiError> {
    let ignore_push = |target: &str, reason: &str| {
        obs::log_event(
            "webhook_ignored_push",
            "broker",
            &format!("skipped {}@{target}: {reason}", repo.full_name),
        );
        ignored_webhook(reason)
    };
    if payload.deleted {
        return Ok(ignore_push(
            payload.git_ref.as_deref().unwrap_or("<missing>"),
            "branch deleted",
        ));
    }
    let Some(git_ref) = payload.git_ref.as_deref() else {
        return Ok(ignore_push("<missing>", "missing ref"));
    };
    let is_tag = git_ref.starts_with(TAG_REF_PREFIX);
    let branch = match git_ref.strip_prefix("refs/heads/") {
        // Git allows a branch literally named `refs/tags/v1`, which would pass as a tag.
        Some(name) if name.starts_with("refs/") => {
            return Ok(ignore_push(git_ref, "ambiguous branch name"));
        }
        Some(name) => name,
        None if is_tag => git_ref,
        None => return Ok(ignore_push(git_ref, "non-branch ref")),
    };
    // `after` is the tag object, not the commit, for annotated tags.
    let tagged_commit = payload
        .head_commit
        .as_ref()
        .and_then(|c| c.id.as_deref())
        .filter(|_| is_tag);
    let Some(after) = tagged_commit.or(payload.after.as_deref()) else {
        return Ok(ignore_push(branch, "missing after sha"));
    };
    if after.chars().all(|c| c == '0') {
        return Ok(ignore_push(branch, "zero after sha"));
    }
    let Some(inst_id) = installation_id else {
        return Ok(ignore_push(branch, "missing installation id"));
    };

    let resolved_default_branch = repo
        .default_branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let default_branch = normalize_default_branch(resolved_default_branch.as_deref());
    let Some(raw_cfg) = broker
        .github
        .fetch_ci_config(inst_id, &repo.full_name, after)
        .await
        .map_err(BrokerError::GitHub)?
    else {
        if branch == default_branch {
            let _ = broker.store.delete_repo_schedule(&repo.full_name);
        }
        return Ok(ignore_push(branch, "repository has no .ci.json"));
    };

    let cfg = CiConfig::parse_and_validate(&raw_cfg).map_err(|err| {
        obs::log_event(
            "webhook_invalid_config",
            "broker",
            &format!("rejected {}@{branch}: {err}", repo.full_name),
        );
        BrokerError::CiConfig(err)
    })?;
    if branch == default_branch
        && let Some(deploy) = cfg.deploy.as_ref().filter(|d| d.enabled && d.after_check)
        && let Some(deploy_branches) = &deploy.branches
    {
        let push_cfg = cfg.events.push.as_ref();
        for entry in deploy_branches.iter().filter(|e| !e.ends_with('*')) {
            let push_runs = push_cfg.map_or_else(
                || entry == default_branch,
                |p| p.enabled && p.matches_branch(entry, default_branch),
            );
            if !push_runs {
                obs::log_event(
                    "config_warning",
                    "broker",
                    &format!(
                        "{}@{branch}: deploy.branches entry '{entry}' will not trigger because push checks do not run on '{entry}' (default branch is '{default_branch}')",
                        repo.full_name
                    ),
                );
            }
        }
    }
    let deploy = authorized_push_deploy(
        broker,
        inst_id,
        &repo.full_name,
        default_branch,
        branch,
        &cfg,
    )
    .await;
    if is_tag && deploy.is_none() {
        return Ok(ignore_push(
            branch,
            "tag does not deploy (other tags stay on GitHub Actions)",
        ));
    }

    // Only the default branch controls the schedule, even when it schedules another branch.
    if branch == default_branch {
        if let Some(sched) = &cfg.events.schedule {
            let _ = broker.store.upsert_repo_schedule(&RepoScheduleRecord {
                repo_full_name: repo.full_name.clone(),
                installation_id: Some(inst_id),
                branch: sched.effective_branch(default_branch).to_owned(),
                clone_url: clone_url.clone(),
                cron_expr: sched.cron.clone(),
                config_json: raw_cfg.clone(),
                last_triggered_at: None,
            });
        } else {
            let _ = broker.store.delete_repo_schedule(&repo.full_name);
        }
    }

    let mut changed_set = HashSet::new();
    for commit in &payload.commits {
        for f in commit
            .added
            .iter()
            .chain(commit.modified.iter())
            .chain(commit.removed.iter())
        {
            changed_set.insert(f.clone());
        }
    }
    let changed_files: Option<Vec<String>> = if changed_set.is_empty() {
        None
    } else {
        Some(changed_set.into_iter().collect())
    };
    let mut immediate_deploy = match deploy.filter(|d| !d.after_check) {
        Some(deploy)
            if !cfg
                .ignores_changes(changed_files.as_deref())
                .map_err(BrokerError::CiConfig)? =>
        {
            let config_hash = cfg.config_hash().map_err(BrokerError::CiConfig)?;
            Some(
                deploy
                    .plan(cfg.check_name(), config_hash)
                    .map_err(BrokerError::CiConfig)?,
            )
        }
        _ => None,
    };

    let ctx = TriggerContext {
        kind: TriggerKind::Push,
        branch: branch.to_owned(),
        default_branch: resolved_default_branch.clone(),
        is_draft: false,
        changed_files,
    };

    let (check_plan, mut skip_reason) = match cfg.resolve(&ctx).map_err(BrokerError::CiConfig)? {
        EventResolution::Run(mut plan) => {
            if deploy.is_none() {
                plan.pending_deploy = None;
            }
            (Some(*plan), None)
        }
        EventResolution::Skip(reason) => (None, Some(reason)),
    };

    let tree_sha = payload.head_commit.as_ref().and_then(|c| c.tree_id.clone());

    let mut stale_deploy_logged = false;
    if immediate_deploy.is_some()
        && is_stale_push_deploy(broker, inst_id, repo, branch, after).await?
    {
        obs::log_event(
            "deploy_skipped_stale",
            "broker",
            &format!(
                "{}@{branch}: a newer commit than {after} already deployed",
                repo.full_name
            ),
        );
        stale_deploy_logged = true;
        immediate_deploy = None;
        skip_reason = Some("a newer commit already deployed".to_owned());
    }

    // The deploy goes first: it needs an idle worker and must not wait for its own check.
    let mut run_id = None;
    for plan in [immediate_deploy, check_plan].into_iter().flatten() {
        let run = broker
            .enqueue_run(EnqueueRequest {
                repo_full_name: repo.full_name.clone(),
                installation_id: Some(inst_id),
                event_kind: TriggerKind::Push,
                ref_name: branch.to_owned(),
                pr_number: None,
                is_draft: false,
                trusted_for_tested_tree: false,
                default_branch: resolved_default_branch.clone(),
                commit_sha: after.to_owned(),
                tree_sha: tree_sha.clone(),
                base_sha: normalize_git_sha(payload.before.as_deref()).map(str::to_owned),
                clone_url: clone_url.clone(),
                plan,
                target_override: None,
            })
            .await?;
        run_id = Some(run.id);
    }
    if run_id.is_none() {
        let reason = skip_reason.as_deref().unwrap_or("nothing to run");
        if stale_deploy_logged {
            return Ok(ignored_webhook(reason));
        }
        return Ok(ignore_push(branch, reason));
    }

    Ok((
        StatusCode::ACCEPTED,
        Json(WebhookResponse {
            status: "enqueued",
            reason: None,
            run_id,
        }),
    ))
}

async fn handle_pr_webhook(
    broker: &BrokerState,
    payload: &WebhookEnvelope,
    repo: &WebhookRepo,
    installation_id: Option<u64>,
    clone_url: String,
) -> Result<(StatusCode, Json<WebhookResponse>), ApiError> {
    let action = payload.action.as_deref().unwrap_or("");
    if !matches!(
        action,
        "opened" | "synchronize" | "reopened" | "ready_for_review"
    ) {
        return Ok(ignored_webhook(&format!(
            "ignored pull_request action '{action}'"
        )));
    }
    let Some(pr) = payload.pull_request.as_ref() else {
        return Ok(ignored_webhook("missing pull_request payload"));
    };

    // Strict security invariant: reject fork PRs.
    let head_repo_name = pr.head.repo.as_ref().map(|r| r.full_name.as_str());
    let base_repo_name = pr
        .base
        .repo
        .as_ref()
        .map(|r| r.full_name.as_str())
        .unwrap_or(repo.full_name.as_str());
    let head_is_private = pr.head.repo.as_ref().and_then(|r| r.private) == Some(true);

    if head_repo_name != Some(base_repo_name) || !head_is_private {
        obs::log_event(
            "webhook_ignored_fork_pr",
            "broker",
            &format!("ignored fork PR #{} on {}", pr.number, repo.full_name),
        );
        return Ok(ignored_webhook("fork pull requests are rejected"));
    }

    let Some(inst_id) = installation_id else {
        return Ok(ignored_webhook("missing installation id"));
    };

    let Some(raw_cfg) = broker
        .github
        .fetch_ci_config(inst_id, &repo.full_name, &pr.head.sha)
        .await
        .map_err(BrokerError::GitHub)?
    else {
        return Ok(ignored_webhook("repository has no .ci.json"));
    };

    let cfg = CiConfig::parse_and_validate(&raw_cfg).map_err(|err| {
        obs::log_event(
            "webhook_invalid_config",
            "broker",
            &format!(
                "rejected {}#{} ({}): {err}",
                repo.full_name, pr.number, pr.head.git_ref
            ),
        );
        BrokerError::CiConfig(err)
    })?;
    let changed_files = match broker
        .github
        .fetch_pr_files(inst_id, &repo.full_name, pr.number)
        .await
    {
        Ok(Some(files)) if !files.is_empty() => Some(files),
        Ok(_) => None,
        Err(err) => {
            obs::report_error("fetch_pr_files", "broker", &repo.full_name, &err);
            None
        }
    };

    let ctx = TriggerContext {
        kind: TriggerKind::PullRequest,
        branch: pr.head.git_ref.clone(),
        default_branch: repo.default_branch.clone(),
        is_draft: pr.draft,
        changed_files,
    };

    let plan = match cfg.resolve(&ctx).map_err(BrokerError::CiConfig)? {
        EventResolution::Run(p) => *p,
        EventResolution::Skip(reason) => {
            obs::log_event(
                "webhook_ignored_pr",
                "broker",
                &format!(
                    "skipped {}#{} ({}): {reason}",
                    repo.full_name, pr.number, pr.head.git_ref
                ),
            );
            return Ok(ignored_webhook(&reason));
        }
    };

    // Resolve tree_sha best-effort so passing non-draft PR runs populate tested_trees.
    let tree_sha = broker
        .github
        .fetch_branch_head(inst_id, &repo.full_name, &pr.head.sha)
        .await
        .ok()
        .map(|h| h.tree_sha);

    let run = broker
        .enqueue_run(EnqueueRequest {
            repo_full_name: repo.full_name.clone(),
            installation_id: Some(inst_id),
            event_kind: TriggerKind::PullRequest,
            ref_name: pr.head.git_ref.clone(),
            pr_number: Some(pr.number),
            is_draft: pr.draft,
            trusted_for_tested_tree: !pr.draft,
            default_branch: repo.default_branch.clone(),
            commit_sha: pr.head.sha.clone(),
            tree_sha,
            base_sha: normalize_git_sha(Some(pr.base.sha.as_str())).map(str::to_owned),
            clone_url,
            plan,
            target_override: None,
        })
        .await?;

    Ok((
        StatusCode::ACCEPTED,
        Json(WebhookResponse {
            status: "enqueued",
            reason: None,
            run_id: Some(run.id),
        }),
    ))
}

async fn handle_check_suite_webhook(
    broker: &BrokerState,
    payload: &WebhookEnvelope,
    repo: &WebhookRepo,
    installation_id: Option<u64>,
    clone_url: String,
) -> Result<(StatusCode, Json<WebhookResponse>), ApiError> {
    if payload.action.as_deref() != Some("rerequested") {
        return Ok(ignored_webhook("ignored check_suite action"));
    }
    let Some(suite) = payload.check_suite.as_ref() else {
        return Ok(ignored_webhook("missing check_suite payload"));
    };
    enqueue_rerequest(
        broker,
        repo,
        installation_id,
        clone_url,
        &suite.head_sha,
        suite.head_branch.as_deref(),
        suite.pull_requests.first().map(|p| p.number),
    )
    .await
}

async fn handle_check_run_webhook(
    broker: &BrokerState,
    payload: &WebhookEnvelope,
    repo: &WebhookRepo,
    installation_id: Option<u64>,
    clone_url: String,
) -> Result<(StatusCode, Json<WebhookResponse>), ApiError> {
    if payload.action.as_deref() != Some("rerequested") {
        return Ok(ignored_webhook("ignored check_run action"));
    }
    let Some(check_run) = payload.check_run.as_ref() else {
        return Ok(ignored_webhook("missing check_run payload"));
    };
    let head_branch = check_run
        .check_suite
        .as_ref()
        .and_then(|s| s.head_branch.as_deref());
    let pr_number = check_run
        .check_suite
        .as_ref()
        .and_then(|s| s.pull_requests.first().map(|p| p.number));

    enqueue_rerequest(
        broker,
        repo,
        installation_id,
        clone_url,
        &check_run.head_sha,
        head_branch,
        pr_number,
    )
    .await
}

/// Whether `head_sha` came from this repository's own `branch` rather than from a fork.
async fn is_trusted_branch_commit(
    broker: &BrokerState,
    installation_id: u64,
    repo_full_name: &str,
    branch: &str,
    head_sha: &str,
) -> Result<bool, BrokerError> {
    if broker
        .store
        .has_trusted_branch_run(repo_full_name, branch, head_sha)?
    {
        return Ok(true);
    }
    match broker
        .github
        .fetch_branch_head(installation_id, repo_full_name, &format!("heads/{branch}"))
        .await
    {
        Ok(head) => Ok(head.commit_sha == head_sha),
        Err(err) => {
            obs::report_error("verify_rerequest_branch", "broker", repo_full_name, &err);
            Ok(false)
        }
    }
}

async fn enqueue_rerequest(
    broker: &BrokerState,
    repo: &WebhookRepo,
    installation_id: Option<u64>,
    clone_url: String,
    head_sha: &str,
    head_branch: Option<&str>,
    pr_number: Option<u64>,
) -> Result<(StatusCode, Json<WebhookResponse>), ApiError> {
    let Some(inst_id) = installation_id else {
        return Ok(ignored_webhook("missing installation id"));
    };

    let (branch, event_kind, is_draft, base_sha, trusted_for_tested_tree) = if let Some(num) =
        pr_number
    {
        let pr = broker
            .github
            .fetch_pull_request(inst_id, &repo.full_name, num)
            .await
            .map_err(BrokerError::GitHub)?;
        if pr.head_repo_full_name != repo.full_name || pr.base_repo_full_name != repo.full_name {
            obs::log_event(
                "webhook_ignored_fork_pr",
                "broker",
                &format!(
                    "ignored rerequest for fork PR #{} on {}",
                    pr.number, repo.full_name
                ),
            );
            return Ok(ignored_webhook("fork pull requests are rejected"));
        }
        if pr.head_sha != head_sha {
            obs::log_event(
                "webhook_ignored_stale_pr_rerequest",
                "broker",
                &format!(
                    "ignored rerequest for {}#{} commit {head_sha} (current PR head is {})",
                    repo.full_name, pr.number, pr.head_sha
                ),
            );
            return Ok(ignored_webhook(
                "rerequest commit does not match current pull request head",
            ));
        }
        (
            if pr.head_ref.is_empty() {
                head_branch
                    .or(repo.default_branch.as_deref())
                    .unwrap_or("main")
                    .to_owned()
            } else {
                pr.head_ref
            },
            TriggerKind::PullRequest,
            pr.draft,
            Some(pr.base_sha),
            !pr.draft,
        )
    } else {
        // GitHub leaves out the branch for commits that came from a fork.
        let Some(branch) = head_branch.filter(|b| !b.is_empty()) else {
            return Ok(ignored_webhook("rerequest missing branch or pull request"));
        };
        if !is_trusted_branch_commit(broker, inst_id, &repo.full_name, branch, head_sha).await? {
            return Ok(ignored_webhook(
                "commit is not a known commit of a branch in this repository",
            ));
        }
        (branch.to_owned(), TriggerKind::Push, false, None, false)
    };

    let Some(raw_cfg) = broker
        .github
        .fetch_ci_config(inst_id, &repo.full_name, head_sha)
        .await
        .map_err(BrokerError::GitHub)?
    else {
        return Ok(ignored_webhook("repository has no .ci.json"));
    };
    let cfg = CiConfig::parse_and_validate(&raw_cfg).map_err(|err| {
        obs::log_event(
            "webhook_invalid_config",
            "broker",
            &format!("rejected rerequest {}@{branch}: {err}", repo.full_name),
        );
        BrokerError::CiConfig(err)
    })?;
    let prior_origin =
        match broker
            .store
            .find_earliest_run_origin(&repo.full_name, &event_kind, &branch, head_sha)
        {
            Ok(found) => found,
            Err(err) => {
                obs::report_error("find_earliest_run_origin", "broker", &repo.full_name, &err);
                None
            }
        };
    let origin_created_at = prior_origin.as_ref().map(|info| info.origin_created_at);
    let resolved_default_branch = repo
        .default_branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            prior_origin
                .and_then(|info| info.default_branch)
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        });
    let default_branch = normalize_default_branch(resolved_default_branch.as_deref());
    let ctx = TriggerContext {
        kind: event_kind,
        branch: branch.clone(),
        default_branch: resolved_default_branch.clone(),
        is_draft,
        changed_files: None,
    };
    let mut plan = match cfg.resolve(&ctx).map_err(BrokerError::CiConfig)? {
        EventResolution::Run(p) => *p,
        EventResolution::Skip(reason) => {
            obs::log_event(
                "webhook_ignored_rerequest",
                "broker",
                &format!("skipped {}@{branch}: {reason}", repo.full_name),
            );
            return Ok(ignored_webhook(&reason));
        }
    };
    // Explicit re-request should always re-run rather than hit tested-tree cache.
    plan.tested_tree_skip = false;
    // A re-request names its own branch and can target an old commit. It may only repeat a deploy
    // that a push authorized and that the default branch still allows, even on the default branch.
    if let Some(deploy) = &plan.pending_deploy {
        let pushed = broker
            .store
            .has_authorized_push_deploy(&repo.full_name, &branch, head_sha)
            .map_err(BrokerError::Store)?;
        if !pushed
            || !broker
                .default_branch_permits_deploy(
                    Some(inst_id),
                    &repo.full_name,
                    default_branch,
                    &branch,
                    deploy,
                )
                .await
        {
            plan.pending_deploy = None;
        }
    }

    let tree_sha = broker
        .github
        .fetch_branch_head(inst_id, &repo.full_name, head_sha)
        .await
        .ok()
        .map(|h| h.tree_sha);

    let run = broker
        .enqueue_run_with_origin(
            EnqueueRequest {
                repo_full_name: repo.full_name.clone(),
                installation_id: Some(inst_id),
                event_kind,
                ref_name: branch,
                pr_number,
                is_draft,
                trusted_for_tested_tree,
                default_branch: resolved_default_branch,
                commit_sha: head_sha.to_owned(),
                tree_sha,
                base_sha: normalize_git_sha(base_sha.as_deref()).map(str::to_owned),
                clone_url,
                plan,
                target_override: None,
            },
            origin_created_at,
        )
        .await?;

    Ok((
        StatusCode::ACCEPTED,
        Json(WebhookResponse {
            status: "enqueued",
            reason: None,
            run_id: Some(run.id),
        }),
    ))
}
