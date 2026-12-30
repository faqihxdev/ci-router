use crate::config::{WorkerConfig, detect_local_capabilities};
use crate::guard::{evaluate_guard, sample_vitals_for_path};
use crate::isolation::{
    IsolationError, build_job_env, cleanup_job_dir, collect_and_upload_artifacts, pin_repo_root,
    prepare_and_checkout, run_job_steps_bounded, should_collect_artifacts,
};
use crate::masking::SecretMasker;
use chrono::Utc;
use ci_router_protocol::config::JobTier;
use ci_router_protocol::obs;
use ci_router_protocol::routing::{
    ActiveRunSummary, WorkerCapabilities, WorkerGuardState, WorkerVitals,
};
use ci_router_protocol::wire::{
    BrokerToWorker, DispatchJobPayload, LogStream, RunConclusion, WorkerControlMode, WorkerToBroker,
};
use futures_util::{SinkExt, StreamExt};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{AUTHORIZATION, HeaderValue};
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum WorkerError {
    #[error("invalid worker configuration: {0}")]
    InvalidConfig(String),
    #[error("failed to create worker directory: {0}")]
    Directory(#[from] std::io::Error),
    #[error("invalid broker WebSocket request: {0}")]
    Request(String),
    #[error("HTTP client initialization failed: {0}")]
    HttpClient(#[from] reqwest::Error),
}

struct ActiveJobHandle {
    summary: ActiveRunSummary,
    cancel_tx: watch::Sender<Option<String>>,
}

struct WorkerRuntimeState {
    manual_control: Option<(WorkerControlMode, Option<String>)>,
    last_guard_state: WorkerGuardState,
    last_vitals: WorkerVitals,
    last_processes: Vec<String>,
    active_jobs: HashMap<Uuid, ActiveJobHandle>,
}

impl WorkerRuntimeState {
    fn new(
        initial_guard: WorkerGuardState,
        initial_vitals: WorkerVitals,
        procs: Vec<String>,
    ) -> Self {
        Self {
            manual_control: None,
            last_guard_state: initial_guard,
            last_vitals: initial_vitals,
            last_processes: procs,
            active_jobs: HashMap::new(),
        }
    }

    fn active_summaries(&self) -> Vec<ActiveRunSummary> {
        self.active_jobs
            .values()
            .map(|entry| entry.summary.clone())
            .collect()
    }

    fn active_heavy_count(&self) -> u32 {
        self.active_jobs
            .values()
            .filter(|entry| entry.summary.tier == JobTier::Heavy)
            .count() as u32
    }
}

const IDLE_GUARD_INTERVAL: Duration = Duration::from_secs(10);
const STREAMING_VITALS_INTERVAL: Duration = Duration::from_secs(2);
const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const HEALTHY_SESSION_MIN_DURATION: Duration = Duration::from_secs(30);
const UNSTABLE_SESSION_ALERT_THRESHOLD: u32 = 3;
const OUTBOUND_CHANNEL_CAPACITY: usize = 2048;

struct SessionStabilityTracker {
    backoff: Duration,
    consecutive_failures: u32,
}

impl SessionStabilityTracker {
    fn new() -> Self {
        Self {
            backoff: INITIAL_BACKOFF,
            consecutive_failures: 0,
        }
    }

    fn record_exit(&mut self, healthy: bool) -> (Duration, bool, u32) {
        if healthy {
            self.backoff = INITIAL_BACKOFF;
            self.consecutive_failures = 0;
            let delay = self.backoff;
            self.backoff = (self.backoff * 2).min(MAX_BACKOFF);
            (delay, false, 0)
        } else {
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            let delay = self.backoff;
            self.backoff = (self.backoff * 2).min(MAX_BACKOFF);
            let should_alert = self.consecutive_failures >= UNSTABLE_SESSION_ALERT_THRESHOLD;
            (delay, should_alert, self.consecutive_failures)
        }
    }
}

/// Runs the outbound WebSocket worker daemon until `shutdown` becomes `true`.
pub async fn run_worker(
    config: WorkerConfig,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), WorkerError> {
    config
        .validate()
        .map_err(|e| WorkerError::InvalidConfig(e.to_string()))?;

    #[cfg(target_os = "linux")]
    crate::linux_hardening::harden_process_credentials()?;

    tokio::fs::create_dir_all(&config.work_root).await?;
    tokio::fs::create_dir_all(&config.cache_root).await?;

    // Build reqwest::Client lazily on first artifact upload so idle workers skip TLS root setup.
    let http_client: Arc<OnceLock<reqwest::Client>> = Arc::new(OnceLock::new());

    let cap_cfg = config.clone();
    let init_policy = config.guards.clone();
    let init_work_root = config.work_root.clone();
    let (cap_res, vitals_res) = tokio::join!(
        tokio::task::spawn_blocking(move || detect_local_capabilities(&cap_cfg)),
        tokio::task::spawn_blocking(move || sample_vitals_for_path(&init_policy, &init_work_root)),
    );
    let capabilities = cap_res.unwrap_or_else(|_| detect_local_capabilities(&config));
    let (init_vitals, init_procs) =
        vitals_res.unwrap_or_else(|_| (WorkerVitals::default(), Vec::new()));
    let init_guard = evaluate_guard(&init_vitals, &config.guards, &init_procs, None);

    let shared_state = Arc::new(Mutex::new(WorkerRuntimeState::new(
        init_guard,
        init_vitals,
        init_procs,
    )));

    let (outbound_tx, mut outbound_rx) = mpsc::channel::<WorkerToBroker>(OUTBOUND_CHANNEL_CAPACITY);
    let (state_notify_tx, mut state_notify_rx) = watch::channel(0u64);

    obs::log_event(
        "worker_started",
        "worker",
        &format!(
            "worker {} connecting to {} (slots={}, heavy={})",
            config.id, config.broker_ws_url, config.max_slots, config.max_heavy_slots
        ),
    );

    let mut stability = SessionStabilityTracker::new();

    loop {
        if *shutdown.borrow() {
            obs::log_event("worker_shutdown", "worker", "shutdown requested");
            return Ok(());
        }

        let delay = match connect_and_serve(
            &config,
            &capabilities,
            &shared_state,
            &http_client,
            &outbound_tx,
            &mut outbound_rx,
            &state_notify_tx,
            &mut state_notify_rx,
            &mut shutdown,
        )
        .await
        {
            Ok(SessionExit::Shutdown) => {
                obs::log_event("worker_shutdown", "worker", "worker stopped cleanly");
                return Ok(());
            }
            Ok(SessionExit::ConnectFailed { elapsed_ms, error }) => {
                let (delay, should_alert, attempts) = stability.record_exit(false);
                if should_alert {
                    obs::report_external_call("broker", "ws_connect", "error", elapsed_ms, &error);
                } else {
                    obs::log_event(
                        "ws_connect_retry",
                        "worker",
                        &format!("attempt {attempts}: {error}"),
                    );
                }
                obs::log_event(
                    "ws_disconnected",
                    "worker",
                    &format!("reconnecting in {}s", delay.as_secs()),
                );
                delay
            }
            Ok(SessionExit::Disconnected {
                healthy,
                already_reported,
                welcomed,
                uptime_ms,
                reason,
            }) => {
                let (delay, should_alert, attempts) = stability.record_exit(healthy);
                if should_alert && !already_reported {
                    obs::report_error(
                        "ws_session_unstable",
                        "worker",
                        &config.id,
                        &format!(
                            "session ended {attempts} consecutive times before stabilizing (welcomed={welcomed}, uptime={uptime_ms}ms): {reason}"
                        ),
                    );
                }
                obs::log_event(
                    "ws_disconnected",
                    "worker",
                    &format!("reconnecting in {}s", delay.as_secs()),
                );
                delay
            }
            Err(err) => {
                let (delay, _, _) = stability.record_exit(false);
                obs::report_error("ws_session", "worker", &config.id, &err);
                delay
            }
        };

        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
        }
    }
}

enum SessionExit {
    Shutdown,
    ConnectFailed {
        elapsed_ms: u64,
        error: String,
    },
    Disconnected {
        healthy: bool,
        already_reported: bool,
        welcomed: bool,
        uptime_ms: u64,
        reason: String,
    },
}

fn is_benign_tungstenite_error(err: &tokio_tungstenite::tungstenite::Error) -> bool {
    use tokio_tungstenite::tungstenite::Error as WsError;
    use tokio_tungstenite::tungstenite::error::ProtocolError;
    match err {
        WsError::ConnectionClosed
        | WsError::Protocol(ProtocolError::ResetWithoutClosingHandshake) => true,
        WsError::Io(io_err) => {
            matches!(
                io_err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::TimedOut
            ) || obs::is_benign_ws_disconnect(&io_err.to_string())
        }
        _ => obs::is_benign_ws_disconnect(&err.to_string()),
    }
}

fn report_ws_io_error(
    operation: &str,
    worker_id: &str,
    err: &tokio_tungstenite::tungstenite::Error,
) -> bool {
    if is_benign_tungstenite_error(err) {
        obs::log_event("ws_disconnected", "worker", &format!("{operation}: {err}"));
        false
    } else {
        obs::report_error(operation, "worker", worker_id, err);
        true
    }
}

fn notify_state_changed(tx: &watch::Sender<u64>) {
    tx.send_modify(|seq| *seq = seq.wrapping_add(1));
}

#[allow(
    clippy::too_many_arguments,
    reason = "WS session runner coordinates runtime state, bounded outbound logs, and coalesced state watch"
)]
async fn connect_and_serve(
    config: &WorkerConfig,
    capabilities: &WorkerCapabilities,
    state: &Arc<Mutex<WorkerRuntimeState>>,
    http_client: &Arc<OnceLock<reqwest::Client>>,
    outbound_tx: &mpsc::Sender<WorkerToBroker>,
    outbound_rx: &mut mpsc::Receiver<WorkerToBroker>,
    state_notify_tx: &watch::Sender<u64>,
    state_notify_rx: &mut watch::Receiver<u64>,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<SessionExit, WorkerError> {
    let mut request = config
        .broker_ws_url
        .as_str()
        .into_client_request()
        .map_err(|e| WorkerError::Request(e.to_string()))?;

    if !config.token.is_empty() {
        let header_val = HeaderValue::from_str(&format!("Bearer {}", config.token))
            .map_err(|e| WorkerError::Request(e.to_string()))?;
        request.headers_mut().insert(AUTHORIZATION, header_val);
    }

    let connect_start = Instant::now();
    let (ws_stream, _) = match tokio_tungstenite::connect_async(request).await {
        Ok(pair) => {
            obs::report_external_call(
                "broker",
                "ws_connect",
                "ok",
                u64::try_from(connect_start.elapsed().as_millis()).unwrap_or(u64::MAX),
                &config.broker_ws_url,
            );
            pair
        }
        Err(err) => {
            return Ok(SessionExit::ConnectFailed {
                elapsed_ms: u64::try_from(connect_start.elapsed().as_millis()).unwrap_or(u64::MAX),
                error: err.to_string(),
            });
        }
    };

    let session_started = Instant::now();
    let mut welcomed = false;
    let make_exit = |welcomed: bool, already_reported: bool, reason: String| {
        let uptime = session_started.elapsed();
        SessionExit::Disconnected {
            healthy: welcomed && uptime >= HEALTHY_SESSION_MIN_DURATION,
            already_reported,
            welcomed,
            uptime_ms: u64::try_from(uptime.as_millis()).unwrap_or(u64::MAX),
            reason,
        }
    };

    let (mut ws_sink, mut ws_source) = ws_stream.split();

    // Mark current state notification version seen BEFORE snapshotting Hello so any concurrent
    // transition during handshake still triggers a fresh StateUpdate immediately afterwards.
    let _ = state_notify_rx.borrow_and_update();
    let (hello_guard, hello_runs) = {
        let guard = lock_state(state);
        (guard.last_guard_state.clone(), guard.active_summaries())
    };
    let hello_msg = WorkerToBroker::Hello {
        capabilities: capabilities.clone(),
        guard_state: hello_guard,
        active_runs: hello_runs,
    };
    if let Ok(json) = serde_json::to_string(&hello_msg)
        && let Err(err) = ws_sink.send(Message::text(json)).await
    {
        let reported = report_ws_io_error("ws_send_hello", &config.id, &err);
        return Ok(make_exit(false, reported, format!("ws_send_hello: {err}")));
    }

    let mut vitals_streaming = false;
    let vitals_probe_in_flight = Arc::new(AtomicBool::new(false));
    let mut poll_interval = tokio::time::interval(IDLE_GUARD_INTERVAL);
    poll_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Consume the immediate first tick so the next tick occurs after the interval.
    poll_interval.tick().await;
    let mut control_queue: VecDeque<WorkerToBroker> = VecDeque::new();

    loop {
        let state_dirty = state_notify_rx.has_changed().unwrap_or(false);
        if !control_queue.is_empty() || state_dirty {
            let mut fed_priority = 0usize;
            while let Some(msg) = control_queue.pop_front() {
                match serde_json::to_string(&msg) {
                    Ok(json) => {
                        if let Err(err) = ws_sink.feed(Message::text(json)).await {
                            let reported = report_ws_io_error("ws_send", &config.id, &err);
                            return Ok(make_exit(welcomed, reported, format!("ws_send: {err}")));
                        }
                        fed_priority += 1;
                    }
                    Err(err) => {
                        obs::report_error("serialize_ws_msg", "worker", &config.id, &err);
                    }
                }
            }
            if state_notify_rx.has_changed().unwrap_or(false) {
                let _ = state_notify_rx.borrow_and_update();
                let (guard_state, active_runs) = {
                    let guard = lock_state(state);
                    (guard.last_guard_state.clone(), guard.active_summaries())
                };
                let state_msg = WorkerToBroker::StateUpdate {
                    guard_state,
                    active_runs,
                };
                match serde_json::to_string(&state_msg) {
                    Ok(json) => {
                        if let Err(err) = ws_sink.feed(Message::text(json)).await {
                            let reported = report_ws_io_error("ws_send", &config.id, &err);
                            return Ok(make_exit(welcomed, reported, format!("ws_send: {err}")));
                        }
                        fed_priority += 1;
                    }
                    Err(err) => {
                        obs::report_error("serialize_ws_msg", "worker", &config.id, &err);
                    }
                }
            }
            if fed_priority > 0
                && let Err(err) = ws_sink.flush().await
            {
                let reported = report_ws_io_error("ws_flush", &config.id, &err);
                return Ok(make_exit(welcomed, reported, format!("ws_flush: {err}")));
            }
        }

        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    let _ = ws_sink.send(Message::Close(None)).await;
                    return Ok(SessionExit::Shutdown);
                }
            }
            Ok(()) = state_notify_rx.changed() => {
                // `changed()` marks the value seen; re-mark so the top-of-loop `has_changed()`
                // check sends the fresh `StateUpdate`.
                state_notify_rx.mark_changed();
            }
            Some(first_msg) = outbound_rx.recv() => {
                // Feed all already-queued outbound frames (capped to avoid starving control/cancel)
                // before a single TCP flush so chatty build logs batch cleanly on the wire.
                const MAX_WS_FEED_BATCH: usize = 128;
                let mut fed = 0usize;
                let mut cur = Some(first_msg);
                while let Some(msg) = cur {
                    // Refresh any StateUpdate defensively from live state so stale snapshots can
                    // never overwrite a newer guard transition (e.g. Ready after Draining).
                    let msg = match msg {
                        WorkerToBroker::StateUpdate { .. } => {
                            let guard = lock_state(state);
                            WorkerToBroker::StateUpdate {
                                guard_state: guard.last_guard_state.clone(),
                                active_runs: guard.active_summaries(),
                            }
                        }
                        other => other,
                    };
                    match serde_json::to_string(&msg) {
                        Ok(json) => {
                            if let Err(err) = ws_sink.feed(Message::text(json)).await {
                                let reported = report_ws_io_error("ws_send", &config.id, &err);
                                return Ok(make_exit(welcomed, reported, format!("ws_send: {err}")));
                            }
                            fed += 1;
                        }
                        Err(err) => {
                            obs::report_error("serialize_ws_msg", "worker", &config.id, &err);
                        }
                    }
                    if fed >= MAX_WS_FEED_BATCH || state_notify_rx.has_changed().unwrap_or(false) {
                        break;
                    }
                    cur = outbound_rx.try_recv().ok();
                }
                if fed > 0 && let Err(err) = ws_sink.flush().await {
                    let reported = report_ws_io_error("ws_flush", &config.id, &err);
                    return Ok(make_exit(welcomed, reported, format!("ws_flush: {err}")));
                }
            }
            incoming = ws_source.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        match serde_json::from_str::<BrokerToWorker>(text.as_str()) {
                            Ok(broker_msg) => {
                                if matches!(broker_msg, BrokerToWorker::Welcome { .. }) {
                                    welcomed = true;
                                }
                                handle_broker_message(
                                    broker_msg,
                                    config,
                                    state,
                                    http_client,
                                    outbound_tx,
                                    state_notify_tx,
                                    &mut control_queue,
                                    &mut vitals_streaming,
                                    &mut poll_interval,
                                );
                            }
                            Err(err) => {
                                obs::report_error("parse_broker_msg", "worker", &config.id, &err);
                            }
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if let Err(err) = ws_sink.send(Message::Pong(payload)).await {
                            let reported = report_ws_io_error("ws_pong", &config.id, &err);
                            return Ok(make_exit(welcomed, reported, format!("ws_pong: {err}")));
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        return Ok(make_exit(welcomed, false, "peer closed connection".to_owned()));
                    }
                    Some(Ok(_)) => {}
                    Some(Err(err)) => {
                        let reported = report_ws_io_error("ws_recv", &config.id, &err);
                        return Ok(make_exit(welcomed, reported, format!("ws_recv: {err}")));
                    }
                }
            }
            _ = poll_interval.tick() => {
                // Run OS vitals sampling off the WS select loop with single-flight gating so
                // slow OS probes never stall Ping/Pong, CancelJob, log chunks, or shutdown.
                if vitals_probe_in_flight
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    let in_flight = Arc::clone(&vitals_probe_in_flight);
                    let policy = config.guards.clone();
                    let work_root = config.work_root.clone();
                    let state_ref = Arc::clone(state);
                    let tx_ref = outbound_tx.clone();
                    let notify_ref = state_notify_tx.clone();
                    let send_vitals = vitals_streaming;
                    tokio::spawn(async move {
                        let probe_policy = policy.clone();
                        let (vitals, procs) = tokio::task::spawn_blocking(move || {
                            sample_vitals_for_path(&probe_policy, &work_root)
                        })
                        .await
                        .unwrap_or_else(|_| (WorkerVitals::default(), Vec::new()));

                        let changed = {
                            let mut guard = lock_state(&state_ref);
                            let new_guard = evaluate_guard(
                                &vitals,
                                &policy,
                                &procs,
                                guard.manual_control.clone(),
                            );
                            guard.last_vitals = vitals.clone();
                            guard.last_processes = procs;
                            if new_guard != guard.last_guard_state {
                                guard.last_guard_state = new_guard;
                                true
                            } else {
                                false
                            }
                        };

                        if changed {
                            notify_state_changed(&notify_ref);
                        }

                        if send_vitals {
                            let _ = tx_ref.try_send(WorkerToBroker::VitalsReport { vitals });
                        }
                        in_flight.store(false, Ordering::Release);
                    });
                }
            }
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "WS message dispatcher receives runtime state, control queue, and streaming knobs"
)]
fn handle_broker_message(
    msg: BrokerToWorker,
    config: &WorkerConfig,
    state: &Arc<Mutex<WorkerRuntimeState>>,
    http_client: &Arc<OnceLock<reqwest::Client>>,
    outbound_tx: &mpsc::Sender<WorkerToBroker>,
    state_notify_tx: &watch::Sender<u64>,
    control_queue: &mut VecDeque<WorkerToBroker>,
    vitals_streaming: &mut bool,
    poll_interval: &mut tokio::time::Interval,
) {
    match msg {
        BrokerToWorker::Welcome {
            protocol_version,
            stream_vitals,
        } => {
            obs::log_event(
                "broker_welcome",
                "worker",
                &format!("protocol v{protocol_version}, stream_vitals={stream_vitals}"),
            );
            set_vitals_streaming(stream_vitals, vitals_streaming, poll_interval);
        }
        BrokerToWorker::SetVitalsStreaming { enabled } => {
            set_vitals_streaming(enabled, vitals_streaming, poll_interval);
        }
        BrokerToWorker::SetControl { mode, reason } => {
            let changed = {
                let mut guard = lock_state(state);
                guard.manual_control = match mode {
                    WorkerControlMode::Resume => None,
                    WorkerControlMode::Pause | WorkerControlMode::Drain => Some((mode, reason)),
                };
                let new_guard = evaluate_guard(
                    &guard.last_vitals,
                    &config.guards,
                    &guard.last_processes,
                    guard.manual_control.clone(),
                );
                if new_guard != guard.last_guard_state {
                    guard.last_guard_state = new_guard;
                    true
                } else {
                    false
                }
            };
            if changed {
                notify_state_changed(state_notify_tx);
            }
        }
        BrokerToWorker::DispatchJob(payload) => {
            handle_dispatch_job(
                *payload,
                config,
                state,
                http_client,
                outbound_tx,
                state_notify_tx,
                control_queue,
            );
        }
        BrokerToWorker::CancelJob { run_id, reason } => {
            let cancel_tx = {
                let guard = lock_state(state);
                guard.active_jobs.get(&run_id).map(|j| j.cancel_tx.clone())
            };
            if let Some(tx) = cancel_tx {
                obs::log_event(
                    "job_cancel_signal",
                    "worker",
                    &format!("cancelling run {run_id}: {reason}"),
                );
                let _ = tx.send(Some(reason));
            }
        }
        BrokerToWorker::Ping { ts } => {
            control_queue.push_back(WorkerToBroker::Pong { ts });
        }
    }
}

fn set_vitals_streaming(
    enabled: bool,
    vitals_streaming: &mut bool,
    poll_interval: &mut tokio::time::Interval,
) {
    if *vitals_streaming == enabled {
        return;
    }
    *vitals_streaming = enabled;
    let period = if enabled {
        STREAMING_VITALS_INTERVAL
    } else {
        IDLE_GUARD_INTERVAL
    };
    *poll_interval = tokio::time::interval(period);
    poll_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    if !enabled {
        // Avoid firing an immediate tick when disabling vitals streaming.
        poll_interval.reset();
    }
}

struct AcceptedDispatch {
    cancel_rx: watch::Receiver<Option<String>>,
}

fn handle_dispatch_job(
    job: DispatchJobPayload,
    config: &WorkerConfig,
    state: &Arc<Mutex<WorkerRuntimeState>>,
    http_client: &Arc<OnceLock<reqwest::Client>>,
    outbound_tx: &mpsc::Sender<WorkerToBroker>,
    state_notify_tx: &watch::Sender<u64>,
    control_queue: &mut VecDeque<WorkerToBroker>,
) {
    let run_id = job.run_id;

    let accept_result: Result<AcceptedDispatch, String> = {
        let mut guard = lock_state(state);
        if guard.active_jobs.contains_key(&run_id) {
            Err("job already running on this worker".to_owned())
        } else if guard.last_guard_state != WorkerGuardState::Ready {
            Err(format!("worker not ready: {:?}", guard.last_guard_state))
        } else if !config.allowed_tiers.contains(&job.tier) {
            Err(format!("tier {:?} not allowed on worker", job.tier))
        } else if (guard.active_jobs.len() as u32) >= config.max_slots {
            Err(format!(
                "worker at capacity ({}/{} slots)",
                guard.active_jobs.len(),
                config.max_slots
            ))
        } else if job.tier == JobTier::Heavy && guard.active_heavy_count() >= config.max_heavy_slots
        {
            Err(format!(
                "worker at heavy capacity ({}/{} heavy slots)",
                guard.active_heavy_count(),
                config.max_heavy_slots
            ))
        } else {
            let (cancel_tx, cancel_rx) = watch::channel(None);
            let summary = ActiveRunSummary {
                run_id,
                repo: job.repo_full_name.clone(),
                ref_name: job.checkout_ref.clone(),
                tier: job.tier,
                current_step: None,
                step_index: 0,
                total_steps: job.steps.len(),
                started_at: Utc::now(),
            };
            guard
                .active_jobs
                .insert(run_id, ActiveJobHandle { summary, cancel_tx });
            Ok(AcceptedDispatch { cancel_rx })
        }
    };

    let AcceptedDispatch { cancel_rx } = match accept_result {
        Ok(accepted) => accepted,
        Err(reason) => {
            control_queue.push_back(WorkerToBroker::JobRejected { run_id, reason });
            return;
        }
    };

    control_queue.push_back(WorkerToBroker::JobAccepted { run_id });
    notify_state_changed(state_notify_tx);

    let cfg = config.clone();
    let state_arc = Arc::clone(state);
    let client = Arc::clone(http_client);
    let tx = outbound_tx.clone();
    let notify_tx = state_notify_tx.clone();

    tokio::spawn(async move {
        execute_dispatched_job(job, cfg, state_arc, client, cancel_rx, tx, notify_tx).await;
    });
}

async fn execute_dispatched_job(
    job: DispatchJobPayload,
    config: WorkerConfig,
    state: Arc<Mutex<WorkerRuntimeState>>,
    http_client: Arc<OnceLock<reqwest::Client>>,
    mut cancel_rx: watch::Receiver<Option<String>>,
    outbound_tx: mpsc::Sender<WorkerToBroker>,
    state_notify_tx: watch::Sender<u64>,
) {
    let run_id = job.run_id;
    let job_start = Instant::now();
    let job_dir = config.work_root.join(run_id.to_string());
    let run_seq = Arc::new(AtomicU64::new(0));

    let total_job_timeout = Duration::from_secs(u64::from(job.timeout_minutes.max(1)) * 60);
    let checkout_timeout = total_job_timeout.min(Duration::from_secs(5 * 60));

    // Without working masking a secret could reach the logs, so the job must not start.
    // Large secrets take long enough to build that it would stall heartbeats on this thread.
    let mut secret_values: Vec<String> = job.secret_env.values().cloned().collect();
    if let Some(tok) = job
        .clone_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        secret_values.push(tok.to_owned());
    }
    let built = tokio::task::spawn_blocking(move || {
        SecretMasker::new(secret_values.iter().map(String::as_str))
    })
    .await
    .unwrap_or_else(|err| Err(IsolationError::SecretMasking(err.to_string())));
    let masker = match built {
        Ok(masker) => Arc::new(masker),
        Err(err) => {
            obs::report_error("secret_masker", "worker", &run_id.to_string(), &err);
            finish_job_and_update_state(
                &state,
                &outbound_tx,
                &state_notify_tx,
                run_id,
                RunConclusion::Failure,
                err.to_string(),
                elapsed_ms(job_start),
                Vec::new(),
            )
            .await;
            return;
        }
    };

    let checkout_tx = outbound_tx.clone();
    let checkout_masker = Arc::clone(&masker);
    let checkout_seq = Arc::clone(&run_seq);
    let repo_dir = match prepare_and_checkout(
        &job,
        &job_dir,
        &config.cache_root,
        checkout_timeout,
        &mut cancel_rx,
        |stream, text| {
            let _ = checkout_tx.try_send(WorkerToBroker::LogChunk {
                run_id,
                step_index: 0,
                stream,
                seq: checkout_seq.fetch_add(1, Ordering::SeqCst),
                text: checkout_masker.mask(text),
            });
        },
    )
    .await
    {
        Ok(dir) => dir,
        Err(IsolationError::Cancelled(reason)) => {
            let _ = cleanup_job_dir(&job_dir).await;
            finish_job_and_update_state(
                &state,
                &outbound_tx,
                &state_notify_tx,
                run_id,
                RunConclusion::Cancelled,
                format!("cancelled during checkout: {reason}"),
                elapsed_ms(job_start),
                Vec::new(),
            )
            .await;
            return;
        }
        Err(IsolationError::TimedOut(msg)) => {
            obs::report_error("checkout_timeout", "worker", &run_id.to_string(), &msg);
            let _ = cleanup_job_dir(&job_dir).await;
            finish_job_and_update_state(
                &state,
                &outbound_tx,
                &state_notify_tx,
                run_id,
                RunConclusion::TimedOut,
                format!("checkout timed out: {msg}"),
                elapsed_ms(job_start),
                Vec::new(),
            )
            .await;
            return;
        }
        Err(err) => {
            let err = masker.mask(err.to_string());
            obs::report_error("checkout", "worker", &run_id.to_string(), &err);
            let _ = cleanup_job_dir(&job_dir).await;
            finish_job_and_update_state(
                &state,
                &outbound_tx,
                &state_notify_tx,
                run_id,
                RunConclusion::Failure,
                format!("checkout failed: {err}"),
                elapsed_ms(job_start),
                Vec::new(),
            )
            .await;
            return;
        }
    };

    // Pin the canonical workspace root BEFORE running untrusted repository steps so
    // step mutations cannot shift the artifact containment boundary.
    let pinned_repo_root = match pin_repo_root(&repo_dir) {
        Ok(root) => root,
        Err(err) => {
            let err = masker.mask(err.to_string());
            obs::report_error("pin_repo_root", "worker", &run_id.to_string(), &err);
            let _ = cleanup_job_dir(&job_dir).await;
            finish_job_and_update_state(
                &state,
                &outbound_tx,
                &state_notify_tx,
                run_id,
                RunConclusion::Failure,
                format!("workspace root validation failed: {err}"),
                elapsed_ms(job_start),
                Vec::new(),
            )
            .await;
            return;
        }
    };

    let host_env: Vec<(String, String)> = std::env::vars().collect();
    let job_env = build_job_env(&job, &job_dir, &config.cache_root, &host_env);

    let event_state = Arc::clone(&state);
    let step_seq = Arc::clone(&run_seq);
    let remaining_timeout = total_job_timeout.saturating_sub(job_start.elapsed());
    let step_result = run_job_steps_bounded(
        &job,
        &repo_dir,
        &job_env,
        remaining_timeout,
        &masker,
        cancel_rx,
        outbound_tx.clone(),
        move |msg| match msg {
            WorkerToBroker::StepStarted {
                run_id,
                step_index,
                command,
                ..
            } => {
                let mut guard = lock_state(&event_state);
                if let Some(entry) = guard.active_jobs.get_mut(run_id) {
                    entry.summary.step_index = *step_index;
                    entry.summary.current_step = Some(command.clone());
                }
            }
            WorkerToBroker::LogChunk { seq, .. } => {
                *seq = step_seq.fetch_add(1, Ordering::SeqCst);
            }
            _ => {}
        },
    )
    .await;

    let (conclusion, summary) = match step_result {
        Ok(outcome) => (outcome.conclusion, masker.mask(outcome.summary)),
        Err(err) => {
            let err = masker.mask(err.to_string());
            obs::report_error("run_job_steps", "worker", &run_id.to_string(), &err);
            (RunConclusion::Failure, format!("execution error: {err}"))
        }
    };

    let artifacts = if should_collect_artifacts(&job, conclusion) {
        let client_res: Result<&reqwest::Client, reqwest::Error> =
            if let Some(existing) = http_client.get() {
                Ok(existing)
            } else {
                reqwest::Client::builder()
                    .timeout(Duration::from_secs(60))
                    .build()
                    .map(|built| http_client.get_or_init(|| built))
            };
        match client_res {
            Ok(client) => match collect_and_upload_artifacts(
                &job,
                &pinned_repo_root,
                conclusion,
                &config.token,
                client,
                &masker,
            )
            .await
            {
                Ok(list) => list,
                Err(err) => {
                    let err = masker.mask(err.to_string());
                    obs::report_error("artifacts", "worker", &run_id.to_string(), &err);
                    let _ = outbound_tx
                        .send(WorkerToBroker::LogChunk {
                            run_id,
                            step_index: job.steps.len().saturating_sub(1),
                            stream: LogStream::System,
                            seq: run_seq.fetch_add(1, Ordering::SeqCst),
                            text: format!("artifact upload failed: {err}"),
                        })
                        .await;
                    Vec::new()
                }
            },
            Err(err) => {
                obs::report_error("artifacts_http_client", "worker", &run_id.to_string(), &err);
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };

    if let Err(err) = cleanup_job_dir(&job_dir).await {
        obs::report_error("cleanup_job_dir", "worker", &run_id.to_string(), &err);
    }

    finish_job_and_update_state(
        &state,
        &outbound_tx,
        &state_notify_tx,
        run_id,
        conclusion,
        summary,
        elapsed_ms(job_start),
        artifacts,
    )
    .await;
}

#[allow(
    clippy::too_many_arguments,
    reason = "completion helper passes run outcome fields alongside runtime state and channels"
)]
async fn finish_job_and_update_state(
    state: &Arc<Mutex<WorkerRuntimeState>>,
    outbound_tx: &mpsc::Sender<WorkerToBroker>,
    state_notify_tx: &watch::Sender<u64>,
    run_id: Uuid,
    conclusion: RunConclusion,
    summary: String,
    duration_ms: u64,
    artifacts: Vec<ci_router_protocol::wire::ArtifactMeta>,
) {
    {
        let mut guard = lock_state(state);
        guard.active_jobs.remove(&run_id);
    }

    let _ = outbound_tx
        .send(WorkerToBroker::JobFinished {
            run_id,
            conclusion,
            summary,
            duration_ms,
            artifacts,
        })
        .await;
    notify_state_changed(state_notify_tx);
}

fn lock_state(
    state: &Arc<Mutex<WorkerRuntimeState>>,
) -> std::sync::MutexGuard<'_, WorkerRuntimeState> {
    match state.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GuardPolicy;
    use ci_router_protocol::config::{ArtifactConfig, ShellKind};
    use tempfile::TempDir;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn worker_connects_handshakes_pings_and_pauses_over_ws()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.map_err(|e| e.to_string())?;
            let seen_auth = Arc::new(Mutex::new(None::<String>));
            let seen_auth_cb = Arc::clone(&seen_auth);
            let mut ws = tokio_tungstenite::accept_hdr_async(
                stream,
                move |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                      resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                    if let Some(val) = req.headers().get(AUTHORIZATION)
                        && let Ok(s) = val.to_str()
                        && let Ok(mut guard) = seen_auth_cb.lock()
                    {
                        *guard = Some(s.to_owned());
                    }
                    Ok(resp)
                },
            )
            .await
            .map_err(|e| e.to_string())?;

            let auth_header = seen_auth.lock().map_err(|_| "poisoned".to_owned())?.clone();
            if auth_header.as_deref() != Some("Bearer test-token") {
                return Err(format!("unexpected Authorization header: {auth_header:?}"));
            }

            let mut received = Vec::new();
            // 1. Expect Hello
            if let Some(Ok(Message::Text(txt))) = ws.next().await {
                let msg: WorkerToBroker =
                    serde_json::from_str(txt.as_str()).map_err(|e| e.to_string())?;
                received.push(msg);
            }

            // Send Welcome + Ping + SetControl(Pause) + DispatchJob (should be rejected while paused)
            let welcome = serde_json::to_string(&BrokerToWorker::Welcome {
                protocol_version: 1,
                stream_vitals: false,
            })
            .map_err(|e| e.to_string())?;
            ws.send(Message::text(welcome))
                .await
                .map_err(|e| e.to_string())?;

            let ping = serde_json::to_string(&BrokerToWorker::Ping { ts: 42 })
                .map_err(|e| e.to_string())?;
            ws.send(Message::text(ping))
                .await
                .map_err(|e| e.to_string())?;

            let pause = serde_json::to_string(&BrokerToWorker::SetControl {
                mode: WorkerControlMode::Pause,
                reason: Some("test pause".to_owned()),
            })
            .map_err(|e| e.to_string())?;
            ws.send(Message::text(pause))
                .await
                .map_err(|e| e.to_string())?;

            let reject_job =
                serde_json::to_string(&BrokerToWorker::DispatchJob(Box::new(DispatchJobPayload {
                    run_id: Uuid::new_v4(),
                    repo_full_name: "owner/repo".to_owned(),
                    clone_url: String::new(),
                    checkout_ref: "main".to_owned(),
                    commit_sha: String::new(),
                    base_sha: None,
                    check_name: "check".to_owned(),
                    tier: JobTier::Light,
                    shell: ShellKind::Bash,
                    steps: vec!["echo hi".to_owned()],
                    env: std::collections::BTreeMap::new(),
                    event_kind: None,
                    pr_number: None,
                    timeout_minutes: 5,
                    artifacts: ArtifactConfig::default(),
                    clone_token: None,
                    artifact_upload_url: None,
                    is_deploy: false,
                    secret_env: std::collections::BTreeMap::new(),
                })))
                .map_err(|e| e.to_string())?;
            ws.send(Message::text(reject_job))
                .await
                .map_err(|e| e.to_string())?;

            // Expect Pong, StateUpdate(PausedManual), JobRejected
            for _ in 0..3 {
                if let Some(Ok(Message::Text(txt))) = ws.next().await {
                    let msg: WorkerToBroker =
                        serde_json::from_str(txt.as_str()).map_err(|e| e.to_string())?;
                    received.push(msg);
                }
            }

            // Enable vitals streaming and verify a VitalsReport arrives.
            let enable_vitals =
                serde_json::to_string(&BrokerToWorker::SetVitalsStreaming { enabled: true })
                    .map_err(|e| e.to_string())?;
            ws.send(Message::text(enable_vitals))
                .await
                .map_err(|e| e.to_string())?;

            if let Some(Ok(Message::Text(txt))) = ws.next().await {
                let msg: WorkerToBroker =
                    serde_json::from_str(txt.as_str()).map_err(|e| e.to_string())?;
                received.push(msg);
            }

            Ok::<Vec<WorkerToBroker>, String>(received)
        });

        let tmp = TempDir::new()?;
        let config = WorkerConfig {
            id: "test-w1".to_owned(),
            display_name: "Test W1".to_owned(),
            broker_ws_url: format!("ws://{addr}/ws/worker"),
            token: "test-token".to_owned(),
            work_root: tmp.path().join("work"),
            cache_root: tmp.path().join("cache"),
            log_file: None,
            allowed_tiers: vec![JobTier::Light],
            max_slots: 1,
            max_heavy_slots: 0,
            extra_tools: Vec::new(),
            guards: GuardPolicy {
                min_disk_free_gb: 0.0,
                min_ram_free_mb: 0,
                max_cpu_pct: 100.0,
                check_fullscreen: false,
                ..GuardPolicy::default()
            },
            posthog: None,
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let worker_task = tokio::spawn(async move { run_worker(config, shutdown_rx).await });

        let received = server_task.await??;
        let _ = shutdown_tx.send(true);
        let worker_res = tokio::time::timeout(Duration::from_secs(5), worker_task).await?;
        worker_res??;

        assert!(matches!(
            received.first(),
            Some(WorkerToBroker::Hello { .. })
        ));
        assert!(
            received
                .iter()
                .any(|m| matches!(m, WorkerToBroker::Pong { ts: 42 }))
        );
        assert!(received.iter().any(|m| matches!(
            m,
            WorkerToBroker::StateUpdate {
                guard_state: WorkerGuardState::PausedManual { .. },
                ..
            }
        )));
        assert!(
            received
                .iter()
                .any(|m| matches!(m, WorkerToBroker::JobRejected { .. }))
        );
        assert!(
            received
                .iter()
                .any(|m| matches!(m, WorkerToBroker::VitalsReport { .. }))
        );

        Ok(())
    }

    /// Accepts one artifact upload and returns the raw request bytes.
    async fn receive_upload(listener: TcpListener) -> std::io::Result<Vec<u8>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut stream, _) = listener.accept().await?;
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).await?;
            raw.extend_from_slice(&buf[..n]);
            // The zip end-of-central-directory record is the last 22 bytes of the body.
            if n == 0 || raw.windows(4).any(|w| w == b"PK\x05\x06") {
                break;
            }
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await?;
        Ok(raw)
    }

    #[tokio::test]
    async fn deploy_secrets_reach_steps_only_and_never_leave_the_worker()
    -> Result<(), Box<dyn std::error::Error>> {
        const SECRET: &str = "p@ss/w0rd+canary";
        let tmp = TempDir::new()?;
        let origin = tmp.path().join("origin");
        std::fs::create_dir_all(&origin)?;
        let commit_sha = crate::isolation::tests::init_sample_git_repo(&origin)?;
        let config = WorkerConfig {
            work_root: tmp.path().join("work"),
            cache_root: tmp.path().join("cache"),
            ..WorkerConfig::default()
        };
        let out = |name: &str| {
            let path = tmp.path().join(name);
            (path.to_string_lossy().replace('\\', "/"), path)
        };
        let (seen_arg, seen_path) = out("seen-by-step");
        let (hook_arg, hook_path) = out("seen-by-git");

        // A pre-planted git hook records the environment that checkout runs with.
        let run_id = Uuid::new_v4();
        let hooks = config
            .work_root
            .join(run_id.to_string())
            .join("repo/.git/hooks");
        std::fs::create_dir_all(&hooks)?;
        let hook = hooks.join("post-checkout");
        std::fs::write(&hook, format!("#!/bin/sh\nenv > '{hook_arg}'\n"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755))?;
        }

        let upload = TcpListener::bind("127.0.0.1:0").await?;
        let upload_url = format!("http://{}/artifacts.zip", upload.local_addr()?);
        let upload = tokio::spawn(receive_upload(upload));

        let job = DispatchJobPayload {
            run_id,
            repo_full_name: "owner/demo".to_owned(),
            clone_url: origin.to_string_lossy().into_owned(),
            checkout_ref: "main".to_owned(),
            commit_sha,
            base_sha: None,
            check_name: "check / deploy".to_owned(),
            tier: JobTier::Light,
            shell: ShellKind::Bash,
            steps: vec![
                format!("printf %s \"$DEPLOY_TOKEN\" > '{seen_arg}'"),
                "if grep -rqF -- \"$DEPLOY_TOKEN\" ..; then echo secret-on-disk; exit 9; fi"
                    .to_owned(),
                "echo \"raw=$DEPLOY_TOKEN;\"; echo \"err=$DEPLOY_TOKEN;\" >&2".to_owned(),
                "echo \"b64=$(printf %s \"$DEPLOY_TOKEN\" | base64);\"".to_owned(),
                "echo \"url=$(printf %s \"$DEPLOY_TOKEN\" | sed 's,@,%40,; s,/,%2F,; s,+,%2B,');\""
                    .to_owned(),
                "mkdir out && echo \"kept $DEPLOY_TOKEN\" > out/report.txt".to_owned(),
                format!("echo '{SECRET}' && exit 3"),
            ],
            env: std::collections::BTreeMap::new(),
            event_kind: Some(ci_router_protocol::config::TriggerKind::Push),
            pr_number: None,
            timeout_minutes: 2,
            artifacts: ArtifactConfig {
                paths: vec!["out".to_owned()],
                ..ArtifactConfig::default()
            },
            clone_token: None,
            artifact_upload_url: Some(upload_url),
            is_deploy: true,
            secret_env: [("DEPLOY_TOKEN".to_owned(), SECRET.to_owned())].into(),
        };

        let state = Arc::new(Mutex::new(WorkerRuntimeState::new(
            WorkerGuardState::Ready,
            WorkerVitals::default(),
            Vec::new(),
        )));
        let (_cancel_tx, cancel_rx) = watch::channel(None);
        let (tx, mut rx) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
        let (state_tx, _state_rx) = watch::channel(0u64);
        execute_dispatched_job(job, config, state, Arc::default(), cancel_rx, tx, state_tx).await;
        let sent: Vec<WorkerToBroker> = std::iter::from_fn(|| rx.try_recv().ok()).collect();

        assert_eq!(std::fs::read_to_string(&seen_path)?, SECRET);
        let git_env = std::fs::read_to_string(&hook_path)?;
        assert!(
            git_env.contains("GIT_CONFIG_NOSYSTEM"),
            "hook must have run"
        );
        assert!(!git_env.contains("DEPLOY_TOKEN") && !git_env.contains("canary"));

        let exit_codes: Vec<i32> = sent
            .iter()
            .filter_map(|msg| match msg {
                WorkerToBroker::StepFinished { exit_code, .. } => Some(*exit_code),
                _ => None,
            })
            .collect();
        assert_eq!(exit_codes, [0, 0, 0, 0, 0, 0, 3]);
        let wire = serde_json::to_string(&sent)?;
        for masked in ["raw=***;", "err=***;", "b64=***;", "url=***;", "echo '***'"] {
            assert!(wire.contains(masked), "{masked} missing from {wire}");
        }
        for leaked in [SECRET, "canary", "w0rd", "cEBzcy93", "p%40ss"] {
            assert!(!wire.contains(leaked), "{leaked} leaked in {wire}");
        }

        let uploaded = String::from_utf8_lossy(&upload.await??).into_owned();
        assert!(uploaded.contains(&format!("kept {}", "*".repeat(SECRET.len()))));
        assert!(!uploaded.contains("canary"));
        Ok(())
    }

    #[tokio::test]
    async fn building_the_secret_masker_does_not_stall_the_runtime()
    -> Result<(), Box<dyn std::error::Error>> {
        // Distinct bytes per secret, so the automaton cannot share states between them.
        let secret_env: std::collections::BTreeMap<String, String> = (0..4u32)
            .map(|n| {
                let value = (0..16_384u32)
                    .map(|i| char::from(b'a' + ((i * i + i * 7 * (n + 1) + n) % 26) as u8))
                    .collect();
                (format!("SECRET_{n}"), value)
            })
            .collect();
        let started = Instant::now();
        SecretMasker::new(secret_env.values().map(String::as_str))?;
        let build_time = started.elapsed();

        let tmp = TempDir::new()?;
        let config = WorkerConfig {
            work_root: tmp.path().join("work"),
            cache_root: tmp.path().join("cache"),
            ..WorkerConfig::default()
        };
        let job = DispatchJobPayload {
            run_id: Uuid::new_v4(),
            repo_full_name: "owner/demo".to_owned(),
            clone_url: String::new(),
            checkout_ref: "main".to_owned(),
            commit_sha: String::new(),
            base_sha: None,
            check_name: "check / deploy".to_owned(),
            tier: JobTier::Light,
            shell: ShellKind::Bash,
            steps: vec!["true".to_owned()],
            env: std::collections::BTreeMap::new(),
            event_kind: Some(ci_router_protocol::config::TriggerKind::Push),
            pr_number: None,
            timeout_minutes: 2,
            artifacts: ArtifactConfig::default(),
            clone_token: None,
            artifact_upload_url: None,
            is_deploy: true,
            secret_env,
        };
        let state = Arc::new(Mutex::new(WorkerRuntimeState::new(
            WorkerGuardState::Ready,
            WorkerVitals::default(),
            Vec::new(),
        )));
        // Already cancelled, so building the masker is the only slow part of the job.
        let (_cancel_tx, cancel_rx) = watch::channel(Some("stop".to_owned()));
        let (tx, mut rx) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
        let (state_tx, _state_rx) = watch::channel(0u64);

        // This test runtime has one thread, like the worker, so a blocked thread stops the ticks.
        let run =
            execute_dispatched_job(job, config, state, Arc::default(), cancel_rx, tx, state_tx);
        tokio::pin!(run);
        let mut longest_stall = Duration::ZERO;
        loop {
            let tick = Instant::now();
            let finished = tokio::select! {
                () = &mut run => true,
                () = tokio::time::sleep(Duration::from_millis(1)) => false,
            };
            longest_stall = longest_stall.max(tick.elapsed());
            if finished {
                break;
            }
        }
        assert!(
            longest_stall < build_time / 2,
            "stalled for {longest_stall:?} while a build takes {build_time:?}"
        );
        assert!(matches!(
            rx.try_recv(),
            Ok(WorkerToBroker::JobFinished {
                conclusion: RunConclusion::Cancelled,
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn session_stability_tracker_backs_off_and_alerts_on_short_sessions() {
        let mut tracker = SessionStabilityTracker::new();
        assert_eq!(
            tracker.record_exit(false),
            (Duration::from_secs(1), false, 1)
        );
        assert_eq!(
            tracker.record_exit(false),
            (Duration::from_secs(2), false, 2)
        );
        assert_eq!(
            tracker.record_exit(false),
            (Duration::from_secs(4), true, 3)
        );
        assert_eq!(
            tracker.record_exit(false),
            (Duration::from_secs(8), true, 4)
        );
        assert_eq!(
            tracker.record_exit(false),
            (Duration::from_secs(16), true, 5)
        );
        assert_eq!(
            tracker.record_exit(false),
            (Duration::from_secs(30), true, 6)
        );
        assert_eq!(
            tracker.record_exit(false),
            (Duration::from_secs(30), true, 7)
        );

        // A healthy session resets failure streak and returns backoff to 1s.
        assert_eq!(
            tracker.record_exit(true),
            (Duration::from_secs(1), false, 0)
        );
        assert_eq!(
            tracker.record_exit(false),
            (Duration::from_secs(2), false, 1)
        );
    }

    #[test]
    fn benign_tungstenite_error_matches_io_kinds_and_rejects_already_closed() {
        use tokio_tungstenite::tungstenite::Error as WsError;
        use tokio_tungstenite::tungstenite::error::ProtocolError;

        assert!(is_benign_tungstenite_error(&WsError::ConnectionClosed));
        assert!(is_benign_tungstenite_error(&WsError::Protocol(
            ProtocolError::ResetWithoutClosingHandshake
        )));
        for kind in [
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::ConnectionAborted,
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::UnexpectedEof,
            std::io::ErrorKind::TimedOut,
        ] {
            let io_err = std::io::Error::new(kind, "localized peer reset");
            assert!(is_benign_tungstenite_error(&WsError::Io(io_err)));
        }
        let rustls_eof = std::io::Error::other(
            "peer closed connection without sending TLS close_notify: https://docs.rs/rustls/latest/rustls/manual/_03_howto/index.html#unexpected-eof",
        );
        assert!(is_benign_tungstenite_error(&WsError::Io(rustls_eof)));

        assert!(!is_benign_tungstenite_error(&WsError::AlreadyClosed));
        assert!(!is_benign_tungstenite_error(&WsError::Utf8(
            "bad utf8".to_owned()
        )));
    }

    #[tokio::test]
    async fn clone_token_is_masked_in_checkout_errors_step_logs_and_artifacts()
    -> Result<(), Box<dyn std::error::Error>> {
        const CLONE_TOK: &str = "ghs_ephemeral_clone_canary_987654321";
        let tmp = TempDir::new()?;
        let config = WorkerConfig {
            work_root: tmp.path().join("work"),
            cache_root: tmp.path().join("cache"),
            ..WorkerConfig::default()
        };

        // 1. Checkout failure message containing the clone token must be masked before sending.
        let bad_job = DispatchJobPayload {
            run_id: Uuid::new_v4(),
            repo_full_name: "owner/demo".to_owned(),
            clone_url: format!("https://github.com/owner/{CLONE_TOK}.git"),
            checkout_ref: "-invalid-ref".to_owned(),
            commit_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            base_sha: None,
            check_name: "check".to_owned(),
            tier: JobTier::Light,
            shell: ShellKind::Bash,
            steps: vec!["true".to_owned()],
            env: std::collections::BTreeMap::new(),
            event_kind: Some(ci_router_protocol::config::TriggerKind::Push),
            pr_number: None,
            timeout_minutes: 2,
            artifacts: ArtifactConfig::default(),
            clone_token: Some(CLONE_TOK.to_owned()),
            artifact_upload_url: None,
            is_deploy: false,
            secret_env: std::collections::BTreeMap::new(),
        };

        let state = Arc::new(Mutex::new(WorkerRuntimeState::new(
            WorkerGuardState::Ready,
            WorkerVitals::default(),
            Vec::new(),
        )));
        let (_cancel_tx, cancel_rx) = watch::channel(None);
        let (tx, mut rx) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
        let (state_tx, _state_rx) = watch::channel(0u64);
        execute_dispatched_job(
            bad_job,
            config,
            state,
            Arc::default(),
            cancel_rx,
            tx,
            state_tx,
        )
        .await;
        let sent: Vec<WorkerToBroker> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        let wire = serde_json::to_string(&sent)?;
        assert!(!wire.contains(CLONE_TOK), "clone_token leaked in {wire}");
        assert!(matches!(
            sent.first(),
            Some(WorkerToBroker::JobFinished {
                conclusion: RunConclusion::Failure,
                ..
            })
        ));
        Ok(())
    }

    #[tokio::test]
    async fn stale_state_update_never_overwrites_newer_draining_transition()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.map_err(|e| e.to_string())?;
            let mut ws = tokio_tungstenite::accept_async(stream)
                .await
                .map_err(|e| e.to_string())?;

            // Receive Hello.
            let _ = ws.next().await;

            // Send Welcome and Drain while outbound logs + a stale Ready StateUpdate are queued.
            let welcome = serde_json::to_string(&BrokerToWorker::Welcome {
                protocol_version: 1,
                stream_vitals: false,
            })
            .map_err(|e| e.to_string())?;
            ws.send(Message::text(welcome))
                .await
                .map_err(|e| e.to_string())?;

            let drain = serde_json::to_string(&BrokerToWorker::SetControl {
                mode: WorkerControlMode::Drain,
                reason: Some("deploy rollout".to_owned()),
            })
            .map_err(|e| e.to_string())?;
            ws.send(Message::text(drain))
                .await
                .map_err(|e| e.to_string())?;

            // Collect frames until we have seen all 200 queued LogChunks and a Draining update.
            let mut received = Vec::new();
            let mut log_count = 0usize;
            let mut saw_draining = false;
            while !(log_count >= 200 && saw_draining) {
                let frame = tokio::time::timeout(Duration::from_secs(5), ws.next())
                    .await
                    .map_err(|_| "timed out waiting for worker frames".to_owned())?;
                let Some(Ok(Message::Text(txt))) = frame else {
                    break;
                };
                let msg: WorkerToBroker =
                    serde_json::from_str(txt.as_str()).map_err(|e| e.to_string())?;
                if matches!(msg, WorkerToBroker::LogChunk { .. }) {
                    log_count += 1;
                }
                if matches!(
                    msg,
                    WorkerToBroker::StateUpdate {
                        guard_state: WorkerGuardState::Draining { .. },
                        ..
                    }
                ) {
                    saw_draining = true;
                }
                received.push(msg);
            }
            Ok::<Vec<WorkerToBroker>, String>(received)
        });

        let tmp = TempDir::new()?;
        let config = WorkerConfig {
            id: "order-test".to_owned(),
            display_name: "Order Test".to_owned(),
            broker_ws_url: format!("ws://{addr}/ws/worker"),
            token: "test-token".to_owned(),
            work_root: tmp.path().join("work"),
            cache_root: tmp.path().join("cache"),
            guards: GuardPolicy {
                min_disk_free_gb: 0.0,
                min_ram_free_mb: 0,
                max_cpu_pct: 100.0,
                check_fullscreen: false,
                ..GuardPolicy::default()
            },
            ..WorkerConfig::default()
        };
        let capabilities = detect_local_capabilities(&config);
        let state = Arc::new(Mutex::new(WorkerRuntimeState::new(
            WorkerGuardState::Ready,
            WorkerVitals::default(),
            Vec::new(),
        )));
        let http_client = Arc::new(OnceLock::new());
        let (outbound_tx, mut outbound_rx) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
        let (state_notify_tx, mut state_notify_rx) = watch::channel(0u64);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        // Pre-fill outbound channel with 200 log chunks plus a stale Ready StateUpdate behind them
        // to reproduce the exact interleaving where SetControl(Drain) arrives while outbound frames
        // are backlogged.
        let run_id = Uuid::new_v4();
        for seq in 0..200u64 {
            outbound_tx
                .try_send(WorkerToBroker::LogChunk {
                    run_id,
                    step_index: 0,
                    stream: LogStream::Stdout,
                    seq,
                    text: format!("log-{seq}"),
                })
                .map_err(|e| e.to_string())?;
        }
        outbound_tx
            .try_send(WorkerToBroker::StateUpdate {
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            })
            .map_err(|e| e.to_string())?;

        let worker_task = tokio::spawn(async move {
            connect_and_serve(
                &config,
                &capabilities,
                &state,
                &http_client,
                &outbound_tx,
                &mut outbound_rx,
                &state_notify_tx,
                &mut state_notify_rx,
                &mut shutdown_rx,
            )
            .await
        });

        let received = server_task.await??;
        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), worker_task).await?;

        let states: Vec<&WorkerGuardState> = received
            .iter()
            .filter_map(|m| match m {
                WorkerToBroker::StateUpdate { guard_state, .. } => Some(guard_state),
                _ => None,
            })
            .collect();
        let first_draining = states
            .iter()
            .position(|s| matches!(s, WorkerGuardState::Draining { .. }))
            .ok_or("expected Draining StateUpdate")?;
        for later in &states[first_draining..] {
            assert!(
                matches!(later, WorkerGuardState::Draining { .. }),
                "stale StateUpdate overwrote Draining: {states:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn background_guard_transition_always_notifies_broker()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (welcomed_tx, welcomed_rx) = tokio::sync::oneshot::channel::<()>();

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.map_err(|e| e.to_string())?;
            let mut ws = tokio_tungstenite::accept_async(stream)
                .await
                .map_err(|e| e.to_string())?;

            // Receive Hello.
            let _ = ws.next().await;

            // Send Welcome with vitals streaming disabled so the loop sits idle in `select!`.
            let welcome = serde_json::to_string(&BrokerToWorker::Welcome {
                protocol_version: 1,
                stream_vitals: false,
            })
            .map_err(|e| e.to_string())?;
            ws.send(Message::text(welcome))
                .await
                .map_err(|e| e.to_string())?;
            let _ = welcomed_tx.send(());

            // Wait for the background Guarded -> Ready transition StateUpdate.
            loop {
                let frame = tokio::time::timeout(Duration::from_secs(5), ws.next())
                    .await
                    .map_err(|_| "timed out waiting for Ready StateUpdate".to_owned())?;
                let Some(Ok(Message::Text(txt))) = frame else {
                    return Err("worker closed before sending Ready StateUpdate".to_owned());
                };
                let msg: WorkerToBroker =
                    serde_json::from_str(txt.as_str()).map_err(|e| e.to_string())?;
                if matches!(
                    msg,
                    WorkerToBroker::StateUpdate {
                        guard_state: WorkerGuardState::Ready,
                        ..
                    }
                ) {
                    return Ok::<(), String>(());
                }
            }
        });

        let tmp = TempDir::new()?;
        let config = WorkerConfig {
            id: "guard-notify-test".to_owned(),
            display_name: "Guard Notify Test".to_owned(),
            broker_ws_url: format!("ws://{addr}/ws/worker"),
            token: "test-token".to_owned(),
            work_root: tmp.path().join("work"),
            cache_root: tmp.path().join("cache"),
            guards: GuardPolicy {
                min_disk_free_gb: 0.0,
                min_ram_free_mb: 0,
                max_cpu_pct: 100.0,
                check_fullscreen: false,
                ..GuardPolicy::default()
            },
            ..WorkerConfig::default()
        };
        let capabilities = detect_local_capabilities(&config);
        let state = Arc::new(Mutex::new(WorkerRuntimeState::new(
            WorkerGuardState::Guarded {
                code: "low_ram".to_owned(),
                reason: "low_ram".to_owned(),
            },
            WorkerVitals::default(),
            Vec::new(),
        )));
        let http_client = Arc::new(OnceLock::new());
        let (outbound_tx, mut outbound_rx) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
        let (state_notify_tx, mut state_notify_rx) = watch::channel(0u64);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let bg_state = Arc::clone(&state);
        let bg_notify = state_notify_tx.clone();
        let worker_task = tokio::spawn(async move {
            connect_and_serve(
                &config,
                &capabilities,
                &state,
                &http_client,
                &outbound_tx,
                &mut outbound_rx,
                &state_notify_tx,
                &mut state_notify_rx,
                &mut shutdown_rx,
            )
            .await
        });

        // Wait for Welcome and give `connect_and_serve` time to park inside `tokio::select!`.
        let _ = welcomed_rx.await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Simulate the background vitals probe transitioning Guarded -> Ready.
        {
            let mut guard = lock_state(&bg_state);
            guard.last_guard_state = WorkerGuardState::Ready;
        }
        notify_state_changed(&bg_notify);

        server_task.await??;
        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), worker_task).await?;
        Ok(())
    }
}
