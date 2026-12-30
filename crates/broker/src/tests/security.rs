use super::*;
use crate::cf_access::CloudflareAccessVerifier;
use crate::config::CloudflareAccessConfig;
use crate::github::{HttpGitHubClient, extract_failure_excerpt};
use crate::store::{LOG_TRUNCATION_NOTICE, MIN_LOG_LINE_COST};
use axum::body::Bytes;
use ci_router_protocol::routing::{ActiveRunSummary, PriorityOrder};
use ci_router_protocol::wire::GitHubActionsQuota;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const REPO: &str = "owner/app";
const MIB: usize = 1024 * 1024;

fn enqueue_request(plan: ci_router_protocol::config::ResolvedPlan) -> EnqueueRequest {
    EnqueueRequest {
        repo_full_name: REPO.to_owned(),
        installation_id: Some(7),
        event_kind: TriggerKind::PullRequest,
        ref_name: "feat/x".to_owned(),
        pr_number: Some(1),
        is_draft: false,
        trusted_for_tested_tree: false,
        default_branch: Some("main".to_owned()),
        commit_sha: "sha-1".to_owned(),
        tree_sha: None,
        base_sha: None,
        clone_url: format!("https://github.com/{REPO}.git"),
        plan,
        target_override: None,
    }
}

async fn connect(
    state: &BrokerState,
    worker_id: &str,
    active_runs: Vec<ActiveRunSummary>,
) -> (mpsc::UnboundedReceiver<BrokerToWorker>, Uuid) {
    let (tx, rx) = mpsc::unbounded_channel();
    let conn = state.handle_worker_connect(worker_id.to_owned(), tx).await;
    let hello = WorkerToBroker::Hello {
        capabilities: sample_capabilities(worker_id, 2),
        guard_state: WorkerGuardState::Ready,
        active_runs,
    };
    state.handle_worker_message(worker_id, conn, hello).await;
    (rx, conn)
}

async fn serve_app(app: axum::Router) -> TestResult<(String, tokio::task::JoinHandle<()>)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}", listener.local_addr()?);
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((base, server))
}

async fn error_text(resp: axum::response::Response) -> TestResult<String> {
    let body: Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    Ok(body["error"].as_str().unwrap_or_default().to_owned())
}

fn upload(token: &str, run_id: Uuid, name: &str, body: Body) -> TestResult<Request<Body>> {
    Ok(Request::builder()
        .method(Method::POST)
        .uri(format!("/worker/runs/{run_id}/artifacts/{name}"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(body)?)
}

#[tokio::test]
async fn artifact_upload_is_authorized_before_its_body_is_read() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;
    let app = build_router(Arc::clone(&state));
    let (_rx, conn) = connect(&state, "vps-1", Vec::new()).await;
    let run = state
        .enqueue_run(enqueue_request(sample_plan(false)?))
        .await?;
    assert_eq!(run.assigned_worker.as_deref(), Some("vps-1"));

    let polled = Arc::new(AtomicBool::new(false));
    let tracked_body = || {
        let polled = Arc::clone(&polled);
        Body::from_stream(futures_util::stream::once(async move {
            polled.store(true, Ordering::SeqCst);
            Ok::<_, Infallible>(Bytes::from_static(b"payload"))
        }))
    };
    for artifact in 0..16 {
        let meta = ArtifactMeta {
            name: format!("a{artifact}.zip"),
            size_bytes: 1,
            sha256: String::new(),
        };
        state
            .store
            .insert_artifact(run.id, &meta, "unused", Utc::now())?;
    }
    for (token, run_id, name, expected) in [
        ("wrong", run.id, "a.zip", StatusCode::UNAUTHORIZED),
        ("tok-mac-1", run.id, "a.zip", StatusCode::FORBIDDEN),
        ("tok-vps-1", Uuid::new_v4(), "a.zip", StatusCode::NOT_FOUND),
        ("tok-vps-1", run.id, "a%2Fb.zip", StatusCode::BAD_REQUEST),
        (
            "tok-vps-1",
            run.id,
            "a16.zip",
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        let request = upload(token, run_id, name, tracked_body())?;
        let resp = app.clone().oneshot(request).await?;
        assert_eq!(resp.status(), expected, "{name} as {token}");
    }
    let mut declared = upload("tok-vps-1", run.id, "a0.zip", tracked_body())?;
    declared
        .headers_mut()
        .insert(header::CONTENT_LENGTH, "134217728".parse()?);
    let resp = app.clone().oneshot(declared).await?;
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(!polled.load(Ordering::SeqCst), "a rejected body was read");

    // Replacing one of the 16 names is still allowed.
    let request = upload("tok-vps-1", run.id, "a0.zip", tracked_body())?;
    let resp = app.clone().oneshot(request).await?;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let meta: ArtifactMeta = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    assert_eq!((meta.size_bytes, meta.sha256), (7, sha256_hex("payload")));

    let finished = WorkerToBroker::JobFinished {
        run_id: run.id,
        conclusion: RunConclusion::Success,
        summary: "ok".to_owned(),
        duration_ms: 1,
        artifacts: Vec::new(),
    };
    state.handle_worker_message("vps-1", conn, finished).await;
    polled.store(false, Ordering::SeqCst);
    let request = upload("tok-vps-1", run.id, "a0.zip", tracked_body())?;
    let resp = app.oneshot(request).await?;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(!polled.load(Ordering::SeqCst));
    Ok(())
}

#[tokio::test]
async fn artifact_bytes_are_capped_per_run_even_without_content_length() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;
    let app = build_router(Arc::clone(&state));
    let (_rx, _) = connect(&state, "vps-1", Vec::new()).await;
    let run = state
        .enqueue_run(enqueue_request(sample_plan(false)?))
        .await?;
    let big = ArtifactMeta {
        name: "big.zip".to_owned(),
        size_bytes: 128 * MIB as u64 - 10,
        sha256: String::new(),
    };
    state
        .store
        .insert_artifact(run.id, &big, "unused", Utc::now())?;

    let chunked = |chunks: &'static [&'static [u8]]| {
        Body::from_stream(futures_util::stream::iter(
            chunks
                .iter()
                .map(|chunk| Ok::<_, Infallible>(Bytes::from_static(chunk))),
        ))
    };
    let request = upload(
        "tok-vps-1",
        run.id,
        "b.zip",
        chunked(&[b"123456", b"78901"]),
    )?;
    let resp = app.clone().oneshot(request).await?;
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let uploads = tmp.path().join("artifacts").join(".uploads");
    assert_eq!(std::fs::read_dir(&uploads)?.count(), 0);
    assert!(state.store.get_artifact(run.id, "b.zip")?.is_none());

    // While one upload is streaming, a second one for the run is refused.
    let (chunk_tx, chunk_rx) = mpsc::unbounded_channel::<Result<Bytes, Infallible>>();
    let slow_body = Body::from_stream(tokio_stream::wrappers::UnboundedReceiverStream::new(
        chunk_rx,
    ));
    let first = tokio::spawn(
        app.clone()
            .oneshot(upload("tok-vps-1", run.id, "b.zip", slow_body)?),
    );
    while std::fs::read_dir(&uploads)?.count() == 0 {
        tokio::task::yield_now().await;
    }
    let request = upload("tok-vps-1", run.id, "c.zip", Body::from("x"))?;
    let resp = app.clone().oneshot(request).await?;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    chunk_tx.send(Ok(Bytes::from_static(b"1234567890")))?;
    drop(chunk_tx);
    assert_eq!(first.await??.status(), StatusCode::CREATED);

    let request = upload("tok-vps-1", run.id, "c.zip", Body::from("x"))?;
    let resp = app.oneshot(request).await?;
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    Ok(())
}

#[tokio::test]
async fn github_requests_stay_on_their_path_and_dispatch_uses_a_scoped_token() -> TestResult {
    let seen: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
    let sink = Arc::clone(&seen);
    let api = axum::Router::new().fallback(move |uri: axum::http::Uri, body: String| async move {
        let body = serde_json::from_str(&body).unwrap_or(Value::Null);
        sink.lock().await.push((uri.to_string(), body));
        axum::Json(json!({
            "token": "ghs_test",
            "sha": "head-sha",
            "commit": { "tree": { "sha": "tree-sha" } },
            "private": true
        }))
    });
    let (api_base_url, server) = serve_app(api).await?;
    let client = HttpGitHubClient::new(&GitHubAppConfig {
        app_id: 1,
        private_key_pem: test_rsa_pem(),
        private_key_pem_path: None,
        webhook_secret: "unused".to_owned(),
        api_base_url,
        allowed_installation_ids: Vec::new(),
    })?;

    client
        .fetch_branch_head(7, REPO, "heads/feat/a?b#c")
        .await?;
    client.fetch_ci_config(7, REPO, "release/1.x&x=1").await?;
    client
        .trigger_workflow_dispatch(7, REPO, "ci.yml", "feat/x")
        .await?;
    client.mint_clone_token(7, REPO).await?;
    assert!(client.fetch_repo_private(7, REPO).await?);
    let requests = std::mem::take(&mut *seen.lock().await);
    let paths: Vec<&str> = requests
        .iter()
        .map(|(uri, _)| uri.as_str())
        .filter(|uri| !uri.ends_with("/access_tokens"))
        .collect();
    assert_eq!(
        paths,
        [
            "/repos/owner/app/commits/heads%2Ffeat%2Fa%3Fb%23c",
            "/repos/owner/app/contents/.ci.json?ref=release%2F1.x%26x%3D1",
            "/repos/owner/app/actions/workflows/ci.yml/dispatches",
            "/repos/owner/app",
        ]
    );
    let scopes: Vec<&Value> = requests
        .iter()
        .filter(|(uri, _)| uri.ends_with("/access_tokens"))
        .map(|(_, body)| body)
        .collect();
    assert_eq!(
        scopes,
        [
            &json!({}),
            &json!({}),
            &json!({ "repositories": ["app"], "permissions": { "actions": "write" } }),
            &json!({ "repositories": ["app"], "permissions": { "contents": "read" } }),
            &json!({}),
        ]
    );

    for bad_ref in ["", "..", "a/../../b", "a//b", "./a", "a b", "a\nb", "a\\b"] {
        assert!(client.fetch_branch_head(7, REPO, bad_ref).await.is_err());
        assert!(client.fetch_ci_config(7, REPO, bad_ref).await.is_err());
    }
    for bad_workflow in ["../../../x.yml", "a/b.yml", "ci.yml?x=1", "ci"] {
        let result = client
            .trigger_workflow_dispatch(7, REPO, bad_workflow, "main")
            .await;
        assert!(result.is_err(), "accepted {bad_workflow}");
    }
    assert!(seen.lock().await.is_empty(), "invalid input was sent");
    server.abort();
    Ok(())
}

#[tokio::test]
async fn api_errors_with_multibyte_text_are_truncated_safely() -> TestResult {
    let api = axum::Router::new()
        .fallback(|| async { (StatusCode::BAD_GATEWAY, format!("{}€", "x".repeat(239))) });
    let (api_base_url, server) = serve_app(api).await?;
    let client = HttpGitHubClient::new(&GitHubAppConfig {
        app_id: 1,
        private_key_pem: test_rsa_pem(),
        private_key_pem_path: None,
        webhook_secret: "unused".to_owned(),
        api_base_url,
        allowed_installation_ids: Vec::new(),
    })?;
    let Err(GitHubError::ApiStatus { message, .. }) = client.mint_clone_token(7, REPO).await else {
        return Err("expected an API status error".into());
    };
    assert_eq!(message, format!("{}...", "x".repeat(239)));
    server.abort();
    Ok(())
}

#[tokio::test]
async fn multibyte_shas_and_huge_log_lines_do_not_panic_or_stall() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;
    let mut request = enqueue_request(sample_plan(true)?);
    request.commit_sha = "€€€€€€".to_owned();
    request.event_kind = TriggerKind::Push;
    request.ref_name = "main".to_owned();
    request.tree_sha = Some("ééééééé€".to_owned());
    let first = state.enqueue_run(request.clone()).await?;
    state.store.record_tested_tree(
        REPO,
        "ééééééé€",
        &request.plan.plan_hash,
        first.id,
        Utc::now(),
    )?;
    let skipped = state.enqueue_run(request).await?;
    assert_eq!(skipped.conclusion, Some(RunConclusion::Success));
    assert!(
        !build_check_run_update(&first, &[], "https://ci", None)
            .summary
            .is_empty()
    );

    let zero_summaries = format!("{}0 failed", "FAIL x ".repeat(100_000));
    let marker_past_cap = format!("{}Error: hidden", "y".repeat(5_000));
    let real = "error[E0308]: mismatched types".to_owned();
    let lines = vec![zero_summaries; 20];
    let started = std::time::Instant::now();
    let excerpt = extract_failure_excerpt(&lines).ok_or("expected an excerpt")?;
    assert!(excerpt.len() < 9_000);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    let excerpt = extract_failure_excerpt(&[marker_past_cap, "ok".to_owned(), real.clone()])
        .ok_or("expected an excerpt")?;
    assert!(excerpt.contains(&real) && !excerpt.contains("hidden"));
    Ok(())
}

fn signed_push(delivery: Option<&str>, payload: &Value) -> TestResult<Request<Body>> {
    let body = payload.to_string();
    let mut request = Request::builder()
        .method(Method::POST)
        .uri("/webhooks/github")
        .header("x-github-event", "push")
        .header(
            "x-hub-signature-256",
            sign_webhook("whsec", body.as_bytes())?,
        );
    if let Some(delivery) = delivery {
        request = request.header("x-github-delivery", delivery);
    }
    Ok(request.body(Body::from(body))?)
}

fn push_payload(branch: &str, sha: &str) -> Value {
    json!({
        "ref": format!("refs/heads/{branch}"),
        "after": sha,
        "installation": { "id": 7 },
        "repository": {
            "full_name": REPO,
            "private": true,
            "default_branch": "main",
            "pushed_at": 1_700_000_000
        }
    })
}

#[tokio::test]
async fn webhook_deliveries_are_processed_once_but_failed_ones_can_be_retried() -> TestResult {
    let tmp = TempDir::new()?;
    let gh = Arc::new(MockGitHubClient::new());
    let github = Arc::clone(&gh) as Arc<dyn GitHubClient>;
    let state = test_state_with_github(&tmp, Some("whsec"), github)?;
    let app = build_router(Arc::clone(&state));
    let payload = push_payload("main", "sha-1");

    gh.set_config(REPO, "sha-1", "not json").await;
    let resp = app
        .clone()
        .oneshot(signed_push(Some("delivery-1"), &payload)?)
        .await?;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let mut forged = signed_push(Some("delivery-1"), &payload)?;
    forged
        .headers_mut()
        .insert("x-hub-signature-256", "sha256=00".parse()?);
    let resp = app.clone().oneshot(forged).await?;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    gh.set_config(REPO, "sha-1", r#"{"steps":["true"]}"#).await;
    for (delivery, expected_status, expected_reason) in [
        (Some("delivery-1"), StatusCode::ACCEPTED, Value::Null),
        (
            Some("delivery-1"),
            StatusCode::OK,
            json!("duplicate webhook delivery"),
        ),
        (Some("delivery-2"), StatusCode::ACCEPTED, Value::Null),
        (None, StatusCode::ACCEPTED, Value::Null),
    ] {
        let resp = app
            .clone()
            .oneshot(signed_push(delivery, &payload)?)
            .await?;
        assert_eq!(resp.status(), expected_status);
        let body: Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
        assert_eq!(body["reason"], expected_reason);
    }

    let now = Utc::now();
    assert!(
        state
            .store
            .try_record_webhook_delivery("old", now - Duration::days(8))?
    );
    state
        .store
        .prune_retention(tmp.path(), 14, 7, u64::MAX, now)?;
    assert!(state.store.try_record_webhook_delivery("old", now)?);
    assert!(!state.store.try_record_webhook_delivery("delivery-1", now)?);
    Ok(())
}

#[tokio::test]
async fn only_the_default_branch_changes_the_schedule() -> TestResult {
    let tmp = TempDir::new()?;
    let gh = Arc::new(MockGitHubClient::new());
    let github = Arc::clone(&gh) as Arc<dyn GitHubClient>;
    let state = test_state_with_github(&tmp, Some("whsec"), github)?;
    let app = build_router(Arc::clone(&state));
    let config = |cron: &str, branch: &str| {
        json!({
            "steps": ["true"],
            "events": {
                "push": { "branches": ["main", "feat/x"] },
                "schedule": { "cron": cron, "branch": branch }
            }
        })
        .to_string()
    };
    gh.set_config(REPO, "sha-main", &config("0 3 * * *", "main"))
        .await;
    gh.set_config(REPO, "sha-hijack", &config("* * * * *", "feat/x"))
        .await;
    gh.set_config(REPO, "sha-remove", r#"{"steps":["true"]}"#)
        .await;
    for (branch, sha) in [
        ("main", "sha-main"),
        ("feat/x", "sha-hijack"),
        ("feat/x", "sha-remove"),
        ("feat/x", "sha-without-config"),
    ] {
        let resp = app
            .clone()
            .oneshot(signed_push(None, &push_payload(branch, sha))?)
            .await?;
        assert_eq!(resp.status(), StatusCode::ACCEPTED, "{sha}");
        let schedules = state.store.list_repo_schedules()?;
        assert_eq!(schedules.len(), 1, "{sha}");
        assert_eq!(
            (
                schedules[0].branch.as_str(),
                schedules[0].cron_expr.as_str()
            ),
            ("main", "0 3 * * *"),
            "{sha}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn push_and_schedule_follow_default_branch_and_log_skipped_pushes() -> TestResult {
    use std::io::Write;
    use std::sync::Mutex;
    use tracing::instrument::WithSubscriber;

    #[derive(Clone)]
    struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

    struct CaptureGuard(Arc<Mutex<Vec<u8>>>);

    impl Write for CaptureGuard {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if let Ok(mut out) = self.0.lock() {
                out.extend_from_slice(buf);
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CaptureWriter {
        type Writer = CaptureGuard;

        fn make_writer(&'a self) -> Self::Writer {
            CaptureGuard(Arc::clone(&self.0))
        }
    }

    let tmp = TempDir::new()?;
    let gh = Arc::new(MockGitHubClient::new());
    let github = Arc::clone(&gh) as Arc<dyn GitHubClient>;
    let state = test_state_with_github(&tmp, Some("whsec"), github)?;
    let app = build_router(Arc::clone(&state));

    let minimal_with_schedule = json!({
        "steps": ["true"],
        "events": { "schedule": { "cron": "0 3 * * *" } }
    })
    .to_string();
    let explicit_main_only = json!({
        "steps": ["true"],
        "events": { "push": { "branches": ["main"] } }
    })
    .to_string();
    gh.set_config(REPO, "sha-master", &minimal_with_schedule)
        .await;
    gh.set_config(REPO, "sha-main", &minimal_with_schedule)
        .await;
    gh.set_config(REPO, "sha-explicit", &explicit_main_only)
        .await;
    gh.set_config(REPO, "sha-invalid", r#"{"steps": []}"#).await;

    let push_on_master_repo = |branch: &str, sha: &str| {
        json!({
            "ref": format!("refs/heads/{branch}"),
            "after": sha,
            "installation": { "id": 7 },
            "repository": {
                "full_name": REPO,
                "private": true,
                "default_branch": "master",
                "pushed_at": 1_700_000_000
            }
        })
    };

    let logs = Arc::new(Mutex::new(Vec::<u8>::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(CaptureWriter(Arc::clone(&logs)))
        .finish();

    async {
        // Parallel tests without a subscriber can register obs::log_event's callsite as NEVER
        // while tracing-core's single-dispatcher fast path is active; prime and rebuild under ours.
        ci_router_protocol::obs::log_event("test_probe", "broker", "init");
        tracing::callsite::rebuild_interest_cache();

        let ok_resp = app
            .clone()
            .oneshot(signed_push(
                None,
                &push_on_master_repo("master", "sha-master"),
            )?)
            .await?;
        assert_eq!(ok_resp.status(), StatusCode::ACCEPTED);
        let ok_body: Value = serde_json::from_slice(&read_body_bytes(ok_resp).await?)?;
        assert_eq!(ok_body["status"], "enqueued");

        let schedules = state.store.list_repo_schedules()?;
        assert_eq!(schedules.len(), 1);
        assert_eq!(schedules[0].branch, "master");

        let skip_default_resp = app
            .clone()
            .oneshot(signed_push(None, &push_on_master_repo("main", "sha-main"))?)
            .await?;
        assert_eq!(skip_default_resp.status(), StatusCode::ACCEPTED);
        let skip_default: Value =
            serde_json::from_slice(&read_body_bytes(skip_default_resp).await?)?;
        assert_eq!(skip_default["status"], "ignored");
        assert_eq!(
            skip_default["reason"],
            "branch 'main' does not match default branch 'master'"
        );

        let skip_explicit_resp = app
            .clone()
            .oneshot(signed_push(
                None,
                &push_on_master_repo("master", "sha-explicit"),
            )?)
            .await?;
        assert_eq!(skip_explicit_resp.status(), StatusCode::ACCEPTED);
        let skip_explicit: Value =
            serde_json::from_slice(&read_body_bytes(skip_explicit_resp).await?)?;
        assert_eq!(skip_explicit["status"], "ignored");
        assert_eq!(
            skip_explicit["reason"],
            "branch 'master' is not in events.push.branches [main]"
        );

        let invalid_resp = app
            .clone()
            .oneshot(signed_push(
                None,
                &push_on_master_repo("master", "sha-invalid"),
            )?)
            .await?;
        assert_eq!(invalid_resp.status(), StatusCode::BAD_REQUEST);

        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    }
    .with_subscriber(subscriber)
    .await?;

    let captured = String::from_utf8(
        logs.lock()
            .map_err(|_| "log capture mutex poisoned")?
            .clone(),
    )?;
    assert!(
        captured.contains("webhook_ignored_push")
            && captured.contains(&format!(
                "skipped {REPO}@main: branch 'main' does not match default branch 'master'"
            )),
        "expected default-branch skip log, got:\n{captured}"
    );
    assert!(
        captured.contains(&format!(
            "skipped {REPO}@master: branch 'master' is not in events.push.branches [main]"
        )),
        "expected explicit push.branches skip log, got:\n{captured}"
    );
    assert!(
        captured.contains("webhook_invalid_config")
            && captured.contains(&format!("rejected {REPO}@master:")),
        "expected invalid .ci.json log, got:\n{captured}"
    );
    Ok(())
}

fn access_jwt(kid: &str, team_domain: &str) -> TestResult<String> {
    let mut jwt_header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    jwt_header.kid = Some(kid.to_owned());
    let claims = json!({
        "aud": ["aud"],
        "iss": team_domain,
        "exp": (Utc::now() + Duration::minutes(10)).timestamp()
    });
    let key = jsonwebtoken::EncodingKey::from_rsa_pem(test_rsa_pem().as_bytes())?;
    Ok(jsonwebtoken::encode(&jwt_header, &claims, &key)?)
}

#[tokio::test]
async fn cookie_authenticated_mutations_require_a_same_origin_dashboard_request() -> TestResult {
    let tmp = TempDir::new()?;
    let team_domain = "https://team.cloudflareaccess.com";
    let cf = CloudflareAccessConfig {
        team_domain: team_domain.to_owned(),
        aud: "aud".to_owned(),
    };
    let mut cfg = BrokerConfig::default()
        .with_db_path(tmp.path().join("broker.db"))
        .with_artifacts_dir(tmp.path().join("artifacts"))
        .with_public_url("https://ci.example.test")
        .with_require_admin_auth(true)
        .with_admin_plaintext_token("admin-tok")
        .with_cloudflare_access(cf.clone());
    cfg.normalize_and_validate()?;
    let verifier =
        CloudflareAccessVerifier::with_static_jwks(&cf, serde_json::from_value(test_jwks())?);
    let store = Store::open(&cfg.db_path)?;
    let state = BrokerState::new(cfg, store, Arc::new(NoopGitHubClient))?
        .with_cf_access_verifier(Arc::new(verifier));
    let app = build_router(Arc::new(state));
    let jwt = access_jwt("cf-test-kid-1", team_domain)?;
    let cookie = format!("CF_Authorization={jwt}");
    let id = Uuid::new_v4();

    // The handler reports that GitHub is not configured once authorization has passed.
    let origin = ("origin", "https://ci.example.test");
    let csrf = ("x-ci-router-csrf", "1");
    let cookie_header = ("cookie", cookie.as_str());
    let assertion = ("cf-access-jwt-assertion", jwt.as_str());
    let ok = StatusCode::BAD_REQUEST;
    let denied = StatusCode::FORBIDDEN;
    for (headers, expected) in [
        (vec![cookie_header], denied),
        (vec![cookie_header, csrf], denied),
        (vec![cookie_header, origin], denied),
        (vec![cookie_header, origin, csrf], ok),
        (
            vec![
                cookie_header,
                origin,
                ("content-type", "application/json; charset=utf-8"),
            ],
            ok,
        ),
        (
            vec![cookie_header, origin, ("content-type", "text/plain")],
            denied,
        ),
        (
            vec![cookie_header, csrf, ("sec-fetch-site", "same-origin")],
            ok,
        ),
        (
            vec![cookie_header, csrf, ("sec-fetch-site", "same-site")],
            denied,
        ),
        (
            vec![cookie_header, csrf, ("origin", "https://evil.example")],
            denied,
        ),
        (
            vec![cookie_header, csrf, ("origin", "http://ci.example.test")],
            denied,
        ),
        (
            vec![
                cookie_header,
                csrf,
                ("origin", "https://ci.example.test:444"),
            ],
            denied,
        ),
        (
            vec![
                cookie_header,
                csrf,
                ("origin", "null"),
                ("sec-fetch-site", "same-origin"),
            ],
            denied,
        ),
        // Cloudflare adds the assertion header to browser requests as well.
        (vec![cookie_header, assertion], denied),
        (
            vec![assertion, ("origin", "https://evil.example"), csrf],
            denied,
        ),
        (vec![assertion], ok),
        (vec![("authorization", "Bearer admin-tok")], ok),
        (vec![], StatusCode::UNAUTHORIZED),
    ] {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/runs/{id}/fallback"));
        for (name, value) in &headers {
            request = request.header(*name, *value);
        }
        let resp = app.clone().oneshot(request.body(Body::empty())?).await?;
        let names: Vec<_> = headers.iter().map(|(name, _)| name).collect();
        assert_eq!(resp.status(), expected, "{names:?}");
    }

    let trigger = json!({
        "repoFullName": REPO, "refName": "main", "commitSha": "sha",
        "cloneUrl": "https://github.com/owner/app.git", "config": { "steps": ["true"] }
    });
    for (method, uri, body) in [
        (Method::POST, format!("/api/runs/{id}/cancel"), json!({})),
        (Method::POST, format!("/api/runs/{id}/rerun"), json!({})),
        (Method::POST, format!("/api/runs/{id}/fallback"), json!({})),
        (
            Method::POST,
            "/api/workers/w/control".to_owned(),
            json!({ "mode": "pause" }),
        ),
        (
            Method::POST,
            "/api/workers/w/force-cancel".to_owned(),
            json!({}),
        ),
        (Method::POST, "/api/trigger".to_owned(), trigger),
        (
            Method::PUT,
            "/api/secrets".to_owned(),
            json!({ "scope": "*", "name": "A", "value": "b" }),
        ),
        (
            Method::DELETE,
            "/api/secrets".to_owned(),
            json!({ "scope": "*", "name": "A" }),
        ),
        (
            Method::POST,
            "/api/client-error".to_owned(),
            json!({ "message": "x" }),
        ),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(&uri)
            .header(header::COOKIE, &cookie)
            .header(header::ORIGIN, "https://evil.example")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))?;
        let resp = app.clone().oneshot(request).await?;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{uri}");
        assert_eq!(error_text(resp).await?, "cross-origin request rejected");
    }

    let read = Request::builder()
        .uri("/api/snapshot")
        .header(header::COOKIE, &cookie)
        .body(Body::empty())?;
    assert_eq!(app.oneshot(read).await?.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn forged_access_tokens_cause_at_most_one_key_fetch() -> TestResult {
    let fetches = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(tokio::sync::Notify::new());
    let app = axum::Router::new().route(
        "/cdn-cgi/access/certs",
        axum::routing::get({
            let (fetches, release) = (Arc::clone(&fetches), Arc::clone(&release));
            move || async move {
                fetches.fetch_add(1, Ordering::SeqCst);
                release.notified().await;
                axum::Json(test_jwks())
            }
        }),
    );
    let (team_domain, server) = serve_app(app).await?;
    let verifier = Arc::new(CloudflareAccessVerifier::new(&CloudflareAccessConfig {
        team_domain: team_domain.clone(),
        aud: "aud".to_owned(),
    })?);

    // The request that started the fetch goes away, as a disconnecting client would cause.
    let abandoned = tokio::spawn({
        let (verifier, jwt) = (
            Arc::clone(&verifier),
            access_jwt("abandoned", &team_domain)?,
        );
        async move { verifier.verify_token(&jwt).await }
    });
    while fetches.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    abandoned.abort();

    let mut attempts = Vec::new();
    for attempt in 0..50 {
        let jwt = access_jwt(&format!("forged-{attempt}"), &team_domain)?;
        let verifier = Arc::clone(&verifier);
        attempts.push(tokio::spawn(
            async move { verifier.verify_token(&jwt).await },
        ));
    }
    let valid = access_jwt("cf-test-kid-1", &team_domain)?;
    let valid_attempt = tokio::spawn({
        let (verifier, jwt) = (Arc::clone(&verifier), valid.clone());
        async move { verifier.verify_token(&jwt).await }
    });
    release.notify_one();
    for attempt in attempts {
        assert!(!attempt.await?);
    }
    assert!(valid_attempt.await?);
    assert!(verifier.verify_token(&valid).await);
    assert_eq!(fetches.load(Ordering::SeqCst), 1);
    server.abort();
    Ok(())
}

#[tokio::test]
async fn worker_state_updates_cannot_undo_an_operator_pause_or_outlive_their_session() -> TestResult
{
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;
    let (_rx, conn) = connect(&state, "vps-1", Vec::new()).await;
    let guard_state = || async {
        let workers = state.list_worker_snapshots().await;
        workers.first().map(|w| w.guard_state.clone())
    };
    let report = |conn: Uuid, guard_state: WorkerGuardState| {
        let update = WorkerToBroker::StateUpdate {
            guard_state,
            active_runs: Vec::new(),
        };
        state.handle_worker_message("vps-1", conn, update)
    };
    let guarded = WorkerGuardState::Guarded {
        code: "disk_low".to_owned(),
        reason: "disk".to_owned(),
    };

    for (mode, expected) in [
        (
            WorkerControlMode::Pause,
            WorkerGuardState::PausedManual {
                reason: "maintenance".to_owned(),
            },
        ),
        (
            WorkerControlMode::Drain,
            WorkerGuardState::Draining {
                reason: "maintenance".to_owned(),
            },
        ),
    ] {
        state
            .set_worker_control("vps-1", mode, Some("maintenance".to_owned()))
            .await?;
        for reported in [WorkerGuardState::Ready, guarded.clone()] {
            report(conn, reported).await;
            assert_eq!(guard_state().await, Some(expected.clone()));
        }
        let run = state
            .enqueue_run(enqueue_request(sample_plan(false)?))
            .await?;
        assert_eq!(run.status, RunStatus::Queued, "{mode:?} must hold runs");
    }

    state
        .set_worker_control("vps-1", WorkerControlMode::Resume, None)
        .await?;
    report(conn, guarded.clone()).await;
    assert_eq!(guard_state().await, Some(guarded));

    let (_new_rx, _) = connect(&state, "vps-1", Vec::new()).await;
    report(
        conn,
        WorkerGuardState::PausedManual {
            reason: "stale".to_owned(),
        },
    )
    .await;
    assert_eq!(guard_state().await, Some(WorkerGuardState::Ready));
    Ok(())
}

#[tokio::test]
async fn workers_outside_the_heavy_list_cannot_claim_heavy_runs() -> TestResult {
    let heavy_plan = || -> TestResult<_> {
        let mut plan = sample_plan(false)?;
        plan.tier = JobTier::Heavy;
        Ok(plan)
    };
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;
    let (_rx, _) = connect(&state, "vps-1", Vec::new()).await;
    let snapshots = state.list_worker_snapshots().await;
    assert_eq!(snapshots[0].capabilities.allowed_tiers, [JobTier::Light]);
    assert_eq!(snapshots[0].capabilities.max_heavy_slots, 0);
    let mut pinned = enqueue_request(heavy_plan()?);
    pinned.target_override = Some("vps-1".to_owned());
    let run = state.enqueue_run(pinned).await?;
    assert_eq!(run.status, RunStatus::Queued);

    let tmp = TempDir::new()?;
    let cfg = BrokerConfig::default()
        .with_db_path(tmp.path().join("broker.db"))
        .with_artifacts_dir(tmp.path().join("artifacts"))
        .with_priority(PriorityOrder {
            light: vec!["vps-1".to_owned()],
            heavy: Vec::new(),
        });
    let store = Store::open(&cfg.db_path)?;
    let unrestricted = BrokerState::new(cfg, store, Arc::new(NoopGitHubClient))?;
    let (_rx, _) = connect(&unrestricted, "vps-1", Vec::new()).await;
    let snapshots = unrestricted.list_worker_snapshots().await;
    assert!(
        snapshots[0]
            .capabilities
            .allowed_tiers
            .contains(&JobTier::Heavy)
    );
    Ok(())
}

#[tokio::test]
async fn github_fallback_claims_the_run_before_dispatching() -> TestResult {
    let tmp = TempDir::new()?;
    let gh = Arc::new(MockGitHubClient::new());
    let github = Arc::clone(&gh) as Arc<dyn GitHubClient>;
    let state = test_state_with_github(&tmp, Some("whsec"), github)?;
    let run = state
        .enqueue_run(enqueue_request(github_overflow_plan()?))
        .await?;
    backdate_run_created_at(&state.config.db_path, run.id, 5)?;

    for fail in [true, false] {
        let entered = Arc::new(tokio::sync::Notify::new());
        let proceed = Arc::new(tokio::sync::Notify::new());
        let hook = (Arc::clone(&entered), Arc::clone(&proceed));
        *gh.dispatch_hook.lock().await = Some((hook, fail));
        let automatic = tokio::spawn({
            let state = Arc::clone(&state);
            async move { state.schedule_pending().await }
        });
        entered.notified().await;

        // While the first dispatch is on its way, nothing else may act on the run.
        assert!(state.manual_fallback(run.id).await.is_err());
        let (_rx, conn) = connect_without_scheduling(&state, "vps-1").await;
        assert!(
            !state
                .store
                .try_mark_run_running(run.id, "vps-1", Utc::now(), None)?
        );
        state.handle_worker_disconnect("vps-1", conn).await;
        proceed.notify_one();
        automatic.await?;

        let record = state.store.get_run(run.id)?.ok_or("run missing")?.record;
        if fail {
            assert_eq!(record.status, RunStatus::Queued);
            assert_eq!((record.conclusion, record.finished_at), (None, None));
            assert!(record.fallback_error.is_some());
            assert!(gh.dispatched_workflows.lock().await.is_empty());
        } else {
            assert_eq!(record.conclusion, Some(RunConclusion::DispatchedGithub));
            assert_eq!(gh.dispatched_workflows.lock().await.len(), 1);
        }
    }

    // A run cancelled after it was read is neither dispatched nor overwritten.
    let run = state
        .enqueue_run(enqueue_request(github_overflow_plan()?))
        .await?;
    state.cancel_run(run.id, "stop").await?;
    assert!(
        !state
            .store
            .try_claim_queued_for_fallback(run.id, "claim", Utc::now())?
    );
    assert!(!state.store.release_fallback_claim(run.id, None)?);
    let record = state.store.get_run(run.id)?.ok_or("run missing")?.record;
    assert_eq!(record.conclusion, Some(RunConclusion::Cancelled));
    Ok(())
}

/// Opens a session without a `Hello`, which would wait for the scheduler.
async fn connect_without_scheduling(
    state: &BrokerState,
    worker_id: &str,
) -> (mpsc::UnboundedReceiver<BrokerToWorker>, Uuid) {
    let (tx, rx) = mpsc::unbounded_channel();
    let conn = state.handle_worker_connect(worker_id.to_owned(), tx).await;
    (rx, conn)
}

#[tokio::test]
async fn overflow_is_held_when_the_quota_is_malformed_or_stale() -> TestResult {
    let parse = |body: &str| {
        parse_github_billing_usage(
            body,
            2026,
            12,
            2000,
            100,
            Utc::now(),
            &std::collections::HashSet::new(),
        )
    };
    assert!(parse(r#"{"usageItems":[]}"#).is_ok());
    for changed in ["{}", r#"{"usage_items":[]}"#, r#"{"usageItems":null}"#] {
        assert!(parse(changed).is_err(), "accepted {changed}");
    }

    let tmp = TempDir::new()?;
    let gh = Arc::new(MockGitHubClient::new());
    let cfg = BrokerConfig::default()
        .with_db_path(tmp.path().join("broker.db"))
        .with_artifacts_dir(tmp.path().join("artifacts"))
        .with_github(GitHubAppConfig {
            app_id: 1,
            private_key_pem: "unused-in-mock".to_owned(),
            private_key_pem_path: None,
            webhook_secret: "whsec".to_owned(),
            api_base_url: "https://api.github.com".to_owned(),
            allowed_installation_ids: Vec::new(),
        })
        .with_github_billing(GitHubBillingConfig {
            username: "test-owner".to_owned(),
            monthly_free_minutes: 2000,
            overflow_reserve_minutes: 100,
            token: "billing-token".to_owned(),
            api_base_url: "http://127.0.0.1:9".to_owned(),
        });
    let store = Store::open(&cfg.db_path)?;
    let state = BrokerState::new(cfg, store, Arc::clone(&gh) as Arc<dyn GitHubClient>)?;
    let run = state
        .enqueue_run(enqueue_request(github_overflow_plan()?))
        .await?;
    backdate_run_created_at(&state.config.db_path, run.id, 5)?;
    let now = Utc::now();
    for (age, expect_dispatch) in [
        (Duration::hours(6) + Duration::minutes(1), false),
        (Duration::hours(5), true),
    ] {
        let quota = GitHubActionsQuota {
            month: now.format("%Y-%m").to_string(),
            used_minutes: 0.0,
            limit_minutes: 2000,
            remaining_minutes: 2000.0,
            reserve_minutes: 100,
            overflow_blocked: false,
            refreshed_at: now - age,
            stale_error: None,
        };
        state.set_cached_quota_for_test(quota, true).await;
        state.schedule_pending().await;
        let dispatched = !gh.dispatched_workflows.lock().await.is_empty();
        assert_eq!(dispatched, expect_dispatch, "quota aged {age}");
        let record = state.store.get_run(run.id)?.ok_or("run missing")?.record;
        let held = record
            .fallback_error
            .is_some_and(|err| err.contains("more than 6h old"));
        assert_eq!(held, !expect_dispatch);
    }
    Ok(())
}

#[tokio::test]
async fn run_logs_are_capped_with_one_notice_even_across_a_restart() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;
    let (_rx, conn) = connect(&state, "vps-1", Vec::new()).await;
    let run = state
        .enqueue_run(enqueue_request(sample_plan(false)?))
        .await?;
    let chunk = |seq: u64, text: String| WorkerToBroker::LogChunk {
        run_id: run.id,
        step_index: 0,
        stream: LogStream::Stdout,
        seq,
        text,
    };
    for seq in 0..18 {
        state
            .handle_worker_message("vps-1", conn, chunk(seq, "x".repeat(MIB)))
            .await;
    }
    let logs = state.store.list_logs(run.id, None, 100)?;
    assert_eq!(logs.len(), 17);
    let last = logs.last().ok_or("no logs")?;
    assert_eq!(
        (last.stream, last.text.as_str()),
        (LogStream::System, LOG_TRUNCATION_NOTICE)
    );

    let restarted = BrokerState::new(
        state.config.clone(),
        state.store.clone(),
        Arc::new(NoopGitHubClient),
    )?;
    let active = ActiveRunSummary {
        run_id: run.id,
        repo: REPO.to_owned(),
        ref_name: "feat/x".to_owned(),
        tier: JobTier::Light,
        current_step: None,
        step_index: 0,
        total_steps: 1,
        started_at: Utc::now(),
    };
    let (_rx, conn) = connect(&restarted, "vps-1", vec![active]).await;
    restarted
        .handle_worker_message("vps-1", conn, chunk(18, "more".to_owned()))
        .await;
    assert_eq!(restarted.store.count_logs(run.id)?, 17);
    Ok(())
}

#[tokio::test]
async fn total_log_budget_drops_the_oldest_completed_runs_first() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;
    let mut runs = Vec::new();
    for _ in 0..3 {
        let mut request = enqueue_request(sample_plan(false)?);
        request.pr_number = Some(runs.len() as u64);
        let run = state.enqueue_run(request).await?;
        let lines: Vec<LogLineRecord> = (0..4)
            .map(|seq| LogLineRecord {
                run_id: run.id,
                step_index: 0,
                stream: LogStream::Stdout,
                seq,
                text: if seq == 0 {
                    String::new()
                } else {
                    "x".repeat(MIB)
                },
                created_at: Utc::now(),
            })
            .collect();
        state.store.append_log_batch(&lines)?;
        assert_eq!(
            state.store.log_usage(run.id)?,
            (3 * MIB as u64 + MIN_LOG_LINE_COST, false)
        );
        runs.push(run.id);
    }
    // The oldest run is still queued, so only the other two may lose logs.
    for run_id in &runs[1..] {
        state.cancel_run(*run_id, "done").await?;
    }
    assert_eq!(state.store.prune_logs_to_budget(64 * MIB as u64)?, 0);
    assert_eq!(state.store.prune_logs_to_budget(7 * MIB as u64)?, 4);
    let counts = runs
        .iter()
        .map(|id| state.store.count_logs(*id))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(counts, [4, 0, 4]);
    assert_eq!(state.store.prune_logs_to_budget(MIB as u64)?, 4);
    assert_eq!(state.store.count_logs(runs[0])?, 4);
    Ok(())
}

#[tokio::test]
async fn every_response_carries_security_headers() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;
    let run = state
        .enqueue_run(enqueue_request(sample_plan(false)?))
        .await?;
    let app = build_router(state);
    let html_csp = "frame-ancestors 'none'; object-src 'none'; base-uri 'none'";
    let strict_csp = "default-src 'none'; frame-ancestors 'none'";
    for (uri, csp) in [
        ("/".to_owned(), html_csp),
        (format!("/runs/{}", run.id), html_csp),
        (format!("/api/runs/{}/logs/raw", run.id), strict_csp),
        (
            format!("/api/runs/{}/artifacts/none.zip", run.id),
            strict_csp,
        ),
        ("/health".to_owned(), strict_csp),
        ("/no-such-page".to_owned(), strict_csp),
    ] {
        let request = Request::builder().uri(&uri).body(Body::empty())?;
        let resp = app.clone().oneshot(request).await?;
        for (name, expected) in [
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", "DENY"),
            ("referrer-policy", "no-referrer"),
            ("content-security-policy", csp),
        ] {
            assert_eq!(
                resp.headers().get(name).and_then(|v| v.to_str().ok()),
                Some(expected),
                "{name} on {uri}"
            );
        }
    }
    Ok(())
}

#[test]
fn dashboard_requests_that_change_state_carry_the_csrf_header() {
    let ui = crate::EMBEDDED_UI_HTML;
    assert!(ui.contains(r#"if (method !== "GET") headers["X-Ci-Router-Csrf"] = "1";"#));
    for (at, _) in ui.match_indices("fetch(\"/api/") {
        let call: String = ui[at..].chars().take(200).collect();
        assert!(call.contains(r#""X-Ci-Router-Csrf": "1""#), "{call}");
    }
}

#[tokio::test]
async fn pr_rerequest_rejects_mismatched_head_sha() -> TestResult {
    let tmp = TempDir::new()?;
    let secret = "rereq-sha-secret";
    let mock_gh = Arc::new(MockGitHubClient::new());
    let ci_json = r#"{"steps": ["echo ok"]}"#;
    mock_gh
        .set_config("owner/priv", "sha-current", ci_json)
        .await;
    mock_gh
        .set_config("owner/priv", "sha-foreign", ci_json)
        .await;
    mock_gh
        .set_pull_request(
            "owner/priv",
            PullRequestInfo {
                number: 103,
                draft: false,
                head_sha: "sha-current".to_owned(),
                base_sha: "sha-base".to_owned(),
                head_ref: "feat/safe".to_owned(),
                head_repo_full_name: "owner/priv".to_owned(),
                base_repo_full_name: "owner/priv".to_owned(),
            },
        )
        .await;
    mock_gh
        .set_pull_request(
            "owner/priv",
            PullRequestInfo {
                number: 104,
                draft: false,
                head_sha: "sha-base-mismatch".to_owned(),
                base_sha: "sha-base".to_owned(),
                head_ref: "feat/mismatch".to_owned(),
                head_repo_full_name: "owner/priv".to_owned(),
                base_repo_full_name: "other/priv".to_owned(),
            },
        )
        .await;

    let state = test_state_with_github(&tmp, Some(secret), mock_gh)?;
    let app = build_router(Arc::clone(&state));

    for (event, body) in [
        (
            "check_suite",
            serde_json::json!({
                "action": "rerequested",
                "installation": { "id": 11 },
                "repository": { "full_name": "owner/priv", "private": true, "default_branch": "main" },
                "check_suite": {
                    "head_sha": "sha-foreign",
                    "head_branch": "feat/safe",
                    "pull_requests": [{ "number": 103 }]
                }
            }),
        ),
        (
            "check_run",
            serde_json::json!({
                "action": "rerequested",
                "installation": { "id": 11 },
                "repository": { "full_name": "owner/priv", "private": true, "default_branch": "main" },
                "check_run": {
                    "head_sha": "sha-foreign",
                    "check_suite": {
                        "head_sha": "sha-foreign",
                        "head_branch": "feat/safe",
                        "pull_requests": [{ "number": 103 }]
                    }
                }
            }),
        ),
    ] {
        let raw = body.to_string();
        let sig = sign_webhook(secret, raw.as_bytes())?;
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/webhooks/github")
                    .header("x-github-event", event)
                    .header("x-hub-signature-256", sig)
                    .body(Body::from(raw))?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        let parsed: serde_json::Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
        assert_eq!(parsed["status"], "ignored", "{event}: {parsed}");
        assert_eq!(
            parsed["reason"],
            "rerequest commit does not match current pull request head"
        );
    }
    assert!(
        state
            .store
            .list_runs_by_status(RunStatus::Queued, true, 50)?
            .is_empty()
    );

    let base_mismatch = serde_json::json!({
        "action": "rerequested",
        "installation": { "id": 11 },
        "repository": { "full_name": "owner/priv", "private": true, "default_branch": "main" },
        "check_suite": {
            "head_sha": "sha-base-mismatch",
            "head_branch": "feat/mismatch",
            "pull_requests": [{ "number": 104 }]
        }
    })
    .to_string();
    let sig = sign_webhook(secret, base_mismatch.as_bytes())?;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("x-github-event", "check_suite")
                .header("x-hub-signature-256", sig)
                .body(Body::from(base_mismatch))?,
        )
        .await?;
    let parsed: serde_json::Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    assert_eq!(parsed["status"], "ignored");
    assert_eq!(parsed["reason"], "fork pull requests are rejected");

    let valid = serde_json::json!({
        "action": "rerequested",
        "installation": { "id": 11 },
        "repository": { "full_name": "owner/priv", "private": true, "default_branch": "main" },
        "check_suite": {
            "head_sha": "sha-current",
            "head_branch": "feat/safe",
            "pull_requests": [{ "number": 103 }]
        }
    })
    .to_string();
    let sig = sign_webhook(secret, valid.as_bytes())?;
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("x-github-event", "check_suite")
                .header("x-hub-signature-256", sig)
                .body(Body::from(valid))?,
        )
        .await?;
    let parsed: serde_json::Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    assert_eq!(parsed["status"], "enqueued");
    Ok(())
}

#[tokio::test]
async fn repo_flipping_public_blocks_queued_dispatch_rerun_and_fallback() -> TestResult {
    let tmp = TempDir::new()?;
    let mock_gh = Arc::new(MockGitHubClient::new());
    let state = test_state_with_github(&tmp, Some("whsec"), mock_gh.clone())?;

    let mut plan = sample_plan(false)?;
    plan.fallback = ci_router_protocol::config::FallbackConfig {
        mode: ci_router_protocol::config::FallbackMode::Github,
        after_minutes: 1,
        workflow: Some("ci.yml".to_owned()),
    };

    // 1. Queued run whose repo flips public before manual GitHub overflow -> rejected, no
    //    workflow_dispatch, and last SSE event stays Completed/Cancelled (never re-broadcasts Queued).
    let mut sse = state.subscribe_events();
    let mut req1 = enqueue_request(plan.clone());
    req1.repo_full_name = "owner/went-public".to_owned();
    req1.installation_id = Some(11);
    let run1 = state.enqueue_run(req1).await?;
    while sse.try_recv().is_ok() {}
    mock_gh
        .public_repos
        .lock()
        .await
        .insert("owner/went-public".to_owned());
    let Err(err) = state.manual_fallback(run1.id).await else {
        return Err("expected public-repo fallback rejection".into());
    };
    assert!(
        err.to_string().contains("public"),
        "expected public-repo rejection, got {err}"
    );
    assert!(mock_gh.dispatched_workflows.lock().await.is_empty());
    let stored1 = state.store.get_run(run1.id)?.ok_or("run1 missing")?;
    assert_eq!(stored1.record.conclusion, Some(RunConclusion::Cancelled));
    let mut run1_events = Vec::new();
    while let Ok(ev) = sse.try_recv() {
        if let ci_router_protocol::wire::SseEvent::RunUpdated(r) = ev
            && r.id == run1.id
        {
            run1_events.push((r.status, r.conclusion));
        }
    }
    assert_eq!(
        run1_events,
        vec![(RunStatus::Completed, Some(RunConclusion::Cancelled))],
        "manual fallback policy cancel must not emit a trailing Queued event"
    );

    // 2. Queued run whose repo flips public before worker dispatch -> cancelled locally, never sent to worker.
    mock_gh.public_repos.lock().await.clear();
    let mut req2 = enqueue_request(sample_plan(false)?);
    req2.repo_full_name = "owner/went-public".to_owned();
    req2.installation_id = Some(11);
    req2.commit_sha = "sha-dispatch-2".to_owned();
    let run2 = state.enqueue_run(req2).await?;
    let updates_before = mock_gh.updated_check_runs.lock().await.len();

    mock_gh
        .public_repos
        .lock()
        .await
        .insert("owner/went-public".to_owned());
    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 2),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;
    // Drain the Welcome message and verify no DispatchJob was sent.
    while let Ok(msg) = rx.try_recv() {
        assert!(
            !matches!(msg, BrokerToWorker::DispatchJob(_)),
            "public repo run must never be dispatched: {msg:?}"
        );
    }
    let stored2 = state.store.get_run(run2.id)?.ok_or("run2 missing")?;
    assert_eq!(stored2.record.conclusion, Some(RunConclusion::Cancelled));
    assert_eq!(
        stored2.record.summary.as_deref(),
        Some("repository is public; private-only policy")
    );
    assert_eq!(
        mock_gh.updated_check_runs.lock().await.len(),
        updates_before,
        "must not post Check Run updates to a repo that flipped public"
    );

    // 3. Dashboard rerun of a run whose repo is now public -> rejected.
    let Err(err) = state.rerun(run2.id).await else {
        return Err("expected public-repo rerun rejection".into());
    };
    assert!(
        err.to_string().contains("cannot rerun a public repository"),
        "expected rerun public rejection, got {err}"
    );
    Ok(())
}

#[tokio::test]
async fn allowed_installation_ids_validates_and_enforces_across_broker_paths() -> TestResult {
    let tmp = TempDir::new()?;
    let mut bad_cfg = BrokerConfig::default()
        .with_db_path(tmp.path().join("bad.db"))
        .with_artifacts_dir(tmp.path().join("bad-art"))
        .with_public_url("https://ci.example.com")
        .with_github(GitHubAppConfig {
            app_id: 1,
            private_key_pem: "unused".to_owned(),
            private_key_pem_path: None,
            webhook_secret: "whsec".to_owned(),
            api_base_url: "https://api.github.com".to_owned(),
            allowed_installation_ids: vec![0, 42],
        });
    assert!(bad_cfg.normalize_and_validate().is_err());

    let mut cfg = BrokerConfig::default()
        .with_db_path(tmp.path().join("broker.db"))
        .with_artifacts_dir(tmp.path().join("artifacts"))
        .with_public_url("https://ci.example.com")
        .with_github(GitHubAppConfig {
            app_id: 1,
            private_key_pem: "unused".to_owned(),
            private_key_pem_path: None,
            webhook_secret: "whsec".to_owned(),
            api_base_url: "https://api.github.com".to_owned(),
            allowed_installation_ids: vec![42, 42],
        });
    cfg.normalize_and_validate()?;
    assert_eq!(
        cfg.github
            .as_ref()
            .map(|g| g.allowed_installation_ids.as_slice()),
        Some([42].as_slice())
    );

    let mock_gh = Arc::new(MockGitHubClient::new());
    mock_gh
        .set_config("owner/priv", "sha-ok", r#"{"steps": ["echo ok"]}"#)
        .await;
    let store = Store::open(&cfg.db_path)?;
    let state = Arc::new(BrokerState::new(cfg, store, mock_gh.clone())?);
    let app = build_router(Arc::clone(&state));

    // 1. Webhook from unallowlisted installation -> ignored.
    let bad_push = serde_json::json!({
        "ref": "refs/heads/main",
        "after": "sha-ok",
        "installation": { "id": 99 },
        "repository": { "full_name": "owner/priv", "private": true, "default_branch": "main" }
    })
    .to_string();
    let sig = sign_webhook("whsec", bad_push.as_bytes())?;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("x-github-event", "push")
                .header("x-hub-signature-256", sig)
                .body(Body::from(bad_push))?,
        )
        .await?;
    let parsed: serde_json::Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    assert_eq!(parsed["status"], "ignored");
    assert_eq!(parsed["reason"], "installation is not allowlisted");

    // 2. Webhook from allowlisted installation -> enqueued.
    let ok_push = serde_json::json!({
        "ref": "refs/heads/main",
        "after": "sha-ok",
        "installation": { "id": 42 },
        "repository": { "full_name": "owner/priv", "private": true, "default_branch": "main" }
    })
    .to_string();
    let sig = sign_webhook("whsec", ok_push.as_bytes())?;
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("x-github-event", "push")
                .header("x-hub-signature-256", sig)
                .body(Body::from(ok_push))?,
        )
        .await?;
    let parsed: serde_json::Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    assert_eq!(parsed["status"], "enqueued");

    // 3. Previously queued run with an unallowlisted installation -> cancelled on dispatch, rerun rejected.
    let mut bad_req = enqueue_request(sample_plan(false)?);
    bad_req.repo_full_name = "owner/other".to_owned();
    bad_req.installation_id = Some(99);
    let bad_run = state.enqueue_run(bad_req).await?;
    assert!(state.rerun(bad_run.id).await.is_err());

    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 2),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;
    let mut dispatched_ids = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        if let BrokerToWorker::DispatchJob(job) = msg {
            dispatched_ids.push(job.run_id);
        }
    }
    assert!(
        !dispatched_ids.contains(&bad_run.id),
        "unallowlisted installation run must not dispatch"
    );
    let stored_bad = state.store.get_run(bad_run.id)?.ok_or("bad_run missing")?;
    assert_eq!(
        stored_bad.record.summary.as_deref(),
        Some("installation is not allowlisted")
    );

    // 4. Stored schedule from an unallowlisted installation -> pruned on tick.
    state.store.upsert_repo_schedule(&RepoScheduleRecord {
        repo_full_name: "owner/other".to_owned(),
        installation_id: Some(99),
        branch: "main".to_owned(),
        clone_url: "https://github.com/owner/other.git".to_owned(),
        cron_expr: "* * * * *".to_owned(),
        config_json: r#"{"steps":["echo ok"],"events":{"schedule":{"cron":"* * * * *"}}}"#
            .to_owned(),
        last_triggered_at: None,
    })?;
    state.tick_schedules(Utc::now()).await;
    assert!(state.store.list_repo_schedules()?.is_empty());

    // 5. Fallback on an unallowlisted installation -> cancelled cleanly without workflow_dispatch.
    let mut fb_stored = stored_bad.clone();
    let fb_id = Uuid::new_v4();
    fb_stored.record.id = fb_id;
    fb_stored.record.repo_full_name = "owner/unallowlisted-fb".to_owned();
    fb_stored.record.installation_id = Some(99);
    fb_stored.record.status = RunStatus::Queued;
    fb_stored.record.conclusion = None;
    fb_stored.record.summary = None;
    fb_stored.record.finished_at = None;
    fb_stored.record.fallback = ci_router_protocol::config::FallbackConfig {
        mode: ci_router_protocol::config::FallbackMode::Github,
        after_minutes: 1,
        workflow: Some("ci.yml".to_owned()),
    };
    state.store.insert_run(&fb_stored)?;
    let mut sse = state.subscribe_events();
    let Err(err) = state.manual_fallback(fb_id).await else {
        return Err("expected unallowlisted fallback rejection".into());
    };
    assert!(err.to_string().contains("not allowlisted"), "{err}");
    assert!(mock_gh.dispatched_workflows.lock().await.is_empty());
    let mut fb_events = Vec::new();
    while let Ok(ev) = sse.try_recv() {
        if let ci_router_protocol::wire::SseEvent::RunUpdated(r) = ev
            && r.id == fb_id
        {
            fb_events.push((r.status, r.conclusion));
        }
    }
    assert_eq!(
        fb_events,
        vec![(RunStatus::Completed, Some(RunConclusion::Cancelled))]
    );
    Ok(())
}

#[tokio::test]
async fn dispatch_fails_closed_on_privacy_check_error_and_recovers() -> TestResult {
    let tmp = TempDir::new()?;
    let mock_gh = Arc::new(MockGitHubClient::new());
    mock_gh
        .fail_repo_private
        .lock()
        .await
        .insert("owner/flaky".to_owned());
    let state = test_state_with_github(&tmp, Some("whsec"), mock_gh.clone())?;

    let mut req = enqueue_request(sample_plan(false)?);
    req.repo_full_name = "owner/flaky".to_owned();
    req.installation_id = Some(11);
    let run = state.enqueue_run(req).await?;

    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 2),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;
    while let Ok(msg) = rx.try_recv() {
        assert!(
            !matches!(msg, BrokerToWorker::DispatchJob(_)),
            "must fail closed when fetch_repo_private errors: {msg:?}"
        );
    }
    let stored = state.store.get_run(run.id)?.ok_or("run missing")?;
    assert_eq!(stored.record.status, RunStatus::Queued);

    mock_gh.fail_repo_private.lock().await.clear();
    state.schedule_pending().await;
    let mut dispatched = false;
    while let Ok(msg) = rx.try_recv() {
        if let BrokerToWorker::DispatchJob(job) = msg
            && job.run_id == run.id
        {
            dispatched = true;
        }
    }
    assert!(
        dispatched,
        "run should dispatch once privacy check recovers"
    );
    Ok(())
}

#[tokio::test]
async fn busy_worker_missing_secret_deploy_fails_immediately_without_blocking_other_runs()
-> TestResult {
    let tmp = TempDir::new()?;
    let mock_gh = Arc::new(MockGitHubClient::new());
    let state = test_state_with_github(&tmp, Some("whsec"), mock_gh)?;
    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 4),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;
    while rx.try_recv().is_ok() {}

    // 1. Occupy 1 of 4 slots with a long-running check.
    let mut long_req = enqueue_request(sample_plan(false)?);
    long_req.repo_full_name = "owner/long".to_owned();
    long_req.installation_id = Some(11);
    let long_run = state.enqueue_run(long_req).await?;
    let mut long_dispatched = false;
    while let Ok(msg) = rx.try_recv() {
        if let BrokerToWorker::DispatchJob(job) = msg
            && job.run_id == long_run.id
        {
            long_dispatched = true;
        }
    }
    assert!(long_dispatched);

    // 2. Enqueue a deploy missing ABSENT_KEY while the worker is busy.
    let mut deploy_plan = sample_plan(false)?;
    deploy_plan.is_deploy = true;
    deploy_plan.deploy_secrets = vec!["ABSENT_KEY".to_owned()];
    let mut deploy_req = enqueue_request(deploy_plan);
    deploy_req.event_kind = TriggerKind::Push;
    deploy_req.repo_full_name = "owner/app".to_owned();
    deploy_req.installation_id = Some(11);
    let deploy_run = state.enqueue_run(deploy_req).await?;
    let stored_deploy = state
        .store
        .get_run(deploy_run.id)?
        .ok_or("deploy missing")?;
    assert_eq!(stored_deploy.record.status, RunStatus::Completed);
    assert_eq!(
        stored_deploy.record.conclusion,
        Some(RunConclusion::Failure)
    );

    // 3. An unrelated check must dispatch immediately into one of the 3 remaining free slots.
    let mut other_req = enqueue_request(sample_plan(false)?);
    other_req.repo_full_name = "owner/other".to_owned();
    other_req.installation_id = Some(11);
    let other_run = state.enqueue_run(other_req).await?;
    let mut other_dispatched = false;
    while let Ok(msg) = rx.try_recv() {
        if let BrokerToWorker::DispatchJob(job) = msg
            && job.run_id == other_run.id
        {
            other_dispatched = true;
        }
    }
    assert!(
        other_dispatched,
        "unrelated check must not be blocked behind a missing-secret deploy"
    );
    Ok(())
}

#[tokio::test]
async fn automatic_overflow_policy_cancel_emits_no_queued_sse_or_stalled_alert() -> TestResult {
    let tmp = TempDir::new()?;
    let mock_gh = Arc::new(MockGitHubClient::new());
    let alerts = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
    let alerts_srv = Arc::clone(&alerts);
    let notify_app = axum::Router::new().route(
        "/v1/notify",
        axum::routing::post(move |body: String| {
            let alerts_srv = Arc::clone(&alerts_srv);
            async move {
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(&body) {
                    alerts_srv.lock().await.push(json);
                }
                StatusCode::OK
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let _notify_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, notify_app).await;
    });
    let notify_url = format!("http://{addr}/v1/notify");
    let mut cfg = BrokerConfig::default()
        .with_db_path(tmp.path().join("broker.db"))
        .with_artifacts_dir(tmp.path().join("artifacts"))
        .with_public_url("https://ci.example.com")
        .with_github(GitHubAppConfig {
            app_id: 1,
            private_key_pem: "unused".to_owned(),
            private_key_pem_path: None,
            webhook_secret: "whsec".to_owned(),
            api_base_url: "https://api.github.com".to_owned(),
            allowed_installation_ids: Vec::new(),
        })
        .with_notify_hub(NotifyHubConfig {
            url: notify_url,
            token: "tok".to_owned(),
            topic: "ci".to_owned(),
        });
    cfg.normalize_and_validate()?;
    let store = Store::open(&cfg.db_path)?;
    let state = Arc::new(BrokerState::new(cfg, store, mock_gh.clone())?);

    let mut plan = sample_plan(false)?;
    plan.fallback = ci_router_protocol::config::FallbackConfig {
        mode: ci_router_protocol::config::FallbackMode::Github,
        after_minutes: 1,
        workflow: Some("ci.yml".to_owned()),
    };
    let mut req = enqueue_request(plan);
    req.repo_full_name = "owner/auto-pub".to_owned();
    req.installation_id = Some(11);
    let run = state.enqueue_run(req).await?;

    // Backdate created_at past both overflow (1m) and stalled alert (30m).
    backdate_run_created_at(&state.config.db_path, run.id, 35)?;

    mock_gh
        .public_repos
        .lock()
        .await
        .insert("owner/auto-pub".to_owned());
    let mut sse = state.subscribe_events();
    state.schedule_pending().await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let mut events = Vec::new();
    while let Ok(ev) = sse.try_recv() {
        if let ci_router_protocol::wire::SseEvent::RunUpdated(r) = ev
            && r.id == run.id
        {
            events.push((r.status, r.conclusion));
        }
    }
    assert_eq!(
        events,
        vec![(RunStatus::Completed, Some(RunConclusion::Cancelled))],
        "automatic overflow policy cancel must not emit trailing Queued SSE"
    );
    assert!(mock_gh.dispatched_workflows.lock().await.is_empty());
    assert!(
        alerts.lock().await.is_empty(),
        "policy-cancelled run must not trigger a stalled-queue alert"
    );
    Ok(())
}

#[tokio::test]
async fn mid_check_public_flip_and_manual_github_deploy_triggers_enforce_policy() -> TestResult {
    let tmp = TempDir::new()?;
    let mock_gh = Arc::new(MockGitHubClient::new());
    let key_path = tmp.path().join("secrets.key");
    super::deploy::write_key_file(&key_path)?;
    let mut cfg = BrokerConfig::default()
        .with_db_path(tmp.path().join("broker.db"))
        .with_artifacts_dir(tmp.path().join("artifacts"))
        .with_public_url("https://ci.example.com")
        .with_admin_plaintext_token("admin-tok")
        .with_require_admin_auth(true)
        .with_secrets_key_path(&key_path)
        .with_github(GitHubAppConfig {
            app_id: 1,
            private_key_pem: "unused".to_owned(),
            private_key_pem_path: None,
            webhook_secret: "whsec".to_owned(),
            api_base_url: "https://api.github.com".to_owned(),
            allowed_installation_ids: vec![42],
        });
    cfg.normalize_and_validate()?;
    let store = Store::open(&cfg.db_path)?;
    let state = Arc::new(BrokerState::new(cfg, store, mock_gh.clone())?);
    state.set_secret("*", "TOKEN", "secret-val")?;
    let app = build_router(Arc::clone(&state));

    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 2),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;
    while rx.try_recv().is_ok() {}

    // 1. Push arms a post-check deploy; repo flips public while check runs -> no deploy enqueued or Check Run created.
    let raw_cfg = serde_json::json!({
        "steps": ["echo ok"],
        "deploy": { "steps": ["echo ship"], "secrets": ["TOKEN"] }
    })
    .to_string();
    mock_gh.set_config("owner/app", "sha-mid", &raw_cfg).await;
    let push = serde_json::json!({
        "ref": "refs/heads/main",
        "after": "sha-mid",
        "installation": { "id": 42 },
        "repository": { "full_name": "owner/app", "private": true, "default_branch": "main" }
    })
    .to_string();
    let sig = sign_webhook("whsec", push.as_bytes())?;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("x-github-event", "push")
                .header("x-hub-signature-256", sig)
                .body(Body::from(push))?,
        )
        .await?;
    let parsed: serde_json::Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    let check_id = Uuid::parse_str(parsed["runId"].as_str().ok_or("missing check runId")?)?;
    while rx.try_recv().is_ok() {}

    let created_before = mock_gh.created_check_runs.lock().await.len();
    mock_gh
        .public_repos
        .lock()
        .await
        .insert("owner/app".to_owned());
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::JobFinished {
                run_id: check_id,
                conclusion: RunConclusion::Success,
                summary: "ok".to_owned(),
                duration_ms: 10,
                artifacts: Vec::new(),
            },
        )
        .await;
    assert_eq!(
        mock_gh.created_check_runs.lock().await.len(),
        created_before,
        "must not create a deploy Check Run after repo flips public mid-check"
    );
    while let Ok(msg) = rx.try_recv() {
        assert!(!matches!(msg, BrokerToWorker::DispatchJob(_)));
    }

    // 2. Manual deploy triggers with GitHub URL variants against now-public repo -> 400.
    let trigger_body = |repo: &str, url: &str| {
        serde_json::json!({
            "repoFullName": repo,
            "refName": "main",
            "commitSha": "sha-mid",
            "cloneUrl": url,
            "deploy": true,
            "config": { "steps": ["echo ok"], "deploy": { "steps": ["echo ship"], "secrets": ["TOKEN"] } }
        })
        .to_string()
    };
    for url in [
        "https://github.com/owner/app",
        "https://github.com./owner/app",
        "git@github.com:owner/app.git",
        "github.com:owner/app.git",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/trigger")
                    .header("authorization", "Bearer admin-tok")
                    .header("content-type", "application/json")
                    .body(Body::from(trigger_body("owner/app", url)))?,
            )
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for manual GitHub deploy URL {url}"
        );
    }

    // 3. Manual deploy trigger against a repo whose stored installation is not allowlisted -> 400.
    let mut foreign_req = enqueue_request(sample_plan(false)?);
    foreign_req.repo_full_name = "owner/foreign".to_owned();
    foreign_req.installation_id = Some(99);
    foreign_req.plan.os = vec![ci_router_protocol::config::TargetOs::Macos];
    let _ = state.enqueue_run(foreign_req).await?;
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/trigger")
                .header("authorization", "Bearer admin-tok")
                .header("content-type", "application/json")
                .body(Body::from(trigger_body(
                    "owner/foreign",
                    "https://github.com/owner/foreign",
                )))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    while let Ok(msg) = rx.try_recv() {
        assert!(!matches!(msg, BrokerToWorker::DispatchJob(_)));
    }
    Ok(())
}

#[tokio::test]
async fn post_check_deploy_survives_transient_privacy_error_and_enforces_allowlist_and_missing_secret_policy()
-> TestResult {
    let tmp = TempDir::new()?;
    let mock_gh = Arc::new(MockGitHubClient::new());
    let key_path = tmp.path().join("secrets.key");
    super::deploy::write_key_file(&key_path)?;
    let build_state =
        |allowlist: Vec<u64>, gh: Arc<MockGitHubClient>| -> TestResult<Arc<BrokerState>> {
            let mut cfg = BrokerConfig::default()
                .with_db_path(tmp.path().join("broker.db"))
                .with_artifacts_dir(tmp.path().join("artifacts"))
                .with_public_url("https://ci.example.com")
                .with_admin_plaintext_token("admin-tok")
                .with_require_admin_auth(true)
                .with_secrets_key_path(&key_path)
                .with_github(GitHubAppConfig {
                    app_id: 1,
                    private_key_pem: "unused".to_owned(),
                    private_key_pem_path: None,
                    webhook_secret: "whsec".to_owned(),
                    api_base_url: "https://api.github.com".to_owned(),
                    allowed_installation_ids: allowlist,
                });
            cfg.normalize_and_validate()?;
            let store = Store::open(&cfg.db_path)?;
            Ok(Arc::new(BrokerState::new(cfg, store, gh)?))
        };

    // 1. Transient GitHub error at check completion must enqueue the deploy and dispatch on recovery.
    let state = build_state(vec![42], mock_gh.clone())?;
    state.set_secret("*", "TOKEN", "secret-val")?;
    let app = build_router(Arc::clone(&state));
    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 2),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;
    while rx.try_recv().is_ok() {}

    let raw_cfg = serde_json::json!({
        "steps": ["echo ok"],
        "deploy": { "steps": ["echo ship"], "secrets": ["TOKEN"] }
    })
    .to_string();
    mock_gh
        .set_config("owner/flaky-deploy", "sha-1", &raw_cfg)
        .await;
    let push = serde_json::json!({
        "ref": "refs/heads/main",
        "after": "sha-1",
        "installation": { "id": 42 },
        "repository": { "full_name": "owner/flaky-deploy", "private": true, "default_branch": "main" }
    })
    .to_string();
    let sig = sign_webhook("whsec", push.as_bytes())?;
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("x-github-event", "push")
                .header("x-hub-signature-256", sig)
                .body(Body::from(push))?,
        )
        .await?;
    let parsed: serde_json::Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    let check_id = Uuid::parse_str(parsed["runId"].as_str().ok_or("missing check runId")?)?;
    while rx.try_recv().is_ok() {}

    mock_gh
        .fail_repo_private
        .lock()
        .await
        .insert("owner/flaky-deploy".to_owned());
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::JobFinished {
                run_id: check_id,
                conclusion: RunConclusion::Success,
                summary: "ok".to_owned(),
                duration_ms: 10,
                artifacts: Vec::new(),
            },
        )
        .await;

    // Deploy must be queued (not lost) and not dispatched while GitHub is failing.
    while let Ok(msg) = rx.try_recv() {
        assert!(!matches!(msg, BrokerToWorker::DispatchJob(_)));
    }
    let queued = state
        .store
        .list_runs_by_status(RunStatus::Queued, true, 10)?;
    assert_eq!(
        queued.len(),
        1,
        "post-check deploy must remain queued on transient error"
    );
    assert!(queued[0].record.is_deploy);
    let deploy_id = queued[0].record.id;

    // Once GitHub recovers, scheduling dispatches the queued deploy.
    mock_gh.fail_repo_private.lock().await.clear();
    state.schedule_pending().await;
    let mut deploy_dispatched = false;
    while let Ok(msg) = rx.try_recv() {
        if let BrokerToWorker::DispatchJob(job) = msg
            && job.run_id == deploy_id
        {
            deploy_dispatched = true;
        }
    }
    assert!(
        deploy_dispatched,
        "deploy must dispatch once GitHub recovers"
    );

    // 2. Missing-secret deploy whose repo flipped public cancels without updating GitHub Check Run.
    let mut pub_deploy = queued[0].clone();
    let pub_deploy_id = Uuid::new_v4();
    pub_deploy.record.id = pub_deploy_id;
    pub_deploy.record.repo_full_name = "owner/went-public-missing-secret".to_owned();
    pub_deploy.record.concurrency_group = "owner/went-public-missing-secret:main".to_owned();
    pub_deploy.record.status = RunStatus::Queued;
    pub_deploy.record.conclusion = None;
    pub_deploy.record.assigned_worker = None;
    pub_deploy.record.started_at = None;
    pub_deploy.record.finished_at = None;
    pub_deploy.record.summary = None;
    pub_deploy.record.check_run_id = Some(909);
    pub_deploy.deploy_secrets = vec!["MISSING_SECRET".to_owned()];
    state.store.insert_run(&pub_deploy)?;
    mock_gh
        .public_repos
        .lock()
        .await
        .insert("owner/went-public-missing-secret".to_owned());
    let updates_before = mock_gh.updated_check_runs.lock().await.len();
    state.schedule_pending().await;
    let stored_pub = state
        .store
        .get_run(pub_deploy_id)?
        .ok_or("pub_deploy missing")?;
    assert_eq!(stored_pub.record.status, RunStatus::Completed);
    assert_eq!(stored_pub.record.conclusion, Some(RunConclusion::Cancelled));
    assert!(
        stored_pub
            .record
            .summary
            .as_deref()
            .is_some_and(|s| s.contains("public")),
        "expected public-policy cancellation, got {:?}",
        stored_pub.record.summary
    );
    assert_eq!(
        mock_gh.updated_check_runs.lock().await.len(),
        updates_before,
        "must not post a missing-secret failure update to a repo that went public"
    );

    // 3. Check finishing for an installation removed from the allowlist skips post-check deploy & Check Run.
    let tmp2 = TempDir::new()?;
    let mock_gh2 = Arc::new(MockGitHubClient::new());
    let mut cfg_open = BrokerConfig::default()
        .with_db_path(tmp2.path().join("broker.db"))
        .with_artifacts_dir(tmp2.path().join("artifacts"))
        .with_public_url("https://ci.example.com")
        .with_admin_plaintext_token("admin-tok")
        .with_require_admin_auth(true)
        .with_secrets_key_path(&key_path)
        .with_github(GitHubAppConfig {
            app_id: 1,
            private_key_pem: "unused".to_owned(),
            private_key_pem_path: None,
            webhook_secret: "whsec".to_owned(),
            api_base_url: "https://api.github.com".to_owned(),
            allowed_installation_ids: Vec::new(),
        });
    cfg_open.normalize_and_validate()?;
    let state_open = Arc::new(BrokerState::new(
        cfg_open,
        Store::open(&tmp2.path().join("broker.db"))?,
        mock_gh2.clone(),
    )?);
    let (tx_open, mut rx_open) = mpsc::unbounded_channel();
    let conn_open = state_open
        .handle_worker_connect("vps-1".to_owned(), tx_open)
        .await;
    state_open
        .handle_worker_message(
            "vps-1",
            conn_open,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 2),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;
    while rx_open.try_recv().is_ok() {}
    mock_gh2
        .set_config("owner/removed-inst", "sha-2", &raw_cfg)
        .await;
    let push_99 = serde_json::json!({
        "ref": "refs/heads/main",
        "after": "sha-2",
        "installation": { "id": 99 },
        "repository": { "full_name": "owner/removed-inst", "private": true, "default_branch": "main" }
    })
    .to_string();
    let sig_99 = sign_webhook("whsec", push_99.as_bytes())?;
    let resp = build_router(Arc::clone(&state_open))
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("x-github-event", "push")
                .header("x-hub-signature-256", sig_99)
                .body(Body::from(push_99))?,
        )
        .await?;
    let parsed_99: serde_json::Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    let check_99_id = Uuid::parse_str(parsed_99["runId"].as_str().ok_or("missing runId")?)?;
    drop(state_open);

    // Restart broker with tighter allowlist [42] while installation 99's check is running.
    let mut cfg_tight = BrokerConfig::default()
        .with_db_path(tmp2.path().join("broker.db"))
        .with_artifacts_dir(tmp2.path().join("artifacts"))
        .with_public_url("https://ci.example.com")
        .with_admin_plaintext_token("admin-tok")
        .with_require_admin_auth(true)
        .with_secrets_key_path(&key_path)
        .with_github(GitHubAppConfig {
            app_id: 1,
            private_key_pem: "unused".to_owned(),
            private_key_pem_path: None,
            webhook_secret: "whsec".to_owned(),
            api_base_url: "https://api.github.com".to_owned(),
            allowed_installation_ids: vec![42],
        });
    cfg_tight.normalize_and_validate()?;
    let state_tight = Arc::new(BrokerState::new(
        cfg_tight,
        Store::open(&tmp2.path().join("broker.db"))?,
        mock_gh2.clone(),
    )?);
    let (tx_tight, mut rx_tight) = mpsc::unbounded_channel();
    let conn_tight = state_tight
        .handle_worker_connect("vps-1".to_owned(), tx_tight)
        .await;
    state_tight
        .handle_worker_message(
            "vps-1",
            conn_tight,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 2),
                guard_state: WorkerGuardState::Ready,
                active_runs: vec![ci_router_protocol::routing::ActiveRunSummary {
                    run_id: check_99_id,
                    repo: "owner/removed-inst".to_owned(),
                    ref_name: "main".to_owned(),
                    tier: JobTier::Light,
                    current_step: Some("echo ok".to_owned()),
                    step_index: 0,
                    total_steps: 1,
                    started_at: Utc::now(),
                }],
            },
        )
        .await;
    while rx_tight.try_recv().is_ok() {}
    let created_before = mock_gh2.created_check_runs.lock().await.len();
    state_tight
        .handle_worker_message(
            "vps-1",
            conn_tight,
            WorkerToBroker::JobFinished {
                run_id: check_99_id,
                conclusion: RunConclusion::Success,
                summary: "ok".to_owned(),
                duration_ms: 10,
                artifacts: Vec::new(),
            },
        )
        .await;
    assert_eq!(
        mock_gh2.created_check_runs.lock().await.len(),
        created_before,
        "unallowlisted installation must not create a post-check deploy Check Run"
    );
    assert!(
        state_tight
            .store
            .list_runs_by_status(RunStatus::Queued, true, 10)?
            .is_empty(),
        "unallowlisted installation must not enqueue a post-check deploy"
    );
    Ok(())
}
