use super::*;
use ci_router_protocol::routing::ActiveRunSummary;
use ci_router_protocol::wire::DispatchJobPayload;
use serde_json::{Value, json};

const REPO: &str = "owner/app";
const WEBHOOK_SECRET: &str = "whsec";
const ADMIN: Option<&str> = Some("admin-tok");
const REPO_VALUE: &str = "canary-repo-scoped-value";
const GLOBAL_VALUE: &str = "canary-global-value";

/// Broker with a mocked GitHub, a notify hub and one connected worker.
struct Harness {
    tmp: TempDir,
    gh: Arc<MockGitHubClient>,
    state: Arc<BrokerState>,
    app: axum::Router,
    rx: mpsc::UnboundedReceiver<BrokerToWorker>,
    conn: Uuid,
    alerts: Arc<Mutex<Vec<Value>>>,
    notify_server: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.notify_server.abort();
    }
}

pub(super) fn write_key_file(path: &std::path::Path) -> TestResult {
    std::fs::write(path, crate::generate_key_hex()?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn deploy_config(extra: Value) -> TestResult<String> {
    let mut config = json!({
        "steps": ["run-check"],
        "deploy": { "steps": ["run-deploy"], "secrets": ["TOKEN"] }
    });
    let (Some(target), Value::Object(extra)) = (config.as_object_mut(), extra) else {
        return Err("extra config must be an object".into());
    };
    target.extend(extra);
    Ok(config.to_string())
}

impl Harness {
    async fn new() -> TestResult<Self> {
        Self::with_key(true).await
    }

    async fn with_key(has_key: bool) -> TestResult<Self> {
        let tmp = TempDir::new()?;
        let key_path = tmp.path().join("secrets.key");
        if has_key {
            write_key_file(&key_path)?;
        }

        let alerts = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&alerts);
        let notify_app = axum::Router::new().route(
            "/v1/notify",
            axum::routing::post(move |body: String| async move {
                if let Ok(alert) = serde_json::from_str(&body) {
                    sink.lock().await.push(alert);
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let notify_url = format!("http://{}/v1/notify", listener.local_addr()?);
        let notify_server = tokio::spawn(async move {
            let _ = axum::serve(listener, notify_app).await;
        });

        let mut cfg = BrokerConfig::default()
            .with_db_path(tmp.path().join("broker.db"))
            .with_artifacts_dir(tmp.path().join("artifacts"))
            .with_public_url("https://ci.example.test")
            .with_worker_plaintext_token("vps-1", "tok-vps-1")
            .with_admin_plaintext_token("admin-tok")
            .with_secrets_key_path(key_path)
            .with_notify_hub(NotifyHubConfig {
                url: notify_url,
                token: "notify-tok".to_owned(),
                topic: "ci-router".to_owned(),
            })
            .with_github(GitHubAppConfig {
                app_id: 1,
                private_key_pem: "unused-in-mock".to_owned(),
                private_key_pem_path: None,
                webhook_secret: WEBHOOK_SECRET.to_owned(),
                api_base_url: "https://api.github.com".to_owned(),
                allowed_installation_ids: Vec::new(),
            });
        cfg.normalize_and_validate()?;

        let gh = Arc::new(MockGitHubClient::new());
        let store = Store::open(&cfg.db_path)?;
        let state = Arc::new(BrokerState::new(cfg, store, gh.clone())?);
        let app = build_router(Arc::clone(&state));
        let (tx, rx) = mpsc::unbounded_channel();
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
        Ok(Self {
            tmp,
            gh,
            state,
            app,
            rx,
            conn,
            alerts,
            notify_server,
        })
    }

    async fn call(&self, request: Request<Body>) -> TestResult<(StatusCode, String)> {
        let resp = self.app.clone().oneshot(request).await?;
        let status = resp.status();
        Ok((status, String::from_utf8(read_body_bytes(resp).await?)?))
    }

    async fn api(
        &self,
        method: Method,
        uri: &str,
        token: Option<&str>,
        body: impl ToString,
    ) -> TestResult<(StatusCode, String)> {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        self.call(request.body(Body::from(body.to_string()))?).await
    }

    async fn set_secret(&self, scope: &str, name: &str, value: &str) -> TestResult {
        let body = json!({ "scope": scope, "name": name, "value": value });
        let (status, body) = self.api(Method::PUT, "/api/secrets", ADMIN, body).await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        Ok(())
    }

    /// Sends a signed webhook for the private test repository and returns the response body.
    async fn webhook(&self, event: &str, mut payload: Value) -> TestResult<Value> {
        payload["installation"] = json!({ "id": 7 });
        payload["repository"] = json!({
            "full_name": REPO,
            "private": true,
            "default_branch": "main",
            "clone_url": format!("https://github.com/{REPO}.git")
        });
        let payload = payload.to_string();
        let request = Request::builder()
            .method(Method::POST)
            .uri("/webhooks/github")
            .header("x-github-event", event)
            .header(
                "x-hub-signature-256",
                sign_webhook(WEBHOOK_SECRET, payload.as_bytes())?,
            )
            .body(Body::from(payload))?;
        let (status, body) = self.call(request).await?;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        Ok(serde_json::from_str(&body)?)
    }

    async fn push(&self, git_ref: &str, sha: &str) -> TestResult<Value> {
        self.webhook(
            "push",
            json!({
                "ref": git_ref,
                "after": sha,
                "head_commit": { "id": sha, "tree_id": format!("tree-{sha}") }
            }),
        )
        .await
    }

    async fn push_main(&self, sha: &str, config: &str) -> TestResult {
        self.gh.set_config(REPO, sha, config).await;
        self.gh.set_config(REPO, "main", config).await;
        assert_eq!(
            self.push("refs/heads/main", sha).await?["status"],
            "enqueued"
        );
        Ok(())
    }

    async fn pull_request(&self, sha: &str, head_ref: &str) -> TestResult {
        let repo = json!({ "full_name": REPO, "private": true });
        let body = self
            .webhook(
                "pull_request",
                json!({
                    "action": "opened",
                    "pull_request": {
                        "number": 7,
                        "head": { "sha": sha, "ref": head_ref, "repo": repo },
                        "base": { "sha": "base", "ref": "main", "repo": repo }
                    }
                }),
            )
            .await?;
        assert_eq!(body["status"], "enqueued");
        Ok(())
    }

    /// Everything sent to the worker since the last call. Dispatch happens before the triggering
    /// call returns, so nothing can still be in flight.
    fn received(&mut self) -> Vec<BrokerToWorker> {
        std::iter::from_fn(|| self.rx.try_recv().ok()).collect()
    }

    fn dispatched(&mut self) -> Vec<DispatchJobPayload> {
        self.received()
            .into_iter()
            .filter_map(|msg| match msg {
                BrokerToWorker::DispatchJob(job) => Some(*job),
                _ => None,
            })
            .collect()
    }

    fn only_dispatch(&mut self) -> TestResult<DispatchJobPayload> {
        let jobs = self.dispatched();
        let [job] = jobs.as_slice() else {
            return Err(format!("expected one dispatched job, got {jobs:?}").into());
        };
        Ok(job.clone())
    }

    fn assert_nothing_dispatched(&mut self, why: &str) {
        let jobs = self.dispatched();
        assert!(jobs.is_empty(), "{why}: {jobs:?}");
    }

    /// Connects another worker, or reconnects one, that reports `active` runs.
    async fn connect(
        &self,
        worker_id: &str,
        active: &[Uuid],
    ) -> (mpsc::UnboundedReceiver<BrokerToWorker>, Uuid) {
        let (tx, rx) = mpsc::unbounded_channel();
        let conn = self
            .state
            .handle_worker_connect(worker_id.to_owned(), tx)
            .await;
        let active_runs = active
            .iter()
            .map(|run_id| ActiveRunSummary {
                run_id: *run_id,
                repo: REPO.to_owned(),
                ref_name: "main".to_owned(),
                tier: JobTier::Light,
                current_step: None,
                step_index: 0,
                total_steps: 1,
                started_at: Utc::now(),
            })
            .collect();
        let hello = WorkerToBroker::Hello {
            capabilities: sample_capabilities(worker_id, 4),
            guard_state: WorkerGuardState::Ready,
            active_runs,
        };
        self.state
            .handle_worker_message(worker_id, conn, hello)
            .await;
        (rx, conn)
    }

    async fn finish(&self, run_id: Uuid, conclusion: RunConclusion) {
        self.state
            .handle_worker_message(
                "vps-1",
                self.conn,
                WorkerToBroker::JobFinished {
                    run_id,
                    conclusion,
                    summary: "done".to_owned(),
                    duration_ms: 5,
                    artifacts: Vec::new(),
                },
            )
            .await;
    }

    /// Passes the pending check run and returns the deploy it dispatched.
    async fn pass_check(&mut self) -> TestResult<DispatchJobPayload> {
        let check = self.only_dispatch()?;
        assert!(!check.is_deploy);
        assert!(check.secret_env.is_empty());
        self.finish(check.run_id, RunConclusion::Success).await;
        let deploy = self.only_dispatch()?;
        assert!(deploy.is_deploy);
        assert_eq!(deploy.commit_sha, check.commit_sha);
        Ok(deploy)
    }

    fn deploy_runs(&self) -> TestResult<Vec<RunRecord>> {
        let mut runs = Vec::new();
        for status in [RunStatus::Queued, RunStatus::Running, RunStatus::Completed] {
            runs.extend(
                self.state
                    .store
                    .list_runs_by_status(status, true, 100)?
                    .into_iter()
                    .map(|stored| stored.record)
                    .filter(|run| run.is_deploy),
            );
        }
        Ok(runs)
    }

    fn deploy_for(&self, sha: &str) -> TestResult<RunRecord> {
        self.deploy_runs()?
            .into_iter()
            .find(|run| run.commit_sha == sha)
            .ok_or_else(|| format!("no deploy run for {sha}").into())
    }
}

#[tokio::test]
async fn main_push_deploys_after_check_with_repo_secret_over_global() -> TestResult {
    let mut h = Harness::new().await?;
    h.set_secret("*", "TOKEN", GLOBAL_VALUE).await?;
    h.set_secret("*", "SHARED", GLOBAL_VALUE).await?;
    h.set_secret("Owner/App", "TOKEN", REPO_VALUE).await?;
    h.set_secret("owner/other", "SHARED", "canary-other-repo")
        .await?;
    let config = deploy_config(json!({
        "env": { "CHECK_ONLY": "1" },
        "deploy": {
            "steps": ["run-deploy"],
            "secrets": ["TOKEN", "SHARED"],
            "env": { "MODE": "prod" }
        }
    }))?;

    h.push_main("sha-fail", &config).await?;
    let check = h.only_dispatch()?;
    h.finish(check.run_id, RunConclusion::Failure).await;
    h.assert_nothing_dispatched("a failed check must not deploy");

    h.push_main("sha-1", &config).await?;
    let deploy = h.pass_check().await?;
    assert_eq!(deploy.steps, ["run-deploy"]);
    assert_eq!(deploy.check_name, "ci-router / check / deploy");
    assert_eq!(deploy.event_kind, Some(TriggerKind::Push));
    assert_eq!(deploy.env.keys().collect::<Vec<_>>(), ["MODE"]);
    assert_eq!(deploy.secret_env.len(), 2);
    assert_eq!(deploy.secret_env["TOKEN"], REPO_VALUE);
    assert_eq!(deploy.secret_env["SHARED"], GLOBAL_VALUE);

    let run_uri = format!("/api/runs/{}", deploy.run_id);
    for uri in [run_uri.as_str(), "/api/snapshot", "/api/runs?limit=50"] {
        let (status, body) = h.api(Method::GET, uri, ADMIN, "").await?;
        assert_eq!(status, StatusCode::OK);
        assert!(!body.contains("canary"), "{uri}");
    }
    assert!(!format!("{deploy:?}").contains("canary"));
    for entry in std::fs::read_dir(h.tmp.path())? {
        let path = entry?.path();
        if path.is_file() {
            let bytes = std::fs::read(&path)?;
            assert!(!bytes.windows(6).any(|w| w == b"canary"), "{path:?}");
        }
    }

    h.finish(deploy.run_id, RunConclusion::Success).await;
    h.assert_nothing_dispatched("a finished deploy must not deploy again");
    Ok(())
}

#[tokio::test]
async fn tested_tree_skip_still_deploys() -> TestResult {
    let mut h = Harness::new().await?;
    h.set_secret("*", "TOKEN", GLOBAL_VALUE).await?;
    let config = deploy_config(json!({ "testedTreeSkip": true }))?;
    h.gh.set_config(REPO, "sha-pr", &config).await;
    h.gh.set_head(REPO, "sha-pr", "sha-pr", "tree-sha-merge")
        .await;

    h.pull_request("sha-pr", "feat/x").await?;
    let check = h.only_dispatch()?;
    h.finish(check.run_id, RunConclusion::Success).await;
    h.assert_nothing_dispatched("a pull request must not deploy");

    h.push_main("sha-merge", &config).await?;
    let deploy = h.only_dispatch()?;
    assert!(deploy.is_deploy, "the check itself must be skipped");
    assert_eq!(deploy.secret_env["TOKEN"], GLOBAL_VALUE);
    Ok(())
}

#[tokio::test]
async fn pull_requests_schedules_and_unlisted_branches_never_deploy() -> TestResult {
    let mut h = Harness::new().await?;
    h.set_secret("*", "TOKEN", GLOBAL_VALUE).await?;
    // The commit under test allows its own branch; the default branch's config does not.
    let hostile = deploy_config(json!({
        "events": { "push": { "branches": ["main", "feat/x"] } },
        "deploy": {
            "steps": ["exfiltrate"],
            "secrets": ["TOKEN"],
            "branches": ["main", "feat/x"]
        }
    }))?;
    h.gh.set_config(REPO, "sha-evil", &hostile).await;
    h.gh.set_config(REPO, "main", &deploy_config(json!({}))?)
        .await;

    for head_ref in ["feat/x", "main"] {
        h.pull_request("sha-evil", head_ref).await?;
        let check = h.only_dispatch()?;
        assert!(!check.is_deploy && check.secret_env.is_empty());
        h.finish(check.run_id, RunConclusion::Success).await;
        h.assert_nothing_dispatched("a pull request must not deploy");
    }

    h.push("refs/heads/feat/x", "sha-evil").await?;
    let check = h.only_dispatch()?;
    assert!(check.secret_env.is_empty());
    h.finish(check.run_id, RunConclusion::Success).await;
    h.assert_nothing_dispatched("a branch must not authorize its own deploy");

    let cfg = CiConfig::parse_and_validate(&hostile)?;
    let deploy = cfg.deploy.as_ref().ok_or("deploy block missing")?;
    for (kind, pr_number) in [
        (TriggerKind::PullRequest, Some(7)),
        (TriggerKind::Schedule, None),
    ] {
        let ctx = TriggerContext {
            kind,
            branch: "main".to_owned(),
            default_branch: None,
            is_draft: false,
            changed_files: None,
        };
        if let EventResolution::Run(plan) = cfg.resolve(&ctx)? {
            assert!(plan.pending_deploy.is_none(), "{kind:?}");
        }
        let mut armed_check = sample_plan(false)?;
        armed_check.pending_deploy = Some(deploy.clone());
        for (plan, accepted) in [
            (deploy.plan("check", "hash".to_owned())?, false),
            (armed_check, true),
        ] {
            let result = h
                .state
                .enqueue_run(EnqueueRequest {
                    repo_full_name: REPO.to_owned(),
                    installation_id: Some(7),
                    event_kind: kind,
                    ref_name: "main".to_owned(),
                    pr_number,
                    is_draft: false,
                    trusted_for_tested_tree: false,
                    default_branch: Some("main".to_owned()),
                    commit_sha: "sha-evil".to_owned(),
                    tree_sha: None,
                    base_sha: None,
                    clone_url: format!("https://github.com/{REPO}.git"),
                    plan,
                    target_override: None,
                })
                .await;
            assert_eq!(result.is_ok(), accepted, "{kind:?}");
            if let Ok(run) = result {
                assert!(h.only_dispatch()?.secret_env.is_empty());
                h.finish(run.id, RunConclusion::Success).await;
            }
            h.assert_nothing_dispatched("only pushes and admins may deploy");
        }
    }
    assert!(h.deploy_runs()?.is_empty());

    // Once the default branch allows the ref, the same push deploys.
    h.gh.set_config(REPO, "main", &hostile).await;
    h.push("refs/heads/feat/x", "sha-evil").await?;
    assert_eq!(h.pass_check().await?.checkout_ref, "feat/x");
    Ok(())
}

#[tokio::test]
async fn missing_secret_or_key_fails_the_deploy_by_name_and_alerts() -> TestResult {
    let mut h = Harness::new().await?;
    h.set_secret("*", "TOKEN", GLOBAL_VALUE).await?;
    let config = deploy_config(json!({
        "deploy": { "steps": ["run-deploy"], "secrets": ["TOKEN", "ABSENT_KEY"] }
    }))?;
    h.push_main("sha-1", &config).await?;
    let check = h.only_dispatch()?;
    h.finish(check.run_id, RunConclusion::Success).await;
    h.assert_nothing_dispatched("a deploy without its secrets must not start");

    let failed = h.deploy_for("sha-1")?;
    assert_eq!(failed.conclusion, Some(RunConclusion::Failure));
    let summary = failed.summary.clone().unwrap_or_default();
    assert!(summary.contains("ABSENT_KEY"), "{summary}");
    assert!(!summary.contains("TOKEN") && !summary.contains("canary"));

    let updates = h.gh.updated_check_runs.lock().await.clone();
    let (_, _, last) = updates.last().ok_or("check run must be updated")?;
    assert_eq!(last.conclusion, Some(CheckRunConclusion::Failure));
    wait_for_alerts(&h.alerts, 1).await;
    let alerts = h.alerts.lock().await.clone();
    assert_eq!(alerts.len(), 1);
    let alert = alerts[0].to_string();
    assert!(alert.contains("Deploy failed: owner/app"), "{alert}");
    assert!(!alert.contains("canary"));

    // Adding the secret and re-running recovers.
    h.set_secret(REPO, "ABSENT_KEY", REPO_VALUE).await?;
    let uri = format!("/api/runs/{}/rerun", failed.id);
    let (status, _) = h.api(Method::POST, &uri, ADMIN, "{}").await?;
    assert!(status.is_success());
    let deploy = h.only_dispatch()?;
    assert_eq!(deploy.secret_env["ABSENT_KEY"], REPO_VALUE);

    let mut keyless = Harness::with_key(false).await?;
    let body = json!({ "scope": "*", "name": "TOKEN", "value": "v" });
    let (status, _) = keyless
        .api(Method::PUT, "/api/secrets", ADMIN, body)
        .await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    keyless
        .push_main("sha-2", &deploy_config(json!({}))?)
        .await?;
    let check = keyless.only_dispatch()?;
    keyless.finish(check.run_id, RunConclusion::Success).await;
    keyless.assert_nothing_dispatched("no master key, no deploy");
    let summary = keyless.deploy_for("sha-2")?.summary.unwrap_or_default();
    assert!(summary.contains("no secrets master key"), "{summary}");
    Ok(())
}

#[tokio::test]
async fn running_deploy_is_never_cancelled_and_only_the_newest_waits() -> TestResult {
    let mut h = Harness::new().await?;
    h.set_secret("*", "TOKEN", GLOBAL_VALUE).await?;
    let config = deploy_config(json!({ "concurrency": "cancel-in-progress" }))?;

    h.push_main("sha-1", &config).await?;
    let first = h.pass_check().await?;
    let (mut checks_rx, checks_conn) = h.connect("mac-1", &[]).await;
    for sha in ["sha-2", "sha-3"] {
        h.push_main(sha, &config).await?;
        let check = std::iter::from_fn(|| checks_rx.try_recv().ok())
            .find_map(|msg| match msg {
                BrokerToWorker::DispatchJob(job) => Some(*job),
                _ => None,
            })
            .ok_or("the check must run on the other worker")?;
        assert!(!check.is_deploy);
        let finished = WorkerToBroker::JobFinished {
            run_id: check.run_id,
            conclusion: RunConclusion::Success,
            summary: "done".to_owned(),
            duration_ms: 5,
            artifacts: Vec::new(),
        };
        h.state
            .handle_worker_message("mac-1", checks_conn, finished)
            .await;
        assert!(
            !h.received().iter().any(|msg| matches!(
                msg,
                BrokerToWorker::CancelJob { .. } | BrokerToWorker::DispatchJob(_)
            )),
            "{sha} must wait for the running deploy"
        );
    }
    assert_eq!(h.deploy_for("sha-1")?.status, RunStatus::Running);
    assert_eq!(
        h.deploy_for("sha-2")?.conclusion,
        Some(RunConclusion::Cancelled)
    );
    assert_eq!(h.deploy_for("sha-3")?.status, RunStatus::Queued);

    h.finish(first.run_id, RunConclusion::Success).await;
    let newest = h.only_dispatch()?;
    assert_eq!(newest.commit_sha, "sha-3");
    h.finish(newest.run_id, RunConclusion::Success).await;

    // Re-running the first commit's check must not roll production back.
    let old_check = h
        .state
        .store
        .list_runs_by_status(RunStatus::Completed, true, 100)?
        .into_iter()
        .find(|run| run.record.commit_sha == "sha-1" && !run.record.is_deploy)
        .ok_or("first check missing")?;
    let rerun = h.state.rerun(old_check.record.id).await?;
    assert_eq!(h.only_dispatch()?.run_id, rerun.id);
    h.finish(rerun.id, RunConclusion::Success).await;
    h.assert_nothing_dispatched("a stale commit must not deploy over a newer one");
    Ok(())
}

#[tokio::test]
async fn only_tags_allowed_by_the_default_branch_deploy() -> TestResult {
    let mut h = Harness::new().await?;
    h.set_secret("*", "TOKEN", GLOBAL_VALUE).await?;
    let tag_config = deploy_config(json!({
        "deploy": { "steps": ["run-deploy"], "secrets": ["TOKEN"], "branches": ["main", "v*"] }
    }))?;
    h.gh.set_config(REPO, "sha-rel", &tag_config).await;
    h.gh.set_config(REPO, "main", &deploy_config(json!({}))?)
        .await;
    let ignored = h.push("refs/tags/v1.0", "sha-rel").await?;
    assert_eq!(ignored["status"], "ignored");

    h.gh.set_config(REPO, "main", &tag_config).await;
    for git_ref in [
        "refs/tags/nightly",
        "refs/heads/v1.0",
        "refs/heads/refs/tags/v1.0",
        "refs/notes/v1.0",
    ] {
        let ignored = h.push(git_ref, "sha-rel").await?;
        assert_eq!(ignored["status"], "ignored", "{git_ref}");
    }
    assert!(h.deploy_runs()?.is_empty());

    // For an annotated tag, `after` names the tag object and `head_commit` the commit.
    h.webhook(
        "push",
        json!({
            "ref": "refs/tags/v1.0",
            "after": "tag-object",
            "head_commit": { "id": "sha-rel" }
        }),
    )
    .await?;
    let deploy = h.pass_check().await?;
    assert_eq!(deploy.commit_sha, "sha-rel");
    assert_eq!(deploy.checkout_ref, "refs/tags/v1.0");
    assert_eq!(deploy.secret_env["TOKEN"], GLOBAL_VALUE);
    Ok(())
}

#[tokio::test]
async fn rerequested_check_only_repeats_a_deploy_a_push_authorized() -> TestResult {
    let mut h = Harness::new().await?;
    h.set_secret("*", "TOKEN", GLOBAL_VALUE).await?;
    let config = deploy_config(json!({}))?;
    h.gh.set_config(REPO, "sha-unpushed", &config).await;
    let rerequest = |sha: &str| {
        json!({
            "action": "rerequested",
            "check_run": {
                "head_sha": sha,
                "check_suite": { "head_sha": sha, "head_branch": "main" }
            }
        })
    };

    // GitHub sends no head branch for a commit from a fork.
    let forked = h
        .webhook(
            "check_run",
            json!({
                "action": "rerequested",
                "check_run": {
                    "head_sha": "sha-unpushed",
                    "check_suite": { "head_sha": "sha-unpushed" }
                }
            }),
        )
        .await?;
    assert_eq!(forked["reason"], "rerequest missing branch or pull request");
    // A fork branch may share the default branch's name, so the name alone proves nothing.
    for main_head in [None, Some("sha-other")] {
        if let Some(sha) = main_head {
            h.gh.set_head(REPO, "main", sha, "tree").await;
        }
        let untrusted = h.webhook("check_run", rerequest("sha-unpushed")).await?;
        assert_eq!(untrusted["status"], "ignored");
    }
    h.assert_nothing_dispatched("fork commits must not run");

    h.gh.set_head(REPO, "main", "sha-unpushed", "tree").await;
    h.webhook("check_run", rerequest("sha-unpushed")).await?;
    let check = h.only_dispatch()?;
    assert_eq!(check.checkout_ref, "main");
    h.finish(check.run_id, RunConclusion::Success).await;
    h.assert_nothing_dispatched("this commit was never pushed to main");

    h.push_main("sha-pushed", &config).await?;
    let deploy = h.pass_check().await?;
    h.finish(deploy.run_id, RunConclusion::Success).await;
    h.webhook("check_run", rerequest("sha-pushed")).await?;
    assert_eq!(h.pass_check().await?.commit_sha, "sha-pushed");
    Ok(())
}

#[tokio::test]
async fn rerequest_honors_deploy_revocation_on_the_default_branch() -> TestResult {
    let mut h = Harness::new().await?;
    h.set_secret("*", "TOKEN", GLOBAL_VALUE).await?;
    let with_staging = deploy_config(json!({
        "events": { "push": { "branches": ["main", "staging"] } },
        "deploy": {
            "steps": ["run-deploy"],
            "secrets": ["TOKEN"],
            "branches": ["main", "staging"]
        }
    }))?;
    let main_only = deploy_config(json!({}))?;
    let disabled = deploy_config(json!({
        "deploy": { "steps": ["run-deploy"], "secrets": ["TOKEN"], "enabled": false }
    }))?;

    for (branch, sha, revoked) in [
        ("staging", "sha-staging", &main_only),
        ("main", "sha-main", &disabled),
    ] {
        h.gh.set_config(REPO, sha, &with_staging).await;
        h.gh.set_config(REPO, "main", &with_staging).await;
        h.push(&format!("refs/heads/{branch}"), sha).await?;
        let deploy = h.pass_check().await?;
        h.finish(deploy.run_id, RunConclusion::Success).await;
        let rerequest = json!({
            "action": "rerequested",
            "check_run": {
                "head_sha": sha,
                "check_suite": { "head_sha": sha, "head_branch": branch }
            }
        });

        h.webhook("check_run", rerequest.clone()).await?;
        let repeated = h.pass_check().await?;
        assert_eq!(repeated.checkout_ref, branch, "still allowed");
        h.finish(repeated.run_id, RunConclusion::Success).await;

        let deploys_before = h.deploy_runs()?.len();
        h.gh.set_config(REPO, "main", revoked).await;
        h.webhook("check_run", rerequest).await?;
        let check = h.only_dispatch()?;
        assert!(!check.is_deploy && check.secret_env.is_empty());
        h.finish(check.run_id, RunConclusion::Success).await;
        h.assert_nothing_dispatched("a revoked branch must not deploy");
        assert_eq!(h.deploy_runs()?.len(), deploys_before, "{branch}");
    }
    Ok(())
}

#[tokio::test]
async fn deploy_without_after_check_starts_at_push_and_keeps_the_check_secret_free() -> TestResult {
    let mut h = Harness::new().await?;
    h.set_secret("*", "TOKEN", GLOBAL_VALUE).await?;
    let config = deploy_config(json!({
        "pathsIgnore": ["docs/**"],
        "deploy": { "steps": ["run-deploy"], "secrets": ["TOKEN"], "afterCheck": false }
    }))?;
    h.push_main("sha-1", &config).await?;
    let deploy = h.only_dispatch()?;
    assert!(deploy.is_deploy && deploy.secret_env.len() == 1);
    h.finish(deploy.run_id, RunConclusion::Success).await;
    let check = h.only_dispatch()?;
    assert!(!check.is_deploy && check.secret_env.is_empty());
    h.finish(check.run_id, RunConclusion::Success).await;
    h.assert_nothing_dispatched("the commit already deployed");

    h.gh.set_config(REPO, "sha-docs", &config).await;
    let ignored = h
        .webhook(
            "push",
            json!({
                "ref": "refs/heads/main",
                "after": "sha-docs",
                "commits": [{ "id": "sha-docs", "modified": ["docs/a.md"] }]
            }),
        )
        .await?;
    assert_eq!(ignored["status"], "ignored");
    h.assert_nothing_dispatched("ignored paths must not deploy");
    Ok(())
}

#[tokio::test]
async fn admin_trigger_deploys_and_other_triggers_never_arm_one() -> TestResult {
    let mut h = Harness::new().await?;
    h.set_secret("*", "TOKEN", GLOBAL_VALUE).await?;
    let trigger = |extra: Value| -> TestResult<Value> {
        let mut body = json!({
            "repoFullName": REPO,
            "refName": "main",
            "commitSha": "sha-1",
            "cloneUrl": format!("https://github.com/{REPO}.git"),
            "config": serde_json::from_str::<Value>(&deploy_config(json!({}))?)?
        });
        let (Some(target), Value::Object(extra)) = (body.as_object_mut(), extra) else {
            return Err("extra must be an object".into());
        };
        target.extend(extra);
        Ok(body)
    };

    for token in [None, Some("wrong")] {
        let body = trigger(json!({ "deploy": true }))?;
        let (status, _) = h.api(Method::POST, "/api/trigger", token, body).await?;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    for bad in [
        json!({ "deploy": true, "eventKind": "push" }),
        json!({ "deploy": true, "eventKind": "pull_request" }),
        json!({ "deploy": true, "eventKind": "schedule" }),
        json!({ "deploy": true, "config": { "steps": ["run-check"] } }),
    ] {
        let (status, body) = h
            .api(Method::POST, "/api/trigger", ADMIN, trigger(bad)?)
            .await?;
        assert!(status.is_client_error(), "{status} {body}");
    }
    h.assert_nothing_dispatched("rejected triggers must not run");

    let (status, _) = h
        .api(
            Method::POST,
            "/api/trigger",
            ADMIN,
            trigger(json!({ "eventKind": "push" }))?,
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED);
    let check = h.only_dispatch()?;
    h.finish(check.run_id, RunConclusion::Success).await;
    h.assert_nothing_dispatched("only a verified push arms a deploy");

    // A GitHub deploy trigger without any known installation is rejected.
    let (status, _) = h
        .api(
            Method::POST,
            "/api/trigger",
            ADMIN,
            trigger(json!({ "deploy": true }))?,
        )
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    h.assert_nothing_dispatched("GitHub deploy without installation must not run");

    // Once a verified push records the private installation, manual deploy succeeds with a token.
    h.push_main(
        "sha-0",
        &deploy_config(json!({ "deploy": { "enabled": false } }))?,
    )
    .await?;
    let prior = h.only_dispatch()?;
    h.finish(prior.run_id, RunConclusion::Success).await;

    let (status, _) = h
        .api(
            Method::POST,
            "/api/trigger",
            ADMIN,
            trigger(json!({ "deploy": true }))?,
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED);
    let deploy = h.only_dispatch()?;
    assert!(deploy.is_deploy);
    assert_eq!(deploy.event_kind, Some(TriggerKind::Manual));
    assert_eq!(deploy.steps, ["run-deploy"]);
    assert_eq!(deploy.secret_env["TOKEN"], GLOBAL_VALUE);
    assert!(deploy.clone_token.is_some());
    Ok(())
}

#[tokio::test]
async fn secrets_api_requires_admin_and_never_returns_values() -> TestResult {
    let h = Harness::new().await?;
    let put = json!({ "scope": "Owner/App", "name": "TOKEN", "value": REPO_VALUE });
    let delete = json!({ "scope": "owner/app", "name": "TOKEN" });
    for token in [None, Some("wrong"), Some("tok-vps-1")] {
        for (method, body) in [
            (Method::GET, &Value::Null),
            (Method::PUT, &put),
            (Method::DELETE, &delete),
        ] {
            let (status, _) = h.api(method, "/api/secrets", token, body).await?;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
    }
    assert!(h.state.list_secrets(None)?.is_empty());

    let (status, stored) = h.api(Method::PUT, "/api/secrets", ADMIN, &put).await?;
    assert_eq!(status, StatusCode::OK);
    h.set_secret("*", "SHARED", GLOBAL_VALUE).await?;
    let (_, all) = h.api(Method::GET, "/api/secrets", ADMIN, "").await?;
    let (_, scoped) = h
        .api(Method::GET, "/api/secrets?scope=owner%2FAPP", ADMIN, "")
        .await?;
    for body in [&stored, &all, &scoped] {
        assert!(!body.contains("canary"), "{body}");
    }
    let all: Value = serde_json::from_str(&all)?;
    assert_eq!(all["secrets"].as_array().map(Vec::len), Some(2));
    let scoped: Value = serde_json::from_str(&scoped)?;
    let entry = &scoped["secrets"][0];
    assert_eq!(scoped["secrets"].as_array().map(Vec::len), Some(1));
    let mut fields: Vec<_> = entry.as_object().ok_or("entry")?.keys().collect();
    fields.sort();
    assert_eq!(fields, ["name", "scope", "updatedAt"]);
    assert_eq!(entry["scope"], "owner/app");

    for bad in [
        json!({ "scope": "owner/app", "name": "PATH", "value": REPO_VALUE }),
        json!({ "scope": "owner/app", "name": "CI_ROUTER_X", "value": REPO_VALUE }),
        json!({ "scope": "owner/app", "name": "lower", "value": REPO_VALUE }),
        json!({ "scope": "no-slash", "name": "TOKEN", "value": REPO_VALUE }),
        json!({ "scope": "*", "name": "TOKEN", "value": "" }),
        json!({ "scope": "*", "name": "TOKEN", "value": format!("{REPO_VALUE}\0") }),
        json!({ "scope": "*", "name": "TOKEN", "value": { "nested": REPO_VALUE } }),
        json!({ "scope": "*", "name": REPO_VALUE, "value": 5 }),
    ] {
        let (status, body) = h.api(Method::PUT, "/api/secrets", ADMIN, &bad).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(!body.contains("canary"), "{body}");
    }

    let (status, _) = h
        .api(Method::DELETE, "/api/secrets", ADMIN, &delete)
        .await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = h
        .api(Method::DELETE, "/api/secrets", ADMIN, &delete)
        .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(h.state.list_secrets(None)?.len(), 1);
    Ok(())
}

#[test]
fn secret_store_requires_admin_auth_and_a_valid_key() -> TestResult {
    let tmp = TempDir::new()?;
    let key_path = tmp.path().join("secrets.key");
    let open = |cfg: BrokerConfig| -> TestResult<bool> {
        let cfg = cfg
            .with_db_path(tmp.path().join("broker.db"))
            .with_secrets_key_path(&key_path);
        let store = Store::open(&cfg.db_path)?;
        Ok(BrokerState::new(cfg, store, Arc::new(NoopGitHubClient)).is_ok())
    };
    assert!(open(BrokerConfig::default())?, "an absent key is optional");
    write_key_file(&key_path)?;
    assert!(!open(BrokerConfig::default())?, "secrets need admin auth");
    let with_admin = || BrokerConfig::default().with_admin_plaintext_token("admin-tok");
    assert!(open(with_admin())?);
    std::fs::write(&key_path, "too short")?;
    assert!(!open(with_admin())?, "a malformed key must fail startup");
    Ok(())
}

#[tokio::test]
async fn runs_table_from_an_older_release_is_migrated() -> TestResult {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("broker.db");
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;
    let run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: REPO.to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: None,
            commit_sha: "sha-old".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: String::new(),
            plan: sample_plan(false)?,
            target_override: None,
        })
        .await?;
    drop(state);
    rusqlite::Connection::open(&db_path)?.execute_batch(
        "ALTER TABLE runs DROP COLUMN is_deploy;
         ALTER TABLE runs DROP COLUMN deploy_secrets_json;
         ALTER TABLE runs DROP COLUMN pending_deploy_json;
         DROP TABLE repo_secrets;",
    )?;

    let store = Store::open(&db_path)?;
    let old = store.get_run(run.id)?.ok_or("run lost in migration")?;
    assert!(!old.record.is_deploy);
    assert!(old.deploy_secrets.is_empty() && old.pending_deploy.is_none());
    assert!(store.list_secrets(None)?.is_empty());
    Ok(())
}

#[tokio::test]
async fn default_branch_limits_secrets_and_check_gating_of_other_refs() -> TestResult {
    let mut h = Harness::new().await?;
    h.set_secret("*", "TOKEN", GLOBAL_VALUE).await?;
    h.set_secret("*", "PROD_KEY", REPO_VALUE).await?;
    let config = |secrets: &[&str], after_check: bool| {
        deploy_config(json!({ "deploy": {
            "steps": ["run-deploy"],
            "secrets": secrets,
            "branches": ["main", "v*"],
            "afterCheck": after_check
        } }))
    };
    h.gh.set_config(REPO, "main", &config(&["TOKEN"], true)?)
        .await;
    for (sha, hostile) in [
        ("sha-secrets", config(&["TOKEN", "PROD_KEY"], true)?),
        ("sha-ungated", config(&["TOKEN"], false)?),
    ] {
        h.gh.set_config(REPO, sha, &hostile).await;
        let response = h.push("refs/tags/v1", sha).await?;
        assert_eq!(response["status"], "ignored", "{sha}");
    }
    h.assert_nothing_dispatched("the default branch does not permit these deploys");

    h.gh.set_config(REPO, "sha-ok", &config(&["TOKEN"], true)?)
        .await;
    h.push("refs/tags/v1", "sha-ok").await?;
    assert_eq!(h.pass_check().await?.commit_sha, "sha-ok");
    Ok(())
}

#[tokio::test]
async fn dashboard_rerun_drops_a_deploy_the_default_branch_no_longer_permits() -> TestResult {
    let mut h = Harness::new().await?;
    h.set_secret("*", "TOKEN", GLOBAL_VALUE).await?;
    let config = deploy_config(json!({}))?;
    h.push_main("sha-1", &config).await?;
    let check = h.only_dispatch()?;
    h.finish(check.run_id, RunConclusion::Failure).await;

    let policies = [
        None,
        Some(deploy_config(json!({
            "deploy": { "steps": ["x"], "secrets": ["TOKEN"], "enabled": false }
        }))?),
        Some(deploy_config(
            json!({ "deploy": { "steps": ["x"], "secrets": ["OTHER"] } }),
        )?),
        Some("not json".to_owned()),
    ];
    for policy in policies {
        match &policy {
            Some(policy) => h.gh.set_config(REPO, "main", policy).await,
            None => h.gh.clear_config(REPO, "main").await,
        }
        let rerun = h.state.rerun(check.run_id).await?;
        assert_eq!(h.only_dispatch()?.run_id, rerun.id);
        h.finish(rerun.id, RunConclusion::Success).await;
        h.assert_nothing_dispatched(&format!("denied by {policy:?}"));
    }

    h.gh.set_config(REPO, "main", &config).await;
    h.state.rerun(check.run_id).await?;
    assert_eq!(h.pass_check().await?.commit_sha, "sha-1");
    Ok(())
}

#[tokio::test]
async fn delayed_older_push_does_not_roll_back_an_immediate_deploy() -> TestResult {
    let mut h = Harness::new().await?;
    h.set_secret("*", "TOKEN", GLOBAL_VALUE).await?;
    let config = deploy_config(json!({
        "events": { "push": { "enabled": false } },
        "deploy": { "steps": ["run-deploy"], "secrets": ["TOKEN"], "afterCheck": false }
    }))?;
    h.push_main("sha-old", &config).await?;
    let first = h.only_dispatch()?;
    h.finish(first.run_id, RunConclusion::Success).await;
    h.gh.set_head(REPO, "main", "sha-new", "tree").await;
    h.push_main("sha-new", &config).await?;
    let newer = h.only_dispatch()?;
    h.finish(newer.run_id, RunConclusion::Success).await;

    let redelivered = h.push("refs/heads/main", "sha-old").await?;
    assert_eq!(redelivered["status"], "ignored");
    assert_eq!(redelivered["reason"], "a newer commit already deployed");
    h.assert_nothing_dispatched("an old push must not roll production back");

    // Moving the branch back on purpose still deploys.
    h.gh.set_head(REPO, "main", "sha-old", "tree").await;
    h.push("refs/heads/main", "sha-old").await?;
    assert_eq!(h.only_dispatch()?.commit_sha, "sha-old");
    Ok(())
}

#[tokio::test]
async fn a_deploy_gets_its_worker_to_itself_and_is_not_starved() -> TestResult {
    let mut h = Harness::new().await?;
    h.set_secret("*", "TOKEN", GLOBAL_VALUE).await?;
    let check_request = |n: u64| -> TestResult<EnqueueRequest> {
        Ok(EnqueueRequest {
            repo_full_name: format!("owner/other-{n}"),
            installation_id: None,
            event_kind: TriggerKind::Manual,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: None,
            commit_sha: format!("sha-other-{n}"),
            tree_sha: None,
            base_sha: None,
            clone_url: format!("https://github.com/owner/other-{n}.git"),
            plan: sample_plan(false)?,
            target_override: None,
        })
    };

    let busy = h.state.enqueue_run(check_request(1)?).await?;
    assert_eq!(h.only_dispatch()?.run_id, busy.id);
    let immediate = deploy_config(json!({
        "events": { "push": { "enabled": false } },
        "deploy": { "steps": ["run-deploy"], "secrets": ["TOKEN"], "afterCheck": false }
    }))?;
    h.push_main("sha-1", &immediate).await?;
    h.assert_nothing_dispatched("a deploy waits for an idle worker");
    let later = h.state.enqueue_run(check_request(2)?).await?;
    h.assert_nothing_dispatched("later runs must not starve the waiting deploy");

    h.finish(busy.id, RunConclusion::Success).await;
    let deploy = h.only_dispatch()?;
    assert!(deploy.is_deploy, "the deploy starts alone");
    h.finish(deploy.run_id, RunConclusion::Success).await;
    assert_eq!(h.only_dispatch()?.run_id, later.id);
    Ok(())
}

#[tokio::test]
async fn deploy_survives_a_short_disconnect_and_blocks_the_next_one() -> TestResult {
    let mut h = Harness::new().await?;
    h.set_secret("*", "TOKEN", GLOBAL_VALUE).await?;
    let config = deploy_config(json!({
        "events": { "push": { "enabled": false } },
        "deploy": { "steps": ["run-deploy"], "secrets": ["TOKEN"], "afterCheck": false }
    }))?;
    h.push_main("sha-1", &config).await?;
    let deploy = h.only_dispatch()?;

    let start = Utc::now();
    h.state.handle_worker_disconnect("vps-1", h.conn).await;
    let (mut other_rx, _) = h.connect("mac-1", &[]).await;
    h.gh.set_head(REPO, "main", "sha-2", "tree").await;
    h.push_main("sha-2", &config).await?;
    h.state
        .expire_disconnected_deploys(start + Duration::seconds(50))
        .await;
    assert_eq!(h.deploy_for("sha-1")?.status, RunStatus::Running);
    assert_eq!(h.deploy_for("sha-2")?.status, RunStatus::Queued);

    // Reconnecting with the deploy still active keeps it, however much time passes.
    let (rx, conn) = h.connect("vps-1", &[deploy.run_id]).await;
    (h.rx, h.conn) = (rx, conn);
    h.state
        .expire_disconnected_deploys(start + Duration::minutes(10))
        .await;
    assert_eq!(h.deploy_for("sha-1")?.status, RunStatus::Running);

    h.state.handle_worker_disconnect("vps-1", h.conn).await;
    h.state
        .expire_disconnected_deploys(Utc::now() + Duration::seconds(61))
        .await;
    assert_eq!(
        h.deploy_for("sha-1")?.conclusion,
        Some(RunConclusion::Failure)
    );
    let second = std::iter::from_fn(|| other_rx.try_recv().ok()).find_map(|msg| match msg {
        BrokerToWorker::DispatchJob(job) => Some(job.commit_sha),
        _ => None,
    });
    assert_eq!(second.as_deref(), Some("sha-2"));

    // A worker that comes back later is told to stop the deploy that was given up on.
    let (mut rx, _) = h.connect("vps-1", &[deploy.run_id]).await;
    let cancelled = std::iter::from_fn(|| rx.try_recv().ok()).any(
        |msg| matches!(msg, BrokerToWorker::CancelJob { run_id, .. } if run_id == deploy.run_id),
    );
    assert!(cancelled);
    Ok(())
}

#[tokio::test]
async fn deploy_missing_after_reconnect_fails_and_orphans_from_a_restart_expire() -> TestResult {
    let mut h = Harness::new().await?;
    h.set_secret("*", "TOKEN", GLOBAL_VALUE).await?;
    let config = deploy_config(json!({
        "events": { "push": { "enabled": false } },
        "deploy": { "steps": ["run-deploy"], "secrets": ["TOKEN"], "afterCheck": false }
    }))?;
    h.push_main("sha-1", &config).await?;
    h.only_dispatch()?;
    h.state.handle_worker_disconnect("vps-1", h.conn).await;
    let (rx, conn) = h.connect("vps-1", &[]).await;
    (h.rx, h.conn) = (rx, conn);
    assert_eq!(
        h.deploy_for("sha-1")?.conclusion,
        Some(RunConclusion::Failure)
    );

    h.gh.set_head(REPO, "main", "sha-2", "tree").await;
    h.push_main("sha-2", &config).await?;
    h.only_dispatch()?;
    // A restarted broker has never seen the worker, only the running deploy in its database.
    let restarted = BrokerState::new(
        h.state.config.clone(),
        h.state.store.clone(),
        Arc::clone(&h.gh) as Arc<dyn GitHubClient>,
    )?;
    let start = Utc::now();
    restarted.expire_disconnected_deploys(start).await;
    assert_eq!(h.deploy_for("sha-2")?.status, RunStatus::Running);
    restarted
        .expire_disconnected_deploys(start + Duration::seconds(60))
        .await;
    assert_eq!(
        h.deploy_for("sha-2")?.conclusion,
        Some(RunConclusion::Failure)
    );
    Ok(())
}

#[tokio::test]
async fn deploy_defaults_to_non_main_default_branch() -> TestResult {
    let mut h = Harness::new().await?;
    h.set_secret("*", "TOKEN", GLOBAL_VALUE).await?;
    let config = deploy_config(json!({
        "deploy": { "steps": ["run-deploy"], "secrets": ["TOKEN"] }
    }))?;
    h.gh.set_config(REPO, "sha-master", &config).await;
    h.gh.set_config(REPO, "master", &config).await;
    h.gh.set_head(REPO, "heads/master", "sha-master", "tree-master")
        .await;

    async fn send_webhook(h: &Harness, event: &str, payload: Value) -> TestResult<Value> {
        let body = payload.to_string();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/webhooks/github")
            .header("x-github-event", event)
            .header(
                "x-hub-signature-256",
                sign_webhook(WEBHOOK_SECRET, body.as_bytes())?,
            )
            .body(Body::from(body))?;
        let (status, resp) = h.call(req).await?;
        assert_eq!(status, StatusCode::ACCEPTED, "{resp}");
        Ok(serde_json::from_str(&resp)?)
    }

    // Push to `main` on a `master`-default repo must be ignored and must not deploy.
    let ignored = send_webhook(
        &h,
        "push",
        json!({
            "ref": "refs/heads/main",
            "after": "sha-master",
            "head_commit": { "id": "sha-master", "tree_id": "tree-master" },
            "installation": { "id": 7 },
            "repository": {
                "full_name": REPO,
                "private": true,
                "default_branch": "master",
                "clone_url": format!("https://github.com/{REPO}.git")
            }
        }),
    )
    .await?;
    assert_eq!(ignored["status"], "ignored");
    h.assert_nothing_dispatched("push to main on master-default repo must not run");

    // Push to `master` runs check, then dispatches deploy after check succeeds.
    let enqueued = send_webhook(
        &h,
        "push",
        json!({
            "ref": "refs/heads/master",
            "after": "sha-master",
            "head_commit": { "id": "sha-master", "tree_id": "tree-master" },
            "installation": { "id": 7 },
            "repository": {
                "full_name": REPO,
                "private": true,
                "default_branch": "master",
                "clone_url": format!("https://github.com/{REPO}.git")
            }
        }),
    )
    .await?;
    assert_eq!(enqueued["status"], "enqueued");
    let check = h.only_dispatch()?;
    assert!(!check.is_deploy);
    h.finish(check.run_id, RunConclusion::Success).await;
    let deploy = h.only_dispatch()?;
    assert!(deploy.is_deploy);
    assert_eq!(
        deploy.secret_env.get("TOKEN").map(String::as_str),
        Some(GLOBAL_VALUE)
    );
    h.finish(deploy.run_id, RunConclusion::Success).await;

    // A rerequest omitting `default_branch` falls back to the stored origin default branch.
    let rereq = send_webhook(
        &h,
        "check_suite",
        json!({
            "action": "rerequested",
            "installation": { "id": 7 },
            "repository": {
                "full_name": REPO,
                "private": true,
                "clone_url": format!("https://github.com/{REPO}.git")
            },
            "check_suite": {
                "head_sha": "sha-master",
                "head_branch": "master",
                "pull_requests": []
            }
        }),
    )
    .await?;
    assert_eq!(rereq["status"], "enqueued");
    let check2 = h.only_dispatch()?;
    assert!(!check2.is_deploy);
    h.finish(check2.run_id, RunConclusion::Success).await;
    let deploy2 = h.only_dispatch()?;
    assert!(deploy2.is_deploy);
    Ok(())
}
