use crate::config::{
    BrokerConfig, GitHubAppConfig, GitHubBillingConfig, NotifyHubConfig, sha256_hex,
};
use crate::github::{
    BoxFuture, CheckRunConclusion, CheckRunStatus, CheckRunUpdate, CommitHead, FailureLogContext,
    GitHubClient, GitHubError, NoopGitHubClient, PullRequestInfo, build_check_run_update,
    extract_failure_excerpt, fetch_pr_files_from_api, parse_github_billing_usage,
    verify_webhook_signature,
};
use crate::server::{build_router, build_router_with_ui};
use crate::state::{BrokerState, EnqueueRequest};
use crate::store::{RepoScheduleRecord, Store};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use chrono::{Datelike, Duration, TimeZone, Utc};
use ci_router_protocol::PROTOCOL_VERSION;
use ci_router_protocol::config::{CiConfig, EventResolution, JobTier, TriggerContext, TriggerKind};
use ci_router_protocol::routing::{
    PriorityOrder, WorkerArch, WorkerCapabilities, WorkerGuardState, WorkerOs, WorkerVitals,
};
use ci_router_protocol::wire::{
    ArtifactMeta, BrokerToWorker, DashboardSnapshot, HealthResponse, LogLineRecord, LogStream,
    RunConclusion, RunRecord, RunStatus, WorkerControlMode, WorkerToBroker,
};
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::sync::{Mutex, mpsc};
use tokio_tungstenite::tungstenite::Message as ClientWsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tower::ServiceExt;
use uuid::Uuid;

mod deploy;
mod security;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;
type PrFilesMap = HashMap<(String, u64), Option<Vec<String>>>;
type MintTokenHook = (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>);

struct MockGitHubClient {
    configs: Mutex<HashMap<(String, String), String>>,
    pr_files: Mutex<PrFilesMap>,
    pull_requests: Mutex<HashMap<(String, u64), PullRequestInfo>>,
    heads: Mutex<HashMap<(String, String), CommitHead>>,
    public_repos: Mutex<HashSet<String>>,
    fail_repo_private: Mutex<HashSet<String>>,
    created_check_runs: Mutex<Vec<(String, CheckRunUpdate)>>,
    updated_check_runs: Mutex<Vec<(String, u64, CheckRunUpdate)>>,
    dispatched_workflows: Mutex<Vec<(String, String, String)>>,
    next_check_id: Mutex<u64>,
    mint_token_hook: Mutex<Option<MintTokenHook>>,
    /// Pauses one workflow dispatch, then fails it if the flag is set.
    dispatch_hook: Mutex<Option<(MintTokenHook, bool)>>,
}

impl MockGitHubClient {
    fn new() -> Self {
        Self {
            configs: Mutex::new(HashMap::new()),
            pr_files: Mutex::new(HashMap::new()),
            pull_requests: Mutex::new(HashMap::new()),
            heads: Mutex::new(HashMap::new()),
            public_repos: Mutex::new(HashSet::new()),
            fail_repo_private: Mutex::new(HashSet::new()),
            created_check_runs: Mutex::new(Vec::new()),
            updated_check_runs: Mutex::new(Vec::new()),
            dispatched_workflows: Mutex::new(Vec::new()),
            next_check_id: Mutex::new(100),
            mint_token_hook: Mutex::new(None),
            dispatch_hook: Mutex::new(None),
        }
    }

    async fn set_config(&self, repo: &str, sha: &str, json: &str) {
        self.configs
            .lock()
            .await
            .insert((repo.to_owned(), sha.to_owned()), json.to_owned());
    }

    async fn clear_config(&self, repo: &str, sha: &str) {
        self.configs
            .lock()
            .await
            .remove(&(repo.to_owned(), sha.to_owned()));
    }

    async fn set_pr_files(&self, repo: &str, pr: u64, files: Vec<String>) {
        self.pr_files
            .lock()
            .await
            .insert((repo.to_owned(), pr), Some(files));
    }

    async fn set_pull_request(&self, repo: &str, pr: PullRequestInfo) {
        self.pull_requests
            .lock()
            .await
            .insert((repo.to_owned(), pr.number), pr);
    }

    async fn set_head(&self, repo: &str, git_ref: &str, commit_sha: &str, tree_sha: &str) {
        self.heads.lock().await.insert(
            (repo.to_owned(), git_ref.to_owned()),
            CommitHead {
                commit_sha: commit_sha.to_owned(),
                tree_sha: tree_sha.to_owned(),
            },
        );
    }

    async fn set_mint_token_hook(
        &self,
        entered: Arc<tokio::sync::Notify>,
        proceed: Arc<tokio::sync::Notify>,
    ) {
        *self.mint_token_hook.lock().await = Some((entered, proceed));
    }
}

impl GitHubClient for MockGitHubClient {
    fn fetch_ci_config<'a>(
        &'a self,
        _installation_id: u64,
        repo_full_name: &'a str,
        commit_sha: &'a str,
    ) -> BoxFuture<'a, Result<Option<String>, GitHubError>> {
        Box::pin(async move {
            let map = self.configs.lock().await;
            Ok(map
                .get(&(repo_full_name.to_owned(), commit_sha.to_owned()))
                .cloned())
        })
    }

    fn fetch_pr_files<'a>(
        &'a self,
        _installation_id: u64,
        repo_full_name: &'a str,
        pr_number: u64,
    ) -> BoxFuture<'a, Result<Option<Vec<String>>, GitHubError>> {
        Box::pin(async move {
            let map = self.pr_files.lock().await;
            Ok(map
                .get(&(repo_full_name.to_owned(), pr_number))
                .cloned()
                .unwrap_or_else(|| Some(Vec::new())))
        })
    }

    fn fetch_pull_request<'a>(
        &'a self,
        _installation_id: u64,
        repo_full_name: &'a str,
        pr_number: u64,
    ) -> BoxFuture<'a, Result<PullRequestInfo, GitHubError>> {
        Box::pin(async move {
            let map = self.pull_requests.lock().await;
            map.get(&(repo_full_name.to_owned(), pr_number))
                .cloned()
                .ok_or_else(|| GitHubError::Parse("pull request not mocked".to_owned()))
        })
    }

    fn fetch_branch_head<'a>(
        &'a self,
        _installation_id: u64,
        repo_full_name: &'a str,
        branch: &'a str,
    ) -> BoxFuture<'a, Result<CommitHead, GitHubError>> {
        Box::pin(async move {
            let map = self.heads.lock().await;
            let branch = branch.strip_prefix("heads/").unwrap_or(branch);
            map.get(&(repo_full_name.to_owned(), branch.to_owned()))
                .cloned()
                .ok_or_else(|| GitHubError::Parse("head not mocked".to_owned()))
        })
    }

    fn fetch_repo_private<'a>(
        &'a self,
        _installation_id: u64,
        repo_full_name: &'a str,
    ) -> BoxFuture<'a, Result<bool, GitHubError>> {
        Box::pin(async move {
            if self.fail_repo_private.lock().await.contains(repo_full_name) {
                return Err(GitHubError::Parse(
                    "simulated fetch_repo_private error".to_owned(),
                ));
            }
            Ok(!self.public_repos.lock().await.contains(repo_full_name))
        })
    }

    fn mint_clone_token<'a>(
        &'a self,
        _installation_id: u64,
        _repo_full_name: &'a str,
    ) -> BoxFuture<'a, Result<String, GitHubError>> {
        Box::pin(async move {
            let hook = self.mint_token_hook.lock().await.take();
            if let Some((entered, proceed)) = hook {
                entered.notify_one();
                proceed.notified().await;
            }
            Ok("ghs_mock_readonly_clone_token".to_owned())
        })
    }

    fn create_check_run<'a>(
        &'a self,
        _installation_id: u64,
        repo_full_name: &'a str,
        payload: CheckRunUpdate,
    ) -> BoxFuture<'a, Result<u64, GitHubError>> {
        Box::pin(async move {
            let mut id_guard = self.next_check_id.lock().await;
            *id_guard += 1;
            let id = *id_guard;
            drop(id_guard);
            self.created_check_runs
                .lock()
                .await
                .push((repo_full_name.to_owned(), payload));
            Ok(id)
        })
    }

    fn update_check_run<'a>(
        &'a self,
        _installation_id: u64,
        repo_full_name: &'a str,
        check_run_id: u64,
        payload: CheckRunUpdate,
    ) -> BoxFuture<'a, Result<(), GitHubError>> {
        Box::pin(async move {
            self.updated_check_runs.lock().await.push((
                repo_full_name.to_owned(),
                check_run_id,
                payload,
            ));
            Ok(())
        })
    }

    fn trigger_workflow_dispatch<'a>(
        &'a self,
        _installation_id: u64,
        repo_full_name: &'a str,
        workflow: &'a str,
        git_ref: &'a str,
    ) -> BoxFuture<'a, Result<(), GitHubError>> {
        Box::pin(async move {
            let hook = self.dispatch_hook.lock().await.take();
            if let Some(((entered, proceed), fail)) = hook {
                entered.notify_one();
                proceed.notified().await;
                if fail {
                    return Err(GitHubError::Parse("dispatch failed".to_owned()));
                }
            }
            self.dispatched_workflows.lock().await.push((
                repo_full_name.to_owned(),
                workflow.to_owned(),
                git_ref.to_owned(),
            ));
            Ok(())
        })
    }
}

fn sign_webhook(secret: &str, body: &[u8]) -> Result<String, Box<dyn Error + Send + Sync>> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())?;
    mac.update(body);
    Ok(format!(
        "sha256={}",
        hex::encode(mac.finalize().into_bytes())
    ))
}

/// Private half of the static, test-only RSA-2048 key in [`test_jwks`].
fn test_rsa_pem() -> String {
    let pem_body = concat!(
        "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCraoV4jils+Rh9\n",
        "4GLxrT9x5G/vV+I8AGewQv4R63zmLV+5I/8nwm/4AUsPjEfDRLDoYPNV/u0RgKJM\n",
        "0CvTIF3ehZ5ZoWmJ+oIOLkqRFXJHfVyPpJ8M9vMxdo2yjV5rmM6KRnrGbfIq0pyG\n",
        "OD23f9PJQXbIkhZbgjXuBFDOFnqeCW4soMfyml/GvRYtXB5rsugfaf8z1ErvDDc0\n",
        "VDDzW31OxFr5gPrhmBXa5mNVU9vqZHzYs7pyHfWT7MKv4d8LzlRfAeT8uR3pGSVC\n",
        "6OMsV7KASPH/VGZ40JeHGDC3eFJ9EMA63Eat+Dl0ZnAgkiDYdzW8tLmRXzDkbEvJ\n",
        "gt2SLsSJAgMBAAECggEBAJHgtDe1XCHGFwbA19NuqeimDHB2rSx898D0Mj5T1tYY\n",
        "VTc9IB7ZBOrdRuCzdDsEkT0hjNRpf5z+iKCwJCunhtshgXIrwKJQ0y94S7MOulOG\n",
        "pygDY+vnmW1FxC7oyirtPxBEDKYj2QyCcfxzjmpEWZsToB/u2yIDPRwTBiVs0er9\n",
        "G71N7Q4np/PZgaWTY9tzHxiOQt+YTA3cz/qC6dU8I8Pyv3aj1Rcf4w2OD8EGsZjq\n",
        "VyxE1nuo6Ar7ddCDL1BrWyE3XVO0iVXyAjhy9veGSTqivtZmgJPLoO/pmTSbTvLg\n",
        "TsKVdJ8+8tj+YLZRupCmuQ6tjQYc1lxi1sc7yxTV/nUCgYEA48w1+HXHEmstYQvZ\n",
        "hff7zKdyDb3epNY2XtNjl6jttw0rR/zPARtVsaLkpDhtBL3f66+AjT3x+aciUlbt\n",
        "PsTeCQnVuU2vR1DykZ4qwmhZLJ2InRmV/XEwhUkUo1V2F3479BkZ2lpuZ91WFVQt\n",
        "nuiuoVrWimareNwrS6KNWpdakIMCgYEAwKNcHbvJyVrpfIDV94fdmMmIJEqeoxuw\n",
        "4eWcVoOkymQ2sIGQ8UPE9EZlY+Kz3rLh2GZqymMioFmFlIDY+fyPA+CDuRo2Nuso\n",
        "7j+rVaB0/1yC4fZZVnrnLmnT8HZfUYI6nqsHLlD6pVsvk9OOPZ3o5RGUsKKGiEt7\n",
        "tNV/P3nSMQMCgYEA3Sw2LqG0AlcbfUEzFxb6XO8rFtqF5IezzIf0B5lWDMf1gPSd\n",
        "zBZNMqbU1fmPJ+5vDfedmgVN/rZe5ZFO0gX1CtOItl0N1PFsQyRNoeoMwvvFW7su\n",
        "3R9cG90j854ThaXj8hG4/z+UOLY3UYgkr0h93V5ENaaP0E38n3gZRJ71qJ8CgYBN\n",
        "zu37GImlqfHbFxLVm2w3NVenCPjQevPUGnEuRJgAI8AvRPYtbSkVXYXAdaYfUnOE\n",
        "e8Gwo6At0lrxI6YAOzHs5/dsgZjaT9vFd7QVruzy5AP9jwqAsr3D8nzniHhxrL9O\n",
        "rVgGLjE/LvilpfKzEqAqPhKn0c2zKYH7Ba0TD3qFzwKBgA24s2JvQ3mk+c8iACsb\n",
        "CW7KGlH0TKOIQLd7d8mGc7nVchQoY+yNVVSxVMthU0pSB63NnpxuTrjWy3avwTY1\n",
        "KLtn1G2d8hUpX0y8VWz8bqUairwQOSRaGuUg7MtVvC1WmrUVUzk1IfCWABuBHJtM\n",
        "gcWTJcwrPqCXAtg5zZSHSnMZ"
    );
    format!(
        "-----BEGIN PRIVATE {}-----\n{}\n-----END PRIVATE {}-----\n",
        "KEY", pem_body, "KEY"
    )
}

fn test_jwks() -> serde_json::Value {
    serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "kid": "cf-test-kid-1",
            "alg": "RS256",
            "use": "sig",
            "n": "q2qFeI4pbPkYfeBi8a0_ceRv71fiPABnsEL-Eet85i1fuSP_J8Jv-AFLD4xHw0Sw6GDzVf7tEYCiTNAr0yBd3oWeWaFpifqCDi5KkRVyR31cj6SfDPbzMXaNso1ea5jOikZ6xm3yKtKchjg9t3_TyUF2yJIWW4I17gRQzhZ6ngluLKDH8ppfxr0WLVwea7LoH2n_M9RK7ww3NFQw81t9TsRa-YD64ZgV2uZjVVPb6mR82LO6ch31k-zCr-HfC85UXwHk_Lkd6RklQujjLFeygEjx_1RmeNCXhxgwt3hSfRDAOtxGrfg5dGZwIJIg2Hc1vLS5kV8w5GxLyYLdki7EiQ",
            "e": "AQAB"
        }]
    })
}

fn sample_capabilities(id: &str, max_slots: u32) -> WorkerCapabilities {
    WorkerCapabilities {
        id: id.to_owned(),
        display_name: id.to_owned(),
        os: WorkerOs::Linux,
        arch: WorkerArch::X86_64,
        allowed_tiers: vec![JobTier::Light, JobTier::Heavy],
        max_slots,
        max_heavy_slots: 1,
        tools: vec!["rust".to_owned(), "node:24.2".to_owned(), "pnpm".to_owned()],
        version: "0.1.0".to_owned(),
    }
}

fn test_state_with_github(
    tmp: &TempDir,
    webhook_secret: Option<&str>,
    github: Arc<dyn GitHubClient>,
) -> TestResult<Arc<BrokerState>> {
    let mut cfg = BrokerConfig::default()
        .with_db_path(tmp.path().join("broker.db"))
        .with_artifacts_dir(tmp.path().join("artifacts"))
        .with_public_url("https://ci.example.com")
        .with_worker_plaintext_token("vps-1", "tok-vps-1")
        .with_worker_plaintext_token("mac-1", "tok-mac-1");
    if let Some(secret) = webhook_secret {
        cfg = cfg.with_github(GitHubAppConfig {
            app_id: 12345,
            private_key_pem: "unused-in-mock".to_owned(),
            private_key_pem_path: None,
            webhook_secret: secret.to_owned(),
            api_base_url: "https://api.github.com".to_owned(),
            allowed_installation_ids: Vec::new(),
        });
    }
    let store = Store::open(&cfg.db_path)?;
    Ok(Arc::new(BrokerState::new(cfg, store, github)?))
}

fn sample_plan(tested_tree_skip: bool) -> TestResult<ci_router_protocol::config::ResolvedPlan> {
    let raw = serde_json::json!({
        "steps": ["cargo test"],
        "testedTreeSkip": tested_tree_skip
    })
    .to_string();
    let cfg = CiConfig::parse_and_validate(&raw)?;
    match cfg.resolve(&TriggerContext {
        kind: TriggerKind::Manual,
        branch: "main".to_owned(),
        default_branch: None,
        is_draft: false,
        changed_files: None,
    })? {
        EventResolution::Run(p) => Ok(*p),
        EventResolution::Skip(r) => Err(format!("unexpected skip: {r}").into()),
    }
}

async fn read_body_bytes(resp: axum::response::Response) -> TestResult<Vec<u8>> {
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024).await?;
    Ok(bytes.to_vec())
}

#[test]
fn config_from_file_and_secret_redaction() -> TestResult {
    let tmp = TempDir::new()?;
    let cfg_path = tmp.path().join("broker.json");
    let token_hash = sha256_hex("super-secret-worker-token");
    std::fs::write(
        &cfg_path,
        serde_json::json!({
            "bindAddr": "127.0.0.1:43874",
            "publicUrl": "https://ci.example.com/",
            "dbPath": tmp.path().join("b.db"),
            "artifactsDir": tmp.path().join("art"),
            "workerTokens": { "vps-1": token_hash.to_uppercase() },
            "github": {
                "appId": 42,
                "privateKeyPem": "PRIVATE-KEY-SECRET-DATA",
                "webhookSecret": "WEBHOOK-SECRET-DATA"
            },
            "notifyHub": {
                "url": "https://notify.example.com/v1/notify",
                "token": "NOTIFY-SECRET-TOKEN",
                "topic": "ci"
            }
        })
        .to_string(),
    )?;

    let cfg = BrokerConfig::from_file(&cfg_path)?;
    assert_eq!(cfg.public_url, "https://ci.example.com");
    assert_eq!(cfg.log_retention_days, 14);
    assert_eq!(cfg.artifact_retention_days, 7);
    assert_eq!(cfg.max_artifacts_bytes, 2 * 1024 * 1024 * 1024);
    assert_eq!(cfg.worker_tokens.get("vps-1"), Some(&token_hash));

    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("PRIVATE-KEY-SECRET-DATA"));
    assert!(!dbg.contains("WEBHOOK-SECRET-DATA"));
    assert!(!dbg.contains("NOTIFY-SECRET-TOKEN"));
    assert!(!dbg.contains(&token_hash));

    let _ = NotifyHubConfig {
        url: "https://notify.example.com".to_owned(),
        token: "secret".to_owned(),
        topic: "ops".to_owned(),
    };
    Ok(())
}

#[test]
fn webhook_hmac_verification_works_and_rejects_bad_signatures() -> TestResult {
    let secret = "whsec_test_123456";
    let body = br#"{"zen":"keep it logically awesome"}"#;
    let valid_sig = sign_webhook(secret, body)?;

    assert!(verify_webhook_signature(secret, body, Some(&valid_sig)));
    assert!(!verify_webhook_signature(secret, body, None));
    assert!(!verify_webhook_signature(
        secret,
        body,
        Some("sha1=deadbeef")
    ));
    assert!(!verify_webhook_signature(
        secret,
        body,
        Some("sha256=not-hex")
    ));
    assert!(!verify_webhook_signature(
        "wrong-secret",
        body,
        Some(&valid_sig)
    ));
    assert!(!verify_webhook_signature(
        secret,
        b"tampered",
        Some(&valid_sig)
    ));
    assert!(!verify_webhook_signature("", body, Some(&valid_sig)));
    Ok(())
}

#[tokio::test]
async fn health_schema_and_ui_routes_work() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;
    let app = build_router_with_ui(state, "<html>custom-ui</html>");

    // Health
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/health").body(Body::empty())?)
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let health: HealthResponse = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    assert!(health.ok);
    assert!(health.db_ok);

    // Schema
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/schema/ci.v1.json")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let schema: serde_json::Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    assert!(schema.get("properties").is_some());

    // UI root and /runs/{id}
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty())?)
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        String::from_utf8(read_body_bytes(resp).await?)?,
        "<html>custom-ui</html>"
    );

    let run_url = format!("/runs/{}", Uuid::new_v4());
    let resp = app
        .oneshot(Request::builder().uri(&run_url).body(Body::empty())?)
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        String::from_utf8(read_body_bytes(resp).await?)?,
        "<html>custom-ui</html>"
    );
    Ok(())
}

#[tokio::test]
async fn webhook_rejects_public_repo_and_fork_pr_and_accepts_private_pr() -> TestResult {
    let tmp = TempDir::new()?;
    let secret = "webhook-secret";
    let mock_gh = Arc::new(MockGitHubClient::new());
    mock_gh
        .set_config(
            "owner/private-app",
            "sha-pr-1",
            r#"{"steps":["cargo check"],"testedTreeSkip":true}"#,
        )
        .await;
    mock_gh
        .set_pr_files("owner/private-app", 7, vec!["src/lib.rs".to_owned()])
        .await;
    mock_gh
        .set_head("owner/private-app", "sha-pr-1", "sha-pr-1", "tree-abc")
        .await;

    let state = test_state_with_github(&tmp, Some(secret), mock_gh.clone())?;
    let app = build_router(Arc::clone(&state));

    // 1. Bad signature -> 401
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("x-github-event", "push")
                .header("x-hub-signature-256", "sha256=0000")
                .body(Body::from("{}"))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Public repository push -> ignored, zero runs created
    let public_push = serde_json::json!({
        "ref": "refs/heads/main",
        "after": "sha-pub-1",
        "installation": { "id": 99 },
        "repository": { "full_name": "owner/public-repo", "private": false }
    })
    .to_string();
    let sig = sign_webhook(secret, public_push.as_bytes())?;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("x-github-event", "push")
                .header("x-hub-signature-256", sig)
                .body(Body::from(public_push))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let body: serde_json::Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    assert_eq!(body["status"], "ignored");
    assert!(
        state
            .store
            .list_runs_by_status(RunStatus::Queued, true, 10)?
            .is_empty()
    );

    // 3. Fork PR on private repository -> rejected, zero runs created
    let fork_pr = serde_json::json!({
        "action": "opened",
        "installation": { "id": 99 },
        "repository": { "full_name": "owner/private-app", "private": true },
        "pull_request": {
            "number": 7,
            "draft": false,
            "head": {
                "sha": "sha-pr-1",
                "ref": "feat/fork",
                "repo": { "full_name": "attacker/private-app", "private": true }
            },
            "base": {
                "sha": "sha-base",
                "ref": "main",
                "repo": { "full_name": "owner/private-app", "private": true }
            }
        }
    })
    .to_string();
    let sig = sign_webhook(secret, fork_pr.as_bytes())?;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("x-github-event", "pull_request")
                .header("x-hub-signature-256", sig)
                .body(Body::from(fork_pr))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let body: serde_json::Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    assert_eq!(body["status"], "ignored");
    assert!(
        state
            .store
            .list_runs_by_status(RunStatus::Queued, true, 10)?
            .is_empty()
    );

    // 4. Same-repo private PR -> enqueued + GitHub Check Run created
    let valid_pr = serde_json::json!({
        "action": "opened",
        "installation": { "id": 99 },
        "repository": {
            "full_name": "owner/private-app",
            "private": true,
            "clone_url": "https://github.com/owner/private-app.git"
        },
        "pull_request": {
            "number": 7,
            "draft": false,
            "head": {
                "sha": "sha-pr-1",
                "ref": "feat/ok",
                "repo": { "full_name": "owner/private-app", "private": true }
            },
            "base": {
                "sha": "sha-base",
                "ref": "main",
                "repo": { "full_name": "owner/private-app", "private": true }
            }
        }
    })
    .to_string();
    let sig = sign_webhook(secret, valid_pr.as_bytes())?;
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("x-github-event", "pull_request")
                .header("x-hub-signature-256", sig)
                .body(Body::from(valid_pr))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let body: serde_json::Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    assert_eq!(body["status"], "enqueued");
    assert!(body["runId"].as_str().is_some());

    let check_runs = mock_gh.created_check_runs.lock().await;
    assert_eq!(check_runs.len(), 1);
    assert_eq!(check_runs[0].1.status, CheckRunStatus::Queued);
    assert!(
        check_runs[0]
            .1
            .details_url
            .starts_with("https://ci.example.com/runs/")
    );
    Ok(())
}

#[tokio::test]
async fn tested_tree_skip_reuses_passing_non_draft_pr_and_ignores_draft_pr() -> TestResult {
    let tmp = TempDir::new()?;
    let mock_gh = Arc::new(MockGitHubClient::new());
    let state = test_state_with_github(&tmp, Some("sec"), mock_gh.clone())?;

    // Connect a worker
    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn_id = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    let _welcome = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 1),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;

    let plan = sample_plan(true)?;

    // 1. Draft PR succeeds -> must NOT populate tested_trees
    let draft_pr = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: Some(1),
            event_kind: TriggerKind::PullRequest,
            ref_name: "feat/draft".to_owned(),
            pr_number: Some(10),
            is_draft: true,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-draft".to_owned(),
            tree_sha: Some("tree-draft-1".to_owned()),
            base_sha: None,
            clone_url: "https://github.com/owner/app.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    assert_eq!(draft_pr.status, RunStatus::Running);
    let _dispatch = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::JobFinished {
                run_id: draft_pr.id,
                conclusion: RunConclusion::Success,
                summary: "ok".to_owned(),
                duration_ms: 100,
                artifacts: Vec::new(),
            },
        )
        .await;
    assert!(
        state
            .store
            .find_tested_tree("owner/app", "tree-draft-1", &plan.plan_hash)?
            .is_none()
    );

    // 2. Non-draft PR succeeds -> populates tested_trees
    let real_pr = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: Some(1),
            event_kind: TriggerKind::PullRequest,
            ref_name: "feat/ready".to_owned(),
            pr_number: Some(11),
            is_draft: false,
            trusted_for_tested_tree: true,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-pr-ready".to_owned(),
            tree_sha: Some("tree-shared-999".to_owned()),
            base_sha: None,
            clone_url: "https://github.com/owner/app.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    assert_eq!(real_pr.status, RunStatus::Running);
    let _dispatch = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::JobFinished {
                run_id: real_pr.id,
                conclusion: RunConclusion::Success,
                summary: "passed".to_owned(),
                duration_ms: 200,
                artifacts: Vec::new(),
            },
        )
        .await;

    // 3. Push to main with same tree_sha and plan_hash -> immediately Success, never dispatched!
    let push_run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: Some(1),
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-main-merge".to_owned(),
            tree_sha: Some("tree-shared-999".to_owned()),
            base_sha: None,
            clone_url: "https://github.com/owner/app.git".to_owned(),
            plan,
            target_override: None,
        })
        .await?;
    assert_eq!(push_run.status, RunStatus::Completed);
    assert_eq!(push_run.conclusion, Some(RunConclusion::Success));
    assert!(push_run.assigned_worker.is_none());
    let summary = push_run.summary.as_deref().unwrap_or("");
    assert!(summary.contains(&real_pr.id.to_string()));
    // Worker received nothing new
    assert!(rx.try_recv().is_err());

    let check_runs = mock_gh.created_check_runs.lock().await;
    let last_cr = check_runs.last().ok_or("expected check run")?;
    assert_eq!(last_cr.1.status, CheckRunStatus::Completed);
    assert_eq!(last_cr.1.conclusion, Some(CheckRunConclusion::Success));
    Ok(())
}

#[tokio::test]
async fn pr_cancel_in_progress_and_main_push_coalescing_serialization() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;

    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn_id = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    let _welcome = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 1),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;

    let plan = sample_plan(false)?;

    // --- PR cancel-in-progress ---
    let pr1 = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/repo".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::PullRequest,
            ref_name: "feat/x".to_owned(),
            pr_number: Some(5),
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: None,
            commit_sha: "sha-1".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/repo.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    assert_eq!(pr1.status, RunStatus::Running);
    let _dispatch_pr1 = rx.recv().await;

    // Second push to same PR cancels pr1 and dispatches pr2
    let pr2 = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/repo".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::PullRequest,
            ref_name: "feat/x".to_owned(),
            pr_number: Some(5),
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: None,
            commit_sha: "sha-2".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/repo.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;

    let pr1_after = state.store.get_run(pr1.id)?.ok_or("pr1 missing")?;
    assert_eq!(pr1_after.record.status, RunStatus::Completed);
    assert_eq!(pr1_after.record.conclusion, Some(RunConclusion::Cancelled));
    assert_eq!(pr2.status, RunStatus::Running);

    let cancel_msg = rx.recv().await.ok_or("expected CancelJob")?;
    assert!(matches!(
        cancel_msg,
        BrokerToWorker::CancelJob { run_id, .. } if run_id == pr1.id
    ));
    let dispatch_pr2 = rx.recv().await.ok_or("expected DispatchJob pr2")?;
    assert!(matches!(
        dispatch_pr2,
        BrokerToWorker::DispatchJob(ref p) if p.run_id == pr2.id
    ));

    // Finish pr2 so worker is idle
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::JobFinished {
                run_id: pr2.id,
                conclusion: RunConclusion::Success,
                summary: "ok".to_owned(),
                duration_ms: 50,
                artifacts: Vec::new(),
            },
        )
        .await;

    // --- Main push coalescing & serialization ---
    // Give worker 2 slots to prove push serialization (not just slot saturation!) keeps push2 queued.
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 2),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;

    let push1 = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/repo".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: None,
            commit_sha: "main-1".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/repo.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    assert_eq!(push1.status, RunStatus::Running);
    let _dispatch_push1 = rx.recv().await;

    // push2 arrives while push1 is running -> must remain Queued (not running even though worker has 2 slots)
    let push2 = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/repo".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: None,
            commit_sha: "main-2".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/repo.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    assert_eq!(push2.status, RunStatus::Queued);

    // push3 arrives -> cancels queued push2 (coalescing), does NOT cancel running push1!
    let push3 = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/repo".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: None,
            commit_sha: "main-3".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/repo.git".to_owned(),
            plan,
            target_override: None,
        })
        .await?;
    assert_eq!(push3.status, RunStatus::Queued);

    let push1_check = state.store.get_run(push1.id)?.ok_or("push1 missing")?;
    assert_eq!(push1_check.record.status, RunStatus::Running);

    let push2_check = state.store.get_run(push2.id)?.ok_or("push2 missing")?;
    assert_eq!(push2_check.record.status, RunStatus::Completed);
    assert_eq!(
        push2_check.record.conclusion,
        Some(RunConclusion::Cancelled)
    );

    // When push1 finishes, push3 immediately dispatches!
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::JobFinished {
                run_id: push1.id,
                conclusion: RunConclusion::Success,
                summary: "ok".to_owned(),
                duration_ms: 80,
                artifacts: Vec::new(),
            },
        )
        .await;
    let push3_after = state.store.get_run(push3.id)?.ok_or("push3 missing")?;
    assert_eq!(push3_after.record.status, RunStatus::Running);
    let dispatch_push3 = rx.recv().await.ok_or("expected dispatch push3")?;
    assert!(matches!(
        dispatch_push3,
        BrokerToWorker::DispatchJob(ref p) if p.run_id == push3.id
    ));
    Ok(())
}

#[tokio::test]
async fn worker_control_pause_drain_resume_and_force_cancel() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;
    let app = build_router(Arc::clone(&state));

    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn_id = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    let _welcome = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 2),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;

    // Pause via HTTP API
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/workers/vps-1/control")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"mode":"pause","reason":"maintenance"}"#))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let ctrl_msg = rx.recv().await.ok_or("expected SetControl")?;
    assert!(matches!(
        ctrl_msg,
        BrokerToWorker::SetControl {
            mode: WorkerControlMode::Pause,
            ..
        }
    ));

    // Enqueue a job while paused -> remains Queued with routing reason explaining paused
    let plan = sample_plan(false)?;
    let run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/repo".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Manual,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: None,
            commit_sha: "abc".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/repo.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    assert_eq!(run.status, RunStatus::Queued);
    let routing = run.routing.as_ref().ok_or("expected routing decision")?;
    assert!(routing.selected_worker.is_none());
    assert!(
        routing
            .evaluations
            .iter()
            .any(|e| e.worker_id == "vps-1" && e.reason.contains("paused: maintenance"))
    );

    // Resume via HTTP API -> dispatches queued run immediately
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/workers/vps-1/control")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"mode":"resume"}"#))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let _resume_msg = rx.recv().await;
    let dispatch_msg = rx.recv().await.ok_or("expected dispatch after resume")?;
    assert!(matches!(
        dispatch_msg,
        BrokerToWorker::DispatchJob(ref p) if p.run_id == run.id
    ));

    // Drain does NOT kill the in-flight run, but blocks new runs
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/workers/vps-1/control")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"mode":"drain","reason":"rebooting"}"#))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let _drain_msg = rx.recv().await;

    let run_still_running = state.store.get_run(run.id)?.ok_or("run missing")?;
    assert_eq!(run_still_running.record.status, RunStatus::Running);

    let run2 = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/repo".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Manual,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: None,
            commit_sha: "def".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/repo.git".to_owned(),
            plan,
            target_override: None,
        })
        .await?;
    assert_eq!(run2.status, RunStatus::Queued);

    // Force-cancel cancels the running job explicitly
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/workers/vps-1/force-cancel")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"reason":"operator abort"}"#))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let fc_body: serde_json::Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    assert_eq!(fc_body["cancelledRunIds"][0], run.id.to_string());

    let cancel_msg = rx.recv().await.ok_or("expected CancelJob")?;
    assert!(matches!(
        cancel_msg,
        BrokerToWorker::CancelJob { run_id, .. } if run_id == run.id
    ));
    let run_after = state.store.get_run(run.id)?.ok_or("run missing")?;
    assert_eq!(run_after.record.status, RunStatus::Completed);
    assert_eq!(run_after.record.conclusion, Some(RunConclusion::Cancelled));
    Ok(())
}

#[tokio::test]
async fn artifact_upload_download_path_traversal_rejection_and_retention_pruning() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;
    let app = build_router(Arc::clone(&state));

    // Connect worker vps-1 so the triggered run is actively assigned to it.
    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn_id = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    let _welcome = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 1),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;

    // Trigger a run via POST /api/trigger
    let trigger_body = serde_json::json!({
        "repoFullName": "owner/app",
        "refName": "main",
        "commitSha": "deadbeef",
        "cloneUrl": "https://github.com/owner/app.git",
        "config": { "steps": ["echo hi"] }
    })
    .to_string();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/trigger")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(trigger_body))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let run: RunRecord = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    assert_eq!(run.status, RunStatus::Running);
    assert_eq!(run.assigned_worker.as_deref(), Some("vps-1"));
    let dispatch = rx.recv().await.ok_or("expected dispatch")?;
    match dispatch {
        BrokerToWorker::DispatchJob(p) => {
            assert_eq!(
                p.artifact_upload_url.as_deref(),
                Some(
                    format!(
                        "https://ci.example.com/worker/runs/{}/artifacts/artifacts.zip",
                        run.id
                    )
                    .as_str()
                )
            );
        }
        other => return Err(format!("expected DispatchJob, got {other:?}").into()),
    }

    // 1. Upload without auth -> 401
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/runs/{}/artifacts/report.zip", run.id))
                .body(Body::from("zipdata"))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Path traversal attempts -> 400
    for bad_name in ["..%2Fescape.txt", "..", "sub%2Ffile.zip", "a..b.zip"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/runs/{}/artifacts/{bad_name}", run.id))
                    .header(header::AUTHORIZATION, "Bearer tok-vps-1")
                    .body(Body::from("evil"))?,
            )
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for artifact name {bad_name}"
        );
    }

    // 3. Valid upload -> 201 + exact download
    let payload = b"artifact-bytes-12345".to_vec();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/runs/{}/artifacts/report.zip", run.id))
                .header(header::AUTHORIZATION, "Bearer tok-vps-1")
                .body(Body::from(payload.clone()))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let meta: ArtifactMeta = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    assert_eq!(meta.name, "report.zip");
    assert_eq!(meta.size_bytes, payload.len() as u64);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/runs/{}/artifacts/report.zip", run.id))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(read_body_bytes(resp).await?, payload);

    // 4. Retention pruning deletes expired logs and over-budget artifacts safely
    state.store.append_log(&LogLineRecord {
        run_id: run.id,
        step_index: 0,
        stream: LogStream::Stdout,
        seq: 1,
        text: "old log".to_owned(),
        created_at: Utc::now() - Duration::days(30),
    })?;

    let report = state.store.prune_retention(
        &state.config.artifacts_dir,
        14,
        7,
        5, // smaller than 20-byte artifact -> forces byte-cap eviction
        Utc::now(),
    )?;
    assert_eq!(report.deleted_logs, 1);
    assert_eq!(report.deleted_artifacts, 1);
    assert_eq!(report.reclaimed_bytes, payload.len() as u64);
    assert!(
        !state
            .config
            .artifacts_dir
            .join(run.id.to_string())
            .join("report.zip")
            .exists()
    );
    Ok(())
}

#[tokio::test]
async fn end_to_end_loopback_ws_worker_dispatch_logs_sse_and_completion() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;
    let app = build_router(Arc::clone(&state));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Connect real WebSocket worker over loopback
    let mut ws_req = format!("ws://{addr}/ws/worker").into_client_request()?;
    ws_req
        .headers_mut()
        .insert(header::AUTHORIZATION, "Bearer tok-vps-1".parse()?);
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(ws_req).await?;

    // Receive Welcome
    let first = ws_stream.next().await.ok_or("ws closed early")??;
    let welcome: BrokerToWorker = serde_json::from_str(first.to_text()?)?;
    assert_eq!(
        welcome,
        BrokerToWorker::Welcome {
            protocol_version: PROTOCOL_VERSION,
            stream_vitals: false,
        }
    );

    // Send Hello
    let hello = serde_json::to_string(&WorkerToBroker::Hello {
        capabilities: sample_capabilities("vps-1", 1),
        guard_state: WorkerGuardState::Ready,
        active_runs: Vec::new(),
    })?;
    ws_stream.send(ClientWsMessage::Text(hello.into())).await?;

    // Connect SSE watcher -> triggers SetVitalsStreaming { enabled: true }
    let http = reqwest::Client::new();
    let sse_resp = http.get(format!("http://{addr}/api/events")).send().await?;
    assert_eq!(sse_resp.status(), StatusCode::OK);

    let vitals_on = tokio::time::timeout(std::time::Duration::from_secs(3), ws_stream.next())
        .await?
        .ok_or("missing vitals on msg")??;
    let vitals_on_msg: BrokerToWorker = serde_json::from_str(vitals_on.to_text()?)?;
    assert_eq!(
        vitals_on_msg,
        BrokerToWorker::SetVitalsStreaming { enabled: true }
    );

    // Send VitalsReport
    let vitals_report = serde_json::to_string(&WorkerToBroker::VitalsReport {
        vitals: WorkerVitals {
            cpu_pct: Some(12.5),
            ram_used_mb: Some(512),
            ram_total_mb: Some(4096),
            disk_free_gb: Some(25.0),
            ..WorkerVitals::default()
        },
    })?;
    ws_stream
        .send(ClientWsMessage::Text(vitals_report.into()))
        .await?;

    // Trigger a run via HTTP
    let run: RunRecord = http
        .post(format!("http://{addr}/api/trigger"))
        .json(&serde_json::json!({
            "repoFullName": "owner/service",
            "refName": "main",
            "commitSha": "cafe1234",
            "cloneUrl": "https://github.com/owner/service.git",
            "config": { "steps": ["cargo check", "cargo test"] }
        }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(run.status, RunStatus::Running);
    assert_eq!(run.assigned_worker.as_deref(), Some("vps-1"));

    // Worker receives DispatchJob
    let dispatch_frame = tokio::time::timeout(std::time::Duration::from_secs(3), ws_stream.next())
        .await?
        .ok_or("missing dispatch frame")??;
    let dispatch: BrokerToWorker = serde_json::from_str(dispatch_frame.to_text()?)?;
    let dispatched_id = match dispatch {
        BrokerToWorker::DispatchJob(p) => {
            assert_eq!(p.run_id, run.id);
            assert_eq!(p.steps, vec!["cargo check", "cargo test"]);
            p.run_id
        }
        other => return Err(format!("expected DispatchJob, got {other:?}").into()),
    };

    // Worker streams JobAccepted -> StepStarted -> LogChunk -> StepFinished -> JobFinished
    for msg in [
        WorkerToBroker::JobAccepted {
            run_id: dispatched_id,
        },
        WorkerToBroker::StepStarted {
            run_id: dispatched_id,
            step_index: 0,
            command: "cargo check".to_owned(),
            started_at: Utc::now(),
        },
        WorkerToBroker::LogChunk {
            run_id: dispatched_id,
            step_index: 0,
            stream: LogStream::Stdout,
            seq: 1,
            text: "Checking service v0.1.0".to_owned(),
        },
        WorkerToBroker::StepFinished {
            run_id: dispatched_id,
            step_index: 0,
            exit_code: 0,
            duration_ms: 420,
        },
        WorkerToBroker::JobFinished {
            run_id: dispatched_id,
            conclusion: RunConclusion::Success,
            summary: "All 2 steps passed".to_owned(),
            duration_ms: 900,
            artifacts: Vec::new(),
        },
    ] {
        let encoded = serde_json::to_string(&msg)?;
        ws_stream
            .send(ClientWsMessage::Text(encoded.into()))
            .await?;
    }

    // Poll run detail until Completed
    let mut completed = false;
    for _ in 0..30 {
        let detail: serde_json::Value = http
            .get(format!("http://{addr}/api/runs/{}", run.id))
            .send()
            .await?
            .json()
            .await?;
        if detail["run"]["status"] == "completed" {
            assert_eq!(detail["run"]["conclusion"], "success");
            assert_eq!(detail["steps"].as_array().map(Vec::len), Some(1));
            assert_eq!(detail["steps"][0]["exitCode"], 0);
            completed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(completed, "run did not reach completed state");

    // Verify persisted logs via HTTP API
    let logs: Vec<LogLineRecord> = http
        .get(format!("http://{addr}/api/runs/{}/logs", run.id))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].text, "Checking service v0.1.0");

    // Verify snapshot reflects connected worker + recent run
    let snap: DashboardSnapshot = http
        .get(format!("http://{addr}/api/snapshot"))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(snap.workers.len(), 1);
    assert_eq!(snap.workers[0].vitals.cpu_pct, Some(12.5));
    assert!(snap.recent_runs.iter().any(|r| r.id == run.id));

    // Drop SSE response -> triggers SetVitalsStreaming { enabled: false }
    drop(sse_resp);
    let vitals_off = tokio::time::timeout(std::time::Duration::from_secs(3), ws_stream.next())
        .await?
        .ok_or("missing vitals off msg")??;
    let vitals_off_msg: BrokerToWorker = serde_json::from_str(vitals_off.to_text()?)?;
    assert_eq!(
        vitals_off_msg,
        BrokerToWorker::SetVitalsStreaming { enabled: false }
    );

    // Clean up
    let _ = ws_stream.close(None).await;
    server_handle.abort();
    Ok(())
}

#[tokio::test]
async fn worker_disconnect_marks_active_run_failed_and_cron_and_fallback_work() -> TestResult {
    let tmp = TempDir::new()?;
    let mock_gh = Arc::new(MockGitHubClient::new());
    mock_gh
        .set_head("owner/nightly", "main", "sha-nightly-1", "tree-nightly-1")
        .await;
    mock_gh
        .set_config(
            "owner/nightly",
            "sha-nightly-1",
            r#"{
                "steps": ["cargo test"],
                "fallback": { "mode": "github", "afterMinutes": 1, "workflow": "ci-fallback.yml" },
                "events": { "schedule": { "cron": "* * * * *", "branch": "main" } }
            }"#,
        )
        .await;

    let state = test_state_with_github(&tmp, Some("sec"), mock_gh.clone())?;

    // 1. Mid-job disconnect fails the active run and marks worker Offline
    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn_id = state.handle_worker_connect("mac-1".to_owned(), tx).await;
    let _welcome = rx.recv().await;
    state
        .handle_worker_message(
            "mac-1",
            conn_id,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("mac-1", 1),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;

    let run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: Some(1),
            event_kind: TriggerKind::Manual,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: None,
            commit_sha: "abc".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/app.git".to_owned(),
            plan: sample_plan(false)?,
            target_override: None,
        })
        .await?;
    assert_eq!(run.status, RunStatus::Running);

    state.handle_worker_disconnect("mac-1", conn_id).await;
    let after = state.store.get_run(run.id)?.ok_or("run missing")?;
    assert_eq!(after.record.status, RunStatus::Completed);
    assert_eq!(after.record.conclusion, Some(RunConclusion::Failure));

    let workers = state.list_worker_snapshots().await;
    assert_eq!(workers.len(), 1);
    assert!(!workers[0].connected);
    assert_eq!(workers[0].guard_state, WorkerGuardState::Offline);

    // 2. Cron tick enqueues scheduled run (queued since no worker online)
    state.store.upsert_repo_schedule(&RepoScheduleRecord {
        repo_full_name: "owner/nightly".to_owned(),
        installation_id: Some(77),
        branch: "main".to_owned(),
        clone_url: "https://github.com/owner/nightly.git".to_owned(),
        cron_expr: "* * * * *".to_owned(),
        config_json: r#"{"steps":["cargo test"]}"#.to_owned(),
        last_triggered_at: Some(Utc::now() - Duration::minutes(2)),
    })?;
    state.tick_schedules(Utc::now()).await;

    let queued = state
        .store
        .list_runs_by_status(RunStatus::Queued, true, 10)?;
    assert_eq!(queued.len(), 1);
    let sched_run_id = queued[0].record.id;
    assert_eq!(queued[0].record.event_kind, TriggerKind::Schedule);

    // 3. Manual GitHub Actions fallback dispatches workflow and marks DispatchedGithub
    let dispatched = state.manual_fallback(sched_run_id).await?;
    assert_eq!(dispatched.status, RunStatus::Completed);
    assert_eq!(dispatched.conclusion, Some(RunConclusion::DispatchedGithub));

    let workflows = mock_gh.dispatched_workflows.lock().await;
    assert_eq!(workflows.len(), 1);
    assert_eq!(workflows[0].1, "ci-fallback.yml");
    Ok(())
}

#[tokio::test]
async fn job_rejected_requeues_and_fails_over_plus_cancel_and_rerun_http_endpoints() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;
    let app = build_router(Arc::clone(&state));

    // Connect primary worker vps-1 and secondary worker mac-1
    let (tx1, mut rx1) = mpsc::unbounded_channel();
    let conn1 = state.handle_worker_connect("vps-1".to_owned(), tx1).await;
    let _ = rx1.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn1,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 1),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;

    let (tx2, mut rx2) = mpsc::unbounded_channel();
    let conn2 = state.handle_worker_connect("mac-1".to_owned(), tx2).await;
    let _ = rx2.recv().await;
    state
        .handle_worker_message(
            "mac-1",
            conn2,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("mac-1", 1),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;

    let run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Manual,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: None,
            commit_sha: "sha-failover".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/app.git".to_owned(),
            plan: sample_plan(false)?,
            target_override: None,
        })
        .await?;
    assert_eq!(run.assigned_worker.as_deref(), Some("vps-1"));
    let _ = rx1.recv().await;

    // vps-1 rejects -> broker puts vps-1 on short backoff and immediately dispatches to mac-1
    state
        .handle_worker_message(
            "vps-1",
            conn1,
            WorkerToBroker::JobRejected {
                run_id: run.id,
                reason: "disk full".to_owned(),
            },
        )
        .await;

    let after = state.store.get_run(run.id)?.ok_or("run missing")?;
    assert_eq!(after.record.status, RunStatus::Running);
    assert_eq!(after.record.assigned_worker.as_deref(), Some("mac-1"));
    let dispatch2 = rx2.recv().await.ok_or("expected dispatch to mac-1")?;
    assert!(matches!(
        dispatch2,
        BrokerToWorker::DispatchJob(ref p) if p.run_id == run.id
    ));

    // Cancel via HTTP endpoint
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/runs/{}/cancel", run.id))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"reason":"stop now"}"#))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let cancelled: RunRecord = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    assert_eq!(cancelled.conclusion, Some(RunConclusion::Cancelled));

    // Rerun via HTTP endpoint creates a fresh run
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/runs/{}/rerun", run.id))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let rerun_body: serde_json::Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    let rerun: RunRecord = serde_json::from_value(
        rerun_body
            .get("run")
            .cloned()
            .ok_or("missing run field in rerun response")?,
    )?;
    assert_ne!(rerun.id, run.id);
    assert_eq!(rerun.commit_sha, "sha-failover");
    Ok(())
}

#[tokio::test]
async fn push_syncs_repo_schedule_and_check_run_rerequest_and_overflow_timeout() -> TestResult {
    let tmp = TempDir::new()?;
    let secret = "whsec";
    let mock_gh = Arc::new(MockGitHubClient::new());
    mock_gh
        .set_config(
            "owner/scheduled",
            "sha-sched-1",
            r#"{
                "steps": ["cargo check"],
                "fallback": { "mode": "github", "afterMinutes": 1, "workflow": "overflow.yml" },
                "events": {
                    "schedule": { "cron": "0 3 * * *", "branch": "main" }
                }
            }"#,
        )
        .await;
    mock_gh
        .set_head("owner/scheduled", "sha-sched-1", "sha-sched-1", "tree-s1")
        .await;

    let state = test_state_with_github(&tmp, Some(secret), mock_gh.clone())?;
    let app = build_router(Arc::clone(&state));

    // 1. Push webhook syncs repo_schedules and enqueues run
    let push_body = serde_json::json!({
        "ref": "refs/heads/main",
        "after": "sha-sched-1",
        "before": "sha-sched-0",
        "installation": { "id": 55 },
        "repository": {
            "full_name": "owner/scheduled",
            "private": true,
            "default_branch": "main"
        },
        "head_commit": { "tree_id": "tree-s1" }
    })
    .to_string();
    let sig = sign_webhook(secret, push_body.as_bytes())?;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("x-github-event", "push")
                .header("x-hub-signature-256", sig)
                .body(Body::from(push_body))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let schedules = state.store.list_repo_schedules()?;
    assert_eq!(schedules.len(), 1);
    assert_eq!(schedules[0].cron_expr, "0 3 * * *");

    // 2. check_run rerequested webhook enqueues another run
    let rereq_body = serde_json::json!({
        "action": "rerequested",
        "installation": { "id": 55 },
        "repository": {
            "full_name": "owner/scheduled",
            "private": true,
            "default_branch": "main"
        },
        "check_run": {
            "head_sha": "sha-sched-1",
            "check_suite": {
                "head_sha": "sha-sched-1",
                "head_branch": "main",
                "pull_requests": []
            }
        }
    })
    .to_string();
    let sig = sign_webhook(secret, rereq_body.as_bytes())?;
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("x-github-event", "check_run")
                .header("x-hub-signature-256", sig)
                .body(Body::from(rereq_body))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let body: serde_json::Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    assert_eq!(body["status"], "enqueued");
    Ok(())
}

#[tokio::test]
async fn admin_auth_protects_operator_endpoints_and_validates_config() -> TestResult {
    let tmp = TempDir::new()?;

    // 1. Config validation rejects requireAdminAuth=true without tokens, and rejects bad hex.
    let mut bad_cfg = BrokerConfig::default().with_require_admin_auth(true);
    assert!(bad_cfg.normalize_and_validate().is_err());

    let mut bad_hex = BrokerConfig::default().with_admin_token_sha256("not-64-hex");
    assert!(bad_hex.normalize_and_validate().is_err());

    let mut bad_http_cf = BrokerConfig::default()
        .with_require_admin_auth(true)
        .with_cloudflare_access(crate::config::CloudflareAccessConfig {
            team_domain: "http://insecure.cloudflareaccess.com".to_owned(),
            aud: "aud-1".to_owned(),
        });
    assert!(bad_http_cf.normalize_and_validate().is_err());

    let cf_cfg = crate::config::CloudflareAccessConfig {
        team_domain: "https://team.cloudflareaccess.com".to_owned(),
        aud: "aud-ci-router-test".to_owned(),
    };
    let mut cfg = BrokerConfig::default()
        .with_db_path(tmp.path().join("broker.db"))
        .with_artifacts_dir(tmp.path().join("artifacts"))
        .with_public_url("https://ci.example.com")
        .with_require_admin_auth(true)
        .with_admin_plaintext_token("admin-secret-tok")
        .with_cloudflare_access(cf_cfg.clone());
    cfg.normalize_and_validate()?;
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains(&sha256_hex("admin-secret-tok")));

    let jwks: jsonwebtoken::jwk::JwkSet = serde_json::from_value(test_jwks())?;
    let verifier =
        Arc::new(crate::cf_access::CloudflareAccessVerifier::with_static_jwks(&cf_cfg, jwks));

    let store = Store::open(&cfg.db_path)?;
    let state = Arc::new(
        BrokerState::new(cfg, store, Arc::new(NoopGitHubClient))?.with_cf_access_verifier(verifier),
    );
    let app = build_router(Arc::clone(&state));

    // Seed a queued run directly so we can probe all run endpoints.
    let seeded = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Manual,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: None,
            commit_sha: "abc123".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/app.git".to_owned(),
            plan: sample_plan(false)?,
            target_override: None,
        })
        .await?;

    let mutating_requests = [
        (
            "/api/workers/vps-1/control".to_owned(),
            r#"{"mode":"pause"}"#,
        ),
        (
            "/api/workers/vps-1/force-cancel".to_owned(),
            r#"{"reason":"abort"}"#,
        ),
        (format!("/api/runs/{}/cancel", seeded.id), r#"{}"#),
        (format!("/api/runs/{}/rerun", seeded.id), r#"{}"#),
        (format!("/api/runs/{}/fallback", seeded.id), r#"{}"#),
        (
            "/api/trigger".to_owned(),
            r#"{"repoFullName":"owner/app","refName":"main","commitSha":"def","cloneUrl":"https://github.com/owner/app.git","config":{"steps":["echo hi"]}}"#,
        ),
        (
            "/api/client-error".to_owned(),
            r#"{"message":"TypeError: test","path":"/"}"#,
        ),
    ];

    // 2a. Missing auth -> 401 on ALL read endpoints too (UI, snapshot, SSE, run detail, logs, artifacts)
    for read_uri in [
        "/".to_owned(),
        format!("/runs/{}", seeded.id),
        "/api/snapshot".to_owned(),
        "/api/events".to_owned(),
        format!("/api/runs/{}", seeded.id),
        format!("/api/runs/{}/logs", seeded.id),
        format!("/api/runs/{}/artifacts/report.zip", seeded.id),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(read_uri.as_str())
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "expected 401 without auth for GET {read_uri}"
        );
    }

    // 2b. Missing auth or wrong token -> 401 on every mutating endpoint
    for (uri, body) in &mutating_requests {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(uri.as_str())
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(*body))?,
            )
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "expected 401 without auth for {uri}"
        );

        let resp_wrong = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(uri.as_str())
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, "Bearer wrong-token")
                    .header("x-ci-router-proxy-auth", "wrong-proxy")
                    .body(Body::from(*body))?,
            )
            .await?;
        assert_eq!(
            resp_wrong.status(),
            StatusCode::UNAUTHORIZED,
            "expected 401 with wrong credentials for {uri}"
        );
    }

    // 3. Valid Bearer admin token -> succeeds
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/workers/vps-1/control")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer admin-secret-tok")
                .body(Body::from(r#"{"mode":"pause","reason":"cli"}"#))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);

    // 3b. Client error relay accepts valid payload with auth (204) and rejects blank message (400).
    let client_err_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/client-error")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer admin-secret-tok")
                .body(Body::from(
                    r#"{"message":"TypeError: boom","source":"index.html","line":42,"path":"/"}"#,
                ))?,
        )
        .await?;
    assert_eq!(client_err_ok.status(), StatusCode::NO_CONTENT);

    let client_err_empty = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/client-error")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer admin-secret-tok")
                .body(Body::from(r#"{"message":"   "}"#))?,
        )
        .await?;
    assert_eq!(client_err_empty.status(), StatusCode::BAD_REQUEST);

    // 4. Valid RS256 Cloudflare Access JWT (header + cookie) succeeds; forged / wrong-aud fails.
    let pem = test_rsa_pem();
    let enc_key = jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes())?;
    let mut jwt_hdr = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    jwt_hdr.kid = Some("cf-test-kid-1".to_owned());
    let exp = (Utc::now() + Duration::minutes(10)).timestamp() as usize;

    let valid_jwt = jsonwebtoken::encode(
        &jwt_hdr,
        &serde_json::json!({
            "aud": ["aud-ci-router-test"],
            "iss": "https://team.cloudflareaccess.com",
            "exp": exp,
            "email": "owner@example.com"
        }),
        &enc_key,
    )?;
    let wrong_aud_jwt = jsonwebtoken::encode(
        &jwt_hdr,
        &serde_json::json!({
            "aud": ["other-app-aud"],
            "iss": "https://team.cloudflareaccess.com",
            "exp": exp
        }),
        &enc_key,
    )?;
    let missing_aud_jwt = jsonwebtoken::encode(
        &jwt_hdr,
        &serde_json::json!({
            "iss": "https://team.cloudflareaccess.com",
            "exp": exp
        }),
        &enc_key,
    )?;
    let missing_iss_jwt = jsonwebtoken::encode(
        &jwt_hdr,
        &serde_json::json!({
            "aud": ["aud-ci-router-test"],
            "exp": exp
        }),
        &enc_key,
    )?;
    let future_nbf_jwt = jsonwebtoken::encode(
        &jwt_hdr,
        &serde_json::json!({
            "aud": ["aud-ci-router-test"],
            "iss": "https://team.cloudflareaccess.com",
            "exp": exp,
            "nbf": (Utc::now() + Duration::minutes(5)).timestamp() as usize
        }),
        &enc_key,
    )?;

    for (label, bad_jwt) in [
        ("wrong_aud", wrong_aud_jwt),
        ("missing_aud", missing_aud_jwt),
        ("missing_iss", missing_iss_jwt),
        ("future_nbf", future_nbf_jwt),
    ] {
        let resp_bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/trigger")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("cf-access-jwt-assertion", bad_jwt)
                    .body(Body::from(
                        r#"{"repoFullName":"owner/app","refName":"main","commitSha":"def","cloneUrl":"https://github.com/owner/app.git","config":{"steps":["echo hi"]}}"#,
                    ))?,
            )
            .await?;
        assert_eq!(
            resp_bad.status(),
            StatusCode::UNAUTHORIZED,
            "expected 401 for {label} JWT"
        );
    }

    let resp_cf_hdr = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/trigger")
                .header(header::CONTENT_TYPE, "application/json")
                .header("cf-access-jwt-assertion", &valid_jwt)
                .body(Body::from(
                    r#"{"repoFullName":"owner/app","refName":"main","commitSha":"def","cloneUrl":"https://github.com/owner/app.git","config":{"steps":["echo hi"]}}"#,
                ))?,
        )
        .await?;
    assert_eq!(resp_cf_hdr.status(), StatusCode::CREATED);

    let resp_cf_cookie = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/workers/vps-1/control")
                .header(header::CONTENT_TYPE, "application/json")
                .header(
                    header::COOKIE,
                    format!("foo=1; CF_Authorization={valid_jwt}"),
                )
                .header(header::ORIGIN, "https://ci.example.com")
                .body(Body::from(r#"{"mode":"resume"}"#))?,
        )
        .await?;
    assert_eq!(resp_cf_cookie.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn cross_worker_hijack_and_worker_artifact_route_enforced() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;
    let app = build_router(Arc::clone(&state));

    // Connect both vps-1 and mac-1; vps-1 gets the light job first.
    let (tx1, mut rx1) = mpsc::unbounded_channel();
    let conn1 = state.handle_worker_connect("vps-1".to_owned(), tx1).await;
    let _ = rx1.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn1,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 1),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;

    let (tx2, mut rx2) = mpsc::unbounded_channel();
    let conn2 = state.handle_worker_connect("mac-1".to_owned(), tx2).await;
    let _ = rx2.recv().await;
    state
        .handle_worker_message(
            "mac-1",
            conn2,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("mac-1", 1),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;

    let plan = sample_plan(true)?;
    let run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::PullRequest,
            ref_name: "feat/secure".to_owned(),
            pr_number: Some(42),
            is_draft: false,
            trusted_for_tested_tree: true,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-secure".to_owned(),
            tree_sha: Some("tree-secure".to_owned()),
            base_sha: None,
            clone_url: "https://github.com/owner/app.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    assert_eq!(run.status, RunStatus::Running);
    assert_eq!(run.assigned_worker.as_deref(), Some("vps-1"));

    // Non-owning worker mac-1 attempts to spoof StepStarted, LogChunk, StepFinished, JobFinished.
    for spoof in [
        WorkerToBroker::StepStarted {
            run_id: run.id,
            step_index: 0,
            command: "spoofed".to_owned(),
            started_at: Utc::now(),
        },
        WorkerToBroker::LogChunk {
            run_id: run.id,
            step_index: 0,
            stream: LogStream::Stdout,
            seq: 1,
            text: "spoofed log".to_owned(),
        },
        WorkerToBroker::StepFinished {
            run_id: run.id,
            step_index: 0,
            exit_code: 0,
            duration_ms: 10,
        },
        WorkerToBroker::JobFinished {
            run_id: run.id,
            conclusion: RunConclusion::Success,
            summary: "spoofed pass".to_owned(),
            duration_ms: 10,
            artifacts: Vec::new(),
        },
    ] {
        state.handle_worker_message("mac-1", conn2, spoof).await;
    }

    let check = state.store.get_run(run.id)?.ok_or("run missing")?;
    assert_eq!(check.record.status, RunStatus::Running);
    assert!(state.store.list_steps(run.id)?.is_empty());
    assert!(state.store.list_logs(run.id, None, 100)?.is_empty());
    assert!(
        state
            .store
            .find_tested_tree("owner/app", "tree-secure", &plan.plan_hash)?
            .is_none()
    );

    // Non-owning worker mac-1 attempts artifact upload on both routes -> 403 Forbidden
    for uri in [
        format!("/worker/runs/{}/artifacts/artifacts.zip", run.id),
        format!("/api/runs/{}/artifacts/artifacts.zip", run.id),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(&uri)
                    .header(header::AUTHORIZATION, "Bearer tok-mac-1")
                    .body(Body::from("hijacked"))?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    // Owning worker vps-1 uploads to /worker/runs/{id}/artifacts/artifacts.zip -> 201 Created
    let zip_bytes = b"PK\x03\x04valid-artifact-zip".to_vec();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/worker/runs/{}/artifacts/artifacts.zip", run.id))
                .header(header::AUTHORIZATION, "Bearer tok-vps-1")
                .body(Body::from(zip_bytes.clone()))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::CREATED);

    let dl = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/runs/{}/artifacts/artifacts.zip", run.id))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(dl.status(), StatusCode::OK);
    assert_eq!(read_body_bytes(dl).await?, zip_bytes);

    // Finish run cleanly -> subsequent upload even by vps-1 returns 403 Forbidden
    state
        .handle_worker_message(
            "vps-1",
            conn1,
            WorkerToBroker::JobFinished {
                run_id: run.id,
                conclusion: RunConclusion::Success,
                summary: "real pass".to_owned(),
                duration_ms: 50,
                artifacts: Vec::new(),
            },
        )
        .await;
    let after_done = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/worker/runs/{}/artifacts/late.zip", run.id))
                .header(header::AUTHORIZATION, "Bearer tok-vps-1")
                .body(Body::from("late"))?,
        )
        .await?;
    assert_eq!(after_done.status(), StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn tested_tree_accuracy_trust_boundary_and_push_coalescing_order() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;
    let app = build_router(Arc::clone(&state));

    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn_id = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    let _ = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 2),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;

    // 1. Mismatched event steps: PR runs ["cargo check"], push runs ["cargo check", "cargo test"]
    let mismatch_cfg = CiConfig::parse_and_validate(
        r#"{
            "steps": ["cargo check"],
            "testedTreeSkip": true,
            "events": {
                "pull_request": { "steps": ["cargo check"] },
                "push": { "branches": ["main", "release"], "steps": ["cargo check", "cargo test"] }
            }
        }"#,
    )?;
    let pr_plan = match mismatch_cfg.resolve(&TriggerContext {
        kind: TriggerKind::PullRequest,
        branch: "feat/x".to_owned(),
        default_branch: None,
        is_draft: false,
        changed_files: None,
    })? {
        EventResolution::Run(p) => *p,
        EventResolution::Skip(r) => return Err(r.into()),
    };
    let push_plan = match mismatch_cfg.resolve(&TriggerContext {
        kind: TriggerKind::Push,
        branch: "main".to_owned(),
        default_branch: None,
        is_draft: false,
        changed_files: None,
    })? {
        EventResolution::Run(p) => *p,
        EventResolution::Skip(r) => return Err(r.into()),
    };
    assert_eq!(pr_plan.config_hash, push_plan.config_hash);
    assert_ne!(pr_plan.plan_hash, push_plan.plan_hash);

    let pr_run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/mismatch".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::PullRequest,
            ref_name: "feat/x".to_owned(),
            pr_number: Some(1),
            is_draft: false,
            trusted_for_tested_tree: true,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-pr".to_owned(),
            tree_sha: Some("tree-m1".to_owned()),
            base_sha: None,
            clone_url: "https://github.com/owner/mismatch.git".to_owned(),
            plan: pr_plan,
            target_override: None,
        })
        .await?;
    let _ = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::JobFinished {
                run_id: pr_run.id,
                conclusion: RunConclusion::Success,
                summary: "ok".to_owned(),
                duration_ms: 50,
                artifacts: Vec::new(),
            },
        )
        .await;

    // Push with different effective steps must NOT skip!
    let push_diff = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/mismatch".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-push".to_owned(),
            tree_sha: Some("tree-m1".to_owned()),
            base_sha: None,
            clone_url: "https://github.com/owner/mismatch.git".to_owned(),
            plan: push_plan,
            target_override: None,
        })
        .await?;
    assert_eq!(push_diff.status, RunStatus::Running);
    let _ = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::JobFinished {
                run_id: push_diff.id,
                conclusion: RunConclusion::Success,
                summary: "ok".to_owned(),
                duration_ms: 50,
                artifacts: Vec::new(),
            },
        )
        .await;

    // 2. Manual PR trigger via /api/trigger must NOT populate tested_trees
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/trigger")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "repoFullName": "owner/manual",
                        "refName": "feat/spoof",
                        "commitSha": "sha-man",
                        "treeSha": "tree-manual-untrusted",
                        "cloneUrl": "https://github.com/owner/manual.git",
                        "eventKind": "pull_request",
                        "prNumber": 9,
                        "isDraft": false,
                        "config": { "steps": ["cargo test"], "testedTreeSkip": true }
                    })
                    .to_string(),
                ))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let manual_pr: RunRecord = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    let _ = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::JobFinished {
                run_id: manual_pr.id,
                conclusion: RunConclusion::Success,
                summary: "ok".to_owned(),
                duration_ms: 50,
                artifacts: Vec::new(),
            },
        )
        .await;
    let same_plan = sample_plan(true)?;
    assert!(
        state
            .store
            .find_tested_tree(
                "owner/manual",
                "tree-manual-untrusted",
                &same_plan.plan_hash
            )?
            .is_none()
    );

    // 3. Trusted PR populates tested_trees, but non-default branch ("release") must NOT reuse it!
    let trusted_pr = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::PullRequest,
            ref_name: "feat/good".to_owned(),
            pr_number: Some(2),
            is_draft: false,
            trusted_for_tested_tree: true,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-good".to_owned(),
            tree_sha: Some("tree-good-1".to_owned()),
            base_sha: None,
            clone_url: "https://github.com/owner/app.git".to_owned(),
            plan: same_plan.clone(),
            target_override: None,
        })
        .await?;
    let _ = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::JobFinished {
                run_id: trusted_pr.id,
                conclusion: RunConclusion::Success,
                summary: "ok".to_owned(),
                duration_ms: 50,
                artifacts: Vec::new(),
            },
        )
        .await;

    let release_push = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "release".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-rel".to_owned(),
            tree_sha: Some("tree-good-1".to_owned()),
            base_sha: None,
            clone_url: "https://github.com/owner/app.git".to_owned(),
            plan: same_plan.clone(),
            target_override: None,
        })
        .await?;
    assert_eq!(release_push.status, RunStatus::Running);
    let _ = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::JobFinished {
                run_id: release_push.id,
                conclusion: RunConclusion::Success,
                summary: "ok".to_owned(),
                duration_ms: 50,
                artifacts: Vec::new(),
            },
        )
        .await;

    // 4. Push coalescing runs BEFORE tested_tree_skip hit returns early:
    //    push1 (Running), push2 (Queued), push3 (tested_tree_skip hit) -> push2 must be Cancelled!
    let push1 = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-p1".to_owned(),
            tree_sha: Some("tree-other-1".to_owned()),
            base_sha: None,
            clone_url: "https://github.com/owner/app.git".to_owned(),
            plan: same_plan.clone(),
            target_override: None,
        })
        .await?;
    assert_eq!(push1.status, RunStatus::Running);
    let _ = rx.recv().await;

    let push2 = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-p2".to_owned(),
            tree_sha: Some("tree-other-2".to_owned()),
            base_sha: None,
            clone_url: "https://github.com/owner/app.git".to_owned(),
            plan: same_plan.clone(),
            target_override: None,
        })
        .await?;
    assert_eq!(push2.status, RunStatus::Queued);

    let push3 = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-p3".to_owned(),
            tree_sha: Some("tree-good-1".to_owned()),
            base_sha: None,
            clone_url: "https://github.com/owner/app.git".to_owned(),
            plan: same_plan,
            target_override: None,
        })
        .await?;
    assert_eq!(push3.status, RunStatus::Completed);
    assert_eq!(push3.conclusion, Some(RunConclusion::Success));

    let push1_after = state.store.get_run(push1.id)?.ok_or("push1 missing")?;
    assert_eq!(push1_after.record.status, RunStatus::Running);

    let push2_after = state.store.get_run(push2.id)?.ok_or("push2 missing")?;
    assert_eq!(push2_after.record.status, RunStatus::Completed);
    assert_eq!(
        push2_after.record.conclusion,
        Some(RunConclusion::Cancelled)
    );
    Ok(())
}

#[tokio::test]
async fn rerequest_rejects_fork_pr_and_preserves_draft_and_base_sha() -> TestResult {
    let tmp = TempDir::new()?;
    let secret = "whsec-rereq";
    let mock_gh = Arc::new(MockGitHubClient::new());
    mock_gh
        .set_config("owner/priv", "sha-fork", r#"{"steps":["cargo check"]}"#)
        .await;
    mock_gh
        .set_config("owner/priv", "sha-draft", r#"{"steps":["cargo check"]}"#)
        .await;
    mock_gh
        .set_config("owner/priv", "sha-ready", r#"{"steps":["cargo check"]}"#)
        .await;

    mock_gh
        .set_pull_request(
            "owner/priv",
            PullRequestInfo {
                number: 101,
                draft: false,
                head_sha: "sha-fork".to_owned(),
                base_sha: "sha-base-fork".to_owned(),
                head_ref: "feat/evil".to_owned(),
                head_repo_full_name: "attacker/priv".to_owned(),
                base_repo_full_name: "owner/priv".to_owned(),
            },
        )
        .await;
    mock_gh
        .set_pull_request(
            "owner/priv",
            PullRequestInfo {
                number: 102,
                draft: true,
                head_sha: "sha-draft".to_owned(),
                base_sha: "sha-base-draft".to_owned(),
                head_ref: "feat/wip".to_owned(),
                head_repo_full_name: "owner/priv".to_owned(),
                base_repo_full_name: "owner/priv".to_owned(),
            },
        )
        .await;
    mock_gh
        .set_pull_request(
            "owner/priv",
            PullRequestInfo {
                number: 103,
                draft: false,
                head_sha: "sha-ready".to_owned(),
                base_sha: "sha-base-ready".to_owned(),
                head_ref: "feat/ready".to_owned(),
                head_repo_full_name: "owner/priv".to_owned(),
                base_repo_full_name: "owner/priv".to_owned(),
            },
        )
        .await;

    let state = test_state_with_github(&tmp, Some(secret), mock_gh.clone())?;
    let app = build_router(Arc::clone(&state));

    // 1. Fork PR rerequest -> rejected
    let fork_rereq = serde_json::json!({
        "action": "rerequested",
        "installation": { "id": 11 },
        "repository": { "full_name": "owner/priv", "private": true, "default_branch": "main" },
        "check_suite": {
            "head_sha": "sha-fork",
            "head_branch": "feat/evil",
            "pull_requests": [{ "number": 101 }]
        }
    })
    .to_string();
    let sig = sign_webhook(secret, fork_rereq.as_bytes())?;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("x-github-event", "check_suite")
                .header("x-hub-signature-256", sig)
                .body(Body::from(fork_rereq))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let body: serde_json::Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    assert_eq!(body["status"], "ignored");

    // 2. Draft PR rerequest -> preserves draft=true, base_sha, and trusted_for_tested_tree=false
    let draft_rereq = serde_json::json!({
        "action": "rerequested",
        "installation": { "id": 11 },
        "repository": { "full_name": "owner/priv", "private": true, "default_branch": "main" },
        "check_run": {
            "head_sha": "sha-draft",
            "check_suite": {
                "head_sha": "sha-draft",
                "head_branch": "feat/wip",
                "pull_requests": [{ "number": 102 }]
            }
        }
    })
    .to_string();
    let sig = sign_webhook(secret, draft_rereq.as_bytes())?;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("x-github-event", "check_run")
                .header("x-hub-signature-256", sig)
                .body(Body::from(draft_rereq))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let body: serde_json::Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    let draft_run_id = Uuid::parse_str(body["runId"].as_str().ok_or("missing runId")?)?;
    let draft_stored = state
        .store
        .get_run(draft_run_id)?
        .ok_or("draft run missing")?;
    assert!(draft_stored.is_draft);
    assert!(!draft_stored.trusted_for_tested_tree);
    assert_eq!(
        draft_stored.record.base_sha.as_deref(),
        Some("sha-base-draft")
    );

    // 3. Same-repo non-draft PR rerequest -> preserves base_sha and trusted_for_tested_tree=true
    let ready_rereq = serde_json::json!({
        "action": "rerequested",
        "installation": { "id": 11 },
        "repository": { "full_name": "owner/priv", "private": true, "default_branch": "main" },
        "check_suite": {
            "head_sha": "sha-ready",
            "head_branch": "feat/ready",
            "pull_requests": [{ "number": 103 }]
        }
    })
    .to_string();
    let sig = sign_webhook(secret, ready_rereq.as_bytes())?;
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("x-github-event", "check_suite")
                .header("x-hub-signature-256", sig)
                .body(Body::from(ready_rereq))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let body: serde_json::Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    let ready_run_id = Uuid::parse_str(body["runId"].as_str().ok_or("missing runId")?)?;
    let ready_stored = state
        .store
        .get_run(ready_run_id)?
        .ok_or("ready run missing")?;
    assert!(!ready_stored.is_draft);
    assert!(ready_stored.trusted_for_tested_tree);
    assert_eq!(
        ready_stored.record.base_sha.as_deref(),
        Some("sha-base-ready")
    );
    Ok(())
}

#[tokio::test]
async fn dispatch_cas_does_not_overwrite_concurrently_cancelled_run() -> TestResult {
    let tmp = TempDir::new()?;
    let mock_gh = Arc::new(MockGitHubClient::new());
    let state = test_state_with_github(&tmp, Some("sec"), mock_gh.clone())?;

    // Enqueue a queued run first (no worker online yet).
    let run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: Some(7),
            event_kind: TriggerKind::Manual,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: None,
            commit_sha: "sha-cas".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/app.git".to_owned(),
            plan: sample_plan(false)?,
            target_override: None,
        })
        .await?;
    assert_eq!(run.status, RunStatus::Queued);

    // Pause schedule_pending right inside mint_clone_token.
    let entered = Arc::new(tokio::sync::Notify::new());
    let proceed = Arc::new(tokio::sync::Notify::new());
    mock_gh
        .set_mint_token_hook(Arc::clone(&entered), Arc::clone(&proceed))
        .await;

    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn_id = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    let _welcome = rx.recv().await;

    let state_for_hello = Arc::clone(&state);
    let hello_task = tokio::spawn(async move {
        state_for_hello
            .handle_worker_message(
                "vps-1",
                conn_id,
                WorkerToBroker::Hello {
                    capabilities: sample_capabilities("vps-1", 1),
                    guard_state: WorkerGuardState::Ready,
                    active_runs: Vec::new(),
                },
            )
            .await;
    });

    // Wait until schedule_pending is awaiting mint_clone_token.
    entered.notified().await;

    // Cancel the queued run concurrently while schedule_pending is awaiting mint_clone_token.
    // Note: cancel_run updates SQLite immediately and then waits for schedule_lock, so spawn it
    // and resume mint_clone_token once SQLite reflects the cancellation.
    let state_for_cancel = Arc::clone(&state);
    let cancel_task = tokio::spawn(async move {
        state_for_cancel
            .cancel_run(run.id, "cancelled mid-mint")
            .await
    });

    for _ in 0..100 {
        if let Ok(Some(cur)) = state.store.get_run(run.id)
            && cur.record.status == RunStatus::Completed
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    // Resume mint_clone_token -> CAS must see status != 'queued' and skip dispatch.
    proceed.notify_one();
    hello_task.await?;
    let cancelled = cancel_task.await??;
    assert_eq!(cancelled.status, RunStatus::Completed);
    assert_eq!(cancelled.conclusion, Some(RunConclusion::Cancelled));

    let final_run = state.store.get_run(run.id)?.ok_or("run missing")?;
    assert_eq!(final_run.record.status, RunStatus::Completed);
    assert_eq!(final_run.record.conclusion, Some(RunConclusion::Cancelled));
    assert!(final_run.record.assigned_worker.is_none());
    assert!(
        rx.try_recv().is_err(),
        "must not send DispatchJob after cancel"
    );

    let workers = state.list_worker_snapshots().await;
    assert_eq!(workers.len(), 1);
    assert!(workers[0].active_runs.is_empty());
    Ok(())
}

#[tokio::test]
async fn worker_reconnect_fails_orphaned_active_run_and_unblocks_next_push() -> TestResult {
    let tmp = TempDir::new()?;
    let mock_gh = Arc::new(MockGitHubClient::new());
    let state = test_state_with_github(&tmp, Some("sec"), mock_gh.clone())?;

    // Connection 1 connects and starts push1; push2 queues behind it in same push group.
    let (tx1, mut rx1) = mpsc::unbounded_channel();
    let conn1 = state.handle_worker_connect("vps-1".to_owned(), tx1).await;
    let _ = rx1.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn1,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 2),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;

    let plan = sample_plan(false)?;
    let push1 = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: Some(1),
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-p1".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/app.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    assert_eq!(push1.status, RunStatus::Running);
    let _ = rx1.recv().await;

    let push2 = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: Some(1),
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-p2".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/app.git".to_owned(),
            plan,
            target_override: None,
        })
        .await?;
    assert_eq!(push2.status, RunStatus::Queued);

    // Worker restarts and reconnects on conn2 BEFORE conn1 closes, reporting no active runs.
    let (tx2, mut rx2) = mpsc::unbounded_channel();
    let conn2 = state.handle_worker_connect("vps-1".to_owned(), tx2).await;
    let _ = rx2.recv().await;

    // Late message from superseded conn1 must be ignored.
    state
        .handle_worker_message(
            "vps-1",
            conn1,
            WorkerToBroker::JobFinished {
                run_id: push1.id,
                conclusion: RunConclusion::Success,
                summary: "stale conn success".to_owned(),
                duration_ms: 10,
                artifacts: Vec::new(),
            },
        )
        .await;
    let still_running = state.store.get_run(push1.id)?.ok_or("push1 missing")?;
    assert_eq!(still_running.record.status, RunStatus::Running);

    // conn2 announces Hello { active_runs: [] } -> push1 immediately fails, push2 dispatches!
    state
        .handle_worker_message(
            "vps-1",
            conn2,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 2),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;

    let push1_after = state.store.get_run(push1.id)?.ok_or("push1 missing")?;
    assert_eq!(push1_after.record.status, RunStatus::Completed);
    assert_eq!(push1_after.record.conclusion, Some(RunConclusion::Failure));
    assert_eq!(
        push1_after.record.summary.as_deref(),
        Some("worker reconnected without active run")
    );

    let push2_after = state.store.get_run(push2.id)?.ok_or("push2 missing")?;
    assert_eq!(push2_after.record.status, RunStatus::Running);
    let dispatch2 = rx2
        .recv()
        .await
        .ok_or("expected dispatch of push2 on conn2")?;
    assert!(matches!(
        dispatch2,
        BrokerToWorker::DispatchJob(ref p) if p.run_id == push2.id
    ));

    // Delayed disconnect of old conn1 must NOT interrupt conn2's push2!
    state.handle_worker_disconnect("vps-1", conn1).await;
    let push2_still_ok = state.store.get_run(push2.id)?.ok_or("push2 missing")?;
    assert_eq!(push2_still_ok.record.status, RunStatus::Running);
    Ok(())
}

#[tokio::test]
async fn deleted_ci_json_or_schedule_removes_schedule_and_never_runs_stale_config() -> TestResult {
    let tmp = TempDir::new()?;
    let secret = "whsec-sched";
    let mock_gh = Arc::new(MockGitHubClient::new());
    let state = test_state_with_github(&tmp, Some(secret), mock_gh.clone())?;
    let app = build_router(Arc::clone(&state));

    // Seed a schedule on a non-default branch ("release") for owner/repo.
    state.store.upsert_repo_schedule(&RepoScheduleRecord {
        repo_full_name: "owner/repo".to_owned(),
        installation_id: Some(77),
        branch: "release".to_owned(),
        clone_url: "https://github.com/owner/repo.git".to_owned(),
        cron_expr: "* * * * *".to_owned(),
        config_json: r#"{"steps":["cargo test"],"events":{"schedule":{"cron":"* * * * *","branch":"release"}}}"#.to_owned(),
        last_triggered_at: Some(Utc::now() - Duration::minutes(5)),
    })?;

    // 1. Default-branch push with deleted .ci.json removes the schedule.
    let push_deleted = serde_json::json!({
        "ref": "refs/heads/main",
        "after": "sha-no-ci",
        "installation": { "id": 77 },
        "repository": { "full_name": "owner/repo", "private": true, "default_branch": "main" }
    })
    .to_string();
    let sig = sign_webhook(secret, push_deleted.as_bytes())?;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("x-github-event", "push")
                .header("x-hub-signature-256", sig)
                .body(Body::from(push_deleted))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    assert!(state.store.list_repo_schedules()?.is_empty());

    // 2. Re-seed schedule, then tick_schedules when live .ci.json is missing -> deletes schedule, 0 runs!
    state.store.upsert_repo_schedule(&RepoScheduleRecord {
        repo_full_name: "owner/repo".to_owned(),
        installation_id: Some(77),
        branch: "main".to_owned(),
        clone_url: "https://github.com/owner/repo.git".to_owned(),
        cron_expr: "* * * * *".to_owned(),
        config_json: r#"{"steps":["cargo test"],"events":{"schedule":{"cron":"* * * * *"}}}"#
            .to_owned(),
        last_triggered_at: Some(Utc::now() - Duration::minutes(5)),
    })?;
    mock_gh
        .set_head("owner/repo", "main", "sha-deleted", "tree-del")
        .await;
    mock_gh.clear_config("owner/repo", "sha-deleted").await;

    state.tick_schedules(Utc::now()).await;
    assert!(state.store.list_repo_schedules()?.is_empty());
    assert!(
        state
            .store
            .list_runs_by_status(RunStatus::Queued, true, 10)?
            .is_empty()
    );

    // 3. Re-seed schedule, then tick_schedules when live .ci.json has no events.schedule -> deletes schedule, 0 runs!
    state.store.upsert_repo_schedule(&RepoScheduleRecord {
        repo_full_name: "owner/repo".to_owned(),
        installation_id: Some(77),
        branch: "main".to_owned(),
        clone_url: "https://github.com/owner/repo.git".to_owned(),
        cron_expr: "* * * * *".to_owned(),
        config_json: r#"{"steps":["cargo test"],"events":{"schedule":{"cron":"* * * * *"}}}"#
            .to_owned(),
        last_triggered_at: Some(Utc::now() - Duration::minutes(5)),
    })?;
    mock_gh
        .set_config("owner/repo", "sha-deleted", r#"{"steps":["cargo test"]}"#)
        .await;
    state.tick_schedules(Utc::now()).await;
    assert!(state.store.list_repo_schedules()?.is_empty());
    assert!(
        state
            .store
            .list_runs_by_status(RunStatus::Queued, true, 10)?
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn scheduled_repo_that_became_public_loses_its_schedule_and_never_runs() -> TestResult {
    let tmp = TempDir::new()?;
    let mock_gh = Arc::new(MockGitHubClient::new());
    let config = r#"{"steps":["cargo test"],"events":{"schedule":{"cron":"* * * * *"}}}"#;
    mock_gh
        .set_head("acme/demo", "main", "sha-1", "tree-1")
        .await;
    mock_gh.set_config("acme/demo", "sha-1", config).await;
    let state = test_state_with_github(&tmp, None, mock_gh.clone())?;
    state.store.upsert_repo_schedule(&RepoScheduleRecord {
        repo_full_name: "acme/demo".to_owned(),
        installation_id: Some(77),
        branch: "main".to_owned(),
        clone_url: "https://github.com/acme/demo.git".to_owned(),
        cron_expr: "* * * * *".to_owned(),
        config_json: config.to_owned(),
        last_triggered_at: Some(Utc::now() - Duration::minutes(5)),
    })?;
    let queued = || {
        state
            .store
            .list_runs_by_status(RunStatus::Queued, true, 10)
            .map(|runs| runs.len())
    };

    let first_tick = Utc::now();
    state.tick_schedules(first_tick).await;
    assert_eq!(queued()?, 1, "a private repo runs on schedule");
    assert_eq!(state.store.list_repo_schedules()?.len(), 1);

    mock_gh
        .public_repos
        .lock()
        .await
        .insert("acme/demo".to_owned());
    state
        .tick_schedules(first_tick + Duration::minutes(5))
        .await;
    assert_eq!(queued()?, 1, "a public repo must not enqueue a run");
    assert!(state.store.list_repo_schedules()?.is_empty());
    Ok(())
}

#[tokio::test]
async fn manual_fallback_rejects_queue_only_and_github_disabled() -> TestResult {
    let tmp = TempDir::new()?;

    // 1. GitHub disabled -> rejected even if fallback.mode == github and workflow is set.
    let state_no_gh = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;
    let mut plan_gh = sample_plan(false)?;
    plan_gh.fallback.mode = ci_router_protocol::config::FallbackMode::Github;
    plan_gh.fallback.workflow = Some("ci.yml".to_owned());

    let run_no_gh = state_no_gh
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: Some(1),
            event_kind: TriggerKind::Manual,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: None,
            commit_sha: "sha-1".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/app.git".to_owned(),
            plan: plan_gh,
            target_override: None,
        })
        .await?;
    assert!(matches!(
        state_no_gh.manual_fallback(run_no_gh.id).await,
        Err(crate::state::BrokerError::BadRequest(_))
    ));

    // 2. GitHub enabled, but fallback.mode == Queue (even if workflow is set) -> rejected.
    let tmp2 = TempDir::new()?;
    let mock_gh = Arc::new(MockGitHubClient::new());
    let state_gh = test_state_with_github(&tmp2, Some("sec"), mock_gh)?;
    let mut plan_queue = sample_plan(false)?;
    plan_queue.fallback.mode = ci_router_protocol::config::FallbackMode::Queue;
    plan_queue.fallback.workflow = Some("ci.yml".to_owned());

    let run_queue = state_gh
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: Some(1),
            event_kind: TriggerKind::Manual,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: None,
            commit_sha: "sha-2".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/app.git".to_owned(),
            plan: plan_queue,
            target_override: None,
        })
        .await?;
    assert!(matches!(
        state_gh.manual_fallback(run_queue.id).await,
        Err(crate::state::BrokerError::BadRequest(_))
    ));
    Ok(())
}

#[tokio::test]
async fn retention_keeps_db_row_when_artifact_delete_fails() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;
    let run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Manual,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: None,
            commit_sha: "sha-ret".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/app.git".to_owned(),
            plan: sample_plan(false)?,
            target_override: None,
        })
        .await?;

    // Place a directory at the artifact path so safe_remove_artifact_file refuses removal.
    let rel_path = format!("{}/stuck.zip", run.id);
    let stuck_dir = state.config.artifacts_dir.join(&rel_path);
    std::fs::create_dir_all(&stuck_dir)?;
    state.store.insert_artifact(
        run.id,
        &ArtifactMeta {
            name: "stuck.zip".to_owned(),
            size_bytes: 500,
            sha256: "abc".to_owned(),
        },
        &rel_path,
        Utc::now() - Duration::days(30),
    )?;

    let report = state
        .store
        .prune_retention(&state.config.artifacts_dir, 14, 7, 10, Utc::now())?;
    assert_eq!(report.deleted_artifacts, 0);
    assert_eq!(report.reclaimed_bytes, 0);
    assert!(
        state.store.get_artifact(run.id, "stuck.zip")?.is_some(),
        "DB row must remain when file deletion fails"
    );
    Ok(())
}

#[tokio::test]
async fn fetch_pr_files_returns_none_when_truncated_at_500_files() -> TestResult {
    #[derive(serde::Deserialize)]
    struct PageQuery {
        page: u32,
    }

    let app = axum::Router::new()
        .route(
            "/repos/owner/huge/pulls/1/files",
            axum::routing::get(
                |axum::extract::Query(q): axum::extract::Query<PageQuery>| async move {
                    let items: Vec<serde_json::Value> = (0..100)
                    .map(|i| serde_json::json!({ "filename": format!("docs/p{}_{i}.md", q.page) }))
                    .collect();
                    axum::Json(items)
                },
            ),
        )
        .route(
            "/repos/owner/small/pulls/2/files",
            axum::routing::get(
                |axum::extract::Query(q): axum::extract::Query<PageQuery>| async move {
                    let count = if q.page == 1 { 100 } else { 25 };
                    let items: Vec<serde_json::Value> = (0..count)
                    .map(|i| serde_json::json!({ "filename": format!("docs/p{}_{i}.md", q.page) }))
                    .collect();
                    axum::Json(items)
                },
            ),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let http = reqwest::Client::new();
    let base = format!("http://{addr}");

    let truncated = fetch_pr_files_from_api(&http, &base, "tok", "owner/huge", 1).await?;
    assert!(
        truncated.is_none(),
        "expected None when 500+ files truncated"
    );

    let complete = fetch_pr_files_from_api(&http, &base, "tok", "owner/small", 2).await?;
    assert_eq!(complete.as_ref().map(Vec::len), Some(125));

    handle.abort();
    Ok(())
}

#[tokio::test]
async fn replacement_worker_is_not_dispatched_before_hello() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;

    let (tx1, mut rx1) = mpsc::unbounded_channel();
    let conn1 = state.handle_worker_connect("vps-1".to_owned(), tx1).await;
    let _ = rx1.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn1,
            WorkerToBroker::Hello {
                capabilities: WorkerCapabilities {
                    id: "vps-1".to_owned(),
                    display_name: "VPS 1".to_owned(),
                    os: WorkerOs::Linux,
                    arch: WorkerArch::X86_64,
                    allowed_tiers: vec![JobTier::Light],
                    max_slots: 1,
                    max_heavy_slots: 0,
                    tools: vec![],
                    version: "0.1.0".to_owned(),
                },
                guard_state: WorkerGuardState::Ready,
                active_runs: vec![],
            },
        )
        .await;

    // Connect replacement socket BEFORE closing old socket and BEFORE sending Hello.
    let (tx2, mut rx2) = mpsc::unbounded_channel();
    let conn2 = state.handle_worker_connect("vps-1".to_owned(), tx2).await;
    assert!(matches!(
        rx2.recv().await,
        Some(BrokerToWorker::Welcome { .. })
    ));

    // Enqueue a light run while conn2 has NOT yet sent Hello -> must stay queued!
    let run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Manual,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: None,
            commit_sha: "sha-pre-hello".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/app.git".to_owned(),
            plan: sample_plan(false)?,
            target_override: None,
        })
        .await?;
    assert_eq!(run.status, RunStatus::Queued);
    assert!(
        rx2.try_recv().is_err(),
        "replacement socket must not receive DispatchJob before Hello"
    );

    // Once Hello arrives, the queued run is dispatched cleanly to conn2.
    state
        .handle_worker_message(
            "vps-1",
            conn2,
            WorkerToBroker::Hello {
                capabilities: WorkerCapabilities {
                    id: "vps-1".to_owned(),
                    display_name: "VPS 1".to_owned(),
                    os: WorkerOs::Linux,
                    arch: WorkerArch::X86_64,
                    allowed_tiers: vec![JobTier::Light],
                    max_slots: 1,
                    max_heavy_slots: 0,
                    tools: vec![],
                    version: "0.1.0".to_owned(),
                },
                guard_state: WorkerGuardState::Ready,
                active_runs: vec![],
            },
        )
        .await;
    assert!(matches!(
        rx2.try_recv(),
        Ok(BrokerToWorker::DispatchJob(job)) if job.run_id == run.id
    ));
    Ok(())
}

#[tokio::test]
async fn cancel_vs_job_finished_cas_preserves_cancelled_and_skips_tested_tree() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;

    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    let _ = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::Hello {
                capabilities: WorkerCapabilities {
                    id: "vps-1".to_owned(),
                    display_name: "VPS 1".to_owned(),
                    os: WorkerOs::Linux,
                    arch: WorkerArch::X86_64,
                    allowed_tiers: vec![JobTier::Light],
                    max_slots: 1,
                    max_heavy_slots: 0,
                    tools: vec![],
                    version: "0.1.0".to_owned(),
                },
                guard_state: WorkerGuardState::Ready,
                active_runs: vec![],
            },
        )
        .await;

    let plan = sample_plan(true)?;
    let plan_hash = plan.plan_hash.clone();
    let run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: Some(1),
            event_kind: TriggerKind::PullRequest,
            ref_name: "feat/x".to_owned(),
            pr_number: Some(9),
            is_draft: false,
            trusted_for_tested_tree: true,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-pr-9".to_owned(),
            tree_sha: Some("tree-pr-9".to_owned()),
            base_sha: Some("base-1".to_owned()),
            clone_url: "https://github.com/owner/app.git".to_owned(),
            plan,
            target_override: None,
        })
        .await?;
    assert!(matches!(
        rx.try_recv(),
        Ok(BrokerToWorker::DispatchJob(job)) if job.run_id == run.id
    ));

    // Cancel the running job first; worker must receive CancelJob AFTER DispatchJob.
    let cancelled = state.cancel_run(run.id, "user cancelled").await?;
    assert_eq!(cancelled.conclusion, Some(RunConclusion::Cancelled));
    assert!(matches!(
        rx.try_recv(),
        Ok(BrokerToWorker::CancelJob { run_id, .. }) if run_id == run.id
    ));

    // Late JobFinished(Success) from worker must NOT overwrite Cancelled or cache tested_tree.
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::JobFinished {
                run_id: run.id,
                conclusion: RunConclusion::Success,
                summary: "late finish".to_owned(),
                duration_ms: 200,
                artifacts: vec![],
            },
        )
        .await;
    let stored = state
        .store
        .get_run(run.id)?
        .ok_or("missing run after late finish")?;
    assert_eq!(stored.record.conclusion, Some(RunConclusion::Cancelled));
    assert!(
        state
            .store
            .find_tested_tree("owner/app", "tree-pr-9", &plan_hash)?
            .is_none(),
        "cancelled run must never populate tested_trees"
    );
    Ok(())
}

#[tokio::test]
async fn schedule_branch_change_replaces_old_row_and_auto_overflow_requires_github() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;

    // 1. Changing schedule branch replaces the old row cleanly.
    state.store.upsert_repo_schedule(&RepoScheduleRecord {
        repo_full_name: "owner/app".to_owned(),
        installation_id: Some(1),
        branch: "old".to_owned(),
        clone_url: "https://github.com/owner/app.git".to_owned(),
        cron_expr: "0 3 * * *".to_owned(),
        config_json: "{}".to_owned(),
        last_triggered_at: None,
    })?;
    state.store.upsert_repo_schedule(&RepoScheduleRecord {
        repo_full_name: "owner/app".to_owned(),
        installation_id: Some(1),
        branch: "main".to_owned(),
        clone_url: "https://github.com/owner/app.git".to_owned(),
        cron_expr: "0 4 * * *".to_owned(),
        config_json: "{}".to_owned(),
        last_triggered_at: None,
    })?;
    let schedules = state.store.list_repo_schedules()?;
    assert_eq!(schedules.len(), 1);
    assert_eq!(schedules[0].branch, "main");

    // 2. Automatic overflow with GitHub disabled stays Queued (never fake DispatchedGithub).
    let mut plan = sample_plan(false)?;
    plan.fallback.mode = ci_router_protocol::config::FallbackMode::Github;
    plan.fallback.after_minutes = 1;
    plan.fallback.workflow = Some("ci-fallback.yml".to_owned());
    let run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Manual,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: None,
            commit_sha: "sha-overflow".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/app.git".to_owned(),
            plan,
            target_override: None,
        })
        .await?;
    // Backdate created_at so overflow timeout elapses, then tick scheduler.
    let mut stored = state.store.get_run(run.id)?.ok_or("missing overflow run")?;
    stored.record.created_at = Utc::now() - Duration::minutes(10);
    state.store.update_run(&stored)?;
    state.schedule_pending().await;
    let after = state
        .store
        .get_run(run.id)?
        .ok_or("missing run after tick")?;
    assert_eq!(after.record.status, RunStatus::Queued);
    assert_eq!(after.record.conclusion, None);

    // 3. Explicit concurrency = cancel-in-progress on push cancels earlier queued+running runs.
    let raw_cancel = r#"{ "steps": ["cargo check"], "concurrency": "cancel-in-progress" }"#;
    let cfg_cancel = CiConfig::parse_and_validate(raw_cancel)?;
    let ci_router_protocol::config::EventResolution::Run(plan1) =
        cfg_cancel.resolve(&ci_router_protocol::config::TriggerContext {
            kind: TriggerKind::Push,
            branch: "main".to_owned(),
            default_branch: None,
            is_draft: false,
            changed_files: None,
        })?
    else {
        return Err("expected push plan".into());
    };
    let plan1 = *plan1;
    let r1 = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/conc".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-c1".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/conc.git".to_owned(),
            plan: plan1.clone(),
            target_override: None,
        })
        .await?;
    // Simulate r1 already running when r2 arrives with cancel-in-progress.
    assert!(
        state
            .store
            .try_mark_run_running(r1.id, "vps-1", Utc::now(), None)?
    );
    let _r2 = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/conc".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-c2".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/conc.git".to_owned(),
            plan: plan1,
            target_override: None,
        })
        .await?;
    let r1_after = state.store.get_run(r1.id)?.ok_or("missing r1")?;
    assert_eq!(r1_after.record.conclusion, Some(RunConclusion::Cancelled));
    Ok(())
}

#[tokio::test]
async fn job_rejected_after_cancel_does_not_resurrect_and_policy_change_serializes() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;

    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    let _ = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::Hello {
                capabilities: WorkerCapabilities {
                    id: "vps-1".to_owned(),
                    display_name: "VPS 1".to_owned(),
                    os: WorkerOs::Linux,
                    arch: WorkerArch::X86_64,
                    allowed_tiers: vec![JobTier::Light],
                    max_slots: 2,
                    max_heavy_slots: 0,
                    tools: vec![],
                    version: "0.1.0".to_owned(),
                },
                guard_state: WorkerGuardState::Ready,
                active_runs: vec![],
            },
        )
        .await;

    // 1. Cancel running job, then receive late JobRejected -> must stay Completed/Cancelled.
    let r = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/rej".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Manual,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: None,
            commit_sha: "sha-rej".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/rej.git".to_owned(),
            plan: sample_plan(false)?,
            target_override: None,
        })
        .await?;
    let _ = rx.recv().await;
    state.cancel_run(r.id, "cancelled").await?;
    let _ = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::JobRejected {
                run_id: r.id,
                reason: "busy".to_owned(),
            },
        )
        .await;
    let after = state.store.get_run(r.id)?.ok_or("missing r")?;
    assert_eq!(after.record.status, RunStatus::Completed);
    assert_eq!(after.record.conclusion, Some(RunConclusion::Cancelled));

    // 2. Push 1 uses cancel-in-progress (running on 2-slot worker); Push 2 uses queue-latest -> must wait Queued.
    let mut plan_cancel = sample_plan(false)?;
    plan_cancel.concurrency = Some(ci_router_protocol::config::ConcurrencyPolicy::CancelInProgress);
    let mut plan_queue = sample_plan(false)?;
    plan_queue.concurrency = Some(ci_router_protocol::config::ConcurrencyPolicy::QueueLatest);

    let p1 = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/ser".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-p1".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/ser.git".to_owned(),
            plan: plan_cancel,
            target_override: None,
        })
        .await?;
    assert_eq!(p1.status, RunStatus::Running);

    let p2 = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/ser".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-p2".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/ser.git".to_owned(),
            plan: plan_queue,
            target_override: None,
        })
        .await?;
    assert_eq!(
        p2.status,
        RunStatus::Queued,
        "queue-latest push must serialize behind an active cancel-in-progress push on same branch"
    );
    let held_routing = p2.routing.as_ref().ok_or("missing held routing")?;
    assert_eq!(
        held_routing.selected_worker, None,
        "serial-blocked queued run must not claim a selected worker"
    );
    assert_eq!(
        held_routing.hold_reason.as_deref(),
        Some("waiting for earlier main run to finish")
    );
    assert!(
        held_routing
            .evaluations
            .iter()
            .any(|e| e.worker_id == "vps-1" && e.eligible)
    );

    // Once p1 finishes, p2 clears hold_reason and dispatches to vps-1.
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::JobFinished {
                run_id: p1.id,
                conclusion: RunConclusion::Success,
                summary: "ok".to_owned(),
                duration_ms: 100,
                artifacts: vec![],
            },
        )
        .await;
    let p2_after = state.store.get_run(p2.id)?.ok_or("missing p2")?;
    assert_eq!(p2_after.record.status, RunStatus::Running);
    let active_routing = p2_after
        .record
        .routing
        .as_ref()
        .ok_or("missing active routing")?;
    assert_eq!(active_routing.selected_worker.as_deref(), Some("vps-1"));
    assert_eq!(active_routing.hold_reason, None);
    Ok(())
}

#[tokio::test]
async fn late_hello_cannot_revive_expired_worker_session() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;

    // Connect mac-1 ready as fallback.
    let (tx_mac, mut rx_mac) = mpsc::unbounded_channel();
    let conn_mac = state
        .handle_worker_connect("mac-1".to_owned(), tx_mac)
        .await;
    let _ = rx_mac.recv().await;
    state
        .handle_worker_message(
            "mac-1",
            conn_mac,
            WorkerToBroker::Hello {
                capabilities: WorkerCapabilities {
                    id: "mac-1".to_owned(),
                    display_name: "Mac 1".to_owned(),
                    os: WorkerOs::Macos,
                    arch: WorkerArch::Aarch64,
                    allowed_tiers: vec![JobTier::Light, JobTier::Heavy],
                    max_slots: 1,
                    max_heavy_slots: 1,
                    tools: vec![],
                    version: "0.1.0".to_owned(),
                },
                guard_state: WorkerGuardState::Ready,
                active_runs: vec![],
            },
        )
        .await;

    // Connect vps-1, then expire/disconnect its session before Hello arrives.
    let (tx_vps, mut rx_vps) = mpsc::unbounded_channel();
    let expired_conn = state
        .handle_worker_connect("vps-1".to_owned(), tx_vps)
        .await;
    let _ = rx_vps.recv().await;
    state.handle_worker_disconnect("vps-1", expired_conn).await;
    assert!(
        rx_vps.recv().await.is_none(),
        "outbound channel must close when session expires"
    );

    // A late Hello on the expired connection ID must be ignored.
    state
        .handle_worker_message(
            "vps-1",
            expired_conn,
            WorkerToBroker::Hello {
                capabilities: WorkerCapabilities {
                    id: "vps-1".to_owned(),
                    display_name: "VPS 1".to_owned(),
                    os: WorkerOs::Linux,
                    arch: WorkerArch::X86_64,
                    allowed_tiers: vec![JobTier::Light],
                    max_slots: 1,
                    max_heavy_slots: 0,
                    tools: vec![],
                    version: "0.1.0".to_owned(),
                },
                guard_state: WorkerGuardState::Ready,
                active_runs: vec![],
            },
        )
        .await;

    // Enqueueing a light run must route cleanly to mac-1 (not get stranded on expired vps-1).
    let run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/late-hello".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-lh".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/late-hello.git".to_owned(),
            plan: sample_plan(false)?,
            target_override: None,
        })
        .await?;
    assert_eq!(run.status, RunStatus::Running);
    assert_eq!(run.assigned_worker.as_deref(), Some("mac-1"));
    assert!(matches!(
        rx_mac.try_recv(),
        Ok(BrokerToWorker::DispatchJob(job)) if job.run_id == run.id
    ));
    Ok(())
}

#[tokio::test]
async fn tail_logs_before_seq_and_raw_download() -> TestResult {
    let tmp = TempDir::new()?;
    let mut cfg = BrokerConfig::default()
        .with_db_path(tmp.path().join("broker.db"))
        .with_artifacts_dir(tmp.path().join("artifacts"));
    cfg.require_admin_auth = true;
    cfg.admin_token_sha256 = Some(sha256_hex("test-admin-secret"));
    let store = Store::open_in_memory()?;
    let state = Arc::new(BrokerState::new(cfg, store, Arc::new(NoopGitHubClient))?);
    let app = build_router(Arc::clone(&state));

    let run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/tail-logs".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-tail".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/tail-logs.git".to_owned(),
            plan: sample_plan(false)?,
            target_override: None,
        })
        .await?;

    state.store.upsert_step(
        run.id,
        &ci_router_protocol::wire::StepRecord {
            step_index: 0,
            command: "cargo test".to_owned(),
            exit_code: Some(101),
            started_at: Some(Utc::now()),
            finished_at: Some(Utc::now()),
            duration_ms: Some(250),
        },
    )?;

    for seq in 0..10u64 {
        state.store.append_log(&LogLineRecord {
            run_id: run.id,
            step_index: 0,
            stream: if seq == 9 {
                LogStream::Stderr
            } else {
                LogStream::Stdout
            },
            seq,
            text: format!("line-{seq}"),
            created_at: Utc::now(),
        })?;
    }

    // Raw logs must require admin auth when enabled.
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/runs/{}/logs/raw", run.id))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Tail page returns the newest 4 lines in ascending order with headers.
    let tail_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/runs/{}/logs?tail=true&limit=4", run.id))
                .header(header::AUTHORIZATION, "Bearer test-admin-secret")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(tail_resp.status(), StatusCode::OK);
    assert_eq!(
        tail_resp
            .headers()
            .get("x-total-log-lines")
            .and_then(|v| v.to_str().ok()),
        Some("10")
    );
    assert_eq!(
        tail_resp
            .headers()
            .get("x-has-earlier-logs")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    let tail_bytes = axum::body::to_bytes(tail_resp.into_body(), usize::MAX).await?;
    let tail_logs: Vec<LogLineRecord> = serde_json::from_slice(&tail_bytes)?;
    let tail_seqs: Vec<u64> = tail_logs.iter().map(|l| l.seq).collect();
    assert_eq!(tail_seqs, vec![6, 7, 8, 9]);

    // Earlier page before_seq=6 returns lines 0..6 and sets has-earlier=false.
    let prev_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/runs/{}/logs?before_seq=6&limit=10", run.id))
                .header(header::AUTHORIZATION, "Bearer test-admin-secret")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(prev_resp.status(), StatusCode::OK);
    assert_eq!(
        prev_resp
            .headers()
            .get("x-has-earlier-logs")
            .and_then(|v| v.to_str().ok()),
        Some("false")
    );
    let prev_bytes = axum::body::to_bytes(prev_resp.into_body(), usize::MAX).await?;
    let prev_logs: Vec<LogLineRecord> = serde_json::from_slice(&prev_bytes)?;
    let prev_seqs: Vec<u64> = prev_logs.iter().map(|l| l.seq).collect();
    assert_eq!(prev_seqs, vec![0, 1, 2, 3, 4, 5]);

    // Raw download returns formatted plain text containing step header and tail line.
    let raw_resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/runs/{}/logs/raw", run.id))
                .header(header::AUTHORIZATION, "Bearer test-admin-secret")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(raw_resp.status(), StatusCode::OK);
    let raw_text = String::from_utf8(
        axum::body::to_bytes(raw_resp.into_body(), usize::MAX)
            .await?
            .to_vec(),
    )?;
    assert!(raw_text.contains("=== Step 1: cargo test ==="));
    assert!(raw_text.contains("line-0\n"));
    assert!(raw_text.contains("line-9\n"));
    Ok(())
}

#[tokio::test]
async fn paginated_filtered_runs_and_worker_telemetry() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;
    let app = build_router(Arc::clone(&state));

    // Connect a worker and feed 35 CPU samples to verify 30-sample ring buffer cap.
    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    let _ = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 2),
                guard_state: WorkerGuardState::Ready,
                active_runs: vec![],
            },
        )
        .await;
    let base_ts = Utc::now() - Duration::seconds(120);
    for i in 0..35i64 {
        state
            .handle_worker_message(
                "vps-1",
                conn,
                WorkerToBroker::VitalsReport {
                    vitals: WorkerVitals {
                        cpu_pct: Some(10.0 + i as f32),
                        sampled_at: Some(base_ts + Duration::seconds(i * 2)),
                        ..WorkerVitals::default()
                    },
                },
            )
            .await;
    }

    let snap = state.dashboard_snapshot().await?;
    assert!(!snap.github_configured);
    let w = snap
        .workers
        .iter()
        .find(|w| w.capabilities.id == "vps-1")
        .ok_or("missing vps-1")?;
    assert_eq!(w.cpu_history.len(), 30);
    assert_eq!(w.cpu_history.first().map(|s| s.cpu_pct as i32), Some(15));
    assert_eq!(w.cpu_history.last().map(|s| s.cpu_pct as i32), Some(44));

    // Create 3 completed runs across 2 repos and verify GET /api/runs paging + filters.
    for (repo, conclusion) in [
        ("owner/alpha", RunConclusion::Success),
        ("owner/alpha", RunConclusion::Failure),
        ("owner/beta", RunConclusion::Success),
    ] {
        let run = state
            .enqueue_run(EnqueueRequest {
                repo_full_name: repo.to_owned(),
                installation_id: None,
                event_kind: TriggerKind::Push,
                ref_name: "main".to_owned(),
                pr_number: None,
                is_draft: false,
                trusted_for_tested_tree: false,
                default_branch: Some("main".to_owned()),
                commit_sha: format!("sha-{repo}"),
                tree_sha: None,
                base_sha: None,
                clone_url: format!("https://github.com/{repo}.git"),
                plan: sample_plan(false)?,
                target_override: None,
            })
            .await?;
        state
            .handle_worker_message(
                "vps-1",
                conn,
                WorkerToBroker::JobFinished {
                    run_id: run.id,
                    conclusion,
                    summary: "done".to_owned(),
                    duration_ms: 100,
                    artifacts: vec![],
                },
            )
            .await;
    }

    let page1_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/runs?limit=2&offset=0")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(page1_resp.status(), StatusCode::OK);
    let page1: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(page1_resp.into_body(), usize::MAX).await?)?;
    assert_eq!(page1["total"], 3);
    assert_eq!(page1["hasMore"], true);
    assert_eq!(page1["runs"].as_array().map(Vec::len), Some(2));
    assert_eq!(page1["repos"].as_array().map(Vec::len), Some(2));

    let filtered_resp = app
        .oneshot(
            Request::builder()
                .uri("/api/runs?repo=owner/alpha&status=failure&worker=vps-1")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(filtered_resp.status(), StatusCode::OK);
    let filtered: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(filtered_resp.into_body(), usize::MAX).await?,
    )?;
    assert_eq!(filtered["total"], 1);
    assert_eq!(filtered["hasMore"], false);
    assert_eq!(filtered["runs"][0]["repoFullName"], "owner/alpha");
    assert_eq!(filtered["runs"][0]["conclusion"], "failure");

    // Verify overdue GitHub fallback sets fallback_error when GitHub App is not configured.
    let mut plan = sample_plan(false)?;
    plan.fallback.mode = ci_router_protocol::config::FallbackMode::Github;
    plan.fallback.after_minutes = 0;
    plan.fallback.workflow = Some("ci-fallback.yml".to_owned());
    let queued = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/fallback-err".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-fb".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/fallback-err.git".to_owned(),
            plan,
            target_override: Some("offline-worker".to_owned()),
        })
        .await?;
    assert_eq!(queued.status, RunStatus::Queued);
    assert!(
        queued
            .fallback_error
            .as_deref()
            .is_some_and(|e| e.contains("not configured")),
        "expected fallback_error when GitHub App is absent, got: {:?}",
        queued.fallback_error
    );
    Ok(())
}

#[tokio::test]
async fn stalled_queue_alert_still_fires_for_overdue_github_fallback_run() -> TestResult {
    let tmp = TempDir::new()?;
    let alerts = Arc::new(Mutex::new(Vec::<String>::new()));
    let alerts_srv = Arc::clone(&alerts);

    let notify_app = axum::Router::new().route(
        "/v1/notify",
        axum::routing::post(move |body: String| {
            let alerts_srv = Arc::clone(&alerts_srv);
            async move {
                alerts_srv.lock().await.push(body);
                StatusCode::OK
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, notify_app).await;
    });

    let cfg = BrokerConfig::default()
        .with_db_path(tmp.path().join("broker.db"))
        .with_artifacts_dir(tmp.path().join("artifacts"))
        .with_notify_hub(NotifyHubConfig {
            url: format!("http://{addr}/v1/notify"),
            token: "notify-test-token".to_owned(),
            topic: "ci-alerts".to_owned(),
        });
    let store = Store::open(&cfg.db_path)?;
    let state = Arc::new(BrokerState::new(cfg, store, Arc::new(NoopGitHubClient))?);

    let mut plan = sample_plan(false)?;
    plan.fallback.mode = ci_router_protocol::config::FallbackMode::Github;
    plan.fallback.after_minutes = 5;
    plan.fallback.workflow = Some("ci-fallback.yml".to_owned());

    let run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/stalled-gh".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-stalled".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/stalled-gh.git".to_owned(),
            plan,
            target_override: Some("offline-worker".to_owned()),
        })
        .await?;

    // Backdate created_at by 45 minutes so both fallback timeout (5m) and stalled alert (30m) apply.
    let conn = rusqlite::Connection::open(&state.config.db_path)?;
    let old_ts = (Utc::now() - Duration::minutes(45)).to_rfc3339();
    conn.execute(
        "UPDATE runs SET created_at = ?1 WHERE id = ?2",
        rusqlite::params![old_ts, run.id.to_string()],
    )?;
    drop(conn);

    state.schedule_pending().await;

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if !alerts.lock().await.is_empty() {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let sent = alerts.lock().await;
    assert_eq!(
        sent.len(),
        1,
        "overdue github-fallback run that remains queued must still fire stalled-queue alert"
    );
    let payload: serde_json::Value = serde_json::from_str(&sent[0])?;
    assert_eq!(payload["project"], "ci-alerts");
    assert_eq!(payload["level"], "warning");
    assert!(payload["title"].as_str().unwrap_or("").contains("stalled"));
    srv_handle.abort();
    Ok(())
}

#[tokio::test]
async fn log_batch_enforces_ownership_and_direct_json_paging_escapes_edge_chars() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;

    let (tx_a, mut rx_a) = mpsc::unbounded_channel();
    let conn_a = state.handle_worker_connect("vps-1".to_owned(), tx_a).await;
    let _ = rx_a.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn_a,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 2),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;

    let (tx_b, mut rx_b) = mpsc::unbounded_channel();
    let conn_b = state.handle_worker_connect("mac-1".to_owned(), tx_b).await;
    let _ = rx_b.recv().await;
    state
        .handle_worker_message(
            "mac-1",
            conn_b,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("mac-1", 2),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;

    let run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/batch-test".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-batch".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/batch-test.git".to_owned(),
            plan: sample_plan(false)?,
            target_override: Some("vps-1".to_owned()),
        })
        .await?;
    let _ = rx_a.recv().await;

    // Hijack attempt from mac-1 must store zero lines.
    state
        .handle_worker_log_batch(
            "mac-1",
            conn_b,
            vec![crate::state::LogChunkInput {
                run_id: run.id,
                step_index: 0,
                stream: LogStream::Stdout,
                seq: 0,
                text: "hijacked\n".to_owned(),
            }],
        )
        .await;
    assert_eq!(state.store.count_logs(run.id)?, 0);

    // Owner vps-1 sends a batch with quotes, backslashes, control chars, and newlines.
    let mut sse_rx = state.subscribe_events();
    let payloads = [
        "line 0 \"quoted\" \\ slash\n",
        "line 1 \u{0000}\u{0007}\u{001b}[31mred\u{001b}[0m\r\n",
        "line 2 <script>alert(1)</script>\n",
        "line 3 tail\n",
    ];
    state
        .handle_worker_log_batch(
            "vps-1",
            conn_a,
            payloads
                .iter()
                .enumerate()
                .map(|(i, text)| crate::state::LogChunkInput {
                    run_id: run.id,
                    step_index: 0,
                    stream: if i == 1 {
                        LogStream::Stderr
                    } else {
                        LogStream::Stdout
                    },
                    seq: i as u64,
                    text: (*text).to_owned(),
                })
                .collect(),
        )
        .await;

    assert_eq!(state.store.count_logs(run.id)?, 4);
    let evt = sse_rx.recv().await?;
    match evt {
        ci_router_protocol::wire::SseEvent::LogBatch { run_id, lines } => {
            assert_eq!(run_id, run.id);
            assert_eq!(lines.len(), 4);
            assert_eq!(lines[1].text, payloads[1]);
        }
        other => return Err(format!("expected LogBatch SSE event, got {other:?}").into()),
    }

    // Direct JSON paging must round-trip all control characters and pagination cursors cleanly.
    let (tail_bytes, total_lines, has_earlier) = state
        .store
        .read_logs_json_page(run.id, None, None, true, 2)?
        .ok_or("missing tail page")?;
    assert_eq!(total_lines, 4);
    assert!(has_earlier);
    let tail_records: Vec<LogLineRecord> = serde_json::from_slice(&tail_bytes)?;
    assert_eq!(tail_records.len(), 2);
    assert_eq!(tail_records[0].seq, 2);
    assert_eq!(tail_records[1].seq, 3);
    assert_eq!(tail_records[0].text, payloads[2]);

    let (before_bytes, _, before_has_earlier) = state
        .store
        .read_logs_json_page(run.id, None, Some(2), false, 10)?
        .ok_or("missing before page")?;
    assert!(!before_has_earlier);
    let before_records: Vec<LogLineRecord> = serde_json::from_slice(&before_bytes)?;
    assert_eq!(before_records.len(), 2);
    assert_eq!(before_records[0].text, payloads[0]);
    assert_eq!(before_records[1].text, payloads[1]);

    let (after_bytes, _, _) = state
        .store
        .read_logs_json_page(run.id, Some(1), None, false, 10)?
        .ok_or("missing after page")?;
    let after_records: Vec<LogLineRecord> = serde_json::from_slice(&after_bytes)?;
    assert_eq!(after_records.len(), 2);
    assert_eq!(after_records[0].seq, 2);
    assert_eq!(after_records[1].seq, 3);
    Ok(())
}

#[tokio::test]
async fn ssr_boot_escapes_script_tags_and_sse_since_ver_skips_duplicate_snapshot() -> TestResult {
    let tmp = TempDir::new()?;
    let state = test_state_with_github(&tmp, None, Arc::new(NoopGitHubClient))?;
    let app = build_router(Arc::clone(&state));

    // Seed a run whose ref_name contains closing script tags and HTML special chars.
    let run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/xss-boot".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "feat/</script><img src=x onerror=alert(1)>&probe".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "deadbeef1234567890".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://example.invalid/xss-boot.git".to_owned(),
            plan: sample_plan(false)?,
            target_override: None,
        })
        .await?;

    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty())?)
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let html = String::from_utf8(read_body_bytes(resp).await?)?;
    let marker = r#"<script id="ci-boot" type="application/json">"#;
    let start = html.find(marker).ok_or("missing ci-boot script")? + marker.len();
    let end = html[start..]
        .find("</script>")
        .ok_or("missing closing ci-boot script tag")?
        + start;
    let boot_json = &html[start..end];
    assert!(
        !boot_json.contains('<') && !boot_json.contains('>') && !boot_json.contains('&'),
        "raw HTML chars leaked into inline JSON script: {boot_json}"
    );
    let snap: DashboardSnapshot = serde_json::from_str(boot_json)?;
    assert!(snap.snapshot_version >= 2);
    assert_eq!(snap.queued_runs.len(), 1);
    assert_eq!(snap.queued_runs[0].id, run.id);
    assert_eq!(
        snap.queued_runs[0].ref_name,
        "feat/</script><img src=x onerror=alert(1)>&probe"
    );

    // Connecting SSE with the current snapshot_version skips the duplicate snapshot frame.
    let sse_same = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/events?since_ver={}", snap.snapshot_version))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(sse_same.status(), StatusCode::OK);
    let mut same_stream = sse_same.into_body().into_data_stream();
    let first_chunk = tokio::time::timeout(std::time::Duration::from_secs(2), same_stream.next())
        .await?
        .ok_or("expected initial SSE comment chunk")??;
    let first_text = std::str::from_utf8(&first_chunk)?;
    assert!(
        first_text.contains(":sync") || first_text.contains(": sync"),
        "expected sync comment chunk, got {first_text:?}"
    );
    assert!(!first_text.contains("data:"));

    // Connecting SSE with a stale snapshot_version emits a fresh snapshot payload.
    let sse_stale = app
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/events?since_ver={}",
                    snap.snapshot_version.saturating_sub(1)
                ))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(sse_stale.status(), StatusCode::OK);
    let mut stale_stream = sse_stale.into_body().into_data_stream();
    let stale_chunk = tokio::time::timeout(std::time::Duration::from_secs(2), stale_stream.next())
        .await?
        .ok_or("expected initial SSE snapshot chunk")??;
    let stale_text = std::str::from_utf8(&stale_chunk)?;
    assert!(
        stale_text.contains("data:") && stale_text.contains(r#""type":"snapshot""#),
        "expected full snapshot event on stale since_ver, got {stale_text:?}"
    );
    Ok(())
}

#[tokio::test]
async fn broker_persists_and_dispatches_job_env_metadata_and_invalidates_tested_tree_on_env_change()
-> TestResult {
    let tmp = TempDir::new()?;
    let github = Arc::new(MockGitHubClient::new());
    let state = test_state_with_github(&tmp, None, github)?;

    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn_id = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    let _welcome = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 1),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;

    let plan_v1 = match CiConfig::parse_and_validate(
        r#"{
            "steps": ["cargo test"],
            "testedTreeSkip": true,
            "env": { "NODE_ENV": "test", "APP_FLAVOR": "alpha" }
        }"#,
    )?
    .resolve(&TriggerContext {
        kind: TriggerKind::PullRequest,
        branch: "feat/env".to_owned(),
        default_branch: None,
        is_draft: false,
        changed_files: None,
    })? {
        EventResolution::Run(p) => *p,
        EventResolution::Skip(r) => return Err(format!("unexpected skip: {r}").into()),
    };

    let pr_run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::PullRequest,
            ref_name: "refs/pull/42/head".to_owned(),
            pr_number: Some(42),
            is_draft: false,
            trusted_for_tested_tree: true,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-pr-42".to_owned(),
            tree_sha: Some("tree-shared-env".to_owned()),
            base_sha: Some("sha-base-main".to_owned()),
            clone_url: "https://example.invalid/app.git".to_owned(),
            plan: plan_v1.clone(),
            target_override: None,
        })
        .await?;

    let dispatched = rx.recv().await.ok_or("expected DispatchJob")?;
    match dispatched {
        BrokerToWorker::DispatchJob(payload) => {
            assert_eq!(payload.run_id, pr_run.id);
            assert_eq!(payload.event_kind, Some(TriggerKind::PullRequest));
            assert_eq!(payload.pr_number, Some(42));
            assert_eq!(
                payload.env.get("NODE_ENV").map(String::as_str),
                Some("test")
            );
            assert_eq!(
                payload.env.get("APP_FLAVOR").map(String::as_str),
                Some("alpha")
            );
        }
        other => return Err(format!("expected DispatchJob, got {other:?}").into()),
    }

    // Complete PR run successfully so tested_trees records plan_v1.plan_hash.
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::JobAccepted { run_id: pr_run.id },
        )
        .await;
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::JobFinished {
                run_id: pr_run.id,
                conclusion: RunConclusion::Success,
                summary: "ok".to_owned(),
                duration_ms: 100,
                artifacts: Vec::new(),
            },
        )
        .await;

    // Rerun preserves env, event_kind, and pr_number from SQLite.
    let rerun = state.rerun(pr_run.id).await?;
    let rerun_dispatched = rx.recv().await.ok_or("expected rerun DispatchJob")?;
    match rerun_dispatched {
        BrokerToWorker::DispatchJob(payload) => {
            assert_eq!(payload.run_id, rerun.id);
            assert_eq!(payload.event_kind, Some(TriggerKind::PullRequest));
            assert_eq!(payload.pr_number, Some(42));
            assert_eq!(payload.env, plan_v1.env);
        }
        other => return Err(format!("expected rerun DispatchJob, got {other:?}").into()),
    }
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::JobAccepted { run_id: rerun.id },
        )
        .await;
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::JobFinished {
                run_id: rerun.id,
                conclusion: RunConclusion::Success,
                summary: "ok".to_owned(),
                duration_ms: 100,
                artifacts: Vec::new(),
            },
        )
        .await;

    // Push on main with identical tree_sha but DIFFERENT env must NOT skip via tested_trees.
    let plan_v2 = match CiConfig::parse_and_validate(
        r#"{
            "steps": ["cargo test"],
            "testedTreeSkip": true,
            "env": { "NODE_ENV": "test", "APP_FLAVOR": "beta" }
        }"#,
    )?
    .resolve(&TriggerContext {
        kind: TriggerKind::Push,
        branch: "main".to_owned(),
        default_branch: None,
        is_draft: false,
        changed_files: None,
    })? {
        EventResolution::Run(p) => *p,
        EventResolution::Skip(r) => return Err(format!("unexpected skip: {r}").into()),
    };
    assert_ne!(plan_v1.plan_hash, plan_v2.plan_hash);

    let push_run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-main-v2".to_owned(),
            tree_sha: Some("tree-shared-env".to_owned()),
            base_sha: None,
            clone_url: "https://example.invalid/app.git".to_owned(),
            plan: plan_v2,
            target_override: None,
        })
        .await?;
    assert_eq!(
        push_run.status,
        RunStatus::Running,
        "changing env must invalidate tested-tree skip and dispatch a fresh run"
    );
    let push_dispatched = rx.recv().await.ok_or("expected push DispatchJob")?;
    match push_dispatched {
        BrokerToWorker::DispatchJob(payload) => {
            assert_eq!(payload.run_id, push_run.id);
            assert_eq!(payload.event_kind, Some(TriggerKind::Push));
            assert_eq!(payload.pr_number, None);
            assert_eq!(
                payload.env.get("APP_FLAVOR").map(String::as_str),
                Some("beta")
            );
        }
        other => return Err(format!("expected push DispatchJob, got {other:?}").into()),
    }
    Ok(())
}

#[tokio::test]
async fn tested_tree_skip_disabled_for_event_dependent_steps_and_zero_before_sha_normalized()
-> TestResult {
    let tmp = TempDir::new()?;
    let github = Arc::new(MockGitHubClient::new());
    let state = test_state_with_github(&tmp, Some("hook-secret"), github.clone())?;

    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn_id = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    let _welcome = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 1),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;

    // 1. Steps referencing CI_ROUTER_EVENT must NOT record or reuse tested_trees.
    let event_plan = match CiConfig::parse_and_validate(
        r#"{
            "steps": ["if [ \"$CI_ROUTER_EVENT\" = \"push\" ]; then echo deploy; else echo test; fi"],
            "testedTreeSkip": true
        }"#,
    )?
    .resolve(&TriggerContext {
        kind: TriggerKind::PullRequest,
        branch: "feat/evt".to_owned(),
        default_branch: None,
        is_draft: false,
        changed_files: None,
    })? {
        EventResolution::Run(p) => *p,
        EventResolution::Skip(r) => return Err(format!("unexpected skip: {r}").into()),
    };
    assert!(event_plan.uses_event_dependent_metadata());

    let pr_run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::PullRequest,
            ref_name: "feat/evt".to_owned(),
            pr_number: Some(9),
            is_draft: false,
            trusted_for_tested_tree: true,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-pr-evt".to_owned(),
            tree_sha: Some("tree-evt-1".to_owned()),
            base_sha: Some("sha-main-0".to_owned()),
            clone_url: "https://example.invalid/app.git".to_owned(),
            plan: event_plan.clone(),
            target_override: None,
        })
        .await?;
    let _ = rx.recv().await.ok_or("expected PR DispatchJob")?;
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::JobAccepted { run_id: pr_run.id },
        )
        .await;
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::JobFinished {
                run_id: pr_run.id,
                conclusion: RunConclusion::Success,
                summary: "ok".to_owned(),
                duration_ms: 50,
                artifacts: Vec::new(),
            },
        )
        .await;

    assert!(
        state
            .store
            .find_tested_tree("owner/app", "tree-evt-1", &event_plan.plan_hash)?
            .is_none(),
        "event-dependent PR run must not populate tested_trees"
    );

    // Even if a tested_trees row existed (e.g. from an older broker), push must still run fresh.
    state.store.record_tested_tree(
        "owner/app",
        "tree-evt-1",
        &event_plan.plan_hash,
        pr_run.id,
        Utc::now(),
    )?;
    let push_run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/app".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "sha-main-evt".to_owned(),
            tree_sha: Some("tree-evt-1".to_owned()),
            base_sha: None,
            clone_url: "https://example.invalid/app.git".to_owned(),
            plan: event_plan,
            target_override: None,
        })
        .await?;
    assert_eq!(
        push_run.status,
        RunStatus::Running,
        "push with event-dependent steps must not skip via tested_trees"
    );
    let _ = rx.recv().await.ok_or("expected push DispatchJob")?;
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::JobAccepted {
                run_id: push_run.id,
            },
        )
        .await;
    state
        .handle_worker_message(
            "vps-1",
            conn_id,
            WorkerToBroker::JobFinished {
                run_id: push_run.id,
                conclusion: RunConclusion::Success,
                summary: "ok".to_owned(),
                duration_ms: 50,
                artifacts: Vec::new(),
            },
        )
        .await;

    // 2. Push webhook with GitHub's 40-zero `before` SHA must normalize base_sha to None.
    github
        .set_config(
            "owner/newbranch",
            "sha-new-head",
            r#"{ "steps": ["cargo test"] }"#,
        )
        .await;
    let app = build_router(state.clone());
    let push_body = serde_json::json!({
        "ref": "refs/heads/main",
        "before": "0000000000000000000000000000000000000000",
        "after": "sha-new-head",
        "deleted": false,
        "commits": [],
        "head_commit": { "tree_id": "tree-new" },
        "installation": { "id": 77 },
        "repository": {
            "full_name": "owner/newbranch",
            "private": true,
            "clone_url": "https://github.com/owner/newbranch.git",
            "default_branch": "main"
        }
    })
    .to_string();
    let sig = sign_webhook("hook-secret", push_body.as_bytes())?;
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("X-GitHub-Event", "push")
                .header("X-Hub-Signature-256", sig)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(push_body))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let body: serde_json::Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    let run_id = Uuid::parse_str(
        body.get("runId")
            .and_then(|v| v.as_str())
            .ok_or("missing runId")?,
    )?;
    let stored = state
        .store
        .get_run(run_id)?
        .ok_or("missing stored webhook run")?;
    assert_eq!(
        stored.record.base_sha, None,
        "40-zero webhook before SHA must be normalized to None"
    );
    Ok(())
}

#[test]
fn failure_excerpt_extraction_handles_markers_footers_tail_sanitization_and_fences() -> TestResult {
    // 1. Strong marker preferred over generic footers and stack frames, with 4-before / 25-after window.
    let mut rust_logs: Vec<String> = (1..=10).map(|i| format!("Compiling crate-{i}")).collect();
    rust_logs.push("    at Object.fakeError:frame (src/helper.js:12:3)".to_owned());
    rust_logs.push("error: could not compile `early` due to previous error".to_owned());
    rust_logs.push("pre-context-1".to_owned());
    rust_logs.push("pre-context-2".to_owned());
    rust_logs.push("pre-context-3".to_owned());
    rust_logs.push("pre-context-4".to_owned());
    rust_logs.push("\x1b[1;31merror[E0308]\x1b[0m: mismatched types".to_owned());
    for i in 1..=30 {
        rust_logs.push(format!("detail-line-{i}"));
    }
    rust_logs.push("error: aborting due to 1 previous error".to_owned());
    rust_logs.push("error: test failed, to rerun pass `--lib`".to_owned());
    rust_logs.push("FAIL".to_owned());

    let excerpt = extract_failure_excerpt(&rust_logs).ok_or("expected excerpt")?;
    assert!(excerpt.contains("pre-context-1"));
    assert!(excerpt.contains("pre-context-4"));
    assert!(excerpt.contains("error[E0308]: mismatched types"));
    assert!(!excerpt.contains('\x1b'), "ANSI codes should be stripped");
    assert!(excerpt.contains("detail-line-25"));
    assert!(
        !excerpt.contains("detail-line-26"),
        "window should cap at 25 lines after matched error"
    );
    assert!(!excerpt.contains("error: could not compile"));
    assert!(!excerpt.contains("error: aborting due to"));

    // 2. Fallback tail returns last 40 lines when only generic footers or plain lines exist.
    let mut plain_logs: Vec<String> = (1..=55).map(|i| format!("plain-line-{i}")).collect();
    plain_logs.push("FAIL".to_owned());
    let tail_excerpt = extract_failure_excerpt(&plain_logs).ok_or("expected fallback tail")?;
    let tail_lines: Vec<&str> = tail_excerpt.lines().collect();
    assert_eq!(tail_lines.len(), 40);
    assert_eq!(tail_lines.first().copied(), Some("plain-line-17"));
    assert_eq!(tail_lines.last().copied(), Some("FAIL"));

    // 3. Per-line secret sanitization preserves multi-line output > 1,024 bytes without leaking secrets.
    let mut secret_logs = vec![
        "panicked at src/auth.rs:42:5: auth check failed".to_owned(),
        "Authorization: Bearer super_secret_bearer_token_999".to_owned(),
        "Cloning https://x-access-token:ghs_secret_clone_tok@github.com/o/r.git?token=topsecret"
            .to_owned(),
        "token=github_pat_11ABCDEF0123456789".to_owned(),
    ];
    for i in 0..20 {
        secret_logs.push(format!("diagnostic line {i:02}: {}", "x".repeat(80)));
    }
    let clean = extract_failure_excerpt(&secret_logs).ok_or("expected sanitized excerpt")?;
    assert!(
        clean.len() > 1_500,
        "multi-line excerpt should not be truncated at 1,024 bytes (got {} bytes)",
        clean.len()
    );
    for leaked in [
        "super_secret_bearer_token_999",
        "ghs_secret_clone_tok",
        "topsecret",
        "github_pat_11ABCDEF0123456789",
    ] {
        assert!(
            !clean.contains(leaked),
            "leaked secret {leaked} in: {clean}"
        );
    }
    assert!(clean.contains("Bearer [redacted]"));
    assert!(clean.contains("https://[redacted]@github.com/o/r.git?[redacted]"));

    // 4. Fence safety & Success omission in build_check_run_update.
    let now = Utc::now();
    let base_run = RunRecord {
        id: Uuid::new_v4(),
        repo_full_name: "owner/app".to_owned(),
        installation_id: Some(1),
        event_kind: TriggerKind::Push,
        ref_name: "main".to_owned(),
        pr_number: None,
        commit_sha: "abcdef1234567890".to_owned(),
        tree_sha: None,
        base_sha: None,
        check_name: "ci-router".to_owned(),
        check_run_id: None,
        tier: JobTier::Light,
        os_requirement: Vec::new(),
        tools: Vec::new(),
        shell: ci_router_protocol::config::ShellKind::Bash,
        steps: vec!["cargo test".to_owned()],
        env: std::collections::BTreeMap::new(),
        timeout_minutes: 15,
        fallback: ci_router_protocol::config::FallbackConfig::default(),
        artifacts_cfg: ci_router_protocol::config::ArtifactConfig::default(),
        tested_tree_skip: false,
        config_hash: "cfg".to_owned(),
        concurrency_group: "push:owner/app:main".to_owned(),
        status: RunStatus::Completed,
        conclusion: Some(RunConclusion::Failure),
        assigned_worker: Some("vps-1".to_owned()),
        target_override: None,
        routing: None,
        summary: Some("step failed".to_owned()),
        fallback_error: None,
        is_deploy: false,
        created_at: now,
        started_at: Some(now),
        finished_at: Some(now),
    };
    let steps = vec![ci_router_protocol::wire::StepRecord {
        step_index: 0,
        command: "cargo test".to_owned(),
        exit_code: Some(101),
        started_at: Some(now),
        finished_at: Some(now),
        duration_ms: Some(420),
    }];
    let fenced_logs = FailureLogContext {
        step_index: 0,
        step_command: Some("cargo test".to_owned()),
        exit_code: Some(101),
        lines: vec![
            "AssertionError: markdown mismatch".to_owned(),
            "```rust".to_owned(),
            "let x = 1;".to_owned(),
            "```".to_owned(),
        ],
    };

    let failed_update = build_check_run_update(
        &base_run,
        &steps,
        "https://ci.example.com",
        Some(&fenced_logs),
    );
    let failed_text = failed_update.text.as_deref().unwrap_or("");
    assert!(failed_text.contains("| 1 | `cargo test` | 101 | 420 ms |"));
    assert!(failed_text.contains("````text\n"));
    assert!(failed_text.contains("\n````"));
    assert!(failed_text.contains("AssertionError: markdown mismatch"));
    assert!(failed_text.len() <= 60_000);

    // Passing run must omit excerpt even if failure_logs were supplied.
    let mut passing_run = base_run.clone();
    passing_run.conclusion = Some(RunConclusion::Success);
    let ok_update = build_check_run_update(
        &passing_run,
        &steps,
        "https://ci.example.com",
        Some(&fenced_logs),
    );
    let ok_text = ok_update.text.as_deref().unwrap_or("");
    assert!(ok_text.contains("| 1 | `cargo test` | 101 | 420 ms |"));
    assert!(!ok_text.contains("Failure excerpt"));
    assert!(!ok_text.contains("AssertionError"));

    // Huge step table + long failure excerpt must stay <= 60,000 bytes with balanced fences.
    let large_steps: Vec<ci_router_protocol::wire::StepRecord> = (0..170)
        .map(|idx| ci_router_protocol::wire::StepRecord {
            step_index: idx,
            command: format!("step-{idx}-{}", "a".repeat(300)),
            exit_code: Some(if idx == 169 { 1 } else { 0 }),
            started_at: Some(now),
            finished_at: Some(now),
            duration_ms: Some(10),
        })
        .collect();
    let mut big_fenced_lines = vec![
        "AssertionError: large output".to_owned(),
        "```rust".to_owned(),
        "```".to_owned(),
    ];
    for i in 0..25 {
        big_fenced_lines.push(format!("long-line-{i:02}: {}", "z".repeat(240)));
    }
    let big_fenced_logs = FailureLogContext {
        step_index: 169,
        step_command: Some("cargo test".to_owned()),
        exit_code: Some(1),
        lines: big_fenced_lines,
    };
    let bounded_update = build_check_run_update(
        &base_run,
        &large_steps,
        "https://ci.example.com",
        Some(&big_fenced_logs),
    );
    let bounded_text = bounded_update.text.as_deref().unwrap_or("");
    assert!(
        bounded_text.len() <= 60_000,
        "output.text exceeded 60,000 bytes: {}",
        bounded_text.len()
    );
    assert!(bounded_text.contains("````text\n"));
    assert!(bounded_text.ends_with("\n````"));

    // 5. Tail fallback truncation drops from the FRONT so the final error lines stay intact.
    let long_tail_logs: Vec<String> = (1..=45)
        .map(|i| format!("tail-line-{i:02}: {}", "y".repeat(300)))
        .collect();
    let tail_capped =
        extract_failure_excerpt(&long_tail_logs).ok_or("expected truncated tail excerpt")?;
    assert!(
        tail_capped.len() <= 8_000,
        "tail excerpt exceeded 8,000 bytes: {}",
        tail_capped.len()
    );
    assert!(
        tail_capped.starts_with("... (earlier lines truncated)\n"),
        "expected leading truncation prefix, got: {}",
        &tail_capped[..tail_capped.len().min(80)]
    );
    assert!(
        tail_capped.contains("tail-line-45:"),
        "final line must be preserved in tail fallback mode"
    );
    assert!(
        !tail_capped.contains("tail-line-06:"),
        "earliest tail lines should be dropped first"
    );

    // 6. Mid-line `×` (e.g. resolution `1920×1080`) and `FAIL 0` / `0 failed` must NOT match.
    let mut noisy_logs = vec![
        "rendering viewport 1920×1080 ok".to_owned(),
        "PASS 40 FAIL 0".to_owned(),
        "Suite summary: 40 passed, 0 failed".to_owned(),
        "FAIL 0 failed tests".to_owned(),
    ];
    for i in 1..=35 {
        noisy_logs.push(format!("step-progress-{i:02}"));
    }
    noisy_logs.push("  × real failing test case".to_owned());
    noisy_logs.push("expected true, got false".to_owned());
    let anchored = extract_failure_excerpt(&noisy_logs).ok_or("expected anchored match")?;
    assert!(anchored.contains("× real failing test case"));
    assert!(
        !anchored.contains("1920×1080"),
        "1920×1080 must not trigger glyph match"
    );
    assert!(
        !anchored.contains("PASS 40 FAIL 0"),
        "PASS 40 FAIL 0 must not trigger FAIL match"
    );

    // Ensure non-zero `FAIL <target>` still matches cleanly.
    let nonzero_fail_logs = vec![
        "PASS 10 FAIL 0".to_owned(),
        "setup-1".to_owned(),
        "setup-2".to_owned(),
        "setup-3".to_owned(),
        "setup-4".to_owned(),
        "setup-5".to_owned(),
        "FAIL src/auth.test.ts".to_owned(),
        "assertion details".to_owned(),
    ];
    let nonzero_excerpt =
        extract_failure_excerpt(&nonzero_fail_logs).ok_or("expected FAIL target match")?;
    assert!(nonzero_excerpt.contains("FAIL src/auth.test.ts"));
    assert!(!nonzero_excerpt.contains("PASS 10 FAIL 0"));
    Ok(())
}

#[tokio::test]
async fn check_run_sync_attaches_sanitized_failure_excerpt_and_keeps_success_clean() -> TestResult {
    let tmp = TempDir::new()?;
    let mock_gh = Arc::new(MockGitHubClient::new());
    let state = test_state_with_github(&tmp, Some("sec"), mock_gh.clone())?;

    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    let _ = rx.recv().await;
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

    let mut plan = sample_plan(false)?;
    plan.steps = vec!["cargo fmt --check".to_owned(), "cargo test".to_owned()];

    // 1. Failing run with logs on step 0 (ok) and step 1 (failed): excerpt comes from step 1 and redacts secrets.
    let fail_run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/excerpt-app".to_owned(),
            installation_id: Some(77),
            event_kind: TriggerKind::PullRequest,
            ref_name: "feat/check".to_owned(),
            pr_number: Some(12),
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "1111222233334444".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/excerpt-app.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    let _ = rx.recv().await;

    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::StepStarted {
                run_id: fail_run.id,
                step_index: 0,
                command: "cargo fmt --check".to_owned(),
                started_at: Utc::now(),
            },
        )
        .await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::LogChunk {
                run_id: fail_run.id,
                step_index: 0,
                stream: LogStream::Stdout,
                seq: 0,
                text: "fmt ok\n".to_owned(),
            },
        )
        .await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::StepFinished {
                run_id: fail_run.id,
                step_index: 0,
                exit_code: 0,
                duration_ms: 50,
            },
        )
        .await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::StepStarted {
                run_id: fail_run.id,
                step_index: 1,
                command: "cargo test".to_owned(),
                started_at: Utc::now(),
            },
        )
        .await;
    state
        .handle_worker_log_batch(
            "vps-1",
            conn,
            vec![
                crate::state::LogChunkInput {
                    run_id: fail_run.id,
                    step_index: 1,
                    stream: LogStream::Stdout,
                    seq: 1,
                    text: "running 1 test\n".to_owned(),
                },
                crate::state::LogChunkInput {
                    run_id: fail_run.id,
                    step_index: 1,
                    stream: LogStream::Stderr,
                    seq: 2,
                    text: "panicked at src/main.rs:9:5: Bearer top_secret_xyz\n".to_owned(),
                },
                crate::state::LogChunkInput {
                    run_id: fail_run.id,
                    step_index: 1,
                    stream: LogStream::Stderr,
                    seq: 3,
                    text: "```json\n{\"ok\":false}\n```\n".to_owned(),
                },
            ],
        )
        .await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::StepFinished {
                run_id: fail_run.id,
                step_index: 1,
                exit_code: 101,
                duration_ms: 210,
            },
        )
        .await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::JobFinished {
                run_id: fail_run.id,
                conclusion: RunConclusion::Failure,
                summary: "step 2 failed".to_owned(),
                duration_ms: 260,
                artifacts: Vec::new(),
            },
        )
        .await;

    {
        let updates = mock_gh.updated_check_runs.lock().await;
        let last = updates.last().ok_or("expected check run update")?;
        assert_eq!(last.2.conclusion, Some(CheckRunConclusion::Failure));
        let text = last.2.text.as_deref().unwrap_or("");
        assert!(text.contains("| 2 | `cargo test` | 101 | 210 ms |"));
        assert!(text.contains("### Failure excerpt (Step 2: `cargo test`)"));
        assert!(text.contains("````text\n"));
        assert!(text.contains("panicked at src/main.rs:9:5: Bearer [redacted]"));
        assert!(!text.contains("top_secret_xyz"));
        assert!(!text.contains("fmt ok"));
    }

    // 2. TimedOut run without step exit code falls back to last non-empty step's logs.
    let timeout_run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/excerpt-app".to_owned(),
            installation_id: Some(77),
            event_kind: TriggerKind::PullRequest,
            ref_name: "feat/timeout".to_owned(),
            pr_number: Some(13),
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "5555666677778888".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/excerpt-app.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    let _ = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::StepStarted {
                run_id: timeout_run.id,
                step_index: 0,
                command: "cargo test".to_owned(),
                started_at: Utc::now(),
            },
        )
        .await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::LogChunk {
                run_id: timeout_run.id,
                step_index: 0,
                stream: LogStream::Stderr,
                seq: 0,
                text: "ERROR: waiting for db lock\n".to_owned(),
            },
        )
        .await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::JobFinished {
                run_id: timeout_run.id,
                conclusion: RunConclusion::TimedOut,
                summary: "timed out after 15m".to_owned(),
                duration_ms: 900_000,
                artifacts: Vec::new(),
            },
        )
        .await;
    {
        let updates = mock_gh.updated_check_runs.lock().await;
        let last = updates.last().ok_or("expected timeout check run update")?;
        assert_eq!(last.2.conclusion, Some(CheckRunConclusion::TimedOut));
        let text = last.2.text.as_deref().unwrap_or("");
        assert!(text.contains("ERROR: waiting for db lock"));
    }

    // 3. Silent failing step (non-zero exit code, zero logs) must NOT show an earlier passing step's logs.
    let silent_fail_run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/excerpt-app".to_owned(),
            installation_id: Some(77),
            event_kind: TriggerKind::PullRequest,
            ref_name: "feat/silent-fail".to_owned(),
            pr_number: Some(15),
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "7777888899990000".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/excerpt-app.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    let _ = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::StepStarted {
                run_id: silent_fail_run.id,
                step_index: 0,
                command: "cargo fmt --check".to_owned(),
                started_at: Utc::now(),
            },
        )
        .await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::LogChunk {
                run_id: silent_fail_run.id,
                step_index: 0,
                stream: LogStream::Stdout,
                seq: 0,
                text: "step0-passing-output-should-never-appear\n".to_owned(),
            },
        )
        .await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::StepFinished {
                run_id: silent_fail_run.id,
                step_index: 0,
                exit_code: 0,
                duration_ms: 30,
            },
        )
        .await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::StepStarted {
                run_id: silent_fail_run.id,
                step_index: 1,
                command: "cargo test".to_owned(),
                started_at: Utc::now(),
            },
        )
        .await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::StepFinished {
                run_id: silent_fail_run.id,
                step_index: 1,
                exit_code: 137,
                duration_ms: 15,
            },
        )
        .await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::JobFinished {
                run_id: silent_fail_run.id,
                conclusion: RunConclusion::Failure,
                summary: "step 2 killed".to_owned(),
                duration_ms: 45,
                artifacts: Vec::new(),
            },
        )
        .await;
    {
        let updates = mock_gh.updated_check_runs.lock().await;
        let last = updates.last().ok_or("expected silent failure update")?;
        assert_eq!(last.2.conclusion, Some(CheckRunConclusion::Failure));
        let text = last.2.text.as_deref().unwrap_or("");
        assert!(
            !text.contains("step0-passing-output-should-never-appear"),
            "earlier passing step logs must never be shown for a silent failing step: {text}"
        );
        assert!(
            text.contains("Step 2 exited with code 137 (no log output)."),
            "expected explicit no-log-output note, got: {text}"
        );
    }

    // 4. Passing run keeps step table only (no excerpt).
    let ok_run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/excerpt-app".to_owned(),
            installation_id: Some(77),
            event_kind: TriggerKind::PullRequest,
            ref_name: "feat/ok".to_owned(),
            pr_number: Some(14),
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "9999aaaabbbbcccc".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/excerpt-app.git".to_owned(),
            plan,
            target_override: None,
        })
        .await?;
    let _ = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::StepStarted {
                run_id: ok_run.id,
                step_index: 0,
                command: "cargo fmt --check".to_owned(),
                started_at: Utc::now(),
            },
        )
        .await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::LogChunk {
                run_id: ok_run.id,
                step_index: 0,
                stream: LogStream::Stdout,
                seq: 0,
                text: "all checks green\n".to_owned(),
            },
        )
        .await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::StepFinished {
                run_id: ok_run.id,
                step_index: 0,
                exit_code: 0,
                duration_ms: 40,
            },
        )
        .await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::JobFinished {
                run_id: ok_run.id,
                conclusion: RunConclusion::Success,
                summary: "passed".to_owned(),
                duration_ms: 40,
                artifacts: Vec::new(),
            },
        )
        .await;
    {
        let updates = mock_gh.updated_check_runs.lock().await;
        let last = updates.last().ok_or("expected passing check run update")?;
        assert_eq!(last.2.conclusion, Some(CheckRunConclusion::Success));
        let text = last.2.text.as_deref().unwrap_or("");
        assert!(text.contains("| 1 | `cargo fmt --check` | 0 | 40 ms |"));
        assert!(!text.contains("Failure excerpt"));
        assert!(!text.contains("all checks green"));
    }

    Ok(())
}

async fn wait_for_alerts(alerts: &Arc<Mutex<Vec<serde_json::Value>>>, min_count: usize) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if alerts.lock().await.len() >= min_count {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn main_branch_and_schedule_telegram_failure_and_recovery_alerts() -> TestResult {
    let tmp = TempDir::new()?;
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
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, notify_app).await;
    });

    let db_path = tmp.path().join("broker.db");
    let make_state = || -> TestResult<Arc<BrokerState>> {
        let cfg = BrokerConfig::default()
            .with_db_path(db_path.clone())
            .with_artifacts_dir(tmp.path().join("artifacts"))
            .with_public_url("https://ci.example.com")
            .with_notify_hub(NotifyHubConfig {
                url: format!("http://{addr}/v1/notify"),
                token: "notify-test-token".to_owned(),
                topic: "ci-router".to_owned(),
            });
        let store = Store::open(&cfg.db_path)?;
        Ok(Arc::new(BrokerState::new(
            cfg,
            store,
            Arc::new(NoopGitHubClient),
        )?))
    };

    let state = make_state()?;
    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    let _ = rx.recv().await;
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

    let plan = sample_plan(false)?;

    // 1. PR failure must NEVER alert.
    let pr_run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/prod".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::PullRequest,
            ref_name: "feat/noisy".to_owned(),
            pr_number: Some(9),
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "aaaa1111bbbb2222".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/prod.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    let _ = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::JobFinished {
                run_id: pr_run.id,
                conclusion: RunConclusion::Failure,
                summary: "pr test failed".to_owned(),
                duration_ms: 100,
                artifacts: Vec::new(),
            },
        )
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    assert!(alerts.lock().await.is_empty());

    // 2. Push to main fails -> sends failure alert with repo, ref/event, short SHA, sanitized summary, run URL.
    let push_fail = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/prod".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "deadbeef1234567890".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/prod.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    let _ = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::StepStarted {
                run_id: push_fail.id,
                step_index: 0,
                command: "cargo test".to_owned(),
                started_at: Utc::now(),
            },
        )
        .await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::StepFinished {
                run_id: push_fail.id,
                step_index: 0,
                exit_code: 101,
                duration_ms: 300,
            },
        )
        .await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::JobFinished {
                run_id: push_fail.id,
                conclusion: RunConclusion::Failure,
                summary: "failed calling https://user:pw@api.example/x?key=secret99".to_owned(),
                duration_ms: 300,
                artifacts: Vec::new(),
            },
        )
        .await;

    wait_for_alerts(&alerts, 1).await;
    {
        let sent = alerts.lock().await;
        assert_eq!(sent.len(), 1);
        let msg = sent[0]["message"].as_str().unwrap_or("");
        let title = sent[0]["title"].as_str().unwrap_or("");
        let expected_url = format!("https://ci.example.com/runs/{}", push_fail.id);
        assert_eq!(sent[0]["level"], "error");
        assert_eq!(sent[0]["url"], expected_url);
        assert!(title.contains("owner/prod"));
        assert!(title.contains("push main"));
        assert!(msg.contains("owner/prod"));
        assert!(msg.contains("deadbee"));
        assert!(msg.contains("cargo test"));
        assert!(msg.contains(&expected_url));
        assert!(!msg.contains("secret99"));
        assert!(!msg.contains("user:pw"));
    }

    // 3. Cancelled push on main must NOT send an alert and must NOT wipe red state.
    let push_cancel = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/prod".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "cafebabe00001111".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/prod.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    let _ = rx.recv().await;
    state
        .cancel_run(push_cancel.id, "operator cancelled")
        .await?;
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    assert_eq!(alerts.lock().await.len(), 1);
    assert_eq!(
        state
            .store
            .get_repo_notify_state("owner/prod", "push:main")?,
        Some(RunConclusion::Failure)
    );

    // 4. Simulate broker restart: recovery tracking persists in SQLite.
    drop(state);
    let restarted = make_state()?;
    let (tx2, mut rx2) = mpsc::unbounded_channel();
    let conn2 = restarted
        .handle_worker_connect("vps-1".to_owned(), tx2)
        .await;
    let _ = rx2.recv().await;
    restarted
        .handle_worker_message(
            "vps-1",
            conn2,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 4),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;

    // 5. Subsequent push to main succeeds -> sends ONE concise "back to green" recovery notice.
    let push_recover = restarted
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/prod".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "0011223344556677".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/prod.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    let _ = rx2.recv().await;
    restarted
        .handle_worker_message(
            "vps-1",
            conn2,
            WorkerToBroker::JobFinished {
                run_id: push_recover.id,
                conclusion: RunConclusion::Success,
                summary: "all passed".to_owned(),
                duration_ms: 150,
                artifacts: Vec::new(),
            },
        )
        .await;

    wait_for_alerts(&alerts, 2).await;
    {
        let sent = alerts.lock().await;
        assert_eq!(sent.len(), 2);
        let title = sent[1]["title"].as_str().unwrap_or("");
        let msg = sent[1]["message"].as_str().unwrap_or("");
        assert_eq!(sent[1]["level"], "success");
        assert_eq!(sent[1]["silent"], true);
        assert!(title.to_ascii_lowercase().contains("back to green"));
        assert!(msg.to_ascii_lowercase().contains("back to green"));
        assert!(msg.contains(&format!("https://ci.example.com/runs/{}", push_recover.id)));
    }

    // 6. Second consecutive green push to main must stay silent (no duplicate recovery notice).
    let push_green_again = restarted
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/prod".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "8899aabbccddeeff".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/prod.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    let _ = rx2.recv().await;
    restarted
        .handle_worker_message(
            "vps-1",
            conn2,
            WorkerToBroker::JobFinished {
                run_id: push_green_again.id,
                conclusion: RunConclusion::Success,
                summary: "all passed".to_owned(),
                duration_ms: 120,
                artifacts: Vec::new(),
            },
        )
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    assert_eq!(alerts.lock().await.len(), 2);

    // 7. Schedule run TimedOut -> alerts, then Schedule Success -> single recovery alert (scoped independently from push).
    let sched_timeout = restarted
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/prod".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Schedule,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "1234567890abcdef".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/prod.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    let _ = rx2.recv().await;
    restarted
        .handle_worker_message(
            "vps-1",
            conn2,
            WorkerToBroker::JobFinished {
                run_id: sched_timeout.id,
                conclusion: RunConclusion::TimedOut,
                summary: "timed out after 15m".to_owned(),
                duration_ms: 900_000,
                artifacts: Vec::new(),
            },
        )
        .await;
    wait_for_alerts(&alerts, 3).await;
    {
        let sent = alerts.lock().await;
        assert_eq!(sent.len(), 3);
        assert!(
            sent[2]["title"]
                .as_str()
                .unwrap_or("")
                .contains("schedule main")
        );
        assert!(
            sent[2]["title"]
                .as_str()
                .unwrap_or("")
                .contains("timed out")
        );
    }

    let sched_recover = restarted
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/prod".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Schedule,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "fedcba0987654321".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/prod.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    let _ = rx2.recv().await;
    restarted
        .handle_worker_message(
            "vps-1",
            conn2,
            WorkerToBroker::JobFinished {
                run_id: sched_recover.id,
                conclusion: RunConclusion::Success,
                summary: "ok".to_owned(),
                duration_ms: 100,
                artifacts: Vec::new(),
            },
        )
        .await;
    wait_for_alerts(&alerts, 4).await;
    {
        let sent = alerts.lock().await;
        assert_eq!(sent.len(), 4);
        assert!(
            sent[3]["title"]
                .as_str()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains("back to green")
        );
        assert!(
            sent[3]["title"]
                .as_str()
                .unwrap_or("")
                .contains("schedule main")
        );
    }

    // 8. Skipped push run must NEVER alert.
    let skipped_push = restarted
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/prod".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "aaaa000011112222".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/prod.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    let _ = rx2.recv().await;
    restarted
        .handle_worker_message(
            "vps-1",
            conn2,
            WorkerToBroker::JobFinished {
                run_id: skipped_push.id,
                conclusion: RunConclusion::Skipped,
                summary: "skipped".to_owned(),
                duration_ms: 10,
                artifacts: Vec::new(),
            },
        )
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    assert_eq!(alerts.lock().await.len(), 4);

    // 9. Worker-disconnect failure on a push run triggers failure alert and marks scope red.
    let dc_push = restarted
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/prod".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "bbbb333344445555".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/prod.git".to_owned(),
            plan,
            target_override: None,
        })
        .await?;
    let _ = rx2.recv().await;
    restarted.handle_worker_disconnect("vps-1", conn2).await;
    wait_for_alerts(&alerts, 6).await;
    {
        let sent = alerts.lock().await;
        let run_url = format!("https://ci.example.com/runs/{}", dc_push.id);
        let has_dc_failure = sent.iter().skip(4).any(|a| {
            a["level"] == "error"
                && a["title"].as_str().unwrap_or("").contains("owner/prod")
                && a["message"].as_str().unwrap_or("").contains(&run_url)
        });
        assert!(
            has_dc_failure,
            "expected push failure alert on worker disconnect, got: {sent:?}"
        );
    }
    assert_eq!(
        restarted
            .store
            .get_repo_notify_state("owner/prod", "push:main")?,
        Some(RunConclusion::Failure)
    );

    srv_handle.abort();
    Ok(())
}

#[tokio::test]
async fn disconnect_cas_stale_runs_default_branch_and_nonblocking_notify_guards() -> TestResult {
    let tmp = TempDir::new()?;
    let alerts = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
    let alerts_srv = Arc::clone(&alerts);
    let delay_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let delay_srv = Arc::clone(&delay_ms);

    let notify_app = axum::Router::new().route(
        "/v1/notify",
        axum::routing::post(move |body: String| {
            let alerts_srv = Arc::clone(&alerts_srv);
            let delay_srv = Arc::clone(&delay_srv);
            async move {
                let ms = delay_srv.load(std::sync::atomic::Ordering::Acquire);
                if ms > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
                }
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(&body) {
                    alerts_srv.lock().await.push(json);
                }
                StatusCode::OK
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, notify_app).await;
    });

    let cfg = BrokerConfig::default()
        .with_db_path(tmp.path().join("broker.db"))
        .with_artifacts_dir(tmp.path().join("artifacts"))
        .with_public_url("https://ci.example.com")
        .with_notify_hub(NotifyHubConfig {
            url: format!("http://{addr}/v1/notify"),
            token: "notify-test-token".to_owned(),
            topic: "ci-router".to_owned(),
        });
    let store = Store::open(&cfg.db_path)?;
    let state = Arc::new(BrokerState::new(cfg, store, Arc::new(NoopGitHubClient))?);

    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    let _ = rx.recv().await;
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

    let plan = sample_plan(true)?;

    // 1. Default-branch gating for push alerts (non-default branches stay silent; schedule always alerts).
    for (ref_name, default_branch) in [
        ("feat/wip", Some("main")),
        ("main", Some("trunk")),
        ("feat/no-default", None),
    ] {
        let run = state
            .enqueue_run(EnqueueRequest {
                repo_full_name: "owner/gated".to_owned(),
                installation_id: None,
                event_kind: TriggerKind::Push,
                ref_name: ref_name.to_owned(),
                pr_number: None,
                is_draft: false,
                trusted_for_tested_tree: false,
                default_branch: default_branch.map(ToOwned::to_owned),
                commit_sha: format!("sha-{ref_name}"),
                tree_sha: None,
                base_sha: None,
                clone_url: "https://github.com/owner/gated.git".to_owned(),
                plan: plan.clone(),
                target_override: None,
            })
            .await?;
        let _ = rx.recv().await;
        state
            .handle_worker_message(
                "vps-1",
                conn,
                WorkerToBroker::JobFinished {
                    run_id: run.id,
                    conclusion: RunConclusion::Failure,
                    summary: "failed".to_owned(),
                    duration_ms: 50,
                    artifacts: Vec::new(),
                },
            )
            .await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(
        alerts.lock().await.is_empty(),
        "non-default branch pushes must never trigger Telegram alerts"
    );

    // Push to explicit custom default branch `trunk`, fallback `master`, and non-default `schedule` DO alert.
    for (event_kind, ref_name, default_branch, expected_count) in [
        (TriggerKind::Push, "trunk", Some("trunk"), 1usize),
        (TriggerKind::Push, "master", None, 2usize),
        (TriggerKind::Schedule, "nightly", Some("main"), 3usize),
    ] {
        let run = state
            .enqueue_run(EnqueueRequest {
                repo_full_name: "owner/gated".to_owned(),
                installation_id: None,
                event_kind,
                ref_name: ref_name.to_owned(),
                pr_number: None,
                is_draft: false,
                trusted_for_tested_tree: false,
                default_branch: default_branch.map(ToOwned::to_owned),
                commit_sha: format!("sha-alert-{ref_name}"),
                tree_sha: None,
                base_sha: None,
                clone_url: "https://github.com/owner/gated.git".to_owned(),
                plan: plan.clone(),
                target_override: None,
            })
            .await?;
        let _ = rx.recv().await;
        state
            .handle_worker_message(
                "vps-1",
                conn,
                WorkerToBroker::JobFinished {
                    run_id: run.id,
                    conclusion: RunConclusion::Failure,
                    summary: "failed".to_owned(),
                    duration_ms: 50,
                    artifacts: Vec::new(),
                },
            )
            .await;
        wait_for_alerts(&alerts, expected_count).await;
        assert_eq!(alerts.lock().await.len(), expected_count);
    }

    // 2. Stale older run finishing after newer testedTreeSkip push must NOT overwrite green state or alert.
    state.store.record_tested_tree(
        "owner/order",
        "tree-green-new",
        &plan.plan_hash,
        Uuid::new_v4(),
        Utc::now(),
    )?;
    let slow_old_run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/order".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "old1111111111111".to_owned(),
            tree_sha: Some("tree-old".to_owned()),
            base_sha: None,
            clone_url: "https://github.com/owner/order.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    let _ = rx.recv().await;
    tokio::time::sleep(std::time::Duration::from_millis(15)).await;

    // Newer push hits testedTreeSkip and immediately records Success at T2 > T1.
    let newer_skip_run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/order".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "new2222222222222".to_owned(),
            tree_sha: Some("tree-green-new".to_owned()),
            base_sha: None,
            clone_url: "https://github.com/owner/order.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    assert_eq!(newer_skip_run.conclusion, Some(RunConclusion::Success));

    // Older slow run finishes Failure after newer push already completed green -> ignored.
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::JobFinished {
                run_id: slow_old_run.id,
                conclusion: RunConclusion::Failure,
                summary: "late failure from older commit".to_owned(),
                duration_ms: 200,
                artifacts: Vec::new(),
            },
        )
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    assert_eq!(alerts.lock().await.len(), 3);
    assert_eq!(
        state
            .store
            .get_repo_notify_state("owner/order", "push:main")?,
        Some(RunConclusion::Success)
    );

    // 3. Rerunning an OLD green commit while HEAD is broken must NOT clear Failure or send recovery,
    //    whereas rerunning the broken HEAD commit DOES clear Failure and emit "back to green".
    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    let broken_head = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/order".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "bad3333333333333".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/order.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    let _ = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::JobFinished {
                run_id: broken_head.id,
                conclusion: RunConclusion::Failure,
                summary: "head broken".to_owned(),
                duration_ms: 80,
                artifacts: Vec::new(),
            },
        )
        .await;
    wait_for_alerts(&alerts, 4).await;
    assert_eq!(alerts.lock().await.len(), 4);

    // Rerun older commit `new2222...` -> succeeds, but HEAD is still `bad3333...`!
    let rerun_old = state.rerun(newer_skip_run.id).await?;
    let _ = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::JobFinished {
                run_id: rerun_old.id,
                conclusion: RunConclusion::Success,
                summary: "old commit still passes".to_owned(),
                duration_ms: 80,
                artifacts: Vec::new(),
            },
        )
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    assert_eq!(
        alerts.lock().await.len(),
        4,
        "rerunning an older green commit must not falsely clear broken HEAD"
    );
    assert_eq!(
        state
            .store
            .get_repo_notify_state("owner/order", "push:main")?,
        Some(RunConclusion::Failure)
    );

    // Rerun broken HEAD (`bad3333...`) -> succeeds and DOES emit "back to green"!
    // Also set a 350ms notify webhook delay to prove JobFinished does NOT block on slow HTTP delivery.
    delay_ms.store(350, std::sync::atomic::Ordering::Release);
    let rerun_head = state.rerun(broken_head.id).await?;
    let _ = rx.recv().await;
    let t_finish = std::time::Instant::now();
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::JobFinished {
                run_id: rerun_head.id,
                conclusion: RunConclusion::Success,
                summary: "flake cleared".to_owned(),
                duration_ms: 80,
                artifacts: Vec::new(),
            },
        )
        .await;
    assert!(
        t_finish.elapsed() < std::time::Duration::from_millis(200),
        "JobFinished must not block on slow notify webhook HTTP delivery (took {:?})",
        t_finish.elapsed()
    );
    assert_eq!(
        state
            .store
            .get_repo_notify_state("owner/order", "push:main")?,
        Some(RunConclusion::Success)
    );
    wait_for_alerts(&alerts, 5).await;
    {
        let sent = alerts.lock().await;
        assert_eq!(sent.len(), 5);
        assert!(
            sent[4]["title"]
                .as_str()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains("back to green")
        );
    }
    delay_ms.store(0, std::sync::atomic::Ordering::Release);

    // 4. Disconnect CAS: cancelling a running run before/during disconnect must preserve Cancelled
    //    and emit ZERO disconnect/failure alerts.
    let cancel_before_dc = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/order".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "cancel4444444444".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/order.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    let _ = rx.recv().await;
    state
        .cancel_run(cancel_before_dc.id, "cancelled by user")
        .await?;
    state.handle_worker_disconnect("vps-1", conn).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let stored_cancelled = state
        .store
        .get_run(cancel_before_dc.id)?
        .ok_or("missing cancelled run")?;
    assert_eq!(
        stored_cancelled.record.conclusion,
        Some(RunConclusion::Cancelled)
    );
    assert_eq!(
        alerts.lock().await.len(),
        5,
        "disconnect after cancel must not overwrite Cancelled or emit failure/disconnect alerts"
    );

    // 5. Reconnect orphan CAS vs disconnect: worker reconnects without active run -> transitions ONCE.
    let (tx2, mut rx2) = mpsc::unbounded_channel();
    let conn2 = state.handle_worker_connect("vps-1".to_owned(), tx2).await;
    let _ = rx2.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn2,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 4),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;
    let orphan_run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/order".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "orphan5555555555".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/owner/order.git".to_owned(),
            plan,
            target_override: None,
        })
        .await?;
    let _ = rx2.recv().await;

    // Replacement connection arrives and announces Hello with empty active_runs before old disconnect runs.
    let (tx3, mut rx3) = mpsc::unbounded_channel();
    let conn3 = state.handle_worker_connect("vps-1".to_owned(), tx3).await;
    let _ = rx3.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn3,
            WorkerToBroker::Hello {
                capabilities: sample_capabilities("vps-1", 4),
                guard_state: WorkerGuardState::Ready,
                active_runs: Vec::new(),
            },
        )
        .await;
    // Stale old disconnect fires after replacement Hello already failed the orphan via CAS.
    state.handle_worker_disconnect("vps-1", conn2).await;
    wait_for_alerts(&alerts, 6).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let orphan_stored = state
        .store
        .get_run(orphan_run.id)?
        .ok_or("missing orphan run")?;
    assert_eq!(
        orphan_stored.record.conclusion,
        Some(RunConclusion::Failure)
    );
    assert_eq!(
        alerts.lock().await.len(),
        6,
        "orphan reconnect + stale disconnect must emit exactly one failure alert"
    );

    srv_handle.abort();
    Ok(())
}

#[tokio::test]
async fn github_check_run_rerequest_of_old_commit_does_not_clear_broken_head() -> TestResult {
    let tmp = TempDir::new()?;
    let secret = "whsec-rereq";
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
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, notify_app).await;
    });

    let mock_gh = Arc::new(MockGitHubClient::new());
    mock_gh
        .set_config("owner/rereq", "01d01d0", r#"{"steps":["cargo test"]}"#)
        .await;
    mock_gh
        .set_head("owner/rereq", "01d01d0", "01d01d0", "tree-01d01d0")
        .await;

    let cfg = BrokerConfig::default()
        .with_db_path(tmp.path().join("broker.db"))
        .with_artifacts_dir(tmp.path().join("artifacts"))
        .with_public_url("https://ci.example.com")
        .with_worker_plaintext_token("vps-1", "tok-vps-1")
        .with_github(GitHubAppConfig {
            app_id: 12345,
            private_key_pem: "unused-in-mock".to_owned(),
            private_key_pem_path: None,
            webhook_secret: secret.to_owned(),
            api_base_url: "https://api.github.com".to_owned(),
            allowed_installation_ids: Vec::new(),
        })
        .with_notify_hub(NotifyHubConfig {
            url: format!("http://{addr}/v1/notify"),
            token: "notify-test-token".to_owned(),
            topic: "ci-router".to_owned(),
        });
    let store = Store::open(&cfg.db_path)?;
    let state = Arc::new(BrokerState::new(cfg, store, mock_gh)?);
    let app = build_router(Arc::clone(&state));

    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    let _ = rx.recv().await;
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

    let plan = sample_plan(false)?;

    // 1. Old commit 01d01d0 passes on main.
    let old_pass = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/rereq".to_owned(),
            installation_id: Some(7),
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "01d01d0".to_owned(),
            tree_sha: Some("tree-01d01d0".to_owned()),
            base_sha: None,
            clone_url: "https://github.com/owner/rereq.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    let _ = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::JobFinished {
                run_id: old_pass.id,
                conclusion: RunConclusion::Success,
                summary: "ok".to_owned(),
                duration_ms: 50,
                artifacts: Vec::new(),
            },
        )
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(15)).await;

    // 2. Newer HEAD commit 4e44e44 fails on main -> sends failure alert.
    let head_fail = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/rereq".to_owned(),
            installation_id: Some(7),
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "4e44e44".to_owned(),
            tree_sha: Some("tree-4e44e44".to_owned()),
            base_sha: None,
            clone_url: "https://github.com/owner/rereq.git".to_owned(),
            plan: plan.clone(),
            target_override: None,
        })
        .await?;
    let _ = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::JobFinished {
                run_id: head_fail.id,
                conclusion: RunConclusion::Failure,
                summary: "head broke".to_owned(),
                duration_ms: 60,
                artifacts: Vec::new(),
            },
        )
        .await;
    wait_for_alerts(&alerts, 1).await;
    assert_eq!(alerts.lock().await.len(), 1);
    assert_eq!(
        state
            .store
            .get_repo_notify_state("owner/rereq", "push:main")?,
        Some(RunConclusion::Failure)
    );

    // 3. GitHub `check_run` `rerequested` webhook on old commit 01d01d0 passes -> NO false recovery,
    //    and state remains Failure.
    let rereq_body = serde_json::json!({
        "action": "rerequested",
        "installation": { "id": 7 },
        "repository": {
            "full_name": "owner/rereq",
            "private": true,
            "clone_url": "https://github.com/owner/rereq.git",
            "default_branch": "main"
        },
        "check_run": {
            "head_sha": "01d01d0",
            "check_suite": {
                "head_sha": "01d01d0",
                "head_branch": "main",
                "pull_requests": []
            }
        }
    })
    .to_string();
    let sig = sign_webhook(secret, rereq_body.as_bytes())?;
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/github")
                .header("x-github-event", "check_run")
                .header("x-hub-signature-256", sig)
                .body(Body::from(rereq_body))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let body: serde_json::Value = serde_json::from_slice(&read_body_bytes(resp).await?)?;
    assert_eq!(body["status"], "enqueued");
    let rereq_run_id: Uuid = body["runId"].as_str().ok_or("missing runId")?.parse()?;
    let _ = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::JobFinished {
                run_id: rereq_run_id,
                conclusion: RunConclusion::Success,
                summary: "old commit passed again".to_owned(),
                duration_ms: 50,
                artifacts: Vec::new(),
            },
        )
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(
        alerts.lock().await.len(),
        1,
        "GitHub check_run rerequest on old commit 01d01d0 must not emit false recovery"
    );
    assert_eq!(
        state
            .store
            .get_repo_notify_state("owner/rereq", "push:main")?,
        Some(RunConclusion::Failure)
    );

    // 4. New commit f1f1f1f passes on main -> emits single recovery alert and clears Failure.
    let fix_pass = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "owner/rereq".to_owned(),
            installation_id: Some(7),
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "f1f1f1f".to_owned(),
            tree_sha: Some("tree-f1f1f1f".to_owned()),
            base_sha: None,
            clone_url: "https://github.com/owner/rereq.git".to_owned(),
            plan,
            target_override: None,
        })
        .await?;
    let _ = rx.recv().await;
    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::JobFinished {
                run_id: fix_pass.id,
                conclusion: RunConclusion::Success,
                summary: "fixed".to_owned(),
                duration_ms: 50,
                artifacts: Vec::new(),
            },
        )
        .await;
    wait_for_alerts(&alerts, 2).await;
    {
        let sent = alerts.lock().await;
        assert_eq!(sent.len(), 2);
        assert!(
            sent[1]["title"]
                .as_str()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains("back to green")
        );
        assert!(
            sent[1]["message"]
                .as_str()
                .unwrap_or("")
                .contains("f1f1f1f")
        );
    }
    assert_eq!(
        state
            .store
            .get_repo_notify_state("owner/rereq", "push:main")?,
        Some(RunConclusion::Success)
    );

    srv_handle.abort();
    Ok(())
}

#[test]
fn parse_github_billing_usage_calculates_monetary_rates_and_excludes_public_repos() -> TestResult {
    let now = Utc::now();
    let public_repos: HashSet<String> = ["public-tool".to_owned(), "acme/public-app".to_owned()]
        .into_iter()
        .collect();

    let payload = serde_json::json!({
        "usageItems": [
            {
                "date": "2026-12-01T12:45:44Z",
                "product": "actions",
                "sku": "Actions Linux Slim",
                "quantity": 60.0,
                "unitType": "Minutes",
                "pricePerUnit": 0.002,
                "repositoryName": "private-app"
            },
            {
                "date": "2026-12-01T13:00:00Z",
                "product": "actions",
                "sku": "Actions Linux",
                "quantity": 12.5,
                "unitType": "Minutes",
                "pricePerUnit": 0.006,
                "repositoryName": "acme/private-app"
            },
            {
                "date": "2026-12-02T09:00:00Z",
                "product": "Actions",
                "sku": "Actions Windows",
                "quantity": 6.0,
                "unitType": "minutes",
                "pricePerUnit": 0.01,
                "repositoryName": "private-app"
            },
            {
                "date": "2026-12-03T10:00:00Z",
                "product": "actions",
                "sku": "Actions macOS 3-core",
                "quantity": 3.0,
                "unitType": "MINUTES",
                "pricePerUnit": 0.062,
                "repositoryName": "private-app"
            },
            {
                "date": "2026-12-03T10:15:00Z",
                "product": "actions",
                "sku": "Actions Linux",
                "quantity": 500.0,
                "unitType": "Minutes",
                "pricePerUnit": 0.006,
                "repositoryName": "public-tool"
            },
            {
                "date": "2026-12-03T10:30:00Z",
                "product": "actions",
                "sku": "Actions macOS 3-core",
                "quantity": 100.0,
                "unitType": "Minutes",
                "pricePerUnit": 0.062,
                "repositoryName": "public-app"
            },
            {
                "date": "2026-12-03T11:00:00Z",
                "product": "actions",
                "sku": "Actions Storage",
                "quantity": 500.0,
                "unitType": "GigabyteHours",
                "repositoryName": "private-app"
            },
            {
                "date": "2026-12-03T12:00:00Z",
                "product": "packages",
                "sku": "Packages Storage",
                "quantity": 99.0,
                "unitType": "Minutes",
                "repositoryName": "private-app"
            }
        ]
    })
    .to_string();

    // Private rows only:
    // Linux Slim: 60 * 0.002 / 0.006 = 20.0
    // Linux:      12.5 * 0.006 / 0.006 = 12.5
    // Windows:    6 * 0.01 / 0.006 = 10.0
    // macOS 3c:   3 * 0.062 / 0.006 = 31.0
    // Total = 73.5 Linux-equivalent minutes (public repos public-tool & public-app excluded).
    let quota = parse_github_billing_usage(&payload, 2026, 4, 2000, 100, now, &public_repos)?;
    assert_eq!(quota.month, "2026-04");
    assert!((quota.used_minutes - 73.5).abs() < 1e-6);
    assert_eq!(quota.limit_minutes, 2000);
    assert!((quota.remaining_minutes - 1926.5).abs() < 1e-6);
    assert_eq!(quota.reserve_minutes, 100);
    assert!(!quota.overflow_blocked);
    assert_eq!(quota.stale_error, None);

    // SKU fallback rates when pricePerUnit is omitted.
    let empty_public = std::collections::HashSet::new();
    let fallback_payload = serde_json::json!({
        "usageItems": [
            { "product": "actions", "sku": "Actions Linux Slim", "quantity": 3.0, "unitType": "Minutes" },
            { "product": "actions", "sku": "Actions Linux ARM", "quantity": 6.0, "unitType": "Minutes" },
            { "product": "actions", "sku": "Actions Windows", "quantity": 6.0, "unitType": "Minutes" },
            { "product": "actions", "sku": "Actions macOS 3-core", "quantity": 3.0, "unitType": "Minutes" }
        ]
    })
    .to_string();
    // 3*(0.002/0.006)=1 + 6*(0.005/0.006)=5 + 6*(0.01/0.006)=10 + 3*(0.062/0.006)=31 = 47.0
    let fallback_quota =
        parse_github_billing_usage(&fallback_payload, 2026, 5, 2000, 100, now, &empty_public)?;
    assert!((fallback_quota.used_minutes - 47.0).abs() < 1e-6);

    // At exact reserve threshold (1900 used -> 100 remaining <= 100 reserve): overflow blocked.
    let near_limit = serde_json::json!({
        "usageItems": [
            { "product": "actions", "sku": "Actions Linux", "quantity": 1900.0, "unitType": "Minutes", "pricePerUnit": 0.006 }
        ]
    })
    .to_string();
    let blocked = parse_github_billing_usage(&near_limit, 2026, 12, 2000, 100, now, &empty_public)?;
    assert_eq!(blocked.month, "2026-12");
    assert!((blocked.used_minutes - 1900.0).abs() < 1e-6);
    assert!((blocked.remaining_minutes - 100.0).abs() < 1e-6);
    assert!(blocked.overflow_blocked);

    // Over limit clamps remaining_minutes to 0.0.
    let over_limit = serde_json::json!({
        "usageItems": [
            { "product": "actions", "sku": "Actions Linux", "quantity": 2500.0, "unitType": "Minutes", "pricePerUnit": 0.006 }
        ]
    })
    .to_string();
    let exhausted =
        parse_github_billing_usage(&over_limit, 2026, 12, 2000, 100, now, &empty_public)?;
    assert!((exhausted.remaining_minutes - 0.0).abs() < 1e-6);
    assert!(exhausted.overflow_blocked);

    // Billing config validation, debug redaction, and never serializing token.
    let billing = GitHubBillingConfig {
        username: "acme".to_owned(),
        monthly_free_minutes: 2000,
        overflow_reserve_minutes: 100,
        token: "github_pat_super_secret_value".to_owned(),
        api_base_url: "http://127.0.0.1:43899".to_owned(),
    };
    let debug_str = format!("{billing:?}");
    assert!(!debug_str.contains("github_pat_super_secret_value"));
    assert!(debug_str.contains("[redacted]"));
    let serialized = serde_json::to_string(&billing)?;
    assert!(!serialized.contains("github_pat_super_secret_value"));
    assert!(!serialized.contains("\"token\""));

    let mut ok_cfg = BrokerConfig::default().with_github_billing(billing);
    ok_cfg.normalize_and_validate()?;

    let mut bad_http = BrokerConfig::default().with_github_billing(GitHubBillingConfig {
        username: "acme".to_owned(),
        monthly_free_minutes: 2000,
        overflow_reserve_minutes: 100,
        token: String::new(),
        api_base_url: "http://127.0.0.1.evil.example".to_owned(),
    });
    assert!(bad_http.normalize_and_validate().is_err());

    Ok(())
}

#[tokio::test]
async fn live_billing_fetch_and_snapshot_quota_with_monthly_savings() -> TestResult {
    let tmp = TempDir::new()?;
    let fail_mode = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fail_mode_srv = Arc::clone(&fail_mode);
    let captured_auth = Arc::new(Mutex::new(Option::<String>::None));
    let captured_auth_srv = Arc::clone(&captured_auth);

    let billing_app = axum::Router::new()
        .route(
            "/users/{username}/settings/billing/usage",
            axum::routing::get(
                move |axum::extract::Path(username): axum::extract::Path<String>,
                      headers: axum::http::HeaderMap| {
                    let fail_mode_srv = Arc::clone(&fail_mode_srv);
                    let captured_auth_srv = Arc::clone(&captured_auth_srv);
                    async move {
                        if let Some(val) = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                        {
                            *captured_auth_srv.lock().await = Some(val.to_owned());
                        }
                        if fail_mode_srv.load(std::sync::atomic::Ordering::Acquire) {
                            return (
                                StatusCode::SERVICE_UNAVAILABLE,
                                "upstream billing api unavailable".to_owned(),
                            );
                        }
                        assert_eq!(username, "test-owner");
                        let body = serde_json::json!({
                            "usageItems": [
                                {
                                    "date": "2026-12-01T12:00:00Z",
                                    "product": "actions",
                                    "sku": "Actions Linux",
                                    "quantity": 100.0,
                                    "unitType": "Minutes",
                                    "pricePerUnit": 0.006,
                                    "repositoryName": "private-app"
                                },
                                {
                                    "date": "2026-12-02T12:00:00Z",
                                    "product": "actions",
                                    "sku": "Actions Windows",
                                    "quantity": 30.0,
                                    "unitType": "Minutes",
                                    "pricePerUnit": 0.01,
                                    "repositoryName": "private-app"
                                },
                                {
                                    "date": "2026-12-02T12:02:00Z",
                                    "product": "actions",
                                    "sku": "Actions Linux",
                                    "quantity": 900.0,
                                    "unitType": "Minutes",
                                    "pricePerUnit": 0.006,
                                    "repositoryName": "public-tool"
                                },
                                {
                                    "date": "2026-12-02T12:05:00Z",
                                    "product": "actions",
                                    "sku": "Actions Storage",
                                    "quantity": 400.0,
                                    "unitType": "GigabyteHours",
                                    "repositoryName": "private-app"
                                }
                            ]
                        })
                        .to_string();
                        (StatusCode::OK, body)
                    }
                },
            ),
        )
        .route(
            "/users/{username}/repos",
            axum::routing::get(|| async {
                let body = serde_json::json!([
                    { "name": "public-tool", "full_name": "test-owner/public-tool", "private": false },
                    { "name": "private-app", "full_name": "test-owner/private-app", "private": true }
                ])
                .to_string();
                (StatusCode::OK, body)
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, billing_app).await;
    });

    let cfg = BrokerConfig::default()
        .with_db_path(tmp.path().join("broker.db"))
        .with_artifacts_dir(tmp.path().join("artifacts"))
        .with_public_url("https://ci.example.com")
        .with_github_billing(GitHubBillingConfig {
            username: "test-owner".to_owned(),
            monthly_free_minutes: 2000,
            overflow_reserve_minutes: 100,
            token: "ghp_billing_test_token".to_owned(),
            api_base_url: format!("http://{addr}"),
        })
        .with_priority(PriorityOrder {
            light: vec!["vps-1".to_owned(), "win-1".to_owned()],
            heavy: vec!["mac-1".to_owned(), "win-1".to_owned()],
        });
    let store = Store::open(&cfg.db_path)?;
    let state = Arc::new(BrokerState::new(cfg, store, Arc::new(NoopGitHubClient))?);

    // Seed completed self-hosted runs in the current UTC month + boundary/non-self-hosted exclusions.
    let now = Utc::now();
    let month_start = Utc
        .with_ymd_and_hms(now.year(), now.month(), 1, 0, 0, 0)
        .single()
        .ok_or("invalid UTC month start")?;
    let plan = sample_plan(false)?;
    let insert_completed = |worker: Option<&str>,
                            conclusion: RunConclusion,
                            started: Option<chrono::DateTime<Utc>>,
                            finished: Option<chrono::DateTime<Utc>>|
     -> TestResult {
        let run = crate::store::StoredRun {
            record: RunRecord {
                id: Uuid::new_v4(),
                repo_full_name: "test-owner/app".to_owned(),
                installation_id: None,
                event_kind: TriggerKind::Push,
                ref_name: "main".to_owned(),
                pr_number: None,
                commit_sha: "abc1234567890".to_owned(),
                tree_sha: None,
                base_sha: None,
                check_name: "ci".to_owned(),
                check_run_id: None,
                tier: plan.tier,
                os_requirement: plan.os.clone(),
                tools: plan.tools.clone(),
                shell: plan.shell,
                steps: plan.steps.clone(),
                env: plan.env.clone(),
                timeout_minutes: plan.timeout_minutes,
                fallback: plan.fallback.clone(),
                artifacts_cfg: plan.artifacts.clone(),
                tested_tree_skip: false,
                config_hash: plan.config_hash.clone(),
                concurrency_group: "push:test-owner/app:main".to_owned(),
                status: RunStatus::Completed,
                conclusion: Some(conclusion),
                assigned_worker: worker.map(str::to_owned),
                target_override: None,
                routing: None,
                summary: Some("done".to_owned()),
                fallback_error: None,
                is_deploy: false,
                created_at: started.unwrap_or(now),
                started_at: started,
                finished_at: finished,
            },
            clone_url: "https://github.com/test-owner/app.git".to_owned(),
            is_draft: false,
            plan_hash: plan.plan_hash.clone(),
            trusted_for_tested_tree: false,
            concurrency: ci_router_protocol::config::ConcurrencyPolicy::QueueLatest,
            default_branch: Some("main".to_owned()),
            origin_created_at: None,
            deploy_secrets: Vec::new(),
            pending_deploy: None,
        };
        state.store.insert_run(&run)?;
        Ok(())
    };

    // Two current-month self-hosted runs: 10.0m + 2.5m = 12.5m.
    insert_completed(
        Some("vps-1"),
        RunConclusion::Success,
        Some(month_start + Duration::minutes(5)),
        Some(month_start + Duration::minutes(15)),
    )?;
    insert_completed(
        Some("mac-1"),
        RunConclusion::Failure,
        Some(month_start + Duration::minutes(20)),
        Some(month_start + Duration::minutes(22) + Duration::seconds(30)),
    )?;
    // Prior-month self-hosted run finishing 1 second before UTC month start (excluded).
    insert_completed(
        Some("vps-1"),
        RunConclusion::Success,
        Some(month_start - Duration::minutes(30)),
        Some(month_start - Duration::seconds(1)),
    )?;
    // DispatchedGithub run with no assigned worker (excluded).
    insert_completed(None, RunConclusion::DispatchedGithub, None, Some(now))?;

    state.refresh_github_quota().await;
    assert_eq!(
        captured_auth.lock().await.as_deref(),
        Some("Bearer ghp_billing_test_token")
    );

    let app = build_router(Arc::clone(&state));
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/snapshot")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await?;
    let snap: DashboardSnapshot = serde_json::from_slice(&body)?;
    assert_eq!(snap.worker_order, ["vps-1", "win-1", "mac-1"]);
    let quota = snap.quota.ok_or("expected quota summary on snapshot")?;
    assert_eq!(quota.self_hosted_runs_this_month, 2);
    assert!((quota.self_hosted_minutes_this_month - 12.5).abs() < 1e-6);

    let gh = quota
        .github_actions
        .ok_or("expected githubActions quota on snapshot")?;
    // 100*(0.006/0.006) + 30*(0.01/0.006) = 150.0m used (public repo public-tool excluded), 1850m left.
    assert!((gh.used_minutes - 150.0).abs() < 1e-6);
    assert_eq!(gh.limit_minutes, 2000);
    assert!((gh.remaining_minutes - 1850.0).abs() < 1e-6);
    assert_eq!(gh.reserve_minutes, 100);
    assert!(!gh.overflow_blocked);
    assert_eq!(gh.stale_error, None);

    // Transient billing API failure after a verified reading preserves previous quota values and records stale_error.
    fail_mode.store(true, std::sync::atomic::Ordering::Release);
    state.refresh_github_quota().await;
    let stale_gh = state
        .current_github_quota()
        .await
        .ok_or("expected preserved quota on transient error")?;
    assert!((stale_gh.used_minutes - 150.0).abs() < 1e-6);
    assert!((stale_gh.remaining_minutes - 1850.0).abs() < 1e-6);
    let stale_msg = stale_gh
        .stale_error
        .as_deref()
        .ok_or("expected stale_error after HTTP 503")?;
    assert!(stale_msg.contains("503"));
    assert!(!stale_msg.contains("ghp_billing_test_token"));

    srv_handle.abort();
    Ok(())
}

fn github_overflow_plan() -> TestResult<ci_router_protocol::config::ResolvedPlan> {
    let raw_cfg = serde_json::json!({
        "steps": ["cargo test"],
        "fallback": {
            "mode": "github",
            "afterMinutes": 1,
            "workflow": "ci.yml"
        }
    })
    .to_string();
    let ci_cfg = CiConfig::parse_and_validate(&raw_cfg)?;
    match ci_cfg.resolve(&TriggerContext {
        kind: TriggerKind::PullRequest,
        branch: "feat/overflow-guard".to_owned(),
        default_branch: None,
        is_draft: false,
        changed_files: None,
    })? {
        EventResolution::Run(p) => Ok(*p),
        EventResolution::Skip(reason) => Err(format!("unexpected skip: {reason}").into()),
    }
}

fn backdate_run_created_at(
    db_path: &std::path::Path,
    run_id: Uuid,
    minutes_ago: i64,
) -> TestResult {
    let conn = rusqlite::Connection::open(db_path)?;
    let old_ts = (Utc::now() - Duration::minutes(minutes_ago)).to_rfc3339();
    conn.execute(
        "UPDATE runs SET created_at = ?1 WHERE id = ?2",
        rusqlite::params![old_ts, run_id.to_string()],
    )?;
    Ok(())
}

#[tokio::test]
async fn automatic_overflow_budget_guard_holds_queued_run_below_reserve() -> TestResult {
    let tmp = TempDir::new()?;

    // Mock billing endpoint returning 1920m used of 2000m (80m left <= 100m reserve).
    let billing_app = axum::Router::new()
        .route(
            "/users/{username}/settings/billing/usage",
            axum::routing::get(|| async {
                let body = serde_json::json!({
                    "usageItems": [
                        {
                            "date": "2026-12-10T08:00:00Z",
                            "product": "actions",
                            "sku": "Actions Linux",
                            "quantity": 1920.0,
                            "unitType": "Minutes",
                            "pricePerUnit": 0.006,
                            "repositoryName": "guarded-repo"
                        }
                    ]
                })
                .to_string();
                (StatusCode::OK, body)
            }),
        )
        .route(
            "/users/{username}/repos",
            axum::routing::get(|| async { (StatusCode::OK, "[]".to_owned()) }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, billing_app).await;
    });

    let mock_gh = Arc::new(MockGitHubClient::new());
    let cfg = BrokerConfig::default()
        .with_db_path(tmp.path().join("broker.db"))
        .with_artifacts_dir(tmp.path().join("artifacts"))
        .with_public_url("https://ci.example.com")
        .with_github(GitHubAppConfig {
            app_id: 12345,
            private_key_pem: "unused-in-mock".to_owned(),
            private_key_pem_path: None,
            webhook_secret: "secret".to_owned(),
            api_base_url: "https://api.github.com".to_owned(),
            allowed_installation_ids: Vec::new(),
        })
        .with_github_billing(GitHubBillingConfig {
            username: "test-owner".to_owned(),
            monthly_free_minutes: 2000,
            overflow_reserve_minutes: 100,
            token: "ghp_guard_test_token".to_owned(),
            api_base_url: format!("http://{addr}"),
        });
    let store = Store::open(&cfg.db_path)?;
    let state = Arc::new(BrokerState::new(
        cfg,
        store,
        Arc::clone(&mock_gh) as Arc<dyn GitHubClient>,
    )?);

    state.refresh_github_quota().await;
    let quota = state
        .current_github_quota()
        .await
        .ok_or("expected cached quota")?;
    assert!(quota.overflow_blocked);
    assert!((quota.remaining_minutes - 80.0).abs() < 1e-6);

    let run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "test-owner/guarded-repo".to_owned(),
            installation_id: Some(42),
            event_kind: TriggerKind::PullRequest,
            ref_name: "feat/overflow-guard".to_owned(),
            pr_number: Some(10),
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "1111222233334444".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/test-owner/guarded-repo.git".to_owned(),
            plan: github_overflow_plan()?,
            target_override: None,
        })
        .await?;

    backdate_run_created_at(&state.config.db_path, run.id, 5)?;
    state.schedule_pending().await;

    let refreshed = state
        .store
        .get_run(run.id)?
        .ok_or("missing queued run")?
        .record;
    assert_eq!(refreshed.status, RunStatus::Queued);
    assert!(
        mock_gh.dispatched_workflows.lock().await.is_empty(),
        "automatic overflow must NOT dispatch when quota is below reserve"
    );
    let err_msg = refreshed
        .fallback_error
        .as_deref()
        .ok_or("expected fallback_error explaining paused overflow")?;
    assert!(
        err_msg.contains("GitHub overflow paused: free Actions quota below reserve"),
        "unexpected fallback_error: {err_msg}"
    );
    assert!(err_msg.contains("80m remaining"));
    assert!(err_msg.contains("100m reserve"));

    // Explicit manual operator click still overrides the automatic guard.
    let overridden = state.manual_fallback(run.id).await?;
    assert_eq!(overridden.status, RunStatus::Completed);
    assert_eq!(overridden.conclusion, Some(RunConclusion::DispatchedGithub));
    assert_eq!(overridden.fallback_error, None);
    let dispatched = mock_gh.dispatched_workflows.lock().await;
    assert_eq!(dispatched.len(), 1);
    assert_eq!(dispatched[0].1, "ci.yml");

    srv_handle.abort();
    Ok(())
}

#[tokio::test]
async fn fail_closed_overflow_guard_on_slow_first_fetch_401_and_missing_token() -> TestResult {
    // 1. Slow first billing fetch (200ms) on restart: overflow stays held until verified.
    let tmp_slow = TempDir::new()?;
    let slow_app = axum::Router::new()
        .route(
            "/users/{username}/settings/billing/usage",
            axum::routing::get(|| async {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                let body = serde_json::json!({
                    "usageItems": [
                        { "product": "actions", "sku": "Actions Linux", "quantity": 10.0, "unitType": "Minutes", "pricePerUnit": 0.006 }
                    ]
                })
                .to_string();
                (StatusCode::OK, body)
            }),
        )
        .route(
            "/users/{username}/repos",
            axum::routing::get(|| async { (StatusCode::OK, "[]".to_owned()) }),
        );
    let listener_slow = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr_slow = listener_slow.local_addr()?;
    let srv_slow = tokio::spawn(async move {
        let _ = axum::serve(listener_slow, slow_app).await;
    });

    let mock_gh_slow = Arc::new(MockGitHubClient::new());
    let cfg_slow = BrokerConfig::default()
        .with_db_path(tmp_slow.path().join("broker.db"))
        .with_artifacts_dir(tmp_slow.path().join("artifacts"))
        .with_public_url("https://ci.example.com")
        .with_github(GitHubAppConfig {
            app_id: 1,
            private_key_pem: "unused".to_owned(),
            private_key_pem_path: None,
            webhook_secret: "secret".to_owned(),
            api_base_url: "https://api.github.com".to_owned(),
            allowed_installation_ids: Vec::new(),
        })
        .with_github_billing(GitHubBillingConfig {
            username: "test-owner".to_owned(),
            monthly_free_minutes: 2000,
            overflow_reserve_minutes: 100,
            token: "ghp_slow_token".to_owned(),
            api_base_url: format!("http://{addr_slow}"),
        });
    let state_slow = Arc::new(BrokerState::new(
        cfg_slow,
        Store::open(&tmp_slow.path().join("broker.db"))?,
        Arc::clone(&mock_gh_slow) as Arc<dyn GitHubClient>,
    )?);

    // Kick off the slow initial refresh in the background like startup does.
    let refresh_task = {
        let st = Arc::clone(&state_slow);
        tokio::spawn(async move {
            st.refresh_github_quota().await;
        })
    };

    let slow_run = state_slow
        .enqueue_run(EnqueueRequest {
            repo_full_name: "test-owner/app".to_owned(),
            installation_id: Some(7),
            event_kind: TriggerKind::PullRequest,
            ref_name: "feat/slow-start".to_owned(),
            pr_number: Some(1),
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "aaaa1111bbbb2222".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/test-owner/app.git".to_owned(),
            plan: github_overflow_plan()?,
            target_override: None,
        })
        .await?;
    backdate_run_created_at(&state_slow.config.db_path, slow_run.id, 5)?;
    state_slow.schedule_pending().await;

    let while_unknown = state_slow
        .store
        .get_run(slow_run.id)?
        .ok_or("missing slow run")?
        .record;
    assert_eq!(while_unknown.status, RunStatus::Queued);
    assert!(mock_gh_slow.dispatched_workflows.lock().await.is_empty());
    assert!(
        while_unknown
            .fallback_error
            .as_deref()
            .unwrap_or("")
            .contains("GitHub overflow held: Actions quota not yet verified")
    );

    // Once the slow first fetch completes with healthy quota, scheduling dispatches overflow.
    refresh_task.await?;
    state_slow.schedule_pending().await;
    let after_verified = state_slow
        .store
        .get_run(slow_run.id)?
        .ok_or("missing slow run after verify")?
        .record;
    assert_eq!(after_verified.status, RunStatus::Completed);
    assert_eq!(
        after_verified.conclusion,
        Some(RunConclusion::DispatchedGithub)
    );
    assert_eq!(mock_gh_slow.dispatched_workflows.lock().await.len(), 1);
    srv_slow.abort();

    // 2. First-fetch 401 failure stores a visible error quota, holds overflow, and surfaces in /api/snapshot.
    let tmp_401 = TempDir::new()?;
    let unauth_app = axum::Router::new().route(
        "/users/{username}/settings/billing/usage",
        axum::routing::get(|| async {
            (
                StatusCode::UNAUTHORIZED,
                r#"{"message":"Bad credentials"}"#.to_owned(),
            )
        }),
    );
    let listener_401 = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr_401 = listener_401.local_addr()?;
    let srv_401 = tokio::spawn(async move {
        let _ = axum::serve(listener_401, unauth_app).await;
    });

    let mock_gh_401 = Arc::new(MockGitHubClient::new());
    let cfg_401 = BrokerConfig::default()
        .with_db_path(tmp_401.path().join("broker.db"))
        .with_artifacts_dir(tmp_401.path().join("artifacts"))
        .with_public_url("https://ci.example.com")
        .with_github(GitHubAppConfig {
            app_id: 1,
            private_key_pem: "unused".to_owned(),
            private_key_pem_path: None,
            webhook_secret: "secret".to_owned(),
            api_base_url: "https://api.github.com".to_owned(),
            allowed_installation_ids: Vec::new(),
        })
        .with_github_billing(GitHubBillingConfig {
            username: "test-owner".to_owned(),
            monthly_free_minutes: 2000,
            overflow_reserve_minutes: 100,
            token: "ghp_bad_token_secret".to_owned(),
            api_base_url: format!("http://{addr_401}"),
        });
    let state_401 = Arc::new(BrokerState::new(
        cfg_401,
        Store::open(&tmp_401.path().join("broker.db"))?,
        Arc::clone(&mock_gh_401) as Arc<dyn GitHubClient>,
    )?);

    state_401.refresh_github_quota().await;
    let snap_401 = state_401.dashboard_snapshot().await?;
    let gh_401 = snap_401
        .quota
        .and_then(|q| q.github_actions)
        .ok_or("expected error quota surfaced on snapshot after first-fetch 401")?;
    assert!(gh_401.overflow_blocked);
    assert!((gh_401.remaining_minutes - 0.0).abs() < 1e-6);
    let err_401 = gh_401.stale_error.as_deref().unwrap_or("");
    assert!(err_401.contains("401"));
    assert!(!err_401.contains("ghp_bad_token_secret"));

    let run_401 = state_401
        .enqueue_run(EnqueueRequest {
            repo_full_name: "test-owner/app".to_owned(),
            installation_id: Some(7),
            event_kind: TriggerKind::PullRequest,
            ref_name: "feat/401".to_owned(),
            pr_number: Some(2),
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "cccc3333dddd4444".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/test-owner/app.git".to_owned(),
            plan: github_overflow_plan()?,
            target_override: None,
        })
        .await?;
    backdate_run_created_at(&state_401.config.db_path, run_401.id, 5)?;
    state_401.schedule_pending().await;
    assert!(mock_gh_401.dispatched_workflows.lock().await.is_empty());
    let run_401_after = state_401
        .store
        .get_run(run_401.id)?
        .ok_or("missing 401 run")?
        .record;
    assert_eq!(run_401_after.status, RunStatus::Queued);
    assert!(
        run_401_after
            .fallback_error
            .as_deref()
            .unwrap_or("")
            .contains("GitHub overflow held: Actions quota not yet verified")
    );
    srv_401.abort();

    // 3. Missing billing token seeds visible warning + blocks automatic overflow.
    let tmp_missing = TempDir::new()?;
    let mock_gh_missing = Arc::new(MockGitHubClient::new());
    let cfg_missing = BrokerConfig::default()
        .with_db_path(tmp_missing.path().join("broker.db"))
        .with_artifacts_dir(tmp_missing.path().join("artifacts"))
        .with_public_url("https://ci.example.com")
        .with_github(GitHubAppConfig {
            app_id: 1,
            private_key_pem: "unused".to_owned(),
            private_key_pem_path: None,
            webhook_secret: "secret".to_owned(),
            api_base_url: "https://api.github.com".to_owned(),
            allowed_installation_ids: Vec::new(),
        })
        .with_github_billing(GitHubBillingConfig {
            username: "test-owner".to_owned(),
            monthly_free_minutes: 2000,
            overflow_reserve_minutes: 100,
            token: String::new(),
            api_base_url: "https://api.github.com".to_owned(),
        });
    let state_missing = Arc::new(BrokerState::new(
        cfg_missing,
        Store::open(&tmp_missing.path().join("broker.db"))?,
        Arc::clone(&mock_gh_missing) as Arc<dyn GitHubClient>,
    )?);

    let seeded = state_missing
        .current_github_quota()
        .await
        .ok_or("expected seeded missing-token quota")?;
    assert!(seeded.overflow_blocked);
    assert_eq!(
        seeded.stale_error.as_deref(),
        Some("CI_ROUTER_GITHUB_BILLING_TOKEN is not set")
    );

    let run_missing = state_missing
        .enqueue_run(EnqueueRequest {
            repo_full_name: "test-owner/app".to_owned(),
            installation_id: Some(7),
            event_kind: TriggerKind::PullRequest,
            ref_name: "feat/missing-token".to_owned(),
            pr_number: Some(3),
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "eeee5555ffff6666".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/test-owner/app.git".to_owned(),
            plan: github_overflow_plan()?,
            target_override: None,
        })
        .await?;
    backdate_run_created_at(&state_missing.config.db_path, run_missing.id, 5)?;
    state_missing.schedule_pending().await;
    assert!(mock_gh_missing.dispatched_workflows.lock().await.is_empty());
    let run_missing_after = state_missing
        .store
        .get_run(run_missing.id)?
        .ok_or("missing token run")?
        .record;
    assert_eq!(run_missing_after.status, RunStatus::Queued);
    assert!(
        run_missing_after
            .fallback_error
            .as_deref()
            .unwrap_or("")
            .contains("CI_ROUTER_GITHUB_BILLING_TOKEN is not set")
    );

    Ok(())
}

#[tokio::test]
async fn month_rollover_invalidates_prior_month_blocked_quota_and_refreshes() -> TestResult {
    let tmp = TempDir::new()?;
    let fetch_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fetch_hits_srv = Arc::clone(&fetch_hits);

    let billing_app = axum::Router::new()
        .route(
            "/users/{username}/settings/billing/usage",
            axum::routing::get(move || {
                let fetch_hits_srv = Arc::clone(&fetch_hits_srv);
                async move {
                    fetch_hits_srv.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                    let body = serde_json::json!({ "usageItems": [] }).to_string();
                    (StatusCode::OK, body)
                }
            }),
        )
        .route(
            "/users/{username}/repos",
            axum::routing::get(|| async { (StatusCode::OK, "[]".to_owned()) }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, billing_app).await;
    });

    let mock_gh = Arc::new(MockGitHubClient::new());
    let cfg = BrokerConfig::default()
        .with_db_path(tmp.path().join("broker.db"))
        .with_artifacts_dir(tmp.path().join("artifacts"))
        .with_public_url("https://ci.example.com")
        .with_github(GitHubAppConfig {
            app_id: 1,
            private_key_pem: "unused".to_owned(),
            private_key_pem_path: None,
            webhook_secret: "secret".to_owned(),
            api_base_url: "https://api.github.com".to_owned(),
            allowed_installation_ids: Vec::new(),
        })
        .with_github_billing(GitHubBillingConfig {
            username: "test-owner".to_owned(),
            monthly_free_minutes: 2000,
            overflow_reserve_minutes: 100,
            token: "ghp_rollover_token".to_owned(),
            api_base_url: format!("http://{addr}"),
        });
    let state = Arc::new(BrokerState::new(
        cfg,
        Store::open(&tmp.path().join("broker.db"))?,
        Arc::clone(&mock_gh) as Arc<dyn GitHubClient>,
    )?);

    // Seed a blocked quota cached from the previous UTC month (e.g. 2026-11 while clock is 2026-12).
    let now = Utc::now();
    let (prev_year, prev_month) = if now.month() == 1 {
        (now.year() - 1, 12u32)
    } else {
        (now.year(), now.month() - 1)
    };
    let current_month_str = format!("{:04}-{:02}", now.year(), now.month());
    let prev_month_str = format!("{prev_year:04}-{prev_month:02}");
    state
        .set_cached_quota_for_test(
            ci_router_protocol::wire::GitHubActionsQuota {
                month: prev_month_str,
                used_minutes: 1990.0,
                limit_minutes: 2000,
                remaining_minutes: 10.0,
                reserve_minutes: 100,
                overflow_blocked: true,
                refreshed_at: now - Duration::days(2),
                stale_error: None,
            },
            true,
        )
        .await;

    let run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "test-owner/rollover".to_owned(),
            installation_id: Some(9),
            event_kind: TriggerKind::PullRequest,
            ref_name: "feat/rollover".to_owned(),
            pr_number: Some(4),
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "1234567890abcdef".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/test-owner/rollover.git".to_owned(),
            plan: github_overflow_plan()?,
            target_override: None,
        })
        .await?;
    backdate_run_created_at(&state.config.db_path, run.id, 5)?;

    // First tick sees old-month reading, holds overflow with rollover message, and triggers a single refresh.
    state.schedule_pending().await;
    let held = state
        .store
        .get_run(run.id)?
        .ok_or("missing rollover run")?
        .record;
    assert_eq!(held.status, RunStatus::Queued);
    assert_eq!(
        held.fallback_error.as_deref(),
        Some("GitHub overflow held: refreshing new month quota")
    );
    assert!(mock_gh.dispatched_workflows.lock().await.is_empty());

    // Wait for the background rollover refresh to finish against the local mock server.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if let Some(q) = state.current_github_quota().await
            && q.month == current_month_str
            && !q.overflow_blocked
        {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("timed out waiting for rollover quota refresh".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(fetch_hits.load(std::sync::atomic::Ordering::Acquire), 1);

    // Next scheduler tick now dispatches overflow with the fresh new-month quota.
    state.schedule_pending().await;
    let after = state
        .store
        .get_run(run.id)?
        .ok_or("missing rollover run after refresh")?
        .record;
    assert_eq!(after.status, RunStatus::Completed);
    assert_eq!(after.conclusion, Some(RunConclusion::DispatchedGithub));
    assert_eq!(mock_gh.dispatched_workflows.lock().await.len(), 1);

    srv_handle.abort();
    Ok(())
}

#[tokio::test]
async fn sse_emits_quota_updated_on_billing_refresh_and_self_hosted_run_completion() -> TestResult {
    let tmp = TempDir::new()?;
    let billing_app = axum::Router::new()
        .route(
            "/users/{username}/settings/billing/usage",
            axum::routing::get(|| async {
                let body = serde_json::json!({
                    "usageItems": [
                        {
                            "product": "actions",
                            "sku": "Actions Linux",
                            "quantity": 40.0,
                            "unitType": "Minutes",
                            "pricePerUnit": 0.006,
                            "repositoryName": "private-app"
                        }
                    ]
                })
                .to_string();
                (StatusCode::OK, body)
            }),
        )
        .route(
            "/users/{username}/repos",
            axum::routing::get(|| async { (StatusCode::OK, "[]".to_owned()) }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, billing_app).await;
    });

    let cfg = BrokerConfig::default()
        .with_db_path(tmp.path().join("broker.db"))
        .with_artifacts_dir(tmp.path().join("artifacts"))
        .with_public_url("https://ci.example.com")
        .with_github_billing(GitHubBillingConfig {
            username: "test-owner".to_owned(),
            monthly_free_minutes: 2000,
            overflow_reserve_minutes: 100,
            token: "ghp_sse_quota_token".to_owned(),
            api_base_url: format!("http://{addr}"),
        });
    let state = Arc::new(BrokerState::new(
        cfg,
        Store::open(&tmp.path().join("broker.db"))?,
        Arc::new(NoopGitHubClient),
    )?);

    let mut sse_rx = state.subscribe_events();

    // 1. Billing refresh emits SseEvent::QuotaUpdated with updated GitHub quota & bumped version.
    let ver_before = state.snapshot_version();
    state.refresh_github_quota().await;
    let evt = tokio::time::timeout(std::time::Duration::from_secs(2), sse_rx.recv()).await??;
    match evt {
        ci_router_protocol::wire::SseEvent::QuotaUpdated { version, quota } => {
            assert!(version > ver_before);
            let gh = quota
                .github_actions
                .ok_or("expected github_actions in QuotaUpdated event")?;
            assert!((gh.used_minutes - 40.0).abs() < 1e-6);
            assert!((gh.remaining_minutes - 1960.0).abs() < 1e-6);
        }
        other => return Err(format!("expected QuotaUpdated after refresh, got {other:?}").into()),
    }

    // 2. Completing a self-hosted run emits SseEvent::QuotaUpdated with incremented monthly run count.
    let (tx, mut rx) = mpsc::unbounded_channel();
    let conn = state.handle_worker_connect("vps-1".to_owned(), tx).await;
    let _ = rx.recv().await;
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

    let run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "test-owner/private-app".to_owned(),
            installation_id: None,
            event_kind: TriggerKind::Push,
            ref_name: "main".to_owned(),
            pr_number: None,
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "abcd1234ef567890".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/test-owner/private-app.git".to_owned(),
            plan: sample_plan(false)?,
            target_override: None,
        })
        .await?;
    let _ = rx.recv().await; // DispatchJob

    // Drain prior WorkerUpdated / RunUpdated events before finishing the run.
    while sse_rx.try_recv().is_ok() {}

    state
        .handle_worker_message(
            "vps-1",
            conn,
            WorkerToBroker::JobFinished {
                run_id: run.id,
                conclusion: RunConclusion::Success,
                summary: "all checks green".to_owned(),
                duration_ms: 120_000,
                artifacts: Vec::new(),
            },
        )
        .await;

    let mut saw_quota_update = None;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(std::time::Duration::from_millis(200), sse_rx.recv()).await {
            Ok(Ok(ci_router_protocol::wire::SseEvent::QuotaUpdated { version, quota })) => {
                saw_quota_update = Some((version, quota));
                break;
            }
            Ok(Ok(_)) => continue,
            _ => break,
        }
    }
    let (version, quota) =
        saw_quota_update.ok_or("expected QuotaUpdated SSE event on self-hosted run completion")?;
    assert!(version > ver_before + 1);
    assert_eq!(quota.self_hosted_runs_this_month, 1);
    assert!(quota.github_actions.is_some());

    srv_handle.abort();
    Ok(())
}

#[tokio::test]
async fn public_repo_lookup_failure_preserves_previous_quota_as_stale() -> TestResult {
    let tmp = TempDir::new()?;
    let fail_repos = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fail_repos_route = Arc::clone(&fail_repos);
    let billing_app = axum::Router::new()
        .route(
            "/users/{username}/settings/billing/usage",
            axum::routing::get(|| async {
                let body = serde_json::json!({
                    "usageItems": [
                        {
                            "product": "actions",
                            "sku": "Actions Linux",
                            "quantity": 5.0,
                            "unitType": "Minutes",
                            "pricePerUnit": 0.006,
                            "repositoryName": "private-app"
                        },
                        {
                            "product": "actions",
                            "sku": "Actions Linux",
                            "quantity": 3000.0,
                            "unitType": "Minutes",
                            "pricePerUnit": 0.006,
                            "repositoryName": "public-oss"
                        }
                    ]
                })
                .to_string();
                (StatusCode::OK, body)
            }),
        )
        .route(
            "/users/{username}/repos",
            axum::routing::get(move || {
                let fail = Arc::clone(&fail_repos_route);
                async move {
                    if fail.load(std::sync::atomic::Ordering::Acquire) {
                        (StatusCode::BAD_GATEWAY, "upstream error".to_owned())
                    } else {
                        let body = serde_json::json!([
                            { "name": "public-oss", "full_name": "test-owner/public-oss", "private": false }
                        ])
                        .to_string();
                        (StatusCode::OK, body)
                    }
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, billing_app).await;
    });

    let cfg = BrokerConfig::default()
        .with_db_path(tmp.path().join("broker.db"))
        .with_artifacts_dir(tmp.path().join("artifacts"))
        .with_public_url("https://ci.example.com")
        .with_github_billing(GitHubBillingConfig {
            username: "test-owner".to_owned(),
            monthly_free_minutes: 2000,
            overflow_reserve_minutes: 100,
            token: "ghp_public_lookup_token".to_owned(),
            api_base_url: format!("http://{addr}"),
        });
    let state = Arc::new(BrokerState::new(
        cfg,
        Store::open(&tmp.path().join("broker.db"))?,
        Arc::new(NoopGitHubClient),
    )?);

    // 1. Healthy fetch excludes public-oss and records 5m used / 1995m remaining.
    state.refresh_github_quota().await;
    let first = state
        .current_github_quota()
        .await
        .ok_or("expected initial quota")?;
    assert!((first.used_minutes - 5.0).abs() < 1e-6);
    assert!((first.remaining_minutes - 1995.0).abs() < 1e-6);
    assert!(!first.overflow_blocked);
    assert!(first.stale_error.is_none());

    // 2. When /repos returns 502, keep the prior 5m reading and attach stale_error instead of
    //    miscounting 3,000 public minutes as verified private usage.
    fail_repos.store(true, std::sync::atomic::Ordering::Release);
    state.refresh_github_quota().await;
    let second = state
        .current_github_quota()
        .await
        .ok_or("expected preserved quota on /repos 502")?;
    assert!((second.used_minutes - 5.0).abs() < 1e-6);
    assert!((second.remaining_minutes - 1995.0).abs() < 1e-6);
    assert!(!second.overflow_blocked);
    assert!(
        second
            .stale_error
            .as_deref()
            .is_some_and(|err| err.contains("502"))
    );

    srv_handle.abort();
    Ok(())
}

#[tokio::test]
async fn missing_billing_token_keeps_missing_token_reason_across_month_rollover() -> TestResult {
    let tmp = TempDir::new()?;
    let mock_gh = Arc::new(MockGitHubClient::new());
    let cfg = BrokerConfig::default()
        .with_db_path(tmp.path().join("broker.db"))
        .with_artifacts_dir(tmp.path().join("artifacts"))
        .with_public_url("https://ci.example.com")
        .with_github(GitHubAppConfig {
            app_id: 1,
            private_key_pem: "unused".to_owned(),
            private_key_pem_path: None,
            webhook_secret: "secret".to_owned(),
            api_base_url: "https://api.github.com".to_owned(),
            allowed_installation_ids: Vec::new(),
        })
        .with_github_billing(GitHubBillingConfig {
            username: "test-owner".to_owned(),
            monthly_free_minutes: 2000,
            overflow_reserve_minutes: 100,
            token: String::new(),
            api_base_url: "https://api.github.com".to_owned(),
        });
    let state = Arc::new(BrokerState::new(
        cfg,
        Store::open(&tmp.path().join("broker.db"))?,
        Arc::clone(&mock_gh) as Arc<dyn GitHubClient>,
    )?);

    let now = Utc::now();
    let (prev_year, prev_month) = if now.month() == 1 {
        (now.year() - 1, 12u32)
    } else {
        (now.year(), now.month() - 1)
    };
    state
        .set_cached_quota_for_test(
            ci_router_protocol::wire::GitHubActionsQuota {
                month: format!("{prev_year:04}-{prev_month:02}"),
                used_minutes: 0.0,
                limit_minutes: 2000,
                remaining_minutes: 0.0,
                reserve_minutes: 100,
                overflow_blocked: true,
                refreshed_at: now - Duration::days(2),
                stale_error: Some("CI_ROUTER_GITHUB_BILLING_TOKEN is not set".to_owned()),
            },
            false,
        )
        .await;

    let run = state
        .enqueue_run(EnqueueRequest {
            repo_full_name: "test-owner/no-token-rollover".to_owned(),
            installation_id: Some(9),
            event_kind: TriggerKind::PullRequest,
            ref_name: "feat/no-token".to_owned(),
            pr_number: Some(5),
            is_draft: false,
            trusted_for_tested_tree: false,
            default_branch: Some("main".to_owned()),
            commit_sha: "1234567890abcdef".to_owned(),
            tree_sha: None,
            base_sha: None,
            clone_url: "https://github.com/test-owner/no-token-rollover.git".to_owned(),
            plan: github_overflow_plan()?,
            target_override: None,
        })
        .await?;
    backdate_run_created_at(&state.config.db_path, run.id, 5)?;

    state.schedule_pending().await;
    let held = state.store.get_run(run.id)?.ok_or("missing run")?.record;
    assert_eq!(held.status, RunStatus::Queued);
    assert!(
        held.fallback_error
            .as_deref()
            .is_some_and(|msg| msg.contains("CI_ROUTER_GITHUB_BILLING_TOKEN is not set")),
        "unexpected fallback_error: {:?}",
        held.fallback_error
    );
    assert!(mock_gh.dispatched_workflows.lock().await.is_empty());
    Ok(())
}
