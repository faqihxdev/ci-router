mod http;
mod init;
mod logs;
mod posthog_sink;
mod secret;
mod terminal;

use ci_router_broker::{BrokerConfig, EMBEDDED_UI_HTML, sha256_hex};
use ci_router_protocol::config::{CiConfig, generate_schema_json};
use ci_router_protocol::obs;
use ci_router_protocol::routing::WorkerGuardState;
use ci_router_protocol::wire::{DashboardSnapshot, RunRecord, WorkerControlMode};
use ci_router_worker::WorkerConfig;
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::io::{IsTerminal, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use uuid::Uuid;

const DEFAULT_BROKER_URL: &str = "http://127.0.0.1:43874";

#[derive(Debug, Parser)]
#[command(
    name = "ci-router",
    version,
    about = "Hybrid self-hosted CI broker, worker, and CLI"
)]
struct Cli {
    /// Emit structured JSON logs instead of compact human-readable logs.
    #[arg(long, global = true)]
    json_logs: bool,

    /// Optional broker admin bearer token for operator API calls.
    #[arg(
        long,
        global = true,
        env = "CI_ROUTER_ADMIN_TOKEN",
        hide_env_values = true
    )]
    admin_token: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the ci-router control-plane broker (HTTP, SSE, webhooks, WS hub).
    Broker {
        /// Path to broker JSON configuration file.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Override HTTP bind address (e.g. 127.0.0.1:43874).
        #[arg(long)]
        bind: Option<SocketAddr>,
        /// Override SQLite database file path.
        #[arg(long)]
        db: Option<PathBuf>,
        /// Override artifact storage directory.
        #[arg(long)]
        artifacts: Option<PathBuf>,
    },
    /// Run an outbound CI worker daemon connected to the broker.
    Worker {
        /// Path to worker JSON configuration file.
        #[arg(long)]
        config: PathBuf,
    },
    /// Emit or update the committed .ci.json JSON Schema.
    Schema {
        #[arg(long)]
        write: bool,
    },
    /// Validate a .ci.json file locally.
    Validate {
        #[arg(default_value = ".ci.json")]
        path: PathBuf,
    },
    /// Scaffold a starter .ci.json by inspecting a repository directory.
    Init {
        /// Target repository directory to inspect.
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Write the generated manifest to <dir>/.ci.json instead of printing to stdout.
        #[arg(long)]
        write: bool,
        /// Overwrite an existing .ci.json when used with --write.
        #[arg(long, requires = "write")]
        force: bool,
        /// JSON Schema URL written to "$schema", such as your own broker's /schema/ci.v1.json.
        #[arg(
            long,
            value_name = "URL",
            env = "CI_ROUTER_SCHEMA_URL",
            default_value = init::SCHEMA_URL,
            value_parser = clap::builder::NonEmptyStringValueParser::new()
        )]
        schema_url: String,
    },
    /// Fetch and display run logs from a broker.
    Logs {
        /// Run UUID (omit when using --latest).
        run_id: Option<Uuid>,
        /// Fetch logs for the newest matching run.
        #[arg(long)]
        latest: bool,
        /// Filter --latest to runs for a specific repository (owner/repo).
        #[arg(long)]
        repo: Option<String>,
        /// Filter logs to a single 1-based step number.
        #[arg(long)]
        step: Option<usize>,
        /// Show only the last N matching log lines.
        #[arg(long)]
        tail: Option<usize>,
        #[arg(long, env = "CI_ROUTER_BROKER_URL", default_value = DEFAULT_BROKER_URL)]
        broker: String,
    },
    /// Hash a worker bearer token (or generate a new random token + SHA-256 hash).
    HashToken {
        /// Optional raw token; if omitted, a fresh random token is generated.
        token: Option<String>,
    },
    /// Display live fleet, queue, and recent run status from a broker.
    Status {
        #[arg(long, env = "CI_ROUTER_BROKER_URL", default_value = DEFAULT_BROKER_URL)]
        broker: String,
        /// Print raw JSON snapshot.
        #[arg(long)]
        json: bool,
    },
    /// Pause a worker so it stops accepting new jobs (keeps active jobs running).
    Pause {
        worker_id: String,
        #[arg(long, default_value = "Paused via CLI")]
        reason: String,
        #[arg(long, env = "CI_ROUTER_BROKER_URL", default_value = DEFAULT_BROKER_URL)]
        broker: String,
    },
    /// Drain a worker so it finishes active jobs and pauses afterwards.
    Drain {
        worker_id: String,
        #[arg(long, default_value = "Draining via CLI")]
        reason: String,
        #[arg(long, env = "CI_ROUTER_BROKER_URL", default_value = DEFAULT_BROKER_URL)]
        broker: String,
    },
    /// Resume a paused or draining worker.
    Resume {
        worker_id: String,
        #[arg(long, env = "CI_ROUTER_BROKER_URL", default_value = DEFAULT_BROKER_URL)]
        broker: String,
    },
    /// Immediately cancel all active runs on a worker.
    ForceCancel {
        worker_id: String,
        #[arg(long, default_value = "Force-cancelled via CLI")]
        reason: String,
        #[arg(long, env = "CI_ROUTER_BROKER_URL", default_value = DEFAULT_BROKER_URL)]
        broker: String,
    },
    /// Manually trigger a run on the broker using a local .ci.json manifest.
    Trigger {
        #[arg(long)]
        repo: String,
        #[arg(long)]
        clone_url: String,
        #[arg(long, default_value = "main")]
        r#ref: String,
        #[arg(long)]
        sha: String,
        #[arg(long, default_value = ".ci.json")]
        config: PathBuf,
        #[arg(long)]
        target: Option<String>,
        /// Run the manifest's `deploy` block, with its secrets, instead of the check steps.
        #[arg(long)]
        deploy: bool,
        #[arg(long, env = "CI_ROUTER_BROKER_URL", default_value = DEFAULT_BROKER_URL)]
        broker: String,
    },
    /// Manage encrypted deploy secrets on the broker (requires the admin token).
    Secret {
        #[command(subcommand)]
        command: secret::SecretCommand,
        #[arg(
            long,
            global = true,
            env = "CI_ROUTER_BROKER_URL",
            default_value = DEFAULT_BROKER_URL
        )]
        broker: String,
    },
}

/// Logs, run titles and broker errors carry text from build scripts and other people's commits.
/// Redirected output stays byte for byte as received.
fn printable(line: &str, is_terminal: bool) -> Cow<'_, str> {
    if is_terminal {
        terminal::sanitize(line)
    } else {
        Cow::Borrowed(line)
    }
}

pub(crate) fn write_stdout_line_checked(line: &str) -> Result<bool, String> {
    let mut out = std::io::stdout().lock();
    let line = printable(line, out.is_terminal());
    match out
        .write_all(line.as_bytes())
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.flush())
    {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(false),
        Err(e) => Err(format!("stdout error: {e}")),
    }
}

pub(crate) fn write_stdout_line(line: &str) -> Result<(), String> {
    write_stdout_line_checked(line).map(|_| ())
}

pub(crate) fn write_stderr_line(line: &str) -> Result<(), String> {
    let mut err = std::io::stderr().lock();
    let line = printable(line, err.is_terminal());
    err.write_all(line.as_bytes())
        .and_then(|()| err.write_all(b"\n"))
        .and_then(|()| err.flush())
        .map_err(|e| format!("stderr error: {e}"))
}

fn format_guard_state(state: &WorkerGuardState) -> String {
    match state {
        WorkerGuardState::Ready => "ready".to_owned(),
        WorkerGuardState::PausedManual { reason } => format!("paused ({reason})"),
        WorkerGuardState::Draining { reason } => format!("draining ({reason})"),
        WorkerGuardState::Guarded { code, reason } => format!("guarded/{code} ({reason})"),
        WorkerGuardState::Offline => "offline".to_owned(),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ControlPayload<'a> {
    mode: WorkerControlMode,
    reason: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReasonPayload<'a> {
    reason: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ForceCancelResp {
    cancelled_run_ids: Vec<Uuid>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TriggerPayload {
    repo_full_name: String,
    ref_name: String,
    commit_sha: String,
    clone_url: String,
    config: CiConfig,
    target_override: Option<String>,
    deploy: bool,
}

pub(crate) fn apply_admin_auth(
    req: reqwest::RequestBuilder,
    admin_token: Option<&str>,
) -> reqwest::RequestBuilder {
    match http::normalize_token(admin_token) {
        Some(token) => req.bearer_auth(token),
        None => req,
    }
}

async fn send_worker_control(
    broker: &str,
    admin_token: Option<&str>,
    worker_id: &str,
    mode: WorkerControlMode,
    reason: Option<&str>,
) -> Result<(), String> {
    let client = http::api_client()?;
    let base = http::broker_base(broker, admin_token)?;
    let url = format!("{base}/api/workers/{worker_id}/control");
    let resp = apply_admin_auth(client.post(&url), admin_token)
        .json(&ControlPayload { mode, reason })
        .send()
        .await
        .map_err(|e| format!("request to {url} failed: {e}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("broker returned {status}: {body}"));
    }
    write_stdout_line(&format!("ok: {worker_id} set to {mode:?}"))
}

async fn run_async(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Broker {
            config,
            bind,
            db,
            artifacts,
        } => {
            obs::init_logging(cli.json_logs, "info");
            let mut cfg = match config {
                Some(path) => BrokerConfig::from_file(&path)
                    .map_err(|e| format!("failed to load broker config: {e}"))?,
                None => BrokerConfig::default(),
            };
            if let Some(addr) = bind {
                cfg.bind_addr = addr;
            }
            if let Some(db_path) = db {
                cfg.db_path = db_path;
            }
            if let Some(dir) = artifacts {
                cfg.artifacts_dir = dir;
            }
            if let Some(ph) = cfg.posthog.clone() {
                posthog_sink::start_posthog_sink(ph, "ci-router-broker".to_owned());
            }
            ci_router_broker::serve(cfg, EMBEDDED_UI_HTML)
                .await
                .map_err(|e| format!("broker exited with error: {e}"))
        }
        Command::Worker { config } => {
            let cfg = WorkerConfig::load_from_file(&config)
                .map_err(|e| format!("failed to load worker config: {e}"))?;
            obs::init_logging_with_file(cli.json_logs, "info", cfg.log_file.as_deref());
            if let Some(ph) = cfg.posthog.clone() {
                let distinct_id = format!("ci-router-worker-{}", cfg.id);
                posthog_sink::start_posthog_sink(ph, distinct_id);
            }
            let (tx, rx) = tokio::sync::watch::channel(false);
            let ctrl_c_task = tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                let _ = tx.send(true);
            });
            let result = ci_router_worker::run_worker(cfg, rx)
                .await
                .map_err(|e| format!("worker exited with error: {e}"));
            ctrl_c_task.abort();
            result
        }
        Command::Schema { write } => {
            let schema =
                generate_schema_json().map_err(|e| format!("failed to generate schema: {e}"))?;
            if write {
                std::fs::create_dir_all("docs/schema")
                    .and_then(|()| std::fs::write("docs/schema/ci.v1.json", format!("{schema}\n")))
                    .map_err(|e| format!("failed to write docs/schema/ci.v1.json: {e}"))
            } else {
                write_stdout_line(&schema)
            }
        }
        Command::Validate { path } => {
            let raw = std::fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let cfg = CiConfig::parse_and_validate(&raw)
                .map_err(|e| format!("invalid {}: {e}", path.display()))?;
            write_stdout_line(&format!(
                "ok: {} (tier={:?}, steps={})",
                path.display(),
                cfg.tier,
                cfg.steps.len()
            ))
        }
        Command::Init {
            dir,
            write,
            force,
            schema_url,
        } => init::run_init(&dir, &schema_url, write, force),
        Command::Logs {
            run_id,
            latest,
            repo,
            step,
            tail,
            broker,
        } => {
            logs::run_logs(logs::LogsArgs {
                run_id,
                latest,
                repo,
                step,
                tail,
                broker,
                admin_token: cli.admin_token,
            })
            .await
        }
        Command::HashToken { token } => {
            let (generated, raw) = match token {
                Some(existing) => (false, existing),
                None => (
                    true,
                    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
                ),
            };
            let digest = sha256_hex(&raw);
            if generated {
                write_stdout_line(&format!("token:  {raw}"))?;
            }
            write_stdout_line(&format!("sha256: {digest}"))
        }
        Command::Status { broker, json } => {
            let client = http::api_client()?;
            let base = http::broker_base(&broker, cli.admin_token.as_deref())?;
            let url = format!("{base}/api/snapshot");
            let resp = apply_admin_auth(client.get(&url), cli.admin_token.as_deref())
                .send()
                .await
                .map_err(|e| format!("failed to query {url}: {e}"))?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(format!("broker returned {status}: {body}"));
            }
            let snap: DashboardSnapshot = resp
                .json()
                .await
                .map_err(|e| format!("invalid snapshot JSON: {e}"))?;
            if json {
                let pretty = serde_json::to_string_pretty(&snap)
                    .map_err(|e| format!("serialization error: {e}"))?;
                return write_stdout_line(&pretty);
            }
            write_stdout_line(&format!("Workers ({}):", snap.workers.len()))?;
            for w in &snap.workers {
                write_stdout_line(&format!(
                    "  {:10} {:8?} {:26} slots={}/{}",
                    w.capabilities.id,
                    w.capabilities.os,
                    format_guard_state(&w.guard_state),
                    w.active_runs.len(),
                    w.capabilities.max_slots
                ))?;
            }
            write_stdout_line(&format!(
                "Queue: {} queued, {} running, {} recent",
                snap.queued_runs.len(),
                snap.running_runs.len(),
                snap.recent_runs.len()
            ))?;
            Ok(())
        }
        Command::Pause {
            worker_id,
            reason,
            broker,
        } => {
            send_worker_control(
                &broker,
                cli.admin_token.as_deref(),
                &worker_id,
                WorkerControlMode::Pause,
                Some(&reason),
            )
            .await
        }
        Command::Drain {
            worker_id,
            reason,
            broker,
        } => {
            send_worker_control(
                &broker,
                cli.admin_token.as_deref(),
                &worker_id,
                WorkerControlMode::Drain,
                Some(&reason),
            )
            .await
        }
        Command::Resume { worker_id, broker } => {
            send_worker_control(
                &broker,
                cli.admin_token.as_deref(),
                &worker_id,
                WorkerControlMode::Resume,
                None,
            )
            .await
        }
        Command::ForceCancel {
            worker_id,
            reason,
            broker,
        } => {
            let client = http::api_client()?;
            let base = http::broker_base(&broker, cli.admin_token.as_deref())?;
            let url = format!("{base}/api/workers/{worker_id}/force-cancel");
            let resp = apply_admin_auth(client.post(&url), cli.admin_token.as_deref())
                .json(&ReasonPayload { reason: &reason })
                .send()
                .await
                .map_err(|e| format!("request to {url} failed: {e}"))?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(format!("broker returned {status}: {body}"));
            }
            let body: ForceCancelResp = resp
                .json()
                .await
                .map_err(|e| format!("invalid response JSON: {e}"))?;
            write_stdout_line(&format!(
                "ok: cancelled {} run(s) on {worker_id}",
                body.cancelled_run_ids.len()
            ))
        }
        Command::Trigger {
            repo,
            clone_url,
            r#ref,
            sha,
            config,
            target,
            deploy,
            broker,
        } => {
            let raw = std::fs::read_to_string(&config)
                .map_err(|e| format!("failed to read {}: {e}", config.display()))?;
            let ci_cfg = CiConfig::parse_and_validate(&raw)
                .map_err(|e| format!("invalid {}: {e}", config.display()))?;
            let client = http::api_client()?;
            let base = http::broker_base(&broker, cli.admin_token.as_deref())?;
            let url = format!("{base}/api/trigger");
            let resp = apply_admin_auth(client.post(&url), cli.admin_token.as_deref())
                .json(&TriggerPayload {
                    repo_full_name: repo,
                    ref_name: r#ref,
                    commit_sha: sha,
                    clone_url,
                    config: ci_cfg,
                    target_override: target,
                    deploy,
                })
                .send()
                .await
                .map_err(|e| format!("request to {url} failed: {e}"))?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(format!("broker returned {status}: {body}"));
            }
            let run: RunRecord = resp
                .json()
                .await
                .map_err(|e| format!("invalid run response JSON: {e}"))?;
            write_stdout_line(&format!(
                "triggered run {} ({:?}) -> worker={}",
                run.id,
                run.status,
                run.assigned_worker.as_deref().unwrap_or("queued")
            ))
        }
        Command::Secret { command, broker } => {
            secret::run_secret(command, &broker, cli.admin_token.as_deref()).await
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    // Use a multi-thread runtime only for the broker server; worker and CLI stay lean
    // (avoiding one idle runtime thread per host CPU core on high-core-count desktops).
    let mut builder = if matches!(cli.command, Command::Broker { .. }) {
        tokio::runtime::Builder::new_multi_thread()
    } else {
        tokio::runtime::Builder::new_current_thread()
    };
    let runtime = match builder.enable_all().build() {
        Ok(rt) => rt,
        Err(err) => {
            let _ = write_stderr_line(&format!("failed to initialize async runtime: {err}"));
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run_async(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            let _ = write_stderr_line(&msg);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_terminal_output_is_sanitized() {
        let line = "a\u{1b}]0;title\u{7}b";
        assert_eq!(printable(line, true), "ab");
        assert_eq!(printable(line, false), line);
    }

    #[tokio::test]
    async fn commands_refuse_to_send_the_admin_token_over_plain_http() -> Result<(), String> {
        let manifest = std::env::temp_dir().join(format!("ci-router-{}.json", Uuid::new_v4()));
        std::fs::write(&manifest, r#"{ "steps": ["cargo test"] }"#).map_err(|e| e.to_string())?;
        let config = manifest.to_string_lossy();
        let id = Uuid::nil().to_string();
        for args in [
            &["status"][..],
            &["pause", "w"],
            &["drain", "w"],
            &["resume", "w"],
            &["force-cancel", "w"],
            &["logs", &id],
            &["secret", "list"],
            &[
                "trigger",
                "--repo",
                "o/r",
                "--clone-url",
                "https://example.com/o/r",
                "--ref",
                "main",
                "--sha",
                "abc",
                "--config",
                &config,
            ],
        ] {
            let global = ["ci-router", "--admin-token", "adm"];
            let broker = ["--broker", "http://ci.example.invalid"];
            let cli = Cli::try_parse_from([&global[..], args, &broker[..]].concat())
                .map_err(|e| e.to_string())?;
            let err = run_async(cli).await.err().ok_or("plain http accepted")?;
            assert!(err.contains("refusing to"), "{args:?}: {err}");
        }
        std::fs::remove_file(&manifest).map_err(|e| e.to_string())
    }

    #[test]
    fn init_force_requires_write_flag() {
        assert!(Cli::try_parse_from(["ci-router", "init", "--force"]).is_err());
        assert!(Cli::try_parse_from(["ci-router", "init", "--write", "--force"]).is_ok());
    }
}
