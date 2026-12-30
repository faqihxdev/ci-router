use ci_router_protocol::config::{ArtifactConfig, ArtifactWhen, JobTier, ShellKind};
use ci_router_protocol::wire::{DispatchJobPayload, RunConclusion};
use ci_router_worker::{
    GuardPolicy, SecretMasker, WorkerConfig, collect_and_upload_artifacts,
    detect_local_capabilities, pin_repo_root, sample_vitals_for_path,
};
use serde::Serialize;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

#[derive(Serialize)]
struct MetricSummary {
    median_ms: f64,
    mad_pct: f64,
    samples_ms: Vec<f64>,
}

#[derive(Serialize)]
struct WorkerBenchReport {
    worker_vitals_ms: MetricSummary,
    worker_capabilities_ms: MetricSummary,
    worker_artifact_zip_ms: MetricSummary,
    vitals_populated: VitalsPopulated,
    zip_bytes: u64,
}

#[derive(Serialize)]
struct VitalsPopulated {
    has_cpu: bool,
    has_ram: bool,
    has_disk: bool,
    has_fullscreen: bool,
    tools_count: usize,
}

fn summarize(samples: Vec<f64>) -> MetricSummary {
    let mut sorted = samples.clone();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let n = sorted.len();
    let median = if n == 0 {
        0.0
    } else if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) * 0.5
    };
    let mut devs: Vec<f64> = sorted.iter().map(|v| (v - median).abs()).collect();
    devs.sort_by(|a, b| a.total_cmp(b));
    let mad = if n == 0 {
        0.0
    } else if n % 2 == 1 {
        devs[n / 2]
    } else {
        (devs[n / 2 - 1] + devs[n / 2]) * 0.5
    };
    let mad_pct = if median > 0.0 {
        (mad / median) * 100.0
    } else {
        0.0
    };
    MetricSummary {
        median_ms: (median * 100.0).round() / 100.0,
        mad_pct: (mad_pct * 100.0).round() / 100.0,
        samples_ms: samples
            .into_iter()
            .map(|v| (v * 100.0).round() / 100.0)
            .collect(),
    }
}

async fn spawn_sink_server() -> Result<(String, tokio::task::JoinHandle<()>), std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let url = format!("http://{addr}/worker/runs/bench/artifacts/artifacts.zip");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut header_buf = Vec::with_capacity(1024);
                let mut byte = [0u8; 1];
                let mut content_len: usize = 0;
                while header_buf.len() < 16384 {
                    match stream.read(&mut byte).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {
                            header_buf.push(byte[0]);
                            if header_buf.ends_with(b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let header_str = String::from_utf8_lossy(&header_buf);
                for line in header_str.lines() {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                        && let Ok(parsed) = v.trim().parse::<usize>()
                    {
                        content_len = parsed;
                    }
                }
                let mut remaining = content_len;
                let mut chunk = vec![0u8; 65536];
                while remaining > 0 {
                    let to_read = remaining.min(chunk.len());
                    match stream.read(&mut chunk[..to_read]).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => remaining = remaining.saturating_sub(n),
                    }
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .await;
            });
        }
    });
    Ok((url, handle))
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let Some(out_path) = args.get(1).map(PathBuf::from) else {
        return ExitCode::from(2);
    };
    let samples: usize = args
        .get(2)
        .and_then(|v| v.parse().ok())
        .filter(|v| *v >= 1)
        .unwrap_or(7);

    let Ok(tmp) = tempfile::tempdir() else {
        return ExitCode::from(3);
    };
    let policy = GuardPolicy {
        check_fullscreen: cfg!(target_os = "windows"),
        blocked_processes: vec!["obs64".to_owned(), "cs2".to_owned()],
        ..GuardPolicy::default()
    };

    // 1. Vitals probe benchmark (1 warmup + N samples)
    let (warm_vitals, _) = sample_vitals_for_path(&policy, tmp.path());
    let mut vitals_samples = Vec::with_capacity(samples);
    for _ in 0..samples {
        let t0 = Instant::now();
        let _ = sample_vitals_for_path(&policy, tmp.path());
        vitals_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    // 2. Startup capability detection benchmark (1 warmup + N samples)
    let worker_cfg = WorkerConfig::default();
    let warm_caps = detect_local_capabilities(&worker_cfg);
    let mut cap_samples = Vec::with_capacity(samples);
    for _ in 0..samples {
        let t0 = Instant::now();
        let _ = detect_local_capabilities(&worker_cfg);
        cap_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    // 3. 10 MiB artifact ZIP pack + loopback upload benchmark (20 x 512 KiB files)
    let out_dir = tmp.path().join("out");
    if std::fs::create_dir_all(&out_dir).is_err() {
        return ExitCode::from(4);
    }
    let payload: Vec<u8> = (0..524_288u32).map(|i| ((i * 31) % 251) as u8).collect();
    for idx in 0..20u32 {
        let file_path = out_dir.join(format!("chunk-{idx:02}.bin"));
        if std::fs::write(&file_path, &payload).is_err() {
            return ExitCode::from(4);
        }
    }

    let Ok((upload_url, sink_handle)) = spawn_sink_server().await else {
        return ExitCode::from(5);
    };
    let Ok(http_client) = reqwest::Client::builder().no_proxy().build() else {
        sink_handle.abort();
        return ExitCode::from(5);
    };
    let job = DispatchJobPayload {
        run_id: Uuid::new_v4(),
        repo_full_name: "acme/bench".to_owned(),
        clone_url: "https://example.invalid/bench.git".to_owned(),
        checkout_ref: "refs/heads/main".to_owned(),
        commit_sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
        base_sha: None,
        check_name: "ci-router".to_owned(),
        tier: JobTier::Light,
        shell: ShellKind::Bash,
        steps: vec!["true".to_owned()],
        env: std::collections::BTreeMap::new(),
        event_kind: None,
        pr_number: None,
        timeout_minutes: 5,
        artifacts: ArtifactConfig {
            when: ArtifactWhen::Always,
            paths: vec!["out".to_owned()],
        },
        clone_token: None,
        artifact_upload_url: Some(upload_url),
        is_deploy: false,
        secret_env: std::collections::BTreeMap::new(),
    };

    let Ok(pinned_root) = pin_repo_root(tmp.path()) else {
        sink_handle.abort();
        return ExitCode::from(6);
    };
    let masker = std::sync::Arc::new(SecretMasker::default());
    let Ok(warm_artifacts) = collect_and_upload_artifacts(
        &job,
        &pinned_root,
        RunConclusion::Success,
        "bench-token",
        &http_client,
        &masker,
    )
    .await
    else {
        sink_handle.abort();
        return ExitCode::from(6);
    };
    let zip_bytes = warm_artifacts.first().map(|a| a.size_bytes).unwrap_or(0);

    let mut zip_samples = Vec::with_capacity(samples);
    for _ in 0..samples {
        let t0 = Instant::now();
        if collect_and_upload_artifacts(
            &job,
            &pinned_root,
            RunConclusion::Success,
            "bench-token",
            &http_client,
            &masker,
        )
        .await
        .is_err()
        {
            sink_handle.abort();
            return ExitCode::from(6);
        }
        zip_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    sink_handle.abort();

    let report = WorkerBenchReport {
        worker_vitals_ms: summarize(vitals_samples),
        worker_capabilities_ms: summarize(cap_samples),
        worker_artifact_zip_ms: summarize(zip_samples),
        vitals_populated: VitalsPopulated {
            has_cpu: warm_vitals.cpu_pct.is_some(),
            has_ram: warm_vitals.ram_total_mb.is_some() && warm_vitals.ram_used_mb.is_some(),
            has_disk: warm_vitals.disk_free_gb.is_some(),
            has_fullscreen: warm_vitals.fullscreen_active.is_some(),
            tools_count: warm_caps.tools.len(),
        },
        zip_bytes,
    };

    let Ok(json) = serde_json::to_string_pretty(&report) else {
        return ExitCode::from(7);
    };
    if std::fs::write(&out_path, json).is_err() {
        return ExitCode::from(8);
    }
    ExitCode::SUCCESS
}
