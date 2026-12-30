use ci_router_protocol::obs::{
    self, ErrorEvent, FingerprintLimiter, PostHogConfig, build_posthog_exception_payload,
};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const SINK_QUEUE_CAPACITY: usize = 64;
const FINGERPRINT_WINDOW: Duration = Duration::from_secs(600);
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(10);

/// Spawns a bounded, rate-limited background sender that forwards `obs::report_error` and failed
/// external calls as PostHog `$exception` events. Failures drop silently with a compact info log
/// so PostHog outages never block requests or cause recursive error storms.
pub fn start_posthog_sink(cfg: PostHogConfig, default_distinct_id: String) {
    let client = match reqwest::Client::builder().timeout(CAPTURE_TIMEOUT).build() {
        Ok(c) => c,
        Err(err) => {
            obs::log_event(
                "posthog_sink_init_failed",
                "obs",
                &format!("failed to build HTTP client: {err}"),
            );
            return;
        }
    };

    let (tx, mut rx) = mpsc::channel::<ErrorEvent>(SINK_QUEUE_CAPACITY);
    let capture_url = cfg.capture_url();
    obs::log_event(
        "posthog_sink_enabled",
        "obs",
        &format!("forwarding errors to {capture_url} as {default_distinct_id}"),
    );

    tokio::spawn(async move {
        let mut limiter = FingerprintLimiter::new(FINGERPRINT_WINDOW);
        while let Some(event) = rx.recv().await {
            let Some(suppressed) = limiter.check(&event.fingerprint, Instant::now()) else {
                continue;
            };
            let payload =
                build_posthog_exception_payload(&cfg, &event, suppressed, &default_distinct_id);
            match client.post(&capture_url).json(&payload).send().await {
                Ok(resp) if resp.status().is_success() => {}
                Ok(resp) => {
                    obs::log_event(
                        "posthog_capture_failed",
                        "obs",
                        &format!("status={}", resp.status().as_u16()),
                    );
                }
                Err(err) => {
                    obs::log_event(
                        "posthog_capture_failed",
                        "obs",
                        &format!("request error: {err}"),
                    );
                }
            }
        }
    });

    obs::install_error_sink(Arc::new(move |event| {
        let _ = tx.try_send(event);
    }));
}
