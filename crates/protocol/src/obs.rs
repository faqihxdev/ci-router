use crate::text::truncate_utf8;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fmt::{self, Display};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

pub const RELEASE_VERSION: &str = match option_env!("CI_ROUTER_RELEASE") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

pub const DEFAULT_POSTHOG_HOST: &str = "https://us.i.posthog.com";
const DEFAULT_MAX_LOG_FILE_BYTES: u64 = 10 * 1024 * 1024;
const MAX_SANITIZER_INPUT_BYTES: usize = 16 * 1024;
const MAX_SANITIZED_BYTES: usize = 1024;
const REDACTED: &str = "[redacted]";
const TOKEN_PREFIXES: &[&str] = &[
    "github_pat_",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "ghr_",
    "phc_",
    "phx_",
];

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostHogConfig {
    pub api_key: String,
    #[serde(default = "default_posthog_host")]
    pub host: String,
    #[serde(default)]
    pub distinct_id: Option<String>,
}

fn default_posthog_host() -> String {
    DEFAULT_POSTHOG_HOST.to_owned()
}

impl fmt::Debug for PostHogConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostHogConfig")
            .field("api_key", &redact_token(&self.api_key))
            .field("host", &self.host)
            .field("distinct_id", &self.distinct_id)
            .finish()
    }
}

impl PostHogConfig {
    pub fn normalize_and_validate(&mut self) -> Result<(), String> {
        self.api_key = self.api_key.trim().to_owned();
        if self.api_key.is_empty() {
            return Err("posthog.apiKey must not be empty".to_owned());
        }
        self.host = self.host.trim().trim_end_matches('/').to_owned();
        let valid_scheme = self.host.starts_with("https://")
            || self.host.starts_with("http://127.0.0.1")
            || self.host.starts_with("http://localhost");
        if !valid_scheme {
            return Err("posthog.host must use https:// (or localhost http://)".to_owned());
        }
        self.distinct_id = self
            .distinct_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        Ok(())
    }

    #[must_use]
    pub fn capture_url(&self) -> String {
        format!("{}/capture/", self.host.trim_end_matches('/'))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorEvent {
    pub event_kind: &'static str,
    pub operation: String,
    pub component: String,
    pub entity_id: String,
    pub message: String,
    pub fingerprint: String,
    pub duration_ms: Option<u64>,
}

type ErrorSink = Arc<dyn Fn(ErrorEvent) + Send + Sync>;

static ERROR_SINK: OnceLock<ErrorSink> = OnceLock::new();

/// Registers a process-wide non-blocking sink invoked on every reported error or failed external call.
pub fn install_error_sink(sink: ErrorSink) {
    let _ = ERROR_SINK.set(sink);
}

fn emit_to_sink(event: ErrorEvent) {
    if let Some(sink) = ERROR_SINK.get() {
        sink(event);
    }
}

/// Groups recurring errors by fingerprint so repeated incidents emit at most once per window.
pub struct FingerprintLimiter {
    window: Duration,
    max_entries: usize,
    entries: HashMap<String, LimitEntry>,
}

struct LimitEntry {
    last_sent: Instant,
    suppressed: u64,
}

impl FingerprintLimiter {
    #[must_use]
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            max_entries: 512,
            entries: HashMap::new(),
        }
    }

    /// Returns `Some(suppressed_since_last)` when the fingerprint should be emitted now.
    pub fn check(&mut self, fingerprint: &str, now: Instant) -> Option<u64> {
        if let Some(entry) = self.entries.get_mut(fingerprint) {
            if now.duration_since(entry.last_sent) < self.window {
                entry.suppressed = entry.suppressed.saturating_add(1);
                return None;
            }
            let suppressed = entry.suppressed;
            entry.last_sent = now;
            entry.suppressed = 0;
            return Some(suppressed);
        }
        if self.entries.len() >= self.max_entries {
            self.entries
                .retain(|_, v| now.duration_since(v.last_sent) < self.window);
        }
        self.entries.insert(
            fingerprint.to_owned(),
            LimitEntry {
                last_sent: now,
                suppressed: 0,
            },
        );
        Some(0)
    }
}

/// Strips potential tokens, credentials, and URL query strings from an error string before it is
/// logged or reported. Sanitizing already sanitized text returns it unchanged.
#[must_use]
pub fn sanitize_error_text(raw: &str) -> String {
    let urls_clean = sanitize_urls(cap_sanitizer_input(raw));
    let mut out = sanitize_tokens(&urls_clean);
    if out.len() > MAX_SANITIZED_BYTES {
        let end = truncate_utf8(&out, MAX_SANITIZED_BYTES).len();
        out.truncate(end);
        out.push_str("...");
    }
    out
}

fn is_text_delimiter(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '}' | '>')
}

fn cap_sanitizer_input(raw: &str) -> &str {
    let capped = truncate_utf8(raw, MAX_SANITIZER_INPUT_BYTES);
    if capped.len() == raw.len() {
        return raw;
    }
    // Cutting `https://user:pass@host` before the `@` would hide that it holds a credential, so
    // drop the partial last word.
    match capped.rfind(is_text_delimiter) {
        Some(end) => &capped[..end],
        None => capped,
    }
}

/// Returns where the URL scheme that ends at `separator` (the index of `://`) starts, without
/// looking further back than `floor`.
fn scheme_start(bytes: &[u8], floor: usize, separator: usize) -> Option<usize> {
    ["https", "http", "wss", "ws"].iter().find_map(|scheme| {
        let start = separator.checked_sub(scheme.len())?;
        (start >= floor && bytes[start..separator].eq_ignore_ascii_case(scheme.as_bytes()))
            .then_some(start)
    })
}

/// Finds the end of the URL whose authority starts at `start`.
fn url_end(raw: &str, start: usize) -> usize {
    let bytes = raw.as_bytes();
    let mut query_start = None;
    for (offset, c) in raw[start..].char_indices() {
        let idx = start + offset;
        match c {
            ']' if query_start.is_some_and(|q| &raw[q + 1..=idx] == REDACTED) => return idx + 1,
            _ if is_text_delimiter(c) => return idx,
            '?' | '#' if query_start.is_none() => query_start = Some(idx),
            // Stop before a comma/semicolon-joined URL unless a query/fragment already started
            // and will redact the remainder safely.
            ':' if query_start.is_none() && bytes[idx..].starts_with(b"://") => {
                if let Some(next) = scheme_start(bytes, start, idx) {
                    return next;
                }
            }
            _ => {}
        }
    }
    raw.len()
}

fn sanitize_urls(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut copied = 0;
    let mut search_from = 0;
    while let Some(offset) = raw[search_from..].find("://") {
        let separator = search_from + offset;
        let authority_start = separator + 3;
        if scheme_start(bytes, copied, separator).is_none() {
            search_from = authority_start;
            continue;
        }
        let end = url_end(raw, authority_start);
        out.push_str(&raw[copied..authority_start]);
        push_redacted_url_body(&mut out, &raw[authority_start..end]);
        copied = end;
        search_from = end;
    }
    out.push_str(&raw[copied..]);
    out
}

fn push_redacted_url_body(out: &mut String, url_body: &str) {
    let path_start = url_body.find('/').unwrap_or(url_body.len());
    let authority_end = url_body.find(['/', '?', '#']).unwrap_or(url_body.len());
    let authority = &url_body[..authority_end];
    let host_and_path = if let Some(at_pos) = authority.rfind('@') {
        out.push_str("[redacted]@");
        &url_body[at_pos + 1..]
    } else if authority_end < path_start && url_body[authority_end..path_start].contains('@') {
        // Root URL with `@` in query/fragment or raw `?`/`#` inside userinfo: redact both sides.
        out.push_str(REDACTED);
        &url_body[authority_end..]
    } else {
        url_body
    };
    match host_and_path.find(['?', '#']) {
        Some(pos) => {
            out.push_str(&host_and_path[..=pos]);
            out.push_str(REDACTED);
        }
        None => out.push_str(host_and_path),
    }
}

fn token_end(s: &str) -> usize {
    s.find(|c: char| is_text_delimiter(c) || matches!(c, ',' | ';' | '&'))
        .unwrap_or(s.len())
}

fn credential_end(s: &str) -> usize {
    let mut start = s
        .find(|c: char| !c.is_ascii_whitespace())
        .unwrap_or(s.len());
    if s[start..].starts_with(REDACTED) {
        start += REDACTED.len();
    }
    start + token_end(&s[start..])
}

/// Matches a credential that starts exactly at the beginning of `s`.
fn match_token(s: &str) -> Option<(usize, &'static str)> {
    let bytes = s.as_bytes();
    let has_scheme = |scheme: &str| {
        bytes
            .get(..scheme.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(scheme.as_bytes()))
    };
    match bytes.first()? {
        b'b' | b'B' if has_scheme("bearer ") => {
            Some((7 + credential_end(&s[7..]), "Bearer [redacted]"))
        }
        b'b' | b'B' if has_scheme("basic ") => {
            Some((6 + credential_end(&s[6..]), "Basic [redacted]"))
        }
        b'g' | b'p' if TOKEN_PREFIXES.iter().any(|p| s.starts_with(p)) => {
            Some((token_end(s), REDACTED))
        }
        _ => None,
    }
}

fn sanitize_tokens(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_SANITIZED_BYTES));
    let mut copied = 0;
    let mut idx = 0;
    while idx < raw.len() && out.len() <= MAX_SANITIZED_BYTES {
        if raw.is_char_boundary(idx)
            && let Some((len, replacement)) = match_token(&raw[idx..])
        {
            out.push_str(&raw[copied..idx]);
            out.push_str(replacement);
            idx += len;
            copied = idx;
        } else {
            idx += 1;
        }
    }
    if out.len() <= MAX_SANITIZED_BYTES {
        out.push_str(&raw[copied..]);
    }
    out
}

/// Builds a PostHog `/capture/` `$exception` event payload with stable grouping fingerprint.
#[must_use]
pub fn build_posthog_exception_payload(
    cfg: &PostHogConfig,
    event: &ErrorEvent,
    suppressed_count: u64,
    default_distinct_id: &str,
) -> Value {
    let distinct_id = cfg.distinct_id.as_deref().unwrap_or(default_distinct_id);
    let exc_type = format!("{}:{}", event.component, event.operation);
    let sanitized_msg = sanitize_error_text(&event.message);
    let mut properties = serde_json::Map::new();
    properties.insert("$lib".to_owned(), json!("ci-router"));
    properties.insert("$process_person_profile".to_owned(), json!(false));
    properties.insert("release".to_owned(), json!(RELEASE_VERSION));
    properties.insert("component".to_owned(), json!(event.component));
    properties.insert("operation".to_owned(), json!(event.operation));
    properties.insert(
        "entity_id".to_owned(),
        json!(sanitize_error_text(&event.entity_id)),
    );
    properties.insert("event_kind".to_owned(), json!(event.event_kind));
    properties.insert("suppressed_count".to_owned(), json!(suppressed_count));
    if let Some(ms) = event.duration_ms {
        properties.insert("duration_ms".to_owned(), json!(ms));
    }
    properties.insert(
        "$exception_fingerprint".to_owned(),
        json!(event.fingerprint),
    );
    properties.insert(
        "$exception_list".to_owned(),
        json!([
            {
                "type": exc_type,
                "value": sanitized_msg,
                "mechanism": {
                    "type": event.event_kind,
                    "handled": true
                }
            }
        ]),
    );
    json!({
        "api_key": cfg.api_key,
        "event": "$exception",
        "distinct_id": distinct_id,
        "timestamp": Utc::now().to_rfc3339(),
        "properties": Value::Object(properties),
    })
}

struct RotatingFileState {
    path: PathBuf,
    max_bytes: u64,
    current_bytes: u64,
    file: Option<File>,
}

impl RotatingFileState {
    fn new(path: PathBuf, max_bytes: u64) -> io::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let current_bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            path,
            max_bytes,
            current_bytes,
            file: Some(file),
        })
    }

    fn rotate_if_needed(&mut self, incoming: usize) {
        if self.current_bytes.saturating_add(incoming as u64) <= self.max_bytes {
            return;
        }
        let _ = self.file.take();
        let mut rotated = self.path.as_os_str().to_os_string();
        rotated.push(".1");
        let rotated_path = PathBuf::from(rotated);

        let mut backup = self.path.as_os_str().to_os_string();
        backup.push(".1.old");
        let backup_path = PathBuf::from(backup);

        // Preserve existing `.1` backup if renaming the active file fails (e.g. locked on Windows).
        let moved_prev =
            rotated_path.exists() && std::fs::rename(&rotated_path, &backup_path).is_ok();
        if std::fs::rename(&self.path, &rotated_path).is_ok() {
            if moved_prev {
                let _ = std::fs::remove_file(&backup_path);
            }
        } else if moved_prev {
            let _ = std::fs::rename(&backup_path, &rotated_path);
        }

        if let Ok(new_file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            self.current_bytes = new_file.metadata().map(|m| m.len()).unwrap_or(0);
            self.file = Some(new_file);
        }
    }

    fn write_bytes(&mut self, buf: &[u8]) {
        self.rotate_if_needed(buf.len());
        if let Some(file) = self.file.as_mut()
            && file.write_all(buf).is_ok()
        {
            self.current_bytes = self.current_bytes.saturating_add(buf.len() as u64);
        }
    }
}

#[derive(Clone)]
struct TeeLogMakeWriter {
    file_state: Arc<Mutex<RotatingFileState>>,
}

struct TeeLogWriter {
    file_state: Arc<Mutex<RotatingFileState>>,
    stderr: io::Stderr,
}

impl Write for TeeLogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let _ = self.stderr.write_all(buf);
        if let Ok(mut guard) = self.file_state.lock() {
            guard.write_bytes(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let _ = self.stderr.flush();
        if let Ok(mut guard) = self.file_state.lock()
            && let Some(file) = guard.file.as_mut()
        {
            let _ = file.flush();
        }
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for TeeLogMakeWriter {
    type Writer = TeeLogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        TeeLogWriter {
            file_state: Arc::clone(&self.file_state),
            stderr: io::stderr(),
        }
    }
}

/// Initializes structured tracing for broker, worker, and CLI processes.
pub fn init_logging(json: bool, default_filter: &str) {
    init_logging_with_file(json, default_filter, None);
}

/// Initializes structured tracing, optionally teeing output to a size-capped rotating log file.
pub fn init_logging_with_file(json: bool, default_filter: &str, log_file: Option<&Path>) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    if let Some(path) = log_file
        && let Ok(state) = RotatingFileState::new(path.to_path_buf(), DEFAULT_MAX_LOG_FILE_BYTES)
    {
        let writer = TeeLogMakeWriter {
            file_state: Arc::new(Mutex::new(state)),
        };
        if json {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_writer(writer)
                .json()
                .with_current_span(false)
                .try_init();
        } else {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_writer(writer)
                .with_ansi(false)
                .compact()
                .try_init();
        }
        return;
    }

    if json {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .with_current_span(false)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .compact()
            .try_init();
    }
}

/// Logs a structured operational event with stable event name and release tag.
pub fn log_event(event: &str, component: &str, detail: &str) {
    tracing::info!(
        event = event,
        component = component,
        release = RELEASE_VERSION,
        detail = detail
    );
}

/// Reports a structured error with operation name, entity IDs, and underlying cause.
pub fn report_error(operation: &str, component: &str, entity_id: &str, err: &dyn Display) {
    let fingerprint = format!("{component}:{operation}");
    report_error_with_fingerprint(operation, component, entity_id, &fingerprint, err);
}

/// Reports a structured error with an explicit grouping fingerprint (e.g. distinct client UI bugs).
pub fn report_error_with_fingerprint(
    operation: &str,
    component: &str,
    entity_id: &str,
    fingerprint: &str,
    err: &dyn Display,
) {
    let cause = sanitize_error_text(&err.to_string());
    let entity_id = sanitize_error_text(entity_id);
    tracing::error!(
        event = "error",
        operation = operation,
        component = component,
        entity_id = %entity_id,
        fingerprint = fingerprint,
        release = RELEASE_VERSION,
        cause = %cause
    );
    emit_to_sink(ErrorEvent {
        event_kind: "error",
        operation: operation.to_owned(),
        component: component.to_owned(),
        entity_id,
        message: cause,
        fingerprint: fingerprint.to_owned(),
        duration_ms: None,
    });
}

/// Reports an external call failure, timeout, or slow call with timing metadata.
pub fn report_external_call(
    target: &str,
    operation: &str,
    outcome: &str,
    duration_ms: u64,
    detail: &str,
) {
    let detail = sanitize_error_text(detail);
    if outcome == "ok" {
        tracing::info!(
            event = "external_call",
            target = target,
            operation = operation,
            outcome = outcome,
            duration_ms = duration_ms,
            release = RELEASE_VERSION,
            detail = %detail
        );
    } else {
        tracing::warn!(
            event = "external_call",
            target = target,
            operation = operation,
            outcome = outcome,
            duration_ms = duration_ms,
            release = RELEASE_VERSION,
            detail = %detail
        );
        let fingerprint = format!("external:{target}:{operation}:{outcome}");
        emit_to_sink(ErrorEvent {
            event_kind: "external_call",
            operation: format!("{target}.{operation}"),
            component: target.to_owned(),
            entity_id: outcome.to_owned(),
            message: detail,
            fingerprint,
            duration_ms: Some(duration_ms),
        });
    }
}

/// Returns true for expected peer WebSocket disconnects (deploy restarts, host sleep, TCP reset)
/// that should be logged as operational events rather than alerted as error tracking issues.
#[must_use]
pub fn is_benign_ws_disconnect(err_msg: &str) -> bool {
    let lower = err_msg.to_ascii_lowercase();
    [
        "connection reset without closing handshake",
        "connection reset by peer",
        "broken pipe",
        "unexpected eof",
        "unexpected-eof",
        "without sending tls close_notify",
        "connection closed normally",
        "connection aborted",
        "connection was aborted",
        "caused connection abort",
        "forcibly closed by the remote host",
        "connection timed out",
        "operation timed out",
        "failed to respond",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Redacts sensitive strings so tokens never appear in logs or errors.
#[must_use]
pub fn redact_token(value: &str) -> String {
    if value.len() <= 8 {
        "[redacted]".to_owned()
    } else {
        format!("{}...[redacted]", truncate_utf8(value, 4))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posthog_config_validates_and_redacts_api_key() -> Result<(), Box<dyn std::error::Error>> {
        let mut cfg = PostHogConfig {
            api_key: "  phc_secret_1234567890  ".to_owned(),
            host: "https://us.i.posthog.com/".to_owned(),
            distinct_id: Some("  ci-router-broker  ".to_owned()),
        };
        cfg.normalize_and_validate()?;
        assert_eq!(cfg.api_key, "phc_secret_1234567890");
        assert_eq!(cfg.capture_url(), "https://us.i.posthog.com/capture/");
        assert_eq!(cfg.distinct_id.as_deref(), Some("ci-router-broker"));
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("phc_secret_1234567890"));
        assert!(dbg.contains("[redacted]"));

        let mut bad_host = PostHogConfig {
            api_key: "phc_123".to_owned(),
            host: "http://evil.example.com".to_owned(),
            distinct_id: None,
        };
        assert!(bad_host.normalize_and_validate().is_err());
        Ok(())
    }

    #[test]
    fn fingerprint_limiter_suppresses_repeats_and_reports_count() {
        let mut limiter = FingerprintLimiter::new(Duration::from_secs(600));
        let t0 = Instant::now();
        assert_eq!(limiter.check("broker:github_api", t0), Some(0));
        assert_eq!(
            limiter.check("broker:github_api", t0 + Duration::from_secs(10)),
            None
        );
        assert_eq!(
            limiter.check("broker:github_api", t0 + Duration::from_secs(300)),
            None
        );
        assert_eq!(
            limiter.check("broker:github_api", t0 + Duration::from_secs(601)),
            Some(2)
        );
    }

    #[test]
    fn exception_payload_sanitizes_bearer_and_basic_tokens() {
        let cfg = PostHogConfig {
            api_key: "phc_test_key".to_owned(),
            host: DEFAULT_POSTHOG_HOST.to_owned(),
            distinct_id: None,
        };
        let event = ErrorEvent {
            event_kind: "error",
            operation: "fetch".to_owned(),
            component: "broker".to_owned(),
            entity_id: "run-1".to_owned(),
            message: "Basic dXNlcjpwYXNz then Bearer supersecret123 url=https://x-access-token:ghs_abc12345@github.com/o/r.git?token=topsecret&code=1 key=github_pat_99999".to_owned(),
            fingerprint: "broker:fetch".to_owned(),
            duration_ms: Some(120),
        };
        let payload = build_posthog_exception_payload(&cfg, &event, 3, "ci-router-broker");
        assert_eq!(payload["event"], "$exception");
        assert_eq!(payload["distinct_id"], "ci-router-broker");
        assert_eq!(payload["properties"]["suppressed_count"], 3);
        assert_eq!(
            payload["properties"]["$exception_fingerprint"],
            "broker:fetch"
        );
        let val = payload["properties"]["$exception_list"][0]["value"]
            .as_str()
            .unwrap_or_default();
        for leaked in [
            "dXNlcjpwYXNz",
            "supersecret123",
            "ghs_abc12345",
            "topsecret",
            "github_pat_99999",
        ] {
            assert!(!val.contains(leaked), "leaked secret {leaked} in: {val}");
        }
        assert!(val.contains("Basic [redacted]"));
        assert!(val.contains("Bearer [redacted]"));
        assert!(val.contains("https://[redacted]@github.com/o/r.git?[redacted]"));

        let edge = sanitize_error_text(
            "Bearer  doublespace https://user:p,ss@host/x https://x.dev/cb?fields=a,b&token=topsecret https://x.dev/cb#access_token=fragsecret",
        );
        for leaked in ["doublespace", "p,ss", "topsecret", "fragsecret"] {
            assert!(!edge.contains(leaked), "leaked {leaked} in: {edge}");
        }

        for joined in [
            "https://a.dev/x,https://user:hunter2@b.dev/y",
            "https://a.dev/x;https://user:hunter2@b.dev/y",
            "https://a.dev,https://user:hunter2@b.dev/y",
            "https://a.dev?redirect=https://user:hunter2@b.dev/y&token=sec99",
            "https://a.dev?e=x@y&token=sec99",
            "https://user:p?ss@a.dev/x",
            "https://user:p#ss@a.dev/x",
        ] {
            let cleaned = sanitize_error_text(joined);
            for leaked in ["hunter2", "sec99", "user:p"] {
                assert!(
                    !cleaned.contains(leaked),
                    "leaked {leaked} from {joined} in: {cleaned}"
                );
            }
        }
        assert_eq!(
            sanitize_error_text("https://a.dev/path?e=x@y&token=sec99"),
            "https://a.dev/path?[redacted]"
        );
    }

    #[test]
    fn sanitizing_twice_changes_nothing() {
        for raw in [
            "Bearer abc123, Basic dXNlcg== and ghp_abc",
            "GET https://user:pw@a.dev/x?token=1 failed: WSS://b.dev#frag",
            "https://user:p?ss@a.dev/x then http://c.dev/?a=1&b=2",
        ] {
            let once = sanitize_error_text(raw);
            assert_eq!(sanitize_error_text(&once), once);
        }
    }

    #[test]
    fn sanitizer_runs_in_linear_time_and_caps_its_input() {
        for unit in ["ws://a ", "ws://", "://", "Bearer x ", "bearer ", "ghp_a "] {
            let raw = unit.repeat(160 * 1024 / unit.len());
            let fastest = (0..5)
                .map(|_| {
                    let started = Instant::now();
                    std::hint::black_box(sanitize_tokens(&sanitize_urls(&raw)));
                    std::hint::black_box(sanitize_error_text(&raw));
                    started.elapsed()
                })
                .min()
                .unwrap_or(Duration::MAX);
            assert!(
                fastest < Duration::from_millis(50),
                "{unit:?} took {fastest:?}"
            );
        }

        let padding = "https://a.dev/?".to_owned() + &"x".repeat(MAX_SANITIZER_INPUT_BYTES - 40);
        let cut_mid_userinfo = format!("{padding} https://user:hunter2@{}", "é".repeat(200));
        assert!(!sanitize_error_text(&cut_mid_userinfo).contains("hunter2"));
        let multibyte = "é".repeat(MAX_SANITIZER_INPUT_BYTES);
        assert!(sanitize_error_text(&multibyte).ends_with("é..."));
        assert_eq!(redact_token("ab€defghij"), "ab...[redacted]");
    }

    #[derive(Clone, Default)]
    struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

    impl Write for CapturedLogs {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if let Ok(mut guard) = self.0.lock() {
                guard.extend_from_slice(buf);
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn local_logs_are_sanitized() -> Result<(), Box<dyn std::error::Error>> {
        let captured = CapturedLogs::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            report_error(
                "fetch",
                "broker",
                "run ghp_entitysecret",
                &"https://x-access-token:causesecret@github.com/o/r.git",
            );
            for outcome in ["ok", "http_error"] {
                report_external_call("github", "get", outcome, 1, "Bearer detailsecret");
            }
        });
        let logs = captured
            .0
            .lock()
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .map_err(|err| err.to_string())?;
        assert_eq!(logs.matches("Bearer [redacted]").count(), 2, "{logs}");
        for leaked in ["entitysecret", "causesecret", "detailsecret"] {
            assert!(!logs.contains(leaked), "leaked {leaked} in: {logs}");
        }
        Ok(())
    }

    #[test]
    fn benign_ws_disconnect_classifier_matches_expected_restarts_only() {
        for expected in [
            "WebSocket protocol error: Connection reset without closing handshake",
            "IO error: Connection reset by peer",
            "An existing connection was forcibly closed by the remote host.",
            "An established connection was aborted by the software in your host machine.",
            "Software caused connection abort (os error 103)",
            "IO error: peer closed connection without sending TLS close_notify: https://docs.rs/rustls/latest/rustls/manual/_03_howto/index.html#unexpected-eof",
            "Connection timed out (os error 110)",
            "Operation timed out (os error 60)",
            "A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond.",
        ] {
            assert!(
                is_benign_ws_disconnect(expected),
                "expected benign: {expected}"
            );
        }
        for genuine in [
            "WebSocket protocol error: Invalid UTF-8",
            "TLS handshake failed: invalid certificate",
            "Trying to work with closed connection",
            "already closed",
        ] {
            assert!(
                !is_benign_ws_disconnect(genuine),
                "expected non-benign: {genuine}"
            );
        }
    }

    #[test]
    fn rotating_file_writer_rotates_past_limit() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("ci-router-logtest-{}", uuid::Uuid::new_v4()));
        let log_path = dir.join("worker.log");
        let mut rotated_os = log_path.as_os_str().to_os_string();
        rotated_os.push(".1");
        let rotated_path = PathBuf::from(rotated_os);

        {
            let mut state = RotatingFileState::new(log_path.clone(), 32)?;
            state.write_bytes(b"012345678901234567890123456789\n");
            state.write_bytes(b"second-line-triggers-rotation\n");
        }
        assert!(log_path.exists());
        assert!(rotated_path.exists());
        assert_eq!(
            std::fs::read_to_string(&log_path)?,
            "second-line-triggers-rotation\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
