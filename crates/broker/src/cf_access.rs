use crate::config::CloudflareAccessConfig;
use axum::http::{HeaderMap, header};
use ci_router_protocol::obs;
use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, OwnedMutexGuard, RwLock};

const JWKS_CACHE_TTL: Duration = Duration::from_secs(600);
const JWKS_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);
const JWKS_FETCH_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Deserialize)]
struct AccessClaims {
    #[allow(dead_code, reason = "validated by jsonwebtoken exp check")]
    exp: usize,
}

struct CachedJwks {
    keys: JwkSet,
    fetched_at: Option<Instant>,
    static_override: bool,
}

pub struct CloudflareAccessVerifier {
    team_domain: String,
    aud: String,
    http: reqwest::Client,
    cache: Arc<RwLock<Option<CachedJwks>>>,
    /// Start of the last fetch. Held while fetching so concurrent lookups share one request.
    last_refresh: Arc<Mutex<Option<Instant>>>,
}

impl CloudflareAccessVerifier {
    pub fn new(config: &CloudflareAccessConfig) -> Result<Self, reqwest::Error> {
        let http = reqwest::Client::builder()
            .timeout(JWKS_FETCH_TIMEOUT)
            .user_agent(format!("ci-router-broker/{}", obs::RELEASE_VERSION))
            .build()?;
        Ok(Self {
            team_domain: config.team_domain.trim_end_matches('/').to_owned(),
            aud: config.aud.trim().to_owned(),
            http,
            cache: Arc::new(RwLock::new(None)),
            last_refresh: Arc::new(Mutex::new(None)),
        })
    }

    pub fn with_static_jwks(config: &CloudflareAccessConfig, keys: JwkSet) -> Self {
        Self {
            team_domain: config.team_domain.trim_end_matches('/').to_owned(),
            aud: config.aud.trim().to_owned(),
            http: reqwest::Client::new(),
            cache: Arc::new(RwLock::new(Some(CachedJwks {
                keys,
                fetched_at: None,
                static_override: true,
            }))),
            last_refresh: Arc::new(Mutex::new(None)),
        }
    }

    pub async fn verify_headers(&self, headers: &HeaderMap) -> bool {
        let Some(jwt) = extract_cf_access_jwt(headers) else {
            return false;
        };
        self.verify_token(&jwt).await
    }

    pub async fn verify_token(&self, token: &str) -> bool {
        let Ok(header) = decode_header(token) else {
            return false;
        };
        if header.alg != Algorithm::RS256 {
            return false;
        }
        let Some(kid) = header.kid.as_deref() else {
            return false;
        };

        let Some(jwk) = self.lookup_jwk(kid).await else {
            return false;
        };
        let Ok(key) = DecodingKey::from_jwk(&jwk) else {
            return false;
        };

        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        validation.set_audience(&[self.aud.as_str()]);
        validation.set_issuer(&[self.team_domain.as_str()]);
        validation.validate_exp = true;
        validation.validate_nbf = true;

        decode::<AccessClaims>(token, &key, &validation).is_ok()
    }

    async fn cached_jwk(&self, kid: &str) -> Option<Jwk> {
        let guard = self.cache.read().await;
        let cached = guard.as_ref()?;
        let fresh = cached.static_override
            || cached
                .fetched_at
                .is_some_and(|at| at.elapsed() < JWKS_CACHE_TTL);
        fresh.then(|| cached.keys.find(kid).cloned()).flatten()
    }

    async fn lookup_jwk(&self, kid: &str) -> Option<Jwk> {
        if let Some(jwk) = self.cached_jwk(kid).await {
            return Some(jwk);
        }
        if self
            .cache
            .read()
            .await
            .as_ref()
            .is_some_and(|cached| cached.static_override)
        {
            return None;
        }

        let mut last_refresh = Arc::clone(&self.last_refresh).lock_owned().await;
        if let Some(jwk) = self.cached_jwk(kid).await {
            return Some(jwk);
        }
        if last_refresh.is_some_and(|at| at.elapsed() < JWKS_REFRESH_COOLDOWN) {
            return None;
        }
        *last_refresh = Some(Instant::now());
        // Spawned so that a client disconnecting mid-fetch cannot waste the cooldown window.
        let refresh = tokio::spawn(refresh_jwks(
            self.http.clone(),
            format!("{}/cdn-cgi/access/certs", self.team_domain),
            Arc::clone(&self.cache),
            last_refresh,
        ));
        if let Err(err) = refresh.await {
            obs::report_error("refresh_jwks", "broker", "cloudflare_access", &err);
        }
        self.cached_jwk(kid).await
    }
}

async fn refresh_jwks(
    http: reqwest::Client,
    certs_url: String,
    cache: Arc<RwLock<Option<CachedJwks>>>,
    _in_flight: OwnedMutexGuard<Option<Instant>>,
) {
    let started = Instant::now();
    let report = |operation: &str, outcome: &str, detail: &str| {
        obs::report_external_call(
            "cloudflare_access",
            operation,
            outcome,
            started.elapsed().as_millis() as u64,
            detail,
        );
    };
    let resp = match http.get(&certs_url).send().await {
        Ok(resp) => resp,
        Err(err) => return report("fetch_jwks", "error", &err.to_string()),
    };
    if !resp.status().is_success() {
        return report(
            "fetch_jwks",
            "http_error",
            &format!("status={}", resp.status()),
        );
    }
    let keys = match resp.json::<JwkSet>().await {
        Ok(keys) => keys,
        Err(err) => return report("parse_jwks", "error", &err.to_string()),
    };
    report("fetch_jwks", "ok", &format!("keys={}", keys.keys.len()));
    *cache.write().await = Some(CachedJwks {
        keys,
        fetched_at: Some(Instant::now()),
        static_override: false,
    });
}

/// How an admin request proved who it is from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminAuthSource {
    Bearer,
    CfAccessHeader,
    /// A browser session, whose requests another site could forge.
    CfAccessCookie,
    UnrestrictedDev,
}

/// Classifies a request that passed Cloudflare Access.
///
/// Cloudflare adds the `Cf-Access-Jwt-Assertion` header to cookie-authenticated browser requests
/// too, so only a request without any browser marker counts as header-authenticated.
#[must_use]
pub fn cf_access_auth_source(headers: &HeaderMap) -> AdminAuthSource {
    let from_browser = [
        header::COOKIE.as_str(),
        header::ORIGIN.as_str(),
        "sec-fetch-site",
    ]
    .iter()
    .any(|name| headers.contains_key(*name));
    if from_browser {
        AdminAuthSource::CfAccessCookie
    } else {
        AdminAuthSource::CfAccessHeader
    }
}

/// Checks that a state-changing request was sent by the dashboard at `public_url`.
pub fn verify_same_origin_mutation(headers: &HeaderMap, public_url: &str) -> Result<(), String> {
    let value = |name: &str| headers.get(name).map(|v| v.to_str().unwrap_or_default());
    let same_origin = match value(header::ORIGIN.as_str()) {
        Some(origin) => reqwest::Url::parse(public_url).is_ok_and(|url| {
            url.origin().is_tuple() && url.origin().ascii_serialization() == origin
        }),
        None => value("sec-fetch-site") == Some("same-origin"),
    };
    if !same_origin {
        return Err("cross-origin request rejected".to_owned());
    }
    let is_json = value(header::CONTENT_TYPE.as_str())
        .and_then(|v| v.split(';').next())
        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"));
    if !is_json && value("x-ci-router-csrf") != Some("1") {
        return Err("missing X-Ci-Router-Csrf header".to_owned());
    }
    Ok(())
}

pub fn extract_cf_access_jwt(headers: &HeaderMap) -> Option<String> {
    if let Some(val) = headers
        .get("cf-access-jwt-assertion")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(val.to_owned());
    }

    for cookie_hdr in headers.get_all(header::COOKIE) {
        let Ok(raw) = cookie_hdr.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some(val) = trimmed.strip_prefix("CF_Authorization=") {
                let token = val.trim();
                if !token.is_empty() {
                    return Some(token.to_owned());
                }
            }
        }
    }

    None
}
