use reqwest::Url;
use std::time::Duration;

/// Builds a client that never follows redirects, because a followed redirect can resend the
/// admin token or a secret to wherever it points. `None` leaves the total time unbounded.
pub fn client(connect: Duration, total: Option<Duration>) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(connect)
        .redirect(reqwest::redirect::Policy::none());
    if let Some(total) = total {
        builder = builder.timeout(total);
    }
    builder
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))
}

pub fn api_client() -> Result<reqwest::Client, String> {
    client(Duration::from_secs(15), Some(Duration::from_secs(15)))
}

pub fn normalize_token(admin_token: Option<&str>) -> Option<&str> {
    admin_token.map(str::trim).filter(|t| !t.is_empty())
}

/// Returns the broker base URL without a trailing slash. Refuses plain HTTP to anything but
/// loopback when an admin token would be attached to the requests.
pub fn broker_base<'a>(broker: &'a str, admin_token: Option<&str>) -> Result<&'a str, String> {
    let base = broker.trim_end_matches('/');
    if normalize_token(admin_token).is_some() {
        require_private_transport(base, "send the admin token")?;
    }
    Ok(base)
}

pub fn require_private_transport(url: &str, action: &str) -> Result<Url, String> {
    let url = Url::parse(url).map_err(|e| format!("invalid broker URL: {e}"))?;
    if url.scheme() == "https" || (url.scheme() == "http" && is_loopback(&url)) {
        Ok(url)
    } else {
        Err(format!(
            "refusing to {action} over plain http; use an https:// broker URL"
        ))
    }
}

fn is_loopback(url: &Url) -> bool {
    url.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_token_is_only_sent_over_https_or_loopback() {
        for ok in [
            "https://ci.example.com/",
            "http://127.0.0.1:43874",
            "http://localhost:1",
            "http://[::1]:1",
        ] {
            assert_eq!(
                broker_base(ok, Some("adm")),
                Ok(ok.trim_end_matches('/')),
                "{ok}"
            );
        }
        for bad in [
            "http://ci.example.com",
            "http://127.0.0.1.example.com",
            "http://127.0.0.1@ci.example.com",
            "http://10.0.0.1",
            "ftp://localhost",
            "nonsense",
        ] {
            assert!(broker_base(bad, Some("adm")).is_err(), "{bad}");
        }
        for no_token in [None, Some(""), Some("  ")] {
            assert!(broker_base("http://10.0.0.1", no_token).is_ok());
        }
    }
}
