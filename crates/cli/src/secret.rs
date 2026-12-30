use ci_router_broker::{generate_key_hex, normalize_scope};
use ci_router_protocol::config::{
    MAX_SECRET_VALUE_BYTES, validate_secret_name, validate_secret_value,
};
use clap::Subcommand;
use reqwest::{Method, Url};
use serde::{Deserialize, Serialize};
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};

#[derive(Debug, Subcommand)]
pub enum SecretCommand {
    /// Create or replace a secret. The value comes from --value-file or stdin, never an argument.
    Set {
        /// Secret and environment variable name (A-Z, 0-9 and underscore).
        name: String,
        /// Repository (owner/repo) that may use the secret, or '*' for every repository.
        #[arg(long)]
        scope: String,
        /// Read the value from this file instead of stdin. Trailing line breaks are dropped.
        #[arg(long)]
        value_file: Option<PathBuf>,
    },
    /// List secret names and update times. Values are never returned.
    List {
        /// Only list secrets stored under this scope.
        #[arg(long)]
        scope: Option<String>,
    },
    /// Delete a secret.
    Rm {
        name: String,
        #[arg(long)]
        scope: String,
    },
    /// Print a new random 32-byte master key as 64 hex characters.
    GenKey,
}

// No `Debug`: this holds a plaintext secret.
#[derive(Serialize)]
struct SetPayload<'a> {
    scope: &'a str,
    name: &'a str,
    value: &'a str,
}

#[derive(Serialize)]
struct DeletePayload<'a> {
    scope: &'a str,
    name: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SecretEntry {
    scope: String,
    name: String,
    updated_at: String,
}

#[derive(Deserialize)]
struct ListResponse {
    secrets: Vec<SecretEntry>,
}

pub async fn run_secret(
    command: SecretCommand,
    broker: &str,
    admin_token: Option<&str>,
) -> Result<(), String> {
    let lines = match command {
        SecretCommand::Set {
            name,
            scope,
            value_file,
        } => {
            let value = match value_file {
                Some(path) => read_value_file(&path)?,
                None => read_stdin_value()?,
            };
            set_secret(broker, admin_token, &scope, &name, &value).await?
        }
        SecretCommand::List { scope } => {
            list_secrets(broker, admin_token, scope.as_deref()).await?
        }
        SecretCommand::Rm { name, scope } => {
            remove_secret(broker, admin_token, &scope, &name).await?
        }
        SecretCommand::GenKey => vec![generate_key_hex().map_err(|e| e.to_string())?],
    };
    for line in lines {
        crate::write_stdout_line(&line)?;
    }
    Ok(())
}

async fn set_secret(
    broker: &str,
    admin_token: Option<&str>,
    scope: &str,
    name: &str,
    value: &str,
) -> Result<Vec<String>, String> {
    let scope = normalize_scope(scope)?;
    validate_secret_name(name)?;
    validate_secret_value(value)?;
    let payload = SetPayload {
        scope: &scope,
        name,
        value,
    };
    send(
        Method::PUT,
        secrets_url(broker, None)?,
        admin_token,
        Some(&payload),
    )
    .await?;
    Ok(vec![format!("ok: set {name} for {scope}")])
}

async fn remove_secret(
    broker: &str,
    admin_token: Option<&str>,
    scope: &str,
    name: &str,
) -> Result<Vec<String>, String> {
    let scope = normalize_scope(scope)?;
    validate_secret_name(name)?;
    let payload = DeletePayload {
        scope: &scope,
        name,
    };
    send(
        Method::DELETE,
        secrets_url(broker, None)?,
        admin_token,
        Some(&payload),
    )
    .await?;
    Ok(vec![format!("ok: removed {name} from {scope}")])
}

async fn list_secrets(
    broker: &str,
    admin_token: Option<&str>,
    scope: Option<&str>,
) -> Result<Vec<String>, String> {
    let scope = scope.map(normalize_scope).transpose()?;
    let resp = send(
        Method::GET,
        secrets_url(broker, scope.as_deref())?,
        admin_token,
        None::<&()>,
    )
    .await?;
    let list: ListResponse = resp
        .json()
        .await
        .map_err(|e| format!("invalid /api/secrets JSON: {e}"))?;
    if list.secrets.is_empty() {
        return Ok(vec!["no secrets found".to_owned()]);
    }
    let scope_width = list
        .secrets
        .iter()
        .map(|s| s.scope.len())
        .max()
        .unwrap_or(0);
    let name_width = list.secrets.iter().map(|s| s.name.len()).max().unwrap_or(0);
    Ok(list
        .secrets
        .iter()
        .map(|s| {
            format!(
                "{:scope_width$}  {:name_width$}  {}",
                s.scope, s.name, s.updated_at
            )
        })
        .collect())
}

fn secrets_url(broker: &str, scope: Option<&str>) -> Result<Url, String> {
    let mut url = crate::http::require_private_transport(
        &format!("{}/api/secrets", broker.trim_end_matches('/')),
        "manage secrets",
    )?;
    if let Some(scope) = scope {
        url.query_pairs_mut().append_pair("scope", scope);
    }
    Ok(url)
}

async fn send<T: Serialize>(
    method: Method,
    url: Url,
    admin_token: Option<&str>,
    body: Option<&T>,
) -> Result<reqwest::Response, String> {
    let client = crate::http::api_client()?;
    let mut req = crate::apply_admin_auth(client.request(method, url), admin_token);
    if let Some(body) = body {
        req = req.json(body);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("request to broker failed: {e}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("broker returned {status}: {body}"));
    }
    Ok(resp)
}

fn read_value_file(path: &Path) -> Result<String, String> {
    let file =
        std::fs::File::open(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    read_value(file)
}

fn read_stdin_value() -> Result<String, String> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Err("pipe the secret value to stdin or pass --value-file <path>".to_owned());
    }
    read_value(stdin.lock())
}

fn read_value(reader: impl Read) -> Result<String, String> {
    let limit = MAX_SECRET_VALUE_BYTES as u64 + 3;
    let mut raw = Vec::new();
    reader
        .take(limit)
        .read_to_end(&mut raw)
        .map_err(|e| format!("failed to read secret value: {e}"))?;
    let value =
        String::from_utf8(raw).map_err(|_| "secret value must be valid UTF-8 text".to_owned())?;
    let value = value.trim_end_matches(['\r', '\n']);
    validate_secret_value(value)?;
    Ok(value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, Command};
    use clap::Parser;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Answers one request and returns its raw text.
    async fn serve_once(
        status: &'static str,
        body: &'static str,
    ) -> Result<(String, tokio::task::JoinHandle<Result<String, String>>), String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.map_err(|e| e.to_string())?;
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = stream.read(&mut buf).await.map_err(|e| e.to_string())?;
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw);
                let complete = text.split_once("\r\n\r\n").is_some_and(|(head, sent)| {
                    let expected = head
                        .lines()
                        .filter_map(|l| l.split_once(": "))
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, v)| v.parse::<usize>().ok())
                        .unwrap_or(0);
                    sent.len() >= expected
                });
                if n == 0 || complete {
                    break;
                }
            }
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream
                .write_all(resp.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            Ok(String::from_utf8_lossy(&raw).into_owned())
        });
        Ok((format!("http://{addr}/"), handle))
    }

    async fn received(
        handle: tokio::task::JoinHandle<Result<String, String>>,
    ) -> Result<(String, String), String> {
        let raw = handle.await.map_err(|e| e.to_string())??;
        let (head, body) = raw.split_once("\r\n\r\n").ok_or("incomplete request")?;
        Ok((head.to_owned(), body.to_owned()))
    }

    #[test]
    fn cli_never_accepts_a_value_argument() {
        let parse = |args: &[&str]| Cli::try_parse_from([&["ci-router", "secret"], args].concat());
        assert!(parse(&["set", "TOKEN", "hunter22", "--scope", "o/r"]).is_err());
        assert!(parse(&["set", "TOKEN", "--value", "hunter22", "--scope", "o/r"]).is_err());
        assert!(parse(&["set", "TOKEN"]).is_err(), "scope must be explicit");
        assert!(parse(&["rm", "TOKEN"]).is_err(), "scope must be explicit");

        let set = parse(&["set", "TOKEN", "--scope", "*", "--value-file", "v.txt"]);
        assert!(matches!(
            set.map(|cli| cli.command),
            Ok(Command::Secret {
                command: SecretCommand::Set {
                    value_file: Some(_),
                    ..
                },
                ..
            })
        ));
        assert!(parse(&["list"]).is_ok());
        assert!(parse(&["gen-key"]).is_ok());
    }

    #[test]
    fn values_are_trimmed_bounded_and_validated() -> Result<(), String> {
        assert_eq!(read_value(&b"hunter22\r\n"[..])?, "hunter22");
        assert_eq!(read_value(&b" a\nb \n\n"[..])?, " a\nb ");

        let max = "x".repeat(MAX_SECRET_VALUE_BYTES);
        assert_eq!(read_value(format!("{max}\r\n").as_bytes())?, max);
        assert!(read_value(format!("{max}x").as_bytes()).is_err());
        assert!(read_value(format!("{max}{max}").as_bytes()).is_err());

        for bad in [&b""[..], b"\n", b"canary\0", b"canary\xff"] {
            let err = read_value(bad).err().ok_or("bad value accepted")?;
            assert!(!err.contains("canary"), "{err}");
        }
        Ok(())
    }

    #[test]
    fn secrets_need_private_transport_even_without_a_token() {
        assert!(secrets_url("http://127.0.0.1:43874/", None).is_ok());
        assert!(secrets_url("http://ci.example.com", None).is_err());
    }

    #[tokio::test]
    async fn set_reads_file_and_sends_value_only_in_the_body() -> Result<(), String> {
        let path = std::env::temp_dir().join(format!("ci-router-{}", uuid::Uuid::new_v4()));
        std::fs::write(&path, "hunter22\n").map_err(|e| e.to_string())?;
        let value = read_value_file(&path);
        std::fs::remove_file(&path).map_err(|e| e.to_string())?;

        let (url, server) = serve_once("200 OK", "{}").await?;
        let out = set_secret(&url, Some("adm"), "Owner/Repo", "TOKEN", &value?).await?;
        assert_eq!(out, ["ok: set TOKEN for owner/repo"]);

        let (head, body) = received(server).await?;
        assert!(head.starts_with("PUT /api/secrets HTTP/1.1"), "{head}");
        assert!(head.to_lowercase().contains("authorization: bearer adm"));
        assert!(!head.contains("hunter22"));
        let body: serde_json::Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
        assert_eq!(
            body,
            serde_json::json!({"scope": "owner/repo", "name": "TOKEN", "value": "hunter22"})
        );
        Ok(())
    }

    #[tokio::test]
    async fn set_never_follows_redirects() -> Result<(), String> {
        let (url, server) = serve_once(
            "307 Temporary Redirect\r\nLocation: http://127.0.0.1:9/",
            "",
        )
        .await?;
        let err = set_secret(&url, None, "*", "TOKEN", "hunter22")
            .await
            .err()
            .ok_or("redirect must fail")?;
        assert!(err.contains("307"), "{err}");
        assert!(!err.contains("hunter22"));
        received(server).await?;
        Ok(())
    }

    #[tokio::test]
    async fn list_and_rm_use_the_admin_api() -> Result<(), String> {
        let (url, server) = serve_once(
            "200 OK",
            r#"{"secrets":[{"scope":"*","name":"A","updatedAt":"2026-01-01T00:00:00Z"},{"scope":"o/r","name":"LONG","updatedAt":"2026-01-02T00:00:00Z"}]}"#,
        )
        .await?;
        let out = list_secrets(&url, Some("adm"), Some("O/R")).await?;
        assert_eq!(
            out,
            [
                "*    A     2026-01-01T00:00:00Z",
                "o/r  LONG  2026-01-02T00:00:00Z"
            ]
        );
        let (head, _) = received(server).await?;
        assert!(head.starts_with("GET /api/secrets?scope=o%2Fr "), "{head}");

        let (url, server) = serve_once("204 No Content", "").await?;
        let out = remove_secret(&url, Some("adm"), "*", "A").await?;
        assert_eq!(out, ["ok: removed A from *"]);
        let (head, body) = received(server).await?;
        assert!(head.starts_with("DELETE /api/secrets "), "{head}");
        assert!(body.contains(r#""name":"A""#), "{body}");

        let (url, server) = serve_once("401 Unauthorized", r#"{"error":"admin only"}"#).await?;
        let err = remove_secret(&url, None, "*", "A").await.err();
        assert!(err.is_some_and(|e| e.contains("401") && e.contains("admin only")));
        received(server).await?;
        Ok(())
    }
}
