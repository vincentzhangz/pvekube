//! Proxmox VE REST client transport: endpoint validation, auth, TLS
//! fingerprint pinning, the JSON `data` envelope, and task waiting.

use std::time::{Duration, Instant};

use secrecy::{ExposeSecret, SecretString};
use serde::de::DeserializeOwned;

use crate::ensure_crypto_provider;
use crate::tls;
use crate::types::{TaskStatus, TicketResponse, upid_node};

#[derive(Debug, thiserror::Error)]
pub enum ProxmoxError {
    #[error("invalid Proxmox endpoint: {0}")]
    InvalidEndpoint(#[from] url::ParseError),
    #[error("Proxmox endpoint must use https://")]
    InsecureEndpoint,
    #[error("invalid TLS fingerprint {0:?}: expected 64 hex digits (colons optional)")]
    InvalidFingerprint(String),
    #[error("TLS configuration failed: {0}")]
    Tls(String),
    #[error("Proxmox login failed: {0}")]
    Auth(String),
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("cannot read {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("Proxmox returned HTTP {status}: {body}")]
    Status { status: u16, body: String },
    #[error("invalid JSON from Proxmox: {0}")]
    Json(#[from] serde_json::Error),
    #[error("cannot parse task id {0:?}")]
    InvalidUpid(String),
    #[error("Proxmox returned no data for {0}")]
    MissingData(String),
    #[error("task {upid} failed: {exitcode}")]
    TaskFailed { upid: String, exitcode: String },
    #[error("timed out after {timeout:?} waiting for {operation}")]
    Timeout {
        timeout: Duration,
        operation: String,
    },
}

/// How the client authenticates against the Proxmox API.
///
/// Token auth is the steady-state mode; ticket auth only exists for the
/// bootstrap login (`bootstrap_ticket`), where the password is used once and
/// never persisted.
#[derive(Clone)]
pub enum Auth {
    Token {
        token_id: String,
        token_secret: SecretString,
    },
    Ticket {
        ticket: SecretString,
        csrf: SecretString,
    },
}

#[derive(Clone)]
pub struct ProxmoxClient {
    http: reqwest::Client,
    endpoint: url::Url,
    auth: Auth,
}

impl std::fmt::Debug for ProxmoxClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxmoxClient")
            .field("endpoint", &self.endpoint)
            .field("auth", &"<redacted>")
            .finish()
    }
}

/// Build the reqwest client, optionally pinning the server certificate
/// fingerprint. Must be called after `ensure_crypto_provider()`.
fn build_http(fingerprint: Option<&str>) -> Result<reqwest::Client, ProxmoxError> {
    let mut builder = reqwest::Client::builder()
        .user_agent(concat!("pvekube/", env!("CARGO_PKG_VERSION")))
        .https_only(true);
    if let Some(fingerprint) = fingerprint {
        let config = tls::pinned_client_config(fingerprint)?;
        builder = builder.use_preconfigured_tls(config);
    }
    Ok(builder.build()?)
}

fn parse_endpoint(endpoint: &str) -> Result<url::Url, ProxmoxError> {
    let parsed = url::Url::parse(endpoint)?;
    if parsed.scheme() != "https" {
        return Err(ProxmoxError::InsecureEndpoint);
    }
    Ok(parsed)
}

impl ProxmoxClient {
    /// Steady-state client authenticated with an API token.
    pub fn with_token(
        endpoint: &str,
        token_id: impl Into<String>,
        token_secret: impl Into<SecretString>,
    ) -> Result<Self, ProxmoxError> {
        Self::with_token_pinned(endpoint, token_id, token_secret, None)
    }

    /// Token client with a pinned server certificate fingerprint (TOFU).
    pub fn with_token_pinned(
        endpoint: &str,
        token_id: impl Into<String>,
        token_secret: impl Into<SecretString>,
        tls_fingerprint: Option<&str>,
    ) -> Result<Self, ProxmoxError> {
        ensure_crypto_provider();
        Ok(Self {
            http: build_http(tls_fingerprint)?,
            endpoint: parse_endpoint(endpoint)?,
            auth: Auth::Token {
                token_id: token_id.into(),
                token_secret: token_secret.into(),
            },
        })
    }

    /// One-shot password login used only by `init` bootstrap: exchanges the
    /// user's password (plus, for a TFA-protected account, the TOTP code) for
    /// a session ticket. The returned client authenticates with the ticket;
    /// the password and OTP are dropped when the future completes.
    pub async fn bootstrap_ticket(
        endpoint: &str,
        username: &str,
        password: impl Into<SecretString>,
        totp: Option<SecretString>,
        tls_fingerprint: Option<&str>,
    ) -> Result<Self, ProxmoxError> {
        ensure_crypto_provider();
        let http = build_http(tls_fingerprint)?;
        let endpoint = parse_endpoint(endpoint)?;
        Self::bootstrap_ticket_with(http, endpoint, username, password.into(), totp).await
    }

    async fn bootstrap_ticket_with(
        http: reqwest::Client,
        endpoint: url::Url,
        username: &str,
        password: SecretString,
        totp: Option<SecretString>,
    ) -> Result<Self, ProxmoxError> {
        let mut ticket = ticket_request(
            &http,
            &endpoint,
            &[
                ("username", username),
                ("password", password.expose_secret()),
            ],
        )
        .await?;
        if ticket.need_tfa == Some(1) {
            // PVE's second factor contract: the half ticket goes in
            // `tfa-challenge` and the OTP replaces the password.
            let Some(totp) = totp else {
                return Err(ProxmoxError::Auth(
                    "this account requires a TOTP code; pass one (PVE_TOTP) or use an API token"
                        .to_owned(),
                ));
            };
            let half_ticket = ticket.ticket.clone();
            ticket = ticket_request(
                &http,
                &endpoint,
                &[
                    ("username", username),
                    ("password", totp.expose_secret()),
                    ("tfa-challenge", half_ticket.as_str()),
                ],
            )
            .await?;
        }
        Ok(Self {
            http,
            endpoint,
            auth: Auth::Ticket {
                ticket: SecretString::from(ticket.ticket),
                csrf: SecretString::from(ticket.csrf_prevention_token),
            },
        })
    }

    pub fn endpoint(&self) -> &url::Url {
        &self.endpoint
    }

    fn api_url(&self, path: &str) -> Result<url::Url, ProxmoxError> {
        Ok(join(&self.endpoint, &format!("/api2/json{path}")))
    }

    fn authorize(
        &self,
        request: reqwest::RequestBuilder,
        mutating: bool,
    ) -> reqwest::RequestBuilder {
        match &self.auth {
            Auth::Token {
                token_id,
                token_secret,
            } => request.header(
                reqwest::header::AUTHORIZATION,
                format!("PVEAPIToken={}={}", token_id, token_secret.expose_secret()),
            ),
            Auth::Ticket { ticket, csrf } => {
                let request = request.header(
                    reqwest::header::COOKIE,
                    format!("PVEAuthCookie={}", ticket.expose_secret()),
                );
                if mutating {
                    request.header("CSRFPreventionToken", csrf.expose_secret())
                } else {
                    request
                }
            }
        }
    }

    async fn send_json<T: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        form: Option<&[(&str, String)]>,
    ) -> Result<T, ProxmoxError> {
        let mutating = !matches!(method, reqwest::Method::GET | reqwest::Method::HEAD);
        let mut request = self
            .authorize(self.http.request(method, self.api_url(path)?), mutating)
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(form) = form {
            request = request.form(form);
        }
        let response = request.send().await?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            return Err(ProxmoxError::Status {
                status: status.as_u16(),
                body,
            });
        }
        let envelope: Envelope<T> = serde_json::from_str(&body)?;
        envelope
            .data
            .ok_or_else(|| ProxmoxError::MissingData(path.to_owned()))
    }

    pub(crate) async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, ProxmoxError> {
        self.send_json(reqwest::Method::GET, path, None).await
    }

    pub(crate) async fn post<T: DeserializeOwned>(
        &self,
        path: &str,
        form: &[(&str, String)],
    ) -> Result<T, ProxmoxError> {
        self.send_json(reqwest::Method::POST, path, Some(form))
            .await
    }

    pub(crate) async fn put<T: DeserializeOwned>(
        &self,
        path: &str,
        form: &[(&str, String)],
    ) -> Result<T, ProxmoxError> {
        self.send_json(reqwest::Method::PUT, path, Some(form)).await
    }

    pub(crate) async fn delete<T: DeserializeOwned>(&self, path: &str) -> Result<T, ProxmoxError> {
        self.send_json(reqwest::Method::DELETE, path, None).await
    }

    /// POST variant tolerating a missing or null `data` payload — agent
    /// endpoints reply with `{"data": null}` on success.
    pub(crate) async fn post_optional<T: DeserializeOwned>(
        &self,
        path: &str,
        form: &[(&str, String)],
    ) -> Result<Option<T>, ProxmoxError> {
        let mut request = self
            .authorize(
                self.http
                    .request(reqwest::Method::POST, self.api_url(path)?),
                true,
            )
            .header(reqwest::header::ACCEPT, "application/json");
        request = request.form(form);
        let response = request.send().await?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            return Err(ProxmoxError::Status {
                status: status.as_u16(),
                body,
            });
        }
        let envelope: Envelope<T> = serde_json::from_str(&body)?;
        Ok(envelope.data)
    }

    /// GET variant tolerating a missing `data` payload (returns `None`).
    pub(crate) async fn get_optional<T: DeserializeOwned>(
        &self,
        path: &str,
    ) -> Result<Option<T>, ProxmoxError> {
        let request = self
            .authorize(
                self.http.request(reqwest::Method::GET, self.api_url(path)?),
                false,
            )
            .header(reqwest::header::ACCEPT, "application/json");
        let response = request.send().await?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            return Err(ProxmoxError::Status {
                status: status.as_u16(),
                body,
            });
        }
        let envelope: Envelope<T> = serde_json::from_str(&body)?;
        Ok(envelope.data)
    }

    /// Multipart form POST for storage uploads. The file part is streamed
    /// from disk. Callers must give that part a known length so the request
    /// carries `Content-Length`; pveproxy rejects chunked bodies.
    pub(crate) async fn post_multipart<T: DeserializeOwned>(
        &self,
        path: &str,
        form: reqwest::multipart::Form,
    ) -> Result<T, ProxmoxError> {
        let request = self
            .authorize(self.http.post(self.api_url(path)?), true)
            .header(reqwest::header::ACCEPT, "application/json")
            .multipart(form);
        let response = request.send().await?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            return Err(ProxmoxError::Status {
                status: status.as_u16(),
                body,
            });
        }
        let envelope: Envelope<T> = serde_json::from_str(&body)?;
        envelope
            .data
            .ok_or_else(|| ProxmoxError::MissingData(path.to_owned()))
    }

    /// Poll a task to completion. Parses the node from the UPID, polls the
    /// task status endpoint with capped exponential backoff, and fails on
    /// a non-OK exit code. On failure the tail of the task log is included.
    pub async fn wait_task(
        &self,
        upid: &str,
        timeout: Duration,
    ) -> Result<TaskStatus, ProxmoxError> {
        let node = upid_node(upid).ok_or_else(|| ProxmoxError::InvalidUpid(upid.to_owned()))?;
        let encoded = upid.replace(':', "%3A");
        let path = format!("/nodes/{node}/tasks/{encoded}/status");
        let deadline = Instant::now() + timeout;
        let mut interval = Duration::from_millis(250);
        let mut missing_exit = 0u8;
        loop {
            let status: TaskStatus = self.get(&path).await?;
            if !status.is_running() {
                // The status flips to stopped a moment before `exitstatus`
                // is written. Reading it too early looks like "unknown".
                if status.exitcode.is_none() && missing_exit < 5 {
                    missing_exit += 1;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
                if let Some(exitcode) = status.failure() {
                    let log = self
                        .task_log(upid, 200)
                        .await
                        .ok()
                        .map(|lines| {
                            lines
                                .into_iter()
                                .map(|line| line.t)
                                .filter(|line| !line.trim().is_empty())
                                .collect::<Vec<_>>()
                                .join("\n")
                        })
                        .filter(|text| !text.is_empty());
                    let exitcode = match log {
                        Some(log) => format!("{exitcode}\n{log}"),
                        None => exitcode,
                    };
                    return Err(ProxmoxError::TaskFailed {
                        upid: upid.to_owned(),
                        exitcode,
                    });
                }
                return Ok(status);
            }
            if Instant::now() + interval > deadline {
                return Err(ProxmoxError::Timeout {
                    timeout,
                    operation: format!("task {upid}"),
                });
            }
            tokio::time::sleep(interval).await;
            interval = (interval * 2).min(Duration::from_secs(2));
        }
    }

    /// Fetch the tail of a task's log for diagnostics.
    pub async fn task_log(
        &self,
        upid: &str,
        limit: u32,
    ) -> Result<Vec<crate::types::TaskLogLine>, ProxmoxError> {
        let node = upid_node(upid).ok_or_else(|| ProxmoxError::InvalidUpid(upid.to_owned()))?;
        let encoded = upid.replace(':', "%3A");
        let path = format!("/nodes/{node}/tasks/{encoded}/log?limit={limit}");
        self.get(&path).await
    }
}

/// One `POST /api2/json/access/ticket` round trip. A TFA-protected account
/// answers with `NeedTFA` and a half ticket in the same envelope shape.
async fn ticket_request(
    http: &reqwest::Client,
    endpoint: &url::Url,
    form: &[(&str, &str)],
) -> Result<TicketResponse, ProxmoxError> {
    let response = http
        .post(join(endpoint, "/api2/json/access/ticket"))
        .form(form)
        .send()
        .await?;
    let status = response.status();
    let body = response.text().await?;
    if !status.is_success() {
        return Err(ProxmoxError::Status {
            status: status.as_u16(),
            body,
        });
    }
    let envelope: Envelope<TicketResponse> = serde_json::from_str(&body)?;
    envelope
        .data
        .ok_or_else(|| ProxmoxError::MissingData("/access/ticket".to_owned()))
}

fn join(endpoint: &url::Url, path: &str) -> url::Url {
    let base = endpoint.as_str().trim_end_matches('/');
    url::Url::parse(&format!("{base}{path}")).expect("endpoint + absolute path is a valid URL")
}

#[cfg(test)]
impl ProxmoxClient {
    /// Test-only constructor for plain-HTTP mock servers (wiremock). The
    /// real constructors always enforce https.
    pub(crate) fn for_tests(endpoint: &str, auth: Auth) -> Self {
        ensure_crypto_provider();
        let http = reqwest::Client::builder()
            .user_agent("pvekube-test")
            .build()
            .expect("test http client");
        Self {
            http,
            endpoint: url::Url::parse(endpoint).expect("test endpoint"),
            auth,
        }
    }

    /// Test-only bootstrap against a plain-HTTP mock server.
    pub(crate) async fn bootstrap_ticket_for_tests(
        endpoint: &str,
        username: &str,
        password: impl Into<SecretString>,
        totp: Option<SecretString>,
    ) -> Result<Self, ProxmoxError> {
        ensure_crypto_provider();
        let http = reqwest::Client::builder()
            .user_agent("pvekube-test")
            .build()
            .expect("test http client");
        let endpoint = url::Url::parse(endpoint).expect("test endpoint");
        Self::bootstrap_ticket_with(http, endpoint, username, password.into(), totp).await
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn preconfigured_rustls_config_is_accepted_by_reqwest() {
        crate::ensure_crypto_provider();
        let (config, _) = crate::tls::capture_client_config();
        reqwest::Client::builder()
            .use_preconfigured_tls(config)
            .build()
            .expect("reqwest recognizes the capture ClientConfig");
    }
}

#[derive(serde::Deserialize)]
struct Envelope<T> {
    // Option fields deserialize to None when absent; an explicit
    // `#[serde(default)]` would incorrectly force a `T: Default` bound.
    data: Option<T>,
}
