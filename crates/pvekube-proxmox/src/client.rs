use serde::de::DeserializeOwned;

use crate::ensure_crypto_provider;

#[derive(Debug, thiserror::Error)]
pub enum ProxmoxError {
    #[error("invalid Proxmox endpoint: {0}")]
    InvalidEndpoint(#[from] url::ParseError),
    #[error("Proxmox endpoint must use https://")]
    InsecureEndpoint,
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Proxmox returned HTTP {status}: {body}")]
    Status { status: u16, body: String },
    #[error("invalid JSON from Proxmox: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Clone)]
pub struct ProxmoxClient {
    http: reqwest::Client,
    endpoint: url::Url,
    token_id: String,
    token_secret: String,
}

impl std::fmt::Debug for ProxmoxClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxmoxClient")
            .field("endpoint", &self.endpoint)
            .field("token_id", &self.token_id)
            .field("token_secret", &"<redacted>")
            .finish()
    }
}

impl ProxmoxClient {
    pub fn new(
        endpoint: &str,
        token_id: impl Into<String>,
        token_secret: impl Into<String>,
    ) -> Result<Self, ProxmoxError> {
        ensure_crypto_provider();
        let endpoint = url::Url::parse(endpoint)?;
        if endpoint.scheme() != "https" {
            return Err(ProxmoxError::InsecureEndpoint);
        }
        let http = reqwest::Client::builder()
            .user_agent(concat!("pvekube/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            http,
            endpoint,
            token_id: token_id.into(),
            token_secret: token_secret.into(),
        })
    }

    pub fn endpoint(&self) -> &url::Url {
        &self.endpoint
    }

    fn api_url(&self, path: &str) -> Result<url::Url, ProxmoxError> {
        let base = self.endpoint.as_str().trim_end_matches('/');
        url::Url::parse(&format!("{base}/api2/json{path}")).map_err(ProxmoxError::from)
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, ProxmoxError> {
        let response = self
            .http
            .get(self.api_url(path)?)
            .header(
                reqwest::header::AUTHORIZATION,
                format!("PVEAPIToken={}={}", self.token_id, self.token_secret),
            )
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
        Ok(serde_json::from_str(&body)?)
    }

    pub async fn version(&self) -> Result<serde_json::Value, ProxmoxError> {
        self.get("/version").await
    }
}
