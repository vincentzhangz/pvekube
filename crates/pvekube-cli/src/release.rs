//! GitHub Releases resolution shared by `self check`, the passive update
//! check, and `self update`/`self rollback`.
//!
//! Everything here is client-agnostic where it matters for tests: the caller
//! passes an `api_url` (from the global config) and, for the passive check, a
//! short timeout and a cached ETag.

use std::time::Duration;

use anyhow::{Context, Result, bail};

/// Release channel selected on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Stable,
    Beta,
}

impl Channel {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "stable" => Ok(Self::Stable),
            "beta" => Ok(Self::Beta),
            other => bail!("unknown channel {other:?} (stable|beta)"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseAsset {
    pub name: String,
    pub browser_download_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    /// `tag_name`, e.g. `v0.2.0`.
    pub tag: String,
    pub version: Option<String>,
    pub url: String,
    pub prerelease: bool,
    pub assets: Vec<ReleaseAsset>,
}

impl ReleaseInfo {
    fn from_json(body: &serde_json::Value) -> Self {
        let tag = body
            .get("tag_name")
            .and_then(|tag| tag.as_str())
            .unwrap_or_default()
            .to_owned();
        Self {
            version: Some(tag.trim_start_matches('v').to_owned()).filter(|v| !v.is_empty()),
            tag,
            url: body
                .get("html_url")
                .and_then(|url| url.as_str())
                .unwrap_or_default()
                .to_owned(),
            prerelease: body
                .get("prerelease")
                .and_then(|flag| flag.as_bool())
                .unwrap_or(false),
            assets: body
                .get("assets")
                .and_then(|assets| assets.as_array())
                .map(|assets| {
                    assets
                        .iter()
                        .filter_map(|asset| {
                            Some(ReleaseAsset {
                                name: asset.get("name")?.as_str()?.to_owned(),
                                browser_download_url: asset
                                    .get("browser_download_url")?
                                    .as_str()?
                                    .to_owned(),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default(),
        }
    }

    pub fn version_string(&self) -> Option<&str> {
        self.version.as_deref()
    }
}

/// Result of one conditional release lookup.
pub enum Lookup {
    Fresh {
        release: ReleaseInfo,
        etag: Option<String>,
    },
    NotModified,
}

pub fn http_client() -> Result<reqwest::Client> {
    pvekube_proxmox::ensure_crypto_provider();
    reqwest::Client::builder()
        .user_agent(concat!("pvekube/", env!("CARGO_PKG_VERSION")))
        .build()
        .context("failed to build HTTP client")
}

/// One conditional GET against the GitHub API. `304` maps to
/// [`Lookup::NotModified`]; every other non-success status is an error naming
/// the URL and the usual rate-limit remedy.
pub async fn fetch_release(
    http: &reqwest::Client,
    url: &str,
    etag: Option<&str>,
    timeout: Duration,
) -> Result<Lookup> {
    let mut request = http
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .timeout(timeout);
    if let Some(etag) = etag {
        request = request.header("If-None-Match", etag);
    }
    let response = request
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?;
    if response.status() == reqwest::StatusCode::NOT_MODIFIED {
        return Ok(Lookup::NotModified);
    }
    if !response.status().is_success() {
        bail!(
            "GET {url} got HTTP {} (rate limits: set GITHUB_TOKEN)",
            response.status()
        );
    }
    let next_etag = response
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body: serde_json::Value = response
        .json()
        .await
        .with_context(|| format!("GET {url} returned an invalid JSON payload"))?;
    if let Some(list) = body.as_array() {
        let release = list
            .iter()
            .map(ReleaseInfo::from_json)
            .find(|release| !release.prerelease)
            .with_context(|| format!("GET {url} returned no release"))?;
        return Ok(Lookup::Fresh {
            release,
            etag: next_etag,
        });
    }
    Ok(Lookup::Fresh {
        release: ReleaseInfo::from_json(&body),
        etag: next_etag,
    })
}

/// Resolve one release: `/releases/latest` for the stable channel, the first
/// non-draft entry of `/releases` for beta, or the pinned tag when `version`
/// is given.
pub async fn resolve(
    api_url: &str,
    repo: &str,
    channel: Channel,
    version: Option<&str>,
) -> Result<ReleaseInfo> {
    let http = http_client()?;
    let url = release_url(api_url, repo, channel, version);
    match fetch_release(&http, &url, None, Duration::from_secs(30)).await? {
        Lookup::Fresh { release, .. } => Ok(release),
        Lookup::NotModified => bail!("GET {url} unexpectedly returned 304"),
    }
}

pub fn release_url(api_url: &str, repo: &str, channel: Channel, version: Option<&str>) -> String {
    match (channel, version) {
        (_, Some(version)) => {
            format!(
                "{api_url}/repos/{repo}/releases/tags/v{}",
                version.trim_start_matches('v')
            )
        }
        (Channel::Stable, None) => format!("{api_url}/repos/{repo}/releases/latest"),
        (Channel::Beta, None) => format!("{api_url}/repos/{repo}/releases?per_page=20"),
    }
}

/// The one asset whose name ends with `suffix`; anything else is an error
/// naming the candidates (a release with two matching assets is ambiguous,
/// and the updater must never guess).
pub fn asset_matching<'a>(release: &'a ReleaseInfo, suffix: &str) -> Result<&'a ReleaseAsset> {
    let matches: Vec<&ReleaseAsset> = release
        .assets
        .iter()
        .filter(|asset| asset.name.ends_with(suffix))
        .collect();
    match matches.as_slice() {
        [asset] => Ok(asset),
        [] => bail!(
            "release {} has no asset ending in {suffix:?} (assets: {})",
            release.tag,
            asset_names(release)
        ),
        many => bail!(
            "release {} has {} assets ending in {suffix:?}: {}",
            release.tag,
            many.len(),
            many.iter()
                .map(|asset| asset.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn asset_names(release: &ReleaseInfo) -> String {
    if release.assets.is_empty() {
        return "none".to_owned();
    }
    release
        .assets
        .iter()
        .map(|asset| asset.name.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// cargo-dist target triple for this binary, matching the release artifacts.
pub fn target_suffix() -> Result<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Ok("x86_64-unknown-linux-musl"),
        ("linux", "aarch64") => Ok("aarch64-unknown-linux-musl"),
        ("macos", "x86_64") => Ok("x86_64-apple-darwin"),
        ("macos", "aarch64") => Ok("aarch64-apple-darwin"),
        (os, arch) => {
            bail!("unsupported platform for self-update ({os}/{arch}); use your package manager")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(names: &[&str]) -> ReleaseInfo {
        ReleaseInfo {
            tag: "v0.2.0".to_owned(),
            version: Some("0.2.0".to_owned()),
            url: "https://example.test/releases/v0.2.0".to_owned(),
            prerelease: false,
            assets: names
                .iter()
                .map(|name| ReleaseAsset {
                    name: (*name).to_owned(),
                    browser_download_url: format!("https://example.test/{name}"),
                })
                .collect(),
        }
    }

    #[test]
    fn asset_matching_requires_exactly_one() {
        let none = release(&["other.tar.gz"]);
        let error = asset_matching(&none, "pvekube-x86_64.tar.gz").expect_err("no match");
        assert!(error.to_string().contains("has no asset"), "{error}");

        let one = release(&["pvekube-x86_64.tar.gz", "sha256.sum"]);
        let asset = asset_matching(&one, "pvekube-x86_64.tar.gz").expect("one match");
        assert_eq!(asset.name, "pvekube-x86_64.tar.gz");

        let two = release(&["pvekube-x86_64.tar.gz", "other-pvekube-x86_64.tar.gz"]);
        let error = asset_matching(&two, "pvekube-x86_64.tar.gz").expect_err("ambiguous");
        assert!(error.to_string().contains("2 assets"), "{error}");
    }

    #[test]
    fn target_suffix_matches_cargo_dist_triples() {
        let suffix = target_suffix().expect("supported test platform");
        assert!(suffix.contains('-'), "{suffix}");
        // The current platform is one of the four release targets.
        assert!(
            [
                "x86_64-unknown-linux-musl",
                "aarch64-unknown-linux-musl",
                "x86_64-apple-darwin",
                "aarch64-apple-darwin",
            ]
            .contains(&suffix)
        );
    }

    #[test]
    fn release_urls() {
        assert_eq!(
            release_url(
                "https://api.github.com",
                "pvekube/pvekube",
                Channel::Stable,
                None
            ),
            "https://api.github.com/repos/pvekube/pvekube/releases/latest"
        );
        assert_eq!(
            release_url(
                "https://api.github.com",
                "pvekube/pvekube",
                Channel::Beta,
                None
            ),
            "https://api.github.com/repos/pvekube/pvekube/releases?per_page=20"
        );
        assert_eq!(
            release_url(
                "https://ghe.example/api/v3",
                "acme/pvekube",
                Channel::Stable,
                Some("v0.2.0")
            ),
            "https://ghe.example/api/v3/repos/acme/pvekube/releases/tags/v0.2.0"
        );
    }

    #[test]
    fn parses_assets_and_version() {
        let body = serde_json::json!({
            "tag_name": "v1.2.3",
            "html_url": "https://example.test/releases/v1.2.3",
            "prerelease": true,
            "assets": [{"name": "sha256.sum", "browser_download_url": "https://example.test/sha256.sum"}],
        });
        let release = ReleaseInfo::from_json(&body);
        assert_eq!(release.version.as_deref(), Some("1.2.3"));
        assert!(release.prerelease);
        assert_eq!(release.assets.len(), 1);
        assert_eq!(release.assets[0].name, "sha256.sum");
    }
}
