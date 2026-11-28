//! `pvekube self check`: query GitHub Releases and compare versions.
//!
//! Update/rollback reuse the same release resolution; binary replacement
//! (checksum + signature verification, atomic swap) lands with the signed
//! cargo-dist release artifacts.

use anyhow::{Context, Result, bail};

const RELEASE_REPO: &str = "pvekube/pvekube";

pub async fn check() -> Result<()> {
    let current = semver::Version::parse(env!("CARGO_PKG_VERSION"))
        .context("running version is not semver")?;
    let release = latest_release(RELEASE_REPO).await?;
    let latest = release
        .version
        .as_deref()
        .map(|version| version.trim_start_matches('v'))
        .and_then(|version| semver::Version::parse(version).ok());

    match latest {
        Some(latest) if latest > current => {
            println!("pvekube {latest} available (running {current})");
            println!("release: {}", release.url);
            if !release.prerelease {
                println!("run `pvekube self update` to install");
            } else {
                println!("(pre-release; use the beta channel to install)");
            }
        }
        Some(_) => println!("pvekube {current} is up to date"),
        None => bail!("latest release tag is not semver"),
    }
    Ok(())
}

struct ReleaseInfo {
    version: Option<String>,
    url: String,
    prerelease: bool,
}

/// GitHub Releases lookup honoring GITHUB_TOKEN and the passive-check
/// rules: short timeout, never blocks longer than the user cares about.
async fn latest_release(repo: &str) -> Result<ReleaseInfo> {
    pvekube_proxmox::ensure_crypto_provider();
    let http = reqwest::Client::builder()
        .user_agent(concat!("pvekube/", env!("CARGO_PKG_VERSION")))
        .build()
        .context("failed to build HTTP client")?;
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let response = http
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .map_err(|error| anyhow::anyhow!("release check failed: {error}"))?;
    if !response.status().is_success() {
        bail!(
            "release check got HTTP {} (rate limits: set GITHUB_TOKEN)",
            response.status()
        );
    }
    let body: serde_json::Value = response
        .json()
        .await
        .map_err(|error| anyhow::anyhow!("invalid release payload: {error}"))?;
    Ok(ReleaseInfo {
        version: body
            .get("tag_name")
            .and_then(|tag| tag.as_str())
            .map(str::to_owned),
        url: body
            .get("html_url")
            .and_then(|url| url.as_str())
            .unwrap_or_default()
            .to_owned(),
        prerelease: body
            .get("prerelease")
            .and_then(|flag| flag.as_bool())
            .unwrap_or(false),
    })
}
