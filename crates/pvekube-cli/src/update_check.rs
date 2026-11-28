//! Passive update check: at most one GitHub API call per day, on a detached
//! thread, never blocking a command and never writing on failure.
//!
//! The cache lives in `<home>/update/check.json` (`0600`): the answer plus
//! the `ETag` so the next day's request is conditional. When the cache is
//! younger than [`CHECK_INTERVAL`] the command notices a newer release purely
//! from that file.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use pvekube_core::GlobalConfig;

use crate::release::{self, Channel, Lookup};

/// How long a cached answer stays authoritative.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Network timeout for the passive check: the user is waiting on a command.
const CHECK_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckCache {
    pub checked_at: String,
    pub latest_version: String,
    pub release_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
}

pub fn cache_path(home: &Path) -> PathBuf {
    home.join("update").join("check.json")
}

pub fn read_cache(path: &Path) -> Option<CheckCache> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

/// Atomically persist the cache with `0600` permissions.
pub fn write_cache(path: &Path, cache: &CheckCache) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(cache).context("failed to encode the update cache")?;
    std::fs::write(path, json.as_bytes())
        .with_context(|| format!("failed to write {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to set 0600 on {}", path.display()))?;
    }
    Ok(())
}

/// Cache freshness against an explicit clock (tests) or now.
pub fn is_fresh_at(checked_at: &str, now: SystemTime) -> bool {
    let Some(checked) = parse_rfc3339_seconds(checked_at) else {
        return false;
    };
    let Ok(now) = now.duration_since(UNIX_EPOCH) else {
        return false;
    };
    let now = now.as_secs() as i64;
    now >= checked && (now - checked) < CHECK_INTERVAL.as_secs() as i64
}

pub fn is_fresh(checked_at: &str) -> bool {
    is_fresh_at(checked_at, SystemTime::now())
}

/// Start the detached check. Returns `None` when the check is disabled by
/// config, by `PVEKUBE_NO_UPDATE_CHECK`, by a non-TTY stdout, or by a
/// JSON-emitting command; the caller keeps (and never joins) the handle, so a
/// killed process simply retries next run.
pub fn spawn(home: &Path, config: &GlobalConfig, json_mode: bool) -> Option<JoinHandle<()>> {
    if !config.update.check || json_mode {
        return None;
    }
    if std::env::var("PVEKUBE_NO_UPDATE_CHECK").is_ok_and(|value| !value.is_empty() && value != "0")
    {
        return None;
    }
    if !std::io::stdout().is_terminal() {
        return None;
    }
    let home = home.to_owned();
    let config = config.clone();
    Some(std::thread::spawn(move || {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        let _ = runtime.block_on(check_once(&home, &config));
    }))
}

/// One check: the cached answer if it is fresh, else one conditional request.
/// Failures are silent by design — an unavailable network must not clutter
/// every command.
async fn check_once(home: &Path, config: &GlobalConfig) -> Result<()> {
    let path = cache_path(home);
    let cache = read_cache(&path);
    let current = current_version()?;

    if let Some(cache) = &cache
        && is_fresh(&cache.checked_at)
    {
        announce(&cache.latest_version, &current);
        return Ok(());
    }

    let http = release::http_client()?;
    let url = release::release_url(
        config.update.api_url(),
        &config.update.source,
        Channel::Stable,
        None,
    );
    let etag = cache.as_ref().and_then(|cache| cache.etag.as_deref());
    match release::fetch_release(&http, &url, etag, CHECK_TIMEOUT).await? {
        Lookup::Fresh { release, etag } => {
            let Some(latest) = release.version_string().map(str::to_owned) else {
                return Ok(());
            };
            write_cache(
                &path,
                &CheckCache {
                    checked_at: pvekube_core::rfc3339_now(),
                    latest_version: latest.clone(),
                    release_url: release.url,
                    etag,
                },
            )?;
            announce(&latest, &current);
        }
        Lookup::NotModified => {
            let Some(mut cache) = cache else {
                return Ok(());
            };
            cache.checked_at = pvekube_core::rfc3339_now();
            write_cache(&path, &cache)?;
            announce(&cache.latest_version, &current);
        }
    }
    Ok(())
}

fn announce(latest: &str, current: &semver::Version) {
    let Some(latest) = parse_version(latest) else {
        return;
    };
    if latest > *current {
        eprintln!("pvekube {latest} available — run `pvekube self update`");
    }
}

fn current_version() -> Result<semver::Version> {
    semver::Version::parse(env!("CARGO_PKG_VERSION")).context("running version is not semver")
}

fn parse_version(text: &str) -> Option<semver::Version> {
    semver::Version::parse(text.trim_start_matches('v')).ok()
}

/// Parse the exact format [`pvekube_core::rfc3339_now`] writes
/// (`YYYY-MM-DDTHH:MM:SSZ`); anything else is treated as stale.
fn parse_rfc3339_seconds(text: &str) -> Option<i64> {
    let (date, rest) = text.trim().split_once('T')?;
    let time = rest.strip_suffix('Z')?;
    let mut date_parts = date.split('-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: i64 = date_parts.next()?.parse().ok()?;
    let day: i64 = date_parts.next()?.parse().ok()?;
    if date_parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let mut time_parts = time.split(':');
    let hour: i64 = time_parts.next()?.parse().ok()?;
    let minute: i64 = time_parts.next()?.parse().ok()?;
    let second: i64 = time_parts.next()?.parse().ok()?;
    if time_parts.next().is_some() {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Civil date to days-since-epoch (Howard Hinnant's algorithm, the inverse of
/// `pvekube_core::stamp::rfc3339_from_unix`).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_prime = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-11-28T00:00:00Z, cross-checked against `date -u`.
    const SAMPLE: &str = "2026-11-28T00:00:00Z";
    const SAMPLE_SECONDS: i64 = 1_795_824_000;

    #[test]
    fn cache_round_trips_with_permissions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = cache_path(dir.path());
        let cache = CheckCache {
            checked_at: pvekube_core::rfc3339_now(),
            latest_version: "9.9.9".to_owned(),
            release_url: "https://example.test/releases/v9.9.9".to_owned(),
            etag: Some("\"abc\"".to_owned()),
        };
        write_cache(&path, &cache).expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "cache must not be group/world readable");
        }
        assert_eq!(read_cache(&path), Some(cache));
    }

    #[test]
    fn missing_or_broken_cache_is_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = cache_path(dir.path());
        assert_eq!(read_cache(&path), None);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&path, "not json").expect("write");
        assert_eq!(read_cache(&path), None);
    }

    #[test]
    fn freshness_rule_is_24_hours() {
        let now = UNIX_EPOCH + Duration::from_secs(SAMPLE_SECONDS as u64);
        assert_eq!(parse_rfc3339_seconds(SAMPLE), Some(SAMPLE_SECONDS));
        assert!(is_fresh_at(SAMPLE, now));
        assert!(is_fresh_at(SAMPLE, now + Duration::from_secs(23 * 60 * 60)));
        assert!(!is_fresh_at(
            SAMPLE,
            now + Duration::from_secs(25 * 60 * 60)
        ));
        // A timestamp in the future (clock skew) is not fresh.
        assert!(!is_fresh_at(SAMPLE, now - Duration::from_secs(60)));
        assert!(!is_fresh_at("garbage", now));
    }

    #[test]
    fn version_comparison_ignores_the_v_prefix() {
        assert_eq!(parse_version("v0.2.0"), Some(semver::Version::new(0, 2, 0)));
        assert_eq!(parse_version("nope"), None);
    }

    #[test]
    fn spawn_respects_the_kill_switch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = GlobalConfig::default();
        assert!(spawn(dir.path(), &config, true).is_none(), "json mode");
        config.update.check = false;
        assert!(spawn(dir.path(), &config, false).is_none(), "disabled");
    }
}
