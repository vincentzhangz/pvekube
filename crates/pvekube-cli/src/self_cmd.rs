//! `pvekube self`: version checks, verified in-place update, and rollback.
//!
//! The update path is deliberately in-house and boring. Trust comes from one
//! embedded minisign public key: the signature over cargo-dist's `sha256.sum`
//! is checked first, then the archive's SHA-256 against that file, then the
//! `pvekube` binary is extracted from the `.tar.gz` and smoke-tested before
//! `self-replace` swaps it in. There is no runtime override for the key.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

use pvekube_core::GlobalConfig;

use crate::release::{self, Channel, ReleaseAsset, ReleaseInfo};

/// The release artifacts must be signed with this key.
fn release_public_key() -> &'static str {
    public_key_base64(include_str!("../assets/minisign.pub"))
}

/// The key line of a minisign public-key box; comments are ignored.
fn public_key_base64(box_text: &str) -> &str {
    box_text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with("untrusted comment:"))
        .unwrap_or_default()
}

/// Compare the running version against GitHub releases.
pub async fn check(global: &GlobalConfig) -> Result<()> {
    let current = current_version()?;
    let release = release::resolve(
        global.update.api_url(),
        &global.update.source,
        Channel::Stable,
        None,
    )
    .await?;
    let latest = release
        .version
        .as_deref()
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

#[derive(Debug, Clone)]
pub struct UpdateOptions {
    /// Pin an exact version instead of the channel's latest; the only way to
    /// downgrade.
    pub version: Option<String>,
    /// `stable` (default) or `beta`.
    pub channel: String,
    pub yes: bool,
    /// Skip the "another run holds the lock" and package-manager refusals.
    pub force: bool,
}

/// `self update`: resolve, verify, stage, smoke-test, and swap the binary.
pub async fn update(home: &Path, global: &GlobalConfig, options: UpdateOptions) -> Result<()> {
    let channel = Channel::parse(&options.channel)?;
    let current = current_version()?;
    let exe = std::env::current_exe()
        .context("cannot locate the running pvekube binary")?
        .canonicalize()
        .context("cannot resolve the running pvekube binary")?;

    if !options.force {
        ensure_no_cluster_running(home)?;
        if let Some((hint, dir)) = managed_install(&exe) {
            bail!(
                "this pvekube is managed by a package manager ({dir}); run `{hint}` instead \
                 (or pass --force to override)"
            );
        }
    }
    let parent = exe.parent().context("running binary has no parent dir")?;
    ensure_dir_writable(parent)?;

    let release = release::resolve(
        global.update.api_url(),
        &global.update.source,
        channel,
        options.version.as_deref(),
    )
    .await?;
    let Some(version) = release
        .version
        .as_deref()
        .and_then(|version| semver::Version::parse(version).ok())
    else {
        bail!("release {} has no usable version tag", release.tag);
    };
    let pinned = options.version.is_some();
    if version < current {
        if !pinned {
            bail!(
                "latest release {version} is older than the running {current}; \
                 pass --version to pin a version explicitly"
            );
        }
        eprintln!("warning: downgrading pvekube {current} -> {version}");
    }
    if version == current && !pinned {
        println!("pvekube {current} is already installed");
        return Ok(());
    }

    confirm(
        &format!("Install pvekube {version} (replacing {current})?"),
        options.yes,
    )?;

    let update_dir = home.join("update");
    let download_dir = update_dir.join("download");
    std::fs::create_dir_all(&download_dir)
        .with_context(|| format!("failed to create {}", download_dir.display()))?;
    let http = release::http_client()?;
    let target = release::target_suffix()?;
    let staged =
        prepare_update(&http, &release, target, &download_dir, release_public_key()).await?;

    let backup = backup_current(&update_dir, &current)?;
    let result = (|| -> Result<()> {
        smoke_test(&staged)?;
        self_replace::self_replace(&staged)
            .map_err(|error| anyhow::anyhow!("failed to replace the running binary: {error}"))?;
        Ok(())
    })();
    match result {
        Ok(()) => {
            println!("updated to pvekube {version}");
            println!("  rollback available: {}", backup.display());
            Ok(())
        }
        Err(error) => match restore_backup(&backup) {
            Ok(()) => bail!(
                "{error:#}\nrestored pvekube {current} from {}",
                backup.display()
            ),
            Err(restore) => bail!(
                "{error:#}\nand restoring {} failed too: {restore:#}",
                backup.display()
            ),
        },
    }
}

/// `self rollback`: smoke-test the newest staged backup and swap it in.
pub async fn rollback(home: &Path, yes: bool) -> Result<()> {
    let dir = home.join("update").join("previous");
    let Some(backup) = newest_backup(&dir)? else {
        bail!("nothing to roll back to (no binaries in {})", dir.display());
    };
    // Backups are stored without execute permission (0600); the rollback
    // binary has to be runnable before it can replace the running one.
    make_executable(&backup)?;
    let line = smoke_test(&backup)?;
    confirm(
        &format!("Roll back to `{line}` from {}?", backup.display()),
        yes,
    )?;
    self_replace::self_replace(&backup)
        .map_err(|error| anyhow::anyhow!("failed to replace the running binary: {error}"))?;
    println!("rolled back to {line}");
    Ok(())
}

/// Download the release artifacts, verify signature and checksum, and stage
/// the extracted binary. Split out so tests can drive it against a mocked
/// release with a test key.
pub(crate) async fn prepare_update(
    http: &reqwest::Client,
    release: &ReleaseInfo,
    target_suffix: &str,
    download_dir: &Path,
    public_key: &str,
) -> Result<PathBuf> {
    let archive = release::asset_matching(release, &format!("{target_suffix}.tar.gz"))?;
    let sum = release::asset_matching(release, "sha256.sum")?;
    let sum_signature = release::asset_matching(release, "sha256.sum.minisig")?;

    let sum_path = download_dir.join(&sum.name);
    let signature_path = download_dir.join(&sum_signature.name);
    let archive_path = download_dir.join(&archive.name);
    download(http, sum, &sum_path).await?;
    download(http, sum_signature, &signature_path).await?;
    download(http, archive, &archive_path).await?;

    let expected = verify_release_bytes(
        public_key,
        &std::fs::read(&sum_path)
            .with_context(|| format!("failed to read {}", sum_path.display()))?,
        &std::fs::read(&signature_path)
            .with_context(|| format!("failed to read {}", signature_path.display()))?,
        &archive_path,
    )?;
    let actual = sha256_file(&archive_path)?;
    if !expected.eq_ignore_ascii_case(&actual) {
        bail!(
            "{} is corrupt: SHA-256 {actual} does not match the signed {expected}",
            archive_path.display()
        );
    }

    let staged = download_dir.join(format!("pvekube-{target_suffix}"));
    extract_binary(&archive_path, &staged)?;
    Ok(staged)
}

async fn download(http: &reqwest::Client, asset: &ReleaseAsset, dest: &Path) -> Result<()> {
    let response = http
        .get(&asset.browser_download_url)
        .timeout(Duration::from_secs(300))
        .send()
        .await
        .with_context(|| format!("GET {} failed", asset.browser_download_url))?;
    let response = response.error_for_status().with_context(|| {
        format!(
            "GET {} returned an error status",
            asset.browser_download_url
        )
    })?;
    let bytes = response
        .bytes()
        .await
        .with_context(|| format!("GET {} was interrupted", asset.browser_download_url))?;
    std::fs::write(dest, &bytes).with_context(|| format!("failed to write {}", dest.display()))?;
    Ok(())
}

/// Verify the minisign signature over `sum` and return the checksum the
/// signed file lists for `archive`.
pub(crate) fn verify_release_bytes(
    public_key: &str,
    sum: &[u8],
    sig: &[u8],
    archive: &Path,
) -> Result<String> {
    let public_key = minisign_verify::PublicKey::from_base64(public_key.trim())
        .context("the release public key is not a valid minisign key")?;
    let signature = std::str::from_utf8(sig)
        .context("release signature is not UTF-8")
        .and_then(|text| {
            minisign_verify::Signature::decode(text).context("release signature is malformed")
        })?;
    public_key
        .verify(sum, &signature, false)
        .context("release checksum signature does not verify")?;
    let text = std::str::from_utf8(sum).context("release checksum file is not UTF-8")?;
    let filename = archive
        .file_name()
        .and_then(|name| name.to_str())
        .context("staged archive has no file name")?;
    checksum_line(text, filename)
        .with_context(|| format!("signed checksum file has no line for {filename}"))
}

fn checksum_line(text: &str, filename: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let checksum = fields.next()?;
        let name = fields.next()?.trim_start_matches('*');
        (name == filename).then(|| checksum.to_ascii_lowercase())
    })
}

fn sha256_file(path: &Path) -> Result<String> {
    use std::io::Read as _;
    let mut file =
        std::fs::File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .with_context(|| format!("failed to read {}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(to_hex(&hasher.finalize()))
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Write the archive member named `pvekube` to `dest`, executable.
pub(crate) fn extract_binary(archive: &Path, dest: &Path) -> Result<()> {
    let file = std::fs::File::open(archive)
        .with_context(|| format!("failed to open {}", archive.display()))?;
    let decoder = flate2::read::GzDecoder::new(std::io::BufReader::new(file));
    let mut tar = tar::Archive::new(decoder);
    for entry in tar
        .entries()
        .with_context(|| format!("{} is not a tar archive", archive.display()))?
    {
        let mut entry = entry.context("failed to read the archive entry")?;
        let path = entry
            .path()
            .context("archive entry has no path")?
            .into_owned();
        if path.file_name().and_then(|name| name.to_str()) != Some("pvekube") {
            continue;
        }
        entry
            .unpack(dest)
            .with_context(|| format!("failed to extract {}", dest.display()))?;
        make_executable(dest)?;
        return Ok(());
    }
    bail!("{} does not contain a `pvekube` binary", archive.display())
}

/// Run `<binary> version`; exit 0 and a `pvekube …` stdout line are the
/// acceptance criteria. Returns that line.
pub(crate) fn smoke_test(binary: &Path) -> Result<String> {
    let output = Command::new(binary)
        .arg("version")
        .output()
        .with_context(|| format!("failed to run {}", binary.display()))?;
    if !output.status.success() {
        bail!("{} version exited with {}", binary.display(), output.status);
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout
        .lines()
        .find(|line| line.starts_with("pvekube "))
        .with_context(|| format!("{} did not report a version:\n{stdout}", binary.display()))?;
    Ok(line.trim().to_owned())
}

/// Copy the running binary into `<home>/update/previous`, keeping the two
/// newest backups.
fn backup_current(update_dir: &Path, version: &semver::Version) -> Result<PathBuf> {
    let dir = update_dir.join("previous");
    std::fs::create_dir_all(&dir).with_context(|| format!("failed to create {}", dir.display()))?;
    let exe = std::env::current_exe().context("cannot locate the running binary")?;
    let bytes = std::fs::read(&exe).with_context(|| format!("failed to read {}", exe.display()))?;
    let dest = dir.join(format!("pvekube-{version}"));
    std::fs::write(&dest, bytes).with_context(|| format!("failed to write {}", dest.display()))?;
    set_mode(&dest, 0o600)?;
    prune_backups(&dir, 2)?;
    Ok(dest)
}

fn backup_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to list {}", dir.display()));
        }
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_file())
        .collect();
    // Newest first by modification time; names are versions, times are what
    // matter after a rollback.
    files.sort_by_key(|path| {
        std::cmp::Reverse(
            std::fs::metadata(path)
                .and_then(|meta| meta.modified())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH),
        )
    });
    Ok(files)
}

fn newest_backup(dir: &Path) -> Result<Option<PathBuf>> {
    Ok(backup_files(dir)?.into_iter().next())
}

fn prune_backups(dir: &Path, keep: usize) -> Result<()> {
    for stale in backup_files(dir)?.into_iter().skip(keep) {
        std::fs::remove_file(&stale)
            .with_context(|| format!("failed to remove {}", stale.display()))?;
    }
    Ok(())
}

fn restore_backup(backup: &Path) -> Result<()> {
    make_executable(backup)?;
    self_replace::self_replace(backup)
        .map_err(|error| anyhow::anyhow!("failed to restore the backup: {error}"))?;
    Ok(())
}

/// Refuse to update while any cluster run holds its lock.
fn ensure_no_cluster_running(home: &Path) -> Result<()> {
    let clusters = home.join("clusters");
    let Ok(entries) = std::fs::read_dir(&clusters) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let lock = entry.path().join("run.lock");
        if !lock.exists() {
            continue;
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock)
            .with_context(|| format!("failed to open {}", lock.display()))?;
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => bail!(
                "cluster `{}` is mid-run ({}); wait for it to finish or stop it first",
                entry.file_name().to_string_lossy(),
                lock.display()
            ),
            Err(std::fs::TryLockError::Error(error)) => {
                return Err(error).with_context(|| format!("failed to lock {}", lock.display()));
            }
        }
    }
    Ok(())
}

/// Package-manager install paths and the command that upgrades them.
fn managed_install(exe: &Path) -> Option<(&'static str, String)> {
    let exe = exe.to_string_lossy();
    let home = std::env::home_dir();
    let cargo_bin = home.map(|home| home.join(".cargo/bin/").to_string_lossy().into_owned());
    let mut managed: Vec<(String, &'static str)> = vec![
        ("/opt/homebrew/".to_owned(), "brew upgrade pvekube"),
        ("/usr/local/Cellar/".to_owned(), "brew upgrade pvekube"),
        ("/usr/local/opt/".to_owned(), "brew upgrade pvekube"),
        ("/nix/store/".to_owned(), "nix profile upgrade pvekube"),
        ("/usr/bin/".to_owned(), "your distro package manager"),
        ("/snap/".to_owned(), "snap refresh pvekube"),
    ];
    if let Some(cargo_bin) = cargo_bin {
        managed.push((cargo_bin, "cargo install pvekube --force"));
    }
    managed
        .into_iter()
        .find(|(dir, _)| exe.starts_with(dir.as_str()))
        .map(|(dir, hint)| (hint, dir))
}

fn ensure_dir_writable(dir: &Path) -> Result<()> {
    let probe = dir.join(format!(".pvekube-write-test-{}", std::process::id()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            Ok(())
        }
        Err(error) => bail!(
            "cannot write to {} ({error}); reinstall pvekube somewhere writable or use your \
             package manager",
            dir.display()
        ),
    }
}

fn confirm(prompt: &str, yes: bool) -> Result<()> {
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        bail!("{prompt} — refusing to continue without --yes on a non-interactive stdin");
    }
    print!("{prompt} [y/N] ");
    std::io::Write::flush(&mut std::io::stdout()).context("failed to flush stdout")?;
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .context("failed to read the answer")?;
    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        bail!("aborted");
    }
    Ok(())
}

fn current_version() -> Result<semver::Version> {
    semver::Version::parse(env!("CARGO_PKG_VERSION")).context("running version is not semver")
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("failed to set mode {mode:o} on {}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

fn make_executable(path: &Path) -> Result<()> {
    set_mode(path, 0o755)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn fake_archive(version: &str) -> Vec<u8> {
        let script = format!("#!/bin/sh\necho \"pvekube {version} (fixture)\"\n");
        let mut header = tar::Header::new_gnu();
        header.set_size(script.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut builder = tar::Builder::new(encoder);
        builder
            .append_data(&mut header, "pvekube", script.as_bytes())
            .expect("append");
        builder
            .into_inner()
            .expect("finish tar")
            .finish()
            .expect("finish gzip")
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        to_hex(&Sha256::digest(bytes))
    }

    struct Fixture {
        // Kept alive for the mocks the URLs point at.
        _server: MockServer,
        release: ReleaseInfo,
        public_key: String,
        download_dir: tempfile::TempDir,
        target: &'static str,
    }

    /// Serve a mocked release. `tamper_sum` flips a digit after signing;
    /// `tamper_archive` serves bytes that do not match the signed checksum.
    async fn fixture(tamper_sum: bool, tamper_archive: bool) -> Fixture {
        let keypair = minisign::KeyPair::generate_unencrypted_keypair().expect("keypair");
        let public_key = keypair.pk.to_box().expect("public box").to_string();
        let server = MockServer::start().await;
        let target = release::target_suffix().expect("target");
        let archive_name = format!("pvekube-{target}.tar.gz");
        let archive = fake_archive("9.9.9");

        let real_sum = format!("{}  {}\n", sha256_hex(&archive), archive_name);
        let signature = minisign::sign(
            None,
            &keypair.sk,
            Cursor::new(real_sum.as_bytes()),
            None,
            None,
        )
        .expect("sign")
        .into_string();
        let served_sum = if tamper_sum {
            let hex = sha256_hex(&archive);
            let flipped = if hex.starts_with('0') { "1" } else { "0" };
            real_sum.replacen(&hex[..1], flipped, 1)
        } else {
            real_sum
        };
        let served_archive = if tamper_archive {
            fake_archive("6.6.6")
        } else {
            archive
        };

        let base = server.uri();
        let release = ReleaseInfo {
            tag: "v9.9.9".to_owned(),
            version: Some("9.9.9".to_owned()),
            url: format!("{base}/releases/v9.9.9"),
            prerelease: false,
            assets: vec![
                ReleaseAsset {
                    name: archive_name.clone(),
                    browser_download_url: format!("{base}/download/{archive_name}"),
                },
                ReleaseAsset {
                    name: "sha256.sum".to_owned(),
                    browser_download_url: format!("{base}/download/sha256.sum"),
                },
                ReleaseAsset {
                    name: "sha256.sum.minisig".to_owned(),
                    browser_download_url: format!("{base}/download/sha256.sum.minisig"),
                },
            ],
        };
        Mock::given(method("GET"))
            .and(path(format!("/download/{archive_name}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(served_archive))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/download/sha256.sum"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(served_sum))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/download/sha256.sum.minisig"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(signature))
            .mount(&server)
            .await;

        Fixture {
            _server: server,
            release,
            public_key,
            download_dir: tempfile::tempdir().expect("tempdir"),
            target,
        }
    }

    impl Fixture {
        fn client(&self) -> reqwest::Client {
            release::http_client().expect("client")
        }
    }

    #[test]
    fn public_key_box_parsing() {
        let key = public_key_base64(
            "untrusted comment: minisign public key 50D25DA63208383C\nRWQ8OAgypl3SUCXfK942DXbaailgFc5sm0PGrR+9kcKuVSDPTyR833UC\n",
        );
        assert_eq!(
            key,
            "RWQ8OAgypl3SUCXfK942DXbaailgFc5sm0PGrR+9kcKuVSDPTyR833UC"
        );
        assert!(release_public_key().len() > 40);
    }

    #[tokio::test]
    async fn tampered_checksum_fails_the_signature() {
        let fixture = fixture(true, false).await;
        let error = prepare_update(
            &fixture.client(),
            &fixture.release,
            fixture.target,
            fixture.download_dir.path(),
            public_key_base64(&fixture.public_key),
        )
        .await
        .expect_err("signature must fail");
        assert!(
            format!("{error:#}").contains("signature"),
            "unexpected error: {error:#}"
        );
    }

    #[tokio::test]
    async fn tampered_archive_fails_the_checksum() {
        let fixture = fixture(false, true).await;
        let error = prepare_update(
            &fixture.client(),
            &fixture.release,
            fixture.target,
            fixture.download_dir.path(),
            public_key_base64(&fixture.public_key),
        )
        .await
        .expect_err("checksum must fail");
        assert!(
            format!("{error:#}").contains("does not match the signed"),
            "unexpected error: {error:#}"
        );
    }

    #[tokio::test]
    async fn happy_path_stages_a_runnable_binary() {
        let fixture = fixture(false, false).await;
        let staged = prepare_update(
            &fixture.client(),
            &fixture.release,
            fixture.target,
            fixture.download_dir.path(),
            public_key_base64(&fixture.public_key),
        )
        .await
        .expect("prepare");
        assert_eq!(
            staged.file_name().and_then(|name| name.to_str()),
            Some(format!("pvekube-{}", fixture.target).as_str())
        );
        let line = smoke_test(&staged).expect("smoke test");
        assert!(line.starts_with("pvekube 9.9.9"), "{line}");
    }

    #[tokio::test]
    async fn resolve_reads_latest_and_pinned_tags() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/pvekube/pvekube/releases/latest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "tag_name": "v9.9.9",
                "html_url": "https://example.test/releases/v9.9.9",
                "prerelease": false,
                "assets": [{"name": "sha256.sum", "browser_download_url": format!("{}/d/sum", server.uri())}],
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/pvekube/pvekube/releases/tags/v1.0.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "tag_name": "v1.0.0",
                "html_url": "https://example.test/releases/v1.0.0",
                "prerelease": false,
                "assets": [],
            })))
            .mount(&server)
            .await;

        let latest = release::resolve(&server.uri(), "pvekube/pvekube", Channel::Stable, None)
            .await
            .expect("latest");
        assert_eq!(latest.version.as_deref(), Some("9.9.9"));
        assert_eq!(latest.assets.len(), 1);

        let pinned = release::resolve(
            &server.uri(),
            "pvekube/pvekube",
            Channel::Stable,
            Some("v1.0.0"),
        )
        .await
        .expect("pinned");
        assert_eq!(pinned.version.as_deref(), Some("1.0.0"));
    }

    #[test]
    fn backups_prune_to_two_newest() {
        let dir = tempfile::tempdir().expect("tempdir");
        let previous = dir.path().join("previous");
        std::fs::create_dir_all(&previous).expect("mkdir");
        for (index, name) in ["pvekube-0.1.0", "pvekube-0.2.0", "pvekube-0.3.0"]
            .iter()
            .enumerate()
        {
            let file = previous.join(name);
            std::fs::write(&file, b"binary").expect("write");
            // Deterministic ordering without sleeps: mtimes one second apart.
            let age = std::time::SystemTime::now() - Duration::from_secs(100 - index as u64 * 10);
            set_mtime(&file, age);
        }
        prune_backups(&previous, 2).expect("prune");
        let names: Vec<String> = backup_files(&previous)
            .expect("list")
            .into_iter()
            .filter_map(|path| path.file_name()?.to_str().map(str::to_owned))
            .collect();
        assert_eq!(names, ["pvekube-0.3.0", "pvekube-0.2.0"]);
        assert_eq!(
            newest_backup(&previous)
                .expect("newest")
                .and_then(|path| path.file_name().map(|name| name.to_owned())),
            Some(std::ffi::OsString::from("pvekube-0.3.0"))
        );
    }

    fn set_mtime(path: &Path, at: std::time::SystemTime) {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("open");
        file.set_modified(at).expect("set mtime");
    }

    #[test]
    fn managed_install_detection() {
        assert!(managed_install(Path::new("/opt/homebrew/bin/pvekube")).is_some());
        assert!(managed_install(Path::new("/usr/local/bin/pvekube")).is_none());
        assert!(managed_install(Path::new("/home/u/.local/bin/pvekube")).is_none());
    }

    #[test]
    fn checksum_line_matches_binary_mode_entries() {
        let text = "aaaa  pvekube-x86_64-unknown-linux-musl.tar.gz\n";
        assert_eq!(
            checksum_line(text, "pvekube-x86_64-unknown-linux-musl.tar.gz").as_deref(),
            Some("aaaa")
        );
        assert_eq!(checksum_line(text, "other.tar.gz"), None);
        assert_eq!(
            checksum_line(
                "BBBB *pvekube-aarch64-apple-darwin.tar.gz\n",
                "pvekube-aarch64-apple-darwin.tar.gz"
            )
            .as_deref(),
            Some("bbbb")
        );
    }

    #[test]
    fn archive_missing_the_binary_is_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let archive = dir.path().join("empty.tar.gz");
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let builder = tar::Builder::new(encoder);
        let bytes = builder.into_inner().expect("tar").finish().expect("gzip");
        std::fs::write(&archive, bytes).expect("write");
        let error = extract_binary(&archive, &dir.path().join("pvekube")).expect_err("no binary");
        assert!(error.to_string().contains("does not contain"), "{error}");
    }

    #[tokio::test]
    async fn checks_against_the_mocked_release_shape() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/acme/mirror/releases/latest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "tag_name": "v0.2.0",
                "html_url": "https://example.test/releases/v0.2.0",
                "prerelease": false,
                "assets": [],
            })))
            .mount(&server)
            .await;
        let mut config = GlobalConfig::default();
        config.update.source = "acme/mirror".to_owned();
        config.update.api_url = Some(server.uri());
        check(&config).await.expect("check");
    }
}
