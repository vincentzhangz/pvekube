//! Cluster SSH authentication: the `ssh-agent` identity when `ssh.useAgent`
//! is set and the agent holds a matching key, else the private key file with
//! `PVEKUBE_SSH_PASSPHRASE` or a masked terminal prompt.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use russh::keys::agent::client::AgentClient;
use russh::keys::ssh_key::HashAlg;
use secrecy::SecretString;

use pvekube_core::config::ClusterConfig;
use pvekube_ssh::{LoadedKey, SshAuth, SshError};

/// Masked passphrase attempts before giving up.
const PASSPHRASE_ATTEMPTS: u32 = 3;

/// Resolve the cluster's SSH auth and verify the stored fingerprint.
pub async fn load_cluster_key(config: &ClusterConfig) -> Result<SshAuth> {
    let private_path = expand_home(&config.ssh.private_key_file)?;
    let public_path = config
        .ssh
        .public_key_file
        .as_ref()
        .map(|path| expand_home(path))
        .transpose()?;
    let reference = reference_fingerprint(public_path.as_deref(), config)?;

    if config.ssh.use_agent && std::env::var_os("SSH_AUTH_SOCK").is_some() {
        match &reference {
            Some(reference) => {
                if let Some(identity) = agent_identity(reference).await? {
                    return Ok(SshAuth::AgentKey(identity));
                }
                eprintln!(
                    "note: ssh-agent holds no identity matching {reference}; \
                     falling back to {}",
                    private_path.display()
                );
            }
            None => eprintln!(
                "note: ssh.useAgent is set but no fingerprint is known \
                 (ssh.publicKeyFile or ssh.fingerprint); falling back to {}",
                private_path.display()
            ),
        }
    }

    let loaded = load_with_passphrase(&private_path)?;
    verify_fingerprint(config, &loaded, public_path.as_deref())?;
    Ok(SshAuth::Key(loaded))
}

/// Load a private key honoring `PVEKUBE_SSH_PASSPHRASE` but never prompting;
/// for the sync callers that only need the public half (`init`,
/// `ssh_public_key`).
pub fn load_key_with_env_passphrase(path: &Path) -> Result<LoadedKey> {
    let passphrase = env_passphrase();
    pvekube_ssh::load_private_key(path, passphrase.as_ref())
        .map_err(|error| file_failure(path, error))
}

/// Load with the env passphrase, else prompt on a terminal when the key is
/// encrypted.
fn load_with_passphrase(path: &Path) -> Result<LoadedKey> {
    load_with_passphrase_and(path, env_passphrase())
}

fn load_with_passphrase_and(path: &Path, passphrase: Option<SecretString>) -> Result<LoadedKey> {
    match pvekube_ssh::load_private_key(path, passphrase.as_ref()) {
        Ok(loaded) => Ok(loaded),
        Err(error) => {
            if error.is_passphrase_protected()
                && passphrase.is_none()
                && std::io::stdin().is_terminal()
            {
                return prompt_passphrase(path);
            }
            Err(file_failure(path, error))
        }
    }
}

/// Up to [`PASSPHRASE_ATTEMPTS`] masked prompts; every attempt is zeroized.
fn prompt_passphrase(path: &Path) -> Result<LoadedKey> {
    let mut remaining = PASSPHRASE_ATTEMPTS;
    loop {
        let entered = zeroize::Zeroizing::new(
            rpassword::prompt_password(format!("Passphrase for {}: ", path.display()))
                .context("failed to read the passphrase")?,
        );
        if entered.is_empty() {
            bail!(
                "no passphrase entered for {}\n  set PVEKUBE_SSH_PASSPHRASE, or add the key to \
                 ssh-agent and keep ssh.useAgent enabled",
                path.display()
            );
        }
        let secret = SecretString::from(entered.to_string());
        match pvekube_ssh::load_private_key(path, Some(&secret)) {
            Ok(loaded) => return Ok(loaded),
            Err(error) => {
                remaining -= 1;
                if remaining == 0 {
                    return Err(anyhow::anyhow!(
                        "failed to load SSH key {}: wrong passphrase ({PASSPHRASE_ATTEMPTS} \
                         attempts)\n  set PVEKUBE_SSH_PASSPHRASE, or add the key to ssh-agent and \
                         keep ssh.useAgent enabled\n  last error: {error}",
                        path.display()
                    ));
                }
                eprintln!(
                    "wrong passphrase for {} ({remaining} attempt(s) left)",
                    path.display()
                );
            }
        }
    }
}

/// The fingerprint agent identities are matched against: the public key file
/// when there is one, else whatever `cluster.yaml` records.
fn reference_fingerprint(
    public_path: Option<&Path>,
    config: &ClusterConfig,
) -> Result<Option<String>> {
    if let Some(path) = public_path {
        let line = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read public key {}", path.display()))?;
        if let Some(first) = line
            .lines()
            .next()
            .map(str::trim)
            .filter(|line| !line.is_empty())
        {
            let fingerprint = pvekube_ssh::public_key_fingerprint(first)
                .with_context(|| format!("invalid public key {}", path.display()))?;
            return Ok(Some(fingerprint));
        }
    }
    Ok(config.ssh.fingerprint.clone())
}

/// The agent identity whose SHA-256 fingerprint matches `reference`.
async fn agent_identity(reference: &str) -> Result<Option<russh::keys::ssh_key::PublicKey>> {
    let mut agent = match AgentClient::connect_env().await {
        Ok(agent) => agent,
        Err(error) => {
            eprintln!("note: ssh-agent is not reachable ({error}); using the key file");
            return Ok(None);
        }
    };
    let identities = agent
        .request_identities()
        .await
        .map_err(|error| anyhow::anyhow!("ssh-agent rejected request-identities: {error}"))?;
    Ok(identities
        .into_iter()
        .find(|identity| {
            pvekube_ssh::fingerprints_match(
                reference,
                &identity
                    .public_key()
                    .fingerprint(HashAlg::Sha256)
                    .to_string(),
            )
        })
        .map(|identity| identity.public_key().into_owned()))
}

/// The loaded key must still be the one the config pinned.
fn verify_fingerprint(
    config: &ClusterConfig,
    loaded: &LoadedKey,
    public_path: Option<&Path>,
) -> Result<()> {
    let Some(stored) = &config.ssh.fingerprint else {
        return Ok(());
    };
    if let Some(path) = public_path {
        let line = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read public key {}", path.display()))?;
        if let Some(first) = line
            .lines()
            .next()
            .map(str::trim)
            .filter(|line| !line.is_empty())
        {
            let parsed = pvekube_ssh::public_key_fingerprint(first)
                .with_context(|| format!("invalid public key {}", path.display()))?;
            if !pvekube_ssh::fingerprints_match(stored, &parsed) {
                bail!(
                    "SSH key fingerprint changed (config: {stored}); \
                     update `ssh.fingerprint` in cluster.yaml"
                );
            }
        }
    }
    if !pvekube_ssh::fingerprints_match(stored, &loaded.fingerprint) {
        bail!(
            "SSH key fingerprint changed (config: {stored}); \
             update `ssh.fingerprint` in cluster.yaml"
        );
    }
    Ok(())
}

fn env_passphrase() -> Option<SecretString> {
    passphrase_from_env(std::env::var("PVEKUBE_SSH_PASSPHRASE").ok())
}

/// An empty variable means "no passphrase" (so `PVEKUBE_SSH_PASSPHRASE=` in a
/// shell profile cannot break key loading).
fn passphrase_from_env(value: Option<String>) -> Option<SecretString> {
    value
        .filter(|value| !value.is_empty())
        .map(SecretString::from)
}

fn file_failure(path: &Path, error: SshError) -> anyhow::Error {
    if !path.exists() {
        return anyhow::anyhow!(
            "SSH key {} does not exist\n  pass --ssh-key with the private key to use",
            path.display()
        );
    }
    anyhow::anyhow!(
        "failed to load SSH key {}: {error}\n  set PVEKUBE_SSH_PASSPHRASE, or add the key to \
         ssh-agent and keep ssh.useAgent enabled",
        path.display()
    )
}

fn expand_home(path: &Path) -> Result<PathBuf> {
    if let Ok(rest) = path.strip_prefix("~") {
        let home =
            std::env::home_dir().context("cannot resolve the home directory for a `~` key path")?;
        return Ok(home.join(rest));
    }
    Ok(path.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ed25519 key, passphrase `pvekube-test` (generated once, test-only).
    const ENCRYPTED_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABAEp0/Is0
v3N4dSBYX2uSysAAAAGAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIDtLi6GNXkFbcghe
Px3BUpepnnt2mmovyrfqEgxYeULBAAAAoNGWF6pXPi7O3nw2pHOczcbz3OPfKY1IHzKXCy
h/e+AOARna6vRGADxwEE8I3GqAdhw1SyHcmYAReSNiGVC2aYEKoKL4zuJCi/5BXbaB+k1D
8+Rpb4LG9zkoqPWmPHpFscziMdqjgs+S0syIzwNXL57DbllXe/JiBbn9eUImWulfXb6sV0
YY+QcJ/yewgy81JMqbsXlcQS5gVk4eEgUG9eE=
-----END OPENSSH PRIVATE KEY-----
";
    /// Unencrypted key reused from the init tests' shape.
    const PLAIN_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACAHDfMAM79urpOsbEVstM6PAJSGYGKLIqyRn9eX2Lhv3wAAAJhKHvjWSh74
1gAAAAtzc2gtZWQyNTUxOQAAACAHDfMAM79urpOsbEVstM6PAJSGYGKLIqyRn9eX2Lhv3w
AAAEBa3KKn9wUXPqcrXCra/+qYx4BDfxt7jgosVwayd0woIwcN8wAzv26uk6xsRWy0zo8A
lIZgYosirJGf15fYuG/fAAAAEHB2ZWt1YmUtdGVzdC1rZXkBAgMEBQ==
-----END OPENSSH PRIVATE KEY-----
";

    fn write_key(name: &str, body: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(name);
        std::fs::write(&path, body).expect("write key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        (dir, path)
    }

    #[test]
    fn a_passphrase_decrypts_the_key() {
        let (_dir, path) = write_key("id_ed25519", ENCRYPTED_KEY);
        let loaded = load_with_passphrase_and(&path, Some(SecretString::from("pvekube-test")))
            .expect("encrypted key loads");
        assert!(loaded.fingerprint.starts_with("SHA256:"));
        assert_eq!(loaded.public.algorithm().to_string(), "ssh-ed25519");
    }

    #[test]
    fn missing_passphrase_without_a_tty_is_actionable() {
        let (_dir, path) = write_key("id_ed25519", ENCRYPTED_KEY);
        // Cargo test stdin is not a terminal, so no prompt is attempted.
        let error = load_with_passphrase_and(&path, None).expect_err("must not prompt");
        let text = format!("{error:#}");
        assert!(text.contains("passphrase-protected"), "{text}");
        assert!(text.contains("PVEKUBE_SSH_PASSPHRASE"), "{text}");
        assert!(text.contains("ssh.useAgent"), "{text}");
    }

    #[test]
    fn wrong_passphrase_reports_the_key_and_the_fixes() {
        let (_dir, path) = write_key("id_ed25519", ENCRYPTED_KEY);
        let error = load_with_passphrase_and(&path, Some(SecretString::from("wrong")))
            .expect_err("wrong passphrase");
        let text = format!("{error:#}");
        assert!(text.contains("failed to load SSH key"), "{text}");
        assert!(
            text.contains("id_ed25519"),
            "the path should be named: {text}"
        );
        assert!(text.contains("ssh.useAgent"), "{text}");
    }

    #[test]
    fn env_passphrase_round_trips_through_the_reader() {
        assert!(env_passphrase().is_none());
        let parsed = passphrase_from_env(Some("s3cret".to_owned())).expect("value");
        assert_eq!(secrecy::ExposeSecret::expose_secret(&parsed), "s3cret");
        assert!(passphrase_from_env(Some(String::new())).is_none());
        assert!(passphrase_from_env(None).is_none());
    }

    #[test]
    fn plain_keys_load_without_a_passphrase() {
        let (_dir, path) = write_key("id_ed25519", PLAIN_KEY);
        let loaded = load_key_with_env_passphrase(&path).expect("plain key");
        assert!(loaded.fingerprint.starts_with("SHA256:"));
        std::fs::File::open(&path).expect("file stays readable");
    }

    #[test]
    fn reference_fingerprint_prefers_the_public_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let public = dir.path().join("id_ed25519.pub");
        std::fs::write(
            &public,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHfiY0ScmUwQ4ZxjHvT1JtkPtd9rKTwYzqN2XjX8pD6w t\n",
        )
        .expect("write public key");
        let mut config = pvekube_core::config::ClusterConfig {
            api_version: pvekube_core::API_VERSION.to_owned(),
            ..fixture_config()
        };
        config.ssh.fingerprint = Some("SHA256:stale".to_owned());

        let from_file =
            reference_fingerprint(Some(&public), &config).expect("public file reference");
        let from_file = from_file.expect("public key yields a fingerprint");
        assert!(from_file.starts_with("SHA256:"), "{from_file}");
        assert!(!from_file.contains("stale"), "{from_file}");

        let from_config = reference_fingerprint(None, &config).expect("config reference");
        assert_eq!(from_config.as_deref(), Some("SHA256:stale"));
    }

    fn fixture_config() -> pvekube_core::config::ClusterConfig {
        // Only the fingerprint field matters; the rest is a minimal valid shape.
        let yaml = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../pvekube-core/tests/fixtures/cluster.yaml"
        ));
        let yaml = yaml.expect("fixture config");
        pvekube_core::from_yaml_str(&yaml).expect("fixture parses")
    }
}
