//! Token-secret resolution for `proxmox.tokenSecret`: `env:`, `file:`, or
//! the OS keyring (service `pvekube`, entry = the cluster name).
//!
//! The keyring is the only writer-side store `init --bootstrap` uses; readers
//! never need to know which form the config uses.

use anyhow::{Context, Result, bail};
use secrecy::{ExposeSecret as _, SecretString};

use pvekube_core::config::SecretRef;

use crate::bootstrap::KEYRING_SERVICE;

/// Resolve a `tokenSecret` reference to the actual secret; never prints it.
pub fn resolve_token_secret(secret: &SecretRef) -> Result<SecretString> {
    match secret {
        SecretRef::Env { env } => {
            let value = std::env::var(env)
                .with_context(|| format!("environment variable {env} is not set"))?;
            if value.is_empty() {
                bail!("environment variable {env} is empty");
            }
            Ok(SecretString::from(value))
        }
        SecretRef::File { file } => {
            let value = std::fs::read_to_string(file)
                .with_context(|| format!("failed to read token file {}", file.display()))?;
            let trimmed = value.trim();
            if trimmed.is_empty() {
                bail!("token file {} is empty", file.display());
            }
            Ok(SecretString::from(trimmed.to_owned()))
        }
        SecretRef::Keyring { keyring } => read_token_secret(keyring),
    }
}

/// Read the secret stored under the cluster's keyring entry.
pub fn read_token_secret(entry_name: &str) -> Result<SecretString> {
    let entry = keyring_entry(entry_name)?;
    match entry.get_password() {
        Ok(value) if value.is_empty() => bail!(
            "keyring entry {entry_name:?} in service {KEYRING_SERVICE:?} is empty; \
             re-run `pvekube init --bootstrap --rotate-token` or switch tokenSecret to env:/file:"
        ),
        Ok(value) => Ok(SecretString::from(value)),
        Err(error) => Err(keyring_error(entry_name, error)),
    }
}

/// Store (or replace) the secret under the cluster's keyring entry.
pub fn store_token_secret(entry_name: &str, secret: &SecretString) -> Result<()> {
    let entry = keyring_entry(entry_name)?;
    entry
        .set_password(secret.expose_secret())
        .map_err(|error| keyring_error(entry_name, error))
}

/// Delete the cluster's keyring entry; a missing entry is success.
pub fn delete_token_secret(entry_name: &str) -> Result<()> {
    let entry = keyring_entry(entry_name)?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::v1::Error::NoEntry) => Ok(()),
        Err(error) => Err(keyring_error(entry_name, error)),
    }
}

/// Probe that the OS keyring can store and read a value, before `init`
/// creates a role or token on the Proxmox side.
pub fn keyring_ready() -> Result<()> {
    let probe = format!("__probe__-{}", std::process::id());
    let entry = keyring_entry(&probe)?;
    entry
        .set_password("probe")
        .map_err(|error| keyring_error(&probe, error))?;
    let read = entry
        .get_password()
        .map_err(|error| keyring_error(&probe, error))?;
    let deleted = entry.delete_credential();
    if read != "probe" {
        bail!(
            "the OS keyring returned a different value than it stored; \
             use `pvekube init --token-store env` instead"
        );
    }
    deleted.map_err(|error| keyring_error(&probe, error))?;
    Ok(())
}

fn keyring_entry(entry_name: &str) -> Result<keyring::v1::Entry> {
    keyring::v1::Entry::new(KEYRING_SERVICE, entry_name)
        .map_err(|error| keyring_error(entry_name, error))
}

/// One place for the guidance text: every keyring failure names the entry and
/// the two ways out.
fn keyring_error(entry_name: &str, error: keyring::v1::Error) -> anyhow::Error {
    match error {
        keyring::v1::Error::NoEntry => anyhow::anyhow!(
            "no keyring entry {entry_name:?} in service {KEYRING_SERVICE:?}: \
             create it with `pvekube init --bootstrap`, or switch proxmox.tokenSecret to env:/file:"
        ),
        keyring::v1::Error::NoDefaultStore => anyhow::anyhow!(
            "the OS keyring is unavailable on this machine ({error}); \
             switch proxmox.tokenSecret to env: or file:"
        ),
        other => anyhow::anyhow!(
            "failed to read keyring entry {entry_name:?} ({other}); \
             switch proxmox.tokenSecret to env: or file:"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_entry_names_the_fixes() {
        let message = keyring_error("lab", keyring::v1::Error::NoEntry).to_string();
        assert!(message.contains("\"lab\""), "{message}");
        assert!(message.contains("--bootstrap"), "{message}");
        assert!(message.contains("env:/file:"), "{message}");
    }

    #[test]
    fn unavailable_store_points_at_env_and_file() {
        let message = keyring_error("lab", keyring::v1::Error::NoDefaultStore).to_string();
        assert!(message.contains("env: or file:"), "{message}");
    }

    #[test]
    fn platform_errors_name_the_entry() {
        let message =
            keyring_error("lab", keyring::v1::Error::PlatformFailure("boom".into())).to_string();
        assert!(message.contains("\"lab\""), "{message}");
        assert!(message.contains("env: or file:"), "{message}");
    }

    #[test]
    fn env_and_file_paths_work() {
        // SAFETY: single-threaded test process; the variable is only read here.
        unsafe { std::env::set_var("PVEKUBE_TEST_TOKEN", "s3cret") };
        let from_env = resolve_token_secret(&SecretRef::Env {
            env: "PVEKUBE_TEST_TOKEN".to_owned(),
        })
        .expect("env secret");
        assert_eq!(from_env.expose_secret(), "s3cret");

        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("token");
        std::fs::write(&file, "  file-secret \n").expect("write");
        let from_file = resolve_token_secret(&SecretRef::File { file }).expect("file secret");
        assert_eq!(from_file.expose_secret(), "file-secret");

        let missing = resolve_token_secret(&SecretRef::Env {
            env: "PVEKUBE_TEST_TOKEN_ABSENT".to_owned(),
        })
        .expect_err("missing env");
        assert!(missing.to_string().contains("is not set"), "{missing}");
    }

    /// The real OS keyring needs an unlocked desktop session; run with
    /// `PVEKUBE_KEYRING_TEST=1` to exercise it.
    #[test]
    fn keyring_round_trip_when_available() {
        if std::env::var("PVEKUBE_KEYRING_TEST").as_deref() != Ok("1") {
            return;
        }
        keyring_ready().expect("keyring ready");
        let entry = format!("__test__-{}", std::process::id());
        let secret = SecretString::from("token-secret");
        store_token_secret(&entry, &secret).expect("store");
        assert_eq!(
            read_token_secret(&entry).expect("read").expose_secret(),
            "token-secret"
        );
        delete_token_secret(&entry).expect("delete");
        delete_token_secret(&entry).expect("delete is idempotent");
        let error = read_token_secret(&entry).expect_err("gone");
        assert!(error.to_string().contains("--bootstrap"), "{error}");
    }
}
