//! SSH key loading and fingerprints.
//!
//! Private key material comes either from a file (optionally decrypted with
//! a passphrase) or from `ssh-agent`. Key contents are never logged; only
//! the public key and its SHA-256 fingerprint are exposed.

use std::path::Path;
use std::sync::Arc;

use russh::keys::ssh_key;
use russh::keys::ssh_key::HashAlg;
use secrecy::{ExposeSecret, SecretString};

use crate::SshError;

/// A loaded private key plus the identity data safe to display or store.
#[derive(Clone)]
pub struct LoadedKey {
    pub private: Arc<ssh_key::PrivateKey>,
    pub public: ssh_key::PublicKey,
    /// OpenSSH-style `SHA256:<base64>` fingerprint of the public key.
    pub fingerprint: String,
}

impl std::fmt::Debug for LoadedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadedKey")
            .field("algorithm", &self.public.algorithm().to_string())
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

/// Load a private key from an OpenSSH-format file. `passphrase` is only
/// consulted for encrypted keys; it is dropped when this function returns.
pub fn load_private_key(
    path: &Path,
    passphrase: Option<&SecretString>,
) -> Result<LoadedKey, SshError> {
    let passphrase = passphrase.map(|secret| secret.expose_secret());
    let key =
        russh::keys::load_secret_key(path, passphrase).map_err(|error| SshError::KeyDecode {
            path: path.to_owned(),
            message: key_error_message(&error),
        })?;
    Ok(loaded_from_private(key))
}

impl LoadedKey {
    /// The `ssh-ed25519 AAA... comment` line installed into authorized_keys.
    pub fn public_key_line(&self) -> Result<String, SshError> {
        self.public
            .to_openssh()
            .map_err(|error| SshError::Agent(error.to_string()))
    }
}

/// Everything the wizard's key picker shows about one public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyInfo {
    pub algorithm: String,
    pub bits: Option<u32>,
    pub fingerprint: String,
    pub comment: String,
    /// Classification for the picker badge.
    pub badge: KeyBadge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyBadge {
    /// Ed25519 or RSA >= 3072.
    Recommended,
    /// RSA < 3072 — works but should be replaced.
    Warning,
    /// DSA or unparseable — refused.
    Blocked,
}

/// Parse an OpenSSH public key line into picker metadata.
pub fn inspect_public_key(open_ssh_line: &str) -> Result<PublicKeyInfo, SshError> {
    let line = open_ssh_line.trim();
    let line = line
        .split_whitespace()
        .take(3)
        .collect::<Vec<_>>()
        .join(" ");
    let public = ssh_key::PublicKey::from_openssh(&line).map_err(|error| SshError::KeyDecode {
        path: std::path::PathBuf::from("<public key>"),
        message: error.to_string(),
    })?;
    let fingerprint = public.fingerprint(HashAlg::Sha256).to_string();
    let comment = public.comment().to_string();
    let (algorithm, bits) = match public.key_data() {
        ssh_key::public::KeyData::Ed25519(_) => ("ed25519".to_owned(), Some(256)),
        ssh_key::public::KeyData::Rsa(rsa) => {
            let bits = rsa.n().as_bytes().len().saturating_sub(1) * 8; // strip sign byte
            ("rsa".to_owned(), Some(bits as u32))
        }
        ssh_key::public::KeyData::Dsa(_) => ("dsa".to_owned(), None),
        ssh_key::public::KeyData::Ecdsa(ecdsa) => {
            // P-256 is the only curve ssh-key supports here.
            let bits = match ecdsa.curve() {
                ssh_key::EcdsaCurve::NistP256 => 256,
                ssh_key::EcdsaCurve::NistP384 => 384,
                ssh_key::EcdsaCurve::NistP521 => 521,
            };
            ("ecdsa".to_owned(), Some(bits))
        }
        _ => ("unknown".to_owned(), None),
    };
    let badge = match (algorithm.as_str(), bits) {
        ("dsa", _) | ("unknown", _) => KeyBadge::Blocked,
        ("rsa", Some(b)) if b < 3072 => KeyBadge::Warning,
        ("ed25519", _) | ("rsa", _) => KeyBadge::Recommended,
        _ => KeyBadge::Warning,
    };
    Ok(PublicKeyInfo {
        algorithm,
        bits,
        fingerprint,
        comment,
        badge,
    })
}

/// Fingerprint (`SHA256:...`) of an OpenSSH public key line, for verifying
/// the stored fingerprint still matches the key file.
pub fn public_key_fingerprint(open_ssh_line: &str) -> Result<String, SshError> {
    let line = open_ssh_line.trim();
    let line = line
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    let public = ssh_key::PublicKey::from_openssh(&line).map_err(|error| SshError::KeyDecode {
        path: std::path::PathBuf::from("<public key>"),
        message: error.to_string(),
    })?;
    Ok(public.fingerprint(HashAlg::Sha256).to_string())
}

fn loaded_from_private(key: ssh_key::PrivateKey) -> LoadedKey {
    let public = key.public_key().clone();
    let fingerprint = public.fingerprint(HashAlg::Sha256).to_string();
    LoadedKey {
        private: Arc::new(key),
        public,
        fingerprint,
    }
}

/// Map russh key errors to actionable messages (PRD: passphrase problems
/// must suggest the agent or `PVEKUBE_SSH_PASSPHRASE`).
fn key_error_message(error: &russh::keys::Error) -> String {
    match error {
        russh::keys::Error::KeyIsEncrypted => {
            "the private key is passphrase-protected; load it into ssh-agent \
             or set PVEKUBE_SSH_PASSPHRASE"
                .to_owned()
        }
        russh::keys::Error::KeyIsCorrupt => "the private key file is corrupt".to_owned(),
        russh::keys::Error::UnsupportedKeyType {
            key_type_string, ..
        } => {
            format!("the private key type is unsupported: {key_type_string}")
        }
        other => other.to_string(),
    }
}

/// Compare a stored fingerprint (from `cluster.yaml`) with the fingerprint
/// of a loaded key, tolerating prefix/case differences.
pub fn fingerprints_match(stored: &str, loaded: &str) -> bool {
    let normalize = |value: &str| {
        value
            .trim()
            .trim_start_matches("SHA256:")
            .trim_start_matches("sha256:")
            .to_ascii_lowercase()
    };
    !stored.is_empty() && normalize(stored) == normalize(loaded)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Throwaway ed25519 test key generated for the test suite only; never
    // used anywhere else and its private half is public knowledge.
    const TEST_ED25519: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\n\
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n\
QyNTUxOQAAACAHDfMAM79urpOsbEVstM6PAJSGYGKLIqyRn9eX2Lhv3wAAAJhKHvjWSh74\n\
1gAAAAtzc2gtZWQyNTUxOQAAACAHDfMAM79urpOsbEVstM6PAJSGYGKLIqyRn9eX2Lhv3w\n\
AAAEBa3KKn9wUXPqcrXCra/+qYx4BDfxt7jgosVwayd0woIwcN8wAzv26uk6xsRWy0zo8A\n\
lIZgYosirJGf15fYuG/fAAAAEHB2ZWt1YmUtdGVzdC1rZXkBAgMEBQ==\n\
-----END OPENSSH PRIVATE KEY-----\n";

    #[test]
    fn loads_key_and_derives_fingerprint() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("id_ed25519");
        std::fs::write(&path, TEST_ED25519).expect("write key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }

        let loaded = load_private_key(&path, None).expect("load");
        assert!(loaded.fingerprint.starts_with("SHA256:"));
        assert_eq!(
            loaded
                .private
                .public_key()
                .fingerprint(HashAlg::Sha256)
                .to_string(),
            loaded.fingerprint
        );
    }

    #[test]
    fn passphrase_on_unencrypted_key_is_ignored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("key");
        std::fs::write(&path, TEST_ED25519).expect("write");
        let bogus = SecretString::from("wrong-passphrase");
        // The test key is unencrypted, so a supplied passphrase is ignored.
        assert!(load_private_key(&path, Some(&bogus)).is_ok());
    }

    #[test]
    fn missing_key_file_maps_to_key_read_error() {
        let error =
            load_private_key(Path::new("/nonexistent/key"), None).expect_err("missing file");
        assert!(matches!(error, SshError::KeyDecode { .. }));
    }

    #[test]
    fn fingerprint_comparison_ignores_prefix_and_case() {
        assert!(fingerprints_match("SHA256:AbCdEf", "sha256:abcdef"));
        assert!(fingerprints_match("abcdef", "SHA256:ABCDEF"));
        assert!(!fingerprints_match("SHA256:abc", "SHA256:xyz"));
        assert!(!fingerprints_match("", "SHA256:abc"));
    }
}
