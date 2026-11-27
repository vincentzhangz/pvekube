//! TOFU host-key store: `~/.pvekube/known_hosts`.
//!
//! One line per pinned host: `<host>:<port> <fingerprint>` where the
//! fingerprint is the OpenSSH-style `SHA256:<base64>` of the host key.
//! First contact pins; a changed key is refused (PRD section 7.8).

use std::fs;
use std::path::{Path, PathBuf};

use crate::SshError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyDecision {
    /// Pinned key matches.
    Trusted,
    /// No pin exists yet; the presented key was pinned.
    NewlyPinned,
}

#[derive(Debug, Clone)]
pub struct KnownHosts {
    path: PathBuf,
}

impl KnownHosts {
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Decide whether the presented fingerprint matches the pin for
    /// `host:port`. `None` means no pin exists (TOFU first contact).
    pub fn lookup(&self, host: &str, port: u16) -> Result<Option<String>, SshError> {
        let content = match fs::read_to_string(&self.path) {
            Ok(content) => content,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(SshError::KnownHostsRead {
                    path: self.path.clone(),
                    source,
                });
            }
        };
        let key = format!("{host}:{port}");
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((pinned_key, pinned_fp)) = line.split_once(' ') else {
                continue;
            };
            if pinned_key.trim() == key {
                return Ok(Some(pinned_fp.trim().to_owned()));
            }
        }
        Ok(None)
    }

    /// Record (or overwrite) the pin for `host:port`. Existing pins for the
    /// same host are replaced, keeping the file one-pin-per-host.
    pub fn pin(&self, host: &str, port: u16, fingerprint: &str) -> Result<(), SshError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|source| SshError::KnownHostsWrite {
                path: self.path.clone(),
                source,
            })?;
        }
        let mut lines: Vec<String> = Vec::new();
        match fs::read_to_string(&self.path) {
            Ok(content) => {
                let key = format!("{host}:{port}");
                for line in content.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    // Replace any existing pin for this host.
                    if trimmed
                        .split_once(' ')
                        .is_some_and(|(k, _)| k.trim() == key)
                    {
                        continue;
                    }
                    lines.push(trimmed.to_owned());
                }
            }
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(SshError::KnownHostsRead {
                    path: self.path.clone(),
                    source,
                });
            }
        }
        lines.push(format!("{host}:{port} {fingerprint}"));
        let mut content = lines.join("\n");
        content.push('\n');
        write_private(&self.path, content.as_bytes()).map_err(|source| SshError::KnownHostsWrite {
            path: self.path.clone(),
            source,
        })
    }

    /// Remove the pin for `host:port` (used by explicit trust-reset flows).
    pub fn unpin(&self, host: &str, port: u16) -> Result<bool, SshError> {
        let content = match fs::read_to_string(&self.path) {
            Ok(content) => content,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(source) => {
                return Err(SshError::KnownHostsRead {
                    path: self.path.clone(),
                    source,
                });
            }
        };
        let key = format!("{host}:{port}");
        let mut removed = false;
        let mut lines = Vec::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed
                .split_once(' ')
                .is_some_and(|(k, _)| k.trim() == key)
            {
                removed = true;
                continue;
            }
            lines.push(trimmed.to_owned());
        }
        if !removed {
            return Ok(false);
        }
        let mut out = lines.join("\n");
        if !out.is_empty() {
            out.push('\n');
        }
        write_private(&self.path, out.as_bytes()).map_err(|source| SshError::KnownHostsWrite {
            path: self.path.clone(),
            source,
        })?;
        Ok(true)
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_contact_pins_then_trusts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hosts = KnownHosts::at(dir.path().join("known_hosts"));
        assert_eq!(hosts.lookup("n1", 22).expect("lookup"), None);
        hosts.pin("n1", 22, "SHA256:abc").expect("pin");
        assert_eq!(
            hosts.lookup("n1", 22).expect("lookup"),
            Some("SHA256:abc".to_owned())
        );
        // Repinning replaces rather than duplicates.
        hosts.pin("n1", 22, "SHA256:xyz").expect("pin");
        let content = std::fs::read_to_string(dir.path().join("known_hosts")).expect("read");
        assert_eq!(content.matches("n1:22").count(), 1);
        assert_eq!(
            hosts.lookup("n1", 22).expect("lookup"),
            Some("SHA256:xyz".to_owned())
        );
    }

    #[test]
    fn unpin_removes_only_matching_host() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hosts = KnownHosts::at(dir.path().join("known_hosts"));
        hosts.pin("a", 22, "SHA256:a").expect("pin a");
        hosts.pin("b", 22, "SHA256:b").expect("pin b");
        assert!(hosts.unpin("a", 22).expect("unpin"));
        assert!(!hosts.unpin("a", 22).expect("unpin again"));
        assert_eq!(
            hosts.lookup("b", 22).expect("lookup"),
            Some("SHA256:b".to_owned())
        );
        assert_eq!(hosts.lookup("a", 22).expect("lookup"), None);
    }
}
