//! Error type shared by the SSH transport.

use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum SshError {
    #[error("failed to connect to {host}:{port}: {source}")]
    Connect {
        host: String,
        port: u16,
        source: russh::Error,
    },
    #[error("SSH authentication failed for {user}@{host}: {message}")]
    Auth {
        user: String,
        host: String,
        message: String,
    },
    #[error(
        "SSH host key for {host}:{port} changed: expected {expected}, presented {presented} (remove the pin in known_hosts only after verifying the host)"
    )]
    HostKeyChanged {
        host: String,
        port: u16,
        expected: String,
        presented: String,
    },
    #[error("SSH exec failed: {0}")]
    Exec(#[from] russh::Error),
    #[error("remote command exited with {exit_code}: {stderr}")]
    CommandFailed { exit_code: u32, stderr: String },
    #[error("remote command closed without an exit status")]
    NoExitStatus,
    #[error("SSH operation timed out after {timeout:?}")]
    Timeout { timeout: std::time::Duration },
    #[error("failed to read local file {path}: {source}")]
    LocalRead {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to stream {path} to the remote node: {source}")]
    RemoteWrite {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("SFTP transfer failed: {source}")]
    Sftp {
        #[from]
        source: russh_sftp::client::error::Error,
    },
    #[error("failed to read key {path}: {source}")]
    KeyRead {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to decode private key {path}: {message}")]
    KeyDecode { path: PathBuf, message: String },
    #[error("ssh-agent: {0}")]
    Agent(String),
    #[error("failed to read known_hosts {path}: {source}")]
    KnownHostsRead {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to write known_hosts {path}: {source}")]
    KnownHostsWrite {
        path: PathBuf,
        source: std::io::Error,
    },
}

impl SshError {
    /// The key file is encrypted and no usable passphrase was supplied; the
    /// message comes from [`crate::keys::load_private_key`].
    pub fn is_passphrase_protected(&self) -> bool {
        matches!(
            self,
            Self::KeyDecode { message, .. } if message.contains("passphrase-protected")
        )
    }
}
