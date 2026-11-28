//! SSH transport for pvekube: authenticated sessions to cluster nodes with
//! TOFU host-key pinning, command execution, and small-file transfer.
//!
//! The [`RemoteExec`] trait is the seam the phase runner mocks in tests;
//! [`SshSession`] is the russh-backed implementation.

pub mod error;
pub mod keys;
pub mod known_hosts;
pub mod session;

use std::path::Path;

use async_trait::async_trait;

pub use error::SshError;
pub use keys::{
    KeyBadge, LoadedKey, PublicKeyInfo, fingerprints_match, inspect_public_key, load_private_key,
    public_key_fingerprint,
};
pub use known_hosts::{HostKeyDecision, KnownHosts};
pub use session::{ConnectOptions, ExecOutput, HostKeyEvent, SshAuth, SshSession, SshTarget};

/// Everything provisioning needs from a remote node.
#[async_trait]
pub trait RemoteExec: Send + Sync {
    /// Run a command, returning exit code and captured stdout/stderr.
    async fn exec(&self, command: &str) -> Result<ExecOutput, SshError>;

    /// Copy a local file to the node.
    async fn upload(&self, local_path: &Path, remote_path: &str) -> Result<(), SshError>;

    /// Stream a potentially large local file to the node over SFTP (the exec-channel path buffers the whole file in memory).
    async fn upload_file(&self, local: &std::path::Path, remote: &str) -> Result<(), SshError>;

    /// Read a remote file's bytes.
    async fn read_file(&self, remote_path: &str) -> Result<Vec<u8>, SshError>;

    /// Write bytes to a remote file through the exec channel.
    async fn write_file(&self, remote_path: &str, contents: &[u8]) -> Result<(), SshError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_types_are_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SshSession>();
        assert_send_sync::<SshTarget>();
        assert_send_sync::<KnownHosts>();
    }
}
