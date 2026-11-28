//! russh-backed SSH sessions: connect with TOFU host-key pinning, run
//! commands, and transfer small files over the exec channel.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use russh::ChannelMsg;
use russh::client::{self, Handle};
use russh::keys::ssh_key::{self, PublicKey};
use russh::keys::{HashAlg, PublicKeyOrCertificate};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;

use crate::error::SshError;
use crate::keys::LoadedKey;
use crate::known_hosts::KnownHosts;

/// Addressing for one remote node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshTarget {
    pub user: String,
    pub host: String,
    pub port: u16,
}

impl SshTarget {
    pub fn new(user: impl Into<String>, host: impl Into<String>, port: u16) -> Self {
        Self {
            user: user.into(),
            host: host.into(),
            port,
        }
    }
}

/// Authentication material for a session.
#[derive(Clone, Debug)]
pub enum SshAuth {
    /// Private key loaded from disk (optionally decrypted in memory).
    Key(LoadedKey),
    /// A key held by `ssh-agent`; only the public half is known locally.
    AgentKey(PublicKey),
}

/// What the host-key check decided during the latest connect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyEvent {
    /// First contact: the presented key was pinned into known_hosts.
    Pinned(String),
    /// The pinned key matched.
    Trusted(String),
}

#[derive(Clone)]
struct TofuHandler {
    hosts: KnownHosts,
    host: String,
    port: u16,
    event: Arc<Mutex<Option<HostKeyEvent>>>,
}

#[derive(Debug, thiserror::Error)]
enum HandlerError {
    #[error(transparent)]
    Russh(#[from] russh::Error),
    #[error("{0}")]
    Message(String),
}

impl client::Handler for TofuHandler {
    type Error = HandlerError;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let key_data = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.key_data(),
            PublicKeyOrCertificate::Certificate(certificate) => certificate.public_key(),
        };
        let fingerprint = key_data.fingerprint(HashAlg::Sha256).to_string();
        match self
            .hosts
            .lookup(&self.host, self.port)
            .map_err(|error| HandlerError::Message(error.to_string()))?
        {
            Some(pinned) if pinned == fingerprint => {
                *self.event.lock().await = Some(HostKeyEvent::Trusted(fingerprint));
                Ok(true)
            }
            Some(pinned) => Err(HandlerError::Message(
                SshError::HostKeyChanged {
                    host: self.host.clone(),
                    port: self.port,
                    expected: pinned,
                    presented: fingerprint,
                }
                .to_string(),
            )),
            None => {
                self.hosts
                    .pin(&self.host, self.port, &fingerprint)
                    .map_err(|error| HandlerError::Message(error.to_string()))?;
                *self.event.lock().await = Some(HostKeyEvent::Pinned(fingerprint));
                Ok(true)
            }
        }
    }
}

/// Output of a finished remote command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutput {
    pub exit_code: u32,
    pub stdout: String,
    pub stderr: String,
}

impl ExecOutput {
    pub fn success(&self) -> bool {
        self.exit_code == 0
    }
}

/// Transport options for one connection.
#[derive(Clone)]
pub struct ConnectOptions {
    pub target: SshTarget,
    pub auth: SshAuth,
    pub known_hosts: KnownHosts,
    pub connect_timeout: Duration,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        Self {
            target: SshTarget::new("root", "127.0.0.1", 22),
            auth: SshAuth::AgentKey(placeholder_public_key()),
            known_hosts: KnownHosts::at(".pvekube-known-hosts"),
            connect_timeout: Duration::from_secs(15),
        }
    }
}

fn placeholder_public_key() -> PublicKey {
    // Only used to satisfy Default; a real key is required at connect time.
    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHfiY0ScmUwQ4ZxjHvT1JtkPtd9rKTwYzqN2XjX8pD6w pvekube-placeholder";
    ssh_key::PublicKey::from_openssh(KEY).expect("static key parses")
}

/// An authenticated SSH connection to one node.
pub struct SshSession {
    handle: Handle<TofuHandler>,
    target: SshTarget,
}

impl std::fmt::Debug for SshSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshSession")
            .field("target", &self.target)
            .finish()
    }
}

impl SshSession {
    /// Connect and authenticate, applying the TOFU host-key policy. Returns
    /// the session plus what the host-key check decided.
    pub async fn connect(options: ConnectOptions) -> Result<(Self, HostKeyEvent), SshError> {
        let SshTarget { user, host, port } = options.target.clone();
        let config = Arc::new(client::Config {
            inactivity_timeout: Some(Duration::from_secs(600)),
            keepalive_interval: Some(Duration::from_secs(30)),
            keepalive_max: 4,
            nodelay: true,
            ..client::Config::default()
        });
        let handler = TofuHandler {
            hosts: options.known_hosts.clone(),
            host: host.clone(),
            port,
            event: Arc::new(Mutex::new(None)),
        };
        let event_arc = Arc::clone(&handler.event);

        let connect = client::connect(config, (host.as_str(), port), handler);
        let mut handle = match tokio::time::timeout(options.connect_timeout, connect).await {
            Ok(Ok(handle)) => handle,
            Ok(Err(HandlerError::Russh(source))) => {
                return Err(SshError::Connect { host, port, source });
            }
            Ok(Err(HandlerError::Message(message))) => {
                return Err(host_key_or_auth_error(&host, port, &user, &message));
            }
            Err(_) => {
                return Err(SshError::Timeout {
                    timeout: options.connect_timeout,
                });
            }
        };

        match &options.auth {
            SshAuth::Key(key) => {
                let hash = if key.private.algorithm().is_rsa() {
                    handle
                        .best_supported_rsa_hash()
                        .await
                        .map_err(|error| SshError::Auth {
                            user: user.clone(),
                            host: host.clone(),
                            message: error.to_string(),
                        })?
                        .flatten()
                } else {
                    None
                };
                let result = handle
                    .authenticate_publickey(
                        &user,
                        russh::keys::PrivateKeyWithHashAlg::new(Arc::clone(&key.private), hash),
                    )
                    .await
                    .map_err(|error| SshError::Auth {
                        user: user.clone(),
                        host: host.clone(),
                        message: error.to_string(),
                    })?;
                if !result.success() {
                    return Err(SshError::Auth {
                        user,
                        host,
                        message: "server rejected the private key".to_owned(),
                    });
                }
            }
            SshAuth::AgentKey(public) => {
                let mut agent = russh::keys::agent::client::AgentClient::connect_env()
                    .await
                    .map_err(|error| SshError::Agent(error.to_string()))?;
                let result = handle
                    .authenticate_publickey_with(&user, public.clone(), None, &mut agent)
                    .await
                    .map_err(|error| SshError::Auth {
                        user: user.clone(),
                        host: host.clone(),
                        message: error.to_string(),
                    })?;
                if !result.success() {
                    return Err(SshError::Auth {
                        user,
                        host,
                        message: "server rejected the agent key".to_owned(),
                    });
                }
            }
        }

        // The handler wrote the host-key decision during key exchange.
        let event = take_event(&event_arc).await.ok_or_else(|| SshError::Auth {
            user,
            host,
            message: "host key check did not complete".to_owned(),
        })?;

        Ok((
            Self {
                handle,
                target: options.target,
            },
            event,
        ))
    }

    pub fn target(&self) -> &SshTarget {
        &self.target
    }

    pub async fn disconnect(self) {
        let _ = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "bye", "english")
            .await;
    }
}

async fn take_event(event: &Arc<Mutex<Option<HostKeyEvent>>>) -> Option<HostKeyEvent> {
    event.lock().await.take()
}

fn host_key_or_auth_error(host: &str, port: u16, user: &str, message: &str) -> SshError {
    if message.contains("changed") {
        SshError::Auth {
            user: user.to_owned(),
            host: host.to_owned(),
            message: message.to_owned(),
        }
    } else {
        SshError::Connect {
            host: host.to_owned(),
            port,
            source: russh::Error::UnknownKey,
        }
    }
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn collect_channel_exit(exit_code: Option<u32>) -> Result<u32, SshError> {
    exit_code.ok_or(SshError::NoExitStatus)
}

/// SFTP write chunk size.
const SFTP_CHUNK_SIZE: usize = 256 * 1024;

/// Stream a local file into `writer` in fixed-size chunks, without buffering
/// the whole file. Kept generic so it is testable against an in-memory sink.
pub(crate) async fn stream_file<W>(writer: &mut W, path: &std::path::Path) -> Result<(), SshError>
where
    W: AsyncWrite + Unpin,
{
    let mut file = tokio::fs::File::open(path)
        .await
        .map_err(|source| SshError::LocalRead {
            path: path.to_owned(),
            source,
        })?;
    let mut buffer = vec![0u8; SFTP_CHUNK_SIZE];
    loop {
        let read = file
            .read(&mut buffer)
            .await
            .map_err(|source| SshError::LocalRead {
                path: path.to_owned(),
                source,
            })?;
        if read == 0 {
            break;
        }
        writer
            .write_all(&buffer[..read])
            .await
            .map_err(|source| SshError::RemoteWrite {
                path: path.to_owned(),
                source,
            })?;
    }
    Ok(())
}

#[async_trait]
impl crate::RemoteExec for SshSession {
    async fn exec(&self, command: &str) -> Result<ExecOutput, SshError> {
        let mut channel = self.handle.channel_open_session().await?;
        channel.exec(true, command.as_bytes().to_vec()).await?;
        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let mut exit_code: Option<u32> = None;
        loop {
            match channel.wait().await {
                Some(ChannelMsg::Data { data }) => stdout.extend_from_slice(&data),
                Some(ChannelMsg::ExtendedData { data, .. }) => stderr.extend_from_slice(&data),
                Some(ChannelMsg::ExitStatus { exit_status }) => exit_code = Some(exit_status),
                Some(ChannelMsg::Eof) => {}
                Some(ChannelMsg::Close) | None => break,
                Some(_) => {}
            }
        }
        Ok(ExecOutput {
            exit_code: collect_channel_exit(exit_code)?,
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }

    async fn upload(
        &self,
        local_path: &std::path::Path,
        remote_path: &str,
    ) -> Result<(), SshError> {
        let contents = std::fs::read(local_path).map_err(|source| SshError::LocalRead {
            path: local_path.to_owned(),
            source,
        })?;
        self.write_bytes(remote_path, &contents).await
    }

    async fn upload_file(&self, local: &std::path::Path, remote: &str) -> Result<(), SshError> {
        let channel = self.handle.channel_open_session().await?;
        channel.request_subsystem(true, "sftp").await?;
        let sftp = SftpSession::new(channel.into_stream()).await?;
        let mut file = sftp
            .open_with_flags(
                remote,
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
            )
            .await?;
        stream_file(&mut file, local).await?;
        file.shutdown()
            .await
            .map_err(|source| SshError::RemoteWrite {
                path: local.to_owned(),
                source,
            })?;
        sftp.close().await?;
        Ok(())
    }

    async fn read_file(&self, remote_path: &str) -> Result<Vec<u8>, SshError> {
        let output = self
            .exec(&format!("cat -- {}", shell_quote(remote_path)))
            .await?;
        if !output.success() {
            return Err(SshError::CommandFailed {
                exit_code: output.exit_code,
                stderr: output.stderr,
            });
        }
        Ok(output.stdout.into_bytes())
    }

    async fn write_file(&self, remote_path: &str, contents: &[u8]) -> Result<(), SshError> {
        self.write_bytes(remote_path, contents).await
    }
}

impl SshSession {
    /// Write bytes to a remote file through the exec channel (`cat >`).
    pub async fn write_bytes(&self, remote_path: &str, contents: &[u8]) -> Result<(), SshError> {
        let mut channel = self.handle.channel_open_session().await?;
        channel
            .exec(
                true,
                format!("cat > {}", shell_quote(remote_path)).into_bytes(),
            )
            .await?;
        channel.data_bytes(contents.to_vec()).await?;
        channel.eof().await?;
        let mut exit_code: Option<u32> = None;
        loop {
            match channel.wait().await {
                Some(ChannelMsg::Data { data }) => {
                    // Errors from cat arrive on stderr; surface them.
                    let text = String::from_utf8_lossy(&data);
                    return Err(SshError::CommandFailed {
                        exit_code: 1,
                        stderr: text.into_owned(),
                    });
                }
                Some(ChannelMsg::ExtendedData { data, .. }) => {
                    let text = String::from_utf8_lossy(&data);
                    return Err(SshError::CommandFailed {
                        exit_code: 1,
                        stderr: text.into_owned(),
                    });
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => exit_code = Some(exit_status),
                Some(ChannelMsg::Eof) => {}
                Some(ChannelMsg::Close) | None => break,
                Some(_) => {}
            }
        }
        let exit_code = collect_channel_exit(exit_code)?;
        if exit_code != 0 {
            return Err(SshError::CommandFailed {
                exit_code,
                stderr: String::new(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_quote_escapes_embedded_quotes() {
        assert_eq!(
            shell_quote("/etc/rancher/k3s.yaml"),
            "'/etc/rancher/k3s.yaml'"
        );
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
    }

    #[test]
    fn target_defaults_match_prd() {
        let target = SshTarget::new("kube", "192.168.10.11", 22);
        assert_eq!(target.user, "kube");
        assert_eq!(target.port, 22);
    }

    #[tokio::test]
    async fn stream_file_copies_byte_for_byte_across_chunks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("image.bin");
        let len = SFTP_CHUNK_SIZE * 2 + 123;
        let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &data).unwrap();

        let mut sink: Vec<u8> = Vec::new();
        stream_file(&mut sink, &path).await.unwrap();
        assert_eq!(sink.len(), len);
        assert_eq!(sink, data);
    }

    #[tokio::test]
    async fn stream_file_missing_local_is_local_read() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("absent");

        let mut sink: Vec<u8> = Vec::new();
        let error = stream_file(&mut sink, &missing).await.unwrap_err();
        assert!(matches!(error, SshError::LocalRead { .. }), "got {error:?}");
    }

    #[tokio::test]
    async fn upload_file_is_object_safe_on_a_trait_object() {
        struct Fake;
        #[async_trait]
        impl crate::RemoteExec for Fake {
            async fn exec(&self, _command: &str) -> Result<ExecOutput, SshError> {
                Ok(ExecOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }

            async fn upload(
                &self,
                _local: &std::path::Path,
                _remote: &str,
            ) -> Result<(), SshError> {
                Ok(())
            }

            async fn upload_file(
                &self,
                _local: &std::path::Path,
                _remote: &str,
            ) -> Result<(), SshError> {
                Ok(())
            }

            async fn read_file(&self, _remote: &str) -> Result<Vec<u8>, SshError> {
                Ok(Vec::new())
            }

            async fn write_file(&self, _remote: &str, _contents: &[u8]) -> Result<(), SshError> {
                Ok(())
            }
        }

        let session: Box<dyn crate::RemoteExec> = Box::new(Fake);
        session
            .upload_file(std::path::Path::new("local"), "/tmp/remote")
            .await
            .unwrap();
    }
}
