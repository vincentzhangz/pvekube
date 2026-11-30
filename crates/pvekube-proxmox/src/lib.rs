//! Proxmox VE API client: token/ticket auth, TLS fingerprint pinning,
//! task handling, and the VM/storage lifecycle operations exposed through
//! the mockable [`ProxmoxApi`] trait.

pub mod api;
pub mod client;
pub mod tls;
pub mod types;

pub use api::{DOWNLOAD_CONTENT_IMPORT, DownloadUrlRequest, Params, ProxmoxApi};
pub use client::{Auth, ProxmoxClient, ProxmoxError};
pub use tls::{
    CaptureVerifier, FingerprintSlot, capture_client_config, normalize_fingerprint, sha256_hex,
};
pub use types::{
    ClusterVm, NodeStorage, NodeSummary, PveVersion, StorageEntry, TaskLogLine, TaskStatus,
    TicketResponse,
    VmConfig, VmStatus, upid_node,
};

/// Install the process-wide rustls crypto provider.
///
/// `reqwest` is built with `rustls-no-provider` and `kube` with `ring`, so both
/// TLS stacks share one provider instead of pulling in two crypto backends.
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
