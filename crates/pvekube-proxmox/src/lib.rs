//! Proxmox VE API client. The first slice covers token auth and the
//! `/version` endpoint; VM lifecycle calls land with the M0 walking skeleton.

pub mod client;

pub use client::{ProxmoxClient, ProxmoxError};

/// Install the process-wide rustls crypto provider.
///
/// `reqwest` is built with `rustls-no-provider` and `kube` with `ring`, so both
/// TLS stacks share one provider instead of pulling in two crypto backends.
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
