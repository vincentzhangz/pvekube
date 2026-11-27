//! Kubernetes access for pvekube. k3s installation steps land with M0; the
//! client wrapper already fixes the `k8s-openapi` version and crypto provider.

pub mod client;
pub mod params;
pub mod phases;

pub use client::{K3sClient, K3sError};

/// Install the process-wide rustls crypto provider. `kube` uses `ring`; calling
/// this keeps it aligned with the `reqwest` client in `pvekube-proxmox`.
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
