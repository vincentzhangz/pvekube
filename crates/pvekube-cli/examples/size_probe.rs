//! Size probe: links the real Proxmox (reqwest) and Kubernetes (kube) stacks so
//! the musl CI job measures the shipping dependency graph, not a toy binary.
//!
//! This is not run in CI; it is built and its size is checked.

use pvekube_proxmox::ProxmoxClient;
use secrecy::SecretString;

fn main() -> anyhow::Result<()> {
    let proxmox = ProxmoxClient::with_token(
        "https://127.0.0.1:8006",
        "probe@pve!probe",
        SecretString::from("not-a-real-secret"),
    )?;
    println!("proxmox endpoint: {}", proxmox.endpoint());

    let _client = pvekube_k3s::K3sClient::incluster()?;
    println!("kubernetes client constructed");
    Ok(())
}
