//! `pvekube kubeconfig`: re-fetch, merge, or print the admin kubeconfig.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};

use pvekube_core::config::ClusterConfig;
use pvekube_core::state::ClusterPaths;
use pvekube_k3s::phases::{ProvisionContext, RusshSessionFactory, SshSessionFactory};

/// Print the stored kubeconfig to stdout.
pub fn print_kubeconfig(paths: &ClusterPaths) -> Result<()> {
    let content = std::fs::read_to_string(&paths.kubeconfig).with_context(|| {
        format!(
            "no stored kubeconfig at {}; run `pvekube up` first",
            paths.kubeconfig.display()
        )
    })?;
    print!("{content}");
    Ok(())
}

/// Re-fetch the kubeconfig from the first server over SSH and rewrite it.
pub async fn refetch(
    config: &ClusterConfig,
    paths: &ClusterPaths,
    known_hosts: &Path,
    auth: pvekube_ssh::SshAuth,
) -> Result<PathBuf> {
    let existing_agents = pvekube_core::load_cluster_state(&paths.state)
        .map(|state| state.agent_assignments())
        .unwrap_or_default();
    let plan = pvekube_core::build_plan(config, &existing_agents)
        .map_err(|error| anyhow::anyhow!("{error}"))?;

    let context = Arc::new(ProvisionContext {
        config: config.clone(),
        plan,
        proxmox: Arc::new(unused_proxmox()),
        pve_ssh: Arc::new(RusshSessionFactory {
            user: config
                .proxmox
                .ssh_user
                .clone()
                .unwrap_or_else(|| "root".to_owned()),
            auth: auth.clone(),
            known_hosts: pvekube_ssh::KnownHosts::at(known_hosts),
            connect_timeout: std::time::Duration::from_secs(15),
        }),
        ssh_public_key: String::new(),
        node_timeout: std::time::Duration::from_secs(15 * 60),
        paths: paths.clone(),
        image_file_override: None,
    });
    let factory: Arc<dyn SshSessionFactory> = Arc::new(RusshSessionFactory {
        user: config.ssh.user.clone(),
        auth,
        known_hosts: pvekube_ssh::KnownHosts::at(known_hosts),
        connect_timeout: std::time::Duration::from_secs(15),
    });

    let phase = pvekube_k3s::phases::KubeconfigPhase {
        ctx: context,
        factory,
    };
    let events = pvekube_core::EventBus::new(16);
    pvekube_core::Phase::apply(&phase, &events)
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    Ok(paths.kubeconfig.clone())
}

/// Merge into `~/.kube/config` (or $KUBECONFIG), backing up the original
/// and switching context when requested.
pub fn merge(
    cluster_name: &str,
    source: &Path,
    target: Option<&Path>,
    set_context: bool,
) -> Result<PathBuf> {
    let target = target.map(|path| path.to_owned()).unwrap_or_else(|| {
        std::env::var_os("KUBECONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let home = std::env::home_dir().expect("home directory");
                home.join(".kube").join("config")
            })
    });
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if target.exists() {
        let backup = target.with_extension("bak-pvekube");
        std::fs::copy(&target, &backup)
            .with_context(|| format!("failed to back up {}", target.display()))?;
        println!("backed up {} → {}", target.display(), backup.display());
    }

    // Merge via `kubectl` when present (config-surgery otherwise risks
    // losing base64 secrets); fall back to a plain copy with a warning.
    let kubectl = which_kubectl();
    if let Some(kubectl) = kubectl {
        let status = std::process::Command::new(kubectl)
            .args(["config", "view", "--flatten"])
            .env(
                "KUBECONFIG",
                format!("{}:{}", target.display(), source.display()),
            )
            .output()
            .context("failed to run kubectl")?;
        if !status.status.success() {
            bail!(
                "kubectl merge failed: {}",
                String::from_utf8_lossy(&status.stderr)
            );
        }
        std::fs::write(&target, &status.stdout)?;
    } else {
        anyhow::bail!(
            "kubectl is required for --merge (pvekube never rewrites your kubeconfig blind); \
             set KUBECONFIG={} instead",
            source.display()
        );
    }

    if set_context {
        let status =
            std::process::Command::new(which_kubectl().context("kubectl disappeared mid-run")?)
                .args(["config", "use-context", cluster_name])
                .env("KUBECONFIG", target.as_os_str())
                .output()
                .context("failed to run kubectl use-context")?;
        if !status.status.success() {
            bail!(
                "failed to switch context: {}",
                String::from_utf8_lossy(&status.stderr)
            );
        }
    }
    println!("merged {} → {}", source.display(), target.display());
    println!("context: {cluster_name}");
    Ok(target)
}

fn which_kubectl() -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join("kubectl"))
            .find(|candidate| candidate.is_file())
    })
}

/// Placeholder client — kubeconfig refetch never talks to Proxmox, but the
/// context struct requires a handle.
fn unused_proxmox() -> pvekube_proxmox::ProxmoxClient {
    pvekube_proxmox::ProxmoxClient::with_token(
        "https://127.0.0.1:8006",
        "unused@pve!unused",
        secrecy::SecretString::from("unused"),
    )
    .expect("placeholder client")
}
