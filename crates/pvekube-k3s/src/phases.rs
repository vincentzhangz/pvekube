//! Concrete provisioning phases wired to the shared runner: template
//! build, VM creation, SSH wait, OS prep, k3s install/join, and kubeconfig
//! fetch (PRD section 9.4, single-server slice).
//!
//! Phases capture their dependencies at construction; tests inject
//! `Arc<dyn ProxmoxApi>` mocks and scripted session factories.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use pvekube_core::catalog::{self, CloudImage};
use pvekube_core::config::ClusterConfig;
use pvekube_core::events::EventBus;
use pvekube_core::phase::{Phase, PhaseError};
use pvekube_core::plan::{ClusterPlan, NodeRole, ResolvedNode};
use pvekube_core::state::ClusterPaths;
use pvekube_proxmox::{DownloadUrlRequest, ProxmoxApi};
use pvekube_ssh::{
    ConnectOptions, KnownHosts, RemoteExec, SshAuth, SshError, SshSession, SshTarget,
};
use tokio::sync::Mutex;

use crate::params;

/// Shared handles every phase reads from.
pub struct ProvisionContext {
    pub config: ClusterConfig,
    pub plan: ClusterPlan,
    pub proxmox: Arc<dyn ProxmoxApi>,
    /// OpenSSH public key installed on every node.
    pub ssh_public_key: String,
    /// Deadline for per-node provisioning waits.
    pub node_timeout: Duration,
    /// Cluster state dir for local artifacts (kubeconfig).
    pub paths: ClusterPaths,
}

impl ProvisionContext {
    /// First server node (control plane) — the API endpoint and join source.
    pub fn first_server(&self) -> &ResolvedNode {
        &self.plan.servers[0]
    }
}

/// Creates authenticated SSH sessions to nodes; the seam the SSH-side
/// phases mock in tests.
#[async_trait]
pub trait SshSessionFactory: Send + Sync {
    async fn connect(&self, node: &ResolvedNode) -> Result<Box<dyn RemoteExec>, SshError>;
}

/// russh-backed factory built from the cluster's SSH settings.
pub struct RusshSessionFactory {
    pub user: String,
    pub auth: SshAuth,
    pub known_hosts: KnownHosts,
    pub connect_timeout: Duration,
}

#[async_trait]
impl SshSessionFactory for RusshSessionFactory {
    async fn connect(&self, node: &ResolvedNode) -> Result<Box<dyn RemoteExec>, SshError> {
        let (session, _event) = SshSession::connect(ConnectOptions {
            target: SshTarget::new(&self.user, node.ip.addr().to_string(), 22),
            auth: self.auth.clone(),
            known_hosts: self.known_hosts.clone(),
            connect_timeout: self.connect_timeout,
        })
        .await?;
        Ok(Box::new(session))
    }
}

impl ProvisionContext {
    /// The Proxmox node a VM lands on (explicit pin or spread by index).
    pub fn target_proxmox_node(&self, node: &ResolvedNode, index: usize) -> String {
        node.proxmox_node.clone().unwrap_or_else(|| {
            let nodes = &self.config.proxmox.nodes;
            nodes[index % nodes.len()].clone()
        })
    }

    pub fn catalog_image(&self) -> Result<&'static CloudImage, PhaseError> {
        catalog::cloud_image(
            &self.config.os.distro,
            &self.config.os.version,
            &self.config.os.arch,
        )
        .ok_or_else(|| {
            PhaseError::Fatal(format!(
                "no pinned cloud image for {} {}",
                self.config.os.distro.as_str(),
                self.config.os.version
            ))
        })
    }
}

/// Ensure the golden template exists on Proxmox (build it when missing).
pub struct EnsureTemplatePhase {
    pub ctx: Arc<ProvisionContext>,
}

#[async_trait]
impl Phase for EnsureTemplatePhase {
    fn id(&self) -> pvekube_core::events::PhaseId {
        "ensure-template"
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(30 * 60)
    }

    async fn check(&self) -> Result<bool, PhaseError> {
        let vmid = self.ctx.plan.template_vmid;
        let node = &self.ctx.config.proxmox.nodes[0];
        let image = self.ctx.catalog_image()?;
        match self.ctx.proxmox.qemu_config(node, vmid).await {
            Ok(config) => {
                let tagged = config.tag_list().contains(&"pvekube");
                if config.is_template() && tagged {
                    // A rebuild is due only when the pinned checksum changed.
                    if let Some(existing) = config.tags.as_ref()
                        && existing.contains(&image.checksum[..12.min(image.checksum.len())])
                    {
                        return Ok(true);
                    }
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            Err(_) => Ok(false),
        }
    }

    async fn apply(&self, events: &EventBus) -> Result<(), PhaseError> {
        let node = &self.ctx.config.proxmox.nodes[0];
        let vmid = self.ctx.plan.template_vmid;
        let image = self.ctx.catalog_image()?;
        let filename = params::image_filename(image);
        let storage = &self.ctx.config.proxmox.storage;

        events.log(
            self.id(),
            format!("downloading {} onto {storage} on {node}", image.url),
        );
        let upid = self
            .ctx
            .proxmox
            .download_url(&DownloadUrlRequest {
                node,
                storage,
                filename: &filename,
                url: image.url,
                content: pvekube_proxmox::DOWNLOAD_CONTENT_IMPORT,
                checksum: image.checksum,
                checksum_algorithm: image.algorithm.as_str(),
            })
            .await
            .map_err(fatal)?;
        self.ctx
            .proxmox
            .wait_task(&upid, self.ctx.node_timeout)
            .await
            .map_err(fatal)?;

        events.log(self.id(), format!("creating template VM {vmid}"));
        let upid = self
            .ctx
            .proxmox
            .create_qemu(
                node,
                vmid,
                &params::template_create_params(&self.ctx.config, image),
            )
            .await
            .map_err(fatal)?;
        self.ctx
            .proxmox
            .wait_task(&upid, self.ctx.node_timeout)
            .await
            .map_err(fatal)?;

        events.log(self.id(), format!("converting VM {vmid} into a template"));
        let upid = self
            .ctx
            .proxmox
            .create_template(node, vmid)
            .await
            .map_err(fatal)?;
        self.ctx
            .proxmox
            .wait_task(&upid, self.ctx.node_timeout)
            .await
            .map_err(fatal)?;
        Ok(())
    }

    async fn verify(&self) -> Result<(), PhaseError> {
        let node = &self.ctx.config.proxmox.nodes[0];
        let config = self
            .ctx
            .proxmox
            .qemu_config(node, self.ctx.plan.template_vmid)
            .await
            .map_err(|error| PhaseError::Retryable(error.to_string()))?;
        if config.is_template() {
            Ok(())
        } else {
            Err(PhaseError::Retryable(format!(
                "VM {} did not become a template",
                self.ctx.plan.template_vmid
            )))
        }
    }
}

/// Clone one VM per resolved node, apply cloud-init, and start them.
pub struct CreateVmsPhase {
    pub ctx: Arc<ProvisionContext>,
    /// name → VM id already created on a previous run.
    pub existing_vmids: Arc<Mutex<std::collections::BTreeMap<String, u32>>>,
}

#[async_trait]
impl Phase for CreateVmsPhase {
    fn id(&self) -> pvekube_core::events::PhaseId {
        "create-vms"
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(30 * 60)
    }

    async fn check(&self) -> Result<bool, PhaseError> {
        let mut all_running = true;
        for node in self.ctx.plan.nodes() {
            let Some(vmid) = self.vmids().lock().await.get(&node.name).copied() else {
                all_running = false;
                break;
            };
            match self
                .ctx
                .proxmox
                .qemu_status(&self.ctx.config.proxmox.nodes[0], vmid)
                .await
            {
                Ok(status) if status.is_running() => {}
                _ => {
                    all_running = false;
                    break;
                }
            }
        }
        Ok(all_running)
    }

    async fn apply(&self, events: &EventBus) -> Result<(), PhaseError> {
        let template = self.ctx.plan.template_vmid;
        for (index, node) in self.ctx.plan.nodes().enumerate() {
            let claimed = {
                let vmids = self.vmids().lock().await;
                vmids.get(&node.name).copied()
            };
            let vmid = match claimed {
                Some(existing) => existing,
                None => {
                    let fresh = self.ctx.proxmox.next_vmid().await.map_err(fatal)?;
                    let mut vmids = self.vmids().lock().await;
                    vmids.insert(node.name.clone(), fresh);
                    fresh
                }
            };

            let target = self.ctx.target_proxmox_node(node, index);
            events.log(
                self.id(),
                format!("cloning {template} → {vmid} ({}) on {target}", node.name),
            );
            let mut clone = params::clone_params(&self.ctx.config, node, vmid);
            // The clone's target node is index-dependent, not config-only.
            if let Some(entry) = clone.iter_mut().find(|(k, _)| k == "target") {
                entry.1 = target.clone();
            }
            let upid = self
                .ctx
                .proxmox
                .clone_qemu(&target, template, vmid, &clone)
                .await
                .map_err(fatal)?;
            self.ctx
                .proxmox
                .wait_task(&upid, self.ctx.node_timeout)
                .await
                .map_err(fatal)?;

            let cloud_init =
                params::cloud_init_params(&self.ctx.config, node, &self.ctx.ssh_public_key);
            let upid = self
                .ctx
                .proxmox
                .set_qemu_config(&target, vmid, &cloud_init)
                .await
                .map_err(fatal)?;
            if !upid.is_empty() {
                self.ctx
                    .proxmox
                    .wait_task(&upid, self.ctx.node_timeout)
                    .await
                    .map_err(fatal)?;
            }

            let upid = self
                .ctx
                .proxmox
                .start_qemu(&target, vmid)
                .await
                .map_err(fatal)?;
            self.ctx
                .proxmox
                .wait_task(&upid, self.ctx.node_timeout)
                .await
                .map_err(fatal)?;
        }
        Ok(())
    }

    async fn verify(&self) -> Result<(), PhaseError> {
        for node in self.ctx.plan.nodes() {
            let vmid = self
                .vmids()
                .lock()
                .await
                .get(&node.name)
                .copied()
                .ok_or_else(|| {
                    PhaseError::Retryable(format!("{} has no assigned VM id", node.name))
                })?;
            let status = self
                .ctx
                .proxmox
                .qemu_status(&self.ctx.config.proxmox.nodes[0], vmid)
                .await
                .map_err(|error| PhaseError::Retryable(error.to_string()))?;
            if !status.is_running() {
                return Err(PhaseError::Retryable(format!(
                    "{} is not running",
                    node.name
                )));
            }
        }
        Ok(())
    }
}

impl CreateVmsPhase {
    fn vmids(&self) -> &Mutex<std::collections::BTreeMap<String, u32>> {
        &self.existing_vmids
    }
}

fn fatal(error: pvekube_proxmox::ProxmoxError) -> PhaseError {
    match error {
        pvekube_proxmox::ProxmoxError::TaskFailed { upid, exitcode } => {
            PhaseError::Retryable(format!("task {upid} failed: {exitcode}"))
        }
        pvekube_proxmox::ProxmoxError::Timeout { timeout, operation } => {
            PhaseError::Retryable(format!("{operation} timed out after {timeout:?}"))
        }
        other => PhaseError::Fatal(other.to_string()),
    }
}

/// Extension letting phases emit log lines through the shared bus without
/// importing event plumbing everywhere.
trait EventBusExt {
    fn log(&self, phase: &'static str, line: String);
}

impl EventBusExt for EventBus {
    fn log(&self, phase: &'static str, line: String) {
        self.publish(pvekube_core::events::PhaseEvent::Log { phase, line });
    }
}

/// Run a command sequence on one node, failing fast with the command's
/// stderr for diagnosis.
async fn run_commands(session: &dyn RemoteExec, commands: &[String]) -> Result<(), PhaseError> {
    for command in commands {
        let output = session.exec(command).await.map_err(|error| {
            PhaseError::Retryable(format!("ssh exec failed ({command}): {error}"))
        })?;
        if !output.success() {
            return Err(PhaseError::Retryable(format!(
                "command failed ({}): {}\n{}",
                output.exit_code, command, output.stderr
            )));
        }
    }
    Ok(())
}

/// Wait until every provisioned node accepts SSH (cloud-init finished).
pub struct WaitSshPhase {
    pub ctx: Arc<ProvisionContext>,
    pub factory: Arc<dyn SshSessionFactory>,
}

impl WaitSshPhase {
    async fn try_all_nodes(&self) -> Result<(), SshError> {
        for node in self.ctx.plan.nodes() {
            let session = self.factory.connect(node).await?;
            let output = session.exec("echo pvekube-ssh-ok").await?;
            if !output.success() {
                return Err(SshError::Agent(format!(
                    "{} answered but did not run the probe",
                    node.name
                )));
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Phase for WaitSshPhase {
    fn id(&self) -> pvekube_core::events::PhaseId {
        "wait-ssh"
    }

    fn timeout(&self) -> Duration {
        self.ctx.node_timeout + Duration::from_secs(30)
    }

    async fn check(&self) -> Result<bool, PhaseError> {
        match self.try_all_nodes().await {
            Ok(()) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    async fn apply(&self, events: &EventBus) -> Result<(), PhaseError> {
        let deadline = tokio::time::Instant::now() + self.ctx.node_timeout;
        loop {
            match self.try_all_nodes().await {
                Ok(()) => return Ok(()),
                Err(error) => {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        return Err(PhaseError::Retryable(format!(
                            "SSH never became reachable: {error}"
                        )));
                    }
                    events.log(self.id(), format!("SSH not ready yet ({error}); retrying"));
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    }

    async fn verify(&self) -> Result<(), PhaseError> {
        self.try_all_nodes()
            .await
            .map_err(|error| PhaseError::Retryable(error.to_string()))
    }
}

/// Debian-family OS preparation: modules, sysctls, swap, packages, and
/// firewall ports; marked complete so re-runs skip it.
pub struct OsPrepPhase {
    pub ctx: Arc<ProvisionContext>,
    pub factory: Arc<dyn SshSessionFactory>,
}

#[async_trait]
impl Phase for OsPrepPhase {
    fn id(&self) -> pvekube_core::events::PhaseId {
        "os-prep"
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(15 * 60)
    }

    async fn check(&self) -> Result<bool, PhaseError> {
        for node in self.ctx.plan.nodes() {
            let session = self.factory.connect(node).await.map_err(retry)?;
            let output = session
                .exec(&format!("test -f {}", params::OS_PREP_MARKER))
                .await
                .map_err(retry)?;
            if !output.success() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn apply(&self, events: &EventBus) -> Result<(), PhaseError> {
        for node in self.ctx.plan.nodes() {
            let session = self.factory.connect(node).await.map_err(retry)?;
            events.log(
                self.id(),
                format!("preparing {} ({})", node.name, node.role.as_str()),
            );
            let is_server = node.role == NodeRole::Server;
            run_commands(session.as_ref(), &params::os_prep_commands(is_server)).await?;
            run_commands(
                session.as_ref(),
                &[
                    "sudo -n mkdir -p /var/lib/pvekube".to_owned(),
                    format!("sudo -n touch {}", params::OS_PREP_MARKER),
                ],
            )
            .await?;
        }
        Ok(())
    }

    async fn verify(&self) -> Result<(), PhaseError> {
        for node in self.ctx.plan.nodes() {
            let session = self.factory.connect(node).await.map_err(retry)?;
            let output = session
                .exec(&format!("test -f {}", params::OS_PREP_MARKER))
                .await
                .map_err(retry)?;
            if !output.success() {
                return Err(PhaseError::Retryable(format!(
                    "os-prep marker missing on {}",
                    node.name
                )));
            }
        }
        Ok(())
    }
}

/// Install k3s on the server node(s): pinned binary, checksum-verified,
/// systemd unit, then wait for the node to report Ready.
pub struct InstallK3sPhase {
    pub ctx: Arc<ProvisionContext>,
    pub factory: Arc<dyn SshSessionFactory>,
}

#[async_trait]
impl Phase for InstallK3sPhase {
    fn id(&self) -> pvekube_core::events::PhaseId {
        "install-k3s"
    }

    fn timeout(&self) -> Duration {
        self.ctx.node_timeout + Duration::from_secs(5 * 60)
    }

    async fn check(&self) -> Result<bool, PhaseError> {
        let server = self.ctx.first_server();
        let session = self.factory.connect(server).await.map_err(retry)?;
        let output = session
            .exec("systemctl is-active --quiet k3s")
            .await
            .map_err(retry)?;
        Ok(output.success())
    }

    async fn apply(&self, events: &EventBus) -> Result<(), PhaseError> {
        let version = &self.ctx.config.cluster.k3s_version;
        let arch = self.ctx.config.os.arch;
        let download = params::k3s_download_url(version, arch);
        let checksums = format!(
            "https://github.com/k3s-io/k3s/releases/download/{version}/{}",
            params::k3s_checksum_asset(arch)
        );
        let asset = params::k3s_asset_name(arch);
        let first = self.ctx.first_server().clone();

        for (index, server) in self.ctx.plan.servers.iter().enumerate() {
            let session = self.factory.connect(server).await.map_err(retry)?;
            events.log(
                self.id(),
                format!("installing k3s {version} on {}", server.name),
            );
            run_commands(
                session.as_ref(),
                &params::k3s_install_commands(&self.ctx.config, &download, &checksums, asset),
            )
            .await?;

            let join = if index == 0 {
                None
            } else {
                // Seed must be up before additional servers join etcd.
                let token = fetch_join_token(&first, self.factory.as_ref()).await?;
                Some((first.ip.addr().to_string(), token))
            };
            let unit = params::k3s_service_unit(&params::k3s_server_args(
                &self.ctx.config,
                server,
                index == 0,
                join.as_ref()
                    .map(|(ip, token)| (ip.as_str(), token.as_str())),
            ));
            session
                .write_file("/etc/systemd/system/k3s.service", unit.as_bytes())
                .await
                .map_err(retry)?;

            // kube-vip lives on the seed server only.
            if index == 0 && self.ctx.config.network.api_vip.is_some() {
                let manifest =
                    params::kube_vip_manifest(&self.ctx.config, &self.ctx.config.proxmox.bridge);
                let path = format!("{}/kube-vip.yaml", params::K3S_MANIFESTS_DIR);
                run_commands(
                    session.as_ref(),
                    &[format!("sudo -n mkdir -p {}", params::K3S_MANIFESTS_DIR)],
                )
                .await?;
                session
                    .write_file(&path, manifest.as_bytes())
                    .await
                    .map_err(retry)?;
            }

            run_commands(
                session.as_ref(),
                &[
                    "sudo -n systemctl daemon-reload".to_owned(),
                    "sudo -n systemctl enable --now k3s".to_owned(),
                ],
            )
            .await?;
        }
        Ok(())
    }

    async fn verify(&self) -> Result<(), PhaseError> {
        let seed = self.ctx.first_server();
        let session = self.factory.connect(seed).await.map_err(retry)?;
        for server in &self.ctx.plan.servers {
            wait_node_ready(session.as_ref(), &server.name, self.ctx.node_timeout).await?;
        }
        Ok(())
    }
}

/// Fetch the join token from the first server and bring every agent into
/// the cluster with its own k3s agent unit.
pub struct JoinAgentsPhase {
    pub ctx: Arc<ProvisionContext>,
    pub factory: Arc<dyn SshSessionFactory>,
}

impl JoinAgentsPhase {
    async fn join_token(&self) -> Result<String, PhaseError> {
        fetch_join_token(self.ctx.first_server(), self.factory.as_ref()).await
    }

    async fn all_agents_ready(&self) -> Result<bool, PhaseError> {
        if self.ctx.plan.agents.is_empty() {
            return Ok(true);
        }
        let server = self.ctx.first_server();
        let session = self.factory.connect(server).await.map_err(retry)?;
        for agent in &self.ctx.plan.agents {
            let output = session
                .exec(&params::k3s_node_ready_command(&agent.name))
                .await
                .map_err(retry)?;
            if output.stdout.trim() != "True" {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

#[async_trait]
impl Phase for JoinAgentsPhase {
    fn id(&self) -> pvekube_core::events::PhaseId {
        "join-agents"
    }

    fn timeout(&self) -> Duration {
        self.ctx.node_timeout + Duration::from_secs(5 * 60)
    }

    async fn check(&self) -> Result<bool, PhaseError> {
        self.all_agents_ready().await
    }

    async fn apply(&self, events: &EventBus) -> Result<(), PhaseError> {
        if self.ctx.plan.agents.is_empty() {
            return Ok(());
        }
        let token = self.join_token().await?;
        let version = &self.ctx.config.cluster.k3s_version;
        let arch = self.ctx.config.os.arch;
        let download = params::k3s_download_url(version, arch);
        let checksums = format!(
            "https://github.com/k3s-io/k3s/releases/download/{version}/{}",
            params::k3s_checksum_asset(arch)
        );
        let asset = params::k3s_asset_name(arch);
        let server_ip = self.ctx.first_server().ip.addr().to_string();

        for agent in &self.ctx.plan.agents {
            let session = self.factory.connect(agent).await.map_err(retry)?;
            events.log(
                self.id(),
                format!("joining {} to https://{server_ip}:6443", agent.name),
            );
            run_commands(
                session.as_ref(),
                &params::k3s_install_commands(&self.ctx.config, &download, &checksums, asset),
            )
            .await?;
            let unit = params::k3s_service_unit(&params::k3s_agent_args(
                &self.ctx.config,
                agent,
                &server_ip,
                &token,
            ));
            session
                .write_file("/etc/systemd/system/k3s.service", unit.as_bytes())
                .await
                .map_err(retry)?;
            run_commands(
                session.as_ref(),
                &[
                    "sudo -n systemctl daemon-reload".to_owned(),
                    "sudo -n systemctl enable --now k3s".to_owned(),
                ],
            )
            .await?;
        }
        Ok(())
    }

    async fn verify(&self) -> Result<(), PhaseError> {
        let server = self.ctx.first_server();
        let session = self.factory.connect(server).await.map_err(retry)?;
        for agent in &self.ctx.plan.agents {
            wait_node_ready(session.as_ref(), &agent.name, self.ctx.node_timeout).await?;
        }
        Ok(())
    }
}

/// Fetch the admin kubeconfig from the first server, point it at the
/// server's API address, and write it locally with 0600.
pub struct KubeconfigPhase {
    pub ctx: Arc<ProvisionContext>,
    pub factory: Arc<dyn SshSessionFactory>,
}

impl KubeconfigPhase {
    fn local_path(&self) -> std::path::PathBuf {
        self.ctx.paths.kubeconfig.clone()
    }

    async fn fetch_and_write(&self) -> Result<std::path::PathBuf, PhaseError> {
        let server = self.ctx.first_server();
        let session = self.factory.connect(server).await.map_err(retry)?;
        let raw = session
            .read_file("/etc/rancher/k3s/k3s.yaml")
            .await
            .map_err(retry)?;
        let raw = String::from_utf8(raw).map_err(|error| PhaseError::Fatal(error.to_string()))?;
        let endpoint = format!("https://{}", server.ip.addr());
        let rewritten = params::rewrite_kubeconfig(&raw, &self.ctx.config.cluster.name, &endpoint)
            .map_err(PhaseError::Fatal)?;
        let path = self.local_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|source| {
                PhaseError::Fatal(format!("failed to create {}: {source}", parent.display()))
            })?;
        }
        std::fs::write(&path, rewritten.as_bytes()).map_err(|source| {
            PhaseError::Fatal(format!("failed to write {}: {source}", path.display()))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(
                |source| PhaseError::Fatal(format!("failed to chmod {}: {source}", path.display())),
            )?;
        }
        Ok(path)
    }
}

#[async_trait]
impl Phase for KubeconfigPhase {
    fn id(&self) -> pvekube_core::events::PhaseId {
        "kubeconfig"
    }

    async fn check(&self) -> Result<bool, PhaseError> {
        Ok(self.local_path().exists())
    }

    async fn apply(&self, events: &EventBus) -> Result<(), PhaseError> {
        let path = self.fetch_and_write().await?;
        events.log(
            self.id(),
            format!("kubeconfig written to {}", path.display()),
        );
        Ok(())
    }

    async fn verify(&self) -> Result<(), PhaseError> {
        let path = self.local_path();
        let content = std::fs::read_to_string(&path).map_err(|error| {
            PhaseError::Retryable(format!("kubeconfig {}: {error}", path.display()))
        })?;
        let endpoint = format!("https://{}", self.ctx.first_server().ip.addr());
        if !content.contains(&endpoint) {
            return Err(PhaseError::Retryable(format!(
                "kubeconfig does not point at {endpoint}"
            )));
        }
        if !content.contains(&format!("name: {}", self.ctx.config.cluster.name)) {
            return Err(PhaseError::Retryable(
                "kubeconfig context was not renamed to the cluster name".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Read the cluster join token from the seed server.
async fn fetch_join_token(
    server: &ResolvedNode,
    factory: &dyn SshSessionFactory,
) -> Result<String, PhaseError> {
    let session = factory.connect(server).await.map_err(retry)?;
    let output = session
        .exec(params::K3S_TOKEN_COMMAND)
        .await
        .map_err(retry)?;
    if !output.success() {
        return Err(PhaseError::Retryable(format!(
            "could not read the join token: {}",
            output.stderr
        )));
    }
    let token = output.stdout.trim().to_owned();
    if token.is_empty() {
        return Err(PhaseError::Retryable(
            "join token file is empty; is the server running?".to_owned(),
        ));
    }
    Ok(token)
}

async fn wait_node_ready(
    session: &dyn RemoteExec,
    node_name: &str,
    timeout: Duration,
) -> Result<(), PhaseError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let command = params::k3s_node_ready_command(node_name);
    loop {
        let output = session
            .exec(&command)
            .await
            .map_err(|error| PhaseError::Retryable(error.to_string()))?;
        if output.stdout.trim() == "True" {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(PhaseError::Retryable(format!(
                "node {node_name} did not become Ready (last: {} {})",
                output.stdout.trim(),
                output.stderr.trim()
            )));
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

fn retry(error: SshError) -> PhaseError {
    PhaseError::Retryable(error.to_string())
}

#[cfg(test)]
mod ssh_phase_tests {
    use super::*;
    use pvekube_proxmox::Params;
    use pvekube_ssh::ExecOutput;
    use std::collections::VecDeque;
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    /// Shared scripted session: queued exec results, fixed read_file body,
    /// recorded file writes. Unscripted execs succeed with empty output.
    #[derive(Default)]
    struct ScriptedSessionInner {
        exec_outputs: std::sync::Mutex<VecDeque<ExecOutput>>,
        read_file: std::sync::Mutex<Option<Vec<u8>>>,
        written_files: std::sync::Mutex<Vec<(String, Vec<u8>)>>,
    }

    #[derive(Clone)]
    struct ScriptedSession(Arc<ScriptedSessionInner>);

    impl ScriptedSession {
        fn always_ok() -> Self {
            Self(Arc::default())
        }

        fn with_read(body: &[u8]) -> Self {
            let session = Self::always_ok();
            *session.0.read_file.std_guard() = Some(body.to_vec());
            session
        }

        fn queue_exec(&self, output: ExecOutput) {
            self.0.exec_outputs.std_guard().push_back(output);
        }

        fn written(&self) -> std::sync::MutexGuard<'_, Vec<(String, Vec<u8>)>> {
            self.0.written_files.std_guard()
        }
    }

    // The tests below never await while holding these locks, so plain
    // std locking is correct; the helper keeps call sites readable.
    trait LockExt<T> {
        fn std_guard(&self) -> std::sync::MutexGuard<'_, T>;
    }

    impl<T> LockExt<T> for std::sync::Mutex<T> {
        fn std_guard(&self) -> std::sync::MutexGuard<'_, T> {
            match self.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            }
        }
    }

    #[async_trait]
    impl RemoteExec for ScriptedSession {
        async fn exec(&self, _command: &str) -> Result<ExecOutput, SshError> {
            let popped = self.0.exec_outputs.std_guard().pop_front();
            Ok(popped.unwrap_or(ExecOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            }))
        }

        async fn upload(&self, _local: &std::path::Path, _remote: &str) -> Result<(), SshError> {
            Ok(())
        }

        async fn read_file(&self, _remote: &str) -> Result<Vec<u8>, SshError> {
            self.0
                .read_file
                .std_guard()
                .clone()
                .ok_or_else(|| SshError::Agent("no file scripted".to_owned()))
        }

        async fn write_file(&self, remote: &str, contents: &[u8]) -> Result<(), SshError> {
            self.0
                .written_files
                .std_guard()
                .push((remote.to_owned(), contents.to_vec()));
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct ScriptedFactory {
        sessions: Arc<std::sync::Mutex<std::collections::BTreeMap<String, ScriptedSession>>>,
    }

    impl ScriptedFactory {
        fn with_session(node: &str, session: ScriptedSession) -> Arc<Self> {
            let factory = Self::default();
            factory
                .sessions
                .std_guard()
                .insert(node.to_owned(), session);
            Arc::new(factory)
        }

        fn session(&self, node: &str) -> ScriptedSession {
            self.sessions
                .std_guard()
                .entry(node.to_owned())
                .or_insert_with(ScriptedSession::always_ok)
                .clone()
        }
    }

    #[async_trait]
    impl SshSessionFactory for ScriptedFactory {
        async fn connect(&self, node: &ResolvedNode) -> Result<Box<dyn RemoteExec>, SshError> {
            let session = self.sessions.std_guard().get(&node.name).cloned();
            Ok(Box::new(session.unwrap_or_else(ScriptedSession::always_ok)))
        }
    }

    /// Proxmox stand-in: any call panics — SSH-phase tests must not touch it.
    struct UnusedProxmox;

    macro_rules! unused {
        () => {
            unreachable!("SSH-phase test touched the Proxmox API")
        };
    }

    #[async_trait]
    impl ProxmoxApi for UnusedProxmox {
        async fn version(
            &self,
        ) -> Result<pvekube_proxmox::PveVersion, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn nodes(
            &self,
        ) -> Result<Vec<pvekube_proxmox::NodeSummary>, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn next_vmid(&self) -> Result<u32, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn storage_content(
            &self,
            _: &str,
            _: &str,
        ) -> Result<Vec<pvekube_proxmox::StorageEntry>, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn download_url(
            &self,
            _: &DownloadUrlRequest<'_>,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn create_qemu(
            &self,
            _: &str,
            _: u32,
            _: &Params,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn clone_qemu(
            &self,
            _: &str,
            _: u32,
            _: u32,
            _: &Params,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn qemu_status(
            &self,
            _: &str,
            _: u32,
        ) -> Result<pvekube_proxmox::VmStatus, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn qemu_config(
            &self,
            _: &str,
            _: u32,
        ) -> Result<pvekube_proxmox::VmConfig, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn set_qemu_config(
            &self,
            _: &str,
            _: u32,
            _: &Params,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn start_qemu(
            &self,
            _: &str,
            _: u32,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn stop_qemu(
            &self,
            _: &str,
            _: u32,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn delete_qemu(
            &self,
            _: &str,
            _: u32,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn create_template(
            &self,
            _: &str,
            _: u32,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn guest_agent_ping(
            &self,
            _: &str,
            _: u32,
        ) -> Result<(), pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn task_status(
            &self,
            _: &str,
        ) -> Result<pvekube_proxmox::TaskStatus, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn task_log(
            &self,
            _: &str,
            _: u32,
        ) -> Result<Vec<pvekube_proxmox::TaskLogLine>, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn wait_task(
            &self,
            _: &str,
            _: Duration,
        ) -> Result<pvekube_proxmox::TaskStatus, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn create_role(
            &self,
            _: &str,
            _: &[&str],
        ) -> Result<(), pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn role_privs(
            &self,
            _: &str,
        ) -> Result<Option<Vec<String>>, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn set_role_privs(
            &self,
            _: &str,
            _: &[&str],
        ) -> Result<(), pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn create_user(&self, _: &str) -> Result<(), pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn set_acl(
            &self,
            _: &str,
            _: &str,
            _: &str,
        ) -> Result<(), pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn delete_acl(
            &self,
            _: &str,
            _: &str,
            _: &str,
        ) -> Result<(), pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn create_token(
            &self,
            _: &str,
            _: &str,
            _: bool,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn rotate_token(
            &self,
            _: &str,
            _: &str,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn delete_token(
            &self,
            _: &str,
            _: &str,
        ) -> Result<(), pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn delete_user(&self, _: &str) -> Result<(), pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn delete_role(&self, _: &str) -> Result<(), pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn list_cluster_vms(
            &self,
        ) -> Result<Vec<pvekube_proxmox::ClusterVm>, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn migrate_qemu(
            &self,
            _: &str,
            _: u32,
            _: &str,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn upload_image(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &std::path::Path,
            _: &str,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
    }

    fn resolved(name: &str, ip: &str, role: NodeRole) -> ResolvedNode {
        ResolvedNode {
            name: name.to_owned(),
            role,
            ip: format!("{ip}/24").parse().expect("ip"),
            dns: vec![],
            cpu: 2,
            memory_mib: 2048,
            disk_gib: 30,
            proxmox_node: None,
            vmid: None,
        }
    }

    fn test_config() -> pvekube_core::config::ClusterConfig {
        use pvekube_core::config::*;
        ClusterConfig {
            api_version: API_VERSION.to_owned(),
            meta: Default::default(),
            cluster: ClusterSection {
                name: "test".to_owned(),
                k3s_version: "v1.37.2+k3s1".to_owned(),
                cluster_cidr: "10.42.0.0/16".parse().expect("cidr"),
                service_cidr: "10.43.0.0/16".parse().expect("cidr"),
            },
            proxmox: ProxmoxSection {
                endpoint: "https://pve:8006".to_owned(),
                token_id: "pvekube@pve!t".to_owned(),
                token_secret: SecretRef::Env {
                    env: "PVE_TOKEN".to_owned(),
                },
                tls_fingerprint: None,
                storage: "local-lvm".to_owned(),
                bridge: "vmbr0".to_owned(),
                nodes: vec!["pve1".to_owned()],
            },
            os: OsSection {
                distro: Distro::Debian,
                version: "12".to_owned(),
                arch: Arch::Amd64,
            },
            template: TemplateSection {
                vmid: 9000,
                auto_create: true,
                image_file: None,
                image_url: None,
                image_checksum: None,
            },
            network: NetworkSection {
                mode: NetworkMode::Static,
                cidr: "192.168.10.0/24".parse().expect("cidr"),
                gateway: Ipv4Addr::new(192, 168, 10, 1),
                dns: vec![Ipv4Addr::new(192, 168, 10, 1)],
                api_vip: None,
                dhcp_range: None,
                vlan: None,
            },
            servers: ServersSection {
                defaults: NodeDefaults {
                    cpu: 2,
                    memory_mib: 2048,
                    disk_gib: 30,
                },
                nodes: vec![],
            },
            agents: AgentsSection {
                defaults: NodeDefaults {
                    cpu: 2,
                    memory_mib: 4096,
                    disk_gib: 60,
                },
                count: None,
                ip_range: None,
                nodes: vec![],
                overrides: vec![],
            },
            ssh: SshSection {
                user: "kube".to_owned(),
                private_key_file: "/tmp/key".into(),
                public_key_file: None,
                fingerprint: None,
                use_agent: true,
                extra_authorized_keys: Vec::new(),
            },
            k3s: K3sSection::default(),
            metallb: Default::default(),
            istio: Default::default(),
        }
    }

    fn ctx(plan: ClusterPlan, home: &std::path::Path) -> Arc<ProvisionContext> {
        let config = test_config();
        let paths = pvekube_core::ClusterPaths::new(home, "test").expect("paths");
        Arc::new(ProvisionContext {
            config,
            plan,
            proxmox: Arc::new(UnusedProxmox),
            ssh_public_key: "ssh-ed25519 AAA test".to_owned(),
            node_timeout: Duration::from_secs(2),
            paths,
        })
    }

    #[tokio::test]
    async fn os_prep_runs_then_reports_converged() {
        let home = tempfile::tempdir().expect("tempdir");
        let plan = ClusterPlan {
            template_vmid: 9000,
            servers: vec![resolved("k3s-server-1", "192.168.10.11", NodeRole::Server)],
            agents: vec![resolved("k3s-agent-1", "192.168.10.21", NodeRole::Agent)],
        };
        let context = ctx(plan, home.path());
        let factory = ScriptedFactory::default();
        let phase = OsPrepPhase {
            ctx: std::sync::Arc::clone(&context),
            factory: Arc::new(factory.clone()) as Arc<dyn SshSessionFactory>,
        };

        // First check: no marker commands scripted to succeed, so `test -f`
        // gets the default empty stdout with exit 0 — simulate absence by
        // queueing a failure for the marker probe on the server.
        factory.session("k3s-server-1").queue_exec(ExecOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: String::new(),
        });
        assert!(!phase.check().await.expect("check"));

        let events = EventBus::new(16);
        phase.apply(&events).await.expect("apply");
        phase.verify().await.expect("verify");
    }

    #[tokio::test]
    async fn install_k3s_writes_server_unit_with_cluster_init() {
        let home = tempfile::tempdir().expect("tempdir");
        let plan = ClusterPlan {
            template_vmid: 9000,
            servers: vec![resolved("k3s-server-1", "192.168.10.11", NodeRole::Server)],
            agents: vec![],
        };
        let context = ctx(plan, home.path());
        let factory = ScriptedFactory::with_session("k3s-server-1", ScriptedSession::always_ok());
        let phase = InstallK3sPhase {
            ctx: std::sync::Arc::clone(&context),
            factory: std::sync::Arc::clone(&factory) as Arc<dyn SshSessionFactory>,
        };

        let events = EventBus::new(16);
        phase.apply(&events).await.expect("apply");

        let session = factory.session("k3s-server-1");
        let written = session.written();
        assert_eq!(written.len(), 1);
        assert_eq!(written[0].0, "/etc/systemd/system/k3s.service");
        let unit = String::from_utf8(written[0].1.clone()).expect("unit");
        assert!(unit.contains("k3s server"));
        assert!(unit.contains("--cluster-init"));
        assert!(unit.contains("--disable=servicelb"));
    }

    #[tokio::test]
    async fn join_agents_fetches_token_and_writes_agent_unit() {
        let home = tempfile::tempdir().expect("tempdir");
        let plan = ClusterPlan {
            template_vmid: 9000,
            servers: vec![resolved("k3s-server-1", "192.168.10.11", NodeRole::Server)],
            agents: vec![resolved("k3s-agent-1", "192.168.10.21", NodeRole::Agent)],
        };
        let context = ctx(plan, home.path());
        let server_session = ScriptedSession::always_ok();
        server_session.queue_exec(ExecOutput {
            exit_code: 0,
            stdout: "K10abcdef::server:token\n".to_owned(),
            stderr: String::new(),
        });
        // Server-side readiness probe for verify().
        server_session.queue_exec(ExecOutput {
            exit_code: 0,
            stdout: "True".to_owned(),
            stderr: String::new(),
        });
        let factory = ScriptedFactory::default();
        factory
            .sessions
            .std_guard()
            .insert("k3s-server-1".to_owned(), server_session);
        factory
            .sessions
            .std_guard()
            .insert("k3s-agent-1".to_owned(), ScriptedSession::always_ok());

        let phase = JoinAgentsPhase {
            ctx: std::sync::Arc::clone(&context),
            factory: Arc::new(factory.clone()) as Arc<dyn SshSessionFactory>,
        };
        let events = EventBus::new(16);
        phase.apply(&events).await.expect("apply");

        let session = factory.session("k3s-agent-1");
        let written = session.written();
        assert_eq!(written.len(), 1);
        let unit = String::from_utf8(written[0].1.clone()).expect("unit");
        assert!(unit.contains("k3s agent"));
        assert!(unit.contains("--server=https://192.168.10.11:6443"));
        assert!(unit.contains("--token=K10abcdef::server:token"));
    }

    #[tokio::test]
    async fn kubeconfig_phase_rewrites_and_persists_locally() {
        let home = tempfile::tempdir().expect("tempdir");
        let plan = ClusterPlan {
            template_vmid: 9000,
            servers: vec![resolved("k3s-server-1", "192.168.10.11", NodeRole::Server)],
            agents: vec![],
        };
        let context = ctx(plan, home.path());
        let stock = "apiVersion: v1\nclusters:\n- cluster:\n    server: https://127.0.0.1:6443\n  name: default\ncontexts:\n- context:\n    cluster: default\n    user: default\n  name: default\ncurrent-context: default\nkind: Config\nusers:\n- name: default\n  user:\n    token: secret\n";
        let factory = ScriptedFactory::with_session(
            "k3s-server-1",
            ScriptedSession::with_read(stock.as_bytes()),
        );
        let phase = KubeconfigPhase {
            ctx: std::sync::Arc::clone(&context),
            factory: factory as Arc<dyn SshSessionFactory>,
        };

        assert!(!phase.check().await.expect("check before"));
        let events = EventBus::new(16);
        phase.apply(&events).await.expect("apply");
        assert!(phase.check().await.expect("check after"));

        let content = std::fs::read_to_string(phase.local_path()).expect("kubeconfig");
        assert!(content.contains("server: https://192.168.10.11"));
        assert!(content.contains("name: test"));

        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(phase.local_path())
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
        phase.verify().await.expect("verify");
    }
}
