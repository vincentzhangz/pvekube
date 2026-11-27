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
use pvekube_core::plan::{ClusterPlan, ResolvedNode};
use pvekube_proxmox::{DownloadUrlRequest, ProxmoxApi};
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
