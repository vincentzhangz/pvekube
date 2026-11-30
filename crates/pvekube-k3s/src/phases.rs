//! Concrete provisioning phases wired to the shared runner: template
//! build, VM creation, SSH wait, OS prep, k3s install/join, and kubeconfig
//! fetch (PRD section 9.4, single-server slice).
//!
//! Phases capture their dependencies at construction; tests inject
//! `Arc<dyn ProxmoxApi>` mocks and scripted session factories.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use pvekube_core::catalog::{self, ChecksumAlgorithm, CloudImage};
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

/// Where the golden template's disk image comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageSource {
    /// Pinned catalog entry (the default).
    Catalog(&'static CloudImage),
    /// A vendor URL pinned by a digest (`template.imageUrl`).
    Url {
        url: String,
        checksum: String,
        algorithm: ChecksumAlgorithm,
    },
    /// A local disk image (`template.imageFile` or `up --image-file`).
    File {
        path: PathBuf,
        checksum: String,
        algorithm: ChecksumAlgorithm,
    },
}

impl ImageSource {
    /// File name the image is known by on the Proxmox side.
    pub fn filename(&self) -> String {
        match self {
            Self::Catalog(image) => params::image_filename(image),
            Self::Url { url, .. } => url
                .rsplit('/')
                .next()
                .filter(|name| !name.is_empty())
                .unwrap_or("cloud-image.qcow2")
                .to_owned(),
            Self::File { path, .. } => path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("cloud-image.qcow2")
                .to_owned(),
        }
    }

    pub fn checksum(&self) -> &str {
        match self {
            Self::Catalog(image) => image.checksum,
            Self::Url { checksum, .. } | Self::File { checksum, .. } => checksum,
        }
    }

    pub fn checksum12(&self) -> &str {
        params::checksum12(self.checksum())
    }

    pub fn algorithm(&self) -> ChecksumAlgorithm {
        match self {
            Self::Catalog(image) => image.algorithm,
            Self::Url { algorithm, .. } | Self::File { algorithm, .. } => *algorithm,
        }
    }

    /// Vendor URL, when Proxmox can fetch the image itself.
    pub fn url(&self) -> Option<&str> {
        match self {
            Self::Catalog(image) => Some(image.url),
            Self::Url { url, .. } => Some(url),
            Self::File { .. } => None,
        }
    }

    /// Local file, when the image has to be pushed to the node.
    pub fn local_path(&self) -> Option<&Path> {
        match self {
            Self::File { path, .. } => Some(path),
            _ => None,
        }
    }
}

/// Infer the digest algorithm from its length: 64 → sha256, 128 → sha512.
pub fn checksum_algorithm(checksum: &str) -> Result<ChecksumAlgorithm, PhaseError> {
    match checksum.len() {
        64 => Ok(ChecksumAlgorithm::Sha256),
        128 => Ok(ChecksumAlgorithm::Sha512),
        other => Err(PhaseError::Fatal(format!(
            "checksum {checksum:?} is {other} hex characters; expected 64 (sha256) or 128 (sha512)"
        ))),
    }
}

/// Resolve the image the template is built from: run override →
/// `template.imageFile` → `template.imageUrl` → catalog entry.
pub fn resolve_image_source(
    config: &ClusterConfig,
    override_file: Option<&Path>,
) -> Result<ImageSource, PhaseError> {
    if let Some(path) = override_file {
        return file_source(config, path);
    }
    if let Some(path) = &config.template.image_file {
        if config.template.image_url.is_some() {
            return Err(PhaseError::Fatal(
                "template.imageFile and template.imageUrl are mutually exclusive".to_owned(),
            ));
        }
        return file_source(config, path);
    }
    if let Some(url) = &config.template.image_url {
        let checksum = config.template.image_checksum.clone().ok_or_else(|| {
            PhaseError::Fatal("template.imageUrl needs template.imageChecksum".to_owned())
        })?;
        let algorithm = checksum_algorithm(&checksum)?;
        return Ok(ImageSource::Url {
            url: url.clone(),
            checksum,
            algorithm,
        });
    }
    let image = catalog::cloud_image(&config.os.distro, &config.os.version, &config.os.arch)
        .ok_or_else(|| {
            PhaseError::Fatal(format!(
                "no pinned cloud image for {} {}; set template.imageUrl or template.imageFile",
                config.os.distro.as_str(),
                config.os.version
            ))
        })?;
    Ok(ImageSource::Catalog(image))
}

/// Local file source: the configured digest when there is one, else the
/// file's own SHA-256 (hashing is cheaper than the upload that follows).
fn file_source(config: &ClusterConfig, path: &Path) -> Result<ImageSource, PhaseError> {
    if !path.exists() {
        return Err(PhaseError::Fatal(format!(
            "image file {} does not exist",
            path.display()
        )));
    }
    let (checksum, algorithm) = match &config.template.image_checksum {
        Some(checksum) => (checksum.clone(), checksum_algorithm(checksum)?),
        None => (sha256_file(path)?, ChecksumAlgorithm::Sha256),
    };
    Ok(ImageSource::File {
        path: path.to_owned(),
        checksum,
        algorithm,
    })
}

/// Download a catalog image on this machine and check it against the pinned
/// digest. Used when the Proxmox node cannot fetch the URL itself.
///
/// curl's own meter writes to the terminal and paints over the progress
/// view, so the process is silenced and size updates go to the phase log.
async fn fetch_verified_image(
    events: &EventBus,
    phase: &'static str,
    url: &str,
    source: &ImageSource,
) -> Result<PathBuf, PhaseError> {
    let path = std::env::temp_dir().join(format!("pvekube-{}", source.filename()));
    if let Ok(hashed) = hash_file(&path, source.algorithm())
        && hashed == source.checksum()
    {
        events.log(
            phase,
            format!("reusing verified image at {}", path.display()),
        );
        return Ok(path);
    }
    let _ = std::fs::remove_file(&path);
    events.log(phase, format!("downloading {url} on this machine"));
    let progress_path = path.clone();
    let progress_bus = events.clone();
    let progress = tokio::spawn(async move {
        let mut reported = 0u64;
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let bytes = std::fs::metadata(&progress_path)
                .map(|meta| meta.len())
                .unwrap_or(0);
            let mebibytes = bytes / (1024 * 1024);
            if mebibytes > reported {
                reported = mebibytes;
                progress_bus.log(phase, format!("downloaded {mebibytes} MiB"));
            }
        }
    });
    let download_url = url.to_owned();
    let target = path.clone();
    let joined = tokio::task::spawn_blocking(move || {
        std::process::Command::new("curl")
            .args([
                "-fL",
                "-sS",
                "--retry",
                "3",
                "--retry-delay",
                "2",
                "-A",
                concat!("pvekube/", env!("CARGO_PKG_VERSION")),
                "-o",
            ])
            .arg(&target)
            .arg(&download_url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .output()
    })
    .await;
    progress.abort();
    let output = joined
        .map_err(|error| PhaseError::Retryable(format!("download task failed: {error}")))?
        .map_err(|error| {
            PhaseError::Retryable(format!("curl is required to download the image: {error}"))
        })?;
    if !output.status.success() {
        let _ = std::fs::remove_file(&path);
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail.trim();
        let suffix = if detail.is_empty() {
            String::new()
        } else {
            format!(": {detail}")
        };
        return Err(PhaseError::Retryable(format!(
            "curl exited with {} downloading {url}{suffix}",
            output.status
        )));
    }
    let expected = source.checksum().to_owned();
    let algorithm = source.algorithm();
    let hashed = hash_file(&path, algorithm)?;
    if hashed != expected {
        let _ = std::fs::remove_file(&path);
        return Err(PhaseError::Fatal(format!(
            "checksum mismatch for {url}: got {hashed}, catalog has {expected}"
        )));
    }
    Ok(path)
}

fn sha256_file(path: &Path) -> Result<String, PhaseError> {
    hash_file(path, ChecksumAlgorithm::Sha256)
}

fn hash_file(path: &Path, algorithm: ChecksumAlgorithm) -> Result<String, PhaseError> {
    use sha2::{Digest as _, Sha256, Sha512};
    use std::io::Read as _;

    let mut file = std::fs::File::open(path).map_err(|error| {
        PhaseError::Fatal(format!(
            "cannot open image file {}: {error}",
            path.display()
        ))
    })?;
    let mut buffer = [0u8; 1024 * 1024];
    let mut hex = String::new();
    match algorithm {
        ChecksumAlgorithm::Sha256 => {
            let mut hasher = Sha256::new();
            loop {
                let read = file.read(&mut buffer).map_err(|error| {
                    PhaseError::Fatal(format!(
                        "cannot read image file {}: {error}",
                        path.display()
                    ))
                })?;
                if read == 0 {
                    break;
                }
                hasher.update(&buffer[..read]);
            }
            for byte in hasher.finalize() {
                hex.push_str(&format!("{byte:02x}"));
            }
        }
        ChecksumAlgorithm::Sha512 => {
            let mut hasher = Sha512::new();
            loop {
                let read = file.read(&mut buffer).map_err(|error| {
                    PhaseError::Fatal(format!(
                        "cannot read image file {}: {error}",
                        path.display()
                    ))
                })?;
                if read == 0 {
                    break;
                }
                hasher.update(&buffer[..read]);
            }
            for byte in hasher.finalize() {
                hex.push_str(&format!("{byte:02x}"));
            }
        }
    }
    Ok(hex)
}

/// Shared handles every phase reads from.
pub struct ProvisionContext {
    pub config: ClusterConfig,
    pub plan: ClusterPlan,
    pub proxmox: Arc<dyn ProxmoxApi>,
    /// SSH to the Proxmox nodes themselves; only the pre-8.1 import
    /// fallback uses it.
    pub pve_ssh: Arc<dyn SshSessionFactory>,
    /// OpenSSH public key installed on every node.
    pub ssh_public_key: String,
    /// Deadline for per-node provisioning waits.
    pub node_timeout: Duration,
    /// Cluster state dir for local artifacts (kubeconfig).
    pub paths: ClusterPaths,
    /// `up --image-file`: overrides `template.imageFile` for this run only.
    pub image_file_override: Option<PathBuf>,
}

impl ProvisionContext {
    /// First server node (control plane) — the API endpoint and join source.
    pub fn first_server(&self) -> &ResolvedNode {
        &self.plan.servers[0]
    }

    /// Image the golden templates are built from for this run.
    pub fn image_source(&self) -> Result<ImageSource, PhaseError> {
        resolve_image_source(&self.config, self.image_file_override.as_deref())
    }
}

/// Creates authenticated SSH sessions to nodes; the seam the SSH-side
/// phases mock in tests.
#[async_trait]
pub trait SshSessionFactory: Send + Sync {
    async fn connect(&self, node: &ResolvedNode) -> Result<Box<dyn RemoteExec>, SshError>;

    /// Connect to a Proxmox node by its configured name; only the pre-8.1
    /// `qm` import path needs it.
    async fn connect_host(
        &self,
        user: &str,
        host: &str,
        port: u16,
    ) -> Result<Box<dyn RemoteExec>, SshError>;
}

/// russh-backed factory built from the cluster's SSH settings.
pub struct RusshSessionFactory {
    pub user: String,
    pub auth: SshAuth,
    pub known_hosts: KnownHosts,
    pub connect_timeout: Duration,
}

impl RusshSessionFactory {
    async fn connect_target(
        &self,
        user: &str,
        host: &str,
        port: u16,
    ) -> Result<Box<dyn RemoteExec>, SshError> {
        let (session, _event) = SshSession::connect(ConnectOptions {
            target: SshTarget::new(user, host.to_owned(), port),
            auth: self.auth.clone(),
            known_hosts: self.known_hosts.clone(),
            connect_timeout: self.connect_timeout,
        })
        .await?;
        Ok(Box::new(session))
    }
}

#[async_trait]
impl SshSessionFactory for RusshSessionFactory {
    async fn connect(&self, node: &ResolvedNode) -> Result<Box<dyn RemoteExec>, SshError> {
        self.connect_target(&self.user, &node.ip.addr().to_string(), 22)
            .await
    }

    async fn connect_host(
        &self,
        user: &str,
        host: &str,
        port: u16,
    ) -> Result<Box<dyn RemoteExec>, SshError> {
        self.connect_target(user, host, port).await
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
}

/// Ensure the golden templates exist on Proxmox (build them when missing).
///
/// Under `template.strategy = migrate` there is one template on
/// `proxmox.nodes[0]`; under `per-node` every Proxmox node gets its own
/// (`template.vmid + index`). A template is reused as long as it exists and
/// is tagged `pvekube` — a changed image is only picked up by
/// `pvekube images rebuild`.
pub struct EnsureTemplatePhase {
    pub ctx: Arc<ProvisionContext>,
}

impl EnsureTemplatePhase {
    /// `(proxmox node, vmid)` pairs that must exist after this phase.
    pub fn required_templates(&self) -> Vec<(String, u32)> {
        self.ctx.plan.template_vmids.clone()
    }

    /// Remove whatever occupies a required VMID (any state, template or
    /// not) so the build starts from a clean id.
    async fn clear_existing(
        &self,
        events: &EventBus,
        node: &str,
        vmid: u32,
    ) -> Result<(), PhaseError> {
        if self.ctx.proxmox.qemu_config(node, vmid).await.is_err() {
            return Ok(());
        }
        events.log(self.id(), format!("removing existing VM {vmid} on {node}"));
        if let Ok(upid) = self.ctx.proxmox.stop_qemu(node, vmid).await
            && let Err(error) = self
                .ctx
                .proxmox
                .wait_task(&upid, self.ctx.node_timeout)
                .await
        {
            events.log(
                self.id(),
                format!("stopping {vmid} did not complete cleanly: {error}"),
            );
        }
        let upid = self
            .ctx
            .proxmox
            .delete_qemu(node, vmid)
            .await
            .map_err(fatal)?;
        self.ctx
            .proxmox
            .wait_task(&upid, self.ctx.node_timeout)
            .await
            .map_err(fatal)?;
        Ok(())
    }

    /// Import path for Proxmox ≥ 8.1: `download-url` for vendor URLs,
    /// storage `upload` with `content=import` for local files, then
    /// `import-from` when the VM is created.
    async fn build_via_api(
        &self,
        events: &EventBus,
        node: &str,
        vmid: u32,
        source: &ImageSource,
    ) -> Result<(), PhaseError> {
        let storage = &self.ctx.config.proxmox.storage;
        let storages = self.ctx.proxmox.node_storages(node).await.map_err(fatal)?;
        let image_storage = match params::image_placement(storage, &storages) {
            params::ImagePlacement::Qm => {
                events.log(
                    self.id(),
                    format!(
                        "{storage} cannot store an image file, and no directory storage has import content; importing over SSH"
                    ),
                );
                return self.build_via_qm(events, node, vmid, source).await;
            }
            params::ImagePlacement::Download(image) => image,
        };
        if image_storage != *storage {
            events.log(
                self.id(),
                format!(
                    "{storage} is not file storage; the image goes on {image_storage} and the VM disk stays on {storage}"
                ),
            );
        }
        let filename = source.filename();
        if let Some(url) = source.url() {
            events.log(
                self.id(),
                format!("downloading {url} onto {image_storage} on {node}"),
            );
            let remote = async {
                let upid = self
                    .ctx
                    .proxmox
                    .download_url(&DownloadUrlRequest {
                        node,
                        storage: &image_storage,
                        filename: &filename,
                        url,
                        content: pvekube_proxmox::DOWNLOAD_CONTENT_IMPORT,
                        checksum: source.checksum(),
                        checksum_algorithm: source.algorithm().as_str(),
                    })
                    .await
                    .map_err(fatal)?;
                self.ctx
                    .proxmox
                    .wait_task(&upid, self.ctx.node_timeout)
                    .await
                    .map_err(fatal)?;
                Ok::<(), PhaseError>(())
            }
            .await;
            if let Err(error) = remote {
                if image_already_present(&error) {
                    events.log(
                        self.id(),
                        format!("image {filename} is already on {image_storage}"),
                    );
                } else {
                    events.log(
                        self.id(),
                        format!(
                            "{node} could not download the image ({error}); downloading it on this machine and uploading"
                        ),
                    );
                    let path = fetch_verified_image(events, self.id(), url, source).await?;
                    let upid = self
                        .ctx
                        .proxmox
                        .upload_image(
                            node,
                            &image_storage,
                            &filename,
                            &path,
                            pvekube_proxmox::DOWNLOAD_CONTENT_IMPORT,
                        )
                        .await
                        .map_err(fatal)?;
                    let imported = self
                        .ctx
                        .proxmox
                        .wait_task(&upid, self.ctx.node_timeout)
                        .await
                        .map_err(fatal);
                    match imported {
                        Ok(_) => {
                            let _ = std::fs::remove_file(&path);
                        }
                        Err(error) if image_already_present(&error) => {
                            events.log(
                                self.id(),
                                format!("image {filename} is already on {image_storage}"),
                            );
                            let _ = std::fs::remove_file(&path);
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
        } else if let Some(path) = source.local_path() {
            events.log(
                self.id(),
                format!("uploading {} onto {image_storage} on {node}", path.display()),
            );
            let upid = self
                .ctx
                .proxmox
                .upload_image(
                    node,
                    &image_storage,
                    &filename,
                    path,
                    pvekube_proxmox::DOWNLOAD_CONTENT_IMPORT,
                )
                .await
                .map_err(fatal)?;
            self.ctx
                .proxmox
                .wait_task(&upid, self.ctx.node_timeout)
                .await
                .map_err(fatal)?;
        } else {
            return Err(PhaseError::Fatal(format!(
                "image source for {node} has neither a URL nor a local file"
            )));
        }

        events.log(self.id(), format!("creating template VM {vmid} on {node}"));
        let upid = self
            .ctx
            .proxmox
            .create_qemu(
                node,
                vmid,
                &params::template_create_params(
                    &self.ctx.config,
                    &filename,
                    source.checksum(),
                    &image_storage,
                ),
            )
            .await
            .map_err(fatal)?;
        self.ctx
            .proxmox
            .wait_task(&upid, self.ctx.node_timeout)
            .await
            .map_err(fatal)?;

        // Creating with `template=1` already marks the VM. A second
        // conversion returns HTTP 500: "you can't convert a template to a
        // template".
        let created = self
            .ctx
            .proxmox
            .qemu_config(node, vmid)
            .await
            .map_err(fatal)?;
        if created.is_template() {
            events.log(
                self.id(),
                format!("VM {vmid} on {node} is already a template"),
            );
            return Ok(());
        }
        events.log(self.id(), format!("converting VM {vmid} into a template"));
        match self.ctx.proxmox.create_template(node, vmid).await {
            Ok(upid) => {
                self.ctx
                    .proxmox
                    .wait_task(&upid, self.ctx.node_timeout)
                    .await
                    .map_err(fatal)?;
            }
            Err(error) if already_a_template(&error) => {
                events.log(
                    self.id(),
                    format!("VM {vmid} on {node} is already a template"),
                );
            }
            Err(error) => return Err(fatal(error)),
        }
        Ok(())
    }

    /// Fallback for Proxmox < 8.1 (no `import-from`): fetch or upload the
    /// image over SSH and build the VM with `qm`.
    async fn build_via_qm(
        &self,
        events: &EventBus,
        node: &str,
        vmid: u32,
        source: &ImageSource,
    ) -> Result<(), PhaseError> {
        let user = self
            .ctx
            .config
            .proxmox
            .ssh_user
            .clone()
            .unwrap_or_else(|| "root".to_owned());
        let session = self
            .ctx
            .pve_ssh
            .connect_host(&user, node, 22)
            .await
            .map_err(|error| {
                PhaseError::Retryable(format!("ssh to Proxmox node {node} failed: {error}"))
            })?;

        let filename = source.filename();
        let remote = format!("/tmp/{filename}");
        let digest_tool = match source.algorithm() {
            ChecksumAlgorithm::Sha256 => "sha256sum",
            ChecksumAlgorithm::Sha512 => "sha512sum",
        };
        match source.url() {
            Some(url) => {
                events.log(self.id(), format!("fetching {url} on {node}"));
                run_commands(
                    &*session,
                    &[
                        format!("curl -fsSL --retry 5 -o {remote} {url}"),
                        format!(
                            "echo '{}  {remote}' | {digest_tool} -c -",
                            source.checksum()
                        ),
                    ],
                )
                .await?;
            }
            None => {
                let path = source
                    .local_path()
                    .ok_or_else(|| PhaseError::Fatal(format!("no local image for {node}")))?;
                events.log(
                    self.id(),
                    format!("uploading {} to {node}:{remote}", path.display()),
                );
                session.upload_file(path, &remote).await.map_err(|error| {
                    PhaseError::Retryable(format!("uploading {} failed: {error}", path.display()))
                })?;
                run_commands(
                    &*session,
                    &[format!(
                        "echo '{}  {remote}' | {digest_tool} -c -",
                        source.checksum()
                    )],
                )
                .await?;
            }
        }

        let storage = &self.ctx.config.proxmox.storage;
        let base = params::template_base_params(&self.ctx.config, source.checksum());
        run_commands(
            &*session,
            &[
                format!("qm create {vmid} {}", params::qm_flags(&base).join(" ")),
                format!("qm importdisk {vmid} {remote} {storage}"),
                format!(
                    "qm set {vmid} --scsi0 {storage}:vm-{vmid}-disk-0 --ide2 {storage}:cloudinit"
                ),
                format!("qm template {vmid}"),
                format!("rm -f {remote}"),
            ],
        )
        .await
    }

    /// Whether the Proxmox API can import a disk image (`import-from`,
    /// PVE ≥ 8.1).
    async fn supports_import(&self) -> Result<bool, PhaseError> {
        let version = self.ctx.proxmox.version().await.map_err(fatal)?;
        Ok(
            version_parts(version.version.as_deref().unwrap_or_default())
                .is_none_or(|parts| parts >= (8, 1)),
        )
    }
}

/// `(major, minor)` of a PVE version string; `None` when it has another
/// shape (callers then assume the modern import path).
fn version_parts(raw: &str) -> Option<(u64, u64)> {
    let mut parts = raw.trim().split('.');
    let major = leading_digits(parts.next()?)?;
    let minor = leading_digits(parts.next()?)?;
    Some((major, minor))
}

/// Digits at the start of a version component, ignoring any suffix
/// (`7.4-3` → `(7, 4)`).
fn leading_digits(text: &str) -> Option<u64> {
    let digits: String = text.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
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
        for (node, vmid) in self.required_templates() {
            match self.ctx.proxmox.qemu_config(&node, vmid).await {
                Ok(config) if config.is_template() && config.tag_list().contains(&"pvekube") => {}
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    async fn apply(&self, events: &EventBus) -> Result<(), PhaseError> {
        let source = self.ctx.image_source()?;
        let import_via_api = self.supports_import().await?;
        for (node, vmid) in self.required_templates() {
            self.clear_existing(events, &node, vmid).await?;
            if import_via_api {
                self.build_via_api(events, &node, vmid, &source).await?;
            } else {
                events.log(
                    self.id(),
                    format!("Proxmox on {node} predates 8.1; importing the image over SSH"),
                );
                self.build_via_qm(events, &node, vmid, &source).await?;
            }
        }
        Ok(())
    }

    async fn verify(&self) -> Result<(), PhaseError> {
        for (node, vmid) in self.required_templates() {
            let config = self
                .ctx
                .proxmox
                .qemu_config(&node, vmid)
                .await
                .map_err(|error| PhaseError::Retryable(error.to_string()))?;
            if !config.is_template() {
                return Err(PhaseError::Retryable(format!(
                    "VM {vmid} on {node} did not become a template"
                )));
            }
        }
        Ok(())
    }
}

/// Clone one VM per resolved node, migrate it onto its target node when the
/// template lives elsewhere, apply cloud-init, and start it.
pub struct CreateVmsPhase {
    pub ctx: Arc<ProvisionContext>,
    /// node name → (Proxmox node, VM id) already created on a previous run.
    pub existing_vmids: Arc<Mutex<std::collections::BTreeMap<String, (String, u32)>>>,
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
        for node in self.ctx.plan.nodes() {
            let Some((pve_node, vmid)) = self.vmids().lock().await.get(&node.name).cloned() else {
                return Ok(false);
            };
            match self.ctx.proxmox.qemu_status(&pve_node, vmid).await {
                Ok(status) if status.is_running() => {}
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    async fn apply(&self, events: &EventBus) -> Result<(), PhaseError> {
        for (index, node) in self.ctx.plan.nodes().enumerate() {
            let claimed = { self.vmids().lock().await.get(&node.name).cloned() };
            let (target, vmid) = match claimed {
                Some(existing) => existing,
                None => {
                    let target = self.ctx.target_proxmox_node(node, index);
                    let fresh = self.ctx.proxmox.next_vmid().await.map_err(fatal)?;
                    self.vmids()
                        .lock()
                        .await
                        .insert(node.name.clone(), (target.clone(), fresh));
                    (target, fresh)
                }
            };

            let (template_node, template_vmid) = self.template_for(&target);
            events.log(
                self.id(),
                format!(
                    "cloning {template_vmid} ({template_node}) → {vmid} ({}) on {target}",
                    node.name
                ),
            );
            let clone = params::clone_params(&self.ctx.config, node, vmid);
            let upid = self
                .ctx
                .proxmox
                .clone_qemu(&template_node, template_vmid, vmid, &clone)
                .await
                .map_err(fatal)?;
            self.ctx
                .proxmox
                .wait_task(&upid, self.ctx.node_timeout)
                .await
                .map_err(fatal)?;

            if template_node != target {
                events.log(
                    self.id(),
                    format!("migrating {vmid} {template_node} → {target}"),
                );
                let upid = self
                    .ctx
                    .proxmox
                    .migrate_qemu(&template_node, vmid, &target)
                    .await
                    .map_err(fatal)?;
                self.ctx
                    .proxmox
                    .wait_task(&upid, self.ctx.node_timeout)
                    .await
                    .map_err(fatal)?;
            }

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
            let Some((pve_node, vmid)) = self.vmids().lock().await.get(&node.name).cloned() else {
                return Err(PhaseError::Retryable(format!(
                    "{} has no assigned VM id",
                    node.name
                )));
            };
            let status = self
                .ctx
                .proxmox
                .qemu_status(&pve_node, vmid)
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
    fn vmids(&self) -> &Mutex<std::collections::BTreeMap<String, (String, u32)>> {
        &self.existing_vmids
    }

    /// Proxmox node holding the template for `target`, plus its VMID. A
    /// target without its own template (the `migrate` strategy) clones from
    /// the first template and is migrated afterwards.
    fn template_for(&self, target: &str) -> (String, u32) {
        if let Some(entry) = self
            .ctx
            .plan
            .template_vmids
            .iter()
            .find(|(node, _)| node == target)
        {
            return entry.clone();
        }
        self.ctx
            .plan
            .template_vmids
            .first()
            .cloned()
            .unwrap_or_else(|| (target.to_owned(), self.ctx.config.template.vmid))
    }
}

fn already_a_template(error: &pvekube_proxmox::ProxmoxError) -> bool {
    error
        .to_string()
        .to_ascii_lowercase()
        .contains("convert a template to a template")
}

/// A download or upload that found the file already on storage is done.
fn image_already_present(error: &PhaseError) -> bool {
    let text = error.to_string().to_ascii_lowercase();
    text.contains("already exists") || text.contains("file exists")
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

/// k3s unit file written on every node (servers and agents alike).
const K3S_UNIT_PATH: &str = "/etc/systemd/system/k3s.service";
/// Running k3s version; the install commands rewrite it.
const K3S_VERSION_PATH: &str = "/var/lib/rancher/k3s/version";
/// Stand-in join token used to compare units without fetching the real one.
const TOKEN_PLACEHOLDER: &str = "pvekube-join-token";
/// Service probe: `systemctl` prints `active` when the unit runs.
const K3S_ACTIVE_COMMAND: &str = "systemctl is-active k3s";
/// Embedded-etcd snapshot produced by `verify` when the config changed.
const SNAPSHOT_SAVE_COMMAND: &str = "sudo -n k3s etcd-snapshot save --name pvekube-verify";
/// Confirms the snapshot above landed.
const SNAPSHOT_LS_COMMAND: &str = "sudo -n k3s etcd-snapshot ls | grep pvekube-verify";

/// Replace every `--token=` argument's value with `REDACTED`, so a unit can
/// be compared against the desired one without fetching the join token.
fn redact_token(unit: &str) -> String {
    const KEY: &str = "--token=";
    let mut out = String::with_capacity(unit.len());
    let mut rest = unit;
    while let Some(position) = rest.find(KEY) {
        let (head, tail) = rest.split_at(position + KEY.len());
        out.push_str(head);
        let end = tail.find(char::is_whitespace).unwrap_or(tail.len());
        out.push_str("REDACTED");
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

/// Read a remote file through `sudo` (the config file is 0600): a non-zero
/// exit or blank output means the file is absent.
async fn read_remote_file(
    session: &dyn RemoteExec,
    path: &str,
) -> Result<Option<String>, PhaseError> {
    let output = session
        .exec(&format!("sudo -n cat {path}"))
        .await
        .map_err(retry)?;
    if !output.success() || output.stdout.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(output.stdout))
}

/// Rendered files differ only past the trailing newline.
fn same_contents(disk: Option<&str>, desired: Option<&str>) -> bool {
    match (disk, desired) {
        (None, None) => true,
        (Some(disk), Some(desired)) => {
            disk.trim_end_matches('\n') == desired.trim_end_matches('\n')
        }
        _ => false,
    }
}

/// Whether the node's k3s service is running.
async fn k3s_active(session: &dyn RemoteExec) -> Result<bool, PhaseError> {
    let output = session.exec(K3S_ACTIVE_COMMAND).await.map_err(retry)?;
    Ok(output.stdout.trim() == "active")
}

/// Install commands for the pinned k3s release (identical on every node).
fn k3s_install_for(config: &ClusterConfig) -> Vec<String> {
    let version = &config.cluster.k3s_version;
    let arch = config.os.arch;
    let download = params::k3s_download_url(version, arch);
    let checksums = format!(
        "https://github.com/k3s-io/k3s/releases/download/{version}/{}",
        params::k3s_checksum_asset(arch)
    );
    params::k3s_install_commands(config, &download, &checksums, params::k3s_asset_name(arch))
}

/// Install the pinned k3s binary when the on-disk version differs; returns
/// whether anything was rewritten.
async fn ensure_k3s_binary(
    session: &dyn RemoteExec,
    config: &ClusterConfig,
) -> Result<bool, PhaseError> {
    let version = config.cluster.k3s_version.trim();
    let installed = read_remote_file(session, K3S_VERSION_PATH).await?;
    if installed.as_deref().map(str::trim) == Some(version) {
        return Ok(false);
    }
    run_commands(session, &k3s_install_for(config)).await?;
    Ok(true)
}

/// Install k3s on every planned node: pinned binary, systemd unit, and (on
/// servers) the 0600 S3 snapshot config file. The phase is convergent per
/// node — `check` compares the on-disk unit (join token redacted) and config
/// file against what the config renders.
pub struct InstallK3sPhase {
    pub ctx: Arc<ProvisionContext>,
    pub factory: Arc<dyn SshSessionFactory>,
    /// S3 snapshot credentials resolved once by the caller; `None` means no
    /// credentials were resolved, so no config file is rendered.
    pub s3: Option<Arc<params::ResolvedS3>>,
    /// Set when this run wrote the server config file; drives the `verify`
    /// snapshot probe.
    wrote_config: AtomicBool,
}

impl InstallK3sPhase {
    /// Build the phase. S3 credentials are resolved by the CLI and rendered
    /// per node.
    pub fn new(
        ctx: Arc<ProvisionContext>,
        factory: Arc<dyn SshSessionFactory>,
        s3: Option<Arc<params::ResolvedS3>>,
    ) -> Self {
        Self {
            ctx,
            factory,
            s3,
            wrote_config: AtomicBool::new(false),
        }
    }

    /// Join target for a server that is not the seed.
    fn join_target(&self, index: usize) -> Option<String> {
        (index != 0).then(|| self.ctx.first_server().ip.addr().to_string())
    }

    /// Desired server unit with the join token value redacted.
    fn server_unit_redacted(&self, server: &ResolvedNode, index: usize) -> String {
        let join = self.join_target(index);
        let args = params::k3s_server_args(
            &self.ctx.config,
            server,
            index == 0,
            join.as_deref().map(|ip| (ip, TOKEN_PLACEHOLDER)),
        );
        redact_token(&params::k3s_service_unit(&args))
    }

    /// Desired agent unit with the join token value redacted.
    fn agent_unit_redacted(&self, agent: &ResolvedNode) -> String {
        let server_ip = self.ctx.first_server().ip.addr().to_string();
        let args = params::k3s_agent_args(&self.ctx.config, agent, &server_ip, TOKEN_PLACEHOLDER);
        redact_token(&params::k3s_service_unit(&args))
    }

    /// Rendered server config file; agents never get one.
    fn desired_config(&self, is_server: bool) -> Option<String> {
        if is_server {
            params::k3s_server_config_yaml(&self.ctx.config, self.s3.as_deref())
        } else {
            None
        }
    }

    /// The on-disk unit equals `desired` once the join token is redacted.
    async fn unit_matches(
        &self,
        session: &dyn RemoteExec,
        desired: &str,
    ) -> Result<bool, PhaseError> {
        let disk = read_remote_file(session, K3S_UNIT_PATH).await?;
        let disk = disk.as_deref().map(redact_token);
        Ok(same_contents(disk.as_deref(), Some(desired)))
    }

    /// The on-disk config file equals `desired` (`None` means absent).
    async fn config_matches(
        &self,
        session: &dyn RemoteExec,
        desired: Option<&str>,
    ) -> Result<bool, PhaseError> {
        let disk = read_remote_file(session, params::K3S_CONFIG_PATH).await?;
        Ok(same_contents(disk.as_deref(), desired))
    }

    /// A server is converged when k3s runs with the wanted unit and config.
    async fn server_converged(
        &self,
        session: &dyn RemoteExec,
        server: &ResolvedNode,
        index: usize,
    ) -> Result<bool, PhaseError> {
        if !k3s_active(session).await? {
            return Ok(false);
        }
        if !self
            .unit_matches(session, &self.server_unit_redacted(server, index))
            .await?
        {
            return Ok(false);
        }
        let desired = self.desired_config(true);
        self.config_matches(session, desired.as_deref()).await
    }

    /// An agent is converged when k3s runs with the wanted unit and no
    /// server config file.
    async fn agent_converged(
        &self,
        session: &dyn RemoteExec,
        agent: &ResolvedNode,
    ) -> Result<bool, PhaseError> {
        if !k3s_active(session).await? {
            return Ok(false);
        }
        if !self
            .unit_matches(session, &self.agent_unit_redacted(agent))
            .await?
        {
            return Ok(false);
        }
        self.config_matches(session, None).await
    }

    /// Reconcile the config file; returns whether it changed.
    async fn write_config_if_changed(
        &self,
        session: &dyn RemoteExec,
        is_server: bool,
    ) -> Result<bool, PhaseError> {
        let desired = self.desired_config(is_server);
        if self.config_matches(session, desired.as_deref()).await? {
            return Ok(false);
        }
        match &desired {
            Some(yaml) => {
                session
                    .write_file(params::K3S_CONFIG_PATH, yaml.as_bytes())
                    .await
                    .map_err(retry)?;
                // The credentials never go on a command line.
                run_commands(
                    session,
                    &[format!("sudo -n chmod 600 {}", params::K3S_CONFIG_PATH)],
                )
                .await?;
                self.wrote_config.store(true, Ordering::SeqCst);
            }
            None => {
                run_commands(
                    session,
                    &[format!("sudo -n rm -f {}", params::K3S_CONFIG_PATH)],
                )
                .await?;
            }
        }
        Ok(true)
    }

    /// kube-vip lives on the seed server only.
    async fn seed_kube_vip(
        &self,
        session: &dyn RemoteExec,
        index: usize,
    ) -> Result<(), PhaseError> {
        if index != 0 || self.ctx.config.network.api_vip.is_none() {
            return Ok(());
        }
        let manifest = params::kube_vip_manifest(&self.ctx.config, &self.ctx.config.proxmox.bridge);
        let path = format!("{}/kube-vip.yaml", params::K3S_MANIFESTS_DIR);
        run_commands(
            session,
            &[format!("sudo -n mkdir -p {}", params::K3S_MANIFESTS_DIR)],
        )
        .await?;
        session
            .write_file(&path, manifest.as_bytes())
            .await
            .map_err(retry)
    }

    /// daemon-reload/restart/start, depending on what changed.
    async fn converge_service(
        &self,
        session: &dyn RemoteExec,
        was_active: bool,
        unit_changed: bool,
        changed: bool,
    ) -> Result<(), PhaseError> {
        let mut commands = Vec::new();
        if unit_changed {
            commands.push("sudo -n systemctl daemon-reload".to_owned());
        }
        if was_active && changed {
            commands.push("sudo -n systemctl restart k3s".to_owned());
        } else if !was_active {
            commands.push("sudo -n systemctl enable --now k3s".to_owned());
        }
        if commands.is_empty() {
            return Ok(());
        }
        run_commands(session, &commands).await
    }

    async fn apply_server(
        &self,
        events: &EventBus,
        server: &ResolvedNode,
        index: usize,
        seed_session: &dyn RemoteExec,
    ) -> Result<(), PhaseError> {
        let session = self.factory.connect(server).await.map_err(retry)?;
        let was_active = k3s_active(session.as_ref()).await?;
        let version_changed = ensure_k3s_binary(session.as_ref(), &self.ctx.config).await?;
        if version_changed {
            events.log(
                self.id(),
                format!(
                    "installing k3s {} on {}",
                    self.ctx.config.cluster.k3s_version, server.name
                ),
            );
        }

        let unit_changed = !self
            .unit_matches(session.as_ref(), &self.server_unit_redacted(server, index))
            .await?;
        if unit_changed {
            // The seed must be up before additional servers join etcd.
            let join = match self.join_target(index) {
                Some(ip) => Some((
                    ip,
                    fetch_join_token(self.ctx.first_server(), self.factory.as_ref()).await?,
                )),
                None => None,
            };
            let unit = params::k3s_service_unit(&params::k3s_server_args(
                &self.ctx.config,
                server,
                index == 0,
                join.as_ref()
                    .map(|(ip, token)| (ip.as_str(), token.as_str())),
            ));
            session
                .write_file(K3S_UNIT_PATH, unit.as_bytes())
                .await
                .map_err(retry)?;
        }

        let config_changed = self.write_config_if_changed(session.as_ref(), true).await?;
        self.seed_kube_vip(session.as_ref(), index).await?;
        self.converge_service(
            session.as_ref(),
            was_active,
            unit_changed,
            version_changed || unit_changed || config_changed,
        )
        .await?;

        wait_node_ready(seed_session, &server.name, self.ctx.node_timeout).await?;
        let health = session
            .exec(params::ETCD_HEALTH_COMMAND)
            .await
            .map_err(retry)?;
        if !health.success() {
            return Err(PhaseError::Retryable(format!(
                "etcd health check failed on {}: {}",
                server.name,
                health.stderr.trim()
            )));
        }
        Ok(())
    }

    async fn apply_agent(
        &self,
        events: &EventBus,
        agent: &ResolvedNode,
        seed_session: &dyn RemoteExec,
    ) -> Result<(), PhaseError> {
        let session = self.factory.connect(agent).await.map_err(retry)?;
        let was_active = k3s_active(session.as_ref()).await?;
        let version_changed = ensure_k3s_binary(session.as_ref(), &self.ctx.config).await?;
        if version_changed {
            events.log(
                self.id(),
                format!(
                    "installing k3s {} on {}",
                    self.ctx.config.cluster.k3s_version, agent.name
                ),
            );
        }

        let unit_changed = !self
            .unit_matches(session.as_ref(), &self.agent_unit_redacted(agent))
            .await?;
        if unit_changed {
            let token = fetch_join_token(self.ctx.first_server(), self.factory.as_ref()).await?;
            let server_ip = self.ctx.first_server().ip.addr().to_string();
            let unit = params::k3s_service_unit(&params::k3s_agent_args(
                &self.ctx.config,
                agent,
                &server_ip,
                &token,
            ));
            session
                .write_file(K3S_UNIT_PATH, unit.as_bytes())
                .await
                .map_err(retry)?;
        }

        let config_changed = self
            .write_config_if_changed(session.as_ref(), false)
            .await?;
        self.converge_service(
            session.as_ref(),
            was_active,
            unit_changed,
            version_changed || unit_changed || config_changed,
        )
        .await?;
        wait_node_ready(seed_session, &agent.name, self.ctx.node_timeout).await?;
        Ok(())
    }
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
        for (index, server) in self.ctx.plan.servers.iter().enumerate() {
            let session = self.factory.connect(server).await.map_err(retry)?;
            if !self
                .server_converged(session.as_ref(), server, index)
                .await?
            {
                return Ok(false);
            }
        }
        for agent in &self.ctx.plan.agents {
            let session = self.factory.connect(agent).await.map_err(retry)?;
            if !self.agent_converged(session.as_ref(), agent).await? {
                return Ok(false);
            }
        }
        // The right unit can still be NotReady (etcd quorum, CNI, ...); that
        // must re-apply rather than skip.
        let seed_session = self
            .factory
            .connect(self.ctx.first_server())
            .await
            .map_err(retry)?;
        for node in self.ctx.plan.nodes() {
            let output = seed_session
                .exec(&params::k3s_node_ready_command(&node.name))
                .await
                .map_err(retry)?;
            if output.stdout.trim() != "True" {
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn apply(&self, events: &EventBus) -> Result<(), PhaseError> {
        let seed = self.ctx.first_server();
        let seed_session = self.factory.connect(seed).await.map_err(retry)?;
        for (index, server) in self.ctx.plan.servers.iter().enumerate() {
            self.apply_server(events, server, index, seed_session.as_ref())
                .await?;
        }
        for agent in &self.ctx.plan.agents {
            self.apply_agent(events, agent, seed_session.as_ref())
                .await?;
        }
        Ok(())
    }

    async fn verify(&self) -> Result<(), PhaseError> {
        for (index, server) in self.ctx.plan.servers.iter().enumerate() {
            let session = self.factory.connect(server).await.map_err(retry)?;
            if !self
                .server_converged(session.as_ref(), server, index)
                .await?
            {
                return Err(PhaseError::Retryable(format!(
                    "k3s is not converged on {}",
                    server.name
                )));
            }
        }
        for agent in &self.ctx.plan.agents {
            let session = self.factory.connect(agent).await.map_err(retry)?;
            if !self.agent_converged(session.as_ref(), agent).await? {
                return Err(PhaseError::Retryable(format!(
                    "the k3s agent is not converged on {}",
                    agent.name
                )));
            }
        }

        let seed = self.ctx.first_server();
        let seed_session = self.factory.connect(seed).await.map_err(retry)?;
        for node in self
            .ctx
            .plan
            .servers
            .iter()
            .chain(self.ctx.plan.agents.iter())
        {
            wait_node_ready(seed_session.as_ref(), &node.name, self.ctx.node_timeout).await?;
        }
        if self.wrote_config.load(Ordering::SeqCst) {
            run_commands(
                seed_session.as_ref(),
                &[
                    SNAPSHOT_SAVE_COMMAND.to_owned(),
                    SNAPSHOT_LS_COMMAND.to_owned(),
                ],
            )
            .await?;
        }
        Ok(())
    }
}

/// Bring every planned agent into the cluster with its own k3s agent unit;
/// agents that already run and are Ready are left alone.
pub struct JoinAgentsPhase {
    pub ctx: Arc<ProvisionContext>,
    pub factory: Arc<dyn SshSessionFactory>,
}

impl JoinAgentsPhase {
    async fn join_token(&self) -> Result<String, PhaseError> {
        fetch_join_token(self.ctx.first_server(), self.factory.as_ref()).await
    }

    /// Server-side probe: has the node joined and reported Ready?
    async fn agent_ready(
        &self,
        server_session: &dyn RemoteExec,
        name: &str,
    ) -> Result<bool, PhaseError> {
        let output = server_session
            .exec(&params::k3s_node_ready_command(name))
            .await
            .map_err(retry)?;
        Ok(output.stdout.trim() == "True")
    }

    /// The node's own k3s service is running (agent mode).
    async fn agent_active(&self, agent: &ResolvedNode) -> Result<bool, PhaseError> {
        let session = self.factory.connect(agent).await.map_err(retry)?;
        k3s_active(session.as_ref()).await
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
        if self.ctx.plan.agents.is_empty() {
            return Ok(true);
        }
        let server = self.ctx.first_server();
        let server_session = self.factory.connect(server).await.map_err(retry)?;
        for agent in &self.ctx.plan.agents {
            if !self.agent_active(agent).await? {
                return Ok(false);
            }
            if !self
                .agent_ready(server_session.as_ref(), &agent.name)
                .await?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn apply(&self, events: &EventBus) -> Result<(), PhaseError> {
        if self.ctx.plan.agents.is_empty() {
            return Ok(());
        }
        let server = self.ctx.first_server();
        let server_session = self.factory.connect(server).await.map_err(retry)?;
        let server_ip = server.ip.addr().to_string();

        // First pass: an agent already running and Ready stays untouched.
        let mut pending = Vec::new();
        for agent in &self.ctx.plan.agents {
            if self.agent_active(agent).await?
                && self
                    .agent_ready(server_session.as_ref(), &agent.name)
                    .await?
            {
                events.log(self.id(), format!("{} is already joined", agent.name));
            } else {
                pending.push(agent);
            }
        }
        if pending.is_empty() {
            return Ok(());
        }

        let token = self.join_token().await?;
        for agent in pending {
            let session = self.factory.connect(agent).await.map_err(retry)?;
            events.log(
                self.id(),
                format!("joining {} to https://{server_ip}:6443", agent.name),
            );
            ensure_k3s_binary(session.as_ref(), &self.ctx.config).await?;
            let unit = params::k3s_service_unit(&params::k3s_agent_args(
                &self.ctx.config,
                agent,
                &server_ip,
                &token,
            ));
            session
                .write_file(K3S_UNIT_PATH, unit.as_bytes())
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
            wait_node_ready(server_session.as_ref(), &agent.name, self.ctx.node_timeout).await?;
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

/// Poll `k3s_node_ready_command` on `session` until the node reports Ready
/// (bounded by `timeout`).
pub async fn wait_node_ready(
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
    use pvekube_proxmox::{Params, VmConfig};
    use pvekube_ssh::ExecOutput;
    use std::collections::VecDeque;
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    macro_rules! unused {
        () => {
            unreachable!("a test double was asked for an unscripted Proxmox call")
        };
    }

    /// Shared scripted session: a tiny in-memory filesystem plus queued exec
    /// results. `script` answers every matching command; unscripted execs
    /// succeed with empty output.
    #[derive(Default)]
    struct ScriptedSessionInner {
        exec_outputs: std::sync::Mutex<VecDeque<ExecOutput>>,
        exec_commands: std::sync::Mutex<Vec<String>>,
        scripted: std::sync::Mutex<Vec<(String, ExecOutput)>>,
        read_file: std::sync::Mutex<Option<Vec<u8>>>,
        files: std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>,
        written_files: std::sync::Mutex<Vec<(String, Vec<u8>)>>,
        ops: std::sync::Mutex<Vec<String>>,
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

        /// Answer every exec whose command contains `fragment` with `output`.
        fn script(&self, fragment: &str, output: ExecOutput) {
            self.0
                .scripted
                .std_guard()
                .push((fragment.to_owned(), output));
        }

        fn script_stdout(&self, fragment: &str, stdout: &str) {
            self.script(
                fragment,
                ExecOutput {
                    exit_code: 0,
                    stdout: stdout.to_owned(),
                    stderr: String::new(),
                },
            );
        }

        fn written(&self) -> std::sync::MutexGuard<'_, Vec<(String, Vec<u8>)>> {
            self.0.written_files.std_guard()
        }

        fn exec_commands(&self) -> Vec<String> {
            self.0.exec_commands.std_guard().clone()
        }

        /// Ordered `exec`/`write` log, for asserting command sequences.
        fn ops(&self) -> Vec<String> {
            self.0.ops.std_guard().clone()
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
        async fn exec(&self, command: &str) -> Result<ExecOutput, SshError> {
            self.0.exec_commands.std_guard().push(command.to_owned());
            self.0.ops.std_guard().push(format!("exec {command}"));
            if let Some(path) = command.strip_prefix("sudo -n cat ") {
                let contents = self.0.files.std_guard().get(path.trim()).cloned();
                if let Some(contents) = contents {
                    return Ok(ExecOutput {
                        exit_code: 0,
                        stdout: String::from_utf8_lossy(&contents).into_owned(),
                        stderr: String::new(),
                    });
                }
            }
            if let Some(output) = self
                .0
                .scripted
                .std_guard()
                .iter()
                .find(|(fragment, _)| command.contains(fragment.as_str()))
                .map(|(_, output)| output.clone())
            {
                return Ok(output);
            }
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

        async fn upload_file(&self, local: &std::path::Path, remote: &str) -> Result<(), SshError> {
            let contents = std::fs::read(local).map_err(|source| SshError::LocalRead {
                path: local.to_owned(),
                source,
            })?;
            self.0
                .written_files
                .std_guard()
                .push((remote.to_owned(), contents.clone()));
            self.0.ops.std_guard().push(format!("upload {remote}"));
            self.0.files.std_guard().insert(remote.to_owned(), contents);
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
            self.0.ops.std_guard().push(format!("write {remote}"));
            self.0
                .files
                .std_guard()
                .insert(remote.to_owned(), contents.to_vec());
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

        async fn connect_host(
            &self,
            _user: &str,
            host: &str,
            _port: u16,
        ) -> Result<Box<dyn RemoteExec>, SshError> {
            Ok(Box::new(self.session(host)))
        }
    }

    /// Proxmox stand-in for the template and VM phases: records every call
    /// and answers from a small in-memory inventory.
    #[derive(Default)]
    struct TemplateProxmoxInner {
        calls: std::sync::Mutex<Vec<String>>,
        version: std::sync::Mutex<String>,
        vms: std::sync::Mutex<std::collections::BTreeMap<(String, u32), VmConfig>>,
        next_vmid: std::sync::Mutex<u32>,
    }

    #[derive(Clone, Default)]
    struct TemplateProxmox(Arc<TemplateProxmoxInner>);

    impl TemplateProxmox {
        fn new(version: &str) -> Self {
            let mock = Self::default();
            *mock.0.version.std_guard() = version.to_owned();
            mock
        }

        fn calls(&self) -> Vec<String> {
            self.0.calls.std_guard().clone()
        }

        fn record(&self, call: impl Into<String>) {
            self.0.calls.std_guard().push(call.into());
        }

        fn put(&self, node: &str, vmid: u32, config: VmConfig) {
            self.0
                .vms
                .std_guard()
                .insert((node.to_owned(), vmid), config);
        }

        fn template(&self, node: &str, vmid: u32) -> VmConfig {
            self.put(
                node,
                vmid,
                VmConfig {
                    name: Some(format!("template-{vmid}")),
                    template: Some(1),
                    tags: Some("pvekube,role-template".to_owned()),
                    digest: None,
                    raw: serde_json::Value::Null,
                },
            );
            self.qemu_config_sync(node, vmid).expect("template")
        }

        fn qemu_config_sync(&self, node: &str, vmid: u32) -> Option<VmConfig> {
            self.0
                .vms
                .std_guard()
                .get(&(node.to_owned(), vmid))
                .cloned()
        }
    }

    impl TemplateProxmox {
        fn missing() -> pvekube_proxmox::ProxmoxError {
            pvekube_proxmox::ProxmoxError::Status {
                status: 404,
                body: "no such VM".to_owned(),
            }
        }
    }

    #[async_trait]
    impl ProxmoxApi for TemplateProxmox {
        async fn version(
            &self,
        ) -> Result<pvekube_proxmox::PveVersion, pvekube_proxmox::ProxmoxError> {
            self.record("version");
            Ok(pvekube_proxmox::PveVersion {
                version: Some(self.0.version.std_guard().clone()),
                release: None,
                repoid: None,
            })
        }

        async fn next_vmid(&self) -> Result<u32, pvekube_proxmox::ProxmoxError> {
            self.record("next_vmid");
            let mut next = self.0.next_vmid.std_guard();
            *next += 1;
            Ok(100 + *next)
        }

        async fn download_url(
            &self,
            request: &DownloadUrlRequest<'_>,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            self.record(format!(
                "download_url:{}:{}:{}:{}",
                request.node, request.filename, request.checksum, request.checksum_algorithm
            ));
            Ok("UPID:download".to_owned())
        }

        async fn upload_image(
            &self,
            node: &str,
            storage: &str,
            filename: &str,
            path: &std::path::Path,
            content: &str,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            let bytes = std::fs::read(path).map(|bytes| bytes.len()).unwrap_or(0);
            self.record(format!(
                "upload_image:{node}:{storage}:{filename}:{content}:{bytes}"
            ));
            Ok("UPID:upload".to_owned())
        }

        async fn create_qemu(
            &self,
            node: &str,
            vmid: u32,
            params: &Params,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            let rendered: Vec<String> = params
                .iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect();
            self.record(format!("create_qemu:{node}:{vmid}:{}", rendered.join(",")));
            self.put(
                node,
                vmid,
                VmConfig {
                    name: None,
                    template: None,
                    tags: params
                        .iter()
                        .find(|(key, _)| key == "tags")
                        .map(|(_, value)| value.clone()),
                    digest: None,
                    raw: serde_json::Value::Null,
                },
            );
            Ok("UPID:create".to_owned())
        }

        async fn clone_qemu(
            &self,
            node: &str,
            source_vmid: u32,
            new_vmid: u32,
            _params: &Params,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            self.record(format!("clone_qemu:{node}:{source_vmid}->{new_vmid}"));
            self.put(
                node,
                new_vmid,
                VmConfig {
                    name: None,
                    template: None,
                    tags: None,
                    digest: None,
                    raw: serde_json::Value::Null,
                },
            );
            Ok("UPID:clone".to_owned())
        }

        async fn migrate_qemu(
            &self,
            node: &str,
            vmid: u32,
            target: &str,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            self.record(format!("migrate_qemu:{node}:{vmid}->{target}"));
            let moved = self.0.vms.std_guard().remove(&(node.to_owned(), vmid));
            if let Some(moved) = moved {
                self.put(target, vmid, moved);
            }
            Ok("UPID:migrate".to_owned())
        }

        async fn qemu_status(
            &self,
            node: &str,
            vmid: u32,
        ) -> Result<pvekube_proxmox::VmStatus, pvekube_proxmox::ProxmoxError> {
            match self.qemu_config_sync(node, vmid) {
                Some(_) => Ok(pvekube_proxmox::VmStatus {
                    status: "running".to_owned(),
                    name: None,
                    qmpstatus: None,
                    uptime: None,
                }),
                None => Err(Self::missing()),
            }
        }

        async fn qemu_config(
            &self,
            node: &str,
            vmid: u32,
        ) -> Result<VmConfig, pvekube_proxmox::ProxmoxError> {
            self.qemu_config_sync(node, vmid).ok_or_else(Self::missing)
        }

        async fn set_qemu_config(
            &self,
            node: &str,
            vmid: u32,
            _params: &Params,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            self.record(format!("set_qemu_config:{node}:{vmid}"));
            Ok(String::new())
        }

        async fn start_qemu(
            &self,
            node: &str,
            vmid: u32,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            self.record(format!("start_qemu:{node}:{vmid}"));
            Ok("UPID:start".to_owned())
        }

        async fn stop_qemu(
            &self,
            node: &str,
            vmid: u32,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            self.record(format!("stop_qemu:{node}:{vmid}"));
            Ok("UPID:stop".to_owned())
        }

        async fn delete_qemu(
            &self,
            node: &str,
            vmid: u32,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            self.record(format!("delete_qemu:{node}:{vmid}"));
            self.0.vms.std_guard().remove(&(node.to_owned(), vmid));
            Ok("UPID:delete".to_owned())
        }

        async fn create_template(
            &self,
            node: &str,
            vmid: u32,
        ) -> Result<String, pvekube_proxmox::ProxmoxError> {
            self.record(format!("create_template:{node}:{vmid}"));
            if let Some(mut config) = self.qemu_config_sync(node, vmid) {
                config.template = Some(1);
                self.put(node, vmid, config);
            }
            Ok("UPID:template".to_owned())
        }

        async fn wait_task(
            &self,
            _upid: &str,
            _timeout: Duration,
        ) -> Result<pvekube_proxmox::TaskStatus, pvekube_proxmox::ProxmoxError> {
            Ok(pvekube_proxmox::TaskStatus {
                status: "stopped".to_owned(),
                exitcode: Some("OK".to_owned()),
                starttime: None,
                endtime: None,
            })
        }

        async fn nodes(
            &self,
        ) -> Result<Vec<pvekube_proxmox::NodeSummary>, pvekube_proxmox::ProxmoxError> {
            unused!()
        }
        async fn storage_content(
            &self,
            _: &str,
            _: &str,
        ) -> Result<Vec<pvekube_proxmox::StorageEntry>, pvekube_proxmox::ProxmoxError> {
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
    }

    /// Proxmox stand-in: any call panics — SSH-phase tests must not touch it.
    struct UnusedProxmox;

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
                ssh_user: None,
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
                strategy: pvekube_core::TemplateStrategy::default(),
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
        ctx_with(
            plan,
            home,
            Arc::new(UnusedProxmox),
            Arc::new(ScriptedFactory::default()),
            None,
        )
    }

    fn ctx_with(
        plan: ClusterPlan,
        home: &std::path::Path,
        proxmox: Arc<dyn ProxmoxApi>,
        pve_ssh: Arc<dyn SshSessionFactory>,
        image_file: Option<std::path::PathBuf>,
    ) -> Arc<ProvisionContext> {
        ctx_full(test_config(), plan, home, proxmox, pve_ssh, image_file)
    }

    fn ctx_full(
        config: pvekube_core::config::ClusterConfig,
        plan: ClusterPlan,
        home: &std::path::Path,
        proxmox: Arc<dyn ProxmoxApi>,
        pve_ssh: Arc<dyn SshSessionFactory>,
        image_file: Option<std::path::PathBuf>,
    ) -> Arc<ProvisionContext> {
        let paths = pvekube_core::ClusterPaths::new(home, "test").expect("paths");
        Arc::new(ProvisionContext {
            config,
            plan,
            proxmox,
            pve_ssh,
            ssh_public_key: "ssh-ed25519 AAA test".to_owned(),
            node_timeout: Duration::from_secs(2),
            paths,
            image_file_override: image_file,
        })
    }

    fn factory_with(sessions: Vec<(&str, ScriptedSession)>) -> Arc<ScriptedFactory> {
        let factory = Arc::new(ScriptedFactory::default());
        for (name, session) in sessions {
            factory
                .sessions
                .std_guard()
                .insert(name.to_owned(), session);
        }
        factory
    }

    fn install_phase(
        context: &Arc<ProvisionContext>,
        factory: &Arc<ScriptedFactory>,
        s3: Option<Arc<params::ResolvedS3>>,
    ) -> InstallK3sPhase {
        InstallK3sPhase::new(
            std::sync::Arc::clone(context),
            std::sync::Arc::clone(factory) as Arc<dyn SshSessionFactory>,
            s3,
        )
    }

    /// Single-server context with S3 snapshots configured.
    fn single_server_context(
        config: pvekube_core::config::ClusterConfig,
        home: &std::path::Path,
    ) -> Arc<ProvisionContext> {
        ctx_full(
            config,
            ClusterPlan {
                template_vmids: vec![("pve1".to_owned(), 9000)],
                servers: vec![resolved("k3s-server-1", "192.168.10.11", NodeRole::Server)],
                agents: vec![],
            },
            home,
            Arc::new(UnusedProxmox),
            Arc::new(ScriptedFactory::default()),
            None,
        )
    }

    fn s3_config() -> pvekube_core::config::ClusterConfig {
        use pvekube_core::config::SecretRef;
        let mut config = test_config();
        config.k3s.etcd_snapshots.s3 = Some(pvekube_core::EtcdS3 {
            bucket: "pvekube-snapshots".to_owned(),
            endpoint: Some("https://minio.example.test".to_owned()),
            region: Some("us-east-1".to_owned()),
            access_key: SecretRef::Env {
                env: "S3_ACCESS_KEY".to_owned(),
            },
            secret_key: SecretRef::Env {
                env: "S3_SECRET_KEY".to_owned(),
            },
        });
        config
    }

    fn s3_credentials() -> Arc<params::ResolvedS3> {
        Arc::new(params::ResolvedS3 {
            access_key: secrecy::SecretString::from("AKIA-test"),
            secret_key: secrecy::SecretString::from("s3cr3t"),
        })
    }

    #[test]
    fn redact_token_masks_every_token_argument() {
        let unit = "ExecStart=/usr/local/bin/k3s server --server=https://10.0.0.1:6443 --token=K10abc::server:token --tls-san=10.0.0.1\n";
        let redacted = redact_token(unit);
        assert!(redacted.contains("--token=REDACTED"), "{redacted}");
        assert!(!redacted.contains("K10abc"), "{redacted}");
        assert!(
            redacted.contains("--server=https://10.0.0.1:6443"),
            "{redacted}"
        );
        assert_eq!(redact_token("--token=abc"), "--token=REDACTED");
        assert_eq!(
            redact_token("--token=a --x=1 --token=b\n"),
            "--token=REDACTED --x=1 --token=REDACTED\n"
        );
    }

    #[tokio::test]
    async fn os_prep_runs_then_reports_converged() {
        let home = tempfile::tempdir().expect("tempdir");
        let plan = ClusterPlan {
            template_vmids: vec![("pve1".to_owned(), 9000)],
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
            template_vmids: vec![("pve1".to_owned(), 9000)],
            servers: vec![resolved("k3s-server-1", "192.168.10.11", NodeRole::Server)],
            agents: vec![],
        };
        let context = ctx(plan, home.path());
        let session = ScriptedSession::always_ok();
        session.script_stdout("kubectl get node k3s-server-1", "True");
        let factory = factory_with(vec![("k3s-server-1", session.clone())]);
        let phase = install_phase(&context, &factory, None);

        let events = EventBus::new(16);
        phase.apply(&events).await.expect("apply");

        let written = session.written();
        assert_eq!(written.len(), 1);
        assert_eq!(written[0].0, K3S_UNIT_PATH);
        let unit = String::from_utf8(written[0].1.clone()).expect("unit");
        assert!(unit.contains("k3s server"));
        assert!(unit.contains("--cluster-init"));
        assert!(unit.contains("--disable=servicelb"));
    }

    #[tokio::test]
    async fn install_k3s_check_is_convergent_per_node() {
        let home = tempfile::tempdir().expect("tempdir");
        let plan = ClusterPlan {
            template_vmids: vec![("pve1".to_owned(), 9000)],
            servers: vec![resolved("k3s-server-1", "192.168.10.11", NodeRole::Server)],
            agents: vec![resolved("k3s-agent-1", "192.168.10.21", NodeRole::Agent)],
        };
        let context = ctx(plan, home.path());
        let config = &context.config;

        let server_unit = params::k3s_service_unit(&params::k3s_server_args(
            config,
            &context.plan.servers[0],
            true,
            None,
        ));
        let server_session = ScriptedSession::always_ok();
        server_session.script_stdout(K3S_ACTIVE_COMMAND, "active");
        server_session.script_stdout(&format!("sudo -n cat {K3S_UNIT_PATH}"), &server_unit);
        // check() also requires every node Ready (probed from the seed).
        server_session.script_stdout("kubectl get node k3s-server-1", "True");
        server_session.script_stdout("kubectl get node k3s-agent-1", "True");

        // The agent's on-disk unit carries the real token: it must compare
        // equal once both sides are redacted.
        let agent_unit = params::k3s_service_unit(&params::k3s_agent_args(
            config,
            &context.plan.agents[0],
            "192.168.10.11",
            "K10real::server:token",
        ));
        let agent_session = ScriptedSession::always_ok();
        agent_session.script_stdout(K3S_ACTIVE_COMMAND, "active");
        agent_session.script_stdout(&format!("sudo -n cat {K3S_UNIT_PATH}"), &agent_unit);

        let factory = factory_with(vec![
            ("k3s-server-1", server_session),
            ("k3s-agent-1", agent_session),
        ]);
        let phase = install_phase(&context, &factory, None);

        assert!(phase.check().await.expect("check"));
    }

    #[tokio::test]
    async fn install_k3s_apply_rewrites_a_changed_unit_and_restarts() {
        let home = tempfile::tempdir().expect("tempdir");
        let plan = ClusterPlan {
            template_vmids: vec![("pve1".to_owned(), 9000)],
            servers: vec![resolved("k3s-server-1", "192.168.10.11", NodeRole::Server)],
            agents: vec![],
        };
        let context = ctx(plan, home.path());
        let session = ScriptedSession::always_ok();
        session.script_stdout(K3S_ACTIVE_COMMAND, "active");
        session.script_stdout(&format!("sudo -n cat {K3S_VERSION_PATH}"), "v1.37.2+k3s1\n");
        session.script_stdout(
            &format!("sudo -n cat {K3S_UNIT_PATH}"),
            "ExecStart=/usr/local/bin/k3s server --node-name=old\n",
        );
        session.script_stdout("kubectl get node k3s-server-1", "True");
        let factory = factory_with(vec![("k3s-server-1", session.clone())]);
        let phase = install_phase(&context, &factory, None);

        assert!(!phase.check().await.expect("check before"));
        let events = EventBus::new(16);
        phase.apply(&events).await.expect("apply");

        let written = session.written();
        assert_eq!(written.len(), 1);
        let unit = String::from_utf8(written[0].1.clone()).expect("unit");
        assert!(unit.contains("--cluster-init"), "{unit}");
        let commands = session.exec_commands().join("\n");
        assert!(
            commands.contains("sudo -n systemctl daemon-reload"),
            "{commands}"
        );
        assert!(
            commands.contains("sudo -n systemctl restart k3s"),
            "{commands}"
        );
    }

    #[tokio::test]
    async fn install_k3s_writes_the_s3_config_once_with_chmod() {
        let home = tempfile::tempdir().expect("tempdir");
        let context = single_server_context(s3_config(), home.path());
        let session = ScriptedSession::always_ok();
        session.script_stdout(K3S_ACTIVE_COMMAND, "active");
        session.script_stdout(&format!("sudo -n cat {K3S_VERSION_PATH}"), "v1.37.2+k3s1\n");
        session.script_stdout("kubectl get node k3s-server-1", "True");
        let factory = factory_with(vec![("k3s-server-1", session.clone())]);
        let phase = install_phase(&context, &factory, Some(s3_credentials()));

        let events = EventBus::new(16);
        phase.apply(&events).await.expect("apply");

        let ops = session.ops();
        let write = format!("write {}", params::K3S_CONFIG_PATH);
        let config_writes: Vec<usize> = ops
            .iter()
            .enumerate()
            .filter(|(_, op)| op.as_str() == write)
            .map(|(index, _)| index)
            .collect();
        assert_eq!(config_writes.len(), 1, "{ops:?}");
        let chmod = ops
            .iter()
            .position(|op| op.contains(&format!("chmod 600 {}", params::K3S_CONFIG_PATH)))
            .expect("chmod after the write");
        assert!(chmod > config_writes[0], "{ops:?}");

        let contents = session
            .written()
            .iter()
            .find(|(path, _)| path == params::K3S_CONFIG_PATH)
            .map(|(_, contents)| String::from_utf8_lossy(contents).into_owned())
            .expect("config file");
        assert!(contents.contains("pvekube-snapshots"), "{contents}");
        assert!(contents.contains("s3cr3t"), "{contents}");
    }

    #[tokio::test]
    async fn install_k3s_verify_probes_snapshots_only_after_writing_the_config() {
        // S3 configured: `apply` writes the config, `verify` snapshots.
        let home = tempfile::tempdir().expect("tempdir");
        let context = single_server_context(s3_config(), home.path());
        let session = ScriptedSession::always_ok();
        session.script_stdout(K3S_ACTIVE_COMMAND, "active");
        session.script_stdout(&format!("sudo -n cat {K3S_VERSION_PATH}"), "v1.37.2+k3s1\n");
        session.script_stdout("kubectl get node k3s-server-1", "True");
        let factory = factory_with(vec![("k3s-server-1", session.clone())]);
        let phase = install_phase(&context, &factory, Some(s3_credentials()));
        let events = EventBus::new(16);
        phase.apply(&events).await.expect("apply");
        phase.verify().await.expect("verify");
        let commands = session.exec_commands().join("\n");
        assert!(commands.contains(SNAPSHOT_SAVE_COMMAND), "{commands}");
        assert!(commands.contains(SNAPSHOT_LS_COMMAND), "{commands}");

        // No S3: nothing was written, so `verify` stays quiet.
        let home = tempfile::tempdir().expect("tempdir");
        let context = single_server_context(test_config(), home.path());
        let session = ScriptedSession::always_ok();
        session.script_stdout(K3S_ACTIVE_COMMAND, "active");
        session.script_stdout(&format!("sudo -n cat {K3S_VERSION_PATH}"), "v1.37.2+k3s1\n");
        session.script_stdout("kubectl get node k3s-server-1", "True");
        let factory = factory_with(vec![("k3s-server-1", session.clone())]);
        let phase = install_phase(&context, &factory, None);
        phase.apply(&events).await.expect("apply");
        phase.verify().await.expect("verify");
        assert!(
            !session.exec_commands().join("\n").contains("etcd-snapshot"),
            "no snapshot without a config write"
        );
    }

    #[tokio::test]
    async fn join_agents_fetches_token_and_writes_agent_unit() {
        let home = tempfile::tempdir().expect("tempdir");
        let plan = ClusterPlan {
            template_vmids: vec![("pve1".to_owned(), 9000)],
            servers: vec![resolved("k3s-server-1", "192.168.10.11", NodeRole::Server)],
            agents: vec![resolved("k3s-agent-1", "192.168.10.21", NodeRole::Agent)],
        };
        let context = ctx(plan, home.path());
        let server_session = ScriptedSession::always_ok();
        server_session.script_stdout(
            "cat /var/lib/rancher/k3s/server/token",
            "K10abcdef::server:token\n",
        );
        server_session.script_stdout("kubectl get node k3s-agent-1", "True");
        let agent_session = ScriptedSession::always_ok();
        let factory = factory_with(vec![
            ("k3s-server-1", server_session),
            ("k3s-agent-1", agent_session.clone()),
        ]);

        let phase = JoinAgentsPhase {
            ctx: std::sync::Arc::clone(&context),
            factory: std::sync::Arc::clone(&factory) as Arc<dyn SshSessionFactory>,
        };
        let events = EventBus::new(16);
        phase.apply(&events).await.expect("apply");

        let written = agent_session.written();
        assert_eq!(written.len(), 1);
        let unit = String::from_utf8(written[0].1.clone()).expect("unit");
        assert!(unit.contains("k3s agent"));
        assert!(unit.contains("--server=https://192.168.10.11:6443"));
        assert!(unit.contains("--token=K10abcdef::server:token"));
    }

    #[tokio::test]
    async fn join_agents_skips_active_and_ready_agents() {
        let home = tempfile::tempdir().expect("tempdir");
        let plan = ClusterPlan {
            template_vmids: vec![("pve1".to_owned(), 9000)],
            servers: vec![resolved("k3s-server-1", "192.168.10.11", NodeRole::Server)],
            agents: vec![
                resolved("k3s-agent-1", "192.168.10.21", NodeRole::Agent),
                resolved("k3s-agent-2", "192.168.10.22", NodeRole::Agent),
            ],
        };
        let context = ctx(plan, home.path());
        let server_session = ScriptedSession::always_ok();
        server_session.script_stdout(
            "cat /var/lib/rancher/k3s/server/token",
            "K10tok::server:token\n",
        );
        server_session.script_stdout("kubectl get node k3s-agent-1", "True");
        server_session.script_stdout("kubectl get node k3s-agent-2", "True");

        let joined = ScriptedSession::always_ok();
        joined.script_stdout(K3S_ACTIVE_COMMAND, "active");
        let fresh = ScriptedSession::always_ok();

        let factory = factory_with(vec![
            ("k3s-server-1", server_session),
            ("k3s-agent-1", joined.clone()),
            ("k3s-agent-2", fresh.clone()),
        ]);
        let phase = JoinAgentsPhase {
            ctx: std::sync::Arc::clone(&context),
            factory: std::sync::Arc::clone(&factory) as Arc<dyn SshSessionFactory>,
        };
        let events = EventBus::new(16);
        phase.apply(&events).await.expect("apply");

        assert!(
            joined.written().is_empty(),
            "an active and Ready agent is left alone"
        );
        let written = fresh.written();
        assert_eq!(written.len(), 1);
        let unit = String::from_utf8(written[0].1.clone()).expect("unit");
        assert!(unit.contains("--token=K10tok::server:token"), "{unit}");
    }

    #[tokio::test]
    async fn kubeconfig_phase_rewrites_and_persists_locally() {
        let home = tempfile::tempdir().expect("tempdir");
        let plan = ClusterPlan {
            template_vmids: vec![("pve1".to_owned(), 9000)],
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

    fn single_server_plan(templates: Vec<(String, u32)>) -> ClusterPlan {
        ClusterPlan {
            template_vmids: templates,
            servers: vec![resolved("k3s-server-1", "192.168.10.11", NodeRole::Server)],
            agents: vec![],
        }
    }

    #[tokio::test]
    async fn ensure_template_downloads_and_imports_through_the_api() {
        let home = tempfile::tempdir().expect("tempdir");
        let proxmox = TemplateProxmox::new("8.4.1");
        let context = ctx_with(
            single_server_plan(vec![("pve1".to_owned(), 9000)]),
            home.path(),
            Arc::new(proxmox.clone()),
            Arc::new(ScriptedFactory::default()),
            None,
        );
        let phase = EnsureTemplatePhase {
            ctx: Arc::clone(&context),
        };

        assert!(!phase.check().await.expect("check before"));
        let events = EventBus::new(16);
        phase.apply(&events).await.expect("apply");
        phase.verify().await.expect("verify");
        assert!(phase.check().await.expect("check after"));

        let calls = proxmox.calls();
        let download = calls
            .iter()
            .find(|call| call.starts_with("download_url"))
            .expect("download");
        assert!(
            download.contains("debian-12-generic-amd64.qcow2"),
            "{download}"
        );
        assert!(download.ends_with(":sha512"), "{download}");
        let create = calls
            .iter()
            .find(|call| call.starts_with("create_qemu:"))
            .expect("create");
        assert!(
            create.contains("import-from=local-lvm:import/debian-12-generic-amd64.qcow2"),
            "{create}"
        );
        // The digest tag is what `images list` marks as stale later.
        assert!(create.contains("image-"), "{create}");
        assert!(
            calls
                .iter()
                .any(|call| call.starts_with("create_template:pve1:9000")),
            "{calls:?}"
        );
    }

    #[tokio::test]
    async fn ensure_template_uploads_a_local_image() {
        let home = tempfile::tempdir().expect("tempdir");
        let image_dir = tempfile::tempdir().expect("tempdir");
        let image = image_dir.path().join("debian-12-custom.qcow2");
        let bytes = b"not-really-a-qcow2";
        std::fs::write(&image, bytes).expect("write image");

        let proxmox = TemplateProxmox::new("8.4.1");
        let context = ctx_with(
            single_server_plan(vec![("pve1".to_owned(), 9000)]),
            home.path(),
            Arc::new(proxmox.clone()),
            Arc::new(ScriptedFactory::default()),
            Some(image),
        );
        let phase = EnsureTemplatePhase { ctx: context };
        let events = EventBus::new(16);
        phase.apply(&events).await.expect("apply");

        let calls = proxmox.calls();
        assert!(
            calls.iter().any(|call| call
                == &format!(
                    "upload_image:pve1:local-lvm:debian-12-custom.qcow2:import:{}",
                    bytes.len()
                )),
            "{calls:?}"
        );
        assert!(
            calls.iter().all(|call| !call.starts_with("download_url")),
            "{calls:?}"
        );
        let create = calls
            .iter()
            .find(|call| call.starts_with("create_qemu:"))
            .expect("create");
        assert!(
            create.contains("import-from=local-lvm:import/debian-12-custom.qcow2"),
            "{create}"
        );
    }

    #[tokio::test]
    async fn ensure_template_pre_8_1_imports_over_ssh() {
        let home = tempfile::tempdir().expect("tempdir");
        let proxmox = TemplateProxmox::new("7.4-3");
        let factory = ScriptedFactory::default();
        let context = ctx_with(
            single_server_plan(vec![("pve1".to_owned(), 9000)]),
            home.path(),
            Arc::new(proxmox.clone()),
            Arc::new(factory.clone()),
            None,
        );
        let phase = EnsureTemplatePhase { ctx: context };
        let events = EventBus::new(16);
        phase.apply(&events).await.expect("apply");

        let commands = factory.session("pve1").exec_commands();
        let joined = commands.join("\n");
        assert!(
            joined.contains("curl -fsSL --retry 5 -o /tmp/debian-12-generic-amd64.qcow2"),
            "{joined}"
        );
        assert!(joined.contains("sha512sum -c -"), "{joined}");
        assert!(joined.contains("qm create 9000 --name"), "{joined}");
        assert!(
            joined.contains("qm importdisk 9000 /tmp/debian-12-generic-amd64.qcow2 local-lvm"),
            "{joined}"
        );
        assert!(
            joined.contains(
                "qm set 9000 --scsi0 local-lvm:vm-9000-disk-0 --ide2 local-lvm:cloudinit"
            ),
            "{joined}"
        );
        assert!(joined.contains("qm template 9000"), "{joined}");
        assert!(
            proxmox
                .calls()
                .iter()
                .all(|call| !call.starts_with("create_qemu")),
            "{:?}",
            proxmox.calls()
        );
    }

    #[tokio::test]
    async fn ensure_template_per_node_builds_one_template_per_node() {
        let home = tempfile::tempdir().expect("tempdir");
        let mut config = test_config();
        config.proxmox.nodes = vec!["pve1".to_owned(), "pve2".to_owned()];
        config.template.strategy = pvekube_core::TemplateStrategy::PerNode;

        let proxmox = TemplateProxmox::new("8.4.1");
        let context = ctx_full(
            config,
            single_server_plan(vec![("pve1".to_owned(), 9000), ("pve2".to_owned(), 9001)]),
            home.path(),
            Arc::new(proxmox.clone()),
            Arc::new(ScriptedFactory::default()),
            None,
        );
        let phase = EnsureTemplatePhase { ctx: context };
        let events = EventBus::new(16);
        phase.apply(&events).await.expect("apply");
        phase.verify().await.expect("verify");

        let calls = proxmox.calls();
        assert!(
            calls
                .iter()
                .any(|call| call.starts_with("create_qemu:pve1:9000")),
            "{calls:?}"
        );
        assert!(
            calls
                .iter()
                .any(|call| call.starts_with("create_qemu:pve2:9001")),
            "{calls:?}"
        );
    }

    #[tokio::test]
    async fn create_vms_migrates_a_clone_onto_the_target_node() {
        let home = tempfile::tempdir().expect("tempdir");
        let mut config = test_config();
        config.proxmox.nodes = vec!["pve1".to_owned(), "pve2".to_owned()];

        let mut server = resolved("k3s-server-1", "192.168.10.11", NodeRole::Server);
        server.proxmox_node = Some("pve2".to_owned());
        let plan = ClusterPlan {
            template_vmids: vec![("pve1".to_owned(), 9000)],
            servers: vec![server],
            agents: vec![],
        };

        let proxmox = TemplateProxmox::new("8.4.1");
        proxmox.template("pve1", 9000);
        let context = ctx_full(
            config,
            plan,
            home.path(),
            Arc::new(proxmox.clone()),
            Arc::new(ScriptedFactory::default()),
            None,
        );
        let vmids = Arc::new(Mutex::new(std::collections::BTreeMap::new()));
        let phase = CreateVmsPhase {
            ctx: Arc::clone(&context),
            existing_vmids: Arc::clone(&vmids),
        };

        let events = EventBus::new(16);
        phase.apply(&events).await.expect("apply");
        phase.verify().await.expect("verify");

        let calls = proxmox.calls();
        assert!(
            calls
                .iter()
                .any(|call| call.starts_with("clone_qemu:pve1:9000->")),
            "{calls:?}"
        );
        let migrate = calls
            .iter()
            .find(|call| call.starts_with("migrate_qemu"))
            .expect("migrate");
        assert!(migrate.ends_with("->pve2"), "{migrate}");
        assert!(
            calls
                .iter()
                .any(|call| call.starts_with("start_qemu:pve2:")),
            "{calls:?}"
        );
        let claimed = vmids.lock().await.clone();
        assert_eq!(
            claimed.get("k3s-server-1").map(|(node, _)| node.as_str()),
            Some("pve2")
        );
    }

    #[test]
    fn image_source_precedence_and_errors() {
        let image_dir = tempfile::tempdir().expect("tempdir");
        let local = image_dir.path().join("custom.qcow2");
        std::fs::write(&local, b"qcow2").expect("write");
        let remote = image_dir.path().join("remote.qcow2");
        std::fs::write(&remote, b"qcow2").expect("write");

        // Catalog by default.
        let source = resolve_image_source(&test_config(), None).expect("catalog");
        assert!(matches!(source, ImageSource::Catalog(_)));
        assert!(source.url().is_some());
        assert_eq!(source.filename(), "debian-12-generic-amd64.qcow2");

        // A run override beats the configured file, which beats the catalog.
        let mut config = test_config();
        config.template.image_file = Some(remote.clone());
        config.template.image_checksum = Some("a".repeat(64));
        let source = resolve_image_source(&config, Some(&local)).expect("override");
        assert_eq!(source.local_path(), Some(local.as_path()));
        // No configured digest: the local file is hashed (sha256 by length).
        assert_eq!(source.checksum().len(), 64);
        assert_eq!(source.algorithm(), ChecksumAlgorithm::Sha256);

        let source = resolve_image_source(&config, None).expect("configured file");
        assert_eq!(source.local_path(), Some(remote.as_path()));
        assert_eq!(source.checksum(), "a".repeat(64));

        // A pinned URL is used as-is.
        let mut config = test_config();
        config.template.image_url = Some("https://example.test/debian.qcow2".to_owned());
        config.template.image_checksum = Some("b".repeat(128));
        let source = resolve_image_source(&config, None).expect("url");
        assert_eq!(source.url(), Some("https://example.test/debian.qcow2"));
        assert_eq!(source.algorithm(), ChecksumAlgorithm::Sha512);

        // File and URL together: the config is ambiguous.
        config.template.image_file = Some(remote);
        assert!(resolve_image_source(&config, None).is_err());

        // URL without a digest, unknown digest length, and a missing file.
        let mut config = test_config();
        config.template.image_url = Some("https://example.test/debian.qcow2".to_owned());
        assert!(resolve_image_source(&config, None).is_err());
        config.template.image_checksum = Some("abcd".to_owned());
        assert!(resolve_image_source(&config, None).is_err());
        let mut config = test_config();
        config.template.image_file = Some(image_dir.path().join("absent.qcow2"));
        assert!(resolve_image_source(&config, None).is_err());

        assert!(checksum_algorithm(&"a".repeat(64)).is_ok());
        assert!(checksum_algorithm(&"a".repeat(128)).is_ok());
        assert!(checksum_algorithm("abc").is_err());
    }

    #[test]
    fn version_parts_gate_the_import_path() {
        assert_eq!(version_parts("8.4.1"), Some((8, 4)));
        assert_eq!(version_parts("7.4-3"), Some((7, 4)));
        assert_eq!(version_parts(" 9.0"), Some((9, 0)));
        assert_eq!(version_parts("pve-manager"), None);
    }
}
