//! `pvekube up`: resolve the plan, build the phase pipeline, and run it
//! headlessly with a terminal renderer.

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use secrecy::SecretString;
use tokio_util::sync::CancellationToken;

use pvekube_core::config::ClusterConfig;
use pvekube_core::events::{EventBus, PhaseEvent};
use pvekube_core::phase::PhaseRunner;
use pvekube_core::state::ClusterPaths;
use pvekube_k3s::phases::{
    CreateVmsPhase, EnsureTemplatePhase, InstallK3sPhase, JoinAgentsPhase, KubeconfigPhase,
    OsPrepPhase, ProvisionContext, RusshSessionFactory, SshSessionFactory, WaitSshPhase,
};
use pvekube_proxmox::ProxmoxClient;

/// Run the provisioning pipeline for the config at `config_path`.
pub async fn run_up(
    config_path: &Path,
    state_dir: Option<&Path>,
    json_output: bool,
    image_file: Option<std::path::PathBuf>,
) -> Result<()> {
    let config = pvekube_core::from_path(config_path)
        .with_context(|| format!("failed to load {}", config_path.display()))?;
    let report = pvekube_core::validate(&config);
    if !report.is_ok() {
        bail!(
            "config has {} validation error(s); run `pvekube validate` first",
            report.error_count()
        );
    }

    let home = state_dir
        .map(|dir| dir.to_owned())
        .unwrap_or_else(pvekube_core::home_dir);
    let paths = ClusterPaths::new(&home, &config.cluster.name)?;
    paths.ensure_layout()?;
    // One run per cluster; released when the guard drops.
    let _run_lock = paths.acquire_run_lock()?;

    let mut state = pvekube_core::load_cluster_state(&paths.state)?;
    let existing_agents = state.agent_assignments();
    let plan = pvekube_core::build_plan(&config, &existing_agents)
        .map_err(|error| anyhow::anyhow!("{error}"))?;

    let proxmox = build_proxmox_client(&config)?;
    let ssh_auth = build_ssh_auth(&config)?;
    let known_hosts = pvekube_ssh::KnownHosts::at(home.join("known_hosts"));

    let factory: Arc<dyn SshSessionFactory> = Arc::new(RusshSessionFactory {
        user: config.ssh.user.clone(),
        auth: ssh_auth.clone(),
        known_hosts: known_hosts.clone(),
        connect_timeout: Duration::from_secs(15),
    });
    // The pre-8.1 import path talks to the Proxmox nodes themselves.
    let pve_factory: Arc<dyn SshSessionFactory> = Arc::new(RusshSessionFactory {
        user: config
            .proxmox
            .ssh_user
            .clone()
            .unwrap_or_else(|| "root".to_owned()),
        auth: ssh_auth,
        known_hosts,
        connect_timeout: Duration::from_secs(15),
    });

    let context = Arc::new(ProvisionContext {
        config: config.clone(),
        plan,
        proxmox: Arc::new(proxmox),
        pve_ssh: pve_factory,
        ssh_public_key: ssh_public_key(&config)?,
        node_timeout: Duration::from_secs(15 * 60),
        paths: paths.clone(),
        image_file_override: image_file,
    });

    // Shared VMID map: filled by CreateVmsPhase, persisted to state after.
    let vmids = Arc::new(tokio::sync::Mutex::new(BTreeMap::new()));
    // Addon records: seeded from state, filled by ApplyAddonsPhase.
    let addons = Arc::new(tokio::sync::Mutex::new(state.addons.clone()));

    let phases: Vec<Arc<dyn pvekube_core::Phase>> = vec![
        Arc::new(EnsureTemplatePhase {
            ctx: Arc::clone(&context),
        }),
        Arc::new(CreateVmsPhase {
            ctx: Arc::clone(&context),
            existing_vmids: Arc::clone(&vmids),
        }),
        Arc::new(WaitSshPhase {
            ctx: Arc::clone(&context),
            factory: Arc::clone(&factory),
        }),
        Arc::new(OsPrepPhase {
            ctx: Arc::clone(&context),
            factory: Arc::clone(&factory),
        }),
        Arc::new(InstallK3sPhase::new(
            Arc::clone(&context),
            Arc::clone(&factory),
            resolve_s3(&config)?,
        )),
        Arc::new(JoinAgentsPhase {
            ctx: Arc::clone(&context),
            factory: Arc::clone(&factory),
        }),
        Arc::new(KubeconfigPhase {
            ctx: Arc::clone(&context),
            factory: Arc::clone(&factory),
        }),
        Arc::new(ApplyAddonsPhase {
            ctx: Arc::clone(&context),
            applied: Arc::clone(&addons),
        }),
    ];

    match run_phases(phases, json_output).await {
        Ok(()) => {
            persist_state(&mut state, &context, &vmids, &addons).await;
            pvekube_core::save_cluster_state(&paths.state, &state)?;
            println!("\ncluster '{}' is up", context.config.cluster.name);
            println!("  kubeconfig: {}", paths.kubeconfig.display());
            if let Some(server) = context.plan.servers.first() {
                println!("  API endpoint: https://{}", server.ip.addr());
            }
            println!(
                "  export KUBECONFIG={} kubectl get nodes",
                paths.kubeconfig.display()
            );
            Ok(())
        }
        Err(error) => {
            persist_state(&mut state, &context, &vmids, &addons).await;
            pvekube_core::save_cluster_state(&paths.state, &state)?;
            Err(anyhow::anyhow!(
                "{error}\nfix the issue and re-run `pvekube up` to resume"
            ))
        }
    }
}

/// Resolve the S3 snapshot credentials once per run (env/file/keyring).
fn resolve_s3(config: &ClusterConfig) -> Result<Option<Arc<pvekube_k3s::params::ResolvedS3>>> {
    let Some(s3) = &config.k3s.etcd_snapshots.s3 else {
        return Ok(None);
    };
    Ok(Some(Arc::new(pvekube_k3s::params::ResolvedS3 {
        access_key: crate::secrets::resolve_token_secret(&s3.access_key)?,
        secret_key: crate::secrets::resolve_token_secret(&s3.secret_key)?,
    })))
}

/// Apply the enabled addons once the cluster is up (MetalLB before Istio);
/// `applied` is seeded with the last recorded state and updated in place.
pub(crate) struct ApplyAddonsPhase {
    pub ctx: Arc<ProvisionContext>,
    pub applied: Arc<tokio::sync::Mutex<BTreeMap<String, pvekube_core::AddonRecord>>>,
}

#[async_trait::async_trait]
impl pvekube_core::Phase for ApplyAddonsPhase {
    fn id(&self) -> pvekube_core::events::PhaseId {
        "apply-addons"
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(20 * 60)
    }

    async fn check(&self) -> Result<bool, pvekube_core::PhaseError> {
        Ok(pvekube_addons::enabled_addons(&self.ctx.config).is_empty())
    }

    async fn apply(&self, events: &EventBus) -> Result<(), pvekube_core::PhaseError> {
        let kube = addons_kube(self).await?;
        let previous = { self.applied.lock().await.clone() };
        let records = crate::addons_cmd::apply_enabled(
            &self.ctx.config,
            &kube,
            &previous,
            Duration::from_secs(20 * 60),
            &|line| {
                events.publish(PhaseEvent::Log {
                    phase: "apply-addons",
                    line: line.to_owned(),
                });
            },
        )
        .await
        .map_err(|error| pvekube_core::PhaseError::Retryable(error.to_string()))?;
        let mut applied = self.applied.lock().await;
        *applied = records;
        Ok(())
    }

    async fn verify(&self) -> Result<(), pvekube_core::PhaseError> {
        let kube = addons_kube(self).await?;
        for addon in pvekube_addons::enabled_addons(&self.ctx.config) {
            addon
                .verify(&self.ctx.config, kube.as_ref())
                .await
                .map_err(|error| pvekube_core::PhaseError::Retryable(error.to_string()))?;
        }
        Ok(())
    }
}

async fn addons_kube(
    phase: &ApplyAddonsPhase,
) -> Result<Arc<dyn pvekube_addons::KubeApplier>, pvekube_core::PhaseError> {
    let kube = pvekube_addons::KubeClient::from_kubeconfig(Some(&phase.ctx.paths.kubeconfig), None)
        .await
        .map_err(|error| {
            pvekube_core::PhaseError::Retryable(format!(
                "failed to build a Kubernetes client from {}: {error}",
                phase.ctx.paths.kubeconfig.display()
            ))
        })?;
    Ok(Arc::new(kube))
}

/// Record the golden templates this run is responsible for in
/// `state.templates`.
pub(crate) fn record_templates(
    state: &mut pvekube_core::ClusterState,
    context: &Arc<ProvisionContext>,
) {
    let Ok(source) = context.image_source() else {
        return;
    };
    let checksum = source.checksum().to_owned();
    let now = pvekube_core::rfc3339_now();
    for (node, vmid) in &context.plan.template_vmids {
        state.templates.insert(
            node.clone(),
            pvekube_core::TemplateRecord {
                vmid: *vmid,
                image_checksum: checksum.clone(),
                created_at: now.clone(),
            },
        );
    }
}

/// Everything a template-only run needs (`images pull`, `images rebuild`):
/// the shared context plus the state it must write back.
pub(crate) struct TemplateRun {
    pub context: Arc<ProvisionContext>,
    pub paths: ClusterPaths,
    pub state: pvekube_core::ClusterState,
    /// Held for the run's duration.
    _run_lock: pvekube_core::RunLock,
}

/// Wire up a template-only run: validate, lock, plan, and build the clients.
pub(crate) fn build_template_context(
    config_path: &Path,
    state_dir: Option<&Path>,
    image_file: Option<std::path::PathBuf>,
) -> Result<TemplateRun> {
    let config = pvekube_core::from_path(config_path)
        .with_context(|| format!("failed to load {}", config_path.display()))?;
    let report = pvekube_core::validate(&config);
    if !report.is_ok() {
        bail!(
            "config has {} validation error(s); run `pvekube validate` first",
            report.error_count()
        );
    }
    let home = state_dir
        .map(|dir| dir.to_owned())
        .unwrap_or_else(pvekube_core::home_dir);
    let paths = ClusterPaths::new(&home, &config.cluster.name)?;
    paths.ensure_layout()?;
    let run_lock = paths.acquire_run_lock()?;

    let state = pvekube_core::load_cluster_state(&paths.state)?;
    let plan = pvekube_core::build_plan(&config, &state.agent_assignments())
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let proxmox = build_proxmox_client(&config)?;
    let ssh_auth = build_ssh_auth(&config)?;
    let known_hosts = pvekube_ssh::KnownHosts::at(home.join("known_hosts"));
    let pve_factory: Arc<dyn SshSessionFactory> = Arc::new(RusshSessionFactory {
        user: config
            .proxmox
            .ssh_user
            .clone()
            .unwrap_or_else(|| "root".to_owned()),
        auth: ssh_auth,
        known_hosts,
        connect_timeout: Duration::from_secs(15),
    });
    let context = Arc::new(ProvisionContext {
        ssh_public_key: ssh_public_key(&config)?,
        config,
        plan,
        proxmox: Arc::new(proxmox),
        pve_ssh: pve_factory,
        node_timeout: Duration::from_secs(15 * 60),
        paths: paths.clone(),
        image_file_override: image_file,
    });
    Ok(TemplateRun {
        context,
        paths,
        state,
        _run_lock: run_lock,
    })
}

/// Run a phase list with the shared renderer and Ctrl-C handling; the tail
/// `up`, `images pull`, and `images rebuild` all use.
pub(crate) async fn run_phases(
    phases: Vec<Arc<dyn pvekube_core::Phase>>,
    json_output: bool,
) -> Result<()> {
    let events = EventBus::default();
    let interactive = std::io::stdout().is_terminal() && !json_output;
    let renderer = if interactive {
        let bus_clone = events.clone();
        tokio::spawn(async move {
            // The TUI owns stdout; poll its channel on a blocking-ish loop.
            let success = pvekube_tui::run_view(&bus_clone, true).await;
            if !success {
                eprintln!("==> run failed (viewer quit)");
            }
        })
    } else {
        tokio::spawn(render(events.subscribe(), json_output))
    };

    let cancel = CancellationToken::new();
    let cancel_for_signal = cancel.clone();
    let signal_task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            eprintln!("\nreceived Ctrl-C; cancelling after the current step...");
            cancel_for_signal.cancel();
        }
    });

    let runner = PhaseRunner::new(phases, pvekube_core::RetryPolicy::default());
    let result = runner.run(&events, &cancel).await;
    signal_task.abort();
    let _ = renderer.await;
    result.map_err(|error| anyhow::anyhow!("{error}"))
}

/// Read-only client construction for the operator machine's API handle.
fn build_proxmox_client(config: &ClusterConfig) -> Result<ProxmoxClient> {
    let secret = crate::secrets::resolve_token_secret(&config.proxmox.token_secret)?;
    let client = ProxmoxClient::with_token_pinned(
        &config.proxmox.endpoint,
        config.proxmox.token_id.clone(),
        secret,
        config.proxmox.tls_fingerprint.as_deref(),
    )?;
    Ok(client)
}

/// Load the cluster's private key (agent fallback) and verify the config
/// fingerprint still matches the file.
pub fn build_ssh_auth(config: &ClusterConfig) -> Result<pvekube_ssh::SshAuth> {
    let expanded = expand_home(&config.ssh.private_key_file)?;
    if let Some(stored) = &config.ssh.fingerprint {
        // The fingerprint is checked against the file's public half without
        // loading secret material twice.
        let public_path = config
            .ssh
            .public_key_file
            .as_ref()
            .map(|path| expand_home(path))
            .transpose()?;
        if let Some(public_path) = public_path {
            let public = std::fs::read_to_string(&public_path)
                .with_context(|| format!("failed to read public key {}", public_path.display()))?;
            let parsed = pvekube_ssh::public_key_fingerprint(&public)
                .with_context(|| format!("invalid public key {}", public_path.display()))?;
            if !pvekube_ssh::fingerprints_match(stored, &parsed) {
                bail!(
                    "SSH key fingerprint changed (config: {stored}); update `ssh.fingerprint` in cluster.yaml"
                );
            }
        }
    }

    let passphrase = std::env::var("PVEKUBE_SSH_PASSPHRASE")
        .ok()
        .filter(|value| !value.is_empty())
        .map(SecretString::from);
    let loaded =
        pvekube_ssh::load_private_key(&expanded, passphrase.as_ref()).with_context(|| {
            format!(
                "failed to load SSH key {} (agent via `useAgent` is not wired for up yet)",
                expanded.display()
            )
        })?;
    Ok(pvekube_ssh::SshAuth::Key(loaded))
}

/// The OpenSSH public key line injected into every node's authorized_keys.
fn ssh_public_key(config: &ClusterConfig) -> Result<String> {
    if let Some(public_path) = &config.ssh.public_key_file {
        let path = expand_home(public_path)?;
        let line = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let first = line
            .lines()
            .next()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .context("public key file is empty")?;
        return Ok(first.to_owned());
    }
    let private_path = expand_home(&config.ssh.private_key_file)?;
    let loaded = pvekube_ssh::load_private_key(&private_path, None).with_context(|| {
        format!(
            "failed to derive public key from {}",
            private_path.display()
        )
    })?;
    let line = loaded
        .public_key_line()
        .context("failed to encode the public key")?;
    Ok(line
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" "))
}

fn expand_home(path: &Path) -> Result<std::path::PathBuf> {
    if let Ok(rest) = path.strip_prefix("~") {
        let home = std::env::home_dir().context("cannot resolve home directory")?;
        return Ok(home.join(rest));
    }
    Ok(path.to_owned())
}

/// Persist what we know so a re-run resumes instead of redoing work.
async fn persist_state(
    state: &mut pvekube_core::ClusterState,
    context: &Arc<ProvisionContext>,
    vmids: &tokio::sync::Mutex<BTreeMap<String, (String, u32)>>,
    addons: &tokio::sync::Mutex<BTreeMap<String, pvekube_core::AddonRecord>>,
) {
    let now = pvekube_core::rfc3339_now();
    if let Ok(source) = context.image_source() {
        let checksum = source.checksum().to_owned();
        for (node, vmid) in &context.plan.template_vmids {
            state.templates.insert(
                node.clone(),
                pvekube_core::TemplateRecord {
                    vmid: *vmid,
                    image_checksum: checksum.clone(),
                    created_at: now.clone(),
                },
            );
        }
    }
    {
        let vmids = vmids.lock().await;
        for node in context.plan.nodes() {
            let Some((pve_node, vmid)) = vmids.get(&node.name).cloned() else {
                continue;
            };
            let std::net::IpAddr::V4(ip) = node.ip.addr() else {
                continue;
            };
            state.nodes.insert(
                node.name.clone(),
                pvekube_core::NodeRecord {
                    vmid,
                    ip,
                    proxmox_node: pve_node,
                },
            );
        }
    }
    for phase in ["ensure-template", "create-vms", "kubeconfig"] {
        state.record_phase(phase, now.clone());
    }
    state.addons = addons.lock().await.clone();
    state.api_endpoint = context
        .plan
        .servers
        .first()
        .map(|server| format!("https://{}", server.ip.addr()));
}

/// Headless renderer: phase transitions and log lines to stderr.
async fn render(mut rx: tokio::sync::broadcast::Receiver<PhaseEvent>, json_output: bool) {
    loop {
        let Ok(event) = rx.recv().await else {
            break;
        };
        match event {
            PhaseEvent::PhaseStarted { phase, attempt } => {
                if attempt == 1 {
                    eprintln!("==> {phase}");
                } else {
                    eprintln!("==> {phase} (attempt {attempt})");
                }
            }
            PhaseEvent::PhaseFinished { phase, outcome } => match outcome {
                pvekube_core::PhaseOutcome::Succeeded => eprintln!("==> {phase}: done"),
                pvekube_core::PhaseOutcome::Skipped(reason) => {
                    eprintln!("==> {phase}: skipped ({reason})")
                }
                pvekube_core::PhaseOutcome::Failed(message) => {
                    eprintln!("==> {phase}: FAILED: {message}")
                }
            },
            PhaseEvent::Log { phase, line } => {
                if json_output {
                    println!("{}", serde_json::json!({"phase": phase, "line": line}));
                } else {
                    eprintln!("    {line}");
                }
            }
            PhaseEvent::RunFinished { success } => {
                if !success {
                    eprintln!("==> run failed");
                }
                break;
            }
        }
    }
}
