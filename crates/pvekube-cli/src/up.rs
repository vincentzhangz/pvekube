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

use pvekube_core::config::{ClusterConfig, SecretRef};
use pvekube_core::events::{EventBus, PhaseEvent};
use pvekube_core::phase::PhaseRunner;
use pvekube_core::state::ClusterPaths;
use pvekube_k3s::phases::{
    CreateVmsPhase, EnsureTemplatePhase, InstallK3sPhase, JoinAgentsPhase, KubeconfigPhase,
    OsPrepPhase, ProvisionContext, RusshSessionFactory, SshSessionFactory, WaitSshPhase,
};
use pvekube_proxmox::ProxmoxClient;

/// Run the provisioning pipeline for the config at `config_path`.
pub async fn run_up(config_path: &Path, state_dir: Option<&Path>, json_output: bool) -> Result<()> {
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
        auth: ssh_auth,
        known_hosts,
        connect_timeout: Duration::from_secs(15),
    });

    let context = Arc::new(ProvisionContext {
        config: config.clone(),
        plan,
        proxmox: Arc::new(proxmox),
        ssh_public_key: ssh_public_key(&config)?,
        node_timeout: Duration::from_secs(15 * 60),
        paths: paths.clone(),
    });

    // Shared VMID map: filled by CreateVmsPhase, persisted to state after.
    let vmids = Arc::new(tokio::sync::Mutex::new(BTreeMap::new()));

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
        Arc::new(InstallK3sPhase {
            ctx: Arc::clone(&context),
            factory: Arc::clone(&factory),
        }),
        Arc::new(JoinAgentsPhase {
            ctx: Arc::clone(&context),
            factory: Arc::clone(&factory),
        }),
        Arc::new(KubeconfigPhase {
            ctx: Arc::clone(&context),
            factory: Arc::clone(&factory),
        }),
    ];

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

    match result {
        Ok(()) => {
            persist_state(&mut state, &context, &vmids).await;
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
            persist_state(&mut state, &context, &vmids).await;
            pvekube_core::save_cluster_state(&paths.state, &state)?;
            Err(anyhow::anyhow!(
                "{error}\nfix the issue and re-run `pvekube up` to resume"
            ))
        }
    }
}

/// Read-only client construction for the operator machine's API handle.
fn build_proxmox_client(config: &ClusterConfig) -> Result<ProxmoxClient> {
    let secret = resolve_token_secret(&config.proxmox.token_secret)?;
    let client = ProxmoxClient::with_token_pinned(
        &config.proxmox.endpoint,
        config.proxmox.token_id.clone(),
        secret,
        config.proxmox.tls_fingerprint.as_deref(),
    )?;
    Ok(client)
}

/// Token secrets come from env, file, or (later) the OS keyring — never
/// from the config body.
fn resolve_token_secret(secret: &SecretRef) -> Result<SecretString> {
    match secret {
        SecretRef::Env { env } => {
            let value = std::env::var(env)
                .with_context(|| format!("environment variable {env} is not set"))?;
            if value.is_empty() {
                bail!("environment variable {env} is empty");
            }
            Ok(SecretString::from(value))
        }
        SecretRef::File { file } => {
            let value = std::fs::read_to_string(file)
                .with_context(|| format!("failed to read token file {}", file.display()))?;
            let trimmed = value.trim();
            if trimmed.is_empty() {
                bail!("token file {} is empty", file.display());
            }
            Ok(SecretString::from(trimmed.to_owned()))
        }
        SecretRef::Keyring { .. } => {
            bail!("keyring token storage is not available yet; use `env` or `file` for tokenSecret")
        }
    }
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
    vmids: &tokio::sync::Mutex<BTreeMap<String, u32>>,
) {
    let now = pvekube_core::rfc3339_now();
    if let Some(image) = context
        .catalog_image()
        .ok()
        .map(|image| image.checksum.to_owned())
    {
        state.template = Some(pvekube_core::TemplateRecord {
            vmid: context.plan.template_vmid,
            image_checksum: image,
            created_at: now.clone(),
        });
    }
    {
        let vmids = vmids.lock().await;
        for node in context.plan.nodes() {
            let Some(vmid) = vmids.get(&node.name).copied() else {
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
                    proxmox_node: context.target_proxmox_node(node, 0),
                },
            );
        }
    }
    for phase in ["ensure-template", "create-vms", "kubeconfig"] {
        state.record_phase(phase, now.clone());
    }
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
