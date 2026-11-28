//! Day-2 commands: `down`, `scale`, `upgrade`, `status` (Proxmox-side),
//! `doctor`, `ssh`, and `images`.

use std::io::IsTerminal;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use secrecy::SecretString;
use serde_json::json;

use pvekube_core::config::{ClusterConfig, SecretRef};
use pvekube_core::plan::{ClusterPlan, NodeRole};
use pvekube_core::state::ClusterPaths;
use pvekube_proxmox::{ProxmoxApi, ProxmoxClient};

/// Build the Proxmox client from the cluster config (env/file/keyring
/// secrets).
pub fn build_proxmox_client(config: &ClusterConfig) -> Result<ProxmoxClient> {
    let secret = crate::secrets::resolve_token_secret(&config.proxmox.token_secret)?;
    ProxmoxClient::with_token_pinned(
        &config.proxmox.endpoint,
        config.proxmox.token_id.clone(),
        secret,
        config.proxmox.tls_fingerprint.as_deref(),
    )
    .map_err(|error| anyhow::anyhow!("{error}"))
}

pub async fn load_context(
    config_path: Option<&Path>,
    state_dir: Option<&Path>,
) -> Result<(
    ClusterConfig,
    ClusterPaths,
    Arc<dyn ProxmoxApi>,
    ClusterPlan,
)> {
    let config_path = config_path.context("--config is required")?;
    let config = pvekube_core::from_path(config_path)
        .with_context(|| format!("failed to load {}", config_path.display()))?;
    let report = pvekube_core::validate(&config);
    if !report.is_ok() {
        eprintln!("{report}");
        bail!("config has validation errors");
    }
    let home = state_dir
        .map(|dir| dir.to_owned())
        .unwrap_or_else(pvekube_core::home_dir);
    let paths = ClusterPaths::new(&home, &config.cluster.name)?;
    let client: Arc<dyn ProxmoxApi> = Arc::new(build_proxmox_client(&config)?);
    let existing_agents = pvekube_core::load_cluster_state(&paths.state)
        .map(|state| state.agent_assignments())
        .unwrap_or_default();
    let plan = pvekube_core::build_plan(&config, &existing_agents)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    Ok((config, paths, client, plan))
}

/// `pvekube down`: stop and destroy VMs tagged for this cluster.
pub async fn down(
    config: &ClusterConfig,
    client: &Arc<dyn ProxmoxApi>,
    state: &pvekube_core::ClusterState,
    include_template: bool,
    yes: bool,
) -> Result<()> {
    let mut targets: Vec<(String, u32)> = Vec::new();
    for record in state.nodes.values() {
        targets.push((record.proxmox_node.clone(), record.vmid));
    }
    if include_template {
        if state.templates.is_empty() {
            targets.push((config.proxmox.nodes[0].clone(), config.template.vmid));
        } else {
            for (node, record) in &state.templates {
                targets.push((node.clone(), record.vmid));
            }
        }
    }
    if targets.is_empty() {
        println!(
            "no VMs recorded for cluster '{}'; nothing to do",
            config.cluster.name
        );
        return Ok(());
    }
    if !yes {
        println!("this will DESTROY the following VMs:");
        for (node, vmid) in &targets {
            println!("  {node}: vmid {vmid}");
        }
        anyhow::bail!("pass --yes to confirm");
    }
    for (node, vmid) in &targets {
        println!("==> destroying {node}: vmid {vmid}");
        if let Ok(upid) = client.stop_qemu(node, *vmid).await {
            let _ = client.wait_task(&upid, Duration::from_secs(300)).await;
        }
        let upid = client
            .delete_qemu(node, *vmid)
            .await
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        client
            .wait_task(&upid, Duration::from_secs(300))
            .await
            .map_err(|error| anyhow::anyhow!("{error}"))?;
    }
    println!("done");
    Ok(())
}

/// `down --purge-credentials`: delete the token, both ACLs, the user, and the
/// role the bootstrap created, then the keyring entry. Idempotent: "does not
/// exist" counts as success.
pub async fn purge_credentials(config: &ClusterConfig) -> Result<()> {
    use crate::bootstrap::{PVEKUBE_ROLE, PVEKUBE_TOKEN, PVEKUBE_TOKEN_ID, PVEKUBE_USER};

    if config.proxmox.token_id != PVEKUBE_TOKEN_ID {
        bail!(
            "refusing to purge credentials: cluster.yaml uses tokenId {:?}, which pvekube did not \
             create; run the pveum commands from `pvekube init --no-bootstrap` instead",
            config.proxmox.token_id
        );
    }

    let (user, password, totp) = admin_credentials(&config.cluster.name)?;
    let client = crate::bootstrap::ticket_login(
        &config.proxmox.endpoint,
        &user,
        password,
        config.proxmox.tls_fingerprint.as_deref(),
        totp,
    )
    .await
    .map_err(|error| anyhow::anyhow!("admin login failed: {error}"))?;

    println!("==> deleting token {PVEKUBE_TOKEN_ID}");
    ignore_missing(client.delete_token(PVEKUBE_USER, PVEKUBE_TOKEN).await)?;
    println!("==> deleting the ACLs for {PVEKUBE_USER} and {PVEKUBE_TOKEN_ID}");
    ignore_missing(client.delete_acl("/", PVEKUBE_ROLE, PVEKUBE_TOKEN_ID).await)?;
    ignore_missing(client.delete_acl("/", PVEKUBE_ROLE, PVEKUBE_USER).await)?;
    println!("==> deleting user {PVEKUBE_USER}");
    ignore_missing(client.delete_user(PVEKUBE_USER).await)?;
    println!("==> deleting role {PVEKUBE_ROLE}");
    ignore_missing(client.delete_role(PVEKUBE_ROLE).await)?;

    let entry = match &config.proxmox.token_secret {
        SecretRef::Keyring { keyring } => keyring.clone(),
        _ => config.cluster.name.clone(),
    };
    match crate::secrets::delete_token_secret(&entry) {
        Ok(()) => println!("keyring entry `{entry}` deleted"),
        Err(error) => eprintln!("warn: keyring entry `{entry}` not deleted: {error:#}"),
    }
    println!("credentials purged");
    Ok(())
}

/// Admin login for the purge: `PVE_PASSWORD`/`PVE_TOTP` when set, else a
/// masked terminal prompt. Without either (and without a TTY) the handbook
/// tells the operator what to run by hand.
fn admin_credentials(cluster: &str) -> Result<(String, SecretString, Option<SecretString>)> {
    let user = std::env::var("PVE_USER")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "root@pam".to_owned());
    let totp = std::env::var("PVE_TOTP")
        .ok()
        .filter(|value| !value.is_empty())
        .map(SecretString::from);
    if let Ok(password) = std::env::var("PVE_PASSWORD")
        && !password.is_empty()
    {
        return Ok((user, SecretString::from(password), totp));
    }
    if !std::io::stdin().is_terminal() {
        bail!(
            "purging credentials needs an admin login: set PVE_PASSWORD (and PVE_TOTP when the \
             account needs one), or run it from a terminal\n\n{}",
            crate::bootstrap::pveum_handbook(cluster)
        );
    }
    let mut terminal = ratatui::init();
    let password =
        pvekube_tui::wizard::prompt_secret(&mut terminal, &format!("Proxmox password for {user}"));
    let totp = if password.is_some() {
        pvekube_tui::wizard::prompt_secret(&mut terminal, "TOTP code (Enter to skip)")
    } else {
        None
    };
    ratatui::restore();
    match password {
        Some(password) if !password.is_empty() => Ok((
            user,
            SecretString::from(password.to_string()),
            totp.filter(|code| !code.is_empty())
                .map(|code| SecretString::from(code.to_string())),
        )),
        _ => bail!("cancelled"),
    }
}

fn ignore_missing(result: Result<(), pvekube_proxmox::ProxmoxError>) -> Result<()> {
    match result {
        Ok(()) => Ok(()),
        Err(error) if is_missing(&error) => Ok(()),
        Err(error) => Err(anyhow::anyhow!("{error}")),
    }
}

/// PVE answers 400/404 with "does not exist" for objects that are already
/// gone.
fn is_missing(error: &pvekube_proxmox::ProxmoxError) -> bool {
    let text = error.to_string().to_ascii_lowercase();
    text.contains("does not exist") || text.contains("no such") || text.contains("404")
}

/// `pvekube scale --add N`: bump `agents.count` in cluster.yaml, snapshot
/// the old config, and show the plan delta. Reconciliation is `up`.
pub fn scale_add(
    config_path: &Path,
    paths: &ClusterPaths,
    count: u16,
    identity: &pvekube_core::WriterIdentity,
) -> Result<()> {
    let mut config = pvekube_core::from_path(config_path)
        .with_context(|| format!("failed to load {}", config_path.display()))?;
    let old_count = config.agents.count.unwrap_or(0);
    let new_count = old_count + count;
    config.agents.count = Some(new_count);
    let report =
        pvekube_core::write_cluster_config(config_path, &paths.history_dir, &mut config, identity)?;
    println!("agents: {old_count} → {new_count}");
    println!("config hash: {}", report.content_hash);
    println!(
        "run `pvekube plan -c {}` to preview, then `pvekube up -c {}` to create them",
        config_path.display(),
        config_path.display()
    );
    Ok(())
}

/// `pvekube scale --remove NAME`: drain the agent and destroy its VM.
pub async fn scale_remove(
    config: &ClusterConfig,
    client: &Arc<dyn ProxmoxApi>,
    state: &mut pvekube_core::ClusterState,
    paths: &ClusterPaths,
    node_name: &str,
    yes: bool,
) -> Result<()> {
    let Some(record) = state.nodes.get(node_name).cloned() else {
        bail!("node {node_name} is not recorded in this cluster's state");
    };
    if !yes {
        println!(
            "this will drain and DESTROY {node_name} (vmid {} on {}); pass --yes to confirm",
            record.vmid, record.proxmox_node
        );
        return Ok(());
    }
    // Drain via the cluster's own kubectl through an SSH session is the
    // same trick `upgrade` uses; here we do it through the node itself.
    let session = connect_to(config, &record.ip.to_string()).await?;
    let drain = session
        .exec(&format!(
            "sudo -n k3s kubectl drain {node_name} --ignore-daemonsets --delete-emptydir-data --force"
        ))
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    if !drain.success() {
        bail!("drain failed: {}", drain.stderr);
    }
    println!("==> destroying {node_name}");
    if let Ok(upid) = client.stop_qemu(&record.proxmox_node, record.vmid).await {
        let _ = client.wait_task(&upid, Duration::from_secs(300)).await;
    }
    let upid = client
        .delete_qemu(&record.proxmox_node, record.vmid)
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    client
        .wait_task(&upid, Duration::from_secs(300))
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;

    // Remove the node record from k8s and from state.
    let delete = session
        .exec(&format!("sudo -n k3s kubectl delete node {node_name}"))
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    if !delete.success() {
        println!("warn kubectl delete node: {}", delete.stderr);
    }
    state.nodes.remove(node_name);
    pvekube_core::save_cluster_state(&paths.state, state)?;
    println!("done (config still lists it — remove the agent entry from cluster.yaml)");
    Ok(())
}

async fn connect_to(
    config: &ClusterConfig,
    host: &str,
) -> Result<Box<dyn pvekube_ssh::RemoteExec>, anyhow::Error> {
    let auth = crate::up::build_ssh_auth(config)?;
    let (session, _) = pvekube_ssh::SshSession::connect(pvekube_ssh::ConnectOptions {
        target: pvekube_ssh::SshTarget::new(config.ssh.user.clone(), host.to_owned(), 22),
        auth,
        known_hosts: pvekube_ssh::KnownHosts::at(pvekube_core::home_dir().join("known_hosts")),
        connect_timeout: Duration::from_secs(15),
    })
    .await
    .map_err(|error| anyhow::anyhow!("{error}"))?;
    Ok(Box::new(session))
}

/// `pvekube status --json`: VM ownership and cluster state summary.
pub fn status_summary(
    config: &ClusterConfig,
    state: &pvekube_core::ClusterState,
    json_output: bool,
) {
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "cluster": &config.cluster.name,
                "templates": &state.templates,
                "nodes": &state.nodes,
                "convergedPhases": state.phases.keys().collect::<Vec<_>>(),
                "apiEndpoint": &state.api_endpoint,
            }))
            .expect("state is JSON-serializable")
        );
    } else {
        println!("cluster: {}", config.cluster.name);
        if state.templates.is_empty() {
            println!("template: not built");
        } else {
            for (node, record) in &state.templates {
                println!(
                    "template: vmid {} on {node} (built from {}, {})",
                    record.vmid,
                    &record.image_checksum[..12.min(record.image_checksum.len())],
                    record.created_at
                );
            }
        }
        println!("nodes:");
        for (name, record) in &state.nodes {
            println!(
                "  {name:<22} vmid {} @ {}",
                record.vmid, record.proxmox_node
            );
        }
        if let Some(endpoint) = &state.api_endpoint {
            println!("api endpoint: {endpoint}");
        }
    }
}

/// `pvekube doctor`: local environment checks, exit non-zero on problems.
pub async fn doctor(config: Option<&ClusterConfig>, home: &Path) -> Result<()> {
    let mut failures = 0;

    // 1. Home directory layout
    match std::fs::metadata(home) {
        Ok(meta) if meta.is_dir() => println!("ok   state dir {}", home.display()),
        Ok(_) => {
            eprintln!("fail state dir {} is not a directory", home.display());
            failures += 1;
        }
        Err(_) => println!("warn state dir {} does not exist yet", home.display()),
    }

    // 2. Toolchain + pinned versions
    println!(
        "ok   pvekube {} ({})",
        env!("CARGO_PKG_VERSION"),
        option_env!("PVEKUBE_GIT_COMMIT").unwrap_or("unknown")
    );

    // 3. Per-cluster checks when a config is loaded
    if let Some(config) = config {
        // Token secret resolvable?
        match &config.proxmox.token_secret {
            SecretRef::Env { env } => match std::env::var(env) {
                Ok(value) if !value.is_empty() => println!("ok   token env {env} is set"),
                _ => {
                    eprintln!("fail token env {env} is not set or empty");
                    failures += 1;
                }
            },
            SecretRef::File { file } => match std::fs::read_to_string(file) {
                Ok(value) if !value.trim().is_empty() => {
                    println!("ok   token file {}", file.display())
                }
                _ => {
                    eprintln!("fail token file {} missing or empty", file.display());
                    failures += 1;
                }
            },
            SecretRef::Keyring { keyring } => match crate::secrets::read_token_secret(keyring) {
                Ok(_) => println!(
                    "ok   keyring entry {keyring} (service {})",
                    crate::bootstrap::KEYRING_SERVICE
                ),
                Err(error) => {
                    eprintln!("fail keyring entry {keyring}: {error:#}");
                    failures += 1;
                }
            },
        }

        // SSH key readable + fingerprint matches?
        let key = shellexpand(&config.ssh.private_key_file);
        match pvekube_ssh::load_private_key(&key, None) {
            Ok(loaded) => {
                println!("ok   ssh key {} ({})", key.display(), loaded.fingerprint);
                if let Some(stored) = &config.ssh.fingerprint
                    && !pvekube_ssh::fingerprints_match(stored, &loaded.fingerprint)
                {
                    eprintln!("fail ssh fingerprint changed (config: {stored})");
                    failures += 1;
                }
            }
            Err(error) => {
                eprintln!("fail ssh key {}: {error}", key.display());
                failures += 1;
            }
        }

        // Proxmox reachable + token works?
        match build_proxmox_client(config) {
            Ok(client) => match client.version().await {
                Ok(version) => println!(
                    "ok   proxmox {} (version {})",
                    config.proxmox.endpoint,
                    version.version.as_deref().unwrap_or("unknown")
                ),
                Err(error) => {
                    eprintln!("fail proxmox {}: {error}", config.proxmox.endpoint);
                    failures += 1;
                }
            },
            Err(error) => {
                eprintln!("fail proxmox client: {error}");
                failures += 1;
            }
        }

        // Guest OS catalog status
        if let Some(image) = pvekube_core::catalog::os_image(&config.os.distro, &config.os.version)
        {
            println!(
                "ok   guest OS {} {} ({})",
                config.os.distro.as_str(),
                config.os.version,
                match image.status {
                    pvekube_core::catalog::SupportStatus::Supported => "supported",
                    pvekube_core::catalog::SupportStatus::Experimental => "experimental",
                    pvekube_core::catalog::SupportStatus::Eol => "EOL",
                }
            );
        } else {
            eprintln!(
                "fail guest OS {} {} not in catalog",
                config.os.distro.as_str(),
                config.os.version
            );
            failures += 1;
        }
    }

    if failures > 0 {
        bail!("{failures} doctor check(s) failed");
    }
    Ok(())
}

fn shellexpand(path: &Path) -> std::path::PathBuf {
    if let Ok(rest) = path.strip_prefix("~")
        && let Some(home) = std::env::home_dir()
    {
        return home.join(rest);
    }
    path.to_owned()
}

/// `pvekube images list` without a config: the embedded OS catalog.
pub fn images_catalog(json_output: bool) {
    if json_output {
        let entries: Vec<serde_json::Value> = pvekube_core::catalog::OS_CATALOG
            .iter()
            .map(|image| {
                serde_json::json!({
                    "distro": image.distro.as_str(),
                    "version": image.version,
                    "status": match image.status {
                        pvekube_core::catalog::SupportStatus::Supported => "supported",
                        pvekube_core::catalog::SupportStatus::Experimental => "experimental",
                        pvekube_core::catalog::SupportStatus::Eol => "eol",
                    },
                    "amd64Image": image.amd64.map(|img| img.url),
                    "arm64Image": image.arm64.map(|img| img.url),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({ "images": entries }))
                .expect("catalog is JSON-serializable")
        );
    } else {
        let (distro, version, status, pinned) = ("DISTRO", "VERSION", "STATUS", "PINNED IMAGES");
        println!("{distro:<12} {version:<8} {status:<12} {pinned}");
        for image in pvekube_core::catalog::OS_CATALOG {
            let status = match image.status {
                pvekube_core::catalog::SupportStatus::Supported => "supported",
                pvekube_core::catalog::SupportStatus::Experimental => "experimental",
                pvekube_core::catalog::SupportStatus::Eol => "eol",
            };
            let pinned = match (image.amd64, image.arm64) {
                (Some(_), Some(_)) => "amd64 + arm64",
                (Some(_), None) => "amd64",
                (None, Some(_)) => "arm64",
                (None, None) => "-",
            };
            println!(
                "{:<12} {:<8} {:<12} {}",
                image.distro.as_str(),
                image.version,
                status,
                pinned
            );
        }
    }
}

/// `pvekube images list [--config]`: the catalog plus, with a config, the
/// golden templates recorded for the cluster and their drift state.
pub async fn images_list(
    json_output: bool,
    config_path: Option<&Path>,
    state_dir: Option<&Path>,
) -> Result<()> {
    let Some(config_path) = config_path else {
        images_catalog(json_output);
        return Ok(());
    };
    let config = pvekube_core::from_path(config_path)
        .with_context(|| format!("failed to load {}", config_path.display()))?;
    let home = state_dir
        .map(|dir| dir.to_owned())
        .unwrap_or_else(pvekube_core::home_dir);
    let paths = ClusterPaths::new(&home, &config.cluster.name)?;
    let state = pvekube_core::load_cluster_state(&paths.state)?;
    let current = pvekube_k3s::phases::resolve_image_source(&config, None)
        .ok()
        .map(|source| source.checksum12().to_owned());

    // Drift needs one live read per template; an unreachable Proxmox must
    // not fail the listing.
    let client = build_proxmox_client(&config).ok();
    let mut rows = Vec::new();
    for (node, record) in &state.templates {
        let built_from = pvekube_k3s::params::checksum12(&record.image_checksum).to_owned();
        let (tag, stale) = match &client {
            Some(client) => match client.qemu_config(node, record.vmid).await {
                Ok(vm) => {
                    let tag = vm
                        .tag_list()
                        .into_iter()
                        .find_map(|tag| tag.strip_prefix("image=").map(str::to_owned));
                    let stale = match (&tag, &current) {
                        (Some(tag), Some(current)) => tag != current,
                        _ => false,
                    };
                    (tag, Some(stale))
                }
                Err(_) => (None, None),
            },
            None => (None, None),
        };
        rows.push(json!({
            "node": node,
            "vmid": record.vmid,
            "builtFrom": built_from,
            "createdAt": record.created_at,
            "tag": tag,
            "stale": stale,
        }));
    }

    if json_output {
        let catalog: Vec<serde_json::Value> = pvekube_core::catalog::OS_CATALOG
            .iter()
            .map(|image| {
                json!({
                    "distro": image.distro.as_str(),
                    "version": image.version,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "cluster": &config.cluster.name,
                "images": catalog,
                "templates": rows,
            }))
            .expect("image listing is JSON-serializable")
        );
        return Ok(());
    }

    images_catalog(false);
    if rows.is_empty() {
        println!(
            "\ntemplates: none recorded for cluster '{}'",
            config.cluster.name
        );
        return Ok(());
    }
    println!("\ntemplates (cluster {}):", config.cluster.name);
    for row in &rows {
        let node = row["node"].as_str().unwrap_or("-");
        let vmid = row["vmid"].as_u64().unwrap_or_default();
        let built_from = row["builtFrom"].as_str().unwrap_or("-");
        let created_at = row["createdAt"].as_str().unwrap_or("-");
        let note = match row["stale"].as_bool() {
            Some(true) => format!(
                "stale (tag image={}, now {})",
                row["tag"].as_str().unwrap_or("-"),
                current.as_deref().unwrap_or("-")
            ),
            Some(false) => "current".to_owned(),
            None => "unavailable".to_owned(),
        };
        println!("  {node:<12} vmid {vmid:<6} built from {built_from} ({created_at})  {note}");
    }
    Ok(())
}

/// `pvekube images pull`: build the golden templates (and nothing else).
pub async fn images_pull(
    config_path: &Path,
    state_dir: Option<&Path>,
    image_file: Option<std::path::PathBuf>,
) -> Result<()> {
    let mut run = crate::up::build_template_context(config_path, state_dir, image_file)?;
    let context = Arc::clone(&run.context);
    crate::up::run_phases(
        vec![Arc::new(pvekube_k3s::phases::EnsureTemplatePhase {
            ctx: context,
        })],
        false,
    )
    .await?;
    crate::up::record_templates(&mut run.state, &run.context);
    pvekube_core::save_cluster_state(&run.paths.state, &run.state)?;
    println!("templates are up to date");
    Ok(())
}

/// `pvekube images rebuild --yes`: destroy every recorded golden template and
/// build it again from the current image source.
pub async fn images_rebuild(
    config_path: &Path,
    state_dir: Option<&Path>,
    image_file: Option<std::path::PathBuf>,
    yes: bool,
) -> Result<()> {
    let mut run = crate::up::build_template_context(config_path, state_dir, image_file)?;
    let recorded: Vec<(String, pvekube_core::TemplateRecord)> = run
        .state
        .templates
        .iter()
        .map(|(node, record)| (node.clone(), record.clone()))
        .collect();
    if recorded.is_empty() {
        println!(
            "no golden template recorded for cluster '{}'; nothing to rebuild",
            run.context.config.cluster.name
        );
        return Ok(());
    }
    if !yes {
        println!("this will DESTROY and rebuild:");
        for (node, record) in &recorded {
            println!("  {node}: vmid {}", record.vmid);
        }
        bail!("pass --yes to confirm");
    }

    for (node, record) in &recorded {
        println!("==> removing template {} on {node}", record.vmid);
        if run
            .context
            .proxmox
            .qemu_config(node, record.vmid)
            .await
            .is_ok()
        {
            if let Ok(upid) = run.context.proxmox.stop_qemu(node, record.vmid).await {
                let _ = run
                    .context
                    .proxmox
                    .wait_task(&upid, run.context.node_timeout)
                    .await;
            }
            let upid = run
                .context
                .proxmox
                .delete_qemu(node, record.vmid)
                .await
                .map_err(|error| anyhow::anyhow!("{error}"))?;
            run.context
                .proxmox
                .wait_task(&upid, run.context.node_timeout)
                .await
                .map_err(|error| anyhow::anyhow!("{error}"))?;
        }
        run.state.templates.remove(node);
    }

    let context = Arc::clone(&run.context);
    crate::up::run_phases(
        vec![Arc::new(pvekube_k3s::phases::EnsureTemplatePhase {
            ctx: context,
        })],
        false,
    )
    .await?;
    crate::up::record_templates(&mut run.state, &run.context);
    pvekube_core::save_cluster_state(&run.paths.state, &run.state)?;
    println!("templates rebuilt");
    Ok(())
}
/// `pvekube ssh <node>`: launch the system ssh with the cluster key.
pub fn ssh_to_node(config: &ClusterConfig, node_name: &str) -> Result<()> {
    let plan = pvekube_core::build_plan(config, &Default::default())
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let node = plan
        .nodes()
        .find(|node| node.name == node_name)
        .context("no such node in the plan")?;
    let key = shellexpand(&config.ssh.private_key_file);
    let status = std::process::Command::new("ssh")
        .arg("-i")
        .arg(&key)
        .arg("-o")
        .arg("IdentitiesOnly=yes")
        .arg("-o")
        .arg("StrictHostKeyChecking=accept-new")
        .arg(format!("{}@{}", config.ssh.user, node.ip.addr()))
        .status()
        .context("failed to launch ssh")?;
    if status.success() {
        Ok(())
    } else {
        bail!("ssh exited with {status}");
    }
}

/// `pvekube upgrade`: sequentially drain, re-install the pinned k3s
/// binary, and restart each node (server-first, then agents).
pub async fn upgrade(
    config: &ClusterConfig,
    paths: &ClusterPaths,
    known_hosts: &Path,
    auth: pvekube_ssh::SshAuth,
    yes: bool,
) -> Result<()> {
    if !yes {
        anyhow::bail!(
            "this performs a rolling k3s upgrade to {}; pass --yes to confirm",
            config.cluster.k3s_version
        );
    }
    let existing_agents = pvekube_core::load_cluster_state(&paths.state)
        .map(|state| state.agent_assignments())
        .unwrap_or_default();
    let plan = pvekube_core::build_plan(config, &existing_agents)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let version = &config.cluster.k3s_version;
    let arch = config.os.arch;
    let download = pvekube_k3s::params::k3s_download_url(version, arch);
    let checksums = format!(
        "https://github.com/k3s-io/k3s/releases/download/{version}/{}",
        pvekube_k3s::params::k3s_checksum_asset(arch)
    );
    let asset = pvekube_k3s::params::k3s_asset_name(arch);

    let factory: Arc<dyn pvekube_k3s::phases::SshSessionFactory> =
        Arc::new(pvekube_k3s::phases::RusshSessionFactory {
            user: config.ssh.user.clone(),
            auth,
            known_hosts: pvekube_ssh::KnownHosts::at(known_hosts),
            connect_timeout: Duration::from_secs(15),
        });

    let nodes: Vec<&pvekube_core::ResolvedNode> =
        plan.servers.iter().chain(plan.agents.iter()).collect();
    for node in nodes {
        println!("==> upgrading {} to {version}", node.name);
        let session = factory
            .connect(node)
            .await
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        // Drain (agents only; the API moves off servers via the VIP).
        let is_server = node.role == NodeRole::Server;
        if !is_server {
            let drain = pvekube_k3s::params::k3s_node_ready_command(&node.name);
            let _ = drain;
            let _ = session
                .exec(&format!(
                    "sudo -n k3s kubectl drain {} --ignore-daemonsets --delete-emptydir-data --force",
                    node.name
                ))
                .await
                .map_err(|error| anyhow::anyhow!("{error}"))?;
        }
        for command in
            pvekube_k3s::params::k3s_install_commands(config, &download, &checksums, asset)
        {
            let output = session
                .exec(&command)
                .await
                .map_err(|error| anyhow::anyhow!("{error}"))?;
            if !output.success() {
                bail!("{} failed: {}", command, output.stderr);
            }
        }
        let restart = session
            .exec("sudo -n systemctl restart k3s")
            .await
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        if !restart.success() {
            bail!("restart failed: {}", restart.stderr);
        }
        if !is_server {
            let uncordon = session
                .exec(&format!("sudo -n k3s kubectl uncordon {}", node.name))
                .await
                .map_err(|error| anyhow::anyhow!("{error}"))?;
            if !uncordon.success() {
                bail!("uncordon failed: {}", uncordon.stderr);
            }
        }
        println!("==> {} upgraded", node.name);
    }
    println!("rolling upgrade complete");
    Ok(())
}
