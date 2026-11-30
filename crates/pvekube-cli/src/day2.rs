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
use pvekube_core::plan::ClusterPlan;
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
    orphans: bool,
    dry_run: bool,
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

    // `--orphans` adds VMs that carry this cluster's tags but are not in
    // state (state lost, or a half-finished run).
    let mut strays = Vec::new();
    if orphans {
        let listed = client
            .list_cluster_vms()
            .await
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        strays = down_orphans(&listed, state, &config.cluster.name, include_template);
        if !strays.is_empty() {
            println!(
                "orphan VMs (tagged pvekube, {}):",
                pvekube_k3s::params::cluster_tag(&config.cluster.name)
            );
            for vm in &strays {
                println!("  {:<24} vmid {} on {}", vm.name, vm.vmid, vm.node);
            }
        }
        let found: std::collections::BTreeSet<u32> = listed.iter().map(|vm| vm.vmid).collect();
        let missing: Vec<u32> = targets
            .iter()
            .map(|(_, vmid)| *vmid)
            .filter(|vmid| !found.contains(vmid))
            .collect();
        if !missing.is_empty() {
            println!("recorded but not present in Proxmox: {missing:?}");
        }
    }

    if targets.is_empty() && strays.is_empty() {
        println!(
            "no VMs recorded for cluster '{}'; nothing to do",
            config.cluster.name
        );
        return Ok(());
    }
    if !yes {
        if !dry_run {
            println!("this will DESTROY the following VMs:");
            for (node, vmid) in &targets {
                println!("  {node}: vmid {vmid}");
            }
            for vm in &strays {
                println!("  {}: vmid {}", vm.node, vm.vmid);
            }
        }
        anyhow::bail!("pass --yes to confirm");
    }
    if dry_run {
        return Ok(());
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
    for vm in &strays {
        println!(
            "==> destroying orphan {} (vmid {} on {})",
            vm.name, vm.vmid, vm.node
        );
        if let Ok(upid) = client.stop_qemu(&vm.node, vm.vmid).await {
            let _ = client.wait_task(&upid, Duration::from_secs(300)).await;
        }
        let upid = client
            .delete_qemu(&vm.node, vm.vmid)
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

/// VMs tagged for this cluster (and `pvekube`) that state does not know
/// about; golden templates count only with `include_templates`.
pub(crate) fn down_orphans(
    listed: &[pvekube_proxmox::types::ClusterVm],
    state: &pvekube_core::ClusterState,
    cluster: &str,
    include_templates: bool,
) -> Vec<pvekube_proxmox::types::ClusterVm> {
    let recorded: std::collections::BTreeSet<u32> = state
        .nodes
        .values()
        .map(|record| record.vmid)
        .chain(state.templates.values().map(|record| record.vmid))
        .collect();
    let cluster_tag = pvekube_k3s::params::cluster_tag(cluster);
    listed
        .iter()
        .filter(|vm| vm.tags.iter().any(|tag| tag == "pvekube"))
        .filter(|vm| vm.tags.iter().any(|tag| tag == &cluster_tag))
        .filter(|vm| !recorded.contains(&vm.vmid))
        .filter(|vm| {
            include_templates
                || !(vm.template
                    || vm
                        .tags
                        .iter()
                        .any(|tag| tag == pvekube_k3s::params::TEMPLATE_ROLE_TAG))
        })
        .cloned()
        .collect()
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
pub(crate) fn admin_credentials(
    cluster: &str,
) -> Result<(String, SecretString, Option<SecretString>)> {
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

/// Parse one `--add-servers` spec:
/// `name=…,ip=…[,proxmoxNode=…][,cpu=…][,memoryMiB=…][,diskGiB=…]`.
pub fn parse_server_spec(spec: &str) -> Result<pvekube_core::config::ServerNode, String> {
    use pvekube_core::config::ServerNode;

    let mut name = String::new();
    let mut ip: Option<ipnet::IpNet> = None;
    let mut node = ServerNode {
        name: String::new(),
        ip: "0.0.0.0/32".parse().expect("valid placeholder"),
        dns: None,
        proxmox_node: None,
        cpu: None,
        memory_mib: None,
        disk_gib: None,
        vmid: None,
    };
    for part in spec.split(',') {
        let Some((key, value)) = part.split_once('=') else {
            return Err(format!("expected key=value, found {part:?}"));
        };
        let value = value.trim();
        match key.trim() {
            "name" => name = value.to_owned(),
            "ip" => {
                ip = Some(
                    value
                        .parse()
                        .map_err(|error| format!("invalid ip {value:?}: {error}"))?,
                )
            }
            "proxmoxNode" => node.proxmox_node = Some(value.to_owned()),
            "cpu" => {
                node.cpu = Some(
                    value
                        .parse()
                        .map_err(|error| format!("invalid cpu {value:?}: {error}"))?,
                )
            }
            "memoryMiB" => {
                node.memory_mib = Some(
                    value
                        .parse()
                        .map_err(|error| format!("invalid memoryMiB {value:?}: {error}"))?,
                )
            }
            "diskGiB" => {
                node.disk_gib = Some(
                    value
                        .parse()
                        .map_err(|error| format!("invalid diskGiB {value:?}: {error}"))?,
                )
            }
            other => {
                return Err(format!(
                    "unknown key {other:?}; accepted: name, ip, proxmoxNode, cpu, memoryMiB, diskGiB"
                ));
            }
        }
    }
    if name.is_empty() {
        return Err("name=… is required".to_owned());
    }
    let Some(ip) = ip else {
        return Err("ip=… is required".to_owned());
    };
    node.name = name;
    node.ip = ip;
    Ok(node)
}

/// Odd server count is a hard requirement of embedded etcd.
fn check_server_count(total: usize) -> Result<()> {
    if total == 0 || total.is_multiple_of(2) {
        bail!("server count must stay odd (1, 3, 5, …); it would be {total}");
    }
    Ok(())
}

/// `pvekube scale --add-servers`: append server nodes, validate the candidate
/// config, and write it (the VMs themselves are created by `up`).
pub fn scale_add_servers(
    config_path: &Path,
    paths: &ClusterPaths,
    specs: &[String],
    identity: &pvekube_core::WriterIdentity,
) -> Result<()> {
    let mut config = pvekube_core::from_path(config_path)
        .with_context(|| format!("failed to load {}", config_path.display()))?;
    let mut added = Vec::new();
    for spec in specs {
        let node = parse_server_spec(spec)
            .map_err(|error| anyhow::anyhow!("--add-servers {spec:?}: {error}"))?;
        if config
            .servers
            .nodes
            .iter()
            .chain(added.iter())
            .any(|existing| existing.name == node.name)
        {
            bail!("a server named {:?} already exists", node.name);
        }
        added.push(node);
    }
    if added.is_empty() {
        bail!("--add-servers needs at least one spec");
    }
    let before = config.servers.nodes.len();
    config.servers.nodes.extend(added.iter().cloned());
    check_server_count(config.servers.nodes.len())?;

    let report = pvekube_core::validate(&config);
    if !report.is_ok() {
        eprintln!("{report}");
        bail!("the resulting config has validation errors; nothing was written");
    }
    let written =
        pvekube_core::write_cluster_config(config_path, &paths.history_dir, &mut config, identity)?;
    for node in &added {
        println!("server {} ({}) added", node.name, node.ip);
    }
    println!("servers: {before} → {}", before + added.len());
    println!("config hash: {}", written.content_hash);
    println!(
        "run `pvekube plan -c {}` to preview, then `pvekube up -c {}` to create them",
        config_path.display(),
        config_path.display()
    );
    Ok(())
}

/// `pvekube scale --remove-servers`: retire etcd members and destroy their
/// VMs, leaving an odd-sized cluster behind.
pub async fn scale_remove_servers(
    config: &ClusterConfig,
    client: &Arc<dyn ProxmoxApi>,
    state: &mut pvekube_core::ClusterState,
    paths: &ClusterPaths,
    names: &[String],
    auth: pvekube_ssh::SshAuth,
    yes: bool,
) -> Result<()> {
    if names.is_empty() {
        bail!("--remove-servers needs at least one node name");
    }
    let plan = pvekube_core::build_plan(config, &state.agent_assignments())
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    for name in names {
        if !config.servers.nodes.iter().any(|node| &node.name == name) {
            bail!("server {name} is not listed in servers.nodes");
        }
    }
    let remaining = config.servers.nodes.len() - names.len();
    check_server_count(remaining)?;

    let survivors: Vec<&pvekube_core::ResolvedNode> = plan
        .servers
        .iter()
        .filter(|node| !names.contains(&node.name))
        .collect();
    let survivor = *survivors
        .first()
        .context("no server survives the removal")?;

    let factory: Arc<dyn pvekube_k3s::phases::SshSessionFactory> =
        Arc::new(pvekube_k3s::phases::RusshSessionFactory {
            user: config.ssh.user.clone(),
            auth,
            known_hosts: pvekube_ssh::KnownHosts::at(pvekube_core::home_dir().join("known_hosts")),
            connect_timeout: Duration::from_secs(15),
        });
    let survivor_session = factory
        .connect(survivor)
        .await
        .map_err(|error| anyhow::anyhow!("ssh to {} failed: {error}", survivor.name))?;

    // Refuse to shrink an unhealthy etcd: losing a member then is data loss.
    let health = survivor_session
        .exec(pvekube_k3s::params::ETCD_HEALTH_COMMAND)
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    if !health.success() {
        bail!(
            "etcd is not healthy on {}; fix the cluster first\n  {}\n  {}",
            survivor.name,
            pvekube_k3s::params::ETCD_HEALTH_COMMAND,
            health.stderr.trim()
        );
    }

    println!(
        "this will retire {} and destroy their VMs:",
        names.join(", ")
    );
    for name in names {
        let node = plan
            .servers
            .iter()
            .find(|node| &node.name == name)
            .with_context(|| format!("server {name} resolves to no node"))?;
        println!("  {name} ({})", node.ip.addr());
    }
    if !yes {
        bail!("pass --yes to proceed");
    }

    for name in names {
        let node = plan
            .servers
            .iter()
            .find(|node| &node.name == name)
            .with_context(|| format!("server {name} resolves to no node"))?
            .clone();
        println!("==> retiring {}", node.name);
        let session = factory
            .connect(&node)
            .await
            .map_err(|error| anyhow::anyhow!("ssh to {} failed: {error}", node.name))?;
        run_checked(&*session, "sudo -n systemctl stop k3s").await?;
        run_checked(&*session, "sudo -n systemctl disable k3s").await?;

        let listing = run_checked(
            &*survivor_session,
            pvekube_k3s::params::ETCD_MEMBER_LIST_JSON,
        )
        .await?;
        let member = etcd_member_id(&listing, &node.name)?;
        println!("==> removing etcd member {member} ({})", node.name);
        run_checked(
            &*survivor_session,
            &pvekube_k3s::params::etcd_member_remove_command(&member),
        )
        .await?;
        run_checked(
            &*survivor_session,
            &format!("sudo -n k3s kubectl delete node {}", node.name),
        )
        .await?;

        let Some(record) = state.nodes.get(&node.name).cloned() else {
            println!("warn {} has no recorded VM; nothing to destroy", node.name);
            continue;
        };
        println!("==> destroying vmid {}", record.vmid);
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
        state.nodes.remove(&node.name);
    }

    let mut updated = config.clone();
    updated
        .servers
        .nodes
        .retain(|node| !names.contains(&node.name));
    let identity = pvekube_core::WriterIdentity {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        commit: option_env!("PVEKUBE_GIT_COMMIT").map(str::to_owned),
    };
    let written = pvekube_core::write_cluster_config(
        &paths.config,
        &paths.history_dir,
        &mut updated,
        &identity,
    )?;
    pvekube_core::save_cluster_state(&paths.state, state)?;
    println!(
        "servers: {} → {remaining}; config hash {}",
        config.servers.nodes.len(),
        written.content_hash
    );

    let health = survivor_session
        .exec(pvekube_k3s::params::ETCD_HEALTH_COMMAND)
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    if health.success() {
        println!("etcd is healthy after the removal");
    } else {
        println!(
            "warn etcd health after the removal: {}",
            health.stderr.trim()
        );
    }
    Ok(())
}

/// etcd member id of a named member from `etcdctl member list -w json`.
fn etcd_member_id(listing: &str, node_name: &str) -> Result<String> {
    let value: serde_json::Value = serde_json::from_str(listing)
        .with_context(|| format!("etcdctl member list returned invalid JSON: {listing}"))?;
    let members = value
        .get("members")
        .and_then(|members| members.as_array())
        .context("etcdctl member list returned no members")?;
    let member = members
        .iter()
        .find(|member| member.get("name").and_then(|name| name.as_str()) == Some(node_name))
        .with_context(|| format!("{node_name} is not an etcd member"))?;
    match member.get("id") {
        Some(serde_json::Value::Number(id)) => Ok(id.to_string()),
        Some(serde_json::Value::String(id)) => Ok(id.clone()),
        other => bail!("etcd member has an unusable id: {other:?}"),
    }
}

/// Run a command on a node and fail with its stderr when it does not succeed.
async fn run_checked(session: &dyn pvekube_ssh::RemoteExec, command: &str) -> Result<String> {
    let output = session
        .exec(command)
        .await
        .map_err(|error| anyhow::anyhow!("ssh exec failed ({command}): {error}"))?;
    if !output.success() {
        bail!(
            "command failed ({}): {command}\n{}",
            output.exit_code,
            output.stderr.trim()
        );
    }
    Ok(output.stdout)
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
    let auth = crate::keyload::load_cluster_key(config).await?;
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
        match crate::keyload::load_key_with_env_passphrase(&key) {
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
                        .find_map(|tag| {
                            tag.strip_prefix(pvekube_k3s::params::IMAGE_TAG_PREFIX)
                                .map(str::to_owned)
                        });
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
    password_auth: bool,
) -> Result<()> {
    let mut run =
        crate::up::build_template_context(config_path, state_dir, image_file, password_auth)
            .await?;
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
    password_auth: bool,
) -> Result<()> {
    let mut run =
        crate::up::build_template_context(config_path, state_dir, image_file, password_auth)
            .await?;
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
/// `pvekube k9s`: launch k9s against the cluster's stored kubeconfig.
pub fn launch_k9s(
    config: &ClusterConfig,
    state_dir: Option<&Path>,
    context: Option<&str>,
) -> Result<()> {
    let home = state_dir
        .map(|dir| dir.to_owned())
        .unwrap_or_else(pvekube_core::home_dir);
    let paths = ClusterPaths::new(&home, &config.cluster.name)?;
    if !paths.kubeconfig.exists() {
        bail!(
            "no stored kubeconfig at {}; run `pvekube up` or `pvekube kubeconfig --refetch` first",
            paths.kubeconfig.display()
        );
    }
    let Some(k9s) = which("k9s") else {
        bail!("k9s is not installed (optional dependency): https://k9scli.io/installation");
    };
    let context = context.unwrap_or(&config.cluster.name);
    let mut command = std::process::Command::new(k9s);
    command
        .arg("--kubeconfig")
        .arg(&paths.kubeconfig)
        .arg("--context")
        .arg(context);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        // k9s replaces this process; it only returns on failure.
        let error = command.exec();
        Err(anyhow::anyhow!("failed to launch k9s: {error}"))
    }
    #[cfg(not(unix))]
    {
        let status = command.status().context("failed to launch k9s")?;
        if status.success() {
            Ok(())
        } else {
            bail!("k9s exited with {status}");
        }
    }
}

/// PATH scan for an optional external binary.
fn which(binary: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(binary))
        .find(|candidate| candidate.is_file())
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

/// `pvekube upgrade`: pre-flight the cluster, then roll the pinned k3s
/// binary out server-first, waiting for Ready and etcd health between nodes.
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
    let version = config.cluster.k3s_version.clone();
    let arch = config.os.arch;
    let download = pvekube_k3s::params::k3s_download_url(&version, arch);
    let checksums = format!(
        "https://github.com/k3s-io/k3s/releases/download/{version}/{}",
        pvekube_k3s::params::k3s_checksum_asset(arch)
    );
    let asset = pvekube_k3s::params::k3s_asset_name(arch);
    let install = pvekube_k3s::params::k3s_install_commands(config, &download, &checksums, asset);

    let factory: Arc<dyn pvekube_k3s::phases::SshSessionFactory> =
        Arc::new(pvekube_k3s::phases::RusshSessionFactory {
            user: config.ssh.user.clone(),
            auth,
            known_hosts: pvekube_ssh::KnownHosts::at(known_hosts),
            connect_timeout: Duration::from_secs(15),
        });

    let seed = plan
        .servers
        .first()
        .context("no servers in the plan")?
        .clone();
    let seed_session = factory
        .connect(&seed)
        .await
        .map_err(|error| anyhow::anyhow!("ssh to {} failed: {error}", seed.name))?;

    // Pre-flight: a roll must start from a healthy, uniform cluster.
    let installed = upgrade_preflight(&factory, &plan, &*seed_session).await?;
    check_upgrade_path(&installed, &version)?;
    println!("pre-flight ok: {installed} → {version}");

    let wait = Duration::from_secs(15 * 60);
    for node in &plan.servers {
        println!("==> upgrading server {} to {version}", node.name);
        upgrade_node(&factory, node, &install, &*seed_session, &wait, true)
            .await
            .map_err(|error| {
                anyhow::anyhow!(
                    "server {} failed: {error:#}\nfix the cause and re-run `pvekube upgrade` \
                     (per-node steps are idempotent)",
                    node.name
                )
            })?;
        println!("==> {} upgraded", node.name);
    }
    for node in &plan.agents {
        println!("==> upgrading agent {} to {version}", node.name);
        upgrade_node(&factory, node, &install, &*seed_session, &wait, false)
            .await
            .map_err(|error| {
                anyhow::anyhow!(
                    "agent {} failed: {error:#}\nfix the cause and re-run `pvekube upgrade` \
                     (per-node steps are idempotent)",
                    node.name
                )
            })?;
        println!("==> {} upgraded", node.name);
    }
    println!("rolling upgrade complete");
    Ok(())
}

/// Every node Ready, etcd healthy, and one uniform installed k3s version;
/// returns that version.
async fn upgrade_preflight(
    factory: &Arc<dyn pvekube_k3s::phases::SshSessionFactory>,
    plan: &pvekube_core::ClusterPlan,
    seed: &dyn pvekube_ssh::RemoteExec,
) -> Result<String> {
    let nodes = run_checked(seed, "sudo -n k3s kubectl get nodes").await?;
    for node in plan.nodes() {
        let ready = nodes.lines().any(|line| {
            line.split_whitespace().next() == Some(node.name.as_str()) && line.contains(" Ready ")
        });
        if !ready {
            bail!("node {} is not Ready:\n{nodes}", node.name);
        }
    }
    let health = run_checked(seed, pvekube_k3s::params::ETCD_HEALTH_COMMAND).await?;
    if !health.to_ascii_lowercase().contains("ok") {
        bail!("etcd is not healthy: {health}");
    }

    let mut installed: Option<(String, String)> = None;
    for node in plan.nodes() {
        let session = factory
            .connect(node)
            .await
            .map_err(|error| anyhow::anyhow!("ssh to {} failed: {error}", node.name))?;
        let version = run_checked(&*session, "sudo -n cat /var/lib/rancher/k3s/version").await?;
        let version = version.trim().to_owned();
        match &installed {
            Some((first_node, first_version)) if *first_version != version => bail!(
                "nodes run different k3s versions ({first_node}: {first_version}, {}: {version}); \
                 finish that upgrade or repair the node first",
                node.name
            ),
            Some(_) => {}
            None => installed = Some((node.name.clone(), version)),
        }
    }
    installed
        .map(|(_, version)| version)
        .context("no nodes in the plan")
}

/// Upgrade one node: drain (agents), install, restart, wait Ready, and check
/// etcd (servers) or uncordon (agents).
async fn upgrade_node(
    factory: &Arc<dyn pvekube_k3s::phases::SshSessionFactory>,
    node: &pvekube_core::ResolvedNode,
    install: &[String],
    seed: &dyn pvekube_ssh::RemoteExec,
    wait: &Duration,
    is_server: bool,
) -> Result<()> {
    let session = factory
        .connect(node)
        .await
        .map_err(|error| anyhow::anyhow!("ssh to {} failed: {error}", node.name))?;
    if !is_server {
        run_checked(
            seed,
            &format!(
                "sudo -n k3s kubectl drain {} --ignore-daemonsets --delete-emptydir-data --force",
                node.name
            ),
        )
        .await?;
    }
    for command in install {
        run_checked(&*session, command).await?;
    }
    run_checked(&*session, "sudo -n systemctl restart k3s").await?;
    pvekube_k3s::phases::wait_node_ready(seed, &node.name, *wait)
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    if is_server {
        run_checked(seed, pvekube_k3s::params::ETCD_HEALTH_COMMAND).await?;
    } else {
        run_checked(
            &*session,
            &format!("sudo -n k3s kubectl uncordon {}", node.name),
        )
        .await?;
    }
    Ok(())
}

/// `v1.37.2+k3s1` → `(1, 37, 2)`.
fn k3s_version_parts(version: &str) -> Option<(u64, u64, u64)> {
    let core = version.trim().trim_start_matches('v');
    let core = core.split('+').next()?;
    let mut parts = core.split('.');
    Some((
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    ))
}

/// k3s upgrades go one minor at a time, never down; enforced before any node
/// is touched.
fn check_upgrade_path(current: &str, target: &str) -> Result<()> {
    let current = k3s_version_parts(current)
        .with_context(|| format!("installed k3s version {current:?} is not vX.Y.Z"))?;
    let target = k3s_version_parts(target)
        .with_context(|| format!("target k3s version {target:?} is not vX.Y.Z"))?;
    if target < current {
        bail!("downgrades are not supported (current {current:?}, target {target:?})");
    }
    if target.0 != current.0 || target.1 - current.1 > 1 {
        bail!(
            "k3s upgrades go one minor at a time (current {current:?}, target {target:?}); \
             downgrades are not supported"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pvekube_proxmox::types::ClusterVm;

    #[test]
    fn server_specs_parse_every_field() {
        let node = parse_server_spec(
            "name=k3s-server-4,ip=192.168.10.14/24,proxmoxNode=pve2,cpu=4,memoryMiB=8192,diskGiB=40",
        )
        .expect("spec");
        assert_eq!(node.name, "k3s-server-4");
        assert_eq!(node.ip.to_string(), "192.168.10.14/24");
        assert_eq!(node.proxmox_node.as_deref(), Some("pve2"));
        assert_eq!(node.cpu, Some(4));
        assert_eq!(node.memory_mib, Some(8192));
        assert_eq!(node.disk_gib, Some(40));
    }

    #[test]
    fn server_specs_reject_unknown_keys_and_missing_fields() {
        let error = parse_server_spec("name=x,ip=10.0.0.1/24,vmid=5").expect_err("unknown key");
        assert!(error.contains("unknown key"), "{error}");
        assert!(error.contains("memoryMiB"), "{error}");
        let error = parse_server_spec("ip=10.0.0.1/24").expect_err("missing name");
        assert!(error.contains("name="), "{error}");
        let error = parse_server_spec("name=x").expect_err("missing ip");
        assert!(error.contains("ip="), "{error}");
        assert!(parse_server_spec("name=x,ip=not-an-ip").is_err());
    }

    #[test]
    fn server_counts_must_be_odd() {
        assert!(check_server_count(1).is_ok());
        assert!(check_server_count(3).is_ok());
        assert!(check_server_count(5).is_ok());
        assert!(check_server_count(0).is_err());
        assert!(check_server_count(2).is_err());
        assert!(check_server_count(4).is_err());
    }

    fn vm(vmid: u32, name: &str, tags: &[&str], template: bool) -> ClusterVm {
        ClusterVm {
            vmid,
            name: name.to_owned(),
            node: "pve1".to_owned(),
            template,
            tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
        }
    }

    #[test]
    fn orphans_are_tag_matched_and_state_is_respected() {
        let mut state = pvekube_core::ClusterState::default();
        state.nodes.insert(
            "k3s-server-1".to_owned(),
            pvekube_core::NodeRecord {
                vmid: 101,
                ip: "192.168.10.11".parse().expect("ip"),
                proxmox_node: "pve1".to_owned(),
            },
        );
        state.templates.insert(
            "pve1".to_owned(),
            pvekube_core::TemplateRecord {
                vmid: 9000,
                image_checksum: "a".repeat(64),
                created_at: "2026-11-28T00:00:00Z".to_owned(),
            },
        );

        let listed = vec![
            vm(
                101,
                "k3s-server-1",
                &["pvekube", "cluster-lab", "role-server"],
                false,
            ),
            // Recorded template: not an orphan.
            vm(
                9000,
                "pvekube-template-debian",
                &["pvekube", "role-template"],
                true,
            ),
            // Unrecorded template: only with --include-template.
            vm(
                9001,
                "pvekube-template-extra",
                &["pvekube", "cluster-lab", "role-template"],
                true,
            ),
            // Another cluster's VM: ignored.
            vm(200, "other", &["pvekube", "cluster-other"], false),
            // Untagged VM: ignored.
            vm(201, "plain", &[], false),
            // The real orphan.
            vm(
                150,
                "leftover",
                &["pvekube", "cluster-lab", "role-agent"],
                false,
            ),
        ];

        let found = down_orphans(&listed, &state, "lab", false);
        let vmids: Vec<u32> = found.iter().map(|vm| vm.vmid).collect();
        assert_eq!(vmids, [150]);

        let with_templates = down_orphans(&listed, &state, "lab", true);
        let vmids: Vec<u32> = with_templates.iter().map(|vm| vm.vmid).collect();
        assert_eq!(vmids, [9001, 150]);
    }

    #[test]
    fn upgrade_path_table() {
        assert!(check_upgrade_path("v1.36.2+k3s1", "v1.37.2+k3s1").is_ok());
        assert!(check_upgrade_path("v1.37.2+k3s1", "v1.37.3+k3s1").is_ok());
        assert!(check_upgrade_path("v1.37.2+k3s1", "v1.37.2+k3s1").is_ok());
        let skip = check_upgrade_path("v1.35.1+k3s1", "v1.37.2+k3s1").expect_err("two minors");
        assert!(skip.to_string().contains("one minor at a time"), "{skip}");
        let down = check_upgrade_path("v1.37.2+k3s1", "v1.36.6+k3s1").expect_err("downgrade");
        assert!(down.to_string().contains("downgrades"), "{down}");
        let major = check_upgrade_path("v1.37.2+k3s1", "v2.0.0+k3s1").expect_err("major");
        assert!(major.to_string().contains("one minor at a time"), "{major}");
        assert!(check_upgrade_path("not-a-version", "v1.37.2+k3s1").is_err());
    }

    #[test]
    fn etcd_member_lookup_reads_the_json_listing() {
        let listing = r#"{"members":[
            {"id":1234567890,"name":"k3s-server-1"},
            {"id":9876543210,"name":"k3s-server-2"}
        ]}"#;
        assert_eq!(
            etcd_member_id(listing, "k3s-server-2").expect("member"),
            "9876543210"
        );
        let missing = etcd_member_id(listing, "k3s-server-9").expect_err("missing");
        assert!(
            missing.to_string().contains("not an etcd member"),
            "{missing}"
        );
        assert!(etcd_member_id("not json", "k3s-server-1").is_err());
    }
}
