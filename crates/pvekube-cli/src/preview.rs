//! Offline previews (`--dry-run`): what each command *would* do, computed
//! entirely from the config + state without contacting Proxmox.

use anyhow::{Result, bail};
use serde_json::json;

use pvekube_core::config::ClusterConfig;
use pvekube_core::plan::NodeRole;
use pvekube_core::state::ClusterPaths;
use pvekube_k3s::params;

/// `up --dry-run`: the full provisioning preview.
pub fn up_preview(config: &ClusterConfig, paths: &ClusterPaths, json_output: bool) -> Result<()> {
    let report = pvekube_core::validate(config);
    if !report.is_ok() {
        eprintln!("{report}");
        bail!("config has validation errors; run `pvekube validate` first");
    }
    let existing_agents = pvekube_core::load_cluster_state(&paths.state)
        .map(|state| state.agent_assignments())
        .unwrap_or_default();
    let plan = pvekube_core::build_plan(config, &existing_agents)
        .map_err(|error| anyhow::anyhow!("{error}"))?;

    let image = pvekube_k3s::phases::resolve_image_source(config, None).ok();
    let state = pvekube_core::load_cluster_state(&paths.state)?;
    let template_action = match state.templates.iter().next() {
        Some((node, record)) => format!(
            "reuse {} template(s), e.g. vmid {} on {node} (built from {})",
            state.templates.len(),
            record.vmid,
            &record.image_checksum[..12.min(record.image_checksum.len())]
        ),
        None => {
            let planned: Vec<String> = plan
                .template_vmids
                .iter()
                .map(|(node, vmid)| format!("vmid {vmid} on {node}"))
                .collect();
            match &image {
                Some(source) => format!(
                    "create {} from {} ({} {})",
                    planned.join(", "),
                    source.url().unwrap_or("the local image"),
                    source.algorithm().as_str(),
                    source.checksum12()
                ),
                None => format!("create {} (custom image)", planned.join(", ")),
            }
        }
    };

    let first_server = plan.servers.first();
    let k3s_args = first_server
        .map(|server| params::k3s_server_args(config, server, true, None).join(" "))
        .unwrap_or_default();

    if json_output {
        let nodes: Vec<serde_json::Value> = plan
            .nodes()
            .map(|node| {
                json!({
                    "name": &node.name,
                    "role": node.role.as_str(),
                    "ip": node.ip.to_string(),
                    "cpu": node.cpu,
                    "memoryMiB": node.memory_mib,
                    "diskGiB": node.disk_gib,
                    "proxmoxNode": node.proxmox_node.clone().unwrap_or_else(|| {
                        config.proxmox.nodes[0].clone()
                    }),
                })
            })
            .collect();
        println!(
            "{}",
            json!({
                "dryRun": true,
                "template": template_action,
                "nodes": nodes,
                "k3sVersion": &config.cluster.k3s_version,
                "k3sServerArgs": k3s_args,
                "kubeconfigPath": paths.kubeconfig.display().to_string(),
            })
        );
        return Ok(());
    }

    println!("DRY RUN — nothing will be created or changed\n");
    println!("template: {template_action}");
    println!(
        "\nnodes ({} servers, {} agents):",
        plan.servers.len(),
        plan.agents.len()
    );
    let (name, role, ip, cpu, mem, disk, node) =
        ("NAME", "ROLE", "IP", "CPU", "MEM", "DISK", "PVE NODE");
    println!("{name:<16} {role:<8} {ip:<20} {cpu:>4} {mem:>6} {disk:>6} {node}");
    for node in plan.nodes() {
        println!(
            "{:<16} {:<8} {:<20} {:>4} {:>4}MiB {:>4}GiB {}",
            node.name,
            node.role.as_str(),
            node.ip.to_string(),
            node.cpu,
            node.memory_mib,
            node.disk_gib,
            node.proxmox_node
                .as_deref()
                .unwrap_or(&config.proxmox.nodes[0]),
        );
    }
    println!("\nphase pipeline:");
    let prep_count = params::os_prep_commands(true).len();
    println!("  ensure-template  download image server-side, import, convert to template");
    println!(
        "  create-vms       clone template + cloud-init (user {}, static IP, ssh key)",
        config.ssh.user
    );
    println!("  wait-ssh         poll until every node accepts SSH");
    println!(
        "  os-prep          {prep_count} commands/node (modules, sysctl, swap, packages, firewall)"
    );
    println!(
        "  install-k3s      {} on servers{}",
        config.cluster.k3s_version,
        if plan.servers.len() > 1 {
            " (seed + etcd join)"
        } else {
            ""
        }
    );
    if let Some(vip) = config.network.api_vip {
        println!("  (kube-vip)       static manifest for {vip}");
    }
    println!(
        "  join-agents      {} agents join via token",
        plan.agents.len()
    );
    println!(
        "  kubeconfig       fetch, rewrite to server endpoint, write {}",
        paths.kubeconfig.display()
    );
    println!("\nk3s server args: {k3s_args}");
    Ok(())
}

/// `down --dry-run`: list what would be destroyed without confirmation.
pub fn down_preview(config: &ClusterConfig, paths: &ClusterPaths) -> Result<()> {
    let state = pvekube_core::load_cluster_state(&paths.state)?;
    println!("DRY RUN — nothing will be destroyed\n");
    if state.nodes.is_empty() {
        println!("no VMs recorded for cluster '{}'", config.cluster.name);
    }
    for (name, record) in &state.nodes {
        println!(
            "would destroy {name} (vmid {} on {})",
            record.vmid, record.proxmox_node
        );
    }
    if state.templates.is_empty() {
        println!(
            "\ntemplate vmid {} is preserved (pass --include-template to include it)",
            config.template.vmid
        );
    } else {
        for (node, record) in &state.templates {
            println!(
                "\ntemplate vmid {} on {node} is preserved (pass --include-template to include it)",
                record.vmid
            );
        }
    }
    Ok(())
}

/// `upgrade --dry-run`: the node order and target version.
pub fn upgrade_preview(config: &ClusterConfig, paths: &ClusterPaths) -> Result<()> {
    let existing_agents = pvekube_core::load_cluster_state(&paths.state)
        .map(|state| state.agent_assignments())
        .unwrap_or_default();
    let plan = pvekube_core::build_plan(config, &existing_agents)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    println!("DRY RUN — nothing will be upgraded\n");
    println!("target version: {}", config.cluster.k3s_version);
    println!("order (servers first, then agents):");
    for node in plan.servers.iter().chain(plan.agents.iter()) {
        println!(
            "  {:<22} {}",
            node.name,
            if node.role == NodeRole::Server {
                "server (restart, API via other servers/VIP)"
            } else {
                "agent (drain → upgrade → uncordon)"
            }
        );
    }
    Ok(())
}
