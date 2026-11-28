//! Node resolution and provisioning planning.
//!
//! Turns the `cluster.yaml` shorthand (`count` + `ipRange`) plus explicit
//! node entries and overrides into a fully resolved node list with
//! deterministic IP assignment. IPs auto-assigned here are recorded in the
//! cluster state file and passed back via `existing_agents` on later runs,
//! so re-planning never reshuffles addresses (PRD section 7.3).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use ipnet::IpNet;

use crate::config::{AgentOverride, ClusterConfig, NodeDefaults, ServerNode, TemplateStrategy};
use crate::validate::{ip_in_range, parse_ip_range, v4_net};

#[derive(Debug, thiserror::Error)]
pub enum PlanError {
    #[error("{0}")]
    Invalid(String),
}

/// Which side of the cluster a node sits on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeRole {
    Server,
    Agent,
}

impl NodeRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Agent => "agent",
        }
    }
}

/// One fully resolved node, ready for provisioning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedNode {
    pub name: String,
    pub role: NodeRole,
    pub ip: IpNet,
    pub dns: Vec<Ipv4Addr>,
    pub cpu: u16,
    pub memory_mib: u32,
    pub disk_gib: u32,
    pub proxmox_node: Option<String>,
    pub vmid: Option<u32>,
}

/// The complete provision set derived from config + prior state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterPlan {
    /// `(proxmox node, golden template vmid)` pairs: one entry for
    /// [`TemplateStrategy::Migrate`], one per Proxmox node for
    /// [`TemplateStrategy::PerNode`].
    pub template_vmids: Vec<(String, u32)>,
    pub servers: Vec<ResolvedNode>,
    pub agents: Vec<ResolvedNode>,
}

impl ClusterPlan {
    pub fn nodes(&self) -> impl Iterator<Item = &ResolvedNode> {
        self.servers.iter().chain(self.agents.iter())
    }

    /// The golden template vmid for a Proxmox node, if the plan builds one.
    pub fn template_for(&self, proxmox_node: &str) -> Option<u32> {
        self.template_vmids
            .iter()
            .find(|(node, _)| node == proxmox_node)
            .map(|(_, vmid)| *vmid)
    }
}

/// Resolve every node in the config.
///
/// `existing_agents` maps agent names to IPs recorded in `state.json` from
/// earlier runs; those assignments win over fresh range allocation so
/// re-runs and `scale` are stable.
pub fn build_plan(
    config: &ClusterConfig,
    existing_agents: &BTreeMap<String, Ipv4Addr>,
) -> Result<ClusterPlan, PlanError> {
    let servers = config
        .servers
        .nodes
        .iter()
        .map(|node| resolve_server(node, &config.servers.defaults))
        .collect::<Result<Vec<_>, PlanError>>()?;

    let mut agents = explicit_agents(config)?;
    let generated = counted_agents(config, existing_agents, &servers, &agents)?;
    agents.extend(generated);

    Ok(ClusterPlan {
        template_vmids: golden_templates(config)?,
        servers,
        agents,
    })
}

/// Golden template `(proxmox node, vmid)` pairs for the configured strategy.
fn golden_templates(config: &ClusterConfig) -> Result<Vec<(String, u32)>, PlanError> {
    match config.template.strategy {
        TemplateStrategy::Migrate => Ok(vec![(
            config.proxmox.nodes[0].clone(),
            config.template.vmid,
        )]),
        TemplateStrategy::PerNode => config
            .proxmox
            .nodes
            .iter()
            .enumerate()
            .map(|(index, node)| {
                let offset = u32::try_from(index).map_err(|_| {
                    PlanError::Invalid(format!(
                        "too many Proxmox nodes to assign template vmids: index {index}"
                    ))
                })?;
                let vmid = config.template.vmid.checked_add(offset).ok_or_else(|| {
                    PlanError::Invalid(format!(
                        "template vmid {} overflows with {} Proxmox nodes",
                        config.template.vmid,
                        config.proxmox.nodes.len()
                    ))
                })?;
                Ok((node.clone(), vmid))
            })
            .collect(),
    }
}

fn resolve_server(node: &ServerNode, defaults: &NodeDefaults) -> Result<ResolvedNode, PlanError> {
    Ok(ResolvedNode {
        name: node.name.clone(),
        role: NodeRole::Server,
        ip: node.ip,
        dns: node.dns.clone().unwrap_or_default(),
        cpu: node.cpu.unwrap_or(defaults.cpu),
        memory_mib: node.memory_mib.unwrap_or(defaults.memory_mib),
        disk_gib: node.disk_gib.unwrap_or(defaults.disk_gib),
        proxmox_node: node.proxmox_node.clone(),
        vmid: node.vmid,
    })
}

/// Explicitly listed agent nodes, with by-name overrides merged in.
fn explicit_agents(config: &ClusterConfig) -> Result<Vec<ResolvedNode>, PlanError> {
    let mut agents: Vec<ResolvedNode> = config
        .agents
        .nodes
        .iter()
        .map(|node| ResolvedNode {
            name: node.name.clone(),
            role: NodeRole::Agent,
            ip: node.ip,
            dns: node.dns.clone().unwrap_or_default(),
            cpu: node.cpu.unwrap_or(config.agents.defaults.cpu),
            memory_mib: node.memory_mib.unwrap_or(config.agents.defaults.memory_mib),
            disk_gib: node.disk_gib.unwrap_or(config.agents.defaults.disk_gib),
            proxmox_node: node.proxmox_node.clone(),
            vmid: node.vmid,
        })
        .collect();
    for spec in &config.agents.overrides {
        if let Some(node) = agents.iter_mut().find(|agent| agent.name == spec.name) {
            apply_override(node, spec);
        }
        // Overrides naming generated `k3s-agent-N` nodes are handled by
        // counted_agents.
    }
    Ok(agents)
}

fn apply_override(node: &mut ResolvedNode, spec: &AgentOverride) {
    if let Some(ip) = spec.ip {
        node.ip = ip;
    }
    if let Some(dns) = &spec.dns {
        node.dns = dns.clone();
    }
    if let Some(cpu) = spec.cpu {
        node.cpu = cpu;
    }
    if let Some(memory) = spec.memory_mib {
        node.memory_mib = memory;
    }
    if let Some(disk) = spec.disk_gib {
        node.disk_gib = disk;
    }
    if spec.proxmox_node.is_some() {
        node.proxmox_node = spec.proxmox_node.clone();
    }
    if spec.vmid.is_some() {
        node.vmid = spec.vmid;
    }
}

/// Build the generated `k3s-agent-N` nodes for counted mode.
///
/// Assignment order: state-recorded IP → override IP → lowest free address
/// in the range. Addresses claimed by servers, explicit agents, overrides,
/// or state are skipped.
fn counted_agents(
    config: &ClusterConfig,
    existing_agents: &BTreeMap<String, Ipv4Addr>,
    servers: &[ResolvedNode],
    explicit: &[ResolvedNode],
) -> Result<Vec<ResolvedNode>, PlanError> {
    let Some(count) = config.agents.count else {
        return Ok(Vec::new());
    };
    let Some(range) = &config.agents.ip_range else {
        return Ok(Vec::new());
    };
    let (start, end) = parse_ip_range(range)
        .map_err(|error| PlanError::Invalid(format!("agents.ipRange: {error}")))?;
    let needed = usize::from(count);
    let prefix_len = config.network.cidr.prefix_len();

    let mut used: BTreeMap<Ipv4Addr, String> = BTreeMap::new();
    for node in servers.iter().chain(explicit.iter()) {
        let Some(net) = v4_net(&node.ip) else {
            return Err(PlanError::Invalid(format!(
                "node {} must have an IPv4 address",
                node.name
            )));
        };
        used.insert(net.addr(), node.name.clone());
    }

    let mut generated = Vec::with_capacity(needed);
    for index in 1..=needed {
        let name = format!("k3s-agent-{index}");
        let defaults = &config.agents.defaults;
        let mut node = ResolvedNode {
            name: name.clone(),
            role: NodeRole::Agent,
            // Placeholder until an IP is assigned below.
            ip: IpNet::new(std::net::IpAddr::V4(start), prefix_len).expect("ipv4 netmask"),
            dns: Vec::new(),
            cpu: defaults.cpu,
            memory_mib: defaults.memory_mib,
            disk_gib: defaults.disk_gib,
            proxmox_node: None,
            vmid: None,
        };
        if let Some(spec) = override_for(config, &name) {
            apply_override(&mut node, spec);
        }

        match (
            existing_agents.get(&name),
            override_for(config, &name).and_then(|spec| spec.ip),
        ) {
            // State wins over the override so `scale` stays stable.
            (Some(ip), _) => assign_claimed(&mut node, *ip, &name, &mut used)?,
            (None, Some(spec_ip)) => {
                let Some(ip) = v4_net(&spec_ip).map(|net| net.addr()) else {
                    return Err(PlanError::Invalid(format!(
                        "agent {name} must have an IPv4 address"
                    )));
                };
                assign_claimed(&mut node, ip, &name, &mut used)?
            }
            (None, None) => {
                let ip = lowest_free(&used, start, end, range, needed)?;
                node.ip = IpNet::new(std::net::IpAddr::V4(ip), prefix_len).expect("ipv4 netmask");
                used.insert(ip, name);
            }
        }
        generated.push(node);
    }
    Ok(generated)
}

fn override_for<'a>(config: &'a ClusterConfig, name: &str) -> Option<&'a AgentOverride> {
    config
        .agents
        .overrides
        .iter()
        .find(|spec| spec.name == name)
}

/// Claim a fixed (state- or override-provided) address, erroring if it
/// collides with a different node.
fn assign_claimed(
    node: &mut ResolvedNode,
    ip: Ipv4Addr,
    name: &str,
    used: &mut BTreeMap<Ipv4Addr, String>,
) -> Result<(), PlanError> {
    if let Some(owner) = used.get(&ip) {
        return Err(PlanError::Invalid(format!(
            "agent {name} IP {ip} collides with {owner}"
        )));
    }
    node.ip = IpNet::new(std::net::IpAddr::V4(ip), node.ip.prefix_len()).expect("ipv4 netmask");
    used.insert(ip, name.to_owned());
    Ok(())
}

fn lowest_free(
    used: &BTreeMap<Ipv4Addr, String>,
    start: Ipv4Addr,
    end: Ipv4Addr,
    range: &str,
    needed: usize,
) -> Result<Ipv4Addr, PlanError> {
    let mut candidate = start;
    loop {
        if !used.contains_key(&candidate) {
            return Ok(candidate);
        }
        candidate = next_ip(candidate)
            .ok_or_else(|| PlanError::Invalid(format!("agents.ipRange {range} exhausted")))?;
        if candidate > end {
            return Err(PlanError::Invalid(format!(
                "agents.ipRange {range} is too small for {needed} agents (plus reserved addresses)"
            )));
        }
        if !ip_in_range(candidate, start, end) {
            return Err(PlanError::Invalid(format!(
                "agents.ipRange {range} is too small for {needed} agents"
            )));
        }
    }
}

fn next_ip(ip: Ipv4Addr) -> Option<Ipv4Addr> {
    u32::from(ip).checked_add(1).map(Ipv4Addr::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        AgentsSection, Arch, ClusterSection, Distro, IstioSection, K3sSection, MetalLbSection,
        NetworkMode, NetworkSection, OsSection, ProxmoxSection, SecretRef, ServersSection,
        SshSection, TemplateSection, TemplateStrategy,
    };
    use std::net::Ipv4Addr;

    fn config() -> ClusterConfig {
        ClusterConfig {
            api_version: crate::config::API_VERSION.to_owned(),
            meta: Default::default(),
            cluster: ClusterSection {
                name: "plancheck".to_owned(),
                k3s_version: crate::catalog::DEFAULT_K3S_VERSION.to_owned(),
                cluster_cidr: "10.42.0.0/16".parse().expect("cidr"),
                service_cidr: "10.43.0.0/16".parse().expect("cidr"),
            },
            proxmox: ProxmoxSection {
                endpoint: "https://pve.example.lan:8006".to_owned(),
                token_id: "pvekube@pve!installer".to_owned(),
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
                strategy: TemplateStrategy::default(),
                image_file: None,
                image_url: None,
                image_checksum: None,
            },
            network: NetworkSection {
                mode: NetworkMode::Static,
                cidr: "192.168.10.0/24".parse().expect("cidr"),
                gateway: Ipv4Addr::new(192, 168, 10, 1),
                dns: vec![Ipv4Addr::new(192, 168, 10, 1)],
                api_vip: Some(Ipv4Addr::new(192, 168, 10, 50)),
                dhcp_range: None,
                vlan: None,
            },
            servers: ServersSection {
                defaults: NodeDefaults {
                    cpu: 2,
                    memory_mib: 2048,
                    disk_gib: 30,
                },
                nodes: vec![crate::config::ServerNode {
                    name: "k3s-server-1".to_owned(),
                    ip: "192.168.10.11/24".parse().expect("ip"),
                    dns: None,
                    proxmox_node: None,
                    cpu: Some(4),
                    memory_mib: None,
                    disk_gib: None,
                    vmid: None,
                }],
            },
            agents: AgentsSection {
                defaults: NodeDefaults {
                    cpu: 2,
                    memory_mib: 4096,
                    disk_gib: 60,
                },
                count: Some(3),
                ip_range: Some("192.168.10.21-192.168.10.23".to_owned()),
                nodes: Vec::new(),
                overrides: Vec::new(),
            },
            ssh: SshSection {
                user: "kube".to_owned(),
                private_key_file: "~/.ssh/id_ed25519".into(),
                public_key_file: None,
                fingerprint: None,
                use_agent: true,
                extra_authorized_keys: Vec::new(),
            },
            k3s: K3sSection::default(),
            metallb: MetalLbSection::default(),
            istio: IstioSection::default(),
        }
    }

    #[test]
    fn counted_agents_get_sequential_lowest_free_ips() {
        let plan = build_plan(&config(), &BTreeMap::new()).expect("plan");
        let ips: Vec<_> = plan
            .agents
            .iter()
            .map(|node| node.ip.addr().to_string())
            .collect();
        assert_eq!(ips, ["192.168.10.21", "192.168.10.22", "192.168.10.23"]);
        assert_eq!(plan.agents[0].name, "k3s-agent-1");
        assert_eq!(plan.agents[0].role, NodeRole::Agent);
        // Generated agents inherit the LAN prefix, not a /32.
        assert_eq!(plan.agents[0].ip.prefix_len(), 24);
        // Defaults apply.
        assert_eq!(plan.agents[0].memory_mib, 4096);
    }

    #[test]
    fn fresh_assignment_skips_server_addresses_inside_the_range() {
        let mut config = config();
        config.servers.nodes[0].ip = "192.168.10.21/24".parse().expect("ip");
        // Two free addresses in the range: only 2 of the 3 agents fit.
        let error = build_plan(&config, &BTreeMap::new()).expect_err("range exhausted");
        assert!(error.to_string().contains("too small"), "{error}");

        config.agents.count = Some(2);
        let plan = build_plan(&config, &BTreeMap::new()).expect("plan");
        let ips: Vec<_> = plan
            .agents
            .iter()
            .map(|node| node.ip.addr().to_string())
            .collect();
        assert_eq!(ips, ["192.168.10.22", "192.168.10.23"]);
    }

    #[test]
    fn state_assignments_are_preserved_and_new_agents_skip_them() {
        let mut existing = BTreeMap::new();
        existing.insert("k3s-agent-1".to_owned(), Ipv4Addr::new(192, 168, 10, 22));
        let plan = build_plan(&config(), &existing).expect("plan");
        assert_eq!(
            plan.agents[0].ip.addr().to_string(),
            "192.168.10.22",
            "recorded assignment must win"
        );
        let fresh: Vec<_> = plan.agents[1..]
            .iter()
            .map(|node| node.ip.addr().to_string())
            .collect();
        assert_eq!(fresh, ["192.168.10.21", "192.168.10.23"]);
    }

    #[test]
    fn state_ip_colliding_with_server_is_an_error() {
        let mut existing = BTreeMap::new();
        existing.insert("k3s-agent-1".to_owned(), Ipv4Addr::new(192, 168, 10, 11));
        let error = build_plan(&config(), &existing).expect_err("collision");
        assert!(
            error.to_string().contains("collides with k3s-server-1"),
            "{error}"
        );
    }

    #[test]
    fn overrides_apply_to_generated_agents() {
        let mut config = config();
        config.agents.overrides.push(AgentOverride {
            name: "k3s-agent-2".to_owned(),
            ip: None,
            dns: Some(vec![Ipv4Addr::new(10, 0, 0, 53)]),
            proxmox_node: Some("pve2".to_owned()),
            cpu: Some(4),
            memory_mib: Some(8192),
            disk_gib: None,
            vmid: None,
        });
        let plan = build_plan(&config, &BTreeMap::new()).expect("plan");
        let agent2 = plan
            .agents
            .iter()
            .find(|node| node.name == "k3s-agent-2")
            .expect("agent-2");
        assert_eq!(agent2.cpu, 4);
        assert_eq!(agent2.memory_mib, 8192);
        assert_eq!(agent2.proxmox_node.as_deref(), Some("pve2"));
        assert_eq!(agent2.dns, vec![Ipv4Addr::new(10, 0, 0, 53)]);
        // Unset override fields keep defaults.
        assert_eq!(agent2.disk_gib, 60);
    }

    #[test]
    fn override_ip_claims_that_address_from_the_pool() {
        let mut config = config();
        config.agents.overrides.push(AgentOverride {
            name: "k3s-agent-1".to_owned(),
            ip: Some("192.168.10.22/24".parse().expect("ip")),
            dns: None,
            proxmox_node: None,
            cpu: None,
            memory_mib: None,
            disk_gib: None,
            vmid: None,
        });
        let plan = build_plan(&config, &BTreeMap::new()).expect("plan");
        let ips: Vec<_> = plan
            .agents
            .iter()
            .map(|node| node.ip.addr().to_string())
            .collect();
        // agent-1 takes .22 by override; agents 2 and 3 take the two lowest
        // free addresses (.21, .23).
        assert_eq!(ips, ["192.168.10.22", "192.168.10.21", "192.168.10.23"]);
    }

    #[test]
    fn server_node_merges_defaults_with_explicit_values() {
        let plan = build_plan(&config(), &BTreeMap::new()).expect("plan");
        let server = &plan.servers[0];
        assert_eq!(server.cpu, 4, "explicit value wins");
        assert_eq!(server.memory_mib, 2048, "default applies");
        assert_eq!(server.disk_gib, 30, "default applies");
        assert_eq!(server.role, NodeRole::Server);
    }

    #[test]
    fn range_too_small_is_an_error() {
        let mut config = config();
        config.agents.count = Some(5);
        let error = build_plan(&config, &BTreeMap::new()).expect_err("range exhausted");
        assert!(error.to_string().contains("ipRange"), "{error}");
    }

    #[test]
    fn nodes_iterates_servers_then_agents() {
        let plan = build_plan(&config(), &BTreeMap::new()).expect("plan");
        let names: Vec<_> = plan.nodes().map(|node| node.name.as_str()).collect();
        assert_eq!(
            names,
            ["k3s-server-1", "k3s-agent-1", "k3s-agent-2", "k3s-agent-3"]
        );
        assert_eq!(
            plan.template_vmids,
            vec![("pve1".to_owned(), 9000)],
            "migrate strategy builds one template on the first node"
        );
        assert_eq!(plan.template_for("pve1"), Some(9000));
        assert_eq!(plan.template_for("pve2"), None);
    }

    #[test]
    fn per_node_strategy_assigns_one_template_per_proxmox_node() {
        let mut config = config();
        config.proxmox.nodes = vec!["pve1".to_owned(), "pve2".to_owned(), "pve3".to_owned()];
        config.template.strategy = TemplateStrategy::PerNode;
        let plan = build_plan(&config, &BTreeMap::new()).expect("plan");
        assert_eq!(
            plan.template_vmids,
            vec![
                ("pve1".to_owned(), 9000),
                ("pve2".to_owned(), 9001),
                ("pve3".to_owned(), 9002),
            ]
        );
        assert_eq!(plan.template_for("pve3"), Some(9002));
    }
}
