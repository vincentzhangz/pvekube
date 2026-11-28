//! `pvekube init`: generate a validated, stamped `cluster.yaml` from flags
//! (headless form of the wizard; the interactive TUI lands later).

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use pvekube_core::config::{
    self, AgentOverride, AgentsSection, Arch, ClusterConfig, ClusterSection, Distro, GeneratedBy,
    IstioSection, K3sSection, Meta, MetalLbSection, NetworkMode, NetworkSection, NodeDefaults,
    OsSection, ProxmoxSection, SecretRef, ServerNode, ServersSection, SshSection, TemplateSection,
};

#[derive(Debug, Clone)]
pub struct InitOptions {
    pub cluster_name: String,
    pub endpoint: String,
    pub token_id: String,
    pub token_secret_env: String,
    pub tls_fingerprint: Option<String>,
    pub storage: String,
    pub bridge: String,
    pub proxmox_nodes: Vec<String>,
    pub distro: Distro,
    pub os_version: String,
    pub arch: Arch,
    pub template_vmid: u32,
    pub cidr: String,
    pub gateway: Ipv4Addr,
    pub dns: Vec<Ipv4Addr>,
    pub api_vip: Option<Ipv4Addr>,
    pub server_count: u32,
    pub agent_count: u32,
    pub ssh_private_key: PathBuf,
    pub output: Option<PathBuf>,
}

/// Build the cluster config from init options, validate it, and write it
/// stamped to the requested path (default: the cluster state dir).
pub fn run_init(options: &InitOptions, state_dir: Option<&Path>) -> Result<PathBuf> {
    let mut config = generate_config(options)?;

    let report = pvekube_core::validate(&config);
    if !report.is_ok() {
        eprintln!("{report}");
        bail!(
            "generated config has {} error(s) and {} warning(s); adjust the init flags",
            report.error_count(),
            report.warning_count()
        );
    }

    let home = state_dir
        .map(|dir| dir.to_owned())
        .unwrap_or_else(pvekube_core::home_dir);
    let paths = pvekube_core::ClusterPaths::new(&home, &config.cluster.name)?;
    paths.ensure_layout()?;
    let target = options
        .output
        .clone()
        .unwrap_or_else(|| paths.config.clone());

    let identity = pvekube_core::WriterIdentity {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        commit: option_env!("PVEKUBE_GIT_COMMIT").map(str::to_owned),
    };
    let report =
        pvekube_core::write_cluster_config(&target, &paths.history_dir, &mut config, &identity)?;

    println!("wrote {}", target.display());
    println!("content hash: {}", report.content_hash);
    println!(
        "next: `pvekube validate -c {}` then `pvekube plan -c {}`",
        target.display(),
        target.display()
    );
    Ok(target)
}

fn generate_config(options: &InitOptions) -> Result<ClusterConfig> {
    if options.cluster_name.is_empty() {
        bail!("--name is required");
    }
    if options.endpoint.is_empty() || !options.endpoint.starts_with("https://") {
        bail!("--endpoint must be an https:// URL to the Proxmox API");
    }
    if options.proxmox_nodes.is_empty() {
        bail!("--pve-nodes is required (comma-separated Proxmox host names)");
    }
    if options.server_count != 1 && options.server_count != 3 {
        bail!("--servers must be 1 or 3 (odd count for etcd)");
    }

    // Server IPs .11/.12/.13; agents come from .21-.40 by default.
    let base = cidr_base(&options.cidr)?;
    let mut servers = Vec::new();
    for index in 1..=options.server_count {
        let octet = 10 + index - 1;
        servers.push(ServerNode {
            name: format!("k3s-server-{index}"),
            ip: format!("{base}.{octet}/24").parse().context("server ip")?,
            dns: None,
            proxmox_node: options
                .proxmox_nodes
                .get((index - 1) as usize % options.proxmox_nodes.len())
                .cloned(),
            cpu: None,
            memory_mib: None,
            disk_gib: None,
            vmid: None,
        });
    }
    let agent_range_start = 21;
    let agent_range_end = 20 + options.agent_count.max(1);
    let agent_range = format!("{base}.{agent_range_start}-{base}.{agent_range_end}");

    let ssh = ssh_section(options)?;
    let dns = if options.dns.is_empty() {
        vec![options.gateway]
    } else {
        options.dns.clone()
    };

    let config = ClusterConfig {
        api_version: config::API_VERSION.to_owned(),
        meta: Meta {
            schema_version: config::SCHEMA_VERSION,
            generated_by: Some(GeneratedBy {
                version: env!("CARGO_PKG_VERSION").to_owned(),
                commit: option_env!("PVEKUBE_GIT_COMMIT").map(str::to_owned),
            }),
            content_hash: None,
            updated_at: None,
        },
        cluster: ClusterSection {
            name: options.cluster_name.clone(),
            k3s_version: pvekube_core::catalog::DEFAULT_K3S_VERSION.to_owned(),
            cluster_cidr: "10.42.0.0/16".parse().context("cluster CIDR")?,
            service_cidr: "10.43.0.0/16".parse().context("service CIDR")?,
        },
        proxmox: ProxmoxSection {
            endpoint: options.endpoint.clone(),
            token_id: options.token_id.clone(),
            token_secret: SecretRef::Env {
                env: options.token_secret_env.clone(),
            },
            tls_fingerprint: options.tls_fingerprint.clone(),
            storage: options.storage.clone(),
            bridge: options.bridge.clone(),
            nodes: options.proxmox_nodes.clone(),
        },
        os: OsSection {
            distro: options.distro,
            version: options.os_version.clone(),
            arch: options.arch,
        },
        template: TemplateSection {
            vmid: options.template_vmid,
            auto_create: true,
            image_file: None,
            image_url: None,
            image_checksum: None,
        },
        network: NetworkSection {
            mode: NetworkMode::Static,
            cidr: options.cidr.parse().context("--cidr")?,
            gateway: options.gateway,
            dns,
            api_vip: options.api_vip,
            dhcp_range: None,
            vlan: None,
        },
        servers: ServersSection {
            defaults: NodeDefaults {
                cpu: 2,
                memory_mib: 2048,
                disk_gib: 30,
            },
            nodes: servers,
        },
        agents: AgentsSection {
            defaults: NodeDefaults {
                cpu: 2,
                memory_mib: 4096,
                disk_gib: 60,
            },
            count: Some(options.agent_count.max(1) as u16),
            ip_range: Some(agent_range),
            nodes: Vec::new(),
            overrides: Vec::<AgentOverride>::new(),
        },
        ssh,
        k3s: K3sSection::default(),
        metallb: MetalLbSection::default(),
        istio: IstioSection::default(),
    };
    Ok(config)
}

/// SSH section with the chosen key: fingerprint is computed from the key
/// file, and the public half is materialized into the cluster dir so
/// cloud-init injection has a stable `publicKeyFile` reference.
fn ssh_section(options: &InitOptions) -> Result<SshSection> {
    let private_path = expand_home(&options.ssh_private_key)?;
    let loaded = pvekube_ssh::load_private_key(&private_path, None).with_context(|| {
        format!(
            "failed to load SSH key {} (passphrase-protected keys need PVEKUBE_SSH_PASSPHRASE)",
            private_path.display()
        )
    })?;

    let public_path = private_path.with_extension("pub");
    let public_path = if public_path.exists() {
        public_path
    } else {
        // Derive the public half next to the private key so cloud-init has
        // a stable `publicKeyFile` reference.
        let line = loaded
            .public_key_line()
            .context("failed to derive the public key")?;
        if let Some(parent) = public_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&public_path, format!("{line}\n"))?;
        public_path
    };

    Ok(SshSection {
        user: "kube".to_owned(),
        private_key_file: private_path,
        public_key_file: Some(public_path),
        fingerprint: Some(loaded.fingerprint),
        use_agent: true,
        extra_authorized_keys: Vec::new(),
    })
}

fn cidr_base(cidr: &str) -> Result<String> {
    let net: ipnet::IpNet = cidr.parse().context("--cidr")?;
    let std::net::IpAddr::V4(v4) = net.addr() else {
        bail!("--cidr must be IPv4");
    };
    let octets = v4.octets();
    Ok(format!("{}.{}.{}", octets[0], octets[1], octets[2]))
}

fn expand_home(path: &Path) -> Result<PathBuf> {
    if let Ok(rest) = path.strip_prefix("~") {
        let home = std::env::home_dir().context("cannot resolve home directory")?;
        return Ok(home.join(rest));
    }
    Ok(path.to_owned())
}

/// Run the interactive wizard on the terminal; returns the selection for
/// the CLI to turn into options (None when cancelled).
pub fn run_wizard() -> Result<pvekube_tui::wizard::InitSelection> {
    let choices = pvekube_tui::wizard::discover_ssh_keys(default_ssh_dir());
    let mut terminal = ratatui::init();
    let state = pvekube_tui::wizard::WizardState::new(&choices);
    let result = pvekube_tui::wizard::run(&mut terminal, state);
    ratatui::restore();
    Ok(result)
}

fn default_ssh_dir() -> std::path::PathBuf {
    std::env::home_dir()
        .map(|home| home.join(".ssh"))
        .unwrap_or_else(|| std::path::PathBuf::from(".ssh"))
}

/// Build options from a wizard selection, generating a dedicated key when
/// the user picked the generate option (via system ssh-keygen).
pub fn options_from_selection(selection: &pvekube_tui::wizard::InitSelection) -> InitOptions {
    let ssh_private_key = if selection.generate_key {
        generate_cluster_key(&selection.cluster_name)
            .unwrap_or_else(|| std::path::PathBuf::from("~/.ssh/id_ed25519"))
    } else {
        std::path::PathBuf::from(selection.ssh_key_path.clone())
    };
    let gateway: Ipv4Addr = selection
        .gateway
        .parse()
        .unwrap_or(Ipv4Addr::new(192, 168, 10, 1));
    InitOptions {
        cluster_name: selection.cluster_name.clone(),
        endpoint: selection.endpoint.clone(),
        token_id: selection.token_id.clone(),
        token_secret_env: selection.token_secret_env.clone(),
        tls_fingerprint: selection.tls_fingerprint.clone(),
        storage: selection.storage.clone(),
        bridge: selection.bridge.clone(),
        proxmox_nodes: selection.pve_nodes.clone(),
        distro: Distro::Debian, // refined below from os_selection
        os_version: String::new(),
        arch: Arch::Amd64,
        template_vmid: 9000,
        cidr: selection.cidr.clone(),
        gateway,
        dns: Vec::new(),
        api_vip: selection.api_vip.as_deref().and_then(|ip| ip.parse().ok()),
        server_count: selection.servers,
        agent_count: selection.agents,
        ssh_private_key,
        output: None,
    }
    .with_os_selection(&selection.os_selection)
}

impl InitOptions {
    fn with_os_selection(mut self, selection: &str) -> Self {
        // "debian 12 [supported]" → distro debian, version 12
        let mut parts = selection.split_whitespace();
        if let Some(distro) = parts.next()
            && let Ok(distro) = distro.parse::<Distro>()
        {
            self.distro = distro;
        }
        if let Some(version) = parts.next() {
            self.os_version = version.to_owned();
        }
        self
    }
}

/// Generate a dedicated ed25519 key via system ssh-keygen under the
/// cluster's state dir.
fn generate_cluster_key(cluster_name: &str) -> Option<std::path::PathBuf> {
    let home = std::env::home_dir()?;
    let dir = home
        .join(".pvekube")
        .join("clusters")
        .join(cluster_name)
        .join("ssh");
    std::fs::create_dir_all(&dir).ok()?;
    let path = dir.join("cluster_ed25519");
    if path.exists() {
        return Some(path);
    }
    let status = std::process::Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "", "-q", "-f"])
        .arg(&path)
        .arg("-C")
        .arg(format!("pvekube-{cluster_name}"))
        .status()
        .ok()?;
    if status.success() { Some(path) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> InitOptions {
        InitOptions {
            cluster_name: "lab".to_owned(),
            endpoint: "https://pve.example.lan:8006".to_owned(),
            token_id: "pvekube@pve!installer".to_owned(),
            token_secret_env: "PVE_TOKEN_SECRET".to_owned(),
            tls_fingerprint: None,
            storage: "local-lvm".to_owned(),
            bridge: "vmbr0".to_owned(),
            proxmox_nodes: vec!["pve1".to_owned(), "pve2".to_owned(), "pve3".to_owned()],
            distro: Distro::Debian,
            os_version: "12".to_owned(),
            arch: Arch::Amd64,
            template_vmid: 9000,
            cidr: "192.168.10.0/24".to_owned(),
            gateway: Ipv4Addr::new(192, 168, 10, 1),
            dns: vec![],
            api_vip: Some(Ipv4Addr::new(192, 168, 10, 50)),
            server_count: 3,
            agent_count: 2,
            ssh_private_key: PathBuf::from("unused-in-generated-tests"),
            output: None,
        }
    }

    /// A key file is required by ssh_section; use the suite's throwaway key.
    fn with_test_key(mut options: InitOptions) -> InitOptions {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = dir.path().join("id_ed25519");
        std::fs::write(
            &key,
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACAHDfMAM79urpOsbEVstM6PAJSGYGKLIqyRn9eX2Lhv3wAAAJhKHvjWSh74\n1gAAAAtzc2gtZWQyNTUxOQAAACAHDfMAM79urpOsbEVstM6PAJSGYGKLIqyRn9eX2Lhv3w\nAAAEBa3KKn9wUXPqcrXCra/+qYx4BDfxt7jgosVwayd0woIwcN8wAzv26uk6xsRWy0zo8A\nlIZgYosirJGf15fYuG/fAAAAEHB2ZWt1YmUtdGVzdC1rZXkBAgMEBQ==\n-----END OPENSSH PRIVATE KEY-----\n",
        )
        .expect("write key");
        // Keep the tempdir alive for the test process duration.
        std::mem::forget(dir);
        options.ssh_private_key = key;
        options
    }

    #[test]
    fn generated_config_passes_validation() {
        let options = with_test_key(options());
        let config = generate_config(&options).expect("generate");
        let report = pvekube_core::validate(&config);
        assert!(
            report.is_ok(),
            "unexpected diagnostics: {:#?}",
            report.diagnostics
        );

        assert_eq!(config.servers.nodes.len(), 3);
        assert_eq!(config.agents.count, Some(2));
        assert_eq!(
            config.agents.ip_range.as_deref(),
            Some("192.168.10.21-192.168.10.22")
        );
        // Spread across Proxmox nodes.
        assert_eq!(
            config.servers.nodes[0].proxmox_node.as_deref(),
            Some("pve1")
        );
        assert_eq!(
            config.servers.nodes[2].proxmox_node.as_deref(),
            Some("pve3")
        );
    }

    #[test]
    fn rejects_invalid_server_counts_and_http_endpoints() {
        let mut two_servers = with_test_key(options());
        two_servers.server_count = 2;
        assert!(generate_config(&two_servers).is_err());

        let mut http_endpoint = with_test_key(options());
        http_endpoint.server_count = 3;
        http_endpoint.endpoint = "http://pve:8006".to_owned();
        assert!(generate_config(&http_endpoint).is_err());
    }
}
