//! `pvekube init`: generate a validated, stamped `cluster.yaml` from flags
//! (headless form of the wizard; the interactive TUI lands later).

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use secrecy::SecretString;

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
    /// Proxmox user for the bootstrap login (`root@pam` by default).
    pub proxmox_user: String,
    /// Create the role/user/token on Proxmox and store the secret in the OS
    /// keyring.
    pub bootstrap: bool,
    /// Print the `pveum` handbook instead of bootstrapping; keeps the env
    /// reference.
    pub no_bootstrap: bool,
    /// Regenerate the token secret when the token already exists.
    pub rotate_token: bool,
    /// `keyring` or `env`; defaults to `keyring` with `--bootstrap`, else
    /// `env`.
    pub token_store: Option<String>,
    /// Password for the bootstrap login (wizard path); the headless path
    /// reads `PVE_PASSWORD`.
    pub password: Option<zeroize::Zeroizing<String>>,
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
    /// Comma-separated server addresses. Empty uses `.10` upward inside the CIDR.
    pub server_ips: Option<String>,
    /// Agent addresses as `START-END` or a comma-separated list. Empty uses `.21` upward.
    pub agent_ips: Option<String>,
    pub ssh_private_key: PathBuf,
    pub output: Option<PathBuf>,
}

/// Reach the Proxmox endpoint and pin the certificate it presents.
///
/// On a terminal this is the connection check for a flag-based `init`: one
/// confirmation of the TLS fingerprint, then the config is written. Pass
/// `--tls-fingerprint` to accept a known certificate without that prompt.
/// Without a terminal the fingerprint flag is required.
pub fn confirm_endpoint(options: &mut InitOptions) -> Result<()> {
    let runtime = tokio::runtime::Runtime::new().context("tokio runtime")?;
    let probed = runtime
        .block_on(crate::bootstrap::probe_tls(&options.endpoint))
        .map_err(|error| anyhow::anyhow!("could not reach {}: {error:#}", options.endpoint))?;
    if let Some(expected) = options.tls_fingerprint.clone() {
        if !fingerprints_agree(&expected, &probed)? {
            bail!(
                "TLS fingerprint mismatch for {}: endpoint presented {probed}, --tls-fingerprint is {expected}",
                options.endpoint
            );
        }
        options.tls_fingerprint = Some(probed);
        println!("reached {} (certificate matches --tls-fingerprint)", options.endpoint);
        return Ok(());
    }
    let tty = std::io::IsTerminal::is_terminal(&std::io::stdin())
        || std::io::IsTerminal::is_terminal(&std::io::stdout());
    if !tty {
        bail!(
            "reached {endpoint} and it presented {probed}. Pass --tls-fingerprint with that value to write the config without a prompt",
            endpoint = options.endpoint,
            probed = probed,
        );
    }
    let mut terminal = ratatui::init();
    let accepted =
        pvekube_tui::wizard::confirm_fingerprint(&mut terminal, &options.endpoint, &probed);
    ratatui::restore();
    if !accepted {
        bail!("fingerprint not confirmed");
    }
    options.tls_fingerprint = Some(probed);
    Ok(())
}

fn fingerprints_agree(expected: &str, probed: &str) -> Result<bool> {
    let expected = pvekube_proxmox::normalize_fingerprint(expected)
        .map_err(|error| anyhow::anyhow!("invalid --tls-fingerprint: {error}"))?;
    let probed = pvekube_proxmox::normalize_fingerprint(probed)
        .map_err(|error| anyhow::anyhow!("endpoint presented an invalid fingerprint: {error}"))?;
    Ok(expected == probed)
}

/// Build the cluster config from init options, validate it, and write it
/// stamped to the requested path (default: the cluster state dir).
pub fn run_init(options: &InitOptions, state_dir: Option<&Path>) -> Result<PathBuf> {
    let token_secret = prepare_token_secret(options)?;
    let mut config = generate_config(options)?;
    config.proxmox.token_secret = token_secret;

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

    println!(
        "{}",
        success_message(&target, &report.content_hash, &config)
    );
    Ok(target)
}

/// What `init` prints after a successful write. The file is already valid;
/// the useful next step is to review the defaults, then preview and provision.
fn success_message(target: &Path, content_hash: &str, config: &ClusterConfig) -> String {
    let servers = config.servers.nodes.len();
    let agents = config
        .agents
        .count
        .map(usize::from)
        .unwrap_or(config.agents.nodes.len());
    let server_addrs = config
        .servers
        .nodes
        .iter()
        .map(|node| node.ip.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let agent_addrs = config
        .agents
        .ip_range
        .clone()
        .unwrap_or_else(|| "unset".to_owned());
    format!(
        "\
wrote {path}
content hash: {content_hash}

Review the generated defaults in that file before provisioning:
  network   {cidr} via {gateway}
  proxmox   storage {storage}, bridge {bridge}
  nodes     {servers} at {server_addrs}; {agents} at {agent_addrs}
  token     {token}

  pvekube plan -c {path}
  pvekube up -c {path}",
        path = target.display(),
        cidr = config.network.cidr,
        gateway = config.network.gateway,
        storage = config.proxmox.storage,
        bridge = config.proxmox.bridge,
        servers = count_phrase(servers, "server", "servers"),
        server_addrs = server_addrs,
        agents = count_phrase(agents, "agent", "agents"),
        agent_addrs = agent_addrs,
        token = token_line(&config.proxmox.token_secret),
    )
}

fn count_phrase(count: usize, singular: &str, plural: &str) -> String {
    if count == 1 {
        format!("1 {singular}")
    } else {
        format!("{count} {plural}")
    }
}

fn token_line(secret: &SecretRef) -> String {
    match secret {
        SecretRef::Env { env } => format!("environment variable {env}"),
        SecretRef::File { file } => format!("file {}", file.display()),
        SecretRef::Keyring { keyring } => format!("OS keyring ({keyring})"),
    }
}

/// Which `tokenSecret` form the generated config uses.
enum TokenStoreChoice {
    Env,
    Keyring,
}

/// Resolve the `tokenSecret` form, creating the Proxmox-side credentials
/// first when `--bootstrap` is set.
fn prepare_token_secret(options: &InitOptions) -> Result<SecretRef> {
    if options.bootstrap && options.no_bootstrap {
        bail!("--bootstrap and --no-bootstrap are mutually exclusive");
    }
    let store = match options.token_store.as_deref() {
        Some("env") => TokenStoreChoice::Env,
        Some("keyring") => TokenStoreChoice::Keyring,
        Some(other) => bail!("unknown token store {other:?} (keyring|env)"),
        None if options.bootstrap => TokenStoreChoice::Keyring,
        None => TokenStoreChoice::Env,
    };
    if options.no_bootstrap {
        println!(
            "{}",
            crate::bootstrap::pveum_handbook(&options.cluster_name)
        );
    }
    match store {
        TokenStoreChoice::Env => {
            if options.bootstrap {
                bail!(
                    "--bootstrap stores the token in the OS keyring; pass --token-store keyring \
                     or drop --bootstrap"
                );
            }
            Ok(SecretRef::Env {
                env: options.token_secret_env.clone(),
            })
        }
        TokenStoreChoice::Keyring => {
            if options.bootstrap {
                bootstrap_token(options)?;
            }
            Ok(SecretRef::Keyring {
                keyring: options.cluster_name.clone(),
            })
        }
    }
}

/// Headless `--bootstrap`: TLS probe unless pinned, ticket login (password
/// from the wizard or `PVE_PASSWORD`, TOTP from `PVE_TOTP`), then the
/// idempotent role/user/token setup.
fn bootstrap_token(options: &InitOptions) -> Result<()> {
    let password = match options.password.clone() {
        Some(password) => SecretString::from(password.to_string()),
        None => {
            let password = std::env::var("PVE_PASSWORD")
                .ok()
                .filter(|value| !value.is_empty())
                .context(
                    "--bootstrap needs the Proxmox password: set PVE_PASSWORD, or run the wizard",
                )?;
            SecretString::from(password)
        }
    };
    let totp = std::env::var("PVE_TOTP")
        .ok()
        .filter(|value| !value.is_empty())
        .map(SecretString::from);
    let runtime = tokio::runtime::Runtime::new().context("tokio runtime")?;
    runtime.block_on(async {
        let fingerprint = match options.tls_fingerprint.clone() {
            Some(fingerprint) => fingerprint,
            None => {
                let probed = crate::bootstrap::probe_tls(&options.endpoint)
                    .await
                    .map_err(|error| anyhow::anyhow!("TLS probe failed: {error}"))?;
                println!(
                    "pinned TLS fingerprint {probed} (trust on first use; verify it against the host)"
                );
                probed
            }
        };
        let client = crate::bootstrap::ticket_login(
            &options.endpoint,
            &options.proxmox_user,
            password,
            Some(&fingerprint),
            totp,
        )
        .await
        .map_err(|error| anyhow::anyhow!("Proxmox login failed: {error}"))?;
        crate::bootstrap::bootstrap(&client, &options.cluster_name, options.rotate_token).await?;
        Ok(())
    })
}

const DEFAULT_CIDR: &str = "192.168.10.0/24";

/// When `--server-ips` / `--agent-ips` fall outside the built-in LAN, use the
/// `/24` those addresses share and `.1` as the gateway. An explicit `--cidr`
/// is left alone so a real mismatch still fails.
fn align_default_network(options: &mut InitOptions) -> Result<()> {
    let addresses = explicit_node_addresses(options)?;
    if addresses.is_empty() {
        return Ok(());
    }
    let net: ipnet::IpNet = options.cidr.parse().context("--cidr")?;
    if addresses
        .iter()
        .all(|ip| net.contains(&std::net::IpAddr::V4(*ip)))
    {
        return Ok(());
    }
    if options.cidr != DEFAULT_CIDR {
        return Ok(());
    }
    let octets = addresses[0].octets();
    if addresses.iter().any(|ip| ip.octets()[..3] != octets[..3]) {
        bail!("node addresses span more than one /24; pass --cidr for the LAN they share");
    }
    let cidr = format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2]);
    let inferred: ipnet::IpNet = cidr.parse().context("inferred cidr")?;
    let default_gateway = Ipv4Addr::new(192, 168, 10, 1);
    if options.gateway != default_gateway
        && !inferred.contains(&std::net::IpAddr::V4(options.gateway))
    {
        bail!(
            "--gateway {} is outside {cidr}; pass a gateway on that network",
            options.gateway
        );
    }
    if let Some(vip) = options.api_vip
        && !inferred.contains(&std::net::IpAddr::V4(vip))
    {
        bail!("--api-vip {vip} is outside {cidr}");
    }
    for dns in &options.dns {
        if !inferred.contains(&std::net::IpAddr::V4(*dns)) {
            bail!("--dns {dns} is outside {cidr}");
        }
    }
    if options.gateway == default_gateway {
        options.gateway = Ipv4Addr::new(octets[0], octets[1], octets[2], 1);
    }
    eprintln!(
        "node addresses are outside {DEFAULT_CIDR}; using {cidr} via {}",
        options.gateway
    );
    options.cidr = cidr;
    Ok(())
}

fn explicit_node_addresses(options: &InitOptions) -> Result<Vec<Ipv4Addr>> {
    let mut addresses = Vec::new();
    if let Some(raw) = options
        .server_ips
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        addresses.extend(parse_ipv4_list(raw)?);
    }
    if let Some(raw) = options
        .agent_ips
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        if let Some((start, end)) = raw.split_once('-') {
            addresses.push(
                start
                    .trim()
                    .parse()
                    .with_context(|| format!("invalid agent range start in {raw}"))?,
            );
            addresses.push(
                end.trim()
                    .parse()
                    .with_context(|| format!("invalid agent range end in {raw}"))?,
            );
        } else {
            addresses.extend(parse_ipv4_list(raw)?);
        }
    }
    Ok(addresses)
}

fn generate_config(options: &InitOptions) -> Result<ClusterConfig> {
    let mut options = options.clone();
    align_default_network(&mut options)?;
    let options = &options;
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

    // Default server addresses start at .10; agents start at .21.
    let net: ipnet::IpNet = options.cidr.parse().context("--cidr")?;
    let prefix = net.prefix_len();
    let base = cidr_base(&options.cidr)?;
    let explicit_servers = match options
        .server_ips
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(raw) => Some(parse_ipv4_list(raw)?),
        None => None,
    };
    if let Some(ips) = &explicit_servers {
        if ips.len() != options.server_count as usize {
            bail!(
                "expected {} server address(es), got {}",
                options.server_count,
                ips.len()
            );
        }
        for ip in ips {
            if !net.contains(&std::net::IpAddr::V4(*ip)) {
                bail!("server address {ip} is outside {}", options.cidr);
            }
        }
    }
    let mut servers = Vec::new();
    for index in 1..=options.server_count {
        let ip = if let Some(ips) = &explicit_servers {
            format!("{}/{}", ips[(index - 1) as usize], prefix)
        } else {
            let octet = 10 + index - 1;
            format!("{base}.{octet}/{prefix}")
        };
        servers.push(ServerNode {
            name: format!("k3s-server-{index}"),
            ip: ip.parse().context("server ip")?,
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
    let agent_count = options.agent_count.max(1);
    let agent_range = match options
        .agent_ips
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(raw) => normalize_agent_range(raw, agent_count, net)?,
        None => {
            let start = 21;
            let end = 20 + agent_count;
            format!("{base}.{start}-{base}.{end}")
        }
    };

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
            ssh_user: None,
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
            strategy: pvekube_core::TemplateStrategy::default(),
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
    let loaded = crate::keyload::load_key_with_env_passphrase(&private_path)?;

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

fn parse_ipv4_list(raw: &str) -> Result<Vec<Ipv4Addr>> {
    let mut addresses = Vec::new();
    for part in raw.split(|character| character == ',' || character == ' ') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let ip = part.split('/').next().unwrap_or(part);
        addresses.push(
            ip.parse()
                .with_context(|| format!("invalid address {part}"))?,
        );
    }
    if addresses.is_empty() {
        bail!("no addresses in {raw:?}");
    }
    Ok(addresses)
}

/// Accept `START-END` or a comma-separated list and store a contiguous range.
fn normalize_agent_range(raw: &str, count: u32, net: ipnet::IpNet) -> Result<String> {
    let raw = raw.trim();
    if let Some((start, end)) = raw.split_once('-') {
        let start: Ipv4Addr = start
            .trim()
            .parse()
            .with_context(|| format!("invalid agent range start in {raw}"))?;
        let end: Ipv4Addr = end
            .trim()
            .parse()
            .with_context(|| format!("invalid agent range end in {raw}"))?;
        ensure_in_cidr(net, start)?;
        ensure_in_cidr(net, end)?;
        let available = u32::from(end)
            .saturating_sub(u32::from(start))
            .saturating_add(1);
        if available < count {
            bail!("agent range {raw} has {available} address(es) for {count} agents");
        }
        return Ok(format!("{start}-{end}"));
    }
    let addresses = parse_ipv4_list(raw)?;
    if addresses.len() != count as usize {
        bail!(
            "expected {count} agent address(es) or a START-END range, got {}",
            addresses.len()
        );
    }
    let mut sorted = addresses;
    sorted.sort();
    let start = u32::from(sorted[0]);
    for (offset, ip) in sorted.iter().enumerate() {
        ensure_in_cidr(net, *ip)?;
        if u32::from(*ip) != start + offset as u32 {
            bail!("agent addresses must be contiguous; {raw} has a gap");
        }
    }
    Ok(format!("{}-{}", sorted[0], sorted[sorted.len() - 1]))
}

fn ensure_in_cidr(net: ipnet::IpNet, ip: Ipv4Addr) -> Result<()> {
    if net.contains(&std::net::IpAddr::V4(ip)) {
        Ok(())
    } else {
        bail!("address {ip} is outside {net}");
    }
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

/// Run the interactive wizard and, when the operator picked password auth,
/// the TLS probe / login / bootstrap; writes the config and returns its path
/// (`None` when cancelled).
pub fn run_interactive(
    state_dir: Option<&Path>,
    defaults: &pvekube_tui::wizard::WizardDefaults,
) -> Result<Option<PathBuf>> {
    let choices = pvekube_tui::wizard::discover_ssh_keys(default_ssh_dir());
    let mut terminal = ratatui::init();
    let mut state = pvekube_tui::wizard::WizardState::new(&choices);
    state.apply_defaults(defaults);
    let mut fingerprint: Option<String> = None;
    let mut bootstrapped = false;
    let mut attempts = 0u32;
    let mut pending: Option<pvekube_tui::wizard::ProxmoxRequest> = None;

    let selection = loop {
        if pending.is_none() {
            let outcome = pvekube_tui::wizard::run_until(
                &mut terminal,
                state,
                pvekube_tui::wizard::Step::Confirm,
            );
            state = outcome.state;
            match outcome.progress {
                pvekube_tui::wizard::WizardProgress::Cancelled => break None,
                pvekube_tui::wizard::WizardProgress::Reached(_) => {
                    break Some(state.to_init_options());
                }
                pvekube_tui::wizard::WizardProgress::NeedsProxmox(request) => {
                    pending = Some(request);
                }
            }
        }
        let request = pending.take().expect("set above");
        match proxmox_step_interactive(&mut terminal, &request, &mut state, &mut fingerprint) {
            Ok(()) => {
                bootstrapped = true;
            }
            Err(error) => {
                attempts += 1;
                if attempts >= 5 {
                    ratatui::restore();
                    return Err(error.context("Proxmox bootstrap failed 5 times"));
                }
                let outcome = pvekube_tui::wizard::resume_with_error(
                    &mut terminal,
                    state,
                    &format!("{error:#}"),
                );
                state = outcome.state;
                match outcome.progress {
                    pvekube_tui::wizard::WizardProgress::Cancelled => break None,
                    pvekube_tui::wizard::WizardProgress::NeedsProxmox(next) => {
                        pending = Some(next);
                    }
                    pvekube_tui::wizard::WizardProgress::Reached(_) => {
                        break Some(state.to_init_options());
                    }
                }
            }
        }
    };
    ratatui::restore();

    let Some(selection) = selection else {
        println!("cancelled");
        return Ok(None);
    };
    let mut options = options_from_selection(&selection);
    if bootstrapped {
        // The bootstrap already created the credentials; the config just
        // refers to the keyring entry it wrote.
        options.bootstrap = false;
        options.no_bootstrap = false;
        options.token_store = Some("keyring".to_owned());
        options.token_id = crate::bootstrap::PVEKUBE_TOKEN_ID.to_owned();
        options.password = None;
        options.tls_fingerprint = fingerprint.clone().or(options.tls_fingerprint);
    }
    run_init(&options, state_dir).map(Some)
}

/// TOFU the endpoint's certificate, log in with the wizard's password, and
/// run the idempotent bootstrap. The confirmed fingerprint is written back
/// into the wizard so the generated config pins exactly what was verified.
fn proxmox_step_interactive(
    terminal: &mut ratatui::DefaultTerminal,
    request: &pvekube_tui::wizard::ProxmoxRequest,
    state: &mut pvekube_tui::wizard::WizardState,
    fingerprint: &mut Option<String>,
) -> Result<()> {
    let runtime = tokio::runtime::Runtime::new().context("tokio runtime")?;
    let probed = runtime
        .block_on(crate::bootstrap::probe_tls(&request.endpoint))
        .map_err(|error| anyhow::anyhow!("TLS probe failed: {error}"))?;
    if !pvekube_tui::wizard::confirm_fingerprint(terminal, &request.endpoint, &probed) {
        *fingerprint = None;
        bail!("fingerprint not confirmed");
    }
    *fingerprint = Some(probed.clone());
    state.set_fingerprint(&probed);

    let totp = std::env::var("PVE_TOTP")
        .ok()
        .filter(|value| !value.is_empty())
        .map(SecretString::from)
        .or_else(|| {
            pvekube_tui::wizard::prompt_totp(terminal)
                .filter(|code| !code.is_empty())
                .map(|code| SecretString::from(code.to_string()))
        });
    let password = SecretString::from(request.password.to_string());

    runtime.block_on(async {
        let client = crate::bootstrap::ticket_login(
            &request.endpoint,
            &request.username,
            password,
            fingerprint.as_deref(),
            totp,
        )
        .await
        .map_err(|error| anyhow::anyhow!("Proxmox login failed: {error}"))?;
        crate::bootstrap::bootstrap(&client, &request.cluster, false).await?;
        Ok(())
    })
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
        tls_fingerprint: selection
            .tls_fingerprint
            .clone()
            .or_else(|| selection.fingerprint.clone()),
        storage: selection.storage.clone(),
        bridge: selection.bridge.clone(),
        proxmox_nodes: selection.pve_nodes.clone(),
        proxmox_user: selection.proxmox_user.clone(),
        bootstrap: selection.password.is_some(),
        no_bootstrap: false,
        rotate_token: false,
        token_store: selection.password.as_ref().map(|_| "keyring".to_owned()),
        password: selection.password.clone(),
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
        server_ips: Some(selection.server_ips.clone()),
        agent_ips: Some(selection.agent_ips.clone()),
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

    #[test]
    fn fingerprints_match_with_or_without_colons() {
        let probed = "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:\
aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99";
        let compact = "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
        assert!(fingerprints_agree(compact, probed).expect("compare"));
        assert!(!fingerprints_agree(&"ab".repeat(32), probed).expect("compare"));
    }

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
            proxmox_user: "root@pam".to_owned(),
            bootstrap: false,
            no_bootstrap: false,
            rotate_token: false,
            token_store: None,
            password: None,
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
            server_ips: None,
            agent_ips: None,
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
        assert_eq!(config.servers.nodes[0].ip.to_string(), "192.168.10.10/24");
        assert_eq!(config.servers.nodes[2].ip.to_string(), "192.168.10.12/24");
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
    fn explicit_server_and_agent_addresses_replace_the_defaults() {
        let mut options = with_test_key(options());
        options.server_count = 1;
        options.agent_count = 2;
        options.cidr = "10.0.0.0/24".to_owned();
        options.gateway = Ipv4Addr::new(10, 0, 0, 1);
        options.api_vip = None;
        options.server_ips = Some("10.0.0.11".to_owned());
        options.agent_ips = Some("10.0.0.21,10.0.0.22".to_owned());
        let config = generate_config(&options).expect("generate");
        assert_eq!(config.servers.nodes[0].ip.to_string(), "10.0.0.11/24");
        assert_eq!(
            config.agents.ip_range.as_deref(),
            Some("10.0.0.21-10.0.0.22")
        );
    }

    #[test]
    fn addresses_outside_the_default_lan_select_their_slash24() {
        let mut options = with_test_key(options());
        options.server_count = 1;
        options.agent_count = 2;
        options.api_vip = None;
        options.server_ips = Some("10.0.0.50".to_owned());
        options.agent_ips = Some("10.0.0.51-10.0.0.52".to_owned());
        let config = generate_config(&options).expect("generate");
        assert_eq!(config.network.cidr.to_string(), "10.0.0.0/24");
        assert_eq!(config.network.gateway, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(config.servers.nodes[0].ip.to_string(), "10.0.0.50/24");
        assert_eq!(
            config.agents.ip_range.as_deref(),
            Some("10.0.0.51-10.0.0.52")
        );
        assert!(pvekube_core::validate(&config).is_ok());
    }

    #[test]
    fn success_message_names_the_defaults_and_the_next_commands() {
        let config = generate_config(&with_test_key(options())).expect("generate");
        let message = success_message(Path::new("/tmp/lab/cluster.yaml"), "sha256:abc", &config);
        assert!(message.contains("wrote /tmp/lab/cluster.yaml"), "{message}");
        assert!(message.contains("content hash: sha256:abc"), "{message}");
        assert!(
            message.contains("network   192.168.10.0/24 via 192.168.10.1"),
            "{message}"
        );
        assert!(
            message.contains("proxmox   storage local-lvm, bridge vmbr0"),
            "{message}"
        );
        assert!(
            message.contains(
                "nodes     3 servers at 192.168.10.10/24, 192.168.10.11/24, 192.168.10.12/24; 2 agents at 192.168.10.21-192.168.10.22"
            ),
            "{message}"
        );
        assert!(
            message.contains("token     environment variable PVE_TOKEN_SECRET"),
            "{message}"
        );
        assert!(
            message.contains("pvekube plan -c /tmp/lab/cluster.yaml"),
            "{message}"
        );
        assert!(
            message.contains("pvekube up -c /tmp/lab/cluster.yaml"),
            "{message}"
        );
        assert!(!message.contains("pvekube validate"), "{message}");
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
