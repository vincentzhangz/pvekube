//! Pure, offline validation of a parsed config. Environment checks (SSH key
//! readability, Proxmox reachability) belong to `doctor` and run separately so
//! `validate` stays deterministic and usable in CI.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::Ipv4Addr;

use ipnet::{IpNet, Ipv4Net};
use schemars::JsonSchema;
use semver::Version;
use serde::Serialize;
use url::Url;

use crate::catalog::{self, SupportStatus};
use crate::config::{AgentOverride, AgentsSection, ClusterConfig, Distro, NodeDefaults, SecretRef};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: String,
    pub path: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ValidationReport {
    pub diagnostics: Vec<Diagnostic>,
}

impl ValidationReport {
    pub fn error(&mut self, code: &str, path: impl Into<String>, message: impl Into<String>) {
        self.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            code: code.to_owned(),
            path: path.into(),
            message: message.into(),
        });
    }

    pub fn warning(&mut self, code: &str, path: impl Into<String>, message: impl Into<String>) {
        self.diagnostics.push(Diagnostic {
            severity: Severity::Warning,
            code: code.to_owned(),
            path: path.into(),
            message: message.into(),
        });
    }

    pub fn errors(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
    }

    pub fn warnings(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning)
    }

    pub fn error_count(&self) -> usize {
        self.errors().count()
    }

    pub fn warning_count(&self) -> usize {
        self.warnings().count()
    }

    pub fn is_ok(&self) -> bool {
        self.error_count() == 0
    }
}

impl fmt::Display for ValidationReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for diagnostic in &self.diagnostics {
            writeln!(
                f,
                "{}: {}: {}",
                diagnostic.severity.as_str(),
                diagnostic.path,
                diagnostic.message
            )?;
        }
        write!(
            f,
            "{} error(s), {} warning(s)",
            self.error_count(),
            self.warning_count()
        )
    }
}

pub fn validate(config: &ClusterConfig) -> ValidationReport {
    Validator::new(config).run()
}

struct Validator<'a> {
    config: &'a ClusterConfig,
    report: ValidationReport,
    cidr: Option<Ipv4Net>,
    gateway: Ipv4Addr,
    vip: Option<Ipv4Addr>,
    dhcp: Option<(Ipv4Addr, Ipv4Addr)>,
    k3s: Option<Version>,
    node_ips: Vec<(String, Ipv4Addr)>,
    vmids: HashMap<u32, String>,
    pools: Vec<(String, Vec<(u32, u32)>)>,
}

impl<'a> Validator<'a> {
    fn new(config: &'a ClusterConfig) -> Self {
        Self {
            config,
            report: ValidationReport::default(),
            cidr: None,
            gateway: config.network.gateway,
            vip: config.network.api_vip,
            dhcp: None,
            k3s: None,
            node_ips: Vec::new(),
            vmids: HashMap::new(),
            pools: Vec::new(),
        }
    }

    fn run(mut self) -> ValidationReport {
        self.check_api_version();
        self.check_cluster();
        self.check_network();
        self.check_proxmox();
        self.check_os_and_template();
        self.check_ssh();
        self.check_servers();
        self.check_agents();
        self.check_k3s();
        self.check_metallb();
        self.check_istio();
        self.report
    }

    fn error(&mut self, code: &str, path: impl Into<String>, message: impl Into<String>) {
        self.report.error(code, path, message);
    }

    fn warning(&mut self, code: &str, path: impl Into<String>, message: impl Into<String>) {
        self.report.warning(code, path, message);
    }

    fn check_api_version(&mut self) {
        if self.config.api_version != crate::config::API_VERSION {
            self.error(
                "config.api_version",
                "apiVersion",
                format!(
                    "expected {:?}, got {:?}",
                    crate::config::API_VERSION,
                    self.config.api_version
                ),
            );
        }
        if self.config.meta.schema_version != crate::config::SCHEMA_VERSION {
            self.error(
                "config.schema_version",
                "meta.schemaVersion",
                format!(
                    "unsupported schema version {}; this build supports {}",
                    self.config.meta.schema_version,
                    crate::config::SCHEMA_VERSION
                ),
            );
        }
    }

    fn check_cluster(&mut self) {
        let cluster = self.config.cluster.clone();
        if !is_dns_label(&cluster.name) {
            self.error(
                "cluster.name",
                "cluster.name",
                "must be a DNS-1123 label (lowercase letters, digits, '-', max 63)",
            );
        }

        match parse_k3s_version(&cluster.k3s_version) {
            Ok(version) => self.k3s = Some(version),
            Err(message) => self.error("cluster.k3s_version", "cluster.k3sVersion", message),
        }

        let pod = match v4_net(&cluster.cluster_cidr) {
            Some(net) => {
                self.check_cidr_size("cluster.clusterCIDR", &net);
                Some(net)
            }
            None => {
                self.error(
                    "cluster.cluster_cidr",
                    "cluster.clusterCIDR",
                    "must be an IPv4 CIDR",
                );
                None
            }
        };
        let service = match v4_net(&cluster.service_cidr) {
            Some(net) => {
                self.check_cidr_size("cluster.serviceCIDR", &net);
                Some(net)
            }
            None => {
                self.error(
                    "cluster.service_cidr",
                    "cluster.serviceCIDR",
                    "must be an IPv4 CIDR",
                );
                None
            }
        };

        if let (Some(pod), Some(service)) = (pod, service)
            && nets_overlap(pod, service)
        {
            self.error(
                "cluster.cidr_overlap",
                "cluster.clusterCIDR",
                format!(
                    "clusterCIDR {} overlaps serviceCIDR {}",
                    cluster.cluster_cidr, cluster.service_cidr
                ),
            );
        }
    }

    fn check_cidr_size(&mut self, path: &str, net: &Ipv4Net) {
        if net.prefix_len() > 29 {
            self.warning(
                "cluster.cidr_small",
                path,
                format!("{net} has fewer than 8 addresses"),
            );
        }
    }

    fn check_network(&mut self) {
        let network = self.config.network.clone();
        let Some(cidr) = v4_net(&network.cidr) else {
            self.error(
                "network.cidr",
                "network.cidr",
                "must be an IPv4 CIDR such as 192.168.10.0/24",
            );
            return;
        };
        self.cidr = Some(cidr);

        if !cidr.contains(&self.gateway) {
            self.error(
                "network.gateway",
                "network.gateway",
                format!("{} is outside network.cidr {cidr}", self.gateway),
            );
        }

        if network.dns.is_empty() {
            self.warning(
                "network.dns_empty",
                "network.dns",
                "no DNS servers configured; nodes will not resolve names",
            );
        }

        if let Some(vip) = self.vip {
            if !cidr.contains(&vip) {
                self.error(
                    "network.api_vip",
                    "network.apiVIP",
                    format!("{vip} is outside network.cidr {cidr}"),
                );
            }
            if vip == self.gateway {
                self.error(
                    "network.api_vip",
                    "network.apiVIP",
                    "apiVIP must differ from the gateway",
                );
            }
        }

        if let Some(raw) = &network.dhcp_range {
            match parse_ip_range(raw) {
                Ok((start, end)) => {
                    self.dhcp = Some((start, end));
                    if !cidr.contains(&start) || !cidr.contains(&end) {
                        self.error(
                            "network.dhcp_range",
                            "network.dhcpRange",
                            format!("{raw} is not fully inside network.cidr {cidr}"),
                        );
                    }
                    if let Some(vip) = self.vip
                        && ip_in_range(vip, start, end)
                    {
                        self.error(
                            "network.vip_in_dhcp",
                            "network.apiVIP",
                            format!("{vip} is inside dhcpRange {raw}; the VIP must be static"),
                        );
                    }
                    if ip_in_range(self.gateway, start, end) {
                        self.warning(
                            "network.gateway_in_dhcp",
                            "network.gateway",
                            format!(
                                "gateway {} is inside dhcpRange {raw}; reserve it in the DHCP server",
                                self.gateway
                            ),
                        );
                    }
                }
                Err(message) => self.error(
                    "network.dhcp_range",
                    "network.dhcpRange",
                    format!("{message}; expected START-END"),
                ),
            }
        }

        if let Some(vlan) = network.vlan
            && !(1..=4094).contains(&vlan)
        {
            self.error(
                "network.vlan",
                "network.vlan",
                format!("VLAN ID {vlan} is outside 1-4094"),
            );
        }

        for (path, net) in [
            ("cluster.clusterCIDR", self.config.cluster.cluster_cidr),
            ("cluster.serviceCIDR", self.config.cluster.service_cidr),
        ] {
            if let Some(other) = v4_net(&net)
                && nets_overlap(cidr, other)
            {
                self.error(
                    "network.cidr_overlap",
                    path,
                    format!("{other} overlaps the LAN network.cidr {cidr}"),
                );
            }
        }
    }

    fn check_proxmox(&mut self) {
        let proxmox = self.config.proxmox.clone();
        match Url::parse(&proxmox.endpoint) {
            Ok(url) => {
                if url.scheme() != "https" {
                    self.error("proxmox.endpoint", "proxmox.endpoint", "must use https://");
                }
                if url.host_str().is_none() {
                    self.error("proxmox.endpoint", "proxmox.endpoint", "missing host");
                }
            }
            Err(error) => self.error(
                "proxmox.endpoint",
                "proxmox.endpoint",
                format!("invalid URL: {error}"),
            ),
        }

        let (user_part, token_part) = proxmox.token_id.split_once('!').unwrap_or_default();
        if !user_part.contains('@') || token_part.is_empty() {
            self.error(
                "proxmox.token_id",
                "proxmox.tokenId",
                "expected USER@REALM!TOKEN_NAME, e.g. pvekube@pve!installer",
            );
        }

        if let Some(fingerprint) = &proxmox.tls_fingerprint {
            let normalized: String = fingerprint
                .chars()
                .filter(|c| *c != ':')
                .collect::<String>()
                .to_ascii_uppercase();
            if normalized.len() != 64 || !normalized.chars().all(|c| c.is_ascii_hexdigit()) {
                self.error(
                    "proxmox.tls_fingerprint",
                    "proxmox.tlsFingerprint",
                    "expected a SHA-256 certificate fingerprint (64 hex digits, ':' optional)",
                );
            }
        }

        if proxmox.storage.trim().is_empty() {
            self.error("proxmox.storage", "proxmox.storage", "must not be empty");
        }
        if proxmox.bridge.trim().is_empty() {
            self.error("proxmox.bridge", "proxmox.bridge", "must not be empty");
        }
        if proxmox.nodes.is_empty() {
            self.error(
                "proxmox.nodes",
                "proxmox.nodes",
                "list at least one Proxmox node",
            );
        }
        check_unique(
            &mut self.report,
            "proxmox.nodes",
            "proxmox.nodes",
            &proxmox.nodes,
        );

        if let SecretRef::Env { env } = &proxmox.token_secret
            && env.trim().is_empty()
        {
            self.error(
                "proxmox.token_secret",
                "proxmox.tokenSecret.env",
                "environment variable name must not be empty",
            );
        }
    }

    fn check_os_and_template(&mut self) {
        let os = self.config.os.clone();
        match catalog::os_image(&os.distro, &os.version) {
            Some(image) => match image.status {
                SupportStatus::Eol => self.error(
                    "os.eol",
                    "os.version",
                    format!(
                        "{} {} is end-of-life; choose a supported release",
                        os.distro.as_str(),
                        os.version
                    ),
                ),
                SupportStatus::Experimental => self.warning(
                    "os.experimental",
                    "os.version",
                    format!("{} {} is experimental", os.distro.as_str(), os.version),
                ),
                SupportStatus::Supported => {}
            },
            None => self.error(
                "os.unknown",
                "os.version",
                format!(
                    "{} {} is not in the embedded OS catalog",
                    os.distro.as_str(),
                    os.version
                ),
            ),
        }

        if os.distro == Distro::Rocky || os.distro == Distro::AlmaLinux {
            self.warning(
                "os.selinux",
                "os.distro",
                "RHEL-family images need the SELinux policy installed; this is handled during OS prep",
            );
        }

        let template = self.config.template.clone();
        self.check_vmid("template.vmid", template.vmid, "template");

        if let Some(path) = &template.image_file
            && !path.exists()
        {
            self.error(
                "template.imageFile",
                "template.imageFile",
                format!("image file does not exist: {}", path.display()),
            );
        }
        if template.image_file.is_some() && template.image_url.is_some() {
            self.error(
                "template.imageFile",
                "template.imageUrl",
                "set either imageFile or imageUrl, not both: pick one",
            );
        }
        if template.image_url.is_some() && template.image_checksum.is_none() {
            self.error(
                "template.imageChecksum",
                "template.imageChecksum",
                "a custom imageUrl requires imageChecksum",
            );
        }
        if let Some(checksum) = &template.image_checksum {
            let valid_length = matches!(checksum.len(), 64 | 128);
            let all_hex = checksum.bytes().all(|byte| byte.is_ascii_hexdigit());
            if !valid_length || !all_hex {
                self.error(
                    "template.checksumAlgorithm",
                    "template.imageChecksum",
                    format!(
                        "cannot infer sha256/sha512: expected 64 or 128 hex characters, found {} characters",
                        checksum.len()
                    ),
                );
            }
        }
    }

    fn check_ssh(&mut self) {
        let ssh = self.config.ssh.clone();
        if !is_unix_user(&ssh.user) {
            self.error(
                "ssh.user",
                "ssh.user",
                "must be a valid Unix user name (lowercase letters, digits, '_', '-')",
            );
        }
        if ssh.user == "root" {
            self.warning(
                "ssh.root",
                "ssh.user",
                "root login is discouraged; use a sudo-capable user",
            );
        }
        if ssh.private_key_file.as_os_str().is_empty() {
            self.error(
                "ssh.private_key_file",
                "ssh.privateKeyFile",
                "must not be empty",
            );
        }
        if let Some(fingerprint) = &ssh.fingerprint
            && !fingerprint.starts_with("SHA256:")
        {
            self.error(
                "ssh.fingerprint",
                "ssh.fingerprint",
                "expected an OpenSSH SHA256:... fingerprint",
            );
        }
        if ssh
            .extra_authorized_keys
            .iter()
            .any(|path| path.as_os_str().is_empty())
        {
            self.error(
                "ssh.extra_keys",
                "ssh.extraAuthorizedKeys",
                "key paths must not be empty",
            );
        }
    }

    fn check_servers(&mut self) {
        let servers = self.config.servers.clone();
        if !matches!(servers.nodes.len(), 1 | 3) {
            self.error(
                "servers.count",
                "servers.nodes",
                format!(
                    "k3s requires 1 or 3 servers (odd quorum), found {}",
                    servers.nodes.len()
                ),
            );
        }
        check_node_defaults(&mut self.report, "servers.defaults", &servers.defaults);

        let mut names = HashSet::new();
        for (index, node) in servers.nodes.iter().enumerate() {
            let path = format!("servers.nodes[{index}]");
            if !is_dns_label(&node.name) {
                self.error(
                    "servers.name",
                    format!("{path}.name"),
                    "must be a DNS-1123 label",
                );
            }
            if !names.insert(node.name.clone()) {
                self.error(
                    "servers.duplicate_name",
                    format!("{path}.name"),
                    format!("duplicate server name {:?}", node.name),
                );
            }
            self.check_node_net(&node.name, &format!("{path}.ip"), &node.ip);
            self.check_proxmox_node(&path, node.proxmox_node.as_deref());
            if let Some(vmid) = node.vmid {
                self.check_vmid(&format!("{path}.vmid"), vmid, &node.name);
            }
            check_node_resources(
                &mut self.report,
                &path,
                node.cpu,
                node.memory_mib,
                node.disk_gib,
            );
        }
    }

    fn check_agents(&mut self) {
        let agents = self.config.agents.clone();
        check_node_defaults(&mut self.report, "agents.defaults", &agents.defaults);

        let explicit = !agents.nodes.is_empty();
        let counted = agents.count.is_some();
        if explicit && counted {
            self.error(
                "agents.mode",
                "agents.count",
                "use either agents.count + agents.ipRange or agents.nodes, not both",
            );
        }
        if !explicit && !counted {
            self.error(
                "agents.required",
                "agents",
                "configure at least one agent via agents.count + agents.ipRange or agents.nodes",
            );
        }
        if agents.ip_range.is_some() && !counted {
            self.warning(
                "agents.ip_range_unused",
                "agents.ipRange",
                "ipRange is ignored without agents.count",
            );
        }

        let mut overrides: HashMap<String, (usize, &AgentOverride)> = HashMap::new();
        for (index, item) in agents.overrides.iter().enumerate() {
            if overrides.insert(item.name.clone(), (index, item)).is_some() {
                self.error(
                    "agents.duplicate_override",
                    format!("agents.overrides[{index}].name"),
                    format!("duplicate override for {:?}", item.name),
                );
            }
        }
        let mut used_overrides = HashSet::new();

        if counted && !explicit {
            self.check_counted_agents(&agents, &overrides, &mut used_overrides);
        } else if explicit {
            if !agents.overrides.is_empty() {
                self.warning(
                    "agents.overrides_ignored",
                    "agents.overrides",
                    "overrides only apply to agents generated from agents.count; move fields into agents.nodes",
                );
            }
            self.check_explicit_agents(&agents);
        }

        for (index, item) in agents.overrides.iter().enumerate() {
            if !used_overrides.contains(item.name.as_str()) && !explicit {
                self.warning(
                    "agents.unknown_override",
                    format!("agents.overrides[{index}].name"),
                    format!("no generated agent named {:?}", item.name),
                );
            }
            let path = format!("agents.overrides[{index}]");
            self.check_proxmox_node(&path, item.proxmox_node.as_deref());
            if let Some(vmid) = item.vmid {
                self.check_vmid(&format!("{path}.vmid"), vmid, &item.name);
            }
            check_node_resources(
                &mut self.report,
                &path,
                item.cpu,
                item.memory_mib,
                item.disk_gib,
            );
        }
    }

    fn check_counted_agents(
        &mut self,
        agents: &AgentsSection,
        overrides: &HashMap<String, (usize, &AgentOverride)>,
        used: &mut HashSet<String>,
    ) {
        let Some(count) = agents.count else {
            return;
        };
        if count == 0 {
            self.error("agents.count", "agents.count", "must be greater than zero");
            return;
        }
        let Some(raw) = &agents.ip_range else {
            self.error(
                "agents.ip_range",
                "agents.ipRange",
                "required when agents.count is set",
            );
            return;
        };
        let (start, end) = match parse_ip_range(raw) {
            Ok(range) => range,
            Err(message) => {
                self.error(
                    "agents.ip_range",
                    "agents.ipRange",
                    format!("{message}; expected START-END"),
                );
                return;
            }
        };
        if let Some(cidr) = self.cidr
            && (!cidr.contains(&start) || !cidr.contains(&end))
        {
            self.error(
                "agents.ip_range",
                "agents.ipRange",
                format!("{raw} is not fully inside network.cidr {cidr}"),
            );
        }
        let available = range_size(start, end);
        if u64::from(count) > available {
            self.error(
                "agents.ip_range_size",
                "agents.ipRange",
                format!("{raw} has {available} address(es) but agents.count is {count}"),
            );
            return;
        }

        let start_u32 = u32::from(start);
        for index in 0..count {
            let name = format!("k3s-agent-{}", index + 1);
            let generated = Ipv4Addr::from(start_u32 + u32::from(index));
            match overrides.get(&name) {
                Some((override_index, item)) => {
                    used.insert(name.clone());
                    match item.ip.as_ref() {
                        Some(net) => {
                            self.check_node_net(
                                &name,
                                &format!("agents.overrides[{override_index}].ip"),
                                net,
                            );
                        }
                        None => {
                            self.check_ip(&name, "agents.ipRange", generated);
                        }
                    }
                }
                None => {
                    self.check_ip(&name, "agents.ipRange", generated);
                }
            }
        }
    }

    fn check_explicit_agents(&mut self, agents: &AgentsSection) {
        let mut names = HashSet::new();
        for (index, node) in agents.nodes.iter().enumerate() {
            let path = format!("agents.nodes[{index}]");
            if !is_dns_label(&node.name) {
                self.error(
                    "agents.name",
                    format!("{path}.name"),
                    "must be a DNS-1123 label",
                );
            }
            if !names.insert(node.name.clone()) {
                self.error(
                    "agents.duplicate_name",
                    format!("{path}.name"),
                    format!("duplicate agent name {:?}", node.name),
                );
            }
            self.check_node_net(&node.name, &format!("{path}.ip"), &node.ip);
            self.check_proxmox_node(&path, node.proxmox_node.as_deref());
            if let Some(vmid) = node.vmid {
                self.check_vmid(&format!("{path}.vmid"), vmid, &node.name);
            }
            check_node_resources(
                &mut self.report,
                &path,
                node.cpu,
                node.memory_mib,
                node.disk_gib,
            );
        }
    }

    fn check_k3s(&mut self) {
        let k3s = self.config.k3s.clone();
        if k3s.etcd_snapshots.retention == 0 {
            self.error(
                "k3s.snapshot_retention",
                "k3s.etcdSnapshots.retention",
                "must be greater than zero",
            );
        }
        if k3s.etcd_snapshots.schedule.split_whitespace().count() != 5 {
            self.warning(
                "k3s.snapshot_schedule",
                "k3s.etcdSnapshots.schedule",
                "expected a 5-field cron expression",
            );
        }
        if !k3s.secrets_encryption {
            self.warning(
                "k3s.secrets_encryption",
                "k3s.secretsEncryption",
                "secrets encryption is disabled; enable it for production clusters",
            );
        }
        if k3s.etcd_snapshots.schedule.trim().is_empty() {
            self.error(
                "k3s.snapshot_schedule",
                "k3s.etcdSnapshots.schedule",
                "must not be empty",
            );
        }
        if let Some(s3) = &k3s.etcd_snapshots.s3 {
            if s3.bucket.trim().is_empty() {
                self.error(
                    "k3s.snapshot_s3_bucket",
                    "k3s.etcdSnapshots.s3.bucket",
                    "must not be empty",
                );
            }
            if s3.endpoint.as_deref().is_some_and(|endpoint| {
                !endpoint.starts_with("https://") && !endpoint.starts_with("http://")
            }) {
                self.error(
                    "k3s.snapshot_s3_endpoint",
                    "k3s.etcdSnapshots.s3.endpoint",
                    "must be an http(s) URL (MinIO and other S3-compatible stores)",
                );
            }
        }

        if self.config.metallb.enabled && !k3s.disable.iter().any(|item| item == "servicelb") {
            self.warning(
                "k3s.servicelb_enabled",
                "k3s.disable",
                "MetalLB is enabled but k3s servicelb is not disabled; both will claim LoadBalancer services",
            );
        }
        if self.config.istio.enabled
            && self.config.istio.ingress_gateway.enabled
            && !k3s.disable.iter().any(|item| item == "traefik")
        {
            self.warning(
                "k3s.traefik_enabled",
                "k3s.disable",
                "Istio ingress is enabled but k3s traefik is not disabled; they will compete for ports 80/443",
            );
        }
    }

    fn check_metallb(&mut self) {
        let metallb = self.config.metallb.clone();
        if !metallb.enabled {
            if !metallb.pools.is_empty() {
                self.warning(
                    "metallb.disabled",
                    "metallb.pools",
                    "pools are ignored because metallb.enabled is false",
                );
            }
            return;
        }

        let version = match parse_plain_version(&metallb.version) {
            Ok(version) => Some(version),
            Err(message) => {
                self.error("metallb.version", "metallb.version", message);
                None
            }
        };
        let k3s = self.k3s.clone();
        if let (Some(k3s), Some(version)) = (&k3s, &version)
            && !catalog::metallb_supported(k3s, version)
        {
            self.error(
                "metallb.unsupported",
                "metallb.version",
                format!(
                    "MetalLB {} is not supported with k3s {}; see the embedded compatibility matrix",
                    metallb.version, self.config.cluster.k3s_version
                ),
            );
        }

        if metallb.pools.is_empty() {
            self.error(
                "metallb.pools",
                "metallb.pools",
                "MetalLB is enabled but no IPAddressPool is configured",
            );
        }

        let node_ips = self.node_ips.clone();
        let mut names = HashSet::new();
        let mut all_ranges: Vec<(String, Vec<(u32, u32)>)> = Vec::new();
        for (index, pool) in metallb.pools.iter().enumerate() {
            let path = format!("metallb.pools[{index}]");
            if !is_dns_label(&pool.name) {
                self.error(
                    "metallb.pool_name",
                    format!("{path}.name"),
                    "must be a DNS-1123 label",
                );
            }
            if !names.insert(pool.name.clone()) {
                self.error(
                    "metallb.duplicate_pool",
                    format!("{path}.name"),
                    format!("duplicate pool name {:?}", pool.name),
                );
            }
            if pool.addresses.is_empty() {
                self.error(
                    "metallb.pool_empty",
                    format!("{path}.addresses"),
                    "must contain at least one address or range",
                );
            }

            let mut ranges = Vec::new();
            for (address_index, raw) in pool.addresses.iter().enumerate() {
                let address_path = format!("{path}.addresses[{address_index}]");
                let (start, end) = match parse_pool_address(raw) {
                    Ok(range) => range,
                    Err(message) => {
                        self.error("metallb.pool_address", &address_path, message);
                        continue;
                    }
                };
                let range_u32 = (u32::from(start), u32::from(end));
                if let Some(cidr) = self.cidr
                    && (!cidr.contains(&start) || !cidr.contains(&end))
                {
                    self.error(
                        "metallb.pool_outside_lan",
                        &address_path,
                        format!("{raw} is not fully inside network.cidr {cidr}"),
                    );
                }
                if let Some(vip) = self.vip
                    && ip_in_range(vip, start, end)
                {
                    self.error(
                        "metallb.pool_contains_vip",
                        &address_path,
                        format!("{raw} contains the API VIP {vip}"),
                    );
                }
                if ip_in_range(self.gateway, start, end) {
                    self.error(
                        "metallb.pool_contains_gateway",
                        &address_path,
                        format!("{raw} contains the gateway {}", self.gateway),
                    );
                }
                if let Some((dhcp_start, dhcp_end)) = self.dhcp
                    && ranges_overlap(range_u32, (u32::from(dhcp_start), u32::from(dhcp_end)))
                {
                    self.error(
                        "metallb.pool_overlaps_dhcp",
                        &address_path,
                        format!("{raw} overlaps network.dhcpRange"),
                    );
                }
                for (node_name, node_ip) in &node_ips {
                    if ip_in_range(*node_ip, start, end) {
                        self.error(
                            "metallb.pool_contains_node",
                            &address_path,
                            format!("{raw} contains node {node_name} ({node_ip})"),
                        );
                    }
                }
                for (other_name, other_ranges) in &all_ranges {
                    if other_ranges
                        .iter()
                        .any(|other| ranges_overlap(range_u32, *other))
                    {
                        self.error(
                            "metallb.pool_overlap",
                            &address_path,
                            format!("{raw} overlaps pool {other_name:?}"),
                        );
                    }
                }
                ranges.push(range_u32);
            }
            all_ranges.push((pool.name.clone(), ranges));
        }
        self.pools = all_ranges;
    }

    fn check_istio(&mut self) {
        let istio = self.config.istio.clone();
        if !istio.enabled {
            if !istio.inject_namespaces.is_empty() {
                self.warning(
                    "istio.disabled",
                    "istio.injectNamespaces",
                    "namespaces are ignored because istio.enabled is false",
                );
            }
            return;
        }

        let version = match parse_plain_version(&istio.version) {
            Ok(version) => Some(version),
            Err(message) => {
                self.error("istio.version", "istio.version", message);
                None
            }
        };
        let k3s = self.k3s.clone();
        if let (Some(k3s), Some(version)) = (&k3s, &version)
            && !catalog::istio_supported(k3s, version)
        {
            self.error(
                "istio.unsupported",
                "istio.version",
                format!(
                    "Istio {} is not supported with k3s {}; see the embedded compatibility matrix",
                    istio.version, self.config.cluster.k3s_version
                ),
            );
        }
        if istio.profile == crate::config::IstioProfile::Ambient {
            self.warning(
                "istio.ambient",
                "istio.profile",
                "the ambient profile is experimental in this release",
            );
        }

        let gateway = istio.ingress_gateway.clone();
        if gateway.enabled {
            if !self.config.metallb.enabled {
                self.warning(
                    "istio.no_metallb",
                    "istio.ingressGateway",
                    "MetalLB is disabled; the ingress gateway LoadBalancer may stay pending",
                );
            }

            let pool_ranges = self.pools.clone();
            let selected = gateway.pool.as_deref().map(|name| {
                pool_ranges
                    .iter()
                    .find(|(pool_name, _)| pool_name == name)
                    .map(|(_, ranges)| ranges.clone())
            });
            if let Some(name) = &gateway.pool
                && matches!(selected, Some(None))
            {
                self.error(
                    "istio.unknown_pool",
                    "istio.ingressGateway.pool",
                    format!("pool {name:?} is not defined in metallb.pools"),
                );
            }
            if let Some(ip) = gateway.load_balancer_ip {
                let ranges: Vec<(u32, u32)> = match &selected {
                    Some(Some(ranges)) => ranges.clone(),
                    Some(None) => Vec::new(),
                    None => pool_ranges
                        .iter()
                        .flat_map(|(_, ranges)| ranges.iter().copied())
                        .collect(),
                };
                if !ranges.is_empty()
                    && !ranges.iter().any(|(start, end)| {
                        ip_in_range(ip, Ipv4Addr::from(*start), Ipv4Addr::from(*end))
                    })
                {
                    self.error(
                        "istio.gateway_ip",
                        "istio.ingressGateway.loadBalancerIP",
                        format!("{ip} is not inside the selected MetalLB pool"),
                    );
                }
            }
        }

        let mut namespaces = HashSet::new();
        for (index, namespace) in istio.inject_namespaces.iter().enumerate() {
            if !is_dns_label(namespace) {
                self.error(
                    "istio.namespace",
                    format!("istio.injectNamespaces[{index}]"),
                    "must be a DNS-1123 label",
                );
            }
            if !namespaces.insert(namespace.clone()) {
                self.warning(
                    "istio.duplicate_namespace",
                    format!("istio.injectNamespaces[{index}]"),
                    format!("duplicate namespace {namespace:?}"),
                );
            }
        }
    }

    fn check_node_net(&mut self, label: &str, path: &str, net: &IpNet) -> Option<Ipv4Addr> {
        let Some(net) = v4_net(net) else {
            self.error("node.ip", path, "must be an IPv4 address with a prefix");
            return None;
        };
        self.check_ip(label, path, net.addr())
    }

    fn check_ip(&mut self, label: &str, path: &str, ip: Ipv4Addr) -> Option<Ipv4Addr> {
        let mut ok = true;
        if let Some(cidr) = self.cidr
            && !cidr.contains(&ip)
        {
            self.error(
                "node.ip_outside_lan",
                path,
                format!("{ip} is outside network.cidr {cidr}"),
            );
            ok = false;
        }
        if ip == self.gateway {
            self.error(
                "node.ip_gateway",
                path,
                format!("{ip} is the network gateway"),
            );
            ok = false;
        }
        if Some(ip) == self.vip {
            self.error("node.ip_vip", path, format!("{ip} is the API VIP"));
            ok = false;
        }
        if let Some((start, end)) = self.dhcp
            && ip_in_range(ip, start, end)
        {
            self.error(
                "node.ip_in_dhcp",
                path,
                format!("{ip} is inside network.dhcpRange; nodes need static addresses"),
            );
            ok = false;
        }
        let duplicate = self
            .node_ips
            .iter()
            .find(|(_, used)| *used == ip)
            .map(|(other, _)| other.clone());
        if let Some(other) = duplicate {
            self.error(
                "node.duplicate_ip",
                path,
                format!("{ip} is already used by {other}"),
            );
            ok = false;
        }
        if ok {
            self.node_ips.push((label.to_owned(), ip));
            Some(ip)
        } else {
            None
        }
    }

    fn check_proxmox_node(&mut self, path: &str, node: Option<&str>) {
        if let Some(node) = node
            && !self.config.proxmox.nodes.iter().any(|item| item == node)
        {
            self.error(
                "node.unknown_proxmox_node",
                format!("{path}.proxmoxNode"),
                format!("{node:?} is not listed in proxmox.nodes"),
            );
        }
    }

    fn check_vmid(&mut self, path: &str, vmid: u32, label: &str) {
        if !(100..=999_999_999).contains(&vmid) {
            self.error(
                "vmid.range",
                path,
                format!("VMID {vmid} is outside the Proxmox range 100-999999999"),
            );
            return;
        }
        if let Some(previous) = self.vmids.insert(vmid, label.to_owned()) {
            self.error(
                "vmid.duplicate",
                path,
                format!("VMID {vmid} is already used by {previous}"),
            );
        }
    }
}

fn check_node_defaults(report: &mut ValidationReport, path: &str, defaults: &NodeDefaults) {
    if defaults.cpu == 0 {
        report.error(
            "node.cpu",
            format!("{path}.cpu"),
            "must be greater than zero",
        );
    }
    if defaults.memory_mib < 512 {
        report.error(
            "node.memory",
            format!("{path}.memoryMiB"),
            "must be at least 512 MiB",
        );
    }
    if defaults.disk_gib < 5 {
        report.error(
            "node.disk",
            format!("{path}.diskGiB"),
            "must be at least 5 GiB",
        );
    }
}

fn check_node_resources(
    report: &mut ValidationReport,
    path: &str,
    cpu: Option<u16>,
    memory_mib: Option<u32>,
    disk_gib: Option<u32>,
) {
    if cpu == Some(0) {
        report.error(
            "node.cpu",
            format!("{path}.cpu"),
            "must be greater than zero",
        );
    }
    if let Some(memory) = memory_mib
        && memory < 512
    {
        report.error(
            "node.memory",
            format!("{path}.memoryMiB"),
            "must be at least 512 MiB",
        );
    }
    if let Some(disk) = disk_gib
        && disk < 5
    {
        report.error(
            "node.disk",
            format!("{path}.diskGiB"),
            "must be at least 5 GiB",
        );
    }
}

fn check_unique(report: &mut ValidationReport, code: &str, path: &str, values: &[String]) {
    let mut seen = HashSet::new();
    for value in values {
        if value.trim().is_empty() {
            report.error(code, path, "entries must not be empty");
        } else if !seen.insert(value) {
            report.error(code, path, format!("duplicate entry {value:?}"));
        }
    }
}

pub(crate) fn v4_net(net: &IpNet) -> Option<Ipv4Net> {
    match net {
        IpNet::V4(net) => Some(*net),
        IpNet::V6(_) => None,
    }
}

fn nets_overlap(a: Ipv4Net, b: Ipv4Net) -> bool {
    ranges_overlap(
        (u32::from(a.network()), u32::from(a.broadcast())),
        (u32::from(b.network()), u32::from(b.broadcast())),
    )
}

pub(crate) fn ranges_overlap(a: (u32, u32), b: (u32, u32)) -> bool {
    a.0 <= b.1 && b.0 <= a.1
}

pub(crate) fn ip_in_range(ip: Ipv4Addr, start: Ipv4Addr, end: Ipv4Addr) -> bool {
    let ip = u32::from(ip);
    ip >= u32::from(start) && ip <= u32::from(end)
}

pub(crate) fn range_size(start: Ipv4Addr, end: Ipv4Addr) -> u64 {
    u64::from(u32::from(end) - u32::from(start)) + 1
}

pub(crate) fn parse_ip_range(raw: &str) -> Result<(Ipv4Addr, Ipv4Addr), String> {
    if let Some((start, end)) = raw.split_once('-') {
        let start: Ipv4Addr = start
            .trim()
            .parse()
            .map_err(|_| format!("invalid range start {:?}", start.trim()))?;
        let end: Ipv4Addr = end
            .trim()
            .parse()
            .map_err(|_| format!("invalid range end {:?}", end.trim()))?;
        if start > end {
            return Err(format!("range start {start} is after range end {end}"));
        }
        Ok((start, end))
    } else {
        let ip: Ipv4Addr = raw
            .trim()
            .parse()
            .map_err(|_| format!("invalid IP address {raw:?}"))?;
        Ok((ip, ip))
    }
}

fn parse_pool_address(raw: &str) -> Result<(Ipv4Addr, Ipv4Addr), String> {
    let raw = raw.trim();
    if raw.contains('/') {
        let net: Ipv4Net = raw.parse().map_err(|_| format!("invalid CIDR {raw:?}"))?;
        Ok((net.network(), net.broadcast()))
    } else {
        parse_ip_range(raw)
    }
}

fn parse_k3s_version(raw: &str) -> Result<Version, String> {
    let stripped = raw
        .strip_prefix('v')
        .ok_or_else(|| format!("expected a version like v1.37.2+k3s1, got {raw:?}"))?;
    let version = Version::parse(stripped)
        .map_err(|error| format!("invalid k3s version {raw:?}: {error}"))?;
    if !version.pre.is_empty() {
        return Err(format!("k3s version {raw:?} must not be a pre-release"));
    }
    if !version.build.as_str().starts_with("k3s") {
        return Err(format!(
            "k3s version {raw:?} must carry +k3s<N> build metadata"
        ));
    }
    Ok(version)
}

fn parse_plain_version(raw: &str) -> Result<Version, String> {
    Version::parse(raw.trim_start_matches('v'))
        .map_err(|error| format!("invalid version {raw:?}: {error}"))
}

fn is_dns_label(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return false;
    }
    if !bytes[bytes.len() - 1].is_ascii_lowercase() && !bytes[bytes.len() - 1].is_ascii_digit() {
        return false;
    }
    bytes
        .iter()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

fn is_unix_user(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    let first = bytes[0];
    if !first.is_ascii_lowercase() && first != b'_' {
        return false;
    }
    bytes.iter().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_' || *byte == b'-'
    })
}
