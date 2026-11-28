//! Typed representation of `cluster.yaml` (config schema v1).
//!
//! Deserialization is strict: unknown fields are rejected so a typo cannot
//! silently fall back to a default. The JSON Schema generated from these types
//! is what editors and CI validate against.

use std::net::Ipv4Addr;
use std::path::PathBuf;

use ipnet::IpNet;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const API_VERSION: &str = "pvekube/v1";
pub const SCHEMA_VERSION: u32 = 1;

fn default_true() -> bool {
    true
}

fn default_schema_version() -> u32 {
    SCHEMA_VERSION
}

fn default_metallb_version() -> String {
    crate::catalog::DEFAULT_METALLB_VERSION.to_owned()
}

fn default_istio_version() -> String {
    crate::catalog::DEFAULT_ISTIO_VERSION.to_owned()
}

fn default_disabled_addons() -> Vec<String> {
    vec!["servicelb".to_owned(), "traefik".to_owned()]
}

fn default_snapshot_schedule() -> String {
    "0 */6 * * *".to_owned()
}

fn default_snapshot_retention() -> u32 {
    10
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClusterConfig {
    pub api_version: String,
    #[serde(default)]
    pub meta: Meta,
    pub cluster: ClusterSection,
    pub proxmox: ProxmoxSection,
    pub os: OsSection,
    pub template: TemplateSection,
    pub network: NetworkSection,
    pub servers: ServersSection,
    pub agents: AgentsSection,
    pub ssh: SshSection,
    #[serde(default)]
    pub k3s: K3sSection,
    #[serde(default)]
    pub metallb: MetalLbSection,
    #[serde(default)]
    pub istio: IstioSection,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Meta {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_by: Option<GeneratedBy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

impl Default for Meta {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            generated_by: None,
            content_hash: None,
            updated_at: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GeneratedBy {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClusterSection {
    pub name: String,
    #[serde(rename = "k3sVersion")]
    pub k3s_version: String,
    #[serde(rename = "clusterCIDR")]
    pub cluster_cidr: IpNet,
    #[serde(rename = "serviceCIDR")]
    pub service_cidr: IpNet,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProxmoxSection {
    pub endpoint: String,
    #[serde(rename = "tokenId")]
    pub token_id: String,
    #[serde(rename = "tokenSecret")]
    pub token_secret: SecretRef,
    #[serde(
        rename = "tlsFingerprint",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub tls_fingerprint: Option<String>,
    #[serde(rename = "sshUser", default, skip_serializing_if = "Option::is_none")]
    pub ssh_user: Option<String>,
    pub storage: String,
    pub bridge: String,
    pub nodes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum SecretRef {
    Env { env: String },
    File { file: PathBuf },
    Keyring { keyring: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Distro {
    Debian,
    Ubuntu,
    Rocky,
    AlmaLinux,
}

impl Distro {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Debian => "debian",
            Self::Ubuntu => "ubuntu",
            Self::Rocky => "rocky",
            Self::AlmaLinux => "almalinux",
        }
    }
}

impl std::str::FromStr for Distro {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.to_ascii_lowercase().as_str() {
            "debian" => Ok(Self::Debian),
            "ubuntu" => Ok(Self::Ubuntu),
            "rocky" => Ok(Self::Rocky),
            "almalinux" => Ok(Self::AlmaLinux),
            other => Err(format!("unknown distro {other:?}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Arch {
    Amd64,
    Arm64,
}

impl Arch {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Amd64 => "amd64",
            Self::Arm64 => "arm64",
        }
    }
}

impl std::str::FromStr for Arch {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.to_ascii_lowercase().as_str() {
            "amd64" | "x86_64" => Ok(Self::Amd64),
            "arm64" | "aarch64" => Ok(Self::Arm64),
            other => Err(format!("unknown arch {other:?}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OsSection {
    pub distro: Distro,
    pub version: String,
    pub arch: Arch,
}

/// How golden templates are laid out across Proxmox nodes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum TemplateStrategy {
    /// One template on the first node; clones migrate to their target node.
    #[default]
    Migrate,
    /// One template per Proxmox node; clones stay local.
    PerNode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TemplateSection {
    pub vmid: u32,
    #[serde(default = "default_true")]
    pub auto_create: bool,
    #[serde(default)]
    pub strategy: TemplateStrategy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_checksum: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    Static,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkSection {
    pub mode: NetworkMode,
    pub cidr: IpNet,
    pub gateway: Ipv4Addr,
    pub dns: Vec<Ipv4Addr>,
    #[serde(rename = "apiVIP", default, skip_serializing_if = "Option::is_none")]
    pub api_vip: Option<Ipv4Addr>,
    #[serde(rename = "dhcpRange", default, skip_serializing_if = "Option::is_none")]
    pub dhcp_range: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NodeDefaults {
    pub cpu: u16,
    #[serde(rename = "memoryMiB")]
    pub memory_mib: u32,
    #[serde(rename = "diskGiB")]
    pub disk_gib: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServerNode {
    pub name: String,
    pub ip: IpNet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<Vec<Ipv4Addr>>,
    #[serde(
        rename = "proxmoxNode",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub proxmox_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<u16>,
    #[serde(rename = "memoryMiB", default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u32>,
    #[serde(rename = "diskGiB", default, skip_serializing_if = "Option::is_none")]
    pub disk_gib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServersSection {
    pub defaults: NodeDefaults,
    pub nodes: Vec<ServerNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentNode {
    pub name: String,
    pub ip: IpNet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<Vec<Ipv4Addr>>,
    #[serde(
        rename = "proxmoxNode",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub proxmox_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<u16>,
    #[serde(rename = "memoryMiB", default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u32>,
    #[serde(rename = "diskGiB", default, skip_serializing_if = "Option::is_none")]
    pub disk_gib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentOverride {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<IpNet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<Vec<Ipv4Addr>>,
    #[serde(
        rename = "proxmoxNode",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub proxmox_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<u16>,
    #[serde(rename = "memoryMiB", default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u32>,
    #[serde(rename = "diskGiB", default, skip_serializing_if = "Option::is_none")]
    pub disk_gib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentsSection {
    pub defaults: NodeDefaults,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u16>,
    #[serde(rename = "ipRange", default, skip_serializing_if = "Option::is_none")]
    pub ip_range: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<AgentNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overrides: Vec<AgentOverride>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SshSection {
    pub user: String,
    #[serde(rename = "privateKeyFile")]
    pub private_key_file: PathBuf,
    #[serde(
        rename = "publicKeyFile",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub public_key_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(rename = "useAgent", default = "default_true")]
    pub use_agent: bool,
    #[serde(
        rename = "extraAuthorizedKeys",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub extra_authorized_keys: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EtcdSnapshots {
    #[serde(default = "default_snapshot_schedule")]
    pub schedule: String,
    #[serde(default = "default_snapshot_retention")]
    pub retention: u32,
    /// Off-cluster snapshot upload; the credentials are written to the k3s
    /// config file on the node, never to the command line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3: Option<EtcdS3>,
}

impl Default for EtcdSnapshots {
    fn default() -> Self {
        Self {
            schedule: default_snapshot_schedule(),
            retention: default_snapshot_retention(),
            s3: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EtcdS3 {
    pub bucket: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    pub access_key: SecretRef,
    pub secret_key: SecretRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct K3sSection {
    #[serde(rename = "secretsEncryption", default = "default_true")]
    pub secrets_encryption: bool,
    #[serde(rename = "etcdSnapshots", default)]
    pub etcd_snapshots: EtcdSnapshots,
    #[serde(default = "default_disabled_addons")]
    pub disable: Vec<String>,
}

impl Default for K3sSection {
    fn default() -> Self {
        Self {
            secrets_encryption: true,
            etcd_snapshots: EtcdSnapshots::default(),
            disable: default_disabled_addons(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum MetalLbMode {
    #[serde(rename = "l2")]
    #[default]
    L2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IpAddressPool {
    pub name: String,
    pub addresses: Vec<String>,
    #[serde(rename = "autoAssign", default = "default_true")]
    pub auto_assign: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MetalLbSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_metallb_version")]
    pub version: String,
    #[serde(default)]
    pub mode: MetalLbMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pools: Vec<IpAddressPool>,
}

impl Default for MetalLbSection {
    fn default() -> Self {
        Self {
            enabled: false,
            version: default_metallb_version(),
            mode: MetalLbMode::L2,
            pools: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum IstioProfile {
    #[default]
    Default,
    Minimal,
    Ambient,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "UPPERCASE")]
pub enum MtlsMode {
    Strict,
    #[default]
    Permissive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IngressGateway {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    #[serde(
        rename = "loadBalancerIP",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub load_balancer_ip: Option<Ipv4Addr>,
}

impl Default for IngressGateway {
    fn default() -> Self {
        Self {
            enabled: true,
            pool: None,
            load_balancer_ip: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IstioSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_istio_version")]
    pub version: String,
    #[serde(default)]
    pub profile: IstioProfile,
    #[serde(default)]
    pub mtls: MtlsMode,
    #[serde(rename = "ingressGateway", default)]
    pub ingress_gateway: IngressGateway,
    #[serde(
        rename = "injectNamespaces",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub inject_namespaces: Vec<String>,
}

impl Default for IstioSection {
    fn default() -> Self {
        Self {
            enabled: false,
            version: default_istio_version(),
            profile: IstioProfile::Default,
            mtls: MtlsMode::Permissive,
            ingress_gateway: IngressGateway::default(),
            inject_namespaces: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_strategy_round_trips_kebab_case() {
        let migrate: TemplateStrategy = serde_yaml_ng::from_str("migrate").expect("migrate");
        assert_eq!(migrate, TemplateStrategy::Migrate);
        let per_node: TemplateStrategy = serde_yaml_ng::from_str("per-node").expect("per-node");
        assert_eq!(per_node, TemplateStrategy::PerNode);
        assert_eq!(
            serde_yaml_ng::to_string(&TemplateStrategy::PerNode).expect("serialize"),
            "per-node\n"
        );
    }
}
