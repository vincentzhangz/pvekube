//! Addon framework plus the MetalLB and Istio installers.
//!
//! Addons render k3s `HelmChart` CRs (pinned versions, applied through the
//! cluster's built-in controller — no Helm CLI) plus plain manifests for
//! CRs the charts cannot know about (IP pools, mesh policy, gateways).
//! [`KubeApplier`] is the seam that keeps this testable against mocks.

pub mod addon;
pub mod apply;
pub mod istio;
pub mod kube;
pub mod metallb;

pub use addon::{Addon, AddonError, ChartSpec, RenderedAddon};
pub use apply::{AddonState, addon_state, apply_addon};
pub use istio::IstioAddon;
pub use kube::{KubeApplier, KubeClient};
pub use metallb::MetalLbAddon;

pub const DEFAULT_ISTIO_VERSION: &str = pvekube_core::catalog::DEFAULT_ISTIO_VERSION;
pub const DEFAULT_METALLB_VERSION: &str = pvekube_core::catalog::DEFAULT_METALLB_VERSION;

/// Version pins surfaced by `pvekube version`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddonVersions {
    pub metallb: String,
    pub istio: String,
}

impl AddonVersions {
    #[must_use]
    pub fn defaults() -> Self {
        Self {
            metallb: DEFAULT_METALLB_VERSION.to_owned(),
            istio: DEFAULT_ISTIO_VERSION.to_owned(),
        }
    }
}

/// Every addon the CLI knows about, in dependency order.
pub fn known_addons() -> Vec<Box<dyn Addon>> {
    vec![Box::new(MetalLbAddon), Box::new(IstioAddon)]
}

/// The whole registry, filtered to what the config enables.
pub fn enabled_addons(config: &pvekube_core::config::ClusterConfig) -> Vec<Box<dyn Addon>> {
    known_addons()
        .into_iter()
        .filter(|addon| addon.enabled(config))
        .collect()
}

/// Istio revision string for a component version (`1.32.0` → `1-32-0`).
/// Chart release names, istiod deployments and namespace labels all key off
/// it, so two revisions of the same mesh can coexist during a canary.
#[must_use]
pub fn revision_for(version: &str) -> String {
    version.replace('.', "-")
}

#[cfg(test)]
pub(crate) mod tests {
    /// Minimal config shape for renderer tests; fields are mutated by the
    /// individual addon tests.
    pub(crate) fn minimal_config() -> pvekube_core::config::ClusterConfig {
        use pvekube_core::config::*;
        use std::net::Ipv4Addr;
        ClusterConfig {
            api_version: API_VERSION.to_owned(),
            meta: Default::default(),
            cluster: ClusterSection {
                name: "addon-test".to_owned(),
                k3s_version: pvekube_core::catalog::DEFAULT_K3S_VERSION.to_owned(),
                cluster_cidr: "10.42.0.0/16".parse().expect("cidr"),
                service_cidr: "10.43.0.0/16".parse().expect("cidr"),
            },
            proxmox: ProxmoxSection {
                endpoint: "https://pve:8006".to_owned(),
                token_id: "pvekube@pve!t".to_owned(),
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
                strategy: pvekube_core::TemplateStrategy::default(),
                image_file: None,
                image_url: None,
                image_checksum: None,
            },
            network: NetworkSection {
                mode: NetworkMode::Static,
                cidr: "192.168.10.0/24".parse().expect("cidr"),
                gateway: Ipv4Addr::new(192, 168, 10, 1),
                dns: vec![Ipv4Addr::new(192, 168, 10, 1)],
                api_vip: None,
                dhcp_range: None,
                vlan: None,
            },
            servers: ServersSection {
                defaults: NodeDefaults {
                    cpu: 2,
                    memory_mib: 2048,
                    disk_gib: 30,
                },
                nodes: vec![],
            },
            agents: AgentsSection {
                defaults: NodeDefaults {
                    cpu: 2,
                    memory_mib: 4096,
                    disk_gib: 60,
                },
                count: None,
                ip_range: None,
                nodes: vec![],
                overrides: vec![],
            },
            ssh: SshSection {
                user: "kube".to_owned(),
                private_key_file: "/tmp/key".into(),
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

    /// Shared test helper: MetalLB must apply before Istio (the gateway needs
    /// a LoadBalancer implementation).
    use super::{AddonVersions, known_addons};

    #[test]
    fn metallb_comes_before_istio() {
        let addons = known_addons();
        let ids: Vec<&str> = addons.iter().map(|addon| addon.id()).collect();
        assert_eq!(ids, ["metallb", "istio"]);
    }

    #[test]
    fn revision_replaces_dots() {
        assert_eq!(super::revision_for("1.32.0"), "1-32-0");
        assert_eq!(super::revision_for("1.32.12"), "1-32-12");
    }

    #[test]
    fn defaults_are_v_prefixed_for_metallb_only() {
        let versions = AddonVersions::defaults();
        assert!(versions.metallb.starts_with('v'));
        assert!(!versions.istio.starts_with('v'));
    }
}
