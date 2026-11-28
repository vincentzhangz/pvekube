//! MetalLB: chart install + IPAddressPool/L2Advertisement rendering + the
//! throwaway-LoadBalancer verification from the PRD.

use async_trait::async_trait;

/// serde_json::json! output converted into the YAML value type used by
/// ChartSpec.values.
macro_rules! yaml_json {
    ({}) => {
        serde_yaml_ng::Value::Mapping(Default::default())
    };
    ({ $($tt:tt)* }) => {
        serde_yaml_ng::to_value(serde_json::json!({ $($tt)* }))
            .expect("JSON values are always YAML-representable")
    };
}
use pvekube_core::config::ClusterConfig;

use crate::addon::{Addon, AddonError, ChartSpec, RenderedAddon};
use crate::kube::KubeApplier;

pub struct MetalLbAddon;

const ID: &str = "metallb";
const NAMESPACE: &str = "metallb-system";
const TEST_LB_NAME: &str = "pvekube-lb-test";

/// MetalLB's Helm chart historically tracks the component version.
fn chart_version(component_version: &str) -> String {
    component_version.trim_start_matches('v').to_owned()
}

impl MetalLbAddon {
    /// IPAddressPool + L2Advertisement for every configured pool.
    fn pool_manifests(config: &ClusterConfig) -> Result<Vec<String>, AddonError> {
        let mut manifests = Vec::new();
        for pool in &config.metallb.pools {
            let addresses = pool
                .addresses
                .iter()
                .map(|address| format!("    - \"{address}\""))
                .collect::<Vec<_>>()
                .join("\n");
            manifests.push(format!(
                r#"apiVersion: metallb.io/v1beta1
kind: IPAddressPool
metadata:
  name: {name}
  namespace: {NAMESPACE}
spec:
  autoAssign: {auto_assign}
  addresses:
{addresses}
---
apiVersion: metallb.io/v1beta1
kind: L2Advertisement
metadata:
  name: {name}
  namespace: {NAMESPACE}
spec:
  ipAddressPools:
  - {name}
"#,
                name = pool.name,
                addresses = addresses,
                auto_assign = pool.auto_assign,
            ));
        }
        Ok(manifests)
    }
}

#[async_trait]
impl Addon for MetalLbAddon {
    fn id(&self) -> &'static str {
        ID
    }

    fn enabled(&self, config: &ClusterConfig) -> bool {
        config.metallb.enabled
    }

    fn render(&self, config: &ClusterConfig) -> Result<RenderedAddon, AddonError> {
        let values = yaml_json!({
            "speaker": {"enabled": true},
            "controller": {"enabled": true},
            "crds": {"enabled": true},
        });
        Ok(RenderedAddon {
            charts: vec![ChartSpec {
                name: ID.to_owned(),
                namespace: NAMESPACE.to_owned(),
                chart: ID.to_owned(),
                repo: "https://metallb.github.io/metallb-helm-chart".to_owned(),
                version: chart_version(&config.metallb.version),
                target_namespace: NAMESPACE.to_owned(),
                create_namespace: true,
                values,
            }],
            manifests: Self::pool_manifests(config)?,
        })
    }

    /// Chart deployed → controller + speaker available → pools applied →
    /// throwaway LoadBalancer gets an address from the pool.
    async fn verify(
        &self,
        config: &ClusterConfig,
        kube: &dyn KubeApplier,
    ) -> Result<(), AddonError> {
        for deployment in ["metallb-controller", "metallb-speaker"] {
            if !kube
                .deployment_available(NAMESPACE, deployment)
                .await
                .map_err(|error| AddonError::Addon {
                    addon: ID,
                    message: error.to_string(),
                })?
            {
                return Err(AddonError::Addon {
                    addon: ID,
                    message: format!("deployment {deployment} is not available yet"),
                });
            }
        }

        let pool = config.metallb.pools.first().map(|pool| pool.name.clone());
        let namespace = config
            .istio
            .inject_namespaces
            .first()
            .cloned()
            .unwrap_or_else(|| "default".to_owned());
        kube.create_throwaway_loadbalancer(&namespace, TEST_LB_NAME, 80, pool.as_deref())
            .await
            .map_err(|error| AddonError::Addon {
                addon: ID,
                message: error.to_string(),
            })?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        loop {
            let ips = kube
                .service_ingress_ips(&namespace, TEST_LB_NAME)
                .await
                .map_err(|error| AddonError::Addon {
                    addon: ID,
                    message: error.to_string(),
                })?;
            if !ips.is_empty() {
                kube.delete_service(&namespace, TEST_LB_NAME)
                    .await
                    .map_err(|error| AddonError::Addon {
                        addon: ID,
                        message: error.to_string(),
                    })?;
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                kube.delete_service(&namespace, TEST_LB_NAME)
                    .await
                    .map_err(|error| AddonError::Addon {
                        addon: ID,
                        message: error.to_string(),
                    })?;
                return Err(AddonError::Addon {
                    addon: ID,
                    message: "throwaway LoadBalancer never received an address".to_owned(),
                });
            }
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pvekube_core::config::{IpAddressPool, MetalLbMode};

    fn config() -> ClusterConfig {
        let mut config = crate::tests::minimal_config();
        config.metallb.enabled = true;
        config.metallb.version = "v0.16.2".to_owned();
        config.metallb.mode = MetalLbMode::L2;
        config.metallb.pools = vec![IpAddressPool {
            name: "default".to_owned(),
            addresses: vec!["192.168.10.200-192.168.10.220".to_owned()],
            auto_assign: true,
        }];
        config
    }

    #[test]
    fn renders_chart_with_pinned_version_and_pool_crs() {
        let rendered = MetalLbAddon.render(&config()).expect("render");
        assert_eq!(rendered.charts.len(), 1);
        let chart = &rendered.charts[0];
        assert_eq!(chart.version, "0.16.2");
        assert_eq!(chart.repo, "https://metallb.github.io/metallb-helm-chart");
        assert_eq!(chart.target_namespace, NAMESPACE);

        let yaml = chart.to_yaml().expect("chart yaml");
        assert!(yaml.contains("kind: HelmChart"));
        assert!(yaml.contains("version: '0.16.2'"));
        assert!(yaml.contains("valuesContent: |-"));

        assert_eq!(rendered.manifests.len(), 1);
        let manifest = &rendered.manifests[0];
        assert!(manifest.contains("kind: IPAddressPool"));
        assert!(manifest.contains("kind: L2Advertisement"));
        assert!(manifest.contains("- \"192.168.10.200-192.168.10.220\""));
        assert!(manifest.contains("autoAssign: true"));
    }

    #[test]
    fn disabled_addon_renders_but_is_filtered() {
        let mut config = config();
        config.metallb.enabled = false;
        assert!(!MetalLbAddon.enabled(&config));
    }
}
