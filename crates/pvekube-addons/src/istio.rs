//! Istio: base → istiod → ingress gateway charts plus mesh policy and the
//! default Gateway, with the gateway's LoadBalancer IP verified against
//! the MetalLB pool.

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
use pvekube_core::config::{ClusterConfig, IstioProfile, MtlsMode};

use crate::addon::{Addon, AddonError, ChartSpec, RenderedAddon};
use crate::kube::KubeApplier;

pub struct IstioAddon;

const ID: &str = "istio";
const CONTROL_NAMESPACE: &str = "istio-system";
const GATEWAY_NAMESPACE: &str = "istio-ingress";
const GATEWAY_NAME: &str = "istio-ingressgateway";
const CHART_REPO: &str = "https://istio-release.storage.googleapis.com/charts";

fn chart_version(component_version: &str) -> String {
    component_version.to_owned()
}

/// Ambient profiles need the CNI chart; k3s CNI paths are handled through
/// Helm values (the paths documented in the PRD).
fn cni_values(profile: IstioProfile) -> serde_yaml_ng::Value {
    if profile == IstioProfile::Ambient {
        yaml_json!({
            "global": {
                "istioNamespace": CONTROL_NAMESPACE,
                "cni": {
                    "cniBinDir": "/var/lib/rancher/k3s/data/current/bin",
                    "cniConfDir": "/var/lib/rancher/k3s/agent/etc/cni/net.d"
                }
            }
        })
    } else {
        yaml_json!({})
    }
}

impl IstioAddon {
    fn charts(&self, config: &ClusterConfig) -> Vec<ChartSpec> {
        let version = chart_version(&config.istio.version);
        let version = std::sync::Arc::new(version);
        let mut charts = vec![
            ChartSpec {
                name: "istio-base".to_owned(),
                namespace: CONTROL_NAMESPACE.to_owned(),
                chart: "base".to_owned(),
                repo: CHART_REPO.to_owned(),
                version: version.as_ref().clone(),
                target_namespace: CONTROL_NAMESPACE.to_owned(),
                create_namespace: true,
                values: yaml_json!({}),
            },
            ChartSpec {
                name: "istiod".to_owned(),
                namespace: CONTROL_NAMESPACE.to_owned(),
                chart: "istiod".to_owned(),
                repo: CHART_REPO.to_owned(),
                version: version.as_ref().clone(),
                target_namespace: CONTROL_NAMESPACE.to_owned(),
                create_namespace: true,
                values: yaml_json!({
                    "meshConfig": {
                        "accessLogFile": "/dev/stdout"
                    }
                }),
            },
        ];
        if config.istio.profile == IstioProfile::Ambient {
            charts.push(ChartSpec {
                name: "istio-cni".to_owned(),
                namespace: CONTROL_NAMESPACE.to_owned(),
                chart: "cni".to_owned(),
                repo: CHART_REPO.to_owned(),
                version: version.as_ref().clone(),
                target_namespace: CONTROL_NAMESPACE.to_owned(),
                create_namespace: true,
                values: cni_values(config.istio.profile),
            });
            charts.push(ChartSpec {
                name: "ztunnel".to_owned(),
                namespace: CONTROL_NAMESPACE.to_owned(),
                chart: "ztunnel".to_owned(),
                repo: CHART_REPO.to_owned(),
                version: version.as_ref().clone(),
                target_namespace: CONTROL_NAMESPACE.to_owned(),
                create_namespace: true,
                values: yaml_json!({}),
            });
        }
        if config.istio.ingress_gateway.enabled {
            let mut values = yaml_json!({
                "service": {
                    "type": "LoadBalancer"
                }
            });
            if let Some(ip) = config.istio.ingress_gateway.load_balancer_ip {
                values["service"]["annotations"] = yaml_json!({
                    "metallb.universe.tf/loadBalancerIPs": ip.to_string()
                });
            }
            charts.push(ChartSpec {
                name: GATEWAY_NAME.to_owned(),
                namespace: GATEWAY_NAMESPACE.to_owned(),
                chart: "gateway".to_owned(),
                repo: CHART_REPO.to_owned(),
                version: version.as_ref().clone(),
                target_namespace: GATEWAY_NAMESPACE.to_owned(),
                create_namespace: true,
                values,
            });
        }
        charts
    }

    /// Mesh-wide PeerAuthentication plus an optional default Gateway.
    fn policy_manifests(&self, config: &ClusterConfig) -> String {
        let mode = match config.istio.mtls {
            MtlsMode::Strict => "STRICT",
            MtlsMode::Permissive => "PERMISSIVE",
        };
        let mut manifest = format!(
            r#"apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata:
  name: default
  namespace: {CONTROL_NAMESPACE}
spec:
  mtls:
    mode: {mode}
"#
        );
        if config.istio.ingress_gateway.enabled {
            manifest.push_str(&format!(
                r#"---
apiVersion: networking.istio.io/v1
kind: Gateway
metadata:
  name: pvekube-gateway
  namespace: {GATEWAY_NAMESPACE}
spec:
  selector:
    istio: ingressgateway
  servers:
  - port:
      number: 80
      name: http
      protocol: HTTP
    hosts:
    - "*"
"#
            ));
        }
        manifest
    }
}

#[async_trait]
impl Addon for IstioAddon {
    fn id(&self) -> &'static str {
        ID
    }

    fn deps(&self) -> &'static [&'static str] {
        &["metallb"]
    }

    fn enabled(&self, config: &ClusterConfig) -> bool {
        config.istio.enabled
    }

    fn render(&self, config: &ClusterConfig) -> Result<RenderedAddon, AddonError> {
        Ok(RenderedAddon {
            charts: self.charts(config),
            manifests: vec![self.policy_manifests(config)],
        })
    }

    async fn verify(
        &self,
        config: &ClusterConfig,
        kube: &dyn KubeApplier,
    ) -> Result<(), AddonError> {
        let wrap = |message: String| AddonError::Addon { addon: ID, message };
        if !kube
            .deployment_available(CONTROL_NAMESPACE, "istiod")
            .await
            .map_err(|error| wrap(error.to_string()))?
        {
            return Err(wrap("istiod is not available yet".to_owned()));
        }
        if config.istio.ingress_gateway.enabled {
            let gateway_deployment = GATEWAY_NAME.to_owned();
            if !kube
                .deployment_available(GATEWAY_NAMESPACE, &gateway_deployment)
                .await
                .map_err(|error| wrap(error.to_string()))?
            {
                return Err(wrap(format!("{gateway_deployment} is not available yet")));
            }
            let ips = kube
                .service_ingress_ips(GATEWAY_NAMESPACE, GATEWAY_NAME)
                .await
                .map_err(|error| wrap(error.to_string()))?;
            if ips.is_empty() {
                return Err(wrap(
                    "gateway service has no external IP from the MetalLB pool yet".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pvekube_core::config::IngressGateway;

    fn config() -> ClusterConfig {
        let mut config = crate::tests::minimal_config();
        config.istio.enabled = true;
        config.istio.version = "1.32.0".to_owned();
        config.istio.profile = IstioProfile::Default;
        config.istio.mtls = MtlsMode::Strict;
        config.istio.ingress_gateway = IngressGateway {
            enabled: true,
            pool: Some("default".to_owned()),
            load_balancer_ip: Some("192.168.10.200".parse().expect("ip")),
        };
        config
    }

    #[test]
    fn sidecar_profile_renders_three_charts() {
        let rendered = IstioAddon.render(&config()).expect("render");
        let names: Vec<&str> = rendered
            .charts
            .iter()
            .map(|chart| chart.name.as_str())
            .collect();
        assert_eq!(names, ["istio-base", "istiod", "istio-ingressgateway"]);
        assert_eq!(rendered.charts[0].version, "1.32.0");
        assert_eq!(rendered.charts[0].repo, CHART_REPO);
    }

    #[test]
    fn ambient_profile_adds_cni_and_ztunnel() {
        let mut config = config();
        config.istio.profile = IstioProfile::Ambient;
        let rendered = IstioAddon.render(&config).expect("render");
        let names: Vec<&str> = rendered
            .charts
            .iter()
            .map(|chart| chart.name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "istio-base",
                "istiod",
                "istio-cni",
                "ztunnel",
                "istio-ingressgateway"
            ]
        );
        let cni_yaml = rendered.charts[2].to_yaml().expect("cni yaml");
        assert!(cni_yaml.contains("/var/lib/rancher/k3s/data/current/bin"));
        assert!(cni_yaml.contains("/var/lib/rancher/k3s/agent/etc/cni/net.d"));
    }

    #[test]
    fn policies_include_mtls_mode_and_gateway_lb_ip() {
        let rendered = IstioAddon.render(&config()).expect("render");
        let manifest = &rendered.manifests[0];
        assert!(manifest.contains("kind: PeerAuthentication"));
        assert!(manifest.contains("mode: STRICT"));
        assert!(manifest.contains("kind: Gateway"));
        let gateway_chart = &rendered.charts[2];
        let yaml = gateway_chart.to_yaml().expect("gateway yaml");
        assert!(yaml.contains("metallb.universe.tf/loadBalancerIPs: 192.168.10.200"));
    }

    #[test]
    fn depends_on_metallb() {
        assert_eq!(IstioAddon.deps(), &["metallb"]);
    }
}
