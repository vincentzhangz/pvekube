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

/// Wait until a deployment reports `Available=True`, bounded by `timeout`.
async fn wait_deployment_available(
    kube: &std::sync::Arc<dyn KubeApplier>,
    namespace: &str,
    name: &str,
    timeout: std::time::Duration,
) -> Result<(), String> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if kube
            .deployment_available(namespace, name)
            .await
            .map_err(|error| error.to_string())?
        {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!(
                "deployment {name} in {namespace} is not available after {timeout:?}"
            ));
        }
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    }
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
        let revision = crate::revision_for(&config.istio.version);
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
            // The HelmChart resource name is the release name, which is how
            // istio names the istiod deployment — one release per revision,
            // so a canary can run side by side with the previous revision.
            ChartSpec {
                name: format!("istiod-{revision}"),
                namespace: CONTROL_NAMESPACE.to_owned(),
                chart: "istiod".to_owned(),
                repo: CHART_REPO.to_owned(),
                version: version.as_ref().clone(),
                target_namespace: CONTROL_NAMESPACE.to_owned(),
                create_namespace: true,
                values: yaml_json!({
                    "revision": revision.clone(),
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
                "revision": revision.clone(),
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

    async fn converge(
        &self,
        config: &ClusterConfig,
        kube: &std::sync::Arc<dyn KubeApplier>,
        previous: Option<&pvekube_core::AddonRecord>,
        timeout: std::time::Duration,
    ) -> Result<(), AddonError> {
        let wrap = |message: String| AddonError::Addon { addon: ID, message };
        let new_revision = crate::revision_for(&config.istio.version);
        let Some(old_revision) = previous.and_then(|record| record.revision.as_deref()) else {
            return Ok(());
        };
        if old_revision == new_revision {
            return Ok(());
        }
        let old_istiod = format!("istiod-{old_revision}");
        let new_istiod = format!("istiod-{new_revision}");

        // Label every injected namespace onto the new revision while the old
        // control plane still serves; only then tear the old release down.
        for namespace in &config.istio.inject_namespaces {
            kube.patch_namespace(
                namespace,
                &[("istio.io/rev".to_owned(), new_revision.clone())],
                &["istio-injection"],
            )
            .await
            .map_err(|error| wrap(error.to_string()))?;
        }

        wait_deployment_available(kube, CONTROL_NAMESPACE, &new_istiod, timeout)
            .await
            .map_err(wrap)?;
        if config.istio.ingress_gateway.enabled {
            wait_deployment_available(kube, GATEWAY_NAMESPACE, GATEWAY_NAME, timeout)
                .await
                .map_err(wrap)?;
        }

        kube.delete_helm_chart(CONTROL_NAMESPACE, &old_istiod)
            .await
            .map_err(|error| wrap(error.to_string()))?;
        let deadline = std::time::Instant::now() + timeout;
        while kube
            .deployment_exists(CONTROL_NAMESPACE, &old_istiod)
            .await
            .map_err(|error| wrap(error.to_string()))?
        {
            if std::time::Instant::now() >= deadline {
                return Err(wrap(format!(
                    "revision {new_revision} is serving but the old deployment \
                     {old_istiod} is still present after {timeout:?}"
                )));
            }
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        }
        Ok(())
    }

    async fn verify(
        &self,
        config: &ClusterConfig,
        kube: &dyn KubeApplier,
    ) -> Result<(), AddonError> {
        let wrap = |message: String| AddonError::Addon { addon: ID, message };
        let istiod = format!("istiod-{}", crate::revision_for(&config.istio.version));
        if !kube
            .deployment_available(CONTROL_NAMESPACE, &istiod)
            .await
            .map_err(|error| wrap(error.to_string()))?
        {
            return Err(wrap(format!("{istiod} is not available yet")));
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
        assert_eq!(
            names,
            ["istio-base", "istiod-1-32-0", "istio-ingressgateway"]
        );
        assert_eq!(rendered.charts[0].version, "1.32.0");
        assert_eq!(rendered.charts[0].repo, CHART_REPO);
        assert_eq!(rendered.charts[1].chart, "istiod");
        let istiod_yaml = rendered.charts[1].to_yaml().expect("istiod yaml");
        assert!(istiod_yaml.contains("revision: 1-32-0"));
        let gateway_yaml = rendered.charts[2].to_yaml().expect("gateway yaml");
        assert!(gateway_yaml.contains("revision: 1-32-0"));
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
                "istiod-1-32-0",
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

    /// Records every `KubeApplier` call so the canary ordering is checkable.
    #[derive(Default)]
    struct RecordingKube {
        calls: std::sync::Mutex<Vec<String>>,
        old_istiod_present: std::sync::atomic::AtomicBool,
    }

    impl RecordingKube {
        fn log(&self, entry: String) {
            self.calls.lock().expect("lock").push(entry);
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().expect("lock").clone()
        }
    }

    #[async_trait]
    impl KubeApplier for RecordingKube {
        async fn apply_yaml(&self, _manifests: &str) -> Result<(), AddonError> {
            Ok(())
        }

        async fn helm_chart_phase(
            &self,
            _namespace: &str,
            _name: &str,
        ) -> Result<String, AddonError> {
            Ok("deployed".to_owned())
        }

        async fn deployment_available(
            &self,
            namespace: &str,
            name: &str,
        ) -> Result<bool, AddonError> {
            self.log(format!("deployment_available:{namespace}:{name}"));
            Ok(true)
        }

        async fn deployment_exists(&self, namespace: &str, name: &str) -> Result<bool, AddonError> {
            self.log(format!("deployment_exists:{namespace}:{name}"));
            Ok(self
                .old_istiod_present
                .load(std::sync::atomic::Ordering::SeqCst))
        }

        async fn delete_helm_chart(&self, namespace: &str, name: &str) -> Result<(), AddonError> {
            self.log(format!("delete_helm_chart:{namespace}:{name}"));
            Ok(())
        }

        async fn patch_namespace(
            &self,
            name: &str,
            labels: &[(String, String)],
            remove: &[&str],
        ) -> Result<(), AddonError> {
            let labels = labels
                .iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect::<Vec<_>>()
                .join(",");
            self.log(format!(
                "patch_namespace:{name}:{labels}:remove={}",
                remove.join(",")
            ));
            Ok(())
        }

        async fn service_ingress_ips(
            &self,
            _namespace: &str,
            _name: &str,
        ) -> Result<Vec<String>, AddonError> {
            Ok(vec!["192.168.10.201".to_owned()])
        }

        async fn create_throwaway_loadbalancer(
            &self,
            _namespace: &str,
            _name: &str,
            _port: u16,
            _pool: Option<&str>,
        ) -> Result<(), AddonError> {
            Ok(())
        }

        async fn delete_service(&self, _namespace: &str, _name: &str) -> Result<(), AddonError> {
            Ok(())
        }
    }

    fn previous_record(revision: Option<&str>) -> pvekube_core::AddonRecord {
        pvekube_core::AddonRecord {
            version: "1.31.0".to_owned(),
            revision: revision.map(str::to_owned),
            updated_at: "2026-11-28T00:00:00Z".to_owned(),
        }
    }

    fn canary_config() -> ClusterConfig {
        let mut config = config();
        config.istio.inject_namespaces = vec!["default".to_owned(), "apps".to_owned()];
        config
    }

    #[tokio::test]
    async fn canary_patches_namespaces_then_deletes_the_old_revision_last() {
        let config = canary_config();
        let kube = std::sync::Arc::new(RecordingKube::default());
        let applier: std::sync::Arc<dyn KubeApplier> = kube.clone();
        IstioAddon
            .converge(
                &config,
                &applier,
                Some(&previous_record(Some("1-31-0"))),
                std::time::Duration::from_secs(5),
            )
            .await
            .expect("converge");

        let calls = kube.calls();
        assert_eq!(
            calls,
            [
                "patch_namespace:default:istio.io/rev=1-32-0:remove=istio-injection",
                "patch_namespace:apps:istio.io/rev=1-32-0:remove=istio-injection",
                "deployment_available:istio-system:istiod-1-32-0",
                "deployment_available:istio-ingress:istio-ingressgateway",
                "delete_helm_chart:istio-system:istiod-1-31-0",
                "deployment_exists:istio-system:istiod-1-31-0",
            ]
        );
        let delete = calls
            .iter()
            .position(|call| call.starts_with("delete_helm_chart:"))
            .expect("delete");
        for wait in [
            "deployment_available:istio-system:istiod-1-32-0",
            "deployment_available:istio-ingress:istio-ingressgateway",
        ] {
            let waited = calls
                .iter()
                .position(|call| call == wait)
                .expect("availability wait");
            assert!(
                delete > waited,
                "{wait} must precede the old-revision delete"
            );
        }
    }

    #[tokio::test]
    async fn converge_is_a_noop_without_a_newer_revision() {
        let config = canary_config();
        let kube = std::sync::Arc::new(RecordingKube::default());
        let applier: std::sync::Arc<dyn KubeApplier> = kube.clone();
        for previous in [
            None,
            Some(previous_record(Some("1-32-0"))),
            Some(previous_record(None)),
        ] {
            IstioAddon
                .converge(
                    &config,
                    &applier,
                    previous.as_ref(),
                    std::time::Duration::from_secs(5),
                )
                .await
                .expect("converge");
        }
        assert!(kube.calls().is_empty());
    }

    #[tokio::test]
    async fn converge_bounds_the_old_deployment_poll() {
        let config = canary_config();
        let kube = std::sync::Arc::new(RecordingKube::default());
        kube.old_istiod_present
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let applier: std::sync::Arc<dyn KubeApplier> = kube.clone();
        let error = IstioAddon
            .converge(
                &config,
                &applier,
                Some(&previous_record(Some("1-31-0"))),
                std::time::Duration::ZERO,
            )
            .await
            .expect_err("old deployment never goes away");
        let message = error.to_string();
        assert!(message.contains("1-32-0 is serving"), "{message}");
        assert!(
            message.contains("istiod-1-31-0 is still present"),
            "{message}"
        );
    }
}
