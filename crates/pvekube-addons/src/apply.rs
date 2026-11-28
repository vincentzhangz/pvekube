//! Apply orchestration: charts → wait `deployed` → manifests → verify, in
//! dependency order, with retries for CRD/webhook races.

#[cfg(test)]
use async_trait::async_trait;
use std::time::{Duration, Instant};

use crate::addon::{Addon, AddonError, RenderedAddon};
use crate::kube::KubeApplier;

/// Snapshot of one addon's progress, for `addons status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddonState {
    pub id: &'static str,
    pub enabled: bool,
    /// `deployed` phase of each HelmChart, in render order.
    pub chart_phases: Vec<(String, String)>,
}

/// Apply one addon: render, create charts, wait for `deployed`, apply the
/// raw manifests (retrying webhook/CRD-not-ready rejections), migrate from
/// `previous` if the addon needs it, then verify.
pub async fn apply_addon(
    addon: &dyn Addon,
    config: &pvekube_core::config::ClusterConfig,
    kube: &std::sync::Arc<dyn KubeApplier>,
    previous: Option<&pvekube_core::AddonRecord>,
    timeout: Duration,
    on_progress: &(dyn Fn(&str) + Sync),
) -> Result<(), AddonError> {
    let wrap = |message: String| AddonError::for_addon(addon.id(), message);
    let applier: &dyn KubeApplier = &**kube;
    let RenderedAddon { charts, manifests } =
        addon.render(config).map_err(|error| match error {
            AddonError::Addon { message, .. } => wrap(message),
            other => other,
        })?;

    for chart in &charts {
        on_progress(&format!(
            "installing chart {} {} ({})",
            chart.name, chart.version, chart.namespace
        ));
        applier
            .apply_yaml(&chart.to_yaml().map_err(|error| wrap(error.to_string()))?)
            .await
            .map_err(|error| AddonError::Addon {
                addon: addon.id(),
                message: error.to_string(),
            })?;
        wait_chart_deployed(applier, &chart.namespace, &chart.name, timeout)
            .await
            .map_err(|error| AddonError::Addon {
                addon: addon.id(),
                message: error.to_string(),
            })?;
    }

    for manifest in &manifests {
        apply_with_webhook_retry(applier, manifest, timeout)
            .await
            .map_err(|error| AddonError::Addon {
                addon: addon.id(),
                message: error.to_string(),
            })?;
    }

    addon
        .converge(config, kube, previous, timeout)
        .await
        .map_err(|error| AddonError::Addon {
            addon: addon.id(),
            message: error.to_string(),
        })?;

    addon.verify(config, applier).await
}

/// Collect the current state of one addon for `addons status`.
pub async fn addon_state(
    addon: &dyn Addon,
    config: &pvekube_core::config::ClusterConfig,
    kube: &dyn KubeApplier,
) -> AddonState {
    let mut chart_phases = Vec::new();
    if let Ok(rendered) = addon.render(config) {
        for chart in &rendered.charts {
            let phase = kube
                .helm_chart_phase(&chart.namespace, &chart.name)
                .await
                .unwrap_or_else(|_| "missing".to_owned());
            chart_phases.push((chart.name.clone(), phase));
        }
    }
    AddonState {
        id: addon.id(),
        enabled: addon.enabled(config),
        chart_phases,
    }
}

async fn wait_chart_deployed(
    kube: &dyn KubeApplier,
    namespace: &str,
    name: &str,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    let mut last;
    loop {
        last = kube
            .helm_chart_phase(namespace, name)
            .await
            .map_err(|error| error.to_string())?;
        match last.as_str() {
            "deployed" => return Ok(()),
            "failed" => {
                return Err(format!(
                    "chart {name} failed; inspect its status in {namespace}"
                ));
            }
            _ => {}
        }
        if Instant::now() >= deadline {
            return Err(format!("chart {name} still '{last}' after {timeout:?}"));
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// CRD/webhook-backed resources can be rejected right after a chart's
/// `deployed` phase; retry those transient rejections.
async fn apply_with_webhook_retry(
    kube: &dyn KubeApplier,
    manifest: &str,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        match kube.apply_yaml(manifest).await {
            Ok(()) => return Ok(()),
            Err(error) => {
                let message = error.to_string();
                let transient = message.contains("webhook")
                    || message.contains("no matches for kind")
                    || message.contains("could not find the requested resource");
                if !transient || Instant::now() >= deadline {
                    return Err(message);
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addon::{AddonError, ChartSpec};
    use std::sync::atomic::{AtomicU32, Ordering};

    struct ScriptedKube {
        apply_failures: AtomicU32,
    }

    impl Default for ScriptedKube {
        fn default() -> Self {
            Self {
                apply_failures: AtomicU32::new(0),
            }
        }
    }

    #[async_trait]
    impl KubeApplier for ScriptedKube {
        async fn apply_yaml(&self, manifests: &str) -> Result<(), AddonError> {
            if manifests.contains("fail-once")
                && self.apply_failures.fetch_sub(1, Ordering::SeqCst) >= 1
            {
                return Err(AddonError::Kube(
                    "failed calling webhook: connection refused".to_owned(),
                ));
            }
            Ok(())
        }

        async fn helm_chart_phase(
            &self,
            _namespace: &str,
            name: &str,
        ) -> Result<String, AddonError> {
            if name == "slow" {
                Ok("pending".to_owned())
            } else {
                Ok("deployed".to_owned())
            }
        }

        async fn deployment_available(
            &self,
            _namespace: &str,
            _name: &str,
        ) -> Result<bool, AddonError> {
            Ok(true)
        }

        async fn deployment_exists(
            &self,
            _namespace: &str,
            _name: &str,
        ) -> Result<bool, AddonError> {
            Ok(false)
        }

        async fn delete_helm_chart(&self, _namespace: &str, _name: &str) -> Result<(), AddonError> {
            Ok(())
        }

        async fn patch_namespace(
            &self,
            _name: &str,
            _labels: &[(String, String)],
            _remove: &[&str],
        ) -> Result<(), AddonError> {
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

    struct FastAddon;

    #[async_trait]
    impl Addon for FastAddon {
        fn id(&self) -> &'static str {
            "fast"
        }
        fn enabled(&self, _config: &pvekube_core::config::ClusterConfig) -> bool {
            true
        }
        fn render(
            &self,
            _config: &pvekube_core::config::ClusterConfig,
        ) -> Result<RenderedAddon, AddonError> {
            Ok(RenderedAddon {
                charts: vec![ChartSpec {
                    name: "fast".to_owned(),
                    namespace: "kube-system".to_owned(),
                    chart: "fast".to_owned(),
                    repo: "https://example.invalid".to_owned(),
                    version: "1.0.0".to_owned(),
                    target_namespace: "kube-system".to_owned(),
                    create_namespace: true,
                    values: serde_yaml_ng::Value::Mapping(Default::default()),
                }],
                manifests: vec![
                    "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: fail-once\n".to_owned(),
                ],
            })
        }
        async fn verify(
            &self,
            _config: &pvekube_core::config::ClusterConfig,
            _kube: &dyn KubeApplier,
        ) -> Result<(), AddonError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn apply_waits_for_chart_and_retries_webhook_errors() {
        let kube: std::sync::Arc<dyn KubeApplier> = std::sync::Arc::new(ScriptedKube {
            apply_failures: AtomicU32::new(1),
        });
        let config = crate::tests::minimal_config();
        let progress: Vec<String> = Vec::new();
        apply_addon(
            &FastAddon,
            &config,
            &kube,
            None,
            Duration::from_secs(5),
            &|line| {
                let _ = line;
            },
        )
        .await
        .expect("apply");
        let _ = progress;
    }

    /// Records the order of the migration hooks `apply_addon` drives.
    struct ConvergingAddon {
        calls: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait]
    impl Addon for ConvergingAddon {
        fn id(&self) -> &'static str {
            "converging"
        }
        fn enabled(&self, _config: &pvekube_core::config::ClusterConfig) -> bool {
            true
        }
        fn render(
            &self,
            _config: &pvekube_core::config::ClusterConfig,
        ) -> Result<RenderedAddon, AddonError> {
            Ok(RenderedAddon::default())
        }
        async fn converge(
            &self,
            _config: &pvekube_core::config::ClusterConfig,
            _kube: &std::sync::Arc<dyn KubeApplier>,
            previous: Option<&pvekube_core::AddonRecord>,
            _timeout: Duration,
        ) -> Result<(), AddonError> {
            let seen = previous
                .map(|record| record.version.as_str())
                .unwrap_or("-");
            self.calls
                .lock()
                .expect("lock")
                .push(format!("converge:{seen}"));
            Ok(())
        }
        async fn verify(
            &self,
            _config: &pvekube_core::config::ClusterConfig,
            _kube: &dyn KubeApplier,
        ) -> Result<(), AddonError> {
            self.calls.lock().expect("lock").push("verify".to_owned());
            Ok(())
        }
    }

    #[tokio::test]
    async fn converge_runs_between_manifests_and_verify_with_previous() {
        let kube: std::sync::Arc<dyn KubeApplier> = std::sync::Arc::new(ScriptedKube::default());
        let addon = ConvergingAddon {
            calls: std::sync::Mutex::new(Vec::new()),
        };
        let previous = pvekube_core::AddonRecord {
            version: "1.31.0".to_owned(),
            revision: Some("1-31-0".to_owned()),
            updated_at: "2026-11-28T00:00:00Z".to_owned(),
        };
        apply_addon(
            &addon,
            &crate::tests::minimal_config(),
            &kube,
            Some(&previous),
            Duration::from_secs(5),
            &|_line| {},
        )
        .await
        .expect("apply");
        assert_eq!(
            *addon.calls.lock().expect("lock"),
            ["converge:1.31.0".to_owned(), "verify".to_owned()]
        );
    }
}
