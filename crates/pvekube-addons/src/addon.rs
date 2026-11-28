//! The `Addon` contract and its rendered artifacts.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use pvekube_core::config::ClusterConfig;

#[derive(Debug, thiserror::Error)]
pub enum AddonError {
    #[error("{addon}: {message}")]
    Addon {
        addon: &'static str,
        message: String,
    },
    #[error("kube API error: {0}")]
    Kube(String),
    #[error("timed out after {timeout:?} waiting for {operation}")]
    Timeout {
        timeout: std::time::Duration,
        operation: String,
    },
    #[error("{0}")]
    Other(String),
}

impl AddonError {
    pub fn for_addon(addon: &'static str, message: impl Into<String>) -> Self {
        Self::Addon {
            addon,
            message: message.into(),
        }
    }
}

/// One k3s `HelmChart` custom resource to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChartSpec {
    /// HelmChart resource name.
    pub name: String,
    /// Namespace the HelmChart resource lives in.
    pub namespace: String,
    /// Chart name inside the repo (e.g. `metallb`, `istiod`).
    pub chart: String,
    /// Chart repository URL.
    pub repo: String,
    /// Pinned chart version.
    pub version: String,
    /// Namespace the release deploys into.
    pub target_namespace: String,
    pub create_namespace: bool,
    /// Helm values as a YAML mapping.
    pub values: serde_yaml_ng::Value,
}

impl ChartSpec {
    /// Render the HelmChart custom resource as YAML.
    pub fn to_yaml(&self) -> Result<String, AddonError> {
        let values = serde_yaml_ng::to_string(&self.values)
            .map_err(|error| AddonError::Other(format!("failed to render values: {error}")))?;
        Ok(format!(
            r#"apiVersion: helm.cattle.io/v1
kind: HelmChart
metadata:
  name: {name}
  namespace: {namespace}
  annotations:
    pvekube.io/managed: "true"
spec:
  chart: {chart}
  repo: {repo}
  version: '{version}'
  targetNamespace: {target_namespace}
  createNamespace: {create_namespace}
  valuesContent: |-
{values_indented}
"#,
            name = self.name,
            namespace = self.namespace,
            chart = self.chart,
            repo = self.repo,
            version = self.version,
            target_namespace = self.target_namespace,
            create_namespace = self.create_namespace,
            values_indented = indent(&values, 4),
        ))
    }
}

fn indent(text: &str, spaces: usize) -> String {
    let pad = " ".repeat(spaces);
    text.lines()
        .map(|line| {
            if line.is_empty() {
                line.to_owned()
            } else {
                format!("{pad}{line}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// What one addon wants applied: charts first (waited to `deployed`), then
/// raw manifests.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RenderedAddon {
    pub charts: Vec<ChartSpec>,
    /// Plain multi-doc YAML applied after the charts are ready.
    pub manifests: Vec<String>,
}

/// An installable cluster addon.
#[async_trait]
pub trait Addon: Send + Sync {
    fn id(&self) -> &'static str;

    /// Addons this one depends on, by id, applied first.
    fn deps(&self) -> &'static [&'static str] {
        &[]
    }

    fn enabled(&self, config: &ClusterConfig) -> bool;

    fn render(&self, config: &ClusterConfig) -> Result<RenderedAddon, AddonError>;

    /// Post-apply migration work that must run between chart upgrades, with
    /// `previous` being what the last successful apply recorded. Default:
    /// nothing to migrate.
    async fn converge(
        &self,
        _config: &ClusterConfig,
        _kube: &Arc<dyn crate::kube::KubeApplier>,
        _previous: Option<&pvekube_core::AddonRecord>,
        _timeout: Duration,
    ) -> Result<(), AddonError> {
        Ok(())
    }

    /// Confirm the addon actually works after everything is deployed.
    async fn verify(
        &self,
        config: &ClusterConfig,
        kube: &dyn crate::kube::KubeApplier,
    ) -> Result<(), AddonError>;
}
