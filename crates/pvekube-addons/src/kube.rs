//! Kubernetes access for addons: server-side apply of arbitrary YAML,
//! readiness probes, and service IP inspection.

use async_trait::async_trait;

use crate::addon::AddonError;

/// Everything an addon needs from the cluster, mocked in tests.
#[async_trait]
pub trait KubeApplier: Send + Sync {
    /// Server-side-apply a multi-document YAML payload. Documents are
    /// routed to the right API by their own apiVersion/kind; namespaced
    /// resources land in their metadata.namespace, cluster-scoped ones at
    /// cluster scope.
    async fn apply_yaml(&self, manifests: &str) -> Result<(), AddonError>;

    /// Phase of a k3s HelmChart resource (`deployed`, `failed`, ...).
    async fn helm_chart_phase(&self, namespace: &str, name: &str) -> Result<String, AddonError>;

    async fn deployment_available(&self, namespace: &str, name: &str) -> Result<bool, AddonError>;

    /// Whether a Deployment object currently exists (drives the Istio
    /// canary teardown poll). Not-found is `false`, not an error.
    async fn deployment_exists(&self, namespace: &str, name: &str) -> Result<bool, AddonError>;

    /// Delete a k3s `HelmChart` resource; a missing chart is a no-op.
    async fn delete_helm_chart(&self, namespace: &str, name: &str) -> Result<(), AddonError>;

    /// JSON merge-patch a namespace's labels: `labels` are set, `remove`
    /// keys are set to `null`. Tolerates `metadata.labels` being absent
    /// because merge patch descends into missing maps.
    async fn patch_namespace(
        &self,
        name: &str,
        labels: &[(String, String)],
        remove: &[&str],
    ) -> Result<(), AddonError>;

    async fn service_ingress_ips(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<Vec<String>, AddonError>;

    /// Create a temporary LoadBalancer Service to prove the LB
    /// implementation assigns addresses (the MetalLB verify step).
    async fn create_throwaway_loadbalancer(
        &self,
        namespace: &str,
        name: &str,
        port: u16,
        pool: Option<&str>,
    ) -> Result<(), AddonError>;

    async fn delete_service(&self, namespace: &str, name: &str) -> Result<(), AddonError>;
}

/// Real [`KubeApplier`] against a cluster reachable by kubeconfig.
pub struct KubeClient {
    client: kube::Client,
}

/// Kinds applied at cluster scope (everything else goes through the
/// namespace API).
const CLUSTER_SCOPED_KINDS: &[&str] = &[
    "Namespace",
    "CustomResourceDefinition",
    "ClusterRole",
    "ClusterRoleBinding",
    "ValidatingWebhookConfiguration",
    "ValidatingWebhookConfigurationList",
    "MutatingWebhookConfiguration",
    "PriorityClass",
    "PodSecurityPolicy",
    "StorageClass",
    "ValidatingAdmissionPolicy",
    "ValidatingAdmissionPolicyBinding",
];

impl KubeClient {
    /// Build a client from a kubeconfig file (and optional context name).
    pub async fn from_kubeconfig(
        path: Option<&std::path::Path>,
        context: Option<&str>,
    ) -> Result<Self, AddonError> {
        // ring provider, matching the rest of pvekube.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let options = kube::config::KubeConfigOptions {
            context: context.map(str::to_owned),
            ..Default::default()
        };
        let config = match path {
            Some(path) => {
                let kubeconfig = kube::config::Kubeconfig::read_from(path).map_err(|error| {
                    AddonError::Kube(format!(
                        "failed to read kubeconfig {}: {error}",
                        path.display()
                    ))
                })?;
                kube::Config::from_custom_kubeconfig(kubeconfig, &options).await
            }
            None => kube::Config::from_kubeconfig(&options).await,
        }
        .map_err(|error| AddonError::Kube(error.to_string()))?;
        let client =
            kube::Client::try_from(config).map_err(|error| AddonError::Kube(error.to_string()))?;
        Ok(Self { client })
    }

    fn api_for(
        &self,
        value: &serde_json::Value,
        namespace: Option<&str>,
    ) -> Result<kube::Api<kube::api::DynamicObject>, AddonError> {
        let api_version = value
            .get("apiVersion")
            .and_then(|v| v.as_str())
            .ok_or_else(|| AddonError::Other("document missing apiVersion".to_owned()))?
            .to_owned();
        let kind = value
            .get("kind")
            .and_then(|v| v.as_str())
            .ok_or_else(|| AddonError::Other("document missing kind".to_owned()))?
            .to_owned();
        let dyntype = self.dyntype(&api_version, &kind);
        if CLUSTER_SCOPED_KINDS.contains(&kind.as_str()) {
            Ok(kube::Api::all_with(self.client.clone(), &dyntype))
        } else {
            let ns = namespace
                .map(str::to_owned)
                .or_else(|| {
                    value
                        .get("metadata")
                        .and_then(|meta| meta.get("namespace"))
                        .and_then(|ns| ns.as_str())
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| "default".to_owned());
            Ok(kube::Api::namespaced_with(
                self.client.clone(),
                &ns,
                &dyntype,
            ))
        }
    }

    /// Build the dynamic type for a document. Kubernetes pluralization is
    /// lowercase-plus-s for every resource the addons touch (helmcharts,
    /// ipaddresspools, peerauthentications, gateways, services, ...);
    /// exotic plurals fall back to discovery later if ever needed.
    fn dyntype(&self, api_version: &str, kind: &str) -> kube::core::discovery::ApiResource {
        let (group, version) = match api_version.split_once('/') {
            Some((group, version)) => (group.to_owned(), version.to_owned()),
            None => (String::new(), api_version.to_owned()),
        };
        let gvk = kube::core::gvk::GroupVersionKind::gvk(&group, &version, kind);
        let plural = format!("{}s", kind.to_ascii_lowercase());
        kube::core::discovery::ApiResource::from_gvk_with_plural(&gvk, &plural)
    }
}

#[async_trait]
impl KubeApplier for KubeClient {
    async fn apply_yaml(&self, manifests: &str) -> Result<(), AddonError> {
        for document in split_documents(manifests) {
            if document.trim().is_empty() {
                continue;
            }
            let value: serde_json::Value = serde_yaml_ng::from_str(&document)
                .map_err(|error| AddonError::Other(format!("invalid manifest YAML: {error}")))?;
            let name = value
                .get("metadata")
                .and_then(|meta| meta.get("name"))
                .and_then(|name| name.as_str())
                .ok_or_else(|| AddonError::Other("document missing metadata.name".to_owned()))?
                .to_owned();
            let api = self.api_for(&value, None)?;
            let object: kube::api::DynamicObject =
                serde_json::from_value(value).map_err(|error| {
                    AddonError::Other(format!("failed to decode manifest: {error}"))
                })?;
            let params = kube::core::params::PatchParams::apply("pvekube").force();
            api.patch(&name, &params, &kube::core::params::Patch::Apply(&object))
                .await
                .map_err(|error| AddonError::Kube(error.to_string()))?;
        }
        Ok(())
    }

    async fn helm_chart_phase(&self, namespace: &str, name: &str) -> Result<String, AddonError> {
        let dyntype = self.dyntype("helm.cattle.io/v1", "HelmChart");
        let api: kube::Api<kube::api::DynamicObject> =
            kube::Api::namespaced_with(self.client.clone(), namespace, &dyntype);
        let chart = api
            .get(name)
            .await
            .map_err(|error| AddonError::Kube(error.to_string()))?;
        Ok(chart
            .data
            .get("status")
            .and_then(|status| status.get("phase"))
            .and_then(|phase| phase.as_str())
            .unwrap_or("pending")
            .to_owned())
    }

    async fn deployment_available(&self, namespace: &str, name: &str) -> Result<bool, AddonError> {
        let dyntype = self.dyntype("apps/v1", "Deployment");
        let api: kube::Api<kube::api::DynamicObject> =
            kube::Api::namespaced_with(self.client.clone(), namespace, &dyntype);
        let deployment = api
            .get(name)
            .await
            .map_err(|error| AddonError::Kube(error.to_string()))?;
        let available = deployment
            .data
            .get("status")
            .and_then(|status| status.get("conditions"))
            .and_then(|conditions| conditions.as_array())
            .map(|conditions| {
                conditions.iter().any(|condition| {
                    condition.get("type").and_then(|v| v.as_str()) == Some("Available")
                        && condition.get("status").and_then(|v| v.as_str()) == Some("True")
                })
            })
            .unwrap_or(false);
        Ok(available)
    }

    async fn deployment_exists(&self, namespace: &str, name: &str) -> Result<bool, AddonError> {
        let dyntype = self.dyntype("apps/v1", "Deployment");
        let api: kube::Api<kube::api::DynamicObject> =
            kube::Api::namespaced_with(self.client.clone(), namespace, &dyntype);
        let deployment = api
            .get_opt(name)
            .await
            .map_err(|error| AddonError::Kube(error.to_string()))?;
        Ok(deployment.is_some())
    }

    async fn delete_helm_chart(&self, namespace: &str, name: &str) -> Result<(), AddonError> {
        let dyntype = self.dyntype("helm.cattle.io/v1", "HelmChart");
        let api: kube::Api<kube::api::DynamicObject> =
            kube::Api::namespaced_with(self.client.clone(), namespace, &dyntype);
        api.delete_opt(name, &kube::api::DeleteParams::default())
            .await
            .map_err(|error| AddonError::Kube(error.to_string()))?;
        Ok(())
    }

    async fn patch_namespace(
        &self,
        name: &str,
        labels: &[(String, String)],
        remove: &[&str],
    ) -> Result<(), AddonError> {
        let mut patched = serde_json::Map::new();
        for (key, value) in labels {
            patched.insert(key.clone(), serde_json::Value::String(value.clone()));
        }
        for key in remove {
            patched.insert((*key).to_owned(), serde_json::Value::Null);
        }
        let patch = serde_json::json!({ "metadata": { "labels": patched } });
        let dyntype = self.dyntype("v1", "Namespace");
        let api: kube::Api<kube::api::DynamicObject> =
            kube::Api::all_with(self.client.clone(), &dyntype);
        api.patch(
            name,
            &kube::core::params::PatchParams::default(),
            &kube::core::params::Patch::Merge(patch),
        )
        .await
        .map_err(|error| AddonError::Kube(error.to_string()))?;
        Ok(())
    }

    async fn service_ingress_ips(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<Vec<String>, AddonError> {
        let dyntype = self.dyntype("v1", "Service");
        let api: kube::Api<kube::api::DynamicObject> =
            kube::Api::namespaced_with(self.client.clone(), namespace, &dyntype);
        let service = api
            .get(name)
            .await
            .map_err(|error| AddonError::Kube(error.to_string()))?;
        let ips = service
            .data
            .get("status")
            .and_then(|status| status.get("loadBalancer"))
            .and_then(|lb| lb.get("ingress"))
            .and_then(|ingress| ingress.as_array())
            .map(|entries| {
                entries
                    .iter()
                    .filter_map(|entry| {
                        entry
                            .get("ip")
                            .and_then(|ip| ip.as_str())
                            .map(str::to_owned)
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(ips)
    }

    async fn create_throwaway_loadbalancer(
        &self,
        namespace: &str,
        name: &str,
        port: u16,
        pool: Option<&str>,
    ) -> Result<(), AddonError> {
        let mut service = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": name,
                "namespace": namespace,
                "labels": {"pvekube.io/throwaway": "true"}
            },
            "spec": {
                "type": "LoadBalancer",
                "selector": {"pvekube.io/throwaway": "true"},
                "ports": [{"port": port, "targetPort": port}]
            }
        });
        if let Some(pool) = pool {
            service["metadata"]["annotations"] = serde_json::json!({
                "metallb.universe.tf/address-pool": pool
            });
        }
        let api = self.api_for(&service, Some(namespace))?;
        let object: kube::api::DynamicObject = serde_json::from_value(service)
            .map_err(|error| AddonError::Other(format!("failed to decode service: {error}")))?;
        let params = kube::core::params::PatchParams::apply("pvekube");
        api.patch(name, &params, &kube::core::params::Patch::Apply(&object))
            .await
            .map_err(|error| AddonError::Kube(error.to_string()))?;
        Ok(())
    }

    async fn delete_service(&self, namespace: &str, name: &str) -> Result<(), AddonError> {
        let dyntype = self.dyntype("v1", "Service");
        let api: kube::Api<kube::api::DynamicObject> =
            kube::Api::namespaced_with(self.client.clone(), namespace, &dyntype);
        api.delete(name, &kube::api::DeleteParams::default())
            .await
            .map_err(|error| AddonError::Kube(error.to_string()))?;
        Ok(())
    }
}

/// Split a multi-document YAML payload on `---` document markers.
pub fn split_documents(manifests: &str) -> Vec<String> {
    let mut documents = Vec::new();
    let mut current = String::new();
    for line in manifests.lines() {
        if line.trim_end() == "---" {
            documents.push(std::mem::take(&mut current));
        } else {
            current.push_str(line);
            current.push('\n');
        }
    }
    documents.push(current);
    documents
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_on_document_markers() {
        let docs = split_documents("a: 1\n---\nb: 2\n---\nc: 3\n");
        assert_eq!(docs.len(), 3);
        assert!(docs[0].contains("a: 1"));
        assert!(docs[2].trim() == "c: 3");
        // Block scalars keep their `---`-containing lines intact unless a
        // whole line is exactly the marker.
        let docs = split_documents("valuesContent: |-\n  ---\nother: 1\n");
        assert_eq!(docs.len(), 1);
    }
}
