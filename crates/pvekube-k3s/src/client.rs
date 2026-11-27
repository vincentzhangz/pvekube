use kube::Client;

#[derive(Debug, thiserror::Error)]
pub enum K3sError {
    #[error("failed to build Kubernetes client: {0}")]
    Kube(#[from] kube::Error),
    #[error("in-cluster configuration failed: {0}")]
    InCluster(#[from] kube::config::InClusterError),
}

#[derive(Clone)]
pub struct K3sClient {
    client: Client,
}

impl K3sClient {
    pub fn new(client: Client) -> Self {
        Self { client }
    }

    pub fn from_config(config: kube::Config) -> Result<Self, K3sError> {
        crate::ensure_crypto_provider();
        Ok(Self {
            client: Client::try_from(config)?,
        })
    }

    /// Build a client from the in-cluster service account. Used by the size
    /// probe; real clusters go through a fetched kubeconfig.
    pub fn incluster() -> Result<Self, K3sError> {
        Self::from_config(kube::Config::incluster()?)
    }

    pub fn inner(&self) -> &Client {
        &self.client
    }

    pub async fn version(&self) -> Result<k8s_openapi::apimachinery::pkg::version::Info, K3sError> {
        Ok(self.client.apiserver_version().await?)
    }
}
