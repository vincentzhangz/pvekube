//! The `ProxmoxApi` trait: every Proxmox operation the phases use, behind
//! an interface that can be mocked in tests (PRD section 9.2).
//!
//! `ProxmoxClient` implements it against the real REST API; phase tests
//! provide their own mock implementations.

use std::time::Duration;

use async_trait::async_trait;

use crate::client::{ProxmoxClient, ProxmoxError};
use crate::types::{
    NodeSummary, PveVersion, StorageEntry, TaskLogLine, TaskStatus, VmConfig, VmStatus,
};

/// One qemu configuration parameter (`agent=1`, `cores=2`, ...). The API
/// accepts every value as a string in form encoding.
pub type Params = Vec<(String, String)>;

/// Content type for storage uploads/downloads (`iso`, `import`, ...).
pub const DOWNLOAD_CONTENT_IMPORT: &str = "import";

/// Parameters for [`ProxmoxApi::download_url`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadUrlRequest<'a> {
    pub node: &'a str,
    pub storage: &'a str,
    pub filename: &'a str,
    pub url: &'a str,
    pub content: &'a str,
    pub checksum: &'a str,
    pub checksum_algorithm: &'a str,
}

#[async_trait]
pub trait ProxmoxApi: Send + Sync {
    /// Cluster API version — also the cheapest liveness check.
    async fn version(&self) -> Result<PveVersion, ProxmoxError>;

    /// Cluster member nodes with online status.
    async fn nodes(&self) -> Result<Vec<NodeSummary>, ProxmoxError>;

    /// Next free VM id on the cluster.
    async fn next_vmid(&self) -> Result<u32, ProxmoxError>;

    /// List storage content volumes on a node's storage.
    async fn storage_content(
        &self,
        node: &str,
        storage: &str,
    ) -> Result<Vec<StorageEntry>, ProxmoxError>;

    /// Ask Proxmox to download a file (image) onto a storage, verifying the
    /// checksum server-side. Returns the task UPID.
    async fn download_url(&self, request: &DownloadUrlRequest<'_>) -> Result<String, ProxmoxError>;

    /// Create a qemu VM. Returns the task UPID.
    async fn create_qemu(
        &self,
        node: &str,
        vmid: u32,
        params: &Params,
    ) -> Result<String, ProxmoxError>;

    /// Clone an existing VM or template. Returns the task UPID.
    async fn clone_qemu(
        &self,
        node: &str,
        source_vmid: u32,
        new_vmid: u32,
        params: &Params,
    ) -> Result<String, ProxmoxError>;

    /// Current qemu status (running/stopped, name, uptime).
    async fn qemu_status(&self, node: &str, vmid: u32) -> Result<VmStatus, ProxmoxError>;

    /// Read the qemu configuration.
    async fn qemu_config(&self, node: &str, vmid: u32) -> Result<VmConfig, ProxmoxError>;

    /// Update the qemu configuration (cloud-init, tags, ...). Returns a
    /// task UPID or an empty string when synchronous.
    async fn set_qemu_config(
        &self,
        node: &str,
        vmid: u32,
        params: &Params,
    ) -> Result<String, ProxmoxError>;

    async fn start_qemu(&self, node: &str, vmid: u32) -> Result<String, ProxmoxError>;
    async fn stop_qemu(&self, node: &str, vmid: u32) -> Result<String, ProxmoxError>;

    /// Destroy a VM. Returns the task UPID.
    async fn delete_qemu(&self, node: &str, vmid: u32) -> Result<String, ProxmoxError>;

    /// Convert a VM into a template. Returns the task UPID.
    async fn create_template(&self, node: &str, vmid: u32) -> Result<String, ProxmoxError>;

    /// Ping the qemu guest agent. Succeeds only when the VM is running and
    /// the agent is answering; callers poll until it stops erroring.
    async fn guest_agent_ping(&self, node: &str, vmid: u32) -> Result<(), ProxmoxError>;

    /// Status of one task without polling.
    async fn task_status(&self, upid: &str) -> Result<TaskStatus, ProxmoxError>;

    /// Tail of a task's log for diagnostics.
    async fn task_log(&self, upid: &str, limit: u32) -> Result<Vec<TaskLogLine>, ProxmoxError>;

    /// Wait for a task to finish (bounded by `timeout`), failing on a
    /// non-OK exit code.
    async fn wait_task(&self, upid: &str, timeout: Duration) -> Result<TaskStatus, ProxmoxError>;
}

/// Query-string building shared by the GET-style calls below.
fn encode_upid(upid: &str) -> String {
    upid.replace(':', "%3A")
}

#[async_trait]
impl ProxmoxApi for ProxmoxClient {
    async fn version(&self) -> Result<PveVersion, ProxmoxError> {
        self.get("/version").await
    }

    async fn nodes(&self) -> Result<Vec<NodeSummary>, ProxmoxError> {
        self.get("/nodes").await
    }

    async fn next_vmid(&self) -> Result<u32, ProxmoxError> {
        self.get("/cluster/nextid").await
    }

    async fn storage_content(
        &self,
        node: &str,
        storage: &str,
    ) -> Result<Vec<StorageEntry>, ProxmoxError> {
        self.get_optional(&format!("/nodes/{node}/storage/{storage}/content"))
            .await
            .map(|data| data.unwrap_or_default())
    }

    async fn download_url(&self, request: &DownloadUrlRequest<'_>) -> Result<String, ProxmoxError> {
        let form = [
            ("content", request.content.to_owned()),
            ("filename", request.filename.to_owned()),
            ("url", request.url.to_owned()),
            ("checksum", request.checksum.to_owned()),
            ("checksum-algorithm", request.checksum_algorithm.to_owned()),
        ];
        let upid: String = self
            .post(
                &format!(
                    "/nodes/{}/storage/{}/download-url",
                    request.node, request.storage
                ),
                &form,
            )
            .await?;
        Ok(upid)
    }

    async fn create_qemu(
        &self,
        node: &str,
        vmid: u32,
        params: &Params,
    ) -> Result<String, ProxmoxError> {
        let mut form: Vec<(&str, String)> = Vec::with_capacity(params.len() + 1);
        form.push(("vmid", vmid.to_string()));
        for (key, value) in params {
            form.push((key.as_str(), value.clone()));
        }
        self.post(&format!("/nodes/{node}/qemu"), &form).await
    }

    async fn clone_qemu(
        &self,
        node: &str,
        source_vmid: u32,
        new_vmid: u32,
        params: &Params,
    ) -> Result<String, ProxmoxError> {
        let mut form: Vec<(&str, String)> =
            vec![("newid", new_vmid.to_string()), ("full", "1".to_owned())];
        for (key, value) in params {
            form.push((key.as_str(), value.clone()));
        }
        self.post(&format!("/nodes/{node}/qemu/{source_vmid}/clone"), &form)
            .await
    }

    async fn qemu_status(&self, node: &str, vmid: u32) -> Result<VmStatus, ProxmoxError> {
        self.get(&format!("/nodes/{node}/qemu/{vmid}/status/current"))
            .await
    }

    async fn qemu_config(&self, node: &str, vmid: u32) -> Result<VmConfig, ProxmoxError> {
        self.get(&format!("/nodes/{node}/qemu/{vmid}/config")).await
    }

    async fn set_qemu_config(
        &self,
        node: &str,
        vmid: u32,
        params: &Params,
    ) -> Result<String, ProxmoxError> {
        let form: Vec<(&str, String)> = params
            .iter()
            .map(|(key, value)| (key.as_str(), value.clone()))
            .collect();
        self.put(&format!("/nodes/{node}/qemu/{vmid}/config"), &form)
            .await
    }

    async fn start_qemu(&self, node: &str, vmid: u32) -> Result<String, ProxmoxError> {
        self.post(&format!("/nodes/{node}/qemu/{vmid}/status/start"), &[])
            .await
    }

    async fn stop_qemu(&self, node: &str, vmid: u32) -> Result<String, ProxmoxError> {
        self.post(&format!("/nodes/{node}/qemu/{vmid}/status/stop"), &[])
            .await
    }

    async fn delete_qemu(&self, node: &str, vmid: u32) -> Result<String, ProxmoxError> {
        self.delete(&format!("/nodes/{node}/qemu/{vmid}")).await
    }

    async fn create_template(&self, node: &str, vmid: u32) -> Result<String, ProxmoxError> {
        self.post(&format!("/nodes/{node}/qemu/{vmid}/template"), &[])
            .await
    }

    async fn guest_agent_ping(&self, node: &str, vmid: u32) -> Result<(), ProxmoxError> {
        // Success replies `{"data": null}`; any error status means the VM is
        // not running or the agent is not up yet.
        self.post_optional(&format!("/nodes/{node}/qemu/{vmid}/agent/ping"), &[])
            .await
            .map(|_: Option<serde_json::Value>| ())
    }

    async fn task_status(&self, upid: &str) -> Result<TaskStatus, ProxmoxError> {
        let node = crate::types::upid_node(upid)
            .ok_or_else(|| ProxmoxError::InvalidUpid(upid.to_owned()))?;
        let path = format!("/nodes/{node}/tasks/{}/status", encode_upid(upid));
        self.get(&path).await
    }

    async fn task_log(&self, upid: &str, limit: u32) -> Result<Vec<TaskLogLine>, ProxmoxError> {
        let node = crate::types::upid_node(upid)
            .ok_or_else(|| ProxmoxError::InvalidUpid(upid.to_owned()))?;
        let path = format!(
            "/nodes/{node}/tasks/{}/log?limit={limit}",
            encode_upid(upid)
        );
        self.get(&path).await
    }

    async fn wait_task(&self, upid: &str, timeout: Duration) -> Result<TaskStatus, ProxmoxError> {
        self.wait_task(upid, timeout).await
    }
}

#[cfg(test)]
mod wiremock_tests {
    use super::*;
    use crate::client::{Auth, ProxmoxClient, ProxmoxError};
    use secrecy::SecretString;
    use std::time::Duration;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn token_client(endpoint: &str) -> ProxmoxClient {
        ProxmoxClient::for_tests(
            endpoint,
            Auth::Token {
                token_id: "pvekube@pve!installer".to_owned(),
                token_secret: SecretString::from("secret-value"),
            },
        )
    }

    #[tokio::test]
    async fn version_sends_token_header_and_unwraps_envelope() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api2/json/version"))
            .and(header(
                "Authorization",
                "PVEAPIToken=pvekube@pve!installer=secret-value",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {"version": "8.4.1", "release": "8.4", "repoid": "abc123"}
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = token_client(&server.uri());
        let version = client.version().await.expect("version");
        assert_eq!(version.version.as_deref(), Some("8.4.1"));
        assert_eq!(version.release.as_deref(), Some("8.4"));
    }

    #[tokio::test]
    async fn nodes_parses_list() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api2/json/nodes"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [
                    {"node": "pve1", "status": "online", "cpu": 0.1, "maxmem": 1000},
                    {"node": "pve2", "status": "online"}
                ]
            })))
            .mount(&server)
            .await;

        let client = token_client(&server.uri());
        let nodes = client.nodes().await.expect("nodes");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].node, "pve1");
        assert_eq!(nodes[1].cpu, None);
    }

    #[tokio::test]
    async fn http_error_includes_status_and_body() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api2/json/version"))
            .respond_with(ResponseTemplate::new(401).set_body_string("no ticket"))
            .mount(&server)
            .await;

        let client = token_client(&server.uri());
        let error = client.version().await.expect_err("401");
        assert!(matches!(error, ProxmoxError::Status { status: 401, .. }));
    }

    #[tokio::test]
    async fn ticket_auth_sends_cookie_and_csrf_on_post() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/api2/json/access/ticket"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {
                    "ticket": "PVE:root@pam:ticket",
                    "CSRFPreventionToken": "PVECSRFToken:csrf"
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api2/json/nodes/pve1/qemu/100/agent/ping"))
            .and(header("Cookie", "PVEAuthCookie=PVE:root@pam:ticket"))
            .and(header("CSRFPreventionToken", "PVECSRFToken:csrf"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"data": null})),
            )
            .expect(1)
            .mount(&server)
            .await;

        ProxmoxClient::bootstrap_ticket_for_tests(
            &server.uri(),
            "root@pam",
            SecretString::from("hunter2"),
        )
        .await
        .expect("bootstrap login");
        let client = ProxmoxClient::for_tests(
            &server.uri(),
            Auth::Ticket {
                ticket: SecretString::from("PVE:root@pam:ticket"),
                csrf: SecretString::from("PVECSRFToken:csrf"),
            },
        );
        client
            .guest_agent_ping("pve1", 100)
            .await
            .expect("agent ping");
    }

    #[tokio::test]
    async fn wait_task_polls_until_ok() {
        let server = MockServer::start().await;
        let upid = "UPID:pve1:00001234:00000001:00000000:qmcreate:9001:root@pam:";
        let status_path = "/api2/json/nodes/pve1/tasks/UPID%3Apve1%3A00001234%3A00000001%3A00000000%3Aqmcreate%3A9001%3Aroot@pam%3A/status";

        Mock::given(method("GET"))
            .and(path(status_path))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {"status": "running"}
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(status_path))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {"status": "stopped", "exitcode": "OK"}
            })))
            .mount(&server)
            .await;

        let client = token_client(&server.uri());
        let status = client
            .wait_task(upid, Duration::from_secs(5))
            .await
            .expect("task ok");
        assert!(status.is_ok());
    }

    #[tokio::test]
    async fn wait_task_fails_on_bad_exit_code() {
        let server = MockServer::start().await;
        let upid = "UPID:pve1:1:1:1:qmstart:101:root@pam:";
        let status_path = "/api2/json/nodes/pve1/tasks/UPID%3Apve1%3A1%3A1%3A1%3Aqmstart%3A101%3Aroot@pam%3A/status";
        Mock::given(method("GET"))
            .and(path(status_path))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {"status": "stopped", "exitcode": "exit code 1"}
            })))
            .mount(&server)
            .await;

        let client = token_client(&server.uri());
        let error = client
            .wait_task(upid, Duration::from_secs(2))
            .await
            .expect_err("failed task");
        assert!(matches!(
            error,
            ProxmoxError::TaskFailed { ref exitcode, .. } if exitcode.contains("exit code 1")
        ));
    }

    #[tokio::test]
    async fn wait_task_times_out_when_stuck_running() {
        let server = MockServer::start().await;
        let upid = "UPID:pve1:1:1:1:qmstart:102:root@pam:";
        let status_path = "/api2/json/nodes/pve1/tasks/UPID%3Apve1%3A1%3A1%3A1%3Aqmstart%3A102%3Aroot@pam%3A/status";
        Mock::given(method("GET"))
            .and(path(status_path))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {"status": "running"}
            })))
            .mount(&server)
            .await;

        let client = token_client(&server.uri());
        let error = client
            .wait_task(upid, Duration::from_millis(700))
            .await
            .expect_err("timeout");
        assert!(matches!(error, ProxmoxError::Timeout { .. }));
    }

    #[tokio::test]
    async fn guest_agent_ping_errors_when_agent_missing() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api2/json/nodes/pve1/qemu/200/agent/ping"))
            .respond_with(ResponseTemplate::new(500).set_body_string("guest agent is not running"))
            .mount(&server)
            .await;

        let client = token_client(&server.uri());
        let error = client
            .guest_agent_ping("pve1", 200)
            .await
            .expect_err("no agent");
        assert!(matches!(error, ProxmoxError::Status { status: 500, .. }));
    }

    #[tokio::test]
    async fn download_url_passes_checksum_parameters() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api2/json/nodes/pve1/storage/local-lvm/download-url"))
            .and(wiremock::matchers::body_string_contains(
                "checksum=d597a8b422a0fa7f7cf1a0477d23be7f7514f32e57ccb8d0c69156e1be4a7e1712fb64aee6298520d70aa573b801d0cfe3392ab5de39829728760c0cf99ef4ec",
            ))
            .and(wiremock::matchers::body_string_contains("checksum-algorithm=sha512"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({
                    "data": "UPID:pve1:00000001:1:1:download:debian-12:root@pam:"
                }),
            ))
            .expect(1)
            .mount(&server)
            .await;

        let client = token_client(&server.uri());
        let upid = client
            .download_url(&DownloadUrlRequest {
                node: "pve1",
                storage: "local-lvm",
                filename: "debian-12-generic-amd64.qcow2",
                url: "https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-generic-amd64.qcow2",
                content: DOWNLOAD_CONTENT_IMPORT,
                checksum: "d597a8b422a0fa7f7cf1a0477d23be7f7514f32e57ccb8d0c69156e1be4a7e1712fb64aee6298520d70aa573b801d0cfe3392ab5de39829728760c0cf99ef4ec",
                checksum_algorithm: "sha512",
            })
            .await
            .expect("download task");
        assert!(upid.starts_with("UPID:pve1:"));
    }
}
