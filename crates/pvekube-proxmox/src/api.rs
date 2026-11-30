//! The `ProxmoxApi` trait: every Proxmox operation the phases use, behind
//! an interface that can be mocked in tests (PRD section 9.2).
//!
//! `ProxmoxClient` implements it against the real REST API; phase tests
//! provide their own mock implementations.

use std::time::Duration;

use async_trait::async_trait;

use crate::client::{ProxmoxClient, ProxmoxError};
use crate::types::{
    ClusterVm, NodeStorage, NodeSummary, PveVersion, StorageEntry, TaskLogLine, TaskStatus,
    VmConfig, VmStatus,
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

    /// Storages enabled on a node. The default is empty so test doubles that
    /// do not model storage keep the caller's configured storage.
    async fn node_storages(&self, _node: &str) -> Result<Vec<NodeStorage>, ProxmoxError> {
        Ok(Vec::new())
    }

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

    /// Create an access-control role holding exactly `privs`.
    async fn create_role(&self, role_id: &str, privs: &[&str]) -> Result<(), ProxmoxError>;

    /// Privileges of a role; `None` when Proxmox answers 404 (no such role).
    async fn role_privs(&self, role_id: &str) -> Result<Option<Vec<String>>, ProxmoxError>;

    /// Replace a role's privilege set.
    async fn set_role_privs(&self, role_id: &str, privs: &[&str]) -> Result<(), ProxmoxError>;

    /// Create a service user without a password (token auth only).
    async fn create_user(&self, user_id: &str) -> Result<(), ProxmoxError>;

    /// Grant `role_id` to `subject` (user or `user!token`) below `path`.
    async fn set_acl(&self, path: &str, role_id: &str, subject: &str) -> Result<(), ProxmoxError>;

    /// Remove the ACL entry granting `role_id` to `subject` below `path`.
    async fn delete_acl(
        &self,
        path: &str,
        role_id: &str,
        subject: &str,
    ) -> Result<(), ProxmoxError>;

    /// Create an API token; the returned secret is only ever shown once.
    async fn create_token(
        &self,
        user_id: &str,
        token: &str,
        privsep: bool,
    ) -> Result<String, ProxmoxError>;

    /// Regenerate an API token's secret; returns the new secret.
    async fn rotate_token(&self, user_id: &str, token: &str) -> Result<String, ProxmoxError>;

    async fn delete_token(&self, user_id: &str, token: &str) -> Result<(), ProxmoxError>;
    async fn delete_user(&self, user_id: &str) -> Result<(), ProxmoxError>;
    async fn delete_role(&self, role_id: &str) -> Result<(), ProxmoxError>;

    /// Every VM and template of the cluster, with its tags.
    async fn list_cluster_vms(&self) -> Result<Vec<ClusterVm>, ProxmoxError>;

    /// Move a VM to another node with its local disks. Returns the task UPID.
    async fn migrate_qemu(
        &self,
        node: &str,
        vmid: u32,
        target: &str,
    ) -> Result<String, ProxmoxError>;

    /// Upload a local file into a storage (`content = import`). Returns the
    /// task UPID.
    async fn upload_image(
        &self,
        node: &str,
        storage: &str,
        filename: &str,
        path: &std::path::Path,
        content: &str,
    ) -> Result<String, ProxmoxError>;
}

/// PVE joins list values with commas; empty entries are dropped.
fn split_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `GET /access/roles/{id}` replies with the bare privilege string on older
/// releases and with a `privs` field on current ones.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum RolePrivs {
    Object { privs: Option<String> },
    Plain(String),
}

impl RolePrivs {
    fn into_vec(self) -> Vec<String> {
        let raw = match self {
            Self::Object { privs } => privs.unwrap_or_default(),
            Self::Plain(raw) => raw,
        };
        split_list(&raw)
    }
}

/// Response of the token endpoints; only the secret is of interest.
#[derive(serde::Deserialize)]
struct TokenSecret {
    value: String,
}

/// PVE answers the access-control mutations with `{"data": null}`, which the
/// transport reports as `MissingData`; for these calls that is success.
fn ignore_missing_data<T>(result: Result<T, ProxmoxError>) -> Result<(), ProxmoxError> {
    match result {
        Ok(_) => Ok(()),
        Err(ProxmoxError::MissingData(_)) => Ok(()),
        Err(error) => Err(error),
    }
}

/// `PUT /access/acl` form: PVE takes the subject in `users` or `tokens`,
/// never both, and either propagates the grant or deletes it.
fn acl_form(path: &str, role_id: &str, subject: &str, delete: bool) -> Vec<(&'static str, String)> {
    let subject_key = if subject.contains('!') {
        "tokens"
    } else {
        "users"
    };
    vec![
        ("path", path.to_owned()),
        ("roles", role_id.to_owned()),
        (if delete { "delete" } else { "propagate" }, "1".to_owned()),
        (subject_key, subject.to_owned()),
    ]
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

    async fn node_storages(&self, node: &str) -> Result<Vec<NodeStorage>, ProxmoxError> {
        self.get(&format!("/nodes/{node}/storage")).await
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

    async fn create_role(&self, role_id: &str, privs: &[&str]) -> Result<(), ProxmoxError> {
        let form = [("roleid", role_id.to_owned()), ("privs", privs.join(","))];
        ignore_missing_data(self.post::<serde_json::Value>("/access/roles", &form).await)
    }

    async fn role_privs(&self, role_id: &str) -> Result<Option<Vec<String>>, ProxmoxError> {
        match self
            .get::<RolePrivs>(&format!("/access/roles/{role_id}"))
            .await
        {
            Ok(privs) => Ok(Some(privs.into_vec())),
            Err(ProxmoxError::Status { status: 404, .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    async fn set_role_privs(&self, role_id: &str, privs: &[&str]) -> Result<(), ProxmoxError> {
        let form = [("privs", privs.join(","))];
        ignore_missing_data(
            self.put::<serde_json::Value>(&format!("/access/roles/{role_id}"), &form)
                .await,
        )
    }

    async fn create_user(&self, user_id: &str) -> Result<(), ProxmoxError> {
        let form = [("userid", user_id.to_owned())];
        ignore_missing_data(self.post::<serde_json::Value>("/access/users", &form).await)
    }

    async fn set_acl(&self, path: &str, role_id: &str, subject: &str) -> Result<(), ProxmoxError> {
        let form = acl_form(path, role_id, subject, false);
        ignore_missing_data(self.put::<serde_json::Value>("/access/acl", &form).await)
    }

    async fn delete_acl(
        &self,
        path: &str,
        role_id: &str,
        subject: &str,
    ) -> Result<(), ProxmoxError> {
        let form = acl_form(path, role_id, subject, true);
        ignore_missing_data(self.put::<serde_json::Value>("/access/acl", &form).await)
    }

    async fn create_token(
        &self,
        user_id: &str,
        token: &str,
        privsep: bool,
    ) -> Result<String, ProxmoxError> {
        let form = [("privsep", u8::from(privsep).to_string())];
        let secret: TokenSecret = self
            .post(&format!("/access/users/{user_id}/token/{token}"), &form)
            .await?;
        Ok(secret.value)
    }

    async fn rotate_token(&self, user_id: &str, token: &str) -> Result<String, ProxmoxError> {
        let secret: TokenSecret = self
            .put(&format!("/access/users/{user_id}/token/{token}"), &[])
            .await?;
        Ok(secret.value)
    }

    async fn delete_token(&self, user_id: &str, token: &str) -> Result<(), ProxmoxError> {
        ignore_missing_data(
            self.delete::<serde_json::Value>(&format!("/access/users/{user_id}/token/{token}"))
                .await,
        )
    }

    async fn delete_user(&self, user_id: &str) -> Result<(), ProxmoxError> {
        ignore_missing_data(
            self.delete::<serde_json::Value>(&format!("/access/users/{user_id}"))
                .await,
        )
    }

    async fn delete_role(&self, role_id: &str) -> Result<(), ProxmoxError> {
        ignore_missing_data(
            self.delete::<serde_json::Value>(&format!("/access/roles/{role_id}"))
                .await,
        )
    }

    async fn list_cluster_vms(&self) -> Result<Vec<ClusterVm>, ProxmoxError> {
        self.get_optional("/cluster/resources?type=vm")
            .await
            .map(|data| data.unwrap_or_default())
    }

    async fn migrate_qemu(
        &self,
        node: &str,
        vmid: u32,
        target: &str,
    ) -> Result<String, ProxmoxError> {
        let form = [
            ("target", target.to_owned()),
            ("with-local-disks", "1".to_owned()),
        ];
        self.post(&format!("/nodes/{node}/qemu/{vmid}/migrate"), &form)
            .await
    }

    async fn upload_image(
        &self,
        node: &str,
        storage: &str,
        filename: &str,
        path: &std::path::Path,
        content: &str,
    ) -> Result<String, ProxmoxError> {
        let file = tokio::fs::File::open(path)
            .await
            .map_err(|source| ProxmoxError::Io {
                path: path.display().to_string(),
                source,
            })?;
        let length = file
            .metadata()
            .await
            .map_err(|source| ProxmoxError::Io {
                path: path.display().to_string(),
                source,
            })?
            .len();
        // The name lives only in the file part's Content-Disposition. A second
        // text field also called `filename` is the same parameter, and pveproxy
        // rejects that collision with HTTP 400 and an empty body. The length
        // has to be known: pveproxy answers HTTP 501 for chunked encoding.
        let form = reqwest::multipart::Form::new()
            .text("content", content.to_owned())
            .part(
                "filename",
                reqwest::multipart::Part::stream_with_length(reqwest::Body::from(file), length)
                    .file_name(filename.to_owned()),
            );
        self.post_multipart(&format!("/nodes/{node}/storage/{storage}/upload"), form)
            .await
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
            None,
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

    /// Body matcher requiring an exact form encoding, so a test can prove no
    /// extra parameter (a password, say) is sent.
    struct BodyExact(&'static str);

    impl wiremock::Match for BodyExact {
        fn matches(&self, request: &wiremock::Request) -> bool {
            request.body == self.0.as_bytes()
        }
    }

    #[tokio::test]
    async fn create_role_posts_roleid_and_privs() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api2/json/access/roles"))
            .and(BodyExact("roleid=pvekube&privs=VM.Allocate%2CVM.Audit"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"data": null})),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = token_client(&server.uri());
        client
            .create_role("pvekube", &["VM.Allocate", "VM.Audit"])
            .await
            .expect("role created");
    }

    #[tokio::test]
    async fn role_privs_parses_both_shapes_and_maps_404_to_none() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api2/json/access/roles/pvekube"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {"privs": "VM.Allocate, VM.Audit, "}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api2/json/access/roles/legacy"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": "VM.Audit"
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api2/json/access/roles/absent"))
            .respond_with(ResponseTemplate::new(404).set_body_string("role does not exist"))
            .mount(&server)
            .await;

        let client = token_client(&server.uri());
        assert_eq!(
            client.role_privs("pvekube").await.expect("existing role"),
            Some(vec!["VM.Allocate".to_owned(), "VM.Audit".to_owned()])
        );
        assert_eq!(
            client.role_privs("legacy").await.expect("bare string"),
            Some(vec!["VM.Audit".to_owned()])
        );
        assert_eq!(client.role_privs("absent").await.expect("missing"), None);
    }

    #[tokio::test]
    async fn set_role_privs_puts_the_privilege_set() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/api2/json/access/roles/pvekube"))
            .and(BodyExact("privs=VM.Allocate%2CVM.Audit"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"data": null})),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = token_client(&server.uri());
        client
            .set_role_privs("pvekube", &["VM.Allocate", "VM.Audit"])
            .await
            .expect("privileges updated");
    }

    #[tokio::test]
    async fn create_user_posts_userid_without_a_password() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api2/json/access/users"))
            .and(BodyExact("userid=pvekube%40pve"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"data": null})),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = token_client(&server.uri());
        client
            .create_user("pvekube@pve")
            .await
            .expect("user created");
    }

    #[tokio::test]
    async fn acl_calls_route_the_subject_to_users_or_tokens() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/api2/json/access/acl"))
            .and(BodyExact(
                "path=%2F&roles=pvekube&propagate=1&users=pvekube%40pve",
            ))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"data": null})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/api2/json/access/acl"))
            .and(BodyExact(
                "path=%2F&roles=pvekube&propagate=1&tokens=pvekube%40pve%21installer",
            ))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"data": null})),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = token_client(&server.uri());
        client
            .set_acl("/", "pvekube", "pvekube@pve")
            .await
            .expect("user acl");
        client
            .set_acl("/", "pvekube", "pvekube@pve!installer")
            .await
            .expect("token acl");
    }

    #[tokio::test]
    async fn delete_acl_sends_the_delete_flag() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/api2/json/access/acl"))
            .and(BodyExact(
                "path=%2F&roles=pvekube&delete=1&tokens=pvekube%40pve%21installer",
            ))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"data": null})),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = token_client(&server.uri());
        client
            .delete_acl("/", "pvekube", "pvekube@pve!installer")
            .await
            .expect("acl removed");
    }

    #[tokio::test]
    async fn token_endpoints_return_the_secret_and_send_privsep() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api2/json/access/users/pvekube@pve/token/installer"))
            .and(BodyExact("privsep=1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {"value": "secret-token-value", "full-tokenid": "pvekube@pve!installer"}
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api2/json/access/users/pvekube@pve/token/legacy"))
            .and(BodyExact("privsep=0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {"value": "unprivileged-value"}
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/api2/json/access/users/pvekube@pve/token/installer"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {"value": "rotated-token-value"}
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = token_client(&server.uri());
        assert_eq!(
            client
                .create_token("pvekube@pve", "installer", true)
                .await
                .expect("token created"),
            "secret-token-value"
        );
        assert_eq!(
            client
                .create_token("pvekube@pve", "legacy", false)
                .await
                .expect("unprivileged token created"),
            "unprivileged-value"
        );
        assert_eq!(
            client
                .rotate_token("pvekube@pve", "installer")
                .await
                .expect("token rotated"),
            "rotated-token-value"
        );
    }

    #[tokio::test]
    async fn delete_calls_target_token_user_and_role_paths() {
        let server = MockServer::start().await;
        for path_to_delete in [
            "/api2/json/access/users/pvekube@pve/token/installer",
            "/api2/json/access/users/pvekube@pve",
            "/api2/json/access/roles/pvekube",
        ] {
            Mock::given(method("DELETE"))
                .and(path(path_to_delete))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({"data": null})),
                )
                .expect(1)
                .mount(&server)
                .await;
        }

        let client = token_client(&server.uri());
        client
            .delete_token("pvekube@pve", "installer")
            .await
            .expect("token deleted");
        client
            .delete_user("pvekube@pve")
            .await
            .expect("user deleted");
        client.delete_role("pvekube").await.expect("role deleted");
    }

    #[tokio::test]
    async fn list_cluster_vms_parses_tags_and_template_flag() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api2/json/cluster/resources"))
            .and(wiremock::matchers::query_param("type", "vm"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [
                    {
                        "vmid": 9001,
                        "name": "k3s-template",
                        "node": "pve1",
                        "template": 1,
                        "tags": "pvekube;role-template;cluster-lab"
                    },
                    {"vmid": 101, "name": "k3s-server-1", "node": "pve2"}
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = token_client(&server.uri());
        let listed = client.list_cluster_vms().await.expect("cluster resources");
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].vmid, 9001);
        assert!(listed[0].template);
        assert_eq!(
            listed[0].tags,
            vec!["pvekube", "role-template", "cluster-lab"]
        );
        assert_eq!(listed[1].node, "pve2");
        assert!(!listed[1].template);
        assert!(listed[1].tags.is_empty());
    }

    #[tokio::test]
    async fn migrate_qemu_posts_target_and_local_disks() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api2/json/nodes/pve1/qemu/101/migrate"))
            .and(BodyExact("target=pve2&with-local-disks=1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": "UPID:pve1:00001234:1:1:qmigrate:101:root@pam:"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = token_client(&server.uri());
        let upid = client
            .migrate_qemu("pve1", 101, "pve2")
            .await
            .expect("migration task");
        assert!(upid.starts_with("UPID:pve1:"));
    }

    /// The filename belongs on the file part. A text part of the same name
    /// makes pveproxy answer HTTP 400 with an empty body.
    struct FilenameIsNotATextField;

    impl wiremock::Match for FilenameIsNotATextField {
        fn matches(&self, request: &wiremock::Request) -> bool {
            let body = String::from_utf8_lossy(&request.body);
            !body.contains("name=\"filename\"\r\n\r\n")
        }
    }

    #[tokio::test]
    async fn upload_image_streams_the_file_as_multipart_import() {
        let server = MockServer::start().await;
        let dir = tempfile::tempdir().expect("temp dir");
        let image = dir.path().join("debian-12-genericcloud-amd64.qcow2");
        std::fs::write(&image, b"pvekube-upload-payload-bytes").expect("upload fixture");

        Mock::given(method("POST"))
            .and(path("/api2/json/nodes/pve1/storage/local-lvm/upload"))
            .and(wiremock::matchers::header_exists("content-length"))
            .and(wiremock::matchers::body_string_contains(
                "name=\"content\"\r\n\r\nimport",
            ))
            .and(wiremock::matchers::body_string_contains(
                "filename=\"debian-12-genericcloud-amd64.qcow2\"",
            ))
            .and(wiremock::matchers::body_string_contains(
                "pvekube-upload-payload-bytes",
            ))
            .and(FilenameIsNotATextField)
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": "UPID:pve1:00001234:1:1:imgcopy:9001:root@pam:"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = token_client(&server.uri());
        let upid = client
            .upload_image(
                "pve1",
                "local-lvm",
                "debian-12-genericcloud-amd64.qcow2",
                &image,
                DOWNLOAD_CONTENT_IMPORT,
            )
            .await
            .expect("upload task");
        assert!(upid.starts_with("UPID:pve1:"));
    }

    #[tokio::test]
    async fn upload_image_reports_a_missing_file() {
        let server = MockServer::start().await;
        let client = token_client(&server.uri());
        let error = client
            .upload_image(
                "pve1",
                "local-lvm",
                "missing.qcow2",
                std::path::Path::new("/nonexistent/pvekube/missing.qcow2"),
                DOWNLOAD_CONTENT_IMPORT,
            )
            .await
            .expect_err("missing file");
        assert!(matches!(&error, ProxmoxError::Io { path, .. } if path.contains("missing.qcow2")));
    }

    #[tokio::test]
    async fn bootstrap_ticket_retries_with_the_totp_challenge() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api2/json/access/ticket"))
            .and(BodyExact("username=root%40pam&password=hunter2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {"NeedTFA": 1, "ticket": "half!"}
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api2/json/access/ticket"))
            .and(BodyExact(
                "username=root%40pam&password=123456&tfa-challenge=half%21",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {
                    "ticket": "PVE:root@pam:ticket",
                    "CSRFPreventionToken": "PVECSRFToken:csrf"
                }
            })))
            .expect(1)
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

        let client = ProxmoxClient::bootstrap_ticket_for_tests(
            &server.uri(),
            "root@pam",
            SecretString::from("hunter2"),
            Some(SecretString::from("123456")),
        )
        .await
        .expect("tfa ticket login");
        client
            .guest_agent_ping("pve1", 100)
            .await
            .expect("agent ping with the ticket");
    }

    #[tokio::test]
    async fn bootstrap_ticket_requires_a_totp_code_when_pve_demands_one() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api2/json/access/ticket"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {"NeedTFA": 1, "ticket": "half!"}
            })))
            .expect(1)
            .mount(&server)
            .await;

        let error = ProxmoxClient::bootstrap_ticket_for_tests(
            &server.uri(),
            "root@pam",
            SecretString::from("hunter2"),
            None,
        )
        .await
        .expect_err("totp required");
        assert!(matches!(
            &error,
            ProxmoxError::Auth(message) if message.contains("TOTP")
        ));
    }

    #[tokio::test]
    async fn bootstrap_ticket_maps_http_failures_and_missing_data() {
        let rejected = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api2/json/access/ticket"))
            .respond_with(ResponseTemplate::new(401).set_body_string("authentication failure"))
            .mount(&rejected)
            .await;
        let empty = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api2/json/access/ticket"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"data": null})),
            )
            .mount(&empty)
            .await;

        let error = ProxmoxClient::bootstrap_ticket_for_tests(
            &rejected.uri(),
            "root@pam",
            SecretString::from("wrong"),
            None,
        )
        .await
        .expect_err("401");
        assert!(matches!(&error, ProxmoxError::Status { status: 401, .. }));

        let error = ProxmoxClient::bootstrap_ticket_for_tests(
            &empty.uri(),
            "root@pam",
            SecretString::from("hunter2"),
            None,
        )
        .await
        .expect_err("no data");
        assert!(matches!(
            &error,
            ProxmoxError::MissingData(path) if path == "/access/ticket"
        ));
    }
}
