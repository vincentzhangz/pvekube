//! Typed projections of the Proxmox API responses the CLI consumes.
//!
//! Fields are `Option` by default: the API is version-dependent, and a
//! missing field must surface as `None` rather than a parse error.

use serde::Deserialize;

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct PveVersion {
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub release: Option<String>,
    #[serde(default)]
    pub repoid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct NodeSummary {
    pub node: String,
    pub status: String,
    #[serde(default)]
    pub cpu: Option<f64>,
    #[serde(default)]
    pub mem: Option<u64>,
    #[serde(default)]
    pub maxmem: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct VmStatus {
    pub status: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub qmpstatus: Option<String>,
    #[serde(default)]
    pub uptime: Option<u64>,
}

impl VmStatus {
    pub fn is_running(&self) -> bool {
        self.status == "running"
    }
}

/// The qemu config endpoint returns a loose object; typed fields for what
/// the planner needs, plus the raw object as an escape hatch.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct VmConfig {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub template: Option<u8>,
    #[serde(default)]
    pub tags: Option<String>,
    #[serde(default)]
    pub digest: Option<String>,
    #[serde(flatten)]
    pub raw: serde_json::Value,
}

impl VmConfig {
    /// Tag list as parsed from the comma-separated `tags` field.
    pub fn tag_list(&self) -> Vec<&str> {
        self.tags
            .as_deref()
            .map(|tags| {
                tags.split(',')
                    .map(str::trim)
                    .filter(|tag| !tag.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn is_template(&self) -> bool {
        self.template == Some(1)
    }
}

/// One storage visible on a node (`GET /nodes/{node}/storage`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct NodeStorage {
    pub storage: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub active: Option<u8>,
    #[serde(default)]
    pub enabled: Option<u8>,
}

impl NodeStorage {
    pub fn is_enabled(&self) -> bool {
        self.active.unwrap_or(1) != 0 && self.enabled.unwrap_or(1) != 0
    }

    /// Directory-like storages can hold an `import/` image. LVM, ZFS, and
    /// RBD cannot; Proxmox rejects uploads to them.
    pub fn is_file_based(&self) -> bool {
        matches!(
            self.kind.as_str(),
            "dir" | "nfs" | "cifs" | "glusterfs" | "cephfs"
        )
    }

    pub fn supports(&self, content: &str) -> bool {
        self.content
            .split(',')
            .any(|item| item.trim() == content)
    }

    /// The storage can receive `download-url` / `upload` with `content=import`.
    pub fn accepts_import(&self) -> bool {
        self.is_enabled() && self.is_file_based() && self.supports("import")
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct StorageEntry {
    pub volid: String,
    pub content: String,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub vmid: Option<u32>,
}

/// One entry of `GET /cluster/resources?type=vm`: the whole cluster's VMs and
/// templates in a single call.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ClusterVm {
    pub vmid: u32,
    pub name: String,
    pub node: String,
    #[serde(default, deserialize_with = "boolish")]
    pub template: bool,
    #[serde(default, deserialize_with = "tags_string")]
    pub tags: Vec<String>,
}

/// PVE's tag strings are semicolon-separated; empty entries are dropped.
fn parse_tags(raw: &str) -> Vec<String> {
    raw.split(';')
        .map(str::trim)
        .filter(|tag| !tag.is_empty())
        .map(str::to_owned)
        .collect()
}

fn tags_string<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?
        .as_deref()
        .map(parse_tags)
        .unwrap_or_default())
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Boolish {
    Bool(bool),
    Int(u8),
}

/// PVE serializes booleans as `0`/`1` on some endpoints and `true`/`false` on
/// others.
fn boolish<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    Ok(match Option::<Boolish>::deserialize(deserializer)? {
        Some(Boolish::Bool(value)) => value,
        Some(Boolish::Int(value)) => value != 0,
        None => false,
    })
}

/// Result of `POST /access/ticket` (bootstrap login only). A TFA-protected
/// account answers `NeedTFA` plus a half ticket instead of the ticket/CSRF
/// pair, and only the follow-up call carries `CSRFPreventionToken`.
#[derive(Debug, Clone, Deserialize)]
pub struct TicketResponse {
    pub ticket: String,
    #[serde(rename = "CSRFPreventionToken", default)]
    pub csrf_prevention_token: String,
    #[serde(rename = "NeedTFA", default)]
    pub need_tfa: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct TaskStatus {
    pub status: String,
    /// Proxmox names this `exitstatus` (`OK` or the error text). `exitcode`
    /// is accepted so fixtures written against the old name still parse.
    #[serde(default, alias = "exitstatus")]
    pub exitcode: Option<String>,
    #[serde(default)]
    pub starttime: Option<u64>,
    #[serde(default)]
    pub endtime: Option<u64>,
}

impl TaskStatus {
    pub fn is_running(&self) -> bool {
        self.status == "running"
    }

    pub fn is_ok(&self) -> bool {
        !self.is_running() && self.exitcode.as_deref().is_some_and(|code| code == "OK")
    }

    pub fn failure(&self) -> Option<String> {
        if self.is_running() || self.is_ok() {
            return None;
        }
        Some(
            self.exitcode
                .clone()
                .unwrap_or_else(|| "unknown".to_owned()),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct TaskLogLine {
    pub n: u64,
    pub t: String,
}

/// A Proxmox task ID (`UPID:<node>:<pid>:<pstart>:<start>:<type>:<id>:<user>:`).
pub fn upid_node(upid: &str) -> Option<&str> {
    upid.strip_prefix("UPID:")?
        .split(':')
        .next()
        .filter(|node| !node.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upid_node_parses_first_segment() {
        let upid = "UPID:pve1:00001234:00000001:00000000:qmcreate:9001:root@pam:";
        assert_eq!(upid_node(upid), Some("pve1"));
        assert_eq!(upid_node("not-a-upid"), None);
        assert_eq!(upid_node("UPID:"), None);
    }

    #[test]
    fn task_status_semantics() {
        let running = TaskStatus {
            status: "running".to_owned(),
            exitcode: None,
            starttime: Some(1),
            endtime: None,
        };
        assert!(running.is_running());
        assert!(!running.is_ok());
        assert_eq!(running.failure(), None);

        let ok = TaskStatus {
            status: "stopped".to_owned(),
            exitcode: Some("OK".to_owned()),
            starttime: Some(1),
            endtime: Some(2),
        };
        assert!(ok.is_ok());
        assert_eq!(ok.failure(), None);

        let failed = TaskStatus {
            status: "stopped".to_owned(),
            exitcode: Some("exit code 1".to_owned()),
            starttime: Some(1),
            endtime: Some(2),
        };
        assert!(!failed.is_ok());
        assert_eq!(failed.failure(), Some("exit code 1".to_owned()));
    }

    #[test]
    fn task_status_reads_the_proxmox_exitstatus_field() {
        let ok: TaskStatus = serde_json::from_value(serde_json::json!({
            "status": "stopped",
            "exitstatus": "OK"
        }))
        .expect("status");
        assert!(ok.is_ok());
        assert_eq!(ok.failure(), None);

        let failed: TaskStatus = serde_json::from_value(serde_json::json!({
            "status": "stopped",
            "exitstatus": "volume 'local:import/debian-12.qcow2' already exists"
        }))
        .expect("status");
        assert_eq!(
            failed.failure().as_deref(),
            Some("volume 'local:import/debian-12.qcow2' already exists")
        );
    }

    #[test]
    fn vm_config_tag_list_and_template() {
        let config: VmConfig = serde_json::from_value(serde_json::json!({
            "name": "k3s-server-1",
            "template": 1,
            "tags": "pvekube, role-template ,os-debian-12",
            "digest": "abc",
            "something-else": 42
        }))
        .expect("config");
        assert!(config.is_template());
        assert_eq!(
            config.tag_list(),
            vec!["pvekube", "role-template", "os-debian-12"]
        );
        // Named fields are captured by their struct fields; flatten keeps
        // everything else for the raw escape hatch.
        assert_eq!(config.digest.as_deref(), Some("abc"));
        assert_eq!(
            config.raw.get("something-else"),
            Some(&serde_json::json!(42))
        );
    }

    #[test]
    fn cluster_vm_parses_pve_tag_string_and_numeric_template_flag() {
        let listed: Vec<ClusterVm> = serde_json::from_value(serde_json::json!([
            {
                "vmid": 9001,
                "name": "k3s-template",
                "node": "pve1",
                "template": 1,
                "tags": "pvekube; role-template;;cluster-lab "
            },
            {"vmid": 101, "name": "k3s-server-1", "node": "pve2"}
        ]))
        .expect("cluster resources");
        assert!(listed[0].template);
        assert_eq!(
            listed[0].tags,
            vec!["pvekube", "role-template", "cluster-lab"]
        );
        assert_eq!(listed[0].node, "pve1");
        assert!(!listed[1].template);
        assert!(listed[1].tags.is_empty());
    }

    #[test]
    fn ticket_response_distinguishes_tfa_challenge() {
        let challenge: TicketResponse = serde_json::from_value(serde_json::json!({
            "NeedTFA": 1,
            "ticket": "PVE:half:ticket"
        }))
        .expect("tfa challenge");
        assert_eq!(challenge.need_tfa, Some(1));
        assert_eq!(challenge.ticket, "PVE:half:ticket");
        assert!(challenge.csrf_prevention_token.is_empty());

        let ticket: TicketResponse = serde_json::from_value(serde_json::json!({
            "ticket": "PVE:root@pam:ticket",
            "CSRFPreventionToken": "PVECSRFToken:csrf"
        }))
        .expect("ticket");
        assert_eq!(ticket.need_tfa, None);
        assert_eq!(ticket.csrf_prevention_token, "PVECSRFToken:csrf");
    }
}
