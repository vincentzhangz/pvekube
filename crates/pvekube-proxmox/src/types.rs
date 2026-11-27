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

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct StorageEntry {
    pub volid: String,
    pub content: String,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub vmid: Option<u32>,
}

/// Result of `POST /access/ticket` (bootstrap login only).
#[derive(Debug, Clone, Deserialize)]
pub struct TicketResponse {
    pub ticket: String,
    #[serde(rename = "CSRFPreventionToken")]
    pub csrf_prevention_token: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct TaskStatus {
    pub status: String,
    #[serde(default)]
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
    fn vm_config_tag_list_and_template() {
        let config: VmConfig = serde_json::from_value(serde_json::json!({
            "name": "k3s-server-1",
            "template": 1,
            "tags": "pvekube, role=template ,os=debian-12",
            "digest": "abc",
            "something-else": 42
        }))
        .expect("config");
        assert!(config.is_template());
        assert_eq!(
            config.tag_list(),
            vec!["pvekube", "role=template", "os=debian-12"]
        );
        // Named fields are captured by their struct fields; flatten keeps
        // everything else for the raw escape hatch.
        assert_eq!(config.digest.as_deref(), Some("abc"));
        assert_eq!(
            config.raw.get("something-else"),
            Some(&serde_json::json!(42))
        );
    }
}
