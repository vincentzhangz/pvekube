//! Cluster run state (`state.json`): a cache of what pvekube created, so
//! re-runs resume instead of redoing work. Reality in Proxmox and the
//! cluster stays authoritative (PRD section 7.8).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::state::StateError;

/// Bump when the on-disk shape of `state.json` changes.
pub const STATE_SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateRecord {
    pub vmid: u32,
    /// Checksum of the cloud image the template was built from; a mismatch
    /// on later runs means the template must be rebuilt.
    pub image_checksum: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRecord {
    pub vmid: u32,
    pub ip: Ipv4Addr,
    pub proxmox_node: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseRecord {
    /// `converged` once a phase has succeeded.
    pub status: String,
    pub updated_at: String,
}

/// What was last applied for one addon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddonRecord {
    pub version: String,
    /// Chart revision (Istio canary); `None` for addons without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterState {
    #[serde(default = "default_state_schema")]
    pub schema_version: u32,
    /// Golden-template cache keyed by Proxmox node.
    #[serde(default)]
    pub templates: BTreeMap<String, TemplateRecord>,
    /// Agent name → assigned address and VM id.
    #[serde(default)]
    pub nodes: BTreeMap<String, NodeRecord>,
    #[serde(default)]
    pub phases: BTreeMap<String, PhaseRecord>,
    /// Addon name → what was applied.
    #[serde(default)]
    pub addons: BTreeMap<String, AddonRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_endpoint: Option<String>,
}

fn default_state_schema() -> u32 {
    STATE_SCHEMA_VERSION
}

impl Default for ClusterState {
    fn default() -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            templates: BTreeMap::new(),
            nodes: BTreeMap::new(),
            phases: BTreeMap::new(),
            addons: BTreeMap::new(),
            api_endpoint: None,
        }
    }
}

impl ClusterState {
    /// Agent IPs recorded from previous runs, keyed by node name — the
    /// input to [`crate::plan::build_plan`] for stable re-assignment.
    pub fn agent_assignments(&self) -> BTreeMap<String, Ipv4Addr> {
        self.nodes
            .iter()
            .map(|(name, record)| (name.clone(), record.ip))
            .collect()
    }

    pub fn record_phase(&mut self, phase: &str, at: String) {
        self.phases.insert(
            phase.to_owned(),
            PhaseRecord {
                status: "converged".to_owned(),
                updated_at: at,
            },
        );
    }

    pub fn phase_converged(&self, phase: &str) -> bool {
        self.phases
            .get(phase)
            .is_some_and(|record| record.status == "converged")
    }
}

/// Load `state.json`; a missing file is a fresh default (first run).
pub fn load_cluster_state(path: &Path) -> Result<ClusterState, StateError> {
    match std::fs::read_to_string(path) {
        Ok(content) => {
            let mut state: ClusterState =
                serde_json::from_str(&content).map_err(|error| StateError::Write {
                    path: path.to_owned(),
                    source: std::io::Error::other(error.to_string()),
                })?;
            if state.schema_version < STATE_SCHEMA_VERSION {
                eprintln!(
                    "note: {} was written by an older pvekube (schema {}); re-building the template cache",
                    path.display(),
                    state.schema_version
                );
                state.templates.clear();
                state.schema_version = STATE_SCHEMA_VERSION;
            }
            Ok(state)
        }
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(ClusterState::default()),
        Err(source) => Err(StateError::Read {
            path: path.to_owned(),
            source,
        }),
    }
}

/// Atomically persist `state.json` with `0600` permissions.
pub fn save_cluster_state(path: &Path, state: &ClusterState) -> Result<(), StateError> {
    let json = serde_json::to_string_pretty(state).map_err(|error| StateError::Write {
        path: path.to_owned(),
        source: std::io::Error::other(error.to_string()),
    })?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| StateError::Create {
            path: parent.to_owned(),
            source,
        })?;
    }
    std::fs::write(path, json.as_bytes()).map_err(|source| StateError::Write {
        path: path.to_owned(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(
            |source| StateError::Write {
                path: path.to_owned(),
                source,
            },
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_state_file_is_a_fresh_default() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state.json");
        let state = load_cluster_state(&path).expect("load");
        assert_eq!(state, ClusterState::default());
        assert!(!state.phase_converged("ensure-template"));
    }

    #[test]
    fn state_round_trips_with_permissions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state.json");
        let mut state = ClusterState::default();
        state.nodes.insert(
            "k3s-agent-1".to_owned(),
            NodeRecord {
                vmid: 101,
                ip: "192.168.10.21".parse().expect("ip"),
                proxmox_node: "pve1".to_owned(),
            },
        );
        state.record_phase("ensure-template", "2026-11-28T00:00:00Z".to_owned());
        save_cluster_state(&path, &state).expect("save");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(
                mode & 0o077,
                0,
                "state file must not be group/world readable"
            );
        }

        let reloaded = load_cluster_state(&path).expect("reload");
        assert_eq!(reloaded, state);
        assert!(reloaded.phase_converged("ensure-template"));
        let assignments = reloaded.agent_assignments();
        assert_eq!(
            assignments.get("k3s-agent-1"),
            Some(&"192.168.10.21".parse::<Ipv4Addr>().expect("ip"))
        );
    }

    #[test]
    fn templates_round_trip_per_proxmox_node() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state.json");
        let mut state = ClusterState::default();
        state.templates.insert(
            "pve1".to_owned(),
            TemplateRecord {
                vmid: 9000,
                image_checksum: "aaaa".to_owned(),
                created_at: "2026-11-28T00:00:00Z".to_owned(),
            },
        );
        state.templates.insert(
            "pve2".to_owned(),
            TemplateRecord {
                vmid: 9001,
                image_checksum: "bbbb".to_owned(),
                created_at: "2026-11-28T01:00:00Z".to_owned(),
            },
        );
        save_cluster_state(&path, &state).expect("save");
        let reloaded = load_cluster_state(&path).expect("reload");
        assert_eq!(reloaded, state);
        assert_eq!(reloaded.templates.len(), 2);
        assert_eq!(reloaded.templates["pve2"].vmid, 9001);
    }

    #[test]
    fn schema_v1_state_drops_templates_but_keeps_nodes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state.json");
        let legacy = r#"{
            "schema_version": 1,
            "template": {
                "vmid": 9000,
                "image_checksum": "deadbeef",
                "created_at": "2026-11-28T00:00:00Z"
            },
            "nodes": {
                "k3s-agent-1": {
                    "vmid": 101,
                    "ip": "192.168.10.21",
                    "proxmox_node": "pve1"
                }
            },
            "phases": {}
        }"#;
        std::fs::write(&path, legacy).expect("write legacy");

        let loaded = load_cluster_state(&path).expect("load legacy");
        assert_eq!(loaded.schema_version, STATE_SCHEMA_VERSION);
        assert!(
            loaded.templates.is_empty(),
            "legacy template record must be dropped"
        );
        assert_eq!(
            loaded.nodes.get("k3s-agent-1").map(|record| record.vmid),
            Some(101),
            "node records survive the schema bump"
        );
    }
}
