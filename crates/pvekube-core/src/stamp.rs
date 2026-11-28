//! Config writing with version stamping and history snapshots.
//!
//! Every `cluster.yaml` the CLI writes carries a `meta` block (schema
//! version, CLI version/commit, content hash, timestamp) per PRD section
//! 7.8. Before overwriting an existing file the previous content is moved
//! to the cluster's `history/` directory, keeping at most
//! [`HISTORY_KEEP`] snapshots.

use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::config::{ClusterConfig, GeneratedBy, Meta, SCHEMA_VERSION};
use crate::error::ConfigError;
use crate::state::StateError;

/// How many history snapshots to retain per cluster.
pub const HISTORY_KEEP: usize = 20;

/// Identity of the running CLI, embedded at build time by `build.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriterIdentity {
    pub version: String,
    pub commit: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteReport {
    /// Content hash stamped into `meta.contentHash` (`sha256:<hex>`).
    pub content_hash: String,
    /// History snapshot of the previous file, when one existed.
    pub history_path: Option<PathBuf>,
}

/// SHA-256 over the serialized config body excluding `meta`, prefixed
/// with `sha256:`. Serialization is canonical (BTreeMap key order), so the
/// hash only changes when the body changes.
pub fn content_hash(config: &ClusterConfig) -> Result<String, ConfigError> {
    let mut value = serde_json::to_value(config)?;
    if let Some(object) = value.as_object_mut() {
        object.remove("meta");
    }
    let canonical = serde_json::to_string(&value)?;
    Ok(format!(
        "sha256:{}",
        hex(&Sha256::digest(canonical.as_bytes()))
    ))
}

/// Current UTC time as an RFC 3339 timestamp with second precision.
pub fn rfc3339_now() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or_default();
    rfc3339_from_unix(seconds)
}

pub fn rfc3339_from_unix(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let time_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = time_of_day / 3_600;
    let minute = (time_of_day % 3_600) / 60;
    let second = time_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Days-since-epoch to civil date (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097) as u64; // [0, 146096]
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100); // [0, 365]
    let mp = (5 * day_of_year + 2) / 153; // [0, 11]
    let day = (day_of_year - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// Serialize `config` with a fresh `meta` stamp and write it atomically.
///
/// The caller passes the target path and the history directory (always the
/// state dir's `history/`, even when `--config` points elsewhere). Returns
/// the stamping report so callers can echo the hash and snapshot.
pub fn write_cluster_config(
    path: &Path,
    history_dir: &Path,
    config: &mut ClusterConfig,
    identity: &WriterIdentity,
) -> Result<WriteReport, StateError> {
    let history_path = snapshot_to_history(path, history_dir)?;

    config.meta = Meta {
        schema_version: SCHEMA_VERSION,
        generated_by: Some(GeneratedBy {
            version: identity.version.clone(),
            commit: identity.commit.clone(),
        }),
        content_hash: None,
        updated_at: Some(rfc3339_now()),
    };
    let hash = content_hash(config).map_err(|error| match error {
        ConfigError::Schema(source) => StateError::Write {
            path: path.to_owned(),
            source: std::io::Error::other(source.to_string()),
        },
        // content_hash never produces Read/Parse variants.
        other => StateError::Write {
            path: path.to_owned(),
            source: std::io::Error::other(other.to_string()),
        },
    })?;
    config.meta.content_hash = Some(hash.clone());

    let yaml = serde_yaml_ng::to_string(config).map_err(|error| StateError::Write {
        path: path.to_owned(),
        source: std::io::Error::other(error.to_string()),
    })?;
    write_private_file(path, yaml.as_bytes())?;

    Ok(WriteReport {
        content_hash: hash,
        history_path,
    })
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), StateError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| StateError::Create {
            path: parent.to_owned(),
            source,
        })?;
    }
    let temp = sibling_temp_path(path);
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temp)
            .map_err(|source| StateError::Create {
                path: temp.clone(),
                source,
            })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|source| StateError::Write {
                    path: temp.clone(),
                    source,
                })?;
        }
        std::io::Write::write_all(&mut file, bytes).map_err(|source| StateError::Write {
            path: temp.clone(),
            source,
        })?;
    }
    fs::rename(&temp, path).map_err(|source| StateError::Write {
        path: path.to_owned(),
        source,
    })?;
    Ok(())
}

fn sibling_temp_path(path: &Path) -> PathBuf {
    let file_name = path
        .file_name()
        .map(|name| name.to_owned())
        .unwrap_or_default();
    let mut temp = path.to_owned();
    temp.set_file_name(format!(".{}.tmp", file_name.to_string_lossy()));
    temp
}

/// Move the current file content into `history_dir` as
/// `<timestamp>-<hash>.yaml`, pruning older snapshots. Returns the snapshot
/// path, or `None` when there is no previous file.
fn snapshot_to_history(path: &Path, history_dir: &Path) -> Result<Option<PathBuf>, StateError> {
    let previous = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(StateError::Read {
                path: path.to_owned(),
                source,
            });
        }
    };
    fs::create_dir_all(history_dir).map_err(|source| StateError::Create {
        path: history_dir.to_owned(),
        source,
    })?;
    let hash = hex(&Sha256::digest(&previous));
    let name = format!("{}-{}.yaml", rfc3339_now().replace(':', "-"), &hash[..12]);
    let snapshot = history_dir.join(name);
    write_private_file(&snapshot, &previous)?;
    prune_history(history_dir)?;
    Ok(Some(snapshot))
}

fn prune_history(history_dir: &Path) -> Result<(), StateError> {
    let mut entries: Vec<(PathBuf, std::time::SystemTime)> = Vec::new();
    for entry in fs::read_dir(history_dir).map_err(|source| StateError::Read {
        path: history_dir.to_owned(),
        source,
    })? {
        let entry = entry.map_err(|source| StateError::Read {
            path: history_dir.to_owned(),
            source,
        })?;
        let path = entry.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "yaml")
        {
            let modified = entry
                .metadata()
                .map_err(|source| StateError::Read {
                    path: history_dir.to_owned(),
                    source,
                })?
                .modified()
                .unwrap_or(std::time::UNIX_EPOCH);
            entries.push((path, modified));
        }
    }
    entries.sort_by_key(|(_, modified)| *modified);
    while entries.len() > HISTORY_KEEP {
        let (path, _) = entries.remove(0);
        if let Err(source) = fs::remove_file(&path) {
            return Err(StateError::Write { path, source });
        }
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        AgentsSection, ClusterSection, IstioSection, K3sSection, MetalLbSection, NetworkMode,
        NetworkSection, NodeDefaults, OsSection, ProxmoxSection, SecretRef, ServerNode,
        ServersSection, SshSection, TemplateSection,
    };
    use std::net::Ipv4Addr;

    fn sample_config(name: &str) -> ClusterConfig {
        ClusterConfig {
            api_version: crate::config::API_VERSION.to_owned(),
            meta: Meta::default(),
            cluster: ClusterSection {
                name: name.to_owned(),
                k3s_version: crate::catalog::DEFAULT_K3S_VERSION.to_owned(),
                cluster_cidr: "10.42.0.0/16".parse().expect("cidr"),
                service_cidr: "10.43.0.0/16".parse().expect("cidr"),
            },
            proxmox: ProxmoxSection {
                endpoint: "https://pve.example.lan:8006".to_owned(),
                token_id: "pvekube@pve!installer".to_owned(),
                token_secret: SecretRef::Env {
                    env: "PVE_TOKEN_SECRET".to_owned(),
                },
                tls_fingerprint: None,
                ssh_user: None,
                storage: "local-lvm".to_owned(),
                bridge: "vmbr0".to_owned(),
                nodes: vec!["pve1".to_owned()],
            },
            os: OsSection {
                distro: crate::config::Distro::Debian,
                version: "12".to_owned(),
                arch: crate::config::Arch::Amd64,
            },
            template: TemplateSection {
                vmid: 9000,
                auto_create: true,
                strategy: crate::config::TemplateStrategy::default(),
                image_file: None,
                image_url: None,
                image_checksum: None,
            },
            network: NetworkSection {
                mode: NetworkMode::Static,
                cidr: "192.168.10.0/24".parse().expect("cidr"),
                gateway: Ipv4Addr::new(192, 168, 10, 1),
                dns: vec![Ipv4Addr::new(192, 168, 10, 1)],
                api_vip: Some(Ipv4Addr::new(192, 168, 10, 50)),
                dhcp_range: None,
                vlan: None,
            },
            servers: ServersSection {
                defaults: NodeDefaults {
                    cpu: 2,
                    memory_mib: 2048,
                    disk_gib: 30,
                },
                nodes: vec![ServerNode {
                    name: "k3s-server-1".to_owned(),
                    ip: "192.168.10.11/24".parse().expect("ip"),
                    dns: None,
                    proxmox_node: None,
                    cpu: None,
                    memory_mib: None,
                    disk_gib: None,
                    vmid: None,
                }],
            },
            agents: AgentsSection {
                defaults: NodeDefaults {
                    cpu: 2,
                    memory_mib: 4096,
                    disk_gib: 60,
                },
                count: Some(1),
                ip_range: Some("192.168.10.21-192.168.10.40".to_owned()),
                nodes: Vec::new(),
                overrides: Vec::new(),
            },
            ssh: SshSection {
                user: "kube".to_owned(),
                private_key_file: "~/.ssh/id_ed25519".into(),
                public_key_file: None,
                fingerprint: None,
                use_agent: true,
                extra_authorized_keys: Vec::new(),
            },
            k3s: K3sSection::default(),
            metallb: MetalLbSection::default(),
            istio: IstioSection::default(),
        }
    }

    #[test]
    fn hash_ignores_meta_and_tracks_body() {
        let mut config = sample_config("hashcheck");
        let first = content_hash(&config).expect("hash");
        // Meta changes must not change the body hash.
        config.meta.updated_at = Some("2000-01-01T00:00:00Z".to_owned());
        assert_eq!(content_hash(&config).expect("hash"), first);
        // Body changes must change the hash.
        config.cluster.name = "renamed".to_owned();
        assert_ne!(content_hash(&config).expect("hash"), first);
    }

    #[test]
    fn rfc3339_known_epochs() {
        assert_eq!(rfc3339_from_unix(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_from_unix(86_399), "1970-01-01T23:59:59Z");
        // Leap day: 2000-02-29T00:00:00Z.
        assert_eq!(rfc3339_from_unix(951_782_400), "2000-02-29T00:00:00Z");
        // 2026-11-27T00:00:00Z.
        assert_eq!(rfc3339_from_unix(1_795_737_600), "2026-11-27T00:00:00Z");
        // Leap day with a time component: 2024-02-29T12:30:45Z.
        assert_eq!(rfc3339_from_unix(1_709_209_845), "2024-02-29T12:30:45Z");
    }

    #[test]
    fn write_stamps_metas_and_snapshots_history() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("cluster.yaml");
        let history_dir = dir.path().join("history");
        let identity = WriterIdentity {
            version: "0.1.0".to_owned(),
            commit: Some("deadbeef".to_owned()),
        };

        let mut config = sample_config("stampcheck");
        let report = write_cluster_config(&config_path, &history_dir, &mut config, &identity)
            .expect("first write");
        assert!(report.history_path.is_none());

        let on_disk = crate::from_path(&config_path).expect("reload");
        assert_eq!(
            on_disk.meta.content_hash.as_deref(),
            Some(report.content_hash.as_str())
        );
        assert_eq!(
            on_disk
                .meta
                .generated_by
                .as_ref()
                .expect("generated_by")
                .version,
            "0.1.0"
        );
        assert!(on_disk.meta.updated_at.is_some());

        // Second write snapshots the first file.
        let mut config = sample_config("stampcheck-renamed");
        let report = write_cluster_config(&config_path, &history_dir, &mut config, &identity)
            .expect("second write");
        let snapshot = report.history_path.expect("snapshot");
        assert!(snapshot.exists());
        assert_eq!(history_dir.read_dir().expect("history").count(), 1);

        // Restamping an identical body produces the same hash.
        assert_eq!(report.content_hash, {
            let on_disk = crate::from_path(&config_path).expect("reload");
            on_disk.meta.content_hash.expect("hash")
        });
    }
}
