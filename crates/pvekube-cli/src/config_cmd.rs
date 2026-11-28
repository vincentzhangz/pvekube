//! `pvekube config history|diff|rollback|migrate`: config lifecycle over
//! the history snapshots the writer keeps.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use pvekube_core::state::ClusterPaths;

/// List snapshots: timestamp, hash prefix, writer version.
pub fn history(paths: &ClusterPaths) -> Result<()> {
    let entries = snapshots(paths)?;
    if entries.is_empty() {
        println!("no history snapshots yet");
        return Ok(());
    }
    let (stamp_hdr, hash_hdr, file_hdr) = ("TIMESTAMP", "HASH", "FILE");
    println!("{stamp_hdr:<22} {hash_hdr:<14} {file_hdr}");
    for (path, stamp, hash) in &entries {
        println!(
            "{stamp:<22} {:<14} {}",
            &hash[..12.min(hash.len())],
            path.display()
        );
    }
    Ok(())
}

/// Parse `history/*.yaml` into (path, stamp, hash) tuples, newest first.
pub fn snapshots(paths: &ClusterPaths) -> Result<Vec<(PathBuf, String, String)>> {
    let mut entries = Vec::new();
    if !paths.history_dir.exists() {
        return Ok(entries);
    }
    for entry in std::fs::read_dir(&paths.history_dir)? {
        let path = entry?.path();
        if path.extension().is_none_or(|ext| ext != "yaml") {
            continue;
        }
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .trim_end_matches(".yaml")
            .to_owned();
        // File names are `<RFC3339-with-dashes>-<hash12>.yaml`; restore the
        // timestamp colons for display and sorting.
        let (stamp, hash) = match file_name.rsplit_once('-') {
            Some((stamp, hash)) if hash.chars().all(|c| c.is_ascii_hexdigit()) => {
                (stamp.replace('-', ":"), hash.to_owned())
            }
            _ => (file_name.clone(), String::new()),
        };
        entries.push((path, stamp, hash));
    }
    entries.sort_by(|a, b| b.1.cmp(&a.1));
    Ok(entries)
}

/// Resolve `N` (position in `history`) or a hash prefix to a snapshot path.
pub fn resolve_snapshot(paths: &ClusterPaths, selector: &str) -> Result<PathBuf> {
    let entries = snapshots(paths)?;
    if selector.chars().all(|c| c.is_ascii_digit()) && !selector.is_empty() {
        let index: usize = selector.parse().context("bad snapshot index")?;
        return entries
            .get(index)
            .map(|(path, _, _)| path.clone())
            .context(format!(
                "snapshot {index} not found ({} snapshots)",
                entries.len()
            ));
    }
    entries
        .iter()
        .find(|(_, _, hash)| hash.starts_with(selector))
        .map(|(path, _, _)| path.clone())
        .context(format!("no snapshot with hash prefix {selector:?}"))
}

/// Semantic diff between the current config and a snapshot: changed paths
/// with both values (scalar leaves only).
pub fn diff(config_path: &Path, snapshot_path: &Path) -> Result<()> {
    let current = yaml_to_json(config_path)?;
    let snapshot = yaml_to_json(snapshot_path)?;
    let mut changes = Vec::new();
    diff_values("", &current, &snapshot, &mut changes);
    if changes.is_empty() {
        println!("no differences");
        return Ok(());
    }
    for (path, was, now) in changes {
        println!("{path}:");
        println!("  snapshot: {was}");
        println!("  current:  {now}");
    }
    Ok(())
}

fn yaml_to_json(path: &Path) -> Result<serde_json::Value> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    serde_yaml_ng::from_str(&text).with_context(|| format!("invalid YAML in {}", path.display()))
}

fn diff_values(
    prefix: &str,
    current: &serde_json::Value,
    snapshot: &serde_json::Value,
    out: &mut Vec<(String, String, String)>,
) {
    match (current, snapshot) {
        (serde_json::Value::Object(now), serde_json::Value::Object(was)) => {
            for (key, now_value) in now {
                let path = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                match was.get(key) {
                    Some(was_value) => diff_values(&path, now_value, was_value, out),
                    None => out.push((path, "<absent>".to_owned(), fmt(now_value))),
                }
            }
            for (key, was_value) in was {
                if !now.contains_key(key) {
                    let path = if prefix.is_empty() {
                        key.clone()
                    } else {
                        format!("{prefix}.{key}")
                    };
                    out.push((path, fmt(was_value), "<absent>".to_owned()));
                }
            }
        }
        _ => {
            if current != snapshot {
                out.push((prefix.to_owned(), fmt(snapshot), fmt(current)));
            }
        }
    }
}

fn fmt(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// Restore a snapshot (backing up the current file first) and re-stamp it
/// so contentHash/generatedBy stay truthful. Rollback restores
/// configuration only — reconciling the cluster is a separate `up`.
pub fn rollback(paths: &ClusterPaths, config_path: &Path, selector: &str) -> Result<()> {
    let snapshot = resolve_snapshot(paths, selector)?;
    let mut config = pvekube_core::from_path(&snapshot)
        .with_context(|| format!("failed to load snapshot {}", snapshot.display()))?;
    let identity = pvekube_core::WriterIdentity {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        commit: option_env!("PVEKUBE_GIT_COMMIT").map(str::to_owned),
    };
    let report = pvekube_core::write_cluster_config(
        config_path,
        &paths.history_dir,
        &mut config,
        &identity,
    )?;
    println!(
        "restored {} → {} (new hash {})",
        snapshot.display(),
        config_path.display(),
        report.content_hash
    );
    if let Some(prev) = report.history_path {
        println!("previous config saved as {}", prev.display());
    }
    println!("run `pvekube plan` to see drift, then `pvekube up` to reconcile");
    Ok(())
}

/// Forward-only schema migrations. Schema v1 is current, so this is a
/// no-op unless the file is newer (compat guard) — the shape is here for
/// future versions.
pub fn migrate(config_path: &Path) -> Result<()> {
    let config = pvekube_core::from_path(config_path)
        .with_context(|| format!("failed to load {}", config_path.display()))?;
    if config.meta.schema_version < pvekube_core::SCHEMA_VERSION {
        bail!(
            "config at schema v{} needs migration to v{}; migrations ship with the CLI that introduced them",
            config.meta.schema_version,
            pvekube_core::SCHEMA_VERSION
        );
    }
    if config.meta.schema_version > pvekube_core::SCHEMA_VERSION {
        bail!(
            "config schema v{} is newer than this CLI understands (v{}); upgrade pvekube",
            config.meta.schema_version,
            pvekube_core::SCHEMA_VERSION
        );
    }
    println!(
        "config is already at schema v{}; nothing to do",
        pvekube_core::SCHEMA_VERSION
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_reports_added_removed_changed() {
        let current: serde_json::Value = serde_json::json!({
            "cluster": {"name": "new-name"},
            "istio": {"enabled": true},
            "ssh": {"user": "kube"}
        });
        let snapshot: serde_json::Value = serde_json::json!({
            "cluster": {"name": "old-name"},
            "istio": {"enabled": false, "extra": 1},
            "ssh": {"user": "kube"}
        });
        let mut changes = Vec::new();
        diff_values("", &current, &snapshot, &mut changes);
        let paths: Vec<&str> = changes.iter().map(|(path, _, _)| path.as_str()).collect();
        assert!(paths.contains(&"cluster.name"));
        assert!(paths.contains(&"istio.enabled"));
        assert!(paths.contains(&"istio.extra"));
        let (_, was, now) = &changes
            .iter()
            .find(|(p, _, _)| p == "cluster.name")
            .unwrap();
        assert_eq!(was, "old-name");
        assert_eq!(now, "new-name");
    }

    #[test]
    fn snapshots_sort_newest_first() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = pvekube_core::ClusterPaths::new(dir.path(), "cfgtest").expect("paths");
        std::fs::create_dir_all(&paths.history_dir).expect("mkdir");
        for stamp in ["2026-11-27T10:00:00Z", "2026-11-28T10:00:00Z"] {
            std::fs::write(
                paths.history_dir.join(format!("{stamp}-abcdef123456.yaml")),
                "apiVersion: pvekube/v1\n",
            )
            .expect("write");
        }
        let entries = snapshots(&paths).expect("snapshots");
        assert_eq!(entries.len(), 2);
        assert!(entries[0].0.to_string_lossy().contains("2026-11-28"));
        assert!(entries[1].0.to_string_lossy().contains("2026-11-27"));
    }
}
