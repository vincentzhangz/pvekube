//! Local state directory (`~/.pvekube` by default) and run locking.
//!
//! Everything the CLI persists lives under one home directory (PRD section
//! 7.8). Secrets are never stored here; the directory itself is `0700` and
//! files it creates are `0600`.

use std::fs;
use std::path::{Path, PathBuf};

/// Directory name appended to the user home when `PVEKUBE_HOME` is unset.
const DEFAULT_HOME_DIR_NAME: &str = ".pvekube";

#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error("failed to create {path}: {source}")]
    Create {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to write {path}: {source}")]
    Write {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid cluster name {name:?}: must be a lowercase DNS label (a-z, 0-9, '-')")]
    InvalidClusterName { name: String },
    #[error("another pvekube run holds {path}")]
    RunLocked { path: PathBuf },
}

/// Resolve the state home directory: `PVEKUBE_HOME` if set, else
/// `<home>/.pvekube`.
pub fn home_dir() -> PathBuf {
    home_dir_from(std::env::var_os("PVEKUBE_HOME").as_deref())
}

fn home_dir_from(env_value: Option<&std::ffi::OsStr>) -> PathBuf {
    if let Some(dir) = env_value {
        return PathBuf::from(dir);
    }
    match std::env::home_dir() {
        Some(home) => home.join(DEFAULT_HOME_DIR_NAME),
        None => PathBuf::from(DEFAULT_HOME_DIR_NAME),
    }
}

/// Filesystem layout for one cluster under the state home.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterPaths {
    pub home: PathBuf,
    pub cluster_dir: PathBuf,
    pub config: PathBuf,
    pub state: PathBuf,
    pub kubeconfig: PathBuf,
    pub history_dir: PathBuf,
    pub run_lock: PathBuf,
    pub logs_dir: PathBuf,
}

impl ClusterPaths {
    pub fn new(home: &Path, cluster: &str) -> Result<Self, StateError> {
        if !is_safe_cluster_name(cluster) {
            return Err(StateError::InvalidClusterName {
                name: cluster.to_owned(),
            });
        }
        let cluster_dir = home.join("clusters").join(cluster);
        Ok(Self {
            home: home.to_owned(),
            config: cluster_dir.join("cluster.yaml"),
            state: cluster_dir.join("state.json"),
            kubeconfig: cluster_dir.join("kubeconfig"),
            history_dir: cluster_dir.join("history"),
            run_lock: cluster_dir.join("run.lock"),
            logs_dir: cluster_dir.join("logs"),
            cluster_dir,
        })
    }

    /// Create the home directory and this cluster's directories with
    /// restrictive permissions. Existing entries are left untouched.
    pub fn ensure_layout(&self) -> Result<(), StateError> {
        ensure_private_dir(&self.home)?;
        ensure_private_dir(&self.cluster_dir)?;
        ensure_private_dir(&self.history_dir)?;
        ensure_private_dir(&self.logs_dir)?;
        Ok(())
    }

    /// Acquire the run lock, preventing concurrent `up`/`scale`/`upgrade`
    /// runs against this cluster. The lock is released when the returned
    /// guard is dropped.
    pub fn acquire_run_lock(&self) -> Result<RunLock, StateError> {
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&self.run_lock)
            .map_err(|source| StateError::Create {
                path: self.run_lock.clone(),
                source,
            })?;
        match file.try_lock() {
            Ok(()) => Ok(RunLock {
                _file: file,
                path: self.run_lock.clone(),
            }),
            Err(std::fs::TryLockError::WouldBlock) => Err(StateError::RunLocked {
                path: self.run_lock.clone(),
            }),
            Err(std::fs::TryLockError::Error(source)) => Err(StateError::Create {
                path: self.run_lock.clone(),
                source,
            }),
        }
    }
}

/// Held advisory lock on `run.lock`; dropping it releases the lock.
#[derive(Debug)]
pub struct RunLock {
    _file: fs::File,
    path: PathBuf,
}

impl RunLock {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn ensure_private_dir(path: &Path) -> Result<(), StateError> {
    fs::create_dir_all(path).map_err(|source| StateError::Create {
        path: path.to_owned(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)
            .map_err(|source| StateError::Read {
                path: path.to_owned(),
                source,
            })?
            .permissions()
            .mode();
        // Tighten a too-permissive directory; never widen it.
        if mode & 0o077 != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|source| {
                StateError::Write {
                    path: path.to_owned(),
                    source,
                }
            })?;
        }
    }
    Ok(())
}

/// Cluster names double as directory names, so restrict them to the same
/// character class the cluster name itself already requires (DNS label).
fn is_safe_cluster_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_dir_prefers_env() {
        assert_eq!(
            home_dir_from(Some("/tmp/pvekube-env-test".as_ref())),
            PathBuf::from("/tmp/pvekube-env-test")
        );
        // Without the override the default is `<home>/.pvekube`.
        let fallback = home_dir_from(None);
        assert!(fallback.ends_with(DEFAULT_HOME_DIR_NAME));
    }

    #[test]
    fn cluster_paths_reject_unsafe_names() {
        assert!(ClusterPaths::new(Path::new("/tmp"), "prod-k3s").is_ok());
        assert!(ClusterPaths::new(Path::new("/tmp"), "../escape").is_err());
        assert!(ClusterPaths::new(Path::new("/tmp"), "").is_err());
        assert!(ClusterPaths::new(Path::new("/tmp"), "-lead").is_err());
        assert!(ClusterPaths::new(Path::new("/tmp"), "Prod").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn layout_is_private_and_lock_is_exclusive() {
        let home = tempfile::tempdir().expect("tempdir");
        let paths = ClusterPaths::new(home.path(), "testcluster").expect("paths");
        paths.ensure_layout().expect("layout");

        use std::os::unix::fs::PermissionsExt;
        for dir in [&paths.home, &paths.cluster_dir, &paths.history_dir] {
            let mode = fs::metadata(dir).expect("meta").permissions().mode();
            assert_eq!(
                mode & 0o077,
                0,
                "{dir:?} must not be group/world accessible"
            );
        }

        let _lock = paths.acquire_run_lock().expect("first lock");
        assert!(matches!(
            paths.acquire_run_lock(),
            Err(StateError::RunLocked { .. })
        ));
        drop(_lock);
        // Re-acquirable after release.
        let _lock = paths.acquire_run_lock().expect("relock");
    }
}
