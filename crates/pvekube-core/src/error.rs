use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::config::ClusterConfig;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{0}")]
    Parse(String),
    #[error("failed to serialize JSON Schema: {0}")]
    Schema(#[from] serde_json::Error),
}

pub fn from_path(path: &Path) -> Result<ClusterConfig, ConfigError> {
    let input = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.to_owned(),
        source,
    })?;
    from_yaml_str(&input)
}

pub fn from_yaml_str(input: &str) -> Result<ClusterConfig, ConfigError> {
    let deserializer = serde_yaml_ng::Deserializer::from_str(input);
    let mut track = serde_path_to_error::Track::new();
    let deserializer = serde_path_to_error::Deserializer::new(deserializer, &mut track);
    ClusterConfig::deserialize(deserializer).map_err(|error| {
        let path = track.path().to_string();
        let location = error
            .location()
            .map(|location| format!("line {}, column {}", location.line(), location.column()));
        let at = match (path.as_str(), location) {
            ("", Some(location)) => location,
            ("", None) => "document root".to_owned(),
            (path, Some(location)) => format!("{path} ({location})"),
            (path, None) => path.to_owned(),
        };
        ConfigError::Parse(format!("{at}: {error}"))
    })
}
