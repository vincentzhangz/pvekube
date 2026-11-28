//! Machine-global settings (`<home>/config.yaml`), separate from any
//! cluster's `cluster.yaml`: which update source to check and whether the
//! passive update check may run.
//!
//! The file is optional and never authoritative: a malformed or unknown-field
//! file must not block a command, so [`load_global_config`] warns once on
//! stderr and returns defaults.

use std::path::Path;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::config::Meta;

/// Bump when the shape of the global config changes.
pub const GLOBAL_SCHEMA_VERSION: u32 = 1;

/// File name under the state home.
pub const GLOBAL_CONFIG_FILE: &str = "config.yaml";

/// Public GitHub API base used when `update.apiUrl` is unset.
pub const DEFAULT_API_URL: &str = "https://api.github.com";

/// Release repository used when `update.source` is unset. cargo-dist publishes
/// from the repository URL in `Cargo.toml`, so the two must agree.
pub const DEFAULT_SOURCE: &str = "vincentzhangz/pvekube";

fn default_true() -> bool {
    true
}

fn default_source() -> String {
    DEFAULT_SOURCE.to_owned()
}

fn default_api_url() -> Option<String> {
    Some(DEFAULT_API_URL.to_owned())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GlobalConfig {
    #[serde(default)]
    pub meta: Meta,
    #[serde(default)]
    pub update: UpdateSection,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateSection {
    /// Run the passive, once-per-day update check on commands that do not
    /// emit machine-readable output.
    #[serde(default = "default_true")]
    pub check: bool,
    /// GitHub `owner/repo` hosting the releases.
    #[serde(default = "default_source")]
    pub source: String,
    /// API base URL; enterprise GitHub or a mirror. `None` means GitHub.
    #[serde(default = "default_api_url")]
    pub api_url: Option<String>,
}

impl Default for UpdateSection {
    fn default() -> Self {
        Self {
            check: default_true(),
            source: default_source(),
            api_url: default_api_url(),
        }
    }
}

impl UpdateSection {
    /// API base URL to use, with the public GitHub API as the fallback.
    pub fn api_url(&self) -> &str {
        match self.api_url.as_deref() {
            Some(url) if !url.is_empty() => url,
            _ => DEFAULT_API_URL,
        }
    }
}

/// Load `<home>/config.yaml`; missing is valid (defaults), broken warns and
/// falls back to defaults.
pub fn load_global_config(home: &Path) -> GlobalConfig {
    let path = home.join(GLOBAL_CONFIG_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return GlobalConfig::default();
        }
        Err(error) => {
            eprintln!(
                "warn: failed to read {} ({error}); using defaults",
                path.display()
            );
            return GlobalConfig::default();
        }
    };
    match serde_yaml_ng::from_str::<GlobalConfig>(&text) {
        Ok(config) => {
            if config.meta.schema_version > GLOBAL_SCHEMA_VERSION {
                eprintln!(
                    "warn: {} was written by a newer pvekube (schema {}); using defaults",
                    path.display(),
                    config.meta.schema_version
                );
                return GlobalConfig::default();
            }
            config
        }
        Err(error) => {
            eprintln!(
                "warn: {} is not a valid global config ({error}); using defaults",
                path.display()
            );
            GlobalConfig::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_is_defaults() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = load_global_config(dir.path());
        assert_eq!(config, GlobalConfig::default());
        assert!(config.update.check);
        assert_eq!(config.update.api_url(), DEFAULT_API_URL);
    }

    #[test]
    fn broken_file_never_blocks() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join(GLOBAL_CONFIG_FILE), "update: [broken").expect("write");
        assert_eq!(load_global_config(dir.path()), GlobalConfig::default());
    }

    #[test]
    fn unknown_fields_fall_back_to_defaults() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join(GLOBAL_CONFIG_FILE),
            "update:\n  chek: false\n",
        )
        .expect("write");
        let config = load_global_config(dir.path());
        assert!(config.update.check);
    }

    #[test]
    fn parses_the_full_section() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join(GLOBAL_CONFIG_FILE),
            "update:\n  check: false\n  source: acme/mirror\n  apiUrl: https://ghe.example/api/v3\n",
        )
        .expect("write");
        let config = load_global_config(dir.path());
        assert!(!config.update.check);
        assert_eq!(config.update.source, "acme/mirror");
        assert_eq!(config.update.api_url(), "https://ghe.example/api/v3");
    }
}
