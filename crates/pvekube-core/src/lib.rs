//! Configuration, validation, catalog, and schema types for pvekube.

pub mod catalog;
pub mod config;
pub mod error;
pub mod schema;
pub mod validate;

pub use config::{API_VERSION, ClusterConfig, SCHEMA_VERSION};
pub use error::{ConfigError, from_path, from_yaml_str};
pub use schema::{json_schema, json_schema_pretty};
pub use validate::{Diagnostic, Severity, ValidationReport, validate};
