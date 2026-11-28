//! Configuration, validation, catalog, and schema types for pvekube.

pub mod catalog;
pub mod cluster_state;
pub mod config;
pub mod error;
pub mod events;
pub mod global_config;
pub mod phase;
pub mod plan;
pub mod schema;
pub mod stamp;
pub mod state;
pub mod validate;

pub use cluster_state::{
    AddonRecord, ClusterState, NodeRecord, TemplateRecord, load_cluster_state, save_cluster_state,
};
pub use config::{API_VERSION, ClusterConfig, EtcdS3, SCHEMA_VERSION, TemplateStrategy};
pub use error::{ConfigError, from_path, from_yaml_str};
pub use events::{EventBus, PhaseEvent, PhaseId, PhaseOutcome};
pub use global_config::{
    DEFAULT_API_URL, DEFAULT_SOURCE, GLOBAL_SCHEMA_VERSION, GlobalConfig, UpdateSection,
    load_global_config,
};
pub use phase::{Phase, PhaseError, PhaseRunner, RetryPolicy, RunError};
pub use plan::{ClusterPlan, NodeRole, PlanError, ResolvedNode, build_plan};
pub use schema::{json_schema, json_schema_pretty};
pub use stamp::{WriterIdentity, content_hash, rfc3339_now, write_cluster_config};
pub use state::{ClusterPaths, RunLock, StateError, home_dir};
pub use validate::{Diagnostic, Severity, ValidationReport, validate};
