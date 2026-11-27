//! Terminal UI for pvekube. The ratatui views are a subscriber to the core
//! event stream and land in M5; the crate exists now so the workspace shape is
//! fixed and `pvekube-cli` can depend on it later without a manifest churn.

/// Whether the interactive TUI is available in this build.
pub const IMPLEMENTED: bool = false;
