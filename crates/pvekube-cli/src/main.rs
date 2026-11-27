use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde_json::json;

#[derive(Debug, Parser)]
#[command(
    name = "pvekube",
    version,
    about = "Provision Proxmox VMs, install k3s, and configure MetalLB + Istio"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print the CLI version and pinned component versions
    Version {
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Print the JSON Schema for cluster.yaml
    Schema {
        /// Write the schema to a file instead of stdout
        #[arg(long, short)]
        output: Option<PathBuf>,
    },
    /// Validate a cluster.yaml without contacting Proxmox
    Validate {
        /// Path to cluster.yaml
        #[arg(long, short)]
        config: PathBuf,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Treat warnings as errors
        #[arg(long)]
        strict: bool,
    },
}

fn main() -> ExitCode {
    init_tracing();
    match run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<ExitCode> {
    match Cli::parse().command {
        Command::Version { json } => {
            print_version(json);
            Ok(ExitCode::SUCCESS)
        }
        Command::Schema { output } => {
            let schema = pvekube_core::json_schema_pretty();
            match output {
                Some(path) => {
                    std::fs::write(&path, schema)
                        .with_context(|| format!("failed to write {}", path.display()))?;
                    eprintln!("wrote {}", path.display());
                }
                None => print!("{schema}"),
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Validate {
            config,
            json,
            strict,
        } => validate(&config, json, strict),
    }
}

fn validate(path: &std::path::Path, json_output: bool, strict: bool) -> Result<ExitCode> {
    let config = pvekube_core::from_path(path)
        .with_context(|| format!("failed to load {}", path.display()))?;
    let report = pvekube_core::validate(&config);
    let failed = !report.is_ok() || (strict && report.warning_count() > 0);

    if json_output {
        let output = json!({
            "ok": !failed,
            "errors": report.error_count(),
            "warnings": report.warning_count(),
            "diagnostics": &report.diagnostics,
        });
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else if report.diagnostics.is_empty() {
        println!("{} is valid", path.display());
    } else {
        print!("{report}");
    }

    Ok(if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn print_version(json_output: bool) {
    let version = env!("CARGO_PKG_VERSION");
    let commit = commit();
    let defaults = pvekube_addons::defaults();

    if json_output {
        println!(
            "{}",
            json!({
                "name": "pvekube",
                "version": version,
                "commit": commit,
                "defaults": {
                    "k3s": pvekube_core::catalog::DEFAULT_K3S_VERSION,
                    "metallb": defaults.metallb,
                    "istio": defaults.istio,
                }
            })
        );
    } else {
        println!("pvekube {version} ({commit})");
        println!("k3s     {}", pvekube_core::catalog::DEFAULT_K3S_VERSION);
        println!("metallb {}", defaults.metallb);
        println!("istio   {}", defaults.istio);
    }
}

fn commit() -> &'static str {
    option_env!("PVEKUBE_GIT_COMMIT").unwrap_or("unknown")
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}
