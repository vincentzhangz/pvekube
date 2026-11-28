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
    /// Path to cluster.yaml (defaults to the cluster state dir)
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// Override the state home (defaults to ~/.pvekube, env PVEKUBE_HOME)
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,
    /// Log filter, e.g. `pvekube=debug` (env RUST_LOG)
    #[arg(long, global = true)]
    log_level: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Provision VMs and install k3s (resumable, idempotent)
    Up {
        /// Path to cluster.yaml (overrides --config)
        #[arg(long, short)]
        config: Option<PathBuf>,
        /// Emit phase log lines as JSON
        #[arg(long)]
        json: bool,
    },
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
        /// Path to cluster.yaml (overrides --config)
        #[arg(long, short)]
        config: Option<PathBuf>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Treat warnings as errors
        #[arg(long)]
        strict: bool,
    },
    /// Resolve the node set from config and print what would be provisioned
    Plan {
        /// Path to cluster.yaml (overrides --config)
        #[arg(long, short)]
        config: Option<PathBuf>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

mod up;

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_tracing(cli.log_level.as_deref());
    match run(cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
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
        } => {
            let path = config.or(cli.config).context("--config is required")?;
            validate(&path, json, strict)
        }
        Command::Plan { config, json } => {
            let path = config.or(cli.config).context("--config is required")?;
            plan(&path, cli.state_dir.as_deref(), json)
        }
        Command::Up { config, json } => {
            let path = config.or(cli.config).context("--config is required")?;
            let runtime = tokio::runtime::Runtime::new().context("tokio runtime")?;
            runtime.block_on(up::run_up(&path, cli.state_dir.as_deref(), json))?;
            Ok(ExitCode::SUCCESS)
        }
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

/// Resolve the plan using agent assignments recorded in the cluster state,
/// so repeat runs are stable (same nodes keep their IPs).
fn plan(
    path: &std::path::Path,
    state_dir: Option<&std::path::Path>,
    json_output: bool,
) -> Result<ExitCode> {
    let config = pvekube_core::from_path(path)
        .with_context(|| format!("failed to load {}", path.display()))?;
    let report = pvekube_core::validate(&config);
    if !report.is_ok() {
        eprintln!("{report}");
        anyhow::bail!("config has validation errors; run `pvekube validate`");
    }

    let home = state_dir
        .map(|dir| dir.to_owned())
        .unwrap_or_else(pvekube_core::home_dir);
    let paths = pvekube_core::ClusterPaths::new(&home, &config.cluster.name)?;
    let existing = pvekube_core::load_cluster_state(&paths.state)
        .map(|state| state.agent_assignments())
        .unwrap_or_default();
    let plan =
        pvekube_core::build_plan(&config, &existing).map_err(|error| anyhow::anyhow!("{error}"))?;

    if json_output {
        let nodes: Vec<serde_json::Value> = plan
            .nodes()
            .map(|node| {
                json!({
                    "name": &node.name,
                    "role": node.role.as_str(),
                    "ip": node.ip.to_string(),
                    "cpu": node.cpu,
                    "memoryMiB": node.memory_mib,
                    "diskGiB": node.disk_gib,
                    "proxmoxNode": &node.proxmox_node,
                    "vmid": &node.vmid,
                })
            })
            .collect();
        println!(
            "{}",
            json!({
                "templateVmid": plan.template_vmid,
                "servers": plan.servers.len(),
                "agents": plan.agents.len(),
                "nodes": nodes,
            })
        );
    } else {
        println!("template VMID: {}", plan.template_vmid);
        let (name, role, ip, cpu, mem, disk, pve_node) =
            ("NAME", "ROLE", "IP", "CPU", "MEM", "DISK", "PVE NODE");
        println!("{name:<14} {role:<8} {ip:<20} {cpu:>4} {mem:>6} {disk:>6} {pve_node}");
        for node in plan.nodes() {
            println!(
                "{:<14} {:<8} {:<20} {:>4} {:>4}MiB {:>4}GiB {}",
                node.name,
                node.role.as_str(),
                node.ip.to_string(),
                node.cpu,
                node.memory_mib,
                node.disk_gib,
                node.proxmox_node.as_deref().unwrap_or("-"),
            );
        }
        println!(
            "\n{} servers, {} agents will be provisioned",
            plan.servers.len(),
            plan.agents.len()
        );
    }
    Ok(ExitCode::SUCCESS)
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

fn init_tracing(log_level: Option<&str>) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(log_level.unwrap_or("warn")));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}
