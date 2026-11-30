use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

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
enum ConfigCommand {
    /// List history snapshots (newest first)
    History,
    /// Diff the current config against a snapshot (index or hash prefix)
    Diff {
        /// Snapshot selector (0 = newest)
        #[arg(long)]
        snapshot: String,
        /// Path to cluster.yaml (overrides --config)
        #[arg(long, short)]
        config: Option<PathBuf>,
    },
    /// Restore a snapshot, re-stamp it, and save the current as new history
    Rollback {
        /// Snapshot selector (0 = newest)
        #[arg(long)]
        snapshot: String,
        /// Path to cluster.yaml (overrides --config)
        #[arg(long, short)]
        config: Option<PathBuf>,
    },
    /// Forward-only schema migration (no-op on current schema)
    Migrate {
        /// Path to cluster.yaml (overrides --config)
        #[arg(long, short)]
        config: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum SelfCommand {
    /// Compare the running version against GitHub releases
    Check,
    /// Download, verify, and install a release over the running binary
    Update {
        /// Install exactly this version (and allow a downgrade)
        #[arg(long)]
        version: Option<String>,
        /// Release channel: stable (default) or beta
        #[arg(long, default_value = "stable")]
        channel: String,
        /// Proceed without a confirmation prompt
        #[arg(long)]
        yes: bool,
        /// Override the run-lock and package-manager refusals
        #[arg(long)]
        force: bool,
    },
    /// Restore the newest backup written by `self update`
    Rollback {
        /// Proceed without a confirmation prompt
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ImagesCommand {
    /// List the OS catalog and the built templates for a cluster
    List {
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Path to cluster.yaml (overrides --config)
        #[arg(long, short)]
        config: Option<PathBuf>,
    },
    /// Build the golden templates (and nothing else)
    Pull {
        /// Path to cluster.yaml (overrides --config)
        #[arg(long, short)]
        config: Option<PathBuf>,
        /// Build from this image file instead of the configured source
        #[arg(long)]
        image_file: Option<PathBuf>,
        /// Sign in with the root password instead of the API token.
        /// The password is read from PVE_PASSWORD, or prompted on a terminal.
        #[arg(long)]
        password: bool,
    },
    /// Destroy and rebuild every recorded golden template
    Rebuild {
        /// Path to cluster.yaml (overrides --config)
        #[arg(long, short)]
        config: Option<PathBuf>,
        /// Build from this image file instead of the configured source
        #[arg(long)]
        image_file: Option<PathBuf>,
        /// Proceed without a confirmation listing
        #[arg(long)]
        yes: bool,
        /// Sign in with the root password instead of the API token.
        /// The password is read from PVE_PASSWORD, or prompted on a terminal.
        #[arg(long)]
        password: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AddonsCommand {
    /// Show known addons and their enabled state
    List,
    /// Install/upgrade enabled addons into the cluster
    Apply {
        /// kubeconfig path (defaults to KUBECONFIG/~/.kube/config)
        #[arg(long)]
        kubeconfig: Option<PathBuf>,
        /// Context name inside the kubeconfig
        #[arg(long)]
        context: Option<String>,
        /// Per-chart and overall wait timeout, in seconds
        #[arg(long, default_value_t = 600)]
        timeout: u64,
        /// Proceed without a confirmation prompt
        #[arg(long)]
        yes: bool,
        /// Path to cluster.yaml (overrides --config)
        #[arg(long, short)]
        config: Option<PathBuf>,
    },
    /// Show HelmChart phases for enabled addons
    Status {
        /// kubeconfig path (defaults to KUBECONFIG/~/.kube/config)
        #[arg(long)]
        kubeconfig: Option<PathBuf>,
        /// Context name inside the kubeconfig
        #[arg(long)]
        context: Option<String>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Path to cluster.yaml (overrides --config)
        #[arg(long, short)]
        config: Option<PathBuf>,
    },
}

/// Arguments for `pvekube init` (headless config generation).
#[derive(Debug, clap::Args)]
struct InitArgs {
    /// Open the wizard. This is the default on a terminal. Pass --name and
    /// --endpoint to skip it and write cluster.yaml from flags. With --wizard,
    /// those flags prefill the wizard instead.
    #[arg(long)]
    wizard: bool,
    /// Cluster name (DNS label; required outside the wizard)
    #[arg(long)]
    name: Option<String>,
    /// Proxmox API endpoint, e.g. https://pve.example.lan:8006
    /// (required outside the wizard)
    #[arg(long)]
    endpoint: Option<String>,
    /// API token id, e.g. pvekube@pve!installer
    #[arg(long, default_value = "pvekube@pve!installer")]
    token_id: String,
    /// Environment variable holding the token secret
    #[arg(long, default_value = "PVE_TOKEN_SECRET")]
    token_secret_env: String,
    /// Proxmox user for the bootstrap login (root@pam by default)
    #[arg(long, default_value = "root@pam")]
    proxmox_user: String,
    /// Create the role/user/token on Proxmox and store the secret in the OS
    /// keyring (password from PVE_PASSWORD, TOTP from PVE_TOTP)
    #[arg(long)]
    bootstrap: bool,
    /// Print the `pveum` commands for a manual setup instead of bootstrapping
    #[arg(long)]
    no_bootstrap: bool,
    /// Regenerate the token secret when the token already exists
    #[arg(long)]
    rotate_token: bool,
    /// Where the token secret lives: keyring or env
    #[arg(long)]
    token_store: Option<String>,
    /// Expected TLS certificate fingerprint (colons optional)
    #[arg(long)]
    tls_fingerprint: Option<String>,
    /// Proxmox storage for VM disks
    #[arg(long, default_value = "local-lvm")]
    storage: String,
    /// Proxmox network bridge
    #[arg(long, default_value = "vmbr0")]
    bridge: String,
    /// Comma-separated Proxmox host names
    #[arg(long, value_delimiter = ',')]
    pve_nodes: Vec<String>,
    /// Guest OS distro
    #[arg(long, default_value = "debian")]
    os: String,
    /// Guest OS version (must exist in the catalog)
    #[arg(long, default_value = "12")]
    os_version: String,
    /// Guest architecture
    #[arg(long, default_value = "amd64")]
    arch: String,
    /// VMID for the golden template
    #[arg(long, default_value_t = 9000)]
    template_vmid: u32,
    /// LAN CIDR the nodes live in
    #[arg(long, default_value = "192.168.10.0/24")]
    cidr: String,
    /// LAN gateway
    #[arg(long, default_value = "192.168.10.1")]
    gateway: std::net::Ipv4Addr,
    /// Comma-separated DNS servers for the nodes
    #[arg(long, value_delimiter = ',')]
    dns: Vec<std::net::Ipv4Addr>,
    /// API virtual IP (optional; enables kube-vip)
    #[arg(long)]
    api_vip: Option<std::net::Ipv4Addr>,
    /// k3s server count (1 or 3)
    #[arg(long, default_value_t = 1)]
    servers: u32,
    /// k3s agent count
    #[arg(long, default_value_t = 2)]
    agents: u32,
    /// Comma-separated server addresses, one per server. Defaults to .10 upward inside --cidr.
    #[arg(long)]
    server_ips: Option<String>,
    /// Agent addresses as START-END, or a comma-separated list. Defaults to .21 upward inside --cidr.
    #[arg(long)]
    agent_ips: Option<String>,
    /// Path to the cluster SSH private key, for example ~/.ssh/personal
    #[arg(long, default_value = "~/.ssh/id_ed25519")]
    ssh_key: PathBuf,
    /// Where to write cluster.yaml (default: the cluster state dir)
    #[arg(long)]
    output: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a validated cluster.yaml (interactive wizard on a TTY)
    Init(Box<InitArgs>),
    /// Inspect config history, diff, roll back, or migrate schema
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Check for a newer pvekube release
    #[command(name = "self")]
    SelfCheck {
        #[command(subcommand)]
        command: SelfCommand,
    },
    /// Diagnose the local environment and cluster prerequisites
    Doctor {
        /// Path to cluster.yaml (optional; enables cluster checks)
        #[arg(long, short)]
        config: Option<PathBuf>,
    },
    /// List the embedded OS catalog and the cluster's golden templates
    Images {
        #[command(subcommand)]
        command: Option<ImagesCommand>,
    },
    /// Open an SSH session to a node
    Ssh {
        /// Node name (k3s-server-1, k3s-agent-2, ...)
        #[arg(long)]
        node: String,
        /// Path to cluster.yaml (overrides --config)
        #[arg(long, short)]
        config: Option<PathBuf>,
    },
    /// Launch k9s against the cluster's kubeconfig (optional dependency)
    K9s {
        /// Context name (defaults to the cluster name)
        #[arg(long)]
        context: Option<String>,
        /// Path to cluster.yaml (overrides --config)
        #[arg(long, short)]
        config: Option<PathBuf>,
    },
    /// Show VM ownership and cluster state summary
    Status {
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Path to cluster.yaml (overrides --config)
        #[arg(long, short)]
        config: Option<PathBuf>,
    },
    /// Destroy VMs owned by this cluster
    Down {
        /// Also destroy the golden template
        #[arg(long)]
        include_template: bool,
        /// After destroying the VMs, delete the pvekube token, ACLs, user,
        /// and role from Proxmox (needs an admin login)
        #[arg(long)]
        purge_credentials: bool,
        /// Proceed without a confirmation listing
        #[arg(long)]
        yes: bool,
        /// List what would be destroyed without connecting to Proxmox
        #[arg(long)]
        dry_run: bool,
        /// Also destroy VMs tagged for this cluster that state does not
        /// record (queries Proxmox; with --dry-run it only reports)
        #[arg(long)]
        orphans: bool,
        /// Path to cluster.yaml (overrides --config)
        #[arg(long, short)]
        config: Option<PathBuf>,
    },
    /// Add or remove agent nodes, or add/remove server nodes
    Scale {
        /// Number of agents to add
        #[arg(long)]
        add: Option<u16>,
        /// Agent node name to remove (drain + destroy)
        #[arg(long)]
        remove: Option<String>,
        /// Server specs to append:
        /// name=…,ip=…[,proxmoxNode=…][,cpu=…][,memoryMiB=…][,diskGiB=…]
        #[arg(long = "add-servers")]
        add_servers: Vec<String>,
        /// Server node names to retire (etcd member removal + destroy)
        #[arg(long = "remove-servers")]
        remove_servers: Vec<String>,
        /// Proceed without confirmation
        #[arg(long)]
        yes: bool,
        /// Path to cluster.yaml (overrides --config)
        #[arg(long, short)]
        config: Option<PathBuf>,
    },
    /// Rolling k3s upgrade to the configured version
    Upgrade {
        /// Proceed without confirmation
        #[arg(long)]
        yes: bool,
        /// Show the node order and target without connecting
        #[arg(long)]
        dry_run: bool,
        /// Path to cluster.yaml (overrides --config)
        #[arg(long, short)]
        config: Option<PathBuf>,
    },
    /// Inspect or apply MetalLB/Istio against a live cluster
    Addons {
        #[command(subcommand)]
        command: AddonsCommand,
    },
    /// Fetch, print, or merge the admin kubeconfig
    Kubeconfig {
        /// Print the stored kubeconfig to stdout
        #[arg(long)]
        print: bool,
        /// Re-fetch from the first server over SSH
        #[arg(long)]
        refetch: bool,
        /// Merge into KUBECONFIG/~/.kube/config (requires kubectl)
        #[arg(long)]
        merge: bool,
        /// Switch the current context after merging
        #[arg(long)]
        set_context: bool,
        /// Path to cluster.yaml (overrides --config)
        #[arg(long, short)]
        config: Option<PathBuf>,
    },
    /// Provision VMs and install k3s (resumable, idempotent)
    Up {
        /// Path to cluster.yaml (overrides --config)
        #[arg(long, short)]
        config: Option<PathBuf>,
        /// Emit phase log lines as JSON
        #[arg(long)]
        json: bool,
        /// Preview everything that would happen without touching Proxmox
        #[arg(long)]
        dry_run: bool,
        /// Build the golden template from this image file (air-gapped run;
        /// never written to the config)
        #[arg(long)]
        image_file: Option<PathBuf>,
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

mod addons_cmd;
mod bootstrap;
mod config_cmd;
mod day2;
mod init;
mod keyload;
mod kubeconfig_cmd;
mod preview;
mod release;
mod secrets;
mod self_cmd;
mod up;
mod update_check;

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_tracing(cli.log_level.as_deref());
    let home = cli.state_dir.clone().unwrap_or_else(pvekube_core::home_dir);
    let global = pvekube_core::load_global_config(&home);
    // Detached: the notice (if any) prints on stderr from the thread.
    let _update_check = update_check::spawn(&home, &global, command_emits_json(&cli.command));
    match run(cli, &global) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

/// Commands whose stdout must stay machine-readable.
fn wizard_defaults(args: &InitArgs) -> pvekube_tui::wizard::WizardDefaults {
    pvekube_tui::wizard::WizardDefaults {
        cluster_name: args.name.clone(),
        servers: Some(args.servers),
        agents: Some(args.agents),
        password_auth: args.bootstrap,
        endpoint: args.endpoint.clone(),
        username: Some(args.proxmox_user.clone()),
        token_id: Some(args.token_id.clone()),
        token_secret_env: Some(args.token_secret_env.clone()),
        tls_fingerprint: args.tls_fingerprint.clone(),
        storage: Some(args.storage.clone()),
        bridge: Some(args.bridge.clone()),
        pve_nodes: (!args.pve_nodes.is_empty()).then(|| args.pve_nodes.join(",")),
        cidr: Some(args.cidr.clone()),
        gateway: Some(args.gateway.to_string()),
        dns: (!args.dns.is_empty()).then(|| {
            args.dns
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        }),
        api_vip: args.api_vip.map(|ip| ip.to_string()),
        server_ips: args.server_ips.clone(),
        agent_ips: args.agent_ips.clone(),
        guest_image_prefix: Some(format!("{} {}", args.os, args.os_version)),
        ssh_key: Some(args.ssh_key.display().to_string()),
    }
}

fn command_emits_json(command: &Command) -> bool {
    match command {
        Command::Version { json }
        | Command::Validate { json, .. }
        | Command::Plan { json, .. }
        | Command::Up { json, .. }
        | Command::Status { json, .. } => *json,
        Command::Images { command } => {
            matches!(command, Some(ImagesCommand::List { json: true, .. }))
        }
        Command::Addons { command } => matches!(command, AddonsCommand::Status { json: true, .. }),
        _ => false,
    }
}

fn run(cli: Cli, global: &pvekube_core::GlobalConfig) -> Result<ExitCode> {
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
        Command::Init(args) => {
            let tty = std::io::IsTerminal::is_terminal(&std::io::stdin())
                || std::io::IsTerminal::is_terminal(&std::io::stdout());
            let headless = !args.wizard && args.name.is_some() && args.endpoint.is_some();
            if !headless {
                if !tty {
                    anyhow::bail!(
                        "pvekube init opens the wizard in a terminal. Pass --name and --endpoint to write cluster.yaml from flags"
                    );
                }
                let _ = init::run_interactive(cli.state_dir.as_deref(), &wizard_defaults(&args))?;
                return Ok(ExitCode::SUCCESS);
            }
            let mut options = init::InitOptions {
                cluster_name: args.name.context("--name is required for a headless run")?,
                endpoint: args
                    .endpoint
                    .context("--endpoint is required for a headless run")?,
                token_id: args.token_id,
                token_secret_env: args.token_secret_env,
                tls_fingerprint: args.tls_fingerprint,
                storage: args.storage,
                bridge: args.bridge,
                proxmox_nodes: args.pve_nodes,
                proxmox_user: args.proxmox_user,
                bootstrap: args.bootstrap,
                no_bootstrap: args.no_bootstrap,
                rotate_token: args.rotate_token,
                token_store: args.token_store,
                password: None,
                distro: args
                    .os
                    .parse()
                    .map_err(|error: String| anyhow::anyhow!(error))
                    .context("unknown distro (debian|ubuntu|rocky|almalinux)")?,
                os_version: args.os_version,
                arch: args
                    .arch
                    .parse()
                    .map_err(|error: String| anyhow::anyhow!(error))
                    .context("unknown arch (amd64|arm64)")?,
                template_vmid: args.template_vmid,
                cidr: args.cidr,
                gateway: args.gateway,
                dns: args.dns,
                api_vip: args.api_vip,
                server_count: args.servers,
                agent_count: args.agents,
                server_ips: args.server_ips,
                agent_ips: args.agent_ips,
                ssh_private_key: args.ssh_key,
                output: args.output,
            };
            init::confirm_endpoint(&mut options)?;
            init::run_init(&options, cli.state_dir.as_deref())?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Config { command } => match command {
            ConfigCommand::History => {
                let (config, paths) =
                    config_paths(cli.config.as_deref(), cli.state_dir.as_deref())?;
                config_cmd::history(&paths)?;
                let _ = config;
                Ok(ExitCode::SUCCESS)
            }
            ConfigCommand::Diff { snapshot, config } => {
                let (cluster_config, paths) =
                    config_paths(config.or(cli.config).as_deref(), cli.state_dir.as_deref())?;
                let snapshot_path = config_cmd::resolve_snapshot(&paths, &snapshot)?;
                config_cmd::diff(&paths.config, &snapshot_path)?;
                let _ = cluster_config;
                Ok(ExitCode::SUCCESS)
            }
            ConfigCommand::Rollback { snapshot, config } => {
                let (_cluster_config, paths) =
                    config_paths(config.or(cli.config).as_deref(), cli.state_dir.as_deref())?;
                config_cmd::rollback(&paths, &paths.config, &snapshot)?;
                Ok(ExitCode::SUCCESS)
            }
            ConfigCommand::Migrate { config } => {
                let path = config.or(cli.config).context("--config is required")?;
                config_cmd::migrate(&path)?;
                Ok(ExitCode::SUCCESS)
            }
        },
        Command::SelfCheck { command } => {
            let home = cli.state_dir.clone().unwrap_or_else(pvekube_core::home_dir);
            match command {
                SelfCommand::Check => {
                    runtime_block_on(self_cmd::check(global))?;
                    Ok(ExitCode::SUCCESS)
                }
                SelfCommand::Update {
                    version,
                    channel,
                    yes,
                    force,
                } => {
                    runtime_block_on(self_cmd::update(
                        &home,
                        global,
                        self_cmd::UpdateOptions {
                            version,
                            channel,
                            yes,
                            force,
                        },
                    ))?;
                    Ok(ExitCode::SUCCESS)
                }
                SelfCommand::Rollback { yes } => {
                    runtime_block_on(self_cmd::rollback(&home, yes))?;
                    Ok(ExitCode::SUCCESS)
                }
            }
        }
        Command::Doctor { config } => {
            let cluster = match config.or(cli.config).as_deref() {
                Some(path) => Some(
                    pvekube_core::from_path(path)
                        .with_context(|| format!("failed to load {}", path.display()))?,
                ),
                None => None,
            };
            let home = cli.state_dir.clone().unwrap_or_else(pvekube_core::home_dir);
            runtime_block_on(day2::doctor(cluster.as_ref(), &home))?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Images { command } => {
            let config = match &command {
                Some(ImagesCommand::List { config, .. }) => config.clone(),
                Some(ImagesCommand::Pull { config, .. })
                | Some(ImagesCommand::Rebuild { config, .. }) => config.clone(),
                None => None,
            }
            .or(cli.config.clone());
            match command {
                None | Some(ImagesCommand::List { .. }) => {
                    let json = matches!(&command, Some(ImagesCommand::List { json: true, .. }));
                    runtime_block_on(day2::images_list(
                        json,
                        config.as_deref(),
                        cli.state_dir.as_deref(),
                    ))?;
                }
                Some(ImagesCommand::Pull {
                    image_file,
                    password,
                    ..
                }) => {
                    let path = config.as_deref().context("--config is required")?;
                    runtime_block_on(day2::images_pull(
                        path,
                        cli.state_dir.as_deref(),
                        image_file,
                        password,
                    ))?;
                }
                Some(ImagesCommand::Rebuild {
                    image_file,
                    yes,
                    password,
                    ..
                }) => {
                    let path = config.as_deref().context("--config is required")?;
                    runtime_block_on(day2::images_rebuild(
                        path,
                        cli.state_dir.as_deref(),
                        image_file,
                        yes,
                        password,
                    ))?;
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Ssh { node, config } => {
            let cluster_config = load_config_or_fail(config.or(cli.config).as_deref())?;
            day2::ssh_to_node(&cluster_config, &node)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::K9s { context, config } => {
            let cluster_config = load_config_or_fail(config.or(cli.config).as_deref())?;
            day2::launch_k9s(
                &cluster_config,
                cli.state_dir.as_deref(),
                context.as_deref(),
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Status { json, config } => {
            let cluster_config = load_config_or_fail(config.or(cli.config).as_deref())?;
            let home = cli.state_dir.clone().unwrap_or_else(pvekube_core::home_dir);
            let paths = pvekube_core::ClusterPaths::new(&home, &cluster_config.cluster.name)?;
            let state = pvekube_core::load_cluster_state(&paths.state)?;
            day2::status_summary(&cluster_config, &state, json);
            Ok(ExitCode::SUCCESS)
        }
        Command::Down {
            include_template,
            purge_credentials,
            yes,
            dry_run,
            orphans,
            config,
        } => {
            if dry_run && !orphans {
                let (cluster_config, paths) =
                    config_paths(config.or(cli.config).as_deref(), cli.state_dir.as_deref())?;
                preview::down_preview(&cluster_config, &paths)?;
                return Ok(ExitCode::SUCCESS);
            }
            let (cluster_config, _paths, client, _plan) = runtime_block_on(day2::load_context(
                config.or(cli.config).as_deref(),
                cli.state_dir.as_deref(),
            ))?;
            let home = cli.state_dir.clone().unwrap_or_else(pvekube_core::home_dir);
            let paths = pvekube_core::ClusterPaths::new(&home, &cluster_config.cluster.name)?;
            let state = pvekube_core::load_cluster_state(&paths.state)?;
            runtime_block_on(day2::down(
                &cluster_config,
                &client,
                &state,
                include_template,
                yes,
                orphans,
                dry_run,
            ))?;
            if purge_credentials {
                if !yes {
                    anyhow::bail!("--purge-credentials is destructive; pass --yes to confirm");
                }
                runtime_block_on(day2::purge_credentials(&cluster_config))?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Scale {
            add,
            remove,
            add_servers,
            remove_servers,
            yes,
            config,
        } => {
            let path = config.or(cli.config).context("--config is required")?;
            let home = cli.state_dir.clone().unwrap_or_else(pvekube_core::home_dir);
            let cluster_config = load_config_or_fail(Some(&path))?;
            let paths = pvekube_core::ClusterPaths::new(&home, &cluster_config.cluster.name)?;
            let identity = pvekube_core::WriterIdentity {
                version: env!("CARGO_PKG_VERSION").to_owned(),
                commit: option_env!("PVEKUBE_GIT_COMMIT").map(str::to_owned),
            };
            if !add_servers.is_empty() {
                day2::scale_add_servers(&path, &paths, &add_servers, &identity)?;
                Ok(ExitCode::SUCCESS)
            } else if !remove_servers.is_empty() {
                let (_cluster_config, _paths, client, _plan) =
                    runtime_block_on(day2::load_context(Some(&path), cli.state_dir.as_deref()))?;
                let mut state = pvekube_core::load_cluster_state(&paths.state)?;
                let known_hosts = home.join("known_hosts");
                let auth = runtime_block_on(keyload::load_cluster_key(&cluster_config))?;
                runtime_block_on(day2::scale_remove_servers(
                    &cluster_config,
                    &client,
                    &mut state,
                    &paths,
                    &remove_servers,
                    auth,
                    yes,
                ))?;
                let _ = known_hosts;
                Ok(ExitCode::SUCCESS)
            } else if let Some(count) = add {
                day2::scale_add(&path, &paths, count, &identity)?;
                Ok(ExitCode::SUCCESS)
            } else if let Some(node) = remove {
                let (_cluster_config, _paths, client, _plan) =
                    runtime_block_on(day2::load_context(Some(&path), cli.state_dir.as_deref()))?;
                let mut state = pvekube_core::load_cluster_state(&paths.state)?;
                runtime_block_on(day2::scale_remove(
                    &cluster_config,
                    &client,
                    &mut state,
                    &paths,
                    &node,
                    yes,
                ))?;
                Ok(ExitCode::SUCCESS)
            } else {
                anyhow::bail!("pass --add <n>, --remove <node>, --add-servers or --remove-servers");
            }
        }
        Command::Upgrade {
            yes,
            dry_run,
            config,
        } => {
            if dry_run {
                let (cluster_config, paths) =
                    config_paths(config.or(cli.config).as_deref(), cli.state_dir.as_deref())?;
                preview::upgrade_preview(&cluster_config, &paths)?;
                return Ok(ExitCode::SUCCESS);
            }
            let (cluster_config, paths, _client, _plan) = runtime_block_on(day2::load_context(
                config.or(cli.config).as_deref(),
                cli.state_dir.as_deref(),
            ))?;
            let home = cli.state_dir.clone().unwrap_or_else(pvekube_core::home_dir);
            let auth = runtime_block_on(keyload::load_cluster_key(&cluster_config))?;
            runtime_block_on(day2::upgrade(
                &cluster_config,
                &paths,
                &home.join("known_hosts"),
                auth,
                yes,
            ))?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Addons { command } => match command {
            AddonsCommand::List => {
                let config = load_config_or_fail(cli.config.as_deref())?;
                addons_cmd::list(&config);
                Ok(ExitCode::SUCCESS)
            }
            AddonsCommand::Apply {
                kubeconfig,
                context,
                timeout,
                yes,
                config,
            } => {
                let config = load_config_or_fail(config.or(cli.config).as_deref())?;
                let runtime = tokio::runtime::Runtime::new().context("tokio runtime")?;
                runtime.block_on(addons_cmd::apply(
                    &config,
                    cli.state_dir.as_deref(),
                    kubeconfig.as_deref(),
                    context.as_deref(),
                    Duration::from_secs(timeout),
                    yes,
                ))?;
                Ok(ExitCode::SUCCESS)
            }
            AddonsCommand::Status {
                kubeconfig,
                context,
                json,
                config,
            } => {
                let config = load_config_or_fail(config.or(cli.config).as_deref())?;
                let runtime = tokio::runtime::Runtime::new().context("tokio runtime")?;
                runtime.block_on(addons_cmd::status(
                    &config,
                    kubeconfig.as_deref(),
                    context.as_deref(),
                    json,
                ))?;
                Ok(ExitCode::SUCCESS)
            }
        },
        Command::Kubeconfig {
            print,
            refetch,
            merge,
            set_context,
            config,
        } => {
            let path = config.or(cli.config).context("--config is required")?;
            let cluster_config = load_config_or_fail(Some(&path))?;
            let home = cli.state_dir.clone().unwrap_or_else(pvekube_core::home_dir);
            let paths = pvekube_core::ClusterPaths::new(&home, &cluster_config.cluster.name)?;
            if print {
                kubeconfig_cmd::print_kubeconfig(&paths)?;
            } else if refetch {
                let auth = runtime_block_on(keyload::load_cluster_key(&cluster_config))?;
                let target = runtime_block_on(kubeconfig_cmd::refetch(
                    &cluster_config,
                    &paths,
                    &home.join("known_hosts"),
                    auth,
                ))?;
                println!("kubeconfig written to {}", target.display());
            } else if merge {
                let target = kubeconfig_cmd::merge(
                    &cluster_config.cluster.name,
                    &paths.kubeconfig,
                    None,
                    set_context,
                )?;
                println!("merged into {}", target.display());
            } else {
                kubeconfig_cmd::print_kubeconfig(&paths)?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Up {
            config,
            json,
            dry_run,
            image_file,
        } => {
            let path = config.or(cli.config).context("--config is required")?;
            if dry_run {
                let (cluster_config, paths) = config_paths(Some(&path), cli.state_dir.as_deref())?;
                preview::up_preview(&cluster_config, &paths, json)?;
                return Ok(ExitCode::SUCCESS);
            }
            let runtime = tokio::runtime::Runtime::new().context("tokio runtime")?;
            runtime.block_on(up::run_up(
                &path,
                cli.state_dir.as_deref(),
                json,
                image_file,
            ))?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn config_paths(
    config: Option<&std::path::Path>,
    state_dir: Option<&std::path::Path>,
) -> Result<(pvekube_core::ClusterConfig, pvekube_core::ClusterPaths)> {
    let cluster_config = load_config_or_fail(config)?;
    let home = state_dir
        .map(|dir| dir.to_owned())
        .unwrap_or_else(pvekube_core::home_dir);
    let paths = pvekube_core::ClusterPaths::new(&home, &cluster_config.cluster.name)?;
    Ok((cluster_config, paths))
}

fn runtime_block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Runtime::new()
        .expect("tokio runtime")
        .block_on(future)
}

fn load_config_or_fail(path: Option<&std::path::Path>) -> Result<pvekube_core::ClusterConfig> {
    let path = path.context("--config is required")?;
    let config = pvekube_core::from_path(path)
        .with_context(|| format!("failed to load {}", path.display()))?;
    let report = pvekube_core::validate(&config);
    if !report.is_ok() {
        eprintln!("{report}");
        anyhow::bail!("config has validation errors");
    }
    Ok(config)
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
                "templateVmid": plan.template_vmids.first().map(|(_, vmid)| *vmid),
                "templateVmids": plan
                    .template_vmids
                    .iter()
                    .map(|(node, vmid)| json!({"proxmoxNode": node, "vmid": vmid}))
                    .collect::<Vec<_>>(),
                "servers": plan.servers.len(),
                "agents": plan.agents.len(),
                "nodes": nodes,
            })
        );
    } else {
        for (node, vmid) in &plan.template_vmids {
            println!("template VMID: {vmid} on {node}");
        }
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
    let defaults = pvekube_addons::AddonVersions::defaults();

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
