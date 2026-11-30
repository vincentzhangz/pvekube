# pvekube

pvekube provisions Proxmox VMs, installs k3s, and configures MetalLB and Istio from one static binary.

You describe a cluster in `cluster.yaml`. `pvekube up` creates the VMs, prepares the guest OS, installs k3s, and writes a kubeconfig. Later commands scale, upgrade, and tear that cluster down. The Proxmox token secret stays in the OS keyring or an environment variable. It is not written into the config file.

**Status: 0.1.0, alpha.** The commands are implemented and covered by unit tests and mocked API runs. They have not yet been proven against a real Proxmox host. Treat a lab cluster as the first real test.

## Install

The release archive is a `.tar.gz` plus a shell installer. On Linux (musl) and macOS:

```sh
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/vincentzhangz/pvekube/releases/latest/download/pvekube-cli-installer.sh | sh
```

`pvekube self update` installs a later release only after the checksum file verifies against the minisign public key embedded in the binary.

To build from source you need Rust 1.100 or newer:

```sh
cargo install --path crates/pvekube-cli
```

## Quick start

`pvekube init` opens the wizard. Pass `--name` and `--endpoint` to skip it and write `cluster.yaml` from flags, including `--server-ips` and `--agent-ips`. Addresses outside the default `192.168.10.0/24` select that `/24`, with `.1` as the gateway. Pass `--cidr` and `--gateway` to choose a different LAN. That path still connects to Proxmox first and asks you to confirm the TLS certificate before it writes the file. Pass `--tls-fingerprint` when you already know the certificate. Add `--wizard` when you want those flags to fill the wizard instead of skipping it:

```sh
pvekube init
pvekube init --name lab --endpoint https://pve.example.lan:8006 --pve-nodes pve1,pve2,pve3 --server-ips 10.0.0.10,10.0.0.11,10.0.0.12 --agent-ips 10.0.0.21-10.0.0.22 --ssh-key ~/.ssh/id_ed25519
pvekube plan -c ~/.pvekube/clusters/lab/cluster.yaml
pvekube up -c ~/.pvekube/clusters/lab/cluster.yaml
```

After you edit the file, `pvekube validate -c ~/.pvekube/clusters/lab/cluster.yaml` checks it again.

`up` shows a TUI on a terminal and plain logs otherwise. It is resumable: a failed run continues from the last finished phase. `up --dry-run` prints the plan without contacting Proxmox.

Pass `--bootstrap` on `init` to create a dedicated Proxmox user and API token and store the secret in the OS keyring. The password is read from `PVE_PASSWORD` and is not saved.

Global flags: `--config` / `-c` for `cluster.yaml`, `--state-dir` (default `~/.pvekube`, or `PVEKUBE_HOME`), and `--log-level` (or `RUST_LOG`).

## Commands

| Command | What it does |
|---|---|
| `init` | Write a validated `cluster.yaml` |
| `validate` | Check the config offline (schema, CIDRs, catalog) |
| `plan` | Print the nodes that would be provisioned |
| `up` | Create VMs and install k3s |
| `status` | Show VM ownership and cluster state |
| `kubeconfig --print` | Print the admin kubeconfig (`--refetch`, `--merge`) |
| `addons list\|apply\|status` | MetalLB and Istio on the live cluster |
| `images list\|pull\|rebuild` | OS catalog and golden templates (`pull --password` signs in with the root password) |
| `scale --add N` | Add agents, or change the server set |
| `upgrade` | Roll k3s to the configured version |
| `down` | Destroy VMs owned by this cluster |
| `doctor` | Check the local machine and, with `--config`, the cluster |
| `ssh --node NAME` | Open an SSH session to a node |
| `k9s` | Launch [k9s](https://github.com/derailed/k9s) against the cluster kubeconfig |
| `config history\|diff\|rollback\|migrate` | Inspect and restore config snapshots |
| `self check\|update\|rollback` | Compare, install, or undo a signed release |
| `version` | Print the CLI version and pinned component versions |
| `schema` | Print the JSON Schema for `cluster.yaml` |

Run `pvekube <command> --help` for flags.

## Layout

| Crate | Role |
|---|---|
| `pvekube-core` | Config schema, validation, catalog, shared types |
| `pvekube-proxmox` | Proxmox API client (rustls, TLS fingerprint pinning) |
| `pvekube-ssh` | SSH execution and file transfer |
| `pvekube-k3s` | k3s install, join, and upgrade |
| `pvekube-addons` | MetalLB and Istio |
| `pvekube-tui` | Terminal UI over the phase event stream |
| `pvekube-cli` | `pvekube` binary |

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

CI runs those checks, plus a static musl build. Architecture decisions are in [docs/adr](docs/adr/).

## License

MIT. See [LICENSE-MIT](LICENSE-MIT).
