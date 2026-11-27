# pvekube

Provision Proxmox VMs, install k3s, and configure MetalLB + Istio from one Rust binary.

Status: pre-alpha. The workspace, config schema, validator, and CLI skeleton are
in place; the Proxmox, SSH, k3s, and addon implementations are next.

## What works today

```sh
cargo run -p pvekube-cli -- version
cargo run -p pvekube-cli -- schema > schema/cluster.schema.json
cargo run -p pvekube-cli -- validate --config crates/pvekube-core/tests/fixtures/cluster.yaml
```

`validate` is offline and deterministic: strict config parsing, CIDR/IP overlap
checks, node and VIP reservations, MetalLB pool checks, and the embedded
k3s/Istio/MetalLB compatibility matrix. Environment checks (SSH key access,
Proxmox reachability) will live in `doctor`.

Not implemented yet: `init`, `up`, `down`, `status`, `plan`, `kubeconfig`,
`ssh`, the TUI, and the addon installers.

## Layout

| Crate | Purpose |
|---|---|
| `pvekube-core` | Config, validation, catalog, shared domain types |
| `pvekube-proxmox` | Proxmox API client |
| `pvekube-ssh` | SSH exec and file transfer |
| `pvekube-k3s` | k3s install/join/upgrade and node operations |
| `pvekube-addons` | MetalLB and Istio addons |
| `pvekube-tui` | ratatui views over the event stream |
| `pvekube-cli` | clap entrypoint and wiring |

## Docs

- [PRD](PRD.md)
- [ADRs](docs/adr/)

## License

MIT. See [LICENSE-MIT](LICENSE-MIT).
