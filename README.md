# pvekube

Provision Proxmox VMs, install k3s, and configure MetalLB + Istio from one Rust binary.

Status: alpha. All commands are implemented and unit-tested; the pipeline
(Template → VMs → SSH → OS prep → k3s → kubeconfig) is exercised against
mocks and needs a lab run against a real Proxmox host before 1.0.

## What works today

```sh
pvekube init --name lab --endpoint https://pve:8006 --pve-nodes pve1,pve2,pve3
pvekube validate -c ~/.pvekube/clusters/lab/cluster.yaml
pvekube plan -c ~/.pvekube/clusters/lab/cluster.yaml
pvekube up -c ~/.pvekube/clusters/lab/cluster.yaml          # TUI on a TTY, plain logs otherwise
pvekube status -c ~/.pvekube/clusters/lab/cluster.yaml
pvekube kubeconfig print
pvekube addons list                                          # then apply/status against the live cluster
pvekube images list
pvekube scale --add 2
pvekube upgrade --yes
pvekube down --yes
pvekube doctor
pvekube config history | diff --snapshot 0 | rollback --snapshot 0 | migrate
pvekube self check
pvekube ssh --node k3s-server-1
```

Highlights: strict config schema v1 with content-hash stamping and history
snapshots; offline validator (CIDR overlaps, compatibility matrix, catalog);
mockable Proxmox API client with TLS fingerprint pinning and bootstrap ticket
login; russh transport with TOFU host keys; phase runner with retries,
timeouts, cancellation, and resume; MetalLB/Istio via pinned HelmChart CRs
applied with server-side apply and webhook retries; HA servers joining an
embedded-etcd seed plus kube-vip; signed-artifact-ready self check.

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
