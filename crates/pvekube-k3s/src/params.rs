//! Pure builders for Proxmox API parameters, cloud-init values, and the
//! commands/units executed on nodes. Everything here is deterministic from
//! config + resolved nodes, which makes it unit-testable without mocks.

use pvekube_core::catalog::CloudImage;
use pvekube_core::config::{ClusterConfig, TemplateStrategy};
use pvekube_core::plan::ResolvedNode;
use pvekube_proxmox::Params;

/// `user@host` style display of an SSH target.
pub struct SshUserInfo<'a> {
    pub user: &'a str,
}

/// Proxmox `download-url` filename for a catalog image.
pub fn image_filename(image: &CloudImage) -> String {
    image
        .url
        .rsplit('/')
        .next()
        .unwrap_or("cloud-image.qcow2")
        .to_owned()
}

/// qemu parameters common to every golden-template build path: hardware,
/// networking, and the ownership tags, whose `image-<checksum>` entry makes
/// drift visible on later reads. The disk/cloud-init devices are added by the
/// caller because they differ per import path (API `import-from` versus
/// `qm importdisk`).
pub fn template_base_params(config: &ClusterConfig, checksum: &str) -> Params {
    let storage = &config.proxmox.storage;
    let bridge = &config.proxmox.bridge;
    params(vec![
        (
            "name",
            format!("pvekube-template-{}", config.os.distro.as_str()),
        ),
        ("ostype", "l26".to_owned()),
        ("machine", "q35".to_owned()),
        ("bios", "ovmf".to_owned()),
        ("efidisk0", format!("{storage}:1")),
        ("cores", config.servers.defaults.cpu.to_string()),
        ("memory", config.servers.defaults.memory_mib.to_string()),
        ("scsihw", "virtio-scsi-pci".to_owned()),
        ("agent", "1".to_owned()),
        ("net0", format!("virtio,bridge={bridge}")),
        ("boot", "order=scsi0".to_owned()),
        ("serial0", "socket".to_owned()),
        ("vga", "serial0".to_owned()),
        ("tags", template_tags(config, checksum)),
    ])
}

/// `template_base_params` plus the disk/cloud-init devices and the template
/// flag used by the API import path (`download-url`, or storage `upload` with
/// `content=import`, which lands the disk as `import/<filename>`).
/// Where the cloud image file is staged before the VM disk is created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImagePlacement {
    /// Download or upload onto this storage. The VM disk still lives on
    /// `proxmox.storage`.
    Download(String),
    /// No file storage can hold the image. Import the file with `qm importdisk`.
    Qm,
}

/// Pick a storage that can hold `content=import`. Block storage such as
/// `local-lvm` cannot. When the configured storage is not in the list, keep
/// using it so callers that do not model storage stay unchanged.
pub fn image_placement(
    disk_storage: &str,
    storages: &[pvekube_proxmox::NodeStorage],
) -> ImagePlacement {
    let Some(configured) = storages
        .iter()
        .find(|storage| storage.storage == disk_storage)
    else {
        return ImagePlacement::Download(disk_storage.to_owned());
    };
    if configured.accepts_import() {
        return ImagePlacement::Download(disk_storage.to_owned());
    }
    storages
        .iter()
        .find(|storage| storage.storage == "local" && storage.accepts_import())
        .or_else(|| storages.iter().find(|storage| storage.accepts_import()))
        .map(|storage| ImagePlacement::Download(storage.storage.clone()))
        .unwrap_or(ImagePlacement::Qm)
}

pub fn template_create_params(
    config: &ClusterConfig,
    filename: &str,
    checksum: &str,
    image_storage: &str,
) -> Params {
    let storage = &config.proxmox.storage;
    let mut list = template_base_params(config, checksum);
    list.extend(params(vec![
        (
            "scsi0",
            format!("{storage}:0,import-from={image_storage}:import/{filename}"),
        ),
        ("ide2", format!("{storage}:cloudinit")),
        ("template", "1".to_owned()),
    ]));
    list
}

/// Tag Proxmox stores on a golden template (`role-template`).
pub const TEMPLATE_ROLE_TAG: &str = "role-template";

/// Prefix of the tag that records the image digest (`image-<12 hex>`).
pub const IMAGE_TAG_PREFIX: &str = "image-";

/// Ownership tags for the golden template, including the image digest the
/// template was built from. Proxmox tags reject `=`, so the pairs use `-`.
pub fn template_tags(config: &ClusterConfig, checksum: &str) -> String {
    format!(
        "pvekube,{TEMPLATE_ROLE_TAG},os-{}-{},arch-{},{IMAGE_TAG_PREFIX}{}",
        proxmox_tag(config.os.distro.as_str()),
        proxmox_tag(&config.os.version),
        proxmox_tag(config.os.arch.as_str()),
        checksum12(checksum)
    )
}

/// `cluster-<name>`, with the name reduced to characters Proxmox accepts.
pub fn cluster_tag(name: &str) -> String {
    format!("cluster-{}", proxmox_tag(name))
}

/// One Proxmox tag: `[A-Za-z0-9_]` then `[A-Za-z0-9_+\-\.]*`.
pub fn proxmox_tag(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '+' | '.') {
            out.push(ch);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    if out.is_empty() {
        return "x".to_owned();
    }
    let first = out.chars().next().expect("non-empty");
    if !(first.is_ascii_alphanumeric() || first == '_') {
        out.insert(0, '_');
    }
    out
}

/// First 12 characters of a digest: enough to spot drift, short enough for a
/// Proxmox tag.
pub fn checksum12(checksum: &str) -> &str {
    &checksum[..12.min(checksum.len())]
}

/// VMID of the golden template for the `index`-th Proxmox node under the
/// configured strategy.
pub fn template_vmid(config: &ClusterConfig, index: usize) -> u32 {
    match config.template.strategy {
        TemplateStrategy::Migrate => config.template.vmid,
        TemplateStrategy::PerNode => config
            .template
            .vmid
            .saturating_add(u32::try_from(index).unwrap_or(u32::MAX)),
    }
}

/// One qemu parameter list rendered as `qm` CLI flags (`--name x --ostype l26`).
pub fn qm_flags(params: &Params) -> Vec<String> {
    let mut flags = Vec::new();
    for (key, value) in params {
        flags.push(format!("--{key}"));
        flags.push(value.clone());
    }
    flags
}

/// qemu clone parameters for one resolved node. Cloning happens on the node
/// that holds the template (local storage); the caller migrates the result
/// when the node's target differs.
pub fn clone_params(config: &ClusterConfig, node: &ResolvedNode, _new_vmid: u32) -> Params {
    params(vec![
        ("name", node.name.clone()),
        ("cores", node.cpu.to_string()),
        ("memory", node.memory_mib.to_string()),
        ("balloon", "0".to_owned()),
        ("net0", format!("virtio,bridge={}", config.proxmox.bridge)),
        ("tags", node_tags(config, node)),
    ])
}

/// Cloud-init parameters applied post-clone (user, SSH key, static IP).
pub fn cloud_init_params(
    config: &ClusterConfig,
    node: &ResolvedNode,
    ssh_public_key: &str,
) -> Params {
    let gateway = config.network.gateway;
    let ip = node.ip.addr();
    let prefix = node.ip.prefix_len();
    let dns: Vec<String> = node
        .dns
        .iter()
        .map(|ip| ip.to_string())
        .chain(config.network.dns.iter().map(|ip| ip.to_string()))
        .collect();
    let nameserver = dns.first().cloned().unwrap_or_else(|| gateway.to_string());
    params(vec![
        ("ciuser", config.ssh.user.clone()),
        ("sshkeys", url_encode(ssh_public_key)),
        ("ipconfig0", format!("ip={ip}/{prefix},gw={gateway}")),
        ("nameserver", nameserver),
    ])
}

/// Ownership tags for a node VM.
pub fn node_tags(config: &ClusterConfig, node: &ResolvedNode) -> String {
    format!(
        "pvekube,{},role-{}",
        cluster_tag(&config.cluster.name),
        proxmox_tag(node.role.as_str())
    )
}

/// k3s release asset name for the target architecture.
pub fn k3s_asset_name(arch: pvekube_core::config::Arch) -> &'static str {
    match arch {
        pvekube_core::config::Arch::Amd64 => "k3s",
        pvekube_core::config::Arch::Arm64 => "k3s-arm64",
    }
}

/// k3s checksums file for the target architecture.
pub fn k3s_checksum_asset(arch: pvekube_core::config::Arch) -> &'static str {
    match arch {
        pvekube_core::config::Arch::Amd64 => "sha256sums-amd64.txt",
        pvekube_core::config::Arch::Arm64 => "sha256sums-arm64.txt",
    }
}

/// Download URL for the pinned k3s binary.
pub fn k3s_download_url(version: &str, arch: pvekube_core::config::Arch) -> String {
    format!(
        "https://github.com/k3s-io/k3s/releases/download/{version}/{}",
        k3s_asset_name(arch)
    )
}

/// Server-arg set for the k3s service. The first server passes
/// `--cluster-init` (embedded etcd seed); joiners pass `--server`/`--token`
/// against it. SANs include the API VIP when configured.
pub fn k3s_server_args(
    config: &ClusterConfig,
    node: &ResolvedNode,
    first_server: bool,
    join: Option<(&str, &str)>,
) -> Vec<String> {
    let mut args = vec![
        "server".to_owned(),
        "--write-kubeconfig=/etc/rancher/k3s/k3s.yaml".to_owned(),
        "--write-kubeconfig-mode=600".to_owned(),
        "--node-name".to_owned(),
        node.name.clone(),
        format!("--node-ip={}", node.ip.addr()),
        format!("--tls-san={}", node.ip.addr()),
    ];
    if let Some(vip) = config.network.api_vip {
        args.push(format!("--tls-san={vip}"));
    }
    if first_server {
        args.push("--cluster-init".to_owned());
    }
    if let Some((server_ip, token)) = join {
        args.push(format!("--server=https://{server_ip}:6443"));
        args.push(format!("--token={token}"));
    }
    if config.k3s.secrets_encryption {
        args.push("--secrets-encryption".to_owned());
    }
    for disabled in &config.k3s.disable {
        args.push(format!("--disable={disabled}"));
    }
    // Schedule and retention stay unit arguments (not the config file) so
    // `systemctl cat k3s` shows them without revealing any credential.
    args.push(format!(
        "--etcd-snapshot-schedule-cron={}",
        config.k3s.etcd_snapshots.schedule
    ));
    args.push(format!(
        "--etcd-snapshot-retention={}",
        config.k3s.etcd_snapshots.retention
    ));
    args
}

/// Static kube-vip pod manifest for the first server's local manifest dir
/// (k3s applies anything under /var/lib/rancher/k3s/server/manifests).
/// Leader election keeps exactly one VIP holder among servers.
pub fn kube_vip_manifest(config: &ClusterConfig, interface: &str) -> String {
    let Some(vip) = config.network.api_vip else {
        return String::new();
    };
    format!(
        r#"apiVersion: v1
kind: Pod
metadata:
  name: kube-vip
  namespace: kube-system
  annotations:
    pvekube.io/managed: "true"
spec:
  hostNetwork: true
  dnsPolicy: ClusterFirstWithHostNet
  containers:
  - name: kube-vip
    image: ghcr.io/kube-vip/kube-vip:{KUBE_VIP_VERSION}
    imagePullPolicy: IfNotPresent
    args:
    - manager
    env:
    - name: vip_address
      value: "{vip}"
    - name: vip_interface
      value: "{interface}"
    - name: vip_leaderelection
      value: "true"
    - name: vip_leaseduration
      value: "15"
    - name: vip_renewdeadline
      value: "10"
    - name: vip_retryperiod
      value: "2"
    securityContext:
      capabilities:
        add:
        - NET_ADMIN
        - NET_RAW
"#
    )
}

/// Pinned kube-vip image tag (PRD section 9.3; refreshed with the catalog).
pub const KUBE_VIP_VERSION: &str = pvekube_core::catalog::DEFAULT_KUBE_VIP_VERSION;

/// Where the first server's local manifests live.
pub const K3S_MANIFESTS_DIR: &str = "/var/lib/rancher/k3s/server/manifests";

/// Agent-arg set for the k3s service.
pub fn k3s_agent_args(
    _config: &ClusterConfig,
    node: &ResolvedNode,
    server_ip: &str,
    token: &str,
) -> Vec<String> {
    vec![
        "agent".to_owned(),
        "--node-name".to_owned(),
        node.name.clone(),
        format!("--node-ip={}", node.ip.addr()),
        format!("--server=https://{server_ip}:6443"),
        format!("--token={token}"),
    ]
}

/// Server-side check whether a node has joined and is Ready.
pub fn k3s_node_ready_command(node_name: &str) -> String {
    format!(
        "sudo -n k3s kubectl get node {node_name} -o jsonpath='{{.status.conditions[?(@.type==\"Ready\")].status}}'"
    )
}

/// Fetch the cluster join token from the first server.
pub const K3S_TOKEN_COMMAND: &str = "sudo -n cat /var/lib/rancher/k3s/server/token";

/// k3s server config file (`--config` default): S3 snapshot credentials and
/// anything else that must not appear in `ps` output. Written `0600`.
pub const K3S_CONFIG_PATH: &str = "/etc/rancher/k3s/config.yaml";

/// Embedded-etcd health probe: the gate before destructive scaling or
/// upgrades.
pub const ETCD_HEALTH_COMMAND: &str = "sudo -n k3s kubectl get --raw /healthz/etcd";

/// `etcdctl` member listing as JSON, parsed to map node names to member ids.
pub const ETCD_MEMBER_LIST_JSON: &str = "sudo -n k3s etcdctl member list -w json";

/// Remove one etcd member by id (run on a remaining server).
pub fn etcd_member_remove_command(member_id: &str) -> String {
    format!("sudo -n k3s etcdctl member remove {member_id}")
}

/// S3 credentials resolved from the config's `SecretRef`s. Resolution lives
/// in the CLI (env/file/keyring); this crate only renders the values.
pub struct ResolvedS3 {
    pub access_key: secrecy::SecretString,
    pub secret_key: secrecy::SecretString,
}

/// k3s server config file contents when S3 snapshots are configured; `None`
/// when they are not (or when the caller resolved no credentials).
///
/// The file carries the credentials, the schedule and retention stay unit
/// arguments ([`k3s_server_args`]) so `systemctl cat k3s` never shows a
/// secret and the operator can still see the schedule.
pub fn k3s_server_config_yaml(config: &ClusterConfig, s3: Option<&ResolvedS3>) -> Option<String> {
    use secrecy::ExposeSecret as _;

    let s3 = s3?;
    let configured = config.k3s.etcd_snapshots.s3.as_ref()?;
    let mut mapping = serde_yaml_ng::Mapping::new();
    let mut set = |key: &str, value: &str| {
        mapping.insert(
            serde_yaml_ng::Value::String(key.to_owned()),
            serde_yaml_ng::Value::String(value.to_owned()),
        );
    };
    set("etcd-s3", "true");
    set("etcd-s3-bucket", &configured.bucket);
    if let Some(endpoint) = &configured.endpoint {
        set("etcd-s3-endpoint", endpoint);
    }
    if let Some(region) = &configured.region {
        set("etcd-s3-region", region);
    }
    set("etcd-s3-access-key", s3.access_key.expose_secret());
    set("etcd-s3-secret-key", s3.secret_key.expose_secret());
    set("etcd-s3-skip-ssl-verify", "false");
    serde_yaml_ng::to_string(&mapping).ok()
}

/// Marker written after OS prep so re-runs skip it.
pub const OS_PREP_MARKER: &str = "/var/lib/pvekube/os-prep-complete";

/// Render the k3s systemd unit (k3s' standard shape; installed directly —
/// no `curl | sh`).
pub fn k3s_service_unit(args: &[String]) -> String {
    let mut out = String::new();
    out.push_str("[Unit]\n");
    out.push_str("Description=Lightweight Kubernetes\n");
    out.push_str("Documentation=https://k3s.io\n");
    out.push_str("Wants=network-online.target\n");
    out.push_str("After=network-online.target\n\n");
    out.push_str("[Service]\n");
    out.push_str("Type=exec\n");
    out.push_str("EnvironmentFile=-/etc/default/k3s\n");
    out.push_str("KillMode=process\n");
    out.push_str("Delegate=yes\n");
    out.push_str("LimitNOFILE=infinity\n");
    out.push_str("Restart=always\n");
    out.push_str("RestartSec=5\n");
    out.push_str("ExecStartPre=/bin/sh -c '! /usr/bin/systemctl is-active --quiet k3s-killall'\n");
    out.push_str(
        "ExecStartPre=/bin/sh -c '! /usr/bin/systemctl is-active --quiet k3s-killall.service'\n",
    );
    out.push_str(&format!(
        "ExecStart=/usr/local/bin/k3s {}\n",
        args.join(" ")
    ));
    out.push('\n');
    out.push_str("[Install]\n");
    out.push_str("WantedBy=multi-user.target\n");
    out
}

/// OS preparation commands for Debian-family nodes (the v1 tested set).
/// Each command runs with passwordless sudo via cloud-init.
pub fn os_prep_commands(is_server: bool) -> Vec<String> {
    let mut commands = vec![
        "sudo -n modprobe overlay".to_owned(),
        "sudo -n modprobe br_netfilter".to_owned(),
        "printf 'overlay\\nbr_netfilter\\n' | sudo -n tee /etc/modules-load.d/pvekube.conf >/dev/null".to_owned(),
        "printf 'net.ipv4.ip_forward=1\\nnet.ipv6.conf.all.forwarding=1\\nnet.bridge.bridge-nf-call-iptables=1\\n' | sudo -n tee /etc/sysctl.d/pvekube.conf >/dev/null".to_owned(),
        "sudo -n sysctl --system >/dev/null".to_owned(),
        "sudo -n swapoff -a".to_owned(),
        "sudo -n sed -i.bak-pvekube '/\\sswap\\s/s/^/#/' /etc/fstab".to_owned(),
        "sudo -n apt-get update -qq".to_owned(),
        "sudo -n DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates".to_owned(),
    ];
    if is_server {
        // etcd + API server + flannel + MetalLB speaker ports (PRD 7.3).
        commands.push(
            "if command -v ufw >/dev/null 2>&1; then sudo -n ufw allow 6443/tcp 2379:2380/tcp 10250/tcp 8472/udp; fi".to_owned(),
        );
    } else {
        commands.push(
            "if command -v ufw >/dev/null 2>&1; then sudo -n ufw allow 10250/tcp 8472/udp; fi"
                .to_owned(),
        );
    }
    commands
}

/// Install commands for the k3s binary: download pinned release, verify the
/// published checksum, install to /usr/local/bin.
pub fn k3s_install_commands(
    config: &ClusterConfig,
    download_url: &str,
    checksums_url: &str,
    asset: &str,
) -> Vec<String> {
    let version = &config.cluster.k3s_version;
    vec![
        "sudo -n mkdir -p /var/lib/rancher/k3s/agent/etc /etc/rancher/k3s /usr/local/bin"
            .to_owned(),
        format!("curl -fsSL --retry 5 --retry-delay 3 -o /tmp/k3s '{download_url}'"),
        format!("curl -fsSL --retry 5 --retry-delay 3 -o /tmp/k3s.sums '{checksums_url}'"),
        format!("grep ' {asset}$' /tmp/k3s.sums | awk '{{print $1}}' > /tmp/k3s.expected-sha"),
        "echo \"$(cat /tmp/k3s.expected-sha)  /tmp/k3s\" | sha256sum -c -".to_owned(),
        "sudo -n install -m 755 /tmp/k3s /usr/local/bin/k3s".to_owned(),
        "rm -f /tmp/k3s /tmp/k3s.sums /tmp/k3s.expected-sha".to_owned(),
        format!("echo {version} | sudo -n tee /var/lib/rancher/k3s/version >/dev/null"),
    ]
}

/// Rewrite the stock k3s kubeconfig for the operator machine: point at the
/// API endpoint and rename cluster/user/context to the cluster name.
pub fn rewrite_kubeconfig(
    raw: &str,
    cluster_name: &str,
    api_endpoint: &str,
) -> Result<String, String> {
    let mut value: serde_json::Value = serde_yaml_ng::from_str(raw)
        .map_err(|error| format!("k3s kubeconfig is not valid YAML: {error}"))?;
    let clusters = value
        .get_mut("clusters")
        .and_then(|v| v.as_array_mut())
        .ok_or("kubeconfig has no clusters")?;
    for cluster in clusters {
        if let Some(entry) = cluster.get_mut("cluster").and_then(|v| v.as_object_mut()) {
            entry.insert(
                "server".to_owned(),
                serde_json::Value::String(api_endpoint.to_owned()),
            );
        }
        if cluster.get("name").and_then(|v| v.as_str()).is_some() {
            cluster["name"] = serde_json::Value::String(cluster_name.to_owned());
        }
    }
    if let Some(users) = value.get_mut("users").and_then(|v| v.as_array_mut()) {
        for user in users {
            if user.get("name").and_then(|v| v.as_str()).is_some() {
                user["name"] = serde_json::Value::String(cluster_name.to_owned());
            }
        }
    }
    if let Some(contexts) = value.get_mut("contexts").and_then(|v| v.as_array_mut()) {
        for context in contexts {
            if context.get("name").and_then(|v| v.as_str()).is_some() {
                context["name"] = serde_json::Value::String(cluster_name.to_owned());
            }
            if let Some(inner) = context.get_mut("context").and_then(|v| v.as_object_mut()) {
                inner.insert(
                    "cluster".to_owned(),
                    serde_json::Value::String(cluster_name.to_owned()),
                );
                inner.insert(
                    "user".to_owned(),
                    serde_json::Value::String(cluster_name.to_owned()),
                );
            }
        }
    }
    if let Some(current) = value.get_mut("current-context") {
        *current = serde_json::Value::String(cluster_name.to_owned());
    }
    serde_yaml_ng::to_string(&value)
        .map_err(|error| format!("failed to render kubeconfig: {error}"))
}

fn params(entries: Vec<(&'static str, String)>) -> Params {
    entries
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect()
}

/// Proxmox cloud-init expects the sshkeys value percent-encoded.
fn url_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pvekube_core::config::{
        AgentsSection, Arch, ClusterSection, Distro, IstioSection, K3sSection, MetalLbSection,
        NetworkMode, NetworkSection, NodeDefaults, OsSection, ProxmoxSection, SecretRef,
        ServersSection, SshSection, TemplateSection,
    };
    use std::net::Ipv4Addr;

    fn config() -> ClusterConfig {
        ClusterConfig {
            api_version: pvekube_core::config::API_VERSION.to_owned(),
            meta: Default::default(),
            cluster: ClusterSection {
                name: "prod".to_owned(),
                k3s_version: "v1.37.2+k3s1".to_owned(),
                cluster_cidr: "10.42.0.0/16".parse().expect("cidr"),
                service_cidr: "10.43.0.0/16".parse().expect("cidr"),
            },
            proxmox: ProxmoxSection {
                endpoint: "https://pve.example.lan:8006".to_owned(),
                token_id: "pvekube@pve!installer".to_owned(),
                token_secret: SecretRef::Env {
                    env: "PVE_TOKEN".to_owned(),
                },
                tls_fingerprint: None,
                ssh_user: None,
                storage: "local-lvm".to_owned(),
                bridge: "vmbr0".to_owned(),
                nodes: vec!["pve1".to_owned()],
            },
            os: OsSection {
                distro: Distro::Debian,
                version: "12".to_owned(),
                arch: Arch::Amd64,
            },
            template: TemplateSection {
                vmid: 9000,
                auto_create: true,
                strategy: TemplateStrategy::default(),
                image_file: None,
                image_url: None,
                image_checksum: None,
            },
            network: NetworkSection {
                mode: NetworkMode::Static,
                cidr: "192.168.10.0/24".parse().expect("cidr"),
                gateway: Ipv4Addr::new(192, 168, 10, 1),
                dns: vec![Ipv4Addr::new(192, 168, 10, 1)],
                api_vip: Some(Ipv4Addr::new(192, 168, 10, 50)),
                dhcp_range: None,
                vlan: None,
            },
            servers: ServersSection {
                defaults: NodeDefaults {
                    cpu: 2,
                    memory_mib: 2048,
                    disk_gib: 30,
                },
                nodes: vec![],
            },
            agents: AgentsSection {
                defaults: NodeDefaults {
                    cpu: 2,
                    memory_mib: 4096,
                    disk_gib: 60,
                },
                count: Some(1),
                ip_range: Some("192.168.10.21-192.168.10.30".to_owned()),
                nodes: Vec::new(),
                overrides: Vec::new(),
            },
            ssh: SshSection {
                user: "kube".to_owned(),
                private_key_file: "~/.ssh/id_ed25519".into(),
                public_key_file: None,
                fingerprint: None,
                use_agent: true,
                extra_authorized_keys: Vec::new(),
            },
            k3s: K3sSection::default(),
            metallb: MetalLbSection::default(),
            istio: IstioSection::default(),
        }
    }

    fn server_node() -> ResolvedNode {
        ResolvedNode {
            name: "k3s-server-1".to_owned(),
            role: pvekube_core::plan::NodeRole::Server,
            ip: "192.168.10.11/24".parse().expect("ip"),
            dns: vec![],
            cpu: 2,
            memory_mib: 2048,
            disk_gib: 30,
            proxmox_node: Some("pve1".to_owned()),
            vmid: None,
        }
    }

    #[test]
    fn template_params_use_q35_uefi_and_import_from() {
        let config = config();
        let image = pvekube_core::catalog::cloud_image(&Distro::Debian, "12", &Arch::Amd64)
            .expect("catalog image");
        let filename = image_filename(image);
        let params =
            template_create_params(&config, &filename, image.checksum, &config.proxmox.storage);
        let get = |key: &str| {
            params
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone())
                .expect("param")
        };
        assert_eq!(get("machine"), "q35");
        assert_eq!(get("bios"), "ovmf");
        assert_eq!(get("efidisk0"), "local-lvm:1");
        assert_eq!(get("ide2"), "local-lvm:cloudinit");
        assert_eq!(get("template"), "1");
        assert!(
            get("scsi0").contains("import-from=local-lvm:import/debian-12-generic-amd64.qcow2")
        );
        let tags = get("tags");
        assert!(tags.contains("pvekube") && tags.contains(TEMPLATE_ROLE_TAG));
        // The image digest is a tag so drift is visible without a rebuild.
        assert!(
            tags.contains(&format!("{IMAGE_TAG_PREFIX}{}", &image.checksum[..12])),
            "{tags}"
        );
        for tag in tags.split(',') {
            assert!(
                proxmox_tag(tag) == tag,
                "tag {tag} is not a legal Proxmox tag"
            );
        }
    }

    fn storage(name: &str, kind: &str, content: &str) -> pvekube_proxmox::NodeStorage {
        pvekube_proxmox::NodeStorage {
            storage: name.to_owned(),
            kind: kind.to_owned(),
            content: content.to_owned(),
            active: Some(1),
            enabled: Some(1),
        }
    }

    #[test]
    fn lvmthin_images_download_onto_local_and_import_into_the_disk_storage() {
        let storages = vec![
            storage("local", "dir", "iso,vztmpl,backup,import"),
            storage("local-lvm", "lvmthin", "images,rootdir"),
        ];
        assert_eq!(
            image_placement("local-lvm", &storages),
            ImagePlacement::Download("local".to_owned())
        );
        let params = template_create_params(&config(), "debian-12.qcow2", "abc", "local");
        let scsi0 = params
            .iter()
            .find(|(key, _)| key == "scsi0")
            .map(|(_, value)| value.clone())
            .expect("scsi0");
        assert_eq!(scsi0, "local-lvm:0,import-from=local:import/debian-12.qcow2");
        let ide2 = params
            .iter()
            .find(|(key, _)| key == "ide2")
            .map(|(_, value)| value.clone())
            .expect("ide2");
        assert_eq!(ide2, "local-lvm:cloudinit");
    }

    #[test]
    fn block_storage_without_an_import_directory_uses_qm() {
        let storages = vec![storage("local-lvm", "lvmthin", "images,rootdir")];
        assert_eq!(image_placement("local-lvm", &storages), ImagePlacement::Qm);
    }

    #[test]
    fn cloud_init_sets_user_key_and_static_ip() {
        let config = config();
        let node = server_node();
        let params = cloud_init_params(&config, &node, "ssh-ed25519 AAA abc@host");
        let get = |key: &str| {
            params
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone())
                .expect("param")
        };
        assert_eq!(get("ciuser"), "kube");
        assert_eq!(get("ipconfig0"), "ip=192.168.10.11/24,gw=192.168.10.1");
        assert_eq!(get("nameserver"), "192.168.10.1");
        // Spaces in the public key must be percent-encoded.
        assert_eq!(get("sshkeys"), "ssh-ed25519%20AAA%20abc%40host");
    }

    #[test]
    fn clone_params_carry_tags_without_a_target() {
        let config = config();
        let node = server_node();
        let params = clone_params(&config, &node, 101);
        let get = |key: &str| {
            params
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone())
                .expect("param")
        };
        assert_eq!(get("name"), "k3s-server-1");
        // The clone is local; the phase migrates the result when the target
        // node differs (local storage cannot be cloned across nodes).
        assert!(params.iter().all(|(key, _)| key != "target"));
        assert_eq!(get("tags"), "pvekube,cluster-prod,role-server");
        assert_eq!(get("memory"), "2048");
    }

    #[test]
    fn server_config_yaml_carries_s3_credentials_but_no_unit_args_do() {
        use secrecy::SecretString;

        let mut config = config();
        assert!(k3s_server_config_yaml(&config, None).is_none());

        let s3 = ResolvedS3 {
            access_key: SecretString::from("AKIA-test"),
            secret_key: SecretString::from("s3cr3t"),
        };
        assert!(
            k3s_server_config_yaml(&config, Some(&s3)).is_none(),
            "no S3 section in the config means no file"
        );

        config.k3s.etcd_snapshots.s3 = Some(pvekube_core::EtcdS3 {
            bucket: "pvekube-snapshots".to_owned(),
            endpoint: Some("https://minio.example.test".to_owned()),
            region: Some("us-east-1".to_owned()),
            access_key: pvekube_core::config::SecretRef::Env {
                env: "S3_ACCESS_KEY".to_owned(),
            },
            secret_key: pvekube_core::config::SecretRef::Env {
                env: "S3_SECRET_KEY".to_owned(),
            },
        });
        let yaml = k3s_server_config_yaml(&config, Some(&s3)).expect("config file");
        assert!(
            yaml.contains("etcd-s3: 'true'") || yaml.contains("etcd-s3: true"),
            "{yaml}"
        );
        assert!(yaml.contains("etcd-s3-bucket: pvekube-snapshots"), "{yaml}");
        assert!(
            yaml.contains("etcd-s3-endpoint: https://minio.example.test"),
            "{yaml}"
        );
        assert!(yaml.contains("etcd-s3-region: us-east-1"), "{yaml}");
        assert!(yaml.contains("etcd-s3-access-key: AKIA-test"), "{yaml}");
        assert!(yaml.contains("etcd-s3-secret-key: s3cr3t"), "{yaml}");
        assert!(
            yaml.contains("etcd-s3-skip-ssl-verify: 'false'")
                || yaml.contains("etcd-s3-skip-ssl-verify: false"),
            "{yaml}"
        );

        // The unit args never carry credentials; the schedule stays visible.
        let node = server_node();
        let args = k3s_server_args(&config, &node, true, None).join(" ");
        assert!(!args.contains("s3cr3t"), "{args}");
        assert!(!args.contains("AKIA-test"), "{args}");
        assert!(
            args.contains("--etcd-snapshot-schedule-cron=0 */6 * * *"),
            "{args}"
        );
    }

    #[test]
    fn template_vmid_follows_the_strategy() {
        let mut config = config();
        assert_eq!(template_vmid(&config, 0), 9000);
        assert_eq!(template_vmid(&config, 2), 9000);
        config.template.strategy = TemplateStrategy::PerNode;
        assert_eq!(template_vmid(&config, 0), 9000);
        assert_eq!(template_vmid(&config, 2), 9002);
    }

    #[test]
    fn server_args_include_cluster_init_tls_sans_and_disabled_addons() {
        let config = config();
        let node = server_node();
        let args = k3s_server_args(&config, &node, true, None);
        let joined = args.join(" ");
        assert!(args.contains(&"--cluster-init".to_owned()));
        assert!(joined.contains("--tls-san=192.168.10.50"));
        assert!(joined.contains("--tls-san=192.168.10.11"));
        assert!(joined.contains("--disable=servicelb"));
        assert!(joined.contains("--disable=traefik"));
        assert!(joined.contains("--secrets-encryption"));
        assert!(joined.contains("--node-ip=192.168.10.11"));
        assert!(joined.contains("--etcd-snapshot-schedule-cron=0 */6 * * *"));
        assert!(joined.contains("--etcd-snapshot-retention=10"));
        // Joining servers point at the seed instead of cluster-init.
        let joiner_args = k3s_server_args(&config, &node, false, Some(("192.168.10.11", "K10t")));
        let joined = joiner_args.join(" ");
        assert!(!joined.contains("--cluster-init"));
        assert!(joined.contains("--server=https://192.168.10.11:6443"));
        assert!(joined.contains("--token=K10t"));
    }

    #[test]
    fn kube_vip_manifest_pins_vip_and_image() {
        let mut config = config();
        config.network.api_vip = Some(std::net::Ipv4Addr::new(192, 168, 10, 50));
        let manifest = kube_vip_manifest(&config, "vmbr0");
        assert!(manifest.contains("image: ghcr.io/kube-vip/kube-vip:v1.3.2"));
        assert!(manifest.contains("value: \"192.168.10.50\""));
        assert!(manifest.contains("vip_leaderelection"));

        config.network.api_vip = None;
        assert!(kube_vip_manifest(&config, "vmbr0").is_empty());
    }

    #[test]
    fn agent_args_point_at_the_server_with_token() {
        let config = config();
        let mut node = server_node();
        node.name = "k3s-agent-1".to_owned();
        node.ip = "192.168.10.21/24".parse().expect("ip");
        let args = k3s_agent_args(&config, &node, "192.168.10.11", "K10abc::server");
        assert!(args.contains(&"agent".to_owned()));
        assert!(args.contains(&"--server=https://192.168.10.11:6443".to_owned()));
        assert!(args.contains(&"--token=K10abc::server".to_owned()));
    }

    #[test]
    fn install_commands_verify_the_checksum_before_installing() {
        let config = config();
        let commands = k3s_install_commands(
            &config,
            "https://github.com/k3s-io/k3s/releases/download/v1.37.2+k3s1/k3s",
            "https://github.com/k3s-io/k3s/releases/download/v1.37.2+k3s1/sha256sums-amd64.txt",
            "k3s",
        );
        let sha_check = commands
            .iter()
            .find(|c| c.contains("sha256sum -c"))
            .expect("checksum check");
        assert!(sha_check.contains("/tmp/k3s.expected-sha"));
        // Install only happens after the check.
        let install_pos = commands
            .iter()
            .position(|c| c.contains("install -m 755"))
            .expect("install");
        let check_pos = commands
            .iter()
            .position(|c| c.contains("sha256sum -c"))
            .expect("check");
        assert!(check_pos < install_pos);
    }

    #[test]
    fn os_prep_covers_modules_sysctl_swap_and_firewall() {
        let server = os_prep_commands(true).join("\n");
        let agent = os_prep_commands(false).join("\n");
        assert!(server.contains("modprobe br_netfilter"));
        assert!(server.contains("ip_forward=1"));
        assert!(server.contains("swapoff -a"));
        assert!(server.contains("ufw allow 6443/tcp"));
        assert!(!agent.contains("6443/tcp"));
        assert!(agent.contains("8472/udp"));
    }

    #[test]
    fn service_unit_execs_the_binary_with_args() {
        let unit = k3s_service_unit(&["server".to_owned(), "--cluster-init".to_owned()]);
        assert!(unit.contains("ExecStart=/usr/local/bin/k3s server --cluster-init"));
        assert!(unit.contains("WantedBy=multi-user.target"));
    }

    #[test]
    fn kubeconfig_rewrite_points_at_endpoint_and_renames_context() {
        let raw = "apiVersion: v1\nclusters:\n- cluster:\n    server: https://127.0.0.1:6443\n  name: default\ncontexts:\n- context:\n    cluster: default\n    user: default\n  name: default\ncurrent-context: default\nkind: Config\nusers:\n- name: default\n  user:\n    token: secret-token\n";
        let rewritten =
            rewrite_kubeconfig(raw, "prod", "https://192.168.10.11:6443").expect("rewrite");
        assert!(rewritten.contains("server: https://192.168.10.11:6443"));
        assert!(rewritten.contains("name: prod"));
        assert!(!rewritten.contains("127.0.0.1:6443"));
        // The credentials must survive the rewrite untouched.
        assert!(rewritten.contains("secret-token"));
    }
}
