//! Proxmox-side bootstrap for `init`: TOFU TLS probe, one-shot ticket login,
//! and an idempotent role/user/token setup whose secret lands in the OS
//! keyring.
//!
//! The role may do exactly what the `ProxmoxApi` implementation calls and
//! nothing more; every privilege in [`PVEKUBE_ROLE_PRIVS`] maps to an
//! endpoint in `pvekube_proxmox::api` (403s from a lab run name the missing
//! privilege and are added here).

use secrecy::SecretString;

use pvekube_proxmox::{ProxmoxApi, ProxmoxClient, ProxmoxError};

use crate::secrets;

pub const PVEKUBE_ROLE: &str = "pvekube";
pub const PVEKUBE_USER: &str = "pvekube@pve";
pub const PVEKUBE_TOKEN: &str = "installer";
/// Keyring service shared by every pvekube secret.
pub const KEYRING_SERVICE: &str = "pvekube";
/// Token id the bootstrap writes into `cluster.yaml`.
pub const PVEKUBE_TOKEN_ID: &str = "pvekube@pve!installer";

/// Privileges covering the endpoints `pvekube_proxmox::api` calls:
/// VM lifecycle (allocate/clone/configure/power/migrate), datastore
/// uploads/imports, SDN bridges, and audit reads.
pub const PVEKUBE_ROLE_PRIVS: &[&str] = &[
    "VM.Allocate",
    "VM.Clone",
    "VM.Config.CPU",
    "VM.Config.Cloudinit",
    "VM.Config.Disk",
    "VM.Config.Memory",
    "VM.Config.Network",
    "VM.Config.Options",
    "VM.GuestAgent.Audit",
    "VM.Migrate",
    "VM.PowerMgmt",
    "VM.Audit",
    "Datastore.AllocateSpace",
    "Datastore.AllocateTemplate",
    "Datastore.Audit",
    "SDN.Use",
    "Sys.Audit",
];

/// Where the bootstrap keeps the token secret. The production
/// implementation is the OS keyring; tests substitute an in-memory store.
pub trait TokenStore {
    fn probe(&self) -> anyhow::Result<()>;
    fn read(&self, cluster: &str) -> anyhow::Result<SecretString>;
    fn write(&self, cluster: &str, secret: &SecretString) -> anyhow::Result<()>;
}

/// The OS keyring (`service = pvekube`, `entry = cluster name`).
pub struct KeyringStore;

impl TokenStore for KeyringStore {
    fn probe(&self) -> anyhow::Result<()> {
        secrets::keyring_ready()
    }

    fn read(&self, cluster: &str) -> anyhow::Result<SecretString> {
        secrets::read_token_secret(cluster)
    }

    fn write(&self, cluster: &str, secret: &SecretString) -> anyhow::Result<()> {
        secrets::store_token_secret(cluster, secret)
    }
}

/// Unauthenticated TLS handshake against the endpoint with a capture
/// verifier; returns the normalized SHA-256 fingerprint of the leaf
/// certificate (trust on first use).
pub async fn probe_tls(endpoint: &str) -> Result<String, ProxmoxError> {
    if !endpoint.starts_with("https://") {
        return Err(ProxmoxError::InsecureEndpoint);
    }
    pvekube_proxmox::ensure_crypto_provider();
    let (tls, captured) = pvekube_proxmox::tls::capture_client_config();
    let http = reqwest::Client::builder()
        .user_agent(concat!("pvekube/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .use_preconfigured_tls(Some(tls))
        .build()?;
    let url = format!("{}/api2/json/version", endpoint.trim_end_matches('/'));
    let response = http.get(&url).send().await?;
    // Any status (even 401) proves the handshake happened; the leaf is what
    // we need.
    let status = response.status();
    let fingerprint = captured.lock().ok().and_then(|captured| captured.clone());
    match fingerprint {
        Some(fingerprint) if !fingerprint.is_empty() => Ok(fingerprint),
        _ => Err(ProxmoxError::Tls(format!(
            "{endpoint} presented no certificate (HTTP {status})"
        ))),
    }
}

/// Password login for the bootstrap: exchanges the password (plus the TOTP
/// code when the account needs one) for a session ticket. The password is
/// dropped when the future completes.
pub async fn ticket_login(
    endpoint: &str,
    user: &str,
    password: SecretString,
    fingerprint: Option<&str>,
    totp: Option<SecretString>,
) -> Result<ProxmoxClient, ProxmoxError> {
    ProxmoxClient::bootstrap_ticket(endpoint, user, password, totp, fingerprint).await
}

/// Idempotent role/user/token setup; stores the secret in the OS keyring
/// under the cluster name and returns it.
pub async fn bootstrap(
    client: &dyn ProxmoxApi,
    cluster: &str,
    rotate: bool,
) -> anyhow::Result<SecretString> {
    bootstrap_with_store(client, cluster, rotate, &KeyringStore).await
}

pub(crate) async fn bootstrap_with_store(
    client: &dyn ProxmoxApi,
    cluster: &str,
    rotate: bool,
    store: &dyn TokenStore,
) -> anyhow::Result<SecretString> {
    // Probe the store first: creating a token whose secret cannot be stored
    // would leave the operator locked out.
    store
        .probe()
        .map_err(|error| anyhow::anyhow!("the OS keyring is not usable: {error:#}"))?;

    match client.role_privs(PVEKUBE_ROLE).await? {
        Some(existing) => {
            let added = PVEKUBE_ROLE_PRIVS
                .iter()
                .filter(|want| !existing.iter().any(|have| have == *want))
                .count();
            let removed = existing
                .iter()
                .filter(|have| !PVEKUBE_ROLE_PRIVS.contains(&have.as_str()))
                .count();
            if added == 0 && removed == 0 {
                println!(
                    "role {PVEKUBE_ROLE}: {} privileges already present",
                    PVEKUBE_ROLE_PRIVS.len()
                );
            } else {
                client
                    .set_role_privs(PVEKUBE_ROLE, PVEKUBE_ROLE_PRIVS)
                    .await?;
                println!("role {PVEKUBE_ROLE}: added {added} and removed {removed} privileges");
            }
        }
        None => {
            client.create_role(PVEKUBE_ROLE, PVEKUBE_ROLE_PRIVS).await?;
            println!(
                "role {PVEKUBE_ROLE}: created with {} privileges",
                PVEKUBE_ROLE_PRIVS.len()
            );
        }
    }

    match client.create_user(PVEKUBE_USER).await {
        Ok(()) => println!("user {PVEKUBE_USER}: created"),
        Err(error) if is_already_exists(&error) => println!("user {PVEKUBE_USER}: already present"),
        Err(error) => return Err(anyhow::anyhow!("{error}")),
    }

    // Privilege-separated tokens carry their own ACL.
    client.set_acl("/", PVEKUBE_ROLE, PVEKUBE_USER).await?;
    client.set_acl("/", PVEKUBE_ROLE, PVEKUBE_TOKEN_ID).await?;

    let secret = if rotate {
        let rotated = client.rotate_token(PVEKUBE_USER, PVEKUBE_TOKEN).await?;
        println!("token {PVEKUBE_TOKEN_ID}: secret rotated");
        SecretString::from(rotated)
    } else {
        match client.create_token(PVEKUBE_USER, PVEKUBE_TOKEN, true).await {
            Ok(created) => {
                println!("token {PVEKUBE_TOKEN_ID}: created");
                SecretString::from(created)
            }
            Err(error) if is_already_exists(&error) => {
                println!(
                    "token {PVEKUBE_TOKEN_ID} exists; secret unchanged (use --rotate-token to regenerate)"
                );
                match store.read(cluster) {
                    Ok(existing) => existing,
                    Err(_) => anyhow::bail!(
                        "token {PVEKUBE_TOKEN_ID} already exists on the Proxmox side but its secret \
                         is not stored locally; re-run with --rotate-token to regenerate it"
                    ),
                }
            }
            Err(error) => return Err(anyhow::anyhow!("{error}")),
        }
    };

    store.write(cluster, &secret)?;
    println!(
        "token secret stored in the OS keyring (service `{KEYRING_SERVICE}`, entry `{cluster}`)"
    );
    Ok(secret)
}

/// Proxmox error text for an object that already exists; PVE answers 400
/// with "<object> already exists" for roles, users, and tokens.
fn is_already_exists(error: &ProxmoxError) -> bool {
    error
        .to_string()
        .to_ascii_lowercase()
        .contains("already exists")
}

/// What to run by hand when the keyring (or the network path) is not
/// available; printed by `init --no-bootstrap`.
pub fn pveum_handbook(cluster: &str) -> String {
    format!(
        "Create the credentials by hand on a Proxmox node:

  pveum role add {PVEKUBE_ROLE} -privs \"{privs}\"
  pveum user add {PVEKUBE_USER}
  pveum acl modify / -user {PVEKUBE_USER} -role {PVEKUBE_ROLE}
  pveum acl modify / -user '{PVEKUBE_TOKEN_ID}' -role {PVEKUBE_ROLE}
  pveum user token add {PVEKUBE_USER} {PVEKUBE_TOKEN} --privsep 1

`user token add` prints the secret once; keep it out of cluster.yaml and
export it where the operator runs pvekube:

  export PVE_TOKEN_SECRET='<the value printed by the command above>'

cluster.yaml then keeps `tokenSecret: {{ env: PVE_TOKEN_SECRET }}`.
`pvekube init --bootstrap` does all of this itself when this machine has a
usable OS keyring (service `{KEYRING_SERVICE}`, entry `{cluster}`).",
        privs = PVEKUBE_ROLE_PRIVS.join(" ")
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use async_trait::async_trait;
    use pvekube_proxmox::types::ClusterVm;
    use pvekube_proxmox::{DownloadUrlRequest, Params};

    use super::*;

    /// Minimal `ProxmoxApi` covering the bootstrap calls and recording them;
    /// everything else is unreachable from the bootstrap path.
    #[derive(Default)]
    struct Scripted {
        role: Mutex<Option<Vec<String>>>,
        calls: Mutex<Vec<String>>,
        user_exists: bool,
        token_exists: bool,
    }

    impl Scripted {
        fn calls(&self) -> Vec<String> {
            self.calls.lock().expect("calls").clone()
        }

        fn record(&self, call: impl Into<String>) {
            self.calls.lock().expect("calls").push(call.into());
        }
    }

    fn unscripted(what: &str) -> ProxmoxError {
        ProxmoxError::Status {
            status: 500,
            body: format!("{what} is not scripted"),
        }
    }

    fn already_exists(what: &str) -> ProxmoxError {
        ProxmoxError::Status {
            status: 400,
            body: format!("{what} already exists"),
        }
    }

    #[async_trait]
    impl ProxmoxApi for Scripted {
        async fn version(&self) -> Result<pvekube_proxmox::PveVersion, ProxmoxError> {
            Err(unscripted("version"))
        }

        async fn nodes(&self) -> Result<Vec<pvekube_proxmox::NodeSummary>, ProxmoxError> {
            Err(unscripted("nodes"))
        }

        async fn next_vmid(&self) -> Result<u32, ProxmoxError> {
            Err(unscripted("next_vmid"))
        }

        async fn storage_content(
            &self,
            _node: &str,
            _storage: &str,
        ) -> Result<Vec<pvekube_proxmox::StorageEntry>, ProxmoxError> {
            Err(unscripted("storage_content"))
        }

        async fn download_url(
            &self,
            _request: &DownloadUrlRequest<'_>,
        ) -> Result<String, ProxmoxError> {
            Err(unscripted("download_url"))
        }

        async fn create_qemu(
            &self,
            _node: &str,
            _vmid: u32,
            _params: &Params,
        ) -> Result<String, ProxmoxError> {
            Err(unscripted("create_qemu"))
        }

        async fn clone_qemu(
            &self,
            _node: &str,
            _source_vmid: u32,
            _new_vmid: u32,
            _params: &Params,
        ) -> Result<String, ProxmoxError> {
            Err(unscripted("clone_qemu"))
        }

        async fn qemu_status(
            &self,
            _node: &str,
            _vmid: u32,
        ) -> Result<pvekube_proxmox::VmStatus, ProxmoxError> {
            Err(unscripted("qemu_status"))
        }

        async fn qemu_config(
            &self,
            _node: &str,
            _vmid: u32,
        ) -> Result<pvekube_proxmox::VmConfig, ProxmoxError> {
            Err(unscripted("qemu_config"))
        }

        async fn set_qemu_config(
            &self,
            _node: &str,
            _vmid: u32,
            _params: &Params,
        ) -> Result<String, ProxmoxError> {
            Err(unscripted("set_qemu_config"))
        }

        async fn start_qemu(&self, _node: &str, _vmid: u32) -> Result<String, ProxmoxError> {
            Err(unscripted("start_qemu"))
        }

        async fn stop_qemu(&self, _node: &str, _vmid: u32) -> Result<String, ProxmoxError> {
            Err(unscripted("stop_qemu"))
        }

        async fn delete_qemu(&self, _node: &str, _vmid: u32) -> Result<String, ProxmoxError> {
            Err(unscripted("delete_qemu"))
        }

        async fn create_template(&self, _node: &str, _vmid: u32) -> Result<String, ProxmoxError> {
            Err(unscripted("create_template"))
        }

        async fn guest_agent_ping(&self, _node: &str, _vmid: u32) -> Result<(), ProxmoxError> {
            Err(unscripted("guest_agent_ping"))
        }

        async fn task_status(
            &self,
            _upid: &str,
        ) -> Result<pvekube_proxmox::TaskStatus, ProxmoxError> {
            Err(unscripted("task_status"))
        }

        async fn task_log(
            &self,
            _upid: &str,
            _limit: u32,
        ) -> Result<Vec<pvekube_proxmox::TaskLogLine>, ProxmoxError> {
            Err(unscripted("task_log"))
        }

        async fn wait_task(
            &self,
            _upid: &str,
            _timeout: Duration,
        ) -> Result<pvekube_proxmox::TaskStatus, ProxmoxError> {
            Err(unscripted("wait_task"))
        }

        async fn create_role(&self, role_id: &str, privs: &[&str]) -> Result<(), ProxmoxError> {
            self.record(format!("create_role:{role_id}"));
            *self.role.lock().expect("role") =
                Some(privs.iter().map(|priv_| (*priv_).to_owned()).collect());
            Ok(())
        }

        async fn role_privs(&self, role_id: &str) -> Result<Option<Vec<String>>, ProxmoxError> {
            self.record(format!("role_privs:{role_id}"));
            Ok(self.role.lock().expect("role").clone())
        }

        async fn set_role_privs(&self, role_id: &str, privs: &[&str]) -> Result<(), ProxmoxError> {
            self.record(format!("set_role_privs:{role_id}"));
            *self.role.lock().expect("role") =
                Some(privs.iter().map(|priv_| (*priv_).to_owned()).collect());
            Ok(())
        }

        async fn create_user(&self, user_id: &str) -> Result<(), ProxmoxError> {
            self.record(format!("create_user:{user_id}"));
            if self.user_exists {
                Err(already_exists("user"))
            } else {
                Ok(())
            }
        }

        async fn set_acl(
            &self,
            path: &str,
            role_id: &str,
            subject: &str,
        ) -> Result<(), ProxmoxError> {
            self.record(format!("set_acl:{path}:{role_id}:{subject}"));
            Ok(())
        }

        async fn delete_acl(
            &self,
            _path: &str,
            _role_id: &str,
            _subject: &str,
        ) -> Result<(), ProxmoxError> {
            Err(unscripted("delete_acl"))
        }

        async fn create_token(
            &self,
            user_id: &str,
            token: &str,
            privsep: bool,
        ) -> Result<String, ProxmoxError> {
            self.record(format!("create_token:{user_id}:{token}:{privsep}"));
            if self.token_exists {
                Err(already_exists("token"))
            } else {
                Ok("created-secret".to_owned())
            }
        }

        async fn rotate_token(&self, user_id: &str, token: &str) -> Result<String, ProxmoxError> {
            self.record(format!("rotate_token:{user_id}:{token}"));
            Ok("rotated-secret".to_owned())
        }

        async fn delete_token(&self, _user_id: &str, _token: &str) -> Result<(), ProxmoxError> {
            Err(unscripted("delete_token"))
        }

        async fn delete_user(&self, _user_id: &str) -> Result<(), ProxmoxError> {
            Err(unscripted("delete_user"))
        }

        async fn delete_role(&self, _role_id: &str) -> Result<(), ProxmoxError> {
            Err(unscripted("delete_role"))
        }

        async fn list_cluster_vms(&self) -> Result<Vec<ClusterVm>, ProxmoxError> {
            Err(unscripted("list_cluster_vms"))
        }

        async fn migrate_qemu(
            &self,
            _node: &str,
            _vmid: u32,
            _target: &str,
        ) -> Result<String, ProxmoxError> {
            Err(unscripted("migrate_qemu"))
        }

        async fn upload_image(
            &self,
            _node: &str,
            _storage: &str,
            _filename: &str,
            _path: &std::path::Path,
            _content: &str,
        ) -> Result<String, ProxmoxError> {
            Err(unscripted("upload_image"))
        }
    }

    #[derive(Default)]
    struct MemoryStore {
        secret: Mutex<Option<String>>,
        probed: Mutex<bool>,
    }

    impl TokenStore for MemoryStore {
        fn probe(&self) -> anyhow::Result<()> {
            *self.probed.lock().expect("probed") = true;
            Ok(())
        }

        fn read(&self, _cluster: &str) -> anyhow::Result<SecretString> {
            match self.secret.lock().expect("secret").clone() {
                Some(secret) => Ok(SecretString::from(secret)),
                None => anyhow::bail!("no stored secret"),
            }
        }

        fn write(&self, _cluster: &str, secret: &SecretString) -> anyhow::Result<()> {
            use secrecy::ExposeSecret as _;
            *self.secret.lock().expect("secret") = Some(secret.expose_secret().to_owned());
            Ok(())
        }
    }

    struct FailingStore;

    impl TokenStore for FailingStore {
        fn probe(&self) -> anyhow::Result<()> {
            anyhow::bail!("no keyring")
        }

        fn read(&self, _cluster: &str) -> anyhow::Result<SecretString> {
            anyhow::bail!("no keyring")
        }

        fn write(&self, _cluster: &str, _secret: &SecretString) -> anyhow::Result<()> {
            anyhow::bail!("no keyring")
        }
    }

    #[tokio::test]
    async fn fresh_bootstrap_creates_role_user_acls_and_token() {
        let client = Scripted::default();
        let store = MemoryStore::default();
        let secret = bootstrap_with_store(&client, "lab", false, &store)
            .await
            .expect("bootstrap");
        use secrecy::ExposeSecret as _;
        assert_eq!(secret.expose_secret(), "created-secret");
        assert!(*store.probed.lock().expect("probed"));
        assert_eq!(
            store.secret.lock().expect("secret").as_deref(),
            Some("created-secret")
        );
        assert_eq!(
            client.calls(),
            [
                "role_privs:pvekube",
                "create_role:pvekube",
                "create_user:pvekube@pve",
                "set_acl:/:pvekube:pvekube@pve",
                "set_acl:/:pvekube:pvekube@pve!installer",
                "create_token:pvekube@pve:installer:true",
            ]
        );
    }

    #[tokio::test]
    async fn converging_role_and_existing_objects_are_idempotent() {
        let client = Scripted {
            role: Mutex::new(Some(
                PVEKUBE_ROLE_PRIVS
                    .iter()
                    .map(|priv_| (*priv_).to_owned())
                    .collect(),
            )),
            calls: Mutex::new(Vec::new()),
            user_exists: true,
            token_exists: true,
        };
        let store = MemoryStore::default();
        store
            .write("lab", &SecretString::from("stored-secret"))
            .expect("write");
        let secret = bootstrap_with_store(&client, "lab", false, &store)
            .await
            .expect("bootstrap");
        use secrecy::ExposeSecret as _;
        assert_eq!(secret.expose_secret(), "stored-secret");
        let calls = client.calls();
        assert!(
            !calls.iter().any(|call| call.starts_with("set_role_privs")),
            "{calls:?}"
        );
        assert!(
            calls.contains(&"create_token:pvekube@pve:installer:true".to_owned()),
            "{calls:?}"
        );
    }

    #[tokio::test]
    async fn role_gains_missing_and_drops_extra_privileges() {
        let client = Scripted {
            role: Mutex::new(Some(vec!["VM.Audit".to_owned(), "VM.Console".to_owned()])),
            ..Scripted::default()
        };
        let store = MemoryStore::default();
        bootstrap_with_store(&client, "lab", false, &store)
            .await
            .expect("bootstrap");
        assert!(
            client
                .calls()
                .contains(&"set_role_privs:pvekube".to_owned())
        );
        let role = client.role.lock().expect("role").clone().expect("role set");
        assert_eq!(role, PVEKUBE_ROLE_PRIVS);
    }

    #[tokio::test]
    async fn existing_token_without_a_stored_secret_tells_the_user_to_rotate() {
        let client = Scripted {
            token_exists: true,
            ..Scripted::default()
        };
        let store = MemoryStore::default();
        let error = bootstrap_with_store(&client, "lab", false, &store)
            .await
            .expect_err("must refuse");
        assert!(error.to_string().contains("--rotate-token"), "{error}");
    }

    #[tokio::test]
    async fn rotate_replaces_the_stored_secret() {
        let client = Scripted {
            token_exists: true,
            ..Scripted::default()
        };
        let store = MemoryStore::default();
        let secret = bootstrap_with_store(&client, "lab", true, &store)
            .await
            .expect("rotate");
        use secrecy::ExposeSecret as _;
        assert_eq!(secret.expose_secret(), "rotated-secret");
        assert!(
            client
                .calls()
                .contains(&"rotate_token:pvekube@pve:installer".to_owned())
        );
    }

    #[tokio::test]
    async fn unusable_store_aborts_before_touching_proxmox() {
        let client = Scripted::default();
        let error = bootstrap_with_store(&client, "lab", false, &FailingStore)
            .await
            .expect_err("must refuse");
        assert!(error.to_string().contains("keyring"), "{error}");
        assert!(client.calls().is_empty(), "{:?}", client.calls());
    }

    #[test]
    fn handbook_covers_every_command() {
        let handbook = pveum_handbook("lab");
        for needle in [
            "pveum role add pvekube",
            "pveum user add pvekube@pve",
            "pveum acl modify / -user pvekube@pve -role pvekube",
            "pveum acl modify / -user 'pvekube@pve!installer' -role pvekube",
            "pveum user token add pvekube@pve installer --privsep 1",
            "PVE_TOKEN_SECRET",
        ] {
            assert!(handbook.contains(needle), "missing {needle:?}");
        }
    }
}
