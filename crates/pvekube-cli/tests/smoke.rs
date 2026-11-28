use std::process::Command;

#[test]
fn version_reports_pinned_components() {
    let output = Command::new(env!("CARGO_BIN_EXE_pvekube"))
        .arg("version")
        .output()
        .expect("pvekube runs");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("pvekube 0.1.0"), "{stdout}");
    assert!(stdout.contains("k3s     v1.37.2+k3s1"), "{stdout}");
    assert!(stdout.contains("metallb v0.16.2"), "{stdout}");
    assert!(stdout.contains("istio   1.32.0"), "{stdout}");
}

#[test]
fn schema_is_json() {
    let output = Command::new(env!("CARGO_BIN_EXE_pvekube"))
        .arg("schema")
        .output()
        .expect("pvekube runs");
    assert!(output.status.success());
    let schema: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("schema is valid JSON");
    assert_eq!(schema["title"], "ClusterConfig");
    assert!(schema["properties"]["apiVersion"].is_object());
}

#[test]
fn proxmox_rejects_a_plaintext_endpoint() {
    let error = pvekube_proxmox::ProxmoxClient::with_token(
        "http://pve.lab.example:8006",
        "pvekube@pve!installer",
        secrecy::SecretString::from("secret"),
    )
    .expect_err("http must be rejected");
    assert!(matches!(
        error,
        pvekube_proxmox::ProxmoxError::InsecureEndpoint
    ));
}

#[test]
fn k3s_client_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<pvekube_k3s::K3sClient>();
}

#[test]
fn plan_resolves_fixture_nodes_as_json() {
    let output = Command::new(env!("CARGO_BIN_EXE_pvekube"))
        .args([
            "plan",
            "-c",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../pvekube-core/tests/fixtures/cluster.yaml"
            ),
            "--json",
        ])
        .output()
        .expect("pvekube runs");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let plan: serde_json::Value = serde_json::from_slice(&output.stdout).expect("plan is JSON");
    assert_eq!(plan["servers"], 3);
    assert_eq!(plan["agents"], 3);
    assert_eq!(plan["templateVmid"], 9000);
    let names: Vec<&str> = plan["nodes"]
        .as_array()
        .expect("nodes")
        .iter()
        .map(|node| node["name"].as_str().expect("name"))
        .collect();
    assert_eq!(names[0], "k3s-server-1");
    assert_eq!(names.last(), Some(&"k3s-agent-3"));
}

#[test]
fn plan_requires_config() {
    let output = Command::new(env!("CARGO_BIN_EXE_pvekube"))
        .arg("plan")
        .output()
        .expect("pvekube runs");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--config is required"));
}

#[test]
fn new_flags_are_exposed_and_a_bad_server_spec_is_rejected() {
    for (args, needle) in [
        (vec!["scale", "--help"], "--add-servers"),
        (vec!["scale", "--help"], "--remove-servers"),
        (vec!["down", "--help"], "--orphans"),
        (vec!["images", "--help"], "rebuild"),
        (vec!["up", "--help"], "--image-file"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_pvekube"))
            .args(&args)
            .output()
            .expect("pvekube runs");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{args:?}: {stdout}");
        assert!(
            stdout.contains(needle),
            "{args:?} is missing {needle}: {stdout}"
        );
    }

    // A malformed spec fails before anything is written; the shared fixture
    // must stay untouched.
    let output = Command::new(env!("CARGO_BIN_EXE_pvekube"))
        .args([
            "scale",
            "--add-servers",
            "name=x,ip=192.168.10.14/24,vmid=7",
            "-c",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../pvekube-core/tests/fixtures/cluster.yaml"
            ),
        ])
        .output()
        .expect("pvekube runs");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unknown key"), "{stderr}");
}

#[test]
fn k9s_without_the_binary_points_at_the_install_page() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../pvekube-core/tests/fixtures/cluster.yaml"
    );
    let config = std::fs::read_to_string(fixture).expect("fixture config");
    let name = config
        .lines()
        .find_map(|line| line.strip_prefix("  name: "))
        .expect("cluster name")
        .trim()
        .to_owned();
    let home = tempfile::tempdir().expect("tempdir");
    let cluster_dir = home.path().join("clusters").join(&name);
    std::fs::create_dir_all(&cluster_dir).expect("cluster dir");
    std::fs::write(cluster_dir.join("kubeconfig"), "apiVersion: v1\n").expect("kubeconfig");

    let output = Command::new(env!("CARGO_BIN_EXE_pvekube"))
        .args(["--state-dir"])
        .arg(home.path())
        .args(["k9s", "-c", fixture])
        .env("PATH", "/nonexistent-pvekube-test")
        .output()
        .expect("pvekube runs");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("k9s is not installed"), "{stderr}");
    assert!(stderr.contains("k9scli.io"), "{stderr}");
}
