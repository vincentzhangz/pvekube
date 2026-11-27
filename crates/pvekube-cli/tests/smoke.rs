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
