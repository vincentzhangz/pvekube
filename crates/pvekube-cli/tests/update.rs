//! End-to-end check of the global-config → release-resolution → `self check`
//! wiring, driven through the real binary against a mocked GitHub API.
//!
//! `self update` itself is covered at function level in `self_cmd.rs`: a
//! test must never replace the running test binary.

use std::process::Command;

use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn self_check_honors_the_global_config_api_url() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/mirror/releases/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "tag_name": "v9.9.9",
            "html_url": "https://example.test/releases/v9.9.9",
            "prerelease": false,
            "assets": [],
        })))
        .mount(&server)
        .await;

    let home = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        home.path().join("config.yaml"),
        format!(
            "update:\n  check: false\n  source: acme/mirror\n  apiUrl: {}\n",
            server.uri()
        ),
    )
    .expect("write global config");

    let output = Command::new(env!("CARGO_BIN_EXE_pvekube"))
        .args(["--state-dir"])
        .arg(home.path())
        .arg("self")
        .arg("check")
        .env("PVEKUBE_NO_UPDATE_CHECK", "1")
        .output()
        .expect("pvekube runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stderr: {stderr}");
    assert!(
        stdout.contains("pvekube 9.9.9 available (running 0.1.0)"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("run `pvekube self update` to install"),
        "{stdout}"
    );
}

#[tokio::test]
async fn self_update_refuses_a_non_interactive_stdin_without_yes() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/mirror/releases/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "tag_name": "v9.9.9",
            "html_url": "https://example.test/releases/v9.9.9",
            "prerelease": false,
            "assets": [],
        })))
        .mount(&server)
        .await;

    let home = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        home.path().join("config.yaml"),
        format!(
            "update:\n  check: false\n  source: acme/mirror\n  apiUrl: {}\n",
            server.uri()
        ),
    )
    .expect("write global config");
    // The refusal under test is the missing confirmation: no cluster run
    // holds a lock and the test binary's directory is writable.
    let output = Command::new(env!("CARGO_BIN_EXE_pvekube"))
        .args(["--state-dir"])
        .arg(home.path())
        .arg("self")
        .arg("update")
        .env("PVEKUBE_NO_UPDATE_CHECK", "1")
        .output()
        .expect("pvekube runs");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(stderr.contains("without --yes"), "stderr: {stderr}");
}
