use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=PVEKUBE_GIT_COMMIT");

    if std::env::var_os("PVEKUBE_GIT_COMMIT").is_some() {
        return;
    }

    let manifest = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set by cargo");
    let output = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .current_dir(manifest)
        .output();

    if let Ok(output) = output
        && output.status.success()
    {
        let commit = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if !commit.is_empty() {
            println!("cargo:rustc-env=PVEKUBE_GIT_COMMIT={commit}");
        }
    }
}
