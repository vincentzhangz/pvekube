//! `pvekube addons list|apply|status`: MetalLB and Istio management.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};

use pvekube_addons::{apply_addon, KubeClient, KubeApplier};

pub fn list(config: &pvekube_core::ClusterConfig) {
    let (addon, enabled, deps) = ("ADDON", "ENABLED", "DEPENDS ON");
    println!("{addon:<10} {enabled:<8} {deps}");
    for addon in pvekube_addons::known_addons() {
        println!(
            "{:<10} {:<8} {}",
            addon.id(),
            if addon.enabled(config) { "yes" } else { "no" },
            addon.deps().join(","),
        );
    }
}

pub async fn apply(
    config: &pvekube_core::ClusterConfig,
    kubeconfig: Option<&Path>,
    context: Option<&str>,
    timeout: Duration,
    yes: bool,
) -> Result<()> {
    let enabled = pvekube_addons::enabled_addons(config);
    if enabled.is_empty() {
        bail!("no addons are enabled in this config (metallb.enabled / istio.enabled)");
    }
    if !yes {
        let names: Vec<&str> = enabled.iter().map(|addon| addon.id()).collect();
        anyhow::bail!(
            "this will install {} into the cluster; pass --yes to proceed",
            names.join(" + ")
        );
    }

    let kube: std::sync::Arc<dyn KubeApplier> = std::sync::Arc::new(
        KubeClient::from_kubeconfig(kubeconfig, context)
            .await
            .context("failed to build a Kubernetes client")?,
    );

    for addon in &enabled {
        println!("==> applying {}", addon.id());
        apply_addon(addon.as_ref(), config, kube.as_ref(), timeout, &|line| {
            println!("    {line}");
        })
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;
        println!("==> {}: applied and verified", addon.id());
    }
    Ok(())
}

pub async fn status(
    config: &pvekube_core::ClusterConfig,
    kubeconfig: Option<&Path>,
    context: Option<&str>,
    json_output: bool,
) -> Result<()> {
    let kube: std::sync::Arc<dyn KubeApplier> = std::sync::Arc::new(
        KubeClient::from_kubeconfig(kubeconfig, context)
            .await
            .context("failed to build a Kubernetes client")?,
    );
    let mut states = Vec::new();
    for addon in pvekube_addons::known_addons() {
        let state = pvekube_addons::addon_state(addon.as_ref(), config, kube.as_ref()).await;
        if json_output {
            states.push(serde_json::json!({
                "addon": state.id,
                "enabled": state.enabled,
                "charts": state.chart_phases,
            }));
        } else {
            println!(
                "{}: {}",
                state.id,
                if state.enabled { "enabled" } else { "disabled" }
            );
            for (chart, phase) in &state.chart_phases {
                println!("  {chart:<22} {phase}");
            }
        }
    }
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({ "addons": states }))?
        );
    }
    Ok(())
}
