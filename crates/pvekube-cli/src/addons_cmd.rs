//! `pvekube addons list|apply|status`: MetalLB and Istio management.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};

use pvekube_addons::{KubeApplier, KubeClient};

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
    state_dir: Option<&Path>,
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

    let home = state_dir
        .map(|dir| dir.to_owned())
        .unwrap_or_else(pvekube_core::home_dir);
    let paths = pvekube_core::ClusterPaths::new(&home, &config.cluster.name)?;
    let mut state = pvekube_core::load_cluster_state(&paths.state)?;

    let kube: std::sync::Arc<dyn KubeApplier> = std::sync::Arc::new(
        KubeClient::from_kubeconfig(kubeconfig, context)
            .await
            .context("failed to build a Kubernetes client")?,
    );

    let applied = apply_enabled(config, &kube, &state.addons, timeout, &|line| {
        println!("    {line}")
    })
    .await?;

    state.addons = applied;
    pvekube_core::save_cluster_state(&paths.state, &state)?;
    Ok(())
}

/// Apply every enabled addon in dependency order, recording what landed.
///
/// `previous` is what the last successful apply recorded for each addon; the
/// Istio canary swap needs it, and every other addon ignores it.
pub(crate) async fn apply_enabled(
    config: &pvekube_core::ClusterConfig,
    kube: &std::sync::Arc<dyn KubeApplier>,
    previous: &std::collections::BTreeMap<String, pvekube_core::AddonRecord>,
    timeout: Duration,
    log: &(dyn Fn(&str) + Sync),
) -> Result<std::collections::BTreeMap<String, pvekube_core::AddonRecord>> {
    let mut applied = std::collections::BTreeMap::new();
    for addon in pvekube_addons::enabled_addons(config) {
        log(&format!("applying {}", addon.id()));
        let rendered = addon
            .render(config)
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        let version = rendered
            .charts
            .first()
            .map(|chart| chart.version.clone())
            .with_context(|| format!("{} renders no charts", addon.id()))?;
        let revision = (addon.id() == "istio").then(|| pvekube_addons::revision_for(&version));
        pvekube_addons::apply_addon(
            addon.as_ref(),
            config,
            kube,
            previous.get(addon.id()),
            timeout,
            log,
        )
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;
        applied.insert(
            addon.id().to_owned(),
            pvekube_core::AddonRecord {
                version,
                revision,
                updated_at: pvekube_core::rfc3339_now(),
            },
        );
        log(&format!("{}: applied and verified", addon.id()));
    }
    Ok(applied)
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
